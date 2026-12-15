use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};

use chio_core::capability::attenuation::scope_hash;
use chio_core::capability::scope::{ChioScope, MonetaryAmount, Operation, ToolGrant};
use chio_core::capability::token::CapabilityToken;
use chio_core::crypto::{AuthorityRole, Keypair};
use chio_core::receipt::body::ChioReceipt;
use chio_core::receipt::lineage::ChildRequestReceipt;
use chio_core::session::{
    CreateElicitationOperation, CreateElicitationResult, CreateMessageOperation,
    CreateMessageResult, OAuthBearerFederatedClaims, OAuthBearerSessionAuthInput,
    OperationContext, RequestId, RootDefinition, SessionAuthContext, ToolCallOperation,
};
use chio_kernel::admission_operation::DurableAdmissionMode;
use chio_kernel::budget_store::{BudgetEventAuthority, BudgetMutationKind, BudgetMutationRecord};
use chio_kernel::{
    BudgetStore, BudgetStoreError, BudgetUsageRecord, ChioKernel, InMemoryBudgetStore,
    KernelConfig, KernelError, NestedFlowBridge, NestedFlowClient, PeerCapabilities, ReceiptStore,
    ReceiptStoreError, RuntimeAdmissionContext, RuntimeAdmissionDecision, RuntimeAdmissionHook,
    ToolCallRequest, ToolCallResponse, ToolServerConnection, Verdict,
    DEFAULT_MAX_STREAM_DURATION_SECS, DEFAULT_MAX_STREAM_TOTAL_BYTES,
};
use chio_store_sqlite::{SqliteBudgetStore, SqliteReceiptStore};

#[path = "support/durability_scenarios.rs"]
mod durability_scenarios;

pub use durability_scenarios::{run_child_flush_mutation, run_crash_reopen, CrashBoundary};

const SERVER_ID: &str = "dst-server";
const TOOL_NAME: &str = "mutate";
const GRANT_INDEX: usize = 0;
const PRE_DISPATCH_DROP_REASON: &str =
    "tool evaluation future dropped before dispatch with cleanup fault";
const POST_DISPATCH_DROP_REASON: &str = "post-effect finalization failed; output withheld";

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum EpisodeClass {
    PreDispatchClean,
    PreDispatchAdmissionReleaseFault,
    PreDispatchBudgetReversalFault,
    PostDispatchClean,
    PostDispatchLongServerWait,
    CompleteAllow,
    CompleteReceiptFault,
    BudgetAdmissionFault,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EvaluationMode {
    DropAfterPolls(u32),
    Complete,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FaultPlan {
    pub seed: u64,
    pub class: EpisodeClass,
    mode: EvaluationMode,
    server_pending_polls: u32,
    fail_receipt_append: Option<u64>,
    fail_budget_mutation: Option<u64>,
    fail_admission_release: bool,
}

impl FaultPlan {
    #[must_use]
    pub fn from_seed(seed: u64) -> Self {
        let mixed = splitmix64(seed);
        let server_pending_polls = 1 + ((mixed >> 8) % 4) as u32;
        let class = match seed % 8 {
            0 => EpisodeClass::PreDispatchClean,
            1 => EpisodeClass::PreDispatchAdmissionReleaseFault,
            2 => EpisodeClass::PreDispatchBudgetReversalFault,
            3 => EpisodeClass::PostDispatchClean,
            4 => EpisodeClass::PostDispatchLongServerWait,
            5 => EpisodeClass::CompleteAllow,
            6 => EpisodeClass::CompleteReceiptFault,
            _ => EpisodeClass::BudgetAdmissionFault,
        };
        match class {
            EpisodeClass::PreDispatchClean => Self {
                seed,
                class,
                mode: EvaluationMode::DropAfterPolls(1),
                server_pending_polls,
                fail_receipt_append: None,
                fail_budget_mutation: None,
                fail_admission_release: false,
            },
            EpisodeClass::PreDispatchAdmissionReleaseFault => Self {
                seed,
                class,
                mode: EvaluationMode::DropAfterPolls(1),
                server_pending_polls,
                fail_receipt_append: None,
                fail_budget_mutation: None,
                fail_admission_release: true,
            },
            EpisodeClass::PreDispatchBudgetReversalFault => Self {
                seed,
                class,
                mode: EvaluationMode::DropAfterPolls(1),
                server_pending_polls,
                fail_receipt_append: None,
                fail_budget_mutation: Some(2),
                fail_admission_release: false,
            },
            EpisodeClass::PostDispatchClean | EpisodeClass::PostDispatchLongServerWait => Self {
                seed,
                class,
                mode: EvaluationMode::DropAfterPolls(2),
                server_pending_polls: if class == EpisodeClass::PostDispatchLongServerWait {
                    server_pending_polls + 4
                } else {
                    server_pending_polls
                },
                fail_receipt_append: None,
                fail_budget_mutation: None,
                fail_admission_release: false,
            },
            EpisodeClass::CompleteAllow => Self {
                seed,
                class,
                mode: EvaluationMode::Complete,
                server_pending_polls,
                fail_receipt_append: None,
                fail_budget_mutation: None,
                fail_admission_release: false,
            },
            EpisodeClass::CompleteReceiptFault => Self {
                seed,
                class,
                mode: EvaluationMode::Complete,
                server_pending_polls,
                fail_receipt_append: Some(1),
                fail_budget_mutation: None,
                fail_admission_release: false,
            },
            EpisodeClass::BudgetAdmissionFault => Self {
                seed,
                class,
                mode: EvaluationMode::Complete,
                server_pending_polls,
                fail_receipt_append: None,
                fail_budget_mutation: Some(1),
                fail_admission_release: false,
            },
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum TraceKind {
    ReceiptPersisted { allow: bool },
    ResponseReturned { verdict: Verdict },
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct TraceEvent {
    tick: u64,
    kind: TraceKind,
}

#[derive(Default)]
struct LogicalTrace {
    clock: AtomicU64,
    events: Mutex<Vec<TraceEvent>>,
}

impl LogicalTrace {
    fn record(&self, kind: TraceKind) -> Result<(), String> {
        let tick = self.clock.fetch_add(1, Ordering::SeqCst) + 1;
        let mut events = self
            .events
            .lock()
            .map_err(|_| "DST trace lock poisoned".to_string())?;
        events.push(TraceEvent { tick, kind });
        Ok(())
    }

    fn snapshot(&self) -> Result<Vec<TraceEvent>, String> {
        self.events
            .lock()
            .map(|events| events.clone())
            .map_err(|_| "DST trace lock poisoned".to_string())
    }
}

struct FaultingReceiptStore {
    trace: Arc<LogicalTrace>,
    receipts: Mutex<Vec<ChioReceipt>>,
    child_receipts: Mutex<Vec<ChildRequestReceipt>>,
    append_count: AtomicU64,
    fail_nth_append: Option<u64>,
    suppress_child_append: bool,
}

impl FaultingReceiptStore {
    fn new(
        trace: Arc<LogicalTrace>,
        fail_nth_append: Option<u64>,
        suppress_child_append: bool,
    ) -> Self {
        Self {
            trace,
            receipts: Mutex::new(Vec::new()),
            child_receipts: Mutex::new(Vec::new()),
            append_count: AtomicU64::new(0),
            fail_nth_append,
            suppress_child_append,
        }
    }

    fn receipts(&self) -> Result<Vec<ChioReceipt>, String> {
        self.receipts
            .lock()
            .map(|receipts| receipts.clone())
            .map_err(|_| "DST receipt store lock poisoned".to_string())
    }

    fn child_receipt_count(&self) -> Result<usize, String> {
        self.child_receipts
            .lock()
            .map(|receipts| receipts.len())
            .map_err(|_| "DST child receipt store lock poisoned".to_string())
    }
}

impl ReceiptStore for FaultingReceiptStore {
    fn opening_status(
        &self,
        _receipt_id: &str,
    ) -> Result<
        chio_kernel::receipt_store::OpeningStatus,
        chio_kernel::receipt_store::ReceiptStoreError,
    > {
        Ok(chio_kernel::receipt_store::OpeningStatus::Unknown)
    }
    fn read_openings(
        &self,
        _receipt_id: &str,
        _scope: &chio_kernel::receipt_store::OpeningReadScope,
    ) -> Result<
        chio_kernel::receipt_store::OpeningState,
        chio_kernel::receipt_store::ReceiptStoreError,
    > {
        Ok(chio_kernel::receipt_store::OpeningState::Unknown)
    }
    fn erase_openings(
        &self,
        _receipt_id: &str,
        _erased_at: u64,
    ) -> Result<(), chio_kernel::receipt_store::ReceiptStoreError> {
        Err(chio_kernel::receipt_store::ReceiptStoreError::Unsupported(
            "test double holds no receipt openings".to_string(),
        ))
    }
    fn append_chio_receipt(&self, receipt: &ChioReceipt) -> Result<(), ReceiptStoreError> {
        self.append_chio_receipt_returning_seq(receipt).map(|_| ())
    }

    fn append_chio_receipt_returning_seq(
        &self,
        receipt: &ChioReceipt,
    ) -> Result<Option<u64>, ReceiptStoreError> {
        let append = self.append_count.fetch_add(1, Ordering::SeqCst) + 1;
        if self.fail_nth_append == Some(append) {
            return Err(ReceiptStoreError::Conflict(format!(
                "DST injected receipt append failure at mutation {append}"
            )));
        }
        let seq = {
            let mut receipts = self.receipts.lock().map_err(|_| {
                ReceiptStoreError::Conflict("DST receipt store lock poisoned".to_string())
            })?;
            receipts.push(receipt.clone());
            receipts.len() as u64
        };
        self.trace
            .record(TraceKind::ReceiptPersisted {
                allow: receipt.is_allowed(),
            })
            .map_err(ReceiptStoreError::Conflict)?;
        Ok(Some(seq))
    }

    fn append_child_receipt(&self, receipt: &ChildRequestReceipt) -> Result<(), ReceiptStoreError> {
        if self.suppress_child_append {
            return Ok(());
        }
        self.child_receipts
            .lock()
            .map_err(|_| {
                ReceiptStoreError::Conflict("DST child receipt store lock poisoned".to_string())
            })?
            .push(receipt.clone());
        Ok(())
    }
}

struct FaultingBudgetStore {
    inner: Arc<dyn BudgetStore>,
    mutation_count: AtomicU64,
    fail_nth_mutation: Option<u64>,
}

impl FaultingBudgetStore {
    fn new(inner: Arc<dyn BudgetStore>, fail_nth_mutation: Option<u64>) -> Self {
        Self {
            inner,
            mutation_count: AtomicU64::new(0),
            fail_nth_mutation,
        }
    }

    fn mutation(&self, operation: &str) -> Result<(), BudgetStoreError> {
        let mutation = self.mutation_count.fetch_add(1, Ordering::SeqCst) + 1;
        if self.fail_nth_mutation == Some(mutation) {
            return Err(BudgetStoreError::Invariant(format!(
                "DST injected budget failure at mutation {mutation} ({operation})"
            )));
        }
        Ok(())
    }
}

impl BudgetStore for FaultingBudgetStore {
    fn try_increment(
        &self,
        capability_id: &str,
        grant_index: usize,
        max_invocations: Option<u32>,
    ) -> Result<bool, BudgetStoreError> {
        self.mutation("try_increment")?;
        self.inner
            .try_increment(capability_id, grant_index, max_invocations)
    }

    fn try_charge_cost(
        &self,
        capability_id: &str,
        grant_index: usize,
        max_invocations: Option<u32>,
        cost_units: u64,
        max_cost_per_invocation: Option<u64>,
        max_total_cost_units: Option<u64>,
    ) -> Result<bool, BudgetStoreError> {
        self.mutation("try_charge_cost")?;
        self.inner.try_charge_cost(
            capability_id,
            grant_index,
            max_invocations,
            cost_units,
            max_cost_per_invocation,
            max_total_cost_units,
        )
    }

    fn try_charge_cost_with_ids(
        &self,
        capability_id: &str,
        grant_index: usize,
        max_invocations: Option<u32>,
        cost_units: u64,
        max_cost_per_invocation: Option<u64>,
        max_total_cost_units: Option<u64>,
        hold_id: Option<&str>,
        event_id: Option<&str>,
    ) -> Result<bool, BudgetStoreError> {
        self.mutation("try_charge_cost_with_ids")?;
        self.inner.try_charge_cost_with_ids(
            capability_id,
            grant_index,
            max_invocations,
            cost_units,
            max_cost_per_invocation,
            max_total_cost_units,
            hold_id,
            event_id,
        )
    }

    fn try_charge_cost_with_ids_and_authority(
        &self,
        capability_id: &str,
        grant_index: usize,
        max_invocations: Option<u32>,
        cost_units: u64,
        max_cost_per_invocation: Option<u64>,
        max_total_cost_units: Option<u64>,
        hold_id: Option<&str>,
        event_id: Option<&str>,
        authority: Option<&BudgetEventAuthority>,
    ) -> Result<bool, BudgetStoreError> {
        self.mutation("try_charge_cost_with_ids_and_authority")?;
        self.inner.try_charge_cost_with_ids_and_authority(
            capability_id,
            grant_index,
            max_invocations,
            cost_units,
            max_cost_per_invocation,
            max_total_cost_units,
            hold_id,
            event_id,
            authority,
        )
    }

    fn reverse_charge_cost(
        &self,
        capability_id: &str,
        grant_index: usize,
        cost_units: u64,
    ) -> Result<(), BudgetStoreError> {
        self.mutation("reverse_charge_cost")?;
        self.inner
            .reverse_charge_cost(capability_id, grant_index, cost_units)
    }

    fn reverse_charge_cost_with_ids(
        &self,
        capability_id: &str,
        grant_index: usize,
        cost_units: u64,
        hold_id: Option<&str>,
        event_id: Option<&str>,
    ) -> Result<(), BudgetStoreError> {
        self.mutation("reverse_charge_cost_with_ids")?;
        self.inner.reverse_charge_cost_with_ids(
            capability_id,
            grant_index,
            cost_units,
            hold_id,
            event_id,
        )
    }

    fn reverse_charge_cost_with_ids_and_authority(
        &self,
        capability_id: &str,
        grant_index: usize,
        cost_units: u64,
        hold_id: Option<&str>,
        event_id: Option<&str>,
        authority: Option<&BudgetEventAuthority>,
    ) -> Result<(), BudgetStoreError> {
        self.mutation("reverse_charge_cost_with_ids_and_authority")?;
        self.inner.reverse_charge_cost_with_ids_and_authority(
            capability_id,
            grant_index,
            cost_units,
            hold_id,
            event_id,
            authority,
        )
    }

    fn reduce_charge_cost(
        &self,
        capability_id: &str,
        grant_index: usize,
        cost_units: u64,
    ) -> Result<(), BudgetStoreError> {
        self.mutation("reduce_charge_cost")?;
        self.inner
            .reduce_charge_cost(capability_id, grant_index, cost_units)
    }

    fn reduce_charge_cost_with_ids(
        &self,
        capability_id: &str,
        grant_index: usize,
        cost_units: u64,
        hold_id: Option<&str>,
        event_id: Option<&str>,
    ) -> Result<(), BudgetStoreError> {
        self.mutation("reduce_charge_cost_with_ids")?;
        self.inner.reduce_charge_cost_with_ids(
            capability_id,
            grant_index,
            cost_units,
            hold_id,
            event_id,
        )
    }

    fn reduce_charge_cost_with_ids_and_authority(
        &self,
        capability_id: &str,
        grant_index: usize,
        cost_units: u64,
        hold_id: Option<&str>,
        event_id: Option<&str>,
        authority: Option<&BudgetEventAuthority>,
    ) -> Result<(), BudgetStoreError> {
        self.mutation("reduce_charge_cost_with_ids_and_authority")?;
        self.inner.reduce_charge_cost_with_ids_and_authority(
            capability_id,
            grant_index,
            cost_units,
            hold_id,
            event_id,
            authority,
        )
    }

    fn settle_charge_cost(
        &self,
        capability_id: &str,
        grant_index: usize,
        exposed_cost_units: u64,
        realized_cost_units: u64,
    ) -> Result<(), BudgetStoreError> {
        self.mutation("settle_charge_cost")?;
        self.inner.settle_charge_cost(
            capability_id,
            grant_index,
            exposed_cost_units,
            realized_cost_units,
        )
    }

    fn settle_charge_cost_with_ids(
        &self,
        capability_id: &str,
        grant_index: usize,
        exposed_cost_units: u64,
        realized_cost_units: u64,
        hold_id: Option<&str>,
        event_id: Option<&str>,
    ) -> Result<(), BudgetStoreError> {
        self.mutation("settle_charge_cost_with_ids")?;
        self.inner.settle_charge_cost_with_ids(
            capability_id,
            grant_index,
            exposed_cost_units,
            realized_cost_units,
            hold_id,
            event_id,
        )
    }

    fn settle_charge_cost_with_ids_and_authority(
        &self,
        capability_id: &str,
        grant_index: usize,
        exposed_cost_units: u64,
        realized_cost_units: u64,
        hold_id: Option<&str>,
        event_id: Option<&str>,
        authority: Option<&BudgetEventAuthority>,
    ) -> Result<(), BudgetStoreError> {
        self.mutation("settle_charge_cost_with_ids_and_authority")?;
        self.inner.settle_charge_cost_with_ids_and_authority(
            capability_id,
            grant_index,
            exposed_cost_units,
            realized_cost_units,
            hold_id,
            event_id,
            authority,
        )
    }

    fn list_usages(
        &self,
        limit: usize,
        capability_id: Option<&str>,
    ) -> Result<Vec<BudgetUsageRecord>, BudgetStoreError> {
        self.inner.list_usages(limit, capability_id)
    }

    fn get_usage(
        &self,
        capability_id: &str,
        grant_index: usize,
    ) -> Result<Option<BudgetUsageRecord>, BudgetStoreError> {
        self.inner.get_usage(capability_id, grant_index)
    }

    fn get_invocation_quota_usage(
        &self,
        key: &chio_kernel::budget_store::BudgetQuotaKey,
    ) -> Result<Option<chio_kernel::budget_store::BudgetInvocationQuotaUsage>, BudgetStoreError>
    {
        self.inner.get_invocation_quota_usage(key)
    }

    fn get_cumulative_approval_account_usage(
        &self,
        key: &chio_kernel::budget_store::BudgetCumulativeApprovalAccountKey,
    ) -> Result<
        Option<chio_kernel::budget_store::BudgetCumulativeApprovalAccountUsage>,
        BudgetStoreError,
    > {
        self.inner.get_cumulative_approval_account_usage(key)
    }

    fn get_cumulative_approval_operation_usage(
        &self,
        operation_id: &str,
    ) -> Result<Option<chio_kernel::budget_store::BudgetCumulativeApprovalUsage>, BudgetStoreError>
    {
        self.inner
            .get_cumulative_approval_operation_usage(operation_id)
    }

    fn list_mutation_events(
        &self,
        limit: usize,
        capability_id: Option<&str>,
        grant_index: Option<usize>,
    ) -> Result<Vec<BudgetMutationRecord>, BudgetStoreError> {
        self.inner
            .list_mutation_events(limit, capability_id, grant_index)
    }

    fn budget_guarantee_level(&self) -> chio_kernel::budget_store::BudgetGuaranteeLevel {
        self.inner.budget_guarantee_level()
    }

    fn budget_authority_profile(&self) -> chio_kernel::budget_store::BudgetAuthorityProfile {
        self.inner.budget_authority_profile()
    }

    fn budget_metering_profile(&self) -> chio_kernel::budget_store::BudgetMeteringProfile {
        self.inner.budget_metering_profile()
    }

    fn capture_invocation_reservations(
        &self,
        request: chio_kernel::budget_store::BudgetCaptureInvocationRequest,
    ) -> Result<chio_kernel::budget_store::BudgetInvocationCaptureDecision, BudgetStoreError> {
        self.mutation("capture_invocation_reservations")?;
        self.inner.capture_invocation_reservations(request)
    }

    fn authorize_cumulative_approval(
        &self,
        request: chio_kernel::budget_store::BudgetAuthorizeCumulativeApprovalRequest,
    ) -> Result<
        chio_kernel::budget_store::BudgetCumulativeApprovalAuthorizationDecision,
        BudgetStoreError,
    > {
        self.mutation("authorize_cumulative_approval")?;
        self.inner.authorize_cumulative_approval(request)
    }

    fn cancel_captured_before_dispatch(
        &self,
        request: chio_kernel::budget_store::BudgetCancelCapturedBeforeDispatchRequest,
    ) -> Result<
        chio_kernel::budget_store::BudgetCapturedBeforeDispatchCancellationDecision,
        BudgetStoreError,
    > {
        self.mutation("cancel_captured_before_dispatch")?;
        self.inner.cancel_captured_before_dispatch(request)
    }

    fn authorize_budget_hold(
        &self,
        request: chio_kernel::budget_store::BudgetAuthorizeHoldRequest,
    ) -> Result<chio_kernel::budget_store::BudgetAuthorizeHoldDecision, BudgetStoreError> {
        self.mutation("authorize_budget_hold")?;
        self.inner.authorize_budget_hold(request)
    }

    fn reverse_budget_hold(
        &self,
        request: chio_kernel::budget_store::BudgetReverseHoldRequest,
    ) -> Result<chio_kernel::budget_store::BudgetReverseHoldDecision, BudgetStoreError> {
        self.mutation("reverse_budget_hold")?;
        self.inner.reverse_budget_hold(request)
    }

    fn release_budget_hold(
        &self,
        request: chio_kernel::budget_store::BudgetReleaseHoldRequest,
    ) -> Result<chio_kernel::budget_store::BudgetReleaseHoldDecision, BudgetStoreError> {
        self.mutation("release_budget_hold")?;
        self.inner.release_budget_hold(request)
    }

    fn reconcile_budget_hold(
        &self,
        request: chio_kernel::budget_store::BudgetReconcileHoldRequest,
    ) -> Result<chio_kernel::budget_store::BudgetReconcileHoldDecision, BudgetStoreError> {
        self.mutation("reconcile_budget_hold")?;
        self.inner.reconcile_budget_hold(request)
    }

    fn capture_budget_hold(
        &self,
        request: chio_kernel::budget_store::BudgetCaptureHoldRequest,
    ) -> Result<chio_kernel::budget_store::BudgetCaptureHoldDecision, BudgetStoreError> {
        self.mutation("capture_budget_hold")?;
        self.inner.capture_budget_hold(request)
    }

    fn reap_orphaned_holds(
        &self,
        realized_by_hold: &HashMap<String, u64>,
    ) -> Result<(usize, usize), BudgetStoreError> {
        self.mutation("reap_orphaned_holds")?;
        self.inner.reap_orphaned_holds(realized_by_hold)
    }

    fn count_open_holds(&self) -> Result<usize, BudgetStoreError> {
        self.inner.count_open_holds()
    }

    fn list_open_delegated_reserved_hold_ids(
        &self,
    ) -> Result<Option<Vec<String>>, BudgetStoreError> {
        self.inner.list_open_delegated_reserved_hold_ids()
    }

    fn request_id_has_reserved_hold(
        &self,
        request_id: &str,
    ) -> Result<Option<bool>, BudgetStoreError> {
        self.inner.request_id_has_reserved_hold(request_id)
    }

    fn get_budget_hold(
        &self,
        hold_id: &str,
    ) -> Result<Option<chio_kernel::budget_store::BudgetHoldSnapshot>, BudgetStoreError> {
        self.inner.get_budget_hold(hold_id)
    }

    fn mark_hold_reserved(
        &self,
        hold_id: &str,
        reserved_until_unix_secs: i64,
        currency: &str,
        payment_reference: Option<&str>,
        envelope: &chio_kernel::budget_store::ReservedHoldEnvelope,
    ) -> Result<(), BudgetStoreError> {
        self.mutation("mark_hold_reserved")?;
        self.inner.mark_hold_reserved(
            hold_id,
            reserved_until_unix_secs,
            currency,
            payment_reference,
            envelope,
        )
    }

    fn reserve_invocation_hold(
        &self,
        hold_id: &str,
        capability_id: &str,
        grant_index: usize,
        reserved_until_unix_secs: i64,
        envelope: &chio_kernel::budget_store::ReservedHoldEnvelope,
    ) -> Result<(), BudgetStoreError> {
        self.mutation("reserve_invocation_hold")?;
        self.inner.reserve_invocation_hold(
            hold_id,
            capability_id,
            grant_index,
            reserved_until_unix_secs,
            envelope,
        )
    }

    fn reap_expired_reserved_holds(&self, now_unix_secs: i64) -> Result<usize, BudgetStoreError> {
        self.mutation("reap_expired_reserved_holds")?;
        self.inner.reap_expired_reserved_holds(now_unix_secs)
    }
}

pub fn assert_wrapped_budget_replay_outcome() -> Result<(), String> {
    let store = FaultingBudgetStore::new(Arc::new(InMemoryBudgetStore::new()), None);
    let request = chio_kernel::budget_store::BudgetAuthorizeHoldRequest {
        capability_id: "dst-replay-capability".to_string(),
        grant_index: 0,
        max_invocations: Some(1),
        invocation_quotas: Vec::new(),
        cumulative_approval: None,
        admission_binding: None,
        requested_exposure_units: 1,
        max_cost_per_invocation: Some(1),
        max_total_cost_units: Some(1),
        hold_id: Some("dst-replay-hold".to_string()),
        event_id: Some("dst-replay-event".to_string()),
        authority: None,
    };

    let first = store
        .authorize_budget_hold(request.clone())
        .map_err(|error| format!("first wrapped authorization: {error}"))?;
    require(
        matches!(
            first,
            chio_kernel::budget_store::BudgetAuthorizeHoldDecision::Authorized(_)
        ),
        &format!("first wrapped authorization had unexpected outcome: {first:?}"),
    )?;
    let event_count = store
        .list_mutation_events(16, Some("dst-replay-capability"), Some(0))
        .map_err(|error| format!("list first wrapped authorization event: {error}"))?
        .len();

    let replay = store
        .authorize_budget_hold(request)
        .map_err(|error| format!("replayed wrapped authorization: {error}"))?;
    require(
        matches!(
            replay,
            chio_kernel::budget_store::BudgetAuthorizeHoldDecision::Authorized(_)
        ),
        &format!("wrapped store changed replay outcome: {replay:?}"),
    )?;
    let replay_event_count = store
        .list_mutation_events(16, Some("dst-replay-capability"), Some(0))
        .map_err(|error| format!("list replayed wrapped authorization event: {error}"))?
        .len();
    require(
        replay_event_count == event_count,
        "wrapped store duplicated an idempotent authorization event",
    )?;
    Ok(())
}

pub fn assert_wrapped_budget_hold_sweep() -> Result<(), String> {
    let files = CrashFiles::new(CrashBoundary::BeforeReceiptPersist);
    let inner = Arc::new(
        SqliteBudgetStore::open(&files.budget)
            .map_err(|error| format!("open wrapped hold-sweep budget database: {error}"))?,
    );
    let store = FaultingBudgetStore::new(inner, None);
    let authorized = store
        .authorize_budget_hold(chio_kernel::budget_store::BudgetAuthorizeHoldRequest {
            capability_id: "dst-hold-sweep-capability".to_string(),
            grant_index: 0,
            max_invocations: Some(1),
            invocation_quotas: Vec::new(),
            cumulative_approval: None,
            admission_binding: None,
            requested_exposure_units: 10,
            max_cost_per_invocation: Some(10),
            max_total_cost_units: Some(10),
            hold_id: Some("dst-hold-sweep-hold".to_string()),
            event_id: Some("dst-hold-sweep-authorize".to_string()),
            authority: None,
        })
        .map_err(|error| format!("authorize wrapped hold-sweep hold: {error}"))?;
    require(
        matches!(
            authorized,
            chio_kernel::budget_store::BudgetAuthorizeHoldDecision::Authorized(_)
        ),
        "wrapped hold-sweep authorization denied",
    )?;
    require(
        store
            .count_open_holds()
            .map_err(|error| format!("count wrapped open holds: {error}"))?
            == 1,
        "wrapped hold count did not reach one",
    )?;
    let open = store
        .get_budget_hold("dst-hold-sweep-hold")
        .map_err(|error| format!("load wrapped open hold: {error}"))?;
    require(
        open.as_ref().is_some_and(|hold| hold.disposition.is_open()),
        "wrapped hold lookup lost the open hold",
    )?;
    let (_, reversed) = store
        .reap_orphaned_holds(&HashMap::new())
        .map_err(|error| format!("reap wrapped open hold: {error}"))?;
    require(
        reversed == 1,
        "wrapped orphan reaper did not reverse the hold",
    )?;
    require(
        store
            .count_open_holds()
            .map_err(|error| format!("count wrapped holds after expiration: {error}"))?
            == 0,
        "wrapped hold remained open after orphan reaping",
    )?;
    Ok(())
}

struct FaultingAdmissionHook {
    evaluations: Arc<AtomicU64>,
    releases: Arc<AtomicU64>,
    readiness_polls: Arc<AtomicU64>,
    fail_release: bool,
}

impl RuntimeAdmissionHook for FaultingAdmissionHook {
    fn name(&self) -> &str {
        "dst-runtime-admission"
    }

    fn evaluate(
        &self,
        context: &RuntimeAdmissionContext<'_>,
    ) -> Result<RuntimeAdmissionDecision, KernelError> {
        self.evaluations.fetch_add(1, Ordering::SeqCst);
        Ok(RuntimeAdmissionDecision::allow(Some(serde_json::json!({
            "chio_runtime": {
                "accepted": true,
                "admission_id": format!("dst-admission-{}", context.request.request_id),
                "reserved_destructive_lease_id": format!("dst-lease-{}", context.request.request_id),
                "failure_code": null
            }
        }))))
    }

    fn poll_ready_before_dispatch_with_token(
        &self,
        _request: &ToolCallRequest,
        _token: chio_kernel::RuntimeAdmissionReadinessToken,
        cx: &mut Context<'_>,
    ) -> Poll<()> {
        let poll = self.readiness_polls.fetch_add(1, Ordering::SeqCst);
        if poll == 0 {
            cx.waker().wake_by_ref();
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    }

    fn release_reserved(&self, _metadata: &serde_json::Value) -> Result<(), KernelError> {
        self.releases.fetch_add(1, Ordering::SeqCst);
        if self.fail_release {
            Err(KernelError::Internal(
                "DST injected runtime admission release failure".to_string(),
            ))
        } else {
            Ok(())
        }
    }

    fn revalidate_before_dispatch(
        &self,
        _context: &chio_kernel::RuntimeAdmissionRevalidationContext<'_>,
    ) -> Result<(), KernelError> {
        Ok(())
    }
}

struct YieldingServer {
    starts: Arc<AtomicU64>,
    pending_polls: u32,
    child_operation: bool,
}

#[async_trait::async_trait]
impl ToolServerConnection for YieldingServer {
    fn server_id(&self) -> &str {
        SERVER_ID
    }

    fn tool_names(&self) -> Vec<String> {
        vec![TOOL_NAME.to_string()]
    }

    async fn invoke(
        &self,
        _tool_name: &str,
        _arguments: serde_json::Value,
        nested_flow_bridge: Option<&mut dyn NestedFlowBridge>,
    ) -> Result<serde_json::Value, KernelError> {
        self.starts.fetch_add(1, Ordering::SeqCst);
        if self.child_operation {
            let bridge = nested_flow_bridge.ok_or_else(|| {
                KernelError::Internal("DST nested-flow bridge missing".to_string())
            })?;
            let _ = bridge.list_roots()?;
        }
        let mut remaining = self.pending_polls;
        std::future::poll_fn(move |cx| {
            if remaining == 0 {
                Poll::Ready(())
            } else {
                remaining -= 1;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        })
        .await;
        Ok(serde_json::json!({"status": "applied"}))
    }
}

#[derive(Debug)]
pub struct EpisodeSummary {
    pub plan: FaultPlan,
}

pub fn run_episode(seed: u64) -> Result<EpisodeSummary, String> {
    let plan = FaultPlan::from_seed(seed);
    let trace = Arc::new(LogicalTrace::default());
    let receipt_store = Arc::new(FaultingReceiptStore::new(
        Arc::clone(&trace),
        plan.fail_receipt_append,
        false,
    ));
    let concrete_budget = Arc::new(InMemoryBudgetStore::new());
    let budget_inner: Arc<dyn BudgetStore> = concrete_budget.clone();
    let budget_store = Arc::new(FaultingBudgetStore::new(
        budget_inner,
        plan.fail_budget_mutation,
    ));
    let admission_evaluations = Arc::new(AtomicU64::new(0));
    let admission_releases = Arc::new(AtomicU64::new(0));
    let readiness_polls = Arc::new(AtomicU64::new(0));
    let server_starts = Arc::new(AtomicU64::new(0));

    let mut kernel =
        ChioKernel::new_with_clock(kernel_config()?, chio_test_support::clock::clock())
            .map_err(|error| error.to_string())?;
    configure_ephemeral_dst_kernel(&mut kernel)?;
    let receipt_handle: Arc<dyn ReceiptStore> = receipt_store.clone();
    kernel
        .set_receipt_store_handle(receipt_handle)
        .map_err(|error| format!("install receipt store: {error}"))?;
    let budget_handle: Arc<dyn BudgetStore> = budget_store.clone();
    kernel.set_budget_store_handle(budget_handle);
    kernel.set_runtime_admission_hook(Arc::new(FaultingAdmissionHook {
        evaluations: Arc::clone(&admission_evaluations),
        releases: Arc::clone(&admission_releases),
        readiness_polls: Arc::clone(&readiness_polls),
        fail_release: plan.fail_admission_release,
    }));
    kernel.register_tool_server(Box::new(YieldingServer {
        starts: Arc::clone(&server_starts),
        pending_polls: plan.server_pending_polls,
        child_operation: false,
    }));

    let agent = Keypair::generate();
    let capability = kernel
        .issue_capability(&agent.public_key(), scope(), 300)
        .map_err(|error| format!("issue capability: {error}"))?;
    let request = request(seed, &capability);
    let response = drive_evaluation(&kernel, &request, plan.mode)?;
    if let Some(Ok(response)) = response.as_ref() {
        trace.record(TraceKind::ResponseReturned {
            verdict: response.verdict,
        })?;
    }

    match kernel.await_post_effect_evidence() {
        Ok(()) | Err(KernelError::PostEffectEvidencePending { .. }) => {}
        Err(error) => return Err(format!("post-effect evidence recovery stopped: {error}")),
    }
    let receipts = receipt_store.receipts()?;
    oracle_receipt_before_allow(&trace.snapshot()?)?;
    oracle_drop_disposition(
        plan,
        response.as_ref(),
        &receipts,
        admission_evaluations.load(Ordering::SeqCst),
        admission_releases.load(Ordering::SeqCst),
        server_starts.load(Ordering::SeqCst),
    )?;
    oracle_conservation(concrete_budget.as_ref(), &capability.id, GRANT_INDEX)?;

    Ok(EpisodeSummary { plan })
}

fn drive_evaluation(
    kernel: &ChioKernel,
    request: &ToolCallRequest,
    mode: EvaluationMode,
) -> Result<Option<Result<ToolCallResponse, KernelError>>, String> {
    let mut future = Box::pin(kernel.evaluate_tool_call(request));
    let waker = Waker::from(Arc::new(NoopWake));
    let mut context = Context::from_waker(&waker);
    match mode {
        EvaluationMode::DropAfterPolls(polls) => {
            for poll_index in 0..polls {
                if let Poll::Ready(result) = future.as_mut().poll(&mut context) {
                    return Err(format!(
                        "evaluation completed before injected drop at poll {poll_index}: {result:?}"
                    ));
                }
            }
            drop(future);
            Ok(None)
        }
        EvaluationMode::Complete => {
            for _ in 0..64 {
                if let Poll::Ready(result) = future.as_mut().poll(&mut context) {
                    return Ok(Some(result));
                }
            }
            Err("evaluation did not complete within 64 deterministic polls".to_string())
        }
    }
}

fn oracle_receipt_before_allow(events: &[TraceEvent]) -> Result<(), String> {
    let first_allow_persist = events.iter().find_map(|event| match event.kind {
        TraceKind::ReceiptPersisted { allow: true } => Some(event.tick),
        _ => None,
    });
    for event in events {
        if matches!(
            event.kind,
            TraceKind::ResponseReturned {
                verdict: Verdict::Allow
            }
        ) {
            let persist = first_allow_persist.ok_or_else(|| {
                "ReceiptBeforeAllow violated: allow returned without a persisted allow receipt"
                    .to_string()
            })?;
            if persist >= event.tick {
                return Err(format!(
                    "ReceiptBeforeAllow violated: persist tick {persist} is not before response tick {}",
                    event.tick
                ));
            }
        }
    }
    Ok(())
}

fn oracle_drop_disposition(
    plan: FaultPlan,
    response: Option<&Result<ToolCallResponse, KernelError>>,
    receipts: &[ChioReceipt],
    admission_evaluations: u64,
    admission_releases: u64,
    server_starts: u64,
) -> Result<(), String> {
    match plan.class {
        EpisodeClass::PreDispatchClean => {
            require(response.is_none(), "pre-dispatch drop returned a response")?;
            require(
                admission_evaluations == 1,
                "pre-dispatch admission count drift",
            )?;
            require(
                admission_releases == 1,
                "pre-dispatch reservation was not released",
            )?;
            require(
                server_starts == 0,
                "pre-dispatch drop reached the tool server",
            )?;
            require(
                receipts.is_empty(),
                "clean pre-dispatch drop recorded a receipt",
            )?;
        }
        EpisodeClass::PreDispatchAdmissionReleaseFault
        | EpisodeClass::PreDispatchBudgetReversalFault => {
            require(
                response.is_none(),
                "faulted pre-dispatch drop returned a response",
            )?;
            require(
                admission_evaluations == 1,
                "faulted pre-dispatch admission count drift",
            )?;
            require(
                admission_releases == 1,
                "faulted pre-dispatch release was not attempted",
            )?;
            require(
                server_starts == 0,
                "faulted pre-dispatch drop reached the server",
            )?;
            require(
                receipts.len() == 1,
                "cleanup fault did not record exactly one receipt",
            )?;
            let receipt = &receipts[0];
            require(
                receipt.receipt_kind == chio_core::receipt::kinds::ReceiptKind::TraceObservation
                    && receipt.decision.is_none(),
                "cleanup fault is not a decision-free observation",
            )?;
            require(
                receipt
                    .metadata
                    .as_ref()
                    .and_then(|metadata| {
                        metadata.pointer("/chio_runtime/pre_dispatch_cleanup_reason")
                    })
                    .and_then(serde_json::Value::as_str)
                    == Some(PRE_DISPATCH_DROP_REASON),
                "cleanup fault observation reason drift",
            )?;
            require(
                receipt
                    .metadata
                    .as_ref()
                    .and_then(|metadata| metadata.pointer("/chio_runtime/identity_disposition"))
                    .is_none(),
                "cleanup fault observation claimed an identity disposition",
            )?;
            let cleanup_failed = receipt
                .metadata
                .as_ref()
                .and_then(|metadata| metadata.pointer("/chio_runtime/pre_dispatch_cleanup_failed"))
                .and_then(serde_json::Value::as_bool);
            require(cleanup_failed == Some(true), "cleanup fault marker missing")?;
            let expected_step = if plan.class == EpisodeClass::PreDispatchAdmissionReleaseFault {
                "runtime_admission_release"
            } else {
                "monetary_unwind"
            };
            let has_expected_step = receipt
                .metadata
                .as_ref()
                .and_then(|metadata| metadata.pointer("/chio_runtime/pre_dispatch_cleanup_faults"))
                .and_then(serde_json::Value::as_array)
                .is_some_and(|faults| {
                    faults.iter().any(|fault| {
                        fault.get("step").and_then(serde_json::Value::as_str) == Some(expected_step)
                    })
                });
            require(
                has_expected_step,
                "cleanup fault step does not match the plan",
            )?;
        }
        EpisodeClass::PostDispatchClean | EpisodeClass::PostDispatchLongServerWait => {
            require(response.is_none(), "post-dispatch drop returned a response")?;
            require(
                admission_evaluations == 1,
                "post-dispatch admission count drift",
            )?;
            require(
                admission_releases == 0,
                "post-dispatch reservation was released",
            )?;
            require(
                server_starts == 1,
                "post-dispatch drop missed the tool server",
            )?;
            require(
                receipts.len() == 1,
                "post-dispatch drop did not persist one receipt",
            )?;
            let receipt = &receipts[0];
            require(
                receipt.is_cancelled(),
                "post-dispatch receipt is not cancelled",
            )?;
            require(
                cancelled_reason(receipt) == Some(POST_DISPATCH_DROP_REASON),
                "post-dispatch receipt reason drift",
            )?;
            let retained = receipt
                .metadata
                .as_ref()
                .and_then(|metadata| {
                    metadata.pointer("/chio_runtime/reservations_retained_fail_closed")
                })
                .and_then(serde_json::Value::as_bool);
            require(
                retained == Some(true),
                "post-dispatch retention marker missing",
            )?;
        }
        EpisodeClass::CompleteAllow => {
            let response = response
                .and_then(|result| result.as_ref().ok())
                .ok_or_else(|| "complete episode did not return a response".to_string())?;
            require(
                response.verdict == Verdict::Allow,
                "complete episode was not allowed",
            )?;
            require(
                server_starts == 1,
                "complete episode did not dispatch exactly once",
            )?;
            require(
                receipts.len() == 1,
                "complete episode did not persist one receipt",
            )?;
            require(receipts[0].is_allowed(), "complete receipt is not allow")?;
        }
        EpisodeClass::CompleteReceiptFault => {
            require(
                response.is_some_and(Result::is_err),
                "receipt fault surfaced an allow response",
            )?;
            require(
                server_starts == 1,
                "receipt fault did not follow a real dispatch",
            )?;
            require(
                receipts.is_empty(),
                "failed receipt append was reported durable",
            )?;
        }
        EpisodeClass::BudgetAdmissionFault => {
            require(
                server_starts == 0,
                "budget admission fault reached the server",
            )?;
            require(
                admission_evaluations == 1,
                "budget fault did not run runtime admission exactly once",
            )?;
            require(
                admission_releases == 1,
                "budget fault retained its pre-dispatch runtime reservation",
            )?;
            let response = response
                .and_then(|result| result.as_ref().ok())
                .ok_or_else(|| "budget fault did not return a fail-closed response".to_string())?;
            require(
                response.verdict == Verdict::Deny,
                "budget fault did not deny",
            )?;
            require(
                receipts.len() == 1,
                "budget fault did not persist its deny receipt",
            )?;
        }
    }
    Ok(())
}

fn cancelled_reason(receipt: &ChioReceipt) -> Option<&str> {
    match receipt.decision.as_ref() {
        Some(chio_core::receipt::decision::Decision::Cancelled { reason }) => Some(reason),
        _ => None,
    }
}

pub fn oracle_conservation(
    store: &dyn BudgetStore,
    capability_id: &str,
    grant_index: usize,
) -> Result<(), String> {
    // Episodes are bounded, and SQLite limits must fit its signed integer.
    // Read one extra record so a larger episode fails instead of allowing the
    // conservation oracle to reason about a silently truncated journal.
    const MAX_EPISODE_EVENTS: usize = 1024;
    let events = store
        .list_mutation_events(
            MAX_EPISODE_EVENTS + 1,
            Some(capability_id),
            Some(grant_index),
        )
        .map_err(|error| format!("load budget journal: {error}"))?;
    require(
        events.len() <= MAX_EPISODE_EVENTS,
        "DST episode exceeds the complete journal oracle bound",
    )?;
    let mut invocations = 0u64;
    let mut reserved = 0u128;
    let mut outstanding = 0u128;
    let mut committed = 0u128;
    let mut released = 0u128;
    let mut holds = HashMap::<String, u64>::new();
    let mut unnamed_outstanding = 0u128;

    for event in &events {
        match event.kind {
            BudgetMutationKind::IncrementInvocation if event.allowed == Some(true) => {
                invocations = invocations
                    .checked_add(1)
                    .ok_or_else(|| "invocation count overflow".to_string())?;
            }
            BudgetMutationKind::AuthorizeExposure if event.allowed == Some(true) => {
                invocations = invocations
                    .checked_add(1)
                    .ok_or_else(|| "invocation count overflow".to_string())?;
                let exposure = u128::from(event.exposure_units);
                reserved += exposure;
                outstanding += exposure;
                if let Some(hold_id) = event.hold_id.as_ref() {
                    if holds
                        .insert(hold_id.clone(), event.exposure_units)
                        .is_some()
                    {
                        return Err(format!("duplicate budget hold {hold_id}"));
                    }
                } else {
                    unnamed_outstanding += exposure;
                }
            }
            BudgetMutationKind::ReserveInvocation if event.allowed == Some(true) => {
                invocations = invocations
                    .checked_add(1)
                    .ok_or_else(|| "invocation count overflow".to_string())?;
                let exposure = u128::from(event.exposure_units);
                reserved += exposure;
                outstanding += exposure;
                if let Some(hold_id) = event.hold_id.as_ref() {
                    if holds
                        .insert(hold_id.clone(), event.exposure_units)
                        .is_some()
                    {
                        return Err(format!("duplicate budget hold {hold_id}"));
                    }
                } else {
                    unnamed_outstanding += exposure;
                }
            }
            BudgetMutationKind::CaptureInvocation => {}
            BudgetMutationKind::ReverseInvocation => {
                invocations = invocations
                    .checked_sub(1)
                    .ok_or_else(|| format!("{} reversed without admission", event.event_id))?;
                dispose_exposure(
                    event,
                    &mut outstanding,
                    &mut released,
                    &mut holds,
                    &mut unnamed_outstanding,
                    true,
                )?;
            }
            BudgetMutationKind::ReverseExposure => {
                invocations = invocations
                    .checked_sub(1)
                    .ok_or_else(|| format!("{} reversed without admission", event.event_id))?;
                dispose_exposure(
                    event,
                    &mut outstanding,
                    &mut released,
                    &mut holds,
                    &mut unnamed_outstanding,
                    true,
                )?;
            }
            BudgetMutationKind::CancelCapturedBeforeDispatch => {
                invocations = invocations
                    .checked_sub(1)
                    .ok_or_else(|| format!("{} reversed without admission", event.event_id))?;
                dispose_exposure(
                    event,
                    &mut outstanding,
                    &mut released,
                    &mut holds,
                    &mut unnamed_outstanding,
                    true,
                )?;
            }
            BudgetMutationKind::ReleaseExposure => {
                dispose_exposure(
                    event,
                    &mut outstanding,
                    &mut released,
                    &mut holds,
                    &mut unnamed_outstanding,
                    false,
                )?;
            }
            BudgetMutationKind::ReconcileSpend | BudgetMutationKind::CaptureSpend => {
                if event.realized_spend_units > event.exposure_units {
                    return Err(format!("{} realized more than exposed", event.event_id));
                }
                outstanding = outstanding
                    .checked_sub(u128::from(event.exposure_units))
                    .ok_or_else(|| format!("{} over-disposed exposure", event.event_id))?;
                committed += u128::from(event.realized_spend_units);
                released += u128::from(event.exposure_units - event.realized_spend_units);
                consume_hold(event, &mut holds, &mut unnamed_outstanding, true)?;
            }
            BudgetMutationKind::IncrementInvocation
            | BudgetMutationKind::ReserveInvocation
            | BudgetMutationKind::AuthorizeExposure
            | BudgetMutationKind::AuthorizeCumulativeApproval => {}
        }
        if reserved != outstanding + committed + released {
            return Err(format!("reservation partition drift at {}", event.event_id));
        }
        let named_outstanding = holds.values().map(|value| u128::from(*value)).sum::<u128>();
        if outstanding != named_outstanding + unnamed_outstanding {
            return Err(format!(
                "reservation hold identity drift at {}",
                event.event_id
            ));
        }
        if u64::from(event.invocation_count_after) != invocations
            || u128::from(event.total_cost_exposed_after) != outstanding
            || u128::from(event.total_cost_realized_spend_after) != committed
        {
            return Err(format!(
                "budget snapshot drift at {} ({:?}): expected invocations={invocations}, exposed={outstanding}, realized={committed}; observed invocations={}, exposed={}, realized={}",
                event.event_id,
                event.kind,
                event.invocation_count_after,
                event.total_cost_exposed_after,
                event.total_cost_realized_spend_after,
            ));
        }
    }

    let usage = store
        .get_usage(capability_id, grant_index)
        .map_err(|error| format!("load final budget usage: {error}"))?;
    match usage {
        Some(usage) => {
            require(
                u64::from(usage.invocation_count) == invocations,
                "final invocation count drift",
            )?;
            require(
                u128::from(usage.total_cost_exposed) == outstanding,
                "final exposed cost drift",
            )?;
            require(
                u128::from(usage.total_cost_realized_spend) == committed,
                "final realized spend drift",
            )?;
        }
        None => require(
            invocations == 0 && outstanding == 0 && committed == 0,
            "budget journal exists without final usage",
        )?,
    }
    Ok(())
}

fn dispose_exposure(
    event: &BudgetMutationRecord,
    outstanding: &mut u128,
    released: &mut u128,
    holds: &mut HashMap<String, u64>,
    unnamed_outstanding: &mut u128,
    terminal: bool,
) -> Result<(), String> {
    let exposure = u128::from(event.exposure_units);
    *outstanding = outstanding
        .checked_sub(exposure)
        .ok_or_else(|| format!("{} over-disposed exposure", event.event_id))?;
    *released += exposure;
    consume_hold(event, holds, unnamed_outstanding, terminal)
}

fn consume_hold(
    event: &BudgetMutationRecord,
    holds: &mut HashMap<String, u64>,
    unnamed_outstanding: &mut u128,
    terminal: bool,
) -> Result<(), String> {
    let Some(hold_id) = event.hold_id.as_ref() else {
        *unnamed_outstanding = unnamed_outstanding
            .checked_sub(u128::from(event.exposure_units))
            .ok_or_else(|| format!("{} over-disposed unnamed exposure", event.event_id))?;
        return Ok(());
    };
    let remaining = holds
        .get_mut(hold_id)
        .ok_or_else(|| format!("{} names unknown hold {hold_id}", event.event_id))?;
    *remaining = remaining
        .checked_sub(event.exposure_units)
        .ok_or_else(|| format!("{} over-disposed hold {hold_id}", event.event_id))?;
    if terminal && *remaining != 0 {
        return Err(format!(
            "{} terminally disposed only part of hold {hold_id}",
            event.event_id
        ));
    }
    if *remaining == 0 {
        holds.remove(hold_id);
    }
    Ok(())
}

struct NoopWake;

impl Wake for NoopWake {
    fn wake(self: Arc<Self>) {}
}

struct CrashFiles {
    receipts: PathBuf,
    budget: PathBuf,
}

impl CrashFiles {
    fn new(boundary: CrashBoundary) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let nonce = NEXT.fetch_add(1, Ordering::SeqCst);
        let base = std::env::temp_dir().join(format!(
            "chio-dst-{}-{}-{boundary:?}",
            std::process::id(),
            nonce
        ));
        Self {
            receipts: base.with_extension("receipts.db"),
            budget: base.with_extension("budget.db"),
        }
    }
}

impl Drop for CrashFiles {
    fn drop(&mut self) {
        remove_sqlite_files(&self.receipts);
        remove_sqlite_files(&self.budget);
    }
}

fn remove_sqlite_files(path: &Path) {
    for candidate in [
        path.to_path_buf(),
        PathBuf::from(format!("{}-wal", path.display())),
        PathBuf::from(format!("{}-shm", path.display())),
    ] {
        let _ = std::fs::remove_file(candidate);
    }
}

fn kernel_config() -> Result<KernelConfig, String> {
    kernel_config_with_receipt(Keypair::generate())
}

/// A kernel config whose Receipt slot is `receipt`, for a scenario that pins
/// the same key in a durable receipt store. Every episode issues `scope()`
/// from the local Capability slot, so that scope is the slot's trust root.
fn kernel_config_with_receipt(receipt: Keypair) -> Result<KernelConfig, String> {
    let authorities =
        crate::role_authorities::role_authorities(receipt).map_err(|error| error.to_string())?;
    let issuer = authorities
        .key_id(AuthorityRole::Capability)
        .ok_or("missing Capability slot")?;
    let root = scope_hash(&scope()).map_err(|error| error.to_string())?;
    Ok(KernelConfig {
        authorities,
        verify_only_keys: Default::default(),
        capability_issuers: Default::default(),
        capability_trust_roots: [(issuer, root)].into(),
        max_delegation_depth: 5,
        policy_hash: "dst-policy".to_string(),
        allow_sampling: false,
        allow_sampling_tool_use: false,
        allow_elicitation: false,
        max_stream_duration_secs: DEFAULT_MAX_STREAM_DURATION_SECS,
        max_stream_total_bytes: DEFAULT_MAX_STREAM_TOTAL_BYTES,
        require_web3_evidence: false,
        allow_ephemeral_receipt_log: true,
        allow_ephemeral_revocation_store: true,
        checkpoint_batch_size: 0,
        retention_config: None,
        memory_budget: chio_kernel::MemoryBudgetConfig::defaults(),
        deadlines: chio_kernel::HotPathDeadlineConfig::default(),
    })
}

/// Receipt trust pinned to exactly `key` as the kernel's Receipt key.
fn receipt_trust(
    key: chio_core::crypto::PublicKey,
) -> Result<chio_kernel::receipt_store::ReceiptTrustSource, String> {
    use chio_core::crypto::DisjointRoleKeys;
    use chio_kernel::receipt_store::{ReceiptTrustSource, TrustedKernelKeys};

    let pins = DisjointRoleKeys::from_pins([(AuthorityRole::Receipt, key.clone())])
        .map_err(|error| format!("pin receipt key: {error}"))?;
    let keys = TrustedKernelKeys::new([key], &pins)
        .map_err(|error| format!("trust receipt key: {error}"))?;
    Ok(ReceiptTrustSource::fixed(keys))
}

fn configure_ephemeral_dst_kernel(kernel: &mut ChioKernel) -> Result<(), String> {
    kernel
        .configure_durable_admission(DurableAdmissionMode::Off, true)
        .map_err(|error| format!("configure explicit ephemeral DST admission: {error}"))?;
    kernel.enable_unsafe_ephemeral_financial_dispatch_for_development();
    Ok(())
}

fn scope() -> ChioScope {
    ChioScope {
        grants: vec![ToolGrant {
            server_id: SERVER_ID.to_string(),
            tool_name: TOOL_NAME.to_string(),
            operations: vec![Operation::Invoke],
            constraints: Vec::new(),
            max_invocations: Some(1),
            max_cost_per_invocation: Some(MonetaryAmount {
                units: 5,
                currency: "USD".to_string(),
            }),
            max_total_cost: Some(MonetaryAmount {
                units: 20,
                currency: "USD".to_string(),
            }),
            dpop_required: None,
        }],
        ..ChioScope::default()
    }
}

fn request(seed: u64, capability: &CapabilityToken) -> ToolCallRequest {
    ToolCallRequest {
        request_id: format!("dst-request-{seed}"),
        capability: capability.clone(),
        tool_name: TOOL_NAME.to_string(),
        server_id: SERVER_ID.to_string(),
        agent_id: capability.subject.to_hex(),
        arguments: serde_json::json!({"seed": seed}),
        dpop_proof: None,
        execution_nonce: None,
        governed_intent: None,
        approval_token: None,
        approval_tokens: Vec::new(),
        threshold_approval_proposal: None,
        supplemental_authorization: None,
        model_metadata: None,
        federated_origin_kernel_id: None,
        declassification_grant: None,
    }
}

fn require(condition: bool, message: &str) -> Result<(), String> {
    if condition {
        Ok(())
    } else {
        Err(message.to_string())
    }
}

fn splitmix64(mut value: u64) -> u64 {
    value = value.wrapping_add(0x9e37_79b9_7f4a_7c15);
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}
