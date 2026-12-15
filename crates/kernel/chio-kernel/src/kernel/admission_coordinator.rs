#[path = "admission_coordinator/receipt_namespace.rs"]
mod receipt_namespace;
use std::fmt;
use std::sync::{Arc, Mutex};

use chio_log_redact::redacted;
use serde::Serialize;
use tracing::warn;

#[path = "admission_coordinator/authority_profile.rs"]
mod authority_profile;
#[cfg(test)]
#[path = "admission_coordinator/test_asserts.rs"]
mod test_asserts;
#[cfg(test)]
#[path = "admission_coordinator/test_enrollment.rs"]
mod test_enrollment;
#[cfg(test)]
pub(in crate::kernel) use test_enrollment::{
    CumulativeEnrollment, CumulativeProfile, EnrollmentInput, TestAdmissionEnrollment,
};
#[cfg(feature = "test-support")]
#[path = "admission_coordinator/test_pre_enrollment.rs"]
mod test_pre_enrollment;
#[cfg(feature = "test-support")]
pub(crate) use test_pre_enrollment::PreEnrolledOriginal;
#[path = "admission_coordinator/dpop_acquisition.rs"]
mod dpop_acquisition;
#[path = "admission_coordinator/dpop_custody.rs"]
mod dpop_custody;
#[path = "admission_coordinator/supplemental_participant.rs"]
mod supplemental_participant;

#[path = "admission_coordinator/caller_budget.rs"]
mod caller_budget;
#[cfg(feature = "admission-test-support")]
#[path = "admission_coordinator/caller_execution_checkpoint.rs"]
mod caller_execution_checkpoint;
#[cfg(feature = "admission-test-support")]
pub use caller_execution_checkpoint::{CallerExecutionCheckpoint, CallerExecutionCheckpointHook};
#[path = "admission_coordinator/collection_context.rs"]
mod collection_context;
#[path = "admission_coordinator/execution_nonce.rs"]
mod execution_nonce;
pub(crate) use execution_nonce::require_live_nonce;
#[path = "admission_coordinator/federation_context.rs"]
mod federation_context;
use federation_context::FrozenFederationContext;
#[path = "admission_coordinator/finalization_cutpoint.rs"]
mod finalization_cutpoint;
pub use finalization_cutpoint::DurableFinalizationCutpoint;
#[cfg(feature = "admission-test-support")]
pub use finalization_cutpoint::DurableFinalizationCutpointHook;
#[path = "admission_coordinator/finding_caller.rs"]
mod finding_caller;
#[cfg(feature = "finding-market")]
#[path = "admission_coordinator/finding_pool_recovery.rs"]
mod finding_pool_recovery;
#[path = "admission_coordinator/governed_acquisition.rs"]
mod governed_acquisition;
#[path = "admission_coordinator/governed_approval.rs"]
mod governed_approval;
pub(super) use governed_acquisition::GovernedApprovalAuthority;
#[path = "admission_coordinator/native_acquisition.rs"]
mod native_acquisition;
#[path = "admission_coordinator/native_egress.rs"]
mod native_egress;
#[path = "admission_coordinator/native_output.rs"]
mod native_output;
#[path = "admission_coordinator/original_enrollment.rs"]
mod original_enrollment;
#[path = "admission_coordinator/original_tool_recovery.rs"]
mod original_tool_recovery;
pub use original_tool_recovery::{OriginalToolRecoveries, OriginalToolRecovery};
#[path = "admission_coordinator/payment_compensation.rs"]
mod payment_compensation;
#[path = "admission_coordinator/payment_journal.rs"]
mod payment_journal;
pub use native_output::NativeSecurityOutputJoinAuthority;
#[path = "admission_coordinator/recovery.rs"]
mod recovery;
#[path = "admission_coordinator/recovery_actor.rs"]
mod recovery_actor;
#[path = "admission_coordinator/runtime_acquisition.rs"]
mod runtime_acquisition;
#[path = "admission_coordinator/runtime_participant.rs"]
mod runtime_participant;
pub use native_acquisition::{
    NativeSecurityFlowJoinAuthority, NativeSecurityNoncePreflightJoinAuthority,
};
#[cfg(feature = "admission-test-support")]
pub(crate) use native_egress::NativeCaptureCheckpointInput;
#[cfg(feature = "admission-test-support")]
pub use native_egress::NativeSecurityCaptureCheckpointHook;
pub use native_egress::NativeSecurityDispatchCaptureAuthority;
#[cfg(feature = "admission-test-support")]
pub use native_egress::NativeSecurityEgressCheckpointHook;
pub use native_egress::{AcquiredNativeSecurityEgress, PreparedNativeSecurityEgress};
pub use runtime_acquisition::RuntimeParticipantClaimAuthority;
#[path = "admission_coordinator/security_release.rs"]
mod security_release;
#[path = "admission_coordinator/terminal.rs"]
mod terminal;
#[path = "admission_coordinator/terminal_recovery.rs"]
mod terminal_recovery;
#[path = "admission_coordinator/threshold_route.rs"]
mod threshold_route;
use security_release::DurableSecurityReleaseInput;
pub(in crate::kernel) use terminal::DurableTerminalAttempt;
pub(crate) use terminal::{DurableToolReturn, DurableToolReturnInput};
#[path = "admission_coordinator/return_context.rs"]
mod return_context;
pub(crate) use return_context::{
    DurableDispatchCommitError, DurableToolReturnContext, DurableToolReturnContextInput,
};

#[path = "admission_coordinator/start_failure.rs"]
mod start_failure;
use start_failure::AdmissionStartFailure;
#[path = "admission_coordinator/refusal.rs"]
mod refusal;
pub(crate) use refusal::DurableRefusalResponse;

use super::receipt_identity::ReceiptTenant;
use super::*;
use crate::admission_operation::{
    qualified_lease, verified_outcome_unknown_after_dispatch_projection,
    verified_released_pre_dispatch_compensation_projection, AdmissionAttachment,
    AdmissionAuthorityUse, AdmissionBeginResult, AdmissionCompensationStatus,
    AdmissionCompletedProjection, AdmissionDigest, AdmissionDispatchState, AdmissionIdentifier,
    AdmissionMutationGuard, AdmissionMutationSequencer, AdmissionOperationBindingInputV1,
    AdmissionOperationBindingV1, AdmissionOperationCommand, AdmissionOperationKind,
    AdmissionOperationState, AdmissionOperationV1, AdmissionParticipantRequirements,
    AdmissionProjectionContext, AdmissionReceiptMetadataV1, AdmissionReceiptSchema,
    AdmissionRequestBindingV1, AdmissionTerminalProjection, AdmissionTerminalReplay,
    AuthenticatedRequestNamespace, ClaimedTransition, ObservationAttemptZero,
    OriginalAdmissionAuthorities, OriginalAdmissionAuthority, PaymentTerminalEvidence,
    ProviderAttemptBindingV1, QualifiedAdmissionOperationStore,
    QualifiedAdmissionOperationStoreExt, QualifiedAdmissionTransitionExt,
    QualifiedChannelTerminalAuthority, RecoveryClaimRequest, SideEffectClass, StoreMutationFence,
    VerifiedAdmissionReceipt, ADMISSION_RECEIPT_METADATA_KEY, LOCAL_SYSTEM_TENANT_ID,
};
use crate::budget_store::{
    BudgetAdmissionBinding, BudgetCaptureInvocationRequest, BudgetEventAuthority,
    BudgetGuaranteeLevel, BudgetInvocationQuota, BudgetQuotaKey, BudgetQuotaProfile,
    BudgetReconcileHoldDecision, BudgetReconcileHoldRequest,
};
use crate::receipt_store::QualifiedAdmissionProjectionStore;
use crate::supplemental_quota::{
    canonical_revocation_set_for_verified_claim, supplemental_authorization_artifact_digest,
    verify_supplemental_quota, CanonicalRevocationSet, KernelVerifiedSupplementalQuotaClaim,
    SupplementalQuotaError, SupplementalQuotaVerificationContext,
    BROKER_CAPABILITY_EXECUTION_PROFILE,
};
use crate::tool_outcome::{
    EvaluationModeV1, EvaluationPhaseV1, FrozenEvaluationStepV1, InvocationOutputV1,
    InvocationStreamLimitsV1, PostReturnEvaluationRecordV1, PostReturnEvaluationStateV1,
    PostReturnNormalizedRequestContextV1, QualifiedDurableOutcomeAuthority,
    QualifiedToolOutcomeStore, RawInvocationOutcomeV1, ResolvedToolOutcomeV1,
    SettlementDispositionV1, ToolOutcomeError, ToolOutcomeRecordV1, ToolOutcomeStoreError,
    ToolOutcomeTerminalEvidenceV1, ToolOutcomeTransitionV1, VerifiedContractualZeroCharge,
};

const RECOVERY_LEASE_DURATION_MS: u64 = 60_000;
const I_JSON_MAX_SAFE_INTEGER: u64 = (1_u64 << 53) - 1;

#[derive(Clone)]
pub(crate) struct DurableAdmissionRuntime {
    clock: Arc<dyn chio_security_types::clock::Clock>,
    clock_fence: Arc<Mutex<chio_security_types::clock::ClockFence>>,
    store: Arc<dyn QualifiedAdmissionProjectionStore>,
    outcome_store: Arc<dyn QualifiedToolOutcomeStore>,
    channel_terminal_authority: Option<Arc<dyn QualifiedChannelTerminalAuthority>>,
    fence: StoreMutationFence,
    claimant_id: AdmissionIdentifier,
    installed_dispatch: chio_core_types::crypto::PublicKey,
    original_authorities: Arc<dyn OriginalAdmissionAuthorities>,
    original_tool_recoveries: Arc<dyn OriginalToolRecoveries>,
    #[cfg(test)]
    cumulative_observer: Option<Arc<TestAdmissionEnrollment>>,
    mutation_sequencer: AdmissionMutationSequencer,
    startup_reconciled: Arc<Mutex<bool>>,
    startup_reconciliation_running: Arc<std::sync::atomic::AtomicBool>,
    recovery_batch: Arc<Mutex<recovery::AdmissionRecoveryBatchState>>,
}

#[cfg(test)]
impl ChioKernel {
    /// A fixture may observe the first authenticated attempt at the boundary
    /// where the production host would retain it. Both independent provider
    /// slots must already name this very enrollment.
    pub(in crate::kernel) fn install_test_cumulative_observer(
        &mut self,
        enrollment: Arc<TestAdmissionEnrollment>,
    ) -> Result<(), KernelError> {
        let runtime = self
            .durable_admission_runtime
            .as_mut()
            .ok_or_else(DurableAdmissionRuntime::authority_mismatch)?;
        let authorities: Arc<dyn OriginalAdmissionAuthorities> = enrollment.clone();
        let recoveries: Arc<dyn OriginalToolRecoveries> = enrollment.clone();
        if runtime.cumulative_observer.is_some()
            || !Arc::ptr_eq(&runtime.original_authorities, &authorities)
            || !Arc::ptr_eq(&runtime.original_tool_recoveries, &recoveries)
        {
            return Err(DurableAdmissionRuntime::authority_mismatch());
        }
        runtime.cumulative_observer = Some(enrollment);
        Ok(())
    }

    pub(in crate::kernel) fn test_cumulative_observer(&self) -> Option<&TestAdmissionEnrollment> {
        self.durable_admission_runtime
            .as_ref()?
            .cumulative_observer
            .as_deref()
    }
}

impl fmt::Debug for DurableAdmissionRuntime {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DurableAdmissionRuntime")
            .field("fence", &self.fence)
            .field("claimant_id", &self.claimant_id)
            .field(
                "channel_terminal_authority",
                &self.channel_terminal_authority.is_some(),
            )
            .finish_non_exhaustive()
    }
}

impl DurableAdmissionRuntime {
    pub(crate) fn new(
        store: Arc<dyn QualifiedAdmissionProjectionStore>,
        outcome_store: Arc<dyn QualifiedToolOutcomeStore>,
        fence: StoreMutationFence,
        original: &super::authorities::KernelAuthoritySnapshot,
        clock: Arc<dyn chio_security_types::clock::Clock>,
        clock_fence: Arc<Mutex<chio_security_types::clock::ClockFence>>,
        (original_authorities, original_tool_recoveries): (
            Arc<dyn OriginalAdmissionAuthorities>,
            Arc<dyn OriginalToolRecoveries>,
        ),
    ) -> Result<Self, crate::admission_operation::AdmissionOperationError> {
        AdmissionIdentifier::try_new("store_uuid", fence.store_uuid.clone())?;
        AdmissionIdentifier::try_new("store_lease_id", fence.lease_id.clone())?;
        if fence.owner_epoch == 0 || fence.owner_epoch > I_JSON_MAX_SAFE_INTEGER {
            return Err(crate::admission_operation::AdmissionOperationError::InvalidStoreFence);
        }
        Ok(Self {
            clock,
            clock_fence,
            store,
            outcome_store,
            channel_terminal_authority: None,
            mutation_sequencer: AdmissionMutationSequencer::for_fence(&fence)?,
            startup_reconciled: Arc::new(Mutex::new(false)),
            startup_reconciliation_running: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            recovery_batch: Arc::new(Mutex::new(recovery::AdmissionRecoveryBatchState::default())),
            fence,
            claimant_id: super::construction::durable_admission_claimant(original)?,
            installed_dispatch: original.dispatch_key().clone(),
            original_authorities,
            #[cfg(test)]
            cumulative_observer: None,
            original_tool_recoveries,
        })
    }

    // The installation pin constrains claims. Only the independent provider
    // can attest to the original role keys for a specific operation.
    fn original_authority(
        &self,
        binding: &AdmissionOperationBindingV1,
        usage: AdmissionAuthorityUse,
    ) -> Result<OriginalAdmissionAuthority, KernelError> {
        binding.validate()?;
        let authority = self
            .original_authorities
            .resolve(binding, usage)
            .map_err(durable_store_error)?;
        authority
            .require_binding(binding, usage)
            .map_err(durable_store_error)?;
        let dispatch = authority.dispatch_key();
        let receipt = authority.receipt_key();
        if dispatch.id() == receipt.id() || dispatch.as_bytes() == receipt.as_bytes() {
            return Err(Self::authority_mismatch());
        }
        if matches!(usage, AdmissionAuthorityUse::Fresh)
            && (dispatch != &self.installed_dispatch
                || dispatch.as_bytes() != self.installed_dispatch.as_bytes()
                || crate::admission_operation::execution_nonce_coordinator_id(dispatch)?
                    != self.claimant_id)
        {
            return Err(Self::authority_mismatch());
        }
        Ok(authority)
    }

    fn authority_mismatch() -> KernelError {
        recovery::failure::item_failure(
            crate::admission_operation::AdmissionRecoveryFailureKind::ContractChanged,
            "durable admission signing identity changed",
        )
    }

    fn lock_mutations(&self) -> Result<AdmissionMutationGuard<'_>, KernelError> {
        self.mutation_sequencer
            .lock()
            .map_err(|error| KernelError::DurableAdmission(error.to_string()))
    }

    pub(super) fn set_channel_terminal_authority(
        &mut self,
        authority: Arc<dyn QualifiedChannelTerminalAuthority>,
    ) {
        self.channel_terminal_authority = Some(authority);
    }

    fn refresh_trusted_time(
        &self,
        requested_unix_ms: u64,
    ) -> Result<u64, chio_security_types::clock::ClockError> {
        let now = super::clock::read(self.clock.as_ref(), &self.clock_fence)?.get();
        if now == 0 {
            return Err(chio_security_types::clock::ClockError::InvalidWindow);
        }
        Ok(requested_unix_ms.max(now))
    }

    fn authority(&self) -> BudgetEventAuthority {
        BudgetEventAuthority {
            authority_id: self.fence.store_uuid.clone(),
            lease_id: self.fence.lease_id.clone(),
            lease_epoch: self.fence.owner_epoch,
        }
    }

    fn qualified_terminal_records(
        &self,
        operation: &AdmissionOperationV1,
    ) -> Result<(ToolOutcomeRecordV1, PostReturnEvaluationRecordV1), ToolOutcomeError> {
        let unavailable =
            || ToolOutcomeError::ReleaseAuthorityUnavailable("durable terminal outcome store");
        let outcome = self
            .outcome_store
            .lookup_by_operation(operation.binding().operation_id())
            .map_err(|_| unavailable())?
            .ok_or_else(unavailable)?;
        let evaluation = self
            .outcome_store
            .lookup_post_return_evaluation(operation.binding().operation_id())
            .map_err(|_| unavailable())?
            .ok_or_else(unavailable)?;
        Ok((outcome, evaluation))
    }
}

/// The fence mutation lock held by an admission step that calls a payment
/// rail. Each rail call runs with the lock released, so a slow rail never
/// blocks other admissions on the fence. Reacquiring the lock resamples
/// trusted time and rechecks the exact operation and its original recovery
/// claim without renewing either, so an expired or superseded worker cannot
/// record the rail result.
///
/// The durable claim alone does not exclude workers of this process, which
/// share one claimant. Evaluation, caller reports and recovery pages each own
/// the operation's live token before they reach such a step, so a duplicate
/// defers instead of calling the rail again. A caller without that token
/// takes it here for the life of this lock.
struct ExternalCallLock<'r> {
    runtime: &'r DurableAdmissionRuntime,
    guard: Option<AdmissionMutationGuard<'r>>,
    trusted_now_unix_ms: u64,
    _live_owner: Option<crate::admission_operation::AdmissionLiveOperation>,
}

impl<'r> ExternalCallLock<'r> {
    fn new(
        runtime: &'r DurableAdmissionRuntime,
        guard: AdmissionMutationGuard<'r>,
        operation: &AdmissionOperationV1,
        trusted_now_unix_ms: u64,
    ) -> Result<Self, KernelError> {
        let live_owner = runtime
            .mutation_sequencer
            .try_own_operation(operation.binding().operation_id())?;
        Ok(Self {
            runtime,
            guard: Some(guard),
            trusted_now_unix_ms,
            _live_owner: live_owner,
        })
    }

    /// Trusted time sampled under the currently held lock.
    fn trusted_now_unix_ms(&self) -> u64 {
        self.trusted_now_unix_ms
    }

    /// Run one external call without the mutation lock. The caller must have
    /// made the call's intent durable first; nothing the call returns is
    /// recorded unless the original claim is still current after relocking.
    fn call_unlocked<T>(
        &mut self,
        operation: &AdmissionOperationV1,
        lease: &crate::admission_operation::AdmissionRecoveryLease,
        call: impl FnOnce() -> T,
    ) -> Result<T, KernelError> {
        let runtime = self.runtime;
        self.guard = None;
        let output = call();
        self.guard = Some(runtime.lock_mutations()?);
        let trusted_now_unix_ms = runtime.refresh_trusted_time(self.trusted_now_unix_ms)?;
        self.trusted_now_unix_ms = trusted_now_unix_ms;
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            runtime.store.revalidate_recovery_claim(
                operation,
                lease.untrusted_claim(),
                trusted_now_unix_ms,
                &runtime.fence,
            )
        }))
        .map_err(|_| {
            KernelError::DurableAdmission("external call lease readback callback panicked".into())
        })?
        .map_err(durable_store_error)?;
        runtime.original_authority(operation.binding(), AdmissionAuthorityUse::Fresh)?;
        Ok(output)
    }
}

impl ChioKernel {
    /// Durable authority identity for runtimes that persist stable request ids.
    /// A process journal must stay bound to this store across restarts, since
    /// opening it against a fresh authority would discard dispatch history.
    #[must_use]
    pub fn durable_admission_store_uuid(&self) -> Option<&str> {
        self.durable_admission_runtime
            .as_ref()
            .map(|runtime| runtime.fence.store_uuid.as_str())
    }
}

#[cfg(feature = "finding-market")]
impl ChioKernel {
    pub(super) fn ensure_finding_pool_configuration_precedes_startup_reconciliation(
        &self,
    ) -> Result<(), crate::finding_pool::FindingPoolLedgerError> {
        let Some(runtime) = self.durable_admission_runtime.as_ref() else {
            return Ok(());
        };
        let reconciled = runtime.startup_reconciled.lock().map_err(|_| {
            crate::finding_pool::FindingPoolLedgerError::Storage(
                "durable startup reconciliation lock is poisoned".to_owned(),
            )
        })?;
        if *reconciled {
            return Err(crate::finding_pool::FindingPoolLedgerError::StartupAlreadyReconciled);
        }
        Ok(())
    }
}

impl QualifiedDurableOutcomeAuthority for DurableAdmissionRuntime {
    fn verify_terminal_outcome(
        &self,
        operation: &AdmissionOperationV1,
        context: &AdmissionProjectionContext,
    ) -> Result<ToolOutcomeTerminalEvidenceV1, ToolOutcomeError> {
        let (outcome, evaluation) = self.qualified_terminal_records(operation)?;
        ToolOutcomeTerminalEvidenceV1::from_records(operation, context, &outcome, &evaluation)
    }

    fn verify_contractual_zero_charge(
        &self,
        operation: &AdmissionOperationV1,
        context: &AdmissionProjectionContext,
    ) -> Result<VerifiedContractualZeroCharge, ToolOutcomeError> {
        let (outcome, evaluation) = self.qualified_terminal_records(operation)?;
        VerifiedContractualZeroCharge::from_records(operation, context, &outcome, &evaluation)
    }
}

pub(crate) struct DurableToolAdmission {
    pub(super) operation: AdmissionOperationV1,
    aggregate_quota: Option<BudgetInvocationQuota>,
    supplemental_quota: Option<KernelVerifiedSupplementalQuotaClaim>,
    /// Original request material retained with the begin commit. Nonce issuance
    /// and reservation bind to these bytes, never to the live request.
    retained_request: Option<crate::admission_operation::RetainedToolAdmissionRequestV1>,
    /// The retained issuance an execution request presented and the store
    /// verified before any mutation. Absent on preflight requests.
    issued_nonce: Option<crate::admission_operation::AdmissionExecutionNonceReservationV1>,
    /// Owned preflight participant when the operation already carries one.
    nonce_preflight: Option<crate::admission_operation::AdmissionNoncePreflightRecoveryV1>,
    /// Launch evidence of the attempt presenting this admission. It is
    /// attached when that attempt prepares dispatch capture.
    attempt_launch: crate::admission_operation::AdmissionDispatchLaunchV1,
    /// Excludes overlapping evaluation/recovery, but grants no store authority.
    /// Drop last so exclusion outlives every field of this live admission.
    _live_owner: Option<crate::admission_operation::AdmissionLiveOperation>,
}

/// The transport a durable dispatch binds its provider attempt to.
#[path = "admission_coordinator/dispatch_transport.rs"]
mod dispatch_transport;
pub(crate) use dispatch_transport::{is_caller_report_attempt, DispatchTransport};

impl DurableToolAdmission {
    /// The retained nonce this execution request presented, if any.
    pub(crate) fn issued_nonce(&self) -> Option<&crate::execution_nonce::SignedExecutionNonce> {
        self.issued_nonce
            .as_ref()
            .map(crate::admission_operation::AdmissionExecutionNonceReservationV1::signed_nonce)
    }
}

impl DurableToolAdmission {
    /// The presenting attempt's launch evidence, recorded with dispatch
    /// capture preparation so the dispatch commitment names it.
    pub(super) fn dispatch_launch_attachments(&self) -> Vec<AdmissionAttachment> {
        (self.attempt_launch != crate::admission_operation::AdmissionDispatchLaunchV1::default())
            .then(|| AdmissionAttachment::DispatchLaunch(self.attempt_launch.clone()))
            .into_iter()
            .collect()
    }

    pub(crate) fn operation(&self) -> &AdmissionOperationV1 {
        &self.operation
    }

    pub(crate) fn operation_id(&self) -> &str {
        self.operation.binding().operation_id().as_str()
    }

    pub(crate) fn budget_hold_id(&self, grant_index: usize) -> String {
        format!("admission-budget:{}:{grant_index}", self.operation_id())
    }

    pub(crate) fn budget_authorize_event_id(&self, grant_index: usize) -> String {
        format!("{}:authorize", self.budget_hold_id(grant_index))
    }

    pub(crate) fn permits_grant(&self, grant_index: usize) -> bool {
        self.operation
            .budget_hold_id()
            .is_none_or(|hold_id| hold_id.as_str() == self.budget_hold_id(grant_index))
            && self.nonce_preflight.as_ref().is_none_or(|preflight| {
                usize::try_from(preflight.identity().grant_index()) == Ok(grant_index)
            })
    }

    pub(crate) fn permits_matching_grant(&self, matching: &MatchingGrant<'_>) -> bool {
        self.permits_grant(matching.index)
            && if self.requires_payment() {
                matching
                    .grant
                    .max_cost_per_invocation
                    .as_ref()
                    .is_some_and(|amount| amount.units != 0)
            } else {
                matching.grant.max_cost_per_invocation.is_none()
                    && matching.grant.max_total_cost.is_none()
            }
    }

    pub(crate) fn can_resume_captured_hold(&self) -> bool {
        self.operation.state() == AdmissionOperationState::CapturePending
    }

    pub(crate) fn requires_payment(&self) -> bool {
        self.operation.binding().participant_requirements().payment
    }

    pub(crate) fn state(&self) -> AdmissionOperationState {
        self.operation.state()
    }

    pub(crate) fn supplemental_quota(&self) -> Option<&KernelVerifiedSupplementalQuotaClaim> {
        self.supplemental_quota.as_ref()
    }

    pub(crate) fn aggregate_quota(&self) -> Option<&BudgetInvocationQuota> {
        self.aggregate_quota.as_ref()
    }
}

struct DurablePostReturnPlan {
    hook_identities: Vec<crate::post_invocation::PostInvocationHookIdentity>,
    frozen_steps: Vec<FrozenEvaluationStepV1>,
}

fn immutable_tool_admission_request_hash(
    request: &ToolCallRequest,
    matching_grants: &[MatchingGrant<'_>],
    post_return_plan: &DurablePostReturnPlan,
    security_binding: Option<&crate::admission_operation::AdmissionSecurityBindingV1>,
    authority_profile: &crate::admission_operation::AdmissionAuthorityProfileV1,
    signing_identity: &crate::FrozenSignerIdentityV1,
    admitted_receipt_metadata: Option<&crate::admission_operation::AdmittedReceiptMetadata>,
) -> Result<AdmissionDigest, KernelError> {
    crate::admission_operation::immutable_tool_request_hash(
        request,
        matching_grants,
        &post_return_plan.frozen_steps,
        security_binding,
        authority_profile,
        signing_identity,
        admitted_receipt_metadata,
    )
    .map_err(durable_store_error)
}

fn cumulative_matching_grant_count(matching_grants: &[MatchingGrant<'_>]) -> usize {
    matching_grants
        .iter()
        .filter(|matching| {
            matching.grant.constraints.iter().any(|constraint| {
                matches!(
                    constraint,
                    Constraint::RequireCumulativeApprovalAbove { .. }
                )
            })
        })
        .count()
}

/// Participants of a tool admission that its request alone does not decide.
#[derive(Clone, Copy)]
struct ToolAdmissionParticipants {
    execution_nonce: bool,
    payment: bool,
    observation_attempt_zero: bool,
}

/// The selections that fix one tool admission's durable binding. Admission
/// and the test pre-enrollment build the binding from these through
/// [`ChioKernel::tool_admission_binding`] alone.
struct ToolAdmissionBindingInput<'a, 'g> {
    request: &'a ToolCallRequest,
    matching_grants: &'a [MatchingGrant<'g>],
    post_return_plan: &'a DurablePostReturnPlan,
    security_binding: Option<&'a crate::admission_operation::AdmissionSecurityBindingV1>,
    authority_profile: &'a crate::admission_operation::AdmissionAuthorityProfileV1,
    signing_identity: &'a crate::FrozenSignerIdentityV1,
    admitted_receipt_metadata: Option<&'a crate::admission_operation::AdmittedReceiptMetadata>,
    namespace: AuthenticatedRequestNamespace,
    participants: ToolAdmissionParticipants,
    effect_class: SideEffectClass,
}

impl ChioKernel {
    /// Every matching grant priced makes the admission monetary; otherwise a
    /// read-only tool is read-only and anything else has side effects.
    fn tool_admission_effect_class(
        &self,
        request: &ToolCallRequest,
        matching_grants: &[MatchingGrant<'_>],
    ) -> SideEffectClass {
        if matching_grants.iter().all(|matching| {
            matching.grant.max_cost_per_invocation.is_some()
                || matching.grant.max_total_cost.is_some()
        }) {
            SideEffectClass::Monetary
        } else if self
            .tool_servers
            .get(&request.server_id)
            .is_some_and(|server| server.tool_is_read_only(&request.tool_name))
        {
            SideEffectClass::ReadOnly
        } else {
            SideEffectClass::SideEffecting
        }
    }

    /// Build the durable binding and the retained request of one tool
    /// admission. This is the only place either is derived.
    fn tool_admission_binding(
        &self,
        input: ToolAdmissionBindingInput<'_, '_>,
    ) -> Result<
        (
            AdmissionOperationBindingV1,
            crate::admission_operation::RetainedToolAdmissionRequestV1,
        ),
        KernelError,
    > {
        let ToolAdmissionBindingInput {
            request,
            matching_grants,
            post_return_plan,
            security_binding,
            authority_profile,
            signing_identity,
            admitted_receipt_metadata,
            namespace,
            participants,
            effect_class,
        } = input;
        let immutable_request_hash = immutable_tool_admission_request_hash(
            request,
            matching_grants,
            post_return_plan,
            security_binding,
            authority_profile,
            signing_identity,
            admitted_receipt_metadata,
        )?;
        let action =
            ToolCallAction::from_parameters(request.arguments.clone()).map_err(|error| {
                KernelError::DurableAdmission(format!(
                    "tool action parameters are invalid: {error}"
                ))
            })?;
        let action_parameter_hash =
            AdmissionDigest::try_new("action_parameter_hash", action.parameter_hash.clone())?;
        let authorization_capability_hash =
            admission_digest("authorization_capability_hash", &request.capability)?;
        let policy_hash = AdmissionDigest::try_new("policy_hash", self.config.policy_hash.clone())
            .map_err(|_| {
                KernelError::DurableAdmission(
                    "durable admission requires a canonical SHA-256 policy hash".to_owned(),
                )
            })?;
        let cumulative = cumulative_matching_grant_count(matching_grants);
        if cumulative != 0 && cumulative != matching_grants.len() {
            return Err(KernelError::DurableAdmission(
                "matching grants disagree on cumulative approval requirements".to_owned(),
            ));
        }
        let requirements = AdmissionParticipantRequirements {
            broker_attempt: true,
            budget_capture: true,
            approval: cumulative != 0
                || request.approval_token.is_some()
                || !request.approval_tokens.is_empty(),
            execution_nonce: participants.execution_nonce,
            payment: participants.payment,
            observation_attempt_zero: participants.observation_attempt_zero,
            ..AdmissionParticipantRequirements::NONE
        };
        let binding = AdmissionOperationBindingV1::new(AdmissionOperationBindingInputV1 {
            kind: AdmissionOperationKind::ToolDispatch,
            namespace,
            request_id: AdmissionIdentifier::try_new("request_id", request.request_id.clone())?,
            capability_id: AdmissionIdentifier::try_new(
                "capability_id",
                request.capability.id.clone(),
            )?,
            authorization_capability_hash,
            request_binding: AdmissionRequestBindingV1::new_with_action_parameter_hash(
                immutable_request_hash,
                action_parameter_hash,
                requirements,
            )?,
            policy_hash,
            effect_class,
        })?;
        let retained = crate::admission_operation::RetainedToolAdmissionRequestV1::from_admission(
            request,
            matching_grants,
            &post_return_plan.frozen_steps,
            security_binding,
            authority_profile,
            signing_identity,
            admitted_receipt_metadata,
        )
        .map_err(durable_store_error)?;
        Ok((binding, retained))
    }
}

impl ChioKernel {
    pub(crate) fn load_durable_admission_receipt(
        &self,
        receipt_id: &str,
    ) -> Result<Option<chio_core::receipt::body::ChioReceipt>, KernelError> {
        let Some(runtime) = self.durable_admission_runtime.as_ref() else {
            return Ok(None);
        };
        runtime
            .store
            .load_chio_receipt(receipt_id)
            .map_err(|error| KernelError::DurableAdmission(error.to_string()))
    }

    pub fn reconcile_durable_admission_receipt_projections(&self) -> Result<usize, KernelError> {
        const PAGE_LIMIT: usize = 256;

        if self.receipt_store.is_none() {
            return Ok(0);
        }
        let Some(runtime) = self.durable_admission_runtime.as_ref() else {
            return Ok(0);
        };
        let mut after_receipt_id = None;
        let mut reconciled = 0_usize;
        loop {
            let page = runtime
                .store
                .list_admission_receipts_after(after_receipt_id.as_deref(), PAGE_LIMIT)
                .map_err(|error| KernelError::DurableAdmission(error.to_string()))?;
            if page.is_empty() {
                return Ok(reconciled);
            }
            if page.len() > PAGE_LIMIT {
                return Err(KernelError::DurableAdmission(
                    "admission receipt store exceeded the requested page limit".to_owned(),
                ));
            }
            let mut previous = after_receipt_id.as_deref();
            for receipt in &page {
                if previous.is_some_and(|cursor| receipt.id.as_str() <= cursor) {
                    return Err(KernelError::DurableAdmission(
                        "admission receipt store returned a non-advancing page".to_owned(),
                    ));
                }
                previous = Some(receipt.id.as_str());
            }
            self.materialize_durable_admission_receipts(&page)?;
            reconciled = reconciled.checked_add(page.len()).ok_or_else(|| {
                KernelError::DurableAdmission("admission receipt count overflow".to_owned())
            })?;
            after_receipt_id = page.last().map(|receipt| receipt.id.clone());
        }
    }

    #[cfg(test)]
    pub(crate) fn begin_durable_tool_admission(
        &self,
        snapshot: &crate::kernel::authorities::KernelAuthoritySnapshot,
        verified: &chio_kernel_core::VerifiedCapability,
        tenant: ReceiptTenant<'_>,
        request: &ToolCallRequest,
        matching_grants: &[MatchingGrant<'_>],
        trusted_now_unix_ms: u64,
    ) -> Result<Option<DurableToolAdmission>, AdmissionStartFailure> {
        self.begin_durable_tool_admission_for_transport(
            snapshot,
            verified,
            tenant,
            request,
            matching_grants,
            None,
            None,
            trusted_now_unix_ms,
            DispatchTransport::KernelToolServer,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Admission and evaluation entry points take the request authority beside the existing explicit parameters; regrouping them is a separate API change."
    )]
    pub(crate) fn begin_durable_tool_admission_for_transport(
        &self,
        snapshot: &crate::kernel::authorities::KernelAuthoritySnapshot,
        verified: &chio_kernel_core::VerifiedCapability,
        tenant: ReceiptTenant<'_>,
        request: &ToolCallRequest,
        matching_grants: &[MatchingGrant<'_>],
        security_context: Option<&SecurityInvocationContext>,
        admitted_receipt_metadata: Option<&serde_json::Value>,
        trusted_now_unix_ms: u64,
        transport: DispatchTransport,
    ) -> Result<Option<DurableToolAdmission>, AdmissionStartFailure> {
        let mut receipt_disposition = Some(IdentityDisposition::Reusable);
        let result = (|| -> Result<_, KernelError> {
            if !verified.matches_verified_token_body(&request.capability) {
                return Err(DurableAdmissionRuntime::authority_mismatch());
            }
            let admitted_receipt_metadata = admitted_receipt_metadata
                .map(|metadata| {
                    metadata.as_object().ok_or_else(|| {
                        KernelError::InvalidReceiptMetadata(
                            "receipt metadata must be a JSON object".into(),
                        )
                    })
                })
                .transpose()?
                .filter(|metadata| !metadata.is_empty());
            let attempt_launch =
                crate::admission_operation::AdmissionDispatchLaunchV1::from_admitted_metadata(
                    admitted_receipt_metadata,
                )
                .map_err(|error| KernelError::InvalidReceiptMetadata(error.to_string()))?;
            self.validate_security_invocation_context_binding(
                request,
                security_context,
                None,
                snapshot,
            )?;
            let security_binding = self.admission_security_binding(security_context)?;
            let aggregate_quota = self.verify_aggregate_quota_for_admission(
                snapshot,
                request,
                trusted_now_unix_ms / 1_000,
            )?;
            let cumulative_matching_grant_count = cumulative_matching_grant_count(matching_grants);
            let recovery_matching_grant_count = matching_grants
                .iter()
                .filter(|matching| {
                    matching.grant.constraints.iter().any(|constraint| {
                        matches!(constraint, Constraint::RequireFindingRecovery(_))
                    })
                })
                .count();
            let finding_memory_terminal_required = request
                .arguments
                .get(crate::memory_provenance::FINDING_DELIVERY_RECEIPT_ID_ARGUMENT)
                .is_some();
            let authority_profile = self.admission_authority_profile()?;
            let native_security_selected = security_binding
                .as_ref()
                .is_some_and(|binding| binding.native_authority().is_some());
            let operation_owned_runtime = authority_profile.runtime().is_some();
            let operation_owned_approval =
                self.governed_approval_authority.is_some() && request.approval_token.is_some();
            let operation_owned_dpop = matching_grants
                .iter()
                .any(|matching| matching.grant.dpop_required == Some(true));
            if operation_owned_dpop && self.dpop_authority.is_none() {
                return Err(crate::dpop::DpopError::MissingAuthority.into());
            }
            // Keep coverage, store requirements and retention on one decision.
            // A selected authority requires a bound admission path.
            let requires_authority_admission = native_security_selected
                || operation_owned_runtime
                || operation_owned_approval
                || operation_owned_dpop
                || authority_profile.supplemental_participant().is_some();
            // Only a grant that can serve this request may force the structured path. An
            // unrelated cumulative grant elsewhere in the capability must not withdraw an
            // otherwise exempt call.
            let requires_structured_admission = aggregate_quota.is_some()
                || request.supplemental_authorization.is_some()
                || cumulative_matching_grant_count != 0
                || recovery_matching_grant_count != 0
                || finding_memory_terminal_required
                || requires_authority_admission;
            if request.supplemental_authorization.is_some()
                && self.supplemental_quota_verifier.is_none()
            {
                return Err(KernelError::DurableAdmission(
                    SupplementalQuotaError::MissingVerifier.to_string(),
                ));
            }
            let effect_class = self.tool_admission_effect_class(request, matching_grants);
            // A recovery can be read-only at the tool boundary, but execution has
            // already been attempted under a durable retry quota. Always route it
            // through the recoverable terminal projection so its Allow receipt and
            // receipt-to-delivery lineage cannot disagree and trigger a duplicate
            // execution after a later persistence failure.
            if !self.durable_admission_mode.covers(effect_class)
                && recovery_matching_grant_count == 0
                && !finding_memory_terminal_required
                && !requires_authority_admission
            {
                if requires_structured_admission {
                    return Err(KernelError::DurableAdmission(
                    "aggregate, cumulative, supplemental, recovery, and Finding memory authorization requires durable admission coverage"
                        .to_string(),
                ));
                }
                return Ok(None);
            }
            self.durable_stream_limits()?;
            let Some(runtime) = self.durable_admission_runtime.as_ref() else {
                if self.config.allow_ephemeral_receipt_log && !requires_structured_admission {
                    return Ok(None);
                }
                return Err(KernelError::DurableAdmission(
                    "no qualified admission operation store is configured".to_string(),
                ));
            };
            let payment_required = effect_class == SideEffectClass::Monetary;
            if payment_required {
                let adapter = self.payment_adapter.as_ref().ok_or_else(|| {
                    KernelError::DurableAdmission(
                        "durable monetary admission requires a qualified payment adapter"
                            .to_owned(),
                    )
                })?;
                if adapter.rail_id().is_empty()
                    || adapter.rail_id() == "unspecified"
                    || adapter.rail_mode().is_none()
                {
                    return Err(KernelError::DurableAdmission(
                        "durable monetary admission requires a recoverable payment rail identity"
                            .to_owned(),
                    ));
                }
                // An output-digest grant is honored only after the tool returns,
                // which is past the prepay point on a final-settlement rail. Refuse
                // to begin a durable operation for it here, before any hold is
                // placed, rather than deny mid-flight and unwind a live payment.
                let requires_output_digest =
                    matching_grants.iter().any(|matching| {
                        matching.grant.constraints.iter().any(|constraint| {
                            matches!(constraint, Constraint::OutputDigestSha256(_))
                        })
                    });
                if requires_output_digest
                    && adapter.rail_mode() != Some(crate::payment::PaymentRailMode::ReversibleHold)
                {
                    return Err(KernelError::DurableAdmission(
                        "output-digest delivery requires a reversible-hold payment rail".to_owned(),
                    ));
                }
            }
            let projection_capabilities = runtime.store.admission_projection_capabilities();
            let nonce_participant =
                self.durable_nonce_participant_required(snapshot, &projection_capabilities)?;
            let observer_required = self.settlement_observer.is_some();
            if !projection_capabilities.operation_terminal
                || !projection_capabilities.tool_outcome
                || (payment_required && !projection_capabilities.payment_terminal)
                || (observer_required && !projection_capabilities.observation_attempt_zero)
            {
                return Err(KernelError::DurableAdmission(
                    "admission store lacks atomic terminal tool-outcome projection support"
                        .to_owned(),
                ));
            }
            let post_return_plan = self.durable_post_return_plan()?;

            let supplemental_authorization_artifact_digest = request
                .supplemental_authorization
                .as_ref()
                .map(|authorization| {
                    supplemental_authorization_artifact_digest(
                        authorization.signed_extension.as_bytes(),
                    )
                });
            receipt_disposition = None;
            let signing_identity = snapshot
                .authorities()
                .freeze(chio_core_types::crypto::AuthorityRole::Receipt)
                .map_err(|_| DurableAdmissionRuntime::authority_mismatch())?;
            let receipt_key = signing_identity
                .original_receipt_key(snapshot.authorities())
                .ok_or_else(DurableAdmissionRuntime::authority_mismatch)?;
            let namespace = self.receipt_namespace_for_tenant(snapshot, tenant)?;
            let replay_key = crate::admission_operation::AdmissionReplayKey {
                request_namespace_digest: namespace.digest().clone(),
                request_id: AdmissionIdentifier::try_new("request_id", request.request_id.clone())?,
            };
            let (signing_identity, authority_profile, first_request) = {
                let _mutation_guard = runtime.lock_mutations()?;
                match runtime
                    .store
                    .load_by_replay_key(&replay_key)
                    .map_err(durable_store_error)?
                {
                    Some(operation) => {
                        if operation.replay_key() != replay_key {
                            return Err(KernelError::DurableAdmission(
                                "retained operation does not match its replay selector".into(),
                            ));
                        }
                        if operation.state().is_terminal()
                            && matches!(
                                operation.terminal_replay(),
                                Some(AdmissionTerminalReplay::Receipt { .. })
                            )
                        {
                            let original =
                                self.terminal_refusal_original(&operation, trusted_now_unix_ms)?;
                            (
                                *original.frozen_receipt_signing_identity(),
                                original.authority_profile().clone(),
                                false,
                            )
                        } else {
                            (signing_identity, authority_profile, false)
                        }
                    }
                    None => {
                        receipt_disposition = Some(IdentityDisposition::Reusable);
                        (signing_identity, authority_profile, true)
                    }
                }
            };
            let (binding, retained_request) =
                self.tool_admission_binding(ToolAdmissionBindingInput {
                    request,
                    matching_grants,
                    post_return_plan: &post_return_plan,
                    security_binding: security_binding.as_ref(),
                    authority_profile: &authority_profile,
                    signing_identity: &signing_identity,
                    admitted_receipt_metadata,
                    namespace,
                    participants: ToolAdmissionParticipants {
                        execution_nonce: nonce_participant,
                        payment: payment_required,
                        observation_attempt_zero: observer_required,
                    },
                    effect_class,
                })?;
            let supplemental_quota = self.verify_supplemental_quota_for_admission(
                request,
                &binding,
                trusted_now_unix_ms / 1000,
            )?;
            let prepared = AdmissionOperationV1::prepare(binding, runtime.fence.owner_epoch)?;
            let retained_request = Some(retained_request);
            receipt_disposition = None;
            let live_owner = runtime
                .mutation_sequencer
                .try_own_operation(prepared.binding().operation_id())?
                .ok_or_else(|| {
                    KernelError::DurableAdmission(
                        "operation already has a live evaluation or recovery owner".into(),
                    )
                })?;
            let mutation_guard = runtime.lock_mutations()?;
            let trusted_now_unix_ms = runtime.refresh_trusted_time(trusted_now_unix_ms)?;
            let retained = retained_request
                .as_ref()
                .ok_or_else(DurableAdmissionRuntime::authority_mismatch)?;
            let pending = if first_request
                && !requires_structured_admission
                && matches!(transport, DispatchTransport::KernelToolServer)
                && OriginalToolRecovery::supports_plain_enrollment(
                    prepared.binding(),
                    request,
                    retained,
                ) {
                Some(self.retain_before_first_write(
                    &mutation_guard,
                    runtime,
                    &prepared,
                    snapshot,
                    verified,
                    request,
                    retained,
                )?)
            } else {
                None
            };
            let authority =
                runtime.original_authority(prepared.binding(), AdmissionAuthorityUse::Fresh)?;
            if authority.dispatch_key() != snapshot.dispatch_key()
                || authority.dispatch_key().as_bytes() != snapshot.dispatch_key().as_bytes()
                || authority.receipt_key() != receipt_key
                || authority.receipt_key().as_bytes() != receipt_key.as_bytes()
                || authority.frozen_receipt().map_err(durable_store_error)? != signing_identity
            {
                return Err(DurableAdmissionRuntime::authority_mismatch());
            }
            let original_use = pending
                .as_ref()
                .map(|entry| entry.corroborate(runtime, &prepared, &authority, request))
                .transpose()?;
            let trusted_now_unix_ms = if pending.is_some() {
                runtime.refresh_trusted_time(trusted_now_unix_ms)?
            } else {
                trusted_now_unix_ms
            };
            let begun = runtime
                .store
                .begin_with_retained_tool_request(
                    &prepared,
                    retained,
                    &runtime.fence,
                    trusted_now_unix_ms,
                )
                .map_err(durable_store_error)?;
            if let Some(entry) = pending {
                entry.confirm(&prepared, &begun)?;
            }
            drop(original_use);
            let replayed = matches!(begun, AdmissionBeginResult::ExactReplay { .. });
            let operation = match begun {
                AdmissionBeginResult::Created(operation) => operation,
                AdmissionBeginResult::ExactReplay { operation, .. }
                    if matches!(
                        operation.state(),
                        AdmissionOperationState::Prepared
                            | AdmissionOperationState::BrokerAttemptRegistered
                            | AdmissionOperationState::ApprovalRequired
                            | AdmissionOperationState::BudgetAuthorized
                            | AdmissionOperationState::ApprovalReserved
                            | AdmissionOperationState::ReadyToDispatch
                            | AdmissionOperationState::CapturePending
                            | AdmissionOperationState::Finalizing
                            | AdmissionOperationState::Completed
                            | AdmissionOperationState::DeniedAfterDelivery
                            | AdmissionOperationState::CompensatedBeforeDispatch
                            | AdmissionOperationState::OutcomeUnknownAfterDispatch
                    ) =>
                {
                    operation
                }
                AdmissionBeginResult::ExactReplay { operation, .. } => {
                    return Err(KernelError::DurableAdmission(format!(
                        "request replay is retained in state {:?}",
                        operation.state()
                    )));
                }
                AdmissionBeginResult::Conflict {
                    existing_operation_id,
                } => {
                    return Err(KernelError::OperationConflict {
                        operation_id: existing_operation_id.as_str().to_owned(),
                    });
                }
            };
            authority
                .require_binding(operation.binding(), AdmissionAuthorityUse::Fresh)
                .map_err(durable_store_error)?;
            // A replay continues under the request retained at admission,
            // including the launch evidence of the admitting attempt.
            let retained_request = if replayed {
                let (loaded, stored) = runtime
                    .store
                    .load_retained_tool_request(
                        operation.binding().operation_id(),
                        &runtime.fence,
                        trusted_now_unix_ms,
                    )
                    .map_err(durable_store_error)?
                    .ok_or_else(|| {
                        KernelError::DurableAdmission(
                            "replayed admission lost its retained request".into(),
                        )
                    })?;
                authority
                    .require_binding(loaded.binding(), AdmissionAuthorityUse::Fresh)
                    .map_err(durable_store_error)?;
                stored
                    .validate_binding(operation.binding())
                    .map_err(durable_store_error)?;
                if !stored
                    .frozen_receipt_signing_identity()
                    .matches_receipt_key(authority.receipt_key())
                {
                    return Err(DurableAdmissionRuntime::authority_mismatch());
                }
                Some(stored)
            } else {
                retained_request
            };
            if runtime
                .store
                .load_recovery_status(
                    operation.binding().operation_id(),
                    &runtime.fence,
                    trusted_now_unix_ms,
                )
                .map_err(recovery::failure::port_error)?
                .is_some_and(|status| status.quarantined)
            {
                return Err(KernelError::DurableAdmission(
                    "request maps to a retained admission awaiting background recovery".into(),
                ));
            }
            if matches!(
                operation.state(),
                AdmissionOperationState::CompensatedBeforeDispatch
                    | AdmissionOperationState::OutcomeUnknownAfterDispatch
            ) {
                drop(mutation_guard);
                return Ok(Some(DurableToolAdmission {
                    _live_owner: Some(live_owner),
                    attempt_launch: attempt_launch.clone(),
                    operation,
                    aggregate_quota,
                    supplemental_quota,
                    retained_request,
                    issued_nonce: None,
                    nonce_preflight: None,
                }));
            }
            // A nonce operation binds the presented nonce to its retained issuance
            // before any mutation. A preflight keeps the operation Prepared: the
            // broker attempt and every executable participant belong to the
            // execution request that presents the issued nonce.
            let issued_nonce = if nonce_participant {
                self.route_durable_nonce_admission(
                    snapshot,
                    &operation,
                    request.execution_nonce.as_ref(),
                    request.threshold_approval_proposal.as_ref(),
                    trusted_now_unix_ms,
                )?
            } else {
                None
            };
            let nonce_preflight_pending = nonce_participant && issued_nonce.is_none();
            let expected_operation_id = operation.binding().operation_id().as_str();
            let expected_attempt_id = format!("attempt:{expected_operation_id}");
            let expected_transport_id = if matches!(transport, DispatchTransport::CallerReport)
                && retained_request
                    .as_ref()
                    .is_some_and(|original| original.native_security_authority_binding().is_some())
            {
                format!(
                    "{}{}",
                    ProviderAttemptBindingV1::NATIVE_CALLER_REPORT_TRANSPORT_PREFIX,
                    request.server_id
                )
            } else {
                transport.transport_id(&request.server_id)
            };
            let executor_epoch = if matches!(transport, DispatchTransport::CallerReport) {
                self.caller_executor
                    .as_ref()
                    .map(|executor| executor.key_epoch)
            } else {
                None
            };
            let operation = match operation.state() {
                AdmissionOperationState::Prepared if nonce_preflight_pending => {
                    // Pin the verified artifact before the preflight hold without
                    // attaching an executable provider attempt. An existing nonce
                    // or preflight must never adopt a later supplemental artifact.
                    if operation.supplemental_authorization_digest().is_none()
                        && operation.execution_nonce_preflight_digest().is_none()
                        && operation.execution_nonce_issuance_digest().is_none()
                    {
                        if let Some(digest) = supplemental_authorization_artifact_digest.as_ref() {
                            self.apply_admission_command(
                                operation,
                                vec![AdmissionAttachment::SupplementalAuthorizationDigest(
                                    AdmissionDigest::try_new(
                                        "supplemental_authorization_digest",
                                        digest.clone(),
                                    )?,
                                )],
                                AdmissionOperationState::Prepared,
                                trusted_now_unix_ms,
                            )?
                        } else {
                            operation
                        }
                    } else {
                        operation
                    }
                }
                AdmissionOperationState::Prepared => {
                    // The attempt binds to the operation's coordinator epoch, which is
                    // the fence epoch that prepared it. A nonce operation registers
                    // its attempt on the later execution request, possibly under a
                    // newer serving owner, and a replay under any owner must still
                    // find the attempt no newer than the operation itself.
                    let expected_attempt = ProviderAttemptBindingV1 {
                        operation_id: expected_operation_id.to_owned(),
                        attempt_id: expected_attempt_id,
                        transport_id: expected_transport_id,
                        transport_key_epoch: executor_epoch
                            .unwrap_or(operation.coordinator_lease_epoch()),
                    };
                    expected_attempt.validate().map_err(|error| {
                        KernelError::DurableAdmission(format!(
                            "provider attempt binding is invalid: {error}"
                        ))
                    })?;
                    let mut attachments = Vec::with_capacity(2);
                    if let Some(digest) = supplemental_authorization_artifact_digest.as_ref() {
                        attachments.push(AdmissionAttachment::SupplementalAuthorizationDigest(
                            AdmissionDigest::try_new(
                                "supplemental_authorization_digest",
                                digest.clone(),
                            )?,
                        ));
                    }
                    attachments.push(AdmissionAttachment::BrokerAttempt(expected_attempt));
                    self.apply_admission_command(
                        operation,
                        attachments,
                        AdmissionOperationState::BrokerAttemptRegistered,
                        trusted_now_unix_ms,
                    )?
                }
                _ if operation.provider_attempt().is_some_and(|attempt| {
                    attempt.operation_id == expected_operation_id
                        && attempt.attempt_id == expected_attempt_id
                        && attempt.transport_id == expected_transport_id
                        && executor_epoch.map_or(
                            attempt.transport_key_epoch <= operation.coordinator_lease_epoch(),
                            |epoch| attempt.transport_key_epoch == epoch,
                        )
                }) =>
                {
                    operation
                }
                _ => {
                    return Err(KernelError::DurableAdmission(
                        "retained provider attempt does not match this dispatch".to_string(),
                    ));
                }
            };
            if operation
                .supplemental_authorization_digest()
                .map(AdmissionDigest::as_str)
                != supplemental_authorization_artifact_digest.as_deref()
            {
                return Err(KernelError::DurableAdmission(
                    "retained supplemental authorization digest does not match request".to_string(),
                ));
            }
            // Consult mutable policy outside the mutation sequencer. The returned
            // operation is a provisional snapshot; subsequent mutations still check
            // its exact operation version and store fence.
            drop(mutation_guard);
            if operation.state() == AdmissionOperationState::ApprovalRequired {
                if let Err(error) = self.revalidate_pending_threshold_proposal(
                    snapshot,
                    request,
                    &operation,
                    trusted_now_unix_ms / 1_000,
                ) {
                    if self.retire_expired_parked_admission(
                        &operation,
                        trusted_now_unix_ms,
                        (snapshot, verified),
                    )? {
                        let operation = runtime
                            .store
                            .load_by_operation_id(operation.binding().operation_id())
                            .map_err(durable_store_error)?
                            .ok_or_else(|| {
                                KernelError::DurableAdmission(
                                    "retired approval admission is absent".into(),
                                )
                            })?;
                        if operation.state() != AdmissionOperationState::CompensatedBeforeDispatch {
                            return Err(KernelError::DurableAdmission(
                                "retired approval admission has no terminal refusal".into(),
                            ));
                        }
                        return Ok(Some(DurableToolAdmission {
                            _live_owner: Some(live_owner),
                            attempt_launch: attempt_launch.clone(),
                            operation,
                            aggregate_quota,
                            supplemental_quota,
                            retained_request,
                            issued_nonce: None,
                            nonce_preflight: None,
                        }));
                    }
                    return Err(error);
                }
            }
            let nonce_preflight =
                self.load_durable_nonce_preflight(&operation, trusted_now_unix_ms)?;
            Ok(Some(DurableToolAdmission {
                _live_owner: Some(live_owner),
                attempt_launch: attempt_launch.clone(),
                operation,
                aggregate_quota,
                supplemental_quota,
                retained_request,
                issued_nonce,
                nonce_preflight,
            }))
        })();
        result.map_err(|error| {
            if error.durable_commit_outcome_is_unknown() {
                receipt_disposition = Some(IdentityDisposition::Retained);
            }
            AdmissionStartFailure {
                error: Box::new(error),
                receipt_disposition,
            }
        })
    }

    fn admission_security_binding(
        &self,
        security_context: Option<&SecurityInvocationContext>,
    ) -> Result<Option<crate::admission_operation::AdmissionSecurityBindingV1>, KernelError> {
        crate::admission_operation::AdmissionSecurityBindingV1::from_trusted_selection(
            security_context,
            self.security_pre_dispatch_policy == SecurityPreDispatchPolicy::Enforce,
            self.security_pre_dispatch_hook.is_some(),
            self.native_security_authority_binding()?,
        )
        .map_err(durable_store_error)
    }

    pub(in crate::kernel) fn native_security_authority_binding(
        &self,
    ) -> Result<Option<crate::admission_operation::NativeSecurityAuthorityBindingV1>, KernelError>
    {
        let Some(hook) = self.security_pre_dispatch_hook.as_ref() else {
            return Ok(None);
        };
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            hook.native_authority_binding()
        }))
        .map_err(|_| KernelError::DurableAdmission("native authority selection panicked".into()))?
    }

    fn durable_post_return_plan(&self) -> Result<DurablePostReturnPlan, KernelError> {
        let hook_identities = self
            .post_invocation_pipeline
            .durable_identities()
            .map_err(KernelError::DurableAdmission)?;
        let mut frozen_steps = Vec::with_capacity(hook_identities.len() + 1);
        frozen_steps.push(FrozenEvaluationStepV1 {
            phase: EvaluationPhaseV1::OutputGuard,
            position: 0,
            component_id: AdmissionIdentifier::try_new(
                "component_id",
                "kernel-output-materialization",
            )?,
            component_version: AdmissionIdentifier::try_new("component_version", "v1")?,
            implementation_digest: AdmissionDigest::try_new(
                "implementation_digest",
                sha256_hex(b"chio.kernel-output-materialization.v1"),
            )?,
            mode: EvaluationModeV1::Pure,
        });
        for (index, identity) in hook_identities.iter().enumerate() {
            let position = u32::try_from(index + 1).map_err(|_| {
                KernelError::DurableAdmission(
                    "post-invocation pipeline has too many durable steps".to_owned(),
                )
            })?;
            frozen_steps.push(FrozenEvaluationStepV1 {
                phase: EvaluationPhaseV1::OutputGuard,
                position,
                component_id: AdmissionIdentifier::try_new(
                    "component_id",
                    identity.component_id(),
                )?,
                component_version: AdmissionIdentifier::try_new(
                    "component_version",
                    identity.component_version(),
                )?,
                implementation_digest: AdmissionDigest::try_new(
                    "implementation_digest",
                    identity.implementation_digest(),
                )?,
                mode: EvaluationModeV1::Pure,
            });
        }
        Ok(DurablePostReturnPlan {
            hook_identities,
            frozen_steps,
        })
    }

    fn verify_supplemental_quota_for_admission(
        &self,
        request: &ToolCallRequest,
        binding: &AdmissionOperationBindingV1,
        now: u64,
    ) -> Result<Option<KernelVerifiedSupplementalQuotaClaim>, KernelError> {
        let Some(authorization) = request.supplemental_authorization.as_ref() else {
            return Ok(None);
        };
        let runtime = self.supplemental_quota_verifier.as_ref().ok_or_else(|| {
            KernelError::DurableAdmission(SupplementalQuotaError::MissingVerifier.to_string())
        })?;

        #[derive(Serialize)]
        struct ToolDestination<'a> {
            server_id: &'a str,
            tool_name: &'a str,
        }

        let normalized_destination = String::from_utf8(
            canonical_json_bytes(&ToolDestination {
                server_id: &request.server_id,
                tool_name: &request.tool_name,
            })
            .map_err(|error| KernelError::DurableAdmission(error.to_string()))?,
        )
        .map_err(|error| KernelError::DurableAdmission(error.to_string()))?;
        let capability_digest = sha256_hex(
            &canonical_json_bytes(&request.capability)
                .map_err(|error| KernelError::DurableAdmission(error.to_string()))?,
        );
        let arguments_hash = sha256_hex(
            &canonical_json_bytes(&request.arguments)
                .map_err(|error| KernelError::DurableAdmission(error.to_string()))?,
        );
        let mut negotiated_features = self
            .capability_negotiation_for_remote(request.federated_origin_kernel_id.as_deref(), now)
            .map_err(KernelError::DurableAdmission)?;
        if request.federated_origin_kernel_id.is_none() {
            negotiated_features
                .features
                .insert(BROKER_CAPABILITY_EXECUTION_PROFILE.to_string(), true);
        }
        let context = SupplementalQuotaVerificationContext {
            capability_id: request.capability.id.clone(),
            capability_digest,
            request_namespace_digest: binding.request_namespace_digest().as_str().to_string(),
            operation_id: binding.operation_id().as_str().to_string(),
            subject: request.capability.subject,
            request_id: request.request_id.clone(),
            normalized_destination,
            arguments_hash,
            negotiated_profile: BROKER_CAPABILITY_EXECUTION_PROFILE.to_string(),
            negotiated_features,
            verifier_binding: runtime.binding().clone(),
        };
        verify_supplemental_quota(
            Some(runtime.verifier()),
            authorization.signed_extension.as_bytes(),
            &context,
            now,
        )
        .map(Some)
        .map_err(|error| KernelError::DurableAdmission(error.to_string()))
    }

    fn verify_aggregate_quota_for_admission(
        &self,
        snapshot: &crate::kernel::authorities::KernelAuthoritySnapshot,
        request: &ToolCallRequest,
        now: u64,
    ) -> Result<Option<BudgetInvocationQuota>, KernelError> {
        use chio_core::capability::aggregate_invocation::{
            verify_aggregate_invocation_budget, AggregateInvocationScope,
        };

        let cap = &request.capability;
        if cap.aggregate_invocation_budget.is_none() {
            return Ok(None);
        }
        let peer = self
            .capability_negotiation_for_remote(request.federated_origin_kernel_id.as_deref(), now)
            .map_err(KernelError::DurableAdmission)?;
        let direct_root = self
            .negotiated_capability_root(cap, &peer)
            .map_err(KernelError::DurableAdmission)?;
        let verified = snapshot
            .current_capability_issuer(&cap.issuer)
            .ok_or_else(|| chio_core_types::Error::AttenuationViolation {
                reason: "aggregate capability issuer is not trusted".to_owned(),
            })
            .and_then(|issuer| {
                verify_aggregate_invocation_budget(cap, &[issuer], direct_root.as_ref())
            })
            .map_err(|error| KernelError::DurableAdmission(error.to_string()))?
            .ok_or_else(|| {
                KernelError::DurableAdmission(
                    "aggregate invocation budget did not produce a verified quota".to_string(),
                )
            })?;
        let profile = match verified.scope {
            AggregateInvocationScope::Capability => {
                BudgetQuotaProfile::AggregateCapabilityInvocation
            }
            AggregateInvocationScope::DelegationFamily => {
                BudgetQuotaProfile::AggregateFamilyInvocation
            }
        };
        Ok(Some(BudgetInvocationQuota {
            key: BudgetQuotaKey {
                profile,
                owner_id: verified.owner_id,
                grant_index: None,
            },
            max_invocations: verified.max_invocations,
        }))
    }

    pub(crate) fn durable_budget_binding(
        &self,
        admission: &DurableToolAdmission,
        capability: &CapabilityToken,
    ) -> Result<(BudgetAdmissionBinding, BudgetEventAuthority), KernelError> {
        let runtime = self.durable_runtime()?;
        let ancestor_capability_ids = capability
            .delegation_chain
            .iter()
            .map(|link| link.capability_id.clone())
            .collect::<Vec<_>>();
        let revocation_set = match admission.supplemental_quota() {
            Some(claim) => canonical_revocation_set_for_verified_claim(
                &capability.id,
                &ancestor_capability_ids,
                claim,
            ),
            None => {
                let mut revocation_ids = Vec::with_capacity(ancestor_capability_ids.len() + 1);
                revocation_ids.push(capability.id.clone());
                revocation_ids.extend(ancestor_capability_ids);
                CanonicalRevocationSet::canonicalize(revocation_ids)
            }
        }
        .map_err(|error| {
            KernelError::DurableAdmission(format!("capability revocation set is invalid: {error}"))
        })?;
        let supplemental = admission.supplemental_quota();
        let last_observed_revocation = if supplemental.is_some() {
            let observation = self
                .revocation_store
                .observe_revocation(&capability.id)
                .map_err(|error| KernelError::DurableAdmission(error.to_string()))?;
            if observation.revoked {
                return Err(KernelError::DurableAdmission(
                    "supplemental authorization leaf capability is revoked".to_string(),
                ));
            }
            let commit = observation.commit.ok_or_else(|| {
                KernelError::DurableAdmission(
                    "supplemental authorization requires atomic revocation observation".to_string(),
                )
            })?;
            if !matches!(
                commit.guarantee_level,
                BudgetGuaranteeLevel::SingleNodeAtomic | BudgetGuaranteeLevel::HaLinearizable
            ) {
                return Err(KernelError::DurableAdmission(
                    "supplemental authorization revocation observation is not atomic".to_string(),
                ));
            }
            Some(commit)
        } else {
            None
        };
        let authorization_artifact_digests = supplemental
            .map(|claim| vec![claim.authorization_artifact_digest().to_string()])
            .unwrap_or_default();
        Ok((
            BudgetAdmissionBinding {
                operation_id: admission.operation_id().to_string(),
                revocation_set,
                authorization_artifact_digests,
                last_observed_revocation,
                supplemental_verifier_id: supplemental
                    .map(|claim| claim.verifier_binding().verifier_identity.clone()),
                supplemental_verifier_config_digest: supplemental
                    .map(|claim| claim.verifier_binding().configuration_digest.clone()),
                supplemental_authorization_artifact_digest: supplemental
                    .map(|claim| claim.authorization_artifact_digest().to_string()),
                supplemental_authorization_expires_at: supplemental
                    .map(KernelVerifiedSupplementalQuotaClaim::expires_at),
            },
            runtime.authority(),
        ))
    }

    pub(crate) fn authorize_durable_budget_hold(
        &self,
        admission: &mut DurableToolAdmission,
        request: crate::budget_store::BudgetAuthorizeHoldRequest,
        payment_journal: Option<crate::payment::PaymentJournalRecord>,
        trusted_now_unix_ms: u64,
    ) -> Result<crate::budget_store::BudgetAuthorizeHoldDecision, KernelError> {
        let runtime = self.durable_runtime()?;
        if self.supplemental_admission_participant.is_some() {
            runtime
                .original_authority(admission.operation.binding(), AdmissionAuthorityUse::Fresh)?;
        }
        self.register_supplemental_admission(admission, &request, trusted_now_unix_ms)?;
        let _mutation_guard = runtime.lock_mutations()?;
        let trusted_now_unix_ms = runtime.refresh_trusted_time(trusted_now_unix_ms)?;
        let expected = admission.operation.clone();
        let hold_id = request.hold_id.clone().ok_or_else(|| {
            KernelError::DurableAdmission(
                "combined durable authorization omitted its budget hold identity".to_owned(),
            )
        })?;
        if request.authority.as_ref() != Some(&runtime.authority()) {
            return Err(KernelError::DurableAdmission(
                "combined durable authorization authority does not match the admission fence"
                    .to_owned(),
            ));
        }
        let claim =
            Self::recovery_claim_request(runtime, &admission.operation, trusted_now_unix_ms)?;
        let authorization = runtime
            .store
            .claim_and_authorize_budget_and_commit_admission(
                claim,
                &mut qualified_lease(claim, trusted_now_unix_ms),
                &admission.operation,
                request,
                payment_journal,
                None,
                &runtime.fence,
                trusted_now_unix_ms,
            )
            .map_err(|error| KernelError::DurableAdmission(error.to_string()))?;
        if authorization.operation.binding() != expected.binding() {
            return Err(KernelError::DurableAdmission(
                "combined durable authorization changed the immutable operation binding".to_owned(),
            ));
        }
        match &authorization.decision {
            crate::budget_store::BudgetAuthorizeHoldDecision::Authorized(_) => {
                if !matches!(
                    authorization.operation.state(),
                    AdmissionOperationState::BudgetAuthorized
                        | AdmissionOperationState::ApprovalReserved
                        | AdmissionOperationState::ReadyToDispatch
                        | AdmissionOperationState::CapturePending
                        | AdmissionOperationState::DispatchCommitted
                        | AdmissionOperationState::Finalizing
                        | AdmissionOperationState::Completed
                ) || authorization
                    .operation
                    .budget_hold_id()
                    .is_none_or(|bound| bound.as_str() != hold_id)
                {
                    return Err(KernelError::DurableAdmission(
                        "combined durable authorization returned an unbound operation".to_owned(),
                    ));
                }
            }
            crate::budget_store::BudgetAuthorizeHoldDecision::Denied(_)
            | crate::budget_store::BudgetAuthorizeHoldDecision::ApprovalRequired(_)
                if authorization.operation == expected => {}
            crate::budget_store::BudgetAuthorizeHoldDecision::AlreadyCaptured(_)
                if authorization.operation.state() == AdmissionOperationState::CapturePending
                    && authorization
                        .operation
                        .budget_hold_id()
                        .is_some_and(|bound| bound.as_str() == hold_id) => {}
            _ => {
                return Err(KernelError::DurableAdmission(format!(
                    "combined durable authorization returned incompatible operation state {:?}",
                    authorization.operation.state()
                )));
            }
        }
        admission.operation = authorization.operation;
        Ok(authorization.decision)
    }

    pub(crate) fn reserve_durable_approval_set(
        &self,
        admission: &mut DurableToolAdmission,
        verified: &VerifiedApprovalReservation,
        #[cfg(test)] validated: &ValidatedGovernedAdmission,
        request: &ToolCallRequest,
        trusted_now_unix_ms: u64,
    ) -> Result<(), KernelError> {
        let proposal_hash = AdmissionDigest::try_new(
            "threshold_proposal_hash",
            verified.threshold_proposal_hash.clone(),
        )?;
        let approval_set_hash =
            AdmissionDigest::try_new("approval_set_hash", verified.approval_set_hash.clone())?;
        let operation = &admission.operation;
        // A direct reservation installs its original evidence atomically.
        // A parked operation must already have both authenticated objects.
        // Never repair a partial or hash-only reservation on a retry.
        let retained = match (
            operation.threshold_proposal(),
            operation.threshold_approval_requirement(),
        ) {
            (Some(stored), Some(requirement))
                if operation.threshold_proposal_hash() == Some(&proposal_hash) =>
            {
                verified.require_parked_approval(stored, requirement)?;
                true
            }
            (None, None)
                if verified.threshold_replay.is_none() && proposal_hash == approval_set_hash =>
            {
                false
            }
            (None, None)
                if verified.threshold_replay.is_some()
                    && operation.threshold_proposal_hash().is_none()
                    && operation.approval_set_hash().is_none() =>
            {
                false
            }
            _ => {
                return Err(KernelError::DurableAdmission(
                    "retained approval evidence does not match the verified reservation".into(),
                ))
            }
        };
        if matches!(
            operation.state(),
            AdmissionOperationState::ApprovalReserved
                | AdmissionOperationState::ReadyToDispatch
                | AdmissionOperationState::CapturePending
                | AdmissionOperationState::DispatchCommitted
                | AdmissionOperationState::Finalizing
                | AdmissionOperationState::Completed
        ) {
            let proposal_matches = operation.threshold_proposal_hash() == Some(&proposal_hash);
            let set_matches = admission.operation.approval_set_hash() == Some(&approval_set_hash);
            if proposal_matches && set_matches {
                if let Some(replay) = &verified.threshold_replay {
                    self.require_original_threshold_set(
                        operation,
                        AdmissionAuthorityUse::Historical,
                        replay,
                        request,
                        Some(trusted_now_unix_ms),
                    )?;
                }
                return Ok(());
            }
            return Err(KernelError::DurableAdmission(
                "retained approval reservation does not match the verified approval set".to_owned(),
            ));
        }
        let required_source = match admission.operation.binding().kind() {
            AdmissionOperationKind::ToolDispatch => AdmissionOperationState::BudgetAuthorized,
            AdmissionOperationKind::GovernedActiveResponse => AdmissionOperationState::Prepared,
            AdmissionOperationKind::GovernedEconomicMutation => {
                return Err(KernelError::DurableAdmission(
                    "economic mutation admission does not accept threshold approval sets"
                        .to_owned(),
                ));
            }
        };
        if admission.operation.state() != required_source {
            return Err(KernelError::DurableAdmission(format!(
                "approval reservation requires {required_source:?}, found {:?}",
                admission.operation.state()
            )));
        }
        if operation.approval_set_hash().is_some()
            || (!retained && operation.threshold_proposal_hash().is_some())
        {
            return Err(KernelError::DurableAdmission(
                "approval reservation cannot overwrite an existing commitment".into(),
            ));
        }
        let mut attachments = vec![
            AdmissionAttachment::ThresholdProposalHash(proposal_hash),
            AdmissionAttachment::ApprovalSetHash(approval_set_hash),
        ];
        if let Some(replay) = verified.threshold_replay.as_ref().filter(|_| !retained) {
            attachments.push(AdmissionAttachment::ThresholdProposal(Box::new(
                replay.proposal().clone(),
            )));
            attachments.push(AdmissionAttachment::ThresholdApprovalRequirement(Box::new(
                replay.requirement().clone(),
            )));
        }
        let runtime = self.durable_runtime()?;
        let _mutation_guard = runtime.lock_mutations()?;
        let trusted_now_unix_ms = runtime.refresh_trusted_time(trusted_now_unix_ms)?;
        admission.operation = if let Some(replay) = verified.threshold_replay.as_ref() {
            let (_threshold_fence, physical) = self.require_original_threshold_set(
                &admission.operation,
                AdmissionAuthorityUse::Fresh,
                replay,
                request,
                Some(trusted_now_unix_ms),
            )?;
            let _original = runtime
                .original_authority(admission.operation.binding(), AdmissionAuthorityUse::Fresh)?;
            #[cfg(test)]
            let tentative = if let Some(observer) = self.test_cumulative_observer() {
                if !validated
                    .approval_reservation
                    .as_ref()
                    .is_some_and(|v| std::ptr::eq(v, verified))
                {
                    return Err(DurableAdmissionRuntime::authority_mismatch());
                }
                Some(observer.prepare_cumulative_reservation(
                    admission.operation.binding(),
                    request,
                    validated,
                )?)
            } else {
                None
            };
            let lease = self.claim_admission_recovery(&admission.operation, trusted_now_unix_ms)?;
            let command = AdmissionOperationCommand::new(
                admission.operation.binding().operation_id().clone(),
                admission.operation.version(),
                lease,
                attachments,
                Some(AdmissionOperationState::ApprovalReserved),
                None,
                None,
            )?;
            #[cfg(test)]
            let pending = if let Some(attempt) = tentative {
                let expected = admission
                    .operation
                    .apply_command(&command, trusted_now_unix_ms)?;
                Some((attempt, expected))
            } else {
                None
            };
            let result = runtime
                .store
                .reserve_threshold_approval_and_commit_admission(
                    &command,
                    &physical,
                    trusted_now_unix_ms,
                )
                .map_err(durable_store_error)?;
            #[cfg(test)]
            if let Some((attempt, expected)) = pending {
                attempt.acknowledge(&expected, &result)?;
            }
            result.into_operation()
        } else {
            self.apply_admission_command(
                admission.operation.clone(),
                attachments,
                AdmissionOperationState::ApprovalReserved,
                trusted_now_unix_ms,
            )?
        };
        Ok(())
    }

    /// The original request selects the tenant. Neither a session lookup
    /// nor a persisted local-system marker can establish that provenance.
    pub(super) fn finding_pool_claim_tenant<'a>(
        &self,
        authority: super::evaluation::EvaluationAuthority<'a>,
        verified: &chio_kernel_core::VerifiedCapability,
        admission: &DurableToolAdmission,
        request: &ToolCallRequest,
        session: Option<&crate::SessionId>,
    ) -> Result<Option<&'a str>, KernelError> {
        let mismatch = || {
            KernelError::DurableAdmission(
                "finding pool claim differs from the authenticated admission".into(),
            )
        };
        let runtime = self.durable_runtime()?;
        let operation = admission.operation();
        let binding = operation.binding();
        if operation.state() != AdmissionOperationState::CapturePending
            || operation.dispatch_state() != AdmissionDispatchState::CapturePending
            || binding.request_id().as_str() != request.request_id.as_str()
            || binding.coordinator_authority_id().as_str() != runtime.fence.store_uuid.as_str()
        {
            return Err(mismatch());
        }
        // This shared check resolves the operation's original keys with
        // Fresh usage and compares the retained request, full verified
        // capability, frozen Receipt and both selected snapshot slots.
        runtime.terminal_authority(
            authority.snapshot.as_ref(),
            verified,
            admission,
            request,
            AdmissionAuthorityUse::Fresh,
        )?;
        let namespace =
            self.receipt_namespace_for_tenant(authority.snapshot.as_ref(), authority.tenant)?;
        if namespace.digest() != binding.request_namespace_digest() {
            return Err(mismatch());
        }
        let persisted = binding.to_persisted();
        let bound = persisted.authenticated_tenant_id.as_str();
        let tenant = match authority.tenant {
            ReceiptTenant::Authenticated(id) if id != LOCAL_SYSTEM_TENANT_ID && id == bound => {
                Some(id)
            }
            ReceiptTenant::LocalSystem if bound == LOCAL_SYSTEM_TENANT_ID => None,
            _ => return Err(mismatch()),
        };
        if let Some(id) = session {
            if authority.checked_session_tenant(self, Some(id))?.as_deref() != tenant {
                return Err(mismatch());
            }
        }
        Ok(tenant)
    }

    pub(crate) fn mark_durable_capture_pending(
        &self,
        snapshot: &crate::kernel::authorities::KernelAuthoritySnapshot,
        admission: &mut DurableToolAdmission,
        trusted_now_unix_ms: u64,
    ) -> Result<(), KernelError> {
        if admission.requires_execution_nonce() {
            return self.mark_durable_nonce_capture_pending(
                snapshot,
                admission,
                trusted_now_unix_ms,
            );
        }
        let runtime = self.durable_runtime()?;
        let _mutation_guard = runtime.lock_mutations()?;
        let trusted_now_unix_ms = runtime.refresh_trusted_time(trusted_now_unix_ms)?;
        let _threshold_fence = self.check_threshold_dispatch(admission, trusted_now_unix_ms)?;
        if matches!(
            admission.operation.state(),
            AdmissionOperationState::BudgetAuthorized | AdmissionOperationState::ApprovalReserved
        ) {
            admission.operation = self.apply_admission_command(
                admission.operation.clone(),
                Vec::new(),
                AdmissionOperationState::ReadyToDispatch,
                trusted_now_unix_ms,
            )?;
        }
        if admission.operation.state() == AdmissionOperationState::ReadyToDispatch {
            admission.operation = self.apply_admission_command(
                admission.operation.clone(),
                admission.dispatch_launch_attachments(),
                AdmissionOperationState::CapturePending,
                trusted_now_unix_ms,
            )?;
        }
        if admission.operation.state() != AdmissionOperationState::CapturePending {
            return Err(KernelError::DurableAdmission(format!(
                "capture cannot start from state {:?}",
                admission.operation.state()
            )));
        }
        Ok(())
    }

    pub(crate) fn commit_durable_dispatch(
        &self,
        admission: &mut DurableToolAdmission,
        trusted_now_unix_ms: u64,
    ) -> Result<(), KernelError> {
        let runtime = self.durable_runtime()?;
        let _mutation_guard = runtime.lock_mutations()?;
        let trusted_now_unix_ms = runtime.refresh_trusted_time(trusted_now_unix_ms)?;
        if admission.operation.state() == AdmissionOperationState::DispatchCommitted {
            return Ok(());
        }
        let _threshold_fence = self.check_threshold_dispatch(admission, trusted_now_unix_ms)?;
        if admission.operation.binding().kind() == AdmissionOperationKind::GovernedActiveResponse
            && admission.operation.state() == AdmissionOperationState::ApprovalReserved
        {
            admission.operation = self.apply_admission_command(
                admission.operation.clone(),
                Vec::new(),
                AdmissionOperationState::ReadyToDispatch,
                trusted_now_unix_ms,
            )?;
        }
        let required_source = match admission.operation.binding().kind() {
            AdmissionOperationKind::ToolDispatch => AdmissionOperationState::CapturePending,
            AdmissionOperationKind::GovernedActiveResponse => {
                AdmissionOperationState::ReadyToDispatch
            }
            AdmissionOperationKind::GovernedEconomicMutation => {
                return Err(KernelError::DurableAdmission(
                    "economic mutation admission does not use dispatch commitment".to_owned(),
                ));
            }
        };
        if admission.operation.state() != required_source {
            return Err(KernelError::DurableAdmission(format!(
                "dispatch cannot commit from state {:?}; expected {required_source:?}",
                admission.operation.state()
            )));
        }
        admission.operation = self.apply_admission_command(
            admission.operation.clone(),
            Vec::new(),
            AdmissionOperationState::DispatchCommitted,
            trusted_now_unix_ms,
        )?;
        Ok(())
    }

    pub(crate) fn capture_and_commit_durable_dispatch(
        &self,
        admission: &mut DurableToolAdmission,
        capability: &CapabilityToken,
        budget_mutation: &mut PreExecutionBudgetMutation,
        caller_context: Option<&crate::admission_operation::AdmissionCallerDispatchContextV1>,
        trusted_now_unix_ms: u64,
    ) -> Result<(), KernelError> {
        let runtime = self.durable_runtime()?;
        let _mutation_guard = runtime.lock_mutations()?;
        let trusted_now_unix_ms = runtime.refresh_trusted_time(trusted_now_unix_ms)?;
        let charge = budget_mutation.durable_hold_result_mut().ok_or_else(|| {
            KernelError::DurableAdmission(
                "combined dispatch commit requires an authorized budget hold".to_owned(),
            )
        })?;
        let request = BudgetCaptureInvocationRequest {
            capability_id: capability.id.clone(),
            grant_index: charge.grant_index,
            hold_id: charge.budget_hold_id.clone(),
            event_id: charge.capture_invocation_event_id(),
            trusted_time: None,
            // The capture is this owner's mutation. A reservation that outlived
            // the owner that authorized it, such as a caller execution across
            // a restart, is captured under the owner that resumes it.
            authority: Some(runtime.authority()),
        };
        match admission.operation.state() {
            AdmissionOperationState::CapturePending => {
                let _threshold_fence =
                    self.check_threshold_dispatch(admission, trusted_now_unix_ms)?;
                let caller_capture = caller_context
                    .map(|context| {
                        self.claim_admission_recovery(&admission.operation, trusted_now_unix_ms)
                            .map(|lease| (context, lease))
                    })
                    .transpose()?;
                let claim = Self::recovery_claim_request(
                    runtime,
                    &admission.operation,
                    trusted_now_unix_ms,
                )?;
                let capture = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    if let Some((context, recovery_lease)) = caller_capture.as_ref() {
                        runtime.store.capture_caller_invocation_and_commit_dispatch(
                            crate::receipt_store::AdmissionCallerDispatchCapture {
                                operation: &admission.operation,
                                recovery_lease,
                                request,
                                context,
                                active_fence: &runtime.fence,
                                trusted_now_unix_ms,
                            },
                        )
                    } else {
                        runtime
                            .store
                            .claim_and_capture_invocation_and_commit_dispatch(
                                claim,
                                &mut qualified_lease(claim, trusted_now_unix_ms),
                                &admission.operation,
                                request,
                                &runtime.fence,
                                trusted_now_unix_ms,
                            )
                    }
                }))
                .map_err(|_| {
                    KernelError::DurableAdmission(
                        "dispatch capture callback panicked; commitment is unconfirmed".into(),
                    )
                })?
                .map_err(|error| KernelError::DurableAdmission(error.to_string()))?;
                admission.operation = capture.operation;
                let mutation = match capture.decision {
                    crate::budget_store::BudgetInvocationCaptureDecision::Captured(mutation)
                    | crate::budget_store::BudgetInvocationCaptureDecision::AlreadyCaptured(
                        mutation,
                    ) => mutation,
                };
                charge.invocation_capture = Some(Box::new(mutation));
            }
            AdmissionOperationState::DispatchCommitted => {}
            state => {
                return Err(KernelError::DurableAdmission(format!(
                    "combined dispatch capture cannot resume from state {state:?}"
                )));
            }
        }
        Ok(())
    }

    pub(super) fn apply_admission_command(
        &self,
        operation: AdmissionOperationV1,
        attachments: Vec<AdmissionAttachment>,
        next_state: AdmissionOperationState,
        trusted_now_unix_ms: u64,
    ) -> Result<AdmissionOperationV1, KernelError> {
        let runtime = self.durable_runtime()?;
        runtime
            .store
            .claim_and_apply(
                Self::recovery_claim_request(runtime, &operation, trusted_now_unix_ms)?,
                trusted_now_unix_ms,
                ClaimedTransition {
                    attachments,
                    next_state,
                },
            )
            .map(|result| result.into_operation())
            .map_err(durable_store_error)
    }

    pub(super) fn refresh_admission_trusted_time(
        &self,
        requested_unix_ms: u64,
    ) -> Result<u64, KernelError> {
        Ok(self
            .durable_runtime()?
            .refresh_trusted_time(requested_unix_ms)?)
    }

    fn durable_runtime(&self) -> Result<&DurableAdmissionRuntime, KernelError> {
        self.durable_admission_runtime.as_ref().ok_or_else(|| {
            KernelError::DurableAdmission(
                "qualified admission operation store is unavailable".to_string(),
            )
        })
    }

    fn durable_stream_limits(&self) -> Result<InvocationStreamLimitsV1, KernelError> {
        InvocationStreamLimitsV1::new(
            self.config.max_stream_total_bytes,
            self.config.memory_budget.max_stream_chunks,
            self.config.max_stream_duration_secs,
        )
        .map_err(|error| KernelError::DurableAdmission(error.to_string()))
    }
}

fn admission_digest(
    field: &'static str,
    value: &impl Serialize,
) -> Result<AdmissionDigest, KernelError> {
    let canonical = canonical_json_bytes(value)
        .map_err(|error| KernelError::DurableAdmission(format!("{field}: {error}")))?;
    AdmissionDigest::try_new(field, sha256_hex(&canonical)).map_err(KernelError::from)
}

fn invocation_output_to_server_output(output: &InvocationOutputV1) -> ToolServerOutput {
    let stream = |chunks: &[serde_json::Value]| ToolCallStream {
        chunks: chunks
            .iter()
            .cloned()
            .map(|data| ToolCallChunk { data })
            .collect(),
    };
    match output {
        InvocationOutputV1::Value { value } => ToolServerOutput::Value(value.clone()),
        InvocationOutputV1::CompleteStream { chunks } => {
            ToolServerOutput::Stream(ToolServerStreamResult::Complete(stream(chunks)))
        }
        InvocationOutputV1::IncompleteStream { chunks, reason } => {
            ToolServerOutput::Stream(ToolServerStreamResult::Incomplete {
                stream: stream(chunks),
                reason: reason.clone(),
            })
        }
    }
}

fn durable_store_error(
    error: crate::admission_operation::AdmissionOperationStoreError,
) -> KernelError {
    match error {
        crate::admission_operation::AdmissionOperationStoreError::KernelStopped => {
            KernelError::OutputWithheld
        }
        error => KernelError::AdmissionRecovery(Box::new(
            crate::admission_operation::AdmissionRecoveryError::Store(error),
        )),
    }
}

fn durable_outcome_store_error(error: ToolOutcomeStoreError) -> KernelError {
    KernelError::AdmissionRecovery(Box::new(
        crate::admission_operation::AdmissionRecoveryError::Outcome(error),
    ))
}

fn tool_outcome_error(error: crate::tool_outcome::ToolOutcomeError) -> KernelError {
    KernelError::DurableAdmission(error.to_string())
}
