#[path = "support/receipt_trust.rs"]
mod receipt_trust;
#[path = "support/role_authorities.rs"]
mod role_authorities;
use receipt_trust::receipt_trust;
use role_authorities::role_authorities;

use std::error::Error;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use chio_core::capability::{
    attenuation::scope_hash,
    scope::{ChioScope, MonetaryAmount, Operation, ToolGrant},
    token::CapabilityToken,
};
use chio_core::crypto::{sha256_hex, AuthorityRole, Keypair};
use chio_core::receipt::body::ChioReceipt;
use chio_kernel::admission_operation::DurableAdmissionMode;
use chio_kernel::settlement_observer::{run_observer, SettlementObserverStatus};
use chio_kernel::test_support::RetainedTestOrigins;
use chio_kernel::{
    ChioKernel, KernelConfig, KernelError, NestedFlowBridge, PaymentAdapter, PaymentAuthorization,
    PaymentAuthorizationState, PaymentAuthorizeRequest, PaymentError, PaymentRailMode,
    PaymentResult, RailSettlementStatus, ReceiptStore, ToolCallRequest, ToolInvocationCost,
    ToolServerConnection, Verdict, DEFAULT_MAX_STREAM_DURATION_SECS,
    DEFAULT_MAX_STREAM_TOTAL_BYTES,
};
use chio_settle::{
    RetryPolicy, SettlementAttemptClaim, SettlementHook, SettlementHookError,
    SettlementObservation, SettlementOutcome, SettlementOutcomeStore, SettlementRoute,
    SettlementRouteError, SettlementRoutingInput, SettlementStoreBinding,
};
use chio_store_sqlite::{SqliteAuthorityStore, SqliteReceiptStore, SqliteSettlementOutcomeStore};

struct EchoServer;

struct ReversibleTestPaymentAdapter;

impl PaymentAdapter for ReversibleTestPaymentAdapter {
    fn egress_allowance_digest(&self) -> &str {
        chio_kernel::payment::EMPTY_PRIVATE_NETWORK_ALLOWANCE_DIGEST
    }

    fn rail_id(&self) -> &'static str {
        "settlement-routing-sqlite-test"
    }

    fn rail_mode(&self) -> Option<PaymentRailMode> {
        Some(PaymentRailMode::ReversibleHold)
    }

    fn authorize(
        &self,
        request: &PaymentAuthorizeRequest,
    ) -> Result<PaymentAuthorization, PaymentError> {
        Ok(PaymentAuthorization {
            authorization_id: format!("authorization:{}", request.reference),
            state: PaymentAuthorizationState::Held,
            metadata: serde_json::json!({}),
        })
    }

    fn capture(
        &self,
        authorization_id: &str,
        _amount_units: u64,
        _currency: &str,
        _reference: &str,
    ) -> Result<PaymentResult, PaymentError> {
        Ok(PaymentResult {
            transaction_id: authorization_id.to_owned(),
            settlement_status: RailSettlementStatus::Settled,
            metadata: serde_json::json!({}),
        })
    }

    fn release(
        &self,
        authorization_id: &str,
        _reference: &str,
    ) -> Result<PaymentResult, PaymentError> {
        Ok(PaymentResult {
            transaction_id: format!("release:{authorization_id}"),
            settlement_status: RailSettlementStatus::Released,
            metadata: serde_json::json!({}),
        })
    }

    fn refund(
        &self,
        transaction_id: &str,
        _amount_units: u64,
        _currency: &str,
        _reference: &str,
    ) -> Result<PaymentResult, PaymentError> {
        Ok(PaymentResult {
            transaction_id: transaction_id.to_owned(),
            settlement_status: RailSettlementStatus::Refunded,
            metadata: serde_json::json!({}),
        })
    }

    fn replayed_authorization_metadata(&self, _: &str) -> Result<serde_json::Value, PaymentError> {
        Ok(serde_json::json!({}))
    }
}

#[async_trait::async_trait]
impl ToolServerConnection for EchoServer {
    fn server_id(&self) -> &str {
        "settlement"
    }

    fn tool_names(&self) -> Vec<String> {
        vec!["charge".to_string()]
    }

    async fn invoke(
        &self,
        _tool_name: &str,
        arguments: serde_json::Value,
        _nested_flow_bridge: Option<&mut dyn NestedFlowBridge>,
    ) -> Result<serde_json::Value, KernelError> {
        Ok(arguments)
    }

    async fn invoke_with_cost(
        &self,
        tool_name: &str,
        arguments: serde_json::Value,
        bridge: Option<&mut dyn NestedFlowBridge>,
    ) -> Result<(serde_json::Value, Option<ToolInvocationCost>), KernelError> {
        let output = self.invoke(tool_name, arguments, bridge).await?;
        Ok((
            output,
            Some(ToolInvocationCost {
                units: 100,
                currency: "USD".to_owned(),
                breakdown: None,
            }),
        ))
    }
}

#[derive(Clone, Copy)]
enum CrashMode {
    BeforeClaim,
    AfterClaim,
    AfterHook,
}

struct CrashOutcomeStore {
    inner: Arc<SqliteSettlementOutcomeStore>,
    mode: CrashMode,
    claimed: Mutex<Option<SettlementAttemptClaim>>,
}

impl CrashOutcomeStore {
    fn new(inner: Arc<SqliteSettlementOutcomeStore>, mode: CrashMode) -> Arc<Self> {
        Arc::new(Self {
            inner,
            mode,
            claimed: Mutex::new(None),
        })
    }

    fn captured_claim(&self) -> Result<SettlementAttemptClaim, Box<dyn Error>> {
        self.claimed
            .lock()
            .map_err(|_| std::io::Error::other("claim lock poisoned"))?
            .clone()
            .ok_or_else(|| std::io::Error::other("claim was not captured").into())
    }
}

impl SettlementOutcomeStore for CrashOutcomeStore {
    fn settlement_store_binding(&self) -> SettlementStoreBinding {
        self.inner.settlement_store_binding()
    }

    fn claim_receipt(
        &self,
        receipt_id: &str,
        worker_id: &str,
        now_ms: u64,
        lease_ms: u64,
    ) -> Result<Option<SettlementAttemptClaim>, SettlementRouteError> {
        if matches!(self.mode, CrashMode::BeforeClaim) {
            return Err(SettlementRouteError::Backend {
                detail: "simulated crash before claim".to_string(),
            });
        }
        let claim = self
            .inner
            .claim_receipt(receipt_id, worker_id, now_ms, lease_ms)?;
        if let Some(claim) = claim.as_ref() {
            *self
                .claimed
                .lock()
                .map_err(|_| SettlementRouteError::Backend {
                    detail: "claim lock poisoned".to_string(),
                })? = Some(claim.clone());
        }
        if matches!(self.mode, CrashMode::AfterClaim) {
            return Ok(None);
        }
        Ok(claim)
    }

    fn claim_due(
        &self,
        worker_id: &str,
        now_ms: u64,
        lease_ms: u64,
        limit: usize,
    ) -> Result<Vec<SettlementAttemptClaim>, SettlementRouteError> {
        self.inner.claim_due(worker_id, now_ms, lease_ms, limit)
    }

    fn record_claimed_outcome(
        &self,
        _claim: &SettlementAttemptClaim,
        _outcome: &SettlementRoutingInput,
        _policy: RetryPolicy,
        _observed_at_ms: u64,
    ) -> Result<SettlementRoute, SettlementRouteError> {
        Err(SettlementRouteError::Backend {
            detail: "simulated crash after hook".to_string(),
        })
    }
}

#[derive(Default)]
struct AcceptingHook {
    calls: AtomicUsize,
}

impl SettlementHook for AcceptingHook {
    fn observe(
        &self,
        _observation: &SettlementObservation,
        _idempotency_key: &chio_settle::SettlementIdempotencyKey,
    ) -> Result<SettlementOutcome, SettlementHookError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(SettlementOutcome::accepted("accepted"))
    }
}

/// The kernel's Receipt key. The receipt store and the settlement observer
/// pin it independently of any receipt.
fn receipt_keypair() -> Keypair {
    Keypair::from_seed(&[0x52; 32])
}

fn kernel_config() -> Result<KernelConfig, KernelError> {
    let internal = |error: &dyn std::fmt::Display| KernelError::Internal(error.to_string());
    let authorities = role_authorities(receipt_keypair()).map_err(|error| internal(&error))?;
    // The test pins its own issuance policy as the Capability slot's root.
    let issuer = authorities
        .key_id(AuthorityRole::Capability)
        .ok_or_else(|| internal(&"Capability slot"))?;
    let root = scope_hash(&scope()).map_err(|error| internal(&error))?;
    Ok(KernelConfig {
        authorities,
        verify_only_keys: Default::default(),
        capability_issuers: Default::default(),
        capability_trust_roots: [(issuer, root)].into(),
        max_delegation_depth: 5,
        policy_hash: sha256_hex(b"settlement-routing-sqlite-test-policy"),
        allow_sampling: false,
        allow_sampling_tool_use: false,
        allow_elicitation: false,
        max_stream_duration_secs: DEFAULT_MAX_STREAM_DURATION_SECS,
        max_stream_total_bytes: DEFAULT_MAX_STREAM_TOTAL_BYTES,
        require_web3_evidence: false,
        allow_ephemeral_receipt_log: false,
        allow_ephemeral_revocation_store: true,
        checkpoint_batch_size: 0,
        retention_config: None,
        memory_budget: chio_kernel::MemoryBudgetConfig::defaults(),
        deadlines: chio_kernel::HotPathDeadlineConfig::default(),
    })
}

fn scope() -> ChioScope {
    ChioScope {
        grants: vec![ToolGrant {
            server_id: "settlement".to_string(),
            tool_name: "charge".to_string(),
            operations: vec![Operation::Invoke],
            constraints: Vec::new(),
            max_invocations: None,
            max_cost_per_invocation: Some(MonetaryAmount {
                units: 100,
                currency: "USD".to_owned(),
            }),
            max_total_cost: Some(MonetaryAmount {
                units: 1000,
                currency: "USD".to_owned(),
            }),
            dpop_required: None,
        }],
        ..ChioScope::default()
    }
}

fn request(request_id: &str, capability: &CapabilityToken) -> ToolCallRequest {
    ToolCallRequest {
        request_id: request_id.to_string(),
        capability: capability.clone(),
        tool_name: "charge".to_string(),
        server_id: "settlement".to_string(),
        agent_id: capability.subject.to_hex(),
        arguments: serde_json::json!({ "units": 100 }),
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

fn kernel(
    receipts: &Arc<SqliteReceiptStore>,
    outcomes: Arc<dyn SettlementOutcomeStore>,
    hook: Arc<dyn SettlementHook>,
    authority: &SqliteAuthorityStore,
    origins: &Arc<RetainedTestOrigins>,
) -> Result<(ChioKernel, CapabilityToken), KernelError> {
    let (mut kernel, capability) = unsettled_kernel(receipts, authority, origins)?;
    kernel.set_settlement_observer_runtime(
        hook,
        outcomes,
        RetryPolicy::default(),
        chio_kernel::SettlementDrainTrust::from(receipt_keypair().public_key()),
    )?;
    Ok((kernel, capability))
}

fn unsettled_kernel(
    receipts: &Arc<SqliteReceiptStore>,
    authority: &SqliteAuthorityStore,
    origins: &Arc<RetainedTestOrigins>,
) -> Result<(ChioKernel, CapabilityToken), KernelError> {
    let mut kernel =
        ChioKernel::new_with_clock(kernel_config()?, chio_test_support::clock::clock())
            .map_err(|error| KernelError::Internal(error.to_string()))?;
    kernel
        .configure_durable_admission(DurableAdmissionMode::Monetary, false)
        .map_err(KernelError::from)?;
    kernel.set_durable_admission_store(
        Arc::new(authority.admission_operation_store()),
        Arc::new(authority.tool_outcome_store()),
        authority.mutation_fence(),
        origins.clone(),
        origins.clone(),
    )?;
    kernel.set_budget_store_handle(Arc::new(authority.budget_store()));
    kernel.set_payment_adapter(Box::new(ReversibleTestPaymentAdapter));
    kernel.register_tool_server(Box::new(EchoServer));
    let capability = kernel.issue_capability(&Keypair::generate().public_key(), scope(), 300)?;
    let receipt_store: Arc<dyn ReceiptStore> = receipts.clone();
    kernel.set_receipt_store_handle(receipt_store)?;
    Ok((kernel, capability))
}

fn execute(
    kernel: &ChioKernel,
    capability: &CapabilityToken,
    request_id: &str,
) -> Result<ChioReceipt, KernelError> {
    let response = kernel.evaluate_tool_call_blocking(&request(request_id, capability))?;
    assert_eq!(response.verdict, Verdict::Allow, "{:?}", response.reason);
    Ok(response.receipt)
}

fn recover_accepted(
    outcomes: &SqliteSettlementOutcomeStore,
    hook: &Arc<AcceptingHook>,
    receipt: &ChioReceipt,
    claim: &SettlementAttemptClaim,
    observed_at_ms: u64,
) -> Result<SettlementRoute, Box<dyn Error>> {
    let hook_handle: Arc<dyn SettlementHook> = hook.clone();
    let receipt_key = receipt_keypair().public_key();
    let status = run_observer(
        Some(&hook_handle),
        receipt,
        std::slice::from_ref(&receipt_key),
        &chio_settle::SettlementIdempotencyKey {
            receipt_id: claim.receipt_id.clone(),
            row_version: claim.row_version,
        },
    );
    assert!(matches!(
        status,
        SettlementObserverStatus::Observed {
            outcome: SettlementOutcome::Accepted { .. }
        }
    ));
    Ok(outcomes.record_claimed_outcome(
        claim,
        &SettlementRoutingInput::Accepted,
        RetryPolicy::default(),
        observed_at_ms,
    )?)
}

fn simulate_crash(
    store: &Arc<CrashOutcomeStore>,
    hook: &Arc<AcceptingHook>,
    receipt: &ChioReceipt,
    mode: CrashMode,
    now_ms: u64,
) -> Result<(), Box<dyn Error>> {
    let claim = store.claim_receipt(&receipt.id, "crashing-worker", now_ms, 1_000);
    match mode {
        CrashMode::BeforeClaim => {
            assert!(matches!(claim, Err(SettlementRouteError::Backend { .. })));
        }
        CrashMode::AfterClaim => {
            assert!(claim?.is_none());
        }
        CrashMode::AfterHook => {
            let claim =
                claim?.ok_or_else(|| std::io::Error::other("settlement work was not claimable"))?;
            let hook_handle: Arc<dyn SettlementHook> = hook.clone();
            let receipt_key = receipt_keypair().public_key();
            let status = run_observer(
                Some(&hook_handle),
                receipt,
                std::slice::from_ref(&receipt_key),
                &chio_settle::SettlementIdempotencyKey {
                    receipt_id: claim.receipt_id.clone(),
                    row_version: claim.row_version,
                },
            );
            assert!(matches!(
                status,
                SettlementObserverStatus::Observed {
                    outcome: SettlementOutcome::Accepted { .. }
                }
            ));
            assert!(matches!(
                store.record_claimed_outcome(
                    &claim,
                    &SettlementRoutingInput::Accepted,
                    RetryPolicy::default(),
                    now_ms,
                ),
                Err(SettlementRouteError::Backend { .. })
            ));
        }
    }
    Ok(())
}

fn exercise_crash_mode(
    receipts: &Arc<SqliteReceiptStore>,
    outcomes: &Arc<SqliteSettlementOutcomeStore>,
    authority: &SqliteAuthorityStore,
    origins: &Arc<RetainedTestOrigins>,
    mode: CrashMode,
    label: &str,
    initial_hook_calls: usize,
) -> Result<(), Box<dyn Error>> {
    const CRASH_NOW_MS: u64 = 3_000_000_000_000;
    const RECOVERY_NOW_MS: u64 = 4_000_000_000_000;

    let crash_store = CrashOutcomeStore::new(Arc::clone(outcomes), mode);
    let hook = Arc::new(AcceptingHook::default());
    let outcome_handle: Arc<dyn SettlementOutcomeStore> = crash_store.clone();
    let hook_handle: Arc<dyn SettlementHook> = hook.clone();
    let (kernel, capability) = kernel(receipts, outcome_handle, hook_handle, authority, origins)?;
    let receipt = execute(&kernel, &capability, label)?;
    simulate_crash(&crash_store, &hook, &receipt, mode, CRASH_NOW_MS)?;

    assert_eq!(hook.calls.load(Ordering::SeqCst), initial_hook_calls);
    assert!(receipts.load_chio_receipt(&receipt.id)?.is_some());
    let stale = if matches!(mode, CrashMode::BeforeClaim) {
        None
    } else {
        Some(
            crash_store
                .captured_claim()
                .map_err(|error| std::io::Error::other(format!("{label}: {error}")))?,
        )
    };
    let recovery_now_ms = stale
        .as_ref()
        .map_or(RECOVERY_NOW_MS, |claim| claim.lease_until_ms);
    let recovered = outcomes
        .claim_receipt(
            &receipt.id,
            &format!("recovery-{label}"),
            recovery_now_ms,
            1_000,
        )?
        .ok_or_else(|| std::io::Error::other("settlement work was not reclaimable"))?;
    if let Some(stale) = stale.as_ref() {
        assert!(matches!(
            outcomes.record_claimed_outcome(
                stale,
                &SettlementRoutingInput::Accepted,
                RetryPolicy::default(),
                recovery_now_ms,
            ),
            Err(SettlementRouteError::Conflict { .. })
        ));
    }
    assert_eq!(
        recover_accepted(outcomes, &hook, &receipt, &recovered, recovery_now_ms)?,
        SettlementRoute::NoAction
    );
    assert_eq!(hook.calls.load(Ordering::SeqCst), initial_hook_calls + 1);
    Ok(())
}

#[test]
fn settlement_routing_sqlite_recovery_reclaims_work_and_rejects_stale_claims(
) -> Result<(), Box<dyn Error>> {
    let root = tempfile::tempdir()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700))?;
    }
    let path = root.path().join("receipts.sqlite3");
    let authority_path = root.path().join("authority.sqlite3");
    let lock_root = root.path().join("locks");
    std::fs::create_dir(&lock_root)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&lock_root, std::fs::Permissions::from_mode(0o700))?;
    }
    SqliteAuthorityStore::provision(&authority_path, &lock_root)?;
    let origins = RetainedTestOrigins::new();
    let authority = open_authority(&authority_path, &lock_root, &origins)?;
    let receipts = Arc::new(SqliteReceiptStore::open(
        &path,
        receipt_trust(receipt_keypair().public_key())?,
    )?);
    let outcomes = Arc::new(SqliteSettlementOutcomeStore::open_alongside(&receipts)?);

    exercise_crash_mode(
        &receipts,
        &outcomes,
        &authority,
        &origins,
        CrashMode::BeforeClaim,
        "before-claim",
        0,
    )?;
    exercise_crash_mode(
        &receipts,
        &outcomes,
        &authority,
        &origins,
        CrashMode::AfterClaim,
        "after-claim",
        0,
    )?;
    exercise_crash_mode(
        &receipts,
        &outcomes,
        &authority,
        &origins,
        CrashMode::AfterHook,
        "after-hook",
        1,
    )?;

    drop(authority);
    drop(outcomes);
    drop(receipts);
    Ok(())
}

struct SqliteFixture {
    _root: tempfile::TempDir,
    authority: SqliteAuthorityStore,
    origins: Arc<RetainedTestOrigins>,
    receipts: Arc<SqliteReceiptStore>,
    outcomes: Arc<SqliteSettlementOutcomeStore>,
}

/// The store resolves retained originals from the same host custody the
/// kernel enrolls them in.
fn open_authority(
    database: &std::path::Path,
    lock_root: &std::path::Path,
    origins: &Arc<RetainedTestOrigins>,
) -> Result<SqliteAuthorityStore, Box<dyn Error>> {
    Ok(SqliteAuthorityStore::open_serving_with_original_authorities(
        database,
        lock_root,
        chio_test_support::clock::clock(),
        origins.clone(),
    )?)
}

fn sqlite_fixture() -> Result<SqliteFixture, Box<dyn Error>> {
    let root = tempfile::tempdir()?;
    let lock_root = root.path().join("locks");
    std::fs::create_dir(&lock_root)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700))?;
        std::fs::set_permissions(&lock_root, std::fs::Permissions::from_mode(0o700))?;
    }
    let authority_path = root.path().join("authority.sqlite3");
    SqliteAuthorityStore::provision(&authority_path, &lock_root)?;
    let origins = RetainedTestOrigins::new();
    let authority = open_authority(&authority_path, &lock_root, &origins)?;
    let receipts = Arc::new(SqliteReceiptStore::open(
        root.path().join("receipts.sqlite3"),
        receipt_trust(receipt_keypair().public_key())?,
    )?);
    let outcomes = Arc::new(SqliteSettlementOutcomeStore::open_alongside(&receipts)?);
    Ok(SqliteFixture {
        _root: root,
        authority,
        origins,
        receipts,
        outcomes,
    })
}

fn pending_attempts(outcomes: &SqliteSettlementOutcomeStore) -> Result<usize, Box<dyn Error>> {
    Ok(outcomes
        .claim_due("pending-probe", PENDING_PROBE_UNIX_MS, 1_000, 16)?
        .len())
}

const LEDGER_FIXTURE_UNIX_SECS: u64 = 1_900_000_000;
const PENDING_PROBE_UNIX_MS: u64 = (LEDGER_FIXTURE_UNIX_SECS + 86_400) * 1_000;

#[test]
fn settlement_ledger_records_one_reconciliation_for_a_settled_durable_receipt(
) -> Result<(), Box<dyn Error>> {
    let _clock = chio_test_support::clock::scope_unix_secs(LEDGER_FIXTURE_UNIX_SECS);
    let fixture = sqlite_fixture()?;
    let (mut kernel, capability) =
        unsettled_kernel(&fixture.receipts, &fixture.authority, &fixture.origins)?;
    let outcomes: Arc<dyn SettlementOutcomeStore> = fixture.outcomes.clone();
    kernel.install_settlement_ledger(
        outcomes,
        RetryPolicy::default(),
        chio_kernel::SettlementDrainTrust::from(receipt_keypair().public_key()),
    )?;

    let receipt = execute(&kernel, &capability, "ledger-settled")?;

    let financial = receipt
        .financial_metadata()
        .ok_or("settled receipt carries no financial metadata")?;
    assert_eq!(
        financial.settlement_status,
        chio_core::receipt::economics::SettlementStatus::Settled
    );
    let payment_reference = financial
        .payment_reference
        .ok_or("settled receipt carries no payment reference")?;
    assert_eq!(kernel.drain_settlement_attempts(16)?.completed, 1);
    assert_eq!(pending_attempts(&fixture.outcomes)?, 0);
    assert!(!ReceiptStore::record_settlement_reconciliation(
        fixture.receipts.as_ref(),
        &receipt.id,
        chio_kernel::SettlementReconciliationState::Reconciled,
        Some(&payment_reference),
    )?);
    let stored = fixture
        .receipts
        .load_chio_receipt(&receipt.id)?
        .ok_or("settled receipt is not stored")?;
    assert_eq!(
        chio_core::canonical::canonical_json_bytes(&stored)?,
        chio_core::canonical::canonical_json_bytes(&receipt)?
    );
    assert_eq!(kernel.drain_settlement_attempts(16)?.completed, 0);
    Ok(())
}

struct RetryOnceHook {
    calls: AtomicUsize,
}

impl SettlementHook for RetryOnceHook {
    fn observe(
        &self,
        _observation: &SettlementObservation,
        _idempotency_key: &chio_settle::SettlementIdempotencyKey,
    ) -> Result<SettlementOutcome, SettlementHookError> {
        if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
            return Ok(SettlementOutcome::retryable(
                chio_settle::SettlementFailureReason::from_detail(
                    chio_settle::SettlementFailureCode::Rpc,
                    "rail unavailable",
                ),
            ));
        }
        Ok(SettlementOutcome::accepted("accepted-after-retry"))
    }
}

#[test]
fn settlement_drain_reruns_a_retryable_attempt_once_it_is_due() -> Result<(), Box<dyn Error>> {
    let _clock = chio_test_support::clock::scope_unix_secs(LEDGER_FIXTURE_UNIX_SECS);
    let fixture = sqlite_fixture()?;
    let hook = Arc::new(RetryOnceHook {
        calls: AtomicUsize::new(0),
    });
    let hook_handle: Arc<dyn SettlementHook> = hook.clone();
    let outcomes: Arc<dyn SettlementOutcomeStore> = fixture.outcomes.clone();
    let (kernel, capability) =
        kernel(
            &fixture.receipts,
            outcomes,
            hook_handle,
            &fixture.authority,
            &fixture.origins,
        )?;

    execute(&kernel, &capability, "drain-retry")?;
    assert_eq!(hook.calls.load(Ordering::SeqCst), 0);
    assert_eq!(kernel.drain_settlement_attempts(16)?.completed, 1);
    assert_eq!(hook.calls.load(Ordering::SeqCst), 1);
    assert_eq!(kernel.drain_settlement_attempts(16)?.completed, 0);
    assert_eq!(hook.calls.load(Ordering::SeqCst), 1);

    let _due = chio_test_support::clock::scope_unix_secs(LEDGER_FIXTURE_UNIX_SECS + 5);
    assert_eq!(kernel.drain_settlement_attempts(16)?.completed, 1);
    assert_eq!(hook.calls.load(Ordering::SeqCst), 2);
    assert_eq!(pending_attempts(&fixture.outcomes)?, 0);
    assert_eq!(kernel.drain_settlement_attempts(16)?.completed, 0);
    Ok(())
}

#[test]
fn settlement_drain_fails_on_a_completion_write_and_keeps_the_row_for_reclaim(
) -> Result<(), Box<dyn Error>> {
    let _clock = chio_test_support::clock::scope_unix_secs(LEDGER_FIXTURE_UNIX_SECS);
    let fixture = sqlite_fixture()?;
    let failing = CrashOutcomeStore::new(Arc::clone(&fixture.outcomes), CrashMode::AfterHook);
    let hook = Arc::new(AcceptingHook::default());
    let outcome_handle: Arc<dyn SettlementOutcomeStore> = failing.clone();
    let hook_handle: Arc<dyn SettlementHook> = hook.clone();
    let (kernel, capability) = kernel(
        &fixture.receipts,
        outcome_handle,
        hook_handle,
        &fixture.authority,
        &fixture.origins,
    )?;
    let receipt = execute(&kernel, &capability, "drain-completion-failure")?;

    let drained = kernel.drain_settlement_attempts(16);

    assert!(
        matches!(
            &drained,
            Err(KernelError::SettlementDrain(SettlementRouteError::Backend { detail }))
                if detail == "simulated crash after hook"
        ),
        "{drained:?}"
    );
    assert_eq!(hook.calls.load(Ordering::SeqCst), 1);
    let fixture_now_ms = LEDGER_FIXTURE_UNIX_SECS * 1_000;
    assert!(fixture
        .outcomes
        .claim_due("reclaim", fixture_now_ms, 1_000, 16)?
        .is_empty());
    let reclaimed = fixture
        .outcomes
        .claim_due("reclaim", fixture_now_ms + 30_000, 1_000, 16)?;
    assert_eq!(reclaimed.len(), 1);
    assert_eq!(reclaimed[0].receipt_id, receipt.id);
    assert_eq!(reclaimed[0].attempts, 0);
    Ok(())
}
