use super::*;
use chio_core_types::capability::scope::MonetaryAmount;
use chio_core_types::crypto::Keypair;
use chio_kernel::admission_operation::{
    AdmissionOperationId, AdmissionOperationState, AdmissionOperationStore, AdmissionRecoveryError,
    AdmissionRecoveryFailureKind, AdmissionRecoveryPageQuery,
};
use chio_kernel::payment::{
    PaymentAdapter, PaymentAuthorization, PaymentAuthorizationState, PaymentAuthorizeRequest,
    PaymentError, PaymentJournalState, PaymentRailMode, PaymentResult, RailSettlementStatus,
};
use chio_kernel::{
    KernelError, NestedFlowBridge, ToolCallRequest, ToolInvocationCost, ToolServerConnection,
};
use chio_security_types::clock::{Clock, ClockError, ClockReading, MonotonicInstant, UnixMillis};
use chio_test_support::prelude::*;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex as StdMutex;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[path = "admission_maintenance_tests/lifecycle.rs"]
mod lifecycle;
#[path = "admission_maintenance_tests/policy_domain.rs"]
mod policy_domain;

struct ControlledClock {
    initial_ms: u64,
    elapsed_ms: AtomicU64,
    rejected: AtomicBool,
}

impl ControlledClock {
    fn advance_past(&self, deadline: u64) -> TestResult {
        let elapsed = deadline
            .checked_sub(self.initial_ms)
            .and_then(|elapsed| elapsed.checked_add(1))
            .ok_or("fixture deadline is outside its original clock epoch")?;
        self.elapsed_ms.store(elapsed, Ordering::SeqCst);
        Ok(())
    }
}

impl Clock for ControlledClock {
    fn read(&self) -> Result<ClockReading, ClockError> {
        if self.rejected.load(Ordering::SeqCst) {
            return Err(ClockError::Unavailable);
        }
        let elapsed = self.elapsed_ms.load(Ordering::SeqCst);
        Ok(ClockReading::new(
            UnixMillis::new(self.initial_ms + elapsed),
            MonotonicInstant::from_nanos(elapsed * 1_000_000),
        ))
    }
}

#[derive(Default)]
struct RailTrace {
    pending: AtomicBool,
    dispatches: AtomicU64,
    authorizations: StdMutex<Vec<String>>,
    captures: StdMutex<Vec<(String, String, u64, String)>>,
    committed_intents: StdMutex<HashSet<(String, String, u64, String)>>,
    financial_effects: AtomicU64,
    gate: lifecycle::CaptureGate,
}

struct PendingRail(Arc<RailTrace>);

impl PaymentAdapter for PendingRail {
    fn egress_allowance_digest(&self) -> &str {
        chio_kernel::payment::EMPTY_PRIVATE_NETWORK_ALLOWANCE_DIGEST
    }

    fn rail_id(&self) -> &'static str {
        "api-protect-owned-retry-rail"
    }

    fn rail_mode(&self) -> Option<PaymentRailMode> {
        Some(PaymentRailMode::ReversibleHold)
    }

    fn authorize(
        &self,
        request: &PaymentAuthorizeRequest,
    ) -> Result<PaymentAuthorization, PaymentError> {
        self.0
            .authorizations
            .lock()
            .map_err(|_| PaymentError::RailError("fixture lock".into()))?
            .push(request.reference.clone());
        Ok(PaymentAuthorization {
            authorization_id: "original-host-authorization".into(),
            state: PaymentAuthorizationState::Held,
            metadata: serde_json::json!({}),
        })
    }

    fn capture(
        &self,
        authorization_id: &str,
        amount: u64,
        currency: &str,
        reference: &str,
    ) -> Result<PaymentResult, PaymentError> {
        self.0
            .captures
            .lock()
            .map_err(|_| PaymentError::RailError("fixture lock".into()))?
            .push((
                authorization_id.into(),
                reference.into(),
                amount,
                currency.into(),
            ));
        let status = if self.0.pending.load(Ordering::SeqCst) {
            RailSettlementStatus::Pending
        } else {
            self.0.gate.wait()?;
            // The configured fixture rail commits at most one financial effect
            // for this original idempotent intent, even if recovery repeats it.
            if self
                .0
                .committed_intents
                .lock()
                .map_err(|_| PaymentError::RailError("fixture lock".into()))?
                .insert((
                    authorization_id.into(),
                    reference.into(),
                    amount,
                    currency.into(),
                ))
            {
                self.0.financial_effects.fetch_add(1, Ordering::SeqCst);
            }
            RailSettlementStatus::Captured
        };
        Ok(PaymentResult {
            transaction_id: authorization_id.into(),
            settlement_status: status,
            metadata: serde_json::json!({}),
        })
    }

    fn release(
        &self,
        _authorization_id: &str,
        _reference: &str,
    ) -> Result<PaymentResult, PaymentError> {
        Err(PaymentError::Declined(
            "fixture must preserve its original capture intent".into(),
        ))
    }

    fn refund(
        &self,
        _transaction_id: &str,
        _amount: u64,
        _currency: &str,
        _reference: &str,
    ) -> Result<PaymentResult, PaymentError> {
        Err(PaymentError::Declined(
            "fixture must preserve its original capture intent".into(),
        ))
    }

    fn replayed_authorization_metadata(&self, _: &str) -> Result<serde_json::Value, PaymentError> {
        Ok(serde_json::json!({}))
    }
}

struct PaidOutput(Arc<RailTrace>);

#[async_trait::async_trait]
impl ToolServerConnection for PaidOutput {
    fn server_id(&self) -> &str {
        "api-protect-owned-retry-tool"
    }

    fn tool_names(&self) -> Vec<String> {
        vec!["pay".into()]
    }

    async fn invoke(
        &self,
        _tool: &str,
        _arguments: serde_json::Value,
        _bridge: Option<&mut dyn NestedFlowBridge>,
    ) -> Result<serde_json::Value, KernelError> {
        self.0.dispatches.fetch_add(1, Ordering::SeqCst);
        Ok(serde_json::json!({"paid_output": true}))
    }

    async fn invoke_with_cost(
        &self,
        tool: &str,
        arguments: serde_json::Value,
        bridge: Option<&mut dyn NestedFlowBridge>,
    ) -> Result<(serde_json::Value, Option<ToolInvocationCost>), KernelError> {
        Ok((
            self.invoke(tool, arguments, bridge).await?,
            Some(ToolInvocationCost {
                units: 10,
                currency: "USD".into(),
                breakdown: None,
            }),
        ))
    }
}

struct Fixture {
    _directory: tempfile::TempDir,
    database: PathBuf,
    authority: Arc<chio_store_sqlite::SqliteAuthorityStore>,
    state: Arc<ProxyState>,
    source: Arc<ControlledClock>,
    trace: Arc<RailTrace>,
    request: ToolCallRequest,
}

impl Fixture {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        Self::provisioned(None)
    }

    fn provisioned(policy_hash: Option<&str>) -> Result<Self, Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))?;
        }
        let locks = directory.path().join("locks");
        fs::create_dir(&locks)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&locks, fs::Permissions::from_mode(0o700))?;
        }
        chio_store_sqlite::SqliteAuthorityStore::provision(
            directory.path().join("authority.db"),
            &locks,
        )?;
        Self::serve(directory, policy_hash)
    }

    /// Serve the authority provisioned in `directory`; `None` selects the
    /// mediation kernel's default policy digest.
    fn serve(
        directory: tempfile::TempDir,
        policy_hash: Option<&str>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let database = directory.path().join("authority.db");
        let locks = directory.path().join("locks");
        let source = Arc::new(ControlledClock {
            initial_ms: chio_test_support::clock::clock().unix_millis()?.get(),
            elapsed_ms: AtomicU64::new(0),
            rejected: AtomicBool::new(false),
        });
        let clock = clock::ProxyClock::new(source.clone());
        let authority = Arc::new(
            chio_store_sqlite::SqliteAuthorityStore::open_serving_with_clock(
                &database,
                &locks,
                Arc::new(clock.clone()),
            )?,
        );
        let durable = DurableAdmissionStores::serving(
            &authority,
            crate::proxy::test_custody::original_admission_custody(),
        );
        let budget = durable.budget_store.clone();
        let signer = Keypair::from_seed(&[27; 32]);
        let signers = crate::proxy::test_custody::signers_with_capability(&signer);
        let trace = Arc::new(RailTrace::default());
        trace.pending.store(true, Ordering::SeqCst);
        let kernel = build_mediation_kernel(
            &signers,
            super::super::MediationBudget::Durable(durable),
            super::super::mediated::MediationPolicy {
                dpop_replay_authority: None,
                issuers: &[],
                hash: policy_hash,
                receipt_store: Some(Arc::new(authority.admission_operation_store())),
            },
            vec![Box::new(PaidOutput(trace.clone()))],
            Some(Box::new(PendingRail(trace.clone()))),
            Arc::new(clock.clone()),
        )?;
        let subject = Keypair::from_seed(&[28; 32]).public_key();
        let capability = kernel.issue_capability(
            &subject,
            ChioScope {
                grants: vec![ToolGrant {
                    server_id: "api-protect-owned-retry-tool".into(),
                    tool_name: "pay".into(),
                    operations: vec![Operation::Invoke],
                    constraints: vec![],
                    max_invocations: Some(10),
                    max_cost_per_invocation: Some(MonetaryAmount {
                        units: 10,
                        currency: "USD".into(),
                    }),
                    max_total_cost: Some(MonetaryAmount {
                        units: 100,
                        currency: "USD".into(),
                    }),
                    dpop_required: None,
                }],
                ..ChioScope::default()
            },
            3600,
        )?;
        let request = serde_json::from_value(serde_json::json!({
            "request_id": "api-protect-owned-retry-request", "capability": capability,
            "tool_name": "pay", "server_id": "api-protect-owned-retry-tool",
            "agent_id": subject.id().to_hex(), "arguments": {},
        }))?;
        let approvals: Arc<dyn ApprovalStore> = Arc::new(InMemoryApprovalStore::new());
        let contract = default_upstream_egress_contract("http://127.0.0.1:1")?;
        let state = Arc::new(ProxyState {
            clock,
            stop: chio_kernel::stop::StopControl::process_local(),
            evaluator: RequestEvaluator::new_ephemeral_with_approval_store(
                Vec::new(),
                signers.http_authority_signers(),
                "fixture-policy".into(),
                approvals.clone(),
            )
            .test_unwrap(),
            receipt_signers: signers.receipt_signers()?,
            signers,
            upstream: "http://127.0.0.1:1".into(),
            http_client: client_builder_with_contract(&contract).build()?,
            egress_contract: contract,
            approval_admin: ApprovalAdmin::new(approvals),
            approval_config: None,
            receipt_log: Mutex::new(ReceiptLog { receipts: vec![] }),
            tool_receipt_log: Mutex::new(ToolReceiptLog { receipts: vec![] }),
            receipt_store: None,
            revocation_store: None,
            revoked_capability_ids: Mutex::new(HashSet::new()),
            trusted_capability_issuers: Vec::new(),
            sidecar_control_token: None,
            budget_store: Some(budget),
            mediation_hold_capable: true,
            mediation_kernel: Some(Arc::new(Mutex::new(kernel))),
            minted_request_ids: Mutex::new(MintedRequestIdWindow::new(
                chio_kernel::DEFAULT_EXECUTION_NONCE_TTL_SECS,
            )),
            allow_advisory: false,
            receipt_backend: "fixture-joint",
            revocation_backend: "fixture-none",
        });
        Ok(Self {
            _directory: directory,
            database,
            authority,
            state,
            source,
            trace,
            request,
        })
    }

    /// Restart over the same authority, retaining the original request.
    fn reopen(self, policy_hash: Option<&str>) -> Result<Self, Box<dyn std::error::Error>> {
        let Self {
            _directory: directory,
            authority,
            state,
            request,
            ..
        } = self;
        drop(state);
        drop(authority);
        let mut reopened = Self::serve(directory, policy_hash)?;
        reopened.request = request;
        Ok(reopened)
    }

    fn finalizing_operation(&self) -> Result<AdmissionOperationId, Box<dyn std::error::Error>> {
        let connection = rusqlite::Connection::open_with_flags(
            &self.database,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        let id: String = connection.query_row(
            "SELECT operation_id FROM admission_operations WHERE state='finalizing'",
            [],
            |row| row.get(0),
        )?;
        Ok(AdmissionOperationId::from_persisted(id)?)
    }

    fn expire_original_claim(&self, operation: &AdmissionOperationId) -> TestResult {
        let connection = rusqlite::Connection::open_with_flags(
            &self.database,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        let expiry: i64 = connection.query_row(
            "SELECT recovery_expires_at_unix_ms FROM admission_operations WHERE operation_id=?1",
            [operation.as_str()],
            |row| row.get(0),
        )?;
        self.source.advance_past(u64::try_from(expiry)?)
    }
}

impl Fixture {
    async fn prepare_pending(
        &mut self,
    ) -> Result<
        (
            AdmissionOperationId,
            chio_kernel::admission_operation::AdmissionRecoveryStatusV1,
        ),
        Box<dyn std::error::Error>,
    > {
        let kernel = self
            .state
            .mediation_kernel
            .as_ref()
            .ok_or("original kernel")?
            .lock()
            .await;
        let preflight = kernel.evaluate_tool_call(&self.request).await?;
        assert_eq!(
            preflight.verdict,
            chio_kernel::Verdict::Allow,
            "{:?}",
            preflight.reason
        );
        self.request.execution_nonce = Some(*preflight.execution_nonce.ok_or("original nonce")?);
        let error = kernel
            .evaluate_tool_call(&self.request)
            .await
            .err()
            .ok_or("actual pending payment")?;
        assert!(
            matches!(&error, KernelError::AdmissionRecovery(failure) if matches!(failure.as_ref(),
            AdmissionRecoveryError::Item { kind: AdmissionRecoveryFailureKind::PaymentPending, .. })),
            "{error:?}"
        );
        let operation = self.finalizing_operation()?;
        self.expire_original_claim(&operation)?;
        assert_eq!(kernel.reconcile_recoverable_admissions()?, 0);
        drop(kernel);
        let status = self
            .authority
            .admission_operation_store()
            .load_recovery_status(
                &operation,
                &self.authority.mutation_fence(),
                self.state.clock.millis()?,
            )?
            .ok_or("actual pending deferral")?;
        assert!(status.quarantined);
        assert_eq!(self.trace.dispatches.load(Ordering::SeqCst), 1);
        Ok((operation, status))
    }
}

#[tokio::test]
async fn admission_host_retry_pending_payment_completes_without_new_request() -> TestResult {
    let mut fixture = Fixture::new()?;
    let operation_id;
    {
        let kernel = fixture
            .state
            .mediation_kernel
            .as_ref()
            .ok_or("original kernel")?
            .lock()
            .await;
        let preflight = kernel.evaluate_tool_call(&fixture.request).await?;
        assert_eq!(
            preflight.verdict,
            chio_kernel::Verdict::Allow,
            "{:?}",
            preflight.reason
        );
        assert_eq!(fixture.trace.dispatches.load(Ordering::SeqCst), 0);
        fixture.request.execution_nonce = Some(
            *preflight
                .execution_nonce
                .ok_or("original signed execution nonce")?,
        );
        let pending = kernel.evaluate_tool_call(&fixture.request).await;
        let error = pending
            .err()
            .ok_or("original pending payment must remain unsettled")?;
        assert!(
            matches!(&error,
            KernelError::AdmissionRecovery(failure) if matches!(failure.as_ref(),
                AdmissionRecoveryError::Item { kind: AdmissionRecoveryFailureKind::PaymentPending, .. }
            )),
            "{error:?}"
        );
        operation_id = fixture.finalizing_operation()?;
        assert_eq!(fixture.trace.dispatches.load(Ordering::SeqCst), 1);
        // The original same-fence coordinator still owns its persisted claim.
        // Recovery may inspect it only after this real claim expires.
        fixture.expire_original_claim(&operation_id)?;
        let candidate_page = fixture
            .authority
            .admission_operation_store()
            .recovery_page(AdmissionRecoveryPageQuery {
                not_after_unix_ms: fixture.state.clock.millis()?,
                candidate_limit: 16,
                after_operation_id: None,
                fence: &fixture.authority.mutation_fence(),
            })?;
        assert!(
            candidate_page
                .operations
                .iter()
                .any(|operation| operation.binding().operation_id() == &operation_id),
            "the actual expired original claim must be eligible before setup recovery"
        );
        assert_eq!(kernel.reconcile_recoverable_admissions()?, 0);
    }
    let store = fixture.authority.admission_operation_store();
    let fence = fixture.authority.mutation_fence();
    let now = fixture.state.clock.millis()?;
    let marker = store
        .load_recovery_status(&operation_id, &fence, now)?
        .ok_or("pending deferral")?;
    assert!(marker.quarantined);
    let operation = store
        .load_by_operation_id(&operation_id)?
        .ok_or("original operation")?;
    assert_eq!(operation.state(), AdmissionOperationState::Finalizing);
    let journal = store
        .load_payment_journal(operation_id.as_str(), &fence)?
        .ok_or("original payment intent")?;
    assert_eq!(journal.state, PaymentJournalState::Settling);
    assert_eq!(journal.settle_amount_units, Some(10));
    {
        use chio_kernel::tool_outcome::{
            PostReturnEvaluationStateV1, ResolvedToolOutcomeV1, ToolOutcomeStore,
        };
        let outcomes = fixture.authority.tool_outcome_store();
        let raw = outcomes
            .load_raw_invocation_by_operation(&operation_id)?
            .ok_or("actual original raw return")?;
        assert!(
            !raw.requires_security_release()?,
            "the genuine local fixture requires no missing release owner"
        );
        let outcome = outcomes
            .lookup_by_operation(&operation_id)?
            .ok_or("actual original outcome")?;
        let evaluation = outcomes
            .lookup_post_return_evaluation(&operation_id)?
            .ok_or("actual resolved evaluation")?;
        outcome.validate_against(&operation)?;
        evaluation.validate_against(&operation, &outcome)?;
        assert!(matches!(
            outcome.disposition(),
            ResolvedToolOutcomeV1::Resolved { .. }
        ));
        assert!(matches!(
            evaluation.state(),
            PostReturnEvaluationStateV1::Resolved { .. }
        ));
        let canonical_status_digest = chio_core_types::sha256_hex(
            &chio_core_types::canonical::canonical_json_bytes(&marker)?,
        );
        let connection = rusqlite::Connection::open_with_flags(
            &fixture.database,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        let (latest_kind, latest_digest, status_digest, finalization_digest, evaluation_digest, latest_non_recovery):
            (String, String, String, String, String, Option<String>) = connection.query_row(
                "SELECT c.mutation_kind, c.participant_digest, d.status_digest,
                        o.participant_digest, e.participant_digest,
                        (SELECT participant_digest FROM admission_operation_commits
                         WHERE operation_id=c.operation_id AND participant_digest IS NOT NULL
                           AND mutation_kind NOT IN ('recovery_deferred','recovery_deferral_cleared')
                         ORDER BY commit_sequence DESC LIMIT 1)
                 FROM admission_operation_commits c
                 JOIN admission_operation_recovery_deferrals d USING(operation_id)
                 JOIN tool_outcomes o USING(operation_id)
                 JOIN post_return_evaluations e USING(operation_id)
                 WHERE c.operation_id=?1 AND c.participant_digest IS NOT NULL
                 ORDER BY c.commit_sequence DESC LIMIT 1",
                [operation_id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?)),
            )?;
        // These source preconditions compare actual producer commitments. Do
        // not render identifiers, digests or retained payload on failure.
        assert!(latest_kind == "recovery_deferred");
        assert!(status_digest == canonical_status_digest);
        assert!(latest_digest == canonical_status_digest);
        assert!(finalization_digest == evaluation_digest);
        assert!(latest_digest != finalization_digest);
        assert!(latest_non_recovery.as_deref() == Some(finalization_digest.as_str()));
    }
    let captures_before = fixture
        .trace
        .captures
        .lock()
        .map_err(|_| "trace lock")?
        .len();
    assert!(captures_before >= 1);
    fixture
        .source
        .advance_past(marker.deferral.retry_not_before_unix_ms)?;
    fixture.trace.pending.store(false, Ordering::SeqCst);
    let controller = Arc::new(ShutdownController::manual());
    let mut owner = AdmissionMaintenance::spawn(
        fixture
            .state
            .mediation_kernel
            .as_ref()
            .ok_or("original kernel")?
            .clone(),
        true,
        controller,
        Duration::from_millis(10),
    )?;
    let control = owner.control();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while control.health().recovered == 0 && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    owner.stop_and_join(Duration::from_secs(1)).await;
    assert!(control.health().worker_joined);
    let now = fixture.state.clock.millis()?;
    let marker = store
        .load_recovery_status(&operation_id, &fence, now)?
        .ok_or("retained recovery history")?;
    assert!(
        !marker.quarantined,
        "the owned host tick must retry due money without a new tool request"
    );
    assert!(marker.deferral.attempt_count >= 1);
    assert_eq!(
        store
            .load_by_operation_id(&operation_id)?
            .ok_or("recovered operation")?
            .state(),
        AdmissionOperationState::Completed
    );
    assert_eq!(fixture.trace.dispatches.load(Ordering::SeqCst), 1);
    let authorizations = fixture
        .trace
        .authorizations
        .lock()
        .map_err(|_| "trace lock")?;
    assert_eq!(authorizations.as_slice(), [operation_id.as_str()]);
    let captures = fixture.trace.captures.lock().map_err(|_| "trace lock")?;
    assert!(captures.len() > captures_before);
    assert!(captures.iter().all(|entry| entry
        == &(
            "original-host-authorization".into(),
            operation_id.as_str().into(),
            10,
            "USD".into()
        )));
    assert_eq!(fixture.trace.financial_effects.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test]
async fn admission_host_settlement_drain_failure_fails_the_tick() -> TestResult {
    let directory = tempfile::tempdir()?;
    let database = directory.path().join("receipts.db");
    let receipts = Arc::new(chio_store_sqlite::SqliteReceiptStore::open(
        &database,
        crate::proxy::test_custody::signers().receipt_trust()?,
    )?);
    let outcomes = chio_store_sqlite::SqliteSettlementOutcomeStore::open_alongside(&receipts)?;
    let clock = chio_test_support::clock::clock();
    let mut kernel = build_mediation_kernel(
        &crate::proxy::test_custody::signers_with_capability(&Keypair::from_seed(&[29; 32])),
        super::super::MediationBudget::Configured(Arc::new(
            chio_kernel::InMemoryBudgetStore::with_clock(clock.clone()),
        )),
        super::super::mediated::MediationPolicy {
            dpop_replay_authority: None,
            issuers: &[],
            hash: None,
            receipt_store: Some(receipts.clone() as Arc<dyn chio_kernel::ReceiptStore>),
        },
        Vec::new(),
        None,
        clock,
    )?;
    kernel.install_settlement_ledger(
        Arc::new(outcomes),
        Default::default(),
        chio_kernel::SettlementDrainTrust::from(crate::proxy::test_custody::pin(
            crate::proxy::test_custody::RECEIPT,
        )),
    )?;
    rusqlite::Connection::open(&database)?.execute_batch("DROP TABLE settle_attempts")?;
    let controller = Arc::new(ShutdownController::manual());
    let mut owner = AdmissionMaintenance::spawn(
        Arc::new(Mutex::new(kernel)),
        false,
        controller.clone(),
        Duration::from_millis(10),
    )?;
    let control = owner.control();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !controller.is_shutdown() && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    owner.stop_and_join(Duration::from_secs(1)).await;

    let health = control.health();
    assert_eq!(
        health.lifecycle,
        crate::proxy::state::admission_maintenance::MaintenanceLifecycle::Failed
    );
    assert_eq!(health.ticks_completed, 0);
    assert_eq!(health.settlement_drained, 0);
    assert_eq!(
        health.last_error_code.as_deref(),
        Some("CHIO-KERNEL-SETTLEMENT-DRAIN")
    );
    let failure = control.failure().ok_or("drain failure was not retained")?;
    assert!(
        matches!(failure.as_ref(), KernelError::SettlementDrain(_)),
        "{failure:?}"
    );
    Ok(())
}
