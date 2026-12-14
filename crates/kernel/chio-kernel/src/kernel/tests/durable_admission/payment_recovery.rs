use super::*;
use std::sync::{Arc, Mutex};

use crate::kernel::admission_coordinator::TestAdmissionEnrollment;
use crate::kernel::authorities::KernelAuthoritySnapshot;
use chio_core_types::crypto::AuthorityRole;
use chio_kernel_core::VerifiedCapability;

struct PaymentOrigin {
    snapshot: Arc<KernelAuthoritySnapshot>,
    policy: ChioScope,
    subject: PublicKey,
    enrollment: Arc<TestAdmissionEnrollment>,
}

fn payment_config(policy: &ChioScope) -> Result<KernelConfig, Box<dyn std::error::Error>> {
    let mut config = make_config();
    config.policy_hash = sha256_hex(b"durable-admission-test-policy");
    let issuer = config
        .authorities
        .key_id(AuthorityRole::Capability)
        .ok_or("Capability slot")?;
    assert!(config
        .capability_trust_roots
        .insert(issuer, scope_hash(policy)?)
        .is_none());
    Ok(config)
}

impl PaymentOrigin {
    fn install(
        kernel: &mut ChioKernel,
        store: &Arc<TestAdmissionOperationStore>,
        fence: StoreMutationFence,
        policy: ChioScope,
        enrollment: Arc<TestAdmissionEnrollment>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let snapshot = kernel.authority_snapshot();
        kernel.set_durable_admission_store(
            store.clone(),
            store.clone(),
            fence,
            enrollment.clone(),
            enrollment.clone(),
        )?;
        kernel.set_budget_store_handle(store.budget_store());
        Ok(Self {
            snapshot,
            policy,
            subject: make_keypair().public_key(),
            enrollment,
        })
    }

    fn request(&self, kernel: &ChioKernel, name: &str) -> Result<ToolCallRequest, KernelError> {
        let capability = kernel.issue_capability(&self.subject, self.policy.clone(), 300)?;
        Ok(make_request_with_arguments(
            name,
            &capability,
            "mutate",
            "durable-server",
            serde_json::json!({"record":"ledger-7","value":"settled"}),
        ))
    }

    fn verify(
        &self,
        kernel: &ChioKernel,
        request: &ToolCallRequest,
    ) -> Result<VerifiedCapability, KernelError> {
        let verified = kernel
            .verify_capability_full_pre_admit(
                &self.snapshot,
                &request.capability,
                None,
                kernel.read_authority_time()?.as_secs(),
            )
            .map_err(KernelError::DurableAdmission)?;
        assert_eq!(verified.subject(), self.subject.id());
        assert!(verified.matches_verified_token_body(&request.capability));
        Ok(verified)
    }

    fn enroll_paid(
        &self,
        kernel: &ChioKernel,
        request: &ToolCallRequest,
    ) -> Result<VerifiedCapability, KernelError> {
        let verified = self.verify(kernel, request)?;
        self.enrollment.enroll_budgeted_local(
            kernel,
            self.snapshot.clone(),
            &self.policy,
            request,
            &verified,
            &self.subject,
            true,
        )?;
        Ok(verified)
    }

    fn paid_evaluation<'a>(
        &'a self,
        kernel: &'a ChioKernel,
        request: &'a ToolCallRequest,
    ) -> Result<crate::OriginalEvaluationAuthority<'a>, KernelError> {
        crate::OriginalEvaluationAuthority::for_test_budgeted_evaluation(
            kernel,
            &self.snapshot,
            request,
            &self.policy,
            &self.enrollment,
        )
    }
}

struct RetainedRail {
    kernel: ChioKernel,
    request: ToolCallRequest,
    store: Arc<TestAdmissionOperationStore>,
    invocations: Arc<AtomicU64>,
    calls: Arc<RailCalls>,
    origin: PaymentOrigin,
}

fn retained_rail(name: &str, prepaid: bool) -> Result<RetainedRail, Box<dyn std::error::Error>> {
    let mut grant = make_grant("durable-server", "mutate");
    grant.max_cost_per_invocation = Some(MonetaryAmount {
        units: 10,
        currency: "USD".into(),
    });
    grant.max_total_cost = Some(MonetaryAmount {
        units: 100,
        currency: "USD".into(),
    });
    let policy = make_scope(vec![grant]);
    let mut kernel = make_kernel(payment_config(&policy)?);
    let fence = admission_test_fence();
    let enrollment = TestAdmissionEnrollment::empty();
    let store = Arc::new(TestAdmissionOperationStore::new(
        fence.clone(),
        enrollment.clone(),
    ));
    let origin = PaymentOrigin::install(&mut kernel, &store, fence, policy, enrollment)?;
    let invocations = Arc::new(AtomicU64::new(0));
    kernel.register_tool_server(Box::new(DurableAdmissionCheckingServer {
        id: "durable-server".into(),
        tools: vec!["mutate".into()],
        invocations: invocations.clone(),
        store: store.clone(),
    }));
    let request = origin.request(&kernel, name)?;
    let calls = Arc::new(RailCalls::default());
    kernel.set_payment_adapter(Box::new(RecoveryRail {
        prepaid,
        calls: calls.clone(),
    }));
    Ok(RetainedRail {
        kernel,
        request,
        store,
        invocations,
        calls,
        origin,
    })
}

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[path = "payment_recovery/fixture.rs"]
mod fixture;
use fixture::*;
#[path = "payment_recovery/cost_support.rs"]
mod cost_support;
use cost_support::*;
#[path = "payment_recovery/amount_and_rails.rs"]
mod amount_and_rails;
#[path = "payment_recovery/authorization_window.rs"]
mod authorization_window;
#[path = "payment_recovery/continuation_controls.rs"]
mod continuation_controls;
#[path = "payment_recovery/external_call_lock.rs"]
mod external_call_lock;
#[path = "payment_recovery/fx_clock.rs"]
mod fx_clock;
#[path = "payment_recovery/legacy_settled_prepaid.rs"]
mod legacy_settled_prepaid;
#[cfg(feature = "finding-market")]
#[path = "payment_recovery/publication.rs"]
mod publication;
#[path = "payment_recovery/session_cancellation.rs"]
mod session_cancellation;
#[path = "payment_recovery/status_only_refund.rs"]
mod status_only_refund;
#[path = "payment_recovery/terminal_native_cause.rs"]
mod terminal_native_cause;

#[test]
fn review_payment_prepaid_compensation_refunds_original_payment() -> TestResult {
    let RetainedRail {
        kernel,
        request,
        store,
        invocations,
        calls,
        origin,
    } = retained_rail("review-payment-prepaid", true)?;
    let verified = origin.enroll_paid(&kernel, &request)?;
    authorize_without_dispatch(&kernel, &request, (&origin.snapshot, &verified))?;
    let operation = store.operation();
    kernel.compensate_durable_admission_before_dispatch(
        &operation,
        serde_json::json!({"authority": "review-regression"}),
        current_unix_timestamp_ms(),
        None,
        compensation_response((&origin.snapshot, &verified), &request, None),
    )?;
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::CompensatedBeforeDispatch
    );
    assert_eq!(
        store.payment_journal().ok_or("refunded journal")?.state,
        PaymentJournalState::Closed
    );
    assert_eq!(
        calls.refunds.lock().map_err(|_| "test lock")?.as_slice(),
        [(
            "original-payment-authorization".into(),
            10,
            "USD".into(),
            operation.binding().operation_id().as_str().into()
        )]
    );
    assert!(calls.releases.lock().map_err(|_| "test lock")?.is_empty());
    assert_released_budget(&store)?;
    assert_eq!(invocations.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn review_payment_compensation_retries_original_release_intent() -> TestResult {
    let RetainedRail {
        kernel,
        request,
        store,
        invocations,
        calls,
        origin,
    } = retained_rail("review-payment-release-retry", false)?;
    let verified = origin.enroll_paid(&kernel, &request)?;
    authorize_without_dispatch(&kernel, &request, (&origin.snapshot, &verified))?;
    calls.release_failed.store(true, Ordering::SeqCst);
    let operation = store.operation();
    let policy = serde_json::json!({"authority": "review-regression"});
    let error = kernel
        .compensate_durable_admission_before_dispatch(
            &operation,
            policy.clone(),
            current_unix_timestamp_ms(),
            None,
            compensation_response((&origin.snapshot, &verified), &request, None),
        )
        .err()
        .ok_or("release failure was accepted")?;
    assert!(matches!(error, KernelError::AdmissionRecovery(failure)
        if matches!(failure.as_ref(), crate::admission_operation::AdmissionRecoveryError::Payment {
            kind: crate::admission_operation::AdmissionRecoveryFailureKind::ParticipantUnavailable,
            source: PaymentError::Unavailable(detail),
        } if detail == "temporary release failure")));
    assert_eq!(
        store.payment_journal().ok_or("pending journal")?.state,
        PaymentJournalState::Settling
    );
    kernel.compensate_durable_admission_before_dispatch(
        &operation,
        policy,
        current_unix_timestamp_ms(),
        None,
        compensation_response((&origin.snapshot, &verified), &request, None),
    )?;
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::CompensatedBeforeDispatch
    );
    assert_eq!(
        calls.releases.lock().map_err(|_| "test lock")?.as_slice(),
        [
            operation.binding().operation_id().as_str(),
            operation.binding().operation_id().as_str()
        ]
    );
    assert_released_budget(&store)?;
    assert_eq!(invocations.load(Ordering::SeqCst), 0);
    Ok(())
}

fn assert_cost_terminal(
    kernel: &ChioKernel,
    request: &ToolCallRequest,
    store: &TestAdmissionOperationStore,
    calls: &RailCalls,
    invocations: &AtomicU64,
    failure: &str,
) -> TestResult {
    let response = kernel.evaluate_tool_call_blocking(request)?;
    assert_eq!(response.verdict, Verdict::Allow);
    assert_eq!(
        response.output,
        Some(ToolCallOutput::Value(
            serde_json::json!({"paid_output": true})
        ))
    );
    assert!(response.receipt.verify_integrity_embedded_key()?);
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::Completed
    );
    let journal = store.payment_journal().ok_or("settled journal")?;
    assert_eq!(
        (journal.state, journal.settle_amount_units),
        (PaymentJournalState::Settled, Some(10))
    );
    let financial = &response
        .receipt
        .metadata
        .as_ref()
        .ok_or("financial metadata")?["financial"];
    assert_eq!(financial["cost_charged"], 10);
    assert_eq!(financial["settlement_status"], "failed");
    assert_eq!(
        financial["cost_breakdown"]["payment"]["pricing_failure"],
        failure
    );
    let replay = kernel.evaluate_tool_call_blocking(request)?;
    assert_eq!(replay.receipt.id, response.receipt.id);
    assert_eq!(calls.captures.lock().map_err(|_| "test lock")?.len(), 1);
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn review_payment_overreported_cost_caps_capture_and_terminates() -> TestResult {
    let (mut kernel, request, store, invocations, calls) =
        payment_fixture("review-payment-overreported", false);
    kernel.register_tool_server(Box::new(ReportedCostServer {
        units: 25,
        currency: "USD",
        invocations: invocations.clone(),
    }));
    assert_cost_terminal(
        &kernel,
        &request,
        &store,
        &calls,
        &invocations,
        "authorization_exceeded",
    )
}

#[test]
fn review_payment_unconvertible_cost_caps_capture_and_terminates() -> TestResult {
    let (mut kernel, request, store, invocations, calls) =
        payment_fixture("review-payment-no-oracle", false);
    kernel.register_tool_server(Box::new(ReportedCostServer {
        units: 1_000_000_000_000_000,
        currency: "ETH",
        invocations: invocations.clone(),
    }));
    assert_cost_terminal(
        &kernel,
        &request,
        &store,
        &calls,
        &invocations,
        "conversion_unavailable",
    )
}

#[test]
fn review_payment_resolved_replay_preserves_original_fx_disposition() -> TestResult {
    let (mut kernel, request, store, invocations, calls) =
        payment_fixture("review-payment-moving-fx", false);
    let rate = Arc::new(AtomicU64::new(10));
    let oracle_calls = Arc::new(AtomicU64::new(0));
    kernel.set_price_oracle(Box::new(MovingOracle {
        rate: rate.clone(),
        calls: oracle_calls.clone(),
    }));
    kernel.register_tool_server(Box::new(ReportedCostServer {
        units: 1_000_000_000_000_000,
        currency: "ETH",
        invocations: invocations.clone(),
    }));
    calls.capture_pending.store(true, Ordering::SeqCst);
    let error = kernel
        .evaluate_tool_call_blocking(&request)
        .err()
        .ok_or("pending payment capture was accepted")?;
    assert!(matches!(error, KernelError::AdmissionRecovery(failure)
        if matches!(failure.as_ref(), crate::admission_operation::AdmissionRecoveryError::Item {
            kind: crate::admission_operation::AdmissionRecoveryFailureKind::PaymentPending,
            detail,
        } if detail == "payment settlement remains pending")));
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::Finalizing
    );
    assert_eq!(
        store
            .payment_journal()
            .ok_or("pending journal")?
            .settle_amount_units,
        Some(1)
    );
    rate.store(20, Ordering::SeqCst);
    let response = kernel.evaluate_tool_call_blocking(&request)?;
    assert_eq!(response.verdict, Verdict::Allow);
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::Completed
    );
    assert_eq!(
        calls.captures.lock().map_err(|_| "test lock")?.as_slice(),
        [
            (
                store.operation().binding().operation_id().as_str().into(),
                1
            ),
            (
                store.operation().binding().operation_id().as_str().into(),
                1
            )
        ]
    );
    assert_eq!(oracle_calls.load(Ordering::SeqCst), 1);
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    let financial = &response
        .receipt
        .metadata
        .as_ref()
        .ok_or("financial metadata")?["financial"];
    assert_eq!(financial["oracle_evidence"]["converted_cost_units"], 1);
    Ok(())
}

#[test]
fn review_payment_startup_isolates_an_unrecoverable_operation() -> TestResult {
    let policy = make_scope(vec![make_grant("durable-server", "mutate")]);
    let config = payment_config(&policy)?;
    let mut restart = make_config();
    restart.authorities = config.authorities.clone();
    restart.capability_trust_roots = config.capability_trust_roots.clone();
    restart.policy_hash = config.policy_hash.clone();
    let expected = crate::post_invocation::PostInvocationHookIdentity::from_canonical_config(
        "stable-redacting-post-hook",
        "1",
        "chio-kernel.tests.stable-redacting-post-hook.v1",
        &"original",
    )?;
    let mut kernel = make_kernel(config);
    let fence = admission_test_fence();
    let enrollment = TestAdmissionEnrollment::empty_with_hook(expected);
    let store = Arc::new(TestAdmissionOperationStore::new(
        fence.clone(),
        enrollment.clone(),
    ));
    let origin = PaymentOrigin::install(&mut kernel, &store, fence, policy, enrollment)?;
    let invocations = Arc::new(AtomicU64::new(0));
    kernel.register_tool_server(Box::new(DurableAdmissionCheckingServer {
        id: "durable-server".into(),
        tools: vec!["mutate".into()],
        invocations: invocations.clone(),
        store: store.clone(),
    }));
    let request = origin.request(&kernel, "review-payment-startup-isolation")?;
    kernel.add_post_invocation_hook(Box::new(StableRedactingPostInvocationHook {
        replacement: "original",
    }));
    let verified = origin.verify(&kernel, &request)?;
    origin.enrollment.enroll_local(
        &kernel,
        origin.snapshot.clone(),
        &origin.policy,
        &request,
        &verified,
        &origin.subject,
    )?;
    let original = crate::OriginalEvaluationAuthority::for_test_evaluation(
        &kernel,
        &origin.snapshot,
        &request,
        crate::kernel::receipt_identity::ReceiptTenant::LocalSystem,
    )?;
    store.fail_next_evaluation_begin();
    let error = kernel
        .evaluate_tool_call_blocking(original, &request)
        .err()
        .ok_or("injected evaluation begin failure was accepted")?;
    assert!(matches!(error, KernelError::AdmissionRecovery(failure)
        if matches!(failure.as_ref(), crate::admission_operation::AdmissionRecoveryError::Outcome(
            crate::tool_outcome::ToolOutcomeStoreError::Unavailable(detail)
        ) if detail == "injected evaluation begin failure")));
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::Finalizing
    );
    let mut fence = admission_test_fence();
    fence.lease_id = "review-recovery-owner".into();
    fence.owner_epoch = 2;
    store.rotate_fence(fence.clone());
    let mut recovered = make_kernel(restart);
    recovered.set_durable_admission_store(
        store.clone(),
        store.clone(),
        fence,
        origin.enrollment.clone(),
        origin.enrollment.clone(),
    )?;
    recovered.add_post_invocation_hook(Box::new(StableRedactingPostInvocationHook {
        replacement: "changed",
    }));
    assert_eq!(recovered.reconcile_durable_admission_startup()?, 0);
    assert_eq!(recovered.reconcile_durable_admission_startup()?, 0);
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::Finalizing
    );
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn review_payment_live_prepaid_refusal_signs_deny_after_confirmed_refund() -> TestResult {
    let (mut kernel, request, store, invocations, calls) =
        payment_fixture("review-payment-live-prepaid-refusal", true);
    kernel.add_post_invocation_hook(Box::new(PrepaymentRefusalHook(store.clone())));
    let response = kernel.evaluate_tool_call_blocking(&request)?;
    assert_eq!(response.verdict, Verdict::Deny);
    assert!(response.receipt.verify_integrity_embedded_key()?);
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::CompensatedBeforeDispatch
    );
    assert_eq!(calls.refunds.lock().map_err(|_| "test lock")?.len(), 1);
    assert_released_budget(&store)?;
    assert_eq!(invocations.load(Ordering::SeqCst), 0);
    Ok(())
}
