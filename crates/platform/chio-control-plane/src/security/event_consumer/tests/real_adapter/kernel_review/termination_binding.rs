//! An unrelated request must never commit or fence the actual durable preparation.
use super::*;
use chio_kernel::{
    ActiveResponseAdmissionRequest, ActiveResponseAuthorizationRequest, KernelError,
};

#[derive(Debug, PartialEq, Eq)]
struct PreparationSnapshot {
    operation: Option<AdmissionOperation>,
    approval: Option<ApprovalReservation>,
    cleanup: Vec<AdmissionCleanupAction>,
    budget_and_replay: [u64; 9],
    response_rows: [u64; 4],
}

fn snapshot(
    fixture: &RealAdapterFixture,
    prepared: &chio_kernel::PreparedActiveResponseAdmission,
) -> PreparationSnapshot {
    let (operation, approval, cleanup) = match prepared {
        chio_kernel::PreparedActiveResponseAdmission::Automatic(_) => (None, None, Vec::new()),
        chio_kernel::PreparedActiveResponseAdmission::Governed(reservation) => {
            let id = reservation.operation_id();
            (
                fixture.runtime.admission_operations.load(id).test_unwrap(),
                fixture
                    .runtime
                    .approvals
                    .get_approval_reservation(id)
                    .test_unwrap(),
                fixture
                    .runtime
                    .admission_operations
                    .load_cleanup_actions(id)
                    .test_unwrap(),
            )
        }
    };
    PreparationSnapshot {
        operation,
        approval,
        cleanup,
        budget_and_replay: real_adapter_budget_and_replay_snapshot(&fixture.paths),
        response_rows: [
            real_adapter_table_count(
                &fixture.paths.responses,
                "security_response_dispatch_fences",
            ),
            real_adapter_table_count(&fixture.paths.responses, "security_response_dispatches"),
            real_adapter_table_count(&fixture.paths.responses, "security_response_plans"),
            real_adapter_table_count(&fixture.paths.responses, "security_response_effects"),
        ],
    }
}

fn assert_unchanged(
    fixture: &RealAdapterFixture,
    prepared: &chio_kernel::PreparedActiveResponseAdmission,
    before: &PreparationSnapshot,
) {
    assert_eq!(&snapshot(fixture, prepared), before);
    assert_eq!(fixture.runtime.executor.calls(), 0);
    assert_eq!(fixture.runtime.effects.executions(), 0);
}

fn request_with(
    request: &ActiveResponseAdmissionRequest,
    capability: CapabilityToken,
    tokens: Vec<GovernedApprovalToken>,
) -> ActiveResponseAdmissionRequest {
    let authorization = ActiveResponseAuthorizationRequest::new(
        capability,
        request.authorization().plan_body().clone(),
        request.authorization().governed_intent().clone(),
        request.authorization().submission_proof().clone(),
    )
    .test_unwrap();
    ActiveResponseAdmissionRequest::new(
        chio_security_types::FreshLiveAdmission::new(request.response_plan().clone()).test_unwrap(),
        authorization,
        request.admission_artifact_ref().clone(),
        request.threshold_proposal().cloned(),
        tokens,
    )
    .test_unwrap()
}

fn foreign_revoked_request(fixture: &RealAdapterFixture) -> ActiveResponseAdmissionRequest {
    let request = fixture.native_request();
    let mut body = request.authorization().operator_capability().body();
    body.id = "foreign-revoked-active-response-capability".to_owned();
    let foreign = CapabilityToken::sign(
        body,
        &crate::test_keys::capability_signer(kernel_fixture::OPERATOR_AUTHORITY_SEED[0]),
    )
    .test_unwrap();
    assert_ne!(
        authorization_capability_hash(&foreign).test_unwrap(),
        authorization_capability_hash(request.authorization().operator_capability()).test_unwrap()
    );
    fixture
        .runtime
        .kernel
        .revoke_capability(&foreign.id)
        .test_unwrap();
    request_with(request, foreign, request.approval_tokens().to_vec())
}

#[test]
fn commit_foreign_revoked_capability_cannot_cancel_the_actual_reservation() {
    let fixture = real_adapter_fixture();
    let Fresh {
        request,
        owner,
        prepared,
    } = prepare_fresh(&fixture.runtime.kernel, fixture.native_request());
    let foreign_request = foreign_revoked_request(&fixture);
    let before = snapshot(&fixture, &prepared);

    let refused = fixture
        .runtime
        .kernel
        .commit_fresh_active_response(&foreign_request, owner)
        .test_expect_err("a foreign request refuses the commit");

    assert_unchanged(&fixture, &prepared, &before);
    assert!(
        matches!(refused.error, KernelError::GovernedTransactionDenied(_)),
        "{refused:?}"
    );
    let retry = refused
        .retry
        .test_expect("a foreign request leaves the owner for the exact retry");
    let _committed = fixture
        .runtime
        .kernel
        .commit_fresh_active_response(&request, *retry)
        .test_expect("the owning request commits");
    assert_eq!(
        fixture
            .runtime
            .admission_operations
            .load(operation_id(&prepared))
            .test_unwrap()
            .test_unwrap()
            .state(),
        AdmissionOperationState::DispatchCommitted
    );
    assert_eq!(fixture.runtime.effects.executions(), 0);
}

#[test]
fn fence_after_authenticated_submission_expiry_closes_the_automatic_dispatch() {
    let fixture =
        real_adapter_fixture_for_mode(chio_security_types::ResponseExecutionMode::Live, false);
    let request = fixture.native_request();
    let prepared = fixture
        .runtime
        .kernel
        .prepare_active_response_admission(request)
        .test_unwrap();
    let binding = prepared
        .durable_dispatch_binding(request.response_plan())
        .test_unwrap();
    let expires_at = request
        .authorization()
        .submission_proof()
        .body
        .expires_at_unix_ms;
    let _expired = chio_test_support::clock::scope_unix_secs(expires_at.div_ceil(1_000));
    let now = fixture
        .runtime
        .kernel
        .authority_clock_reading()
        .test_unwrap()
        .unix_millis()
        .get();
    assert!(expires_at <= now && now < request.response_plan().expires_at_unix_ms);

    fixture
        .runtime
        .kernel
        .fence_never_committed_automatic_active_response(request.response_plan(), &binding)
        .test_unwrap();

    assert_eq!(
        real_adapter_table_count(
            &fixture.paths.responses,
            "security_response_dispatch_fences"
        ),
        1
    );
    assert_eq!(fixture.runtime.executor.calls(), 0);
    assert_eq!(fixture.runtime.effects.executions(), 0);
}
