//! The shared active-response fixture admits a real governed request over
//! durable SQLite stores, and a definitive denial compensates it.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use chio_core::capability::governance::GovernedApprovalToken;
use chio_core::capability::token::CapabilityToken;
use chio_core_types::crypto::{AuthorityRole, RoleSigner};
use chio_kernel::security_admission_operation::{AdmissionDispatchState, AdmissionOperation};
use chio_kernel::{ActiveResponseAdmissionRequest, ActiveResponseAuthorizationRequest};

use chio_kernel::approval::ApprovalStore;
use chio_kernel::security_admission_operation::{
    AdmissionOperationState, AdmissionOperationStore, ReplayReservationState,
};
use chio_kernel::test_support::active_response::{
    build_kernel, ActiveResponseArtifacts, EffectsExecutor, FixtureEffects, KernelOptions,
    KernelStores, RecordingExecutor,
};
use chio_kernel::{KernelError, PreparedActiveResponseAdmission};
use chio_security_types::ResponseExecutionMode;
use chio_store_sqlite::{
    SqliteApprovalStore, SqliteBudgetStore, SqliteSecurityAdmissionOperationStore,
};

struct Runtime {
    _directory: tempfile::TempDir,
    kernel: Arc<chio_kernel::ChioKernel>,
    operations: Arc<SqliteSecurityAdmissionOperationStore>,
    approvals: Arc<SqliteApprovalStore>,
    effects: Arc<FixtureEffects>,
    executor: Arc<RecordingExecutor>,
}

fn runtime(artifacts: &ActiveResponseArtifacts) -> Runtime {
    let directory = chio_test_support::private_tempdir().unwrap();
    let operations = Arc::new(
        SqliteSecurityAdmissionOperationStore::open(directory.path().join("operations.sqlite3"))
            .unwrap(),
    );
    let approvals =
        Arc::new(SqliteApprovalStore::open(directory.path().join("approvals.sqlite3")).unwrap());
    let budgets =
        Arc::new(SqliteBudgetStore::open(directory.path().join("budgets.sqlite3")).unwrap());
    let effects = Arc::new(FixtureEffects::default());
    let inner = Arc::new(
        EffectsExecutor::new(
            chio_kernel::test_support::active_response::executor_identity().unwrap(),
            effects.clone(),
        )
        .unwrap(),
    );
    let executor = Arc::new(RecordingExecutor::new(
        inner,
        operations.clone(),
        approvals.clone(),
        false,
    ));
    let kernel = build_kernel(
        &artifacts.kernel_inputs(),
        KernelStores {
            admission_operations: operations.clone(),
            approvals: approvals.clone(),
            budgets,
            executor: executor.clone(),
        },
        &KernelOptions::default(),
    )
    .unwrap();
    Runtime {
        _directory: directory,
        kernel,
        operations,
        approvals,
        effects,
        executor,
    }
}

fn operation_id(prepared: &PreparedActiveResponseAdmission) -> String {
    let PreparedActiveResponseAdmission::Governed(reservation) = prepared else {
        panic!("governed preparation required");
    };
    reservation.operation_id().to_owned()
}

#[test]
fn fresh_governed_preparation_reserves_and_a_revoked_capability_compensates() {
    let artifacts = ActiveResponseArtifacts::build(ResponseExecutionMode::Live, true).unwrap();
    let runtime = runtime(&artifacts);
    let request = Arc::new(artifacts.native_request().unwrap().clone());
    let owner = runtime
        .kernel
        .prepare_fresh_active_response(&request)
        .unwrap();
    let id = operation_id(&owner.prepared_admission().unwrap());
    assert_eq!(
        runtime
            .approvals
            .get_approval_reservation(&id)
            .unwrap()
            .unwrap()
            .state(),
        ReplayReservationState::Reserved
    );

    runtime
        .kernel
        .revoke_capability(&artifacts.capability.id)
        .unwrap();
    let Err(denied) = runtime.kernel.commit_fresh_active_response(&request, owner) else {
        panic!("a revoked capability must refuse the commit");
    };
    assert!(
        matches!(denied.error, KernelError::CapabilityRevoked(ref revoked) if revoked == &artifacts.capability.id),
        "{denied:?}"
    );
    assert!(denied.retry.is_none());
    assert_eq!(
        runtime.operations.load(&id).unwrap().unwrap().state(),
        AdmissionOperationState::CompensatedBeforeDispatch
    );
    assert_eq!(
        runtime
            .approvals
            .get_approval_reservation(&id)
            .unwrap()
            .unwrap()
            .state(),
        ReplayReservationState::Cancelled
    );
    assert_eq!(runtime.executor.calls(), 0);
    assert_eq!(runtime.effects.executions(), 0);
}

// Governed termination binding. An unrelated or altered request must never
// terminate the actual durable preparation, and the exact original request
// terminates it only once its live admission is no longer valid.

#[derive(Debug, PartialEq, Eq)]
struct PreparationSnapshot {
    operation: Option<AdmissionOperation>,
    approval: Option<chio_kernel::approval::ApprovalReservation>,
}

fn preparation(
    runtime: &Runtime,
    prepared: &PreparedActiveResponseAdmission,
) -> PreparationSnapshot {
    let id = operation_id(prepared);
    PreparationSnapshot {
        operation: runtime.operations.load(&id).unwrap(),
        approval: runtime.approvals.get_approval_reservation(&id).unwrap(),
    }
}

fn assert_unchanged(
    runtime: &Runtime,
    prepared: &PreparedActiveResponseAdmission,
    before: &PreparationSnapshot,
) {
    assert_eq!(&preparation(runtime, prepared), before);
    assert_eq!(runtime.executor.calls(), 0);
    assert_eq!(runtime.effects.executions(), 0);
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
    .unwrap();
    ActiveResponseAdmissionRequest::new(
        chio_security_types::FreshLiveAdmission::new(request.response_plan().clone()).unwrap(),
        authorization,
        request.admission_artifact_ref().clone(),
        request.threshold_proposal().cloned(),
        tokens,
    )
    .unwrap()
}

struct Governed {
    artifacts: ActiveResponseArtifacts,
    runtime: Runtime,
    request: Arc<ActiveResponseAdmissionRequest>,
    owner: chio_kernel::FreshActiveResponsePreparation,
    prepared: PreparedActiveResponseAdmission,
    binding: chio_security_types::ports::PreparedActiveResponseDispatchBinding,
}

fn governed() -> Governed {
    let artifacts = ActiveResponseArtifacts::build(ResponseExecutionMode::Live, true).unwrap();
    let runtime = runtime(&artifacts);
    let request = Arc::new(artifacts.native_request().unwrap().clone());
    let owner = runtime
        .kernel
        .prepare_fresh_active_response(&request)
        .unwrap();
    let prepared = owner.prepared_admission().unwrap();
    let binding = prepared
        .durable_dispatch_binding(request.response_plan())
        .unwrap();
    Governed {
        artifacts,
        runtime,
        request,
        owner,
        prepared,
        binding,
    }
}

fn terminate(
    governed: &Governed,
    request: &ActiveResponseAdmissionRequest,
) -> Result<(), KernelError> {
    governed
        .runtime
        .kernel
        .terminate_never_committed_active_response(
            governed.request.response_plan(),
            &governed.binding,
            Some(request),
        )
        .map(drop)
}

/// The refused termination left the original owner able to commit.
fn commit_original(governed: Governed) {
    let Governed {
        runtime,
        request,
        owner,
        prepared,
        ..
    } = governed;
    runtime
        .kernel
        .commit_fresh_active_response(&request, owner)
        .unwrap();
    assert_eq!(
        runtime
            .operations
            .load(&operation_id(&prepared))
            .unwrap()
            .unwrap()
            .state(),
        AdmissionOperationState::DispatchCommitted
    );
    assert_eq!(runtime.effects.executions(), 0);
}

fn assert_compensated(governed: &Governed) {
    let id = operation_id(&governed.prepared);
    let operation = governed.runtime.operations.load(&id).unwrap().unwrap();
    assert_eq!(
        operation.state(),
        AdmissionOperationState::CompensatedBeforeDispatch
    );
    assert_eq!(
        operation.dispatch_state(),
        AdmissionDispatchState::NotStarted
    );
    assert_eq!(
        governed
            .runtime
            .approvals
            .get_approval_reservation(&id)
            .unwrap()
            .unwrap()
            .state(),
        ReplayReservationState::Cancelled
    );
    assert_eq!(governed.runtime.executor.calls(), 0);
    assert_eq!(governed.runtime.effects.executions(), 0);
}

fn approver(artifacts: &ActiveResponseArtifacts) -> RoleSigner {
    RoleSigner::new(AuthorityRole::Subject, Arc::new(artifacts.approver.clone()))
}

#[test]
fn terminate_foreign_revoked_capability_cannot_cancel_governed_approvals() {
    let governed = governed();
    let mut body = governed
        .request
        .authorization()
        .operator_capability()
        .body();
    body.id = "foreign-revoked-active-response-capability".to_owned();
    let foreign = CapabilityToken::sign(
        body,
        &RoleSigner::new(
            AuthorityRole::Capability,
            Arc::new(governed.artifacts.operator_authority.clone()),
        ),
    )
    .unwrap();
    governed
        .runtime
        .kernel
        .revoke_capability(&foreign.id)
        .unwrap();
    let foreign = request_with(
        &governed.request,
        foreign,
        governed.request.approval_tokens().to_vec(),
    );
    let now = governed
        .runtime
        .kernel
        .authority_clock_reading()
        .unwrap()
        .unix_millis()
        .get();
    assert!(
        now < governed
            .request
            .authorization()
            .submission_proof()
            .body
            .expires_at_unix_ms
    );
    let before = preparation(&governed.runtime, &governed.prepared);

    let refused = terminate(&governed, &foreign);

    // The original cancels the governed reservation before returning Ok, so
    // an error-only assertion would miss a cancellation.
    assert_unchanged(&governed.runtime, &governed.prepared, &before);
    assert!(
        matches!(refused, Err(KernelError::GovernedTransactionDenied(_))),
        "{refused:?}"
    );
    commit_original(governed);
}

#[test]
fn terminate_extra_unsigned_expired_vote_cannot_cancel_the_verified_approval_set() {
    let governed = governed();
    let mut tokens = governed.request.approval_tokens().to_vec();
    let mut forged = tokens.first().unwrap().clone();
    forged.id = "unsigned-expired-extra-vote".to_owned();
    forged.expires_at = 0;
    tokens.push(forged);
    let forged = request_with(
        &governed.request,
        governed
            .request
            .authorization()
            .operator_capability()
            .clone(),
        tokens,
    );
    let before = preparation(&governed.runtime, &governed.prepared);

    let refused = terminate(&governed, &forged);

    assert_unchanged(&governed.runtime, &governed.prepared, &before);
    assert!(
        matches!(refused, Err(KernelError::GovernedTransactionDenied(_))),
        "{refused:?}"
    );
    commit_original(governed);
}

#[test]
fn terminate_a_different_authentic_approval_set_cannot_cancel_the_original_set() {
    let governed = governed();
    let original = governed.request.approval_tokens().first().unwrap();
    let mut body = original.body();
    body.id = "different-authentic-approval-token".to_owned();
    let different = GovernedApprovalToken::sign(body, &approver(&governed.artifacts)).unwrap();
    assert_ne!(
        different.artifact_digest().unwrap(),
        original.artifact_digest().unwrap()
    );
    let different = request_with(
        &governed.request,
        governed
            .request
            .authorization()
            .operator_capability()
            .clone(),
        vec![different],
    );
    // Only a revoked original may be terminated; prove the different set
    // still cannot do it.
    governed
        .runtime
        .kernel
        .revoke_capability(&governed.artifacts.capability.id)
        .unwrap();
    let before = preparation(&governed.runtime, &governed.prepared);

    let refused = terminate(&governed, &different);

    assert_unchanged(&governed.runtime, &governed.prepared, &before);
    assert!(
        matches!(refused, Err(KernelError::GovernedTransactionDenied(_))),
        "{refused:?}"
    );
    terminate(&governed, &governed.request.clone()).unwrap();
    assert_compensated(&governed);
}

#[test]
fn terminate_exact_live_admission_refuses_without_mutating_the_preparation() {
    let governed = governed();
    let before = preparation(&governed.runtime, &governed.prepared);

    let refused = terminate(&governed, &governed.request.clone());

    assert_unchanged(&governed.runtime, &governed.prepared, &before);
    assert!(
        matches!(refused, Err(KernelError::GovernedTransactionDenied(ref reason))
            if reason == "active-response admission denied: current live admission remains valid and cannot be terminated"),
        "{refused:?}"
    );
}

#[test]
fn terminate_exact_authenticated_submission_expiry_before_plan_expiry_remains_definitive() {
    let governed = governed();
    let expires_at = governed
        .request
        .authorization()
        .submission_proof()
        .body
        .expires_at_unix_ms;
    let _expired = chio_test_support::clock::scope_unix_secs(expires_at.div_ceil(1_000));
    let now = governed
        .runtime
        .kernel
        .authority_clock_reading()
        .unwrap()
        .unix_millis()
        .get();
    assert!(expires_at <= now && now < governed.request.response_plan().expires_at_unix_ms);

    terminate(&governed, &governed.request.clone()).unwrap();

    assert_compensated(&governed);
}
