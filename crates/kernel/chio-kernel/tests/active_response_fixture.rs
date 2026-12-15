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

// Governed termination binding on the fresh chain (ported from control-plane,
// a84d39c4c5). Only the owning preparation can cancel its reservation; an
// unrelated or altered request must never cancel it, and a refused attempt
// leaves the owner able to commit or cancel exactly.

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
    owner: Option<chio_kernel::FreshActiveResponsePreparation>,
    prepared: PreparedActiveResponseAdmission,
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
    Governed {
        artifacts,
        runtime,
        request,
        owner: Some(owner),
        prepared,
    }
}

/// Cancel through the owner with `request`. A failure hands any retryable
/// owner back, so the caller can assert whether it survived.
fn cancel(
    governed: &mut Governed,
    request: &ActiveResponseAdmissionRequest,
) -> Result<(), chio_kernel::FreshActiveResponseFailure> {
    let owner = governed.owner.take().unwrap();
    governed
        .runtime
        .kernel
        .cancel_fresh_active_response(request, owner, "governed termination binding test")
        .map_err(|mut failure| {
            governed.owner = failure.retry.take().map(|retry| *retry);
            failure
        })
}

/// A refusal that changed nothing and kept the exact owner.
fn assert_refused_unchanged(
    governed: &Governed,
    before: &PreparationSnapshot,
    refused: Result<(), chio_kernel::FreshActiveResponseFailure>,
) {
    let Err(refused) = refused else {
        panic!("a request other than the original must not cancel the reservation");
    };
    assert!(
        governed.owner.is_some(),
        "a refused request must leave the original owner reserved: {refused:?}"
    );
    assert_eq!(&preparation(&governed.runtime, &governed.prepared), before);
    assert_eq!(governed.runtime.executor.calls(), 0);
    assert_eq!(governed.runtime.effects.executions(), 0);
}

/// The refused cancellation left the original owner able to commit.
fn commit_original(mut governed: Governed) {
    let owner = governed.owner.take().unwrap();
    governed
        .runtime
        .kernel
        .commit_fresh_active_response(&governed.request, owner)
        .unwrap();
    assert_eq!(
        governed
            .runtime
            .operations
            .load(&operation_id(&governed.prepared))
            .unwrap()
            .unwrap()
            .state(),
        AdmissionOperationState::DispatchCommitted
    );
    assert_eq!(governed.runtime.effects.executions(), 0);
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

/// Was terminate_foreign_revoked_capability_cannot_cancel_governed_approvals.
#[test]
fn cancel_with_a_foreign_revoked_capability_cannot_cancel_governed_approvals() {
    let mut governed = governed();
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
    let before = preparation(&governed.runtime, &governed.prepared);

    let refused = cancel(&mut governed, &foreign);

    assert_refused_unchanged(&governed, &before, refused);
    commit_original(governed);
}

/// Was terminate_extra_unsigned_expired_vote_cannot_cancel_the_verified_approval_set.
#[test]
fn cancel_with_an_extra_unsigned_expired_vote_cannot_cancel_the_verified_approval_set() {
    let mut governed = governed();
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

    let refused = cancel(&mut governed, &forged);

    assert_refused_unchanged(&governed, &before, refused);
    commit_original(governed);
}

/// Was terminate_a_different_authentic_approval_set_cannot_cancel_the_original_set.
#[test]
fn cancel_with_a_different_authentic_approval_set_cannot_cancel_the_original_set() {
    let mut governed = governed();
    let original = governed.request.approval_tokens().first().unwrap().clone();
    let mut body = original.body();
    body.id = "different-authentic-approval-token".to_owned();
    let different = GovernedApprovalToken::sign(
        body,
        &RoleSigner::new(
            AuthorityRole::Subject,
            Arc::new(governed.artifacts.approver.clone()),
        ),
    )
    .unwrap();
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
    let before = preparation(&governed.runtime, &governed.prepared);

    let refused = cancel(&mut governed, &different);

    assert_refused_unchanged(&governed, &before, refused);
    let request = Arc::clone(&governed.request);
    cancel(&mut governed, &request).unwrap();
    assert_compensated(&governed);
}

/// Was the governed half of
/// terminate_exact_authenticated_submission_expiry_before_plan_expiry_remains_definitive.
/// After the authenticated submission expires, the original cannot commit and
/// its reservation is compensated definitively, with no retry.
#[test]
fn commit_after_authenticated_submission_expiry_before_plan_expiry_is_definitive() {
    let mut governed = governed();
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

    let owner = governed.owner.take().unwrap();
    let Err(denied) = governed
        .runtime
        .kernel
        .commit_fresh_active_response(&governed.request, owner)
    else {
        panic!("an expired submission must refuse the commit");
    };

    assert!(denied.retry.is_none(), "{denied:?}");
    assert_compensated(&governed);
}

fn state(governed: &Governed) -> (AdmissionOperationState, ReplayReservationState) {
    let id = operation_id(&governed.prepared);
    (
        governed
            .runtime
            .operations
            .load(&id)
            .unwrap()
            .unwrap()
            .state(),
        governed
            .runtime
            .approvals
            .get_approval_reservation(&id)
            .unwrap()
            .unwrap()
            .state(),
    )
}

fn assert_not_stranded(governed: &Governed) {
    assert_ne!(
        state(governed).0,
        AdmissionOperationState::ApprovalReserved,
        "a fresh-chain path left the governed reservation in ApprovalReserved"
    );
}

/// No fresh-chain path leaves a governed reservation in ApprovalReserved
/// without an owner. A refused commit returns the owner, the exact retry
/// commits, a cancel through the owner ends Cancelled, and a definitive denial
/// compensates with its typed error.
#[test]
fn fresh_chain_never_leaves_a_governed_reservation_in_approval_reserved() {
    // A refused commit returns the owner; the exact retry commits.
    let mut retried = governed();
    let mut tokens = retried.request.approval_tokens().to_vec();
    let mut forged = tokens.first().unwrap().clone();
    forged.id = "unsigned-extra-vote".to_owned();
    tokens.push(forged);
    let forged = request_with(
        &retried.request,
        retried
            .request
            .authorization()
            .operator_capability()
            .clone(),
        tokens,
    );
    let owner = retried.owner.take().unwrap();
    let failure = retried
        .runtime
        .kernel
        .commit_fresh_active_response(&forged, owner)
        .map(drop)
        .unwrap_err();
    // ApprovalReserved is legitimate only while an owner holds it.
    retried.owner = Some(*failure.retry.expect("a refused commit returns the owner"));
    assert_eq!(
        state(&retried),
        (
            AdmissionOperationState::ApprovalReserved,
            ReplayReservationState::Reserved
        )
    );
    commit_original(retried);

    // A cancel through the owner ends Cancelled.
    let mut cancelled = governed();
    let request = Arc::clone(&cancelled.request);
    cancel(&mut cancelled, &request).unwrap();
    assert_not_stranded(&cancelled);
    assert_compensated(&cancelled);

    // A definitive denial compensates and keeps its typed error.
    let mut revoked = governed();
    revoked
        .runtime
        .kernel
        .revoke_capability(&revoked.artifacts.capability.id)
        .unwrap();
    let owner = revoked.owner.take().unwrap();
    let denied = revoked
        .runtime
        .kernel
        .commit_fresh_active_response(&revoked.request, owner)
        .map(drop)
        .unwrap_err();
    assert!(
        matches!(denied.error, KernelError::CapabilityRevoked(_)),
        "{denied:?}"
    );
    assert!(denied.retry.is_none());
    assert_not_stranded(&revoked);
    assert_compensated(&revoked);
}

fn terminate_expired(governed: &Governed) -> Result<(), KernelError> {
    let binding = governed
        .prepared
        .durable_dispatch_binding(governed.request.response_plan())
        .unwrap();
    governed
        .runtime
        .kernel
        .terminate_expired_never_committed_governed_active_response(
            governed.request.response_plan(),
            &binding,
        )
}

fn after_plan_expiry(governed: &Governed) -> chio_test_support::clock::ClockScope {
    chio_test_support::clock::scope_unix_secs(
        governed
            .request
            .response_plan()
            .expires_at_unix_ms
            .div_ceil(1_000),
    )
}

#[test]
fn expired_termination_refuses_before_plan_expiry() {
    let governed = governed();
    let before = preparation(&governed.runtime, &governed.prepared);
    let refused = terminate_expired(&governed);
    assert!(
        matches!(refused, Err(KernelError::ActiveResponseNeverCommitted(_))),
        "{refused:?}"
    );
    assert_eq!(preparation(&governed.runtime, &governed.prepared), before);
    commit_original(governed);
}

#[test]
fn expired_termination_closes_a_never_committed_preparation_once() {
    let mut governed = governed();
    // Expired termination is the path without the original preparation, as
    // after a restart; dropping the owner releases its terminal slot.
    drop(governed.owner.take());
    let _expired = after_plan_expiry(&governed);
    terminate_expired(&governed).unwrap();
    assert_compensated(&governed);
    let closed = preparation(&governed.runtime, &governed.prepared);
    terminate_expired(&governed).unwrap();
    assert_eq!(preparation(&governed.runtime, &governed.prepared), closed);
    assert_compensated(&governed);
}

#[test]
fn expired_termination_refuses_a_committed_preparation() {
    let mut governed = governed();
    let owner = governed.owner.take().unwrap();
    governed
        .runtime
        .kernel
        .commit_fresh_active_response(&governed.request, owner)
        .unwrap();
    let committed = preparation(&governed.runtime, &governed.prepared);
    let _expired = after_plan_expiry(&governed);
    let refused = terminate_expired(&governed);
    assert!(refused.is_err(), "a committed preparation must not close");
    assert_eq!(
        preparation(&governed.runtime, &governed.prepared),
        committed
    );
    assert_eq!(governed.runtime.effects.executions(), 0);
}
