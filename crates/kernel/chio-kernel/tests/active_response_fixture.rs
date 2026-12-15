//! The shared active-response fixture admits a real governed request over
//! durable SQLite stores, and a definitive denial compensates it.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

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
