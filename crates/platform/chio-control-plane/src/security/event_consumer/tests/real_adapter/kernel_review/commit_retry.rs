//! Commit-time authority failures must preserve the exact durable preparation.
use super::*;
use chio_kernel::approval::ApprovalReservationCancelOutcome;
use chio_kernel::security_admission_operation::AdmissionDispatchState;
use chio_kernel::{InMemoryRevocationStore, KernelError, RevocationStore, RevocationStoreError};

const REVOCATION_READ_FAULT: &str = "injected active-response revocation read outage";

#[derive(Default)]
struct RevocationReadFault {
    inner: InMemoryRevocationStore,
    fail_next: AtomicBool,
}

impl RevocationStore for RevocationReadFault {
    fn is_revoked(&self, capability_id: &str) -> Result<bool, RevocationStoreError> {
        if self.fail_next.swap(false, Ordering::AcqRel) {
            return Err(RevocationStoreError::Sync(REVOCATION_READ_FAULT.to_owned()));
        }
        self.inner.is_revoked(capability_id)
    }

    fn revoke(&self, capability_id: &str) -> Result<bool, RevocationStoreError> {
        self.inner.revoke(capability_id)
    }
}

#[test]
fn commit_revocation_read_outage_preserves_reserved_approvals_and_exact_retry() {
    let fixture = real_adapter_fixture();
    let request = fixture.native_request().clone();
    let RealAdapterRuntime {
        mut kernel,
        coordinator,
        admission_operations,
        approvals,
        effects,
        executor,
    } = fixture.runtime;
    drop(coordinator);
    let revocations = Arc::new(RevocationReadFault::default());
    Arc::get_mut(&mut kernel)
        .test_expect("exclusive fixture kernel")
        .set_revocation_store_handle(revocations.clone());
    let Fresh {
        request,
        owner,
        prepared,
    } = prepare_fresh(&kernel, &request);
    let id = operation_id(&prepared);
    let operation_before = admission_operations.load(id).test_unwrap().test_unwrap();
    let approval_before = approvals
        .get_approval_reservation(id)
        .test_unwrap()
        .test_unwrap();
    let cleanup_before = admission_operations.load_cleanup_actions(id).test_unwrap();
    let rows_before = real_adapter_budget_and_replay_snapshot(&fixture.paths);
    assert_eq!(
        operation_before.state(),
        AdmissionOperationState::ApprovalReserved
    );
    assert_eq!(
        operation_before.dispatch_state(),
        AdmissionDispatchState::NotStarted
    );
    assert_eq!(approval_before.state(), ReplayReservationState::Reserved);

    revocations.fail_next.store(true, Ordering::Release);
    let failed = kernel
        .commit_fresh_active_response(&request, owner)
        .test_expect_err("a transient revocation read refuses the commit");

    // State is checked first: the Original must expose destructive compensation,
    // rather than passing merely because the authority read failed closed.
    assert_eq!(
        admission_operations.load(id).test_unwrap().as_ref(),
        Some(&operation_before),
        "a transient revocation read changed the reserved operation: {failed:?}"
    );
    assert_eq!(
        approvals.get_approval_reservation(id).test_unwrap(),
        Some(approval_before)
    );
    assert_eq!(
        admission_operations.load_cleanup_actions(id).test_unwrap(),
        cleanup_before
    );
    assert_eq!(
        real_adapter_budget_and_replay_snapshot(&fixture.paths),
        rows_before
    );
    assert_eq!(executor.calls(), 0);
    assert_eq!(effects.executions(), 0);
    assert!(
        matches!(failed.error, KernelError::RevocationStore(RevocationStoreError::Sync(ref reason))
            if reason == REVOCATION_READ_FAULT),
        "the global authority fault must retain its typed cause: {failed:?}"
    );
    let retry = failed
        .retry
        .test_expect("an unchanged reservation returns its owner for the exact retry");

    let _committed = kernel
        .commit_fresh_active_response(&request, *retry)
        .test_expect("the exact retry commits");
    let committed = admission_operations.load(id).test_unwrap().test_unwrap();
    assert!(committed.has_same_prepared_binding(&operation_before));
    assert_eq!(
        committed.state(),
        AdmissionOperationState::DispatchCommitted
    );
    assert_eq!(
        committed.dispatch_state(),
        AdmissionDispatchState::Committed
    );
    assert_eq!(
        approvals
            .get_approval_reservation(id)
            .test_unwrap()
            .test_unwrap()
            .state(),
        ReplayReservationState::Committed
    );
    assert_eq!(executor.calls(), 0);
    assert_eq!(effects.executions(), 0);
}

#[test]
fn commit_actual_operator_revocation_compensates_the_reserved_operation() {
    let fixture = real_adapter_fixture();
    let request = fixture.native_request().clone();
    let Fresh {
        request,
        owner,
        prepared,
    } = prepare_fresh(&fixture.runtime.kernel, &request);
    let id = operation_id(&prepared);
    fixture
        .runtime
        .kernel
        .revoke_capability(&request.authorization().operator_capability().id)
        .test_unwrap();

    let denied = fixture
        .runtime
        .kernel
        .commit_fresh_active_response(&request, owner)
        .test_expect_err("a definitive denial refuses the commit");

    assert!(
        matches!(denied.error, KernelError::CapabilityRevoked(ref revoked_id)
        if revoked_id == &request.authorization().operator_capability().id),
        "{denied:?}"
    );
    assert!(
        denied.retry.is_none(),
        "a compensated denial keeps no owner"
    );
    let operation = fixture
        .runtime
        .admission_operations
        .load(id)
        .test_unwrap()
        .test_unwrap();
    assert_eq!(
        operation.state(),
        AdmissionOperationState::CompensatedBeforeDispatch
    );
    assert_eq!(
        operation.dispatch_state(),
        AdmissionDispatchState::NotStarted
    );
    assert_eq!(
        fixture
            .runtime
            .approvals
            .get_approval_reservation(id)
            .test_unwrap()
            .test_unwrap()
            .state(),
        ReplayReservationState::Cancelled
    );
    assert_eq!(fixture.runtime.executor.calls(), 0);
    assert_eq!(fixture.runtime.effects.executions(), 0);
}

#[test]
fn commit_immutable_plan_expiry_compensates_the_reserved_operation() {
    let fixture = real_adapter_fixture();
    let request = fixture.native_request().clone();
    let Fresh {
        request,
        owner,
        prepared,
    } = prepare_fresh(&fixture.runtime.kernel, &request);
    let id = operation_id(&prepared);
    let expired_at = request.response_plan().expires_at_unix_ms;
    let _expired = chio_test_support::clock::scope_unix_secs(expired_at.div_ceil(1_000));
    assert!(
        fixture
            .runtime
            .kernel
            .authority_clock_reading()
            .test_unwrap()
            .unix_millis()
            .get()
            >= expired_at
    );

    let denied = fixture
        .runtime
        .kernel
        .commit_fresh_active_response(&request, owner)
        .test_expect_err("a definitive denial refuses the commit");

    assert!(
        matches!(denied.error, KernelError::GovernedTransactionDenied(ref reason)
            if reason == "active-response authorization denied: compact response plan is not currently valid"),
        "{denied:?}"
    );
    assert!(
        denied.retry.is_none(),
        "a compensated denial keeps no owner"
    );
    let operation = fixture
        .runtime
        .admission_operations
        .load(id)
        .test_unwrap()
        .test_unwrap();
    assert_eq!(
        operation.state(),
        AdmissionOperationState::CompensatedBeforeDispatch
    );
    assert_eq!(
        operation.dispatch_state(),
        AdmissionDispatchState::NotStarted
    );
    assert_eq!(
        fixture
            .runtime
            .approvals
            .get_approval_reservation(id)
            .test_unwrap()
            .test_unwrap()
            .state(),
        ReplayReservationState::Cancelled
    );
    assert_eq!(fixture.runtime.executor.calls(), 0);
    assert_eq!(fixture.runtime.effects.executions(), 0);
}

/// Approval store whose next exact cancellation fails before any write.
struct CancelFault {
    inner: Arc<SqliteApprovalStore>,
    fail_cancel: Arc<AtomicBool>,
}

impl ApprovalStore for CancelFault {
    fn authority_profile(&self) -> ApprovalStoreProfile {
        self.inner.authority_profile()
    }
    fn store_pending(&self, request: &ApprovalRequest) -> Result<(), ApprovalStoreError> {
        self.inner.store_pending(request)
    }
    fn get_pending(&self, id: &str) -> Result<Option<ApprovalRequest>, ApprovalStoreError> {
        self.inner.get_pending(id)
    }
    fn list_pending(
        &self,
        filter: &ApprovalFilter,
    ) -> Result<Vec<ApprovalRequest>, ApprovalStoreError> {
        self.inner.list_pending(filter)
    }
    fn resolve(&self, id: &str, decision: &ApprovalDecision) -> Result<(), ApprovalStoreError> {
        self.inner.resolve(id, decision)
    }
    fn count_approved(&self, subject: &str, policy: &str) -> Result<u64, ApprovalStoreError> {
        self.inner.count_approved(subject, policy)
    }
    fn is_consumed(&self, token: &str, hash: &str) -> Result<bool, ApprovalStoreError> {
        self.inner.is_consumed(token, hash)
    }
    fn get_resolution(&self, id: &str) -> Result<Option<ResolvedApproval>, ApprovalStoreError> {
        self.inner.get_resolution(id)
    }
    fn supports_classified_approval_reservations(&self) -> bool {
        self.inner.supports_classified_approval_reservations()
    }
    fn supports_classified_approval_cancellation(&self) -> bool {
        self.inner.supports_classified_approval_cancellation()
    }
    fn reserve_approval_set(
        &self,
        id: &str,
        set: &ApprovalSetReservationInput,
    ) -> Result<ApprovalReservationInsertOutcome, ApprovalStoreError> {
        self.inner.reserve_approval_set(id, set)
    }
    fn commit_approval_reservation(
        &self,
        id: &str,
        set: &ApprovalSetReservationInput,
    ) -> Result<ApprovalReservationCommitOutcome, ApprovalStoreError> {
        self.inner.commit_approval_reservation(id, set)
    }
    fn cancel_exact_approval_reservation(
        &self,
        id: &str,
        set: &ApprovalSetReservationInput,
    ) -> Result<ApprovalReservationCancelOutcome, ApprovalStoreError> {
        if self.fail_cancel.swap(false, Ordering::AcqRel) {
            return Err(ApprovalStoreError::Backend(
                "injected approval cancellation outage".into(),
            ));
        }
        self.inner.cancel_exact_approval_reservation(id, set)
    }
    fn cancel_approval_reservation(
        &self,
        id: &str,
    ) -> Result<ApprovalReservation, ApprovalStoreError> {
        self.inner.cancel_approval_reservation(id)
    }
    fn get_approval_reservation(
        &self,
        id: &str,
    ) -> Result<Option<ApprovalReservation>, ApprovalStoreError> {
        self.inner.get_approval_reservation(id)
    }
}

/// A governed fixture whose coordinator executes over a kernel with a
/// revocation store that can fail one read. With `fail_cancel`, the approval
/// store can also fail one exact cancellation.
fn transient_commit_fixture(
    fail_cancel: Option<Arc<AtomicBool>>,
) -> (RealAdapterFixture, Arc<RevocationReadFault>) {
    let decorate = |inner: Arc<SqliteApprovalStore>| -> Arc<dyn ApprovalStore> {
        match &fail_cancel {
            Some(fail_cancel) => Arc::new(CancelFault {
                inner,
                fail_cancel: Arc::clone(fail_cancel),
            }),
            None => inner,
        }
    };
    let mut fixture = real_adapter_fixture_with_options(
        chio_security_types::ResponseExecutionMode::Live,
        true,
        RealAdapterFixtureOptions {
            approvals: Some(&decorate),
            ..Default::default()
        },
    );
    let coordinator = Arc::new(KernelAttestedFindingResponseCoordinator::new_unbound(
        fixture.runtime.executor.identity(),
        Arc::clone(&fixture.clock) as Arc<dyn Clock>,
        crate::security::ActiveResponseExecutionProfile::Live,
    ));
    drop(std::mem::replace(
        &mut fixture.runtime.coordinator,
        Arc::clone(&coordinator),
    ));
    let revocations = Arc::new(RevocationReadFault::default());
    Arc::get_mut(&mut fixture.runtime.kernel)
        .test_expect("exclusive fixture kernel")
        .set_revocation_store_handle(revocations.clone());
    coordinator
        .bind_kernel(Arc::clone(&fixture.runtime.kernel))
        .test_unwrap();
    (fixture, revocations)
}

fn load_operation(fixture: &RealAdapterFixture, id: &str) -> AdmissionOperation {
    fixture
        .runtime
        .admission_operations
        .load(id)
        .test_unwrap()
        .test_unwrap()
}

fn approval_state(fixture: &RealAdapterFixture, id: &str) -> ReplayReservationState {
    fixture
        .runtime
        .approvals
        .get_approval_reservation(id)
        .test_unwrap()
        .test_unwrap()
        .state()
}

/// Execute with a transient commit failure whose cancellation also fails.
/// Returns the stranded binding and operation id.
fn strand_after_cancel_failure(
    fixture: &RealAdapterFixture,
    revocations: &RevocationReadFault,
    fail_cancel: &AtomicBool,
) -> (PreparedActiveResponseDispatchBinding, String) {
    let prepared = fixture
        .runtime
        .coordinator
        .prepare_admission(&fixture.plan, fixture.artifacts.clone())
        .test_unwrap();
    let id = real_adapter_prepared_operation_id(&prepared);
    let binding = prepared
        .durable_dispatch_binding(fixture.plan.response_plan())
        .test_unwrap();
    let reserved = load_operation(fixture, &id);
    revocations.fail_next.store(true, Ordering::Release);
    fail_cancel.store(true, Ordering::Release);
    let Err(refused) = fixture
        .runtime
        .coordinator
        .execute_prepared(&fixture.plan, prepared)
    else {
        panic!("a transient commit failure must not execute");
    };
    assert_eq!(refused.kind(), PortErrorKind::Unavailable, "{refused:?}");
    assert!(
        !crate::security::event_consumer::recovery::is_definitively_never_committed(&refused),
        "{refused:?}"
    );
    assert!(
        !fail_cancel.load(Ordering::Acquire),
        "cancellation was not attempted"
    );
    assert_eq!(load_operation(fixture, &id), reserved);
    assert_eq!(
        approval_state(fixture, &id),
        ReplayReservationState::Reserved
    );
    assert_eq!(fixture.runtime.executor.calls(), 0);
    assert_eq!(fixture.runtime.effects.executions(), 0);
    (binding, id)
}

#[test]
fn execute_cancels_a_transient_commit_failure_through_the_returned_owner() {
    let (fixture, revocations) = transient_commit_fixture(None);
    let prepared = fixture
        .runtime
        .coordinator
        .prepare_admission(&fixture.plan, fixture.artifacts.clone())
        .test_unwrap();
    let id = real_adapter_prepared_operation_id(&prepared);
    revocations.fail_next.store(true, Ordering::Release);
    let Err(refused) = fixture
        .runtime
        .coordinator
        .execute_prepared(&fixture.plan, prepared)
    else {
        panic!("a transient commit failure must not execute");
    };

    assert!(
        crate::security::event_consumer::recovery::is_definitively_never_committed(&refused),
        "{refused:?}"
    );
    let operation = load_operation(&fixture, &id);
    assert_eq!(
        operation.state(),
        AdmissionOperationState::CompensatedBeforeDispatch
    );
    assert_eq!(
        operation.dispatch_state(),
        AdmissionDispatchState::NotStarted
    );
    // The record names the transient commit failure, never an operator cancel.
    assert_eq!(operation.last_error(), Some("transient_commit_failure"));
    assert_eq!(
        approval_state(&fixture, &id),
        ReplayReservationState::Cancelled
    );
    // No in-process retry: a retried commit would have reached the executor.
    assert_eq!(fixture.runtime.executor.calls(), 0);
    assert_eq!(fixture.runtime.effects.executions(), 0);
}

#[test]
fn execute_leaves_outcome_unknown_when_the_transient_cancel_also_fails() {
    let fail_cancel = Arc::new(AtomicBool::new(false));
    let (fixture, revocations) = transient_commit_fixture(Some(Arc::clone(&fail_cancel)));
    strand_after_cancel_failure(&fixture, &revocations, &fail_cancel);
}

#[test]
fn expiry_close_compensates_a_preparation_stranded_by_a_failed_transient_cancel() {
    let fail_cancel = Arc::new(AtomicBool::new(false));
    let (fixture, revocations) = transient_commit_fixture(Some(Arc::clone(&fail_cancel)));
    let (binding, id) = strand_after_cancel_failure(&fixture, &revocations, &fail_cancel);

    let plan = fixture.plan.response_plan();
    let _expired =
        chio_test_support::clock::scope_unix_secs(plan.expires_at_unix_ms.div_ceil(1_000));
    fixture
        .runtime
        .coordinator
        .terminate_never_committed(plan, &binding, None)
        .test_unwrap();
    let operation = load_operation(&fixture, &id);
    assert_eq!(
        operation.state(),
        AdmissionOperationState::CompensatedBeforeDispatch
    );
    assert_eq!(
        approval_state(&fixture, &id),
        ReplayReservationState::Cancelled
    );
    assert_eq!(fixture.runtime.executor.calls(), 0);
    assert_eq!(fixture.runtime.effects.executions(), 0);
}
