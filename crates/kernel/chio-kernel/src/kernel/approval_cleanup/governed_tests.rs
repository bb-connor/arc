use super::*;
use crate::approval::{
    ApprovalDecision, ApprovalFilter, ApprovalRequest, ApprovalReservationCancelOutcome,
    ApprovalReservationCommitOutcome, ApprovalReservationCreateOutcome, ApprovalReservationMember,
    ApprovalStoreError, ApprovalStoreProfile, ResolvedApproval,
};
use crate::security_admission_operation::{AdmissionOperationState, PreparedAdmissionOperation};
use std::sync::Mutex;

type StoreResult<T> = Result<T, ApprovalStoreError>;

fn set(token: &str, digest: &str, deadline: u64) -> ApprovalSetReservationInput {
    ApprovalSetReservationInput::new(
        "a".repeat(64),
        vec![ApprovalReservationMember::new(token.into(), digest.repeat(64)).unwrap()],
        deadline,
    )
    .unwrap()
}

fn prepared(kind: AdmissionOperationKind) -> AdmissionOperation {
    AdmissionOperation::prepared(PreparedAdmissionOperation {
        kind,
        coordinator_authority_id: "coordinator".into(),
        request_id: "request".into(),
        capability_id: "capability".into(),
        authorization_capability_hash: "1".repeat(64),
        request_binding_hash: "2".repeat(64),
        policy_hash: "3".repeat(64),
        broker_attempt_id: None,
        budget_hold_id: None,
        approval_set_hash: Some("a".repeat(64)),
        execution_nonce_id: None,
        coordinator_lease_epoch: 1,
    })
    .unwrap()
}

fn reserved() -> AdmissionOperation {
    prepared(AdmissionOperationKind::GovernedActiveResponse)
        .transition_checked(
            AdmissionOperationState::ApprovalReserved,
            AdmissionDispatchState::NotStarted,
            1,
            None,
        )
        .unwrap()
}

fn pending(kind: AdmissionOperationKind) -> AdmissionOperation {
    let operation = match kind {
        AdmissionOperationKind::GovernedActiveResponse => reserved(),
        AdmissionOperationKind::ToolDispatch => prepared(kind),
    };
    operation
        .transition_checked(
            AdmissionOperationState::CompensationPending,
            AdmissionDispatchState::NotStarted,
            1,
            None,
        )
        .unwrap()
}

fn payload(operation: &AdmissionOperation) -> ApprovalCleanupPayload {
    ApprovalCleanupPayload {
        schema: "chio.admission-cleanup.approval.v1".into(),
        operation_id: operation.operation_id().into(),
        approval_set: set("token", "b", 123),
    }
}

fn row(input: &ApprovalCleanupPayload, state: ReplayReservationState) -> ApprovalReservation {
    ApprovalReservation::from_persisted_parts(
        input.operation_id.clone(),
        input.approval_set.clone(),
        state,
    )
    .unwrap()
}

// Script the authoritative read independently of the operation journal.
// Legacy writes would succeed, so an accidental fallback is observable.
struct Store {
    expected: ApprovalCleanupPayload,
    read: Result<Option<ApprovalReservation>, ()>,
    classified_reservations: bool,
    classified_cancellation: bool,
    calls: Mutex<Vec<&'static str>>,
}

impl Store {
    fn new(input: &ApprovalCleanupPayload, read: Result<Option<ApprovalReservation>, ()>) -> Self {
        Self {
            expected: input.clone(),
            read,
            classified_reservations: true,
            classified_cancellation: true,
            calls: Mutex::default(),
        }
    }

    fn assert_calls(&self, expected: &[&str]) {
        assert_eq!(self.calls.lock().unwrap().as_slice(), expected);
    }
}

impl ApprovalStore for Store {
    fn authority_profile(&self) -> ApprovalStoreProfile {
        ApprovalStoreProfile::SingleNodeDurable
    }

    fn supports_classified_approval_reservations(&self) -> bool {
        self.classified_reservations
    }

    fn supports_classified_approval_cancellation(&self) -> bool {
        self.classified_cancellation
    }

    fn get_approval_reservation(&self, id: &str) -> StoreResult<Option<ApprovalReservation>> {
        self.calls.lock().unwrap().push("read");
        assert_eq!(id, self.expected.operation_id);
        self.read
            .clone()
            .map_err(|()| ApprovalStoreError::Backend("lookup failed".into()))
    }

    fn reserve_approval_set(
        &self,
        id: &str,
        input: &ApprovalSetReservationInput,
    ) -> StoreResult<ApprovalReservationCreateOutcome> {
        self.calls.lock().unwrap().push("reserve");
        assert_eq!(id, self.expected.operation_id);
        assert_eq!(input, &self.expected.approval_set);
        Ok(ApprovalReservationCreateOutcome::Created(
            ApprovalReservation::new(id.into(), input.clone())?,
        ))
    }

    fn cancel_approval_reservation(&self, id: &str) -> StoreResult<ApprovalReservation> {
        self.calls.lock().unwrap().push("cancel");
        assert_eq!(id, self.expected.operation_id);
        Ok(row(&self.expected, ReplayReservationState::Cancelled))
    }

    fn cancel_exact_approval_reservation(
        &self,
        _: &str,
        _: &ApprovalSetReservationInput,
    ) -> StoreResult<ApprovalReservationCancelOutcome> {
        panic!("recovery attempted a fresh cancellation")
    }

    fn commit_approval_reservation(
        &self,
        _: &str,
        _: &ApprovalSetReservationInput,
    ) -> StoreResult<ApprovalReservationCommitOutcome> {
        panic!("recovery attempted a fresh commit")
    }

    fn store_pending(&self, _: &ApprovalRequest) -> StoreResult<()> {
        unreachable!()
    }
    fn get_pending(&self, _: &str) -> StoreResult<Option<ApprovalRequest>> {
        unreachable!()
    }
    fn list_pending(&self, _: &ApprovalFilter) -> StoreResult<Vec<ApprovalRequest>> {
        unreachable!()
    }
    fn resolve(&self, _: &str, _: &ApprovalDecision) -> StoreResult<()> {
        unreachable!()
    }
    fn count_approved(&self, _: &str, _: &str) -> StoreResult<u64> {
        unreachable!()
    }
    fn is_consumed(&self, _: &str, _: &str) -> StoreResult<bool> {
        unreachable!()
    }
    fn get_resolution(&self, _: &str) -> StoreResult<Option<ResolvedApproval>> {
        unreachable!()
    }
}

fn kernel() -> ChioKernel {
    ChioKernel::new_with_clock(
        crate::kernel::settlement_test_config(),
        chio_test_support::clock::clock(),
    )
    .unwrap()
}

#[test]
fn governed_recovery_refuses_a_commit_that_won_the_race() {
    let operation = pending(AdmissionOperationKind::GovernedActiveResponse);
    let input = payload(&operation);
    let store = Store::new(
        &input,
        Ok(Some(row(&input, ReplayReservationState::Committed))),
    );
    assert!(kernel()
        .execute_approval_cleanup(Some(&store), &operation, input)
        .is_err());
    store.assert_calls(&["read"]);
}

#[test]
fn governed_recovery_never_reserves_or_cancels() {
    let kernel = kernel();
    let operation = pending(AdmissionOperationKind::GovernedActiveResponse);
    let input = payload(&operation);
    for (read, allowed) in [
        (
            Ok(Some(row(&input, ReplayReservationState::Cancelled))),
            true,
        ),
        (
            Ok(Some(row(&input, ReplayReservationState::Reserved))),
            false,
        ),
        (Ok(None), false),
        (Err(()), false),
    ] {
        let store = Store::new(&input, read);
        let result = kernel.execute_approval_cleanup(Some(&store), &operation, input.clone());
        store.assert_calls(&["read"]);
        assert_eq!(result.is_ok(), allowed);
    }
}

#[test]
fn governed_readback_rechecks_the_complete_tuple_and_the_terminal_record() {
    let operation = pending(AdmissionOperationKind::GovernedActiveResponse)
        .transition_checked(
            AdmissionOperationState::CompensatedBeforeDispatch,
            AdmissionDispatchState::NotStarted,
            1,
            None,
        )
        .unwrap();
    let input = payload(&operation);
    let check = |candidate: ApprovalCleanupPayload| {
        let store = Store::new(
            &input,
            Ok(Some(row(&candidate, ReplayReservationState::Cancelled))),
        );
        let result =
            require_cancelled_governed_approval(Some(&store), &operation, &input.approval_set);
        store.assert_calls(&["read"]);
        result
    };
    check(input.clone()).unwrap();
    assert!(check(ApprovalCleanupPayload {
        operation_id: "d".repeat(64),
        ..input.clone()
    })
    .is_err());
    for approval_set in [
        ApprovalSetReservationInput::new(
            "f".repeat(64),
            input.approval_set.members().to_vec(),
            123,
        )
        .unwrap(),
        set("other", "b", 123),
        set("token", "c", 123),
        set("token", "b", 124),
    ] {
        assert!(check(ApprovalCleanupPayload {
            approval_set,
            ..input.clone()
        })
        .is_err());
    }
}

#[test]
fn governed_cleanup_requires_both_classifications_and_original_pre_dispatch_input() {
    let kernel = kernel();
    let operation = pending(AdmissionOperationKind::GovernedActiveResponse);
    let input = payload(&operation);
    let check = |store: &Store, request| {
        assert!(kernel
            .execute_approval_cleanup(Some(store), &operation, request)
            .is_err());
        store.assert_calls(&[]);
    };
    let mut store = Store::new(
        &input,
        Ok(Some(row(&input, ReplayReservationState::Cancelled))),
    );
    assert!(require_cancelled_governed_approval(None, &operation, &input.approval_set).is_err());
    store.classified_cancellation = false;
    check(&store, input.clone());
    store.classified_cancellation = true;
    store.classified_reservations = false;
    check(&store, input.clone());
    store.classified_reservations = true;
    let mut wrong = input.clone();
    wrong.operation_id = "d".repeat(64);
    check(&store, wrong);
    let mut wrong = input.clone();
    wrong.approval_set = ApprovalSetReservationInput::new(
        "d".repeat(64),
        input.approval_set.members().to_vec(),
        123,
    )
    .unwrap();
    check(&store, wrong);
    let mut invalid = serde_json::to_value(&input.approval_set).unwrap();
    invalid["proposal_deadline"] = 0.into();
    check(
        &store,
        ApprovalCleanupPayload {
            approval_set: serde_json::from_value(invalid).unwrap(),
            ..input.clone()
        },
    );
    let dispatched = reserved()
        .transition_checked(
            AdmissionOperationState::DispatchCommitted,
            AdmissionDispatchState::Committed,
            1,
            None,
        )
        .unwrap();
    assert!(kernel
        .execute_approval_cleanup(Some(&store), &dispatched, input.clone())
        .is_err());
    let tool = pending(AdmissionOperationKind::ToolDispatch);
    assert!(require_cancelled_governed_approval(Some(&store), &tool, &input.approval_set).is_err());
    store.assert_calls(&[]);
}

#[test]
fn tool_cleanup_preserves_consumed_commits_and_legacy_reservation_and_cancellation() {
    let kernel = kernel();
    let operation = pending(AdmissionOperationKind::ToolDispatch);
    let input = payload(&operation);
    for (read, expected) in [
        (Some(ReplayReservationState::Committed), &["read"][..]),
        (Some(ReplayReservationState::Cancelled), &["read"][..]),
        (
            Some(ReplayReservationState::Reserved),
            &["read", "cancel"][..],
        ),
        (None, &["read", "reserve", "cancel"][..]),
    ] {
        let mut store = Store::new(&input, Ok(read.map(|state| row(&input, state))));
        store.classified_cancellation = false;
        kernel
            .execute_approval_cleanup(Some(&store), &operation, input.clone())
            .unwrap();
        store.assert_calls(expected);
    }
}
