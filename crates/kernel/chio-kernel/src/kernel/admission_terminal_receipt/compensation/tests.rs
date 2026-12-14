//! Only an uncommitted governed approval can produce a pre-dispatch denial.
use super::*;
use crate::security_admission_operation::PreparedAdmissionOperation;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn prepared() -> TestResult<AdmissionOperation> {
    Ok(AdmissionOperation::prepared(PreparedAdmissionOperation {
        kind: AdmissionOperationKind::GovernedActiveResponse,
        coordinator_authority_id: "executor".into(),
        request_id: "request".into(),
        capability_id: "operator".into(),
        authorization_capability_hash: "11".repeat(32),
        request_binding_hash: "22".repeat(32),
        policy_hash: "33".repeat(32),
        broker_attempt_id: None,
        budget_hold_id: None,
        approval_set_hash: Some("44".repeat(32)),
        execution_nonce_id: None,
        coordinator_lease_epoch: 7,
    })?)
}

fn rejected(operation: &AdmissionOperation, policy: &str, reason: &str) {
    assert!(matches!(
        projections(operation, policy, reason),
        Err(KernelError::Internal(message))
            if message == "governed cancellation lost its original binding"
    ));
}

#[test]
fn denial_requires_the_first_reserved_version_without_an_outcome() -> TestResult {
    let initial = prepared()?;
    let policy = initial.policy_hash();
    rejected(&initial, policy, "cancelled");
    let reserved = initial.transition_checked(
        AdmissionOperationState::ApprovalReserved,
        AdmissionDispatchState::NotStarted,
        7,
        None,
    )?;
    let committed = reserved.transition_checked(
        AdmissionOperationState::DispatchCommitted,
        AdmissionDispatchState::Committed,
        7,
        None,
    )?;
    rejected(&committed, policy, "cancelled");
    rejected(&reserved, &"00".repeat(32), "cancelled");
    let reason = "cancelled by operator";
    let (pending, terminal) = projections(&reserved, policy, reason)?;
    assert_eq!(
        pending.state(),
        AdmissionOperationState::CompensationPending
    );
    assert_eq!(
        terminal.state(),
        AdmissionOperationState::CompensatedBeforeDispatch
    );
    assert_eq!((pending.version(), terminal.version()), (2, 3));
    for row in [pending, terminal] {
        assert!(row.has_same_prepared_binding(&initial));
        assert_eq!(row.dispatch_state(), AdmissionDispatchState::NotStarted);
        assert_eq!(row.coordinator_lease_epoch(), 7);
        assert_eq!(row.last_error(), Some(reason));
        rejected(&row, policy, reason);
    }
    Ok(())
}

#[test]
fn denial_retains_the_same_reason_in_both_rows_and_bounds_utf8_bytes() -> TestResult {
    let reserved = prepared()?.transition_checked(
        AdmissionOperationState::ApprovalReserved,
        AdmissionDispatchState::NotStarted,
        7,
        None,
    )?;
    let policy = reserved.policy_hash();
    let boundary = "è".repeat(512);
    let (pending, terminal) = projections(&reserved, policy, &boundary)?;
    assert_eq!(pending.last_error(), Some(boundary.as_str()));
    assert_eq!(terminal.last_error(), pending.last_error());
    for invalid in ["", "a\0b", &format!("{boundary}a")] {
        rejected(&reserved, policy, invalid);
    }
    Ok(())
}
