//! The same transition must hold before signing and before publication.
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

#[test]
fn only_a_committed_dispatch_can_be_wrapped_once() -> TestResult {
    let initial = prepared()?;
    let policy = initial.policy_hash();
    assert!(
        matches!(checked_terminal_transition(&initial, policy), Err(KernelError::ReceiptSigningFailed(message)) if message == "governed terminal receipt lost its original binding")
    );
    let reserved = initial.transition_checked(
        AdmissionOperationState::ApprovalReserved,
        AdmissionDispatchState::NotStarted,
        7,
        None,
    )?;
    assert!(
        matches!(checked_terminal_transition(&reserved, policy), Err(KernelError::ReceiptSigningFailed(message)) if message == "governed terminal receipt lost its original binding")
    );
    let dispatch = reserved.transition_checked(
        AdmissionOperationState::DispatchCommitted,
        AdmissionDispatchState::Committed,
        7,
        None,
    )?;
    assert!(
        matches!(checked_terminal_transition(&dispatch, &"55".repeat(32)), Err(KernelError::ReceiptSigningFailed(message)) if message == "governed terminal receipt lost its original binding")
    );
    let terminal = checked_terminal_transition(&dispatch, policy)?;
    assert_eq!(terminal.state(), AdmissionOperationState::Completed);
    assert_eq!(
        terminal.dispatch_state(),
        AdmissionDispatchState::EffectCompleted
    );
    assert_eq!(terminal.version(), dispatch.version() + 1);
    assert_eq!(terminal.coordinator_lease_epoch(), 7);
    assert!(terminal.has_same_prepared_binding(&initial));
    assert!(
        matches!(checked_terminal_transition(&terminal, policy), Err(KernelError::ReceiptSigningFailed(message)) if message == "governed terminal receipt lost its original binding")
    );
    Ok(())
}

#[test]
fn a_previous_error_cannot_be_erased_by_success_projection() -> TestResult {
    let initial = prepared()?;
    let dispatch = initial
        .transition_checked(
            AdmissionOperationState::ApprovalReserved,
            AdmissionDispatchState::NotStarted,
            7,
            None,
        )?
        .transition_checked(
            AdmissionOperationState::DispatchCommitted,
            AdmissionDispatchState::Committed,
            7,
            Some("prior authority failure".into()),
        )?;
    assert!(
        matches!(checked_terminal_transition(&dispatch, initial.policy_hash()), Err(KernelError::ReceiptSigningFailed(message)) if message == "governed terminal receipt lost its original binding")
    );
    Ok(())
}
