use super::*;
use crate::security_admission_operation::{
    AdmissionOperationError, AdmissionOperationKind, PreparedAdmissionOperation,
};
use chio_core::sha256_hex;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn operation(id: &str) -> Result<AdmissionOperation, AdmissionOperationError> {
    AdmissionOperation::prepared(PreparedAdmissionOperation {
        kind: AdmissionOperationKind::GovernedActiveResponse,
        coordinator_authority_id: "executor".to_owned(),
        request_id: id.to_owned(),
        capability_id: "operator".to_owned(),
        authorization_capability_hash: sha256_hex(b"operator"),
        request_binding_hash: sha256_hex(id.as_bytes()),
        policy_hash: sha256_hex(b"policy"),
        broker_attempt_id: None,
        budget_hold_id: None,
        approval_set_hash: None,
        execution_nonce_id: None,
        coordinator_lease_epoch: 1,
    })
}

fn receipt(
    owner: &AdmissionOperation,
    evidence: &str,
) -> Result<AdmissionCleanupAction, AdmissionOperationError> {
    AdmissionCleanupAction::pending(
        owner,
        AdmissionCleanupActionKind::TerminalReceipt,
        &evidence,
    )
}

#[test]
fn terminal_action_refuses_another_receipt_in_either_order() -> TestResult {
    let owner = operation("original")?;
    let pending = receipt(&owner, "original")?;
    let other = receipt(&owner, "different")?;
    let completed = pending
        .claim_checked("worker".to_owned(), 1, 2)?
        .acknowledge_checked()?;
    for second in [pending.clone(), other, completed] {
        assert!(terminal_action(vec![pending.clone(), second.clone()], &owner).is_err());
        assert!(terminal_action(vec![second, pending.clone()], &owner).is_err());
    }
    Ok(())
}

#[test]
fn terminal_action_requires_the_exact_operation_and_request() -> TestResult {
    let owner = operation("original")?;
    let other = operation("different")?;
    assert!(terminal_action(Vec::new(), &owner).is_err());
    assert!(terminal_action(vec![receipt(&other, "original")?], &owner).is_err());
    Ok(())
}

#[test]
fn unrelated_cleanup_does_not_hide_or_replace_the_terminal_receipt() -> TestResult {
    let owner = operation("original")?;
    let approval =
        AdmissionCleanupAction::pending(&owner, AdmissionCleanupActionKind::Approval, &"approval")?;
    assert!(terminal_action(vec![approval.clone()], &owner).is_err());
    let pending = receipt(&owner, "original")?;
    let claimed = pending.claim_checked("worker".to_owned(), 1, 2)?;
    let completed = claimed.acknowledge_checked()?;
    for action in [pending, claimed, completed] {
        let actual = terminal_action(vec![approval.clone(), action.clone()], &owner)?;
        assert_eq!(actual, action);
    }
    Ok(())
}
