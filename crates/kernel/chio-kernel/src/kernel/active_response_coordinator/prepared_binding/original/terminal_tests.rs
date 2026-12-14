//! Comparisons only. No test constructs a classified dispatch or terminal proof.
use super::*;
use crate::approval::ApprovalReservationMember;
use chio_core_types::crypto::Keypair;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn completion_requires_the_original_executor_and_generation() -> TestResult {
    let first = Keypair::from_seed(&[51; 32]).public_key();
    let second = Keypair::from_seed(&[52; 32]).public_key();
    let identity = ActiveResponseExecutorAuthorityIdentity::new;
    let original = identity(first.clone(), 11)?;
    assert!(same_executor(&original, &original));
    assert!(!same_executor(&original, &identity(first, 12)?));
    assert!(!same_executor(&original, &identity(second, 11)?));
    Ok(())
}

#[test]
fn original_dispatch_time_must_be_in_every_signed_window() -> TestResult {
    let windows = || [10_000..30_000, 12_000..27_000, 11_000..24_000];
    assert_eq!(authorization_seconds(12_000, 12_000, 12, windows())?, 12);
    assert_eq!(authorization_seconds(23_999, 23_999, 23, windows())?, 23);
    assert!(authorization_seconds(11_999, 11_999, 11, windows()).is_err());
    assert!(authorization_seconds(24_000, 24_000, 24, windows()).is_err());
    assert!(authorization_seconds(12_000, 12_001, 12, windows()).is_err());
    assert!(authorization_seconds(12_000, 12_000, 13, windows()).is_err());
    Ok(())
}

#[test]
fn receipt_history_requires_exact_classified_dispatch_and_committed_approval() -> TestResult {
    let approvals = ApprovalSetReservationInput::new(
        "55".repeat(32),
        vec![ApprovalReservationMember::new(
            "vote".into(),
            "66".repeat(32),
        )?],
        200,
    )?;
    let prepared = AdmissionOperation::prepared(PreparedAdmissionOperation {
        kind: AdmissionOperationKind::GovernedActiveResponse,
        coordinator_authority_id: "executor".into(),
        request_id: "request".into(),
        capability_id: "operator".into(),
        authorization_capability_hash: "11".repeat(32),
        request_binding_hash: "22".repeat(32),
        policy_hash: "33".repeat(32),
        broker_attempt_id: None,
        budget_hold_id: None,
        approval_set_hash: Some(approvals.approval_set_hash().into()),
        execution_nonce_id: None,
        coordinator_lease_epoch: 7,
    })?;
    let reserved = prepared.transition_checked(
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
    let id = committed.operation_id();
    let approval =
        |state| ApprovalReservation::from_persisted_parts(id.into(), approvals.clone(), state);
    let applied = approval(ReplayReservationState::Committed)?;
    let mut permit = ActiveResponseDispatchPermit {
        operation: committed.clone(),
        recovery: false,
    };
    let binding = |version, hash: &str| ActiveResponseExecutionApproval::Governed {
        admission_operation_id: id.into(),
        admission_operation_version: version,
        approval_set_hash: hash.into(),
    };
    let expected = binding(committed.version(), approvals.approval_set_hash());
    let check = |permit: &ActiveResponseDispatchPermit| {
        require_committed_dispatch(&committed, &applied, permit, &expected)
    };
    check(&permit)?;
    let pending = approval(ReplayReservationState::Reserved)?;
    assert!(require_committed_dispatch(&committed, &pending, &permit, &expected).is_err());
    let changed = binding(reserved.version(), approvals.approval_set_hash());
    assert!(require_committed_dispatch(&committed, &applied, &permit, &changed).is_err());
    let changed = binding(committed.version(), &"77".repeat(32));
    assert!(require_committed_dispatch(&committed, &applied, &permit, &changed).is_err());
    permit.recovery = true;
    assert!(check(&permit).is_err());
    permit.recovery = false;
    permit.operation = reserved.transition_checked(
        AdmissionOperationState::DispatchCommitted,
        AdmissionDispatchState::Committed,
        8,
        None,
    )?;
    assert!(check(&permit).is_err());
    permit.operation = committed.claim_recovery_checked()?;
    assert!(check(&permit).is_err());
    Ok(())
}
