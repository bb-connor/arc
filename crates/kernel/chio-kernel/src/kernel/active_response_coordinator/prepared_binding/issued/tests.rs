use super::*;
use crate::approval::ApprovalReservationMember;
use chio_core_types::crypto::sha256_hex;
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[test]
fn phases_can_move_between_host_callbacks() {
    fn movable<T: Send + Sync + 'static>() {}
    movable::<FreshActiveResponsePreparation>();
    movable::<FreshActiveResponseCommit>();
}

#[test]
fn after_entry_a_denial_is_not_proof_that_reservation_failed() {
    assert!(matches!(
        unresolved(active_response_denied("contended")),
        KernelError::Internal(_)
    ));
    let error = unresolved(KernelError::Internal("unknown acknowledgement".into()));
    assert!(matches!(error, KernelError::Internal(reason) if reason == "unknown acknowledgement"));
}

fn reservation(
    id: &str,
    deadline: u64,
    state: ReplayReservationState,
) -> TestResult<ApprovalReservation> {
    let set = ApprovalSetReservationInput::new(
        sha256_hex(b"selected-approvals"),
        vec![ApprovalReservationMember::new(
            "member".into(),
            sha256_hex(b"member"),
        )?],
        deadline,
    )?;
    Ok(ApprovalReservation::from_persisted_parts(
        sha256_hex(id.as_bytes()),
        set,
        state,
    )?)
}

#[test]
fn only_the_winning_cancellation_can_project_a_denial() -> TestResult {
    use ApprovalReservationCancelOutcome::{Applied, Existing};
    use ReplayReservationState::{Cancelled, Committed, Reserved};

    let held = reservation("selected", 70, Reserved)?;
    let winner = reservation("selected", 70, Cancelled)?;
    assert_eq!(
        require_cancellation(Applied(winner.clone()), &held)?,
        winner
    );
    let refused = |outcome, previous: &ApprovalReservation| {
        assert!(matches!(
            require_cancellation(outcome, previous),
            Err(KernelError::Internal(reason))
                if reason.ends_with("exact fresh approval cancellation was not confirmed")
        ));
    };
    refused(Existing(winner.clone()), &held);
    for row in [
        reservation("other", 70, Cancelled)?,
        reservation("selected", 71, Cancelled)?,
        held.clone(),
        reservation("selected", 70, Committed)?,
    ] {
        refused(Applied(row), &held);
    }
    refused(Applied(winner.clone()), &winner);
    Ok(())
}
