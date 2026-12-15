use super::*;

type TestResult = Result<(), ApprovalStoreError>;

fn approvals(
    set_hash: &str,
    token_id: &str,
    token_digest: &str,
    deadline: u64,
) -> Result<ApprovalSetReservationInput, ApprovalStoreError> {
    ApprovalSetReservationInput::new(
        set_hash.repeat(32),
        vec![
            ApprovalReservationMember::new("a".into(), "aa".repeat(32))?,
            ApprovalReservationMember::new(token_id.into(), token_digest.repeat(32))?,
        ],
        deadline,
    )
}

fn assert_mismatches_refused(store: &SqliteApprovalStore, row: &ApprovalReservation) -> TestResult {
    for different in [
        approvals("dd", "b", "bb", 2_000)?,
        approvals("cc", "other", "bb", 2_000)?,
        approvals("cc", "b", "ee", 2_000)?,
        approvals("cc", "b", "bb", 2_001)?,
        // Both token IDs and both digests are present, but the pairs have changed.
        ApprovalSetReservationInput::new(
            "cc".repeat(32),
            vec![
                ApprovalReservationMember::new("b".into(), "aa".repeat(32))?,
                ApprovalReservationMember::new("a".into(), "bb".repeat(32))?,
            ],
            2_000,
        )?,
    ] {
        assert!(matches!(
            store.cancel_exact_approval_reservation(row.operation_id(), &different),
            Err(ApprovalStoreError::Replay(_))
        ));
    }
    assert!(matches!(
        store.cancel_exact_approval_reservation(&"22".repeat(32), row.approval_set()),
        Err(ApprovalStoreError::NotFound(_))
    ));
    assert_eq!(
        store.get_approval_reservation(row.operation_id())?.as_ref(),
        Some(row)
    );
    Ok(())
}

#[test]
fn exact_cancellation_checks_the_entire_set_before_applying_or_replaying() -> TestResult {
    let store = SqliteApprovalStore::open_in_memory()?;
    assert!(store.supports_classified_approval_cancellation());
    let id = "11".repeat(32);
    let set = approvals("cc", "b", "bb", 2_000)?;
    let reserved = ApprovalReservation::new(id.clone(), set.clone())?;
    assert_eq!(
        store.reserve_approval_set(&id, &set)?,
        ApprovalReservationInsertOutcome::Created(reserved.clone())
    );
    assert_mismatches_refused(&store, &reserved)?;

    let cancelled = ApprovalReservation::from_persisted_parts(
        id.clone(),
        set.clone(),
        ReplayReservationState::Cancelled,
    )?;
    assert_eq!(
        store.cancel_exact_approval_reservation(&id, &set)?,
        ApprovalReservationCancelOutcome::Applied(cancelled.clone())
    );
    assert_mismatches_refused(&store, &cancelled)?;
    assert_eq!(
        store.cancel_exact_approval_reservation(&id, &set)?,
        ApprovalReservationCancelOutcome::Existing(cancelled)
    );
    assert!(matches!(
        store.commit_approval_reservation(&id, &set),
        Err(ApprovalStoreError::Replay(_))
    ));
    assert!(matches!(
        store.reserve_approval_set(&"22".repeat(32), &set),
        Err(ApprovalStoreError::Replay(_))
    ));
    Ok(())
}

#[test]
fn a_prior_commit_cannot_be_cancelled() -> TestResult {
    let store = SqliteApprovalStore::open_in_memory()?;
    let id = "11".repeat(32);
    let set = approvals("cc", "b", "bb", 2_000)?;
    let _reserved = store.reserve_approval_set(&id, &set)?;
    let committed = ApprovalReservation::from_persisted_parts(
        id.clone(),
        set.clone(),
        ReplayReservationState::Committed,
    )?;
    assert_eq!(
        store.commit_approval_reservation(&id, &set)?,
        ApprovalReservationCommitOutcome::Applied(committed.clone())
    );
    assert!(matches!(
        store.cancel_exact_approval_reservation(&id, &set),
        Err(ApprovalStoreError::Replay(_))
    ));
    assert_eq!(
        store.commit_approval_reservation(&id, &set)?,
        ApprovalReservationCommitOutcome::Existing(committed)
    );
    Ok(())
}

#[test]
fn a_tool_cancellation_never_grants_a_new_cancellation() -> TestResult {
    let store = SqliteApprovalStore::open_in_memory()?;
    let id = "11".repeat(32);
    let set = approvals("cc", "b", "bb", 2_000)?;
    let _reserved = store.reserve_approval_set(&id, &set)?;
    let cancelled = store.cancel_approval_reservation(&id)?;
    assert_eq!(cancelled.state(), ReplayReservationState::Cancelled);
    assert_eq!(
        store.cancel_exact_approval_reservation(&id, &set)?,
        ApprovalReservationCancelOutcome::Existing(cancelled)
    );
    Ok(())
}
