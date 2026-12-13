use super::*;
use crate::admission_operation_store::tests::threshold_approval::{
    direct_attachments, enroll_nonce_approvals,
};

// This path goes directly from budget authorization to reservation. No
// proposal or roster was parked on the operation by an earlier transition.
pub(in crate::admission_operation_store::tests::execution_nonce) fn reserve_approvals(
    fixture: &Fixture,
    operation: &AdmissionOperationV1,
    original: &RetainedToolAdmissionRequestV1,
    snapshot: &KernelAuthoritySnapshot,
    subject: &PublicKey,
    reservation: &ThresholdApprovalReplayReservationV1,
) -> TestResult<AdmissionOperationV1> {
    original.validate_binding(operation.binding())?;
    assert_eq!(
        original.request_for_revalidation().capability.subject,
        subject.id()
    );
    assert_eq!(operation.state(), AdmissionOperationState::BudgetAuthorized);
    assert!(operation.threshold_proposal().is_none());
    assert!(operation.threshold_approval_requirement().is_none());
    let proposal = reservation.proposal();
    assert_eq!(proposal.body().subject, subject.id());
    assert_eq!(
        *proposal.policy_authority(),
        snapshot.authorities().capability().public_key()?.id()
    );
    let attachments = direct_attachments(reservation);
    assert!(matches!(
        attachments.as_slice(),
        [
            AdmissionAttachment::ThresholdProposalHash(_),
            AdmissionAttachment::ApprovalSetHash(_),
            AdmissionAttachment::ThresholdProposal(_),
            AdmissionAttachment::ThresholdApprovalRequirement(_),
        ]
    ));
    let command = nonce_command(
        &fixture.store,
        &fixture.fence,
        operation,
        snapshot,
        attachments,
        AdmissionOperationState::ApprovalReserved,
    )?;
    let reserved = fixture
        .store
        .reserve_threshold_approval_and_commit_admission(&command, reservation, now_ms())?
        .into_operation();
    assert_eq!(reserved.threshold_proposal(), Some(proposal));
    assert_eq!(
        reserved.threshold_approval_requirement(),
        Some(reservation.requirement())
    );
    assert_eq!(
        reserved
            .threshold_proposal_hash()
            .ok_or("missing proposal hash")?
            .as_str(),
        proposal.proposal_hash()?
    );
    assert_eq!(
        reserved
            .approval_set_hash()
            .ok_or("missing approval set hash")?
            .as_str(),
        reservation.verified_set().approval_set_hash()?
    );
    Ok(reserved)
}

fn ready_approved(token_seconds: u64) -> TestResult<NonceFixture> {
    let (fixture, originals) = anchored_fixture()?;
    let subject = Keypair::generate().public_key();
    let (operation, original) = nonce_original(
        &fixture,
        &originals,
        &subject,
        "original-request",
        nonce_requirements(Some(token_seconds)),
    )?;
    original.validate_binding(operation.binding())?;
    assert_eq!(
        original.request_for_revalidation().capability.subject,
        subject.id()
    );
    originals.enroll(&operation)?;
    // Register the original authority and the signed evidence before any
    // admission row exists. Only this initial request carries the reservation.
    let approval = enroll_nonce_approvals(&originals, &operation, &subject, token_seconds)?;
    let prepared = begin_enrolled_nonce_fixture(fixture, originals, subject, operation, original)?;
    let mut fixture = advance_nonce_fixture(own_prepared(prepared)?, true, Some(&approval), true)?;
    fixture.operation = fixture
        .fixture
        .store
        .reserve_execution_nonce_and_commit_admission(
            &reserve_command(&fixture)?,
            &fixture.reservation,
            now_ms(),
        )?
        .into_operation();
    Ok(fixture)
}

fn approval_state(fixture: &NonceFixture) -> TestResult<String> {
    Ok(fixture.fixture.store.connection()?.query_row(
        "SELECT state FROM threshold_approval_proposals WHERE operation_id = ?1",
        [fixture.operation.binding().operation_id().as_str()],
        |row| row.get(0),
    )?)
}

#[test]
fn durable_nonce_lifecycle_composed_approval_commits_or_cancels_with_its_effect() -> TestResult {
    for cancel in [false, true] {
        let mut fixture = ready_approved(300)?;
        prepare(&mut fixture)?;
        assert_eq!(approval_state(&fixture)?, "reserved");
        if cancel {
            release(&fixture)?;
            fixture
                .fixture
                .store
                .commit_terminal_projection(&projection(&fixture)?)?;
        } else {
            capture(&mut fixture)?;
        }
        assert_eq!(
            approval_state(&fixture)?,
            if cancel { "cancelled" } else { "committed" }
        );
        assert_eq!(
            state(&fixture)?,
            (
                if cancel {
                    "reversed".into()
                } else {
                    "captured".into()
                },
                2,
                i64::from(!cancel)
            )
        );
    }
    Ok(())
}

#[test]
fn durable_nonce_lifecycle_composed_approval_expiry_prevents_budget_capture() -> TestResult {
    let mut fixture = ready_approved(10)?;
    prepare(&mut fixture)?;
    let expires: i64 = fixture.fixture.store.connection()?.query_row(
        "SELECT proposal_created_at + 10 FROM threshold_approval_proposals",
        [],
        |row| row.get(0),
    )?;
    let command = command(&fixture)?;
    let error = fixture
        .fixture
        .store
        .capture_invocation_and_commit_dispatch(
            &fixture.operation,
            command.recovery_lease(),
            capture_request(&fixture),
            &fixture.fixture.fence,
            u64::try_from(expires)? * 1_000,
        )
        .expect_err("expired approval token captured a budget");
    assert!(
        error
            .to_string()
            .contains("currently valid proposal and tokens"),
        "{error}"
    );
    assert_eq!(approval_state(&fixture)?, "reserved");
    assert_eq!(state(&fixture)?, ("authorized".into(), 1, 0));
    Ok(())
}

#[test]
fn durable_nonce_lifecycle_composed_approval_corruption_prevents_capture() -> TestResult {
    for mutation in [
        "DROP TRIGGER threshold_approval_tokens_no_delete; DELETE FROM threshold_approval_tokens;",
        "DROP TRIGGER threshold_approval_proposals_immutable;
         UPDATE threshold_approval_proposals SET policy_hash = printf('%064d', 0);",
        "DROP TRIGGER threshold_approval_proposals_immutable;
         PRAGMA ignore_check_constraints = ON;
         UPDATE threshold_approval_proposals SET requirement_json = zeroblob(262145);
         PRAGMA ignore_check_constraints = OFF;",
        "DROP TRIGGER threshold_approval_tokens_immutable;
         PRAGMA ignore_check_constraints = ON;
         UPDATE threshold_approval_tokens SET token_json = zeroblob(262145);
         PRAGMA ignore_check_constraints = OFF;",
    ] {
        let mut fixture = ready_approved(300)?;
        prepare(&mut fixture)?;
        let command = command(&fixture)?;
        fixture
            .fixture
            .store
            .connection()?
            .execute_batch(mutation)?;
        let error = fixture
            .fixture
            .store
            .capture_invocation_and_commit_dispatch(
                &fixture.operation,
                command.recovery_lease(),
                capture_request(&fixture),
                &fixture.fixture.fence,
                now_ms(),
            )
            .expect_err("corrupt approval evidence captured a budget");
        assert!(
            error.to_string().contains("threshold") || error.to_string().contains("approval"),
            "{error}"
        );
        assert_eq!(state(&fixture)?, ("authorized".into(), 1, 0));
    }
    Ok(())
}

#[test]
fn durable_nonce_lifecycle_composed_approval_rolls_back_when_nonce_commit_fails() -> TestResult {
    let mut fixture = ready_approved(300)?;
    prepare(&mut fixture)?;
    fixture.fixture.store.connection()?.execute_batch(
        "CREATE TEMP TRIGGER fail_nonce_commit BEFORE INSERT ON admission_execution_nonce_transitions
         WHEN NEW.kind = 'committed' BEGIN SELECT RAISE(ABORT, 'injected composed nonce commit'); END;"
    )?;
    let error = fixture
        .fixture
        .store
        .capture_invocation_and_commit_dispatch(
            &fixture.operation,
            command(&fixture)?.recovery_lease(),
            capture_request(&fixture),
            &fixture.fixture.fence,
            now_ms(),
        )
        .expect_err("nonce cutpoint");
    assert!(
        error.to_string().contains("injected composed nonce commit"),
        "{error}"
    );
    assert_eq!(approval_state(&fixture)?, "reserved");
    assert_eq!(state(&fixture)?, ("authorized".into(), 1, 0));
    Ok(())
}

#[test]
fn durable_nonce_approval_retains_exact_evidence_and_captures_once_across_reopens() -> TestResult {
    let mut fixture = ready_approved(300)?;
    prepare(&mut fixture)?;
    let proposal = fixture
        .operation
        .threshold_proposal()
        .ok_or("missing original proposal")?
        .clone();
    let requirement = fixture
        .operation
        .threshold_approval_requirement()
        .ok_or("missing original requirement")?
        .clone();
    requirement.validate()?;
    fixture = reopen(fixture)?;
    assert_eq!(fixture.operation.threshold_proposal(), Some(&proposal));
    assert_eq!(
        fixture.operation.threshold_approval_requirement(),
        Some(&requirement)
    );
    let (stored_proposal, stored_requirement): (Vec<u8>, Vec<u8>) =
        fixture.fixture.store.connection()?.query_row(
            "SELECT proposal_json, requirement_json FROM threshold_approval_proposals
             WHERE operation_id = ?1 AND state = 'reserved'",
            [fixture.operation.binding().operation_id().as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
    assert_eq!(stored_proposal, chio_core::canonical_json_bytes(&proposal)?);
    assert_eq!(
        stored_requirement,
        chio_core::canonical_json_bytes(&requirement)?
    );

    let command = command(&fixture)?;
    let at = now_ms();
    let attempt = || {
        fixture
            .fixture
            .store
            .capture_invocation_and_commit_dispatch(
                &fixture.operation,
                command.recovery_lease(),
                capture_request(&fixture),
                &fixture.fixture.fence,
                at,
            )
    };
    let (first, committed) = attempt()?;
    assert!(matches!(
        first,
        BudgetInvocationCaptureDecision::Captured(_)
    ));
    let (decision, replayed) = attempt()?;
    assert!(matches!(
        decision,
        BudgetInvocationCaptureDecision::AlreadyCaptured(_)
    ));
    assert_eq!(replayed, committed);
    fixture = reopen(fixture)?;
    assert_eq!(
        fixture.operation.state(),
        AdmissionOperationState::DispatchCommitted
    );
    assert_eq!(fixture.operation.threshold_proposal(), Some(&proposal));
    assert_eq!(
        fixture.operation.threshold_approval_requirement(),
        Some(&requirement)
    );
    assert_eq!(approval_state(&fixture)?, "committed");
    assert_eq!(state(&fixture)?, ("captured".into(), 2, 1));
    let counts: (i64, i64, i64) = fixture.fixture.store.connection()?.query_row(
        "SELECT COUNT(DISTINCT p.proposal_id), COUNT(t.token_id), COUNT(DISTINCT t.approver_fingerprint)
         FROM threshold_approval_proposals p
         JOIN threshold_approval_tokens t ON t.proposal_id = p.proposal_id
         WHERE p.operation_id = ?1",
        [fixture.operation.binding().operation_id().as_str()],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    assert_eq!(counts, (1, 2, 2));
    Ok(())
}

#[test]
fn durable_nonce_capture_refuses_substituted_canonical_approval_requirement() -> TestResult {
    let mut fixture = ready_approved(300)?;
    prepare(&mut fixture)?;
    let command = command(&fixture)?;
    let retained = fixture
        .operation
        .threshold_approval_requirement()
        .ok_or("missing original requirement")?;
    // Changing only the directory leaves both the eligible-set digest and
    // all signed proposal fields intact. The full requirement must still match.
    let mut changed = retained.clone();
    changed.directory_version.push_str("-substituted");
    changed.validate()?;
    assert_eq!(
        retained.eligible_set_digest(),
        changed.eligible_set_digest()
    );
    let bytes = chio_core::canonical_json_bytes(&changed)?;
    let operation_id = fixture.operation.binding().operation_id().as_str();
    {
        let connection = fixture.fixture.store.connection()?;
        connection.execute_batch("DROP TRIGGER threshold_approval_proposals_immutable;")?;
        let changed_rows = connection.execute(
            "UPDATE threshold_approval_proposals SET requirement_json = ?1 WHERE operation_id = ?2",
            rusqlite::params![&bytes, operation_id],
        )?;
        assert_eq!(changed_rows, 1);
    }
    let error = fixture
        .fixture
        .store
        .capture_invocation_and_commit_dispatch(
            &fixture.operation,
            command.recovery_lease(),
            capture_request(&fixture),
            &fixture.fixture.fence,
            now_ms(),
        )
        .expect_err("substituting a canonical approval requirement captured a budget");
    assert!(
        error.to_string().contains("threshold") || error.to_string().contains("approval"),
        "{error}"
    );
    assert_eq!(approval_state(&fixture)?, "reserved");
    assert_eq!(state(&fixture)?, ("authorized".into(), 1, 0));
    Ok(())
}
