use super::*;
use chio_core::crypto::PublicKey;
use chio_kernel::ThresholdApprovalReplayReservationV1;

#[path = "threshold_approval/authority.rs"]
mod authority;
pub(super) use authority::ThresholdOriginals;
use authority::{Plan, Window};

#[path = "threshold_approval/qualification.rs"]
mod qualification;

fn approval_plan(
    originals: &AnchoredOriginals,
    operation: &AdmissionOperationV1,
    proposal_id: &str,
    token_ids: [&str; 2],
    window: Window,
) -> Plan {
    Plan::new(
        originals,
        operation,
        &Keypair::generate().public_key(),
        sha256_hex(b"threshold-intent"),
        proposal_id,
        token_ids,
        window,
    )
    .expect("independent threshold policy")
}

pub(super) fn enroll_nonce_approvals(
    originals: &AnchoredOriginals,
    operation: &AdmissionOperationV1,
    subject: &PublicKey,
    token_seconds: u64,
) -> AnchoredTestResult<ThresholdApprovalReplayReservationV1> {
    let created_at = now_ms() / 1_000;
    let window = Window {
        expires_at: created_at
            .checked_add(token_seconds)
            .ok_or("approval expiry overflow")?,
        ..Window::live(created_at)
    };
    Plan::new(
        originals,
        operation,
        subject,
        sha256_hex(b"nonce-approval-test-intent"),
        "nonce-approval-proposal",
        ["nonce-approval-token-0", "nonce-approval-token-1"],
        window,
    )?
    .enroll(originals, operation)
}

#[cfg(unix)]
pub(super) fn enroll_parked_approvals(
    originals: &AnchoredOriginals,
    operation: &AdmissionOperationV1,
    subject: &PublicKey,
) -> AnchoredTestResult<ThresholdApprovalReplayReservationV1> {
    let request_id = operation.binding().request_id().as_str();
    Plan::new(
        originals,
        operation,
        subject,
        sha256_hex(b"parked-approval-intent"),
        operation.binding().operation_id().as_str(),
        [
            &format!("{request_id}-token-0"),
            &format!("{request_id}-token-1"),
        ],
        Window::live(now_ms() / 1_000),
    )?
    .parked_for(operation)
    .enroll(originals, operation)
}

fn reservation_hashes(
    reservation: &ThresholdApprovalReplayReservationV1,
) -> Vec<AdmissionAttachment> {
    let proposal_hash = reservation
        .proposal()
        .proposal_hash()
        .expect("proposal hash");
    let set_hash = reservation
        .verified_set()
        .approval_set_hash()
        .expect("set hash");
    vec![
        AdmissionAttachment::ThresholdProposalHash(
            AdmissionDigest::try_new("threshold_proposal_hash", proposal_hash)
                .expect("proposal digest"),
        ),
        AdmissionAttachment::ApprovalSetHash(
            AdmissionDigest::try_new("approval_set_hash", set_hash).expect("set digest"),
        ),
    ]
}

pub(super) fn direct_attachments(
    reservation: &ThresholdApprovalReplayReservationV1,
) -> Vec<AdmissionAttachment> {
    let mut attachments = reservation_hashes(reservation);
    attachments.push(AdmissionAttachment::ThresholdProposal(Box::new(
        reservation.proposal().clone(),
    )));
    attachments.push(AdmissionAttachment::ThresholdApprovalRequirement(Box::new(
        reservation.requirement().clone(),
    )));
    attachments
}

fn enroll_and_begin(
    fixture: &Fixture,
    originals: &AnchoredOriginals,
    operation: &AdmissionOperationV1,
    plan: &Plan,
    now: u64,
) -> ThresholdApprovalReplayReservationV1 {
    originals
        .enroll(operation)
        .expect("enroll prepared operation");
    let reservation = plan
        .enroll(originals, operation)
        .expect("enroll original threshold approval");
    fixture
        .store
        .begin(operation, &fixture.fence, now)
        .expect("begin");
    reservation
}

fn reserve(
    fixture: &Fixture,
    operation: &AdmissionOperationV1,
    reservation: &ThresholdApprovalReplayReservationV1,
    now: u64,
) -> Result<AdmissionOperationV1, AdmissionOperationStoreError> {
    let command = reservation_command(fixture, operation, reservation, now);
    fixture
        .store
        .reserve_threshold_approval_and_commit_admission(&command, reservation, now)
        .map(|result| result.into_operation())
}

fn reservation_command(
    fixture: &Fixture,
    operation: &AdmissionOperationV1,
    reservation: &ThresholdApprovalReplayReservationV1,
    now: u64,
) -> AdmissionOperationCommand {
    let attachments = if operation.threshold_proposal().is_some() {
        reservation_hashes(reservation)
    } else {
        direct_attachments(reservation)
    };
    let lease = claim(fixture, operation, "threshold-worker", now);
    AdmissionOperationCommand::new(
        operation.binding().operation_id().clone(),
        operation.version(),
        lease,
        attachments,
        Some(AdmissionOperationState::ApprovalReserved),
        None,
        None,
    )
    .expect("reservation command")
}

fn transition(
    fixture: &Fixture,
    operation: &AdmissionOperationV1,
    state: AdmissionOperationState,
    now: u64,
) -> AdmissionOperationV1 {
    let lease = claim(fixture, operation, "threshold-worker", now);
    let command = AdmissionOperationCommand::new(
        operation.binding().operation_id().clone(),
        operation.version(),
        lease,
        Vec::new(),
        Some(state),
        None,
        None,
    )
    .expect("transition command");
    fixture
        .store
        .compare_and_swap(&command, now)
        .expect("transition")
        .into_operation()
}

#[test]
fn threshold_replay_reservation_scopes_token_ids_to_each_proposal() {
    let (fixture, originals) = anchored_fixture().expect("authority fixture");
    let now = now_ms();
    let created_at = now / 1_000;
    let first = prepared_operation(
        &fixture.fence,
        AdmissionOperationKind::GovernedActiveResponse,
        "threshold-request-a",
        "threshold-capability-a",
    );
    let plan = approval_plan(
        &originals,
        &first,
        "threshold-proposal-a",
        ["threshold-token-a", "threshold-token-b"],
        Window::live(created_at),
    );
    let reservation = enroll_and_begin(&fixture, &originals, &first, &plan, now);
    let reserved = reserve(&fixture, &first, &reservation, now + 1).expect("reserve first");
    assert_eq!(reserved.state(), AdmissionOperationState::ApprovalReserved);

    let connection = fixture.store.connection().expect("connection");
    let stored: (String, i64, String) = connection
        .query_row(
            "SELECT state, proposal_deadline, approval_set_hash FROM threshold_approval_proposals WHERE operation_id = ?1",
            [first.binding().operation_id().as_str()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .expect("stored proposal");
    assert_eq!(stored.0, "reserved");
    assert_eq!(stored.1, i64::try_from(created_at + 300).expect("deadline"));
    assert_eq!(
        stored.2,
        reservation
            .verified_set()
            .approval_set_hash()
            .expect("set hash")
    );
    let token_count: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM threshold_approval_tokens WHERE proposal_id = ?1",
            [reservation.proposal().body().proposal_id.as_str()],
            |row| row.get(0),
        )
        .expect("token count");
    assert_eq!(token_count, 2);
    drop(connection);

    let second = prepared_operation(
        &fixture.fence,
        AdmissionOperationKind::GovernedActiveResponse,
        "threshold-request-b",
        "threshold-capability-b",
    );
    let plan = approval_plan(
        &originals,
        &second,
        "threshold-proposal-b",
        ["threshold-token-a", "threshold-token-b"],
        Window::live(created_at),
    );
    let second_reservation = enroll_and_begin(&fixture, &originals, &second, &plan, now + 2);
    let second_reserved =
        reserve(&fixture, &second, &second_reservation, now + 3).expect("reserve second");
    assert_eq!(
        second_reserved.state(),
        AdmissionOperationState::ApprovalReserved
    );
    let connection = fixture.store.connection().expect("connection");
    let scoped_token_count: i64 = connection
        .query_row(
            r#"
            SELECT COUNT(*)
            FROM threshold_approval_tokens
            WHERE token_id IN ('threshold-token-a', 'threshold-token-b')
            "#,
            [],
            |row| row.get(0),
        )
        .expect("scoped token count");
    assert_eq!(scoped_token_count, 4);
}

#[test]
fn threshold_replay_state_commits_when_dispatch_commits() {
    let (fixture, originals) = anchored_fixture().expect("authority fixture");
    let now = now_ms();
    let operation = prepared_operation(
        &fixture.fence,
        AdmissionOperationKind::GovernedActiveResponse,
        "threshold-request-commit",
        "threshold-capability-commit",
    );
    let plan = approval_plan(
        &originals,
        &operation,
        "threshold-proposal-commit",
        ["threshold-token-commit-a", "threshold-token-commit-b"],
        Window::live(now / 1_000),
    );
    let reservation = enroll_and_begin(&fixture, &originals, &operation, &plan, now);
    let reserved = reserve(&fixture, &operation, &reservation, now + 1).expect("reserve");
    let ready = transition(
        &fixture,
        &reserved,
        AdmissionOperationState::ReadyToDispatch,
        now + 2,
    );
    let committed = transition(
        &fixture,
        &ready,
        AdmissionOperationState::DispatchCommitted,
        now + 3,
    );
    assert_eq!(
        committed.state(),
        AdmissionOperationState::DispatchCommitted
    );
    let connection = fixture.store.connection().expect("connection");
    let state: String = connection
        .query_row(
            "SELECT state FROM threshold_approval_proposals WHERE operation_id = ?1",
            [operation.binding().operation_id().as_str()],
            |row| row.get(0),
        )
        .expect("replay state");
    assert_eq!(state, "committed");
}

fn prepared_approval_and_budget_operation(
    fence: &StoreMutationFence,
    request_id: &str,
    capability_id: &str,
    execution_nonce: bool,
) -> AdmissionOperationV1 {
    let namespace = AuthenticatedRequestNamespace::for_local_system(identifier(
        "coordinator_authority_id",
        "local-test-authority",
    ))
    .expect("namespace");
    let requirements = AdmissionParticipantRequirements {
        broker_attempt: true,
        budget_capture: true,
        approval: true,
        execution_nonce,
        ..AdmissionParticipantRequirements::NONE
    };
    let binding = AdmissionOperationBindingV1::new(AdmissionOperationBindingInputV1 {
        kind: AdmissionOperationKind::ToolDispatch,
        namespace,
        request_id: identifier("request_id", request_id),
        capability_id: identifier("capability_id", capability_id),
        authorization_capability_hash: digest("authorization_capability_hash", 'a'),
        request_binding: AdmissionRequestBindingV1::new(
            digest("immutable_request_hash", 'b'),
            requirements,
        )
        .expect("request binding"),
        policy_hash: digest("policy_hash", 'c'),
        effect_class: SideEffectClass::SideEffecting,
    })
    .expect("binding");
    AdmissionOperationV1::prepare(binding, fence.owner_epoch).expect("prepared operation")
}

fn park(
    fixture: &Fixture,
    originals: &AnchoredOriginals,
    now: u64,
) -> (AdmissionOperationV1, ThresholdApprovalReplayReservationV1) {
    let operation = prepared_approval_and_budget_operation(
        &fixture.fence,
        "approval-required-request",
        "approval-required-capability",
        false,
    );
    let plan = approval_plan(
        originals,
        &operation,
        operation.binding().operation_id().as_str(),
        ["approval-required-token-a", "approval-required-token-b"],
        Window::live(now / 1_000),
    )
    .parked_for(&operation);
    let reservation = enroll_and_begin(fixture, originals, &operation, &plan, now);

    let lease = claim(fixture, &operation, "threshold-worker", now + 1);
    let registered = fixture
        .store
        .compare_and_swap(
            &AdmissionOperationCommand::new(
                operation.binding().operation_id().clone(),
                operation.version(),
                lease,
                vec![AdmissionAttachment::BrokerAttempt(provider_attempt(
                    &operation,
                    "approval-required-attempt",
                ))],
                Some(AdmissionOperationState::BrokerAttemptRegistered),
                None,
                None,
            )
            .expect("broker attempt command"),
            now + 2,
        )
        .expect("register broker attempt")
        .into_operation();

    let proposal_hash = reservation
        .proposal()
        .artifact_digest()
        .expect("proposal hash");
    let lease = claim(fixture, &registered, "threshold-worker", now + 3);
    let command = AdmissionOperationCommand::new(
        registered.binding().operation_id().clone(),
        registered.version(),
        lease,
        vec![
            AdmissionAttachment::ThresholdProposalHash(
                AdmissionDigest::try_new("threshold_proposal_hash", proposal_hash)
                    .expect("proposal digest"),
            ),
            AdmissionAttachment::BudgetHoldId(identifier(
                "budget_hold_id",
                "approval-required-hold",
            )),
            AdmissionAttachment::ThresholdProposal(Box::new(reservation.proposal().clone())),
            AdmissionAttachment::ThresholdApprovalRequirement(Box::new(
                reservation.requirement().clone(),
            )),
        ],
        Some(AdmissionOperationState::ApprovalRequired),
        None,
        None,
    )
    .expect("approval-required command");

    // The generic compare-and-swap is the path that writes this state, so the SQL
    // state CHECK has to admit it or the transition can never be persisted.
    let advanced = fixture
        .store
        .compare_and_swap(&command, now + 4)
        .expect("advance to approval_required")
        .into_operation();
    assert_eq!(advanced.state(), AdmissionOperationState::ApprovalRequired);
    assert_eq!(advanced.threshold_proposal(), Some(reservation.proposal()));
    assert_eq!(
        advanced.threshold_approval_requirement(),
        Some(reservation.requirement())
    );
    (advanced, reservation)
}

#[test]
fn parked_pair_requires_only_the_two_identity_hashes_for_reservation() -> AnchoredTestResult {
    let (fixture, originals) = anchored_fixture()?;
    let now = now_ms();
    let (parked, reservation) = park(&fixture, &originals, now);
    let budget = transition(
        &fixture,
        &parked,
        AdmissionOperationState::BudgetAuthorized,
        now + 5,
    );
    let command = reservation_command(&fixture, &budget, &reservation, now + 6);
    assert_eq!(
        command.attachments(),
        reservation_hashes(&reservation).as_slice()
    );
    let reserved = fixture
        .store
        .reserve_threshold_approval_and_commit_admission(&command, &reservation, now + 6)?
        .into_operation();
    assert_eq!(reserved.state(), AdmissionOperationState::ApprovalReserved);
    assert_eq!(reserved.threshold_proposal(), parked.threshold_proposal());
    assert_eq!(
        reserved.threshold_approval_requirement(),
        parked.threshold_approval_requirement()
    );
    Ok(())
}

#[test]
fn approval_required_operations_join_recovery_pages_only_after_their_deadline() {
    let (fixture, originals) = anchored_fixture().expect("authority fixture");
    let now = now_ms();
    let created_at = now / 1_000;
    let (advanced, _) = park(&fixture, &originals, now);

    let connection = fixture.store.connection().expect("connection");
    let state: String = connection
        .query_row(
            "SELECT state FROM admission_operations WHERE operation_id = ?1",
            [advanced.binding().operation_id().as_str()],
            |row| row.get(0),
        )
        .expect("persisted state");
    assert_eq!(state, "approval_required");
    drop(connection);

    let later = prepared_operation(
        &fixture.fence,
        AdmissionOperationKind::ToolDispatch,
        "recoverable-after-approval-required",
        "recoverable-after-approval-required-capability",
    );
    originals.enroll(&later).expect("enroll recovery operation");
    fixture
        .store
        .begin(&later, &fixture.fence, now + 5)
        .expect("begin later recoverable operation");
    assert_eq!(
        fixture
            .store
            .list_recoverable(now + 6, 1)
            .expect("recovery page must pass pending approval"),
        vec![later.clone()]
    );

    let deadline_unix_ms = (created_at + 300) * 1_000;
    assert_eq!(
        fixture
            .store
            .list_recoverable(deadline_unix_ms - 1, 2)
            .expect("live parked operation stays excluded"),
        vec![later.clone()]
    );
    let mut expected = vec![later, advanced];
    expected.sort_by(|left, right| {
        left.binding()
            .operation_id()
            .cmp(right.binding().operation_id())
    });
    assert_eq!(
        fixture
            .store
            .list_recoverable(deadline_unix_ms, 2)
            .expect("expired parked operation joins the page"),
        expected
    );
}
