use super::*;

fn prepared(
    fixture: &Fixture,
    originals: &AnchoredOriginals,
    now: u64,
    window: Window,
) -> (
    AdmissionOperationV1,
    Plan,
    ThresholdApprovalReplayReservationV1,
) {
    let operation = prepared_operation(
        &fixture.fence,
        AdmissionOperationKind::GovernedActiveResponse,
        "qualified-threshold-request",
        "qualified-threshold-capability",
    );
    let plan = qualified_plan(originals, &operation, window);
    let reservation = enroll_and_begin(fixture, originals, &operation, &plan, now);
    (operation, plan, reservation)
}

fn qualified_plan(
    originals: &AnchoredOriginals,
    operation: &AdmissionOperationV1,
    window: Window,
) -> Plan {
    approval_plan(
        originals,
        operation,
        "qualified-threshold-proposal",
        ["qualified-token-a", "qualified-token-b"],
        window,
    )
}

fn counts(fixture: &Fixture) -> (i64, i64, i64) {
    fixture
        .store
        .connection()
        .expect("connection")
        .query_row(
            "SELECT (SELECT COUNT(*) FROM threshold_approval_proposals),
                    (SELECT COUNT(*) FROM threshold_approval_tokens),
                    (SELECT COUNT(*) FROM admission_operation_commits)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .expect("counts")
}

fn assert_unchanged(fixture: &Fixture, operation: &AdmissionOperationV1, before: (i64, i64, i64)) {
    assert_eq!(counts(fixture), before);
    assert_eq!(
        fixture
            .store
            .load_by_operation_id(operation.binding().operation_id())
            .expect("readable operation"),
        Some(operation.clone())
    );
}

#[test]
fn threshold_reservation_rejects_foreign_participant_attachments_atomically() {
    for extra in [
        AdmissionAttachment::ExecutionNonceId(identifier("nonce_id", "unreserved-nonce")),
        AdmissionAttachment::SupplementalAuthorizationDigest(digest("supplemental", 'e')),
    ] {
        let (fixture, originals) = anchored_fixture().expect("authority fixture");
        let now = now_ms();
        let mut operation = prepared_approval_and_budget_operation(
            &fixture.fence,
            "qualified-threshold-request",
            "qualified-threshold-capability",
            true,
        );
        let plan = qualified_plan(&originals, &operation, Window::live(now / 1_000));
        let reservation = enroll_and_begin(&fixture, &originals, &operation, &plan, now);
        for (state, attachment) in [
            (
                AdmissionOperationState::BrokerAttemptRegistered,
                AdmissionAttachment::BrokerAttempt(provider_attempt(
                    &operation,
                    "threshold-attempt",
                )),
            ),
            (
                AdmissionOperationState::BudgetAuthorized,
                AdmissionAttachment::BudgetHoldId(identifier("hold", "threshold-hold")),
            ),
        ] {
            let lease = claim(&fixture, &operation, "threshold-worker", now);
            let command = AdmissionOperationCommand::new(
                operation.binding().operation_id().clone(),
                operation.version(),
                lease,
                vec![attachment],
                Some(state),
                None,
                None,
            )
            .expect("participant command");
            operation = fixture
                .store
                .compare_and_swap(&command, now)
                .expect("participant metadata")
                .into_operation();
        }
        let valid = reservation_command(&fixture, &operation, &reservation, now);
        let mut attachments = valid.attachments().to_vec();
        attachments.push(extra);
        let command = AdmissionOperationCommand::new(
            valid.operation_id().clone(),
            valid.expected_version(),
            valid.recovery_lease().clone(),
            attachments,
            valid.next_state(),
            None,
            None,
        )
        .expect("cross-participant command");
        let before = counts(&fixture);
        assert!(
            fixture
                .store
                .reserve_threshold_approval_and_commit_admission(&command, &reservation, now,)
                .is_err(),
            "threshold reservation accepted another participant's attachment"
        );
        assert_unchanged(&fixture, &operation, before);
    }
}

#[test]
fn threshold_reservation_replay_rechecks_the_exact_packet() {
    let (fixture, originals) = anchored_fixture().expect("authority fixture");
    let now = now_ms();
    let (operation, _, first) = prepared(&fixture, &originals, now, Window::live(now / 1_000));
    let reserved = reserve(&fixture, &operation, &first, now).expect("reserve");
    let command = reservation_command(&fixture, &reserved, &first, now);
    let replacement = qualified_plan(&originals, &operation, Window::live(now / 1_000))
        .sign()
        .expect("alternative packet");
    assert!(!first.same_verified_set(&replacement));
    assert_ne!(first, replacement);
    let before = counts(&fixture);
    assert!(
        fixture
            .store
            .reserve_threshold_approval_and_commit_admission(&command, &replacement, now,)
            .is_err(),
        "idempotence accepted a replacement signed packet"
    );
    assert_unchanged(&fixture, &reserved, before);
}

#[test]
fn threshold_reservation_replay_rechecks_expiry() {
    let (fixture, originals) = anchored_fixture().expect("authority fixture");
    let now = now_ms();
    let (operation, _, reservation) =
        prepared(&fixture, &originals, now, Window::live(now / 1_000));
    let reserved = reserve(&fixture, &operation, &reservation, now).expect("reserve");
    let deadline = reservation.proposal().body().proposal_deadline * 1_000;
    let command = reservation_command(&fixture, &reserved, &reservation, deadline);
    let before = counts(&fixture);
    assert!(
        fixture
            .store
            .reserve_threshold_approval_and_commit_admission(&command, &reservation, deadline,)
            .is_err(),
        "idempotence accepted expired approval authority"
    );
    assert_unchanged(&fixture, &reserved, before);
}

#[test]
fn threshold_reservation_rejects_future_issuance_before_mutation() {
    let (fixture, originals) = anchored_fixture().expect("authority fixture");
    let now = now_ms();
    let (operation, _, reservation) =
        prepared(&fixture, &originals, now, Window::live(now / 1_000 + 20));
    let command = reservation_command(&fixture, &operation, &reservation, now);
    let before = counts(&fixture);
    assert!(
        fixture
            .store
            .reserve_threshold_approval_and_commit_admission(&command, &reservation, now,)
            .is_err(),
        "future-issued approval authority was reserved"
    );
    assert_unchanged(&fixture, &operation, before);
}

#[test]
fn threshold_reservation_replay_requires_durable_participant_evidence() {
    let (fixture, originals) = anchored_fixture().expect("authority fixture");
    let now = now_ms();
    let (operation, _, reservation) =
        prepared(&fixture, &originals, now, Window::live(now / 1_000));
    let command = reservation_command(&fixture, &operation, &reservation, now);
    let before = counts(&fixture);
    assert_eq!(before.0, 0);
    assert!(
        fixture.store.compare_and_swap(&command, now).is_err(),
        "a generic transition created threshold approval without participant evidence"
    );
    assert_unchanged(&fixture, &operation, before);
    let reserved = fixture
        .store
        .reserve_threshold_approval_and_commit_admission(&command, &reservation, now)
        .expect("reserve with complete signed evidence")
        .into_operation();
    let command = reservation_command(&fixture, &reserved, &reservation, now);
    fixture
        .store
        .connection()
        .expect("connection")
        .execute_batch(
            "DROP TRIGGER threshold_approval_tokens_no_delete;
         DELETE FROM threshold_approval_tokens;
         DROP TRIGGER threshold_approval_proposals_no_delete;
         DELETE FROM threshold_approval_proposals;",
        )
        .expect("remove all participant evidence");
    let before = counts(&fixture);
    assert_eq!((before.0, before.1), (0, 0));
    assert!(
        fixture
            .store
            .reserve_threshold_approval_and_commit_admission(&command, &reservation, now)
            .is_err(),
        "idempotence manufactured an absent physical reservation"
    );
    assert_corrupt(&fixture, &reserved, before);
}

fn assert_corrupt(fixture: &Fixture, operation: &AdmissionOperationV1, before: (i64, i64, i64)) {
    assert!(
        matches!(
            fixture
                .store
                .load_by_operation_id(operation.binding().operation_id()),
            Err(AdmissionOperationStoreError::Invariant(_))
        ),
        "corrupt physical evidence must prevent admission readback"
    );
    assert_eq!(counts(fixture), before);
}

fn assert_threshold_indexes(
    store: &SqliteAdmissionOperationStore,
    reservation: &ThresholdApprovalReplayReservationV1,
) -> AnchoredTestResult {
    let connection = store.connection()?;
    let proposal = reservation.proposal();
    let (subject, proposal_json, requirement_json): (String, Vec<u8>, Vec<u8>) = connection.query_row(
        "SELECT subject_fingerprint, proposal_json, requirement_json FROM threshold_approval_proposals
         WHERE proposal_id = ?1",
        [&proposal.body().proposal_id],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    assert_eq!(subject, proposal.body().subject.to_hex());
    assert_eq!(proposal_json, canonical_json_bytes(proposal)?);
    assert_eq!(
        requirement_json,
        canonical_json_bytes(reservation.requirement())?
    );
    for token in reservation.tokens() {
        let (approver, digest, token_json): (String, String, Vec<u8>) = connection.query_row(
            "SELECT approver_fingerprint, canonical_token_digest, token_json
             FROM threshold_approval_tokens WHERE proposal_id = ?1 AND token_id = ?2",
            [&proposal.body().proposal_id, &token.id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        assert_eq!(approver, token.approver.to_hex());
        assert_eq!(digest, token.artifact_digest()?);
        assert_eq!(token_json, canonical_json_bytes(token)?);
    }
    Ok(())
}

#[test]
fn threshold_reservation_exact_replay_preserves_rows_and_reopens() -> AnchoredTestResult {
    let (fixture, originals) = anchored_fixture().expect("authority fixture");
    let now = now_ms();
    let (operation, plan, reservation) =
        prepared(&fixture, &originals, now, Window::live(now / 1_000));
    let reserved = reserve(&fixture, &operation, &reservation, now).expect("reserve");
    assert_threshold_indexes(&fixture.store, &reservation)?;
    let command = reservation_command(&fixture, &reserved, &reservation, now);
    let before = counts(&fixture);
    assert!(matches!(
        fixture
            .store
            .reserve_threshold_approval_and_commit_admission(&command, &reservation, now,)
            .expect("exact replay"),
        AdmissionCommandResult::Idempotent(_)
    ));
    // Replay still requires live windows and historical authentication.
    // Fresh authority is no longer available, and signed bytes must not change.
    let resigned = plan.sign()?;
    assert!(reservation.same_verified_set(&resigned));
    assert_eq!(reservation.proposal().body(), resigned.proposal().body());
    assert_ne!(reservation.proposal(), resigned.proposal());
    for (original, replacement) in reservation.tokens().iter().zip(resigned.tokens()) {
        assert_eq!(original.body(), replacement.body());
        assert_ne!(original.signature, replacement.signature);
    }
    originals.fresh.store(false, Ordering::SeqCst);
    assert!(matches!(
        fixture
            .store
            .reserve_threshold_approval_and_commit_admission(&command, &resigned, now)?,
        AdmissionCommandResult::Idempotent(_)
    ));
    assert_unchanged(&fixture, &reserved, before);
    assert_eq!((before.0, before.1), (1, 2));
    assert_threshold_indexes(&fixture.store, &reservation)?;
    let Fixture {
        _temp,
        database,
        lock_root,
        authority,
        store,
        ..
    } = fixture;
    drop(store);
    drop(authority);
    let reopened = SqliteAuthorityStore::open_serving_with_original_authorities(
        &database,
        &lock_root,
        chio_test_support::clock::clock(),
        originals,
    )?;
    assert_threshold_indexes(&reopened.admission_operation_store(), &reservation)?;
    assert_eq!(
        reopened
            .admission_operation_store()
            .load_by_operation_id(reserved.binding().operation_id())
            .expect("recovered"),
        Some(reserved)
    );
    Ok(())
}

#[test]
fn threshold_reservation_checks_each_token_window_before_mutation() {
    for future in [false, true] {
        let (fixture, originals) = anchored_fixture().expect("authority fixture");
        let now = now_ms();
        let seconds = now / 1_000;
        let (issued_at, expires_at) = if future {
            (seconds + 10, seconds + 20)
        } else {
            (seconds - 10, seconds)
        };
        let (operation, _, reservation) = prepared(
            &fixture,
            &originals,
            now,
            Window {
                created_at: seconds - 20,
                issued_at,
                expires_at,
            },
        );
        let command = reservation_command(&fixture, &operation, &reservation, now);
        let before = counts(&fixture);
        assert!(
            fixture
                .store
                .reserve_threshold_approval_and_commit_admission(&command, &reservation, now,)
                .is_err(),
            "valid proposal hid an invalid token lifetime"
        );
        assert_unchanged(&fixture, &operation, before);
    }
}

#[test]
fn threshold_reservation_replay_checks_token_expiry_before_proposal_expiry() {
    let (fixture, originals) = anchored_fixture().expect("authority fixture");
    let now = now_ms();
    let seconds = now / 1_000;
    let (operation, _, reservation) = prepared(
        &fixture,
        &originals,
        now,
        Window {
            expires_at: seconds + 10,
            ..Window::live(seconds)
        },
    );
    let reserved = reserve(&fixture, &operation, &reservation, now).expect("reserve");
    let deadline = (seconds + 10) * 1_000;
    assert!(deadline < reservation.proposal().body().proposal_deadline * 1_000);
    let command = reservation_command(&fixture, &reserved, &reservation, deadline);
    let before = counts(&fixture);
    assert!(
        fixture
            .store
            .reserve_threshold_approval_and_commit_admission(&command, &reservation, deadline,)
            .is_err(),
        "replay accepted an expired token under a live proposal"
    );
    assert_unchanged(&fixture, &reserved, before);
}

#[test]
fn threshold_reservation_sql_failures_roll_back_all_participants() {
    for (table, mutation) in [
        ("threshold_approval_proposals", "INSERT"),
        ("threshold_approval_tokens", "INSERT"),
        ("admission_operations", "UPDATE"),
        ("admission_operation_commits", "INSERT"),
    ] {
        let (fixture, originals) = anchored_fixture().expect("authority fixture");
        let now = now_ms();
        let (operation, _, reservation) =
            prepared(&fixture, &originals, now, Window::live(now / 1_000));
        let command = reservation_command(&fixture, &operation, &reservation, now);
        fixture
            .store
            .connection()
            .expect("connection")
            .execute_batch(&format!(
                "CREATE TEMP TRIGGER fail_threshold_write BEFORE {mutation} ON {table}
             BEGIN SELECT RAISE(ABORT, 'injected threshold failure'); END;"
            ))
            .expect("inject SQL failure");
        let before = counts(&fixture);
        let error = fixture
            .store
            .reserve_threshold_approval_and_commit_admission(&command, &reservation, now)
            .expect_err("injected write must fail");
        assert!(
            error.to_string().contains("injected threshold failure"),
            "wrong failure: {error}"
        );
        assert_unchanged(&fixture, &operation, before);
    }
}

#[test]
fn threshold_reservation_replay_rejects_changed_or_missing_storage() {
    for mutation in [
        "DROP TRIGGER threshold_approval_tokens_no_delete;
         DELETE FROM threshold_approval_tokens WHERE token_id = 'qualified-token-a';",
        "DROP TRIGGER threshold_approval_tokens_immutable;
         UPDATE threshold_approval_tokens SET token_json = zeroblob(262144)
         WHERE token_id = 'qualified-token-a';",
        "DROP TRIGGER threshold_approval_proposals_immutable;
         UPDATE threshold_approval_proposals SET proposal_json = zeroblob(262144);",
        "DROP TRIGGER threshold_approval_proposals_immutable;
         UPDATE threshold_approval_proposals SET requirement_json = zeroblob(262144);",
        "UPDATE threshold_approval_proposals SET state = 'cancelled';",
        // Swap just one index with another genuine KeyId. The signed
        // artifacts, their digests and all participant counts stay intact.
        "DROP TRIGGER threshold_approval_proposals_immutable;
         UPDATE threshold_approval_proposals SET subject_fingerprint =
           (SELECT approver_fingerprint FROM threshold_approval_tokens
            WHERE token_id = 'qualified-token-a');",
        "DROP TRIGGER threshold_approval_tokens_immutable;
         UPDATE threshold_approval_tokens SET approver_fingerprint =
           (SELECT subject_fingerprint FROM threshold_approval_proposals)
           WHERE token_id = 'qualified-token-a';",
    ] {
        let (fixture, originals) = anchored_fixture().expect("authority fixture");
        let now = now_ms();
        let (operation, _, reservation) =
            prepared(&fixture, &originals, now, Window::live(now / 1_000));
        let reserved = reserve(&fixture, &operation, &reservation, now).expect("reserve");
        let command = reservation_command(&fixture, &reserved, &reservation, now);
        fixture
            .store
            .connection()
            .expect("connection")
            .execute_batch(mutation)
            .expect("corrupt physical participant");
        let before = counts(&fixture);
        let error = fixture
            .store
            .reserve_threshold_approval_and_commit_admission(&command, &reservation, now)
            .expect_err("replay must not hide corrupted participant evidence");
        assert!(
            matches!(&error, AdmissionOperationStoreError::Invariant(detail) if !detail.is_empty()),
            "wrong failure: {error}"
        );
        assert_corrupt(&fixture, &reserved, before);
    }
}

#[test]
fn oversized_threshold_proposal_is_not_an_absent_nonce_approval() {
    let (fixture, originals) = anchored_fixture().expect("authority fixture");
    let now = now_ms();
    let (operation, _, reservation) =
        prepared(&fixture, &originals, now, Window::live(now / 1_000));
    let reserved = reserve(&fixture, &operation, &reservation, now).expect("reserve");
    let connection = fixture.store.connection().expect("connection");
    connection
        .execute_batch(
            "DROP TRIGGER threshold_approval_proposals_immutable;
        PRAGMA ignore_check_constraints = ON;
        UPDATE threshold_approval_proposals SET proposal_json = zeroblob(262145);",
        )
        .expect("inject oversized historical proposal");
    let result =
        crate::admission_operation_store::threshold_approval::nonce_verification_time_unix_ms(
            &connection,
            &reserved,
            now,
            originals.as_ref(),
        );
    assert!(result.is_err_and(|error| error.to_string().contains("storage bound")));
}

// A usable historical key can prove an old decision, never grant a new one.
#[test]
fn threshold_initial_reservation_requires_the_fresh_original_selection() -> AnchoredTestResult {
    let (fixture, originals) = anchored_fixture()?;
    let now = now_ms();
    let (operation, _, reservation) =
        prepared(&fixture, &originals, now, Window::live(now / 1_000));
    let command = reservation_command(&fixture, &operation, &reservation, now);
    let before = counts(&fixture);
    originals.fresh.store(false, Ordering::SeqCst);
    originals.resolve_threshold(operation.binding(), AdmissionAuthorityUse::Historical)?;
    assert!(matches!(
        originals.resolve_threshold(operation.binding(), AdmissionAuthorityUse::Fresh),
        Err(AdmissionOperationStoreError::Fenced)
    ));
    assert!(fixture
        .store
        .reserve_threshold_approval_and_commit_admission(&command, &reservation, now)
        .is_err());
    assert_unchanged(&fixture, &operation, before);

    originals.fresh.store(true, Ordering::SeqCst);
    assert!(matches!(
        fixture
            .store
            .reserve_threshold_approval_and_commit_admission(&command, &reservation, now)?,
        AdmissionCommandResult::Applied(_)
    ));
    assert_threshold_indexes(&fixture.store, &reservation)
}

#[test]
fn threshold_missing_original_cannot_bootstrap_trust_from_a_valid_packet() -> AnchoredTestResult {
    let (fixture, originals) = anchored_fixture()?;
    let now = now_ms();
    let operation = prepared_operation(
        &fixture.fence,
        AdmissionOperationKind::GovernedActiveResponse,
        "threshold-unenrolled-request",
        "threshold-unenrolled-capability",
    );
    originals.enroll(&operation)?;
    let packet = qualified_plan(&originals, &operation, Window::live(now / 1_000)).sign()?;
    fixture.store.begin(&operation, &fixture.fence, now)?;
    let command = reservation_command(&fixture, &operation, &packet, now);
    let before = counts(&fixture);
    assert!(fixture
        .store
        .reserve_threshold_approval_and_commit_admission(&command, &packet, now)
        .is_err());
    assert_unchanged(&fixture, &operation, before);
    assert!(originals
        .resolve_threshold(operation.binding(), AdmissionAuthorityUse::Historical)
        .is_err());
    Ok(())
}

#[test]
fn direct_reservation_requires_both_hashes_and_the_original_signed_pair() -> AnchoredTestResult {
    let (fixture, originals) = anchored_fixture()?;
    let now = now_ms();
    let (operation, _, reservation) =
        prepared(&fixture, &originals, now, Window::live(now / 1_000));
    let complete = reservation_command(&fixture, &operation, &reservation, now);
    assert_eq!(complete.attachments().len(), 4);
    let before = counts(&fixture);
    let mut reversed = direct_attachments(&reservation);
    reversed.swap(2, 3);
    for incomplete in [reservation_hashes(&reservation), reversed] {
        let attempt = command(
            &operation,
            complete.recovery_lease().clone(),
            incomplete,
            AdmissionOperationState::ApprovalReserved,
            None,
        );
        assert!(fixture
            .store
            .reserve_threshold_approval_and_commit_admission(&attempt, &reservation, now)
            .is_err());
        assert_unchanged(&fixture, &operation, before);
    }
    let reserved = fixture
        .store
        .reserve_threshold_approval_and_commit_admission(&complete, &reservation, now)?
        .into_operation();
    assert_eq!(reserved.threshold_proposal(), Some(reservation.proposal()));
    assert_eq!(
        reserved.threshold_approval_requirement(),
        Some(reservation.requirement())
    );
    Ok(())
}

#[test]
fn signed_replacements_cannot_change_the_original_intent_or_requirement() -> AnchoredTestResult {
    let (fixture, originals) = anchored_fixture()?;
    let now = now_ms();
    let (operation, mut plan, reservation) =
        prepared(&fixture, &originals, now, Window::live(now / 1_000));
    let valid = reservation_command(&fixture, &operation, &reservation, now);
    let before = counts(&fixture);
    plan.requirement.directory_version = "different-directory".into();
    let directory = plan.sign()?;
    assert!(directory.same_verified_set(&reservation));
    assert_ne!(directory.requirement(), reservation.requirement());
    plan.requirement = reservation.requirement().clone();
    plan.proposal.governed_intent_hash = sha256_hex(b"another-threshold-intent");
    let intent = plan.sign()?;
    assert!(!intent.same_verified_set(&reservation));
    for candidate in [&directory, &intent] {
        let attempt = command(
            &operation,
            valid.recovery_lease().clone(),
            direct_attachments(candidate),
            AdmissionOperationState::ApprovalReserved,
            None,
        );
        assert!(fixture
            .store
            .reserve_threshold_approval_and_commit_admission(&attempt, candidate, now)
            .is_err());
        assert_unchanged(&fixture, &operation, before);
    }
    let reserved = fixture
        .store
        .reserve_threshold_approval_and_commit_admission(&valid, &reservation, now)?
        .into_operation();
    let retry = reservation_command(&fixture, &reserved, &reservation, now);
    let before = counts(&fixture);
    assert!(fixture
        .store
        .reserve_threshold_approval_and_commit_admission(&retry, &directory, now)
        .is_err());
    assert_unchanged(&fixture, &reserved, before);
    assert_threshold_indexes(&fixture.store, &reservation)
}

#[test]
fn retained_requirement_is_an_immutable_bounded_blob() -> AnchoredTestResult {
    let (fixture, originals) = anchored_fixture()?;
    let now = now_ms();
    let (operation, _, reservation) =
        prepared(&fixture, &originals, now, Window::live(now / 1_000));
    let reserved = reserve(&fixture, &operation, &reservation, now)?;
    let before = counts(&fixture);
    let connection = fixture.store.connection()?;
    let update = "UPDATE threshold_approval_proposals SET requirement_json = ?1";
    let bytes = canonical_json_bytes(reservation.requirement())?;
    let mut different = reservation.requirement().clone();
    different.directory_version = "new-directory".into();
    different.validate()?;
    assert_ne!(bytes, canonical_json_bytes(&different)?);
    let rejected = connection
        .execute(update, [canonical_json_bytes(&different)?])
        .expect_err("immutable requirement");
    assert!(rejected.to_string().contains("immutable"));

    // Isolate the column constraints without permanently altering the trigger or stored decision.
    connection.execute_batch(
        "SAVEPOINT bounds;
        DROP TRIGGER threshold_approval_proposals_immutable;",
    )?;
    for bad in [
        Value::Null,
        Value::Text(String::from_utf8(bytes)?),
        Value::Blob(Vec::new()),
        Value::Blob(vec![0; 262145]),
    ] {
        let error = connection
            .execute(update, [bad])
            .expect_err("invalid requirement column");
        assert_eq!(
            error.sqlite_error_code(),
            Some(rusqlite::ErrorCode::ConstraintViolation)
        );
    }
    for size in [1, 262144] {
        assert_eq!(connection.execute(update, [vec![0_u8; size]])?, 1);
    }
    connection.execute_batch("ROLLBACK TO bounds; RELEASE bounds;")?;
    drop(connection);
    assert_unchanged(&fixture, &reserved, before);
    assert_threshold_indexes(&fixture.store, &reservation)
}

#[test]
fn threshold_replay_refuses_replaced_signatures_and_uncommitted_requirement_changes(
) -> AnchoredTestResult {
    for change in ["proposal", "vote", "directory", "noncanonical"] {
        let (fixture, originals) = anchored_fixture()?;
        let now = now_ms();
        let (operation, _, reservation) =
            prepared(&fixture, &originals, now, Window::live(now / 1_000));
        let reserved = reserve(&fixture, &operation, &reservation, now)?;
        let retry = reservation_command(&fixture, &reserved, &reservation, now);
        let before = counts(&fixture);
        let connection = fixture.store.connection()?;
        let [first, second] = reservation.tokens() else {
            return Err("expected two distinct approvals".into());
        };
        let rows = match change {
            "vote" => {
                let mut altered = first.clone();
                altered.signature = second.signature.clone();
                assert_ne!(first, &altered);
                assert_eq!(first.artifact_digest()?, altered.artifact_digest()?);
                connection.execute_batch("DROP TRIGGER threshold_approval_tokens_immutable")?;
                connection.execute(
                    "UPDATE threshold_approval_tokens SET token_json = ?1 WHERE token_id = ?2",
                    params![canonical_json_bytes(&altered)?, first.id],
                )?
            }
            "proposal" => {
                let mut altered = reservation.proposal().clone();
                altered.signature = first.signature.clone();
                assert_ne!(reservation.proposal(), &altered);
                assert_eq!(
                    reservation.proposal().proposal_hash()?,
                    altered.proposal_hash()?
                );
                connection.execute_batch("DROP TRIGGER threshold_approval_proposals_immutable")?;
                connection.execute(
                    "UPDATE threshold_approval_proposals SET proposal_json = ?1",
                    [canonical_json_bytes(&altered)?],
                )?
            }
            "directory" | "noncanonical" => {
                let mut altered = reservation.requirement().clone();
                if change == "directory" {
                    altered.directory_version = "unapproved-directory".into();
                }
                altered.validate()?;
                assert_eq!(
                    reservation.requirement().eligible_set_digest(),
                    altered.eligible_set_digest()
                );
                let mut bytes = canonical_json_bytes(&altered)?;
                if change == "noncanonical" {
                    bytes.push(b' ');
                }
                assert_ne!(bytes, canonical_json_bytes(reservation.requirement())?);
                connection.execute_batch("DROP TRIGGER threshold_approval_proposals_immutable")?;
                connection.execute(
                    "UPDATE threshold_approval_proposals SET requirement_json = ?1",
                    [bytes],
                )?
            }
            _ => return Err("unknown fixture mutation".into()),
        };
        assert_eq!(rows, 1);
        drop(connection);
        assert!(
            matches!(
                fixture
                    .store
                    .reserve_threshold_approval_and_commit_admission(&retry, &reservation, now),
                Err(AdmissionOperationStoreError::Invariant(_))
            ),
            "accepted {change}"
        );
        assert_corrupt(&fixture, &reserved, before);
    }
    Ok(())
}
