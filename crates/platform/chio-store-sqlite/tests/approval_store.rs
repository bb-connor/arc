//! Integration tests for the SQLite HITL approval store.
//!
//! Exercises the store contract directly and simulates kernel restart
//! by opening a second store handle against the same database file. The
//! pending row, consumed-token registry, and resolved record must all
//! survive the restart.

use std::sync::Barrier;

use chio_core::capability::governance::{
    GovernedApprovalDecision, GovernedApprovalToken, GovernedApprovalTokenBody,
};
use chio_core::crypto::Keypair;
use chio_kernel::approval::{
    ApprovalReservation, ApprovalReservationCommitOutcome as CommitOutcome,
    ApprovalReservationCreateOutcome as ReserveOutcome, ApprovalReservationMember,
    ApprovalSetReservationInput,
};
use chio_kernel::security_admission_operation::ReplayReservationState;
use chio_kernel::{
    resume_with_decision, ApprovalDecision, ApprovalFilter, ApprovalOutcome, ApprovalRequest,
    ApprovalStore, ApprovalStoreError,
};
use chio_store_sqlite::SqliteApprovalStore;
use rusqlite::{Connection, OpenFlags};

use chio_test_support::prelude::*;

use chio_test_support::temp_sqlite_path;

fn sample_request(id: &str, hash: &str) -> ApprovalRequest {
    let subject = Keypair::generate();
    let approver = Keypair::generate();
    ApprovalRequest {
        approval_id: id.into(),
        policy_id: "policy-test".into(),
        subject_id: "agent-test".into(),
        capability_id: "cap-test".into(),
        subject_public_key: Some(subject.public_key()),
        tool_server: "srv".into(),
        tool_name: "tool".into(),
        action: "invoke".into(),
        parameter_hash: hash.into(),
        expires_at: 2_000_000,
        callback_hint: None,
        created_at: 500,
        summary: "sqlite contract".into(),
        governed_intent: None,
        trusted_approvers: vec![approver.public_key()],
        triggered_by: vec![],
    }
}

fn sign_token(
    approver: &Keypair,
    subject: &Keypair,
    approval_id: &str,
    parameter_hash: &str,
    decision: GovernedApprovalDecision,
) -> GovernedApprovalToken {
    let body = GovernedApprovalTokenBody {
        id: format!("tok-{approval_id}"),
        approver: approver.public_key(),
        subject: subject.public_key(),
        governed_intent_hash: parameter_hash.into(),
        request_id: approval_id.into(),
        threshold_proposal_hash: None,
        issued_at: 100,
        expires_at: 3600,
        decision,
    };
    GovernedApprovalToken::sign(body, approver).test_unwrap()
}

#[test]
fn store_and_retrieve_round_trip() {
    let (_path_dir, path) = temp_sqlite_path("chio-hitl-roundtrip");
    let store = SqliteApprovalStore::open(&path).test_unwrap();
    let r = sample_request("a-1", "h-1");
    store.store_pending(&r).test_unwrap();
    let fetched = store.get_pending("a-1").test_unwrap().test_unwrap();
    assert_eq!(fetched.approval_id, "a-1");
    let all = store.list_pending(&ApprovalFilter::default()).test_unwrap();
    assert_eq!(all.len(), 1);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn filter_list_by_subject_and_server() {
    let store = SqliteApprovalStore::open_in_memory().test_unwrap();
    let mut r1 = sample_request("a-1", "h-1");
    r1.subject_id = "alice".into();
    let mut r2 = sample_request("a-2", "h-2");
    r2.subject_id = "bob".into();
    r2.tool_server = "payment".into();
    store.store_pending(&r1).test_unwrap();
    store.store_pending(&r2).test_unwrap();

    let alice = store
        .list_pending(&ApprovalFilter {
            subject_id: Some("alice".into()),
            ..Default::default()
        })
        .test_unwrap();
    assert_eq!(alice.len(), 1);
    assert_eq!(alice[0].approval_id, "a-1");

    let payment = store
        .list_pending(&ApprovalFilter {
            tool_server: Some("payment".into()),
            ..Default::default()
        })
        .test_unwrap();
    assert_eq!(payment.len(), 1);
    assert_eq!(payment[0].approval_id, "a-2");
}

#[test]
fn resolve_marks_approved_and_records_consumption() {
    let store = SqliteApprovalStore::open_in_memory().test_unwrap();
    let approver = Keypair::generate();
    let subject = Keypair::generate();
    let mut r = sample_request("a-1", "h-1");
    r.subject_public_key = Some(subject.public_key());
    r.trusted_approvers = vec![approver.public_key()];
    store.store_pending(&r).test_unwrap();

    let token = sign_token(
        &approver,
        &subject,
        "a-1",
        "h-1",
        GovernedApprovalDecision::Approved,
    );
    let decision = ApprovalDecision {
        approval_id: "a-1".into(),
        outcome: ApprovalOutcome::Approved,
        reason: None,
        approver: approver.public_key(),
        token: token.clone(),
        received_at: 1000,
    };

    store.resolve("a-1", &decision).test_unwrap();
    assert!(store.get_pending("a-1").test_unwrap().is_none());
    let resolution = store.get_resolution("a-1").test_unwrap().test_unwrap();
    assert_eq!(resolution.approver_hex, approver.public_key().id().to_hex());
    assert!(store.is_consumed(&token.id, "h-1").test_unwrap());
    assert_eq!(
        store
            .count_approved("agent-test", "policy-test")
            .test_unwrap(),
        1
    );
}

#[test]
fn resolve_rejects_replay() {
    let store = SqliteApprovalStore::open_in_memory().test_unwrap();
    let approver = Keypair::generate();
    let subject = Keypair::generate();
    let mut r = sample_request("a-1", "h-1");
    r.subject_public_key = Some(subject.public_key());
    r.trusted_approvers = vec![approver.public_key()];
    store.store_pending(&r).test_unwrap();

    let token = sign_token(
        &approver,
        &subject,
        "a-1",
        "h-1",
        GovernedApprovalDecision::Approved,
    );
    let decision = ApprovalDecision {
        approval_id: "a-1".into(),
        outcome: ApprovalOutcome::Approved,
        reason: None,
        approver: approver.public_key(),
        token,
        received_at: 1000,
    };
    store.resolve("a-1", &decision).test_unwrap();

    // Re-insert the pending row and attempt to resolve again with the
    // same token. Must return a replay error.
    store.store_pending(&r).test_unwrap();
    let err = store.resolve("a-1", &decision).test_unwrap_err();
    match err {
        ApprovalStoreError::Replay(_) => {}
        other => panic!("expected Replay, got {other:?}"),
    }
}

#[test]
fn persistence_survives_restart() {
    let (_path_dir, path) = temp_sqlite_path("chio-hitl-restart");
    let approver = Keypair::generate();
    let subject = Keypair::generate();

    // First "kernel" writes a pending approval.
    {
        let store = SqliteApprovalStore::open(&path).test_unwrap();
        let mut r = sample_request("ap-restart", "h-restart");
        r.subject_public_key = Some(subject.public_key());
        r.trusted_approvers = vec![approver.public_key()];
        store.store_pending(&r).test_unwrap();
    }

    // Second "kernel" opens at the same path (simulating a restart).
    let store2 = SqliteApprovalStore::open(&path).test_unwrap();
    let pending = store2
        .list_pending(&ApprovalFilter::default())
        .test_unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].approval_id, "ap-restart");

    // Resume via the kernel's resume_with_decision now that the store
    // is re-opened; the approval must resolve cleanly.
    let token = sign_token(
        &approver,
        &subject,
        "ap-restart",
        "h-restart",
        GovernedApprovalDecision::Approved,
    );
    let decision = ApprovalDecision {
        approval_id: "ap-restart".into(),
        outcome: ApprovalOutcome::Approved,
        reason: None,
        approver: approver.public_key(),
        token,
        received_at: 1000,
    };
    let outcome = resume_with_decision(&store2, &decision, 1000).test_unwrap();
    assert_eq!(outcome, ApprovalOutcome::Approved);
    assert!(store2
        .list_pending(&ApprovalFilter::default())
        .test_unwrap()
        .is_empty());

    let _ = std::fs::remove_file(&path);
}

struct ResolutionFixture {
    store: SqliteApprovalStore,
    decision: ApprovalDecision,
    token_digest: String,
    _clock: chio_test_support::clock::ClockScope,
}

fn resolution_fixture() -> ResolutionFixture {
    let clock = chio_test_support::clock::scope_unix_secs(1_000);
    let store = SqliteApprovalStore::open_in_memory().test_unwrap();
    let approver = Keypair::generate();
    let subject = Keypair::generate();
    let mut request = sample_request("a-1", "h-1");
    request.subject_public_key = Some(subject.public_key());
    request.trusted_approvers = vec![approver.public_key()];
    store.store_pending(&request).test_unwrap();
    let token = sign_token(
        &approver,
        &subject,
        "a-1",
        "h-1",
        GovernedApprovalDecision::Approved,
    );
    let token_digest = token.artifact_digest().test_unwrap();
    let decision = ApprovalDecision {
        approval_id: "a-1".into(),
        outcome: ApprovalOutcome::Approved,
        reason: None,
        approver: approver.public_key(),
        token,
        received_at: 1_000,
    };
    ResolutionFixture {
        store,
        decision,
        token_digest,
        _clock: clock,
    }
}

fn operation_reservation(token_id: &str, token_digest: &str) -> ApprovalSetReservationInput {
    ApprovalSetReservationInput::new(
        "ee".repeat(32),
        vec![
            ApprovalReservationMember::new(token_id.to_string(), token_digest.to_string())
                .test_unwrap(),
        ],
        2_000,
    )
    .test_unwrap()
}

fn approval_set(
    hash: &str,
    members: &[(&str, &str)],
    deadline: u64,
) -> ApprovalSetReservationInput {
    let members = members
        .iter()
        .map(|(id, digest)| {
            ApprovalReservationMember::new((*id).into(), digest.repeat(32)).test_unwrap()
        })
        .collect();
    ApprovalSetReservationInput::new(hash.repeat(32), members, deadline).test_unwrap()
}

fn two_member_set() -> ApprovalSetReservationInput {
    approval_set("ee", &[("token-b", "bb"), ("token-a", "aa")], 2_000)
}

fn expected_reservation(
    operation: &str,
    set: &ApprovalSetReservationInput,
    state: ReplayReservationState,
) -> ApprovalReservation {
    ApprovalReservation::from_persisted_parts(operation.into(), set.clone(), state).test_unwrap()
}

// Inspect both tables independently of the store's decoder, including any stray ownership rows.
fn reservation_rows(reader: &Connection) -> Vec<Vec<rusqlite::types::Value>> {
    let mut rows = Vec::new();
    for sql in [
        "SELECT operation_id, approval_set_hash, members_json, proposal_deadline, state
         FROM chio_hitl_operation_reservations ORDER BY operation_id",
        "SELECT operation_id, position, token_id, token_digest
         FROM chio_hitl_operation_reservation_tokens ORDER BY operation_id, position",
    ] {
        let mut statement = reader.prepare(sql).test_unwrap();
        let columns = statement.column_count();
        let values = statement
            .query_map([], |row| {
                (0..columns)
                    .map(|i| row.get(i))
                    .collect::<rusqlite::Result<Vec<_>>>()
            })
            .test_unwrap();
        rows.extend(values.map(|row| row.test_unwrap()));
    }
    rows
}

#[test]
fn classified_approval_reservations_survive_reopen_without_reissuing_freshness() {
    let (_dir, path) = temp_sqlite_path("chio-approval-classification");
    let operation = "11".repeat(32);
    let set = two_member_set();
    let reserved = expected_reservation(&operation, &set, ReplayReservationState::Reserved);
    let committed = expected_reservation(&operation, &set, ReplayReservationState::Committed);
    {
        let store = SqliteApprovalStore::open(&path).test_unwrap();
        let authority: &dyn ApprovalStore = &store;
        assert!(authority.supports_classified_approval_reservations());
        assert_eq!(
            authority
                .reserve_approval_set(&operation, &set)
                .test_unwrap(),
            ReserveOutcome::Created(reserved.clone())
        );
    }
    {
        let store = SqliteApprovalStore::open(&path).test_unwrap();
        let reordered = approval_set("ee", &[("token-a", "aa"), ("token-b", "bb")], 2_000);
        assert_eq!(
            store
                .reserve_approval_set(&operation, &reordered)
                .test_unwrap(),
            ReserveOutcome::Existing(reserved)
        );
        assert_eq!(
            store
                .commit_approval_reservation(&operation, &reordered)
                .test_unwrap(),
            CommitOutcome::Applied(committed.clone())
        );
    }
    let store = SqliteApprovalStore::open(&path).test_unwrap();
    assert_eq!(
        store.reserve_approval_set(&operation, &set).test_unwrap(),
        ReserveOutcome::Existing(committed.clone())
    );
    assert_eq!(
        store
            .commit_approval_reservation(&operation, &set)
            .test_unwrap(),
        CommitOutcome::Existing(committed)
    );
}

fn race_handles<T: Send>(
    left: &SqliteApprovalStore,
    right: &SqliteApprovalStore,
    run: impl Fn(&dyn ApprovalStore) -> Result<T, ApprovalStoreError> + Sync,
) -> [T; 2] {
    let start = Barrier::new(2);
    std::thread::scope(|scope| {
        let first = scope.spawn(|| {
            start.wait();
            run(left)
        });
        start.wait();
        let second = run(right);
        [
            first.join().test_unwrap().test_unwrap(),
            second.test_unwrap(),
        ]
    })
}

#[test]
fn two_sqlite_handles_create_once_and_apply_once_for_the_same_approval_set() {
    let (_dir, path) = temp_sqlite_path("chio-approval-race");
    let left = SqliteApprovalStore::open(&path).test_unwrap();
    let right = SqliteApprovalStore::open(&path).test_unwrap();
    let operation = "11".repeat(32);
    let set = two_member_set();
    let reserved = expected_reservation(&operation, &set, ReplayReservationState::Reserved);
    let committed = expected_reservation(&operation, &set, ReplayReservationState::Committed);

    let reserves = race_handles(&left, &right, |store| {
        store.reserve_approval_set(&operation, &set)
    });
    assert!(
        reserves.contains(&ReserveOutcome::Created(reserved.clone())),
        "{reserves:?}"
    );
    assert!(
        reserves.contains(&ReserveOutcome::Existing(reserved)),
        "{reserves:?}"
    );

    let commits = race_handles(&left, &right, |store| {
        store.commit_approval_reservation(&operation, &set)
    });
    assert!(
        commits.contains(&CommitOutcome::Applied(committed.clone())),
        "{commits:?}"
    );
    assert!(
        commits.contains(&CommitOutcome::Existing(committed.clone())),
        "{commits:?}"
    );
    assert_eq!(
        left.get_approval_reservation(&operation).test_unwrap(),
        Some(committed)
    );
    let reader = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).test_unwrap();
    assert_eq!(reservation_rows(&reader).len(), 3);
}

#[test]
fn wrong_approval_set_cannot_commit_or_reuse_reserved_or_committed_rows() {
    let (_dir, path) = temp_sqlite_path("chio-approval-exact-set");
    let store = SqliteApprovalStore::open(&path).test_unwrap();
    let reader = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).test_unwrap();
    let operation = "11".repeat(32);
    let set = two_member_set();
    let members = [("token-a", "aa"), ("token-b", "bb")];
    let mismatches = [
        ("set hash", approval_set("ff", &members, 2_000)),
        ("deadline", approval_set("ee", &members, 2_001)),
        (
            "token id",
            approval_set("ee", &[("other", "aa"), ("token-b", "bb")], 2_000),
        ),
        (
            "token digest",
            approval_set("ee", &[("token-a", "cc"), ("token-b", "bb")], 2_000),
        ),
        (
            "swapped pairings",
            approval_set("ee", &[("token-a", "bb"), ("token-b", "aa")], 2_000),
        ),
        (
            "missing member",
            approval_set("ee", &[("token-a", "aa")], 2_000),
        ),
        (
            "extra member",
            approval_set(
                "ee",
                &[("token-a", "aa"), ("token-b", "bb"), ("extra", "cc")],
                2_000,
            ),
        ),
    ];
    assert!(matches!(
        store.reserve_approval_set(&operation, &set),
        Ok(ReserveOutcome::Created(_))
    ));
    for state in [
        ReplayReservationState::Reserved,
        ReplayReservationState::Committed,
    ] {
        if state == ReplayReservationState::Committed {
            assert!(matches!(
                store.commit_approval_reservation(&operation, &set),
                Ok(CommitOutcome::Applied(_))
            ));
        }
        let before = reservation_rows(&reader);
        for (label, wrong) in &mismatches {
            let reserve = store.reserve_approval_set(&operation, wrong);
            assert!(
                matches!(reserve, Err(ApprovalStoreError::Replay(_))),
                "{state:?} {label}: {reserve:?}"
            );
            assert_eq!(
                reservation_rows(&reader),
                before,
                "{state:?} reserve {label}"
            );
            let commit = store.commit_approval_reservation(&operation, wrong);
            assert!(
                matches!(commit, Err(ApprovalStoreError::Replay(_))),
                "{state:?} {label}: {commit:?}"
            );
            assert_eq!(
                reservation_rows(&reader),
                before,
                "{state:?} commit {label}"
            );
        }
        assert_eq!(
            store.get_approval_reservation(&operation).test_unwrap(),
            Some(expected_reservation(&operation, &set, state))
        );
    }
}

#[test]
fn other_operations_cannot_claim_owned_hash_or_members_or_commit_the_wrong_set() {
    let (_dir, path) = temp_sqlite_path("chio-approval-other-operation");
    let store = SqliteApprovalStore::open(&path).test_unwrap();
    let reader = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).test_unwrap();
    let operation = "11".repeat(32);
    let other = "22".repeat(32);
    let set = two_member_set();
    assert!(matches!(
        store.reserve_approval_set(&operation, &set),
        Ok(ReserveOutcome::Created(_))
    ));
    let before = reservation_rows(&reader);
    assert!(matches!(
        store.commit_approval_reservation(&other, &set),
        Err(ApprovalStoreError::NotFound(_))
    ));
    assert_eq!(reservation_rows(&reader), before);
    for conflict in [
        set.clone(),
        approval_set("ee", &[("disjoint", "cc")], 2_000),
        approval_set("ff", &[("token-a", "cc")], 2_000),
        approval_set("ff", &[("disjoint", "aa")], 2_000),
    ] {
        let result = store.reserve_approval_set(&other, &conflict);
        assert!(
            matches!(result, Err(ApprovalStoreError::Replay(_))),
            "{conflict:?}: {result:?}"
        );
        assert_eq!(reservation_rows(&reader), before);
    }
    let own_set = approval_set("ff", &[("disjoint", "cc")], 2_000);
    assert!(matches!(
        store.reserve_approval_set(&other, &own_set),
        Ok(ReserveOutcome::Created(_))
    ));
    let before = reservation_rows(&reader);
    assert!(matches!(
        store.commit_approval_reservation(&other, &set),
        Err(ApprovalStoreError::Replay(_))
    ));
    assert_eq!(reservation_rows(&reader), before);
}

#[test]
fn cancelled_approval_reservation_stays_existing_and_cannot_commit_after_reopen() {
    let (_dir, path) = temp_sqlite_path("chio-approval-cancelled");
    let operation = "11".repeat(32);
    let set = two_member_set();
    let cancelled = expected_reservation(&operation, &set, ReplayReservationState::Cancelled);
    {
        let store = SqliteApprovalStore::open(&path).test_unwrap();
        assert!(matches!(
            store.reserve_approval_set(&operation, &set),
            Ok(ReserveOutcome::Created(_))
        ));
        assert_eq!(
            store.cancel_approval_reservation(&operation).test_unwrap(),
            cancelled
        );
    }
    let store = SqliteApprovalStore::open(&path).test_unwrap();
    let reader = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).test_unwrap();
    let before = reservation_rows(&reader);
    assert_eq!(
        store.reserve_approval_set(&operation, &set).test_unwrap(),
        ReserveOutcome::Existing(cancelled.clone())
    );
    assert!(matches!(
        store.commit_approval_reservation(&operation, &set),
        Err(ApprovalStoreError::Replay(_))
    ));
    assert!(matches!(
        store.reserve_approval_set(&"22".repeat(32), &set),
        Err(ApprovalStoreError::Replay(_))
    ));
    assert_eq!(
        store.get_approval_reservation(&operation).test_unwrap(),
        Some(cancelled)
    );
    assert_eq!(reservation_rows(&reader), before);
}

#[test]
fn resolution_excludes_reservation_of_the_same_token_id() {
    let fixture = resolution_fixture();
    fixture
        .store
        .resolve("a-1", &fixture.decision)
        .test_unwrap();

    let err = fixture
        .store
        .reserve_approval_set(
            &"11".repeat(32),
            &operation_reservation("tok-a-1", &"dd".repeat(32)),
        )
        .test_unwrap_err();
    assert_eq!(
        err.to_string(),
        "approval token already consumed (replay detected): approval token `tok-a-1` was already consumed"
    );
}

#[test]
fn resolution_excludes_reservation_of_the_same_token_digest() {
    let fixture = resolution_fixture();
    fixture
        .store
        .resolve("a-1", &fixture.decision)
        .test_unwrap();

    let err = fixture
        .store
        .reserve_approval_set(
            &"11".repeat(32),
            &operation_reservation("operation-token", &fixture.token_digest),
        )
        .test_unwrap_err();
    assert_eq!(
        err.to_string(),
        "approval token already consumed (replay detected): approval token `operation-token` was already consumed"
    );
    assert_eq!(
        fixture
            .store
            .get_approval_reservation(&"11".repeat(32))
            .test_unwrap(),
        None
    );
}

#[test]
fn reservation_of_the_same_token_id_excludes_resolution() {
    let fixture = resolution_fixture();
    let outcome = fixture
        .store
        .reserve_approval_set(
            &"11".repeat(32),
            &operation_reservation("tok-a-1", &"dd".repeat(32)),
        )
        .test_unwrap();
    assert!(matches!(outcome, ReserveOutcome::Created(_)));

    let err = fixture
        .store
        .resolve("a-1", &fixture.decision)
        .test_unwrap_err();
    assert_eq!(
        err.to_string(),
        "storage backend error: insert consumed: approval token is operation-owned"
    );
    assert!(fixture.store.get_pending("a-1").test_unwrap().is_some());
    assert!(!fixture.store.is_consumed("tok-a-1", "h-1").test_unwrap());
}

#[test]
fn reservation_of_the_same_token_digest_excludes_resolution() {
    let fixture = resolution_fixture();
    let outcome = fixture
        .store
        .reserve_approval_set(
            &"11".repeat(32),
            &operation_reservation("operation-token", &fixture.token_digest),
        )
        .test_unwrap();
    assert!(matches!(outcome, ReserveOutcome::Created(_)));

    let err = fixture
        .store
        .resolve("a-1", &fixture.decision)
        .test_unwrap_err();
    assert_eq!(
        err.to_string(),
        "storage backend error: insert consumed: approval token is operation-owned"
    );
    assert!(fixture.store.get_pending("a-1").test_unwrap().is_some());
    assert!(!fixture.store.is_consumed("tok-a-1", "h-1").test_unwrap());
}

#[test]
fn count_approved_ignores_denied_rows() {
    let store = SqliteApprovalStore::open_in_memory().test_unwrap();
    let approver = Keypair::generate();
    let subject = Keypair::generate();

    let mut r_a = sample_request("r-a", "h-a");
    r_a.subject_id = "agent-x".into();
    r_a.policy_id = "policy-x".into();
    r_a.subject_public_key = Some(subject.public_key());
    r_a.trusted_approvers = vec![approver.public_key()];
    store.store_pending(&r_a).test_unwrap();
    let tok_a = sign_token(
        &approver,
        &subject,
        "r-a",
        "h-a",
        GovernedApprovalDecision::Approved,
    );
    store
        .resolve(
            "r-a",
            &ApprovalDecision {
                approval_id: "r-a".into(),
                outcome: ApprovalOutcome::Approved,
                reason: None,
                approver: approver.public_key(),
                token: tok_a,
                received_at: 1000,
            },
        )
        .test_unwrap();

    let mut r_b = sample_request("r-b", "h-b");
    r_b.subject_id = "agent-x".into();
    r_b.policy_id = "policy-x".into();
    r_b.subject_public_key = Some(subject.public_key());
    r_b.trusted_approvers = vec![approver.public_key()];
    store.store_pending(&r_b).test_unwrap();
    let tok_b = sign_token(
        &approver,
        &subject,
        "r-b",
        "h-b",
        GovernedApprovalDecision::Denied,
    );
    store
        .resolve(
            "r-b",
            &ApprovalDecision {
                approval_id: "r-b".into(),
                outcome: ApprovalOutcome::Denied,
                reason: None,
                approver: approver.public_key(),
                token: tok_b,
                received_at: 1001,
            },
        )
        .test_unwrap();

    assert_eq!(store.count_approved("agent-x", "policy-x").test_unwrap(), 1);
}
