//! Integration tests for the SQLite HITL approval store.
//!
//! Exercises the store contract directly and simulates kernel restart
//! by opening a second store handle against the same database file. The
//! pending row, consumed-token registry, and resolved record must all
//! survive the restart.

use std::ops::Deref;
use std::sync::{Arc, Barrier};

use chio_core::capability::governance::{
    GovernedApprovalDecision, GovernedApprovalToken, GovernedApprovalTokenBody,
};
use chio_core::crypto::{sha256_hex, AuthorityRole, Keypair, RoleSigner, Signer};
use chio_kernel::approval::{
    ApprovalReservation, ApprovalReservationCommitOutcome as CommitOutcome,
    ApprovalReservationInsertOutcome as ReserveOutcome, ApprovalReservationMember,
    ApprovalSetReservationInput,
};
use chio_kernel::security_admission_operation::ReplayReservationState;
use chio_kernel::{
    resume_with_decision, ApprovalDecision, ApprovalFilter, ApprovalOutcome, ApprovalRequest,
    ApprovalStore, ApprovalStoreError, ApprovalToken,
};
use chio_security_types::clock::FixedClock;
use chio_store_sqlite::approval_store::{ApprovalRequestUse, OriginalApprovalRequests};
use chio_store_sqlite::SqliteApprovalStore;
use chio_test_support::prelude::*;
use chio_test_support::temp_sqlite_path;
use rusqlite::{Connection, OpenFlags};

const NOW: u64 = 1_000;

// The fixture enrolls the complete request before persistence. Its immutable
// roster remains available to both live decisions and historical reads.
struct Originals(Vec<ApprovalRequest>);

impl OriginalApprovalRequests for Originals {
    fn acquire(
        &self,
        id: &str,
        _usage: ApprovalRequestUse,
    ) -> Result<Box<dyn Deref<Target = ApprovalRequest> + '_>, ApprovalStoreError> {
        let mut matches = self.0.iter().filter(|request| request.approval_id == id);
        let original = matches
            .next()
            .ok_or_else(|| ApprovalStoreError::Invalid("unknown original approval".into()))?;
        if matches.next().is_some() {
            return Err(ApprovalStoreError::Invalid(
                "ambiguous original approval".into(),
            ));
        }
        Ok(Box::new(original))
    }
}

fn with_originals(
    store: SqliteApprovalStore,
    requests: &[ApprovalRequest],
    now: u64,
) -> SqliteApprovalStore {
    store
        .with_original_requests(
            Arc::new(Originals(requests.to_vec())),
            Arc::new(FixedClock::new(now)),
        )
        .test_unwrap()
}

fn memory(requests: &[ApprovalRequest]) -> SqliteApprovalStore {
    with_originals(
        SqliteApprovalStore::open_in_memory().test_unwrap(),
        requests,
        NOW,
    )
}

fn subject_signer() -> RoleSigner {
    RoleSigner::new(AuthorityRole::Subject, Arc::new(Keypair::generate()))
}

fn sample_request(id: &str, approver: &RoleSigner) -> ApprovalRequest {
    ApprovalRequest {
        approval_id: id.into(),
        policy_id: "policy-test".into(),
        subject_id: "agent-test".into(),
        capability_id: "cap-test".into(),
        subject_public_key: Some(Keypair::generate().public_key()),
        tool_server: "srv".into(),
        tool_name: "tool".into(),
        action: "invoke".into(),
        parameter_hash: sha256_hex(br#"{"value":1}"#),
        expires_at: 2_000,
        callback_hint: None,
        created_at: 500,
        summary: "sqlite contract".into(),
        governed_intent: None,
        trusted_approvers: vec![approver.public_key().test_unwrap()],
        triggered_by: vec![],
    }
}

fn signed_decision(
    approver: &RoleSigner,
    request: &ApprovalRequest,
    token_id: &str,
    vote: GovernedApprovalDecision,
) -> ApprovalDecision {
    let key = approver.public_key().test_unwrap();
    let body = GovernedApprovalTokenBody {
        id: token_id.into(),
        approver: key.id(),
        subject: request.subject_public_key.as_ref().test_unwrap().id(),
        governed_intent_hash: request.parameter_hash.clone(),
        request_id: request.approval_id.clone(),
        threshold_proposal_hash: None,
        issued_at: 900,
        expires_at: 1_500,
        decision: vote,
    };
    ApprovalDecision {
        approval_id: request.approval_id.clone(),
        outcome: match vote {
            GovernedApprovalDecision::Approved => ApprovalOutcome::Approved,
            GovernedApprovalDecision::Denied => ApprovalOutcome::Denied,
        },
        reason: None,
        approver: key,
        token: GovernedApprovalToken::sign(body, approver).test_unwrap(),
        received_at: 999,
    }
}

struct ResolutionFixture {
    store: SqliteApprovalStore,
    request: ApprovalRequest,
    decision: ApprovalDecision,
    token_digest: String,
}

fn resolution_fixture() -> ResolutionFixture {
    let approver = subject_signer();
    let request = sample_request("a-1", &approver);
    let store = memory(std::slice::from_ref(&request));
    store.store_pending(&request).test_unwrap();
    let decision = signed_decision(
        &approver,
        &request,
        "tok-a-1",
        GovernedApprovalDecision::Approved,
    );
    let token_digest = decision.token.artifact_digest().test_unwrap();
    ResolutionFixture {
        store,
        request,
        decision,
        token_digest,
    }
}

#[test]
fn store_and_retrieve_round_trip() {
    let (_path_dir, path) = temp_sqlite_path("chio-hitl-roundtrip");
    let request = sample_request("a-1", &subject_signer());
    let store = with_originals(
        SqliteApprovalStore::open(&path).test_unwrap(),
        std::slice::from_ref(&request),
        NOW,
    );
    store.store_pending(&request).test_unwrap();
    let fetched = store.get_pending("a-1").test_unwrap().test_unwrap();
    assert_eq!(fetched, request);
    let all = store.list_pending(&ApprovalFilter::default()).test_unwrap();
    assert_eq!(all, [request]);
}

#[test]
fn filter_list_by_subject_and_server() {
    let mut r1 = sample_request("a-1", &subject_signer());
    r1.subject_id = "alice".into();
    let mut r2 = sample_request("a-2", &subject_signer());
    r2.subject_id = "bob".into();
    r2.tool_server = "payment".into();
    r2.parameter_hash = sha256_hex(br#"{"value":2}"#);
    let store = memory(&[r1.clone(), r2.clone()]);
    store.store_pending(&r1).test_unwrap();
    store.store_pending(&r2).test_unwrap();

    let alice = store
        .list_pending(&ApprovalFilter {
            subject_id: Some("alice".into()),
            ..Default::default()
        })
        .test_unwrap();
    assert_eq!(alice, [r1]);

    let payment = store
        .list_pending(&ApprovalFilter {
            tool_server: Some("payment".into()),
            ..Default::default()
        })
        .test_unwrap();
    assert_eq!(payment, [r2]);
}

#[test]
fn resolve_marks_approved_and_records_consumption() {
    let ResolutionFixture {
        store,
        request,
        decision,
        ..
    } = resolution_fixture();
    store.resolve("a-1", &decision).test_unwrap();
    assert!(store.get_pending("a-1").test_unwrap().is_none());
    let resolution = store.get_resolution("a-1").test_unwrap().test_unwrap();
    assert_eq!(resolution.request, request);
    assert_eq!(resolution.token, decision.token);
    assert_eq!(resolution.outcome, ApprovalOutcome::Approved);
    assert_eq!(resolution.approver_hex, decision.approver.id().to_hex());
    assert_ne!(decision.received_at, NOW);
    assert_eq!(resolution.resolved_at, NOW);
    assert!(store
        .is_consumed(&decision.token.id, &request.parameter_hash)
        .test_unwrap());
    assert_eq!(
        store
            .count_approved("agent-test", "policy-test")
            .test_unwrap(),
        1
    );
}

#[test]
fn resolved_request_cannot_be_reinserted_as_pending() {
    let ResolutionFixture {
        store,
        request,
        decision,
        ..
    } = resolution_fixture();
    store.resolve("a-1", &decision).test_unwrap();
    assert!(matches!(
        store.store_pending(&request),
        Err(ApprovalStoreError::AlreadyResolved(id)) if id == request.approval_id
    ));
    assert!(store.get_pending("a-1").test_unwrap().is_none());
    let resolution = store.get_resolution("a-1").test_unwrap().test_unwrap();
    assert_eq!(resolution.token, decision.token);
    assert!(store
        .is_consumed(&decision.token.id, &request.parameter_hash)
        .test_unwrap());
}

#[test]
fn resolve_rejects_replay() {
    let approver = subject_signer();
    let first = sample_request("a-1", &approver);
    let mut second = first.clone();
    second.approval_id = "a-2".into();
    let store = memory(&[first.clone(), second.clone()]);
    store.store_pending(&first).test_unwrap();
    store.store_pending(&second).test_unwrap();

    // Sign each decision for its own pending request. Reuse the token ID and
    // parameter hash so the second valid decision reaches the replay check.
    let vote = GovernedApprovalDecision::Approved;
    let original = signed_decision(&approver, &first, "shared-token", vote);
    let replay = signed_decision(&approver, &second, "shared-token", vote);
    store.resolve(&first.approval_id, &original).test_unwrap();
    assert!(store
        .is_consumed(&replay.token.id, &second.parameter_hash)
        .test_unwrap());
    assert_eq!(
        ApprovalToken::from_decision(&replay)
            .verify_against(&second, NOW)
            .test_unwrap(),
        vote
    );
    assert!(matches!(
        store.resolve(&second.approval_id, &replay),
        Err(ApprovalStoreError::Replay(id)) if id == second.approval_id
    ));
    assert_eq!(
        store.get_pending("a-2").test_unwrap().as_ref(),
        Some(&second)
    );
    assert!(store.get_resolution("a-2").test_unwrap().is_none());
    assert_eq!(
        store
            .count_approved("agent-test", "policy-test")
            .test_unwrap(),
        1
    );

    let fresh = signed_decision(&approver, &second, "fresh-token", vote);
    store.resolve(&second.approval_id, &fresh).test_unwrap();
    assert!(store
        .is_consumed(&fresh.token.id, &second.parameter_hash)
        .test_unwrap());
    assert_eq!(
        store
            .count_approved("agent-test", "policy-test")
            .test_unwrap(),
        2
    );
}

#[test]
fn persistence_survives_restart() {
    let (_path_dir, path) = temp_sqlite_path("chio-hitl-restart");
    let approver = subject_signer();
    let request = sample_request("ap-restart", &approver);
    let originals = std::slice::from_ref(&request);
    {
        let store = with_originals(
            SqliteApprovalStore::open(&path).test_unwrap(),
            originals,
            NOW,
        );
        store.store_pending(&request).test_unwrap();
    }

    let decision = signed_decision(
        &approver,
        &request,
        "tok-restart",
        GovernedApprovalDecision::Approved,
    );
    {
        let reopened = SqliteApprovalStore::open(&path).test_unwrap();
        assert!(matches!(
            reopened.get_pending(&request.approval_id),
            Err(ApprovalStoreError::Invalid(_))
        ));
        let store = with_originals(reopened, originals, NOW);
        let pending = store.list_pending(&ApprovalFilter::default()).test_unwrap();
        assert_eq!(pending.as_slice(), originals);
        let outcome = resume_with_decision(&store, &decision, NOW).test_unwrap();
        assert_eq!(outcome, ApprovalOutcome::Approved);
        assert!(store
            .list_pending(&ApprovalFilter::default())
            .test_unwrap()
            .is_empty());
    }

    // A later audit uses the archived request and the durable decision time.
    let audit = with_originals(
        SqliteApprovalStore::open(&path).test_unwrap(),
        originals,
        request.expires_at,
    );
    let resolution = audit
        .get_resolution(&request.approval_id)
        .test_unwrap()
        .test_unwrap();
    assert_eq!(resolution.request, request);
    assert_eq!(resolution.token, decision.token);
    assert_eq!(resolution.resolved_at, NOW);
    assert!(audit
        .is_consumed(&decision.token.id, &request.parameter_hash)
        .test_unwrap());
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
    assert!(!fixture
        .store
        .is_consumed("tok-a-1", &fixture.request.parameter_hash)
        .test_unwrap());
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
    assert!(!fixture
        .store
        .is_consumed("tok-a-1", &fixture.request.parameter_hash)
        .test_unwrap());
}

#[test]
fn count_approved_ignores_denied_rows() {
    let approver = subject_signer();
    let mut approved = sample_request("r-a", &approver);
    approved.subject_id = "agent-x".into();
    approved.policy_id = "policy-x".into();
    let mut denied = approved.clone();
    denied.approval_id = "r-b".into();
    denied.parameter_hash = sha256_hex(br#"{"value":2}"#);
    let store = memory(&[approved.clone(), denied.clone()]);

    for (request, token_id, vote) in [
        (&approved, "tok-r-a", GovernedApprovalDecision::Approved),
        (&denied, "tok-r-b", GovernedApprovalDecision::Denied),
    ] {
        store.store_pending(request).test_unwrap();
        let decision = signed_decision(&approver, request, token_id, vote);
        store.resolve(&request.approval_id, &decision).test_unwrap();
        let resolution = store
            .get_resolution(&request.approval_id)
            .test_unwrap()
            .test_unwrap();
        assert_eq!(resolution.outcome, decision.outcome);
        assert!(store
            .is_consumed(token_id, &request.parameter_hash)
            .test_unwrap());
    }
    assert_eq!(store.count_approved("agent-x", "policy-x").test_unwrap(), 1);
}
