//! Durable ordinary decisions retain the original request and authentic signer.
use super::*;
use chio_core::capability::governance::{
    GovernedApprovalDecision, GovernedApprovalToken, GovernedApprovalTokenBody,
};
use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, Keypair, RoleSigner, Signer};
use chio_security_types::clock::{Clock, ClockError, ClockReading, FixedClock};
use std::ops::Deref;
use std::sync::{Arc, Barrier, Mutex};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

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
            .ok_or_else(|| ApprovalStoreError::Invalid("no archived approval".into()))?;
        if matches.next().is_some() {
            return Err(ApprovalStoreError::Invalid(
                "ambiguous archived approval".into(),
            ));
        }
        Ok(Box::new(original))
    }
}

pub(super) fn original_store(
    store: SqliteApprovalStore,
    requests: &[ApprovalRequest],
    unix_seconds: u64,
) -> Result<SqliteApprovalStore, ApprovalStoreError> {
    store.with_original_requests(
        Arc::new(Originals(requests.to_vec())),
        Arc::new(FixedClock::new(unix_seconds)),
    )
}

fn memory(request: &ApprovalRequest) -> TestResult<SqliteApprovalStore> {
    Ok(original_store(
        SqliteApprovalStore::open_in_memory()?,
        std::slice::from_ref(request),
        100,
    )?)
}

fn signer() -> RoleSigner {
    RoleSigner::new(AuthorityRole::Subject, Arc::new(Keypair::generate()))
}

fn request_and_decision() -> TestResult<(ApprovalRequest, ApprovalDecision)> {
    signed_decision(GovernedApprovalDecision::Approved)
}

fn signed_decision(
    vote: GovernedApprovalDecision,
) -> TestResult<(ApprovalRequest, ApprovalDecision)> {
    let subject = Keypair::generate();
    let approver = signer();
    let request = ApprovalRequest {
        approval_id: "ap23-persisted".into(),
        policy_id: "policy-a".into(),
        subject_id: subject.public_key().id().to_hex(),
        capability_id: "cap-a".into(),
        subject_public_key: Some(subject.public_key()),
        tool_server: "srv".into(),
        tool_name: "effect".into(),
        action: "invoke".into(),
        parameter_hash: "a".repeat(64),
        expires_at: 400,
        callback_hint: None,
        created_at: 100,
        summary: "approve one exact call".into(),
        governed_intent: None,
        trusted_approvers: vec![approver.public_key()?],
        triggered_by: Vec::new(),
    };
    let decision = issue(&request, &approver, vote, None)?;
    Ok((request, decision))
}

fn issue(
    request: &ApprovalRequest,
    approver: &RoleSigner,
    vote: GovernedApprovalDecision,
    threshold_proposal_hash: Option<String>,
) -> TestResult<ApprovalDecision> {
    let token = GovernedApprovalToken::sign(
        GovernedApprovalTokenBody {
            id: "ap23-token".into(),
            approver: approver.public_key()?.id(),
            subject: request
                .subject_public_key
                .as_ref()
                .ok_or("subject missing")?
                .id(),
            governed_intent_hash: request.parameter_hash.clone(),
            request_id: request.approval_id.clone(),
            threshold_proposal_hash,
            issued_at: 100,
            expires_at: 400,
            decision: vote,
        },
        approver,
    )?;
    Ok(ApprovalDecision {
        approval_id: request.approval_id.clone(),
        outcome: match vote {
            GovernedApprovalDecision::Approved => ApprovalOutcome::Approved,
            GovernedApprovalDecision::Denied => ApprovalOutcome::Denied,
        },
        reason: None,
        approver: approver.public_key()?,
        token,
        received_at: 100,
    })
}

#[test]
fn ap23_concurrent_resolution_retains_one_signed_decision_after_reopen() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("approvals.db");
    let (request, decision) = request_and_decision()?;
    let originals = Arc::new(Originals(vec![request.clone()]));
    let store = Arc::new(
        SqliteApprovalStore::open(&path)?
            .with_original_requests(originals.clone(), Arc::new(FixedClock::new(100)))?,
    );
    store.store_pending(&request)?;
    let barrier = Arc::new(Barrier::new(2));
    let workers: Vec<_> = (0..2)
        .map(|_| {
            let store = store.clone();
            let barrier = barrier.clone();
            let decision = decision.clone();
            std::thread::spawn(move || {
                barrier.wait();
                store.resolve(&decision.approval_id, &decision)
            })
        })
        .collect();
    let mut successes = 0;
    for worker in workers {
        match worker.join().map_err(|_| "decision worker panicked")? {
            Ok(()) => successes += 1,
            Err(ApprovalStoreError::NotFound(id)) => assert_eq!(id, request.approval_id),
            result => panic!("unexpected decision race result: {result:?}"),
        }
    }
    assert_eq!(successes, 1);
    drop(store);
    let reopened = SqliteApprovalStore::open(&path)?
        .with_original_requests(originals, Arc::new(FixedClock::new(401)))?;
    assert!(reopened.get_pending(&request.approval_id)?.is_none());
    let retained = reopened
        .get_resolution(&request.approval_id)?
        .ok_or("resolution missing")?;
    assert_eq!(retained.request, request);
    assert_eq!(retained.token, decision.token);
    assert_eq!(retained.approver_hex, decision.approver.id().to_hex());
    let [original] = request.trusted_approvers.as_slice() else {
        return Err("one eligible signer required".into());
    };
    let pins = DisjointRoleKeys::from_pins([(AuthorityRole::Subject, original.clone())])?;
    assert_eq!(retained.token.approver, original.id());
    assert!(retained
        .token
        .verify_signature_at(&original.id(), retained.resolved_at, &pins)?);
    assert!(retained
        .token
        .verify_signature_at(&original.id(), 401, &pins)
        .is_err());
    assert_eq!(
        reopened.count_approved(&request.subject_id, &request.policy_id)?,
        1
    );
    Ok(())
}

#[test]
fn ap23_store_rejects_unsigned_outcome_substitution_without_mutating_pending() -> TestResult {
    let (request, mut decision) = request_and_decision()?;
    let store = memory(&request)?;
    store.store_pending(&request)?;
    decision.outcome = ApprovalOutcome::Denied;
    let rejected = store.resolve(&request.approval_id, &decision);
    assert!(
        matches!(rejected, Err(ApprovalStoreError::Invalid(ref reason)) if reason == "signed decision disagrees with resolution")
    );
    assert_eq!(
        store.get_pending(&request.approval_id)?,
        Some(request.clone())
    );
    assert!(store.get_resolution(&request.approval_id)?.is_none());
    assert!(!store.is_consumed(&decision.token.id, &request.parameter_hash)?);
    Ok(())
}

#[test]
fn resolution_without_retained_artifacts_is_refused() -> TestResult {
    let (request, decision) = request_and_decision()?;
    let store = memory(&request)?;
    store.store_pending(&request)?;
    store.resolve(&request.approval_id, &decision)?;
    store.pool.get()?.execute(
        "DELETE FROM chio_hitl_decision_artifacts WHERE approval_id = ?1",
        params![request.approval_id],
    )?;
    let refused = store.get_resolution(&request.approval_id);
    assert!(
        matches!(refused, Err(ApprovalStoreError::Serialization(ref reason)) if reason == "resolved approval ap23-persisted has no retained request and signed decision"),
        "{refused:?}"
    );
    Ok(())
}

#[test]
fn retained_resolution_checks_the_signed_outcome_before_counting() -> TestResult {
    let (request, decision) = signed_decision(GovernedApprovalDecision::Denied)?;
    let store = memory(&request)?;
    store.store_pending(&request)?;
    store.resolve(&request.approval_id, &decision)?;
    let count = || store.count_approved(&request.subject_id, &request.policy_id);
    let read = || store.get_resolution(&request.approval_id);
    assert_eq!(
        read()?.ok_or("missing denial")?.outcome,
        ApprovalOutcome::Denied
    );
    assert_eq!(count()?, 0);
    store
        .pool
        .get()?
        .execute("UPDATE chio_hitl_resolved SET outcome = 'approved'", [])?;
    assert!(matches!(read(), Err(ApprovalStoreError::Invalid(_))));
    assert!(matches!(count(), Err(ApprovalStoreError::Invalid(_))));
    Ok(())
}

#[test]
fn retained_decision_rechecks_signature_and_original_approver() -> TestResult {
    let (request, decision) = request_and_decision()?;
    let (_, unrelated) = request_and_decision()?;
    let store = memory(&request)?;
    store.store_pending(&request)?;
    store.resolve(&request.approval_id, &decision)?;
    let read = || store.get_resolution(&request.approval_id);
    let count = || store.count_approved(&request.subject_id, &request.policy_id);
    assert_eq!(count()?, 1);
    let mut substituted = decision.token.clone();
    substituted.signature = unrelated.token.signature;
    // A signature-only substitution preserves the body digest, every index
    // and the consumption row. It must still fail cryptographic verification.
    assert_eq!(
        substituted.artifact_digest()?,
        decision.token.artifact_digest()?
    );
    let write_token = |token: &GovernedApprovalToken| -> TestResult {
        let token = String::from_utf8(chio_core::canonical_json_bytes(token)?)?;
        store.pool.get()?.execute(
            "UPDATE chio_hitl_decision_artifacts SET token_json = ?1",
            [token],
        )?;
        Ok(())
    };
    write_token(&substituted)?;
    assert!(matches!(read(), Err(ApprovalStoreError::Invalid(_))));
    assert!(matches!(count(), Err(ApprovalStoreError::Invalid(_))));
    write_token(&decision.token)?;
    assert_eq!(count()?, 1);
    let mut changed = request.clone();
    changed.trusted_approvers = vec![unrelated.approver];
    store.pool.get()?.execute(
        "UPDATE chio_hitl_decision_artifacts SET request_json = ?1",
        [serialize_payload(&changed)?],
    )?;
    assert!(matches!(read(), Err(ApprovalStoreError::Invalid(_))));
    assert!(matches!(count(), Err(ApprovalStoreError::Invalid(_))));
    Ok(())
}

#[test]
fn retained_resolution_requires_all_indexes_and_consumption_evidence() -> TestResult {
    let (request, decision) = request_and_decision()?;
    for change in [
        "UPDATE chio_hitl_resolved SET outcome = 'denied'",
        "UPDATE chio_hitl_resolved SET approver_hex = 'A' || substr(approver_hex, 2)",
        "UPDATE chio_hitl_resolved SET token_id = 'different'",
        "UPDATE chio_hitl_resolved SET subject_id = 'different'",
        "UPDATE chio_hitl_resolved SET policy_id = 'different'",
        "UPDATE chio_hitl_resolved SET resolved_at = -1",
        "UPDATE chio_hitl_resolved SET resolved_at = resolved_at + 1",
        "UPDATE chio_hitl_consumed_tokens SET consumed_at = consumed_at + 1",
        "UPDATE chio_hitl_consumed_tokens SET parameter_hash = 'different'",
        "UPDATE chio_hitl_consumed_tokens SET token_digest = lower(hex(zeroblob(32)))",
        "DELETE FROM chio_hitl_consumed_tokens",
        "UPDATE chio_hitl_decision_artifacts SET request_json = ' ' || request_json",
        "UPDATE chio_hitl_decision_artifacts SET token_json = ' ' || token_json",
    ] {
        let store = memory(&request)?;
        store.store_pending(&request)?;
        store.resolve(&request.approval_id, &decision)?;
        assert_eq!(store.pool.get()?.execute(change, [])?, 1);
        assert!(
            store.get_resolution(&request.approval_id).is_err(),
            "{change}"
        );
        assert!(
            store
                .count_approved(&request.subject_id, &request.policy_id)
                .is_err(),
            "{change}"
        );
    }
    Ok(())
}

#[test]
fn pending_index_mismatch_refuses_reads_and_cannot_consume_a_vote() -> TestResult {
    let (request, decision) = request_and_decision()?;
    for change in [
        "UPDATE chio_hitl_pending SET policy_id = 'different'",
        "UPDATE chio_hitl_pending SET subject_id = 'different'",
        "UPDATE chio_hitl_pending SET parameter_hash = 'different'",
        "UPDATE chio_hitl_pending SET tool_server = 'different'",
        "UPDATE chio_hitl_pending SET tool_name = 'different'",
        "UPDATE chio_hitl_pending SET created_at = -1",
        "UPDATE chio_hitl_pending SET expires_at = expires_at + 1",
    ] {
        let store = memory(&request)?;
        store.store_pending(&request)?;
        assert_eq!(store.pool.get()?.execute(change, [])?, 1);
        assert!(store.get_pending(&request.approval_id).is_err(), "{change}");
        assert!(
            store.list_pending(&ApprovalFilter::default()).is_err(),
            "{change}"
        );
        assert!(store.store_pending(&request).is_err(), "{change}");
        assert!(
            matches!(
                store.resolve(&request.approval_id, &decision),
                Err(ApprovalStoreError::Invalid(_))
            ),
            "{change}"
        );
        assert!(store.get_resolution(&request.approval_id)?.is_none());
        let counts: (i64,i64) = store.pool.get()?.query_row(
            "SELECT (SELECT COUNT(*) FROM chio_hitl_pending), (SELECT COUNT(*) FROM chio_hitl_consumed_tokens)",
            [], |row| Ok((row.get(0)?, row.get(1)?))
        )?;
        assert_eq!(counts, (1, 0));
    }
    Ok(())
}

#[test]
fn pending_request_bound_matches_the_retained_read_limit() -> TestResult {
    let (mut request, decision) = request_and_decision()?;
    let length = serialize_payload(&request)?.len();
    request
        .summary
        .push_str(&"x".repeat(decision::ARTIFACT_LIMIT - length));
    assert_eq!(serialize_payload(&request)?.len(), decision::ARTIFACT_LIMIT);
    let store = memory(&request)?;
    request.summary.push('x');
    assert!(matches!(
        store.store_pending(&request),
        Err(ApprovalStoreError::Invalid(_))
    ));
    assert!(store.get_pending(&request.approval_id)?.is_none());
    assert_eq!(request.summary.pop(), Some('x'));
    store.store_pending(&request)?;
    store.resolve(&request.approval_id, &decision)?;
    let retained = store
        .get_resolution(&request.approval_id)?
        .ok_or("missing approval at the limit")?;
    assert_eq!(retained.request.summary.len(), request.summary.len());
    assert_eq!(retained.token, decision.token);
    Ok(())
}

#[test]
fn ordinary_decisions_require_an_original_archive_even_after_reopen() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("approvals.db");
    let (request, decision) = request_and_decision()?;
    let unbound = SqliteApprovalStore::open(&path)?;
    assert!(unbound.store_pending(&request).is_err());
    assert!(unbound.get_pending(&request.approval_id).is_err());
    assert!(unbound.list_pending(&ApprovalFilter::default()).is_err());
    assert!(unbound.resolve(&request.approval_id, &decision).is_err());
    assert!(unbound.get_resolution(&request.approval_id).is_err());
    assert!(unbound
        .is_consumed(&decision.token.id, &request.parameter_hash)
        .is_err());
    assert!(unbound
        .count_approved(&request.subject_id, &request.policy_id)
        .is_err());
    assert!(unbound.supports_classified_approval_reservations());

    let store = original_store(unbound, std::slice::from_ref(&request), 100)?;
    store.store_pending(&request)?;
    store.resolve(&request.approval_id, &decision)?;
    assert!(store
        .with_original_requests(
            Arc::new(Originals(Vec::new())),
            Arc::new(FixedClock::new(100))
        )
        .is_err());

    let mut substituted = request.clone();
    substituted.trusted_approvers = vec![signer().public_key()?];
    for originals in [
        Vec::new(),
        vec![substituted],
        vec![request.clone(), request.clone()],
    ] {
        let reopened = original_store(SqliteApprovalStore::open(&path)?, &originals, 900)?;
        assert!(reopened.get_resolution(&request.approval_id).is_err());
        assert!(reopened
            .count_approved(&request.subject_id, &request.policy_id)
            .is_err());
    }
    let reopened = original_store(
        SqliteApprovalStore::open(&path)?,
        std::slice::from_ref(&request),
        900,
    )?;
    assert_eq!(
        reopened.count_approved(&request.subject_id, &request.policy_id)?,
        1
    );
    Ok(())
}

#[test]
fn matching_key_id_accepts_a_resign_but_another_eligible_key_cannot_replace_the_signer(
) -> TestResult {
    let (mut request, _) = request_and_decision()?;
    let signer = signer();
    let key = signer.public_key()?;
    let other = request
        .trusted_approvers
        .first()
        .ok_or("missing first key")?
        .clone();
    assert_ne!(other.id(), key.id());
    request.trusted_approvers.push(key.clone());
    let decision = issue(&request, &signer, GovernedApprovalDecision::Approved, None)?;
    let mut wrong = decision.clone();
    wrong.approver = other;
    let store = memory(&request)?;
    store.store_pending(&request)?;
    assert!(matches!(
        store.resolve(&request.approval_id, &wrong),
        Err(ApprovalStoreError::Invalid(_))
    ));
    assert!(!store.is_consumed(&decision.token.id, &request.parameter_hash)?);
    store.resolve(&request.approval_id, &decision)?;
    let mut resigned = decision.clone();
    resigned.token = GovernedApprovalToken::sign(decision.token.body(), &signer)?;
    assert_eq!(resigned.token.approver, key.id());
    assert_eq!(
        resigned.token.artifact_digest()?,
        decision.token.artifact_digest()?
    );
    assert_ne!(resigned.token.signature, decision.token.signature);
    assert!(matches!(
        store.store_pending(&request),
        Err(ApprovalStoreError::AlreadyResolved(_))
    ));
    assert!(store.resolve(&request.approval_id, &resigned).is_err());
    let read = store
        .get_resolution(&request.approval_id)?
        .ok_or("missing resolution")?;
    assert_eq!(read.token, decision.token);
    let bytes = String::from_utf8(chio_core::canonical_json_bytes(&resigned.token)?)?;
    assert_eq!(
        store.pool.get()?.execute(
            "UPDATE chio_hitl_decision_artifacts SET token_json = ?1",
            [bytes]
        )?,
        1
    );
    let read = store
        .get_resolution(&request.approval_id)?
        .ok_or("missing resigned resolution")?;
    assert_eq!(read.token, resigned.token);
    assert_eq!(read.approver_hex, key.id().to_hex());
    assert_eq!(
        store.count_approved(&request.subject_id, &request.policy_id)?,
        1
    );
    Ok(())
}

#[test]
fn matching_request_and_indexes_cannot_enroll_a_substituted_subject_key() -> TestResult {
    let (request, decision) = request_and_decision()?;
    let store = memory(&request)?;
    store.store_pending(&request)?;
    let outsider = signer();
    let mut changed = request.clone();
    changed.trusted_approvers = vec![outsider.public_key()?];
    let alternative = issue(
        &changed,
        &outsider,
        GovernedApprovalDecision::Approved,
        None,
    )?;
    assert_ne!(decision.token.approver, alternative.token.approver);
    assert_eq!(decision.token.subject, alternative.token.subject);
    // The signature is authentic under the substituted roster. Even a
    // self-consistent replacement of all local evidence must fail.
    assert_eq!(
        chio_kernel::ApprovalToken::from_decision(&alternative).verify_against(&changed, 100)?,
        GovernedApprovalDecision::Approved
    );
    let write_pending = |body: &ApprovalRequest| -> TestResult {
        assert_eq!(
            store.pool.get()?.execute(
                "UPDATE chio_hitl_pending SET payload = ?1",
                [serialize_payload(body)?]
            )?,
            1
        );
        Ok(())
    };
    write_pending(&changed)?;
    assert!(store.get_pending(&request.approval_id).is_err());
    assert!(store.list_pending(&ApprovalFilter::default()).is_err());
    assert!(store.resolve(&request.approval_id, &alternative).is_err());
    assert!(!store.is_consumed(&decision.token.id, &request.parameter_hash)?);
    write_pending(&request)?;
    store.resolve(&request.approval_id, &decision)?;
    let conn = store.pool.get()?;
    assert_eq!(
        conn.execute(
            "UPDATE chio_hitl_decision_artifacts SET request_json = ?1, token_json = ?2",
            params![
                serialize_payload(&changed)?,
                String::from_utf8(chio_core::canonical_json_bytes(&alternative.token)?)?
            ]
        )?,
        1
    );
    assert_eq!(
        conn.execute(
            "UPDATE chio_hitl_consumed_tokens SET token_digest = ?1",
            [alternative.token.artifact_digest()?]
        )?,
        1
    );
    assert_eq!(
        conn.execute(
            "UPDATE chio_hitl_resolved SET approver_hex = ?1",
            [alternative.token.approver.to_hex()]
        )?,
        1
    );
    drop(conn);
    assert!(matches!(
        store.get_resolution(&request.approval_id),
        Err(ApprovalStoreError::Invalid(_))
    ));
    assert!(matches!(
        store.count_approved(&request.subject_id, &request.policy_id),
        Err(ApprovalStoreError::Invalid(_))
    ));
    Ok(())
}

#[test]
fn standalone_store_refuses_duplicate_roster_missing_subject_and_threshold_votes() -> TestResult {
    let (mut request, _) = request_and_decision()?;
    let signer = signer();
    let key = signer.public_key()?;
    request.trusted_approvers = vec![key.clone()];
    let mut duplicated = request.clone();
    duplicated.trusted_approvers.push(key.clone());
    let mut absent = request.clone();
    absent.subject_public_key = None;
    let mut no_approvers = request.clone();
    no_approvers.trusted_approvers.clear();
    for invalid in [duplicated, absent, no_approvers] {
        let store = memory(&invalid)?;
        assert!(store.store_pending(&invalid).is_err());
        assert!(store.get_pending(&invalid.approval_id)?.is_none());
    }
    let store = memory(&request)?;
    store.store_pending(&request)?;
    let threshold = issue(
        &request,
        &signer,
        GovernedApprovalDecision::Approved,
        Some("b".repeat(64)),
    )?;
    let pins = DisjointRoleKeys::from_pins([(AuthorityRole::Subject, key.clone())])?;
    assert!(threshold.token.verify_signature_at(&key.id(), 100, &pins)?);
    assert!(store.resolve(&request.approval_id, &threshold).is_err());
    assert!(!store.is_consumed(&threshold.token.id, &request.parameter_hash)?);
    let direct = issue(&request, &signer, GovernedApprovalDecision::Approved, None)?;
    store.resolve(&request.approval_id, &direct)?;
    let conn = store.pool.get()?;
    assert_eq!(
        conn.execute(
            "UPDATE chio_hitl_decision_artifacts SET token_json = ?1",
            [String::from_utf8(chio_core::canonical_json_bytes(
                &threshold.token
            )?)?]
        )?,
        1
    );
    assert_eq!(
        conn.execute(
            "UPDATE chio_hitl_consumed_tokens SET token_digest = ?1",
            [threshold.token.artifact_digest()?]
        )?,
        1
    );
    drop(conn);
    assert!(store.get_resolution(&request.approval_id).is_err());
    assert!(store
        .count_approved(&request.subject_id, &request.policy_id)
        .is_err());
    Ok(())
}

struct ScriptedClock(Mutex<std::collections::VecDeque<Result<u64, ClockError>>>);

impl Clock for ScriptedClock {
    fn read(&self) -> Result<ClockReading, ClockError> {
        let seconds = self
            .0
            .lock()
            .map_err(|_| ClockError::Unavailable)?
            .pop_front()
            .ok_or(ClockError::Unavailable)??;
        FixedClock::new(seconds).read()
    }
}

#[test]
fn fresh_resolution_uses_trusted_time_and_rolls_back_at_the_commit_deadline() -> TestResult {
    let (request, decision) = request_and_decision()?;
    for checks in [
        [Ok(400), Ok(400)],
        [Ok(399), Ok(400)],
        [Ok(399), Ok(398)],
        [Ok(399), Err(ClockError::Unavailable)],
    ] {
        let samples = [Ok(100), Ok(100)].into_iter().chain(checks).collect();
        let store = SqliteApprovalStore::open_in_memory()?.with_original_requests(
            Arc::new(Originals(vec![request.clone()])),
            Arc::new(ScriptedClock(Mutex::new(samples))),
        )?;
        store.store_pending(&request)?;
        assert_eq!(decision.received_at, 100);
        assert!(store.resolve(&request.approval_id, &decision).is_err());
        assert_eq!(
            store.get_pending(&request.approval_id)?,
            Some(request.clone())
        );
        assert!(!store.is_consumed(&decision.token.id, &request.parameter_hash)?);
        assert!(store.get_resolution(&request.approval_id)?.is_none());
        assert_eq!(
            store.count_approved(&request.subject_id, &request.policy_id)?,
            0
        );
    }
    Ok(())
}

#[test]
fn retained_decision_rechecks_the_durable_time_not_the_envelope_timestamp() -> TestResult {
    let (request, decision) = request_and_decision()?;
    let store = original_store(
        SqliteApprovalStore::open_in_memory()?,
        std::slice::from_ref(&request),
        399,
    )?;
    store.store_pending(&request)?;
    store.resolve(&request.approval_id, &decision)?;
    let retained = store
        .get_resolution(&request.approval_id)?
        .ok_or("missing resolution")?;
    assert_eq!(retained.resolved_at, 399);
    assert_ne!(retained.resolved_at, decision.received_at);
    for invalid in [400_i64, 99] {
        let conn = store.pool.get()?;
        assert_eq!(
            conn.execute("UPDATE chio_hitl_resolved SET resolved_at = ?1", [invalid])?,
            1
        );
        assert_eq!(
            conn.execute(
                "UPDATE chio_hitl_consumed_tokens SET consumed_at = ?1",
                [invalid]
            )?,
            1
        );
        drop(conn);
        assert!(matches!(
            store.get_resolution(&request.approval_id),
            Err(ApprovalStoreError::Invalid(_))
        ));
        assert!(matches!(
            store.count_approved(&request.subject_id, &request.policy_id),
            Err(ApprovalStoreError::Invalid(_))
        ));
    }
    Ok(())
}

struct FencedOriginal {
    request: ApprovalRequest,
    active: std::sync::RwLock<bool>,
    path: std::path::PathBuf,
    published: Mutex<Vec<(i64, i64)>>,
}

struct FreshGuard<'a> {
    archive: &'a FencedOriginal,
    _active: std::sync::RwLockReadGuard<'a, bool>,
}

impl Deref for FreshGuard<'_> {
    type Target = ApprovalRequest;
    fn deref(&self) -> &Self::Target {
        &self.archive.request
    }
}

impl Drop for FreshGuard<'_> {
    fn drop(&mut self) {
        // An independent read-only connection sees only committed rows. A
        // premature release would observe the prior state on this connection.
        let rows = Connection::open_with_flags(
            &self.archive.path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .and_then(|conn| {
            conn.query_row(
                "SELECT (SELECT count(*) FROM chio_hitl_pending),
                        (SELECT count(*) FROM chio_hitl_resolved)",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
        });
        if let (Ok(rows), Ok(mut seen)) = (rows, self.archive.published.lock()) {
            seen.push(rows);
        }
    }
}

impl OriginalApprovalRequests for FencedOriginal {
    fn acquire(
        &self,
        id: &str,
        usage: ApprovalRequestUse,
    ) -> Result<Box<dyn Deref<Target = ApprovalRequest> + '_>, ApprovalStoreError> {
        if self.request.approval_id != id {
            return Err(ApprovalStoreError::Invalid("missing original".into()));
        }
        match usage {
            ApprovalRequestUse::Historical => Ok(Box::new(&self.request)),
            ApprovalRequestUse::Fresh => {
                let active = self
                    .active
                    .read()
                    .map_err(|_| ApprovalStoreError::Invalid("fence unavailable".into()))?;
                if !*active {
                    return Err(ApprovalStoreError::Invalid("retired original".into()));
                }
                Ok(Box::new(FreshGuard {
                    archive: self,
                    _active: active,
                }))
            }
        }
    }
}

#[test]
fn fresh_original_is_held_through_commit_and_rotation_allows_only_historical_reads() -> TestResult {
    let directory = tempfile::tempdir()?;
    let (request, decision) = request_and_decision()?;
    let archive = Arc::new(FencedOriginal {
        request: request.clone(),
        active: std::sync::RwLock::new(true),
        path: directory.path().join("approval.db"),
        published: Mutex::default(),
    });
    let store = SqliteApprovalStore::open(&archive.path)?
        .with_original_requests(archive.clone(), Arc::new(FixedClock::new(120)))?;
    store.store_pending(&request)?;
    *archive.active.write().map_err(|_| "rotation unavailable")? = false;
    assert_eq!(
        store.get_pending(&request.approval_id)?,
        Some(request.clone())
    );
    assert!(store.resolve(&request.approval_id, &decision).is_err());
    assert!(!store.is_consumed(&decision.token.id, &request.parameter_hash)?);
    *archive.active.write().map_err(|_| "restore unavailable")? = true;
    store.resolve(&request.approval_id, &decision)?;
    *archive.active.write().map_err(|_| "rotation unavailable")? = false;
    assert_eq!(
        store
            .get_resolution(&request.approval_id)?
            .ok_or("missing historical record")?
            .token,
        decision.token
    );
    assert_eq!(
        store.count_approved(&request.subject_id, &request.policy_id)?,
        1
    );
    assert_eq!(
        archive
            .published
            .lock()
            .map_err(|_| "missing observations")?
            .as_slice(),
        &[(1, 0), (0, 1)]
    );
    Ok(())
}

#[test]
fn consumption_checks_the_complete_replay_key_and_authenticates_its_record() -> TestResult {
    let (mut first, _) = request_and_decision()?;
    let signer = signer();
    first.trusted_approvers = vec![signer.public_key()?];
    let mut repeated = first.clone();
    repeated.approval_id = "another-request".into();
    let mut distinct = first.clone();
    distinct.approval_id = "other-parameters".into();
    distinct.parameter_hash = "b".repeat(64);
    let store = original_store(
        SqliteApprovalStore::open_in_memory()?,
        &[first.clone(), repeated.clone(), distinct.clone()],
        125,
    )?;
    let vote = |request: &ApprovalRequest| {
        issue(request, &signer, GovernedApprovalDecision::Approved, None)
    };
    let decision = vote(&first)?;
    store.store_pending(&first)?;
    store.resolve(&first.approval_id, &decision)?;
    assert!(store.is_consumed(&decision.token.id, &first.parameter_hash)?);
    assert!(!store.is_consumed(&decision.token.id, &distinct.parameter_hash)?);
    store.store_pending(&repeated)?;
    assert!(matches!(
        store.resolve(&repeated.approval_id, &vote(&repeated)?),
        Err(ApprovalStoreError::Replay(_))
    ));
    assert_eq!(
        store.get_pending(&repeated.approval_id)?,
        Some(repeated.clone())
    );
    store.store_pending(&distinct)?;
    store.resolve(&distinct.approval_id, &vote(&distinct)?)?;
    assert_eq!(
        store.count_approved(&first.subject_id, &first.policy_id)?,
        2
    );
    assert!(store.is_consumed(&decision.token.id, &distinct.parameter_hash)?);
    assert_eq!(
        store.pool.get()?.execute(
            "DELETE FROM chio_hitl_consumed_tokens WHERE parameter_hash = ?1",
            [&first.parameter_hash]
        )?,
        1
    );
    assert!(store
        .is_consumed(&decision.token.id, &first.parameter_hash)
        .is_err());
    assert!(store
        .resolve(&repeated.approval_id, &vote(&repeated)?)
        .is_err());
    assert_eq!(store.get_pending(&repeated.approval_id)?, Some(repeated));
    assert!(store
        .count_approved(&first.subject_id, &first.policy_id)
        .is_err());
    Ok(())
}

#[test]
fn skipped_resolution_write_rolls_back_every_participant() -> TestResult {
    let (request, decision) = request_and_decision()?;
    let store = memory(&request)?;
    store.store_pending(&request)?;
    store.pool.get()?.execute_batch("CREATE TEMP TRIGGER skip_evidence BEFORE INSERT ON chio_hitl_decision_artifacts BEGIN SELECT RAISE(IGNORE); END;")?;
    assert!(store.resolve(&request.approval_id, &decision).is_err());
    assert_eq!(
        store.get_pending(&request.approval_id)?,
        Some(request.clone())
    );
    assert!(!store.is_consumed(&decision.token.id, &request.parameter_hash)?);
    assert_eq!(
        store.count_approved(&request.subject_id, &request.policy_id)?,
        0
    );
    assert!(store.get_resolution(&request.approval_id)?.is_none());
    store
        .pool
        .get()?
        .execute_batch("DROP TRIGGER skip_evidence")?;
    store.resolve(&request.approval_id, &decision)?;
    assert!(store.is_consumed(&decision.token.id, &request.parameter_hash)?);
    Ok(())
}
