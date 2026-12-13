//! Durable ordinary decisions retain the original request and authentic signer.
use super::*;
use chio_core::capability::governance::{
    GovernedApprovalDecision, GovernedApprovalToken, GovernedApprovalTokenBody,
};
use chio_core::Keypair;
use std::sync::{Arc, Barrier};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn request_and_decision() -> Result<(ApprovalRequest, ApprovalDecision), Box<dyn std::error::Error>>
{
    signed_decision(GovernedApprovalDecision::Approved)
}

fn signed_decision(
    vote: GovernedApprovalDecision,
) -> Result<(ApprovalRequest, ApprovalDecision), Box<dyn std::error::Error>> {
    let subject = Keypair::generate();
    let approver = Keypair::generate();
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
        trusted_approvers: vec![approver.public_key()],
        triggered_by: Vec::new(),
    };
    let token = GovernedApprovalToken::sign(
        GovernedApprovalTokenBody {
            id: "ap23-token".into(),
            approver: approver.public_key(),
            subject: subject.public_key(),
            governed_intent_hash: request.parameter_hash.clone(),
            request_id: request.approval_id.clone(),
            threshold_proposal_hash: None,
            issued_at: 100,
            expires_at: 400,
            decision: vote,
        },
        &approver,
    )?;
    let decision = ApprovalDecision {
        approval_id: request.approval_id.clone(),
        outcome: match vote {
            GovernedApprovalDecision::Approved => ApprovalOutcome::Approved,
            GovernedApprovalDecision::Denied => ApprovalOutcome::Denied,
        },
        reason: None,
        approver: approver.public_key(),
        token,
        received_at: 100,
    };
    Ok((request, decision))
}

#[test]
fn ap23_concurrent_resolution_retains_one_signed_decision_after_reopen() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("approvals.db");
    let (request, decision) = request_and_decision()?;
    let store = Arc::new(SqliteApprovalStore::open(&path)?);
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
    let reopened = SqliteApprovalStore::open(&path)?;
    assert!(reopened.get_pending(&request.approval_id)?.is_none());
    let retained = reopened
        .get_resolution(&request.approval_id)?
        .ok_or("resolution missing")?;
    assert_eq!(retained.request, request);
    assert_eq!(retained.token, decision.token);
    assert_eq!(retained.approver_hex, decision.approver.id().to_hex());
    assert!(retained.token.verify_integrity_embedded_key()?);
    assert!(retained.token.verify_signature(&decision.approver)?);
    Ok(())
}

#[test]
fn ap23_store_rejects_unsigned_outcome_substitution_without_mutating_pending() -> TestResult {
    let store = SqliteApprovalStore::open_in_memory()?;
    let (request, mut decision) = request_and_decision()?;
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
    let store = SqliteApprovalStore::open_in_memory()?;
    let (request, decision) = request_and_decision()?;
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
    let store = SqliteApprovalStore::open_in_memory()?;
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
    let store = SqliteApprovalStore::open_in_memory()?;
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
        let store = SqliteApprovalStore::open_in_memory()?;
        store.store_pending(&request)?;
        store.resolve(&request.approval_id, &decision)?;
        assert_eq!(store.pool.get()?.execute(change, [])?, 1);
        assert!(
            store.get_resolution(&request.approval_id).is_err(),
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
        let store = SqliteApprovalStore::open_in_memory()?;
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
    let store = SqliteApprovalStore::open_in_memory()?;
    let length = serialize_payload(&request)?.len();
    request
        .summary
        .push_str(&"x".repeat(decision::ARTIFACT_LIMIT - length));
    assert_eq!(serialize_payload(&request)?.len(), decision::ARTIFACT_LIMIT);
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
