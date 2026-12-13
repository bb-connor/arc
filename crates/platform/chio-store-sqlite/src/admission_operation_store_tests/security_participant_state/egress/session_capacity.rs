//! New native admissions are refused with a typed, retryable operator error
//! before the store-wide current-row budget, and admit again once finished
//! sessions leave. Each identity class keeps a measured number of rows.
use super::session_churn::{checkpoint, clock, finish, key, request, rows, session_rows, taint};
use super::*;
use crate::admission_operation_store::tests::{
    retained_request, threshold_approval::enroll_parked_approvals,
};
use chio_kernel::ThresholdApprovalReplayReservationV1;
use chio_security_types::InformationLabel;

fn exhausted(error: &(dyn Error + 'static)) -> Option<String> {
    match error.downcast_ref::<AdmissionOperationStoreError>() {
        Some(AdmissionOperationStoreError::Unavailable(detail))
            if detail.starts_with("native security current-row capacity is exhausted: ") =>
        {
            Some(detail.clone())
        }
        _ => None,
    }
}

/// Admit and join one operation in a new session, leaving it unfinished.
fn admit(
    fixture: &Fixture,
    originals: &AnchoredOriginals,
    principal: &str,
    name: &str,
) -> AnchoredTestResult<Pending> {
    let label = taint("capacity")?;
    let identity = key(principal, "capacity-lineage", name)?;
    let (context, join) = request(name, &identity, &label, &label)?;
    pending_with_selection(fixture, Some(originals), name, None, context, join)
}

#[test]
fn new_admissions_past_the_budget_refuse_typed_and_recover_after_session_churn(
) -> AnchoredTestResult {
    const HEAD_ROOM: u64 = 60;
    let _clock = clock();
    let (fixture, originals) = anchored_fixture()?;
    hydrate(&fixture, &imported(&fixture, "source")?)?;
    let budget = rows(&fixture)? + HEAD_ROOM;
    native::with_test_current_rows(budget, || -> AnchoredTestResult {
        let mut admitted = Vec::new();
        let refusal = loop {
            // A new principal each time, so no single principal's share binds.
            let index = admitted.len();
            match admit(
                &fixture,
                &originals,
                &format!("churn-principal-{index}"),
                &format!("fill-{index}"),
            ) {
                Ok(pending) => admitted.push(pending),
                Err(error) => break error,
            }
            assert!(rows(&fixture)? <= budget);
            if admitted.len() > usize::try_from(HEAD_ROOM)? {
                return Err("new admissions were never refused".into());
            }
        };
        let detail = exhausted(refusal.as_ref()).ok_or_else(|| refusal.to_string())?;
        assert!(detail.contains("budget"), "{detail}");
        assert!(!admitted.is_empty());
        // Churn stops: the admitted operations finish and their sessions leave.
        for pending in &admitted {
            compensation::compensate(&fixture, &originals, pending)?;
        }
        checkpoint(&fixture)?;
        let first = key("churn-principal-0", "capacity-lineage", "fill-0")?;
        assert_eq!(session_rows(&fixture, &first)?, (0, 0, 0));
        // New admissions succeed again without a restart.
        let label = taint("capacity")?;
        let again = key("churn-principal", "capacity-lineage", "after-churn")?;
        finish(&fixture, &originals, "after-churn", &again, &label, &label)?;
        assert!(rows(&fixture)? <= budget);
        Ok(())
    })?;
    let fixture = reopen_with_originals(fixture, &originals)?;
    let connection = fixture.store.connection()?;
    native::verify_all(&connection, fixture.store.original_authorities())?;
    native::verify_coverage(&connection, fixture.store.original_authorities())?;
    Ok(())
}

#[test]
fn identity_classes_keep_measured_current_rows() -> AnchoredTestResult {
    const ROOTS: u64 = 8;
    let _clock = clock();
    let (fixture, originals) = anchored_fixture()?;
    hydrate(&fixture, &imported(&fixture, "source")?)?;
    let label = taint("measured")?;
    let only = taint("measured-session-only")?;
    let bottom = InformationLabel::bottom();
    let settle = |fixture: &Fixture| -> AnchoredTestResult<u64> {
        checkpoint(fixture)?;
        checkpoint(fixture)?;
        rows(fixture)
    };
    let first = key("measured-principal", "root-0", "session-0")?;
    finish(&fixture, &originals, "measured-0", &first, &label, &label)?;
    let before = settle(&fixture)?;
    // A finished session whose label its principal dominates keeps nothing.
    for index in 1..=ROOTS {
        let session = key("measured-principal", "root-0", &format!("session-{index}"))?;
        finish(
            &fixture,
            &originals,
            &format!("session-{index}"),
            &session,
            &label,
            &label,
        )?;
    }
    assert_eq!(settle(&fixture)?, before);
    // A session carrying taint its principal lacks keeps label, membership, context.
    let before = settle(&fixture)?;
    for index in 1..=ROOTS {
        let session = key("measured-principal", "root-0", &format!("only-{index}"))?;
        finish(
            &fixture,
            &originals,
            &format!("only-{index}"),
            &session,
            &bottom,
            &only,
        )?;
    }
    assert_eq!(settle(&fixture)? - before, 3 * ROOTS);
    // A new lineage root of an existing principal keeps its lineage label and
    // its copied isolation epoch.
    let before = settle(&fixture)?;
    for index in 1..=ROOTS {
        let root = key(
            "measured-principal",
            &format!("root-{index}"),
            &format!("rooted-{index}"),
        )?;
        finish(
            &fixture,
            &originals,
            &format!("rooted-{index}"),
            &root,
            &label,
            &label,
        )?;
    }
    assert_eq!(settle(&fixture)? - before, 2 * ROOTS);
    // A new principal on a new lineage root keeps its principal label, its
    // genesis epoch and the lineage label.
    let before = settle(&fixture)?;
    for index in 1..=ROOTS {
        let principal = key(
            &format!("measured-principal-{index}"),
            &format!("principal-root-{index}"),
            &format!("principal-session-{index}"),
        )?;
        finish(
            &fixture,
            &originals,
            &format!("principal-{index}"),
            &principal,
            &label,
            &label,
        )?;
    }
    assert_eq!(settle(&fixture)? - before, 3 * ROOTS);
    Ok(())
}

#[test]
fn every_parked_admitted_operation_finishes_after_admissions_are_refused() -> AnchoredTestResult {
    const HEAD_ROOM: u64 = 60;
    let _clock = clock();
    let (fixture, originals) = anchored_fixture()?;
    hydrate(&fixture, &imported(&fixture, "source")?)?;
    let budget = rows(&fixture)? + HEAD_ROOM;
    native::with_test_current_rows(budget, || -> AnchoredTestResult {
        // Joined operations parked before egress, across the budget.
        let mut parked = Vec::new();
        let refusal = loop {
            match admit(
                &fixture,
                &originals,
                &format!("parked-principal-{}", parked.len()),
                &format!("parked-{}", parked.len()),
            ) {
                Ok(pending) => parked.push(pending),
                Err(error) => break error,
            }
            if parked.len() > usize::try_from(HEAD_ROOM)? {
                return Err("new admissions were never refused".into());
            }
        };
        let detail = exhausted(refusal.as_ref()).ok_or_else(|| refusal.to_string())?;
        assert!(detail.contains("budget"), "{detail}");
        assert!(!parked.is_empty());
        // Every one of them still acquires and commits its egress and finishes.
        for pending in &parked {
            let fence = pending.acquire(&fixture)?;
            pending.commit(&fixture, &commitment(&fence)?)?;
            assert!(rows(&fixture)? <= budget);
            compensation::compensate(&fixture, &originals, pending)?;
        }
        Ok(())
    })
}

// setup_with_approval enrolled the final binding before begin. Authenticate
// that binding and use the independently selected fixture subject before park.
fn threshold_approval(
    originals: &AnchoredOriginals,
    operation: &AdmissionOperationV1,
) -> AnchoredTestResult<ThresholdApprovalReplayReservationV1> {
    let binding = operation.binding();
    originals
        .resolve(binding, AdmissionAuthorityUse::Fresh)?
        .require_binding(binding, AdmissionAuthorityUse::Fresh)?;
    let subject = retained_request::original_subject().public_key();
    let approval = enroll_parked_approvals(originals, operation, &subject)?;
    let body = approval.proposal().body();
    assert_eq!(body.subject, subject.id());
    assert_eq!(body.request_id, "parked-approval");
    assert_eq!(
        body.governed_intent_hash,
        sha256_hex(b"parked-approval-intent")
    );
    assert_eq!(
        body.authorizing_capability_digest,
        binding.authorization_capability_hash().as_str()
    );
    assert_eq!(body.policy_hash, binding.policy_hash().as_str());
    assert_eq!(body.threshold, 2);
    assert_eq!(approval.tokens().len(), 2);
    Ok(approval)
}

fn check_retained_approval(
    fixture: &Fixture,
    operation: &AdmissionOperationV1,
    approval: &ThresholdApprovalReplayReservationV1,
) -> AnchoredTestResult {
    let stored = fixture
        .store
        .load_by_operation_id(operation.binding().operation_id())?
        .ok_or("parked operation missing")?;
    assert_eq!(&stored, operation);
    assert_eq!(stored.threshold_proposal(), Some(approval.proposal()));
    assert_eq!(
        stored.threshold_approval_requirement(),
        Some(approval.requirement())
    );
    assert_eq!(
        stored
            .threshold_proposal_hash()
            .ok_or("missing proposal hash")?
            .as_str(),
        approval.proposal().proposal_hash()?
    );
    // Slot 21 follows the earlier attachment kinds even on a sparse operation.
    assert!(matches!(
        stored.attachments().last(),
        Some(AdmissionAttachment::ThresholdApprovalRequirement(_))
    ));
    let encoded = chio_core::canonical_json_bytes(&stored.to_persisted())?;
    assert!(
        (1..=crate::admission_operation_store::MAX_PERSISTED_OPERATION_BYTES)
            .contains(&encoded.len())
    );
    Ok(())
}

fn advance(
    fixture: &Fixture,
    operation: &AdmissionOperationV1,
    lease: AdmissionRecoveryLease,
    attachments: Vec<AdmissionAttachment>,
    state: AdmissionOperationState,
) -> AnchoredTestResult<(AdmissionOperationV1, AdmissionRecoveryLease)> {
    let claimant = lease.claimant_id().clone();
    let operation = fixture
        .store
        .compare_and_swap(
            &command(operation, lease, attachments, state, None),
            now_ms(),
        )?
        .into_operation();
    let lease = renew(
        fixture,
        &operation,
        &claim(fixture, &operation, claimant.as_str(), now_ms()),
    )?;
    Ok((operation, lease))
}

#[test]
fn a_parked_approval_across_the_budget_completes_from_its_reservation() -> AnchoredTestResult {
    const HEAD_ROOM: u64 = 60;
    let _clock = clock();
    let (fixture, originals) = anchored_fixture()?;
    hydrate(&fixture, &imported(&fixture, "source")?)?;
    let initialized = fixture
        .store
        .load_security_participant_state(
            &identifier("authority", "source"),
            &fixture.fence,
            now_ms(),
        )?
        .ok_or("native initialization absent")?;
    let label = taint("parked-approval")?;
    // Its own lineage: the crowd's label joins must not touch its context.
    let identity = key("approval-principal", "approval-lineage", "approval-session")?;
    let (context, join) = request("parked-approval", &identity, &label, &label)?;
    let (operation, lease) =
        mutations::setup_with_approval(&fixture, &originals, "parked-approval", &context)?;
    let approval = threshold_approval(&originals, &operation)?;
    let lease = renew(&fixture, &operation, &lease)?;
    let joined = fixture.store.join_security_participant_flow(
        &operation,
        &lease,
        &initialized,
        &context,
        &join,
        now_ms(),
    )?;
    // Park with the exact signed proposal and authenticated roster.
    let proposal_hash = AdmissionDigest::try_new(
        "threshold_proposal_hash",
        approval.proposal().proposal_hash()?,
    )?;
    let (parked, lease) = advance(
        &fixture,
        &operation,
        lease,
        vec![
            AdmissionAttachment::ThresholdProposalHash(proposal_hash.clone()),
            AdmissionAttachment::BudgetHoldId(identifier("hold", "parked-approval-hold")),
            AdmissionAttachment::ThresholdProposal(Box::new(approval.proposal().clone())),
            AdmissionAttachment::ThresholdApprovalRequirement(Box::new(
                approval.requirement().clone(),
            )),
        ],
        AdmissionOperationState::ApprovalRequired,
    )?;
    assert_eq!(parked.state(), AdmissionOperationState::ApprovalRequired);
    assert_eq!(parked.attachments().len(), 5);
    check_retained_approval(&fixture, &parked, &approval)?;
    // An existing identity whose further operations each add one row.
    let bottom = InformationLabel::bottom();
    let topup = key("topup-principal", "topup-lineage", "topup-session")?;
    finish(&fixture, &originals, "topup", &topup, &bottom, &bottom)?;
    let budget = rows(&fixture)? + HEAD_ROOM;
    native::with_test_current_rows(budget, || -> AnchoredTestResult {
        // Other admissions cross the budget while the approval is parked.
        let mut admitted = 0_u64;
        let refusal = loop {
            match admit(
                &fixture,
                &originals,
                &format!("crowd-principal-{admitted}"),
                &format!("crowd-{admitted}"),
            ) {
                Ok(_) => admitted += 1,
                Err(error) => break error,
            }
            if admitted > HEAD_ROOM {
                return Err("new admissions were never refused".into());
            }
        };
        let detail = exhausted(refusal.as_ref()).ok_or_else(|| refusal.to_string())?;
        assert!(detail.contains("budget"), "{detail}");
        // Then one-row operations on the existing identity take every row left.
        let mut topped = 0_u64;
        loop {
            let name = format!("topup-{topped}");
            let (_, generation) = super::session_churn::observe(&fixture, &topup)?;
            let (context, join) = request(&name, &topup, &bottom, &bottom)?;
            match pending_with_selection(
                &fixture,
                Some(originals.as_ref()),
                &name,
                generation,
                context,
                join,
            ) {
                Ok(_) => topped += 1,
                Err(error) => {
                    exhausted(error.as_ref()).ok_or_else(|| error.to_string())?;
                    break;
                }
            }
            if topped > HEAD_ROOM {
                return Err("existing-identity operations were never refused".into());
            }
        }
        // The approval arrives and the operation completes its egress.
        let (authorized, lease) = advance(
            &fixture,
            &parked,
            lease,
            vec![],
            AdmissionOperationState::BudgetAuthorized,
        )?;
        // The two-hash reservation is valid only for the exact parked pair.
        check_retained_approval(&fixture, &authorized, &approval)?;
        assert!(authorized.approval_set_hash().is_none());
        let set_hash = AdmissionDigest::try_new(
            "approval_set_hash",
            approval.verified_set().approval_set_hash()?,
        )?;
        let reserved = fixture
            .store
            .reserve_threshold_approval_and_commit_admission(
                &command(
                    &authorized,
                    lease,
                    vec![
                        AdmissionAttachment::ThresholdProposalHash(proposal_hash),
                        AdmissionAttachment::ApprovalSetHash(set_hash),
                    ],
                    AdmissionOperationState::ApprovalReserved,
                    None,
                ),
                &approval,
                now_ms(),
            )?
            .into_operation();
        assert_eq!(reserved.attachments().len(), 6);
        check_retained_approval(&fixture, &reserved, &approval)?;
        assert_eq!(
            reserved
                .approval_set_hash()
                .ok_or("missing approval set hash")?
                .as_str(),
            approval.verified_set().approval_set_hash()?
        );
        let (proposal_bytes, requirement_bytes): (Vec<u8>, Vec<u8>) =
            fixture.store.connection()?.query_row(
                "SELECT proposal_json, requirement_json FROM threshold_approval_proposals
                 WHERE operation_id = ?1 AND state = 'reserved'",
                [reserved.binding().operation_id().as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
        assert_eq!(
            proposal_bytes,
            chio_core::canonical_json_bytes(approval.proposal())?
        );
        assert_eq!(
            requirement_bytes,
            chio_core::canonical_json_bytes(approval.requirement())?
        );
        let lease = renew(
            &fixture,
            &reserved,
            &claim(
                &fixture,
                &reserved,
                execution_nonce_coordinator_id(originals.snapshot.dispatch_key())?.as_str(),
                now_ms(),
            ),
        )?;
        let (ready, lease) = advance(
            &fixture,
            &reserved,
            lease,
            vec![],
            AdmissionOperationState::ReadyToDispatch,
        )?;
        let (capture, lease) = advance(
            &fixture,
            &ready,
            lease,
            vec![],
            AdmissionOperationState::CapturePending,
        )?;
        check_retained_approval(&fixture, &capture, &approval)?;
        let (_, retained) = fixture
            .store
            .load_retained_tool_request(capture.binding().operation_id(), &fixture.fence, now_ms())?
            .ok_or("retained request absent")?;
        let hash: [u8; 32] = hex::decode(capture.binding().action_parameter_hash().as_str())?
            .try_into()
            .map_err(|_| "action digest width")?;
        let pending = Pending {
            operation: capture,
            lease,
            initialized,
            context: SecurityInvocationContext::v1(
                context
                    .as_v1()
                    .clone()
                    .with_flow_state_generation(joined.context_generation),
            ),
            request: retained.request_for_revalidation().clone(),
            plan: EgressFenceRequest {
                key: join.key.clone(),
                request_id: RequestId::new("parked-approval")?,
                request_hash: Digest32::new(hash),
                expected_context_generation: joined.context_generation,
                expires_at_unix_ms: now_ms() + 90_000,
            },
        };
        let fence = pending.acquire(&fixture)?;
        pending.commit(&fixture, &commitment(&fence)?)?;
        assert!(rows(&fixture)? <= budget);
        Ok(())
    })
}
#[test]
fn existing_identities_keep_admitting_after_new_identities_are_refused() -> AnchoredTestResult {
    const HEAD_ROOM: u64 = 300;
    let _clock = clock();
    let (fixture, originals) = anchored_fixture()?;
    hydrate(&fixture, &imported(&fixture, "source")?)?;
    // A lasting identity: its session carries taint its principal lacks.
    let existing = key("existing-principal", "capacity-lineage", "existing-session")?;
    let bottom = InformationLabel::bottom();
    finish(
        &fixture,
        &originals,
        "existing",
        &existing,
        &bottom,
        &taint("existing-only")?,
    )?;
    let budget = rows(&fixture)? + HEAD_ROOM;
    native::with_test_current_rows(budget, || -> AnchoredTestResult {
        let mut opened = 0_u64;
        let refusal = loop {
            let name = format!("identity-{opened}");
            match admit(
                &fixture,
                &originals,
                &format!("identity-principal-{opened}"),
                &name,
            ) {
                Ok(_) => opened += 1,
                Err(error) => break error,
            }
            if opened > HEAD_ROOM {
                return Err("new flow identities were never refused".into());
            }
        };
        assert!(exhausted(refusal.as_ref()).is_some(), "{refusal}");
        // Two further operations on the existing identity are still admitted.
        for index in 0..2 {
            let name = format!("existing-again-{index}");
            let (_, generation) = super::session_churn::observe(&fixture, &existing)?;
            let (context, join) = request(&name, &existing, &bottom, &bottom)?;
            pending_with_selection(
                &fixture,
                Some(originals.as_ref()),
                &name,
                generation,
                context,
                join,
            )
            .map_err(|error| format!("existing identity operation {index}: {error}"))?;
            assert!(rows(&fixture)? <= budget);
        }
        Ok(())
    })
}
#[test]
fn a_principal_at_its_share_is_refused_while_another_still_admits() -> AnchoredTestResult {
    const HEAD_ROOM: u64 = 300;
    let _clock = clock();
    let (fixture, originals) = anchored_fixture()?;
    hydrate(&fixture, &imported(&fixture, "source")?)?;
    let budget = rows(&fixture)? + HEAD_ROOM;
    let only = taint("share-only")?;
    let bottom = InformationLabel::bottom();
    native::with_test_current_rows(budget, || -> AnchoredTestResult {
        let mut opened = 0_u64;
        let refusal = loop {
            let name = format!("greedy-{opened}");
            let identity = key("greedy-principal", "capacity-lineage", &name)?;
            match finish(&fixture, &originals, &name, &identity, &bottom, &only) {
                Ok(_) => opened += 1,
                Err(error) => break error,
            }
            if opened > HEAD_ROOM {
                return Err("the principal was never refused".into());
            }
        };
        let detail = exhausted(refusal.as_ref()).ok_or_else(|| refusal.to_string())?;
        assert!(detail.contains("principal share"), "{detail}");
        // Another principal still opens new flow identities.
        let other = key("other-principal", "capacity-lineage", "other-session")?;
        finish(&fixture, &originals, "other", &other, &bottom, &only)?;
        assert_eq!(session_rows(&fixture, &other)?, (1, 1, 1));
        assert!(rows(&fixture)? <= budget);
        Ok(())
    })
}
