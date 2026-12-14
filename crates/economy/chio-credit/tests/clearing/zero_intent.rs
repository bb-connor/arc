use super::*;

#[test]
fn zero_intent_round_requires_typed_reconciliation_before_satisfaction() -> TestResult {
    let round = finalizing_round_for(&[(1, "A", "B"), (2, "B", "A")])?;
    assert!(round.output.intents.is_empty());
    assert_eq!(round.output.output_manifest.settlement_intent_count, 0);
    let quorum = QuorumFixture::new(QuorumAuthorizationDomain::ClearingRoundFinalize)?;
    let (finalized, _) = finalize(&round, &quorum)?;
    let FinalizingRound {
        obligation_authority,
        request,
        signed_output,
        ..
    } = &round;
    let mut authority_trust = round.finalization_trust.clone();

    let finalized_heads = finalized
        .transitions()
        .iter()
        .map(|transition| transition.next_head.clone())
        .collect::<Vec<_>>();
    let finalized_head = finalized_heads
        .iter()
        .find(|head| head.resource_key.resource_family == "clearing_round")
        .ok_or("finalized projection omitted the round head")?;
    let finalized_obligations =
        advance_anchored_obligations(&request.obligations, &finalized_heads)?;
    authority_trust.trusted_time_unix_ms = at(4);
    let body = prepare_clearing_zero_intent_reconciliation(
        finalized_head,
        &finalized_obligations,
        request,
        signed_output,
        &authority_trust,
        digest("zero-intent-reconciliation-authority"),
        at(4),
    )?;
    let signed =
        SignedClearingZeroIntentReconciliationV1::sign(body, &subject(obligation_authority))?;
    validate_schema("clearing-zero-intent-reconciliation.v1.json", &signed)?;
    let projection = compose_clearing_zero_intent_reconciliation_transition(
        finalized_head,
        &finalized_obligations,
        request,
        signed_output,
        &signed,
        &authority_trust,
    )?;
    assert_eq!(
        projection.transitions().len(),
        request.obligations.len() + 1
    );
    assert!(projection.transitions().iter().all(|transition| {
        transition.next_head.lifecycle_state == "satisfied"
            || transition.next_head.lifecycle_state == "clearing_satisfied"
    }));
    let replay = ClearingLifecycleReplayV1 {
        format: CLEARING_LIFECYCLE_REPLAY_FORMAT.to_owned(),
        proof: projection.proof().clone(),
        evidence: ClearingLifecycleReplayEvidenceV1::ZeroIntentReconciliation {
            reconciliation: Box::new(ClearingZeroIntentReconciliationReplayV1 {
                request: request.clone(),
                signed_output: signed_output.clone(),
                signed_reconciliation: signed.clone(),
            }),
        },
    };
    let pins = lifecycle_pins(&authority_trust);
    assert_eq!(
        verify_clearing_lifecycle_replay_authority(finalized_head, &replay, &pins, None, None,)?,
        ClearingReplayResultV1::Direct
    );
    let view = signed_anchor_view(finalized_heads.clone(), at(4))?;
    let verified_view = verify_economic_state_view(view.clone(), &state_anchor_pins()?)?;
    let batch = signed_projection_batch(&projection, &view)?;
    let verifier = ClearingLifecycleReplayBatchVerifier::new(replay, pins, None, None)?;
    verify_economic_state_batch_advance(
        &verified_view,
        batch.clone(),
        &state_anchor_pins()?,
        &verifier,
    )?;
    let mut substituted_clock = batch;
    substituted_clock.transitions[0]
        .next_head
        .trusted_clock_high_water += 1;
    substituted_clock.seal(&state_anchor_signer(), &state_anchor_pins()?)?;
    assert!(verify_economic_state_batch_advance(
        &verified_view,
        substituted_clock,
        &state_anchor_pins()?,
        &verifier,
    )
    .is_err());
    let mut malformed = signed;
    malformed.body.empty_intent_root = digest("nonempty-intent-root");
    malformed = SignedClearingZeroIntentReconciliationV1::sign(
        malformed.body,
        &subject(obligation_authority),
    )?;
    assert!(compose_clearing_zero_intent_reconciliation_transition(
        finalized_head,
        &finalized_obligations,
        request,
        signed_output,
        &malformed,
        &authority_trust,
    )
    .is_err());
    Ok(())
}
