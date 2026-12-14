//! PENDING L8 (pq/l8-seal-quorum): clearing steps after `Finalizing`.
//!
//! Live finalization consumes a `VerifiedQuorumAuthorization` over a sealed
//! key log, and replay of a completed finalization needs the sealed quorum
//! history. Both come from L8's test-support `QuorumFixture`, built only on
//! production seal and quorum verification. This target compiles only with
//! `--cfg chio_pending_l8` until L8 lands; then the cfg and this header go,
//! and chio-credit's dev-dependency on chio-federation enables its
//! `test-support` feature.
//!
//! L8 API this file uses (as sketched in the T5 blocker report):
//! - `QuorumFixture::new(domain: QuorumAuthorizationDomain) -> Result<QuorumFixture, _>`
//! - `QuorumFixture::verified_authorization(&self, action: &QuorumActionPreimageV1,
//!   scope_id: &str) -> Result<VerifiedQuorumAuthorization, _>`
//! - `QuorumFixture::completed_evidence(&self, action: &QuorumActionPreimageV1,
//!   scope_id: &str) -> Result<CompletedQuorumEvidence, _>`, with public fields
//!   `authorization: QuorumAuthorizationV1`, `bound_slot` and `completed_slot:
//!   QuorumSlotCheckpointV1`, `completed_slot_inclusion: MerkleProof`
//! - `QuorumFixture::history(&self) -> QuorumHistoryContext<'_>`
#![cfg(chio_pending_l8)]

#[path = "support/clearing_flow.rs"]
mod flow_support;

use chio_credit::clearing::compose_clearing_finalization_transition;
use chio_federation::quorum_cert::QuorumAuthorizationDomain;
use chio_federation::test_support::QuorumFixture;
use flow_support::*;

/// Finalize `round` through the live composer with a fixture quorum, and
/// return the finalized projection and its replay.
pub fn finalize(
    round: &FinalizingRound,
    quorum: &QuorumFixture,
) -> FixtureResult<(
    chio_credit::clearing::ClearingLifecycleProjectionV1,
    ClearingLifecycleReplayV1,
)> {
    let action = round.finalization_body.quorum_action_preimage()?;
    let scope_id = round.finalization_trust.governance_scope_id.as_str();
    let evidence = quorum.completed_evidence(&action, scope_id)?;
    let finalized = compose_clearing_finalization_transition(
        &round.finalizing_head,
        &round.finalizing_obligations,
        &round.verified,
        &round.signed_finalization,
        quorum.verified_authorization(&action, scope_id)?,
        &ClearingAuthorityTrustV1 {
            trusted_time_unix_ms: 560,
            ..round.finalization_trust.clone()
        },
    )?;
    let replay = ClearingLifecycleReplayV1 {
        format: CLEARING_LIFECYCLE_REPLAY_FORMAT.to_owned(),
        proof: finalized.proof().clone(),
        evidence: ClearingLifecycleReplayEvidenceV1::Finalize {
            finalization: Box::new(ClearingFinalizationReplayV1 {
                begin_finalization_proof: round.finalizing.proof().clone(),
                acceptances: round.acceptances_replay.clone(),
                signed_finalization: round.signed_finalization.clone(),
                completed_authorization_blob: evidence.authorization.canonical_bytes()?,
                quorum_authorization: evidence.authorization,
                bound_slot: evidence.bound_slot,
                completed_slot: evidence.completed_slot,
                completed_slot_inclusion: evidence.completed_slot_inclusion,
            }),
        },
    };
    Ok((finalized, replay))
}

#[test]
fn accepted_round_finalizes_dispatches_reconciles_and_satisfies() -> TestResult {
    let round = finalizing_round()?;
    let quorum = QuorumFixture::new(QuorumAuthorizationDomain::ClearingRoundFinalize)?;
    let (finalized, finalization_replay) = finalize(&round, &quorum)?;
    let FinalizingRound {
        obligation_authority,
        request,
        output,
        signed_output,
        finalizing_head,
        dispute_window: closed_dispute_window,
        ..
    } = &round;
    let ClearingRoundTransitionV1::Finalize {
        quorum: recorded, ..
    } = &finalized.proof().transition
    else {
        return Err("finalized proof used the wrong transition".into());
    };
    // Replay of the completed slot yields the recorded binding only.
    assert_eq!(
        verify_clearing_lifecycle_replay_authority(
            finalizing_head,
            &finalization_replay,
            &round.pins_at(560),
            Some(&quorum.history()),
            Some(closed_dispute_window),
        )?,
        ClearingReplayResultV1::HistoricalFinalization {
            quorum: recorded.clone(),
        }
    );
    // Without the sealed quorum history the completion is not evidence.
    assert!(matches!(
        verify_clearing_lifecycle_replay_authority(
            finalizing_head,
            &finalization_replay,
            &round.pins_at(560),
            None,
            Some(closed_dispute_window),
        )
        .err(),
        Some(ClearingError::AuthorityVerification)
    ));
    let mut finalization_trust = round.finalization_trust.clone();

    let finalized_heads = finalized
        .transitions()
        .iter()
        .map(|transition| transition.next_head.clone())
        .collect::<Vec<_>>();
    let finalized_head = finalized_heads
        .iter()
        .find(|head| head.resource_key.resource_family == "clearing_round")
        .ok_or("missing finalized round head")?;
    let finalized_obligations =
        advance_anchored_obligations(&request.obligations, &finalized_heads)?;
    let signed_intent = &signed_output.intents[0];
    let mut effect_slot = EconomicEffectSlotV1 {
        schema: CHIO_ECONOMIC_EFFECT_SLOT_SCHEMA.to_owned(),
        slot_id: String::new(),
        anchor_id: finalized_head.anchor_id.clone(),
        namespace: finalized_head.namespace.clone(),
        resource_key: finalized_head.resource_key.clone(),
        operation_id: digest("clearing-dispatch-operation"),
        effect_kind: CLEARING_SETTLEMENT_DISPATCH_EFFECT_KIND.to_owned(),
        request: EconomicRequestBindingV1 {
            request_namespace_digest: digest("settlement-request-namespace"),
            request_id: "settlement-request-1".to_owned(),
            request_binding_digest: digest("settlement-request-binding"),
        },
        admission_handoff: EconomicAdmissionHandoffV1 {
            state: EconomicAdmissionHandoffStateV1::DispatchCommitted,
            operation_version: 6,
            lifecycle_fence: 9,
            store_fence: StoreMutationFence {
                store_uuid: "admission-store-primary".to_owned(),
                lease_id: "admission-lease-1".to_owned(),
                owner_epoch: 4,
            },
        },
        target: EconomicEffectTargetV1 {
            target_id: "settlement-rail".to_owned(),
            target_key_epoch: 2,
            qualification_digest: digest("settlement-rail-qualification"),
        },
        action_digest: signed_intent.body_ref()?.to_hex(),
        parameters_digest: signed_intent.body.digest()?,
        resource_head_digest: finalized_head.digest()?,
        quorum: None,
        idempotency_key: signed_intent.body.dispatch_idempotency_key.clone(),
        state: EconomicEffectStateV1::Ready,
        terminal: None,
    };
    effect_slot.slot_id = effect_slot.recompute_slot_id()?;
    let dispatch_projection = compose_clearing_dispatch_transition(
        finalized_head,
        &finalized_obligations,
        signed_intent,
        effect_slot.clone(),
        &ClearingAuthorityTrustV1 {
            trusted_time_unix_ms: 561,
            ..finalization_trust.clone()
        },
    )?;
    let dispatch_replay = ClearingLifecycleReplayV1 {
        format: CLEARING_LIFECYCLE_REPLAY_FORMAT.to_owned(),
        proof: dispatch_projection.proof().clone(),
        evidence: ClearingLifecycleReplayEvidenceV1::BeginDispatch {
            dispatch: Box::new(ClearingDispatchReplayV1 {
                request: request.clone(),
                signed_output: signed_output.clone(),
                intent_id: signed_intent.body.intent_id.clone(),
                effect_slot: effect_slot.clone(),
            }),
        },
    };
    assert_eq!(
        verify_clearing_lifecycle_replay_authority(
            finalized_head,
            &dispatch_replay,
            &round.pins_at(561),
            None,
            None,
        )?,
        ClearingReplayResultV1::Direct
    );
    let canonical_dispatch_replay = canonical_json_bytes(&dispatch_replay)?;
    let decoded_dispatch_replay: ClearingLifecycleReplayV1 =
        serde_json::from_slice(&canonical_dispatch_replay)?;
    assert_eq!(decoded_dispatch_replay, dispatch_replay);

    let mut wrong_source = dispatch_replay.clone();
    let ClearingLifecycleReplayEvidenceV1::BeginDispatch { dispatch } = &mut wrong_source.evidence
    else {
        return Err("dispatch replay used the wrong evidence".into());
    };
    dispatch.effect_slot.resource_head_digest = digest("wrong-round-head");
    assert!(matches!(
        verify_clearing_lifecycle_replay_authority(
            finalized_head,
            &wrong_source,
            &round.pins_at(561),
            None,
            None,
        )
        .err(),
        Some(ClearingError::AuthorityVerification)
    ));

    let mut wrong_intent = dispatch_replay.clone();
    let ClearingLifecycleReplayEvidenceV1::BeginDispatch { dispatch } = &mut wrong_intent.evidence
    else {
        return Err("dispatch replay used the wrong evidence".into());
    };
    dispatch.intent_id = "missing-intent".to_owned();
    assert!(matches!(
        verify_clearing_lifecycle_replay_authority(
            finalized_head,
            &wrong_intent,
            &round.pins_at(561),
            None,
            None,
        )
        .err(),
        Some(ClearingError::AuthorityVerification)
    ));

    let mut wrong_idempotency = dispatch_replay.clone();
    let ClearingLifecycleReplayEvidenceV1::BeginDispatch { dispatch } =
        &mut wrong_idempotency.evidence
    else {
        return Err("dispatch replay used the wrong evidence".into());
    };
    dispatch.effect_slot.idempotency_key = digest("wrong-idempotency-key");
    assert!(matches!(
        verify_clearing_lifecycle_replay_authority(
            finalized_head,
            &wrong_idempotency,
            &round.pins_at(561),
            None,
            None,
        )
        .err(),
        Some(ClearingError::AuthorityVerification)
    ));

    let dispatch_heads = dispatch_projection
        .transitions()
        .iter()
        .map(|transition| transition.next_head.clone())
        .collect::<Vec<_>>();
    let dispatching_head = dispatch_heads
        .iter()
        .find(|head| head.resource_key.resource_family == "clearing_round")
        .ok_or("missing dispatching round head")?;
    let ready_slot_head = dispatch_heads
        .iter()
        .find(|head| head.resource_key == effect_slot.resource_head_key())
        .ok_or("missing ready effect slot head")?;
    let dispatching_obligations =
        advance_anchored_obligations(&request.obligations, &dispatch_heads)?;
    let mut committed_slot = effect_slot.clone();
    committed_slot.state = EconomicEffectStateV1::DispatchCommitted;
    let committed_slot_head = effect_slot_successor(ready_slot_head, &committed_slot, 562)?;
    finalization_trust.trusted_time_unix_ms = 562;
    let reconciliation = SignedClearingSettlementReconciliationV1::sign(
        ClearingSettlementReconciliationBodyV1 {
            schema: CLEARING_SETTLEMENT_RECONCILIATION_SCHEMA.to_owned(),
            round_id: output.core.round_id.clone(),
            round_core_digest: output.core.digest()?,
            output_manifest_digest: output.output_manifest.digest()?,
            intent_id: signed_intent.body.intent_id.clone(),
            intent_digest: signed_intent.body.digest()?,
            effect_slot_id: committed_slot.slot_id.clone(),
            source_effect_slot_digest: committed_slot_head.digest()?,
            settlement_outcome_digest: digest("clearing-settlement-outcome"),
            external_references: vec!["rail:transaction:clearing-1".to_owned()],
            observed_status: ClearingSettlementObservedStatusV1::Settled,
            attempt_number: 1,
            source_lifecycle_head_digest: dispatching_head.digest()?,
            source_lifecycle_version: dispatching_head.resource_version,
            source_lifecycle_fence: dispatching_head.lifecycle_fence,
            next_lifecycle_version: dispatching_head.resource_version + 1,
            next_lifecycle_fence: dispatching_head.lifecycle_fence + 1,
            authority_digest: digest("settlement-reconciliation-authority"),
            disposition_authority_id: finalization_trust.obligation_authority_id.clone(),
            disposition_authority_key_epoch: finalization_trust.obligation_key_epoch,
            observed_at_unix_ms: 562,
        },
        &subject(&obligation_authority),
    )?;
    let reconciliation_projection = compose_clearing_reconciliation_transition(
        dispatching_head,
        &dispatching_obligations,
        &committed_slot_head,
        signed_intent,
        &reconciliation,
        &finalization_trust,
        &ReplaySettledOutcome,
    )?;
    let reconciliation_replay = ClearingLifecycleReplayV1 {
        format: CLEARING_LIFECYCLE_REPLAY_FORMAT.to_owned(),
        proof: reconciliation_projection.proof().clone(),
        evidence: ClearingLifecycleReplayEvidenceV1::Reconciliation {
            reconciliation: Box::new(ClearingReconciliationReplayV1 {
                request: request.clone(),
                signed_output: signed_output.clone(),
                intent_id: signed_intent.body.intent_id.clone(),
                source_effect_slot_head: committed_slot_head.clone(),
                signed_reconciliation: reconciliation.clone(),
            }),
        },
    };
    assert_eq!(
        verify_clearing_lifecycle_replay_authority_with_outcome(
            dispatching_head,
            &reconciliation_replay,
            &round.pins_at(562),
            None,
            None,
            Some(&ReplaySettledOutcome),
        )?,
        ClearingReplayResultV1::Direct
    );
    let mut reconciliation_heads = vec![dispatching_head.clone(), committed_slot_head.clone()];
    reconciliation_heads.extend(
        dispatching_obligations
            .iter()
            .map(|obligation| obligation.head.clone()),
    );
    let reconciliation_view = signed_anchor_view(reconciliation_heads, 562)?;
    let verified_reconciliation_view =
        verify_economic_state_view(reconciliation_view.clone(), &state_anchor_pins()?)?;
    let reconciliation_batch =
        signed_projection_batch(&reconciliation_projection, &reconciliation_view)?;
    let replay_verifier = ClearingLifecycleReplayBatchVerifier::new(
        reconciliation_replay.clone(),
        round.pins_at(562),
        None,
        None,
    )?
    .with_settlement_outcome_verifier(Arc::new(ReplaySettledOutcome));
    verify_economic_state_batch_advance(
        &verified_reconciliation_view,
        reconciliation_batch.clone(),
        &state_anchor_pins()?,
        &replay_verifier,
    )?;
    let mut substituted_reconciliation_clock = reconciliation_batch.clone();
    substituted_reconciliation_clock.transitions[0]
        .next_head
        .trusted_clock_high_water += 1;
    substituted_reconciliation_clock.seal(&state_anchor_signer(), &state_anchor_pins()?)?;
    assert_clearing_round_proof_rejected(verify_economic_state_batch_advance(
        &verified_reconciliation_view,
        substituted_reconciliation_clock,
        &state_anchor_pins()?,
        &replay_verifier,
    ));
    let mut substituted_terminal = reconciliation_batch;
    let terminal_transition = substituted_terminal
        .transitions
        .iter_mut()
        .find(|transition| transition.resource_key == committed_slot.resource_head_key())
        .ok_or("reconciliation batch omitted the effect slot transition")?;
    let EconomicContentV1::Inline { value } = &mut terminal_transition.next_head.state else {
        return Err("reconciliation effect slot is not inline".into());
    };
    let mut terminal_slot: EconomicEffectSlotV1 = serde_json::from_value(value.clone())?;
    let substituted_result = EconomicContentV1::Inline {
        value: serde_json::json!({"settlementReference": "substituted"}),
    };
    terminal_slot.terminal = Some(EconomicEffectTerminalV1::Completed {
        result_id: "substituted".to_owned(),
        result_digest: substituted_result.digest()?,
        result: substituted_result,
    });
    *value = serde_json::to_value(terminal_slot)?;
    terminal_transition.next_head.state_digest = terminal_transition.next_head.state.digest()?;
    substituted_terminal.seal(&state_anchor_signer(), &state_anchor_pins()?)?;
    assert_clearing_round_proof_rejected(verify_economic_state_batch_advance(
        &verified_reconciliation_view,
        substituted_terminal,
        &state_anchor_pins()?,
        &replay_verifier,
    ));
    let reconciled_heads = reconciliation_projection
        .transitions()
        .iter()
        .map(|transition| transition.next_head.clone())
        .collect::<Vec<_>>();
    let reconciled_round_head = reconciled_heads
        .iter()
        .find(|head| head.resource_key.resource_family == "clearing_round")
        .ok_or("reconciliation omitted the next round head")?;
    let reconciled_obligations =
        advance_anchored_obligations(&request.obligations, &reconciled_heads)?;
    let mut satisfaction_trust = finalization_trust.clone();
    satisfaction_trust.trusted_time_unix_ms = 563;
    let satisfaction_body = prepare_clearing_round_satisfaction(
        reconciled_round_head,
        &reconciled_obligations,
        &request,
        &signed_output,
        &satisfaction_trust,
        digest("round-satisfaction-authority"),
        563,
    )?;
    let signed_satisfaction = SignedClearingRoundSatisfactionV1::sign(
        satisfaction_body,
        &subject(&obligation_authority),
    )?;
    validate_schema("clearing-round-satisfaction.v1.json", &signed_satisfaction)?;
    let satisfaction_projection = compose_clearing_satisfaction_transition(
        reconciled_round_head,
        &reconciled_obligations,
        &request,
        &signed_output,
        &signed_satisfaction,
        &satisfaction_trust,
    )?;
    assert_eq!(
        satisfaction_projection.transitions().len(),
        request.obligations.len() + 1
    );
    for transition in satisfaction_projection.transitions() {
        if transition.resource_key.resource_family == "clearing_round" {
            assert_eq!(transition.next_head.lifecycle_state, "satisfied");
        } else {
            assert_eq!(transition.next_head.lifecycle_state, "clearing_satisfied");
            let EconomicContentV1::Inline { value } = &transition.next_head.state else {
                return Err("satisfied obligation state is not inline".into());
            };
            let disposition: ObligationDispositionRecordV1 = serde_json::from_value(value.clone())?;
            assert!(matches!(
                disposition.disposition(),
                ObligationDispositionV1::ClearingSatisfied {
                    satisfaction_digest,
                    ..
                } if satisfaction_digest == &signed_satisfaction.body_ref()?.to_hex()
            ));
        }
    }
    let satisfaction_replay = ClearingLifecycleReplayV1 {
        format: CLEARING_LIFECYCLE_REPLAY_FORMAT.to_owned(),
        proof: satisfaction_projection.proof().clone(),
        evidence: ClearingLifecycleReplayEvidenceV1::Satisfaction {
            satisfaction: Box::new(ClearingSatisfactionReplayV1 {
                request: request.clone(),
                signed_output: signed_output.clone(),
                signed_satisfaction: signed_satisfaction.clone(),
            }),
        },
    };
    assert_eq!(
        verify_clearing_lifecycle_replay_authority(
            reconciled_round_head,
            &satisfaction_replay,
            &round.pins_at(563),
            None,
            None,
        )?,
        ClearingReplayResultV1::Direct
    );
    let satisfaction_view = signed_anchor_view(reconciled_heads.clone(), 563)?;
    let verified_satisfaction_view =
        verify_economic_state_view(satisfaction_view.clone(), &state_anchor_pins()?)?;
    let satisfaction_batch = signed_projection_batch(&satisfaction_projection, &satisfaction_view)?;
    let satisfaction_verifier = ClearingLifecycleReplayBatchVerifier::new(
        satisfaction_replay,
        round.pins_at(563),
        None,
        None,
    )?;
    verify_economic_state_batch_advance(
        &verified_satisfaction_view,
        satisfaction_batch.clone(),
        &state_anchor_pins()?,
        &satisfaction_verifier,
    )?;
    let mut substituted_satisfaction_clock = satisfaction_batch;
    substituted_satisfaction_clock.transitions[0]
        .next_head
        .trusted_clock_high_water += 1;
    substituted_satisfaction_clock.seal(&state_anchor_signer(), &state_anchor_pins()?)?;
    assert_clearing_round_proof_rejected(verify_economic_state_batch_advance(
        &verified_satisfaction_view,
        substituted_satisfaction_clock,
        &state_anchor_pins()?,
        &satisfaction_verifier,
    ));
    let canonical_reconciliation_replay = canonical_json_bytes(&reconciliation_replay)?;
    let decoded_reconciliation_replay: ClearingLifecycleReplayV1 =
        serde_json::from_slice(&canonical_reconciliation_replay)?;
    assert_eq!(decoded_reconciliation_replay, reconciliation_replay);
    let mut substituted_reconciliation = reconciliation_replay;
    let ClearingLifecycleReplayEvidenceV1::Reconciliation { reconciliation } =
        &mut substituted_reconciliation.evidence
    else {
        return Err("reconciliation replay used the wrong evidence".into());
    };
    reconciliation
        .source_effect_slot_head
        .trusted_clock_high_water += 1;
    assert!(matches!(
        verify_clearing_lifecycle_replay_authority_with_outcome(
            dispatching_head,
            &substituted_reconciliation,
            &round.pins_at(562),
            None,
            None,
            Some(&ReplaySettledOutcome),
        )
        .err(),
        Some(ClearingError::AuthorityVerification)
    ));

    let canonical_replay = canonical_json_bytes(&finalization_replay)?;
    let decoded_replay: ClearingLifecycleReplayV1 = serde_json::from_slice(&canonical_replay)?;
    assert_eq!(decoded_replay, finalization_replay);
    let mut substituted_lineage = finalization_replay;
    let ClearingLifecycleReplayEvidenceV1::Finalize { finalization } =
        &mut substituted_lineage.evidence
    else {
        return Err("finalization replay used the wrong evidence".into());
    };
    let ClearingRoundTransitionV1::BeginFinalization {
        authority_digest, ..
    } = &mut finalization.begin_finalization_proof.transition
    else {
        return Err("finalization replay lineage used the wrong transition".into());
    };
    *authority_digest = digest("substituted-acceptance-authority");
    assert!(matches!(
        verify_clearing_lifecycle_replay_authority(
            finalizing_head,
            &substituted_lineage,
            &round.pins_at(560),
            Some(&quorum.history()),
            Some(closed_dispute_window),
        )
        .err(),
        Some(ClearingError::AuthorityVerification)
    ));
    Ok(())
}

#[path = "clearing/zero_intent.rs"]
mod zero_intent;
