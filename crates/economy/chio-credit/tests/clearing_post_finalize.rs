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
//! L8 API this file uses. One fixture per quorum action: the first issue for
//! an (action, scope) seals the log and any other pair is refused. Accessors
//! return `Result<_, QuorumFixtureError>`. Quorum times are whole seconds from
//! the `QUORUM_FIXTURE_*` consts; the round finalizes at or before issuance
//! and is written at `QUORUM_FIXTURE_NOW`.
//! - `QuorumFixture::new(domain: QuorumAuthorizationDomain) -> Result<QuorumFixture, _>`
//! - `QuorumFixture::verified_authorization(&self, action: &QuorumActionPreimageV1,
//!   scope_id: &str) -> Result<VerifiedQuorumAuthorization, _>`
//! - `QuorumFixture::completed_evidence(&self, action: &QuorumActionPreimageV1,
//!   scope_id: &str) -> Result<CompletedQuorumEvidence, _>`, with public fields
//!   `authorization: QuorumAuthorizationV1`, `bound_slot` and `completed_slot:
//!   QuorumSlotCheckpointV1`, `completed_slot_inclusion: MerkleProof`
//! - `QuorumFixture::history(&self) -> QuorumHistoryContext<'_>`
//! - `QuorumFixture::roster_resolver(&self) -> Arc<dyn QuorumRosterLinkResolver + Send + Sync>`,
//!   `sealed_log(&self) -> Arc<dyn SealedLogRoots + Send + Sync>` and
//!   `trust_store(&self) -> Arc<QuorumTrustStore>`, the parts of `ClearingQuorumHistory`
//! - `QuorumFixture::expected(&self, action: &QuorumActionPreimageV1, scope_id: &str)
//!   -> ExpectedQuorumAuthorization<'_>`
//! - `QuorumFixture::execution(&self, signing_time: u64) -> QuorumExecutionContext<'_>`
#![cfg(chio_pending_l8)]

#[path = "support/clearing_flow.rs"]
mod flow_support;
#[path = "support/clearing_projection.rs"]
mod projection_support;

use chio_credit::clearing::{
    compose_clearing_finalization_transition, ClearingQuorumHistory,
    SignedClearingSettlementIntentV1,
};
use chio_federation::quorum_cert::QuorumAuthorizationDomain;
use chio_federation::test_support::{
    QuorumFixture, QUORUM_FIXTURE_COMPLETED_AT, QUORUM_FIXTURE_NOW,
};
use flow_support::*;

/// The finalization write clock: the fixture's verification second, in ms.
/// Every later step is offset from it.
pub fn at(offset_ms: u64) -> u64 {
    QUORUM_FIXTURE_NOW * 1_000 + offset_ms
}

/// Replay pins after finalization, with the fixture's quorum completion.
pub fn post_pins(
    round: &FinalizingRound,
    trusted_time_unix_ms: u64,
) -> ClearingLifecycleAuthorityPinsV1 {
    ClearingLifecycleAuthorityPinsV1 {
        trusted_time_unix_ms,
        quorum_completion_time_unix_ms: Some(QUORUM_FIXTURE_COMPLETED_AT * 1_000),
        ..round.replay_pins.clone()
    }
}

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
            trusted_time_unix_ms: at(0),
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
            &post_pins(&round, at(0)),
            Some(&quorum.history()?),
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
            &post_pins(&round, at(0)),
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
            trusted_time_unix_ms: at(1),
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
            &post_pins(&round, at(1)),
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
            &post_pins(&round, at(1)),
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
            &post_pins(&round, at(1)),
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
            &post_pins(&round, at(1)),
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
    let committed_slot_head = effect_slot_successor(ready_slot_head, &committed_slot, at(2))?;
    finalization_trust.trusted_time_unix_ms = at(2);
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
            observed_at_unix_ms: at(2),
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
            &post_pins(&round, at(2)),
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
    let reconciliation_view = signed_anchor_view(reconciliation_heads, at(2))?;
    let verified_reconciliation_view =
        verify_economic_state_view(reconciliation_view.clone(), &state_anchor_pins()?)?;
    let reconciliation_batch =
        signed_projection_batch(&reconciliation_projection, &reconciliation_view)?;
    let replay_verifier = ClearingLifecycleReplayBatchVerifier::new(
        reconciliation_replay.clone(),
        post_pins(&round, at(2)),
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
    satisfaction_trust.trusted_time_unix_ms = at(3);
    let satisfaction_body = prepare_clearing_round_satisfaction(
        reconciled_round_head,
        &reconciled_obligations,
        &request,
        &signed_output,
        &satisfaction_trust,
        digest("round-satisfaction-authority"),
        at(3),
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
            &post_pins(&round, at(3)),
            None,
            None,
        )?,
        ClearingReplayResultV1::Direct
    );
    let satisfaction_view = signed_anchor_view(reconciled_heads.clone(), at(3))?;
    let verified_satisfaction_view =
        verify_economic_state_view(satisfaction_view.clone(), &state_anchor_pins()?)?;
    let satisfaction_batch = signed_projection_batch(&satisfaction_projection, &satisfaction_view)?;
    let satisfaction_verifier = ClearingLifecycleReplayBatchVerifier::new(
        satisfaction_replay,
        post_pins(&round, at(3)),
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
            &post_pins(&round, at(2)),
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
            &post_pins(&round, at(0)),
            Some(&quorum.history()?),
            Some(closed_dispute_window),
        )
        .err(),
        Some(ClearingError::AuthorityVerification)
    ));
    Ok(())
}

#[path = "clearing/zero_intent.rs"]
mod zero_intent;

/// A round finalized through the live composer, with its replay.
pub struct FinalizedRound {
    pub round: FinalizingRound,
    pub quorum: QuorumFixture,
    pub finalized: chio_credit::clearing::ClearingLifecycleProjectionV1,
    pub finalization_replay: ClearingLifecycleReplayV1,
    pub heads: Vec<EconomicResourceHeadV1>,
    pub head: EconomicResourceHeadV1,
    pub obligations: Vec<AnchoredClearingObligationV1>,
}

/// A over USD 100 to B and C over USD 100 to B: two settlement intents.
pub fn finalized_round() -> FixtureResult<FinalizedRound> {
    let round = finalizing_round_for(&[(1, "A", "B"), (2, "C", "B")])?;
    let quorum = QuorumFixture::new(QuorumAuthorizationDomain::ClearingRoundFinalize)?;
    let (finalized, finalization_replay) = finalize(&round, &quorum)?;
    let heads = next_heads_of(&finalized);
    let head = round_head_of(&finalized)?;
    let obligations = advance_anchored_obligations(&round.request.obligations, &heads)?;
    Ok(FinalizedRound {
        round,
        quorum,
        finalized,
        finalization_replay,
        heads,
        head,
        obligations,
    })
}

impl FinalizedRound {
    pub fn trust_at(&self, trusted_time_unix_ms: u64) -> ClearingAuthorityTrustV1 {
        ClearingAuthorityTrustV1 {
            trusted_time_unix_ms,
            ..self.round.finalization_trust.clone()
        }
    }

    pub fn intent(&self, index: usize) -> FixtureResult<&SignedClearingSettlementIntentV1> {
        Ok(self
            .round
            .signed_output
            .intents
            .get(index)
            .ok_or("round has no such intent")?)
    }

    pub fn quorum_history(&self) -> FixtureResult<ClearingQuorumHistory> {
        Ok(ClearingQuorumHistory {
            resolver: self.quorum.roster_resolver()?,
            log: self.quorum.sealed_log()?,
            trust: self.quorum.trust_store()?,
        })
    }

    pub fn dispatch_replay(
        &self,
        proof: &chio_credit::clearing::ClearingRoundTransitionProofV1,
        intent: &SignedClearingSettlementIntentV1,
        effect_slot: &EconomicEffectSlotV1,
    ) -> ClearingLifecycleReplayV1 {
        ClearingLifecycleReplayV1 {
            format: CLEARING_LIFECYCLE_REPLAY_FORMAT.to_owned(),
            proof: proof.clone(),
            evidence: ClearingLifecycleReplayEvidenceV1::BeginDispatch {
                dispatch: Box::new(ClearingDispatchReplayV1 {
                    request: self.round.request.clone(),
                    signed_output: self.round.signed_output.clone(),
                    intent_id: intent.body.intent_id.clone(),
                    effect_slot: effect_slot.clone(),
                }),
            },
        }
    }

    /// A settlement reconciliation by the round's obligation authority.
    pub fn reconciliation(
        &self,
        intent: &SignedClearingSettlementIntentV1,
        round_head: &EconomicResourceHeadV1,
        effect_slot_head: &EconomicResourceHeadV1,
        observed_status: ClearingSettlementObservedStatusV1,
    ) -> FixtureResult<SignedClearingSettlementReconciliationV1> {
        let settlement_outcome_digest = match observed_status {
            ClearingSettlementObservedStatusV1::Settled => digest("settlement-outcome"),
            ClearingSettlementObservedStatusV1::PermanentNoEffect => digest("no-effect-outcome"),
            ClearingSettlementObservedStatusV1::Unknown => digest("unknown-outcome"),
        };
        let trust = &self.round.finalization_trust;
        Ok(SignedClearingSettlementReconciliationV1::sign(
            ClearingSettlementReconciliationBodyV1 {
                schema: CLEARING_SETTLEMENT_RECONCILIATION_SCHEMA.to_owned(),
                round_id: self.round.output.core.round_id.clone(),
                round_core_digest: self.round.output.core.digest()?,
                output_manifest_digest: self.round.output.output_manifest.digest()?,
                intent_id: intent.body.intent_id.clone(),
                intent_digest: intent.body.digest()?,
                effect_slot_id: effect_slot_head.resource_key.resource_id.clone(),
                source_effect_slot_digest: effect_slot_head.digest()?,
                settlement_outcome_digest,
                external_references: vec!["rail:transaction:1".to_owned()],
                observed_status,
                attempt_number: 1,
                source_lifecycle_head_digest: round_head.digest()?,
                source_lifecycle_version: round_head.resource_version,
                source_lifecycle_fence: round_head.lifecycle_fence,
                next_lifecycle_version: round_head.resource_version + 1,
                next_lifecycle_fence: round_head.lifecycle_fence + 1,
                authority_digest: digest("reconciliation-authority"),
                disposition_authority_id: trust.obligation_authority_id.clone(),
                disposition_authority_key_epoch: trust.obligation_key_epoch,
                observed_at_unix_ms: round_head
                    .trusted_clock_high_water
                    .max(effect_slot_head.trusted_clock_high_water)
                    + 1,
            },
            &subject(&self.round.obligation_authority),
        )?)
    }
}

/// A ready settlement-dispatch slot for `intent` on the admission store the
/// replay pins name.
pub fn effect_slot(
    source_round_head: &EconomicResourceHeadV1,
    intent: &SignedClearingSettlementIntentV1,
    label: &str,
) -> FixtureResult<EconomicEffectSlotV1> {
    let mut slot = EconomicEffectSlotV1 {
        schema: CHIO_ECONOMIC_EFFECT_SLOT_SCHEMA.to_owned(),
        slot_id: String::new(),
        anchor_id: source_round_head.anchor_id.clone(),
        namespace: source_round_head.namespace.clone(),
        resource_key: source_round_head.resource_key.clone(),
        operation_id: digest(&format!("operation-{label}")),
        effect_kind: CLEARING_SETTLEMENT_DISPATCH_EFFECT_KIND.to_owned(),
        request: EconomicRequestBindingV1 {
            request_namespace_digest: digest("settlement-request-namespace"),
            request_id: format!("settlement-request-{label}"),
            request_binding_digest: digest(&format!("settlement-request-binding-{label}")),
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
        action_digest: intent.body_ref()?.to_hex(),
        parameters_digest: intent.body.digest()?,
        resource_head_digest: source_round_head.digest()?,
        quorum: None,
        idempotency_key: intent.body.dispatch_idempotency_key.clone(),
        state: EconomicEffectStateV1::Ready,
        terminal: None,
    };
    slot.slot_id = slot.recompute_slot_id()?;
    slot.validate()?;
    Ok(slot)
}

fn round_head_in(heads: &[EconomicResourceHeadV1]) -> FixtureResult<&EconomicResourceHeadV1> {
    Ok(heads
        .iter()
        .find(|head| head.resource_key.resource_family == "clearing_round")
        .ok_or("projection omitted the round head")?)
}

#[test]
fn finalized_round_admits_only_live_quorum_and_dispatch_is_effect_fenced() -> TestResult {
    let fixture = finalized_round()?;
    let round = &fixture.round;
    assert!(matches!(
        compose_clearing_lifecycle_transition(
            &fixture.head,
            &fixture.obligations,
            ClearingRoundTransitionV1::BeginAbort {
                abort_digest: digest("late-abort"),
                zero_dispatch_proof_digest: digest("zero-dispatch"),
                authority_digest: digest("abort-authority"),
                quorum_burn_checkpoint_digest: Some(digest("burned-slot")),
            },
            at(1),
        ),
        Err(ClearingError::IllegalLifecycleTransition)
    ));

    // A replayed completion is history, never authority for a new write;
    // only the live quorum check advances the anchor.
    let current_view = signed_anchor_view(next_heads_of(&round.finalizing), at(0))?;
    let verified_current = verify_economic_state_view(current_view.clone(), &state_anchor_pins()?)?;
    let finalized_batch = signed_projection_batch(&fixture.finalized, &current_view)?;
    let verifier = ClearingLifecycleReplayBatchVerifier::new(
        fixture.finalization_replay.clone(),
        post_pins(&round, at(0)),
        Some(Arc::new(fixture.quorum_history()?)),
        Some(Arc::new(DisputeWindow {
            unresolved_dispute_count: 0,
        })),
    )?;
    assert!(matches!(
        verify_economic_state_batch_advance(
            &verified_current,
            finalized_batch.clone(),
            &state_anchor_pins()?,
            &verifier,
        ),
        Err(EconomicStateAnchorError::TransitionProofRejected(key))
            if key.resource_family == "clearing_round"
    ));
    let action = round.finalization_body.quorum_action_preimage()?;
    let scope_id = round.finalization_trust.governance_scope_id.as_str();
    verifier.verify_live_finalization_advance(
        &verified_current,
        finalized_batch,
        &state_anchor_pins()?,
        &fixture.quorum.expected(&action, scope_id)?,
        &fixture.quorum.execution(QUORUM_FIXTURE_NOW)?,
        at(0),
    )?;

    let first_intent = fixture.intent(0)?;
    let first_slot = effect_slot(&fixture.head, first_intent, "first")?;
    let first_dispatch = compose_clearing_dispatch_transition(
        &fixture.head,
        &fixture.obligations,
        first_intent,
        first_slot.clone(),
        &fixture.trust_at(at(1)),
    )?;
    validate_schema(
        "clearing-round-transition-proof.v1.json",
        first_dispatch.proof(),
    )?;
    assert_eq!(
        first_dispatch.transitions().len(),
        round.request.obligations.len() + 2
    );
    assert_eq!(
        first_dispatch.effect_slots(),
        std::slice::from_ref(&first_slot)
    );
    assert_eq!(
        first_dispatch.operation_id(),
        Some(first_slot.operation_id.as_str())
    );
    let mut dispatch_view = signed_anchor_view(fixture.heads.clone(), at(1))?;
    dispatch_view.absent_resource_keys = vec![first_slot.resource_head_key()];
    dispatch_view.absent_request_keys = vec![first_slot.request.key()];
    dispatch_view.seal(&state_anchor_signer(), &state_anchor_pins()?)?;
    let verified_dispatch_view =
        verify_economic_state_view(dispatch_view.clone(), &state_anchor_pins()?)?;
    let dispatch_batch = signed_projection_batch(&first_dispatch, &dispatch_view)?;
    let dispatch_verifier = ClearingLifecycleReplayBatchVerifier::new(
        fixture.dispatch_replay(first_dispatch.proof(), first_intent, &first_slot),
        post_pins(&round, at(1)),
        None,
        None,
    )?;
    verify_economic_state_batch_advance(
        &verified_dispatch_view,
        dispatch_batch.clone(),
        &state_anchor_pins()?,
        &dispatch_verifier,
    )?;
    let mut substituted_slot = dispatch_batch.clone();
    substituted_slot.effect_slots[0]
        .request
        .request_binding_digest = digest("substituted-request-binding");
    let substituted_slot_value = serde_json::to_value(&substituted_slot.effect_slots[0])?;
    let substituted_slot_digest = substituted_slot.effect_slots[0].digest()?;
    let substituted_slot_key = substituted_slot.effect_slots[0].resource_head_key();
    substituted_slot.request_replays[0].request = substituted_slot.effect_slots[0].request.clone();
    for transition in &mut substituted_slot.transitions {
        if transition.resource_key == substituted_slot_key {
            transition.next_head.state = EconomicContentV1::Inline {
                value: substituted_slot_value.clone(),
            };
            transition.next_head.state_digest = transition.next_head.state.digest()?;
        }
        if let Some(prepared) = &mut transition.prepared_effect {
            prepared.effect_slot_digest = substituted_slot_digest.clone();
        }
    }
    substituted_slot.seal(&state_anchor_signer(), &state_anchor_pins()?)?;
    assert_clearing_round_proof_rejected(verify_economic_state_batch_advance(
        &verified_dispatch_view,
        substituted_slot,
        &state_anchor_pins()?,
        &dispatch_verifier,
    ));
    let first_obligation = round.request.obligations[0].atom.obligation_id().to_owned();
    let mut incomplete_dispatch = dispatch_batch;
    incomplete_dispatch
        .transitions
        .retain(|transition| transition.resource_key.resource_id != first_obligation);
    incomplete_dispatch.seal(&state_anchor_signer(), &state_anchor_pins()?)?;
    assert_clearing_round_proof_rejected(verify_economic_state_batch_advance(
        &verified_dispatch_view,
        incomplete_dispatch,
        &state_anchor_pins()?,
        &dispatch_verifier,
    ));

    let first_dispatch_heads = next_heads_of(&first_dispatch);
    let dispatching_head = round_head_in(&first_dispatch_heads)?;
    let EconomicContentV1::Inline {
        value: dispatching_record,
    } = &dispatching_head.state
    else {
        return Err("dispatching round state is not inline".into());
    };
    assert_eq!(
        dispatching_record["intentProgress"][0]["activeEffectSlotId"],
        first_slot.slot_id
    );
    assert_eq!(dispatching_record["intentProgress"][0]["attemptCount"], 1);
    let dispatching_obligations =
        advance_anchored_obligations(&round.request.obligations, &first_dispatch_heads)?;
    let second_intent = fixture.intent(1)?;
    let second_slot = effect_slot(dispatching_head, second_intent, "second")?;
    let second_dispatch = compose_clearing_dispatch_transition(
        dispatching_head,
        &dispatching_obligations,
        second_intent,
        second_slot,
        &fixture.trust_at(at(2)),
    )?;
    let second_round_head = round_head_of(&second_dispatch)?;
    let EconomicContentV1::Inline { value } = &second_round_head.state else {
        return Err("second dispatch round state is not inline".into());
    };
    let second_record: ClearingRoundLifecycleRecordV1 = serde_json::from_value(value.clone())?;
    assert_eq!(
        second_record.first_dispatch_operation_id(),
        Some(first_slot.operation_id.as_str())
    );
    let mut reused_operation = effect_slot(dispatching_head, second_intent, "second")?;
    reused_operation.operation_id = first_slot.operation_id.clone();
    reused_operation.slot_id = reused_operation.recompute_slot_id()?;
    assert!(matches!(
        compose_clearing_dispatch_transition(
            dispatching_head,
            &dispatching_obligations,
            second_intent,
            reused_operation,
            &fixture.trust_at(at(2)),
        ),
        Err(ClearingError::AuthorityVerification)
    ));
    Ok(())
}

/// A finalized round with its first intent dispatched and the dispatch
/// effect committed.
struct Dispatched {
    fixture: FinalizedRound,
    round_head: EconomicResourceHeadV1,
    obligations: Vec<AnchoredClearingObligationV1>,
    slot: EconomicEffectSlotV1,
    committed_slot: EconomicEffectSlotV1,
    committed_slot_head: EconomicResourceHeadV1,
}

fn dispatched() -> FixtureResult<Dispatched> {
    let fixture = finalized_round()?;
    let intent = fixture.intent(0)?.clone();
    let slot = effect_slot(&fixture.head, &intent, "reconciliation")?;
    let dispatch = compose_clearing_dispatch_transition(
        &fixture.head,
        &fixture.obligations,
        &intent,
        slot.clone(),
        &fixture.trust_at(at(1)),
    )?;
    let heads = next_heads_of(&dispatch);
    let round_head = round_head_in(&heads)?.clone();
    let ready_slot_head = heads
        .iter()
        .find(|head| head.resource_key == slot.resource_head_key())
        .ok_or("dispatch omitted the effect slot head")?;
    let obligations = advance_anchored_obligations(&fixture.round.request.obligations, &heads)?;
    let mut committed_slot = slot.clone();
    committed_slot.state = EconomicEffectStateV1::DispatchCommitted;
    let committed_slot_head = effect_slot_successor(ready_slot_head, &committed_slot, at(2))?;
    Ok(Dispatched {
        fixture,
        round_head,
        obligations,
        slot,
        committed_slot,
        committed_slot_head,
    })
}

#[test]
fn terminal_clearing_transitions_require_a_dedicated_projection() -> TestResult {
    let dispatched = dispatched()?;
    for transition in [
        ClearingRoundTransitionV1::BeginReconciliation {
            reconciliation_digest: digest("reconciliation"),
            intent_id: dispatched.slot.request.request_id.clone(),
            intent_digest: digest("intent-terminal"),
            effect_slot_id: dispatched.slot.slot_id.clone(),
            observed_status: ClearingSettlementObservedStatusV1::Settled,
            attempt_number: 1,
            authority_digest: digest("reconciliation-authority"),
        },
        ClearingRoundTransitionV1::Incident {
            reconciliation_digest: digest("incident"),
            intent_id: dispatched.slot.request.request_id.clone(),
            intent_digest: digest("intent-terminal"),
            effect_slot_id: dispatched.slot.slot_id.clone(),
            attempt_number: 1,
            authority_digest: digest("incident-authority"),
        },
    ] {
        assert!(matches!(
            compose_clearing_lifecycle_transition(
                &dispatched.round_head,
                &dispatched.obligations,
                transition,
                at(2),
            ),
            Err(ClearingError::IllegalLifecycleTransition)
        ));
    }
    Ok(())
}

#[test]
fn settled_reconciliation_terminalizes_the_slot_and_round_attempt_together() -> TestResult {
    let Dispatched {
        fixture,
        round_head,
        obligations,
        committed_slot,
        committed_slot_head,
        ..
    } = dispatched()?;
    let intent = fixture.intent(0)?;
    let reconciliation = fixture.reconciliation(
        intent,
        &round_head,
        &committed_slot_head,
        ClearingSettlementObservedStatusV1::Settled,
    )?;
    validate_schema(
        "clearing-settlement-reconciliation.v1.json",
        &reconciliation,
    )?;
    let projection = compose_clearing_reconciliation_transition(
        &round_head,
        &obligations,
        &committed_slot_head,
        intent,
        &reconciliation,
        &fixture.trust_at(at(3)),
        &projection_support::SettledOutcome,
    )?;
    assert_eq!(
        projection.transitions().len(),
        fixture.round.request.obligations.len() + 2
    );
    validate_schema(
        "clearing-round-transition-proof.v1.json",
        projection.proof(),
    )?;
    assert!(projection.effect_slots().is_empty());
    assert!(projection.request_replays().is_empty());
    assert_eq!(
        projection.operation_id(),
        Some(committed_slot.operation_id.as_str())
    );
    let next_slot_head = projection
        .transitions()
        .iter()
        .find(|transition| transition.resource_key == committed_slot.resource_head_key())
        .map(|transition| &transition.next_head)
        .ok_or("reconciliation omitted the effect slot")?;
    let EconomicContentV1::Inline { value: next_slot } = &next_slot_head.state else {
        return Err("reconciled effect slot is not inline".into());
    };
    assert_eq!(next_slot["state"], "completed");
    let next_round_head = round_head_of(&projection)?;
    let EconomicContentV1::Inline { value: next_round } = &next_round_head.state else {
        return Err("reconciled round state is not inline".into());
    };
    assert_eq!(next_round["state"], "reconciling");
    let progress = &next_round["intentProgress"][0];
    assert_eq!(progress["intentId"], intent.body.intent_id);
    assert_eq!(progress["intentDigest"], intent.body.digest()?);
    assert_eq!(progress["attemptCount"], 1);
    assert_eq!(progress["noEffectCount"], 0);
    assert_eq!(progress["ambiguityCount"], 0);
    assert_eq!(progress["reconciliationCount"], 1);
    assert_eq!(progress["completedEffectSlotId"], committed_slot.slot_id);
    assert_eq!(
        progress["reconciliationChainDigest"].as_str().map(str::len),
        Some(64)
    );

    let mut current_heads = vec![round_head.clone(), committed_slot_head.clone()];
    current_heads.extend(obligations.iter().map(|obligation| obligation.head.clone()));
    let current_view = signed_anchor_view(current_heads, at(3))?;
    let verified_current = verify_economic_state_view(current_view.clone(), &state_anchor_pins()?)?;
    let batch = signed_projection_batch(&projection, &current_view)?;
    let replay = ClearingLifecycleReplayV1 {
        format: CLEARING_LIFECYCLE_REPLAY_FORMAT.to_owned(),
        proof: projection.proof().clone(),
        evidence: ClearingLifecycleReplayEvidenceV1::Reconciliation {
            reconciliation: Box::new(ClearingReconciliationReplayV1 {
                request: fixture.round.request.clone(),
                signed_output: fixture.round.signed_output.clone(),
                intent_id: intent.body.intent_id.clone(),
                source_effect_slot_head: committed_slot_head,
                signed_reconciliation: reconciliation,
            }),
        },
    };
    // The terminal slot needs the settlement outcome verifier.
    let without_outcome = ClearingLifecycleReplayBatchVerifier::new(
        replay.clone(),
        post_pins(&fixture.round, at(3)),
        None,
        None,
    )?;
    assert_clearing_round_proof_rejected(verify_economic_state_batch_advance(
        &verified_current,
        batch.clone(),
        &state_anchor_pins()?,
        &without_outcome,
    ));
    let with_outcome = ClearingLifecycleReplayBatchVerifier::new(
        replay,
        post_pins(&fixture.round, at(3)),
        None,
        None,
    )?
    .with_settlement_outcome_verifier(Arc::new(projection_support::SettledOutcome));
    verify_economic_state_batch_advance(
        &verified_current,
        batch,
        &state_anchor_pins()?,
        &with_outcome,
    )?;
    Ok(())
}

#[test]
fn no_effect_retries_and_unknown_outcomes_remain_effect_slot_fenced() -> TestResult {
    let Dispatched {
        fixture,
        round_head,
        obligations,
        committed_slot,
        committed_slot_head,
        ..
    } = dispatched()?;
    let intent = fixture.intent(0)?;
    let inputs = &fixture.round.request.obligations;
    let no_effect_reconciliation = fixture.reconciliation(
        intent,
        &round_head,
        &committed_slot_head,
        ClearingSettlementObservedStatusV1::PermanentNoEffect,
    )?;
    let no_effect = compose_clearing_reconciliation_transition(
        &round_head,
        &obligations,
        &committed_slot_head,
        intent,
        &no_effect_reconciliation,
        &fixture.trust_at(at(3)),
        &projection_support::PermanentNoEffectOutcome,
    )?;
    let no_effect_heads = next_heads_of(&no_effect);
    let no_effect_round_head = round_head_in(&no_effect_heads)?;
    let no_effect_obligations = advance_anchored_obligations(inputs, &no_effect_heads)?;
    let retry_slot = effect_slot(no_effect_round_head, intent, "retry")?;
    let retry = compose_clearing_dispatch_transition(
        no_effect_round_head,
        &no_effect_obligations,
        intent,
        retry_slot.clone(),
        &fixture.trust_at(at(4)),
    )?;
    let retry_round = round_head_of(&retry)?;
    let EconomicContentV1::Inline { value: retry_state } = retry_round.state else {
        return Err("retry round state is not inline".into());
    };
    assert_eq!(retry_state["intentProgress"][0]["attemptCount"], 2);
    assert_eq!(retry_state["intentProgress"][0]["noEffectCount"], 1);
    assert_eq!(
        retry_state["intentProgress"][0]["activeEffectSlotId"],
        retry_slot.slot_id
    );

    let unknown_reconciliation = fixture.reconciliation(
        intent,
        &round_head,
        &committed_slot_head,
        ClearingSettlementObservedStatusV1::Unknown,
    )?;
    let unknown = compose_clearing_reconciliation_transition(
        &round_head,
        &obligations,
        &committed_slot_head,
        intent,
        &unknown_reconciliation,
        &fixture.trust_at(at(3)),
        &projection_support::UnknownOutcome,
    )?;
    let unknown_heads = next_heads_of(&unknown);
    let unknown_round_head = round_head_in(&unknown_heads)?;
    let unknown_slot_head = unknown_heads
        .iter()
        .find(|head| head.resource_key == committed_slot.resource_head_key())
        .ok_or("unknown reconciliation omitted the effect slot head")?;
    let unknown_obligations = advance_anchored_obligations(inputs, &unknown_heads)?;
    assert_eq!(unknown_round_head.lifecycle_state, "incident");
    let blocked_retry_slot = effect_slot(unknown_round_head, intent, "blocked-retry")?;
    assert!(matches!(
        compose_clearing_dispatch_transition(
            unknown_round_head,
            &unknown_obligations,
            intent,
            blocked_retry_slot,
            &fixture.trust_at(at(4)),
        ),
        Err(ClearingError::IllegalLifecycleTransition)
    ));
    let remaining_intent = fixture.intent(1)?;
    let remaining_slot = effect_slot(unknown_round_head, remaining_intent, "remaining")?;
    compose_clearing_dispatch_transition(
        unknown_round_head,
        &unknown_obligations,
        remaining_intent,
        remaining_slot,
        &fixture.trust_at(at(4)),
    )?;

    let settled_reconciliation = fixture.reconciliation(
        intent,
        unknown_round_head,
        unknown_slot_head,
        ClearingSettlementObservedStatusV1::Settled,
    )?;
    let resolved = compose_clearing_reconciliation_transition(
        unknown_round_head,
        &unknown_obligations,
        unknown_slot_head,
        intent,
        &settled_reconciliation,
        &fixture.trust_at(at(5)),
        &projection_support::SettledOutcome,
    )?;
    let resolved_round = round_head_of(&resolved)?;
    let EconomicContentV1::Inline {
        value: resolved_state,
    } = resolved_round.state
    else {
        return Err("resolved round state is not inline".into());
    };
    assert_eq!(resolved_state["state"], "incident");
    assert_eq!(
        resolved_state["intentProgress"][0]["completedEffectSlotId"],
        committed_slot.slot_id
    );
    Ok(())
}
