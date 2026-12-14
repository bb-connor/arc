//! Shared clearing fixture for the integration tests. Every artifact is
//! signed with real ML-DSA-87 keys and verified through the public API.
#![allow(dead_code, unused_imports)]

pub use std::sync::Arc;

pub fn assert_clearing_round_proof_rejected<T>(result: Result<T, EconomicStateAnchorError>) {
    assert!(matches!(
        result,
        Err(EconomicStateAnchorError::TransitionProofRejected(ref key))
            if key.resource_family == "clearing_round" && key.resource_id == "round-1"
    ));
}

pub use chio_core_types::canonical::canonical_json_bytes;
pub use chio_core_types::capability::scope::MonetaryAmount;
pub use chio_core_types::crypto::{
    sha256_hex, sign_wrapped, AuthorityRole, DisjointRoleKeys, KeySet, Keypair, RoleSigner, Signer,
};
pub use chio_core_types::economic_continuity::{
    verify_economic_state_batch_advance, verify_economic_state_batch_commit,
    verify_economic_state_view, EconomicAdmissionHandoffStateV1, EconomicAdmissionHandoffV1,
    EconomicContentV1, EconomicEffectSlotV1, EconomicEffectStateV1, EconomicEffectTargetV1,
    EconomicEffectTerminalV1, EconomicQuorumBindingV1, EconomicRequestBindingV1,
    EconomicResourceHeadV1, EconomicResourceKeyV1, EconomicStateAnchorError,
    EconomicStateAnchorPins, EconomicStateAnchorViewV1, EconomicStateBatchV1,
    CHIO_ECONOMIC_EFFECT_SLOT_SCHEMA, CHIO_ECONOMIC_RESOURCE_HEAD_SCHEMA,
    CHIO_ECONOMIC_STATE_ANCHOR_VIEW_SCHEMA, CHIO_ECONOMIC_STATE_BATCH_SCHEMA,
};
pub use chio_core_types::StoreMutationFence;
pub use chio_core_types::{MerkleProof, MerkleTree};
pub use chio_credit::clearing::{
    compose_clearing_dispatch_transition, compose_clearing_lifecycle_transition,
    compose_clearing_reconciliation_transition, compose_clearing_satisfaction_transition,
    compose_clearing_zero_intent_reconciliation_transition, compute_netting_round,
    prepare_clearing_round_abort, prepare_clearing_round_finalization,
    prepare_clearing_round_satisfaction, prepare_clearing_zero_dispatch_proof,
    prepare_clearing_zero_intent_reconciliation, sign_clearing_round_abort,
    sign_clearing_round_finalization, sign_clearing_zero_dispatch_proof, sign_netting_round,
    verify_clearing_lifecycle_replay_authority,
    verify_clearing_lifecycle_replay_authority_with_outcome,
    verify_clearing_participant_acceptances, verify_clearing_round_abort,
    verify_clearing_zero_dispatch_proof, verify_netting_round, verify_signed_netting_round,
    AnchoredClearingObligationV1, ClearingAbortReplayV1, ClearingAcceptancesReplayV1,
    ClearingAuthorityTrustV1, ClearingDispatchReplayV1, ClearingDisputeWindowResolver,
    ClearingDisputeWindowStatusV1, ClearingError, ClearingFinalizationReplayV1,
    ClearingInputManifestBodyV1, ClearingInputManifestEntryV1, ClearingIntentDispatchStatusV1,
    ClearingLifecycleAuthorityPinsV1, ClearingLifecycleReplayBatchVerifier,
    ClearingLifecycleReplayEvidenceV1, ClearingLifecycleReplayV1, ClearingObligationInputV1,
    ClearingParticipantAcceptanceBodyV1, ClearingParticipantBindingV1,
    ClearingParticipantSnapshotAcknowledgementBodyV1, ClearingParticipantSnapshotBodyV1,
    ClearingReconciliationReplayV1, ClearingReplayResultV1, ClearingRoundAbortReasonV1,
    ClearingRoundFinalizationBodyV1, ClearingRoundLifecycleRecordV1, ClearingRoundRequestV1,
    ClearingRoundTransitionV1, ClearingSatisfactionReplayV1, ClearingSettlementObservedStatusV1,
    ClearingSettlementOutcomeVerifier, ClearingSettlementReconciliationBodyV1,
    ClearingZeroDispatchTrustV1, ClearingZeroIntentReconciliationReplayV1,
    SignedClearingInputManifestV1, SignedClearingParticipantAcceptanceV1,
    SignedClearingParticipantSnapshotAcknowledgementV1, SignedClearingParticipantSnapshotV1,
    SignedClearingRoundSatisfactionV1, SignedClearingSettlementReconciliationV1,
    SignedClearingZeroIntentReconciliationV1, SignedNettingRoundCoreV1, CLEARING_ALGORITHM_V1,
    CLEARING_INPUT_MANIFEST_SCHEMA, CLEARING_LIFECYCLE_REPLAY_FORMAT,
    CLEARING_PARTICIPANT_ACCEPTANCE_SCHEMA, CLEARING_PARTICIPANT_SNAPSHOT_ACKNOWLEDGEMENT_SCHEMA,
    CLEARING_PARTICIPANT_SNAPSHOT_SCHEMA, CLEARING_SETTLEMENT_DISPATCH_EFFECT_KIND,
    CLEARING_SETTLEMENT_RECONCILIATION_SCHEMA,
};
pub use chio_credit::obligation::{
    derive_obligation_payee_binding_digest, ObligationAtomInputV1, ObligationAtomV1,
    ObligationCreditElectionV1, ObligationDispositionRecordV1, ObligationDispositionTransitionV1,
    ObligationDispositionV1,
};
pub type TestResult = Result<(), Box<dyn std::error::Error>>;

pub fn validate_schema(name: &str, artifact: &impl serde::Serialize) -> TestResult {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../spec/schemas/chio-economy")
        .join(name);
    let schema = chio_spec_validate::load_json(&path)?;
    let value = serde_json::to_value(artifact)?;
    chio_spec_validate::validate_value(
        &path,
        &schema,
        &std::path::PathBuf::from("<clearing-artifact>"),
        &value,
    )?;
    Ok(())
}

pub fn digest(value: &str) -> String {
    sha256_hex(value.as_bytes())
}

pub fn state_anchor_key() -> Keypair {
    Keypair::from_seed(&[0x41; 32])
}

pub fn state_anchor_signer() -> RoleSigner {
    RoleSigner::new(AuthorityRole::EconomicAnchor, Arc::new(state_anchor_key()))
}

pub fn state_anchor_pins() -> Result<EconomicStateAnchorPins, Box<dyn std::error::Error>> {
    let key = state_anchor_key().public_key();
    let id = key.id();
    let keys = DisjointRoleKeys::from_pins([(AuthorityRole::EconomicAnchor, key)])?;
    Ok(EconomicStateAnchorPins::new(
        "anchor-1".to_owned(),
        "economy-prod".to_owned(),
        id,
        1,
        &keys,
    )?)
}

pub fn subject(key: &Keypair) -> RoleSigner {
    RoleSigner::new(AuthorityRole::Subject, Arc::new(key.clone()))
}

pub fn signed_anchor_view(
    mut heads: Vec<EconomicResourceHeadV1>,
    observed_at: u64,
) -> Result<EconomicStateAnchorViewV1, Box<dyn std::error::Error>> {
    heads.sort_by(|left, right| left.resource_key.cmp(&right.resource_key));
    let mut view = EconomicStateAnchorViewV1 {
        schema: CHIO_ECONOMIC_STATE_ANCHOR_VIEW_SCHEMA.to_owned(),
        anchor_id: "anchor-1".to_owned(),
        namespace: "economy-prod".to_owned(),
        checkpoint_sequence: 10,
        checkpoint_digest: digest("reconciliation-checkpoint"),
        heads_root: String::new(),
        heads,
        absent_resource_keys: Vec::new(),
        request_replays_root: String::new(),
        request_replays: Vec::new(),
        absent_request_keys: Vec::new(),
        observed_at,
        signer_key_id: state_anchor_key().public_key().id(),
        signer_key_epoch: 1,
        anchor_signature: String::new(),
    };
    view.seal(&state_anchor_signer(), &state_anchor_pins()?)?;
    Ok(view)
}

pub fn signed_projection_batch(
    projection: &chio_credit::clearing::ClearingLifecycleProjectionV1,
    current: &EconomicStateAnchorViewV1,
) -> Result<EconomicStateBatchV1, Box<dyn std::error::Error>> {
    let mut batch = EconomicStateBatchV1 {
        schema: CHIO_ECONOMIC_STATE_BATCH_SCHEMA.to_owned(),
        batch_id: String::new(),
        checkpoint_digest: String::new(),
        anchor_id: current.anchor_id.clone(),
        namespace: current.namespace.clone(),
        checkpoint_sequence: current.checkpoint_sequence + 1,
        previous_checkpoint_digest: Some(current.checkpoint_digest.clone()),
        expected_heads_root: String::new(),
        next_heads_root: String::new(),
        transitions: projection.transitions().to_vec(),
        effect_slots: projection.effect_slots().to_vec(),
        request_replays: projection.request_replays().to_vec(),
        operation_id: projection.operation_id().map(str::to_owned),
        issued_at: current.observed_at + 1,
        signer_key_id: current.signer_key_id.clone(),
        signer_key_epoch: current.signer_key_epoch,
        anchor_signature: String::new(),
    };
    batch.seal(&state_anchor_signer(), &state_anchor_pins()?)?;
    Ok(batch)
}

pub fn participant_key(participant: &str) -> Keypair {
    let seed = match participant {
        "A" => 10,
        "B" => 11,
        "C" => 12,
        _ => 13,
    };
    Keypair::from_seed(&[seed; 32])
}

pub fn reserved_obligation(
    sequence: u64,
    debtor_id: &str,
    creditor_id: &str,
    currency: &str,
    units: u64,
) -> Result<ClearingObligationInputV1, Box<dyn std::error::Error>> {
    let atom = ObligationAtomV1::new(ObligationAtomInputV1 {
        economic_intent_digest: digest(&format!("intent-{sequence}")),
        source_receipt_id: format!("receipt-{sequence}"),
        source_receipt_digest: digest(&format!("receipt-{sequence}")),
        debtor_id: debtor_id.to_owned(),
        original_creditor_id: creditor_id.to_owned(),
        original_settlement_destination_ref: format!("acct:{creditor_id}"),
        payee_binding_digest: derive_obligation_payee_binding_digest(
            creditor_id,
            &format!("acct:{creditor_id}"),
        )?,
        amount: MonetaryAmount {
            currency: currency.to_owned(),
            units,
        },
        credit_election: ObligationCreditElectionV1::NotCredit,
        pre_action_authority_digest: digest(&format!("authority-{sequence}")),
        created_at_unix_ms: 100,
        due_at_unix_ms: 10_000,
    })?;
    let disposition = ObligationDispositionRecordV1::produced(&atom)?.advance(
        &atom,
        ObligationDispositionTransitionV1::ReserveClearing {
            round_id: "round-1".to_owned(),
            authority_digest: digest(&format!("reservation-{sequence}")),
        },
    )?;
    Ok(ClearingObligationInputV1 {
        source_sequence: sequence,
        atom,
        disposition,
    })
}

pub fn signed_request(
    obligations: Vec<ClearingObligationInputV1>,
    participant_authority: &Keypair,
    obligation_authority: &Keypair,
) -> Result<ClearingRoundRequestV1, Box<dyn std::error::Error>> {
    let participant_snapshot = SignedClearingParticipantSnapshotV1::sign(
        ClearingParticipantSnapshotBodyV1 {
            schema: CLEARING_PARTICIPANT_SNAPSHOT_SCHEMA.to_owned(),
            authority_id: "participant-authority".to_owned(),
            key_epoch: 7,
            algorithm_version: CLEARING_ALGORITHM_V1.to_owned(),
            valid_from_unix_ms: 50,
            expires_at_unix_ms: 300_000,
            participants: ["A", "B", "C"]
                .into_iter()
                .map(|participant| ClearingParticipantBindingV1 {
                    participant_id: participant.to_owned(),
                    identities: vec![participant.to_owned()],
                    settlement_destination: format!("acct:{participant}"),
                    acknowledgement_key: participant_key(participant).public_key().id(),
                    acknowledgement_key_epoch: 1,
                })
                .collect(),
        },
        &subject(participant_authority),
    )?;
    let participant_snapshot_digest = participant_snapshot.body.digest()?;
    let participant_acknowledgements = ["A", "B", "C"]
        .into_iter()
        .map(|participant| {
            SignedClearingParticipantSnapshotAcknowledgementV1::sign(
                ClearingParticipantSnapshotAcknowledgementBodyV1 {
                    schema: CLEARING_PARTICIPANT_SNAPSHOT_ACKNOWLEDGEMENT_SCHEMA.to_owned(),
                    participant_snapshot_digest: participant_snapshot_digest.clone(),
                    participant_id: participant.to_owned(),
                    algorithm_version: CLEARING_ALGORITHM_V1.to_owned(),
                    key_epoch: 1,
                    accepted_at_unix_ms: 90,
                    expires_at_unix_ms: 250_000,
                },
                &subject(&participant_key(participant)),
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    let entries = obligations
        .iter()
        .map(ClearingInputManifestEntryV1::from_reserved)
        .collect::<Result<Vec<_>, _>>()?;
    let input_manifest = SignedClearingInputManifestV1::sign(
        ClearingInputManifestBodyV1 {
            schema: CLEARING_INPUT_MANIFEST_SCHEMA.to_owned(),
            authority_id: "obligation-authority".to_owned(),
            key_epoch: 11,
            source_id: "obligations-primary".to_owned(),
            epoch: 3,
            range_start_sequence: 1,
            range_end_sequence: u64::try_from(entries.len())?,
            start_checkpoint_digest: digest("checkpoint-start"),
            end_checkpoint_digest: digest("checkpoint-end"),
            entries,
            has_more: false,
            next_cursor: None,
            issued_at_unix_ms: 80,
            expires_at_unix_ms: 250_000,
        },
        &subject(obligation_authority),
    )?;
    Ok(ClearingRoundRequestV1 {
        round_id: "round-1".to_owned(),
        epoch: 3,
        governance_scope_id: "clearing-governance".to_owned(),
        currency: "USD".to_owned(),
        algorithm_version: CLEARING_ALGORITHM_V1.to_owned(),
        participant_snapshot,
        participant_acknowledgements,
        input_manifest,
        obligations,
        dispute_window_ends_at_unix_ms: 500,
        generated_at_unix_ms: 100,
    })
}

pub fn trust(
    participant_authority: &Keypair,
    obligation_authority: &Keypair,
) -> Result<ClearingAuthorityTrustV1, Box<dyn std::error::Error>> {
    Ok(ClearingAuthorityTrustV1 {
        governance_scope_id: "clearing-governance".to_owned(),
        participant_keys: KeySet::from_untrusted_keys(
            ["A", "B", "C"].map(|participant| participant_key(participant).public_key()),
        )?,
        admission_time_unix_ms: 100,
        clearing_authority_id: "clearing-authority".to_owned(),
        clearing_authority_key: participant_authority.public_key(),
        clearing_authority_key_epoch: 13,
        participant_authority_id: "participant-authority".to_owned(),
        participant_authority_key: participant_authority.public_key(),
        participant_key_epoch: 7,
        obligation_authority_id: "obligation-authority".to_owned(),
        obligation_authority_key: obligation_authority.public_key(),
        obligation_key_epoch: 11,
        trusted_time_unix_ms: 100,
    })
}

pub fn lifecycle_pins(trust: &ClearingAuthorityTrustV1) -> ClearingLifecycleAuthorityPinsV1 {
    ClearingLifecycleAuthorityPinsV1 {
        governance_scope_id: trust.governance_scope_id.clone(),
        participant_keys: trust.participant_keys.clone(),
        admission_time_unix_ms: trust.admission_time_unix_ms,
        trusted_time_unix_ms: trust.trusted_time_unix_ms,
        acceptance_time_unix_ms: None,
        quorum_completion_time_unix_ms: None,
        abort_time_unix_ms: None,
        admission_checkpoint: None,
        clearing_authority_id: trust.clearing_authority_id.clone(),
        clearing_authority_key: trust.clearing_authority_key.clone(),
        clearing_authority_key_epoch: trust.clearing_authority_key_epoch,
        participant_authority_id: trust.participant_authority_id.clone(),
        participant_authority_key: trust.participant_authority_key.clone(),
        participant_key_epoch: trust.participant_key_epoch,
        obligation_authority_id: trust.obligation_authority_id.clone(),
        obligation_authority_key: trust.obligation_authority_key.clone(),
        obligation_key_epoch: trust.obligation_key_epoch,
        zero_dispatch_authority_id: "zero-dispatch-authority".to_owned(),
        zero_dispatch_authority_key: Keypair::from_seed(&[0x55; 32]).public_key(),
        zero_dispatch_authority_key_epoch: 1,
        admission_store_id: "admission-store-1".to_owned(),
    }
}

pub fn signed_acceptances(
    output: &chio_credit::clearing::ClearingRoundOutputV1,
) -> Result<Vec<SignedClearingParticipantAcceptanceV1>, Box<dyn std::error::Error>> {
    let output_manifest_digest = output.output_manifest.digest()?;
    output
        .participant_statements
        .iter()
        .map(|statement| {
            Ok(SignedClearingParticipantAcceptanceV1::sign(
                ClearingParticipantAcceptanceBodyV1 {
                    schema: CLEARING_PARTICIPANT_ACCEPTANCE_SCHEMA.to_owned(),
                    round_id: output.core.round_id.clone(),
                    round_core_digest: output.core.digest()?,
                    output_manifest_digest: output_manifest_digest.clone(),
                    participant_statement_digest: statement.digest()?,
                    participant_id: statement.participant_id.clone(),
                    key_epoch: 1,
                    accepted_at_unix_ms: 510,
                    expires_at_unix_ms: 250_000,
                },
                &subject(&participant_key(&statement.participant_id)),
            )?)
        })
        .collect()
}

pub struct DisputeWindow {
    pub unresolved_dispute_count: u64,
}

impl ClearingDisputeWindowResolver for DisputeWindow {
    fn resolve_closed_window(
        &self,
        round_id: &str,
        round_core_digest: &str,
        output_manifest_digest: &str,
        dispute_window_ends_at_unix_ms: u64,
    ) -> Result<ClearingDisputeWindowStatusV1, chio_credit::clearing::ClearingError> {
        Ok(ClearingDisputeWindowStatusV1 {
            round_id: round_id.to_owned(),
            round_core_digest: round_core_digest.to_owned(),
            output_manifest_digest: output_manifest_digest.to_owned(),
            dispute_window_ends_at_unix_ms,
            observed_through_unix_ms: dispute_window_ends_at_unix_ms,
            unresolved_dispute_count: self.unresolved_dispute_count,
            checkpoint_digest: digest("dispute-window-checkpoint"),
        })
    }
}

pub fn clearing_head(
    record: &ClearingRoundLifecycleRecordV1,
) -> Result<EconomicResourceHeadV1, Box<dyn std::error::Error>> {
    let state = EconomicContentV1::Inline {
        value: serde_json::to_value(record)?,
    };
    Ok(EconomicResourceHeadV1 {
        schema: CHIO_ECONOMIC_RESOURCE_HEAD_SCHEMA.to_owned(),
        anchor_id: "anchor-1".to_owned(),
        namespace: "economy-prod".to_owned(),
        resource_key: EconomicResourceKeyV1 {
            resource_family: "clearing_round".to_owned(),
            scope_id: record.governance_scope_id().to_owned(),
            resource_id: record.round_id().to_owned(),
        },
        head_version: record.row_version(),
        resource_version: record.row_version(),
        lifecycle_fence: record.fence(),
        lifecycle_state: record.state().as_str().to_owned(),
        state_digest: state.digest()?,
        state,
        operation_id: None,
        effect_idempotency_key: None,
        quorum: None,
        terminal_result: None,
        trusted_clock_high_water: 500,
        predecessor_digest: None,
    })
}

pub fn anchored_obligations(
    obligations: &[ClearingObligationInputV1],
    scope_id: &str,
) -> Result<Vec<AnchoredClearingObligationV1>, Box<dyn std::error::Error>> {
    obligations
        .iter()
        .map(|input| {
            let state = EconomicContentV1::Inline {
                value: serde_json::to_value(&input.disposition)?,
            };
            Ok(AnchoredClearingObligationV1 {
                input: input.clone(),
                head: EconomicResourceHeadV1 {
                    schema: CHIO_ECONOMIC_RESOURCE_HEAD_SCHEMA.to_owned(),
                    anchor_id: "anchor-1".to_owned(),
                    namespace: "economy-prod".to_owned(),
                    resource_key: EconomicResourceKeyV1 {
                        resource_family: "obligation_disposition".to_owned(),
                        scope_id: scope_id.to_owned(),
                        resource_id: input.atom.obligation_id().to_owned(),
                    },
                    head_version: 1,
                    resource_version: input.disposition.version(),
                    lifecycle_fence: input.disposition.lifecycle_fence(),
                    lifecycle_state: "clearing_reserved".to_owned(),
                    state_digest: state.digest()?,
                    state,
                    operation_id: None,
                    effect_idempotency_key: None,
                    quorum: None,
                    terminal_result: None,
                    trusted_clock_high_water: 500,
                    predecessor_digest: None,
                },
            })
        })
        .collect()
}

pub fn advance_anchored_obligations(
    inputs: &[ClearingObligationInputV1],
    heads: &[EconomicResourceHeadV1],
) -> Result<Vec<AnchoredClearingObligationV1>, Box<dyn std::error::Error>> {
    inputs
        .iter()
        .map(|input| {
            let head = heads
                .iter()
                .find(|head| head.resource_key.resource_id == input.atom.obligation_id())
                .ok_or("missing obligation head")?;
            Ok(AnchoredClearingObligationV1 {
                input: input.clone(),
                head: head.clone(),
            })
        })
        .collect()
}

pub fn effect_slot_successor(
    current: &EconomicResourceHeadV1,
    slot: &EconomicEffectSlotV1,
    trusted_clock_high_water: u64,
) -> Result<EconomicResourceHeadV1, Box<dyn std::error::Error>> {
    let state = EconomicContentV1::Inline {
        value: serde_json::to_value(slot)?,
    };
    let next = EconomicResourceHeadV1 {
        schema: CHIO_ECONOMIC_RESOURCE_HEAD_SCHEMA.to_owned(),
        anchor_id: current.anchor_id.clone(),
        namespace: current.namespace.clone(),
        resource_key: current.resource_key.clone(),
        head_version: current.head_version + 1,
        resource_version: current.resource_version + 1,
        lifecycle_fence: current.lifecycle_fence + 1,
        lifecycle_state: match slot.state {
            EconomicEffectStateV1::DispatchCommitted => "dispatch_committed",
            EconomicEffectStateV1::Completed => "completed",
            EconomicEffectStateV1::NoEffect => "no_effect",
            EconomicEffectStateV1::Unknown => "unknown",
            EconomicEffectStateV1::Ready => "ready",
        }
        .to_owned(),
        state_digest: state.digest()?,
        state,
        operation_id: Some(slot.operation_id.clone()),
        effect_idempotency_key: Some(slot.idempotency_key.clone()),
        quorum: slot.quorum.clone(),
        terminal_result: None,
        trusted_clock_high_water,
        predecessor_digest: Some(current.digest()?),
    };
    current.validate_successor(&next)?;
    Ok(next)
}

#[derive(Debug)]
pub struct ReplaySettledOutcome;

impl ClearingSettlementOutcomeVerifier for ReplaySettledOutcome {
    fn verify_outcome(
        &self,
        _slot: &EconomicEffectSlotV1,
        settlement_outcome_digest: &str,
        external_references: &[String],
    ) -> Result<Option<EconomicEffectTerminalV1>, chio_credit::clearing::ClearingError> {
        if settlement_outcome_digest != digest("clearing-settlement-outcome")
            || external_references != ["rail:transaction:clearing-1"]
        {
            return Err(chio_credit::clearing::ClearingError::AuthorityVerification);
        }
        let result = EconomicContentV1::Inline {
            value: serde_json::json!({"settlementReference": "clearing-1"}),
        };
        let result_digest = result
            .digest()
            .map_err(|_| chio_credit::clearing::ClearingError::AuthorityVerification)?;
        Ok(Some(EconomicEffectTerminalV1::Completed {
            result_id: "clearing-1".to_owned(),
            result_digest,
            result,
        }))
    }
}

pub type FixtureResult<T> = Result<T, Box<dyn std::error::Error>>;

/// A two-obligation round taken through proposal, verified participant
/// acceptances and `BeginFinalization`, with the signed finalization body
/// that a quorum then authorizes.
pub struct FinalizingRound {
    pub participant_authority: Keypair,
    pub obligation_authority: Keypair,
    pub request: ClearingRoundRequestV1,
    pub output: chio_credit::clearing::ClearingRoundOutputV1,
    pub signed_output: chio_credit::clearing::SignedClearingRoundOutputV1,
    pub acceptances: Vec<SignedClearingParticipantAcceptanceV1>,
    pub dispute_window: DisputeWindow,
    pub finalization_trust: ClearingAuthorityTrustV1,
    pub verified: chio_credit::clearing::VerifiedClearingParticipantAcceptancesV1,
    pub reserved_head: EconomicResourceHeadV1,
    pub proposed: chio_credit::clearing::ClearingLifecycleProjectionV1,
    pub proposed_head: EconomicResourceHeadV1,
    pub proposed_obligations: Vec<AnchoredClearingObligationV1>,
    pub finalizing: chio_credit::clearing::ClearingLifecycleProjectionV1,
    pub finalizing_head: EconomicResourceHeadV1,
    pub finalizing_obligations: Vec<AnchoredClearingObligationV1>,
    pub finalization_body: ClearingRoundFinalizationBodyV1,
    pub signed_finalization: chio_credit::clearing::SignedClearingRoundFinalizationV1,
    /// Replay pins at the acceptance clock (550).
    pub replay_pins: ClearingLifecycleAuthorityPinsV1,
    pub acceptances_replay: ClearingAcceptancesReplayV1,
    pub begin_replay: ClearingLifecycleReplayV1,
}

impl FinalizingRound {
    /// The replay pins with only the trusted clock moved.
    pub fn pins_at(&self, trusted_time_unix_ms: u64) -> ClearingLifecycleAuthorityPinsV1 {
        ClearingLifecycleAuthorityPinsV1 {
            trusted_time_unix_ms,
            ..self.replay_pins.clone()
        }
    }
}

pub fn round_head_of(
    projection: &chio_credit::clearing::ClearingLifecycleProjectionV1,
) -> FixtureResult<EconomicResourceHeadV1> {
    Ok(projection
        .transitions()
        .iter()
        .find(|transition| transition.resource_key.resource_family == "clearing_round")
        .map(|transition| transition.next_head.clone())
        .ok_or("missing round head")?)
}

pub fn next_heads_of(
    projection: &chio_credit::clearing::ClearingLifecycleProjectionV1,
) -> Vec<EconomicResourceHeadV1> {
    projection
        .transitions()
        .iter()
        .map(|transition| transition.next_head.clone())
        .collect()
}

/// The A to B to C chain, which nets to one direct intent.
pub fn finalizing_round() -> FixtureResult<FinalizingRound> {
    finalizing_round_for(&[(1, "A", "B"), (2, "B", "C")])
}

/// A round over USD 100 obligations `(sequence, debtor, creditor)`.
pub fn finalizing_round_for(obligations: &[(u64, &str, &str)]) -> FixtureResult<FinalizingRound> {
    let participant_authority = Keypair::from_seed(&[21; 32]);
    let obligation_authority = Keypair::from_seed(&[22; 32]);
    let request = signed_request(
        obligations
            .iter()
            .map(|(sequence, debtor, creditor)| {
                reserved_obligation(*sequence, debtor, creditor, "USD", 100)
            })
            .collect::<FixtureResult<Vec<_>>>()?,
        &participant_authority,
        &obligation_authority,
    )?;
    let mut finalization_trust = trust(&participant_authority, &obligation_authority)?;
    let admission_trust = finalization_trust.clone();
    let output = compute_netting_round(&request, &admission_trust)?;
    let signed_output = sign_netting_round(
        &request,
        &output,
        &admission_trust,
        &subject(&participant_authority),
    )?;
    let acceptances = signed_acceptances(&output)?;
    let dispute_window = DisputeWindow {
        unresolved_dispute_count: 0,
    };
    finalization_trust.trusted_time_unix_ms = 550;
    let verified = verify_clearing_participant_acceptances(
        &request,
        &signed_output,
        &acceptances,
        &dispute_window,
        &finalization_trust,
    )?;

    let reserved = ClearingRoundLifecycleRecordV1::reserved(&output.core)?;
    let reserved_head = clearing_head(&reserved)?;
    let anchored = anchored_obligations(&request.obligations, &output.core.governance_scope_id)?;
    let proposed = compose_clearing_lifecycle_transition(
        &reserved_head,
        &anchored,
        ClearingRoundTransitionV1::Propose {
            output_manifest_digest: output.output_manifest.digest()?,
            authority_digest: signed_output.output_manifest.body_ref()?.to_hex(),
        },
        501,
    )?;
    let proposed_heads = next_heads_of(&proposed);
    let proposed_head = round_head_of(&proposed)?;
    let proposed_obligations = advance_anchored_obligations(&request.obligations, &proposed_heads)?;
    let finalizing = compose_clearing_lifecycle_transition(
        &proposed_head,
        &proposed_obligations,
        verified.begin_finalization_transition(),
        550,
    )?;
    let finalizing_head = round_head_of(&finalizing)?;
    let finalizing_obligations =
        advance_anchored_obligations(&request.obligations, &next_heads_of(&finalizing))?;
    let finalization_body =
        prepare_clearing_round_finalization(&finalizing_head, &verified, &finalization_trust)?;
    let signed_finalization = sign_clearing_round_finalization(
        finalization_body.clone(),
        &finalization_trust,
        &subject(&participant_authority),
    )?;

    let replay_pins = ClearingLifecycleAuthorityPinsV1 {
        acceptance_time_unix_ms: Some(finalization_trust.trusted_time_unix_ms),
        zero_dispatch_authority_id: "admission-authority".to_owned(),
        zero_dispatch_authority_key: Keypair::from_seed(&[23; 32]).public_key(),
        zero_dispatch_authority_key_epoch: 1,
        admission_store_id: "admission-store-primary".to_owned(),
        ..lifecycle_pins(&finalization_trust)
    };
    let dispute_status = dispute_window.resolve_closed_window(
        &request.round_id,
        &output.core.digest()?,
        &output.output_manifest.digest()?,
        request.dispute_window_ends_at_unix_ms,
    )?;
    let acceptances_replay = ClearingAcceptancesReplayV1 {
        request: request.clone(),
        signed_output: signed_output.clone(),
        acceptances: acceptances.clone(),
        dispute_status,
        verified_at_unix_ms: finalization_trust.trusted_time_unix_ms,
    };
    let begin_replay = ClearingLifecycleReplayV1 {
        format: CLEARING_LIFECYCLE_REPLAY_FORMAT.to_owned(),
        proof: finalizing.proof().clone(),
        evidence: ClearingLifecycleReplayEvidenceV1::BeginFinalization {
            acceptances: Box::new(acceptances_replay.clone()),
        },
    };
    Ok(FinalizingRound {
        participant_authority,
        obligation_authority,
        request,
        output,
        signed_output,
        acceptances,
        dispute_window,
        finalization_trust,
        verified,
        reserved_head,
        proposed,
        proposed_head,
        proposed_obligations,
        finalizing,
        finalizing_head,
        finalizing_obligations,
        finalization_body,
        signed_finalization,
        replay_pins,
        acceptances_replay,
        begin_replay,
    })
}
