//! Shared projection fixture for the clearing lifecycle integration tests.
#![allow(dead_code, unused_imports)]

pub use std::collections::BTreeMap;
pub use std::sync::Arc;

pub use chio_core_types::capability::scope::MonetaryAmount;
pub use chio_core_types::crypto::{
    sha256_hex, AuthorityRole, DisjointRoleKeys, KeySet, Keypair, RoleSigner,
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
pub use chio_credit::clearing::{
    clearing_reservation_root, compose_clearing_dispatch_transition,
    compose_clearing_lifecycle_transition, compose_clearing_reconciliation_transition,
    AnchoredClearingObligationV1, ClearingAuthorityTrustV1, ClearingError,
    ClearingLifecycleBatchVerifier, ClearingLifecycleProjectionV1, ClearingLifecycleProofResolver,
    ClearingObligationInputV1, ClearingReplayResultV1, ClearingRoundLifecycleRecordV1,
    ClearingRoundTransitionProofV1, ClearingRoundTransitionV1, ClearingSettlementIntentV1,
    ClearingSettlementObservedStatusV1, ClearingSettlementOutcomeVerifier,
    ClearingSettlementReconciliationBodyV1, NettingRoundCoreV1, SignedClearingSettlementIntentV1,
    SignedClearingSettlementReconciliationV1, CLEARING_ALGORITHM_V1, CLEARING_ROUND_CORE_SCHEMA,
    CLEARING_SETTLEMENT_DISPATCH_EFFECT_KIND, CLEARING_SETTLEMENT_INTENT_SCHEMA,
    CLEARING_SETTLEMENT_RECONCILIATION_SCHEMA,
};
pub use chio_credit::obligation::{
    derive_obligation_payee_binding_digest, ObligationAtomInputV1, ObligationAtomV1,
    ObligationCreditElectionV1, ObligationDispositionRecordV1, ObligationDispositionTransitionV1,
    ObligationDispositionV1,
};

pub use chio_spec_validate::ValidateError;

pub type TestResult = Result<(), Box<dyn std::error::Error>>;

pub fn digest(value: &str) -> String {
    sha256_hex(value.as_bytes())
}

pub fn validate_schema(name: &str, artifact: &impl serde::Serialize) -> TestResult {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../spec/schemas/chio-economy")
        .join(name);
    let schema = chio_spec_validate::load_json(&path)?;
    let value = serde_json::to_value(artifact)?;
    chio_spec_validate::validate_value(
        &path,
        &schema,
        &std::path::PathBuf::from("<clearing-lifecycle-artifact>"),
        &value,
    )?;
    Ok(())
}

pub fn schema_violations(result: TestResult) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let error = result
        .err()
        .ok_or("schema validation unexpectedly passed")?;
    match error.downcast_ref::<ValidateError>() {
        Some(ValidateError::SchemaViolation(_, _, violations)) => Ok(violations.clone()),
        _ => Err("schema validation failed without a schema violation".into()),
    }
}

pub fn anchor_key() -> Keypair {
    Keypair::from_seed(&[41; 32])
}

pub fn anchor_signer() -> RoleSigner {
    RoleSigner::new(AuthorityRole::EconomicAnchor, Arc::new(anchor_key()))
}

pub fn pins() -> Result<EconomicStateAnchorPins, Box<dyn std::error::Error>> {
    let key = anchor_key().public_key();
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

pub fn subject(seed: u8) -> RoleSigner {
    RoleSigner::new(
        AuthorityRole::Subject,
        Arc::new(Keypair::from_seed(&[seed; 32])),
    )
}

pub fn reserved_obligation(
    sequence: u64,
) -> Result<ClearingObligationInputV1, Box<dyn std::error::Error>> {
    let atom = ObligationAtomV1::new(ObligationAtomInputV1 {
        economic_intent_digest: digest(&format!("intent-{sequence}")),
        source_receipt_id: format!("receipt-{sequence}"),
        source_receipt_digest: digest(&format!("receipt-{sequence}")),
        debtor_id: format!("debtor-{sequence}"),
        original_creditor_id: format!("creditor-{sequence}"),
        original_settlement_destination_ref: format!("acct:creditor-{sequence}"),
        payee_binding_digest: derive_obligation_payee_binding_digest(
            &format!("creditor-{sequence}"),
            &format!("acct:creditor-{sequence}"),
        )?,
        amount: MonetaryAmount {
            currency: "USD".to_owned(),
            units: sequence * 100,
        },
        credit_election: ObligationCreditElectionV1::NotCredit,
        pre_action_authority_digest: digest(&format!("produce-{sequence}")),
        created_at_unix_ms: 100,
        due_at_unix_ms: 1_000,
    })?;
    let disposition = ObligationDispositionRecordV1::produced(&atom)?.advance(
        &atom,
        ObligationDispositionTransitionV1::ReserveClearing {
            round_id: "round-1".to_owned(),
            authority_digest: digest(&format!("reserve-{sequence}")),
        },
    )?;
    Ok(ClearingObligationInputV1 {
        source_sequence: sequence,
        atom,
        disposition,
    })
}

pub fn core(
    obligations: &[ClearingObligationInputV1],
) -> Result<NettingRoundCoreV1, Box<dyn std::error::Error>> {
    Ok(NettingRoundCoreV1 {
        schema: CLEARING_ROUND_CORE_SCHEMA.to_owned(),
        round_id: "round-1".to_owned(),
        epoch: 1,
        governance_scope_id: "clearing-governance".to_owned(),
        clearing_authority_id: "clearing-authority".to_owned(),
        clearing_authority_key_epoch: 1,
        currency: "USD".to_owned(),
        algorithm_version: CLEARING_ALGORITHM_V1.to_owned(),
        participant_snapshot_digest: digest("snapshot"),
        input_manifest_digest: digest("manifest"),
        input_count: u64::try_from(obligations.len())?,
        reservation_root: clearing_reservation_root(obligations)?,
        dispute_window_ends_at_unix_ms: 500,
        generated_at_unix_ms: 100,
    })
}

pub fn content(
    value: impl serde::Serialize,
) -> Result<EconomicContentV1, Box<dyn std::error::Error>> {
    Ok(EconomicContentV1::Inline {
        value: serde_json::to_value(value)?,
    })
}

pub fn round_head(
    record: &ClearingRoundLifecycleRecordV1,
) -> Result<EconomicResourceHeadV1, Box<dyn std::error::Error>> {
    let state = content(record)?;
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

pub fn obligation_head(
    input: &ClearingObligationInputV1,
    scope_id: &str,
) -> Result<EconomicResourceHeadV1, Box<dyn std::error::Error>> {
    let state = content(&input.disposition)?;
    Ok(EconomicResourceHeadV1 {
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
    })
}

pub fn signed_view(
    sequence: u64,
    checkpoint_digest: String,
    mut heads: Vec<EconomicResourceHeadV1>,
) -> Result<EconomicStateAnchorViewV1, Box<dyn std::error::Error>> {
    heads.sort_by(|left, right| left.resource_key.cmp(&right.resource_key));
    let mut view = EconomicStateAnchorViewV1 {
        schema: CHIO_ECONOMIC_STATE_ANCHOR_VIEW_SCHEMA.to_owned(),
        anchor_id: "anchor-1".to_owned(),
        namespace: "economy-prod".to_owned(),
        checkpoint_sequence: sequence,
        checkpoint_digest,
        heads_root: String::new(),
        heads,
        absent_resource_keys: Vec::new(),
        request_replays_root: String::new(),
        request_replays: Vec::new(),
        absent_request_keys: Vec::new(),
        observed_at: 500 + sequence,
        signer_key_id: anchor_key().public_key().id(),
        signer_key_epoch: 1,
        anchor_signature: String::new(),
    };
    view.seal(&anchor_signer(), &pins()?)?;
    Ok(view)
}

pub fn signed_batch(
    projection: &chio_credit::clearing::ClearingLifecycleProjectionV1,
    current: &EconomicStateAnchorViewV1,
) -> Result<EconomicStateBatchV1, Box<dyn std::error::Error>> {
    let mut batch = EconomicStateBatchV1 {
        schema: CHIO_ECONOMIC_STATE_BATCH_SCHEMA.to_owned(),
        batch_id: String::new(),
        checkpoint_digest: String::new(),
        anchor_id: "anchor-1".to_owned(),
        namespace: "economy-prod".to_owned(),
        checkpoint_sequence: current.checkpoint_sequence + 1,
        previous_checkpoint_digest: Some(current.checkpoint_digest.clone()),
        expected_heads_root: String::new(),
        next_heads_root: String::new(),
        transitions: projection.transitions().to_vec(),
        effect_slots: projection.effect_slots().to_vec(),
        request_replays: projection.request_replays().to_vec(),
        operation_id: projection.operation_id().map(str::to_owned),
        issued_at: current.observed_at + 1,
        signer_key_id: anchor_key().public_key().id(),
        signer_key_epoch: 1,
        anchor_signature: String::new(),
    };
    batch.seal(&anchor_signer(), &pins()?)?;
    Ok(batch)
}

#[derive(Debug)]
pub struct Proofs(pub BTreeMap<String, ClearingRoundTransitionProofV1>);

impl ClearingLifecycleProofResolver for Proofs {
    fn resolve(
        &self,
        proof_digest: &str,
    ) -> Result<ClearingRoundTransitionProofV1, chio_credit::clearing::ClearingError> {
        self.0
            .get(proof_digest)
            .cloned()
            .ok_or(chio_credit::clearing::ClearingError::InvalidField(
                "transition_proof_digest",
            ))
    }
}

// A stand-in for replay verification: it accepts any resolved proof as the
// verified result named here.

pub fn next_heads(
    projection: &chio_credit::clearing::ClearingLifecycleProjectionV1,
) -> Vec<EconomicResourceHeadV1> {
    projection
        .transitions()
        .iter()
        .map(|transition| transition.next_head.clone())
        .collect()
}

pub fn anchored_obligations(
    inputs: &[ClearingObligationInputV1],
    heads: &[EconomicResourceHeadV1],
) -> Option<Vec<AnchoredClearingObligationV1>> {
    inputs
        .iter()
        .map(|input| {
            heads
                .iter()
                .find(|head| head.resource_key.resource_id == input.atom.obligation_id())
                .cloned()
                .map(|head| AnchoredClearingObligationV1 {
                    input: input.clone(),
                    head,
                })
        })
        .collect()
}

pub fn signed_dispatch_intent(
    round_core_digest: &str,
    label: &str,
) -> Result<SignedClearingSettlementIntentV1, Box<dyn std::error::Error>> {
    Ok(SignedClearingSettlementIntentV1::sign(
        ClearingSettlementIntentV1 {
            schema: CLEARING_SETTLEMENT_INTENT_SCHEMA.to_owned(),
            intent_id: format!("intent-{label}"),
            round_core_digest: round_core_digest.to_owned(),
            ordinal: 1,
            debtor_participant_id: "debtor-1".to_owned(),
            creditor_participant_id: "creditor-1".to_owned(),
            creditor_settlement_destination: "acct:creditor-1".to_owned(),
            amount: MonetaryAmount {
                currency: "USD".to_owned(),
                units: 100,
            },
            contributing_reservation_root: digest("contributing-reservations"),
            dispatch_idempotency_key: digest(&format!("dispatch-key-{label}")),
        },
        &subject(51),
    )?)
}

pub fn dispatch_slot(
    source_round_head: &EconomicResourceHeadV1,
    intent: &SignedClearingSettlementIntentV1,
    label: &str,
) -> Result<EconomicEffectSlotV1, Box<dyn std::error::Error>> {
    let mut slot = EconomicEffectSlotV1 {
        schema: CHIO_ECONOMIC_EFFECT_SLOT_SCHEMA.to_owned(),
        slot_id: String::new(),
        anchor_id: source_round_head.anchor_id.clone(),
        namespace: source_round_head.namespace.clone(),
        resource_key: source_round_head.resource_key.clone(),
        operation_id: digest(&format!("operation-{label}")),
        effect_kind: CLEARING_SETTLEMENT_DISPATCH_EFFECT_KIND.to_owned(),
        request: EconomicRequestBindingV1 {
            request_namespace_digest: digest("request-namespace"),
            request_id: format!("request-{label}"),
            request_binding_digest: digest(&format!("request-binding-{label}")),
        },
        admission_handoff: EconomicAdmissionHandoffV1 {
            state: EconomicAdmissionHandoffStateV1::DispatchCommitted,
            operation_version: 6,
            lifecycle_fence: 9,
            store_fence: StoreMutationFence {
                store_uuid: "store-1".to_owned(),
                lease_id: "lease-1".to_owned(),
                owner_epoch: 3,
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

pub fn effect_slot_successor(
    current: &EconomicResourceHeadV1,
    slot: &EconomicEffectSlotV1,
    trusted_clock_high_water: u64,
) -> Result<EconomicResourceHeadV1, Box<dyn std::error::Error>> {
    let state = content(slot)?;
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
pub struct SettledOutcome;

impl ClearingSettlementOutcomeVerifier for SettledOutcome {
    fn verify_outcome(
        &self,
        _slot: &EconomicEffectSlotV1,
        settlement_outcome_digest: &str,
        _external_references: &[String],
    ) -> Result<Option<EconomicEffectTerminalV1>, chio_credit::clearing::ClearingError> {
        if settlement_outcome_digest != digest("settlement-outcome") {
            return Err(chio_credit::clearing::ClearingError::AuthorityVerification);
        }
        let result = EconomicContentV1::Inline {
            value: serde_json::json!({"settlementReference": "rail-transaction-1"}),
        };
        let result_digest = result
            .digest()
            .map_err(|_| chio_credit::clearing::ClearingError::AuthorityVerification)?;
        Ok(Some(EconomicEffectTerminalV1::Completed {
            result_id: "rail-transaction-1".to_owned(),
            result_digest,
            result,
        }))
    }
}

#[derive(Debug)]
pub struct PermanentNoEffectOutcome;

impl ClearingSettlementOutcomeVerifier for PermanentNoEffectOutcome {
    fn verify_outcome(
        &self,
        _slot: &EconomicEffectSlotV1,
        settlement_outcome_digest: &str,
        _external_references: &[String],
    ) -> Result<Option<EconomicEffectTerminalV1>, chio_credit::clearing::ClearingError> {
        if settlement_outcome_digest != digest("no-effect-outcome") {
            return Err(chio_credit::clearing::ClearingError::AuthorityVerification);
        }
        let proof = EconomicContentV1::Inline {
            value: serde_json::json!({"targetStatus": "permanently_not_applied"}),
        };
        let proof_digest = proof
            .digest()
            .map_err(|_| chio_credit::clearing::ClearingError::AuthorityVerification)?;
        Ok(Some(EconomicEffectTerminalV1::NoEffect {
            kind:
                chio_core_types::economic_continuity::EconomicNoEffectKindV1::PermanentlyNotApplied,
            proof_id: "rail-no-effect-1".to_owned(),
            proof_digest,
            proof,
        }))
    }
}

#[derive(Debug)]
pub struct UnknownOutcome;

impl ClearingSettlementOutcomeVerifier for UnknownOutcome {
    fn verify_outcome(
        &self,
        _slot: &EconomicEffectSlotV1,
        settlement_outcome_digest: &str,
        _external_references: &[String],
    ) -> Result<Option<EconomicEffectTerminalV1>, chio_credit::clearing::ClearingError> {
        if settlement_outcome_digest != digest("unknown-outcome") {
            return Err(chio_credit::clearing::ClearingError::AuthorityVerification);
        }
        Ok(None)
    }
}

pub fn signed_reconciliation(
    core: &NettingRoundCoreV1,
    intent: &SignedClearingSettlementIntentV1,
    round_head: &EconomicResourceHeadV1,
    effect_slot_head: &EconomicResourceHeadV1,
    observed_status: ClearingSettlementObservedStatusV1,
) -> Result<SignedClearingSettlementReconciliationV1, Box<dyn std::error::Error>> {
    let settlement_outcome_digest = match observed_status {
        ClearingSettlementObservedStatusV1::Settled => digest("settlement-outcome"),
        ClearingSettlementObservedStatusV1::PermanentNoEffect => digest("no-effect-outcome"),
        ClearingSettlementObservedStatusV1::Unknown => digest("unknown-outcome"),
    };
    let observed_at_unix_ms = round_head
        .trusted_clock_high_water
        .max(effect_slot_head.trusted_clock_high_water)
        + 1;
    Ok(SignedClearingSettlementReconciliationV1::sign(
        ClearingSettlementReconciliationBodyV1 {
            schema: CLEARING_SETTLEMENT_RECONCILIATION_SCHEMA.to_owned(),
            round_id: core.round_id.clone(),
            round_core_digest: core.digest()?,
            output_manifest_digest: digest("output-manifest"),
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
            disposition_authority_id: "obligation-authority".to_owned(),
            disposition_authority_key_epoch: 1,
            observed_at_unix_ms,
        },
        &subject(52),
    )?)
}

pub fn reconciliation_trust() -> Result<ClearingAuthorityTrustV1, Box<dyn std::error::Error>> {
    trust_at(506)
}

pub fn trust_at(
    trusted_time_unix_ms: u64,
) -> Result<ClearingAuthorityTrustV1, Box<dyn std::error::Error>> {
    Ok(ClearingAuthorityTrustV1 {
        governance_scope_id: "clearing-governance".to_owned(),
        participant_keys: KeySet::from_untrusted_keys(
            [Keypair::from_seed(&[54; 32]).public_key()],
        )?,
        admission_time_unix_ms: 100,
        clearing_authority_id: "clearing-authority".to_owned(),
        clearing_authority_key: Keypair::from_seed(&[51; 32]).public_key(),
        clearing_authority_key_epoch: 1,
        participant_authority_id: "participant-authority".to_owned(),
        participant_authority_key: Keypair::from_seed(&[53; 32]).public_key(),
        participant_key_epoch: 1,
        obligation_authority_id: "obligation-authority".to_owned(),
        obligation_authority_key: Keypair::from_seed(&[52; 32]).public_key(),
        obligation_key_epoch: 1,
        trusted_time_unix_ms,
    })
}
