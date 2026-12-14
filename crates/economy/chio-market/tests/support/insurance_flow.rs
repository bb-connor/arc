//! Shared, in-memory test authorities for the insurance unit and integration tests.

use std::collections::BTreeMap;
use std::sync::Arc;

use chio_core_types::canonical::canonical_json_bytes;
use chio_core_types::crypto::{
    sha256_hex, AuthorityRole, DisjointRoleKeys, Keypair, RoleSigner, Signer,
};
use chio_core_types::receipt::{
    body::{ChioReceipt, ChioReceiptBody},
    decision::{Decision, ToolCallAction},
    kinds::{BoundaryClass, ReceiptKind, RedactionMode, ToolOrigin, TrustLevel},
};
use chio_fiscal::{
    FiscalActivationHistory, FiscalAuthorityState, FiscalBootstrapState, FiscalCharterBuilder,
    FiscalCharterRegistry, FiscalContinuityCheckpointBuilder, FiscalContinuitySnapshot,
    FiscalDomain, FiscalDomainState, FiscalEnrollment, FiscalGenesisPolicy, FiscalResolver,
    FiscalRuntimeAdapter, FiscalRuntimeAdapterRegistry, FiscalRuntimeReadinessBuilder,
    VerifiedFiscalCharter, VerifiedFiscalContinuityCheckpoint, VerifiedFiscalRuntimeReadiness,
    FISCAL_RUNTIME_ADAPTER_COUNT,
};

use super::{ReceiptFingerprint, ResolvedReceiptEvidence};

type FixtureResult<T> = Result<T, Box<dyn std::error::Error>>;

pub(super) fn receipt_authority() -> FixtureResult<(RoleSigner, DisjointRoleKeys)> {
    let owner = Keypair::generate();
    let pins = DisjointRoleKeys::from_pins([(AuthorityRole::Receipt, owner.public_key())])?;
    Ok((
        RoleSigner::new(AuthorityRole::Receipt, Arc::new(owner)),
        pins,
    ))
}

pub(super) fn make_receipt(
    signer: &RoleSigner,
    nonce: &str,
) -> FixtureResult<(ReceiptFingerprint, ResolvedReceiptEvidence)> {
    let receipt = ChioReceipt::sign(
        ChioReceiptBody {
            id: nonce.to_owned(),
            timestamp: 1_001_000,
            capability_id: "cap-insured".into(),
            tool_server: "tools".into(),
            tool_name: "exec".into(),
            action: ToolCallAction::from_parameters(serde_json::json!({"job":"insured"}))?,
            decision: Some(Decision::Allow),
            receipt_kind: ReceiptKind::MediatedDecision,
            boundary_class: BoundaryClass::Prevent,
            observation_outcome: None,
            tool_origin: ToolOrigin::CallerExecuted,
            redaction_mode: RedactionMode::None,
            actor_chain: Vec::new(),
            content_hash: sha256_hex(b"insured operation"),
            policy_hash: sha256_hex(b"insurance test policy"),
            evidence: Vec::new(),
            metadata: None,
            trust_level: TrustLevel::Mediated,
            tenant_id: None,
            signer: signer.public_key()?.id(),
            subject: None,
        },
        signer,
    )?;
    let canonical_body = canonical_json_bytes(&receipt.body())?;
    let body_sha256 = sha256_hex(&canonical_body);
    Ok((
        ReceiptFingerprint {
            receipt_id: receipt.id,
            body_sha256: body_sha256.clone(),
        },
        ResolvedReceiptEvidence {
            body_sha256,
            signer: receipt.signer,
            signature: receipt.signature,
            canonical_body,
        },
    ))
}

/// Build the charter-pinned, never-activated fiscal state used by the premium tests.
pub(super) fn with_fiscal<T>(run: impl FnOnce(&FiscalResolver<'_>) -> T) -> FixtureResult<T> {
    let domains = [
        FiscalDomain::TierLimits,
        FiscalDomain::MarketplaceDiscountPerHundred,
        FiscalDomain::DecisionPremiumBasisPoints,
        FiscalDomain::InsurancePremiumSchedule,
        FiscalDomain::OpenMarketFeeAndBondSchedule,
    ];
    let voter_a = Keypair::generate().public_key();
    let voter_b = Keypair::generate().public_key();
    let issuer = RoleSigner::new(AuthorityRole::Subject, Arc::new(Keypair::generate()));
    let anchor = RoleSigner::new(AuthorityRole::Subject, Arc::new(Keypair::generate()));
    let issuer_id = issuer.public_key()?.id();
    let anchor_id = anchor.public_key()?.id();
    let voters = vec![voter_a.id(), voter_b.id()];
    let keys = Arc::new(DisjointRoleKeys::from_pins(
        [voter_a, voter_b, issuer.public_key()?, anchor.public_key()?]
            .into_iter()
            .map(|key| (AuthorityRole::Subject, key)),
    )?);
    let builder = FiscalCharterBuilder {
        governing_operator_id: "operator.example".into(),
        governed_domains: domains.to_vec(),
        signer_keys: voters,
        approval_threshold: 2,
        timelock_seconds: 10,
        proposal_ttl_seconds: 100,
        approval_ttl_seconds: 50,
        issued_at: 10,
        expires_at: 1_000,
        issued_by: "operator.example".into(),
        issuer_key_id: issuer_id,
        sequence: 1,
        predecessor_charter_ref: None,
    };
    let genesis_pin = builder.clone().sign(&issuer)?.body_ref()?;
    let enrollment = FiscalEnrollment::new(keys.clone(), [genesis_pin]);
    let charter = VerifiedFiscalCharter::verify(builder.sign(&issuer)?, &enrollment)?;
    let policy = FiscalGenesisPolicy::new(
        "operator.example".into(),
        &charter,
        issuer_id,
        "fiscal-anchor".into(),
        "fiscal-main".into(),
        1,
        anchor_id,
        BTreeMap::from([("USD".into(), [100, 200, 300, 400])]),
    )?;
    let registry = FiscalRuntimeAdapterRegistry::new(
        "build-1".into(),
        "chio.fiscal.runtime.v1".into(),
        (0..FISCAL_RUNTIME_ADAPTER_COUNT)
            .map(|index| {
                FiscalRuntimeAdapter::new(format!("adapter-{index}"), format!("1.{index}"))
            })
            .collect::<Result<Vec<_>, _>>()?,
    )?;
    let readiness = VerifiedFiscalRuntimeReadiness::verify(
        FiscalRuntimeReadinessBuilder {
            readiness_sequence: 1,
            runtime_registry: registry.clone(),
            attested_at: 55,
        }
        .sign(&policy, &anchor)?,
        &policy,
        registry,
        keys.as_ref(),
    )?;
    let genesis = FiscalContinuityCheckpointBuilder {
        continuity_sequence: 0,
        previous_checkpoint_ref: None,
        pinned_charter_id: charter.body().charter_id.clone(),
        pinned_charter_ref: charter.body_ref(),
        pinned_charter_sequence: charter.body().sequence,
        runtime_readiness_ref: readiness.body_ref(),
        domains: domains
            .into_iter()
            .map(FiscalDomainState::never_activated)
            .collect(),
        trusted_clock_high_water: 55,
        staged_transition: None,
    }
    .sign(&policy, &anchor)?;
    let charters = FiscalCharterRegistry::new(vec![charter])?;
    let checkpoint = VerifiedFiscalContinuityCheckpoint::verify(genesis, &policy, &charters)?;
    let authority = FiscalAuthorityState::from_checkpoint(
        &policy,
        &checkpoint,
        FiscalBootstrapState::CharterPinned,
    )?;
    let history = FiscalActivationHistory::new(Vec::new())?;
    Ok(run(&FiscalResolver {
        continuity: FiscalContinuitySnapshot::Verified(&checkpoint),
        policy: &policy,
        readiness: &readiness,
        activation_history: &history,
        authority: &authority,
        charters: &charters,
        schedules: &[],
        verify_at: checkpoint.body().trusted_clock_high_water,
    }))
}
