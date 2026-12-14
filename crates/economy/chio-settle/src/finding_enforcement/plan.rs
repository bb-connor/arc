//! Preparation of the exact call one verified enforcement authorizes.

use chio_core::canonical_json_bytes;
use chio_core::capability::scope::MonetaryAmount;
use chio_core::crypto::{
    ensure_schema_role, AuthorityRole, KeyId, KeySet, PublicKey, RoleKeyResolver,
};
use chio_core::receipt::decision::Decision;
use chio_core::receipt::lineage::{SignedBodyRef, SignedExportEnvelope, VerifiedExport};
use chio_core::sha256_hex;
use chio_core::web3::anchors::{
    checkpoint_statement_body, verify_anchor_inclusion_proof, AnchorInclusionProof,
    Web3CheckpointStatement, Web3OperatorPins,
};
use chio_finding::{
    verify_signed_authority_status, FindingEffectIntentKind, SignedFindingAuthorityStatus,
    SignedFindingChallengeEnforcement, FINDING_AUTHORITY_STATUS_SCHEMA_V1,
};
use serde::{Deserialize, Serialize};

use super::verify::{
    FindingPenaltyAuthorityPolicy, ReconciledFindingEnforcement, VerifiedFindingEnforcement,
};
use super::{parse_chain_hash, parse_evm_address, reject, require_authenticated_allocation_hold};
use crate::{
    scale_chio_amount_to_token_minor_units, EvmBondSnapshot, PreparedBondImpair, PreparedEvmCall,
    SettlementChainConfig, SettlementError,
};

/// Tool server recorded by the anchored receipt that authorizes one finding
/// enforcement root.
pub const FINDING_ENFORCEMENT_ANCHOR_TOOL_SERVER: &str = "chio-control-plane";

/// Tool name recorded by the anchored receipt that authorizes one finding
/// enforcement root.
pub const FINDING_ENFORCEMENT_ANCHOR_TOOL_NAME: &str = "finding.enforcement-root";

/// Schema of the exact enforcement identity committed by the anchored
/// receipt leaf.
pub const FINDING_ENFORCEMENT_ANCHOR_SCHEMA_V1: &str = "chio.finding.enforcement-anchor.v1";

/// Schema for an independent publication-authority attestation over the
/// exact checkpoint statement used to authorize an impairment.
pub const FINDING_ANCHOR_CHECKPOINT_PUBLICATION_SCHEMA_V1: &str =
    "chio.finding.anchor-checkpoint-publication.v1";

/// Independently timestamped publication evidence for an anchor checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FindingAnchorCheckpointPublication {
    pub schema: String,
    pub checkpoint_statement_sha256: String,
    pub checkpoint_seq: u64,
    pub published_at: u64,
    pub observed_at: u64,
}

pub type SignedFindingAnchorCheckpointPublication =
    SignedExportEnvelope<FindingAnchorCheckpointPublication>;

/// Commit to the exact signed checkpoint body, including its Checkpoint ID.
/// Re-signing that body does not change the publication attestation.
pub fn finding_anchor_checkpoint_statement_sha256(
    proof: &AnchorInclusionProof,
) -> Result<String, SettlementError> {
    checkpoint_statement_sha256(&proof.checkpoint_statement)
}

fn checkpoint_statement_sha256(
    statement: &Web3CheckpointStatement,
) -> Result<String, SettlementError> {
    let body = canonical_json_bytes(&checkpoint_statement_body(statement))
        .map_err(|error| reject(format!("anchor checkpoint digest rejected: {error}")))?;
    let mut preimage = b"chio.finding.anchor-checkpoint-statement.v2\0".to_vec();
    preimage.extend_from_slice(&body);
    Ok(sha256_hex(&preimage))
}

/// Independently retained authority and lifecycle evidence for the kernel
/// that published an enforcement-root receipt.
///
/// The host supplies one frozen policy, its complete operator tuple, a role
/// resolver for the same snapshot, and an independent status authority.
/// The proof cannot select any of them.
#[derive(Clone, Copy)]
pub struct FindingAnchorPublisherEvidence<'a> {
    pub retained_policy: &'a FindingPenaltyAuthorityPolicy,
    pub operator: &'a Web3OperatorPins,
    pub keys: &'a dyn RoleKeyResolver,
    pub signed_status: &'a SignedFindingAuthorityStatus,
    pub signed_checkpoint_publication: &'a SignedFindingAnchorCheckpointPublication,
    pub status_authority: &'a KeyId,
    pub max_status_age_secs: u64,
    pub trusted_now_secs: u64,
}

impl std::fmt::Debug for FindingAnchorPublisherEvidence<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FindingAnchorPublisherEvidence")
            .field("retained_policy", &self.retained_policy)
            .field("operator", &self.operator)
            .field("status_authority", &self.status_authority)
            .field("max_status_age_secs", &self.max_status_age_secs)
            .field("trusted_now_secs", &self.trusted_now_secs)
            .finish_non_exhaustive()
    }
}

/// Build the exact action parameters an enforcement-root receipt must carry.
///
/// Root publishers use this value when requesting the mediated receipt. The
/// planner compares the signed, Merkle-included action against the same value
/// before it returns a dispatchable impairment.
#[must_use]
pub fn finding_enforcement_anchor_parameters(
    verified: &VerifiedFindingEnforcement,
) -> serde_json::Value {
    enforcement_anchor_parameters(
        verified.root_intent_id(),
        verified.seller_impair_intent_id(),
        &verified.enforcement().enforcement_id,
        verified.enforcement_body_ref(),
        verified.enforcement().penalty_ref,
        &verified.enforcement().liability_key,
    )
}

/// Build the mediated anchor action directly from a signed enforcement.
///
/// Root publication precedes impairment verification, so publishers use this
/// form to obtain the exact anchored receipt later consumed by the planner.
pub fn finding_enforcement_anchor_parameters_for_artifact(
    enforcement: &SignedFindingChallengeEnforcement,
) -> Result<serde_json::Value, SettlementError> {
    let root_intent_id = unique_effect_intent(enforcement, FindingEffectIntentKind::RootIntent)?;
    let seller_impair_intent_id =
        unique_effect_intent(enforcement, FindingEffectIntentKind::SellerImpair)?;
    let enforcement_body_ref = enforcement
        .body_ref()
        .map_err(|error| reject(format!("enforcement body reference rejected: {error}")))?;
    Ok(enforcement_anchor_parameters(
        root_intent_id,
        seller_impair_intent_id,
        &enforcement.body.enforcement_id,
        enforcement_body_ref,
        enforcement.body.penalty_ref,
        &enforcement.body.liability_key,
    ))
}

fn unique_effect_intent(
    enforcement: &SignedFindingChallengeEnforcement,
    kind: FindingEffectIntentKind,
) -> Result<&str, SettlementError> {
    let mut matches = enforcement
        .body
        .effect_intents
        .iter()
        .filter(|binding| binding.kind == kind);
    let intent = matches
        .next()
        .ok_or_else(|| reject(format!("enforcement lacks {kind:?} intent binding")))?;
    if matches.next().is_some() {
        return Err(reject(format!(
            "enforcement carries more than one {kind:?} intent binding"
        )));
    }
    Ok(&intent.intent_id)
}

fn enforcement_anchor_parameters(
    root_intent_id: &str,
    seller_impair_intent_id: &str,
    enforcement_id: &str,
    enforcement_body_ref: SignedBodyRef,
    penalty_body_ref: SignedBodyRef,
    liability_key: &str,
) -> serde_json::Value {
    serde_json::json!({
        "schema": FINDING_ENFORCEMENT_ANCHOR_SCHEMA_V1,
        "root_intent_id": root_intent_id,
        "seller_impair_intent_id": seller_impair_intent_id,
        "enforcement_id": enforcement_id,
        "enforcement_body_ref": enforcement_body_ref,
        "penalty_body_ref": penalty_body_ref,
        "liability_key": liability_key,
    })
}

fn require_enforcement_anchor_binding(
    verified: &VerifiedFindingEnforcement,
    anchor_proof: &AnchorInclusionProof,
    publisher: FindingAnchorPublisherEvidence<'_>,
) -> Result<(), SettlementError> {
    require_anchor_publisher_role_separation(verified, publisher.retained_policy)?;
    let enforcement = verified.enforcement();
    for key in [
        publisher.operator.receipt,
        publisher.operator.checkpoint,
        *publisher.status_authority,
    ] {
        if key == enforcement.finalization_key || key == enforcement.penalty_key {
            return Err(reject(
                "anchor publisher roles must be distinct from finalization and penalty authorities",
            ));
        }
    }
    require_anchor_publisher_lifecycle(anchor_proof, publisher)?;
    verify_anchor_inclusion_proof(anchor_proof, publisher.operator, publisher.keys)
        .map_err(|error| reject(format!("anchor proof rejected: {error}")))?;
    let receipt = &anchor_proof.receipt;
    if receipt.tool_server != FINDING_ENFORCEMENT_ANCHOR_TOOL_SERVER
        || receipt.tool_name != FINDING_ENFORCEMENT_ANCHOR_TOOL_NAME
        || receipt.decision != Some(Decision::Allow)
    {
        return Err(reject(
            "anchor proof receipt does not authorize a finding enforcement root",
        ));
    }
    if !receipt
        .action
        .verify_hash()
        .map_err(|error| reject(format!("anchor proof action hash rejected: {error}")))?
    {
        return Err(reject(
            "anchor proof action hash does not match its parameters",
        ));
    }
    if receipt.action.parameters != finding_enforcement_anchor_parameters(verified) {
        return Err(reject(
            "anchor proof receipt does not bind this enforcement, penalty, and root intent",
        ));
    }
    Ok(())
}

pub(super) fn require_anchor_publisher_role_separation(
    verified: &VerifiedFindingEnforcement,
    policy: &FindingPenaltyAuthorityPolicy,
) -> Result<(), SettlementError> {
    let enforcement = verified.enforcement();
    if policy.key == enforcement.finalization_key || policy.key == enforcement.penalty_key {
        return Err(reject(
            "anchor publisher must be distinct from finalization and penalty authorities",
        ));
    }
    Ok(())
}

// Reuse exactly one independently resolved Subject for the status feed and
// its checkpoint publication. No proof-supplied key enters this set.
struct StatusSubject(KeySet);

impl RoleKeyResolver for StatusSubject {
    fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey> {
        if role != AuthorityRole::Subject {
            return None;
        }
        self.0.get(id).cloned()
    }
}

fn resolve_status_subject(
    id: &KeyId,
    keys: &dyn RoleKeyResolver,
) -> Result<StatusSubject, SettlementError> {
    let role = AuthorityRole::Subject;
    for schema in [
        FINDING_AUTHORITY_STATUS_SCHEMA_V1,
        FINDING_ANCHOR_CHECKPOINT_PUBLICATION_SCHEMA_V1,
    ] {
        ensure_schema_role(schema, role)
            .map_err(|error| reject(format!("anchor status schema role rejected: {error}")))?;
    }
    let key = keys
        .resolve(role, id)
        .filter(|key| key.id() == *id)
        .ok_or_else(|| reject("anchor status authority is not enrolled as the pinned Subject"))?;
    KeySet::from_untrusted_keys([key])
        .map(StatusSubject)
        .map_err(|error| reject(format!("anchor status authority rejected: {error}")))
}

fn verify_anchor_authority_evidence(
    signed_status: &SignedFindingAuthorityStatus,
    publication: &SignedFindingAnchorCheckpointPublication,
    status_authority: &KeyId,
    keys: &dyn RoleKeyResolver,
) -> Result<VerifiedExport<FindingAnchorCheckpointPublication>, SettlementError> {
    if signed_status.signer != *status_authority {
        return Err(reject(
            "anchor publisher status is not signed by the independent status authority",
        ));
    }
    if publication.signer != *status_authority {
        return Err(reject(
            "anchor checkpoint publication is not signed by the independent status authority",
        ));
    }
    let subject = resolve_status_subject(status_authority, keys)?;
    verify_signed_authority_status(signed_status, status_authority, &subject)
        .map_err(|error| reject(format!("anchor publisher status rejected: {error}")))?;
    publication
        .clone()
        .verify_as(status_authority, &subject.0)
        .map_err(|error| reject(format!("anchor checkpoint publication rejected: {error}")))
}

pub(super) fn require_anchor_publisher_lifecycle(
    proof: &AnchorInclusionProof,
    evidence: FindingAnchorPublisherEvidence<'_>,
) -> Result<(), SettlementError> {
    let policy = evidence.retained_policy;
    policy.validate("anchor publisher")?;
    let operator = evidence.operator;
    if [operator.subject, operator.receipt, operator.checkpoint].contains(evidence.status_authority)
    {
        return Err(reject(
            "anchor publisher and authority status signer must be distinct keys",
        ));
    }
    if evidence.max_status_age_secs == 0 {
        return Err(reject(
            "anchor publisher status maximum age must be nonzero",
        ));
    }

    let receipt_at = proof.receipt.timestamp;
    let published_at = proof.checkpoint_statement.issued_at;
    let certificate = &proof.key_binding_certificate.certificate;
    if policy.key != operator.subject || operator.check_anchor(proof).is_err() {
        return Err(reject(
            "anchor proof publisher does not match the retained governance policy",
        ));
    }
    if published_at < policy.valid_from || published_at >= policy.valid_until {
        return Err(reject(
            "anchor proof was published outside the retained authority window",
        ));
    }
    if published_at < certificate.issued_at || published_at >= certificate.expires_at {
        return Err(reject(
            "anchor proof was published outside its key-binding certificate window",
        ));
    }
    if receipt_at < policy.valid_from || receipt_at >= policy.valid_until {
        return Err(reject(
            "anchor receipt was signed outside the retained authority window",
        ));
    }
    if receipt_at < certificate.issued_at || receipt_at >= certificate.expires_at {
        return Err(reject(
            "anchor receipt was signed outside its key-binding certificate window",
        ));
    }
    if receipt_at > published_at {
        return Err(reject(
            "anchor receipt was signed after its enclosing checkpoint",
        ));
    }

    let status = &evidence.signed_status.body;
    if status.schema != FINDING_AUTHORITY_STATUS_SCHEMA_V1
        || status.status_ref != policy.revocation_status_ref
        || status.authority_id != policy.authority_id
        || status.key != policy.key
        || status.key_epoch != policy.key_epoch
    {
        return Err(reject(
            "anchor publisher status does not bind the retained governance policy",
        ));
    }
    let publication = evidence.signed_checkpoint_publication;
    let verified_publication = verify_anchor_authority_evidence(
        evidence.signed_status,
        publication,
        evidence.status_authority,
        evidence.keys,
    )?;
    let publication_body = verified_publication.body();
    if publication_body.schema != FINDING_ANCHOR_CHECKPOINT_PUBLICATION_SCHEMA_V1
        || publication_body.checkpoint_statement_sha256
            != finding_anchor_checkpoint_statement_sha256(proof)?
        || publication_body.checkpoint_seq != proof.checkpoint_statement.checkpoint_seq
        || publication_body.published_at != published_at
    {
        return Err(reject(
            "anchor checkpoint publication does not bind the exact checkpoint",
        ));
    }
    if publication_body.observed_at < publication_body.published_at
        || publication_body.observed_at > evidence.trusted_now_secs
    {
        return Err(reject(
            "anchor checkpoint publication is not an independently timestamped observation",
        ));
    }
    if publication_body.observed_at < policy.valid_from
        || publication_body.observed_at >= policy.valid_until
        || publication_body.observed_at < certificate.issued_at
        || publication_body.observed_at >= certificate.expires_at
    {
        return Err(reject(
            "anchor checkpoint was not independently observed inside the retained publisher lifecycle",
        ));
    }
    if status.observed_at < publication_body.observed_at
        || status.observed_at > evidence.trusted_now_secs
    {
        return Err(reject(
            "anchor publisher status is not a post-publication trusted-time reading",
        ));
    }
    if evidence.trusted_now_secs.saturating_sub(status.observed_at) > evidence.max_status_age_secs {
        return Err(reject(
            "anchor publisher status is older than the configured maximum age",
        ));
    }
    if status
        .revoked_from
        .is_some_and(|revoked_from| revoked_from > status.observed_at)
    {
        return Err(reject(
            "anchor publisher status declares an unobserved future revocation",
        ));
    }
    if status
        .revoked_from
        .is_some_and(|revoked_from| revoked_from <= publication_body.observed_at)
    {
        return Err(reject(
            "anchor checkpoint was not independently observed before publisher revocation",
        ));
    }
    Ok(())
}

/// One frozen payout leg: the enforcement's ordered destination and the
/// token-denominated share the prepared call carries for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FindingImpairmentDestination {
    /// Immutable rail-tagged destination taken from the enforcement.
    pub destination: String,
    /// Share in the enforcement currency.
    pub amount: MonetaryAmount,
    /// The same share in settlement-token minor units.
    pub share_minor_units: u128,
}

/// The frozen semantic intent for one seller impairment.
///
/// Everything a later reconciliation needs to prove a transaction is *this*
/// impairment is fixed here before anything is broadcast: the evidence hash,
/// the target contract and vault, the amount, and the ordered destinations.
/// Publisher-chosen state (attempt keys, nonces, gas) is deliberately absent,
/// so a retry that picks a different nonce still reconciles against the same
/// intent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FindingImpairmentIntent {
    /// Domain-keyed identity of the seller-impairment effect.
    pub intent_id: String,
    /// Enforcement instruction that authorized it.
    pub enforcement_id: String,
    /// Liability this impairment settles. A second corroborating challenge
    /// maps to the same key and cannot authorize a second slash.
    pub liability_key: String,
    /// Signed statement identity of the bond snapshot the amount was checked against.
    pub bond_snapshot_body_ref: SignedBodyRef,
    /// Chain the call must execute on.
    pub chain_id: String,
    /// Bond vault the call must target.
    pub target_contract: String,
    /// Vault the call must impair.
    pub vault_id: String,
    /// `evidenceHash` the vault consumes exactly once.
    pub evidence_hash: String,
    /// Proof root the vault verifies the action against.
    pub merkle_root: String,
    /// Total slashed, in the enforcement currency.
    pub amount: MonetaryAmount,
    /// The same total in settlement-token minor units.
    pub slash_amount_minor_units: u128,
    /// Ordered destinations whose shares sum exactly to the total.
    pub destinations: Vec<FindingImpairmentDestination>,
}

/// A frozen intent paired with the prepared call that satisfies it.
///
/// This is preparation, not publication. [`PreparedBondImpair`] deliberately
/// does not implement `PreparedEvmSubmission`, and the impair selector sits in
/// the guarded money-exit set, so the generic submit path refuses it: the call
/// can only leave through a durable publisher.
#[derive(Debug, Clone)]
pub struct PlannedFindingImpairment {
    intent: FindingImpairmentIntent,
    prepared: PreparedBondImpair,
}

impl PlannedFindingImpairment {
    /// The frozen semantic intent to persist and fence before dispatch.
    #[must_use]
    pub const fn intent(&self) -> &FindingImpairmentIntent {
        &self.intent
    }

    /// The prepared vault call.
    #[must_use]
    pub const fn prepared(&self) -> &PreparedBondImpair {
        &self.prepared
    }

    /// The raw call a publisher would broadcast.
    #[must_use]
    pub const fn call(&self) -> &PreparedEvmCall {
        self.prepared.call()
    }
}

/// A frozen impairment reconstructed solely for post-dispatch observation.
///
/// Its prepared call remains private to this module, so the public dispatch
/// function cannot accept reconciliation-only authority.
#[derive(Debug, Clone)]
pub struct PlannedFindingImpairmentReconciliation {
    planned: PlannedFindingImpairment,
}

impl PlannedFindingImpairmentReconciliation {
    /// The frozen semantic intent recovered from the authenticated artifacts.
    #[must_use]
    pub const fn intent(&self) -> &FindingImpairmentIntent {
        self.planned.intent()
    }

    pub(super) const fn planned(&self) -> &PlannedFindingImpairment {
        &self.planned
    }
}

/// Check the authenticated enforcement, publisher, vault, and ordered shares.
///
/// Dispatch and historical reconstruction remain unavailable until an
/// authenticated allocation hold and a qualified operator offer can be
/// bound to the signed snapshot and live contract read. A registry record
/// cannot supply either authorization.
pub fn plan_finding_impairment(
    config: &SettlementChainConfig,
    verified: &VerifiedFindingEnforcement,
    operator_address: &str,
    vault_snapshot: &EvmBondSnapshot,
    anchor_proof: &AnchorInclusionProof,
    anchor_publisher: FindingAnchorPublisherEvidence<'_>,
) -> Result<PlannedFindingImpairment, SettlementError> {
    config.validate()?;
    let enforcement = verified.enforcement();
    let snapshot = verified.snapshot();
    require_enforcement_anchor_binding(verified, anchor_proof, anchor_publisher)?;

    if config.chain_id != snapshot.chain_id {
        return Err(reject(
            "settlement config chain_id does not match the bond snapshot chain_id",
        ));
    }
    if parse_evm_address(&config.bond_vault_contract, "config.bond_vault_contract")?
        != parse_evm_address(&snapshot.vault_contract, "bond snapshot vault_contract")?
    {
        return Err(reject(
            "settlement config bond_vault_contract does not match the bond snapshot vault_contract",
        ));
    }
    if parse_chain_hash(&vault_snapshot.vault_id, "vault_snapshot.vault_id")?
        != parse_chain_hash(&snapshot.vault_id, "bond snapshot vault_id")?
    {
        return Err(reject(
            "vault snapshot vault_id does not match the bond snapshot vault_id",
        ));
    }
    let chain = anchor_proof
        .chain_anchor
        .as_ref()
        .ok_or_else(|| reject("bond evidence anchor proof requires an on-chain chain_anchor"))?;
    if chain.chain_id != config.chain_id
        || parse_evm_address(&chain.contract_address, "chain_anchor.contract_address")?
            != parse_evm_address(
                &config.root_registry_contract,
                "config.root_registry_contract",
            )?
    {
        return Err(reject(
            "bond evidence does not match the configured chain and root registry",
        ));
    }
    let configured = parse_evm_address(&config.operator_address, "config.operator_address")?;
    if parse_evm_address(&chain.operator_address, "chain_anchor.operator_address")? != configured
        || parse_evm_address(operator_address, "operator_address")? != configured
    {
        return Err(reject(
            "bond evidence operator address does not match config operator_address",
        ));
    }
    if vault_snapshot.released
        || vault_snapshot.expired
        || vault_snapshot.observed_at == 0
        || vault_snapshot.observed_at > vault_snapshot.expires_at
    {
        return Err(reject("bond snapshot is not live for impairment"));
    }
    let remaining = vault_snapshot
        .locked_minor_units
        .checked_sub(vault_snapshot.slashed_minor_units)
        .ok_or_else(|| reject("bond snapshot slashed amount exceeds locked collateral"))?;
    let amount = scale_chio_amount_to_token_minor_units(&enforcement.amount, config)?;
    if amount == 0 || amount > remaining {
        return Err(reject(
            "impairment amount must be positive and within remaining collateral",
        ));
    }
    if enforcement.destinations.is_empty()
        || enforcement.destinations.len() > chio_finding::MAX_ENFORCEMENT_DESTINATIONS
    {
        return Err(reject("invalid number of impairment destinations"));
    }
    let mut total = 0_u128;
    for destination in &enforcement.destinations {
        let beneficiary = parse_evm_address(
            &destination.destination,
            "finding impairment enforcement destination",
        )?;
        if beneficiary == super::Address::ZERO {
            return Err(reject(
                "impairment beneficiary must not be the zero address",
            ));
        }
        let share = scale_chio_amount_to_token_minor_units(&destination.amount, config)?;
        total = total
            .checked_add(share)
            .ok_or_else(|| reject("slash shares overflowed"))?;
    }
    if total != amount {
        return Err(reject("slash shares must sum to slash_amount"));
    }

    // A matching balance cannot qualify the allocation, even for a zero hold.
    // Never feed the legacy vault projection to the dispatch encoder.
    require_authenticated_allocation_hold(verified.bond_snapshot_body_ref())?;
    Err(SettlementError::Unsupported(
        "bond impairment requires an authenticated operator offer and qualified vault read"
            .to_owned(),
    ))
}

/// Reconstruct the exact frozen call for observation without granting
/// dispatch authority.
pub fn plan_finding_impairment_for_reconciliation(
    config: &SettlementChainConfig,
    verified: &ReconciledFindingEnforcement,
    operator_address: &str,
    vault_snapshot: &EvmBondSnapshot,
    anchor_proof: &AnchorInclusionProof,
    anchor_publisher: FindingAnchorPublisherEvidence<'_>,
) -> Result<PlannedFindingImpairmentReconciliation, SettlementError> {
    plan_finding_impairment(
        config,
        verified.verified(),
        operator_address,
        vault_snapshot,
        anchor_proof,
        anchor_publisher,
    )
    .map(|planned| PlannedFindingImpairmentReconciliation { planned })
}

impl chio_core::receipt::lineage::SignedExportPayload for FindingAnchorCheckpointPublication {
    const SCHEMA_ID: &'static str = FINDING_ANCHOR_CHECKPOINT_PUBLICATION_SCHEMA_V1;
}

#[cfg(test)]
mod tests {
    use super::*;
    use chio_core::crypto::{
        sign_wrapped_for_identity, Keypair, RoleSigner, Signature, SIGNATURE_LEN,
    };
    use chio_core::hashing::Hash;
    use chio_core::web3::anchors::CHIO_CHECKPOINT_STATEMENT_SCHEMA;
    use chio_finding::FindingAuthorityStatus;
    use std::sync::Arc;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn checkpoint_statement_digest_ignores_signature_bytes() -> TestResult {
        let key = Keypair::from_seed(&[3; 32]);
        let public = key.public_key();
        let signer = RoleSigner::new(AuthorityRole::Checkpoint, Arc::new(key));
        let mut statement = Web3CheckpointStatement {
            schema: CHIO_CHECKPOINT_STATEMENT_SCHEMA.to_owned(),
            checkpoint_seq: 4,
            batch_start_seq: 9,
            batch_end_seq: 9,
            tree_size: 1,
            merkle_root: Hash::from_bytes([1; 32]),
            issued_at: 23,
            previous_checkpoint_sha256: Some("ab".repeat(32)),
            chain_root: Some(Hash::from_bytes([2; 32])),
            signer: public.id(),
            signature: Signature::from_bytes(&[0; SIGNATURE_LEN])?,
        };
        let projection = checkpoint_statement_body(&statement);
        let sign = || {
            sign_wrapped_for_identity(
                &signer,
                &public,
                CHIO_CHECKPOINT_STATEMENT_SCHEMA,
                &projection,
            )
        };
        let (first, _) = sign()?;
        let (second, _) = sign()?;
        assert_ne!(first.signature, second.signature);
        statement.signature = first.signature;
        let mut body = serde_json::to_value(&statement)?;
        let fields = body.as_object_mut().ok_or("checkpoint must be an object")?;
        assert!(fields.remove("signature").is_some());
        let mut expected = b"chio.finding.anchor-checkpoint-statement.v2\0".to_vec();
        expected.extend_from_slice(&canonical_json_bytes(&body)?);
        let digest = checkpoint_statement_sha256(&statement)?;
        assert_eq!(digest, sha256_hex(&expected));
        statement.signature = second.signature;
        assert_eq!(digest, checkpoint_statement_sha256(&statement)?);
        statement.chain_root = None;
        assert_ne!(digest, checkpoint_statement_sha256(&statement)?);
        statement.chain_root = Some(Hash::from_bytes([2; 32]));
        statement.signer = KeyId::from_bytes([4; 32]);
        assert_ne!(digest, checkpoint_statement_sha256(&statement)?);
        Ok(())
    }

    #[test]
    fn anchor_status_requires_the_exact_enrolled_subject() -> Result<(), SettlementError> {
        struct Resolver(PublicKey);
        impl RoleKeyResolver for Resolver {
            fn resolve(&self, role: AuthorityRole, _id: &KeyId) -> Option<PublicKey> {
                assert_eq!(role, AuthorityRole::Subject);
                Some(self.0.clone())
            }
        }

        let key = Keypair::from_seed(&[3; 32]).public_key();
        let id = key.id();
        let keys = Resolver(key.clone());
        let other = Keypair::from_seed(&[4; 32]).public_key().id();
        assert!(resolve_status_subject(&other, &keys).is_err());
        let subject = resolve_status_subject(&id, &keys)?;
        assert_eq!(subject.resolve(AuthorityRole::Subject, &id), Some(key));
        assert!(subject.resolve(AuthorityRole::Subject, &other).is_none());
        assert!(subject.resolve(AuthorityRole::Checkpoint, &id).is_none());
        Ok(())
    }

    #[test]
    fn anchor_publication_from_wrong_status_authority_is_refused() -> TestResult {
        use std::cell::Cell;

        struct SubjectKeys {
            keys: [PublicKey; 2],
            resolutions: Cell<usize>,
        }
        impl RoleKeyResolver for SubjectKeys {
            fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey> {
                self.resolutions.set(self.resolutions.get() + 1);
                assert_eq!(role, AuthorityRole::Subject);
                self.keys.iter().find(|key| key.id() == *id).cloned()
            }
        }
        let first = Keypair::from_seed(&[5; 32]);
        let second = Keypair::from_seed(&[6; 32]);
        let pin = first.public_key().id();
        let keys = SubjectKeys {
            keys: [first.public_key(), second.public_key()],
            resolutions: Cell::new(0),
        };
        let trusted = RoleSigner::new(AuthorityRole::Subject, Arc::new(first));
        let other = RoleSigner::new(AuthorityRole::Subject, Arc::new(second));
        let status = SignedFindingAuthorityStatus::sign(
            FindingAuthorityStatus {
                schema: FINDING_AUTHORITY_STATUS_SCHEMA_V1.to_owned(),
                status_ref: "status".to_owned(),
                authority_id: "publisher".to_owned(),
                key: Keypair::from_seed(&[7; 32]).public_key().id(),
                key_epoch: 1,
                revoked_from: None,
                observed_at: 30,
            },
            &trusted,
        )?;
        let body = FindingAnchorCheckpointPublication {
            schema: FINDING_ANCHOR_CHECKPOINT_PUBLICATION_SCHEMA_V1.to_owned(),
            checkpoint_statement_sha256: "33".repeat(32),
            checkpoint_seq: 4,
            published_at: 23,
            observed_at: 24,
        };
        let wrong = SignedFindingAnchorCheckpointPublication::sign(body.clone(), &other)?;
        wrong.clone().verify(&keys)?;
        keys.resolutions.set(0);
        assert!(matches!(
            verify_anchor_authority_evidence(&status, &wrong, &pin, &keys),
            Err(SettlementError::Verification(detail)) if detail.contains("independent status authority")
        ));
        assert_eq!(keys.resolutions.get(), 0);
        let publication = SignedFindingAnchorCheckpointPublication::sign(body.clone(), &trusted)?;
        let verified = verify_anchor_authority_evidence(&status, &publication, &pin, &keys)?;
        assert_eq!(verified.body(), &body);
        assert_eq!(keys.resolutions.get(), 1);
        Ok(())
    }
}
