use serde::{Deserialize, Deserializer, Serialize};

pub use chio_core_types::oracle::OracleConversionEvidence;

use crate::canonical::{canonical_json_bytes, JsonObject};
use crate::crypto::{
    ensure_schema_role, verify_wrapped, AuthorityRole, KeyId, RoleKeyResolver, Signature,
};
use crate::error::Web3ContractError;
use crate::hashing::Hash;
use crate::identity::{
    validate_web3_identity_binding, verify_web3_identity_binding, SignedWeb3IdentityBinding,
    Web3KeyBindingPurpose,
};
use crate::merkle::{leaf_hash, MerkleProof};
use crate::receipt::body::{ChioReceipt, CHIO_RECEIPT_SCHEMA};
use crate::validation::{ensure_non_empty, evm_addresses_match};

pub const CHIO_CHECKPOINT_STATEMENT_SCHEMA: &str = "chio.checkpoint_statement.v1";
pub const CHIO_ANCHOR_INCLUSION_PROOF_SCHEMA: &str = "chio.anchor-inclusion-proof.v1";
pub const CHIO_ORACLE_CONVERSION_EVIDENCE_SCHEMA: &str = "chio.oracle-conversion-evidence.v1";
pub const CHIO_LINK_ORACLE_AUTHORITY: &str = "chio_link_runtime_v1";
pub const CHIO_ANCHOR_CONTROL_STATE_SCHEMA: &str = "chio.anchor.control-state.v1";
pub const CHIO_ANCHOR_CONTROL_TRACE_SCHEMA: &str = "chio.anchor.control-trace.v1";

fn deserialize_non_null_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    match Option::<T>::deserialize(deserializer)? {
        Some(value) => Ok(Some(value)),
        None => Err(<D::Error as serde::de::Error>::custom(
            "explicit null is not permitted; omit the optional field",
        )),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Web3ReceiptInclusion {
    pub checkpoint_seq: u64,
    pub merkle_root: Hash,
    pub proof: MerkleProof,
}

#[derive(Debug, Clone, Serialize)]
pub struct Web3CheckpointStatement {
    pub schema: String,
    pub checkpoint_seq: u64,
    pub batch_start_seq: u64,
    pub batch_end_seq: u64,
    pub tree_size: u64,
    pub merkle_root: Hash,
    pub issued_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_checkpoint_sha256: Option<String>,
    /// Checkpoint-chain commitment carried by the signed kernel body; must
    /// round-trip losslessly or the reconstructed body fails signature
    /// verification.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chain_root: Option<Hash>,
    pub signer: KeyId,
    pub signature: Signature,
}

impl<'de> Deserialize<'de> for Web3CheckpointStatement {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            schema: String,
            checkpoint_seq: u64,
            batch_start_seq: u64,
            batch_end_seq: u64,
            tree_size: u64,
            merkle_root: Hash,
            issued_at: u64,
            #[serde(default, deserialize_with = "deserialize_non_null_option")]
            previous_checkpoint_sha256: Option<String>,
            #[serde(default, deserialize_with = "deserialize_non_null_option")]
            chain_root: Option<Hash>,
            signer: KeyId,
            signature: Signature,
        }

        let JsonObject(wire) = JsonObject::<Wire>::deserialize(deserializer)?;
        Ok(Self {
            schema: wire.schema,
            checkpoint_seq: wire.checkpoint_seq,
            batch_start_seq: wire.batch_start_seq,
            batch_end_seq: wire.batch_end_seq,
            tree_size: wire.tree_size,
            merkle_root: wire.merkle_root,
            issued_at: wire.issued_at,
            previous_checkpoint_sha256: wire.previous_checkpoint_sha256,
            chain_root: wire.chain_root,
            signer: wire.signer,
            signature: wire.signature,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Web3ChainAnchorRecord {
    pub chain_id: String,
    pub contract_address: String,
    pub operator_address: String,
    pub tx_hash: String,
    pub block_number: u64,
    pub block_hash: String,
    pub operator_key_id: KeyId,
    pub operator_epoch: u64,
    pub anchored_merkle_root: Hash,
    pub anchored_checkpoint_seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Web3BitcoinAnchor {
    pub method: String,
    pub ots_proof_b64: String,
    pub bitcoin_block_height: u64,
    pub bitcoin_block_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Web3SuperRootInclusion {
    pub super_root: Hash,
    pub proof: MerkleProof,
    pub aggregated_checkpoint_start: u64,
    pub aggregated_checkpoint_end: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnchorInclusionProof {
    pub schema: String,
    pub receipt: ChioReceipt,
    pub receipt_inclusion: Web3ReceiptInclusion,
    pub checkpoint_statement: Web3CheckpointStatement,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_non_null_option"
    )]
    pub chain_anchor: Option<Web3ChainAnchorRecord>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_non_null_option"
    )]
    pub bitcoin_anchor: Option<Web3BitcoinAnchor>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_non_null_option"
    )]
    pub super_root_inclusion: Option<Web3SuperRootInclusion>,
    pub key_binding_certificate: SignedWeb3IdentityBinding,
}

/// Trusted role assignments for one operator. Select the complete tuple from
/// policy before inspecting the proof. A resolver alone can span many operators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Web3OperatorPins {
    pub subject: KeyId,
    pub receipt: KeyId,
    pub checkpoint: KeyId,
}

impl Web3OperatorPins {
    pub(crate) fn validate(&self) -> Result<(), Web3ContractError> {
        if self.subject == self.receipt
            || self.subject == self.checkpoint
            || self.receipt == self.checkpoint
        {
            return Err(Web3ContractError::DuplicateValue(
                "operator role key IDs must be distinct".to_string(),
            ));
        }
        if [self.subject, self.receipt, self.checkpoint].contains(&KeyId::from_bytes([0; 32])) {
            return Err(Web3ContractError::InvalidBinding(
                "operator role key IDs must be non-zero".to_string(),
            ));
        }
        Ok(())
    }

    /// Perform every operator comparison before resolving keys or verifying
    /// signatures, including when called from the enclosing settlement verifier.
    pub fn check_anchor(&self, proof: &AnchorInclusionProof) -> Result<(), Web3ContractError> {
        self.validate()?;
        if proof.key_binding_certificate.certificate.chio_key != self.subject
            || proof.receipt.signer != self.receipt
            || proof.checkpoint_statement.signer != self.checkpoint
            || proof
                .chain_anchor
                .as_ref()
                .is_some_and(|anchor| anchor.operator_key_id != self.subject)
        {
            return Err(Web3ContractError::SignerKeyMismatch);
        }
        Ok(())
    }
}

/// Check the unsigned conversion data and its arithmetic.
pub fn validate_oracle_conversion_evidence(
    evidence: &OracleConversionEvidence,
) -> Result<(), Web3ContractError> {
    if evidence.schema != CHIO_ORACLE_CONVERSION_EVIDENCE_SCHEMA {
        return Err(Web3ContractError::UnsupportedSchema(
            evidence.schema.clone(),
        ));
    }
    for field in [
        &evidence.base,
        &evidence.quote,
        &evidence.authority,
        &evidence.source,
        &evidence.feed_address,
        &evidence.original_currency,
        &evidence.grant_currency,
    ] {
        ensure_non_empty(field, "oracle_conversion_evidence.field")?;
    }
    if evidence.authority != CHIO_LINK_ORACLE_AUTHORITY {
        return Err(Web3ContractError::InvalidProof(format!(
            "oracle conversion evidence authority {} is unsupported",
            evidence.authority
        )));
    }
    if evidence.rate_denominator == 0 {
        return Err(Web3ContractError::InvalidProof(
            "oracle conversion evidence rate_denominator must be non-zero".to_string(),
        ));
    }
    if evidence.max_age_seconds == 0 {
        return Err(Web3ContractError::InvalidProof(
            "oracle conversion evidence max_age_seconds must be non-zero".to_string(),
        ));
    }
    if evidence.cache_age_seconds > evidence.max_age_seconds {
        return Err(Web3ContractError::InvalidProof(
            "oracle conversion evidence is stale".to_string(),
        ));
    }
    if evidence.original_cost_units == 0 || evidence.converted_cost_units == 0 {
        return Err(Web3ContractError::InvalidProof(
            "oracle conversion evidence cost units must be non-zero".to_string(),
        ));
    }
    if evidence.base != evidence.original_currency {
        return Err(Web3ContractError::InvalidProof(
            "oracle conversion evidence base must match original_currency".to_string(),
        ));
    }
    if evidence.quote != evidence.grant_currency {
        return Err(Web3ContractError::InvalidProof(
            "oracle conversion evidence quote must match grant_currency".to_string(),
        ));
    }
    let expected_converted_cost_units = expected_oracle_converted_cost_units(evidence)?;
    if evidence.converted_cost_units != expected_converted_cost_units {
        return Err(Web3ContractError::InvalidProof(format!(
            "oracle conversion evidence converted_cost_units must equal {expected_converted_cost_units}"
        )));
    }
    Ok(())
}

fn expected_oracle_converted_cost_units(
    evidence: &OracleConversionEvidence,
) -> Result<u64, Web3ContractError> {
    let base_minor_units = oracle_minor_units_per_unit(&evidence.original_currency)?;
    let quote_minor_units = oracle_minor_units_per_unit(&evidence.grant_currency)?;
    let numerator = u128::from(evidence.original_cost_units)
        .checked_mul(u128::from(evidence.rate_numerator))
        .and_then(|value| value.checked_mul(quote_minor_units))
        .ok_or_else(|| {
            Web3ContractError::InvalidProof(
                "oracle conversion evidence numerator overflowed".to_string(),
            )
        })?;
    let denominator = base_minor_units
        .checked_mul(u128::from(evidence.rate_denominator))
        .ok_or_else(|| {
            Web3ContractError::InvalidProof(
                "oracle conversion evidence denominator overflowed".to_string(),
            )
        })?;
    let converted = numerator.div_ceil(denominator);
    u64::try_from(converted).map_err(|_| {
        Web3ContractError::InvalidProof(
            "oracle conversion evidence converted_cost_units overflowed".to_string(),
        )
    })
}

fn oracle_minor_units_per_unit(currency: &str) -> Result<u128, Web3ContractError> {
    match currency {
        "USD" | "EUR" | "GBP" => Ok(100),
        "JPY" => Ok(1),
        "USDC" | "USDT" => Ok(1_000_000),
        "BTC" => Ok(100_000_000),
        "ETH" | "LINK" => Ok(1_000_000_000_000_000_000),
        other => Err(Web3ContractError::InvalidProof(format!(
            "oracle conversion evidence currency {other} is unsupported"
        ))),
    }
}

/// Check proof structure only. Use verify_anchor_inclusion_proof to authenticate it.
pub fn validate_anchor_inclusion_proof(
    proof: &AnchorInclusionProof,
) -> Result<(), Web3ContractError> {
    if proof.schema != CHIO_ANCHOR_INCLUSION_PROOF_SCHEMA {
        return Err(Web3ContractError::UnsupportedSchema(proof.schema.clone()));
    }
    validate_web3_identity_binding(&proof.key_binding_certificate)?;
    if !proof
        .key_binding_certificate
        .certificate
        .purpose
        .contains(&Web3KeyBindingPurpose::Anchor)
    {
        return Err(Web3ContractError::InvalidBinding(
            "anchor proof requires a binding certificate scoped to anchor".to_string(),
        ));
    }
    if proof.receipt.id.trim().is_empty() {
        return Err(Web3ContractError::MissingField(
            "anchor_inclusion.receipt.id",
        ));
    }
    if proof.receipt_inclusion.proof.tree_size == 0 {
        return Err(Web3ContractError::InvalidProof(
            "anchor inclusion proof tree_size must be non-zero".to_string(),
        ));
    }
    if proof.receipt_inclusion.proof.leaf_index >= proof.receipt_inclusion.proof.tree_size {
        return Err(Web3ContractError::InvalidProof(
            "anchor inclusion proof leaf_index exceeds tree_size".to_string(),
        ));
    }
    if proof.receipt_inclusion.checkpoint_seq != proof.checkpoint_statement.checkpoint_seq {
        return Err(Web3ContractError::InvalidProof(
            "receipt inclusion checkpoint_seq must match checkpoint statement".to_string(),
        ));
    }
    if proof.receipt_inclusion.merkle_root != proof.checkpoint_statement.merkle_root {
        return Err(Web3ContractError::InvalidProof(
            "receipt inclusion merkle_root must match checkpoint statement".to_string(),
        ));
    }
    validate_checkpoint_statement_shape(&proof.checkpoint_statement)?;
    let checkpoint_tree_size =
        usize::try_from(proof.checkpoint_statement.tree_size).map_err(|_| {
            Web3ContractError::InvalidProof(
                "checkpoint statement tree_size cannot be represented by this platform's Merkle proof index"
                    .to_string(),
            )
        })?;
    if checkpoint_tree_size != proof.receipt_inclusion.proof.tree_size {
        return Err(Web3ContractError::InvalidProof(
            "checkpoint statement tree_size must match receipt inclusion proof".to_string(),
        ));
    }
    if let Some(chain_anchor) = proof.chain_anchor.as_ref() {
        ensure_non_empty(
            &chain_anchor.chain_id,
            "anchor_inclusion.chain_anchor.chain_id",
        )?;
        ensure_non_empty(
            &chain_anchor.contract_address,
            "anchor_inclusion.chain_anchor.contract_address",
        )?;
        ensure_non_empty(
            &chain_anchor.operator_address,
            "anchor_inclusion.chain_anchor.operator_address",
        )?;
        ensure_non_empty(
            &chain_anchor.tx_hash,
            "anchor_inclusion.chain_anchor.tx_hash",
        )?;
        ensure_non_empty(
            &chain_anchor.block_hash,
            "anchor_inclusion.chain_anchor.block_hash",
        )?;
        if chain_anchor.operator_key_id == KeyId::from_bytes([0; 32]) {
            return Err(Web3ContractError::InvalidBinding(
                "chain anchor operator_key_id must not be zero".to_string(),
            ));
        }
        if chain_anchor.operator_epoch == 0 {
            return Err(Web3ContractError::InvalidBinding(
                "chain anchor operator_epoch must be non-zero".to_string(),
            ));
        }
        if chain_anchor.operator_key_id != proof.key_binding_certificate.certificate.chio_key {
            return Err(Web3ContractError::InvalidBinding(
                "chain anchor operator_key_id must match binding certificate chio_key".to_string(),
            ));
        }
        if chain_anchor.anchored_checkpoint_seq != proof.checkpoint_statement.checkpoint_seq {
            return Err(Web3ContractError::InvalidProof(
                "chain anchor checkpoint seq must match checkpoint statement".to_string(),
            ));
        }
        if chain_anchor.anchored_merkle_root != proof.checkpoint_statement.merkle_root {
            return Err(Web3ContractError::InvalidProof(
                "chain anchor root must match checkpoint statement".to_string(),
            ));
        }
        if !evm_addresses_match(
            &chain_anchor.operator_address,
            &proof.key_binding_certificate.certificate.settlement_address,
        )? {
            return Err(Web3ContractError::InvalidBinding(
                "chain anchor operator address must match settlement binding".to_string(),
            ));
        }
        if !proof
            .key_binding_certificate
            .certificate
            .chain_scope
            .iter()
            .any(|chain_id| chain_id == &chain_anchor.chain_id)
        {
            return Err(Web3ContractError::InvalidBinding(format!(
                "binding certificate does not cover anchor chain {}",
                chain_anchor.chain_id
            )));
        }
    }
    if let Some(bitcoin_anchor) = proof.bitcoin_anchor.as_ref() {
        ensure_non_empty(
            &bitcoin_anchor.method,
            "anchor_inclusion.bitcoin_anchor.method",
        )?;
        ensure_non_empty(
            &bitcoin_anchor.ots_proof_b64,
            "anchor_inclusion.bitcoin_anchor.ots_proof_b64",
        )?;
        ensure_non_empty(
            &bitcoin_anchor.bitcoin_block_hash,
            "anchor_inclusion.bitcoin_anchor.bitcoin_block_hash",
        )?;
        if proof.super_root_inclusion.is_none() {
            return Err(Web3ContractError::InvalidProof(
                "Bitcoin anchor requires super-root inclusion metadata".to_string(),
            ));
        }
    }
    if let Some(super_root) = proof.super_root_inclusion.as_ref() {
        if super_root.aggregated_checkpoint_start > super_root.aggregated_checkpoint_end {
            return Err(Web3ContractError::InvalidProof(
                "super-root inclusion checkpoint range must be ordered".to_string(),
            ));
        }
        if proof.checkpoint_statement.checkpoint_seq < super_root.aggregated_checkpoint_start
            || proof.checkpoint_statement.checkpoint_seq > super_root.aggregated_checkpoint_end
        {
            return Err(Web3ContractError::InvalidProof(
                "checkpoint statement must fall within the super-root aggregation range"
                    .to_string(),
            ));
        }
        if super_root.proof.tree_size == 0 {
            return Err(Web3ContractError::InvalidProof(
                "super-root inclusion tree_size must be non-zero".to_string(),
            ));
        }
    }
    Ok(())
}

/// Authenticate this exact statement under the configured Checkpoint key.
/// A verified statement alone establishes neither a witnessed Receipt key log
/// nor a cold seal. Those require separate, independently trusted evidence.
pub fn verify_checkpoint_statement(
    statement: &Web3CheckpointStatement,
    expected: &KeyId,
    keys: &dyn RoleKeyResolver,
) -> Result<(), Web3ContractError> {
    if statement.signer != *expected {
        return Err(Web3ContractError::SignerKeyMismatch);
    }
    validate_checkpoint_statement_shape(statement)?;
    let role = AuthorityRole::Checkpoint;
    ensure_schema_role(CHIO_CHECKPOINT_STATEMENT_SCHEMA, role)
        .map_err(|_| Web3ContractError::RoleRefused { role })?;
    let checkpoint_key = crate::resolve_role_key(keys, role, expected)?;
    let body = checkpoint_statement_body(statement);
    let verified = match verify_wrapped(
        &checkpoint_key,
        CHIO_CHECKPOINT_STATEMENT_SCHEMA,
        &body,
        &statement.signature,
    ) {
        Ok(()) => true,
        Err(chio_core_types::Error::SignatureRejected) => false,
        Err(error) => return Err(Web3ContractError::InvalidProof(error.to_string())),
    };
    if !verified {
        return Err(Web3ContractError::ProofSignatureInvalid(
            "checkpoint statement signature verification failed".to_string(),
        ));
    }
    Ok(())
}

#[derive(Serialize)]
struct Web3CheckpointChainLeaf {
    checkpoint_seq: u64,
    batch_start_seq: u64,
    batch_end_seq: u64,
    merkle_root: Hash,
}

fn checkpoint_chain_leaf_hash(
    statement: &Web3CheckpointStatement,
) -> Result<Hash, Web3ContractError> {
    let leaf = Web3CheckpointChainLeaf {
        checkpoint_seq: statement.checkpoint_seq,
        batch_start_seq: statement.batch_start_seq,
        batch_end_seq: statement.batch_end_seq,
        merkle_root: statement.merkle_root,
    };
    let bytes = canonical_json_bytes(&leaf)
        .map_err(|error| Web3ContractError::InvalidProof(error.to_string()))?;
    // Match chio-kernel-core's CHECKPOINT_CHAIN_LEAF_DOMAIN inside the RFC 6962 leaf.
    let mut preimage = b"chio.checkpoint-chain-leaf.v1\0".to_vec();
    preimage.extend_from_slice(&bytes);
    Ok(leaf_hash(&preimage))
}

pub(crate) fn validate_checkpoint_statement_shape(
    statement: &Web3CheckpointStatement,
) -> Result<(), Web3ContractError> {
    if statement.schema != CHIO_CHECKPOINT_STATEMENT_SCHEMA {
        return Err(Web3ContractError::UnsupportedSchema(
            statement.schema.clone(),
        ));
    }
    if statement.checkpoint_seq == 0 {
        return Err(Web3ContractError::InvalidProof(
            "checkpoint statement checkpoint_seq must be greater than zero".to_string(),
        ));
    }
    if statement.batch_start_seq == 0 {
        return Err(Web3ContractError::InvalidProof(
            "checkpoint statement batch_start_seq must be greater than zero".to_string(),
        ));
    }
    if statement.issued_at == 0 {
        return Err(Web3ContractError::InvalidProof(
            "checkpoint statement issued_at must be greater than zero".to_string(),
        ));
    }
    if statement
        .previous_checkpoint_sha256
        .as_deref()
        .is_some_and(|digest| !is_lowercase_sha256(digest))
    {
        return Err(Web3ContractError::InvalidProof(
            "checkpoint statement previous_checkpoint_sha256 must be 64 lowercase hex characters"
                .to_string(),
        ));
    }
    if statement.batch_start_seq > statement.batch_end_seq {
        return Err(Web3ContractError::InvalidProof(
            "checkpoint statement batch_start_seq must be <= batch_end_seq".to_string(),
        ));
    }
    if statement.tree_size == 0 {
        return Err(Web3ContractError::InvalidProof(
            "checkpoint statement tree_size must be non-zero".to_string(),
        ));
    }
    let covered_entries = statement
        .batch_end_seq
        .checked_sub(statement.batch_start_seq)
        .and_then(|count| count.checked_add(1))
        .ok_or_else(|| {
            Web3ContractError::InvalidProof(format!(
                "invalid checkpoint statement entry range {}-{}",
                statement.batch_start_seq, statement.batch_end_seq
            ))
        })?;
    if statement.tree_size != covered_entries {
        return Err(Web3ContractError::InvalidProof(format!(
            "checkpoint statement tree_size {} does not match covered entry count {covered_entries}",
            statement.tree_size
        )));
    }
    if statement.checkpoint_seq == 1 {
        let Some(chain_root) = statement.chain_root else {
            return Err(Web3ContractError::InvalidProof(
                "checkpoint 1 must carry chain_root".to_string(),
            ));
        };
        let expected = checkpoint_chain_leaf_hash(statement)?;
        if chain_root != expected {
            return Err(Web3ContractError::InvalidProof(
                "chain_root of the first checkpoint does not commit its own chain leaf".to_string(),
            ));
        }
    }
    Ok(())
}

fn is_lowercase_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Verify the signed receipt, its inclusion, and the operator's two other
/// signatures against one trusted role assignment. This check supplies no
/// witnessed key-log, archival seal or on-chain finality evidence.
pub fn verify_anchor_inclusion_proof(
    proof: &AnchorInclusionProof,
    expected_operator: &Web3OperatorPins,
    keys: &dyn RoleKeyResolver,
) -> Result<(), Web3ContractError> {
    expected_operator.check_anchor(proof)?;
    validate_anchor_inclusion_proof(proof)?;
    verify_web3_identity_binding(
        &proof.key_binding_certificate,
        &expected_operator.subject,
        keys,
    )?;
    verify_checkpoint_statement(
        &proof.checkpoint_statement,
        &expected_operator.checkpoint,
        keys,
    )?;

    // The receipt's optional subject identifies the effective capability user.
    // The issuing operator's independent Receipt key authenticates this record.
    let role = AuthorityRole::Receipt;
    ensure_schema_role(CHIO_RECEIPT_SCHEMA, role)
        .map_err(|_| Web3ContractError::RoleRefused { role })?;
    let receipt_key = crate::resolve_role_key(keys, role, &expected_operator.receipt)?;
    let receipt_verified = proof
        .receipt
        .verify_signature(&receipt_key)
        .map_err(|error| Web3ContractError::InvalidProof(error.to_string()))?;
    if !receipt_verified {
        return Err(Web3ContractError::ProofSignatureInvalid(
            "receipt signature verification failed".to_string(),
        ));
    }

    // A batch commits to the exact signed receipt, including the signature.
    let receipt_bytes = canonical_json_bytes(&proof.receipt)
        .map_err(|error| Web3ContractError::InvalidProof(error.to_string()))?;
    let receipt_leaf = leaf_hash(&receipt_bytes);
    if !proof
        .receipt_inclusion
        .proof
        .verify_hash(receipt_leaf, &proof.receipt_inclusion.merkle_root)
    {
        return Err(Web3ContractError::InvalidProof(
            "receipt inclusion Merkle proof verification failed".to_string(),
        ));
    }
    if let Some(super_root) = proof.super_root_inclusion.as_ref() {
        if !super_root
            .proof
            .verify_hash(proof.receipt_inclusion.merkle_root, &super_root.super_root)
        {
            return Err(Web3ContractError::InvalidProof(
                "super-root inclusion verification failed".to_string(),
            ));
        }
    }
    Ok(())
}

/// Canonical signed fields projected from a checkpoint statement.
/// Projection alone establishes neither signature validity nor signer trust.
#[derive(Debug, Clone, Serialize)]
pub struct Web3CheckpointStatementBody {
    schema: String,
    checkpoint_seq: u64,
    batch_start_seq: u64,
    batch_end_seq: u64,
    tree_size: u64,
    merkle_root: Hash,
    issued_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous_checkpoint_sha256: Option<String>,
    signer: KeyId,
    // Include every signed field of Web3CheckpointStatement except the signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    chain_root: Option<Hash>,
}

/// Prepare the exact checkpoint body for independent signature verification.
pub fn checkpoint_statement_body(
    statement: &Web3CheckpointStatement,
) -> Web3CheckpointStatementBody {
    Web3CheckpointStatementBody {
        schema: statement.schema.clone(),
        checkpoint_seq: statement.checkpoint_seq,
        batch_start_seq: statement.batch_start_seq,
        batch_end_seq: statement.batch_end_seq,
        tree_size: statement.tree_size,
        merkle_root: statement.merkle_root,
        issued_at: statement.issued_at,
        previous_checkpoint_sha256: statement.previous_checkpoint_sha256.clone(),
        signer: statement.signer,
        chain_root: statement.chain_root,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{fixture_keys, operator_pins, sample_anchor_inclusion_proof};
    use chio_test_support::duplicate_keys::assert_repeated_member_refused;
    use serde_json::json;

    #[test]
    fn signed_checkpoint_requires_a_closed_object() -> Result<(), Box<dyn std::error::Error>> {
        let proof = sample_anchor_inclusion_proof();
        let wire = serde_json::to_string(&proof)?;
        let decoded: AnchorInclusionProof = serde_json::from_str(&wire)?;
        assert_eq!(serde_json::to_string(&decoded)?, wire);
        verify_anchor_inclusion_proof(&decoded, &operator_pins(), &fixture_keys())?;

        let body_leaf = leaf_hash(&canonical_json_bytes(&decoded.receipt.body())?);
        let inclusion = &decoded.receipt_inclusion;
        assert!(!inclusion
            .proof
            .verify_hash(body_leaf, &inclusion.merkle_root));

        let mut statement = proof.checkpoint_statement;
        assert_repeated_member_refused::<AnchorInclusionProof>(
            &wire,
            &serde_json::to_string(&statement)?,
        );
        // Populate both optionals so neither an explicit null nor a missing
        // element could account for rejection of this positional record.
        statement.previous_checkpoint_sha256 = Some("a".repeat(64));
        statement.chain_root = Some(statement.merkle_root);
        let populated = serde_json::to_string(&statement)?;
        let round_trip: Web3CheckpointStatement = serde_json::from_str(&populated)?;
        assert_eq!(serde_json::to_string(&round_trip)?, populated);
        let positional = json!([
            statement.schema,
            statement.checkpoint_seq,
            statement.batch_start_seq,
            statement.batch_end_seq,
            statement.tree_size,
            statement.merkle_root,
            statement.issued_at,
            statement.previous_checkpoint_sha256,
            statement.chain_root,
            statement.signer,
            statement.signature
        ]);
        assert!(serde_json::from_value::<Web3CheckpointStatement>(positional).is_err());
        let mut extra = serde_json::to_value(&statement)?;
        let Some(fields) = extra.as_object_mut() else {
            return Err("checkpoint must serialize as an object".into());
        };
        fields.insert("extra".to_string(), serde_json::Value::Null);
        assert!(serde_json::from_value::<Web3CheckpointStatement>(extra).is_err());
        Ok(())
    }

    #[test]
    fn first_checkpoint_uses_the_chain_leaf_domain() -> Result<(), Box<dyn std::error::Error>> {
        let mut statement = sample_anchor_inclusion_proof().checkpoint_statement;
        statement.checkpoint_seq = 1;
        let leaf = canonical_json_bytes(&json!({
            "checkpoint_seq": 1,
            "batch_start_seq": statement.batch_start_seq,
            "batch_end_seq": statement.batch_end_seq,
            "merkle_root": statement.merkle_root,
        }))?;
        statement.chain_root = Some(leaf_hash(&leaf));
        assert!(matches!(
            validate_checkpoint_statement_shape(&statement),
            Err(Web3ContractError::InvalidProof(message)) if message.contains("chain leaf")
        ));
        let mut preimage = b"chio.checkpoint-chain-leaf.v1".to_vec();
        preimage.push(0);
        preimage.extend_from_slice(&leaf);
        statement.chain_root = Some(leaf_hash(&preimage));
        validate_checkpoint_statement_shape(&statement)?;
        Ok(())
    }
}
