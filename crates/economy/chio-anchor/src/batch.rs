use chio_core::canonical_json_bytes;
use chio_core::crypto::{sign_wrapped, verify_wrapped, KeyId, PublicKey, Signature, Signer};
use chio_core::hashing::Hash;
use chio_core::merkle::{leaf_hash, MerkleProof, MerkleTree};
use chio_core::signed_artifact::CHIO_ANCHOR_BATCH_V1_SCHEMA;
use serde::{Deserialize, Serialize};

use crate::witness::{
    evaluate_witness_policy, evaluate_witness_policy_with_verifier, AnchorWitnessClient,
    VerifiedWitnessCache, WitnessPolicy, WitnessPolicyError, WitnessState,
};
use crate::AnchorError;

/// Public witness lane for an anchor batch root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnchorBatchWitnessKind {
    Rekor,
    Ots,
    SolanaMemo,
}

/// Public-witness descriptor bound into the signed batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AnchorBatchWitness {
    pub kind: AnchorBatchWitnessKind,
    pub witness_id: String,
    pub root: Hash,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_at: Option<u64>,
}

/// Per-element Merkle inclusion proof for a batch member.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AnchorBatchInclusion {
    pub checkpoint_id: String,
    pub leaf_hash: Hash,
    pub proof: MerkleProof,
}

/// Signed anchor-batch body. Per-receipt local signatures remain authoritative.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AnchorBatchBody {
    pub schema: String,
    pub tree_root: Hash,
    pub checkpoint_ids: Vec<String>,
    pub inclusions: Vec<AnchorBatchInclusion>,
    pub witness: AnchorBatchWitness,
    pub issued_at: u64,
    /// Key id of the batch signer. The verifier compares it with the key it
    /// pinned before any signature check.
    pub signer: KeyId,
    /// Required on the wire and always serialized. The body signature
    /// covers the canonical bytes including `witnessState`, so every
    /// signer emits it explicitly and a body without it is refused.
    pub witness_state: WitnessState,
}

/// Signed anchor batch artifact.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AnchorBatch {
    pub body: AnchorBatchBody,
    pub signature: Signature,
}

impl AnchorBatch {
    pub fn sign(body: AnchorBatchBody, signer: &dyn Signer) -> Result<Self, AnchorError> {
        validate_anchor_batch_body(&body)?;
        let selected = signer
            .public_key()
            .map_err(|error| AnchorError::Serialization(error.to_string()))?;
        if selected.id() != body.signer {
            return Err(AnchorError::SignerUntrusted(selected.id().to_hex()));
        }
        let (outcome, _) = sign_wrapped(signer, CHIO_ANCHOR_BATCH_V1_SCHEMA, &body)
            .map_err(|error| AnchorError::Serialization(error.to_string()))?;
        if outcome.public_key != selected {
            return Err(AnchorError::SignerUntrusted(
                outcome.public_key.id().to_hex(),
            ));
        }
        Ok(Self {
            body,
            signature: outcome.signature,
        })
    }

    /// Verify the signature under `pinned`, the batch signer key from the
    /// caller's configuration. A batch naming any other signer is refused
    /// before the signature is checked.
    pub fn verify_signature(&self, pinned: &PublicKey) -> Result<bool, AnchorError> {
        if self.body.signer != pinned.id() {
            return Err(AnchorError::SignerUntrusted(self.body.signer.to_hex()));
        }
        validate_anchor_batch_body(&self.body)?;
        match verify_wrapped(
            pinned,
            CHIO_ANCHOR_BATCH_V1_SCHEMA,
            &self.body,
            &self.signature,
        ) {
            Ok(()) => Ok(true),
            Err(chio_core::Error::SignatureRejected) => Ok(false),
            Err(error) => Err(AnchorError::Verification(error.to_string())),
        }
    }
}

/// Build a signed `chio.anchor_batch.v1` from checkpoint IDs.
pub fn build_anchor_batch(
    checkpoint_ids: Vec<String>,
    witness: AnchorBatchWitness,
    issued_at: u64,
    signer: &dyn Signer,
) -> Result<AnchorBatch, AnchorError> {
    let started_at = std::time::Instant::now();
    let result = (|| {
        let signer_id = signer
            .public_key()
            .map_err(|error| AnchorError::Serialization(error.to_string()))?
            .id();
        let body = build_anchor_batch_body(checkpoint_ids, witness, issued_at, signer_id)?;
        AnchorBatch::sign(body, signer)
    })();
    let elapsed_nanos = u64::try_from(started_at.elapsed().as_nanos()).unwrap_or(u64::MAX);
    let outcome = if result.is_ok() {
        crate::metrics::ANCHOR_OUTCOME_SUCCESS
    } else {
        crate::metrics::ANCHOR_OUTCOME_ERROR
    };
    crate::metrics::observe_anchor_round_latency_nanos(outcome, elapsed_nanos);
    result
}

/// Build an unsigned anchor-batch body and all inclusion proofs.
pub fn build_anchor_batch_body(
    checkpoint_ids: Vec<String>,
    mut witness: AnchorBatchWitness,
    issued_at: u64,
    signer: KeyId,
) -> Result<AnchorBatchBody, AnchorError> {
    if checkpoint_ids.is_empty() {
        return Err(AnchorError::InvalidInput(
            "anchor batch requires at least one checkpoint ID".to_string(),
        ));
    }
    let leaves = checkpoint_ids
        .iter()
        .map(canonical_json_bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| AnchorError::Serialization(error.to_string()))?;
    let tree = MerkleTree::from_leaves(&leaves)
        .map_err(|error| AnchorError::Verification(error.to_string()))?;
    let tree_root = tree.root();
    witness.root = tree_root;
    let mut inclusions = Vec::with_capacity(checkpoint_ids.len());
    for (index, checkpoint_id) in checkpoint_ids.iter().enumerate() {
        let proof = tree
            .inclusion_proof(index)
            .map_err(|error| AnchorError::Verification(error.to_string()))?;
        inclusions.push(AnchorBatchInclusion {
            checkpoint_id: checkpoint_id.clone(),
            leaf_hash: leaf_hash(&leaves[index]),
            proof,
        });
    }
    Ok(AnchorBatchBody {
        schema: CHIO_ANCHOR_BATCH_V1_SCHEMA.to_string(),
        tree_root,
        checkpoint_ids,
        inclusions,
        witness,
        issued_at,
        signer,
        witness_state: WitnessState::Pending,
    })
}

/// Verify the batch root, inclusion proofs, witness binding, and signature
/// under `pinned`, the batch signer key from the caller's configuration.
pub fn verify_anchor_batch(batch: &AnchorBatch, pinned: &PublicKey) -> Result<(), AnchorError> {
    if !batch.verify_signature(pinned)? {
        return Err(AnchorError::Verification(
            "anchor batch signature verification failed".to_string(),
        ));
    }
    Ok(())
}

/// Verify the batch and apply [`WitnessPolicy`] using `now` (UNIX
/// seconds) as the wall clock. This sync entry point does NOT call out
/// to the witness lane and has no verifier-owned stale cache.
///
/// When `policy.require_public_witness=true`, this function fails
/// closed at the entry with [`AnchorError::SyncRouteRequiresAdvisoryPolicy`]
/// before any structural verification runs. Per PROTOCOL.md section
/// through [`verify_anchor_batch_with_witness_policy_async`] so that
/// [`AnchorWitnessClient::verify_inclusion`] runs and the verifier-owned
/// stale cache is consulted. The runtime gate at this entry point is
/// `scripts/check-anchor-batch-async-witness.sh` lint is best-effort
/// fast feedback only.
///
/// Advisory mode (`require_public_witness=false`) remains available
/// for callers that intentionally treat witness state as non-binding.
pub fn verify_anchor_batch_with_witness_policy(
    batch: &AnchorBatch,
    pinned: &PublicKey,
    policy: &WitnessPolicy,
    now: i64,
) -> Result<(), AnchorError> {
    // Reject the sync route under `require_public_witness` before any
    // structural work, so the PROTOCOL.md (section 980-993) routing rule
    // is enforced at the entry point rather than relying on the per-state
    // table inside `evaluate_witness_policy` to fail closed by happenstance.
    if policy.require_public_witness {
        return Err(AnchorError::SyncRouteRequiresAdvisoryPolicy);
    }
    verify_anchor_batch(batch, pinned)?;
    evaluate_witness_policy(batch, &batch.body.witness_state, policy, now)
        .map_err(witness_policy_to_anchor_error)
}

/// Verify the batch and apply [`WitnessPolicy`] WITH live
/// witness-lane verification when `require_public_witness=true`.
///
/// `previously_verified_witnesses`: verifier-owned cache from
/// recomputed `batch_body_hash` (witness-state-excluded) to the
/// verifier's own successful `verify_inclusion` timestamp. Used for
/// `Stale` admission when the lane is currently down. Binding to the
/// batch body hash and verifier timestamp, not the receipt id or
/// producer-signed `last_verified`, prevents replay and fabricated
/// freshness.
pub async fn verify_anchor_batch_with_witness_policy_async(
    batch: &AnchorBatch,
    pinned: &PublicKey,
    policy: &WitnessPolicy,
    now: i64,
    client: Option<&dyn AnchorWitnessClient>,
    previously_verified_witnesses: &VerifiedWitnessCache,
) -> Result<(), AnchorError> {
    verify_anchor_batch(batch, pinned)?;
    evaluate_witness_policy_with_verifier(
        batch,
        &batch.body.witness_state,
        policy,
        now,
        client,
        previously_verified_witnesses,
    )
    .await
    .map_err(witness_policy_to_anchor_error)
}

fn witness_policy_to_anchor_error(error: WitnessPolicyError) -> AnchorError {
    AnchorError::Verification(format!("witness policy violation: {error}"))
}

fn validate_anchor_batch_body(body: &AnchorBatchBody) -> Result<(), AnchorError> {
    if body.schema != CHIO_ANCHOR_BATCH_V1_SCHEMA {
        return Err(AnchorError::Verification(format!(
            "unsupported anchor batch schema: {}",
            body.schema
        )));
    }
    if body.checkpoint_ids.is_empty() {
        return Err(AnchorError::Verification(
            "anchor batch checkpoint_ids must not be empty".to_string(),
        ));
    }
    if body.checkpoint_ids.len() != body.inclusions.len() {
        return Err(AnchorError::Verification(
            "anchor batch checkpoint_ids and inclusions length mismatch".to_string(),
        ));
    }
    if body.witness.root != body.tree_root {
        return Err(AnchorError::Verification(
            "anchor batch witness root does not match tree_root".to_string(),
        ));
    }
    let leaves = body
        .checkpoint_ids
        .iter()
        .map(canonical_json_bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| AnchorError::Serialization(error.to_string()))?;
    let tree = MerkleTree::from_leaves(&leaves)
        .map_err(|error| AnchorError::Verification(error.to_string()))?;
    if tree.root() != body.tree_root {
        return Err(AnchorError::Verification(
            "anchor batch forged tree_root".to_string(),
        ));
    }
    for (index, inclusion) in body.inclusions.iter().enumerate() {
        if inclusion.checkpoint_id != body.checkpoint_ids[index] {
            return Err(AnchorError::Verification(
                "anchor batch inclusion order does not match checkpoint_ids".to_string(),
            ));
        }
        let expected_leaf = leaf_hash(&leaves[index]);
        if inclusion.leaf_hash != expected_leaf {
            return Err(AnchorError::Verification(
                "anchor batch inclusion leaf hash mismatch".to_string(),
            ));
        }
        if !inclusion
            .proof
            .verify_hash(inclusion.leaf_hash, &body.tree_root)
        {
            return Err(AnchorError::Verification(
                "anchor batch inclusion proof verification failed".to_string(),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use chio_core::crypto::Keypair;

    #[test]
    fn anchor_batch_roundtrip_and_negative_roots() {
        let kp = Keypair::generate();
        let checkpoint_ids = vec![
            "checkpoint-a".to_string(),
            "checkpoint-b".to_string(),
            "checkpoint-c".to_string(),
        ];
        let placeholder_witness = AnchorBatchWitness {
            kind: AnchorBatchWitnessKind::Rekor,
            witness_id: "rekor:uuid".to_string(),
            root: Hash::zero(),
            observed_at: Some(1710000000),
        };
        let body = build_anchor_batch_body(
            checkpoint_ids,
            placeholder_witness,
            1710000000,
            kp.public_key().id(),
        )
        .unwrap();
        let batch = AnchorBatch::sign(body, &kp).unwrap();
        verify_anchor_batch(&batch, &kp.public_key()).unwrap();

        let mut forged = batch.clone();
        forged.body.tree_root = Hash::zero();
        assert!(verify_anchor_batch(&forged, &kp.public_key()).is_err());

        let mut misordered = batch.clone();
        misordered.body.inclusions.swap(0, 1);
        assert!(verify_anchor_batch(&misordered, &kp.public_key()).is_err());

        let mut impersonated = batch.clone();
        impersonated.body.witness.root = Hash::zero();
        assert!(verify_anchor_batch(&impersonated, &kp.public_key()).is_err());

        // A valid batch from a signer the verifier did not pin is refused
        // before its signature is checked.
        let other = Keypair::generate();
        assert!(matches!(
            verify_anchor_batch(&batch, &other.public_key()),
            Err(AnchorError::SignerUntrusted(_))
        ));
    }

    #[test]
    fn anchor_batch_body_without_witness_state_is_refused() {
        let kp = Keypair::generate();
        let witness = AnchorBatchWitness {
            kind: AnchorBatchWitnessKind::Rekor,
            witness_id: "rekor:uuid".to_string(),
            root: Hash::zero(),
            observed_at: Some(1710000000),
        };
        let body = build_anchor_batch_body(
            vec!["checkpoint-a".to_string()],
            witness,
            1710000000,
            kp.public_key().id(),
        )
        .unwrap();
        let batch = AnchorBatch::sign(body, &kp).unwrap();
        let mut value = serde_json::to_value(&batch).unwrap();
        let removed = value
            .get_mut("body")
            .and_then(serde_json::Value::as_object_mut)
            .and_then(|body| body.remove("witnessState"));
        assert_eq!(removed, Some(serde_json::json!({"kind": "pending"})));

        let error = serde_json::from_value::<AnchorBatch>(value).unwrap_err();
        assert_eq!(error.to_string(), "missing field `witnessState`");
    }
}
