use chio_core::receipt::checkpoint::CheckpointTransparencySummary;
use chio_core::web3::anchors::{
    verify_anchor_inclusion_proof, AnchorInclusionProof, CHIO_ANCHOR_INCLUSION_PROOF_SCHEMA,
};
use chio_core::PublicKey;
use chio_kernel_core::evidence_verify::describe_checkpoint_equivocation;
use serde::{Deserialize, Deserializer, Serialize};

use crate::{
    verify_bitcoin_anchor_for_proof, verify_solana_anchor, AnchorError, SolanaMemoAnchorRecord,
};

pub const CHIO_ANCHOR_PROOF_BUNDLE_SCHEMA: &str = "chio.anchor-proof-bundle.v1";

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnchorLaneKind {
    EvmPrimary,
    BitcoinOts,
    SolanaMemo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnchorProofBundle {
    pub schema: String,
    pub primary_proof: AnchorInclusionProof,
    pub secondary_lanes: Vec<AnchorLaneKind>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_non_null_option"
    )]
    pub solana_anchor: Option<SolanaMemoAnchorRecord>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_non_null_option"
    )]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnchorVerificationLane {
    pub lane: AnchorLaneKind,
    pub verified: bool,
    /// True only when the lane was checked against chain state read by the
    /// verifier. `verify_proof_bundle` reads no chain, so it sets this false
    /// on every lane.
    pub chain_state_checked: bool,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnchorVerificationReport {
    /// True means the bundle is signed by a pinned kernel key and is
    /// internally consistent; it says nothing about chain state or finality.
    pub verified: bool,
    pub lanes: Vec<AnchorVerificationLane>,
}

/// Verify an anchor proof bundle under the caller's trusted kernel keys.
///
/// `trusted_kernel_keys` comes from the verifier's own configuration, never
/// from the bundle. An empty set refuses every bundle before the bundle is
/// read. The receipt, checkpoint statement and binding certificate must all
/// name one key from the set; that pin is checked before any signature is
/// verified. No lane is checked against chain state.
pub fn verify_proof_bundle(
    bundle: &AnchorProofBundle,
    trusted_kernel_keys: &[PublicKey],
) -> Result<AnchorVerificationReport, AnchorError> {
    if trusted_kernel_keys.is_empty() {
        return Err(AnchorError::TrustedSignersUnconfigured);
    }
    if bundle.schema != CHIO_ANCHOR_PROOF_BUNDLE_SCHEMA {
        return Err(AnchorError::Verification(format!(
            "unsupported bundle schema {}",
            bundle.schema
        )));
    }
    if bundle.primary_proof.schema != CHIO_ANCHOR_INCLUSION_PROOF_SCHEMA {
        return Err(AnchorError::Verification(format!(
            "bundle schema {} requires primary proof schema {}",
            bundle.schema, CHIO_ANCHOR_INCLUSION_PROOF_SCHEMA
        )));
    }
    if bundle.secondary_lanes.is_empty() {
        return Err(AnchorError::Verification(
            "proof bundle must declare at least one lane".to_string(),
        ));
    }
    if bundle.secondary_lanes.contains(&AnchorLaneKind::EvmPrimary) {
        return Err(AnchorError::Verification(
            "proof bundle secondary lanes must not declare the primary EVM lane".to_string(),
        ));
    }

    // The report claims the EVM primary lane is verified, so the bundle must
    // carry the on-chain anchor record that claim rests on. Without it the
    // bundle proves checkpoint inclusion and nothing about any chain.
    if bundle.primary_proof.chain_anchor.is_none() {
        return Err(AnchorError::Verification(
            "proof bundle must carry primary_proof.chain_anchor for the EVM primary lane"
                .to_string(),
        ));
    }

    ensure_pinned_kernel_signer(bundle, trusted_kernel_keys)?;

    let mut lanes = Vec::new();
    verify_anchor_inclusion_proof(&bundle.primary_proof)
        .map_err(|error| AnchorError::Verification(error.to_string()))?;
    lanes.push(AnchorVerificationLane {
        lane: AnchorLaneKind::EvmPrimary,
        verified: true,
        chain_state_checked: false,
        note: "receipt, checkpoint statement and binding are signed by a trusted kernel key and agree with the carried chain record; the chain was not read".to_string(),
    });

    if bundle.primary_proof.bitcoin_anchor.is_some() {
        if !bundle.secondary_lanes.contains(&AnchorLaneKind::BitcoinOts) {
            return Err(AnchorError::Verification(
                "bundle includes Bitcoin anchor data but does not declare the Bitcoin OTS lane"
                    .to_string(),
            ));
        }
        let inspection = verify_bitcoin_anchor_for_proof(&bundle.primary_proof)?;
        // The `is_some()` guard above already proved bitcoin_anchor is
        // present, so the `.as_ref()` map is the live branch in
        // practice; the inspection-derived fallback exists only so this
        // expression is total without panicking on direct indexing.
        let bitcoin_height = match bundle
            .primary_proof
            .bitcoin_anchor
            .as_ref()
            .map(|anchor| anchor.bitcoin_block_height)
        {
            Some(height) => height,
            None => match inspection.bitcoin_attestation_heights.first().copied() {
                Some(height) => height,
                None => {
                    return Err(AnchorError::Verification(
                        "OTS proof has no Bitcoin attestation height to record".to_string(),
                    ));
                }
            },
        };
        lanes.push(AnchorVerificationLane {
            lane: AnchorLaneKind::BitcoinOts,
            verified: true,
            chain_state_checked: false,
            note: format!(
                "secondary Bitcoin OTS linkage commits to the Chio super-root digest and attests block {}",
                bitcoin_height
            ),
        });
    } else if bundle.secondary_lanes.contains(&AnchorLaneKind::BitcoinOts) {
        return Err(AnchorError::Verification(
            "bundle declares Bitcoin OTS lane but the primary proof lacks bitcoin anchor data"
                .to_string(),
        ));
    }

    if let Some(solana) = bundle.solana_anchor.as_ref() {
        if !bundle.secondary_lanes.contains(&AnchorLaneKind::SolanaMemo) {
            return Err(AnchorError::Verification(
                "bundle includes Solana anchor data but does not declare the Solana memo lane"
                    .to_string(),
            ));
        }
        verify_solana_anchor(&bundle.primary_proof, solana)?;
        lanes.push(AnchorVerificationLane {
            lane: AnchorLaneKind::SolanaMemo,
            verified: true,
            chain_state_checked: false,
            note: "secondary Solana memo anchor matches the canonical checkpoint payload"
                .to_string(),
        });
    } else if bundle.secondary_lanes.contains(&AnchorLaneKind::SolanaMemo) {
        return Err(AnchorError::Verification(
            "bundle declares Solana lane but does not include a Solana anchor record".to_string(),
        ));
    }

    Ok(AnchorVerificationReport {
        verified: true,
        lanes,
    })
}

/// The receipt's kernel key must be in the trusted set, and the checkpoint
/// statement and binding certificate must name that same key. Runs before
/// any signature in the bundle is verified.
fn ensure_pinned_kernel_signer(
    bundle: &AnchorProofBundle,
    trusted_kernel_keys: &[PublicKey],
) -> Result<(), AnchorError> {
    let proof = &bundle.primary_proof;
    let signer = &proof.receipt.kernel_key;
    if !trusted_kernel_keys.contains(signer) {
        return Err(AnchorError::SignerUntrusted(signer.to_hex()));
    }
    let checkpoint_key = &proof.checkpoint_statement.kernel_key;
    if checkpoint_key != signer {
        return Err(AnchorError::SignerUntrusted(checkpoint_key.to_hex()));
    }
    let binding_key = &proof.key_binding_certificate.certificate.chio_public_key;
    if binding_key != signer {
        return Err(AnchorError::SignerUntrusted(binding_key.to_hex()));
    }
    Ok(())
}

pub fn verify_checkpoint_publication_records(
    transparency: &CheckpointTransparencySummary,
) -> Result<(), AnchorError> {
    if let Some(equivocation) = transparency.equivocations.first() {
        return Err(AnchorError::Verification(format!(
            "checkpoint publication conflict detected: {}",
            describe_checkpoint_equivocation(equivocation)
        )));
    }

    for publication in &transparency.publications {
        if let Some(binding) = publication.trust_anchor_binding.as_ref() {
            binding
                .validate()
                .map_err(|error| AnchorError::Verification(error.to_string()))?;
            continue;
        }

        let has_successor_witness = transparency.witnesses.iter().any(|witness| {
            witness.log_id == publication.log_id
                && witness.checkpoint_seq == publication.checkpoint_seq
        });
        if !has_successor_witness {
            return Err(AnchorError::Verification(format!(
                "checkpoint publication {} requires a trust-anchor binding or successor witness",
                publication.checkpoint_seq
            )));
        }
    }

    Ok(())
}
