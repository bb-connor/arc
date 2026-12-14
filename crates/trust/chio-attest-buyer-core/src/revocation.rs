use std::collections::BTreeSet;

use chio_core_types::crypto::{KeyId, RoleKeyResolver};
use chio_core_types::receipt::lineage::SignedExportEnvelope;
use serde::{Deserialize, Serialize};

use crate::error::ChioPackageError;
use crate::validation::{validate_sha256_hex, validate_trust_field};

pub const REVOCATION_CHECKPOINT_SCHEMA: &str = "chio.federation.revocation-checkpoint.v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChioRevocationCheckpoint {
    pub schema: String,
    pub checkpoint_id: String,
    pub issued_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
    pub epoch_height: u64,
    pub revoked_key_fingerprints: Vec<String>,
}

pub type SignedChioRevocationCheckpoint = SignedExportEnvelope<ChioRevocationCheckpoint>;

impl chio_core_types::receipt::lineage::SignedExportPayload for ChioRevocationCheckpoint {
    const SCHEMA_ID: &'static str = REVOCATION_CHECKPOINT_SCHEMA;
}

/// Verify a revocation checkpoint under the operator's independently
/// configured Revocation keys. The checkpoint never supplies its own pin.
pub(crate) fn validate_revocation_checkpoint(
    checkpoint: &SignedChioRevocationCheckpoint,
    revocation_authorities: &BTreeSet<KeyId>,
    keys: &dyn RoleKeyResolver,
) -> Result<(), ChioPackageError> {
    if checkpoint.body.schema != REVOCATION_CHECKPOINT_SCHEMA {
        return Err(ChioPackageError::TrustBundle(format!(
            "revocation checkpoint schema {} is unsupported",
            checkpoint.body.schema
        )));
    }
    validate_trust_field(
        &checkpoint.body.checkpoint_id,
        "revocationCheckpoint.checkpointId",
    )?;
    if checkpoint.body.expires_at_unix_ms <= checkpoint.body.issued_at_unix_ms {
        return Err(ChioPackageError::TrustBundle(
            "revocation checkpoint expiry must be greater than issue time".to_string(),
        ));
    }
    revoked_key_fingerprints(&checkpoint.body.revoked_key_fingerprints)?;
    if !revocation_authorities.contains(&checkpoint.signer) {
        return Err(ChioPackageError::TrustBundle(
            "revocation checkpoint signer is not a configured revocation authority".to_string(),
        ));
    }
    checkpoint.clone().verify(keys).map_err(|error| {
        ChioPackageError::TrustBundle(format!(
            "revocation checkpoint signature is invalid: {error}"
        ))
    })?;
    Ok(())
}

pub(crate) fn revoked_key_fingerprints(
    values: &[String],
) -> Result<BTreeSet<KeyId>, ChioPackageError> {
    let mut fingerprints = BTreeSet::new();
    for fingerprint in values {
        validate_sha256_hex(fingerprint, "revocationCheckpoint.revokedKeyFingerprints")?;
        let key_id = KeyId::from_hex(fingerprint).map_err(|error| {
            ChioPackageError::TrustBundle(format!(
                "revocationCheckpoint.revokedKeyFingerprints: {error}"
            ))
        })?;
        if !fingerprints.insert(key_id) {
            return Err(ChioPackageError::TrustBundle(format!(
                "duplicate revoked key fingerprint {fingerprint}"
            )));
        }
    }
    Ok(fingerprints)
}
