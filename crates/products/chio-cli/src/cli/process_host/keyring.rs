//! Keyring configuration and retained call-evidence verification for the
//! broker host. The process host refuses a keyring config
//! (PROCESS_HOST_KEYRING_ROTATION_UNSUPPORTED, state.rs); governed parent
//! issuance returns with the L7 follow-up that reloads the kernel's
//! authorities on key-log rotation.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use chio_core_types::canonical_json_bytes;
use chio_core_types::capability::token::CapabilityToken;
use chio_keyring::{
    KeyLogPolicyDocument, KeyringArtifactSignature, SignedArtifactTimeAnchor,
    SqlitePinnedKeyLogVerifier, SystemClock,
};
use chio_security_types::clock::Clock;
use serde::{Deserialize, Serialize};

use super::state::error;
use crate::CliError;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Config {
    pub runtime_config: PathBuf,
    pub authority_seed_file: PathBuf,
    pub receipt_anchor_directory: PathBuf,
    pub verification_policy: KeyLogPolicyDocument,
}

impl Config {
    pub fn validate(&self) -> Result<(), CliError> {
        if !self.runtime_config.is_absolute()
            || !self.authority_seed_file.is_absolute()
            || !self.receipt_anchor_directory.is_absolute()
        {
            return Err(error("keyring host paths must be absolute"));
        }
        self.verification_policy
            .clone()
            .into_policy()
            .map_err(error)?;
        Ok(())
    }

    pub fn verifier(&self, path: &Path) -> Result<SqlitePinnedKeyLogVerifier, CliError> {
        self.verifier_with_clock(path, Arc::new(SystemClock))
    }

    fn verifier_with_clock(
        &self,
        path: &Path,
        clock: Arc<dyn Clock>,
    ) -> Result<SqlitePinnedKeyLogVerifier, CliError> {
        SqlitePinnedKeyLogVerifier::open(
            path,
            self.verification_policy
                .clone()
                .into_policy()
                .map_err(error)?,
            clock,
        )
        .map_err(|cause| error(format!("cannot open pinned key-log verifier: {cause}")))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Evidence {
    signature: KeyringArtifactSignature,
    time_anchor: SignedArtifactTimeAnchor,
}

impl Evidence {
    pub fn verify(
        &self,
        capability: &CapabilityToken,
        verifier: &SqlitePinnedKeyLogVerifier,
    ) -> Result<(), CliError> {
        capability.validate_schema().map_err(error)?;
        let key = verifier
            .verify_artifact_signing_evidence(
                &canonical_json_bytes(&capability.signing_body()).map_err(error)?,
                &self.signature,
                &self.time_anchor,
            )
            .map_err(error)?;
        if key.public_key != capability.issuer
            || self.signature.artifact_signature != capability.signature
            || capability
                .issued_at
                .checked_mul(1000)
                .is_none_or(|issued| self.time_anchor.body.anchored_at < issued)
            || capability
                .expires_at
                .checked_mul(1000)
                .is_none_or(|expires| self.time_anchor.body.anchored_at >= expires)
        {
            return Err(error(
                "keyring evidence differs from the original capability signature",
            ));
        }
        Ok(())
    }
}
