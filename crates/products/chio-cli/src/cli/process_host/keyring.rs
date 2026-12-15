//! Keyring configuration for the broker host. The process host refuses a keyring config
//! (PROCESS_HOST_KEYRING_ROTATION_UNSUPPORTED, state.rs); governed parent
//! issuance returns with the L7 follow-up that reloads the kernel's
//! authorities on key-log rotation.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use chio_keyring::{KeyLogPolicyDocument, SqlitePinnedKeyLogVerifier, SystemClock};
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
