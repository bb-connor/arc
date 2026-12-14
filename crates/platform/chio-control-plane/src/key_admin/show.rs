//! `chio key show --seed-file <PATH>` and `chio key show --public-key <pk1.>`.
use std::path::Path;

use chio_core_types::crypto::PublicKey;
use chio_keyring::seed_file::{RoleSeed, SEED_FILE_MAX_BYTES};
use chio_keyring::{KeyLogPolicy, KeyLogState};

use super::{require_unix, KeyAdminReport};
use crate::CliError;

/// Read a seed file through the custody reader and show its key id, binding
/// and public key. Signs nothing.
pub fn show_seed_file(path: &Path) -> Result<KeyAdminReport, CliError> {
    require_unix()?;
    let bytes = crate::signing_custody::read_private_signing_custody(path, SEED_FILE_MAX_BYTES)?;
    let seed = RoleSeed::parse(bytes.as_slice())?;
    drop(bytes);
    let mut report = KeyAdminReport::new();
    report.fact("key_id", seed.key_id().to_hex());
    report.fact("binding", seed.binding().as_str());
    report.fact("public_key", seed.public_key().to_text());
    Ok(report)
}

/// Show the key id of a `pk1.` public key. A public key carries no role: the
/// log's role and the key's status are shown only when `log` gives the
/// policy and replayed state of a key log. Signs nothing.
pub fn show_public_key(
    text: &str,
    log: Option<(&KeyLogPolicy, Option<&KeyLogState>)>,
) -> Result<KeyAdminReport, CliError> {
    require_unix()?;
    let public_key = PublicKey::from_text(text)?;
    let key_id = public_key.id();
    let mut report = KeyAdminReport::new();
    report.fact("key_id", key_id.to_hex());
    if let Some((policy, state)) = log {
        report.fact("role", policy.role().as_str());
        let status = match state.map(|state| state.status_report(&key_id)) {
            Some(Ok(status)) => status.to_string(),
            Some(Err(chio_keyring::KeyringError::UnknownKey)) | None => {
                "not in this log".to_string()
            }
            Some(Err(error)) => return Err(super::keyring_error(error)),
        };
        report.fact("status", status);
    }
    Ok(report)
}
