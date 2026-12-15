//! The one loader for operator-pinned pk1 key lists. Keys are enrolled under
//! the role the caller names and are never taken from a message.
//!
//! File shape (JSON, unknown fields refused):
//! `{ "signerPublicKeys": ["pk1...."] }`

use std::path::Path;

use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, PublicKey};
use serde::Deserialize;

use crate::CliError;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PinnedKeyFile {
    signer_public_keys: Vec<String>,
}

/// Read the pk1 keys at `path` and enroll each under `role`. An unreadable
/// or malformed file, an empty list, non-pk1 text or a repeated key refuses.
pub(crate) fn load_pinned_key_file(
    path: &Path,
    role: AuthorityRole,
) -> Result<DisjointRoleKeys, CliError> {
    let refused = |reason: &dyn std::fmt::Display| {
        CliError::cli_other_error(format!(
            "pinned key file {} refused: {reason}",
            path.display()
        ))
    };
    let text = std::fs::read_to_string(path).map_err(|error| refused(&error))?;
    let file: PinnedKeyFile = serde_json::from_str(&text).map_err(|error| refused(&error))?;
    if file.signer_public_keys.is_empty() {
        return Err(refused(&"no key is pinned"));
    }
    let pins = file
        .signer_public_keys
        .iter()
        .map(|text| PublicKey::from_text(text).map(|key| (role, key)))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| refused(&error))?;
    DisjointRoleKeys::from_pins(pins).map_err(|error| refused(&error))
}
