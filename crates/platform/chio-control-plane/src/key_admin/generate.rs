//! `chio key generate --role <ROLE> --out <PATH>`.
use std::path::Path;

use chio_keyring::seed_file::SeedBinding;

use super::{files::refusing_to_overwrite, require_unix, KeyAdminReport};
use crate::CliError;

/// Create a new owner-only seed file bound to `binding`, creating a missing
/// parent directory owner-only first. Prints the key id,
/// binding, public key and path, never the seed. Signs nothing.
pub fn generate_seed_file(binding: SeedBinding, out: &Path) -> Result<KeyAdminReport, CliError> {
    require_unix()?;
    // A missing parent directory is created owner-only (0700); an existing
    // one is left as it is. Any failure refuses before a seed is drawn.
    if let Some(parent) = out.parent().filter(|parent| !parent.as_os_str().is_empty()) {
        if !parent.try_exists()? {
            crate::ensure_private_directory(parent).map_err(|error| {
                CliError::cli_other_error(format!(
                    "could not create the private key directory {}: {error}",
                    parent.display()
                ))
            })?;
        }
    }
    let seed = chio_keyring::write_new_seed_file(out, binding).map_err(|error| match error {
        chio_keyring::KeyringError::Io(io) => refusing_to_overwrite(out, io),
        other => super::keyring_error(other),
    })?;
    let mut report = KeyAdminReport::new();
    report.fact("key_id", seed.key_id().to_hex());
    report.fact("binding", seed.binding().as_str());
    report.fact("public_key", seed.public_key().to_text());
    report.fact("seed_file", out.display().to_string());
    Ok(report)
}
