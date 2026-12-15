//! Read an operator-pinned pk1 key file and enroll its keys under one role.
//! Parsing and every refusal live in
//! [`chio_core::crypto::parse_pinned_key_file_for_role`].

use std::path::Path;

use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, PublicKey};

use crate::CliError;

/// A pin file is a short key list.
const PINNED_KEY_FILE_MAX_BYTES: u64 = 64 * 1024;

/// Read the file at `path` and enroll each pinned key under `role`. An
/// unreadable or oversized file or any parse refusal refuses the whole file.
pub fn load_pinned_key_file(
    path: &Path,
    role: AuthorityRole,
) -> Result<DisjointRoleKeys, CliError> {
    load_pinned_keys(path, role).map(|(_, roles)| roles)
}

/// [`load_pinned_key_file`], also returning the pinned keys in file order
/// for callers that select among them.
pub fn load_pinned_keys(
    path: &Path,
    role: AuthorityRole,
) -> Result<(Vec<PublicKey>, DisjointRoleKeys), CliError> {
    use std::io::Read;
    let refused = |reason: &dyn std::fmt::Display| {
        CliError::cli_other_error(format!(
            "pinned key file {} refused: {reason}",
            path.display()
        ))
    };
    let mut text = String::new();
    std::fs::File::open(path)
        .map_err(|error| refused(&error))?
        .take(PINNED_KEY_FILE_MAX_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|error| refused(&error))?;
    if text.len() as u64 > PINNED_KEY_FILE_MAX_BYTES {
        return Err(refused(&format_args!(
            "larger than {PINNED_KEY_FILE_MAX_BYTES} bytes"
        )));
    }
    let keys = chio_core::crypto::parse_pinned_key_file(&text).map_err(|error| refused(&error))?;
    let roles = chio_core::crypto::parse_pinned_key_file_for_role(&text, role)
        .map_err(|error| refused(&error))?;
    Ok((keys, roles))
}
