//! Read an operator-pinned pk1 key file and enroll its keys under one role.
//! Parsing and every refusal live in
//! [`chio_core::crypto::parse_pinned_key_file_for_role`].

use std::path::Path;

use chio_core::crypto::{AuthorityRole, DisjointRoleKeys};

use crate::CliError;

/// Read the file at `path` and enroll each pinned key under `role`. An
/// unreadable file or any parse refusal refuses the whole file.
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
    chio_core::crypto::parse_pinned_key_file_for_role(&text, role).map_err(|error| refused(&error))
}
