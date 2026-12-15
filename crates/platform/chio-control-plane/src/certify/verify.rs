use std::path::Path;

use chio_core::crypto::{
    parse_pinned_key_file_for_role, AuthorityRole, DisjointRoleKeys, RoleKeyResolver,
};
use chio_core::receipt::lineage::{SignedExportEnvelope, SignedExportPayload};

use crate::CliError;

use super::schema::CERTIFICATION_SCHEMA;
use super::types::{
    CertificationCheckBody, CertificationRegistryEntry, CertificationRegistryState,
    SignedCertificationCheck,
};
use super::validators::validate_certification_artifact_body;

/// Refusal code for a check whose signer is not a pinned certifier.
pub const CERTIFIER_NOT_PINNED: &str = "CERTIFIER_NOT_PINNED";

/// Refusal code for a publish on a service with no certifier pin file.
pub const CERTIFIER_PINS_UNCONFIGURED: &str = "CERTIFIER_PINS_UNCONFIGURED";

/// The named refusal for a registry read, write or publish with no certifier
/// pins configured.
pub(crate) fn certifier_pins_unconfigured() -> CliError {
    CliError::attest_error(format!(
        "{CERTIFIER_PINS_UNCONFIGURED}: no trusted certifier keys file is configured; certification registry entries cannot be verified"
    ))
}

/// Read the operator's certifier pin file and enroll each key under the
/// `Subject` role through the core pin parser. An unreadable, malformed or
/// empty file refuses.
pub fn load_certifier_pins(path: &Path) -> Result<DisjointRoleKeys, CliError> {
    let refused = |reason: &dyn std::fmt::Display| {
        CliError::cli_other_error(format!(
            "certifier pin file {} refused: {reason}",
            path.display()
        ))
    };
    let text = std::fs::read_to_string(path).map_err(|error| refused(&error))?;
    parse_pinned_key_file_for_role(&text, AuthorityRole::Subject).map_err(|error| refused(&error))
}

/// Verify a check against the operator's pinned certifiers. The key comes
/// only from `pins`; a signer that is not pinned under `Subject` refuses
/// with `CERTIFIER_NOT_PINNED`.
pub(crate) fn verify_signed_certification_check(
    artifact: &SignedCertificationCheck,
    pins: &DisjointRoleKeys,
) -> Result<(), CliError> {
    verify_check_under_schema(artifact, pins, CERTIFICATION_SCHEMA)
}

/// The core role-bound verification under `schema_id`: the schema must be
/// registered to `Subject` and the signer must be a pinned `Subject` key.
pub(super) fn verify_check_under_schema(
    artifact: &SignedCertificationCheck,
    pins: &DisjointRoleKeys,
    schema_id: &str,
) -> Result<(), CliError> {
    validate_certification_artifact_body(&artifact.body)?;
    let Some(pinned) = pins.resolve(AuthorityRole::Subject, &artifact.signer) else {
        return Err(CliError::attest_error(format!(
            "{CERTIFIER_NOT_PINNED}: certification signer {} is not a pinned certifier",
            artifact.signer
        )));
    };
    pins.verify_single_role(
        AuthorityRole::Subject,
        &pinned,
        schema_id,
        &artifact.body,
        &artifact.signature,
    )
    .map_err(|error| {
        CliError::attest_error(format!("certification artifact signature is invalid: {error}"))
    })
}

impl SignedExportPayload for CertificationCheckBody {
    const SCHEMA_ID: &'static str = CERTIFICATION_SCHEMA;
}

/// The check's `SignedBodyRef` in lowercase hex: its schema id, its signer's
/// `KeyId` and its canonical body. Signature bytes play no part, so signing
/// one body again with the same key keeps the id.
pub(crate) fn certification_artifact_id(
    artifact: &SignedCertificationCheck,
) -> Result<String, CliError> {
    let statement = SignedExportEnvelope {
        body: artifact.body.clone(),
        signer: artifact.signer,
        signature: artifact.signature.clone(),
    };
    Ok(statement.body_ref()?.to_hex())
}

/// Verify a registry entry, stored or remote: its artifact against the
/// certifier pins, then its binding to that artifact.
pub(crate) fn verify_certification_registry_entry(
    entry: &CertificationRegistryEntry,
    pins: &DisjointRoleKeys,
) -> Result<(), CliError> {
    verify_signed_certification_check(&entry.artifact, pins)?;
    let expected_artifact_id = certification_artifact_id(&entry.artifact)?;
    if entry.artifact_id != expected_artifact_id {
        return Err(CliError::attest_error(format!(
            "certification registry entry `{}` has mismatched artifact_id",
            entry.artifact_id
        )));
    }
    if entry.tool_server_id != entry.artifact.body.target.tool_server_id {
        return Err(CliError::attest_error(format!(
            "certification registry entry `{}` has mismatched tool_server_id",
            entry.artifact_id
        )));
    }
    if entry.tool_server_name != entry.artifact.body.target.tool_server_name {
        return Err(CliError::attest_error(format!(
            "certification registry entry `{}` has mismatched tool_server_name",
            entry.artifact_id
        )));
    }
    if entry.checked_at != entry.artifact.body.checked_at {
        return Err(CliError::attest_error(format!(
            "certification registry entry `{}` has mismatched checked_at",
            entry.artifact_id
        )));
    }
    if entry.verdict != entry.artifact.body.verdict {
        return Err(CliError::attest_error(format!(
            "certification registry entry `{}` has mismatched verdict",
            entry.artifact_id
        )));
    }
    if entry.status == CertificationRegistryState::Superseded && entry.superseded_by.is_none() {
        return Err(CliError::attest_error(format!(
            "certification registry entry `{}` is superseded without superseded_by",
            entry.artifact_id
        )));
    }
    if entry.status == CertificationRegistryState::Superseded && entry.superseded_at.is_none() {
        return Err(CliError::attest_error(format!(
            "certification registry entry `{}` is superseded without superseded_at",
            entry.artifact_id
        )));
    }
    if entry.status == CertificationRegistryState::Revoked && entry.revoked_at.is_none() {
        return Err(CliError::attest_error(format!(
            "certification registry entry `{}` is revoked without revoked_at",
            entry.artifact_id
        )));
    }
    if let Some(dispute) = entry.dispute.as_ref() {
        if dispute.updated_at == 0 {
            return Err(CliError::attest_error(format!(
                "certification registry entry `{}` has invalid dispute timestamp",
                entry.artifact_id
            )));
        }
    }
    Ok(())
}
