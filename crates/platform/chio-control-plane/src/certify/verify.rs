use chio_core::crypto::verify_wrapped;
use chio_core::receipt::lineage::{SignedExportEnvelope, SignedExportPayload};

use crate::CliError;

use super::schema::CERTIFICATION_SCHEMA;
use super::types::{
    CertificationCheckBody, CertificationRegistryEntry, CertificationRegistryState,
    SignedCertificationCheck,
};
use super::validators::validate_certification_artifact_body;

pub(crate) fn verify_signed_certification_check(
    artifact: &SignedCertificationCheck,
) -> Result<(), CliError> {
    validate_certification_artifact_body(&artifact.body)?;
    if verify_wrapped(
        &artifact.signer_public_key,
        CERTIFICATION_SCHEMA,
        &artifact.body,
        &artifact.signature,
    )
    .is_err()
    {
        return Err(CliError::attest_error(
            "certification artifact signature is invalid".to_string(),
        ));
    }
    Ok(())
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
        signer: artifact.signer_public_key.id(),
        signature: artifact.signature.clone(),
    };
    Ok(statement.body_ref()?.to_hex())
}

pub(crate) fn verify_certification_registry_entry(
    entry: &CertificationRegistryEntry,
) -> Result<(), CliError> {
    verify_signed_certification_check(&entry.artifact)?;
    let expected_artifact_id = certification_artifact_id(&entry.artifact)?;
    if entry.artifact_id != expected_artifact_id {
        return Err(CliError::attest_error(format!(
            "certification registry entry `{}` has mismatched artifact_id",
            entry.artifact_id
        )));
    }
    if entry.artifact_sha256 != expected_artifact_id {
        return Err(CliError::attest_error(format!(
            "certification registry entry `{}` has mismatched artifact digest",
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
