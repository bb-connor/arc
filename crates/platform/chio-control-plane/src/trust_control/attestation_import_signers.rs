//! Pinned signers of imported runtime-attestation appraisal results, and the
//! startup check that keeps the TrustServiceAttestation key apart from the
//! Capability authority. Keys are never taken from the imported message.
//!
//! File shape (JSON, unknown fields refused):
//! `{ "signerPublicKeys": ["pk1...."] }`

use std::path::Path;
use std::sync::Arc;

use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, PublicKey, RoleKeyResolver, Signer};
use serde::Deserialize;

use super::{CliError, TrustServiceConfig};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ImportSignersFile {
    signer_public_keys: Vec<String>,
}

fn refused(reason: impl std::fmt::Display) -> CliError {
    CliError::cli_other_error(format!(
        "runtime attestation import signer file refused: {reason}"
    ))
}

/// The role every imported appraisal result must be signed under.
fn result_role() -> Result<AuthorityRole, CliError> {
    chio_core::crypto::registered_wrapper_schema_role(
        chio_appraisal::RUNTIME_ATTESTATION_APPRAISAL_RESULT_SCHEMA,
    )
    .ok_or_else(|| refused("the appraisal result schema has no registered role"))
}

fn load_file(path: &Path) -> Result<DisjointRoleKeys, CliError> {
    let text = std::fs::read_to_string(path).map_err(refused)?;
    let file: ImportSignersFile = serde_json::from_str(&text).map_err(refused)?;
    if file.signer_public_keys.is_empty() {
        return Err(refused("no signer key is pinned"));
    }
    let role = result_role()?;
    let pins = file
        .signer_public_keys
        .iter()
        .map(|text| PublicKey::from_text(text).map(|key| (role, key)))
        .collect::<Result<Vec<_>, _>>()
        .map_err(refused)?;
    DisjointRoleKeys::from_pins(pins).map_err(refused)
}

/// Load `config.runtime_attestation_import_signers_file` once at startup.
/// Absent means every import is refused; a bad file refuses to start.
pub(crate) fn load(
    config: &TrustServiceConfig,
) -> Result<Option<Arc<DisjointRoleKeys>>, CliError> {
    config
        .runtime_attestation_import_signers_file
        .as_deref()
        .map(|path| load_file(path).map(Arc::new))
        .transpose()
}

/// Refuse to start when the TrustServiceAttestation seed resolves to a key
/// that also signs Capability: the own lineage or the authority seed.
pub(crate) fn refuse_shared_attestation_key(config: &TrustServiceConfig) -> Result<(), CliError> {
    if config.trust_service_attestation_seed_path.is_none() {
        return Ok(());
    }
    let attestation = config.trust_service_attestation_signer()?.public_key()?;
    let shared = || {
        CliError::cli_other_error(
            "the TrustServiceAttestation key must differ from the Capability authority key"
                .to_string(),
        )
    };
    let lineage = config
        .capability_issuance
        .as_ref()
        .map(|source| source.verification_keys())
        .transpose()
        .map_err(|error| CliError::cli_other_error(error.to_string()))?;
    if lineage
        .as_ref()
        .is_some_and(|own| own.resolve(AuthorityRole::Capability, &attestation.id()).is_some())
    {
        return Err(shared());
    }
    if let Some(path) = config.authority_seed_path.as_deref() {
        let authority = crate::load_existing_authority_keypair(path)?.public_key();
        if authority.as_bytes() == attestation.as_bytes() {
            return Err(shared());
        }
    }
    Ok(())
}
