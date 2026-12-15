//! Pinned signers of imported runtime-attestation appraisal results, and the
//! startup check that keeps the TrustServiceAttestation key apart from the
//! Capability authority. The file is read by [`crate::load_pinned_key_file`].

use std::sync::Arc;

use chio_core::crypto::{
    AuthorityRole, DisjointRoleKeys, KeyId, PublicKey, RoleKeyResolver, RoleSigner, Signer,
};

use super::{CliError, TrustServiceConfig};

/// The role every imported appraisal result must be signed under.
fn result_role() -> Result<AuthorityRole, CliError> {
    chio_core::crypto::registered_wrapper_schema_role(
        chio_appraisal::RUNTIME_ATTESTATION_APPRAISAL_RESULT_SCHEMA,
    )
    .ok_or_else(|| {
        CliError::cli_other_error(
            "the appraisal result schema has no registered signing role".to_string(),
        )
    })
}

/// Load `config.runtime_attestation_import_signers_file` once at startup.
/// Absent means every import is refused; a bad file refuses to start.
pub(crate) fn load(
    config: &TrustServiceConfig,
) -> Result<Option<Arc<DisjointRoleKeys>>, CliError> {
    config
        .runtime_attestation_import_signers_file
        .as_deref()
        .map(|path| crate::load_pinned_key_file(path, result_role()?).map(Arc::new))
        .transpose()
}

/// The TrustServiceAttestation signer, loaded once at startup, with the
/// public key it resolves to.
pub(crate) struct TrustServiceAttestation {
    signer: Arc<RoleSigner>,
    public_key: PublicKey,
}

impl TrustServiceAttestation {
    pub(crate) fn signer(&self) -> &RoleSigner {
        &self.signer
    }

    pub(crate) fn key_id(&self) -> KeyId {
        self.public_key.id()
    }

    pub(crate) fn public_key(&self) -> &PublicKey {
        &self.public_key
    }
}

/// Load the TrustServiceAttestation seed once. Refuse to start when it
/// resolves to a key that also signs Capability: the own lineage or the
/// authority seed. Absent means no attestation signer.
pub(crate) fn load_attestation_signer(
    config: &TrustServiceConfig,
) -> Result<Option<Arc<TrustServiceAttestation>>, CliError> {
    let Some(path) = config.trust_service_attestation_seed_path.as_deref() else {
        return Ok(None);
    };
    let role = AuthorityRole::TrustServiceAttestation;
    let signer = crate::load_role_seed(path, chio_keyring::seed_file::SeedBinding::Role(role))?
        .role_signer(role)?;
    let attestation = signer.public_key()?;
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
    Ok(Some(Arc::new(TrustServiceAttestation {
        signer: Arc::new(signer),
        public_key: attestation,
    })))
}

/// The one TrustServiceAttestation signer test fixtures sign discovery with.
#[cfg(test)]
pub(crate) mod test_fixture {
    use super::{Arc, AuthorityRole, RoleSigner, TrustServiceAttestation};

    /// A fixed TrustServiceAttestation key, disjoint from every test
    /// Capability key.
    pub(crate) fn attestation() -> Arc<TrustServiceAttestation> {
        let keypair = chio_core::Keypair::from_seed(&[88; 32]);
        let public_key = keypair.public_key();
        Arc::new(TrustServiceAttestation {
            signer: Arc::new(RoleSigner::new(
                AuthorityRole::TrustServiceAttestation,
                Arc::new(keypair),
            )),
            public_key,
        })
    }
}
