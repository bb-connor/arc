//! The two keys that sign a proof bundle. The `ProofBundleIssuer` key signs
//! the Transaction Passport and the first-run trust roots. The `ExemptDsse`
//! key signs the DSSE envelope over the bundle manifest. Both are read from
//! role-bound seed files, never from argv or the environment.

use std::path::Path;

use chio_core::crypto::{
    AuthorityRole, ExemptFormat, KeyId, PublicKey, RoleSigner, Signature, Signer, SigningMessage,
};

use super::CliError;

/// A seed file for each of the two proof-bundle signing roles.
pub(super) struct ProofBundleSeedFiles<'a> {
    pub(super) issuer: &'a Path,
    pub(super) dsse: &'a Path,
}

/// The validated signer pair of one proof bundle.
pub(super) struct ProofBundleSigners {
    issuer: RoleSigner,
    issuer_key: PublicKey,
    dsse: RoleSigner,
    dsse_key: PublicKey,
}

impl ProofBundleSigners {
    /// Load both signers from their role seed files.
    pub(super) fn from_seed_files(files: &ProofBundleSeedFiles<'_>) -> Result<Self, CliError> {
        let issuer = load_issuer_seed_file(files.issuer)?;
        let dsse = chio_keyring::load_role_seed_signer(files.dsse, AuthorityRole::ExemptDsse)
            .map_err(|error| {
                CliError::cli_other_error(format!(
                    "--bundle-dsse-seed-file is not a usable exempt_dsse seed: {error}"
                ))
            })?;
        Self::new(issuer, dsse)
    }

    /// Bind an issuer and a DSSE signer. The roles must match and the two
    /// keys must differ, since the trust roots keep them disjoint.
    pub(super) fn new(issuer: RoleSigner, dsse: RoleSigner) -> Result<Self, CliError> {
        if issuer.role() != AuthorityRole::ProofBundleIssuer
            || dsse.role() != AuthorityRole::ExemptDsse
        {
            return Err(CliError::cli_other_error(
                "proof bundle signers must be a proof_bundle_issuer key and an exempt_dsse key",
            ));
        }
        let issuer_key = signer_key(&issuer)?;
        let dsse_key = signer_key(&dsse)?;
        if issuer_key == dsse_key {
            return Err(CliError::cli_other_error(
                "the proof bundle issuer key and DSSE key must differ",
            ));
        }
        Ok(Self {
            issuer,
            issuer_key,
            dsse,
            dsse_key,
        })
    }

    /// The `ProofBundleIssuer` signer.
    pub(super) fn issuer(&self) -> &RoleSigner {
        &self.issuer
    }

    /// The `ProofBundleIssuer` key id.
    pub(super) fn issuer_id(&self) -> KeyId {
        self.issuer_key.id()
    }

    /// The `ExemptDsse` key id.
    pub(super) fn dsse_id(&self) -> KeyId {
        self.dsse_key.id()
    }

    /// Sign a DSSE pre-authentication encoding with the `ExemptDsse` key.
    pub(super) fn sign_dsse_pae(&self, pae: &[u8]) -> Result<Signature, CliError> {
        SigningMessage::exempt(ExemptFormat::DssePae, pae)
            .and_then(|message| self.dsse.sign(message))
            .map(|outcome| outcome.signature)
            .map_err(|error| {
                CliError::cli_other_error(format!("failed to sign the proof bundle: {error}"))
            })
    }
}

/// The issuer-only seed file of `chio proof assemble`.
pub(super) fn load_issuer_seed_file(path: &Path) -> Result<RoleSigner, CliError> {
    chio_keyring::load_role_seed_signer(path, AuthorityRole::ProofBundleIssuer).map_err(|error| {
        CliError::cli_other_error(format!(
            "--bundle-issuer-seed-file is not a usable proof_bundle_issuer seed: {error}"
        ))
    })
}

fn signer_key(signer: &RoleSigner) -> Result<PublicKey, CliError> {
    signer
        .public_key()
        .map_err(|error| CliError::cli_other_error(error.to_string()))
}
