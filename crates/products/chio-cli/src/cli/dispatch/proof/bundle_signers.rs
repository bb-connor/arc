//! The two keys that sign a proof bundle. The `ProofBundleIssuer` key signs
//! the Transaction Passport and the first-run trust roots. The `ExemptDsse`
//! key signs the DSSE envelope over the bundle manifest. Both are read from
//! role-bound seed files, never from argv or the environment.

use std::path::Path;

use chio_core::crypto::{
    AuthorityRole, ExemptFormat, KeyId, PublicKey, RoleSigner, Signature, Signer, SigningMessage,
};

use super::proof_env::{
    PROOF_ROOM_TRUSTED_BUNDLE_SIGNER_KEYS_ENV, TRANSACTION_TRUSTED_ROOT_KEYS_ENV,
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
    /// Load both signers from their role seed files for collect or export,
    /// and require that the verifier pins both keys.
    pub(super) fn from_seed_files(files: &ProofBundleSeedFiles<'_>) -> Result<Self, CliError> {
        let issuer = load_issuer_seed_file(files.issuer)?;
        let dsse = chio_keyring::load_role_seed_signer(files.dsse, AuthorityRole::ExemptDsse)
            .map_err(|error| {
                CliError::cli_other_error(format!(
                    "--bundle-dsse-seed-file is not a usable exempt_dsse seed: {error}"
                ))
            })?;
        let signers = Self::new(issuer, dsse)?;
        signers.require_pinned()?;
        Ok(signers)
    }

    /// Refuse to sign a bundle the verifier would not trust. The issuer key
    /// must be pinned in `CHIO_TRANSACTION_TRUSTED_ROOT_KEYS` and the DSSE key
    /// in `CHIO_PROOF_ROOM_TRUSTED_BUNDLE_SIGNER_KEYS`, read through the one
    /// shared pk1-list parser the verifier uses. An unset, empty, hex or
    /// repeated pin set refuses with an error that names the variable.
    pub(super) fn require_pinned(&self) -> Result<(), CliError> {
        require_pin(
            TRANSACTION_TRUSTED_ROOT_KEYS_ENV,
            "proof bundle issuer",
            &self.issuer_key,
        )?;
        require_pin(
            PROOF_ROOM_TRUSTED_BUNDLE_SIGNER_KEYS_ENV,
            "proof bundle DSSE",
            &self.dsse_key,
        )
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

fn require_pin(env_name: &str, label: &str, key: &PublicKey) -> Result<(), CliError> {
    let pins =
        chio_proof_room::required_env_pk1_list(env_name).map_err(CliError::cli_other_error)?;
    if pins.iter().any(|pin| pin == key) {
        return Ok(());
    }
    Err(CliError::cli_other_error(format!(
        "{env_name} does not pin the {label} key {}",
        key.id()
    )))
}

fn signer_key(signer: &RoleSigner) -> Result<PublicKey, CliError> {
    signer
        .public_key()
        .map_err(|error| CliError::cli_other_error(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::super::unit_tests::{TestEnvGuard, PROOF_ENV_LOCK};
    use super::*;
    use chio_core::Keypair;
    use std::sync::Arc;

    const ISSUER_SEED: [u8; 32] = [0x61; 32];
    const DSSE_SEED: [u8; 32] = [0x62; 32];
    const OTHER_SEED: [u8; 32] = [0x63; 32];

    fn signers() -> ProofBundleSigners {
        ProofBundleSigners::new(
            RoleSigner::new(
                AuthorityRole::ProofBundleIssuer,
                Arc::new(Keypair::from_seed(&ISSUER_SEED)),
            ),
            RoleSigner::new(
                AuthorityRole::ExemptDsse,
                Arc::new(Keypair::from_seed(&DSSE_SEED)),
            ),
        )
        .unwrap_or_else(|error| panic!("fixture signers: {error}"))
    }

    fn pk1(seed: &[u8; 32]) -> String {
        Keypair::from_seed(seed).public_key().to_text()
    }

    fn refused_with(text: &str) -> bool {
        matches!(signers().require_pinned(), Err(error) if error.to_string().contains(text))
    }

    fn with_pins<T>(issuer: Option<String>, dsse: Option<String>, check: impl FnOnce() -> T) -> T {
        let _lock = PROOF_ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _unset = TestEnvGuard::remove(&[
            TRANSACTION_TRUSTED_ROOT_KEYS_ENV,
            PROOF_ROOM_TRUSTED_BUNDLE_SIGNER_KEYS_ENV,
        ]);
        let mut values = Vec::new();
        if let Some(issuer) = issuer.as_ref() {
            values.push((
                TRANSACTION_TRUSTED_ROOT_KEYS_ENV,
                std::ffi::OsStr::new(issuer.as_str()),
            ));
        }
        if let Some(dsse) = dsse.as_ref() {
            values.push((
                PROOF_ROOM_TRUSTED_BUNDLE_SIGNER_KEYS_ENV,
                std::ffi::OsStr::new(dsse.as_str()),
            ));
        }
        let _set = TestEnvGuard::set(&values);
        check()
    }

    #[test]
    fn pinned_issuer_and_dsse_keys_are_admitted() {
        let issuer = format!("{},{}", pk1(&OTHER_SEED), pk1(&ISSUER_SEED));
        with_pins(Some(issuer), Some(pk1(&DSSE_SEED)), || {
            assert!(signers().require_pinned().is_ok());
        });
    }

    #[test]
    fn an_unpinned_issuer_or_dsse_key_is_refused_naming_its_variable() {
        with_pins(Some(pk1(&OTHER_SEED)), Some(pk1(&DSSE_SEED)), || {
            assert!(refused_with(
                "CHIO_TRANSACTION_TRUSTED_ROOT_KEYS does not pin the proof bundle issuer key"
            ));
        });
        with_pins(Some(pk1(&ISSUER_SEED)), Some(pk1(&OTHER_SEED)), || {
            assert!(refused_with(
                "CHIO_PROOF_ROOM_TRUSTED_BUNDLE_SIGNER_KEYS does not pin the proof bundle DSSE key"
            ));
        });
    }

    #[test]
    fn unset_empty_hex_or_repeated_pins_are_refused() {
        with_pins(None, Some(pk1(&DSSE_SEED)), || {
            assert!(refused_with(
                "CHIO_TRANSACTION_TRUSTED_ROOT_KEYS must pin trusted public keys"
            ));
        });
        with_pins(Some(" ".to_string()), Some(pk1(&DSSE_SEED)), || {
            assert!(refused_with("CHIO_TRANSACTION_TRUSTED_ROOT_KEYS refused"));
        });
        let hex = Keypair::from_seed(&ISSUER_SEED).public_key().id().to_hex();
        with_pins(Some(hex), Some(pk1(&DSSE_SEED)), || {
            assert!(refused_with("CHIO_TRANSACTION_TRUSTED_ROOT_KEYS refused"));
        });
        let repeated = format!("{},{}", pk1(&DSSE_SEED), pk1(&DSSE_SEED));
        with_pins(Some(pk1(&ISSUER_SEED)), Some(repeated), || {
            assert!(refused_with(
                "CHIO_PROOF_ROOM_TRUSTED_BUNDLE_SIGNER_KEYS refused"
            ));
        });
    }
}
