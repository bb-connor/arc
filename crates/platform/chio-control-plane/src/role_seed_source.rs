//! Load a kernel profile or an independently pinned operator signer.
//! A file label cannot choose its role or supply its own trust pin.
use crate::{load_role_seed, CliError};
use chio_core::crypto::{
    AuthorityRole, DisjointRoleKeys, PublicKey, RoleKeyResolver, RoleSigner, Signer,
};
use chio_kernel::{
    AuthorityProfile, AuthoritySeedSource, KernelAuthorities, KernelAuthoritiesError,
    SeedSourceError,
};
use chio_keyring::seed_file::{RoleSeed, SeedBinding};
use std::path::{Path, PathBuf};

/// Operator-provisioned seeds under canonical role filenames.
pub struct RoleSeedDirectory {
    dir: PathBuf,
}

impl RoleSeedDirectory {
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// Install only the requested profile. An incomplete directory, duplicate
    /// key, or swapped label refuses the entire installation.
    pub fn load(
        &self,
        profile: AuthorityProfile,
    ) -> Result<KernelAuthorities, KernelAuthoritiesError> {
        KernelAuthorities::from_role_seeds(self, profile)
    }

    /// Load one preprovisioned wrapper signer. The expected key and role
    /// enrollment must come from the operator independently of the seed file.
    /// Kernel installations still use the profile checks in [`Self::load`].
    ///
    /// # Errors
    /// Refuse an empty directory, exempt role, absent pin or different key.
    /// Missing, unsafe or misbound files retain their typed custody errors.
    pub fn load_pinned(
        &self,
        role: AuthorityRole,
        expected: &PublicKey,
        enrolled: &DisjointRoleKeys,
    ) -> Result<RoleSigner, CliError> {
        self.read_pinned(role, expected, enrolled, load_role_seed)
    }

    /// Load one role signer from its canonical file (`<role>.seed`). The
    /// caller checks the key against its own independent pins.
    ///
    /// # Errors
    /// Refuse an empty directory or exempt role; a missing file is
    /// [`CliError::MissingSeed`] naming `chio key generate`.
    pub fn load_role(&self, role: AuthorityRole) -> Result<RoleSigner, CliError> {
        if self.dir.as_os_str().is_empty() {
            return Err(CliError::cli_other_error(
                "a role seed directory is required",
            ));
        }
        if role.is_exempt() {
            return Err(CliError::cli_other_error(
                "exempt signing roles cannot use the role file loader",
            ));
        }
        let path = self.dir.join(format!("{}.seed", role.as_str()));
        Ok(load_role_seed(&path, SeedBinding::Role(role))?.role_signer(role)?)
    }

    fn read_pinned(
        &self,
        role: AuthorityRole,
        expected: &PublicKey,
        enrolled: &DisjointRoleKeys,
        read: impl FnOnce(&Path, SeedBinding) -> Result<RoleSeed, CliError>,
    ) -> Result<RoleSigner, CliError> {
        if self.dir.as_os_str().is_empty() {
            return Err(CliError::cli_other_error(
                "a role seed directory is required",
            ));
        }
        if role.is_exempt() {
            return Err(CliError::cli_other_error(
                "exempt signing roles cannot use the pinned wrapper loader",
            ));
        }
        let matches_pin =
            |key: &PublicKey| key.id() == expected.id() && key.as_bytes() == expected.as_bytes();
        let pin = enrolled
            .resolve(role, &expected.id())
            .ok_or(chio_core::Error::SignerKeyMismatch)?;
        if !matches_pin(&pin) {
            return Err(chio_core::Error::SignerKeyMismatch.into());
        }

        let path = self.dir.join(format!("{}.seed", role.as_str()));
        let signer = read(&path, SeedBinding::Role(role))?.role_signer(role)?;
        if signer.role() != role || !matches_pin(&signer.public_key()?) {
            return Err(chio_core::Error::SignerKeyMismatch.into());
        }
        Ok(signer)
    }

    fn read_slot(
        &self,
        role: AuthorityRole,
        read: impl FnOnce(&Path, SeedBinding) -> Result<RoleSeed, CliError>,
    ) -> Result<Option<RoleSigner>, SeedSourceError> {
        if !AuthorityProfile::All.requires(role) || self.dir.as_os_str().is_empty() {
            return Err(SeedSourceError);
        }
        let expected = SeedBinding::Role(role);
        let path = self.dir.join(format!("{}.seed", role.as_str()));
        match read(&path, expected) {
            Ok(seed) => seed
                .role_signer(role)
                .map(Some)
                .map_err(|_| SeedSourceError),
            Err(CliError::MissingSeed {
                binding,
                path: missing,
            }) if binding == expected && missing == path => Ok(None),
            Err(_) => Err(SeedSourceError),
        }
    }
}

impl AuthoritySeedSource<RoleSigner> for RoleSeedDirectory {
    fn seed(&self, role: AuthorityRole) -> Result<Option<RoleSigner>, SeedSourceError> {
        self.read_slot(role, load_role_seed)
    }
}

#[cfg(test)]
mod tests;
