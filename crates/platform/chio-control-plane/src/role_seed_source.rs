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
        let path = self.dir.join(format!("{}.seed", role.as_str()));
        read_pinned_seed_file(&path, role, expected, enrolled, read)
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

/// Load one preprovisioned role seed FILE as a signer for `role`. The
/// expected key and its enrollment come from the operator independently of
/// the file; a file holding any other key, or bound to another role, refuses.
///
/// # Errors
/// Refuse an exempt role, an absent pin or a different key. A missing file
/// is [`CliError::MissingSeed`], which names `chio key generate`.
pub fn load_pinned_role_seed_file(
    path: &Path,
    role: AuthorityRole,
    expected: &PublicKey,
    enrolled: &DisjointRoleKeys,
) -> Result<RoleSigner, CliError> {
    if role.is_exempt() {
        return Err(CliError::cli_other_error(
            "exempt signing roles cannot use the pinned role seed loader",
        ));
    }
    read_pinned_seed_file(path, role, expected, enrolled, load_role_seed)
}

fn read_pinned_seed_file(
    path: &Path,
    role: AuthorityRole,
    expected: &PublicKey,
    enrolled: &DisjointRoleKeys,
    read: impl FnOnce(&Path, SeedBinding) -> Result<RoleSeed, CliError>,
) -> Result<RoleSigner, CliError> {
    let matches_pin =
        |key: &PublicKey| key.id() == expected.id() && key.as_bytes() == expected.as_bytes();
    let pin = enrolled
        .resolve(role, &expected.id())
        .ok_or(chio_core::Error::SignerKeyMismatch)?;
    if !matches_pin(&pin) {
        return Err(chio_core::Error::SignerKeyMismatch.into());
    }
    let signer = read(path, SeedBinding::Role(role))?.role_signer(role)?;
    if signer.role() != role || !matches_pin(&signer.public_key()?) {
        return Err(chio_core::Error::SignerKeyMismatch.into());
    }
    Ok(signer)
}

impl AuthoritySeedSource<RoleSigner> for RoleSeedDirectory {
    fn seed(&self, role: AuthorityRole) -> Result<Option<RoleSigner>, SeedSourceError> {
        self.read_slot(role, load_role_seed)
    }
}

#[cfg(test)]
mod tests;
