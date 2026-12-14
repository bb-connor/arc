//! Load an explicit kernel installation. A file label cannot choose the
//! requested slot, and the directory never returns raw key material.
use crate::{load_role_seed, CliError};
use chio_core::crypto::{AuthorityRole, RoleSigner};
use chio_kernel::{
    AuthorityProfile, AuthoritySeedSource, KernelAuthorities, KernelAuthoritiesError,
    SeedSourceError,
};
use chio_keyring::seed_file::{RoleSeed, SeedBinding};
use std::path::{Path, PathBuf};

/// Operator-provisioned kernel seeds under canonical role filenames.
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
