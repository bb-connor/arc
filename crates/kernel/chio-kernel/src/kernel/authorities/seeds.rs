//! Provision kernel signers from existing seeds. Storage and enrollment belong to callers.

use std::fmt;
use std::sync::Arc;

use chio_core_types::crypto::{AuthorityRole, Keypair, RoleSigner};
use hkdf::Hkdf;
use sha2::Sha512;
use zeroize::{Zeroize, Zeroizing};

use super::{AuthorityProfile, KernelAuthorities, KernelAuthoritiesError, KernelAuthoritiesSpec};

/// A failed read. Source diagnostics must not leak seed material.
#[derive(Debug, thiserror::Error)]
#[error("authority seed unavailable")]
pub struct SeedSourceError;

/// Read provisioned authority seeds without creating or replacing them.
///
/// Raw sources retain the original zeroizing output. A custody provider
/// can return a bound role signer instead, without exporting seed bytes.
pub trait AuthoritySeedSource<Material = Zeroizing<[u8; 32]>> {
    /// Return `Ok(None)` for an absent seed and `Err` for a failed read.
    fn seed(&self, role: AuthorityRole) -> Result<Option<Material>, SeedSourceError>;
}

/// Root material for the single-node profile only.
pub struct LocalRootSeed(Zeroizing<[u8; 32]>);

impl LocalRootSeed {
    /// Wrap a provisioned root. Callers must wipe any copies they retain.
    #[must_use]
    pub fn new(mut seed: [u8; 32]) -> Self {
        let root = Self(Zeroizing::new(seed));
        seed.zeroize();
        root
    }
}

impl fmt::Debug for LocalRootSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LocalRootSeed(..)")
    }
}

// Keep this adapter private so a local root cannot serve as a general
// seed source for checkpointing, market or federated deployments.
struct LocalSeeds(Hkdf<Sha512>);

impl AuthoritySeedSource for LocalSeeds {
    fn seed(&self, role: AuthorityRole) -> Result<Option<Zeroizing<[u8; 32]>>, SeedSourceError> {
        let mut seed = Zeroizing::new([0_u8; 32]);
        self.0
            .expand(role.as_str().as_bytes(), seed.as_mut())
            .map_err(|_| SeedSourceError)?;
        Ok(Some(seed))
    }
}

impl KernelAuthorities {
    /// Read each required role once. Stop on the first missing or unreadable seed.
    pub fn from_seeds(
        source: &dyn AuthoritySeedSource,
        profile: AuthorityProfile,
    ) -> Result<Self, KernelAuthoritiesError> {
        Self::load_slots(profile, |role| {
            source.seed(role).map(|item| {
                item.map(|seed| RoleSigner::new(role, Arc::new(Keypair::from_seed(&seed))))
            })
        })
    }

    /// Read role-bound signers without asking the provider for raw keys.
    /// The provider cannot choose a different role for a requested slot.
    pub fn from_role_seeds(
        source: &dyn AuthoritySeedSource<RoleSigner>,
        profile: AuthorityProfile,
    ) -> Result<Self, KernelAuthoritiesError> {
        Self::load_slots(profile, |role| source.seed(role))
    }

    fn load_slots(
        profile: AuthorityProfile,
        read: impl Fn(AuthorityRole) -> Result<Option<RoleSigner>, SeedSourceError>,
    ) -> Result<Self, KernelAuthoritiesError> {
        let load = |role| -> Result<RoleSigner, KernelAuthoritiesError> {
            let signer = read(role)
                .map_err(|_| KernelAuthoritiesError::SeedSource { role })?
                .ok_or(KernelAuthoritiesError::MissingSeed { role })?;
            if signer.role() != role {
                return Err(KernelAuthoritiesError::SlotRoleMismatch {
                    slot: role,
                    role: signer.role(),
                });
            }
            Ok(signer)
        };
        let optional = |role| profile.requires(role).then(|| load(role)).transpose();
        let spec = KernelAuthoritiesSpec {
            receipt: load(AuthorityRole::Receipt)?,
            dispatch: load(AuthorityRole::Dispatch)?,
            capability: load(AuthorityRole::Capability)?,
            checkpoint: optional(AuthorityRole::Checkpoint)?,
            finding_pool: optional(AuthorityRole::FindingPool)?,
            exempt_dsse: optional(AuthorityRole::ExemptDsse)?,
        };
        Self::new(spec, profile)
    }

    /// Derive the single-node signers using the canonical role labels as HKDF info.
    pub fn derive_local(root: &LocalRootSeed) -> Result<Self, KernelAuthoritiesError> {
        let source = LocalSeeds(Hkdf::<Sha512>::new(
            Some(b"chio.authority-seed.v1"),
            root.0.as_ref(),
        ));
        Self::from_seeds(&source, AuthorityProfile::Local)
    }
}

#[cfg(test)]
mod tests;
