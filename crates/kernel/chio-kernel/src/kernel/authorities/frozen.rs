//! In-memory signer selection for work that must resume under its original key.

use chio_core_types::crypto::{AuthorityRole, KeyId};

use super::{KernelAuthorities, KernelAuthoritiesError};

#[cfg(test)]
mod tests;

/// A selected role and key ID. This carries no signing capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrozenSignerIdentityV1 {
    role: AuthorityRole,
    key_id: KeyId,
}

impl FrozenSignerIdentityV1 {
    #[must_use]
    pub fn role(&self) -> AuthorityRole {
        self.role
    }

    #[must_use]
    pub fn key_id(&self) -> KeyId {
        self.key_id
    }
}

/// The recorded key is no longer selected for this role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("original signer is no longer selected for {role}")]
pub struct FrozenSignerMismatch {
    pub role: AuthorityRole,
}

impl KernelAuthorities {
    /// Capture only the active slot from this immutable snapshot.
    pub fn freeze(
        &self,
        role: AuthorityRole,
    ) -> Result<FrozenSignerIdentityV1, KernelAuthoritiesError> {
        let key_id = self
            .key_id(role)
            .ok_or(KernelAuthoritiesError::MissingSlot { role })?;
        Ok(FrozenSignerIdentityV1 { role, key_id })
    }

    /// Check a retained selection against this snapshot before resuming work.
    /// The caller binds the required roles and operation identity. A retired
    /// key retained for verification cannot authorize a signature.
    pub fn require_frozen(
        &self,
        identity: &FrozenSignerIdentityV1,
    ) -> Result<(), FrozenSignerMismatch> {
        if self.key_id(identity.role) != Some(identity.key_id) {
            return Err(FrozenSignerMismatch {
                role: identity.role,
            });
        }
        Ok(())
    }
}
