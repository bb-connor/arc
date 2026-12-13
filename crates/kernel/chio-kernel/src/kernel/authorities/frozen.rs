//! Public signer selection for work that must resume under its original key.

use chio_core_types::crypto::{AuthorityRole, KeyId, PublicKey};
use serde::{Deserialize, Serialize};

use super::{KernelAuthorities, KernelAuthoritiesError};

#[cfg(test)]
mod tests;

impl crate::ChioKernel {
    /// Compare the complete installed signer set with its independent owner.
    /// This is a boot check only. It issues no operation or signing authority.
    #[must_use]
    pub fn has_installed_authorities(&self, expected: &KernelAuthorities) -> bool {
        std::ptr::eq(self.authority_snapshot().authorities(), expected)
    }
}

/// A selected role and key ID. This carries no signing capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrozenSignerIdentityV1 {
    role: AuthorityRole,
    key_id: KeyId,
}

impl FrozenSignerIdentityV1 {
    // Persisted role and ID are a constraint on an independently selected
    // original. They never supply a key or authorize a new signature.
    pub(crate) fn is_receipt(&self) -> bool {
        self.role == AuthorityRole::Receipt
    }

    pub(crate) fn matches_receipt_key(&self, key: &PublicKey) -> bool {
        self.is_receipt() && self.key_id == key.id()
    }

    pub(crate) fn original_receipt_key<'a>(
        &self,
        original: &'a KernelAuthorities,
    ) -> Option<&'a PublicKey> {
        let key = &original.receipt.key;
        self.matches_receipt_key(key).then_some(key)
    }

    pub(crate) fn deserialize_receipt<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Self, D::Error> {
        let identity = Self::deserialize(deserializer)?;
        if !identity.is_receipt() {
            return Err(serde::de::Error::custom("expected Receipt signer role"));
        }
        Ok(identity)
    }

    #[cfg(any(test, feature = "admission-test-support"))]
    pub(crate) fn receipt_for_test(key: &PublicKey) -> Self {
        Self {
            role: AuthorityRole::Receipt,
            key_id: key.id(),
        }
    }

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
