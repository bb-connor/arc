//! A short-lived local publication guard for issuance and lineage verification.
//!
//! The host separately authenticates the active head and holds its rotation
//! guard until lineage publication completes. This view grants no signing key.
use arc_swap::ArcSwap;
use chio_core_types::crypto::{AuthorityRole, KeyId, PublicKey, RoleKeyResolver};
use std::sync::{Arc, Weak};

use super::publication::{acquire_original_use, select_request, OriginalUsePermit};
use super::{KernelAuthorities, KernelAuthoritySnapshot};
use crate::KernelBuildError;

#[cfg(test)]
mod tests;

/// An issuing service can observe one kernel's publications without retaining
/// the kernel or acquiring any signing backend.
#[derive(Clone)]
pub struct CapabilityIssuerView {
    current: Weak<ArcSwap<KernelAuthoritySnapshot>>,
}

/// Pins the exact installation and verification policy selected at entry.
/// Dropping the final lease allows a pending replacement to be retried.
#[must_use]
pub struct CapabilityIssuerLease {
    owner: Weak<ArcSwap<KernelAuthoritySnapshot>>,
    snapshot: Arc<KernelAuthoritySnapshot>,
    issuer: PublicKey,
    _permit: OriginalUsePermit,
}

impl crate::ChioKernel {
    #[must_use]
    pub fn capability_issuer_view(&self) -> CapabilityIssuerView {
        CapabilityIssuerView::new(&self.authorities)
    }
}

impl CapabilityIssuerView {
    fn new(live: &Arc<ArcSwap<KernelAuthoritySnapshot>>) -> Self {
        Self {
            current: Arc::downgrade(live),
        }
    }

    /// Select and protect the same slot allocation the host independently
    /// enrolled. Acquire before any signer call or policy-dependent read.
    ///
    /// # Errors
    /// Refuse a lost publisher, replacement, wrong installation or missing pin.
    pub fn acquire(
        &self,
        expected: &KernelAuthorities,
    ) -> Result<CapabilityIssuerLease, KernelBuildError> {
        self.acquire_selected(Some(expected))
    }

    /// Pin the published Capability verification policy without consulting a
    /// signer. Keep this lease through the lineage operation and recheck it
    /// before committing a result. Issuance still requires an enrolled host.
    ///
    /// # Errors
    /// Refuse a lost publisher, retired snapshot or missing local issuer.
    pub fn acquire_for_verification(&self) -> Result<CapabilityIssuerLease, KernelBuildError> {
        self.acquire_selected(None)
    }

    fn acquire_selected(
        &self,
        expected: Option<&KernelAuthorities>,
    ) -> Result<CapabilityIssuerLease, KernelBuildError> {
        let snapshot = {
            let current = self.current.upgrade().ok_or(KernelBuildError::Stale)?;
            select_request(&current)
        };
        let installed = snapshot.authorities();
        if expected.is_some_and(|slots| !std::ptr::eq(installed, slots)) {
            return Err(KernelBuildError::Stale);
        }
        let permit = acquire_original_use(&snapshot).ok_or(KernelBuildError::Stale)?;
        let issuer = installed
            .key_id(AuthorityRole::Capability)
            .and_then(|id| snapshot.current_capability_issuer(&id))
            .ok_or(KernelBuildError::Stale)?;
        let lease = CapabilityIssuerLease {
            owner: self.current.clone(),
            snapshot,
            issuer,
            _permit: permit,
        };
        lease.require_current()?;
        Ok(lease)
    }

    /// # Errors
    /// A lease belongs to exactly one publisher and one live snapshot, even
    /// if a second publisher uses the same slots and trust roots.
    pub fn require_current(&self, lease: &CapabilityIssuerLease) -> Result<(), KernelBuildError> {
        if !self.current.ptr_eq(&lease.owner) {
            return Err(KernelBuildError::Stale);
        }
        lease.require_current()
    }
}

impl CapabilityIssuerLease {
    /// Check the original publisher and exact snapshot without reacquiring a
    /// permit or entering a host callback.
    ///
    /// # Errors
    /// Refuse a withdrawn publisher or a different snapshot, even if the
    /// replacement has identical keys.
    pub fn require_current(&self) -> Result<(), KernelBuildError> {
        let current = self.owner.upgrade().ok_or(KernelBuildError::Stale)?;
        if !Arc::ptr_eq(&select_request(&current), &self.snapshot) {
            return Err(KernelBuildError::Stale);
        }
        Ok(())
    }

    /// Only the installed Capability slot can be the local issuing head.
    #[must_use]
    pub fn issuer(&self) -> &PublicKey {
        &self.issuer
    }

    /// Active policy only. A key kept solely for verification is excluded.
    #[must_use]
    pub fn current_capability_issuer(&self, id: &KeyId) -> Option<PublicKey> {
        let key = self.snapshot.current_capability_issuer(id)?;
        self.require_current().ok()?;
        Some(key)
    }
}

/// Verification includes explicitly retained Capability history. Only
/// `current_capability_issuer` restricts the result to live issuance policy.
impl RoleKeyResolver for CapabilityIssuerLease {
    fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey> {
        if role != AuthorityRole::Capability {
            return None;
        }
        let key = self
            .snapshot
            .resolve(role, id)
            .filter(|key| key.id() == *id)?;
        self.require_current().ok()?;
        Some(key)
    }
}
