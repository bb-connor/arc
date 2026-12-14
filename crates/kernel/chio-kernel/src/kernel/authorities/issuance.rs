//! A short-lived local publication guard for control-plane issuance.
//!
//! The host separately authenticates the active head and holds its rotation
//! guard until lineage publication completes. This view grants no signing key.
use arc_swap::ArcSwap;
use chio_core_types::crypto::{AuthorityRole, KeyId, PublicKey};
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
        let current = self.current.upgrade().ok_or(KernelBuildError::Stale)?;
        let snapshot = select_request(&current);
        if !std::ptr::eq(snapshot.authorities(), expected) {
            return Err(KernelBuildError::Stale);
        }
        let permit = acquire_original_use(&snapshot).ok_or(KernelBuildError::Stale)?;
        let issuer = expected
            .key_id(AuthorityRole::Capability)
            .and_then(|id| snapshot.current_capability_issuer(&id))
            .ok_or(KernelBuildError::Stale)?;
        let lease = CapabilityIssuerLease {
            owner: self.current.clone(),
            snapshot,
            issuer,
            _permit: permit,
        };
        self.require_current(&lease)?;
        Ok(lease)
    }

    /// # Errors
    /// A lease belongs to exactly one publisher and one live snapshot, even
    /// if a second publisher uses the same slots and trust roots.
    pub fn require_current(&self, lease: &CapabilityIssuerLease) -> Result<(), KernelBuildError> {
        let current = self.current.upgrade().ok_or(KernelBuildError::Stale)?;
        if !self.current.ptr_eq(&lease.owner)
            || !Arc::ptr_eq(&select_request(&current), &lease.snapshot)
        {
            return Err(KernelBuildError::Stale);
        }
        Ok(())
    }
}

impl CapabilityIssuerLease {
    /// Only the installed Capability slot can be the local issuing head.
    #[must_use]
    pub fn issuer(&self) -> &PublicKey {
        &self.issuer
    }

    /// Active policy only. A key kept solely for verification is excluded.
    #[must_use]
    pub fn current_capability_issuer(&self, id: &KeyId) -> Option<PublicKey> {
        self.snapshot.current_capability_issuer(id)
    }
}
