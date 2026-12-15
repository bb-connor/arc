//! Original authority for a single durable admission operation.
//!
//! A durable row can locate independent custody. It cannot supply the keys
//! used to verify its own contents. This module deliberately exposes neither
//! a serializable authority nor a signing handle.

use std::sync::Arc;

use chio_core_types::crypto::{AuthorityRole, PublicKey, RoleKeyResolver};

use crate::kernel::authorities::KernelAuthoritySnapshot;

mod enrollment;
mod retention;
mod threshold;
pub(crate) use enrollment::OriginalEnrollmentId;
pub use enrollment::{OriginalToolEnrollment, OriginalToolRotationGuard};
pub use retention::{
    FenceStore, InProcessToolCustody, IndependentToolCustody, RetainedToolOrigins,
};
pub use threshold::{OriginalThresholdAuthority, OriginalThresholdRoute};

use super::{
    AdmissionExecutionNonceReservationV1, AdmissionOperationBindingV1,
    AdmissionOperationStoreError, AdmissionOperationV1, RetainedToolAdmissionRequestV1,
};

/// A historical lookup never grants permission to commit a new effect.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionAuthorityUse {
    /// Verify the original selection and its continuing authorization.
    Fresh,
    /// Authenticate retained evidence only, including after rotation.
    Historical,
}

/// Host custody for independently retained, authenticated admission bindings.
///
/// Lookup must compare the complete original binding, including the authority,
/// tenant, request, policy and participant requirements. Implementations must
/// not consult an untrusted row for trust material or select a replacement
/// signing key when an original is missing. A fresh grant must stay fenced
/// against rotation through the caller's commit. A provider unable to hold
/// that fence must refuse the fresh lookup. Lookups may occur in a writer
/// transaction and must never re-enter the same store.
pub trait OriginalAdmissionAuthorities: Send + Sync {
    /// Resolve exactly one operation and one permitted use.
    ///
    /// # Errors
    /// Refuse missing, ambiguous, or unqualified original authority.
    fn resolve(
        &self,
        binding: &AdmissionOperationBindingV1,
        usage: AdmissionAuthorityUse,
    ) -> Result<OriginalAdmissionAuthority, AdmissionOperationStoreError>;

    /// Return the authenticated issuance from the original host enrollment.
    /// For fresh use, fence retirement through the caller's commit. A row
    /// or a proposal supplied by the caller cannot establish the enrollment.
    ///
    /// # Errors
    /// Refuse an absent, ambiguous, substituted or retired authorization.
    fn resolve_threshold(
        &self,
        _binding: &AdmissionOperationBindingV1,
        _usage: AdmissionAuthorityUse,
    ) -> Result<OriginalThresholdAuthority, AdmissionOperationStoreError> {
        Err(AdmissionOperationStoreError::Unavailable(
            "original threshold approval authority is unavailable".into(),
        ))
    }
}

/// An explicit refusal for stores with no independent custody installed.
/// Operations requiring a signature cannot use this as a verifier.
#[derive(Debug)]
pub struct UnavailableOriginalAdmissionAuthorities;

impl OriginalAdmissionAuthorities for UnavailableOriginalAdmissionAuthorities {
    fn resolve(
        &self,
        _binding: &AdmissionOperationBindingV1,
        _usage: AdmissionAuthorityUse,
    ) -> Result<OriginalAdmissionAuthority, AdmissionOperationStoreError> {
        { let bt = std::backtrace::Backtrace::force_capture().to_string(); let frames: Vec<&str> = bt.lines().filter(|l| l.contains("chio_") && !l.contains("backtrace")).take(16).map(str::trim).collect(); eprintln!("UNAVX {}", frames.join(" <- ")); }
        Err(AdmissionOperationStoreError::Unavailable(
            "original admission authority is unavailable".into(),
        ))
    }
}

/// An opaque verification credential. It cannot be reconstructed from
/// persisted evidence, a key ID, or a snapshot generation.
pub struct OriginalAdmissionAuthority {
    binding: AdmissionOperationBindingV1,
    original: Arc<KernelAuthoritySnapshot>,
    receipt: PublicKey,
    usage: AdmissionAuthorityUse,
    enrollment_id: Option<Arc<OriginalEnrollmentId>>,
    // Keep the host's rotation lease alive even if the paired recovery drops.
    guard: Option<Arc<dyn OriginalToolRotationGuard>>,
}

impl OriginalAdmissionAuthority {
    /// Only a kernel-sealed enrollment supplies the binding and snapshot.
    pub(crate) fn from_enrollment(
        enrollment: &OriginalToolEnrollment,
        usage: AdmissionAuthorityUse,
        guard: Option<Arc<dyn OriginalToolRotationGuard>>,
    ) -> Result<Self, AdmissionOperationStoreError> {
        let binding = enrollment.binding();
        binding.validate()?;
        let original = enrollment.snapshot();
        let authority = Self {
            binding: binding.clone(),
            original: Arc::clone(original),
            receipt: Self::selected_receipt(original)?,
            usage,
            enrollment_id: Some(Arc::clone(enrollment.identity())),
            guard,
        };
        authority.require_binding(binding, usage)?;
        Ok(authority)
    }

    fn selected_receipt(
        original: &KernelAuthoritySnapshot,
    ) -> Result<PublicKey, AdmissionOperationStoreError> {
        original
            .authorities()
            .key_id(AuthorityRole::Receipt)
            .and_then(|id| original.resolve(AuthorityRole::Receipt, &id))
            .ok_or(AdmissionOperationStoreError::Fenced)
    }

    /// Identical bindings and role keys can occur on distinct attempts.
    pub(crate) fn matches_tool_enrollment(
        &self,
        other: Option<&Arc<OriginalEnrollmentId>>,
    ) -> bool {
        match (self.enrollment_id.as_ref(), other) {
            (Some(ours), Some(theirs)) => Arc::ptr_eq(ours, theirs),
            #[cfg(any(test, feature = "admission-test-support"))]
            (None, None) => true,
            _ => false,
        }
    }

    /// A fixture supplies the original selection independently of the row.
    ///
    /// # Errors
    /// Reject a missing or ambiguous active slot.
    #[cfg(any(test, feature = "admission-test-support"))]
    pub fn for_test(
        binding: &AdmissionOperationBindingV1,
        original: Arc<KernelAuthoritySnapshot>,
        usage: AdmissionAuthorityUse,
    ) -> Result<Self, AdmissionOperationStoreError> {
        let receipt = Self::selected_receipt(&original)?;
        let authority = Self {
            binding: binding.clone(),
            original,
            receipt,
            usage,
            enrollment_id: None,
            guard: None,
        };
        authority.require_binding(binding, usage)?;
        Ok(authority)
    }

    /// Verify the full operation identity, intended use and both slot pins.
    ///
    /// # Errors
    /// A substituted binding, changed purpose or inconsistent selection is fenced.
    pub fn require_binding(
        &self,
        binding: &AdmissionOperationBindingV1,
        usage: AdmissionAuthorityUse,
    ) -> Result<(), AdmissionOperationStoreError> {
        let dispatch = self.original.dispatch_id();
        let receipt = self.receipt.id();
        if let Some(id) = &self.enrollment_id {
            id.require_live()?;
        }
        if self.usage != usage
            || &self.binding != binding
            || receipt == dispatch
            || self.dispatch_key().id() != dispatch
            || !self
                .original
                .matches_active_key(AuthorityRole::Receipt, &self.receipt)
            || !self
                .original
                .matches_active_key(AuthorityRole::Dispatch, self.dispatch_key())
        {
            return Err(AdmissionOperationStoreError::Fenced);
        }
        match (usage, self.guard.as_ref(), self.enrollment_id.as_ref()) {
            (AdmissionAuthorityUse::Fresh, Some(guard), Some(_)) => guard.require_current(binding),
            (AdmissionAuthorityUse::Historical, None, Some(_)) => Ok(()),
            #[cfg(any(test, feature = "admission-test-support"))]
            (_, None, None) => Ok(()),
            _ => Err(AdmissionOperationStoreError::Fenced),
        }
    }

    /// The selected Dispatch key, also used for the coordinator business ID.
    #[must_use]
    pub fn dispatch_key(&self) -> &PublicKey {
        self.original.dispatch_key()
    }

    /// The independent Receipt key for the original operation.
    #[must_use]
    pub fn receipt_key(&self) -> &PublicKey {
        &self.receipt
    }

    /// The original active bilateral verification key, if installed.
    /// Check the operation binding and intended use before verification.
    #[must_use]
    pub fn exempt_dsse_key(&self) -> Option<&PublicKey> {
        self.original
            .authorities()
            .slot_keys()
            .find_map(|(role, key)| (role == AuthorityRole::ExemptDsse).then_some(key))
            .filter(|key| {
                self.original
                    .matches_active_key(AuthorityRole::ExemptDsse, key)
            })
    }

    /// Resolve a public pin for an already checked original. A signing
    /// selection must also supply a separate fresh grant from that very
    /// enrollment. Neither grant exposes the original snapshot or signer.
    pub(crate) fn federation_peer_dsse_key(
        &self,
        kernel_id: &str,
        identity: &PublicKey,
        fresh: Option<&Self>,
    ) -> Option<&PublicKey> {
        if let Some(fresh) = fresh {
            if std::ptr::eq(self, fresh)
                || !self.matches_tool_enrollment(fresh.enrollment_id.as_ref())
                || !Arc::ptr_eq(&self.original, &fresh.original)
            {
                return None;
            }
            fresh
                .require_binding(&self.binding, AdmissionAuthorityUse::Fresh)
                .ok()?;
        }
        self.original
            .authorities()
            .federation_peer_dsse_key(kernel_id, identity)
    }

    /// Capture a public receipt selection only from this enrolled operation.
    pub(crate) fn frozen_receipt(
        &self,
    ) -> Result<crate::FrozenSignerIdentityV1, AdmissionOperationStoreError> {
        self.require_binding(&self.binding, self.usage)?;
        self.original
            .authorities()
            .freeze(AuthorityRole::Receipt)
            .map_err(|_| AdmissionOperationStoreError::Fenced)
    }

    /// Recheck an exact reservation using the original private selection.
    /// This does not grant permission to execute a historical reservation.
    ///
    /// # Errors
    /// Refuse a different operation, invalid original request or invalid nonce.
    pub fn verify_reservation(
        &self,
        bytes: &[u8],
        operation: &AdmissionOperationV1,
        original: &RetainedToolAdmissionRequestV1,
        now_unix_ms: u64,
    ) -> Result<AdmissionExecutionNonceReservationV1, AdmissionOperationStoreError> {
        self.require_binding(operation.binding(), self.usage)?;
        AdmissionExecutionNonceReservationV1::from_canonical_bytes(
            bytes,
            operation,
            original,
            &self.original,
            now_unix_ms,
        )
    }
}
