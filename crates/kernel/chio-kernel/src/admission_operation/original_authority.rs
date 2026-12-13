//! Original authority for a single durable admission operation.
//!
//! A durable row can locate independent custody. It cannot supply the keys
//! used to verify its own contents. This module deliberately exposes neither
//! a serializable authority nor a signing handle.

use std::sync::Arc;

use chio_core_types::crypto::{AuthorityRole, PublicKey, RoleKeyResolver};

use crate::kernel::authorities::KernelAuthoritySnapshot;

mod threshold;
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
}

impl OriginalAdmissionAuthority {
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
        let receipt = original
            .authorities()
            .key_id(AuthorityRole::Receipt)
            .and_then(|id| original.resolve(AuthorityRole::Receipt, &id))
            .ok_or(AdmissionOperationStoreError::Fenced)?;
        let authority = Self {
            binding: binding.clone(),
            original,
            receipt,
            usage,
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
        let slots = self.original.authorities();
        if self.usage != usage
            || &self.binding != binding
            || receipt == dispatch
            || slots.key_id(AuthorityRole::Receipt) != Some(receipt)
            || slots.key_id(AuthorityRole::Dispatch) != Some(dispatch)
            || self.dispatch_key().id() != dispatch
            || self
                .original
                .resolve(AuthorityRole::Receipt, &receipt)
                .as_ref()
                != Some(&self.receipt)
            || self
                .original
                .resolve(AuthorityRole::Dispatch, &dispatch)
                .as_ref()
                != Some(self.dispatch_key())
        {
            return Err(AdmissionOperationStoreError::Fenced);
        }
        Ok(())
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
