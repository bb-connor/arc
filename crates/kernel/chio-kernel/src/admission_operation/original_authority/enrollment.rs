//! Independent host custody of one authenticated tool admission.
//!
//! Only the kernel creates an enrollment. The host owns its lifetime and
//! must retain it separately from the operation journal. No signer, secret,
//! serialized capability, or snapshot is exposed to the host.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use chio_kernel_core::VerifiedCapability;

use super::{
    AdmissionAuthorityUse, AdmissionOperationBindingV1, AdmissionOperationStoreError,
    KernelAuthoritySnapshot, OriginalAdmissionAuthority, RetainedToolAdmissionRequestV1,
};
use crate::kernel::authorities::publication::{acquire_original_use, OriginalUsePermit};
use crate::runtime::ToolCallRequest;
use crate::OriginalToolRecovery;

#[cfg(test)]
mod corroboration;

/// One allocation per capture, shared by both credentials. An uncertain
/// or rejected first write fences all outstanding and future lookups.
#[derive(Default)]
pub(crate) struct OriginalEnrollmentId {
    abandoned: AtomicBool,
}

impl OriginalEnrollmentId {
    pub(crate) fn abandon(&self) {
        self.abandoned.store(true, Ordering::Release);
    }

    pub(crate) fn require_live(&self) -> Result<(), AdmissionOperationStoreError> {
        if self.abandoned.load(Ordering::Acquire) {
            return Err(AdmissionOperationStoreError::Fenced);
        }
        Ok(())
    }
}

/// An owned host lease on the original authority selection.
///
/// Acquire this independently of the journal, before granting fresh use.
/// The lease must prevent rotation, revocation or replacement of that
/// selection through the caller's commit. Keep it for the entire commit
/// even if a store consumes and drops both credentials early. Neither a
/// point-in-time key comparison nor a generation number establishes a lease.
/// Checking it must not re-enter the admission store or acquire a writer
/// lock already held by the caller.
pub trait OriginalToolRotationGuard: Send + Sync {
    /// Confirm the complete admission identity and the live lease.
    ///
    /// # Errors
    /// Refuse a changed binding, unavailable fence or retired selection.
    fn require_current(
        &self,
        binding: &AdmissionOperationBindingV1,
    ) -> Result<(), AdmissionOperationStoreError>;
}

// Keep local publication excluded for exactly the lifetime of the pair,
// even when the two resolvers return and drop their halves separately.
// Holding a historical enrollment alone must never delay a reload.
struct FreshOriginalUse {
    host: Arc<dyn OriginalToolRotationGuard>,
    _local: OriginalUsePermit,
}

impl OriginalToolRotationGuard for FreshOriginalUse {
    fn require_current(
        &self,
        binding: &AdmissionOperationBindingV1,
    ) -> Result<(), AdmissionOperationStoreError> {
        self.host.require_current(binding)
    }
}

/// Opaque custody of a single verified admission before its first projection.
///
/// Both provider slots must use this same instance. An enrollment cannot be
/// reconstructed from a retained request, a journal row or the current keys.
/// If the independent host no longer has it, both lookups must refuse.
pub struct OriginalToolEnrollment {
    identity: Arc<OriginalEnrollmentId>,
    binding: AdmissionOperationBindingV1,
    snapshot: Arc<KernelAuthoritySnapshot>,
    verified: VerifiedCapability,
    request: ToolCallRequest,
    retained: RetainedToolAdmissionRequestV1,
}

type OriginalPair = (OriginalAdmissionAuthority, OriginalToolRecovery);

impl OriginalToolEnrollment {
    /// Called at the original admission boundary, after full capability
    /// verification and before moving any attempt into independent custody.
    pub(crate) fn capture(
        binding: &AdmissionOperationBindingV1,
        snapshot: Arc<KernelAuthoritySnapshot>,
        verified: &VerifiedCapability,
        request: &ToolCallRequest,
        retained: &RetainedToolAdmissionRequestV1,
    ) -> Result<Self, AdmissionOperationStoreError> {
        // Classify before cloning. Never copy an unsupported one-shot proof
        // into host custody, even temporarily on a rejected attempt.
        if !OriginalToolRecovery::supports_plain_enrollment(binding, request, retained) {
            return Err(AdmissionOperationStoreError::Fenced);
        }
        let original = Self {
            identity: Arc::default(),
            binding: binding.clone(),
            snapshot,
            verified: verified.clone(),
            request: request.clone(),
            retained: retained.clone(),
        };
        // Validate the complete pair, including the signed envelope and
        // original active role pins, before the host can observe anything.
        original.historical(binding)?;
        Ok(original)
    }

    /// The exact authenticated operation, including the tenant and policy.
    #[must_use]
    pub fn binding(&self) -> &AdmissionOperationBindingV1 {
        &self.binding
    }

    /// Issue credentials solely for comparison with historical evidence.
    ///
    /// # Errors
    /// Reject another binding or an inconsistent original.
    pub fn historical(
        &self,
        binding: &AdmissionOperationBindingV1,
    ) -> Result<OriginalPair, AdmissionOperationStoreError> {
        self.pair(binding, AdmissionAuthorityUse::Historical, None)
    }

    /// Keep the independently acquired rotation fence with each credential.
    /// This grants neither dispatch nor permission to sign a new request.
    ///
    /// # Errors
    /// Reject another binding, an inconsistent original or an invalid lease.
    pub fn fresh(
        &self,
        binding: &AdmissionOperationBindingV1,
        guard: Arc<dyn OriginalToolRotationGuard>,
    ) -> Result<OriginalPair, AdmissionOperationStoreError> {
        let lease = FreshOriginalUse {
            host: guard,
            _local: acquire_original_use(&self.snapshot)
                .ok_or(AdmissionOperationStoreError::Fenced)?,
        };
        self.pair(binding, AdmissionAuthorityUse::Fresh, Some(Arc::new(lease)))
    }

    fn pair(
        &self,
        binding: &AdmissionOperationBindingV1,
        usage: AdmissionAuthorityUse,
        guard: Option<Arc<dyn OriginalToolRotationGuard>>,
    ) -> Result<OriginalPair, AdmissionOperationStoreError> {
        if binding != &self.binding {
            return Err(AdmissionOperationStoreError::Fenced);
        }
        let authority = OriginalAdmissionAuthority::from_enrollment(self, usage, guard.clone())?;
        let recovery = OriginalToolRecovery::from_enrollment(self, usage, guard)?;
        Ok((authority, recovery))
    }

    pub(crate) fn identity(&self) -> &Arc<OriginalEnrollmentId> {
        &self.identity
    }

    pub(crate) fn snapshot(&self) -> &Arc<KernelAuthoritySnapshot> {
        &self.snapshot
    }

    pub(crate) fn verified(&self) -> &VerifiedCapability {
        &self.verified
    }

    pub(crate) fn request(&self) -> &ToolCallRequest {
        &self.request
    }

    pub(crate) fn retained(&self) -> &RetainedToolAdmissionRequestV1 {
        &self.retained
    }
}
