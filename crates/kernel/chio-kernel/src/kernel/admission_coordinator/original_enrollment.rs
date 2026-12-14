//! Keep first enrollment and durable admission inside the same mutation gate.
//! The host is separate from the journal. A failed first write leaves a
//! fenced reservation that no retry or later row can turn into authority.

use std::sync::Arc;

use chio_kernel_core::VerifiedCapability;

use super::{
    durable_store_error, AdmissionAuthorityUse, AdmissionBeginResult, AdmissionOperationV1,
    ChioKernel, DurableAdmissionRuntime, KernelError, OriginalAdmissionAuthority,
    OriginalToolRecovery, ToolCallRequest,
};
use crate::admission_operation::{
    AdmissionMutationGuard, AdmissionOperationBindingV1, OriginalEnrollmentId,
    OriginalToolEnrollment, RetainedToolAdmissionRequestV1,
};
use crate::kernel::authorities::KernelAuthoritySnapshot;

#[must_use]
pub(super) struct PendingEnrollment {
    id: Arc<OriginalEnrollmentId>,
    binding: AdmissionOperationBindingV1,
    committed: bool,
}

impl Drop for PendingEnrollment {
    fn drop(&mut self) {
        if !self.committed {
            self.id.abandon();
        }
    }
}

impl PendingEnrollment {
    pub(super) fn start(enrollment: &OriginalToolEnrollment) -> Self {
        Self {
            id: Arc::clone(enrollment.identity()),
            binding: enrollment.binding().clone(),
            committed: false,
        }
    }

    /// Refuse an existing row or a conflicting creation result. Neither can
    /// acknowledge the first write for this independently retained attempt.
    pub(super) fn confirm(
        mut self,
        prepared: &AdmissionOperationV1,
        result: &AdmissionBeginResult,
    ) -> Result<(), KernelError> {
        self.id.require_live().map_err(durable_store_error)?;
        if prepared.binding() != &self.binding
            || !matches!(result, AdmissionBeginResult::Created(created) if created == prepared)
        {
            return Err(DurableAdmissionRuntime::authority_mismatch());
        }
        self.committed = true;
        Ok(())
    }

    pub(super) fn corroborate(
        &self,
        runtime: &DurableAdmissionRuntime,
        prepared: &AdmissionOperationV1,
        authority: &OriginalAdmissionAuthority,
        request: &ToolCallRequest,
    ) -> Result<OriginalToolRecovery, KernelError> {
        if !authority.matches_tool_enrollment(Some(&self.id)) {
            return Err(DurableAdmissionRuntime::authority_mismatch());
        }
        let binding = prepared.binding();
        let recovery = runtime
            .original_tool_recoveries
            .resolve(binding, AdmissionAuthorityUse::Fresh)
            .map_err(durable_store_error)?;
        recovery.require_original_fresh(binding, request, authority)?;
        Ok(recovery)
    }
}

impl ChioKernel {
    /// The caller owns this operation and the mutation gate. The first
    /// replay probe happened before ownership, so check absence again here.
    #[allow(
        clippy::too_many_arguments,
        reason = "Admission and evaluation entry points take the request authority beside the existing explicit parameters; regrouping them is a separate API change."
    )]
    pub(super) fn retain_before_first_write(
        &self,
        _gate: &AdmissionMutationGuard<'_>,
        runtime: &DurableAdmissionRuntime,
        prepared: &AdmissionOperationV1,
        snapshot: &KernelAuthoritySnapshot,
        verified: &VerifiedCapability,
        request: &ToolCallRequest,
        retained: &RetainedToolAdmissionRequestV1,
    ) -> Result<PendingEnrollment, KernelError> {
        let binding = prepared.binding();
        if runtime
            .store
            .load_by_replay_key(&binding.replay_key())
            .map_err(durable_store_error)?
            .is_some()
            || runtime
                .store
                .load_by_operation_id(binding.operation_id())
                .map_err(durable_store_error)?
                .is_some()
        {
            return Err(DurableAdmissionRuntime::authority_mismatch());
        }
        // Recover shared ownership of precisely the allocation that supplied
        // verification, never a newer installation with equivalent keys.
        let original = self.authority_snapshot();
        if !std::ptr::eq(snapshot, original.as_ref()) {
            return Err(DurableAdmissionRuntime::authority_mismatch());
        }
        let enrollment =
            OriginalToolEnrollment::capture(binding, original, verified, request, retained)
                .map_err(durable_store_error)?;
        let pending = PendingEnrollment::start(&enrollment);
        runtime
            .original_tool_recoveries
            .retain_original(enrollment)
            .map_err(durable_store_error)?;
        Ok(pending)
    }
}
