//! In-process evidence of the actual classified preparation. Persisted
//! dispatch bindings are comparison targets, never an issuance mechanism.
use super::*;

/// Borrow of a successfully reserved or committed, authenticated live request.
///
/// This evidence cannot be reconstructed from a plan, journal, executor
/// generation or current keys. The original owner must outlive every use.
/// A restart needs a separate independently authenticated history source.
#[must_use]
pub struct OriginalActiveResponseAuthority<'a> {
    selection: &'a FreshSelection<'a>,
    operation: &'a AdmissionOperation,
    approval: &'a ApprovalReservation,
}

impl FreshActiveResponsePreparation<'_> {
    pub(in crate::kernel::active_response_coordinator) fn original_authority(
        &self,
    ) -> OriginalActiveResponseAuthority<'_> {
        OriginalActiveResponseAuthority {
            selection: &self.selection,
            operation: &self.reserved,
            approval: &self.created,
        }
    }
}

impl FreshActiveResponseCommit<'_> {
    pub(in crate::kernel::active_response_coordinator) fn original_authority(
        &self,
    ) -> OriginalActiveResponseAuthority<'_> {
        OriginalActiveResponseAuthority {
            selection: &self.selection,
            operation: &self.committed,
            approval: &self.applied,
        }
    }
}

impl OriginalActiveResponseAuthority<'_> {
    pub(in crate::kernel) fn require_binding(
        &self,
        kernel: &ChioKernel,
        request: &ActiveResponseAdmissionRequest,
        binding: &PreparedActiveResponseDispatchBinding,
    ) -> Result<&KernelAuthoritySnapshot, KernelError> {
        let selected = self.selection;
        selected.require_owner(kernel, request)?;
        let verified = &selected.verified;
        if !self
            .operation
            .has_same_prepared_binding(&verified.operation)
            || self.approval.operation_id() != self.operation.operation_id()
            || self.approval.approval_set() != verified.approval_set.as_ref()
            || !matches!(
                (
                    self.operation.state(),
                    self.operation.dispatch_state(),
                    self.approval.state()
                ),
                (
                    AdmissionOperationState::ApprovalReserved,
                    AdmissionDispatchState::NotStarted,
                    ReplayReservationState::Reserved
                ) | (
                    AdmissionOperationState::DispatchCommitted,
                    AdmissionDispatchState::Committed,
                    ReplayReservationState::Committed
                )
            )
            || !std::ptr::eq(
                selected.request.fresh_live_admission(),
                request.fresh_live_admission(),
            )
            || selected.execution.response_plan() != request.response_plan()
            || verified.authorized_at_unix_ms != binding.authorized_at_unix_ms
            || selected.execution.authorized_at_unix_ms() != binding.authorized_at_unix_ms
            || selected.binding()? != *binding
        {
            return Err(active_response_denied(
                "active-response original claim does not match the prepared binding",
            ));
        }
        Ok(selected.original.as_ref())
    }

    pub(in crate::kernel) fn require_plan(
        &self,
        kernel: &ChioKernel,
        plan: &ResponsePlan,
        binding: &PreparedActiveResponseDispatchBinding,
    ) -> Result<&ActiveResponseAdmissionRequest, KernelError> {
        let request = self.selection.request;
        self.require_binding(kernel, request, binding)?;
        if request.response_plan() != plan {
            return Err(active_response_denied(
                "active-response original plan changed",
            ));
        }
        Ok(request)
    }

    pub(in crate::kernel::active_response_coordinator) fn require_prepared(
        &self,
        kernel: &ChioKernel,
        request: &ActiveResponseAdmissionRequest,
        prepared: &PreparedActiveResponseAdmission,
    ) -> Result<&KernelAuthoritySnapshot, KernelError> {
        self.selection.require_owner(kernel, request)?;
        let PreparedActiveResponseAdmission::Governed(reservation) = prepared else {
            // The automatic claim API does not classify creation.
            return Err(active_response_denied(
                "automatic preparation lacks original creation evidence",
            ));
        };
        if !reservation
            .operation
            .has_same_prepared_binding(self.operation)
            || reservation.approval_set.as_ref() != self.approval.approval_set()
            || reservation.policy_decision_hash != self.selection.verified.policy_decision_hash
            || reservation.authorized_at_unix_ms != self.selection.verified.authorized_at_unix_ms
        {
            return Err(active_response_denied(
                "active-response preparation differs from original authority",
            ));
        }
        self.require_binding(
            kernel,
            request,
            &prepared.durable_dispatch_binding(request.response_plan())?,
        )
    }

    /// Only a classified reserve can advance to a fresh dispatch. An equal
    /// readback after a lost acknowledgement cannot issue a permit.
    pub(in crate::kernel::active_response_coordinator) fn commit_reserved(
        &self,
        operation: &AdmissionOperation,
        reservation: &GovernedActiveResponseReservation,
    ) -> Result<AdmissionOperation, KernelError> {
        if operation != self.operation || self.approval.state() != ReplayReservationState::Reserved
        {
            return Err(active_response_denied(
                "active-response original reservation changed",
            ));
        }
        let (committed, _) =
            self.selection
                .commit_reserved(operation, self.approval, Some(reservation))?;
        Ok(committed)
    }

    pub(in crate::kernel::active_response_coordinator) fn check_committed(
        &self,
        operation: &AdmissionOperation,
    ) -> Result<(), KernelError> {
        let selected = self.selection;
        let id = operation.operation_id();
        let stored = selected
            .approvals
            .get_approval_reservation(id)
            .map_err(|error| active_response_internal(error.to_string()))?
            .ok_or_else(|| active_response_denied("committed active-response approval missing"))?;
        if !operation.has_same_prepared_binding(self.operation)
            || stored.operation_id() != id
            || stored.approval_set() != selected.verified.approval_set.as_ref()
            || stored.state() != ReplayReservationState::Committed
            || selected.kernel.load_active_response_operation(id)? != *operation
        {
            return Err(active_response_denied(
                "retained active-response commitment differs from original",
            ));
        }
        selected.recheck_live(None)
    }

    pub(in crate::kernel::active_response_coordinator) fn check_before_execution(
        &self,
        permit: &ActiveResponseDispatchPermit,
    ) -> Result<(), KernelError> {
        let selected = self.selection;
        if !permit.operation.has_same_prepared_binding(self.operation) {
            return Err(active_response_denied(
                "committed active-response operation changed",
            ));
        }
        // No new authority arises here. For a fresh dispatch the exact
        // classified commit already succeeded under this executor gate.
        if permit.recovery {
            return self.check_committed(&permit.operation);
        }
        {
            let stored = selected
                .approvals
                .get_approval_reservation(permit.operation.operation_id())
                .map_err(|error| active_response_internal(error.to_string()))?
                .ok_or_else(|| {
                    active_response_denied("committed active-response approval missing")
                })?;
            selected.check_state(
                &permit.operation,
                &stored,
                ReplayReservationState::Committed,
            )?;
        }
        selected.recheck_live(None)
    }
}
