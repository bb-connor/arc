//! One-use handoff for a live governed dispatch. The host keeps a portable
//! projection and this separate owner. Neither can replace the other.
use super::*;
use crate::approval::ApprovalReservationCancelOutcome;

mod compensation;
pub(in crate::kernel) use compensation::{GovernedCompensationAttempt, IssuedGovernedCompensation};

pub(in crate::kernel) struct GovernedTerminalOrigin<'a> {
    pub(in crate::kernel) original: &'a Arc<KernelAuthoritySnapshot>,
    pub(in crate::kernel) slot:
        &'a crate::kernel::admission_terminal_receipt::pending::TerminalSlot,
    pub(in crate::kernel) approval: &'a ApprovalReservation,
    pub(in crate::kernel) action: crate::security_admission_operation::AdmissionCleanupAction,
}

impl FreshSelection {
    pub(super) fn terminal_origin<'a>(
        &'a self,
        operation: &AdmissionOperation,
        approval: &'a ApprovalReservation,
    ) -> Result<GovernedTerminalOrigin<'a>, KernelError> {
        let action = crate::kernel::admission_cleanup::fresh_approval_action(
            operation,
            &self.anchor,
            &self.verified.approval_set,
        )?;
        Ok(GovernedTerminalOrigin {
            original: &self.original,
            slot: &self.terminal_slot,
            approval,
            action,
        })
    }
}

// When the operation may already exist, no failure is evidence that a
// caller can discard its durable dispatch and start over.
pub(super) fn unresolved(error: KernelError) -> KernelError {
    match error {
        KernelError::Internal(_) => error,
        _ => active_response_internal(format!(
            "governed response requires reconciliation: {error}"
        )),
    }
}

impl FreshActiveResponsePreparation {
    /// Project the reserved operation for the host's dispatch journal.
    /// Copying this projection cannot reproduce either one-use phase.
    ///
    /// # Errors
    /// Refuses an inconsistent reservation or a changed dispatch binding.
    pub fn prepared_admission(&self) -> Result<PreparedActiveResponseAdmission, KernelError> {
        let selected = &self.selection;
        let mut reservation = selected.reservation()?;
        (*reservation.operation).clone_from(&self.reserved);
        let prepared = PreparedActiveResponseAdmission::Governed(reservation);
        self.original_authority().require_prepared(
            &selected.kernel,
            &selected.request,
            &prepared,
        )?;
        Ok(prepared)
    }
}

impl ChioKernel {
    /// Reserve a previously unseen governed request. Keep the same request
    /// allocation until cancellation or execution has finished.
    ///
    /// # Errors
    /// Refuses automatic requests, unverified authority, retries, and any
    /// unclassified or uncertain store transition.
    pub fn prepare_fresh_active_response(
        self: &Arc<Self>,
        request: &Arc<ActiveResponseAdmissionRequest>,
    ) -> Result<FreshActiveResponsePreparation, KernelError> {
        self.select_fresh_active_response(request)
    }

    /// Consume the original reservation to commit its exact approval set.
    ///
    /// # Errors
    /// Failure requires reconciliation. The approval may already be committed.
    pub fn commit_fresh_active_response(
        &self,
        request: &ActiveResponseAdmissionRequest,
        fresh: FreshActiveResponsePreparation,
    ) -> Result<FreshActiveResponseCommit, FreshActiveResponseFailure> {
        match self.commit_selection(request, &fresh) {
            Ok((committed, applied)) => Ok(FreshActiveResponseCommit {
                selection: fresh.selection,
                committed,
                applied,
            }),
            Err(error) => Err(fresh.classify_failure(self, error)),
        }
    }

    /// Execute a single classified commit and publish its signed completion.
    ///
    /// # Errors
    /// An error may follow an executed effect. Preserve the operation and
    /// journal for reconciliation without repeating the effect.
    pub fn execute_fresh_active_response(
        &self,
        request: &ActiveResponseAdmissionRequest,
        fresh: FreshActiveResponseCommit,
    ) -> Result<ActiveResponseExecutionEvidence, KernelError> {
        self.execute_selection(request, fresh).map_err(unresolved)
    }

    /// Cancel exactly this reservation before any approval commitment.
    ///
    /// # Errors
    /// Refuse an unclassified or mismatched cancellation. A failed or lost
    /// acknowledgement requires reconciliation of the existing operation.
    pub fn cancel_fresh_active_response(
        &self,
        request: &ActiveResponseAdmissionRequest,
        fresh: FreshActiveResponsePreparation,
        reason: &str,
    ) -> Result<(), FreshActiveResponseFailure> {
        match fresh.cancel(self, request, reason) {
            Ok(()) => Ok(()),
            Err(error) => Err(fresh.classify_failure(self, error)),
        }
    }
}

/// A failed commit or cancellation of a fresh preparation.
///
/// `retry` holds the unchanged preparation when the durable operation and its
/// approval are both still exactly reserved, so the caller can retry exactly.
/// Otherwise the reservation is compensated, or it has moved past the commit
/// point and `error` is an internal reconciliation failure.
pub struct FreshActiveResponseFailure {
    pub error: KernelError,
    pub retry: Option<Box<FreshActiveResponsePreparation>>,
}

impl std::fmt::Debug for FreshActiveResponseFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FreshActiveResponseFailure")
            .field("error", &self.error)
            .field("retryable", &self.retry.is_some())
            .finish()
    }
}

fn require_cancellation(
    outcome: ApprovalReservationCancelOutcome,
    reserved: &ApprovalReservation,
) -> Result<ApprovalReservation, KernelError> {
    match outcome {
        ApprovalReservationCancelOutcome::Applied(row)
            if reserved.state() == ReplayReservationState::Reserved
                && row.operation_id() == reserved.operation_id()
                && row.approval_set() == reserved.approval_set()
                && row.state() == ReplayReservationState::Cancelled =>
        {
            Ok(row)
        }
        _ => Err(active_response_internal(
            "exact fresh approval cancellation was not confirmed",
        )),
    }
}

impl FreshActiveResponsePreparation {
    /// Read the durable rows back. An unchanged reservation keeps its owner;
    /// a compensated one keeps its typed denial; anything else reconciles.
    fn classify_failure(
        self,
        kernel: &ChioKernel,
        error: KernelError,
    ) -> FreshActiveResponseFailure {
        let operation_id = self.reserved.operation_id();
        let operation = kernel.load_active_response_operation(operation_id);
        let approval = self
            .selection
            .approvals
            .get_approval_reservation(operation_id);
        let (operation, approval) = match (operation, approval) {
            (Ok(operation), Ok(approval)) => (operation, approval),
            // An unreadable row is never evidence of a change. A retry
            // re-checks both rows before any transition.
            _ => {
                return FreshActiveResponseFailure {
                    error,
                    retry: Some(Box::new(self)),
                }
            }
        };
        if operation == self.reserved
            && approval.as_ref() == Some(&self.created)
            && self.created.state() == ReplayReservationState::Reserved
        {
            return FreshActiveResponseFailure {
                error,
                retry: Some(Box::new(self)),
            };
        }
        let compensated = matches!(
            operation.state(),
            AdmissionOperationState::CompensationPending
                | AdmissionOperationState::CompensatedBeforeDispatch
        ) && operation.dispatch_state() == AdmissionDispatchState::NotStarted;
        FreshActiveResponseFailure {
            error: if compensated {
                error
            } else {
                unresolved(error)
            },
            retry: None,
        }
    }

    fn cancel(
        &self,
        kernel: &ChioKernel,
        request: &ActiveResponseAdmissionRequest,
        reason: &str,
    ) -> Result<(), KernelError> {
        let selection = &self.selection;
        selection.require_owner(kernel, request)?;
        kernel.require_governed_active_response_plans_enabled()?;
        kernel.validate_active_response_coordinator_profiles()?;
        let installed = kernel.active_response_executor.as_ref().ok_or_else(|| {
            active_response_internal("active-response executor authority is not installed")
        })?;
        let _gate = installed.dispatch_gate.lock().map_err(|_| {
            active_response_internal("active-response executor dispatch gate is poisoned")
        })?;
        self.cancel_under_gate(kernel, request, reason)
    }

    /// Cancel the exact reservation and sign its compensation through the
    /// selection's retained terminal slot. The caller holds the dispatch gate.
    pub(super) fn cancel_under_gate(
        &self,
        kernel: &ChioKernel,
        request: &ActiveResponseAdmissionRequest,
        reason: &str,
    ) -> Result<(), KernelError> {
        let selection = &self.selection;
        let (in_use, key) = selection.pin_issuance()?;
        self.original_authority()
            .require_binding(kernel, request, &selection.binding()?)?;
        selection.check_state(
            &self.reserved,
            &self.created,
            ReplayReservationState::Reserved,
        )?;
        let decision = selection
            .approvals
            .cancel_exact_approval_reservation(
                self.reserved.operation_id(),
                &selection.verified.approval_set,
            )
            .map_err(|error| {
                active_response_internal(format!(
                    "governed approval cancellation uncertain: {error}"
                ))
            })?;
        // The approval store, shared across installations, chooses exactly
        // one of commit and cancellation. A competing writer or a readback
        // alone cannot authorize a signature.
        let cancelled = require_cancellation(decision, &self.created)?;
        self.finish_cancellation(&cancelled, key, in_use, &bounded_admission_error(reason))
    }
}

#[cfg(test)]
mod tests;
