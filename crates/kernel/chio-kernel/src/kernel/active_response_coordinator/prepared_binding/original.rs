//! In-process evidence of the actual classified preparation. Persisted
//! dispatch bindings are comparison targets, never an issuance mechanism.
use super::*;

mod terminal;
pub(in crate::kernel) use terminal::{GovernedTerminalAttempt, IssuedGovernedTerminal};

/// Borrow of a successfully reserved or committed, authenticated live request.
///
/// This evidence cannot be reconstructed from a plan, journal, executor
/// generation or current keys. The original owner must outlive every use.
/// A restart needs a separate independently authenticated history source.
///
/// This token remains because no durable retained active-response request
/// exists yet. The attested request and the original threshold pins (roster,
/// approver keys and proposal signer) live only in the preparing kernel, so
/// termination and committed recovery cannot authenticate from durable state.
/// A durable retained active-response request is an open plan item.
#[must_use]
pub struct OriginalActiveResponseAuthority<'a> {
    selection: &'a FreshSelection,
    operation: &'a AdmissionOperation,
    approval: &'a ApprovalReservation,
}

impl FreshActiveResponsePreparation {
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

impl FreshActiveResponseCommit {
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
    ) -> Result<OriginalThreshold<'_>, KernelError> {
        let selected = self.selection;
        selected.require_owner(kernel, request)?;
        let verified = &selected.verified;
        require_original_operation(&verified.operation, self.operation)?;
        if self.approval.operation_id() != self.operation.operation_id()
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
        Ok(selected.original_threshold())
    }

    pub(in crate::kernel) fn require_plan(
        &self,
        kernel: &ChioKernel,
        plan: &ResponsePlan,
        binding: &PreparedActiveResponseDispatchBinding,
    ) -> Result<&ActiveResponseAdmissionRequest, KernelError> {
        let request = self.selection.request.as_ref();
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
    ) -> Result<OriginalThreshold<'_>, KernelError> {
        self.selection.require_owner(kernel, request)?;
        let PreparedActiveResponseAdmission::Governed(reservation) = prepared else {
            // The automatic claim API does not classify creation.
            return Err(active_response_denied(
                "automatic preparation lacks original creation evidence",
            ));
        };
        require_original_operation(&self.selection.verified.operation, &reservation.operation)?;
        if reservation.approval_set.as_ref() != self.approval.approval_set()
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
        require_original_operation(&selected.verified.operation, operation)?;
        let id = operation.operation_id();
        let stored = selected
            .approvals
            .get_approval_reservation(id)
            .map_err(|error| active_response_internal(error.to_string()))?
            .ok_or_else(|| active_response_denied("committed active-response approval missing"))?;
        if stored.operation_id() != id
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
        require_original_operation(&selected.verified.operation, &permit.operation)?;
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

/// Borrowed history only. A signature, another dispatch or a recovered
/// operation needs independent authority. Keep the classified owner alive.
#[must_use]
pub(super) struct CommittedResponseProof<'a> {
    commit: &'a FreshActiveResponseCommit,
    completion: &'a ActiveResponseExecutionEvidence,
}

fn changed() -> KernelError {
    active_response_denied("completion differs from the original governed commitment")
}

fn same_executor(
    original: &ActiveResponseExecutorAuthorityIdentity,
    observed: &ActiveResponseExecutorAuthorityIdentity,
) -> bool {
    original == observed && original.subject().as_bytes() == observed.subject().as_bytes()
}

fn authorization_seconds(
    original_at_ms: u64,
    dispatch_at_ms: u64,
    operator_evaluated_at: u64,
    windows: [std::ops::Range<u64>; 2],
) -> Result<u64, KernelError> {
    if original_at_ms == 0
        || dispatch_at_ms != original_at_ms
        || operator_evaluated_at != original_at_ms / 1_000
        || !windows
            .iter()
            .all(|window| window.contains(&original_at_ms))
    {
        return Err(changed());
    }
    Ok(original_at_ms / 1_000)
}

fn require_committed_dispatch(
    committed: &AdmissionOperation,
    applied: &ApprovalReservation,
    permit: &ActiveResponseDispatchPermit,
    approval: &ActiveResponseExecutionApproval,
) -> Result<(), KernelError> {
    let ActiveResponseExecutionApproval::Governed {
        admission_operation_id,
        admission_operation_version,
        approval_set_hash,
    } = approval
    else {
        return Err(changed());
    };
    if permit.recovery
        || &permit.operation != committed
        || committed.kind() != AdmissionOperationKind::GovernedActiveResponse
        || committed.state() != AdmissionOperationState::DispatchCommitted
        || committed.dispatch_state() != AdmissionDispatchState::Committed
        || applied.state() != ReplayReservationState::Committed
        || applied.operation_id() != committed.operation_id()
        || admission_operation_id != committed.operation_id()
        || *admission_operation_version != committed.version()
        || approval_set_hash != applied.approval_set().approval_set_hash()
        || committed.approval_set_hash() != Some(approval_set_hash.as_str())
    {
        return Err(changed());
    }
    Ok(())
}

impl FreshActiveResponseCommit {
    /// Only the selected commit and its own executor request can be
    /// corroborated. No lookup here may substitute a new installation.
    fn check_terminal_installation(&self) -> Result<(), KernelError> {
        let selected = &self.selection;
        let kernel = selected.kernel.as_ref();
        let original = selected.original_threshold();
        original.require_live_installation(&kernel.authority_snapshot())?;
        let installed = kernel
            .active_response_executor
            .as_ref()
            .ok_or_else(changed)?;
        let expected = selected.execution.executor_authority();
        let live = installed.authority.identity();
        if !same_executor(expected, &installed.identity)
            || !same_executor(expected, &live)
            || !kernel
                .approval_store
                .as_ref()
                .is_some_and(|approvals| Arc::ptr_eq(approvals, &selected.approvals))
        {
            return Err(changed());
        }
        original.require_live_installation(&kernel.authority_snapshot())
    }

    // The signed dispatch commits to the original authorization instant.
    // A later plan expiry cannot erase an already completed effect.
    fn check_terminal_authorization(
        &self,
        evidence: &ActiveResponseExecutionEvidence,
    ) -> Result<(), KernelError> {
        let selected = &self.selection;
        let request = selected.request.as_ref();
        let execution = &selected.execution;
        let verified = &selected.verified;
        let operator = &verified.operator;
        let at = verified.authorized_at_unix_ms;
        let plan = request.response_plan();
        let submission = &request.authorization().submission_proof().body;
        let seconds = authorization_seconds(
            at,
            evidence.dispatch_authorization().body.authorized_at_unix_ms,
            operator.evaluated_at(),
            [
                plan.created_at_unix_ms..plan.expires_at_unix_ms,
                submission.issued_at_unix_ms..submission.expires_at_unix_ms,
            ],
        )?;
        let governed = request
            .authorization()
            .governed_intent()
            .as_active_response_plan()
            .ok_or_else(changed)?;
        let proposal = request.threshold_proposal().ok_or_else(changed)?.body();
        let requirement = &verified.threshold_requirement;
        if execution.origin() != crate::ActiveResponseExecutionOrigin::Fresh
            || evidence.recovered()
            || execution.authorized_at_unix_ms() != at
            || selected.anchor.authorized_at_unix_ms != at
            || execution.expires_at_unix_ms() != plan.expires_at_unix_ms
            || !(operator.issued_at()..operator.expires_at()).contains(&seconds)
            || seconds >= governed.expires_at()
            || !(proposal.proposal_created_at..proposal.proposal_deadline).contains(&seconds)
            || proposal.proposal_deadline != verified.approval_set.proposal_deadline()
            || proposal.threshold == 0
            || proposal.threshold != requirement.threshold
            || usize::try_from(proposal.threshold).map_err(|_| changed())?
                > request.approval_tokens().len()
            || proposal.eligible_set_digest != requirement.eligible_set_digest
            || proposal.policy_hash != requirement.policy_hash
            || proposal.policy_hash != self.committed.policy_hash()
            || proposal.subject != operator.subject()
            || proposal.request_id != self.committed.request_id()
            || proposal.authorizing_capability_digest
                != self.committed.authorization_capability_hash()
            || proposal.governed_intent_hash != execution.governed_intent_hash()
            || request.approval_tokens().len() != verified.approval_set.members().len()
            || request.approval_tokens().iter().any(|vote| {
                !(vote.issued_at..vote.expires_at).contains(&seconds)
                    || vote.subject != operator.subject()
            })
        {
            return Err(changed());
        }
        let executor = execution.executor_authority();
        let receipt = evidence.completion_receipt();
        if executor.subject().id() != operator.subject()
            || executor.subject().as_bytes() != governed.executor_subject().as_bytes()
            || executor.authority_id() != selected.anchor.executor_authority_id
            || executor.authority_id() != self.committed.coordinator_authority_id()
            || executor.generation() != selected.anchor.executor_authority_generation
            || receipt.signer != executor.subject().id()
            || receipt.subject.is_some()
            || execution.request_id() != self.committed.request_id()
            || execution.authorization_capability_hash()
                != self.committed.authorization_capability_hash()
            || execution.admission_artifact_fingerprint() != verified.admission_artifact_fingerprint
            || execution.policy_decision_hash() != verified.policy_decision_hash
        {
            return Err(changed());
        }
        Ok(())
    }

    /// Check evidence under the dispatch gate, without executing or
    /// re-admitting the request. A readback cannot create this receiver.
    pub(super) fn prove_terminal<'a>(
        &'a self,
        kernel: &ChioKernel,
        request: &ActiveResponseAdmissionRequest,
        permit: &ActiveResponseDispatchPermit,
        execution: &ActiveResponseExecutionRequest,
        evidence: &'a ActiveResponseExecutionEvidence,
    ) -> Result<CommittedResponseProof<'a>, KernelError> {
        let selected = &self.selection;
        if !std::ptr::eq(execution, &selected.execution) {
            return Err(changed());
        }
        self.original_authority()
            .require_binding(kernel, request, &selected.binding()?)?;
        require_committed_dispatch(&self.committed, &self.applied, permit, execution.approval())?;
        self.check_terminal_authorization(evidence)?;
        self.check_terminal_installation()?;
        // This checks the signature under the selected executor and binds
        // the exact signed dispatch, response readback, mutation and effects.
        validate_active_response_execution_evidence(execution, evidence)?;
        selected.check_state(
            &self.committed,
            &self.applied,
            ReplayReservationState::Committed,
        )?;
        self.check_terminal_installation()?;
        // The executor and store checks above can wait. Re-read the exact
        // committed version before returning this observation.
        if kernel.load_active_response_operation(self.committed.operation_id())? != self.committed {
            return Err(changed());
        }
        selected
            .original_threshold()
            .require_live_installation(&kernel.authority_snapshot())?;
        Ok(CommittedResponseProof {
            commit: self,
            completion: evidence,
        })
    }
}

#[cfg(test)]
mod terminal_tests;
