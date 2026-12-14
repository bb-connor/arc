//! Automatic dispatch is owned by the call that created the durable preparation.
//! A matching row, a copied permit or readback of an earlier effect cannot mint it.

use std::sync::{Arc, MutexGuard};

use chio_security_types::ports::AutomaticResponsePreparationClaimOutcome;

use super::verification::VerifiedAutomaticResponse;
use super::*;
use crate::kernel::active_response_executor::InstalledActiveResponseExecutor;
use crate::kernel::authorities::publication::{acquire_original_use, OriginalUsePermit};
use crate::kernel::AutomaticActiveResponseDispatchFenceOutcome;

/// Single-use authority for the exact automatic request newly claimed by this kernel.
/// Keep the original kernel and request allocations through execution or cancellation.
#[must_use]
pub struct FreshAutomaticResponsePreparation {
    kernel: Arc<ChioKernel>,
    request: Arc<ActiveResponseAdmissionRequest>,
    original: Arc<KernelAuthoritySnapshot>,
    verified: Box<VerifiedAutomaticResponse>,
    binding: PreparedActiveResponseDispatchBinding,
}

// Borrow disjoint parts of the original owner while the gate is held. Only
// execution confirms its final sample. Cancellation uses the intact binding.
struct CheckedAutomatic<'a> {
    gate: AutomaticGate<'a>,
    verified: &'a mut VerifiedAutomaticResponse,
    binding: &'a PreparedActiveResponseDispatchBinding,
    sample: u64,
}

impl FreshAutomaticResponsePreparation {
    /// Project the authenticated admission for the host's dispatch journal.
    /// This copy carries no authority to execute or cancel.
    #[must_use]
    pub fn prepared(&self) -> PreparedActiveResponseAdmission {
        PreparedActiveResponseAdmission::Automatic(self.verified.permit.clone())
    }

    fn enter<'a>(
        &'a mut self,
        kernel: &'a ChioKernel,
        request: &ActiveResponseAdmissionRequest,
    ) -> Result<CheckedAutomatic<'a>, KernelError> {
        require_allocation(&self.kernel, kernel)?;
        require_allocation(&self.request, request)?;
        let gate = AutomaticGate::enter(kernel, &self.original)?;
        let sample = gate.recheck(request, &self.verified, &self.binding)?;
        Ok(CheckedAutomatic {
            gate,
            verified: &mut self.verified,
            binding: &self.binding,
            sample,
        })
    }
}

impl ChioKernel {
    /// Claim the first automatic preparation for this exact live request.
    ///
    /// # Errors
    /// An existing row or an uncertain write requires reconciliation. Neither
    /// permits issuing another owner, even for a byte-identical request.
    pub fn prepare_fresh_automatic_active_response(
        self: &Arc<Self>,
        request: Arc<ActiveResponseAdmissionRequest>,
    ) -> Result<FreshAutomaticResponsePreparation, KernelError> {
        let original = self.authority_snapshot();
        let gate = AutomaticGate::enter(self, &original)?;
        let verified = gate.select(&request, None)?;
        let binding = verified.binding(&request)?;
        let outcome = gate.claim(&request, &verified, &binding)?;
        require_created(&binding, outcome)?;
        gate.recheck(&request, &verified, &binding)
            .map_err(unresolved)?;
        drop(gate);
        Ok(FreshAutomaticResponsePreparation {
            kernel: Arc::clone(self),
            request,
            original,
            verified,
            binding,
        })
    }

    /// Consume the unique preparation and request a new automatic dispatch.
    ///
    /// # Errors
    /// Failure after preparation requires reconciliation. Do not retry an
    /// effect or infer non-commit from a missing acknowledgement.
    pub fn execute_fresh_automatic_active_response(
        &self,
        request: &ActiveResponseAdmissionRequest,
        mut fresh: FreshAutomaticResponsePreparation,
    ) -> Result<ActiveResponseExecutionEvidence, KernelError> {
        let CheckedAutomatic {
            gate,
            verified,
            sample,
            ..
        } = fresh.enter(self, request).map_err(unresolved)?;
        verified
            .execution
            .confirm_automatic_handoff(sample, verified.deadline)
            .map_err(unresolved)?;
        let execution = &verified.execution;
        let evidence = gate
            .installed
            .authority
            .execute_fresh_automatic_active_response(execution)
            .map_err(executor_error::map_executor_dispatch_error)
            .map_err(unresolved)?;
        require_fresh_result(evidence.recovered())?;
        gate.require_executor(execution.executor_authority())
            .map_err(unresolved)?;
        validate_active_response_execution_evidence(execution, &evidence).map_err(unresolved)?;
        Ok(evidence)
    }

    /// Consume the unique preparation to fence its exact uncommitted dispatch.
    ///
    /// # Errors
    /// A lost fence acknowledgement or a competing dispatch commitment requires
    /// reconciliation. This method never drives an effect.
    pub fn cancel_fresh_automatic_active_response(
        &self,
        request: &ActiveResponseAdmissionRequest,
        mut fresh: FreshAutomaticResponsePreparation,
    ) -> Result<(), KernelError> {
        let CheckedAutomatic {
            gate,
            verified,
            binding,
            ..
        } = fresh.enter(self, request).map_err(unresolved)?;
        let outcome = gate
            .installed
            .authority
            .fence_uncommitted_automatic_dispatch(request.response_plan(), binding)
            .map_err(executor_error::map_executor_dispatch_error)
            .map_err(unresolved)?;
        gate.require_executor(verified.execution.executor_authority())
            .map_err(unresolved)?;
        require_fenced(outcome)
    }

    // A portable projection may observe a prior canonical timestamp. Verify it
    // independently and discard the classification without producing an owner.
    pub(super) fn project_automatic_preparation(
        &self,
        live: &KernelAuthoritySnapshot,
        request: &ActiveResponseAdmissionRequest,
        permit: AutomaticActiveResponsePermit,
    ) -> Result<PreparedActiveResponseAdmission, KernelError> {
        let gate = AutomaticGate::enter(self, live)?;
        let verified = gate.select(request, Some(permit.authorized_at_unix_ms))?;
        if verified.permit != permit {
            return Err(active_response_denied(
                "automatic admission changed before claim",
            ));
        }
        let candidate = verified.binding(request)?;
        let claimed = match gate.claim(request, &verified, &candidate)? {
            AutomaticResponsePreparationClaimOutcome::Existing(value) => *value,
            created => {
                require_created(&candidate, created)?;
                candidate
            }
        };
        let checked = gate
            .select(request, Some(claimed.authorized_at_unix_ms))
            .map_err(unresolved)?;
        if !verified.operator.same_verified_body(&checked.operator)
            || checked.binding(request).map_err(unresolved)? != claimed
        {
            return Err(active_response_internal(
                "canonical automatic preparation changed immutable identity",
            ));
        }
        gate.final_check(request, &checked).map_err(unresolved)?;
        Ok(PreparedActiveResponseAdmission::Automatic(checked.permit))
    }
}

// Always acquire the executor gate before pinning the original installation.
// No permit is left with a parked owner between host callbacks.
struct AutomaticGate<'a> {
    kernel: &'a ChioKernel,
    original: &'a KernelAuthoritySnapshot,
    installed: &'a InstalledActiveResponseExecutor,
    _pin: OriginalUsePermit,
    _gate: MutexGuard<'a, ()>,
}

impl<'a> AutomaticGate<'a> {
    fn enter(
        kernel: &'a ChioKernel,
        original: &'a KernelAuthoritySnapshot,
    ) -> Result<Self, KernelError> {
        kernel.require_governed_active_response_plans_enabled()?;
        let installed = kernel.active_response_executor.as_ref().ok_or_else(|| {
            active_response_internal("active-response executor authority is not installed")
        })?;
        let gate = installed.dispatch_gate.lock().map_err(|_| {
            active_response_internal("active-response executor dispatch gate is poisoned")
        })?;
        let pin = pin_original(kernel, original)?;
        Ok(Self {
            kernel,
            original,
            installed,
            _pin: pin,
            _gate: gate,
        })
    }

    fn select(
        &self,
        request: &ActiveResponseAdmissionRequest,
        authorized_at: Option<u64>,
    ) -> Result<Box<VerifiedAutomaticResponse>, KernelError> {
        let now = self.kernel.read_authority_time()?.get();
        self.kernel.verify_automatic_response_at(
            self.original,
            request,
            now,
            authorized_at.unwrap_or(now),
        )
    }

    fn claim(
        &self,
        request: &ActiveResponseAdmissionRequest,
        verified: &VerifiedAutomaticResponse,
        binding: &PreparedActiveResponseDispatchBinding,
    ) -> Result<AutomaticResponsePreparationClaimOutcome, KernelError> {
        self.final_check(request, verified)?;
        self.installed
            .authority
            .claim_automatic_preparation(request.response_plan(), binding)
            .map_err(executor_error::map_executor_dispatch_error)
            .map_err(unresolved)
    }

    fn recheck(
        &self,
        request: &ActiveResponseAdmissionRequest,
        verified: &VerifiedAutomaticResponse,
        binding: &PreparedActiveResponseDispatchBinding,
    ) -> Result<u64, KernelError> {
        let checked = self.select(request, Some(verified.permit.authorized_at_unix_ms))?;
        if !verified.operator.same_verified_body(&checked.operator)
            || verified.permit != checked.permit
            || verified.deadline != checked.deadline
            || !same_executor(
                verified.execution.executor_authority(),
                checked.execution.executor_authority(),
            )
            || verified.binding(request)? != *binding
            || checked.binding(request)? != *binding
        {
            return Err(active_response_denied("automatic authorization changed"));
        }
        self.final_check(request, &checked)
    }

    fn require_executor(
        &self,
        expected: &ActiveResponseExecutorAuthorityIdentity,
    ) -> Result<(), KernelError> {
        self.kernel
            .validate_active_response_executor_enrollment(self.original, expected)?;
        self.kernel
            .validate_live_active_response_executor_roles(expected)?;
        if !same_executor(expected, &self.installed.identity)
            || !same_executor(expected, &self.installed.authority.identity())
        {
            return Err(active_response_internal(
                "automatic executor identity changed",
            ));
        }
        Ok(())
    }

    fn final_check(
        &self,
        request: &ActiveResponseAdmissionRequest,
        checked: &VerifiedAutomaticResponse,
    ) -> Result<u64, KernelError> {
        // Finding, resolver, executor readiness and identity checks can wait.
        // Recheck revocation and the shortest verified window after those calls.
        self.require_executor(checked.execution.executor_authority())?;
        let token = request.authorization().operator_capability();
        self.kernel.check_revocation(token)?;
        self.kernel.validate_delegation_admission(token)?;
        let sample = self.kernel.read_authority_time()?.get();
        require_window(
            checked.permit.authorized_at_unix_ms,
            checked.checked_at,
            checked.deadline,
            sample,
        )?;
        Ok(sample)
    }
}

impl VerifiedAutomaticResponse {
    fn binding(
        &self,
        request: &ActiveResponseAdmissionRequest,
    ) -> Result<PreparedActiveResponseDispatchBinding, KernelError> {
        let execution = &self.execution;
        let permit = &self.permit;
        let token = request.authorization().operator_capability();
        if !self.operator.matches_verified_token_body(token)
            || self.operator.id() != token.id
            || self.operator.issuer() != token.issuer
            || self.operator.subject() != token.subject
            || self.operator.subject() != execution.executor_subject().id()
            || execution.origin() != crate::ActiveResponseExecutionOrigin::Fresh
            || !matches!(
                execution.approval(),
                ActiveResponseExecutionApproval::Automatic
            )
            || execution.response_plan() != request.response_plan()
            || execution.dispatch_id() != permit.dispatch_id()
            || execution.executor_authority_id() != permit.executor_authority_id()
            || execution.executor_authority_generation() != permit.executor_authority_generation()
            || execution.request_id() != permit.request_id()
            || execution.plan_body_hash() != permit.plan_body_hash()
            || execution.authorization_capability_hash() != permit.authorization_capability_hash()
            || execution.governed_intent_hash() != permit.governed_intent_hash()
            || execution.policy_decision_hash() != permit.policy_decision_hash()
            || execution.admission_artifact_fingerprint() != permit.admission_artifact_fingerprint
            || execution.authorized_at_unix_ms() != permit.authorized_at_unix_ms
            || execution.expires_at_unix_ms() != permit.expires_at_unix_ms()
        {
            return Err(active_response_denied(
                "automatic execution binding changed",
            ));
        }
        PreparedActiveResponseAdmission::Automatic(permit.clone())
            .durable_dispatch_binding(request.response_plan())
    }
}

fn require_allocation<T>(original: &Arc<T>, presented: &T) -> Result<(), KernelError> {
    if !std::ptr::eq(original.as_ref(), presented) {
        return Err(active_response_denied("automatic response owner changed"));
    }
    Ok(())
}

fn pin_original(
    kernel: &ChioKernel,
    original: &KernelAuthoritySnapshot,
) -> Result<OriginalUsePermit, KernelError> {
    let pin = acquire_original_use(original)
        .ok_or_else(|| active_response_internal("automatic installation retired"))?;
    if !std::ptr::eq(kernel.authority_snapshot().as_ref(), original) {
        return Err(active_response_internal("automatic installation changed"));
    }
    Ok(pin)
}

fn same_executor(
    a: &ActiveResponseExecutorAuthorityIdentity,
    b: &ActiveResponseExecutorAuthorityIdentity,
) -> bool {
    a == b && a.subject().as_bytes() == b.subject().as_bytes()
}

fn require_created(
    candidate: &PreparedActiveResponseDispatchBinding,
    outcome: AutomaticResponsePreparationClaimOutcome,
) -> Result<(), KernelError> {
    match outcome {
        AutomaticResponsePreparationClaimOutcome::Created(value) if *value == *candidate => Ok(()),
        AutomaticResponsePreparationClaimOutcome::Created(_) => Err(active_response_internal(
            "automatic creation binding changed",
        )),
        AutomaticResponsePreparationClaimOutcome::Existing(_) => Err(active_response_internal(
            "automatic preparation already claimed",
        )),
    }
}

fn require_fenced(outcome: AutomaticActiveResponseDispatchFenceOutcome) -> Result<(), KernelError> {
    match outcome {
        AutomaticActiveResponseDispatchFenceOutcome::Fenced => Ok(()),
        AutomaticActiveResponseDispatchFenceOutcome::DispatchCommitted => Err(
            active_response_internal("automatic dispatch already committed"),
        ),
    }
}

fn require_fresh_result(recovered: bool) -> Result<(), KernelError> {
    if recovered {
        return Err(active_response_internal(
            "automatic executor returned recovered evidence",
        ));
    }
    Ok(())
}

fn require_window(
    authorized: u64,
    checked: u64,
    deadline: u64,
    now: u64,
) -> Result<(), KernelError> {
    if checked < authorized || now < checked || now >= deadline {
        return Err(active_response_denied(
            "automatic authorization window changed",
        ));
    }
    Ok(())
}

fn unresolved(error: KernelError) -> KernelError {
    match error {
        KernelError::Internal(_) => error,
        _ => active_response_internal(format!(
            "automatic response requires reconciliation: {error}"
        )),
    }
}

#[cfg(test)]
mod tests;
