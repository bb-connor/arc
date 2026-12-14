//! A pending automatic response has one kernel-issued owner. The journal
//! contains its authenticated projection and cannot supply another owner.
use super::*;
use chio_kernel::FreshAutomaticResponsePreparation;

// Cancellation borrows the host response. Move the same owner out for either
// cancellation or execution, releasing the lock before entering the kernel.
struct OneUse<K, R, O> {
    kernel: Arc<K>,
    request: Arc<R>,
    owner: Mutex<Option<O>>,
}

impl<K, R, O> OneUse<K, R, O> {
    fn new(kernel: &Arc<K>, request: &Arc<R>, owner: O) -> Self {
        Self {
            kernel: Arc::clone(kernel),
            request: Arc::clone(request),
            owner: Mutex::new(Some(owner)),
        }
    }

    fn require_pending(&self) -> PortResult<()> {
        if self
            .owner
            .lock()
            .map_err(|_| PortError::unavailable())?
            .is_none()
        {
            return Err(PortError::unavailable());
        }
        Ok(())
    }

    fn take(&self, kernel: &Arc<K>, request: &Arc<R>) -> PortResult<O> {
        if !Arc::ptr_eq(kernel, &self.kernel) || !Arc::ptr_eq(request, &self.request) {
            return Err(PortError::integrity_failure());
        }
        self.owner
            .lock()
            .map_err(|_| PortError::unavailable())?
            .take()
            .ok_or_else(PortError::unavailable)
    }
}

pub(super) struct AutomaticPreparation {
    claim: OneUse<ChioKernel, ActiveResponseAdmissionRequest, FreshAutomaticResponsePreparation>,
    binding: PreparedActiveResponseDispatchBinding,
    artifact_digest: Digest32,
}

impl AutomaticPreparation {
    pub(super) fn check_projection(
        &self,
        request: &Arc<ActiveResponseAdmissionRequest>,
        plan: &ResponsePlan,
        binding: &PreparedActiveResponseDispatchBinding,
    ) -> PortResult<()> {
        if !Arc::ptr_eq(request, &self.claim.request)
            || request.response_plan() != plan
            || binding != &self.binding
        {
            return Err(PortError::integrity_failure());
        }
        self.claim.require_pending()
    }
}

fn checked_artifact(
    plan: &ReservedAttestedFindingResponsePlan,
    request: &ActiveResponseAdmissionRequest,
) -> PortResult<Digest32> {
    if request.response_plan() != plan.response_plan()
        || request.admission_artifact_ref() != plan.admission_artifact_ref()
        || !matches!(
            &plan.response_plan().approval_requirement,
            ResponseApprovalRequirement::Automatic
        )
    {
        return Err(PortError::integrity_failure());
    }
    // This digest includes the authority attestation. The distinct kernel
    // artifact fingerprint is checked as part of the complete dispatch binding.
    plan.admission_artifact_digest()
        .copied()
        .filter(|digest| !digest.is_zero())
        .ok_or_else(PortError::integrity_failure)
}

// A failure after a claim cannot send the recovery loop to never-committed
// termination with a newly decoded request. Retain the private native cause.
fn after_claim(error: KernelError) -> PortError {
    let code = match &error {
        KernelError::ResponseDispatchRejected(rejection) => rejection.code(),
        KernelError::GovernedTransactionDenied(_) => "CHIO-KERNEL-GOVERNED-TRANSACTION-DENIED",
        KernelError::Internal(_) => "CHIO-KERNEL-INTERNAL",
        _ => "store.unavailable",
    };
    PortError::with_source(PortErrorKind::Unavailable, code, error)
}

fn preparation_error(error: KernelError) -> PortError {
    // The kernel classifies existing, uncertain and post-creation outcomes
    // as Internal. A definitive pre-claim refusal keeps its original category.
    if matches!(&error, KernelError::Internal(_)) {
        after_claim(error)
    } else {
        map_active_response_kernel_error(error)
    }
}

fn pending(error: PortError) -> PortError {
    if error.kind() == PortErrorKind::Unavailable {
        error
    } else {
        PortError::with_source(PortErrorKind::Unavailable, "store.unavailable", error)
    }
}

pub(super) fn prepare(
    kernel: &Arc<ChioKernel>,
    plan: &ReservedAttestedFindingResponsePlan,
    request: Arc<ActiveResponseAdmissionRequest>,
    executor: &ActiveResponseExecutorAuthorityIdentity,
) -> PortResult<KernelPreparedAttestedFindingResponse> {
    let artifact_digest = checked_artifact(plan, &request)?;
    let owner = kernel
        .prepare_fresh_automatic_active_response(Arc::clone(&request))
        .map_err(preparation_error)?;
    let prepared = owner.prepared();
    let binding = prepared
        .durable_dispatch_binding(plan.response_plan())
        .map_err(after_claim)?;
    if !matches!(&prepared, PreparedActiveResponseAdmission::Automatic(_))
        || binding.dispatch_id != *prepared.dispatch_id()
        || binding.executor_authority_id.as_str() != executor.authority_id()
        || binding.executor_authority_generation != executor.generation()
        || binding.validate_for_plan(plan.response_plan()).is_err()
    {
        return Err(pending(PortError::integrity_failure()));
    }
    let claim = OneUse::new(kernel, &request, owner);
    Ok(KernelPreparedAttestedFindingResponse {
        request,
        prepared,
        governed_approval: None,
        origin: PreparationOrigin::Automatic(Box::new(AutomaticPreparation {
            claim,
            binding,
            artifact_digest,
        })),
    })
}

fn take(
    kernel: &Arc<ChioKernel>,
    plan: &ReservedAttestedFindingResponsePlan,
    response: &KernelPreparedAttestedFindingResponse,
) -> PortResult<FreshAutomaticResponsePreparation> {
    let KernelPreparedAttestedFindingResponse {
        request,
        prepared,
        governed_approval: None,
        origin: PreparationOrigin::Automatic(automatic),
    } = response
    else {
        return Err(PortError::integrity_failure());
    };
    if checked_artifact(plan, request)? != automatic.artifact_digest
        || !matches!(prepared, PreparedActiveResponseAdmission::Automatic(_))
    {
        return Err(PortError::integrity_failure());
    }
    let binding = prepared
        .durable_dispatch_binding(plan.response_plan())
        .map_err(after_claim)?;
    automatic.check_projection(request, plan.response_plan(), &binding)?;
    let owner = automatic.claim.take(kernel, request)?;
    if owner.prepared() != *prepared {
        return Err(PortError::integrity_failure());
    }
    Ok(owner)
}

pub(super) fn cancel(
    kernel: &Arc<ChioKernel>,
    plan: &ReservedAttestedFindingResponsePlan,
    response: &KernelPreparedAttestedFindingResponse,
) -> PortResult<()> {
    let owner = take(kernel, plan, response).map_err(pending)?;
    kernel
        .cancel_fresh_automatic_active_response(&response.request, owner)
        .map_err(after_claim)
}

pub(super) fn execute(
    kernel: &Arc<ChioKernel>,
    plan: &ReservedAttestedFindingResponsePlan,
    response: KernelPreparedAttestedFindingResponse,
) -> PortResult<ActiveResponseExecutionEvidence> {
    let owner = take(kernel, plan, &response).map_err(pending)?;
    kernel
        .execute_fresh_automatic_active_response(&response.request, owner)
        .map_err(after_claim)
}

#[cfg(test)]
mod tests;
