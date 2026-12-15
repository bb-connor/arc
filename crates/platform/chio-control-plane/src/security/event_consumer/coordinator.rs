use super::{
    governed_approval_request_from_native, ActiveResponseAdmissionRequest,
    ActiveResponseExecutionEvidence, ActiveResponseExecutionOutcome,
    ActiveResponseExecutorAuthorityIdentity, ApprovalCoordinatorError, ApprovalVerifierPort, Arc,
    AttestedFindingAdmissionArtifacts, AttestedFindingResponseCompletionOutcome, ChioKernel, Clock,
    Digest32, DispatchCommittedActiveResponseResume, ErrorCode, GovernedApprovalRequest,
    GovernedApprovalReservation, GovernedApprovalReservationMutation, KernelError, Mutex,
    OpaqueReceiptRef, PortError, PortErrorKind, PortResult, PreparedActiveResponseAdmission,
    PreparedActiveResponseDispatchBinding, RecordId, ReservedAttestedFindingResponsePlan,
    ResponseApprovalCoordinator, ResponseApprovalRequirement, ResponsePlan,
};
#[cfg(test)]
use super::{ResponseDispatchApproval, PREPARED_ACTIVE_RESPONSE_DISPATCH_BINDING_SCHEMA_VERSION};

mod automatic;
mod fresh;

pub(crate) enum PreparedAttestedFindingResponse {
    Kernel(Box<KernelPreparedAttestedFindingResponse>),
    #[cfg(test)]
    Synthetic {
        dispatch_id: RecordId,
    },
    #[cfg(test)]
    SyntheticBound {
        binding: Box<PreparedActiveResponseDispatchBinding>,
    },
}

// Every preparation is owned by the process that made it. A restarted
// coordinator never rebuilds one from retained state: uncommitted work is
// left to the outbox expiry and cleanup, and committed work never re-runs.
enum PreparationOrigin {
    Fresh(Box<fresh::FreshPreparation>),
    Automatic(Box<automatic::AutomaticPreparation>),
}

pub(crate) struct KernelPreparedAttestedFindingResponse {
    request: Arc<ActiveResponseAdmissionRequest>,
    prepared: PreparedActiveResponseAdmission,
    governed_approval: Option<GovernedApprovalReservation>,
    origin: PreparationOrigin,
}

impl PreparedAttestedFindingResponse {
    fn kernel_prepared(&self) -> PortResult<&KernelPreparedAttestedFindingResponse> {
        match self {
            Self::Kernel(response) => Ok(response.as_ref()),
            #[cfg(test)]
            Self::Synthetic { .. } | Self::SyntheticBound { .. } => {
                Err(PortError::integrity_failure())
            }
        }
    }

    fn into_kernel(self) -> PortResult<Box<KernelPreparedAttestedFindingResponse>> {
        match self {
            Self::Kernel(response) => Ok(response),
            #[cfg(test)]
            Self::Synthetic { .. } | Self::SyntheticBound { .. } => {
                Err(PortError::integrity_failure())
            }
        }
    }

    #[must_use]
    pub(crate) fn dispatch_id(&self) -> &RecordId {
        match self {
            Self::Kernel(response) => response.prepared.dispatch_id(),
            #[cfg(test)]
            Self::Synthetic { dispatch_id } => dispatch_id,
            #[cfg(test)]
            Self::SyntheticBound { binding } => &binding.dispatch_id,
        }
    }

    pub(super) fn durable_dispatch_binding(
        &self,
        response_plan: &ResponsePlan,
    ) -> PortResult<PreparedActiveResponseDispatchBinding> {
        let binding = match self {
            Self::Kernel(response) => response
                .prepared
                .durable_dispatch_binding(response_plan)
                .map_err(map_active_response_kernel_error)?,
            #[cfg(test)]
            Self::Synthetic { dispatch_id } => {
                synthetic_prepared_dispatch_binding(response_plan, dispatch_id.clone())?
            }
            #[cfg(test)]
            Self::SyntheticBound { binding } => binding.as_ref().clone(),
        };
        binding
            .validate_for_plan(response_plan)
            .map_err(|_| PortError::integrity_failure())?;
        if binding.dispatch_id != *self.dispatch_id() {
            return Err(PortError::integrity_failure());
        }
        match self {
            Self::Kernel(response) => match (
                &response_plan.approval_requirement,
                &response.governed_approval,
            ) {
                (ResponseApprovalRequirement::Automatic, None) => {
                    if let PreparationOrigin::Automatic(owner) = &response.origin {
                        owner.check_projection(&response.request, response_plan, &binding)?;
                    }
                }
                (ResponseApprovalRequirement::Governed { .. }, Some(reservation))
                    if reservation.prepared_dispatch_binding == binding => {}
                _ => return Err(PortError::integrity_failure()),
            },
            #[cfg(test)]
            Self::Synthetic { .. } | Self::SyntheticBound { .. } => {}
        }
        Ok(binding)
    }

    #[cfg(test)]
    pub(crate) fn synthetic(dispatch_id: RecordId) -> Self {
        Self::Synthetic { dispatch_id }
    }

    /// Retain an exact fixture preparation already claimed by its real executor.
    #[cfg(test)]
    pub(crate) fn synthetic_bound(binding: PreparedActiveResponseDispatchBinding) -> Self {
        Self::SyntheticBound {
            binding: Box::new(binding),
        }
    }
}

#[cfg(test)]
pub(super) fn synthetic_prepared_dispatch_binding(
    response_plan: &ResponsePlan,
    dispatch_id: RecordId,
) -> PortResult<PreparedActiveResponseDispatchBinding> {
    let approval = match &response_plan.approval_requirement {
        ResponseApprovalRequirement::Automatic => ResponseDispatchApproval::Automatic,
        ResponseApprovalRequirement::Governed { .. } => ResponseDispatchApproval::Governed {
            admission_operation_id: RecordId::new(format!(
                "synthetic-admission-operation-{}",
                response_plan.action_id.as_str()
            ))
            .map_err(|_| PortError::integrity_failure())?,
            admission_operation_version: 1,
            approval_set_hash: Digest32::new([93_u8; 32]),
        },
    };
    let binding = PreparedActiveResponseDispatchBinding {
        schema_version: PREPARED_ACTIVE_RESPONSE_DISPATCH_BINDING_SCHEMA_VERSION,
        tenant_id: response_plan.tenant_id.clone(),
        action_id: response_plan.action_id.clone(),
        plan_hash: response_plan.plan_hash,
        dispatch_id,
        executor_authority_id: RecordId::new("synthetic-executor-authority")
            .map_err(|_| PortError::integrity_failure())?,
        executor_authority_generation: 1,
        authorized_at_unix_ms: response_plan.created_at_unix_ms,
        authorization_capability_hash: response_plan.operator_capability.capability_digest,
        governed_intent_hash: Digest32::new([94_u8; 32]),
        policy_decision_hash: Digest32::new([95_u8; 32]),
        admission_artifact_fingerprint: Digest32::new([96_u8; 32]),
        approval,
    };
    binding
        .validate_for_plan(response_plan)
        .map_err(|_| PortError::integrity_failure())?;
    Ok(binding)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct AttestedFindingResponseCompletionProof {
    dispatch_id: RecordId,
    outcome: AttestedFindingResponseCompletionOutcome,
    evidence_id: OpaqueReceiptRef,
    evidence_body_hash: Digest32,
}

impl AttestedFindingResponseCompletionProof {
    #[must_use]
    pub(super) fn dispatch_id(&self) -> &RecordId {
        &self.dispatch_id
    }

    #[must_use]
    pub(super) const fn outcome(&self) -> AttestedFindingResponseCompletionOutcome {
        self.outcome
    }

    #[must_use]
    pub(super) fn evidence_id(&self) -> &OpaqueReceiptRef {
        &self.evidence_id
    }

    #[must_use]
    pub(super) const fn evidence_body_hash(&self) -> &Digest32 {
        &self.evidence_body_hash
    }

    #[cfg(test)]
    pub(crate) fn synthetic(
        dispatch_id: RecordId,
        outcome: AttestedFindingResponseCompletionOutcome,
        evidence_id: OpaqueReceiptRef,
        evidence_body_hash: Digest32,
    ) -> Self {
        Self {
            dispatch_id,
            outcome,
            evidence_id,
            evidence_body_hash,
        }
    }
}

pub(crate) enum AttestedFindingDispatchCommittedResume {
    NotDispatchCommitted,
    Completed(AttestedFindingResponseCompletionProof),
}

pub(crate) trait AttestedFindingResponseCoordinator: Send + Sync {
    fn execution_mode(&self) -> chio_security_types::ResponseExecutionMode {
        chio_security_types::ResponseExecutionMode::Live
    }
    fn recover_simulation(
        &self,
        _plan: &ResponsePlan,
    ) -> PortResult<Option<chio_kernel::response_simulation_report::ResponseSimulationReport>> {
        Err(PortError::invalid_data())
    }
    fn simulate(
        &self,
        _plan: &ReservedAttestedFindingResponsePlan,
        _artifacts: AttestedFindingAdmissionArtifacts,
    ) -> PortResult<chio_kernel::response_simulation_report::ResponseSimulationReport> {
        Err(PortError::invalid_data())
    }

    fn ensure_configured(&self) -> PortResult<()> {
        self.ensure_ready()
    }

    fn ensure_ready(&self) -> PortResult<()>;

    /// Recover only an exact durable dispatch already committed by the
    /// executor. `None` is a point-in-time Missing result. An expired prepared
    /// row may enter exact never-committed termination; an unexpired row is
    /// never resumed.
    fn recover_committed(
        &self,
        response_plan: &ResponsePlan,
        dispatch_id: &RecordId,
    ) -> PortResult<Option<AttestedFindingResponseCompletionProof>>;

    fn resume_dispatch_committed(
        &self,
        response_plan: &ResponsePlan,
        binding: &PreparedActiveResponseDispatchBinding,
    ) -> PortResult<AttestedFindingDispatchCommittedResume>;

    fn terminate_never_committed(
        &self,
        response_plan: &ResponsePlan,
        binding: &PreparedActiveResponseDispatchBinding,
        current_artifacts: Option<&AttestedFindingAdmissionArtifacts>,
    ) -> PortResult<()>;

    fn prepare_admission(
        &self,
        plan: &ReservedAttestedFindingResponsePlan,
        artifacts: AttestedFindingAdmissionArtifacts,
    ) -> PortResult<PreparedAttestedFindingResponse>;

    fn cancel_prepared(
        &self,
        plan: &ReservedAttestedFindingResponsePlan,
        prepared: &PreparedAttestedFindingResponse,
    ) -> PortResult<()>;

    fn execute_prepared(
        &self,
        plan: &ReservedAttestedFindingResponsePlan,
        prepared: PreparedAttestedFindingResponse,
    ) -> PortResult<AttestedFindingResponseCompletionProof>;
}

/// Production-only bridge from correlation planning to the verified kernel
/// active-response admission and execution coordinator.
pub struct KernelAttestedFindingResponseCoordinator {
    kernel: Mutex<Option<Arc<ChioKernel>>>,
    executor_authority: ActiveResponseExecutorAuthorityIdentity,
    clock: Arc<dyn Clock>,
    profile: super::super::response_simulation::ActiveResponseExecutionProfile,
}

impl KernelAttestedFindingResponseCoordinator {
    #[must_use]
    pub fn new_unbound(
        executor_authority: ActiveResponseExecutorAuthorityIdentity,
        clock: Arc<dyn Clock>,
        profile: super::super::response_simulation::ActiveResponseExecutionProfile,
    ) -> Self {
        Self {
            kernel: Mutex::new(None),
            executor_authority,
            clock,
            profile,
        }
    }

    pub fn bind_kernel(&self, kernel: Arc<ChioKernel>) -> PortResult<()> {
        self.validate_kernel(kernel.as_ref())?;
        let mut installed = self.kernel.lock().map_err(|_| PortError::unavailable())?;
        match installed.as_ref() {
            Some(retained) if Arc::ptr_eq(retained, &kernel) => Ok(()),
            Some(_) => Err(PortError::conflict()),
            None => {
                *installed = Some(kernel);
                Ok(())
            }
        }
    }

    fn bound_kernel(&self) -> PortResult<Arc<ChioKernel>> {
        self.kernel
            .lock()
            .map_err(|_| PortError::unavailable())?
            .as_ref()
            .cloned()
            .ok_or_else(PortError::unavailable)
    }

    fn validate_kernel(&self, kernel: &ChioKernel) -> PortResult<()> {
        let status = kernel.governed_security_runtime_status();
        if status.publication_generation == 0
            || !status.active_response_enabled
            || !status.threshold_approval_enabled
            || !status.capability_issuance_admission_enabled
            || status.executor_authority.as_ref() != Some(&self.executor_authority)
            || status.admission_operation_store_profile.is_none()
            || status.approval_store_profile.is_none()
        {
            return Err(PortError::unavailable());
        }
        Ok(())
    }
}

impl AttestedFindingResponseCoordinator for KernelAttestedFindingResponseCoordinator {
    fn execution_mode(&self) -> chio_security_types::ResponseExecutionMode {
        match self.profile {
            super::super::response_simulation::ActiveResponseExecutionProfile::Live => {
                chio_security_types::ResponseExecutionMode::Live
            }
            super::super::response_simulation::ActiveResponseExecutionProfile::DryRun(_) => {
                chio_security_types::ResponseExecutionMode::DryRun
            }
        }
    }

    fn recover_simulation(
        &self,
        plan: &ResponsePlan,
    ) -> PortResult<Option<chio_kernel::response_simulation_report::ResponseSimulationReport>> {
        let super::super::response_simulation::ActiveResponseExecutionProfile::DryRun(service) =
            &self.profile
        else {
            return Err(PortError::invalid_data());
        };
        service
            .load(plan)
            .map(|result| result.map(|(report, _)| report))
    }

    fn simulate(
        &self,
        plan: &ReservedAttestedFindingResponsePlan,
        artifacts: AttestedFindingAdmissionArtifacts,
    ) -> PortResult<chio_kernel::response_simulation_report::ResponseSimulationReport> {
        let super::super::response_simulation::ActiveResponseExecutionProfile::DryRun(service) =
            &self.profile
        else {
            return Err(PortError::invalid_data());
        };
        let kernel = self.bound_kernel()?;
        self.validate_kernel(kernel.as_ref())?;
        if plan.admission_artifact_digest()
            != Some(&artifacts.canonical_digest(plan.response_plan())?)
        {
            return Err(PortError::integrity_failure());
        }
        let request = artifacts
            .into_simulation_request(plan.response_plan().clone())
            .map_err(map_active_response_kernel_error)?;
        service
            .run(kernel.as_ref(), &request)
            .map(|(report, _)| report)
    }

    fn ensure_configured(&self) -> PortResult<()> {
        if self.executor_authority.generation() == 0 {
            return Err(PortError::invalid_data());
        }
        self.clock
            .unix_millis()
            .map(chio_security_types::clock::UnixMillis::get)?;
        Ok(())
    }

    fn ensure_ready(&self) -> PortResult<()> {
        self.clock
            .unix_millis()
            .map(chio_security_types::clock::UnixMillis::get)?;
        if let super::super::response_simulation::ActiveResponseExecutionProfile::DryRun(service) =
            &self.profile
        {
            service.ensure_ready()?;
        }
        let kernel = self.bound_kernel()?;
        self.validate_kernel(kernel.as_ref())
    }

    fn recover_committed(
        &self,
        response_plan: &ResponsePlan,
        dispatch_id: &RecordId,
    ) -> PortResult<Option<AttestedFindingResponseCompletionProof>> {
        if self.execution_mode() != chio_security_types::ResponseExecutionMode::Live {
            return Err(PortError::invalid_data());
        }
        let kernel = self.bound_kernel()?;
        kernel
            .recover_committed_active_response(response_plan, dispatch_id)
            .map_err(map_active_response_kernel_error)?
            .map(|evidence| {
                validated_active_response_completion_proof(response_plan, dispatch_id, evidence)
            })
            .transpose()
    }

    fn resume_dispatch_committed(
        &self,
        response_plan: &ResponsePlan,
        binding: &PreparedActiveResponseDispatchBinding,
    ) -> PortResult<AttestedFindingDispatchCommittedResume> {
        if self.execution_mode() != chio_security_types::ResponseExecutionMode::Live {
            return Err(PortError::invalid_data());
        }
        let kernel = self.bound_kernel()?;
        match kernel
            .resume_dispatch_committed_active_response(response_plan, binding)
            .map_err(map_active_response_kernel_error)?
        {
            DispatchCommittedActiveResponseResume::NotDispatchCommitted => {
                Ok(AttestedFindingDispatchCommittedResume::NotDispatchCommitted)
            }
            DispatchCommittedActiveResponseResume::Completed(evidence) => {
                validated_active_response_completion_proof(
                    response_plan,
                    &binding.dispatch_id,
                    *evidence,
                )
                .map(AttestedFindingDispatchCommittedResume::Completed)
            }
        }
    }

    fn terminate_never_committed(
        &self,
        response_plan: &ResponsePlan,
        binding: &PreparedActiveResponseDispatchBinding,
        _current_artifacts: Option<&AttestedFindingAdmissionArtifacts>,
    ) -> PortResult<()> {
        if self.execution_mode() != chio_security_types::ResponseExecutionMode::Live {
            return Err(PortError::invalid_data());
        }
        let kernel = self.bound_kernel()?;
        match binding.approval {
            chio_security_types::ports::ResponseDispatchApproval::Automatic => kernel
                .fence_never_committed_automatic_active_response(response_plan, binding)
                .map_err(map_active_response_kernel_error),
            // This coordinator holds no original preparation, so the kernel
            // closes a governed preparation only after plan expiry, against
            // its durable operation. Before expiry it refuses and recovery
            // retries.
            chio_security_types::ports::ResponseDispatchApproval::Governed { .. } => kernel
                .terminate_expired_never_committed_governed_active_response(response_plan, binding)
                .map_err(map_active_response_kernel_error),
        }
    }

    fn prepare_admission(
        &self,
        plan: &ReservedAttestedFindingResponsePlan,
        artifacts: AttestedFindingAdmissionArtifacts,
    ) -> PortResult<PreparedAttestedFindingResponse> {
        if self.execution_mode() != chio_security_types::ResponseExecutionMode::Live {
            return Err(PortError::invalid_data());
        }
        let kernel = self.bound_kernel()?;
        self.validate_kernel(kernel.as_ref())?;
        let expected_artifact_digest = plan
            .admission_artifact_digest()
            .ok_or_else(PortError::integrity_failure)?;
        if &artifacts.canonical_digest(plan.response_plan())? != expected_artifact_digest {
            return Err(PortError::integrity_failure());
        }
        // Allocate once before reservation. Every later phase must refer to
        // this request, including its nested fresh live admission.
        let request = Arc::new(
            artifacts
                .into_admission_request(plan.response_plan().clone())
                .map_err(map_active_response_kernel_error)?,
        );
        let response = match &request.response_plan().approval_requirement {
            ResponseApprovalRequirement::Automatic => {
                automatic::prepare(&kernel, plan, request, &self.executor_authority)?
            }
            ResponseApprovalRequirement::Governed { .. } => {
                let governed_request = governed_approval_request_from_native(&request)?;
                fresh::prepare(&kernel, request, &governed_request, self.clock.as_ref())?
            }
        };
        Ok(PreparedAttestedFindingResponse::Kernel(Box::new(response)))
    }

    fn cancel_prepared(
        &self,
        plan: &ReservedAttestedFindingResponsePlan,
        prepared: &PreparedAttestedFindingResponse,
    ) -> PortResult<()> {
        if self.execution_mode() != chio_security_types::ResponseExecutionMode::Live {
            return Err(PortError::invalid_data());
        }
        let kernel = self.bound_kernel()?;
        self.validate_kernel(kernel.as_ref())?;
        let prepared = prepared.kernel_prepared()?;
        match &prepared.origin {
            PreparationOrigin::Fresh(_) => fresh::cancel(&kernel, plan.response_plan(), prepared),
            PreparationOrigin::Automatic(_) => automatic::cancel(&kernel, plan, prepared),
        }
    }

    fn execute_prepared(
        &self,
        plan: &ReservedAttestedFindingResponsePlan,
        prepared: PreparedAttestedFindingResponse,
    ) -> PortResult<AttestedFindingResponseCompletionProof> {
        if self.execution_mode() != chio_security_types::ResponseExecutionMode::Live {
            return Err(PortError::invalid_data());
        }
        let kernel = self.bound_kernel()?;
        self.validate_kernel(kernel.as_ref())?;
        let expected_dispatch_id = prepared.dispatch_id().clone();
        let response = prepared.into_kernel()?;
        let evidence = if matches!(&response.origin, PreparationOrigin::Fresh(_)) {
            fresh::execute(
                &kernel,
                plan.response_plan(),
                *response,
                self.clock.as_ref(),
            )?
        } else {
            automatic::execute(&kernel, plan, *response)?
        };
        validated_active_response_completion_proof(
            plan.response_plan(),
            &expected_dispatch_id,
            evidence,
        )
    }
}

pub(super) fn validated_active_response_completion_proof(
    response_plan: &ResponsePlan,
    expected_dispatch_id: &RecordId,
    evidence: ActiveResponseExecutionEvidence,
) -> PortResult<AttestedFindingResponseCompletionProof> {
    if evidence.dispatch_id() != expected_dispatch_id
        || evidence.tenant_id() != &response_plan.tenant_id
        || evidence.action_id() != &response_plan.action_id
        || evidence.plan_hash() != &response_plan.plan_hash
    {
        return Err(PortError::integrity_failure());
    }
    match evidence.outcome() {
        ActiveResponseExecutionOutcome::Activated => {
            if evidence.effects().len() != response_plan.effects.len()
                || response_plan
                    .effects
                    .as_slice()
                    .iter()
                    .zip(evidence.effects())
                    .any(|(planned, applied)| &planned.effect_id != applied.effect_id())
            {
                return Err(PortError::integrity_failure());
            }
        }
        ActiveResponseExecutionOutcome::FailedBeforeAnyEffect => {
            if !evidence.effects().is_empty() {
                return Err(PortError::integrity_failure());
            }
        }
        ActiveResponseExecutionOutcome::RolledBackAfterPartial => {}
    }
    Ok(AttestedFindingResponseCompletionProof {
        dispatch_id: evidence.dispatch_id().clone(),
        outcome: match evidence.outcome() {
            ActiveResponseExecutionOutcome::Activated => {
                AttestedFindingResponseCompletionOutcome::Activated
            }
            ActiveResponseExecutionOutcome::FailedBeforeAnyEffect => {
                AttestedFindingResponseCompletionOutcome::FailedBeforeEffect
            }
            ActiveResponseExecutionOutcome::RolledBackAfterPartial => {
                AttestedFindingResponseCompletionOutcome::RolledBackAfterPartial
            }
        },
        evidence_id: evidence.proof_evidence_id().clone(),
        evidence_body_hash: *evidence.proof_body_hash(),
    })
}

pub(super) fn map_approval_coordinator_error(error: ApprovalCoordinatorError) -> PortError {
    match error {
        ApprovalCoordinatorError::Authority(error) => error,
        ApprovalCoordinatorError::Expired | ApprovalCoordinatorError::InvalidPlan => {
            PortError::invalid_data()
        }
        ApprovalCoordinatorError::AutomaticPlan
        | ApprovalCoordinatorError::InvalidRequest
        | ApprovalCoordinatorError::InvalidAdmissionArtifact(_)
        | ApprovalCoordinatorError::InvalidReservation
        | ApprovalCoordinatorError::Canonical(_) => PortError::integrity_failure(),
    }
}

pub(in crate::security) fn map_active_response_kernel_error(error: KernelError) -> PortError {
    if let KernelError::ResponseDispatchRejected(rejection) = &error {
        return PortError::with_source(PortErrorKind::InvalidData, rejection.code(), error);
    }
    let definitively_never_committed =
        matches!(&error, KernelError::ActiveResponseNeverCommitted(_));
    let retryable = matches!(
        &error,
        KernelError::Internal(_)
            | KernelError::ReceiptPersistence(_)
            | KernelError::RevocationStore(_)
            | KernelError::Overloaded { .. }
            | KernelError::SecurityDispatchOutcomeRecoveryRequired(_)
    );
    let code = match ErrorCode::new(error.report().code) {
        Ok(code) => code,
        Err(_) => return PortError::integrity_failure(),
    };
    if definitively_never_committed && code.as_str() != "active_response.never_committed" {
        return PortError::integrity_failure();
    }
    PortError::new(
        if retryable {
            PortErrorKind::Unavailable
        } else {
            PortErrorKind::InvalidData
        },
        code,
    )
}

#[cfg(test)]
impl KernelPreparedAttestedFindingResponse {
    pub(super) fn test_prepared(&self) -> &PreparedActiveResponseAdmission {
        &self.prepared
    }
    pub(super) fn test_governed_approval(&self) -> &Option<GovernedApprovalReservation> {
        &self.governed_approval
    }
    pub(super) fn test_request(&self) -> &ActiveResponseAdmissionRequest {
        &self.request
    }
}
