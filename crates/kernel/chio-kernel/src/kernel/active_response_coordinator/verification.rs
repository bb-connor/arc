//! Verify each admission once. An automatic verification keeps the operator and
//! sealed request together until the caller chooses a projection or a fresh claim.
use super::*;

pub(super) struct VerifiedAutomaticResponse {
    pub(super) operator: VerifiedCapability,
    pub(super) permit: AutomaticActiveResponsePermit,
    pub(super) execution: ActiveResponseExecutionRequest,
    pub(super) checked_at: u64,
    pub(super) deadline: u64,
}

enum Selection {
    Automatic(Box<VerifiedAutomaticResponse>),
    Governed(VerifiedGovernedActiveResponse),
}

impl ChioKernel {
    pub(super) fn verify_active_response_admission_at(
        &self,
        live: &KernelAuthoritySnapshot,
        request: &ActiveResponseAdmissionRequest,
        now_unix_ms: u64,
    ) -> Result<VerifiedActiveResponseAdmission, KernelError> {
        self.verify_active_response_admission_with_authorized_at(
            live,
            request,
            now_unix_ms,
            now_unix_ms,
            LiveThresholdCheck::Initial,
        )
    }

    pub(in crate::kernel) fn verify_active_response_admission_with_authorized_at(
        &self,
        live: &KernelAuthoritySnapshot,
        request: &ActiveResponseAdmissionRequest,
        validation_now_unix_ms: u64,
        stable_authorized_at_unix_ms: u64,
        check: LiveThresholdCheck<'_>,
    ) -> Result<VerifiedActiveResponseAdmission, KernelError> {
        match self.verify_response_selection_at(
            live,
            request,
            validation_now_unix_ms,
            stable_authorized_at_unix_ms,
            check,
        )? {
            Selection::Automatic(verified) => {
                Ok(VerifiedActiveResponseAdmission::Automatic(verified.permit))
            }
            Selection::Governed(verified) => {
                Ok(VerifiedActiveResponseAdmission::Governed(verified))
            }
        }
    }

    pub(super) fn verify_automatic_response_at(
        &self,
        live: &KernelAuthoritySnapshot,
        request: &ActiveResponseAdmissionRequest,
        now: u64,
        authorized_at: u64,
    ) -> Result<Box<VerifiedAutomaticResponse>, KernelError> {
        match self.verify_response_selection_at(
            live,
            request,
            now,
            authorized_at,
            LiveThresholdCheck::Automatic,
        )? {
            Selection::Automatic(verified) => Ok(verified),
            Selection::Governed(_) => Err(active_response_denied(
                "automatic preparation now requires governed approval",
            )),
        }
    }

    fn verify_response_selection_at(
        &self,
        live: &KernelAuthoritySnapshot,
        request: &ActiveResponseAdmissionRequest,
        validation_now_unix_ms: u64,
        stable_authorized_at_unix_ms: u64,
        check: LiveThresholdCheck<'_>,
    ) -> Result<Selection, KernelError> {
        if stable_authorized_at_unix_ms > validation_now_unix_ms {
            return Err(active_response_denied(
                "stable active-response authorization time is in the future",
            ));
        }
        validate_executable_response_plan(request)?;
        if let LiveThresholdCheck::Recheck(original) = &check {
            original.require_request(self, request)?;
            original.require_live_installation(live)?;
        }
        let (bindings, operator) = self.verify_live_active_response_operator_at(
            live,
            request.authorization(),
            validation_now_unix_ms,
        )?;
        if let LiveThresholdCheck::Recheck(original) = &check {
            if !original.verified.operator.same_verified_body(&operator) {
                return Err(active_response_denied("active-response operator changed"));
            }
        }
        self.verify_active_response_artifact_authority_attestation(
            request,
            &bindings,
            validation_now_unix_ms,
        )?;
        let admission_artifact_fingerprint =
            super::active_response_artifact::active_response_admission_artifact_fingerprint(
                request,
            )?;
        let requirement = self.resolve_active_response_requirement_in(live, &bindings)?;
        self.validate_live_active_response_executor_roles(requirement.executor_authority())?;
        match requirement.approval_requirement() {
            ResponseApprovalRequirement::Automatic => {
                if request.threshold_proposal().is_some() || !request.approval_tokens().is_empty() {
                    return Err(active_response_denied(
                        "automatic active response cannot carry threshold artifacts",
                    ));
                }
                let policy_decision_hash = requirement.policy_decision_hash().to_string();
                let execution = build_active_response_execution_request(
                    request,
                    requirement.executor_authority().clone(),
                    &policy_decision_hash,
                    stable_authorized_at_unix_ms,
                    ActiveResponseExecutionApproval::Automatic,
                )?;
                let permit = AutomaticActiveResponsePermit {
                    dispatch_id: execution.dispatch_id().clone(),
                    request_id: bindings.request_id().to_string(),
                    plan_body_hash: bindings.plan_body_hash().to_string(),
                    authorization_capability_hash: bindings
                        .authorization_capability_hash()
                        .to_string(),
                    governed_intent_hash: bindings.governed_intent_hash().to_string(),
                    policy_decision_hash,
                    admission_artifact_fingerprint,
                    executor_authority_id: requirement
                        .executor_authority()
                        .authority_id()
                        .to_string(),
                    executor_authority_generation: requirement.executor_authority().generation(),
                    authorized_at_unix_ms: stable_authorized_at_unix_ms,
                    expires_at_unix_ms: request.response_plan().expires_at_unix_ms,
                };
                let deadline = automatic_deadline(
                    bindings.governed_operation_expires_at(),
                    bindings.operator_capability_expires_at(),
                    permit.expires_at_unix_ms,
                    request
                        .authorization()
                        .submission_proof()
                        .body
                        .expires_at_unix_ms,
                    request
                        .artifact_authority_attestation()
                        .body
                        .expires_at_unix_ms,
                )?;
                Ok(Selection::Automatic(Box::new(VerifiedAutomaticResponse {
                    operator,
                    permit,
                    execution: execution.with_automatic_deadline(deadline)?,
                    checked_at: validation_now_unix_ms,
                    deadline,
                })))
            }
            ResponseApprovalRequirement::Governed { .. } => {
                let (verified_approvals, threshold_requirement) = self
                    .verify_active_response_threshold(
                        ActiveThresholdSource::Live {
                            snapshot: live,
                            check,
                        },
                        request,
                        &bindings,
                        &requirement,
                        validation_now_unix_ms / 1_000,
                    )?;
                let (operation, approval_set) = build_governed_active_response_operation(
                    &bindings,
                    &requirement,
                    &verified_approvals,
                    admission_artifact_fingerprint,
                )?;
                Ok(Selection::Governed(VerifiedGovernedActiveResponse {
                    operator: Box::new(operator),
                    threshold_requirement: Box::new(threshold_requirement),
                    operation: Box::new(operation),
                    approval_set: Box::new(approval_set),
                    policy_decision_hash: requirement.policy_decision_hash().to_string(),
                    admission_artifact_fingerprint,
                    authorized_at_unix_ms: stable_authorized_at_unix_ms,
                }))
            }
        }
    }
}

// The governed intent expires at a whole second, which can precede
// the plan's millisecond deadline. Include both signed proof windows.
pub(super) fn automatic_deadline(
    intent_seconds: u64,
    operator_seconds: u64,
    plan_ms: u64,
    submission_ms: u64,
    attestation_ms: u64,
) -> Result<u64, KernelError> {
    let seconds = intent_seconds.min(operator_seconds);
    let cutoff = seconds
        .checked_mul(1_000)
        .ok_or_else(|| active_response_denied("invalid automatic deadline"))?;
    Ok(cutoff.min(plan_ms).min(submission_ms).min(attestation_ms))
}
