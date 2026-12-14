//! Refusal can release custody or persist a denial. It cannot authorize dispatch.
use super::*;
use crate::admission_operation::OriginalThresholdAuthority;
use crate::kernel::construction::federation::FederationAuthority;
use crate::runtime::ApprovalArtifactEvidence;

/// Keep the original attempt and its verified route through the operation.
/// Neither a digest nor a reloaded row can stand in for submitted votes.
pub(in crate::kernel::admission_coordinator) struct DurableApproval<'a> {
    pub(super) request: &'a ToolCallRequest,
    pub(super) evidence: Option<ApprovalArtifactEvidence<'a>>,
    pub(super) threshold: Option<OriginalThresholdAuthority>,
}

impl<'a> DurableApproval<'a> {
    pub(in crate::kernel::admission_coordinator) fn as_ref(
        &self,
    ) -> Option<&ApprovalArtifactEvidence<'a>> {
        self.evidence.as_ref()
    }

    pub(super) fn route(&self) -> Option<crate::admission_operation::OriginalThresholdRoute> {
        self.threshold
            .as_ref()
            .map(OriginalThresholdAuthority::route)
    }

    pub(in crate::kernel::admission_coordinator) fn renew(
        &mut self,
        kernel: &ChioKernel,
        operation: &AdmissionOperationV1,
    ) -> Result<(), KernelError> {
        let fresh = match &self.evidence {
            // An attempt can be refused before the operation has reserved
            // its set. Recheck those signatures against original custody too.
            Some(ApprovalArtifactEvidence::Threshold { retained, .. }) => {
                let (authority, _) = kernel.require_original_threshold_set(
                    operation,
                    AdmissionAuthorityUse::Fresh,
                    retained,
                    self.request,
                    None,
                )?;
                Some(authority)
            }
            _ => kernel
                .durable_runtime()?
                .require_refusal_threshold(operation)?,
        };
        if fresh.as_ref().map(OriginalThresholdAuthority::route) != self.route() {
            return Err(DurableAdmissionRuntime::authority_mismatch());
        }
        self.threshold = fresh;
        Ok(())
    }
}

/// An original admission can remain valid for denial after the approval
/// deadline. Fresh checks here authorize only the next cleanup or delivery.
pub(in crate::kernel::admission_coordinator) struct RefusalAuthority<'a> {
    kernel: &'a ChioKernel,
    operation: &'a AdmissionOperationV1,
    pub(super) original: &'a OriginalAdmissionAuthority,
    pub(super) approval: DurableApproval<'a>,
    fresh: Option<OriginalAdmissionAuthority>,
}

impl<'a> RefusalAuthority<'a> {
    pub(in crate::kernel::admission_coordinator) fn new(
        kernel: &'a ChioKernel,
        operation: &'a AdmissionOperationV1,
        original: &'a OriginalAdmissionAuthority,
        approval: DurableApproval<'a>,
    ) -> Self {
        Self {
            kernel,
            operation,
            original,
            approval,
            fresh: None,
        }
    }

    pub(in crate::kernel::admission_coordinator) fn refresh(&mut self) -> Result<(), KernelError> {
        let fresh = self
            .kernel
            .durable_runtime()?
            .original_authority(self.operation.binding(), AdmissionAuthorityUse::Fresh)?;
        let expected = self.fresh.as_ref().unwrap_or(self.original);
        if fresh.receipt_key() != expected.receipt_key()
            || fresh.receipt_key().as_bytes() != expected.receipt_key().as_bytes()
            || fresh.dispatch_key() != expected.dispatch_key()
            || fresh.dispatch_key().as_bytes() != expected.dispatch_key().as_bytes()
        {
            return Err(DurableAdmissionRuntime::authority_mismatch());
        }
        self.approval.renew(self.kernel, self.operation)?;
        self.fresh = Some(fresh);
        Ok(())
    }

    pub(super) fn federation_authority(&self) -> Result<FederationAuthority<'_>, KernelError> {
        FederationAuthority::durable(
            self.operation.binding(),
            self.original,
            AdmissionAuthorityUse::Fresh,
            self.fresh
                .as_ref()
                .ok_or_else(DurableAdmissionRuntime::authority_mismatch)?,
        )
    }
}

impl ChioKernel {
    /// Replaying a denial can publish a receipt. Never accept the retry's
    /// approval credentials as the original attempt.
    pub(super) fn deliver_replayed_refusal(
        &self,
        operation: &AdmissionOperationV1,
        retained: &RetainedToolAdmissionRequestV1,
        historical: &OriginalAdmissionAuthority,
        request: &ToolCallRequest,
        response: ToolCallResponse,
    ) -> Result<ToolCallResponse, KernelError> {
        let mismatch = DurableAdmissionRuntime::authority_mismatch;
        let runtime = self.durable_runtime()?;
        let signed = response
            .receipt
            .metadata
            .as_ref()
            .and_then(|metadata| metadata.pointer("/governed_transaction/approval"))
            .map(|value| {
                serde_json::from_value::<crate::GovernedApprovalReceiptMetadata>(value.clone())
            })
            .transpose()
            .map_err(|_| mismatch())?;
        let threshold = runtime.require_refusal_threshold(operation)?;
        if let Some(authority) = &threshold {
            let route = self.verified_original_threshold_route(
                operation,
                None,
                AdmissionAuthorityUse::Historical,
            )?;
            if authority.route() != route {
                return Err(mismatch());
            }
        }
        let recovery;
        let mut approval = DurableApproval {
            request,
            evidence: None,
            threshold,
        };
        if let Some(digest) = operation.approval_set_hash() {
            let claim = signed.as_ref().ok_or_else(mismatch)?;
            if claim.approval_artifact_digest.as_deref() != Some(digest.as_str()) {
                return Err(mismatch());
            }
            if let Some(proposal) = operation.threshold_proposal() {
                let body = proposal.body();
                if !claim.approved
                    || claim.token_id != body.proposal_id
                    || claim.approver_key != body.policy_authority.to_hex()
                {
                    return Err(mismatch());
                }
            }
        } else if let Some(claim) = signed.as_ref() {
            // The denial may predate reservation. Do not infer absence of
            // approval from the missing set or enroll one from the receipt.
            let binding = operation.binding();
            let usage = AdmissionAuthorityUse::Fresh;
            recovery = runtime
                .original_tool_recoveries
                .resolve(binding, usage)
                .map_err(durable_store_error)?;
            let fresh = runtime.original_authority(binding, usage)?;
            if fresh.receipt_key() != historical.receipt_key()
                || fresh.receipt_key().as_bytes() != historical.receipt_key().as_bytes()
                || fresh.dispatch_key().as_bytes() != historical.dispatch_key().as_bytes()
                || fresh.dispatch_key() != historical.dispatch_key()
            {
                return Err(mismatch());
            }
            let (attempt, governed) = recovery.require_original_attempt_fresh(binding, &fresh)?;
            retained
                .validate_request_material(attempt)
                .map_err(durable_store_error)?;
            let proof = ValidatedGovernedAdmission::receipt_approval_evidence(governed, attempt)?
                .ok_or_else(mismatch)?;
            let digest = attempt
                .approval_artifact_digest(Some(&proof))
                .map_err(|_| mismatch())?
                .ok_or_else(mismatch)?;
            if claim.approval_artifact_digest.as_deref() != Some(digest.as_str()) {
                return Err(mismatch());
            }
            match &proof {
                ApprovalArtifactEvidence::Threshold {
                    retained,
                    expected_policy_authority,
                    ..
                } => {
                    if !claim.approved
                        || claim.token_id != retained.proposal().body().proposal_id
                        || claim.approver_key != expected_policy_authority.to_hex()
                    {
                        return Err(mismatch());
                    }
                    let (original, _) = self.require_original_threshold_set(
                        operation, usage, retained, attempt, None,
                    )?;
                    if approval
                        .threshold
                        .as_ref()
                        .is_some_and(|issued| issued.route() != original.route())
                    {
                        return Err(mismatch());
                    }
                    approval.threshold = Some(original);
                }
                ApprovalArtifactEvidence::Singular {
                    expected_approver, ..
                } => {
                    let token = attempt.approval_token.as_ref().ok_or_else(mismatch)?;
                    if claim.token_id != token.id
                        || claim.approver_key != expected_approver.to_hex()
                        || claim.approved
                            != (token.decision == crate::GovernedApprovalDecision::Approved)
                    {
                        return Err(mismatch());
                    }
                }
            }
            approval.request = attempt;
            approval.evidence = Some(proof);
        }
        let mut gate = RefusalAuthority::new(self, operation, historical, approval);
        self.deliver_durable_refusal(request, response, None, &mut gate)
    }
}
