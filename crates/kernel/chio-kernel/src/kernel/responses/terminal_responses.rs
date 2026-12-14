use super::*;

impl ChioKernel {
    #[allow(
        clippy::too_many_arguments,
        reason = "Keep the existing explicit boundary parameters together; changing the owning API is separate from enforcing unsafe and panic rules."
    )]
    pub(in crate::kernel) fn build_cancelled_response_with_metadata_and_payee_binding(
        &self,
        authority: ResponseAuthority<'_>,
        request: &ToolCallRequest,
        denial: &Denial,
        timestamp: u64,
        matched_grant_index: Option<usize>,
        extra_metadata: RefusalReceiptMetadata,
        validated: Option<&ValidatedGovernedAdmission>,
    ) -> Result<ToolCallResponse, KernelError> {
        let prepared = self.prepare_cancelled_response_with_metadata_and_payee_binding(
            authority,
            request,
            denial,
            timestamp,
            matched_grant_index,
            extra_metadata,
            validated,
        )?;
        self.publish_prepared_response(authority, request, prepared)
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Preparation preserves the existing response input contract."
    )]
    pub(in crate::kernel) fn prepare_cancelled_response_with_metadata_and_payee_binding(
        &self,
        authority: ResponseAuthority<'_>,
        request: &ToolCallRequest,
        denial: &Denial,
        timestamp: u64,
        matched_grant_index: Option<usize>,
        extra_metadata: RefusalReceiptMetadata,
        validated: Option<&ValidatedGovernedAdmission>,
    ) -> Result<PreparedResponse, KernelError> {
        let verified = authority.require_verified(request)?;
        let extra_metadata = self.prepare_refusal_receipt_metadata(
            authority.snapshot(),
            authority.tenant(),
            &request.request_id,
            extra_metadata,
        )?;
        let cap = &request.capability;
        let receipt_content = receipt_content_for_output(None, None)?;

        let action = ToolCallAction::from_parameters(request.arguments.clone()).map_err(|e| {
            KernelError::ReceiptSigningFailed(format!("failed to hash parameters: {e}"))
        })?;
        let approval = ValidatedGovernedAdmission::receipt_approval_evidence(validated, request)?;
        let request_metadata = request_receipt_metadata_with_payee_binding(
            request,
            self.attestation_trust_policy.as_ref(),
            timestamp,
            extra_metadata.as_ref(),
            validated.and_then(|admission| admission.verified_payee_binding.as_ref()),
            ReceiptApprovalEvidence::Authenticated(approval.as_ref()),
        )?;

        let receipt = self.build_and_sign_receipt(
            authority.snapshot(),
            Some(verified),
            ReceiptParams {
                request_id: Some(&request.request_id),
                capability_id: verified.id(),
                subject: Some(verified.subject()),
                tool_name: &request.tool_name,
                server_id: &request.server_id,
                decision: Decision::Cancelled {
                    reason: denial.detail().to_string(),
                },
                action,
                content_hash: receipt_content.content_hash,
                canonical_content: receipt_content.canonical_content,
                metadata: merge_metadata_objects(
                    merge_metadata_objects(
                        merge_metadata_objects(receipt_content.metadata, request_metadata),
                        extra_metadata,
                    ),
                    receipt_attribution_metadata(cap, matched_grant_index)?,
                ),
                timestamp,
                trust_level: chio_core::receipt::kinds::TrustLevel::default(),
                tenant_id: None,
            },
        )?;

        Ok(PreparedResponse::terminal(
            ToolCallResponse {
                request_id: request.request_id.clone(),
                verdict: Verdict::Deny,
                output: None,
                reason: Some(denial.detail().to_string()),
                terminal_state: OperationTerminalState::Cancelled {
                    reason: denial.detail().to_string(),
                },
                receipt,
                execution_nonce: None,
                denial_code: Some(denial.code()),
            },
            ReceiptRecordMode::WithFederation,
        ))
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Preparation preserves the existing response input contract."
    )]
    pub(in crate::kernel) fn prepare_incomplete_response_with_output_metadata_and_payee_binding(
        &self,
        authority: ResponseAuthority<'_>,
        request: &ToolCallRequest,
        output: Option<ToolCallOutput>,
        reason: &str,
        timestamp: u64,
        matched_grant_index: Option<usize>,
        extra_metadata: RefusalReceiptMetadata,
        validated: Option<&ValidatedGovernedAdmission>,
    ) -> Result<PreparedResponse, KernelError> {
        let verified = authority.require_verified(request)?;
        let extra_metadata = self.prepare_refusal_receipt_metadata(
            authority.snapshot(),
            authority.tenant(),
            &request.request_id,
            extra_metadata,
        )?;
        let cap = &request.capability;
        let receipt_content = receipt_content_for_output(output.as_ref(), None)?;

        let action = ToolCallAction::from_parameters(request.arguments.clone()).map_err(|e| {
            KernelError::ReceiptSigningFailed(format!("failed to hash parameters: {e}"))
        })?;
        let approval = ValidatedGovernedAdmission::receipt_approval_evidence(validated, request)?;
        let request_metadata = request_receipt_metadata_with_payee_binding(
            request,
            self.attestation_trust_policy.as_ref(),
            timestamp,
            extra_metadata.as_ref(),
            validated.and_then(|admission| admission.verified_payee_binding.as_ref()),
            ReceiptApprovalEvidence::Authenticated(approval.as_ref()),
        )?;

        let receipt = self.build_and_sign_receipt(
            authority.snapshot(),
            Some(verified),
            ReceiptParams {
                request_id: Some(&request.request_id),
                capability_id: verified.id(),
                subject: Some(verified.subject()),
                tool_name: &request.tool_name,
                server_id: &request.server_id,
                decision: Decision::Incomplete {
                    reason: reason.to_string(),
                },
                action,
                content_hash: receipt_content.content_hash,
                canonical_content: receipt_content.canonical_content,
                metadata: merge_metadata_objects(
                    merge_metadata_objects(
                        merge_metadata_objects(receipt_content.metadata, request_metadata),
                        extra_metadata,
                    ),
                    receipt_attribution_metadata(cap, matched_grant_index)?,
                ),
                timestamp,
                trust_level: chio_core::receipt::kinds::TrustLevel::default(),
                tenant_id: None,
            },
        )?;

        Ok(PreparedResponse::terminal(
            ToolCallResponse {
                request_id: request.request_id.clone(),
                verdict: Verdict::Deny,
                output,
                reason: Some(reason.to_string()),
                terminal_state: OperationTerminalState::Incomplete {
                    reason: reason.to_string(),
                },
                receipt,
                execution_nonce: None,
                denial_code: None,
            },
            ReceiptRecordMode::WithFederation,
        ))
    }
}
