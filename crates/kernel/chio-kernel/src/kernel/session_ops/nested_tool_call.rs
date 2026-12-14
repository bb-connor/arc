//! Session-bound nested invocation. Proofs are untrusted request inputs, not permits.
use super::*;
use crate::dpop::DpopProof;
use crate::execution_nonce::SignedExecutionNonce;
use chio_core_types::SignedDeclassificationGrant;

/// Additional signed request artifacts for a session-scoped nested tool call.
///
/// These inputs pass through the same capability, freshness, replay and security
/// policy checks as ordinary tool requests. Supplying an artifact never grants
/// dispatch authority or enables a profile that the configured kernel rejects.
/// Execution nonces and governed approvals remain part of `ToolCallOperation`.
#[derive(Clone, Default)]
pub struct NestedToolCallProofs {
    /// Proof of possession bound to the capability, agent and exact tool action.
    pub dpop_proof: Option<DpopProof>,
    /// One-shot declassification request, subject to the configured flow policy.
    pub declassification_grant: Option<SignedDeclassificationGrant>,
}

impl std::fmt::Debug for NestedToolCallProofs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NestedToolCallProofs")
            .field("has_dpop_proof", &self.dpop_proof.is_some())
            .field(
                "has_declassification_grant",
                &self.declassification_grant.is_some(),
            )
            .finish_non_exhaustive()
    }
}

impl ChioKernel {
    pub(super) fn begin_fresh_session_tool_request(
        &self,
        context: &OperationContext,
        operation: &ToolCallOperation,
        execution_nonce: Option<&SignedExecutionNonce>,
    ) -> Result<ToolRequestClaim<'_>, KernelError> {
        // Neither continuation records the original authority snapshot. Even
        // after a restart a supplied nonce cannot select today's authorities.
        if execution_nonce.is_some() {
            return Err(KernelError::GuardDenied(
                "session tool nonce continuation requires its original authority snapshot".into(),
            ));
        }
        let claim = self.begin_or_resume_tool_request(context, operation, execution_nonce)?;
        if claim.retained().is_some() {
            // Drop restores the original wait without terminalizing it.
            return Err(KernelError::GuardDenied(
                "session tool threshold continuation requires its original authority snapshot"
                    .into(),
            ));
        }
        Ok(claim)
    }

    pub(super) fn session_tool_request_tenant(
        &self,
        context: &OperationContext,
    ) -> Result<String, KernelError> {
        self.with_session(&context.session_id, |session| {
            session.validate_context(context)?;
            let anchor = session.session_anchor_snapshot();
            let lineage = session
                .request_lineage(&context.request_id)
                .ok_or_else(|| {
                    KernelError::GuardDenied("session tool request has no tracked lineage".into())
                })?;
            if lineage.operation_kind != OperationKind::ToolCall
                || lineage.request_id != context.request_id
                || lineage.parent_request_id != context.parent_request_id
                || lineage.session_anchor_id != anchor.session_anchor.id()
                || lineage.auth_epoch != anchor.session_anchor.auth_epoch()
                || lineage.terminal_state.is_some()
                || !anchor.auth_context.is_authenticated()
            {
                return Err(KernelError::GuardDenied(
                    "session tool request lacks a current authenticated session anchor".into(),
                ));
            }
            // No local-system provenance is supplied by this session API.
            extract_tenant_id_from_auth_context(&anchor.auth_context)
                .filter(|tenant| !tenant.trim().is_empty())
                .ok_or_else(|| {
                    KernelError::GuardDenied(
                        "session tool request requires an authenticated session tenant".into(),
                    )
                })
        })
    }

    /// Evaluate a session-scoped tool call while allowing the target tool server to proxy
    /// negotiated nested flows back through a client transport owned by the edge.
    pub fn evaluate_tool_call_operation_with_nested_flow_client<C: NestedFlowClient>(
        &self,
        context: &OperationContext,
        operation: &ToolCallOperation,
        client: &mut C,
    ) -> Result<ToolCallResponse, KernelError> {
        self.evaluate_tool_call_operation_with_nested_flow_client_and_proofs(
            context,
            operation,
            client,
            NestedToolCallProofs::default(),
        )
    }

    /// Evaluate a nested tool call with explicitly supplied, untrusted proofs.
    /// All session, credential and dispatch checks remain mandatory.
    pub fn evaluate_tool_call_operation_with_nested_flow_client_and_proofs<C: NestedFlowClient>(
        &self,
        context: &OperationContext,
        operation: &ToolCallOperation,
        client: &mut C,
        proofs: NestedToolCallProofs,
    ) -> Result<ToolCallResponse, KernelError> {
        let selection = self.authority_snapshot();
        validate_caller_receipt_metadata(operation.extra_metadata.as_ref())?;
        self.validate_web3_evidence_prerequisites()?;
        if let Some(response) = self.reject_conflicting_session_authorization(
            &selection,
            super::reports::ConflictEntry::Nested,
            context,
            operation,
        )? {
            return Ok(response);
        }
        let proofs = merge_operation_proof(operation, proofs)?;
        let execution_nonce = parse_tool_call_operation_execution_nonce(operation)?;
        let mut claim =
            self.begin_fresh_session_tool_request(context, operation, execution_nonce.as_ref())?;

        let mut request = nested_tool_request(context, operation, execution_nonce, proofs);

        // Once begun, resolution failures must use the same terminal cleanup
        // as evaluation failures. Returning early would leak in-flight state.
        let result = self
            .session_tool_request_tenant(context)
            .and_then(|tenant| {
                self.prepare_session_threshold_intent(context, &mut request, claim.retained())?;
                let security_context =
                    self.resolve_security_invocation_context(context, operation)?;
                Ok((tenant, security_context))
            })
            .and_then(|(tenant, security_context)| {
                self.evaluate_tool_call_with_nested_flow_client_and_security_context(
                    EvaluationAuthority {
                        snapshot: &selection,
                        tenant: ReceiptTenant::Authenticated(tenant.as_str()),
                    },
                    context,
                    &request,
                    client,
                    operation.extra_metadata.clone(),
                    security_context.as_ref(),
                    Some(claim.guard_invocation_attempt()?),
                )
            });
        // The sync bridge refused before polling the evaluation, so the
        // claimed threshold wait is untouched. Dropping the armed claim
        // restores its original binding for a retry on a supported runtime.
        if claim.retained().is_some()
            && matches!(&result, Err(error) if is_unpolled_sync_bridge_refusal(error))
        {
            return result;
        }
        let terminal_state = match &result {
            Ok(response) => response.terminal_state.clone(),
            Err(KernelError::RequestCancelled { request_id, .. })
                if request_id == &context.request_id =>
            {
                let reason = self.cancellation_reason_after_dispatch(Some(context), request_id);
                self.with_session_mut(&context.session_id, |session| {
                    session.request_cancellation(&context.request_id)?;
                    Ok(())
                })?;
                OperationTerminalState::Cancelled { reason }
            }
            _ => OperationTerminalState::Completed,
        };
        self.finish_session_tool_request(
            context,
            Some(operation),
            result.as_ref().ok(),
            request.governed_intent.as_ref(),
            terminal_state,
        )?;
        claim.disarm();
        result
    }

    /// Async-native variant for hosts that already run inside a Tokio runtime.
    ///
    /// This path avoids the synchronous dispatch bridge, so current-thread
    /// runtimes do not convert nested-flow tool calls into bridge errors. The
    /// synchronous entrypoint remains for blocking edges and still fails before
    /// side effects when a current-thread runtime is entered.
    pub async fn evaluate_tool_call_operation_with_nested_flow_client_async<C: NestedFlowClient>(
        &self,
        context: &OperationContext,
        operation: &ToolCallOperation,
        client: &mut C,
    ) -> Result<ToolCallResponse, KernelError> {
        self.evaluate_tool_call_operation_with_nested_flow_client_and_proofs_async(
            context,
            operation,
            client,
            NestedToolCallProofs::default(),
        )
        .await
    }

    /// Async-native nested invocation with the same proof validation as the
    /// blocking entrypoint. No synchronous dispatch bridge is entered.
    pub async fn evaluate_tool_call_operation_with_nested_flow_client_and_proofs_async<
        C: NestedFlowClient,
    >(
        &self,
        context: &OperationContext,
        operation: &ToolCallOperation,
        client: &mut C,
        proofs: NestedToolCallProofs,
    ) -> Result<ToolCallResponse, KernelError> {
        let selection = self.authority_snapshot();
        validate_caller_receipt_metadata(operation.extra_metadata.as_ref())?;
        self.validate_web3_evidence_prerequisites()?;
        if let Some(response) = self.reject_conflicting_session_authorization(
            &selection,
            super::reports::ConflictEntry::Nested,
            context,
            operation,
        )? {
            return Ok(response);
        }
        let proofs = merge_operation_proof(operation, proofs)?;
        let execution_nonce = parse_tool_call_operation_execution_nonce(operation)?;
        let mut claim =
            self.begin_fresh_session_tool_request(context, operation, execution_nonce.as_ref())?;

        let mut request = nested_tool_request(context, operation, execution_nonce, proofs);

        let prepared = self
            .session_tool_request_tenant(context)
            .and_then(|tenant| {
                self.prepare_session_threshold_intent(context, &mut request, claim.retained())?;
                let security_context =
                    self.resolve_security_invocation_context(context, operation)?;
                Ok((tenant, security_context))
            });
        let result = match prepared {
            Ok((tenant, security_context)) => {
                self.evaluate_tool_call_with_nested_flow_client_async_and_security_context(
                    EvaluationAuthority {
                        snapshot: &selection,
                        tenant: ReceiptTenant::Authenticated(tenant.as_str()),
                    },
                    context,
                    &request,
                    client,
                    operation.extra_metadata.clone(),
                    security_context.as_ref(),
                    Some(claim.guard_invocation_attempt()?),
                )
                .await
            }
            Err(error) => Err(error),
        };
        let terminal_state = match &result {
            Ok(response) => response.terminal_state.clone(),
            Err(KernelError::RequestCancelled { request_id, .. })
                if request_id == &context.request_id =>
            {
                let reason = self.cancellation_reason_after_dispatch(Some(context), request_id);
                self.with_session_mut(&context.session_id, |session| {
                    session.request_cancellation(&context.request_id)?;
                    Ok(())
                })?;
                OperationTerminalState::Cancelled { reason }
            }
            _ => OperationTerminalState::Completed,
        };
        self.finish_session_tool_request(
            context,
            Some(operation),
            result.as_ref().ok(),
            request.governed_intent.as_ref(),
            terminal_state,
        )?;
        claim.disarm();
        result
    }
}

fn nested_tool_request(
    context: &OperationContext,
    operation: &ToolCallOperation,
    execution_nonce: Option<SignedExecutionNonce>,
    proofs: NestedToolCallProofs,
) -> ToolCallRequest {
    ToolCallRequest {
        request_id: context.request_id.to_string(),
        capability: operation.capability.clone(),
        tool_name: operation.tool_name.clone(),
        server_id: operation.server_id.clone(),
        agent_id: context.agent_id.clone(),
        arguments: operation.arguments.clone(),
        dpop_proof: proofs.dpop_proof,
        execution_nonce,
        governed_intent: operation.governed_intent.clone(),
        approval_token: operation.approval_token.clone(),
        approval_tokens: operation.approval_tokens.clone(),
        threshold_approval_proposal: operation.threshold_approval_proposal.clone(),
        supplemental_authorization: operation.supplemental_authorization.clone(),
        model_metadata: operation.model_metadata.clone(),
        federated_origin_kernel_id: None,
        declassification_grant: proofs.declassification_grant,
    }
}

fn merge_operation_proof(
    operation: &ToolCallOperation,
    mut proofs: NestedToolCallProofs,
) -> Result<NestedToolCallProofs, KernelError> {
    if let Some(wire_proof) = parse_tool_call_operation_dpop(operation)? {
        // Historical nested callers can carry the same artifact in both the
        // operation projection and the explicit proof bundle. Coalesce exact
        // equality, but never choose between conflicting authority inputs.
        if proofs
            .dpop_proof
            .as_ref()
            .is_some_and(|explicit| explicit != &wire_proof)
        {
            return Err(KernelError::InvalidConstraint(
                "conflicting invocation proof sources".to_string(),
            ));
        }
        proofs.dpop_proof = Some(wire_proof);
    }
    Ok(proofs)
}
