use super::*;

impl ChioKernel {
    pub fn evaluate_tool_call_blocking(
        &self,
        original: super::OriginalEvaluationAuthority<'_>,
        request: &ToolCallRequest,
    ) -> Result<ToolCallResponse, KernelError> {
        let authority = original.for_request(self, request, super::EvaluationPurpose::Evaluate)?;
        self.evaluate_tool_call_sync_inner(authority, request, None, None)
    }

    /// Evaluate with identity and isolation state supplied by a trusted host.
    pub fn evaluate_tool_call_blocking_with_security_context(
        &self,
        original: super::OriginalEvaluationAuthority<'_>,
        request: &ToolCallRequest,
        security_context: &SecurityInvocationContext,
    ) -> Result<ToolCallResponse, KernelError> {
        let authority = original.for_request(self, request, super::EvaluationPurpose::Evaluate)?;
        self.evaluate_tool_call_sync_with_session_and_security_context(
            authority,
            request,
            None,
            None,
            None,
            Some(security_context),
        )
    }

    pub fn evaluate_tool_call_blocking_with_metadata(
        &self,
        original: super::OriginalEvaluationAuthority<'_>,
        request: &ToolCallRequest,
        extra_metadata: Option<serde_json::Value>,
    ) -> Result<ToolCallResponse, KernelError> {
        let authority = original.for_request(self, request, super::EvaluationPurpose::Evaluate)?;
        validate_caller_receipt_metadata(extra_metadata.as_ref())?;
        self.evaluate_tool_call_sync_inner(authority, request, None, extra_metadata)
    }

    /// Blocking bridge evaluation with an exact live-registry sidecar.
    pub fn evaluate_tool_call_blocking_with_manifest_security(
        &self,
        original: super::OriginalEvaluationAuthority<'_>,
        request: &ToolCallRequest,
        registry: &chio_manifest::VerifiedManifestRegistry,
        security: &chio_manifest::BridgeSecurityMetadata,
        extra_metadata: Option<serde_json::Value>,
    ) -> Result<ToolCallResponse, KernelError> {
        let authority = original.for_request(self, request, super::EvaluationPurpose::Evaluate)?;
        self.require_manifest_flow_runtime(registry)?;
        let metadata = registry_validated_manifest_security_metadata(
            request,
            registry,
            security,
            extra_metadata,
        )?;
        self.evaluate_tool_call_sync_inner(authority, request, None, Some(metadata))
    }

    /// Blocking bridge evaluation with exact live-registry metadata and
    /// authoritative identity and isolation state from a trusted runtime.
    pub fn evaluate_tool_call_blocking_with_manifest_security_and_security_context(
        &self,
        original: super::OriginalEvaluationAuthority<'_>,
        request: &ToolCallRequest,
        registry: &chio_manifest::VerifiedManifestRegistry,
        security: &chio_manifest::BridgeSecurityMetadata,
        extra_metadata: Option<serde_json::Value>,
        security_context: &SecurityInvocationContext,
    ) -> Result<ToolCallResponse, KernelError> {
        let authority = original.for_request(self, request, super::EvaluationPurpose::Evaluate)?;
        self.require_manifest_flow_runtime(registry)?;
        let metadata = registry_validated_manifest_security_metadata(
            request,
            registry,
            security,
            extra_metadata,
        )?;
        self.evaluate_tool_call_sync_with_session_and_security_context(
            authority,
            request,
            None,
            Some(metadata),
            None,
            Some(security_context),
        )
    }

    /// Blocking bridge evaluation with exact live-registry metadata and a
    /// security context bound to the session that authenticated the caller.
    #[allow(
        clippy::too_many_arguments,
        reason = "Admission and evaluation entry points take the request authority beside the existing explicit parameters; regrouping them is a separate API change."
    )]
    pub fn evaluate_tool_call_blocking_with_manifest_security_and_authenticated_session_context(
        &self,
        original: super::OriginalEvaluationAuthority<'_>,
        request: &ToolCallRequest,
        registry: &chio_manifest::VerifiedManifestRegistry,
        security: &chio_manifest::BridgeSecurityMetadata,
        extra_metadata: Option<serde_json::Value>,
        authenticated_session_id: &SessionId,
        security_context: &SecurityInvocationContext,
    ) -> Result<ToolCallResponse, KernelError> {
        self.require_manifest_flow_runtime(registry)?;
        let metadata = registry_validated_manifest_security_metadata(
            request,
            registry,
            security,
            extra_metadata,
        )?;
        let authority = self.sync_session_authority(
            original,
            request,
            authenticated_session_id,
            Some(security_context),
        )?;
        let session_filesystem_roots =
            self.session_enforceable_filesystem_root_paths_owned(authenticated_session_id)?;
        self.evaluate_tool_call_sync_with_session_and_security_context(
            authority,
            request,
            Some(session_filesystem_roots.as_slice()),
            Some(metadata),
            Some(authenticated_session_id),
            Some(security_context),
        )
    }

    #[doc(hidden)]
    fn evaluate_tool_call_sync_inner(
        &self,
        authority: super::EvaluationAuthority<'_>,
        request: &ToolCallRequest,
        session_filesystem_roots: Option<&[String]>,
        extra_metadata: Option<serde_json::Value>,
    ) -> Result<ToolCallResponse, KernelError> {
        self.evaluate_tool_call_sync_with_session_and_security_context(
            authority,
            request,
            session_filesystem_roots,
            extra_metadata,
            None,
            None,
        )
    }

    // A tracked request can corroborate the host selection. It cannot supply
    // a replacement snapshot or create a private session guard attempt.
    fn sync_session_authority<'a>(
        &self,
        original: super::OriginalEvaluationAuthority<'a>,
        request: &ToolCallRequest,
        session_id: &SessionId,
        security_context: Option<&SecurityInvocationContext>,
    ) -> Result<super::EvaluationAuthority<'a>, KernelError> {
        self.with_session(session_id, |session| {
            session.ensure_operation_allowed(OperationKind::ToolCall)?;
            let anchor = session.session_anchor_snapshot();
            if &anchor.session_id != session_id
                || anchor.agent_id != request.agent_id
                || !anchor.auth_context.is_authenticated()
            {
                return Err(KernelError::GuardDenied(
                    "tool request lacks a matching authenticated session".into(),
                ));
            }
            let request_id = RequestId::new(request.request_id.clone());
            let lineage = session.request_lineage(&request_id).ok_or_else(|| {
                KernelError::GuardDenied("session tool request has no tracked lineage".into())
            })?;
            let inflight = session.inflight().get(&request_id).ok_or_else(|| {
                KernelError::GuardDenied("session tool request is not in flight".into())
            })?;
            if lineage.request_id != request_id
                || inflight.request_id != request_id
                || lineage.operation_kind != OperationKind::ToolCall
                || inflight.operation_kind != OperationKind::ToolCall
                || lineage.parent_request_id != inflight.parent_request_id
                || lineage.session_anchor_id != anchor.session_anchor.id()
                || inflight.session_anchor_id != anchor.session_anchor.id()
                || lineage.auth_epoch != anchor.session_anchor.auth_epoch()
                || lineage.terminal_state.is_some()
            {
                return Err(KernelError::GuardDenied(
                    "tool request differs from its authenticated session anchor".into(),
                ));
            }
            let authority = original.for_session_request(
                self,
                request,
                session_id,
                anchor.session_anchor.id(),
                anchor.session_anchor.auth_epoch(),
            )?;
            let tenant = authority
                .check_tenant(extract_tenant_id_from_auth_context(&anchor.auth_context))?
                .ok_or_else(|| {
                    KernelError::GuardDenied(
                        "session evaluation requires an authenticated tenant".into(),
                    )
                })?;
            if let Some(context) = security_context {
                let context = context.as_v1();
                if context.session_id().as_str() != session_id.as_str()
                    || context.tenant_id().as_str() != tenant.as_str()
                {
                    return Err(KernelError::GuardDenied(
                        "security context differs from the authenticated session or tenant".into(),
                    ));
                }
            }
            Ok(authority)
        })
    }

    /// Internal tests use the same strict corroboration as the host bridge.
    #[cfg(test)]
    pub(crate) fn evaluate_tool_call_sync_with_session_context(
        &self,
        original: super::OriginalEvaluationAuthority<'_>,
        request: &ToolCallRequest,
        session_filesystem_roots: Option<&[String]>,
        extra_metadata: Option<serde_json::Value>,
        session_id: Option<&SessionId>,
    ) -> Result<ToolCallResponse, KernelError> {
        let session_id = session_id.ok_or_else(|| {
            KernelError::GuardDenied("session evaluation requires an authenticated session".into())
        })?;
        let authority = self.sync_session_authority(original, request, session_id, None)?;
        self.evaluate_tool_call_sync_with_session_and_security_context(
            authority,
            request,
            session_filesystem_roots,
            extra_metadata,
            Some(session_id),
            None,
        )
    }

    pub(in crate::kernel) fn evaluate_tool_call_sync_with_session_and_security_context(
        &self,
        authority: super::EvaluationAuthority<'_>,
        request: &ToolCallRequest,
        session_filesystem_roots: Option<&[String]>,
        extra_metadata: Option<serde_json::Value>,
        session_id: Option<&SessionId>,
        security_context: Option<&SecurityInvocationContext>,
    ) -> Result<ToolCallResponse, KernelError> {
        self.evaluate_tool_call_sync_with_session_guard_attempt(
            authority,
            request,
            session_filesystem_roots,
            extra_metadata,
            session_id,
            security_context,
            None,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Admission and evaluation entry points take the request authority beside the existing explicit parameters; regrouping them is a separate API change."
    )]
    pub(in crate::kernel) fn evaluate_tool_call_sync_with_session_guard_attempt(
        &self,
        authority: super::EvaluationAuthority<'_>,
        request: &ToolCallRequest,
        session_filesystem_roots: Option<&[String]>,
        extra_metadata: Option<serde_json::Value>,
        session_id: Option<&SessionId>,
        security_context: Option<&SecurityInvocationContext>,
        guard_attempt: Option<GuardInvocationAttempt>,
    ) -> Result<ToolCallResponse, KernelError> {
        let disposition = guard_attempt.map_or_else(EvaluationDisposition::kernel, |attempt| {
            EvaluationDisposition::kernel().with_session_guard_attempt(attempt)
        });
        block_on_async_tool_dispatch(self.evaluate_tool_call_async_with_session_context(
            authority,
            request,
            session_filesystem_roots,
            extra_metadata,
            session_id,
            security_context,
            disposition,
        ))
    }

    /// Pre-execution authorization gate for callers that execute the tool
    /// themselves (the sidecar mediated `/v1/evaluate` route).
    ///
    /// Runs the full pre-dispatch verification pipeline (capability, DPoP,
    /// governed intent, approval token, guards, runtime admission), reserves
    /// the pre-execution budget hold and KEEPS IT OPEN, and mints a fresh
    /// execution nonce. It never dispatches a tool server, never consumes a
    /// presented nonce, and never signs a completed or settled spend. The
    /// returned receipt is intentionally non-authoritative: the hold is
    /// reserved, not reconciled, so `is_authoritative_spend_receipt` rejects it.
    ///
    /// The reserved open hold is what enforces `max_total_cost` against
    /// concurrent authorizations: a second authorization for a grant whose
    /// budget is already fully reserved is denied. The caller presents the
    /// minted nonce to the real tool server, which verifies and consumes it and
    /// reconciles the reserved hold at the execution site.
    ///
    /// The request MUST NOT carry a presented execution nonce: this entry point
    /// mints nonces, it does not settle them. The invariant is enforced here
    /// fail-closed: a request with a presented nonce is rejected with
    /// [`KernelError::ReservingAuthorizationRejectsPresentedNonce`] rather than
    /// silently skipping the reserve path (a presented nonce makes
    /// `execution_nonce_preflight_required` return false) and falling through to
    /// dispatch, which is the opposite of the documented reserve behavior.
    pub fn authorize_tool_call_reserving_blocking_with_metadata(
        &self,
        original: super::OriginalEvaluationAuthority<'_>,
        request: &ToolCallRequest,
        extra_metadata: Option<serde_json::Value>,
    ) -> Result<ToolCallResponse, KernelError> {
        let authority = original.for_request(
            self,
            request,
            super::EvaluationPurpose::PreflightReservation,
        )?;
        validate_caller_receipt_metadata(extra_metadata.as_ref())?;
        if request.execution_nonce.is_some() {
            return Err(KernelError::ReservingAuthorizationRejectsPresentedNonce);
        }
        block_on_async_tool_dispatch(self.evaluate_tool_call_async_with_session_context(
            authority,
            request,
            None,
            extra_metadata,
            None,
            None,
            EvaluationDisposition::preflight_reservation(),
        ))
    }
}
