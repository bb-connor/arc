use std::ops::ControlFlow;

use super::evaluation_helpers::PreDispatchCleanupDeny;
use super::nested_flow_grant_selection::{NestedFlowGrantSelection, SelectedNestedFlowGrant};
use super::*;
use crate::budget_store::BudgetInvocationCaptureDecision;
use crate::finding_denial::denied_metadata;
use crate::kernel::admission_coordinator::{DispatchTransport, DurableRefusalResponse};
use crate::kernel::dispatch::dispatch_admission_error_reason;
use crate::kernel::responses::ResponseAuthority;
use crate::kernel::validation::ambiguous_payment_authorization_metadata;

impl ChioKernel {
    #[cfg(test)]
    pub(in crate::kernel) fn evaluate_tool_call_with_nested_flow_client<C: NestedFlowClient>(
        &self,
        authority: super::EvaluationAuthority<'_>,
        parent_context: &OperationContext,
        request: &ToolCallRequest,
        client: &mut C,
        extra_metadata: Option<serde_json::Value>,
    ) -> Result<ToolCallResponse, KernelError> {
        self.evaluate_tool_call_with_nested_flow_client_and_security_context(
            authority,
            parent_context,
            request,
            client,
            extra_metadata,
            None,
            None,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Admission and evaluation entry points take the request authority beside the existing explicit parameters; regrouping them is a separate API change."
    )]
    pub(in crate::kernel) fn evaluate_tool_call_with_nested_flow_client_and_security_context<
        C: NestedFlowClient,
    >(
        &self,
        authority: super::EvaluationAuthority<'_>,
        parent_context: &OperationContext,
        request: &ToolCallRequest,
        client: &mut C,
        extra_metadata: Option<serde_json::Value>,
        security_context: Option<&SecurityInvocationContext>,
        session_guard_attempt: Option<GuardInvocationAttempt>,
    ) -> Result<ToolCallResponse, KernelError> {
        block_on_async_tool_dispatch(
            self.evaluate_tool_call_with_nested_flow_client_async_and_security_context(
                authority,
                parent_context,
                request,
                client,
                extra_metadata,
                security_context,
                session_guard_attempt,
            ),
        )
    }

    #[cfg(test)]
    pub(in crate::kernel) async fn evaluate_tool_call_with_nested_flow_client_async<C: NestedFlowClient>(
        &self,
        authority: super::EvaluationAuthority<'_>,
        parent_context: &OperationContext,
        request: &ToolCallRequest,
        client: &mut C,
        extra_metadata: Option<serde_json::Value>,
    ) -> Result<ToolCallResponse, KernelError> {
        self.evaluate_tool_call_with_nested_flow_client_async_and_security_context(
            authority,
            parent_context,
            request,
            client,
            extra_metadata,
            None,
            None,
        )
        .await
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Admission and evaluation entry points take the request authority beside the existing explicit parameters; regrouping them is a separate API change."
    )]
    pub(in crate::kernel) async fn evaluate_tool_call_with_nested_flow_client_async_and_security_context<
        C: NestedFlowClient,
    >(
        &self,
        authority: super::EvaluationAuthority<'_>,
        parent_context: &OperationContext,
        request: &ToolCallRequest,
        client: &mut C,
        extra_metadata: Option<serde_json::Value>,
        security_context: Option<&SecurityInvocationContext>,
        session_guard_attempt: Option<GuardInvocationAttempt>,
    ) -> Result<ToolCallResponse, KernelError> {
        // Keep the large evaluation state out of the bridge's stack frames.
        // Deep, bounded custody verification must still fit a normal host stack.
        scope_async_receipt_context(Box::pin(
            self.evaluate_tool_call_with_nested_flow_client_async_scoped(
                authority,
                parent_context,
                request,
                client,
                extra_metadata,
                security_context,
                session_guard_attempt,
            ),
        ))
        .await
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Admission and evaluation entry points take the request authority beside the existing explicit parameters; regrouping them is a separate API change."
    )]
    async fn evaluate_tool_call_with_nested_flow_client_async_scoped<C: NestedFlowClient>(
        &self,
        authority: super::EvaluationAuthority<'_>,
        parent_context: &OperationContext,
        request: &ToolCallRequest,
        client: &mut C,
        extra_metadata: Option<serde_json::Value>,
        security_context: Option<&SecurityInvocationContext>,
        session_guard_attempt: Option<GuardInvocationAttempt>,
    ) -> Result<ToolCallResponse, KernelError> {
        self.validate_security_invocation_context_binding(
            request,
            security_context,
            Some(&parent_context.session_id),
            authority.snapshot.as_ref(),
        )?;
        self.validate_session_threshold_intent(request, Some(&parent_context.session_id))?;
        // Install the parent session's tenant_id so every
        // receipt signed while this nested-flow evaluation is in flight
        // carries the correct tenant tag.
        let tenant_id = authority.checked_session_tenant(self, Some(&parent_context.session_id))?;
        let snapshot = authority.snapshot.as_ref();
        let response_authority = ResponseAuthority::unverified(snapshot, authority.tenant);
        let _tenant_request_scope =
            self.scope_receipt_tenant_id_for_request(&request.request_id, tenant_id.clone());
        let _tenant_scope = scope_receipt_tenant_id(tenant_id);
        let _session_anchor_scope = self.scope_receipt_session_anchor_for_request(
            &request.request_id,
            Some(&parent_context.session_id),
        );

        let now_unix_ms = self.read_authority_time()?.get();
        let now = now_unix_ms / 1000;

        // Emergency kill switch: the nested-flow path also
        // deny-fast before receipt negotiation so sampling/elicitation-bearing
        // tool calls cannot slip past while the kernel is stopped.
        if self.is_emergency_stopped() {
            warn!(
                request_id = %request.request_id,
                "emergency stop active -- denying evaluate_tool_call (nested flow)"
            );
            return self.build_emergency_stop_deny_response_with_metadata(
                response_authority,
                request,
                &Denial::new(ClientDenialCode::EmergencyStop, EMERGENCY_STOP_DENY_REASON),
                now,
                None,
                None,
            );
        }

        // RSS soft ceiling: shed new admissions before the OS OOM-kills the
        // mediator. The nested-flow path gates on the same atomic-load fast
        // path as the top-level evaluate, right after the emergency stop, so
        // sampling/elicitation-bearing tool calls cannot allocate and run after
        // the sampler raised the soft-ceiling flag.
        if self.is_rss_shedding() {
            warn!(
                request_id = %request.request_id,
                "rss soft ceiling exceeded -- shedding evaluate_tool_call (nested flow)"
            );
            // Receipt-totality: persist a signed deny receipt naming the shed
            // resource, like the emergency-stop fast path above, so the overload
            // denial has the same audit trail as every other admission decision.
            // The shed still returns Overloaded so the tower load-shed edge
            // surfaces backpressure; a receipt-persist failure is logged but must
            // not mask the shed decision (fail-closed).
            if let Err(receipt_error) = self.record_overload_shed_deny_receipt(
                response_authority,
                request,
                crate::OverloadResource::Allocation,
                now,
                extra_metadata.clone(),
            ) {
                warn!(
                    request_id = %request.request_id,
                    reason = %redacted!(&receipt_error.to_string()),
                    "failed to persist overload-shed deny receipt"
                );
            }
            return Err(KernelError::Overloaded {
                resource: crate::OverloadResource::Allocation,
            });
        }

        // The pre-dispatch receipt-version admission gate must run on the
        // nested-flow path too. The admission snapshot is scoped for the
        // receipt builders below so a peer that expires during nested tool
        // execution does not change the already-admitted version or key.
        let receipt_admission = match self
            .kernel_receipt_admission_for_remote(request.federated_origin_kernel_id.as_deref(), now)
        {
            Ok(admission) => admission,
            Err(error) => {
                let denial = Denial::from_error(&error);
                warn!(
                    request_id = %request.request_id,
                    reason = %redacted!(denial.detail()),
                    "receipt federation admission failed pre-dispatch (nested flow)"
                );
                return self.build_negotiation_failclosed_deny_response_with_metadata(
                    response_authority,
                    request,
                    &denial,
                    now,
                    None,
                    None,
                );
            }
        };
        let _receipt_federation_request_scope = self
            .scope_receipt_federation_admission_for_request(
                &request.request_id,
                receipt_admission.clone(),
            );
        let _receipt_federation_scope =
            scope_receipt_federation_admission(Some(receipt_admission.clone()));

        self.validate_web3_evidence_prerequisites()?;

        debug!(
            request_id = %request.request_id,
            tool = %request.tool_name,
            server = %request.server_id,
            "evaluating tool call with nested-flow bridge"
        );

        if let Err(error) = request.validate_authorization_extensions() {
            let denial = Denial::new(
                ClientDenialCode::GovernedTransactionDenied,
                error.to_string(),
            );
            warn!(request_id = %request.request_id, reason = %redacted!(denial.detail()), "authorization extension rejected");
            return self.build_deny_response_with_metadata(
                response_authority,
                request,
                &denial,
                now,
                None,
                RefusalReceiptMetadata::new(extra_metadata.clone(), IdentityDisposition::Reusable),
            );
        }

        if let Err(error) = self.validate_finding_memory_write_admission(request) {
            let denial = Denial::from_error(&error);
            warn!(request_id = %request.request_id, reason = %redacted!(denial.detail()), "Finding memory write rejected pre-dispatch (nested flow)");
            return self.build_deny_response_with_metadata(
                response_authority,
                request,
                &denial,
                now,
                None,
                RefusalReceiptMetadata::new(extra_metadata.clone(), IdentityDisposition::Reusable),
            );
        }

        let cap = &request.capability;

        // Signature first; the budget admission is deferred until
        // after all subsequent checks pass, so a denied call no longer
        // consumes the parent's share.
        let verified = match self.verify_capability_full_pre_admit(
            snapshot,
            cap,
            request.federated_origin_kernel_id.as_deref(),
            now,
        ) {
            Ok(verified) => verified,
            Err(reason) => {
                let denial = Denial::new(
                    ClientDenialCode::CapabilityInvalid,
                    format!("capability verification failed: {reason}"),
                );
                warn!(request_id = %request.request_id, msg = %redacted!(denial.detail()), "capability rejected");
                return self.build_deny_response_with_metadata(
                    response_authority,
                    request,
                    &denial,
                    now,
                    None,
                    RefusalReceiptMetadata::new(
                        extra_metadata.clone(),
                        IdentityDisposition::Reusable,
                    ),
                );
            }
        };
        // From here even refusals carry the original verified subject.
        let response_authority =
            ResponseAuthority::authenticated(snapshot, authority.tenant, &verified);

        if let Err(e) = check_time_bounds(cap, now) {
            let denial = Denial::from_error(&e);
            warn!(request_id = %request.request_id, reason = %redacted!(denial.detail()), "capability rejected");
            return self.build_deny_response_with_metadata(
                response_authority,
                request,
                &denial,
                now,
                None,
                RefusalReceiptMetadata::new(extra_metadata.clone(), IdentityDisposition::Reusable),
            );
        }

        if let Err(e) = self.check_tool_call_revocation_admission(request) {
            let denial = Denial::from_error(&e);
            warn!(request_id = %request.request_id, reason = %redacted!(denial.detail()), "capability rejected");
            return self.build_deny_response_with_metadata(
                response_authority,
                request,
                &denial,
                now,
                None,
                RefusalReceiptMetadata::new(extra_metadata.clone(), IdentityDisposition::Reusable),
            );
        }

        if let Err(e) = self.validate_delegation_admission(cap) {
            return self.deny_admission_error(
                response_authority,
                request,
                &e,
                now,
                extra_metadata.clone(),
            );
        }

        if let Err(e) = check_subject_binding(cap, &request.agent_id) {
            let denial = Denial::from_error(&e);
            warn!(request_id = %request.request_id, reason = %redacted!(denial.detail()), "capability rejected");
            return self.build_deny_response_with_metadata(
                response_authority,
                request,
                &denial,
                now,
                None,
                RefusalReceiptMetadata::new(extra_metadata.clone(), IdentityDisposition::Reusable),
            );
        }

        let matching_grants = match resolve_required_matching_grants(
            cap,
            &request.tool_name,
            &request.server_id,
            &request.arguments,
            request.model_metadata.as_ref(),
        )
        .and_then(|mut grants| {
            // Preserve the selector's order and specificity. Corroborate the
            // original slot before borrowing that slot from the full verification.
            for matching in &mut grants {
                if cap
                    .scope
                    .grants
                    .get(matching.index)
                    .is_none_or(|grant| !std::ptr::eq(grant, matching.grant))
                {
                    return Err(KernelError::Internal(
                        "nested grant selector changed the original slot".into(),
                    ));
                }
                matching.grant = verified.scope().grants.get(matching.index).ok_or_else(|| {
                    KernelError::Internal("nested grant is absent from the verified scope".into())
                })?;
            }
            Ok(grants)
        }) {
            Ok(grants) => grants,
            Err(error) => {
                let denial = Denial::from_error(&error);
                warn!(request_id = %request.request_id, reason = %redacted!(denial.detail()), "capability rejected");
                return self.build_deny_response_with_metadata(
                    response_authority,
                    request,
                    &denial,
                    now,
                    None,
                    RefusalReceiptMetadata::new(
                        extra_metadata.clone(),
                        IdentityDisposition::Reusable,
                    ),
                );
            }
        };
        let required_delivery_grant_index =
            match super::evaluation_helpers::required_delivery_grant_index(&matching_grants) {
                Ok(index) => index,
                Err(reason) => {
                    warn!(request_id = %request.request_id, reason, "delivery contract denied");
                    return self.build_deny_response_with_metadata(
                        response_authority,
                        request,
                        &Denial::new(ClientDenialCode::DeliveryContractUnsupported, reason),
                        now,
                        None,
                        RefusalReceiptMetadata::new(
                            extra_metadata.clone(),
                            IdentityDisposition::Reusable,
                        ),
                    );
                }
            };

        // DPoP enforcement before budget charge: if any matching grant requires
        // DPoP, verify the proof now so an attacker cannot drain the budget with
        // a valid capability token but missing or invalid DPoP proof.
        let dpop_required = matching_grants
            .iter()
            .any(|matching| matching.grant.dpop_required == Some(true));
        if dpop_required {
            let verification = request.dpop_proof.as_ref().map_or_else(
                || Err(KernelError::Dpop(crate::dpop::DpopError::MissingProof)),
                |proof| {
                    self.verify_operation_owned_dpop(
                        snapshot,
                        proof,
                        cap,
                        &request.server_id,
                        &request.tool_name,
                        &request.arguments,
                    )
                    .map(|_| ())
                },
            );
            if let Err(e) = verification {
                return self.deny_admission_error(response_authority, request, &e, now, None);
            }
        }

        if let Err(e) = self.ensure_registered_tool_target(request) {
            let denial = Denial::from_error(&e);
            warn!(request_id = %request.request_id, reason = %redacted!(denial.detail()), "tool target not registered");
            return self.build_deny_response_with_metadata(
                response_authority,
                request,
                &denial,
                now,
                None,
                RefusalReceiptMetadata::new(extra_metadata.clone(), IdentityDisposition::Reusable),
            );
        }

        // Confirm durable persistence is healthy BEFORE the first writer-backed
        // metadata write below. Recording capability lineage runs through the
        // receipt writer, so a serving-closed writer must be denied at these
        // gates first; otherwise the lineage write fails against a dead writer and
        // surfaces its own error (or a 500) instead of the clean fail-closed deny.
        if let Err(error) = self.ensure_federated_receipt_persistence_ready(
            request.federated_origin_kernel_id.as_deref(),
        ) {
            let denial = Denial::from_error(&error);
            warn!(
                request_id = %request.request_id,
                reason = %redacted!(denial.detail()),
                "federated receipt persistence unavailable pre-dispatch (nested flow)"
            );
            return self.build_receipt_persistence_failclosed_deny_response_with_metadata(
                response_authority,
                request,
                &denial,
                now,
                None,
                None,
            );
        }
        if let Err(error) = self.ensure_tcb_locks_healthy() {
            let denial = Denial::from_error(&error);
            warn!(
                request_id = %request.request_id,
                reason = %redacted!(denial.detail()),
                "tcb lock poisoned pre-dispatch (nested flow)"
            );
            return self.build_receipt_persistence_failclosed_deny_response_with_metadata(
                response_authority,
                request,
                &denial,
                now,
                None,
                None,
            );
        }
        self.ensure_post_effect_evidence_latch_clear()?;
        if let Err(error) = self.ensure_receipt_persistence_ready() {
            let denial = Denial::from_error(&error);
            warn!(
                request_id = %request.request_id,
                reason = %redacted!(denial.detail()),
                "receipt persistence unavailable pre-dispatch (nested flow)"
            );
            return self.build_receipt_persistence_failclosed_deny_response_with_metadata(
                response_authority,
                request,
                &denial,
                now,
                None,
                None,
            );
        }
        if let Err(error) = self.ensure_revocation_durability_ready() {
            let denial = Denial::from_error(&error);
            warn!(
                request_id = %request.request_id,
                reason = %redacted!(denial.detail()),
                "revocation durability unavailable pre-dispatch (nested flow)"
            );
            return self.build_receipt_persistence_failclosed_deny_response_with_metadata(
                response_authority,
                request,
                &denial,
                now,
                None,
                None,
            );
        }

        self.reconcile_durable_admission_startup()?;
        let mut durable_admission = match self.begin_durable_tool_admission_for_transport(
            snapshot,
            &verified,
            authority.tenant,
            request,
            &matching_grants,
            security_context,
            extra_metadata.as_ref(),
            now_unix_ms,
            DispatchTransport::KernelToolServer,
        ) {
            Ok(admission) => admission,
            Err(error) => {
                let Some(disposition) = error.receipt_disposition else {
                    return Err(*error.error);
                };
                let denial = Denial::new(error.error.client_denial_code(), error.to_string());
                warn!(request_id = %request.request_id, reason = %redacted!(denial.detail()), "durable admission denied (nested flow)");
                return self.build_deny_response_with_metadata(
                    response_authority,
                    request,
                    &denial,
                    now,
                    None,
                    RefusalReceiptMetadata::new(
                        error.error.denied_metadata(&extra_metadata),
                        disposition,
                    ),
                );
            }
        };

        if let Some(admission) = durable_admission.as_mut() {
            if let Some(response) =
                self.recover_durable_tool_admission(snapshot, &verified, admission, request)?
            {
                return Ok(response);
            }
        }

        // Persistence is confirmed healthy, so the writer-backed lineage write can
        // run without racing a dead writer.
        if let Err(error) = self.record_observed_capability_snapshot(cap) {
            let denial = Denial::from_error(&error);
            warn!(request_id = %request.request_id, reason = %redacted!(denial.detail()), "failed to persist capability lineage");
            if let Some(response) = self.compensate_durable_admission_after_pre_dispatch_cleanup(
                durable_admission
                    .as_ref()
                    .map(DurableToolAdmission::operation),
                None,
                None,
                None,
                DurableRefusalResponse {
                    denial: &denial,
                    cancelled: false,
                    matched_grant_index: None,
                    metadata: extra_metadata.clone(),
                    original_signing: (snapshot, &verified),
                    original_request: request,
                    governed_admission: None,
                },
            )? {
                return Ok(response);
            }
            return self.build_deny_response_with_metadata(
                response_authority,
                request,
                &denial,
                now,
                None,
                RefusalReceiptMetadata::new(
                    extra_metadata.clone(),
                    if durable_admission.is_some() {
                        IdentityDisposition::Terminal
                    } else {
                        IdentityDisposition::Reusable
                    },
                ),
            );
        }

        let session_roots = match self
            .session_enforceable_filesystem_root_paths_owned(&parent_context.session_id)
        {
            Ok(roots) => roots,
            Err(error) => {
                let denial = Denial::from_error(&error);
                warn!(request_id = %request.request_id, reason = %redacted!(denial.detail()), "session filesystem roots lookup failed pre-dispatch (nested flow)");
                if let Some(response) = self
                    .compensate_durable_admission_after_pre_dispatch_cleanup(
                        durable_admission
                            .as_ref()
                            .map(DurableToolAdmission::operation),
                        None,
                        None,
                        None,
                        DurableRefusalResponse {
                            denial: &denial,
                            cancelled: false,
                            matched_grant_index: None,
                            metadata: extra_metadata.clone(),
                            original_signing: (snapshot, &verified),
                            original_request: request,
                            governed_admission: None,
                        },
                    )?
                {
                    return Ok(response);
                }
                return self.build_deny_response_with_metadata(
                    response_authority,
                    request,
                    &denial,
                    now,
                    None,
                    RefusalReceiptMetadata::new(
                        extra_metadata.clone(),
                        if durable_admission.is_some() {
                            IdentityDisposition::Terminal
                        } else {
                            IdentityDisposition::Reusable
                        },
                    ),
                );
            }
        };

        let SelectedNestedFlowGrant {
            matched_grant_index,
            mut budget_mutation,
            validated_governed_admission,
            governed_call_chain_receipt_evidence,
            pre_invocation_guard_output,
            runtime_admission_metadata,
        } = match self
            .select_nested_flow_grant(NestedFlowGrantSelection {
                authority,
                verified: &verified,
                parent_context,
                request,
                extra_metadata: &extra_metadata,
                security_context,
                session_guard_attempt,
                now,
                now_unix_ms,
                cap,
                matching_grants: &matching_grants,
                required_delivery_grant_index,
                durable_admission: &mut durable_admission,
                session_roots: &session_roots,
            })
            .await?
        {
            ControlFlow::Continue(selected) => selected,
            ControlFlow::Break(response) => return Ok(response),
        };

        let _governed_runtime_attestation_receipt_scope =
            scope_governed_runtime_attestation_receipt_record(
                validated_governed_admission
                    .as_ref()
                    .and_then(|admission| admission.verified_runtime_attestation.clone()),
            );
        let _governed_call_chain_receipt_evidence_scope =
            scope_governed_call_chain_receipt_evidence(governed_call_chain_receipt_evidence);

        // Capture whether THIS evaluation acquired a sibling-sum child-budget
        // holder lease. Every successful `admit_capability_budget` against a
        // parent takes one lease (fresh insert OR idempotent re-admit); a later
        // pre-dispatch cleanup releases exactly this evaluation's lease. The
        // reference-counted release frees the shared edge only when the last
        // holder releases, so an overlapping evaluation that still holds it
        // keeps its share and an oversubscribing sibling stays denied.
        let budget_lease_acquired = match self.admit_capability_budget(cap) {
            Ok(lease_acquired) => lease_acquired,
            Err(reason) => {
                let denial = Denial::new(
                    ClientDenialCode::BudgetExhausted,
                    format!("sibling-sum budget admission failed: {reason}"),
                );
                warn!(request_id = %request.request_id, reason = %redacted!(denial.detail()), "capability rejected");
                return self.with_pre_invocation_guard_output(&pre_invocation_guard_output, || {
                    self.build_pre_dispatch_cleanup_deny_response(PreDispatchCleanupDeny {
                        request,
                        denial: &denial,
                        timestamp: now,
                        matched_grant_index,
                        cap,
                        budget_mutation: &budget_mutation,
                        payment_authorization: None,
                        durable_operation: durable_admission
                            .as_ref()
                            .map(DurableToolAdmission::operation),
                        runtime_admission_metadata,
                        validated_governed_admission: validated_governed_admission.as_ref(),
                        original_signing: (snapshot, &verified),
                        tenant: authority.tenant,
                        // Admission failed: this evaluation acquired no
                        // lease, so there is nothing for cleanup to release.
                        budget_lease_acquired: false,
                    })
                });
            }
        };

        if self.execution_nonce_preflight_required(request) {
            // Nonce-preflight authorizes without producing output, so an
            // output-digest grant cannot be enforced on it. The root lane
            // rejects this shape before any mint; the nested lane must not
            // be a softer path to the same authorization.
            if matching_grants
                .iter()
                .find(|matching| matching.index == matched_grant_index)
                .is_some_and(|selected| {
                    selected
                        .grant
                        .constraints
                        .iter()
                        .any(|constraint| matches!(constraint, Constraint::OutputDigestSha256(_)))
                })
            {
                let denial = Denial::new(
                    ClientDenialCode::DeliveryContractUnsupported,
                    "output-digest delivery cannot be enforced on a no-output authorization path",
                );
                warn!(request_id = %request.request_id, reason = denial.detail(), "delivery contract denied");
                return self.with_pre_invocation_guard_output(&pre_invocation_guard_output, || {
                    self.build_pre_dispatch_cleanup_deny_response(PreDispatchCleanupDeny {
                        request,
                        denial: &denial,
                        timestamp: now,
                        matched_grant_index,
                        cap,
                        budget_mutation: &budget_mutation,
                        payment_authorization: None,
                        durable_operation: durable_admission
                            .as_ref()
                            .map(DurableToolAdmission::operation),
                        runtime_admission_metadata,
                        validated_governed_admission: validated_governed_admission.as_ref(),
                        original_signing: (snapshot, &verified),
                        tenant: authority.tenant,
                        budget_lease_acquired,
                    })
                });
            }
            return self.with_pre_invocation_guard_output(&pre_invocation_guard_output, || {
                self.build_execution_nonce_preflight_allow_response_after_cleanup(
                    request,
                    now,
                    matched_grant_index,
                    cap,
                    &budget_mutation,
                    durable_admission.as_mut(),
                    runtime_admission_metadata,
                    budget_lease_acquired,
                    validated_governed_admission.as_ref(),
                    (snapshot, &verified),
                    authority.tenant,
                )
            });
        }

        if let Err(error) = self.validate_required_execution_nonce_for_admission(
            snapshot,
            request,
            cap,
            durable_admission.as_ref(),
        ) {
            let denial = Denial::from_error(&error);
            warn!(request_id = %request.request_id, rejection_code = %error.report().code, reason = %redacted!(denial.detail()), "execution nonce denied");
            return self.with_pre_invocation_guard_output(&pre_invocation_guard_output, || {
                self.build_pre_dispatch_cleanup_deny_response(PreDispatchCleanupDeny {
                    request,
                    denial: &denial,
                    timestamp: now,
                    matched_grant_index,
                    cap,
                    budget_mutation: &budget_mutation,
                    payment_authorization: None,
                    durable_operation: durable_admission
                        .as_ref()
                        .map(DurableToolAdmission::operation),
                    runtime_admission_metadata: error
                        .rejection_metadata(runtime_admission_metadata),
                    validated_governed_admission: validated_governed_admission.as_ref(),
                    original_signing: (snapshot, &verified),
                    tenant: authority.tenant,
                    budget_lease_acquired,
                })
            });
        }

        // Nested dispatch enforces the same delivery-contract boundary as a
        // root tool call: an output-digest grant is honored only at the
        // durable output-aware terminal, so reject before any capture when
        // the lane cannot reach it (legacy, non-reversible rail, governed
        // prepay).
        if let Some(selected) = matching_grants
            .iter()
            .find(|matching| matching.index == matched_grant_index)
        {
            let requires_output_digest = selected
                .grant
                .constraints
                .iter()
                .any(|constraint| matches!(constraint, Constraint::OutputDigestSha256(_)));
            if requires_output_digest {
                let rail_is_reversible = self
                    .payment_adapter
                    .as_ref()
                    .and_then(|adapter| adapter.rail_mode())
                    .is_none_or(|mode| mode == crate::payment::PaymentRailMode::ReversibleHold);
                if durable_admission.is_none()
                    || !rail_is_reversible
                    || Self::is_governed_mustprepay_request(request)
                {
                    let denial = Denial::new(
                        ClientDenialCode::DeliveryContractUnsupported,
                        "output-digest delivery requires durable reversible-hold coverage",
                    );
                    warn!(request_id = %request.request_id, reason = %redacted!(denial.detail()), "delivery contract denied");
                    return self.with_pre_invocation_guard_output(
                        &pre_invocation_guard_output,
                        || {
                            self.build_pre_dispatch_cleanup_deny_response(PreDispatchCleanupDeny {
                                request,
                                denial: &denial,
                                timestamp: now,
                                matched_grant_index,
                                cap,
                                budget_mutation: &budget_mutation,
                                payment_authorization: None,
                                durable_operation: durable_admission
                                    .as_ref()
                                    .map(DurableToolAdmission::operation),
                                runtime_admission_metadata,
                                validated_governed_admission: validated_governed_admission.as_ref(),
                                original_signing: (snapshot, &verified),
                                tenant: authority.tenant,
                                budget_lease_acquired,
                            })
                        },
                    );
                }
            }
            // Nested dispatch enforces the same purchase boundary as a
            // root tool call: a purchase-marked grant requires the
            // verified signed purchase context and an open slot-reserved
            // reservation before any mutation.
            let deny_finding = |denial: crate::finding_denial::FindingDenial| {
                self.with_pre_invocation_guard_output(&pre_invocation_guard_output, || {
                    self.build_pre_dispatch_cleanup_deny_response(PreDispatchCleanupDeny {
                        request,
                        denial: &Denial::new(ClientDenialCode::GuardDenied, denial.detail()),
                        timestamp: now,
                        matched_grant_index,
                        cap,
                        budget_mutation: &budget_mutation,
                        payment_authorization: None,
                        durable_operation: durable_admission
                            .as_ref()
                            .map(DurableToolAdmission::operation),
                        runtime_admission_metadata: denied_metadata(
                            &runtime_admission_metadata,
                            &denial,
                        ),
                        validated_governed_admission: validated_governed_admission.as_ref(),
                        original_signing: (snapshot, &verified),
                        tenant: authority.tenant,
                        budget_lease_acquired,
                    })
                })
            };
            let caller = match self.bind_finding_caller(
                (snapshot, &verified),
                durable_admission.as_ref(),
                request,
                selected.grant,
                crate::finding_purchase::PurchaseSubjectUse::Fresh,
            ) {
                Ok(caller) => caller,
                Err(denial) => {
                    warn!(request_id = %request.request_id, denial = %denial.code(), reason = %redacted!(denial.detail()), "finding caller denied");
                    return deny_finding(denial);
                }
            };
            let binding = caller.as_ref().map(|caller| caller.binding());
            if let Err(denial) =
                self.verify_purchase_admission(selected.grant, request, now, binding.as_ref())
            {
                warn!(request_id = %request.request_id, denial = %denial.code(), reason = %redacted!(denial.detail()), "finding purchase denied");
                return deny_finding(denial);
            }
            if let Err(denial) =
                self.verify_recovery_admission(selected.grant, request, now, binding.as_ref())
            {
                warn!(request_id = %request.request_id, denial = %denial.code(), reason = %redacted!(denial.detail()), "finding recovery denied");
                return deny_finding(denial);
            }
        }

        // Nested dispatch has the same financial durability boundary as a root
        // tool call. The selected grant, not the set of candidates, decides
        // whether money is at risk, and no financial hold may cross into the tool
        // server without a durable payment participant to reconcile ambiguity.
        if !self.ephemeral_financial_dispatch_allowed()
            && durable_admission
                .as_ref()
                .is_none_or(|admission| !admission.requires_payment())
            && (budget_mutation.charge_result().is_some()
                || Self::is_governed_mustprepay_request(request))
        {
            let denial = Denial::new(
                ClientDenialCode::KernelUnavailable,
                "financial tool dispatch requires durable admission coverage",
            );
            warn!(request_id = %request.request_id, reason = %redacted!(denial.detail()), "financial nested dispatch denied");
            return self.with_pre_invocation_guard_output(&pre_invocation_guard_output, || {
                self.build_pre_dispatch_cleanup_deny_response(PreDispatchCleanupDeny {
                    request,
                    denial: &denial,
                    timestamp: now,
                    matched_grant_index,
                    cap,
                    budget_mutation: &budget_mutation,
                    payment_authorization: None,
                    durable_operation: durable_admission
                        .as_ref()
                        .map(DurableToolAdmission::operation),
                    runtime_admission_metadata,
                    validated_governed_admission: validated_governed_admission.as_ref(),
                    original_signing: (snapshot, &verified),
                    tenant: authority.tenant,
                    budget_lease_acquired,
                })
            });
        }

        // Resolve the server before arming the drop guard. A missing registry
        // entry has not crossed the connector dispatch boundary, so this branch
        // can unwind pre-dispatch admission state.
        let Some(server) = self.tool_servers.get(&request.server_id) else {
            let error = KernelError::ToolNotRegistered(format!(
                "server \"{}\" / tool \"{}\"",
                request.server_id, request.tool_name
            ));
            let denial = Denial::from_error(&error);
            warn!(request_id = %request.request_id, reason = %redacted!(denial.detail()), "tool server error");
            // ToolNotRegistered precedes any tool side effect, and no drop guard
            // is armed yet, so this arm owns the full unwind. Reverse ALL
            // pre-dispatch state (runtime-admission reservations, sibling-sum
            // capability admission, and the pre-execution budget mutation) so a
            // server that vanished between admission and lookup does not leak the
            // consumed child share / invocation slot onto later valid siblings.
            return self.with_pre_invocation_guard_output(&pre_invocation_guard_output, || {
                self.build_pre_dispatch_cleanup_deny_response(PreDispatchCleanupDeny {
                    request,
                    denial: &denial,
                    timestamp: now,
                    matched_grant_index,
                    cap,
                    budget_mutation: &budget_mutation,
                    payment_authorization: None,
                    durable_operation: durable_admission
                        .as_ref()
                        .map(DurableToolAdmission::operation),
                    runtime_admission_metadata,
                    validated_governed_admission: validated_governed_admission.as_ref(),
                    original_signing: (snapshot, &verified),
                    tenant: authority.tenant,
                    budget_lease_acquired,
                })
            });
        };
        let matched_grant = matching_grants
            .iter()
            .find(|matching| matching.index == matched_grant_index)
            .map(|matching| matching.grant)
            .ok_or_else(|| {
                KernelError::Internal(
                    "selected grant disappeared before dispatch revalidation".to_string(),
                )
            })?;
        let durable_execution_nonce = durable_admission
            .as_ref()
            .is_some_and(DurableToolAdmission::requires_execution_nonce);
        let mut credential_reservation = match self
            .read_authority_time()
            .map_err(KernelError::from)
            .and_then(|time| {
                self.reserve_admitted_dispatch_credentials(
                    snapshot,
                    request,
                    dpop_required,
                    time.as_secs(),
                    durable_admission.as_ref(),
                    matched_grant_index,
                )
            }) {
            Ok(reservation) => reservation,
            Err(error) => {
                let denial = Denial::from_error(&error);
                warn!(request_id = %request.request_id, rejection_code = %error.report().code, reason = %redacted!(denial.detail()), "dispatch credential reservation denied (nested flow)");
                return self.with_pre_invocation_guard_output(&pre_invocation_guard_output, || {
                    self.build_pre_dispatch_cleanup_deny_response(PreDispatchCleanupDeny {
                        request,
                        denial: &denial,
                        timestamp: self
                            .read_authority_time()
                            .map(|time| time.as_secs())
                            .unwrap_or(now),
                        matched_grant_index,
                        cap,
                        budget_mutation: &budget_mutation,
                        payment_authorization: None,
                        durable_operation: durable_admission
                            .as_ref()
                            .map(DurableToolAdmission::operation),
                        runtime_admission_metadata: error
                            .rejection_metadata(runtime_admission_metadata.clone()),
                        validated_governed_admission: validated_governed_admission.as_ref(),
                        original_signing: (snapshot, &verified),
                        tenant: authority.tenant,
                        budget_lease_acquired,
                    })
                });
            }
        };
        let force_dispatch_revalidation =
            credential_reservation.requires_post_reservation_revalidation();
        let dispatch_context = Self::tool_dispatch_context(request, durable_admission.as_ref());
        let readiness_result = {
            let mut readiness_drop_guard = PostAdmissionDropGuard::new(
                self,
                request,
                (authority, &verified),
                matched_grant_index,
                &budget_mutation,
                None,
                PostAdmissionReceiptContext {
                    session_id: Some(&parent_context.session_id),
                    security_context,
                    operation: durable_admission
                        .as_ref()
                        .map(DurableToolAdmission::operation),
                    extra_metadata: runtime_admission_metadata.clone(),
                    pre_invocation_guard_output: pre_invocation_guard_output.clone(),
                    validated_governed_admission: validated_governed_admission.clone(),
                },
                budget_lease_acquired,
            );
            let result = self
                .wait_for_tool_dispatch_readiness(request, Some(server), dispatch_context.as_ref())
                .await;
            readiness_drop_guard.disarm();
            result
        };
        let mut runtime_admission_metadata = runtime_admission_metadata;
        let (readiness_result, prepared_delivery) =
            PreparedToolDelivery::retain(readiness_result, &mut runtime_admission_metadata);
        let server = prepared_delivery
            .as_ref()
            .and_then(|prepared| prepared.connection.as_ref())
            .unwrap_or(server);
        let revalidation_time = self.read_authority_time();
        let revalidation_now_unix_ms = revalidation_time
            .as_ref()
            .map(|time| time.get())
            .unwrap_or(now_unix_ms);
        let final_dispatch_admission = match readiness_result {
            Ok(readiness_waited) => revalidation_time.map_err(KernelError::from).and_then(|_| {
                let admission = self.revalidate_immediately_before_dispatch(
                    snapshot,
                    &verified,
                    request,
                    durable_admission.as_ref(),
                    dpop_required,
                    matched_grant,
                    matched_grant_index,
                    Some(parent_context),
                    Some(&parent_context.session_id),
                    Some(session_roots.as_slice()),
                    security_context,
                    &receipt_admission,
                    runtime_admission_metadata.as_ref(),
                    false,
                    durable_execution_nonce,
                    readiness_waited || force_dispatch_revalidation,
                    revalidation_now_unix_ms / 1000,
                    revalidation_now_unix_ms,
                )?;
                crate::kernel::effect_obligation::require_dispatch_receipt_path(
                    &DispatchMode::Kernel,
                    durable_admission.as_ref(),
                )?;
                Ok(admission)
            }),
            Err(error) => Err(error),
        };
        let (mut verified_finding_admission, mut dispatch_verified) = match final_dispatch_admission
        {
            Ok(admission) => admission,
            Err(error) => {
                let mut reason = dispatch_admission_error_reason(&error);
                if let Err(rollback_error) = credential_reservation.rollback_before_dispatch() {
                    reason = format!("{reason}; {rollback_error}");
                }
                let denial = Denial::new(error.client_denial_code(), reason);
                warn!(request_id = %request.request_id, reason = %redacted!(denial.detail()), "immediate dispatch revalidation denied (nested flow)");
                return self.with_pre_invocation_guard_output(&pre_invocation_guard_output, || {
                    self.build_pre_dispatch_cleanup_deny_response(PreDispatchCleanupDeny {
                        request,
                        denial: &denial,
                        timestamp: revalidation_now_unix_ms / 1000,
                        matched_grant_index,
                        cap,
                        budget_mutation: &budget_mutation,
                        payment_authorization: None,
                        durable_operation: durable_admission
                            .as_ref()
                            .map(DurableToolAdmission::operation),
                        runtime_admission_metadata: error
                            .denied_metadata(&runtime_admission_metadata),
                        validated_governed_admission: validated_governed_admission.as_ref(),
                        original_signing: (snapshot, &verified),
                        tenant: authority.tenant,
                        budget_lease_acquired,
                    })
                });
            }
        };
        if let Some(admission) = durable_admission.as_mut() {
            if let Err(error) = self.mark_durable_capture_pending(snapshot, admission, now_unix_ms)
            {
                if !error.durable_commit_outcome_is_unknown() {
                    return Err(error);
                }

                let denial = Denial::from_error(&error);
                warn!(request_id = %request.request_id, reason = %redacted!(denial.detail()), "durable capture boundary could not be confirmed (nested flow)");
                return self.build_deny_response_with_metadata_and_payee_binding(
                    response_authority,
                    request,
                    &denial,
                    now,
                    Some(matched_grant_index),
                    RefusalReceiptMetadata::new(
                        self.retained_admission_receipt_metadata(
                            &budget_mutation,
                            runtime_admission_metadata.clone(),
                        ),
                        IdentityDisposition::Retained,
                    ),
                    validated_governed_admission.as_ref(),
                );
            }
        }
        if budget_mutation.durable_hold_result().is_some() && durable_admission.is_none() {
            let capture = self.capture_invocation(cap, &mut budget_mutation);
            match capture {
                Ok(BudgetInvocationCaptureDecision::Captured(_)) => {}
                Ok(BudgetInvocationCaptureDecision::AlreadyCaptured(_)) => {
                    let denial = Denial::new(
                        ClientDenialCode::ReplayDenied,
                        "monetary invocation was already dispatched",
                    );
                    return self.with_pre_invocation_guard_output(
                        &pre_invocation_guard_output,
                        || {
                            self.build_capture_replay_deny_response(
                                response_authority,
                                request,
                                &denial,
                                now,
                                matched_grant_index,
                                cap,
                                &budget_mutation,
                                runtime_admission_metadata,
                                budget_lease_acquired,
                                validated_governed_admission.as_ref(),
                            )
                        },
                    );
                }
                Err(error) => {
                    let internal_reason = error.to_string();
                    warn!(
                        request_id = %request.request_id,
                        reason = %redacted!(&internal_reason),
                        "budget invocation capture could not be confirmed"
                    );
                    let denial = Denial::new(
                        ClientDenialCode::KernelUnavailable,
                        "budget invocation capture could not be confirmed",
                    );
                    return self.with_pre_invocation_guard_output(
                        &pre_invocation_guard_output,
                        || {
                            self.build_deny_response_with_metadata_and_payee_binding(
                                response_authority,
                                request,
                                &denial,
                                now,
                                Some(matched_grant_index),
                                RefusalReceiptMetadata::new(
                                    self.ambiguous_invocation_capture_receipt_metadata(
                                        &budget_mutation,
                                        runtime_admission_metadata,
                                    ),
                                    IdentityDisposition::Retained,
                                ),
                                validated_governed_admission.as_ref(),
                            )
                        },
                    );
                }
            }
        }

        let payment_authorization = match self.authorize_payment_if_needed(
            request,
            budget_mutation.charge_result(),
            durable_admission.as_ref(),
            now_unix_ms,
            validated_governed_admission.as_ref(),
        ) {
            Ok(authorization) => {
                if authorization.is_some() {
                    if let Err(error) = credential_reservation.retain_after_external_authorization()
                    {
                        let denial = Denial::new(
                            ClientDenialCode::PaymentUnavailable,
                            format!(
                                "dispatch credential retention failed after payment authorization: {error}"
                            ),
                        );
                        warn!(request_id = %request.request_id, reason = %redacted!(denial.detail()), "payment credential retention denied (nested flow)");
                        return self.with_pre_invocation_guard_output(
                            &pre_invocation_guard_output,
                            || {
                                self.build_pre_dispatch_cleanup_deny_response_with_credentials(
                                    PreDispatchCleanupDeny {
                                        request,
                                        denial: &denial,
                                        timestamp: self
                                            .read_authority_time()
                                            .map(|time| time.as_secs())
                                            .unwrap_or(now),
                                        matched_grant_index,
                                        cap,
                                        budget_mutation: &budget_mutation,
                                        payment_authorization: authorization.as_ref(),
                                        durable_operation: durable_admission
                                            .as_ref()
                                            .map(DurableToolAdmission::operation),
                                        runtime_admission_metadata: runtime_admission_metadata
                                            .clone(),
                                        validated_governed_admission: validated_governed_admission
                                            .as_ref(),
                                        original_signing: (snapshot, &verified),
                                        tenant: authority.tenant,
                                        budget_lease_acquired,
                                    },
                                    PaymentCredentialDisposition::RetentionOutcomeUnknown,
                                )
                            },
                        );
                    }
                }
                authorization
            }
            Err(error) => {
                let internal_reason = error.to_string();
                warn!(request_id = %request.request_id, reason = %redacted!(&internal_reason), "payment denied");
                let error_code = error.code();
                let reason = format!("payment authorization failed: {error_code}");
                if matches!(
                    &error,
                    PaymentError::Declined(_) | PaymentError::InsufficientFunds
                ) {
                    let mut denial_reason = reason.clone();
                    let credential_disposition = if let Err(rollback_error) =
                        credential_reservation.rollback_before_dispatch()
                    {
                        denial_reason = format!("{denial_reason}; {rollback_error}");
                        PaymentCredentialDisposition::RetentionOutcomeUnknown
                    } else {
                        PaymentCredentialDisposition::NonePresent
                    };
                    let denial = Denial::new(ClientDenialCode::PaymentUnavailable, denial_reason);
                    let cleanup_metadata = self.merge_dispatch_credential_disposition_metadata(
                        runtime_admission_metadata,
                        credential_disposition,
                    );
                    if budget_mutation
                        .charge_result()
                        .and_then(|charge| charge.invocation_capture.as_ref())
                        .is_some()
                    {
                        return self.with_pre_invocation_guard_output(
                            &pre_invocation_guard_output,
                            || {
                                self.build_definite_payment_denial_after_capture(
                                    request,
                                    &denial,
                                    now,
                                    cap,
                                    &budget_mutation,
                                    durable_admission
                                        .as_ref()
                                        .map(DurableToolAdmission::operation),
                                    cleanup_metadata,
                                    budget_lease_acquired,
                                    validated_governed_admission.as_ref(),
                                    (snapshot, &verified),
                                    authority.tenant,
                                )
                            },
                        );
                    }
                    return self.with_pre_invocation_guard_output(
                        &pre_invocation_guard_output,
                        || {
                            self.build_pre_dispatch_cleanup_deny_response_with_credentials(
                                PreDispatchCleanupDeny {
                                    request,
                                    denial: &denial,
                                    timestamp: now,
                                    matched_grant_index,
                                    cap,
                                    budget_mutation: &budget_mutation,
                                    payment_authorization: None,
                                    durable_operation: durable_admission
                                        .as_ref()
                                        .map(DurableToolAdmission::operation),
                                    runtime_admission_metadata: cleanup_metadata,
                                    validated_governed_admission: validated_governed_admission
                                        .as_ref(),
                                    original_signing: (snapshot, &verified),
                                    tenant: authority.tenant,
                                    budget_lease_acquired,
                                },
                                PaymentCredentialDisposition::NonePresent,
                            )
                        },
                    );
                }
                let metadata = merge_metadata_objects(
                    self.retained_admission_receipt_metadata(
                        &budget_mutation,
                        runtime_admission_metadata,
                    ),
                    Some(ambiguous_payment_authorization_metadata(
                        &error,
                        Self::payment_operation_reference(
                            request,
                            durable_admission
                                .as_ref()
                                .map(DurableToolAdmission::operation),
                        ),
                    )),
                );
                let (denial_reason, credential_disposition) =
                    match credential_reservation.commit() {
                        Ok(disposition) => (reason, disposition),
                        Err(retention_error) => (
                            format!(
                                "payment authorization outcome is ambiguous and credential retention failed: {retention_error}"
                            ),
                            PaymentCredentialDisposition::RetentionOutcomeUnknown,
                        ),
                    };
                let denial = Denial::new(ClientDenialCode::PaymentUnavailable, denial_reason);
                let metadata = self.merge_dispatch_credential_disposition_metadata(
                    metadata,
                    credential_disposition,
                );
                return self.with_pre_invocation_guard_output(&pre_invocation_guard_output, || {
                    self.build_deny_response_with_metadata_and_payee_binding(
                        response_authority,
                        request,
                        &denial,
                        now,
                        Some(matched_grant_index),
                        RefusalReceiptMetadata::new(metadata, IdentityDisposition::Retained),
                        validated_governed_admission.as_ref(),
                    )
                });
            }
        };

        if payment_authorization.is_some() {
            let post_payment_time = self.read_authority_time();
            let post_payment_now_unix_ms = post_payment_time
                .as_ref()
                .map(|time| time.get())
                .unwrap_or(revalidation_now_unix_ms);
            let post_payment_admission =
                post_payment_time.map_err(KernelError::from).and_then(|_| {
                    self.revalidate_immediately_before_dispatch(
                        snapshot,
                        &verified,
                        request,
                        durable_admission.as_ref(),
                        dpop_required,
                        matched_grant,
                        matched_grant_index,
                        Some(parent_context),
                        Some(&parent_context.session_id),
                        Some(session_roots.as_slice()),
                        security_context,
                        &receipt_admission,
                        runtime_admission_metadata.as_ref(),
                        false,
                        durable_execution_nonce,
                        // External payment authorization may change mutable authority
                        // even when no single-use dispatch credential was presented.
                        true,
                        post_payment_now_unix_ms / 1000,
                        post_payment_now_unix_ms,
                    )
                });
            // Payment forces another check against the original selection.
            // Replace the finding and full verification together.
            (verified_finding_admission, dispatch_verified) = match post_payment_admission {
                Ok(admission) => admission,
                Err(error) => {
                    let denial = Denial::new(
                        error.client_denial_code(),
                        dispatch_admission_error_reason(&error),
                    );
                    warn!(request_id = %request.request_id, reason = %redacted!(denial.detail()), "post-payment dispatch revalidation denied (nested flow)");
                    return self.with_pre_invocation_guard_output(
                        &pre_invocation_guard_output,
                        || {
                            self.build_pre_dispatch_cleanup_deny_response_with_credentials(
                                PreDispatchCleanupDeny {
                                    request,
                                    denial: &denial,
                                    timestamp: post_payment_now_unix_ms / 1000,
                                    matched_grant_index,
                                    cap,
                                    budget_mutation: &budget_mutation,
                                    payment_authorization: payment_authorization.as_ref(),
                                    durable_operation: durable_admission
                                        .as_ref()
                                        .map(DurableToolAdmission::operation),
                                    runtime_admission_metadata: error
                                        .denied_metadata(&runtime_admission_metadata),
                                    validated_governed_admission: validated_governed_admission
                                        .as_ref(),
                                    original_signing: (snapshot, &verified),
                                    tenant: authority.tenant,
                                    budget_lease_acquired,
                                },
                                PaymentCredentialDisposition::RetainedAfterAuthorization,
                            )
                        },
                    );
                }
            };
        }

        if let Err(refusal) = self.start_session_request_dispatch(
            Some(&parent_context.session_id),
            parent_context.request_id.as_str(),
        ) {
            warn!(request_id = %request.request_id, reason = %redacted!(&refusal.error.to_string()), "parent session cancellation won the nested pre-dispatch boundary");
            let denial = Denial::new(
                refusal.error.client_denial_code(),
                refusal
                    .cancellation
                    .clone()
                    .unwrap_or_else(|| refusal.error.to_string()),
            );
            return self.with_pre_invocation_guard_output(&pre_invocation_guard_output, || {
                let cleanup = PreDispatchCleanupDeny {
                    request,
                    denial: &denial,
                    timestamp: self
                        .read_authority_time()
                        .map(|time| time.as_secs())
                        .unwrap_or(now),
                    matched_grant_index,
                    cap,
                    budget_mutation: &budget_mutation,
                    payment_authorization: payment_authorization.as_ref(),
                    durable_operation: durable_admission
                        .as_ref()
                        .map(DurableToolAdmission::operation),
                    runtime_admission_metadata: runtime_admission_metadata.clone(),
                    validated_governed_admission: validated_governed_admission.as_ref(),
                    original_signing: (snapshot, &verified),
                    tenant: authority.tenant,
                    budget_lease_acquired,
                };
                self.build_session_dispatch_refusal_response(
                    cleanup,
                    refusal.cancellation.is_some(),
                )
            });
        }

        // Claim the pool participant while the durable admission is still in a
        // compensatable pre-dispatch state. Exact replay makes a crash after
        // this point resumable without capturing the invocation twice.
        let pool_claim = self
            .read_authority_time()
            .map_err(KernelError::from)
            .and_then(|time| {
                self.claim_finding_pool_immediately_before_dispatch(
                    matched_grant,
                    request,
                    time.get(),
                    durable_admission.as_ref(),
                    (authority, &dispatch_verified),
                    Some(&parent_context.session_id),
                )
            });
        if let Ok(purchase) = &pool_claim {
            verified_finding_admission.purchase.clone_from(purchase);
        }
        if let Err(error) = pool_claim {
            let denial = Denial::from_error(&error);
            warn!(request_id = %request.request_id, reason = %redacted!(denial.detail()), "finding pool nested dispatch claim denied");
            return self.with_pre_invocation_guard_output(&pre_invocation_guard_output, || {
                self.build_pre_dispatch_cleanup_deny_response_with_credentials(
                    PreDispatchCleanupDeny {
                        request,
                        denial: &denial,
                        timestamp: self
                            .read_authority_time()
                            .map(|time| time.as_secs())
                            .unwrap_or(now),
                        matched_grant_index,
                        cap,
                        budget_mutation: &budget_mutation,
                        payment_authorization: payment_authorization.as_ref(),
                        durable_operation: durable_admission
                            .as_ref()
                            .map(DurableToolAdmission::operation),
                        runtime_admission_metadata: error
                            .denied_metadata(&runtime_admission_metadata),
                        validated_governed_admission: validated_governed_admission.as_ref(),
                        original_signing: (snapshot, &verified),
                        tenant: authority.tenant,
                        budget_lease_acquired,
                    },
                    if payment_authorization.is_some() {
                        PaymentCredentialDisposition::RetainedAfterAuthorization
                    } else {
                        PaymentCredentialDisposition::NonePresent
                    },
                )
            });
        }

        #[cfg(feature = "admission-test-support")]
        let mut credential_reservation = match self.evaluate_native_capture_checkpoint(
            credential_reservation,
            durable_admission.as_mut(),
            &mut budget_mutation,
            NativeCaptureCheckpointContext {
                snapshot,
                tenant: authority.tenant,
                admitted: &dispatch_verified,
                request,
                security_context,
                timestamp: now,
                matched_grant_index,
                payment_authorization: payment_authorization.as_ref(),
                metadata: runtime_admission_metadata.as_ref(),
                validated_governed_admission: validated_governed_admission.as_ref(),
                budget_lease_acquired,
                evidence: &pre_invocation_guard_output,
            },
        ) {
            NativeCaptureCheckpointOutcome::Continue(credentials) => credentials,
            NativeCaptureCheckpointOutcome::Break(response) => return response,
        };
        let mut security_pre_dispatch = match self.run_security_pre_dispatch_hook(
            request,
            security_context,
            durable_admission.as_ref(),
        ) {
            Ok(outcome) => outcome,
            Err(rejection) => {
                let mut denial_evidence = pre_invocation_guard_output.clone();
                denial_evidence.evidence.push(rejection.evidence);
                warn!(request_id = %request.request_id, reason = rejection.reason, "security pre-dispatch denied (nested flow)");
                let denial = Denial::new(ClientDenialCode::GuardDenied, rejection.reason);
                return self.build_pre_commit_credential_rejection_response(
                    PreDispatchCleanupDeny {
                        request,
                        denial: &denial,
                        timestamp: now,
                        matched_grant_index,
                        cap,
                        budget_mutation: &budget_mutation,
                        payment_authorization: payment_authorization.as_ref(),
                        durable_operation: durable_admission
                            .as_ref()
                            .map(DurableToolAdmission::operation),
                        runtime_admission_metadata: runtime_admission_metadata.clone(),
                        validated_governed_admission: validated_governed_admission.as_ref(),
                        original_signing: (snapshot, &verified),
                        tenant: authority.tenant,
                        budget_lease_acquired,
                    },
                    credential_reservation,
                    &denial_evidence,
                );
            }
        };
        // Security has accepted, but dispatch has not started. Retain on
        // uncertain commit/cancellation, never before a definite security denial.
        if let Err(error) = credential_reservation.retain_if_dropped() {
            let denial = Denial::new(
                ClientDenialCode::PaymentUnavailable,
                format!("dispatch credential retention failed before dispatch: {error}"),
            );
            let response =
                self.with_pre_invocation_guard_output(&pre_invocation_guard_output, || {
                    self.build_pre_dispatch_cleanup_deny_response_with_credentials(
                        PreDispatchCleanupDeny {
                            request,
                            denial: &denial,
                            timestamp: self
                                .read_authority_time()
                                .map(|time| time.as_secs())
                                .unwrap_or(now),
                            matched_grant_index,
                            cap,
                            budget_mutation: &budget_mutation,
                            payment_authorization: payment_authorization.as_ref(),
                            durable_operation: durable_admission
                                .as_ref()
                                .map(DurableToolAdmission::operation),
                            runtime_admission_metadata: runtime_admission_metadata.clone(),
                            validated_governed_admission: validated_governed_admission.as_ref(),
                            original_signing: (snapshot, &verified),
                            tenant: authority.tenant,
                            budget_lease_acquired,
                        },
                        PaymentCredentialDisposition::RetentionOutcomeUnknown,
                    )
                });
            if let Some(outcome) = security_pre_dispatch.dispatch_outcome.take() {
                outcome.record_dispatch_failed()?;
            }
            return response;
        }
        let mut security_dispatch_outcome = security_pre_dispatch.dispatch_outcome.take();
        let mut security_request_lifecycle = security_pre_dispatch.request_lifecycle.take();

        let durable_return_context = if let Some(admission) = durable_admission.as_mut() {
            let commit = self.freeze_and_commit_evaluation_dispatch(
                snapshot,
                &dispatch_verified,
                admission,
                &mut budget_mutation,
                &mut credential_reservation,
                DurableToolReturnContextInput {
                    request,
                    matched_grant_index,
                    extra_receipt_metadata: runtime_admission_metadata.clone(),
                    pre_invocation_guard_output: &pre_invocation_guard_output,
                    governed_admission: validated_governed_admission.as_ref(),
                    verified_purchase: verified_finding_admission.purchase.as_ref(),
                    verified_recovery: verified_finding_admission.recovery.as_ref(),
                    trusted_now_unix_ms: now_unix_ms,
                    security_invocation_context: security_context,
                    security_release_required: security_request_lifecycle.is_some(),
                },
            );
            let (context, native_owner) = match commit {
                Ok(committed) => committed,
                Err(error) => {
                    let denial =
                        Denial::new(ClientDenialCode::KernelUnavailable, error.to_string());
                    warn!(request_id = %request.request_id, reason = %redacted!(denial.detail()), "durable dispatch preparation failed (nested flow)");
                    return self.build_durable_dispatch_failure_response(
                        error,
                        PreDispatchCleanupDeny {
                            request,
                            denial: &denial,
                            timestamp: now,
                            matched_grant_index,
                            cap,
                            budget_mutation: &budget_mutation,
                            payment_authorization: payment_authorization.as_ref(),
                            durable_operation: Some(admission.operation()),
                            runtime_admission_metadata,
                            validated_governed_admission: validated_governed_admission.as_ref(),
                            original_signing: (snapshot, &verified),
                            tenant: authority.tenant,
                            budget_lease_acquired,
                        },
                        credential_reservation,
                        &pre_invocation_guard_output,
                        security_dispatch_outcome.take(),
                    );
                }
            };
            security_request_lifecycle = native_owner.or(security_request_lifecycle);
            Some(context)
        } else {
            None
        };

        let has_monetary_charge = budget_mutation.charge_result().is_some();
        let prepared_post_effect = match self
            .prepare_post_effect(crate::kernel::effect_obligation::PostEffectPreparation {
                snapshot: authority.snapshot,
                verified: &dispatch_verified,
                tenant: authority.tenant,
                security_context,
                session_id: Some(&parent_context.session_id),
                parent: Some(parent_context),
                request,
                matched_grant_index,
                budget: &budget_mutation,
                payment: payment_authorization.as_ref(),
                metadata: &runtime_admission_metadata,
                evidence: &pre_invocation_guard_output,
                validated_governed_admission: validated_governed_admission.as_ref(),
                admission: durable_admission.as_ref(),
                evaluation_started_at: now_unix_ms,
            })
            .and_then(|prepared| {
                if durable_admission.is_none() {
                    // Last ordinary boundary before the effect owner takes custody.
                    if !verified.same_verified_body(&dispatch_verified)
                        || verified
                            .scope()
                            .grants
                            .get(matched_grant_index)
                            .is_none_or(|grant| !std::ptr::eq(grant, matched_grant))
                    {
                        return Err(KernelError::ReceiptSigningFailed(
                            "nested dispatch changed its verified capability or grant".into(),
                        ));
                    }
                }
                Ok(prepared)
            }) {
            Ok(prepared) => prepared,
            Err(error) => {
                if let Some(admission) = durable_admission.as_ref() {
                    return Err(KernelError::DurableOutcomePending {
                        operation_id: admission.operation_id().to_owned(),
                    });
                }
                let denial = Denial::from_error(&error);
                return self.build_pre_commit_credential_rejection_response(
                    PreDispatchCleanupDeny {
                        request,
                        denial: &denial,
                        timestamp: now,
                        matched_grant_index,
                        cap,
                        budget_mutation: &budget_mutation,
                        payment_authorization: payment_authorization.as_ref(),
                        durable_operation: None,
                        runtime_admission_metadata,
                        validated_governed_admission: validated_governed_admission.as_ref(),
                        original_signing: (snapshot, &verified),
                        tenant: authority.tenant,
                        budget_lease_acquired,
                    },
                    credential_reservation,
                    &pre_invocation_guard_output,
                );
            }
        };
        let mut obligation = match crate::kernel::effect_obligation::PostEffectObligation::enter(
            self,
            crate::kernel::effect_obligation::PostEffectInputs {
                snapshot,
                tenant: authority.tenant,
                verified: &dispatch_verified,
                request,
                matched_grant_index,
                budget: budget_mutation,
                payment: payment_authorization,
                metadata: runtime_admission_metadata,
                evidence: pre_invocation_guard_output,
                validated_governed_admission,
                admission: durable_admission,
                return_context: durable_return_context,
                credentials: credential_reservation,
                security_outcome: security_dispatch_outcome,
                security_lifecycle: security_request_lifecycle,
                finding: verified_finding_admission,
                security_context,
                parent_context: Some(parent_context),
                prepared: prepared_post_effect,
            },
        ) {
            Ok(obligation) => obligation,
            Err(refusal) => return Err(refusal.into_error()),
        };
        let nested_interaction_observed = std::sync::atomic::AtomicBool::new(false);
        let dispatch_is_durable = obligation.admission().is_some();
        let dispatch_call = async {
            let context = crate::ToolInvocationContext::from_request(request)?
                .with_dispatch(dispatch_context.clone());
            let (child_receipts, evidence_slot) = obligation.nested_receipt_sinks()?;
            let mut bridge = SessionNestedFlowBridge {
                clock: self.authority_clock(),
                sessions: &self.sessions,
                child_receipts,
                evidence_slot,
                kernel: self,
                started_children: 0,
                max_child_receipts: self.config.memory_budget.max_post_effect_child_receipts,
                nested_interaction_observed: &nested_interaction_observed,
                parent_context,
                allow_sampling: self.config.allow_sampling,
                allow_sampling_tool_use: self.config.allow_sampling_tool_use,
                allow_elicitation: self.config.allow_elicitation,
                policy_hash: &self.config.policy_hash,
                snapshot,
                started_at_ms: now_unix_ms,
                client,
            };

            match server
                .invoke_stream_with_context(&context, request.arguments.clone(), Some(&mut bridge))
                .await
            {
                Ok(Some(stream)) => Ok((ToolServerOutput::Stream(stream), None)),
                Ok(None) if has_monetary_charge => server
                    .invoke_with_cost_and_context(
                        &context,
                        request.arguments.clone(),
                        Some(&mut bridge),
                    )
                    .await
                    .map(|(value, cost)| (ToolServerOutput::Value(value), cost)),
                Ok(None) => server
                    .invoke_with_context(&context, request.arguments.clone(), Some(&mut bridge))
                    .await
                    .map(|value| (ToolServerOutput::Value(value), None)),
                Err(error) => Err(error),
            }
        };
        // Bound the nested tool-server call by the dispatch budget on the same
        // hot path the top-level dispatch enforces, so a blocking nested
        // `invoke_stream`/`invoke` cannot slip past the deadline. The shared
        // helper isolates a connection that blocks synchronously before its
        // first `.await` from the async worker pool via `block_in_place` (the
        // nested-flow bridge borrows the caller's client and session state, so
        // the future cannot be moved onto `spawn_blocking` like the top-level
        // path). On expiry the buffered child receipts recorded so far are still
        // persisted below, and the abort arm unwinds like a cancellation.
        let dispatch_budget = self
            .config
            .deadlines
            .dispatch_budget_for(&request.server_id);
        let tool_output_result = self
            .timed_dispatch(dispatch_is_durable, async {
                match dispatch_budget {
                    Some(budget) => {
                        crate::kernel::dispatch::dispatch_nested_call_within_budget(
                            dispatch_call,
                            budget,
                        )
                        .await
                    }
                    None => dispatch_call.await,
                }
            })
            .await;
        crate::kernel::effect_obligation::run_post_effect(obligation, tool_output_result).deliver()
    }
}
