use super::async_nonce_preflight::StrictNoncePreflight;
use super::caller_execution::CallerReservation;
use super::evaluation_helpers::PreDispatchCleanupDeny;
use super::invocation_capture::NonDurableInvocationCapture;
use super::*;
use crate::kernel::admission_coordinator::DurableRefusalResponse;
use crate::kernel::responses::{DenialApproval, ResponseAuthority};
use crate::kernel::validation::{ambiguous_payment_authorization_metadata, BudgetDecisionContext};
use crate::{finding_denial::denied_metadata, kernel::dispatch::dispatch_admission_error_reason};

impl ChioKernel {
    pub(super) async fn evaluate_tool_call_async_with_session_context_scoped(
        &self,
        authority: super::EvaluationAuthority<'_>,
        request: &ToolCallRequest,
        session_filesystem_roots: Option<&[String]>,
        extra_metadata: Option<serde_json::Value>,
        session_id: Option<&SessionId>,
        security_context: Option<&SecurityInvocationContext>,
        disposition: EvaluationDisposition,
    ) -> Result<ToolCallResponse, KernelError> {
        let EvaluationDisposition {
            preflight_hold: preflight_disposition,
            dispatch: dispatch_mode,
            session_guard_attempt,
        } = disposition;
        self.validate_security_invocation_context_binding(
            request,
            security_context,
            session_id,
            authority.snapshot.as_ref(),
        )?;
        self.validate_session_threshold_intent(request, session_id)?;
        let now_unix_ms = self.read_authority_time()?.get();
        let now = now_unix_ms / 1000;
        // The original selection is supplied at entry. A retained nonce
        // corroborates its tenant but cannot select a replacement authority.
        let tenant_id = if matches!(dispatch_mode, DispatchMode::CallerStart) {
            let observed = self.resolve_evaluation_tenant(
                authority,
                &dispatch_mode,
                request,
                session_id,
                now_unix_ms,
            )?;
            authority.check_tenant(observed)?
        } else {
            authority.checked_session_tenant(self, session_id)?
        };
        let snapshot = authority.snapshot.as_ref();
        let response_authority = ResponseAuthority::unverified(snapshot, authority.tenant);
        let _tenant_request_scope =
            self.scope_receipt_tenant_id_for_request(&request.request_id, tenant_id.clone());
        let _tenant_scope = scope_receipt_tenant_id(tenant_id);
        let _session_anchor_scope =
            self.scope_receipt_session_anchor_for_request(&request.request_id, session_id);

        // Emergency kill switch: every evaluate path checks the flag
        // before receipt negotiation, capability validation, guard evaluation,
        // or budget mutation so a stopped kernel cannot be coerced into doing
        // any work or peer lookup.
        if self.is_emergency_stopped() {
            warn!(
                request_id = %request.request_id,
                "emergency stop active -- denying evaluate_tool_call"
            );
            return self.build_emergency_stop_deny_response_with_metadata(
                response_authority,
                request,
                &Denial::new(ClientDenialCode::EmergencyStop, EMERGENCY_STOP_DENY_REASON),
                now,
                None,
                extra_metadata.clone(),
            );
        }

        // RSS soft ceiling: shed new admissions before the OS OOM-kills the
        // mediator. Checked on the same atomic-load fast path as the emergency
        // stop, right after it.
        if self.is_rss_shedding() {
            warn!(
                request_id = %request.request_id,
                "rss soft ceiling exceeded -- shedding evaluate_tool_call"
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

        // Receipt-version negotiation is a TRUST-BOUNDARY admission check
        // that must run BEFORE any dispatch path. The admission snapshot is
        // scoped for every receipt builder below so persistence and federation cosign
        // use the peer/version/key material admitted before side effects.
        // PROTOCOL.md section 6 normative MUST.
        let receipt_admission = match self
            .kernel_receipt_admission_for_remote(request.federated_origin_kernel_id.as_deref(), now)
        {
            Ok(admission) => admission,
            Err(error) => {
                let denial = Denial::from_error(&error);
                warn!(
                    request_id = %request.request_id,
                    reason = %redacted!(denial.detail()),
                    "receipt federation admission failed pre-dispatch"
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
            "evaluating tool call"
        );

        // Confirm durable persistence is healthy before any path that records a
        // receipt. Both the capability-rejection denials below and the
        // capability-lineage write persist through the receipt writer; against a
        // serving-closed writer that append fails and would surface its own error
        // (or a 500) instead of a clean signed fail-closed Deny. Gating here means
        // a degraded writer always produces the dedicated persistence Deny first.
        if let Err(error) = self.ensure_federated_receipt_persistence_ready(
            request.federated_origin_kernel_id.as_deref(),
        ) {
            let denial = Denial::from_error(&error);
            warn!(
                request_id = %request.request_id,
                reason = %redacted!(denial.detail()),
                "federated receipt persistence unavailable pre-dispatch"
            );
            return self.build_receipt_persistence_failclosed_deny_response_with_metadata(
                response_authority,
                request,
                &denial,
                now,
                None,
                extra_metadata.clone(),
            );
        }
        if let Err(error) = self.ensure_tcb_locks_healthy() {
            let denial = Denial::from_error(&error);
            warn!(
                request_id = %request.request_id,
                reason = %redacted!(denial.detail()),
                "tcb lock poisoned pre-dispatch"
            );
            return self.build_receipt_persistence_failclosed_deny_response_with_metadata(
                response_authority,
                request,
                &denial,
                now,
                None,
                extra_metadata.clone(),
            );
        }
        self.ensure_post_effect_evidence_latch_clear()?;
        if let Err(error) = self.ensure_receipt_persistence_ready() {
            let denial = Denial::from_error(&error);
            warn!(
                request_id = %request.request_id,
                reason = %redacted!(denial.detail()),
                "receipt persistence unavailable pre-dispatch"
            );
            return self.build_receipt_persistence_failclosed_deny_response_with_metadata(
                response_authority,
                request,
                &denial,
                now,
                None,
                extra_metadata.clone(),
            );
        }
        if let Err(error) = self.ensure_revocation_durability_ready() {
            let denial = Denial::from_error(&error);
            warn!(
                request_id = %request.request_id,
                reason = %redacted!(denial.detail()),
                "revocation durability unavailable pre-dispatch"
            );
            return self.build_receipt_persistence_failclosed_deny_response_with_metadata(
                response_authority,
                request,
                &denial,
                now,
                None,
                extra_metadata.clone(),
            );
        }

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
            warn!(request_id = %request.request_id, reason = %redacted!(denial.detail()), "Finding memory write rejected pre-dispatch");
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

        // Signature is verified first (no budget mutation); the actual
        // `admit_capability_budget` call is deferred until all
        // subsequent checks (time, revocation, delegation-admission,
        // subject, scope, guards) have passed. Otherwise a denied call
        // would still consume the parent's share, starving later valid
        // siblings.
        let initial = match self.verify_capability_full_pre_admit(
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

        // Every refusal from here on binds the original verified subject,
        // including when a later check or dispatch revalidation fails.
        let response_authority =
            ResponseAuthority::authenticated(snapshot, authority.tenant, &initial);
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
            // The selector orders references into this exact token. Retain
            // index and specificity, and use the verifier's grant from here on.
            for matching in &mut grants {
                let index = matching.index;
                if !cap
                    .scope
                    .grants
                    .get(index)
                    .is_some_and(|raw| std::ptr::eq(raw, matching.grant))
                {
                    return Err(KernelError::Internal(
                        "matching grant does not belong to the submitted capability".to_owned(),
                    ));
                }
                matching.grant = initial.scope().grants.get(index).ok_or_else(|| {
                    KernelError::Internal(
                        "matching grant is absent from the verified capability".to_owned(),
                    )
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

        // Resolve credential requirements before admitting a caller profile or
        // charging budget. Proof verification here remains non-consuming.
        let dpop_required = matching_grants
            .iter()
            .any(|matching| matching.grant.dpop_required == Some(true));
        if dispatch_mode.caller_preparation() {
            if let Some(reason) = self.caller_reservation_profile_denial(request, dpop_required) {
                return self.build_deny_response_with_metadata(
                    response_authority,
                    request,
                    &Denial::new(ClientDenialCode::SessionUnsupported, reason),
                    now,
                    None,
                    RefusalReceiptMetadata::new(
                        extra_metadata.clone(),
                        IdentityDisposition::Reusable,
                    ),
                );
            }
        }
        if dpop_required {
            let verification = self.verify_required_dpop_preview_at(snapshot, request, cap);
            if let Err(e) = verification {
                return self.deny_admission_error(
                    response_authority,
                    request,
                    &e,
                    now,
                    extra_metadata.clone(),
                );
            }
        }

        let reserving_preflight = matches!(
            preflight_disposition,
            PreflightHoldDisposition::ReserveForCaller
        ) && self.execution_nonce_preflight_required(request);
        if !reserving_preflight && !dispatch_mode.caller_executed() {
            if let Err(e) = self.ensure_registered_tool_target(request) {
                let denial = Denial::from_error(&e);
                warn!(request_id = %request.request_id, reason = %redacted!(denial.detail()), "tool target not registered");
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
        }

        self.reconcile_durable_admission_startup()?;
        let mut durable_admission = match self.begin_durable_tool_admission_for_transport(
            snapshot,
            &initial,
            authority.tenant,
            request,
            &matching_grants,
            security_context,
            extra_metadata.as_ref(),
            now_unix_ms,
            dispatch_mode.transport(),
        ) {
            Ok(admission) => admission,
            Err(error) => {
                let Some(disposition) = error.receipt_disposition else {
                    return Err(*error.error);
                };
                let denial = Denial::new(error.error.client_denial_code(), error.to_string());
                warn!(request_id = %request.request_id, reason = %redacted!(denial.detail()), "durable admission denied");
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
                self.recover_durable_tool_admission(snapshot, &initial, admission, request)?
            {
                return Ok(response);
            }
        }

        if let Some(denial) = self.reject_preflight_reservation_for_durable_nonce(
            request,
            preflight_disposition,
            durable_admission.as_ref(),
            now,
            extra_metadata.as_ref(),
            (snapshot, &initial),
            authority.tenant,
        )? {
            return Ok(denial);
        }

        // Persistence was confirmed healthy at the pre-dispatch gate above, so the
        // writer-backed lineage write can run without racing a dead writer.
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
                    original_signing: (snapshot, &initial),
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

        // Keep each refusal paired with the candidate that failed. Only
        // a completed validation can authenticate an ungoverned request.
        let mut budget_error = None;
        let mut budget_error_metadata = None;
        let mut runtime_release_retained = false;
        let mut governed_error = None;
        let mut guard_denial = None;
        let mut selected = None;
        let guard_attempt = GuardInvocationAttempt::for_evaluation(
            durable_admission.as_ref(),
            session_guard_attempt,
        );
        for matching in &matching_grants {
            if required_delivery_grant_index.is_some_and(|required| matching.index != required) {
                continue;
            }
            if durable_admission
                .as_ref()
                .is_some_and(|admission| !admission.permits_matching_grant(matching))
            {
                continue;
            }

            let validated_governed_admission = match self.validate_governed_transaction_pure(
                request,
                cap,
                matching.grant,
                GovernedValidationContext {
                    snapshot,
                    parent_context: None,
                    now,
                },
            ) {
                Ok(validated) => validated,
                Err(error) => {
                    governed_error.get_or_insert((error, None));
                    continue;
                }
            };
            let governed_call_chain_receipt_evidence =
                match self.governed_call_chain_receipt_evidence(request, cap, None) {
                    Ok(evidence) => evidence,
                    Err(error) => {
                        governed_error.get_or_insert((error, Some(validated_governed_admission)));
                        continue;
                    }
                };
            let no_budget_mutation = PreExecutionBudgetMutation::None;
            let mut guard_drop_guard = PostAdmissionDropGuard::new(
                self,
                request,
                (authority, &initial),
                matching.index,
                &no_budget_mutation,
                None,
                PostAdmissionReceiptContext {
                    session_id,
                    security_context,
                    operation: durable_admission
                        .as_ref()
                        .map(DurableToolAdmission::operation),
                    extra_metadata: extra_metadata.clone(),
                    pre_invocation_guard_output: crate::kernel::PreInvocationGuardOutput::default(),
                    validated_governed_admission: validated_governed_admission.clone(),
                },
                false,
            );
            let guard_result = self
                .run_guards_within_budget(
                    request,
                    initial.scope(),
                    session_filesystem_roots,
                    Some(matching.index),
                    security_context,
                    &guard_attempt,
                )
                .await;
            guard_drop_guard.disarm();
            drop(guard_drop_guard);
            let pre_invocation_guard_output = match guard_result {
                Ok(evidence) => evidence,
                Err(error) => {
                    let msg = error.error.to_string();
                    warn!(request_id = %request.request_id, reason = %redacted!(&msg), "guard denied");
                    guard_denial.get_or_insert((error, validated_governed_admission));
                    continue;
                }
            };
            let runtime_admission = self.run_pre_budget_admission(
                snapshot,
                request,
                security_context,
                extra_metadata.as_ref(),
                now,
                now_unix_ms,
                matching.index,
                dpop_required,
                durable_admission.as_mut(),
            );
            let runtime_metadata =
                merge_metadata_objects(extra_metadata.clone(), runtime_admission.metadata.clone());
            if !runtime_admission.allowed {
                let denial = Denial::new(
                    ClientDenialCode::RuntimeAdmissionDenied,
                    runtime_admission
                        .reason
                        .unwrap_or_else(|| "runtime admission denied".to_string()),
                );
                warn!(request_id = %request.request_id, reason = %redacted!(denial.detail()), "runtime admission denied");
                let (runtime_metadata, runtime_release_confirmed) = self
                    .release_runtime_admission_reservations_for_hook_denial(
                        durable_admission
                            .as_ref()
                            .map(DurableToolAdmission::operation),
                        runtime_metadata,
                        runtime_admission.hook_release_metadata.as_ref(),
                    );
                if !runtime_release_confirmed && durable_admission.is_some() {
                    return Err(KernelError::DurableAdmission(
                        "runtime admission reservation release could not be confirmed".into(),
                    ));
                }
                if runtime_release_confirmed {
                    if let Some(response) =
                        self.with_pre_invocation_guard_output(&pre_invocation_guard_output, || {
                            self.compensate_durable_admission_after_pre_dispatch_cleanup(
                                durable_admission
                                    .as_ref()
                                    .map(DurableToolAdmission::operation),
                                None,
                                None,
                                None,
                                DurableRefusalResponse {
                                    denial: &denial,
                                    cancelled: false,
                                    matched_grant_index: Some(matching.index),
                                    metadata: runtime_metadata.clone(),
                                    original_signing: (snapshot, &initial),
                                    original_request: request,
                                    governed_admission: validated_governed_admission.as_ref(),
                                },
                            )
                        })?
                    {
                        return Ok(response);
                    }
                }
                return self.with_pre_invocation_guard_output(&pre_invocation_guard_output, || {
                    self.build_runtime_admission_deny_response_with_metadata(
                        response_authority,
                        request,
                        &denial,
                        now,
                        Some(matching.index),
                        RefusalReceiptMetadata::new(
                            runtime_metadata,
                            if durable_admission.is_some() || !runtime_release_confirmed {
                                IdentityDisposition::Terminal
                            } else {
                                IdentityDisposition::Reusable
                            },
                        ),
                        validated_governed_admission.as_ref(),
                    )
                });
            }

            #[cfg(test)]
            if request.approval_token.is_none()
                && request.approval_tokens.is_empty()
                && request.threshold_approval_proposal.is_none()
            {
                if let (Some(observer), Some(admission), Some(validated)) = (
                    self.test_cumulative_observer(),
                    durable_admission.as_ref(),
                    validated_governed_admission.as_ref(),
                ) {
                    observer.observe_cumulative_initial(
                        admission.operation().binding(),
                        request,
                        validated,
                    )?;
                }
            }
            match self.check_and_increment_budget(
                BudgetDecisionContext {
                    snapshot,
                    trusted_now_unix_ms: now_unix_ms,
                },
                request,
                cap,
                std::slice::from_ref(matching),
                self.execution_nonce_preflight_required(request),
                durable_admission.as_mut(),
            ) {
                Ok(BudgetAdmissionOutcome::Authorized {
                    grant_index,
                    mutation,
                }) => {
                    let reservation = if grant_index == matching.index {
                        self.reserve_validated_governed_approval(
                            request,
                            validated_governed_admission.as_ref(),
                            durable_admission.as_mut(),
                            now_unix_ms,
                        )
                    } else {
                        Err(KernelError::Internal(
                            "budget admission changed the selected grant".to_owned(),
                        ))
                    };
                    if let Err(error) = reservation {
                        let denial = Denial::from_error(&error);
                        return self.build_pre_dispatch_cleanup_deny_response(
                            PreDispatchCleanupDeny {
                                request,
                                denial: &denial,
                                timestamp: now,
                                matched_grant_index: grant_index,
                                cap,
                                budget_mutation: mutation.as_ref(),
                                payment_authorization: None,
                                durable_operation: durable_admission
                                    .as_ref()
                                    .map(DurableToolAdmission::operation),
                                runtime_admission_metadata: error
                                    .rejection_metadata(runtime_metadata),
                                validated_governed_admission: validated_governed_admission.as_ref(),
                                original_signing: (snapshot, &initial),
                                tenant: authority.tenant,
                                budget_lease_acquired: false,
                            },
                        );
                    }
                    selected = Some((
                        grant_index,
                        *mutation,
                        validated_governed_admission,
                        governed_call_chain_receipt_evidence,
                        pre_invocation_guard_output,
                        runtime_metadata,
                    ));
                    break;
                }
                Ok(BudgetAdmissionOutcome::PendingApproval {
                    grant_index,
                    proposal,
                }) => {
                    let (runtime_metadata, runtime_release_confirmed) = self
                        .release_runtime_admission_reservations_for_pre_dispatch_denial(
                            durable_admission
                                .as_ref()
                                .map(DurableToolAdmission::operation),
                            runtime_metadata,
                        );
                    if !runtime_release_confirmed {
                        // A retained runtime lease cannot be parked for approval:
                        // surface the stuck reservation as a fail-closed denial the
                        // same way an exhausted budget does, rather than telling the
                        // caller to collect approval for an operation whose
                        // pre-dispatch lease was never released.
                        budget_error = Some((
                            KernelError::DurableAdmission(
                                "runtime admission reservation retained on pending approval"
                                    .to_string(),
                            ),
                            Some(validated_governed_admission),
                        ));
                        budget_error_metadata = runtime_metadata;
                        runtime_release_retained = true;
                        break;
                    }
                    if grant_index != matching.index {
                        budget_error = Some((
                            KernelError::Internal(
                                "pending approval changed the selected grant".to_owned(),
                            ),
                            Some(validated_governed_admission),
                        ));
                        budget_error_metadata = runtime_metadata;
                        break;
                    }
                    return self.with_pre_invocation_guard_output(
                        &pre_invocation_guard_output,
                        || {
                            self.build_pending_approval_response_with_metadata(
                                response_authority,
                                request,
                                &proposal,
                                now,
                                grant_index,
                                runtime_metadata,
                                validated_governed_admission.as_ref(),
                            )
                        },
                    );
                }
                Err(error @ KernelError::BudgetExhausted(_)) => {
                    let (runtime_metadata, runtime_release_confirmed) = self
                        .release_runtime_admission_reservations_for_pre_dispatch_denial(
                            durable_admission
                                .as_ref()
                                .map(DurableToolAdmission::operation),
                            runtime_metadata,
                        );
                    budget_error = Some((
                        if required_delivery_grant_index == Some(matching.index)
                            && matching_grants.len() > 1
                        {
                            KernelError::DurableAdmission(
                                "a delivery-marked grant cannot be bypassed by sibling grant selection"
                                    .to_string(),
                            )
                        } else {
                            error
                        },
                        Some(validated_governed_admission),
                    ));
                    if !runtime_release_confirmed {
                        budget_error_metadata = runtime_metadata;
                        runtime_release_retained = true;
                        break;
                    }
                }
                Err(error) => {
                    let denial = Denial::from_error(&error);
                    let (runtime_metadata, runtime_release_confirmed) = self
                        .release_runtime_admission_reservations_for_pre_dispatch_denial(
                            durable_admission
                                .as_ref()
                                .map(DurableToolAdmission::operation),
                            runtime_metadata,
                        );
                    if !runtime_release_confirmed && durable_admission.is_some() {
                        return Err(error);
                    }
                    let receipt_metadata = self.merge_budget_receipt_metadata(
                        error.rejection_metadata(runtime_metadata),
                        self.budget_backend_receipt_metadata()?,
                    );
                    if runtime_release_confirmed && durable_admission.is_some() {
                        let (receipt_grant_index, financial_metadata) =
                            self.monetary_deny_metadata(&matching_grants, cap)?;
                        if let Some(response) = self.with_pre_invocation_guard_output(
                            &pre_invocation_guard_output,
                            || {
                                self.compensate_durable_admission_after_pre_dispatch_cleanup(
                                    durable_admission
                                        .as_ref()
                                        .map(DurableToolAdmission::operation),
                                    None,
                                    None,
                                    None,
                                    DurableRefusalResponse {
                                        denial: &denial,
                                        cancelled: false,
                                        matched_grant_index: receipt_grant_index,
                                        metadata: merge_metadata_objects(
                                            financial_metadata,
                                            receipt_metadata.clone(),
                                        ),
                                        original_signing: (snapshot, &initial),
                                        original_request: request,
                                        governed_admission: validated_governed_admission.as_ref(),
                                    },
                                )
                            },
                        )? {
                            return Ok(response);
                        }
                    }
                    return self.with_pre_invocation_guard_output(
                        &pre_invocation_guard_output,
                        || {
                            self.build_monetary_deny_response_with_metadata(
                                response_authority,
                                request,
                                &denial,
                                now,
                                &matching_grants,
                                RefusalReceiptMetadata::new(
                                    receipt_metadata,
                                    if durable_admission.is_some() || !runtime_release_confirmed {
                                        IdentityDisposition::Terminal
                                    } else {
                                        IdentityDisposition::Reusable
                                    },
                                ),
                                DenialApproval::Validated(validated_governed_admission.as_ref()),
                            )
                        },
                    );
                }
            }
        }

        let Some((
            matched_grant_index,
            mut budget_mutation,
            validated_governed_admission,
            governed_call_chain_receipt_evidence,
            pre_invocation_guard_output,
            extra_metadata,
        )) = selected
        else {
            // Guards are evaluated per grant, so a denial on one candidate only
            // decides the request once every later candidate has also failed.
            // A recorded budget denial still wins, since it carries the
            // stuck-reservation evidence the loop broke out to preserve.
            if budget_error.is_none() {
                if let Some((guard, validated_governed_admission)) = guard_denial {
                    let denial = Denial::from_error(&guard.error);
                    let receipt_metadata = self.merge_budget_receipt_metadata(
                        extra_metadata.clone(),
                        self.budget_backend_receipt_metadata()?,
                    );
                    if durable_admission.is_some() {
                        let (receipt_grant_index, financial_metadata) =
                            self.monetary_deny_metadata(&matching_grants, cap)?;
                        if let Some(response) =
                            self.with_pre_invocation_guard_output(&guard.output, || {
                                self.compensate_durable_admission_after_pre_dispatch_cleanup(
                                    durable_admission
                                        .as_ref()
                                        .map(DurableToolAdmission::operation),
                                    None,
                                    None,
                                    None,
                                    DurableRefusalResponse {
                                        denial: &denial,
                                        cancelled: false,
                                        matched_grant_index: receipt_grant_index,
                                        metadata: merge_metadata_objects(
                                            financial_metadata,
                                            receipt_metadata.clone(),
                                        ),
                                        original_signing: (snapshot, &initial),
                                        original_request: request,
                                        governed_admission: validated_governed_admission.as_ref(),
                                    },
                                )
                            })?
                        {
                            return Ok(response);
                        }
                    }
                    return self.with_pre_invocation_guard_output(&guard.output, || {
                        self.build_monetary_deny_response_with_metadata(
                            response_authority,
                            request,
                            &denial,
                            now,
                            &matching_grants,
                            RefusalReceiptMetadata::new(
                                receipt_metadata,
                                if durable_admission.is_some() {
                                    IdentityDisposition::Terminal
                                } else {
                                    IdentityDisposition::Reusable
                                },
                            ),
                            DenialApproval::Validated(validated_governed_admission.as_ref()),
                        )
                    });
                }
            }
            let (error, approval) = budget_error.or(governed_error).unwrap_or_else(|| {
                (
                    KernelError::DurableAdmission(
                        "retained budget hold does not identify a matching grant".to_string(),
                    ),
                    None,
                )
            });
            let (governed_admission, denial_approval) = match approval.as_ref() {
                Some(validated) => (
                    validated.as_ref(),
                    DenialApproval::Validated(validated.as_ref()),
                ),
                None => (None, DenialApproval::Unverified),
            };
            let denial = Denial::from_error(&error);
            if durable_admission.as_ref().is_some_and(|admission| {
                runtime_release_retained
                    || !matches!(
                        admission.state(),
                        crate::admission_operation::AdmissionOperationState::Prepared
                            | crate::admission_operation::AdmissionOperationState::BrokerAttemptRegistered
                    )
            }) {
                return Err(error);
            }
            let receipt_metadata = self.merge_budget_receipt_metadata(
                error.rejection_metadata(merge_metadata_objects(
                    extra_metadata.clone(),
                    budget_error_metadata,
                )),
                self.budget_backend_receipt_metadata()?,
            );
            if durable_admission.is_some() {
                let (receipt_grant_index, financial_metadata) =
                    self.monetary_deny_metadata(&matching_grants, cap)?;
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
                            matched_grant_index: receipt_grant_index,
                            metadata: merge_metadata_objects(
                                financial_metadata,
                                receipt_metadata.clone(),
                            ),
                            original_signing: (snapshot, &initial),
                            original_request: request,
                            governed_admission,
                        },
                    )?
                {
                    return Ok(response);
                }
            }
            return self.build_monetary_deny_response_with_metadata(
                response_authority,
                request,
                &denial,
                now,
                &matching_grants,
                RefusalReceiptMetadata::new(
                    receipt_metadata,
                    if durable_admission.is_some() || runtime_release_retained {
                        IdentityDisposition::Terminal
                    } else {
                        IdentityDisposition::Reusable
                    },
                ),
                denial_approval,
            );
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

        let _governed_runtime_attestation_receipt_scope =
            scope_governed_runtime_attestation_receipt_record(
                validated_governed_admission
                    .as_ref()
                    .and_then(|admission| admission.verified_runtime_attestation.clone()),
            );
        let _governed_call_chain_receipt_evidence_scope =
            scope_governed_call_chain_receipt_evidence(governed_call_chain_receipt_evidence);

        #[cfg(feature = "admission-test-support")]
        if let Some(admission) = durable_admission.as_ref() {
            self.reach_caller_execution_checkpoint(
                super::super::CallerExecutionCheckpoint::BeforeShareAdmission,
                admission.operation(),
            );
        }

        // Capture whether this evaluation acquired an ephemeral sibling-share
        // lease. Funded caller operations own their shares through durable
        // holds instead, including during report reconciliation. Other paths
        // take one reference-counted lease per evaluation; cleanup releases
        // only that lease and cannot free an overlapping holder's share.
        let budget_lease_acquired = match self.admit_capability_budget_for_dispatch(
            cap,
            durable_admission
                .as_ref()
                .map(DurableToolAdmission::operation),
        ) {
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
                        runtime_admission_metadata: extra_metadata,
                        validated_governed_admission: validated_governed_admission.as_ref(),
                        original_signing: (snapshot, &initial),
                        tenant: authority.tenant,
                        // Admission failed: this evaluation acquired no
                        // lease, so there is nothing for cleanup to release.
                        budget_lease_acquired: false,
                    })
                });
            }
        };

        if self.execution_nonce_preflight_required(request) {
            return self
                .run_async_strict_nonce_preflight(StrictNoncePreflight {
                    authority,
                    initial: &initial,
                    request,
                    session_filesystem_roots,
                    session_id,
                    security_context,
                    preflight_disposition,
                    receipt_admission: &receipt_admission,
                    now,
                    cap,
                    matching_grants: &matching_grants,
                    dpop_required,
                    matched_grant_index,
                    matched_grant,
                    budget_mutation: &budget_mutation,
                    durable_admission: &mut durable_admission,
                    extra_metadata,
                    pre_invocation_guard_output: &pre_invocation_guard_output,
                    validated_governed_admission: validated_governed_admission.as_ref(),
                    budget_lease_acquired,
                })
                .await;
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
                    runtime_admission_metadata: error.rejection_metadata(extra_metadata),
                    validated_governed_admission: validated_governed_admission.as_ref(),
                    original_signing: (snapshot, &initial),
                    tenant: authority.tenant,
                    budget_lease_acquired,
                })
            });
        }

        // An output-digest grant can only be honored at the durable,
        // output-aware terminal that compares the delivered output before
        // settlement. Reject a digest-constrained request on any lane that
        // cannot reach that terminal, before it captures or settles: the
        // legacy lane (no post-invocation output-aware terminal), a
        // non-reversible payment rail (a settled prepayment has no
        // zero-charge release on a mismatch), and governed prepay (captures
        // before the output exists). This judges the selected grant, like
        // the financial-durability gate below. The selection-cardinality
        // rule (exactly one canonical digest, no ambiguous sibling) is
        // enforced where the grant is selected.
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
                                runtime_admission_metadata: extra_metadata.clone(),
                                validated_governed_admission: validated_governed_admission.as_ref(),
                                original_signing: (snapshot, &initial),
                                tenant: authority.tenant,
                                budget_lease_acquired,
                            })
                        },
                    );
                }
            }
            // A purchase-marked grant additionally requires the verified
            // signed purchase context, the identity output pipeline, and
            // an open slot-reserved reservation before any nonce, budget,
            // or payment mutation. The verification result is discarded
            // here and re-derived deterministically at the durable
            // terminal from the frozen request.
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
                        runtime_admission_metadata: denied_metadata(&extra_metadata, &denial),
                        validated_governed_admission: validated_governed_admission.as_ref(),
                        original_signing: (snapshot, &initial),
                        tenant: authority.tenant,
                        budget_lease_acquired,
                    })
                })
            };
            let caller = match self.bind_finding_caller(
                (snapshot, &initial),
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
            // Recovery is a separate no-charge admission profile. Its
            // verifier atomically reserves the durable recovery-id quota
            // here, before dispatch, and never invokes payment handling.
            if let Err(denial) =
                self.verify_recovery_admission(selected.grant, request, now, binding.as_ref())
            {
                warn!(request_id = %request.request_id, denial = %denial.code(), reason = %redacted!(denial.detail()), "finding recovery denied");
                return deny_finding(denial);
            }
        }

        // A financial hold may not cross the tool-server dispatch boundary unless
        // a durable payment participant can arbitrate an ambiguous outcome after
        // a crash, cancellation, or deadline. This check uses the grant actually
        // selected above, rather than classifying the whole candidate set: a free
        // fallback must stay free, while a paid fallback may not inherit the
        // ephemeral escape from another candidate. Reserve-for-caller mediation
        // returns before this point and does not dispatch on this kernel.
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
            warn!(request_id = %request.request_id, reason = %redacted!(denial.detail()), "financial dispatch denied");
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
                    runtime_admission_metadata: extra_metadata,
                    validated_governed_admission: validated_governed_admission.as_ref(),
                    original_signing: (snapshot, &initial),
                    tenant: authority.tenant,
                    budget_lease_acquired,
                })
            });
        }

        let server = match &dispatch_mode {
            DispatchMode::Kernel => self.tool_servers.get(&request.server_id).cloned(),
            // Preparation cannot dispatch an external effect.
            DispatchMode::ReserveForCaller | DispatchMode::CallerStart => None,
        };
        if server.is_none() && !dispatch_mode.caller_preparation() {
            let error = KernelError::ToolNotRegistered(format!(
                "server \"{}\" / tool \"{}\"",
                request.server_id, request.tool_name
            ));
            let denial = Denial::from_error(&error);
            warn!(request_id = %request.request_id, reason = %redacted!(denial.detail()), "tool server error");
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
                    runtime_admission_metadata: extra_metadata,
                    validated_governed_admission: validated_governed_admission.as_ref(),
                    original_signing: (snapshot, &initial),
                    tenant: authority.tenant,
                    budget_lease_acquired,
                })
            });
        }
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
                warn!(request_id = %request.request_id, rejection_code = %error.report().code, reason = %redacted!(denial.detail()), "dispatch credential reservation denied");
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
                            .rejection_metadata(extra_metadata.clone()),
                        validated_governed_admission: validated_governed_admission.as_ref(),
                        original_signing: (snapshot, &initial),
                        tenant: authority.tenant,
                        budget_lease_acquired,
                    })
                });
            }
        };
        let force_dispatch_revalidation =
            credential_reservation.requires_post_reservation_revalidation();
        let dispatch_context = server
            .as_ref()
            .and_then(|_| Self::tool_dispatch_context(request, durable_admission.as_ref()));
        let readiness_result = {
            let mut readiness_drop_guard = PostAdmissionDropGuard::new(
                self,
                request,
                (authority, &initial),
                matched_grant_index,
                &budget_mutation,
                None,
                PostAdmissionReceiptContext {
                    session_id,
                    security_context,
                    operation: durable_admission
                        .as_ref()
                        .map(DurableToolAdmission::operation),
                    extra_metadata: extra_metadata.clone(),
                    pre_invocation_guard_output: pre_invocation_guard_output.clone(),
                    validated_governed_admission: validated_governed_admission.clone(),
                },
                budget_lease_acquired,
            );
            let result = self
                .wait_for_tool_dispatch_readiness(
                    request,
                    server.as_ref(),
                    dispatch_context.as_ref(),
                )
                .await;
            readiness_drop_guard.disarm();
            result
        };
        let mut extra_metadata = extra_metadata;
        let (readiness_result, prepared_delivery) =
            PreparedToolDelivery::retain(readiness_result, &mut extra_metadata);
        let server = prepared_delivery
            .as_ref()
            .and_then(|prepared| prepared.connection.clone())
            .or(server);
        let revalidation_time = self.read_authority_time();
        let revalidation_now_unix_ms = revalidation_time
            .as_ref()
            .map(|time| time.get())
            .unwrap_or(now_unix_ms);
        let final_dispatch_admission = match readiness_result {
            Ok(readiness_waited) => revalidation_time.map_err(KernelError::from).and_then(|_| {
                let admission = self.revalidate_immediately_before_dispatch(
                    snapshot,
                    &initial,
                    request,
                    durable_admission.as_ref(),
                    dpop_required,
                    matched_grant,
                    matched_grant_index,
                    None,
                    session_id,
                    session_filesystem_roots,
                    security_context,
                    &receipt_admission,
                    extra_metadata.as_ref(),
                    dispatch_mode.caller_executed(),
                    durable_execution_nonce,
                    readiness_waited || force_dispatch_revalidation,
                    revalidation_now_unix_ms / 1000,
                    revalidation_now_unix_ms,
                )?;
                crate::kernel::effect_obligation::require_dispatch_receipt_path(
                    &dispatch_mode,
                    durable_admission.as_ref(),
                )?;
                Ok(admission)
            }),
            Err(error) => Err(error),
        };
        let (mut verified_finding_admission, mut final_verified) = match final_dispatch_admission {
            Ok(pair) => pair,
            Err(error) => {
                let mut reason = dispatch_admission_error_reason(&error);
                if let Err(rollback_error) = credential_reservation.rollback_before_dispatch() {
                    reason = format!("{reason}; {rollback_error}");
                }
                let denial = Denial::new(error.client_denial_code(), reason);
                warn!(request_id = %request.request_id, reason = %redacted!(denial.detail()), "immediate dispatch revalidation denied");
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
                        runtime_admission_metadata: error.denied_metadata(&extra_metadata),
                        validated_governed_admission: validated_governed_admission.as_ref(),
                        original_signing: (snapshot, &initial),
                        tenant: authority.tenant,
                        budget_lease_acquired,
                    })
                });
            }
        };
        if matches!(dispatch_mode, DispatchMode::ReserveForCaller) {
            return self.finish_caller_reservation(CallerReservation {
                verified: &final_verified,
                validated_governed_admission: validated_governed_admission.as_ref(),
                authority,
                request,
                durable_admission: durable_admission.as_mut(),
                budget_mutation: &budget_mutation,
                credential_reservation: &mut credential_reservation,
                extra_metadata: extra_metadata.clone(),
                now,
                now_unix_ms,
                matched_grant_index,
                pre_invocation_guard_output: &pre_invocation_guard_output,
                budget_lease_acquired,
            });
        }
        if let Some(admission) = durable_admission.as_mut() {
            if let Err(error) = self.mark_durable_capture_pending(snapshot, admission, now_unix_ms)
            {
                if !error.durable_commit_outcome_is_unknown() {
                    return Err(error);
                }

                let denial = Denial::from_error(&error);
                warn!(request_id = %request.request_id, reason = %redacted!(denial.detail()), "durable capture boundary could not be confirmed");
                return self.build_deny_response_with_metadata_and_payee_binding(
                    response_authority,
                    request,
                    &denial,
                    now,
                    Some(matched_grant_index),
                    RefusalReceiptMetadata::new(
                        self.retained_admission_receipt_metadata(
                            &budget_mutation,
                            extra_metadata.clone(),
                        ),
                        IdentityDisposition::Retained,
                    ),
                    validated_governed_admission.as_ref(),
                );
            }
        }
        if budget_mutation.durable_hold_result().is_some() && durable_admission.is_none() {
            let denial = self.capture_non_durable_invocation(
                response_authority,
                NonDurableInvocationCapture {
                    request,
                    cap,
                    budget_mutation: &mut budget_mutation,
                    now,
                    matched_grant_index,
                    extra_metadata: &extra_metadata,
                    budget_lease_acquired,
                    validated_governed_admission: validated_governed_admission.as_ref(),
                    pre_invocation_guard_output: &pre_invocation_guard_output,
                },
            )?;
            if let Some(denial) = denial {
                return Ok(denial);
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
                        warn!(request_id = %request.request_id, reason = %redacted!(denial.detail()), "payment credential retention denied");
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
                                        runtime_admission_metadata: extra_metadata.clone(),
                                        validated_governed_admission: validated_governed_admission
                                            .as_ref(),
                                        original_signing: (snapshot, &initial),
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
                        extra_metadata,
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
                                    (snapshot, &initial),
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
                                    original_signing: (snapshot, &initial),
                                    tenant: authority.tenant,
                                    budget_lease_acquired,
                                },
                                PaymentCredentialDisposition::NonePresent,
                            )
                        },
                    );
                }
                let metadata = merge_metadata_objects(
                    self.retained_admission_receipt_metadata(&budget_mutation, extra_metadata),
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
                        &initial,
                        request,
                        durable_admission.as_ref(),
                        dpop_required,
                        matched_grant,
                        matched_grant_index,
                        None,
                        session_id,
                        session_filesystem_roots,
                        security_context,
                        &receipt_admission,
                        extra_metadata.as_ref(),
                        false,
                        durable_execution_nonce,
                        // External payment authorization may change mutable authority
                        // even when no single-use dispatch credential was presented.
                        true,
                        post_payment_now_unix_ms / 1000,
                        post_payment_now_unix_ms,
                    )
                });
            (verified_finding_admission, final_verified) = match post_payment_admission {
                Ok(pair) => pair,
                Err(error) => {
                    let denial = Denial::new(
                        error.client_denial_code(),
                        dispatch_admission_error_reason(&error),
                    );
                    warn!(request_id = %request.request_id, reason = %redacted!(denial.detail()), "post-payment dispatch revalidation denied");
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
                                        .denied_metadata(&extra_metadata),
                                    validated_governed_admission: validated_governed_admission
                                        .as_ref(),
                                    original_signing: (snapshot, &initial),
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

        if let Err(refusal) = self.start_session_request_dispatch(session_id, &request.request_id) {
            warn!(request_id = %request.request_id, reason = %redacted!(&refusal.error.to_string()), "session cancellation won the pre-dispatch boundary");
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
                    runtime_admission_metadata: extra_metadata.clone(),
                    validated_governed_admission: validated_governed_admission.as_ref(),
                    original_signing: (snapshot, &initial),
                    tenant: authority.tenant,
                    budget_lease_acquired,
                };
                self.build_session_dispatch_refusal_response(
                    cleanup,
                    refusal.cancellation.is_some(),
                )
            });
        }

        // The pool claim is a durable, idempotent participant in dispatch.
        // Commit it before the admission operation and invocation capture can
        // become DispatchCommitted, keeping rejection compensatable. A crash after this
        // claim, the admission operation is still pre-dispatch and exact replay
        // resumes against the same payment operation and pool claim.
        let pool_claim = self
            .read_authority_time()
            .map_err(KernelError::from)
            .and_then(|time| {
                self.claim_finding_pool_immediately_before_dispatch(
                    matched_grant,
                    request,
                    time.get(),
                    durable_admission.as_ref(),
                    (authority, &final_verified),
                    session_id,
                )
            });
        if let Ok(purchase) = &pool_claim {
            verified_finding_admission.purchase.clone_from(purchase);
        }
        if let Err(error) = pool_claim {
            let denial = Denial::from_error(&error);
            warn!(request_id = %request.request_id, reason = %redacted!(denial.detail()), "finding pool dispatch claim denied");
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
                        runtime_admission_metadata: error.denied_metadata(&extra_metadata),
                        validated_governed_admission: validated_governed_admission.as_ref(),
                        original_signing: (snapshot, &initial),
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
                admitted: &final_verified,
                request,
                security_context,
                timestamp: now,
                matched_grant_index,
                payment_authorization: payment_authorization.as_ref(),
                metadata: extra_metadata.as_ref(),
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
                warn!(request_id = %request.request_id, reason = rejection.reason, "security pre-dispatch denied");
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
                        runtime_admission_metadata: extra_metadata.clone(),
                        validated_governed_admission: validated_governed_admission.as_ref(),
                        original_signing: (snapshot, &initial),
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
                            runtime_admission_metadata: extra_metadata.clone(),
                            validated_governed_admission: validated_governed_admission.as_ref(),
                            original_signing: (snapshot, &initial),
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
                &final_verified,
                admission,
                &mut budget_mutation,
                &mut credential_reservation,
                DurableToolReturnContextInput {
                    request,
                    matched_grant_index,
                    extra_receipt_metadata: extra_metadata.clone(),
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
                    warn!(request_id = %request.request_id, reason = %redacted!(denial.detail()), "durable dispatch preparation failed");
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
                            runtime_admission_metadata: extra_metadata,
                            validated_governed_admission: validated_governed_admission.as_ref(),
                            original_signing: (snapshot, &initial),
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
        if matches!(dispatch_mode, DispatchMode::CallerStart) {
            #[cfg(feature = "admission-test-support")]
            if let Some(admission) = durable_admission.as_ref() {
                self.reach_caller_execution_checkpoint(
                    super::super::CallerExecutionCheckpoint::DispatchCommitted,
                    admission.operation(),
                );
            }
            return self.build_committed_caller_start_response(
                (snapshot, &final_verified),
                request,
                durable_admission.as_ref(),
                matched_grant_index,
                extra_metadata,
                validated_governed_admission.as_ref(),
            );
        }
        let Some(server) = server else {
            return Err(KernelError::Internal(
                "dispatch reached without a resolved tool server".to_owned(),
            ));
        };
        let has_monetary = budget_mutation.charge_result().is_some();
        // A matching pair is necessary for ordinary dispatch, but carries
        // neither authenticated session possession nor a native receipt permit.
        let preparation = if durable_admission.is_none()
            && (!initial.same_verified_body(&final_verified)
                || !initial
                    .scope()
                    .grants
                    .get(matched_grant_index)
                    .is_some_and(|grant| std::ptr::eq(grant, matched_grant)))
        {
            Err(KernelError::Internal(
                "dispatch verification changed the admitted capability or grant".to_owned(),
            ))
        } else {
            self.prepare_post_effect(crate::kernel::effect_obligation::PostEffectPreparation {
                snapshot: authority.snapshot,
                verified: &final_verified,
                tenant: authority.tenant,
                security_context,
                session_id,
                parent: None,
                request,
                matched_grant_index,
                budget: &budget_mutation,
                payment: payment_authorization.as_ref(),
                metadata: &extra_metadata,
                evidence: &pre_invocation_guard_output,
                validated_governed_admission: validated_governed_admission.as_ref(),
                admission: durable_admission.as_ref(),
                evaluation_started_at: now_unix_ms,
            })
        };
        let mut prepared_post_effect = match preparation {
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
                        runtime_admission_metadata: extra_metadata,
                        validated_governed_admission: validated_governed_admission.as_ref(),
                        original_signing: (snapshot, &initial),
                        tenant: authority.tenant,
                        budget_lease_acquired,
                    },
                    credential_reservation,
                    &pre_invocation_guard_output,
                );
            }
        };
        if durable_admission.is_none() {
            // No independently authenticated session and grant permit has
            // crossed this boundary. Keep native Allow custody closed.
            prepared_post_effect.hold_native_allow();
        }
        let obligation = match crate::kernel::effect_obligation::PostEffectObligation::enter(
            self,
            crate::kernel::effect_obligation::PostEffectInputs {
                snapshot,
                tenant: authority.tenant,
                verified: &final_verified,
                request,
                matched_grant_index,
                budget: budget_mutation,
                payment: payment_authorization,
                metadata: extra_metadata,
                evidence: pre_invocation_guard_output,
                validated_governed_admission,
                admission: durable_admission,
                return_context: durable_return_context,
                credentials: credential_reservation,
                security_outcome: security_dispatch_outcome,
                security_lifecycle: security_request_lifecycle,
                finding: verified_finding_admission,
                security_context,
                parent_context: None,
                prepared: prepared_post_effect,
            },
        ) {
            Ok(obligation) => obligation,
            Err(refusal) => return Err(refusal.into_error()),
        };
        let dispatch = self.dispatch_resolved_server_within_budget(
            server,
            request,
            has_monetary,
            dispatch_context,
        );
        let dispatch_result = self
            .timed_dispatch(obligation.admission().is_some(), dispatch)
            .await;
        crate::kernel::effect_obligation::run_post_effect(obligation, dispatch_result).deliver()
    }
}
