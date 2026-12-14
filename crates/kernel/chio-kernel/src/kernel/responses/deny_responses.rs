use super::*;
use crate::receipt_support::ReceiptApprovalEvidence;

/// Carry the outcome for the candidate whose denial was selected. A successful
/// validation of an ungoverned call is distinct from a pre-validation refusal.
#[derive(Clone, Copy)]
pub(crate) enum DenialApproval<'a> {
    Unverified,
    Validated(Option<&'a ValidatedGovernedAdmission>),
}

impl DenialApproval<'_> {
    /// Borrow both projections from one authenticated admission. Never turn
    /// a failed comparison with the original call into a weaker refusal.
    fn project<T>(
        self,
        request: &ToolCallRequest,
        project: impl FnOnce(
            ReceiptApprovalEvidence<'_>,
            Option<&VerifiedGovernedPayeeBinding>,
        ) -> Result<T, KernelError>,
    ) -> Result<T, KernelError> {
        match self {
            Self::Unverified => project(ReceiptApprovalEvidence::UnauthenticatedRefusal, None),
            Self::Validated(validated) => {
                let proof =
                    ValidatedGovernedAdmission::receipt_approval_evidence(validated, request)?;
                project(
                    ReceiptApprovalEvidence::Authenticated(proof.as_ref()),
                    validated.and_then(|admission| admission.verified_payee_binding.as_ref()),
                )
            }
        }
    }
}

impl ChioKernel {
    pub(in crate::kernel) fn monetary_deny_metadata(
        &self,
        matching_grants: &[MatchingGrant<'_>],
        cap: &CapabilityToken,
    ) -> Result<(Option<usize>, Option<serde_json::Value>), KernelError> {
        let Some(mg) = matching_grants.iter().find(|matching| {
            matching.grant.max_cost_per_invocation.is_some()
                || matching.grant.max_total_cost.is_some()
        }) else {
            return Ok((None, None));
        };
        let grant = mg.grant;
        let currency = grant
            .max_cost_per_invocation
            .as_ref()
            .map(|m| m.currency.clone())
            .or_else(|| grant.max_total_cost.as_ref().map(|m| m.currency.clone()))
            .unwrap_or_else(|| "USD".to_string());
        let budget_total = grant.max_total_cost.as_ref().map(|m| m.units);
        let attempted_cost = grant
            .max_cost_per_invocation
            .as_ref()
            .map(|m| m.units)
            .unwrap_or(0);
        let delegation_depth = crate::receipt_support::checked_receipt_count(
            cap.delegation_chain.len(),
            "delegation depth",
        )?;
        let root_budget_holder = cap.issuer.to_hex();
        let (payment_reference, settlement_status) =
            ReceiptSettlement::not_applicable().into_receipt_parts();

        let usage = self.with_budget_store(|store| Ok(store.get_usage(&cap.id, mg.index)?))?;
        let committed = usage
            .map(|usage| usage.committed_cost_units())
            .transpose()?
            .unwrap_or(0);
        let budget_remaining = financial_budget_remaining(budget_total, committed)?;
        let financial_meta = FinancialReceiptMetadata {
            grant_index: crate::receipt_support::checked_receipt_count(mg.index, "grant index")?,
            cost_charged: 0,
            currency,
            budget_remaining,
            budget_total,
            delegation_depth,
            root_budget_holder,
            payment_reference,
            settlement_status,
            cost_breakdown: None,
            oracle_evidence: None,
            attempted_cost: Some(attempted_cost),
        };
        Ok((
            Some(mg.index),
            Some(serde_json::json!({ "financial": financial_meta })),
        ))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "The selected authority and governed approval are independent inputs to the monetary denial."
    )]
    pub(in crate::kernel) fn build_monetary_deny_response_with_metadata(
        &self,
        authority: ResponseAuthority<'_>,
        request: &ToolCallRequest,
        denial: &Denial,
        timestamp: u64,
        matching_grants: &[MatchingGrant<'_>],
        extra_metadata: RefusalReceiptMetadata,
        approval: DenialApproval<'_>,
    ) -> Result<ToolCallResponse, KernelError> {
        let verified = authority.require_verified(request)?;
        let cap = &request.capability;
        let (matched_grant_index, financial_metadata) =
            self.monetary_deny_metadata(matching_grants, cap)?;
        if let Some(matched_grant_index) = matched_grant_index {
            let extra_metadata = self.prepare_refusal_receipt_metadata(
                authority.snapshot(),
                authority.tenant(),
                &request.request_id,
                extra_metadata,
            )?;
            let deny_extra_metadata =
                merge_metadata_objects(financial_metadata.clone(), extra_metadata.clone());
            // This estimate uses the first monetary grant, before any hold.
            // It cannot establish a payee authorization for a selected charge.
            let request_metadata = approval.project(request, |proof, _| {
                request_receipt_metadata(
                    request,
                    self.attestation_trust_policy.as_ref(),
                    timestamp,
                    deny_extra_metadata.as_ref(),
                    proof,
                )
            })?;

            let metadata = merge_metadata_objects(
                merge_metadata_objects(
                    receipt_attribution_metadata(cap, Some(matched_grant_index))?,
                    deny_extra_metadata,
                ),
                request_metadata,
            );
            let receipt_content = receipt_content_for_output(None, None)?;

            let action =
                ToolCallAction::from_parameters(request.arguments.clone()).map_err(|e| {
                    KernelError::ReceiptSigningFailed(format!("failed to hash parameters: {e}"))
                })?;

            let receipt = self.build_and_sign_receipt(
                authority.snapshot(),
                Some(verified),
                ReceiptParams {
                    request_id: Some(&request.request_id),
                    capability_id: verified.id(),
                    subject: Some(verified.subject()),
                    tool_name: &request.tool_name,
                    server_id: &request.server_id,
                    decision: Decision::Deny {
                        reason: denial.detail().to_string(),
                        guard: "kernel".to_string(),
                    },
                    action,
                    content_hash: receipt_content.content_hash,
                    canonical_content: receipt_content.canonical_content,
                    metadata,
                    timestamp,
                    trust_level: chio_core::receipt::kinds::TrustLevel::default(),
                    tenant_id: None,
                },
            )?;

            self.record_chio_receipt_with_federation(authority.snapshot(), request, &receipt)?;

            return Ok(ToolCallResponse {
                request_id: request.request_id.clone(),
                verdict: Verdict::Deny,
                output: None,
                reason: Some(denial.detail().to_string()),
                denial_code: Some(denial.code()),
                terminal_state: OperationTerminalState::Completed,
                receipt,
                execution_nonce: None,
            });
        }

        // A missing monetary grant does not change the validation outcome.
        self.build_deny_response_with_recording(
            authority,
            request,
            denial,
            timestamp,
            None,
            extra_metadata,
            approval,
            ReceiptRecordMode::WithFederation,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Keep the existing explicit boundary parameters together; changing the owning API is separate from enforcing unsafe and panic rules."
    )]
    pub(in crate::kernel) fn build_pre_execution_monetary_deny_response_with_metadata_and_payee_binding(
        &self,
        authority: ResponseAuthority<'_>,
        request: &ToolCallRequest,
        denial: &Denial,
        timestamp: u64,
        charge: &BudgetChargeResult,
        committed_cost_after_release: u64,
        cap: &CapabilityToken,
        extra_metadata: RefusalReceiptMetadata,
        validated: Option<&ValidatedGovernedAdmission>,
    ) -> Result<ToolCallResponse, KernelError> {
        self.build_pre_execution_monetary_deny_response_with_recording(
            authority,
            request,
            denial,
            timestamp,
            charge,
            committed_cost_after_release,
            cap,
            extra_metadata,
            validated,
            ReceiptRecordMode::WithFederation,
        )
    }

    /// Financial receipt metadata for a pre-execution budget hold that never
    /// reached dispatch: nothing is charged and the attempted cost is recorded.
    pub(crate) fn pre_execution_financial_metadata(
        charge: &BudgetChargeResult,
        committed_cost_after_release: u64,
        cap: &CapabilityToken,
    ) -> Result<Option<serde_json::Value>, KernelError> {
        let delegation_depth = crate::receipt_support::checked_receipt_count(
            cap.delegation_chain.len(),
            "delegation depth",
        )?;
        let root_budget_holder = cap.issuer.to_hex();
        let (payment_reference, settlement_status) =
            ReceiptSettlement::not_applicable().into_receipt_parts();
        let budget_remaining =
            financial_budget_remaining(charge.budget_total, committed_cost_after_release)?;

        let financial_meta = FinancialReceiptMetadata {
            grant_index: crate::receipt_support::checked_receipt_count(
                charge.grant_index,
                "grant index",
            )?,
            cost_charged: 0,
            currency: charge.currency.clone(),
            budget_remaining,
            budget_total: charge.budget_total,
            delegation_depth,
            root_budget_holder,
            payment_reference,
            settlement_status,
            cost_breakdown: None,
            oracle_evidence: None,
            attempted_cost: Some(charge.cost_charged),
        };
        Ok(Some(serde_json::json!({ "financial": financial_meta })))
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Keep the existing explicit boundary parameters together; changing the owning API is separate from enforcing unsafe and panic rules."
    )]
    fn build_pre_execution_monetary_deny_response_with_recording(
        &self,
        authority: ResponseAuthority<'_>,
        request: &ToolCallRequest,
        denial: &Denial,
        timestamp: u64,
        charge: &BudgetChargeResult,
        committed_cost_after_release: u64,
        charged_cap: &CapabilityToken,
        extra_metadata: RefusalReceiptMetadata,
        validated: Option<&ValidatedGovernedAdmission>,
        record_mode: ReceiptRecordMode,
    ) -> Result<ToolCallResponse, KernelError> {
        let verified = authority.require_verified(request)?;
        // A separately retained charge must refer to the same signed body.
        // Project metadata only from the request checked against the original issuer.
        let cap = &request.capability;
        if !std::ptr::eq(charged_cap, cap) && !verified.matches_verified_token_body(charged_cap) {
            return Err(KernelError::ReceiptSigningFailed(
                "pre-execution charge differs from the verified capability".into(),
            ));
        }
        let extra_metadata = self.prepare_refusal_receipt_metadata(
            authority.snapshot(),
            authority.tenant(),
            &request.request_id,
            extra_metadata,
        )?;
        let financial_metadata =
            Self::pre_execution_financial_metadata(charge, committed_cost_after_release, cap)?;
        let deny_extra_metadata =
            merge_metadata_objects(financial_metadata.clone(), extra_metadata.clone());
        let request_metadata =
            DenialApproval::Validated(validated).project(request, |proof, payee| {
                request_receipt_metadata_with_payee_binding(
                    request,
                    self.attestation_trust_policy.as_ref(),
                    timestamp,
                    deny_extra_metadata.as_ref(),
                    payee,
                    proof,
                )
            })?;

        let receipt_content = receipt_content_for_output(None, None)?;
        let action = ToolCallAction::from_parameters(request.arguments.clone()).map_err(|e| {
            KernelError::ReceiptSigningFailed(format!("failed to hash parameters: {e}"))
        })?;

        let receipt = self.build_and_sign_receipt(
            authority.snapshot(),
            Some(verified),
            ReceiptParams {
                request_id: Some(&request.request_id),
                capability_id: verified.id(),
                subject: Some(verified.subject()),
                tool_name: &request.tool_name,
                server_id: &request.server_id,
                decision: Decision::Deny {
                    reason: denial.detail().to_string(),
                    guard: "kernel".to_string(),
                },
                action,
                content_hash: receipt_content.content_hash,
                canonical_content: receipt_content.canonical_content,
                metadata: merge_metadata_objects(
                    merge_metadata_objects(
                        receipt_attribution_metadata(cap, Some(charge.grant_index))?,
                        deny_extra_metadata,
                    ),
                    request_metadata,
                ),
                timestamp,
                trust_level: chio_core::receipt::kinds::TrustLevel::default(),
                tenant_id: None,
            },
        )?;

        self.record_chio_receipt_with_mode(authority.snapshot(), request, &receipt, record_mode)?;

        Ok(ToolCallResponse {
            request_id: request.request_id.clone(),
            verdict: Verdict::Deny,
            output: None,
            reason: Some(denial.detail().to_string()),
            denial_code: Some(denial.code()),
            terminal_state: OperationTerminalState::Completed,
            receipt,
            execution_nonce: None,
        })
    }

    fn build_local_v1_failclosed_deny_response_with_metadata(
        &self,
        authority: ResponseAuthority<'_>,
        request: &ToolCallRequest,
        (denial, guard): (&Denial, &'static str),
        timestamp: u64,
        matched_grant_index: Option<usize>,
        extra_metadata: Option<serde_json::Value>,
    ) -> Result<ToolCallResponse, KernelError> {
        let verified = if matched_grant_index.is_some() {
            Some(authority.require_verified(request)?)
        } else {
            authority.verified(request)?
        };
        let extra_metadata = self.prepare_refusal_receipt_metadata(
            authority.snapshot(),
            authority.tenant(),
            &request.request_id,
            RefusalReceiptMetadata::new(extra_metadata, IdentityDisposition::Reusable),
        )?;
        let cap = &request.capability;
        let receipt_content = receipt_content_for_output(None, None)?;

        let action = ToolCallAction::from_parameters(request.arguments.clone()).map_err(|e| {
            KernelError::ReceiptSigningFailed(format!("failed to hash parameters: {e}"))
        })?;
        let request_metadata = request_receipt_metadata(
            request,
            self.attestation_trust_policy.as_ref(),
            timestamp,
            extra_metadata.as_ref(),
            ReceiptApprovalEvidence::UnauthenticatedRefusal,
        )?;

        let receipt = self.build_and_sign_receipt(
            authority.snapshot(),
            verified,
            ReceiptParams {
                request_id: Some(&request.request_id),
                capability_id: &cap.id,
                subject: verified.map(|capability| capability.subject()),
                tool_name: &request.tool_name,
                server_id: &request.server_id,
                decision: Decision::Deny {
                    reason: denial.detail().to_string(),
                    guard: guard.to_string(),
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

        // A fail-closed deny admits no tool, so it must always surface as a signed
        // verdict rather than a 500. When the deny fires because durable
        // persistence is down, appending to that same closed store would fail and
        // mask the verdict, so this records best-effort and never fails the deny on
        // a serving-closed store.
        self.record_failclosed_deny_receipt(authority.snapshot(), &receipt)?;

        Ok(ToolCallResponse {
            request_id: request.request_id.clone(),
            verdict: Verdict::Deny,
            output: None,
            reason: Some(denial.detail().to_string()),
            denial_code: Some(denial.code()),
            terminal_state: OperationTerminalState::Completed,
            receipt,
            execution_nonce: None,
        })
    }

    /// Build a Deny response for the pre-dispatch federation admission
    /// gate. By definition the named federation peer is NOT pinned fresh
    /// on this path, so we cannot run the federation cosign hook because it
    /// would attempt the same peer-freshness lookup that just failed. The
    /// v1 deny receipt is signed by the local kernel and persisted as
    /// evidence of the closed admission.
    pub(in crate::kernel) fn build_negotiation_failclosed_deny_response_with_metadata(
        &self,
        authority: ResponseAuthority<'_>,
        request: &ToolCallRequest,
        denial: &Denial,
        timestamp: u64,
        matched_grant_index: Option<usize>,
        extra_metadata: Option<serde_json::Value>,
    ) -> Result<ToolCallResponse, KernelError> {
        // Local record only: skip `record_chio_receipt_with_federation`
        // because that helper would re-run the freshness check we just
        // lost. The fail-closed deny is intentionally non-federated.
        self.build_local_v1_failclosed_deny_response_with_metadata(
            authority,
            request,
            (denial, "kernel.negotiation"),
            timestamp,
            matched_grant_index,
            extra_metadata,
        )
    }

    /// Build a Deny response for the emergency stop gate. The stopped-kernel
    /// path must not perform federation peer lookup or remote co-signing,
    /// because the kill switch is stronger than negotiation state and must
    /// always surface the emergency reason.
    pub(in crate::kernel) fn build_emergency_stop_deny_response_with_metadata(
        &self,
        authority: ResponseAuthority<'_>,
        request: &ToolCallRequest,
        denial: &Denial,
        timestamp: u64,
        matched_grant_index: Option<usize>,
        extra_metadata: Option<serde_json::Value>,
    ) -> Result<ToolCallResponse, KernelError> {
        // A stop denial is definite and precedes any effect, so the request
        // may be retried under the same id after resume.
        let mut metadata = match extra_metadata {
            Some(serde_json::Value::Object(object)) => object,
            _ => serde_json::Map::new(),
        };
        if let Some(runtime) = metadata
            .entry("chio_runtime")
            .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()))
            .as_object_mut()
        {
            runtime.insert(
                crate::kernel::runtime_field::RETRYABLE_AFTER_RESUME.into(),
                serde_json::Value::Bool(true),
            );
        }
        self.build_local_v1_failclosed_deny_response_with_metadata(
            authority,
            request,
            (denial, "kernel"),
            timestamp,
            matched_grant_index,
            Some(serde_json::Value::Object(metadata)),
        )
    }

    /// Persist a signed local deny receipt for an RSS/allocation load-shed.
    ///
    /// The shed is checked on the same pre-negotiation fast path as the
    /// emergency stop, which already records a signed deny receipt. Recording
    /// one here keeps overload denials inside the same receipt-totality audit
    /// trail every other admission decision has, and makes the `OverloadResource`
    /// actually appear in a receipt deny reason as `error.rs` documents. The
    /// caller still returns [`KernelError::Overloaded`] so the
    /// tower load-shed edge surfaces backpressure; this only records evidence and
    /// never changes the error. A receipt-persist failure is surfaced to the
    /// caller, which logs it without masking the shed decision (fail-closed).
    pub(in crate::kernel) fn record_overload_shed_deny_receipt(
        &self,
        authority: ResponseAuthority<'_>,
        request: &ToolCallRequest,
        resource: crate::OverloadResource,
        timestamp: u64,
        extra_metadata: Option<serde_json::Value>,
    ) -> Result<(), KernelError> {
        let denial = Denial::new(
            ClientDenialCode::Overloaded,
            format!("kernel shed load to stay within its memory budget (resource: {resource:?})"),
        );
        // Local, non-federated v1 deny receipt: the shed runs before receipt
        // negotiation and peer pinning, exactly like the emergency-stop path.
        let _response = self.build_local_v1_failclosed_deny_response_with_metadata(
            authority,
            request,
            (&denial, "kernel.overload"),
            timestamp,
            None,
            extra_metadata,
        )?;
        Ok(())
    }

    /// Build a Deny response for pre-dispatch receipt persistence admission.
    /// Federated dispatches require a durable local receipt store before any
    /// tool side effect, even when the negotiated receipt version is v1.
    pub(in crate::kernel) fn build_receipt_persistence_failclosed_deny_response_with_metadata(
        &self,
        authority: ResponseAuthority<'_>,
        request: &ToolCallRequest,
        denial: &Denial,
        timestamp: u64,
        matched_grant_index: Option<usize>,
        extra_metadata: Option<serde_json::Value>,
    ) -> Result<ToolCallResponse, KernelError> {
        self.build_local_v1_failclosed_deny_response_with_metadata(
            authority,
            request,
            (denial, "kernel.receipt_persistence"),
            timestamp,
            matched_grant_index,
            extra_metadata,
        )
    }

    /// Refusals before governed validation. After validation, pass the
    /// original admission to the payee-binding variant even without a payee.
    pub(in crate::kernel) fn build_deny_response_with_metadata(
        &self,
        authority: ResponseAuthority<'_>,
        request: &ToolCallRequest,
        denial: &Denial,
        timestamp: u64,
        matched_grant_index: Option<usize>,
        extra_metadata: RefusalReceiptMetadata,
    ) -> Result<ToolCallResponse, KernelError> {
        let prepared = self.prepare_deny_response_with_metadata(
            authority,
            request,
            denial,
            timestamp,
            matched_grant_index,
            extra_metadata,
        )?;
        self.publish_prepared_response(authority, request, prepared)
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Keep the existing explicit boundary parameters together; changing the owning API is separate from enforcing unsafe and panic rules."
    )]
    pub(in crate::kernel) fn build_deny_response_with_metadata_and_payee_binding(
        &self,
        authority: ResponseAuthority<'_>,
        request: &ToolCallRequest,
        denial: &Denial,
        timestamp: u64,
        matched_grant_index: Option<usize>,
        extra_metadata: RefusalReceiptMetadata,
        validated: Option<&ValidatedGovernedAdmission>,
    ) -> Result<ToolCallResponse, KernelError> {
        self.build_deny_response_with_recording(
            authority,
            request,
            denial,
            timestamp,
            matched_grant_index,
            extra_metadata,
            DenialApproval::Validated(validated),
            ReceiptRecordMode::WithFederation,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Runtime admission must retain both the original verification and the governed denial evidence."
    )]
    pub(in crate::kernel) fn build_runtime_admission_deny_response_with_metadata(
        &self,
        authority: ResponseAuthority<'_>,
        request: &ToolCallRequest,
        denial: &Denial,
        timestamp: u64,
        matched_grant_index: Option<usize>,
        extra_metadata: RefusalReceiptMetadata,
        validated: Option<&ValidatedGovernedAdmission>,
    ) -> Result<ToolCallResponse, KernelError> {
        self.build_deny_response_with_recording(
            authority,
            request,
            denial,
            timestamp,
            matched_grant_index,
            extra_metadata,
            DenialApproval::Validated(validated),
            ReceiptRecordMode::LocalOnly,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Keep the existing explicit boundary parameters together; changing the owning API is separate from enforcing unsafe and panic rules."
    )]
    fn build_deny_response_with_recording(
        &self,
        authority: ResponseAuthority<'_>,
        request: &ToolCallRequest,
        denial: &Denial,
        timestamp: u64,
        matched_grant_index: Option<usize>,
        extra_metadata: RefusalReceiptMetadata,
        approval: DenialApproval<'_>,
        record_mode: ReceiptRecordMode,
    ) -> Result<ToolCallResponse, KernelError> {
        let prepared = self.prepare_deny_response_with_recording(
            authority,
            request,
            denial,
            timestamp,
            matched_grant_index,
            extra_metadata,
            approval,
            record_mode,
        )?;
        self.publish_prepared_response(authority, request, prepared)
    }

    /// Prepare only a refusal that preceded governed validation.
    pub(in crate::kernel) fn prepare_deny_response_with_metadata(
        &self,
        authority: ResponseAuthority<'_>,
        request: &ToolCallRequest,
        denial: &Denial,
        timestamp: u64,
        matched_grant_index: Option<usize>,
        extra_metadata: RefusalReceiptMetadata,
    ) -> Result<PreparedResponse, KernelError> {
        self.prepare_deny_response_with_recording(
            authority,
            request,
            denial,
            timestamp,
            matched_grant_index,
            extra_metadata,
            DenialApproval::Unverified,
            ReceiptRecordMode::WithFederation,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Preparation preserves the existing response input contract."
    )]
    pub(in crate::kernel) fn prepare_deny_response_with_metadata_and_payee_binding(
        &self,
        authority: ResponseAuthority<'_>,
        request: &ToolCallRequest,
        denial: &Denial,
        timestamp: u64,
        matched_grant_index: Option<usize>,
        extra_metadata: RefusalReceiptMetadata,
        validated: Option<&ValidatedGovernedAdmission>,
    ) -> Result<PreparedResponse, KernelError> {
        self.prepare_deny_response_with_recording(
            authority,
            request,
            denial,
            timestamp,
            matched_grant_index,
            extra_metadata,
            DenialApproval::Validated(validated),
            ReceiptRecordMode::WithFederation,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Preparation preserves the existing response input contract."
    )]
    fn prepare_deny_response_with_recording(
        &self,
        authority: ResponseAuthority<'_>,
        request: &ToolCallRequest,
        denial: &Denial,
        timestamp: u64,
        matched_grant_index: Option<usize>,
        extra_metadata: RefusalReceiptMetadata,
        approval: DenialApproval<'_>,
        record_mode: ReceiptRecordMode,
    ) -> Result<PreparedResponse, KernelError> {
        // Governed approval can fail after the capability has already verified.
        // Keep that subject even when no governed evidence can be projected.
        let verified =
            if matched_grant_index.is_some() || matches!(approval, DenialApproval::Validated(_)) {
                Some(authority.require_verified(request)?)
            } else {
                authority.verified(request)?
            };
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
        let request_metadata = approval.project(request, |proof, payee| {
            request_receipt_metadata_with_payee_binding(
                request,
                self.attestation_trust_policy.as_ref(),
                timestamp,
                extra_metadata.as_ref(),
                payee,
                proof,
            )
        })?;

        let receipt = self.build_and_sign_receipt(
            authority.snapshot(),
            verified,
            ReceiptParams {
                request_id: Some(&request.request_id),
                capability_id: &cap.id,
                subject: verified.map(|capability| capability.subject()),
                tool_name: &request.tool_name,
                server_id: &request.server_id,
                decision: Decision::Deny {
                    reason: denial.detail().to_string(),
                    guard: "kernel".to_string(),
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
                denial_code: Some(denial.code()),
                terminal_state: OperationTerminalState::Completed,
                receipt,
                execution_nonce: None,
            },
            record_mode,
        ))
    }
}
