use super::*;
use crate::admission_operation::RetainedToolAdmissionRequestV1;
use crate::kernel::authorities::{FrozenSignerIdentityV1, KernelAuthoritySnapshot};
use crate::receipt_support::{
    receipt_attribution_metadata, request_receipt_metadata_with_payee_binding,
};
use chio_core_types::crypto::{AuthorityRole, RoleKeyResolver};
use chio_kernel_core::VerifiedCapability;

#[path = "refusal/authority.rs"]
mod authority;

use authority::DurableApproval;
pub(super) use authority::RefusalAuthority;

pub(crate) struct DurableRefusalResponse<'a> {
    /// Original authenticated admission only. A retained public key cannot
    /// restore either the selected signer or the verified capability.
    pub(crate) original_signing: (&'a KernelAuthoritySnapshot, &'a VerifiedCapability),
    pub(crate) denial: &'a Denial,
    pub(crate) cancelled: bool,
    pub(crate) matched_grant_index: Option<usize>,
    pub(crate) metadata: Option<serde_json::Value>,
    /// Original attempt before one-shot credentials were stripped for retention.
    pub(crate) original_request: &'a ToolCallRequest,
    pub(crate) governed_admission: Option<&'a ValidatedGovernedAdmission>,
}

pub(super) struct RefusalSigning<'a> {
    identity: FrozenSignerIdentityV1,
    pub(super) gate: RefusalAuthority<'a>,
}

pub(super) enum ApprovalPurpose {
    Return,
    Refusal,
}

/// Retained participants constrain the original proof but cannot supply it.
pub(super) fn durable_approval_evidence<'a>(
    kernel: &ChioKernel,
    purpose: ApprovalPurpose,
    operation: &AdmissionOperationV1,
    original: &RetainedToolAdmissionRequestV1,
    request: &'a ToolCallRequest,
    governed: Option<&'a ValidatedGovernedAdmission>,
) -> Result<DurableApproval<'a>, KernelError> {
    use crate::runtime::ApprovalArtifactEvidence;
    let mismatch = || {
        KernelError::DurableAdmission(
            "terminal refusal approval evidence differs from the retained operation".into(),
        )
    };
    // Check proposal, requirement and digest completeness without renewing policy.
    operation.validate().map_err(|_| mismatch())?;
    let evidence = match (purpose, governed) {
        (ApprovalPurpose::Return, admission) => {
            ValidatedGovernedAdmission::receipt_approval_evidence(admission, request)?
        }
        (ApprovalPurpose::Refusal, Some(admission)) => admission.approval_evidence(request)?,
        (ApprovalPurpose::Refusal, None) => {
            if request
                .approval_artifact_digest(None)
                .map_err(|_| mismatch())?
                .is_some()
            {
                return Err(mismatch());
            }
            None
        }
    };
    let proposal = operation.threshold_proposal_hash();
    let set = operation.approval_set_hash();
    let parked = operation.threshold_proposal();
    let required = operation.binding().participant_requirements().approval;
    if !required && (evidence.is_some() || proposal.is_some() || set.is_some()) {
        return Err(mismatch());
    }
    let awaiting = operation.state() == AdmissionOperationState::ApprovalRequired && set.is_none();
    let mut threshold = None;
    if let Some(ApprovalArtifactEvidence::Threshold { retained, .. }) = &evidence {
        // Refusing an expired attempt is not a new use of its votes. A
        // return is followed by the live, fenced dispatch check.
        let (authority, _) = kernel
            .require_original_threshold_set(
                operation,
                AdmissionAuthorityUse::Fresh,
                retained,
                request,
                None,
            )
            .map_err(|_| mismatch())?;
        threshold = Some(authority);
    }
    if let Some(pending) = parked {
        match &evidence {
            Some(ApprovalArtifactEvidence::Threshold {
                retained,
                expected_policy_authority,
                keys,
            }) => {
                if pending.body() != retained.proposal().body()
                    || operation.threshold_approval_requirement() != Some(retained.requirement())
                    || !pending
                        .verify_signature(expected_policy_authority, *keys)
                        .map_err(|_| mismatch())?
                {
                    return Err(mismatch());
                }
            }
            // A pre-budget denial may describe this attempt's singular
            // approval. It never projects the parked challenge as a grant.
            _ if awaiting => {
                threshold = Some(
                    kernel
                        .require_original_cumulative_issuance(
                            operation,
                            pending,
                            operation
                                .threshold_approval_requirement()
                                .ok_or_else(mismatch)?,
                        )
                        .map_err(|_| mismatch())?,
                );
            }
            _ => return Err(mismatch()),
        }
    }
    if operation.governed_approval_ledger_digest().is_some()
        && !matches!(&evidence, Some(ApprovalArtifactEvidence::Singular { .. }))
    {
        return Err(mismatch());
    }
    if matches!(&evidence, Some(ApprovalArtifactEvidence::Threshold { .. }))
        && set.is_none()
        && matches!(
            operation.state(),
            AdmissionOperationState::CapturePending
                | AdmissionOperationState::DispatchCommitted
                | AdmissionOperationState::ApprovalReserved
                | AdmissionOperationState::ReadyToDispatch
        )
    {
        return Err(mismatch());
    }
    let reservation = governed.and_then(|value| value.approval_reservation.as_ref());
    match (proposal, set, reservation) {
        (Some(proposal), Some(set), Some(verified))
            if proposal.as_str() == verified.threshold_proposal_hash
                && set.as_str() == verified.approval_set_hash => {}
        (Some(_), None, _) if parked.is_some() && awaiting => {}
        (Some(proposal), None, Some(verified))
            if parked.is_some()
                && operation.state() == AdmissionOperationState::BudgetAuthorized
                && proposal.as_str() == verified.threshold_proposal_hash => {}
        (None, None, None) if required => {
            // Cumulative grants also mark the participant below threshold.
            if !request
                .capability
                .scope
                .grants
                .iter()
                .enumerate()
                .any(|(index, grant)| {
                    original.retained_matching_grant(index).is_some()
                        && grant.constraints.iter().any(|constraint| {
                            matches!(
                                constraint,
                                Constraint::RequireCumulativeApprovalAbove { .. }
                            )
                        })
                })
            {
                return Err(mismatch());
            }
        }
        (None, None, _) => {}
        _ => return Err(mismatch()),
    }
    Ok(DurableApproval {
        request,
        evidence,
        threshold,
    })
}

impl ChioKernel {
    pub(crate) fn compensate_durable_admission_before_dispatch(
        &self,
        operation: &AdmissionOperationV1,
        verifier_policy: serde_json::Value,
        trusted_now_unix_ms: u64,
        confirmed_payment_unwind: Option<&PreDispatchPaymentUnwindEvidence>,
        response: DurableRefusalResponse<'_>,
    ) -> Result<ToolCallResponse, KernelError> {
        let runtime = self.durable_runtime()?;
        let mutation_guard = runtime.lock_mutations()?;
        let trusted_now_unix_ms = runtime.refresh_trusted_time(trusted_now_unix_ms)?;
        let current = runtime
            .store
            .load_by_operation_id(operation.binding().operation_id())
            .map_err(durable_store_error)?
            .ok_or_else(|| {
                KernelError::DurableAdmission(
                    "pre-dispatch admission disappeared during compensation".to_owned(),
                )
            })?;
        if &current != operation
            || current.state().is_terminal()
            || current.dispatch_commit().is_some()
        {
            return Err(KernelError::DurableAdmission(
                "pre-dispatch compensation operation changed".to_owned(),
            ));
        }
        let authority =
            runtime.original_authority(current.binding(), AdmissionAuthorityUse::Fresh)?;
        let original = self.terminal_refusal_original(&current, trusted_now_unix_ms)?;
        let mut signing =
            self.require_refusal_signing(&current, &original, &response, &authority)?;
        let mut mutation_lock =
            ExternalCallLock::new(runtime, mutation_guard, &current, trusted_now_unix_ms)?;
        signing.gate.refresh()?;
        let lease = self.claim_admission_recovery(&current, trusted_now_unix_ms)?;
        // Runtime replay custody must be physically released before any
        // compensation can assert no effect or unwind a monetary participant.
        signing.gate.refresh()?;
        self.release_retained_runtime_participants(&current, &lease, trusted_now_unix_ms)?;
        signing.gate.refresh()?;
        self.release_retained_governed_approval(&current, &lease, trusted_now_unix_ms)?;
        signing.gate.refresh()?;
        self.release_retained_dpop(&current, &lease, trusted_now_unix_ms)?;
        let context = AdmissionProjectionContext {
            operation_id: current.binding().operation_id().clone(),
            request_id: current.binding().request_id().clone(),
            expected_operation_version: current.version(),
            trusted_time_unix_ms: trusted_now_unix_ms,
            coordinator_lease_id: lease.coordinator_lease_id().clone(),
            coordinator_lease_epoch: lease.coordinator_lease_epoch(),
            store_fence: runtime.fence.clone(),
        };
        if confirmed_payment_unwind.is_none() {
            signing.gate.refresh()?;
        }
        self.compensate_retained_payment(
            payment_compensation::DurablePaymentCompensationInput {
                operation: &current,
                runtime,
                lease: &lease,
                context: &context,
                verifier_policy: &verifier_policy,
                confirmed_unwind: confirmed_payment_unwind,
            },
            &mut mutation_lock,
        )?;
        // Any paid or indeterminate result belongs in the payment journal
        // before a changed authority can stop subsequent cleanup.
        signing.gate.refresh()?;
        self.release_finding_pool_claim_before_dispatch(
            current.binding().operation_id().as_str(),
            trusted_now_unix_ms,
        )
        .map_err(|error| {
            KernelError::DurableAdmission(format!(
                "pre-dispatch finding pool claim release failed: {error}"
            ))
        })?;
        // Every budget the operation still holds is internal until dispatch
        // commits. Both the executable hold and an owned preflight hold must be
        // physically reversed before the terminal projection can claim no effect.
        signing.gate.refresh()?;
        self.release_retained_executable_hold(&current, &mut signing.gate)?;
        signing.gate.refresh()?;
        if let Some(preflight) = self.load_durable_nonce_preflight(&current, trusted_now_unix_ms)? {
            signing.gate.refresh()?;
            self.release_durable_nonce_preflight_hold(&current, &preflight)?;
        }
        signing.gate.refresh()?;
        let (response, receipt) = mutation_lock.call_unlocked(&current, &lease, || {
            self.prepare_durable_refusal(
                &current,
                &original,
                &context,
                AdmissionOperationState::CompensatedBeforeDispatch,
                response,
                &mut signing,
            )
        })??;
        let projection = verified_released_pre_dispatch_compensation_projection(
            &current,
            context,
            verifier_policy,
            receipt,
            &authority,
        )?;
        signing.gate.refresh()?;
        let terminal = runtime
            .store
            .commit_admission_projection(&projection)
            .map_err(|error| KernelError::DurableAdmission(error.to_string()))?;
        if terminal.operation_id != *current.binding().operation_id()
            || terminal.state != AdmissionOperationState::CompensatedBeforeDispatch
        {
            return Err(KernelError::DurableAdmission(
                "pre-dispatch compensation committed a different terminal operation".to_owned(),
            ));
        }
        drop(mutation_lock);
        let request = original.request_for_revalidation();
        let federation = self.receipt_federation_admission_for_request(
            &request.request_id,
            request.federated_origin_kernel_id.as_deref(),
        );
        self.deliver_durable_refusal(request, response, federation.as_ref(), &mut signing.gate)
    }

    pub(super) fn terminal_refusal_original(
        &self,
        operation: &AdmissionOperationV1,
        trusted_now_unix_ms: u64,
    ) -> Result<RetainedToolAdmissionRequestV1, KernelError> {
        let runtime = self.durable_runtime()?;
        let (stored, original) = runtime
            .store
            .load_retained_tool_request(
                operation.binding().operation_id(),
                &runtime.fence,
                trusted_now_unix_ms,
            )
            .map_err(durable_store_error)?
            .ok_or_else(|| {
                KernelError::DurableAdmission("terminal refusal original request is absent".into())
            })?;
        if stored != *operation {
            return Err(KernelError::DurableAdmission(
                "terminal refusal original operation changed".into(),
            ));
        }
        original
            .validate_binding(operation.binding())
            .map_err(durable_store_error)?;
        Ok(original)
    }

    // A cleanup observation and a terminal refusal have the same original
    // custody requirements. Only a refusal can consume the approval route.
    fn require_original_signing_material(
        &self,
        operation: &AdmissionOperationV1,
        original: &RetainedToolAdmissionRequestV1,
        request_material: &ToolCallRequest,
        signing: (&KernelAuthoritySnapshot, &VerifiedCapability),
        authority: &OriginalAdmissionAuthority,
    ) -> Result<FrozenSignerIdentityV1, KernelError> {
        authority
            .require_binding(operation.binding(), AdmissionAuthorityUse::Fresh)
            .map_err(durable_store_error)?;
        original
            .validate_binding(operation.binding())
            .map_err(durable_store_error)?;
        let (snapshot, admitted) = signing;
        let pinned = authority.receipt_key();
        let frozen = snapshot
            .authorities()
            .freeze(AuthorityRole::Receipt)
            .map_err(|_| DurableAdmissionRuntime::authority_mismatch())?;
        if original.frozen_receipt_signing_identity() != &frozen
            || frozen.key_id() != pinned.id()
            || snapshot
                .resolve(AuthorityRole::Receipt, &frozen.key_id())
                .is_none_or(|key| key.id() != pinned.id() || key.as_bytes() != pinned.as_bytes())
            || snapshot.dispatch_key().as_bytes() != authority.dispatch_key().as_bytes()
            || snapshot.dispatch_key().as_bytes()
                != self.durable_runtime()?.installed_dispatch.as_bytes()
            || snapshot.dispatch_key() != authority.dispatch_key()
            || snapshot.dispatch_key() != &self.durable_runtime()?.installed_dispatch
            || snapshot.dispatch_id() == pinned.id()
        {
            return Err(DurableAdmissionRuntime::authority_mismatch());
        }
        let request = original.request_for_revalidation();
        if !admitted.matches_verified_token_body(&request.capability) {
            return Err(DurableAdmissionRuntime::authority_mismatch());
        }
        original
            .validate_request_material(request_material)
            .map_err(durable_store_error)?;
        Ok(frozen)
    }

    /// A drop may race compensation. Require the retained request under
    /// the active fence and the exact operation the guard was given.
    pub(in crate::kernel) fn require_cleanup_original(
        &self,
        operation: &AdmissionOperationV1,
        request: &ToolCallRequest,
        signing: (&KernelAuthoritySnapshot, &VerifiedCapability),
        grant_index: usize,
        context: Option<&crate::SecurityInvocationContext>,
        now_unix_ms: u64,
    ) -> Result<FrozenSignerIdentityV1, KernelError> {
        let authority = self
            .durable_runtime()?
            .original_authority(operation.binding(), AdmissionAuthorityUse::Fresh)?;
        let original = self.terminal_refusal_original(operation, now_unix_ms)?;
        let same_context = original.security_binding().map_or_else(
            || context.is_none(),
            |binding| binding.matches_context(context),
        );
        if !same_context || original.retained_matching_grant(grant_index).is_none() {
            return Err(DurableAdmissionRuntime::authority_mismatch());
        }
        self.require_original_signing_material(operation, &original, request, signing, &authority)
    }

    /// Keep the exact admission, attempt and route through cleanup, signing
    /// outside the lock and delivery. Recheck before each following effect.
    pub(super) fn require_refusal_signing<'a>(
        &'a self,
        operation: &'a AdmissionOperationV1,
        original: &RetainedToolAdmissionRequestV1,
        response: &DurableRefusalResponse<'a>,
        authority: &'a OriginalAdmissionAuthority,
    ) -> Result<RefusalSigning<'a>, KernelError> {
        let frozen = self.require_original_signing_material(
            operation,
            original,
            response.original_request,
            response.original_signing,
            authority,
        )?;
        let approval = durable_approval_evidence(
            self,
            ApprovalPurpose::Refusal,
            operation,
            original,
            response.original_request,
            response.governed_admission,
        )?;
        Ok(RefusalSigning {
            identity: frozen,
            gate: RefusalAuthority::new(self, operation, authority, approval),
        })
    }

    pub(super) fn prepare_durable_refusal(
        &self,
        operation: &AdmissionOperationV1,
        original: &RetainedToolAdmissionRequestV1,
        context: &AdmissionProjectionContext,
        state: AdmissionOperationState,
        mut response: DurableRefusalResponse<'_>,
        signing: &mut RefusalSigning<'_>,
    ) -> Result<(ToolCallResponse, VerifiedAdmissionReceipt), KernelError> {
        signing.gate.refresh()?;
        let original_authority = signing.gate.original;
        let checked =
            self.require_refusal_signing(operation, original, &response, original_authority)?;
        if checked.identity != signing.identity
            || checked.gate.approval.route() != signing.gate.approval.route()
        {
            return Err(DurableAdmissionRuntime::authority_mismatch());
        }
        let approval = &checked.gate.approval;
        let (snapshot, admitted) = response.original_signing;
        let request = original.request_for_revalidation();
        if state == AdmissionOperationState::CompensatedBeforeDispatch {
            if let Some(financial) = response
                .metadata
                .as_mut()
                .and_then(|metadata| metadata.get_mut("financial"))
                .and_then(serde_json::Value::as_object_mut)
            {
                let index = financial
                    .get("grant_index")
                    .and_then(serde_json::Value::as_u64)
                    .and_then(|index| usize::try_from(index).ok())
                    .ok_or_else(|| {
                        KernelError::DurableAdmission(
                            "terminal refusal financial grant is invalid".into(),
                        )
                    })?;
                let grant = original.retained_matching_grant(index).ok_or_else(|| {
                    KernelError::DurableAdmission(
                        "terminal refusal financial grant is not retained".into(),
                    )
                })?;
                let committed = self
                    .with_budget_store(|store| Ok(store.get_usage(&request.capability.id, index)?))?
                    .map(|usage| usage.committed_cost_units())
                    .transpose()?
                    .unwrap_or(0);
                let remaining = financial_budget_remaining(
                    grant.max_total_cost.as_ref().map(|amount| amount.units),
                    committed,
                )?;
                financial.insert("budget_remaining".into(), serde_json::json!(remaining));
            }
        }
        let compensation_status = match state {
            AdmissionOperationState::CompensatedBeforeDispatch => {
                AdmissionCompensationStatus::CompensatedBeforeDispatch
            }
            AdmissionOperationState::OutcomeUnknownAfterDispatch => {
                AdmissionCompensationStatus::NotCompensated
            }
            _ => {
                return Err(KernelError::DurableAdmission(
                    "invalid terminal refusal state".into(),
                ))
            }
        };
        let metadata = AdmissionReceiptMetadataV1 {
            schema: AdmissionReceiptSchema::V1,
            operation_id: context.operation_id.clone(),
            request_id: context.request_id.clone(),
            request_namespace_digest: operation.binding().request_namespace_digest().clone(),
            request_binding_hash: operation.binding().request_binding_hash().clone(),
            projected_operation_version: operation.version().checked_add(1).ok_or_else(|| {
                KernelError::DurableAdmission("operation version overflowed".into())
            })?,
            projected_state: state,
            projected_dispatch_state: AdmissionDispatchState::Terminal,
            trusted_time_unix_ms: context.trusted_time_unix_ms,
            coordinator_lease_id: context.coordinator_lease_id.clone(),
            coordinator_lease_epoch: context.coordinator_lease_epoch,
            store_fence: context.store_fence.clone(),
            retained_dispatch_commit: operation.dispatch_commit().cloned(),
            compensation_status,
            tool_outcome_id: None,
            tool_outcome_version: None,
        };
        let timestamp = context.trusted_time_unix_ms / 1_000;
        // After dispatch, attempt-scoped launch evidence names the attempt
        // that committed dispatch rather than the one that admitted the call.
        let admitted_metadata =
            original
                .admitted_receipt_metadata()
                .cloned()
                .map(|mut admitted| {
                    if let Some(commit) = operation.dispatch_commit() {
                        commit.dispatch_launch.apply_to(&mut admitted);
                    }
                    admitted
                });
        let client_denial = Some(serde_json::json!({
            "chio_kernel": { CLIENT_DENIAL_CODE_FIELD: response.denial.code().code() }
        }));
        let extra = merge_metadata_objects(
            admitted_metadata.map(serde_json::Value::Object),
            merge_metadata_objects(
                merge_metadata_objects(response.metadata, client_denial),
                Some(serde_json::json!({ ADMISSION_RECEIPT_METADATA_KEY: metadata })),
            ),
        );
        let request_metadata = request_receipt_metadata_with_payee_binding(
            response.original_request,
            self.attestation_trust_policy.as_ref(),
            timestamp,
            extra.as_ref(),
            response
                .governed_admission
                .and_then(|admission| admission.verified_payee_binding.as_ref()),
            crate::receipt_support::ReceiptApprovalEvidence::Authenticated(approval.as_ref()),
        )?;
        let metadata = RefusalReceiptMetadata::new(
            merge_metadata_objects(
                merge_metadata_objects(request_metadata, extra),
                receipt_attribution_metadata(&request.capability, response.matched_grant_index)?,
            ),
            IdentityDisposition::Terminal,
        )
        .into_signed_metadata(operation.binding().request_namespace_digest());
        let decision = if response.cancelled {
            Decision::Cancelled {
                reason: response.denial.detail().into(),
            }
        } else {
            Decision::Deny {
                reason: response.denial.detail().into(),
                guard: "kernel".into(),
            }
        };
        let action = ToolCallAction::from_parameters(request.arguments.clone())
            .map_err(chio_core::canonical::UntrustedJsonError::Canonicalization)?;
        let content = receipt_content_for_output(None, None)?;
        let binding = operation.binding().to_persisted();
        let tenant = (binding.authenticated_tenant_id.as_str() != LOCAL_SYSTEM_TENANT_ID)
            .then(|| binding.authenticated_tenant_id.as_str().to_owned());
        let _request_tenant =
            self.scope_receipt_tenant_id_for_request(&request.request_id, tenant.clone());
        let _tenant = scope_receipt_tenant_id(tenant.clone());
        signing.gate.refresh()?;
        let receipt = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.build_and_sign_receipt_for_identity(
                snapshot,
                Some(admitted),
                ReceiptParams {
                    subject: Some(admitted.subject()),
                    request_id: Some(&request.request_id),
                    capability_id: &request.capability.id,
                    tool_name: &request.tool_name,
                    server_id: &request.server_id,
                    decision: decision.clone(),
                    action,
                    content_hash: content.content_hash,
                    canonical_content: content.canonical_content,
                    metadata,
                    timestamp,
                    trust_level: chio_core::receipt::kinds::TrustLevel::default(),
                    tenant_id: tenant,
                },
                &signing.identity,
                operation.binding().operation_id(),
            )
        }))
        .map_err(|_| {
            KernelError::ReceiptSigningFailed("terminal refusal signer panicked".into())
        })??;
        let verified = VerifiedAdmissionReceipt::from_kernel_verified_refusal(
            receipt.clone(),
            original_authority,
            &decision,
            &request.server_id,
            &request.tool_name,
            operation,
            context,
            state,
        )?;
        Ok((
            refusal_response(request, receipt, response.denial.code())?,
            verified,
        ))
    }

    pub(super) fn deliver_durable_refusal(
        &self,
        request: &ToolCallRequest,
        response: ToolCallResponse,
        federation: Option<&ReceiptFederationAdmission>,
        gate: &mut RefusalAuthority<'_>,
    ) -> Result<ToolCallResponse, KernelError> {
        crate::kernel::security_dispatch::receipt_delivery(
            &response.receipt.id,
            ReceiptDeliveryStep::Trace,
            || {
                gate.refresh()?;
                self.materialize_durable_admission_receipt(&response.receipt)?;
                gate.refresh()?;
                self.mirror_durable_admission_receipt(&response.receipt)?;
                gate.refresh()
            },
        )?;
        if request.federated_origin_kernel_id.is_some() {
            crate::kernel::security_dispatch::receipt_delivery(
                &response.receipt.id,
                ReceiptDeliveryStep::Federation,
                || {
                    gate.refresh()?;
                    if self.terminal_refusal_federation_artifacts_complete(&response.receipt)? {
                        gate.refresh()?;
                        return Ok(());
                    }
                    let missing = || {
                        KernelError::Internal(
                            "terminal refusal original federation treaty is absent".into(),
                        )
                    };
                    let admission = federation.ok_or_else(missing)?;
                    let dispatched = response
                        .receipt
                        .metadata
                        .as_ref()
                        .and_then(|metadata| {
                            metadata.pointer("/admission_operation/retained_dispatch_commit")
                        })
                        .is_some_and(|dispatch| !dispatch.is_null());
                    if dispatched && admission.verified_treaty_material.is_none() {
                        return Err(missing());
                    }
                    gate.refresh()?;
                    self.apply_federation_cosign(
                        gate.federation_authority()?,
                        request,
                        &response.receipt,
                        Some(admission),
                    )?;
                    gate.refresh()
                },
            )?;
        }
        Ok(response)
    }

    fn terminal_refusal_federation_artifacts_complete(
        &self,
        receipt: &ChioReceipt,
    ) -> Result<bool, KernelError> {
        let now = self.trusted_now_millis()?.as_secs();
        let unavailable = || {
            KernelError::Internal(
                "terminal refusal federation artifact cache is unavailable".into(),
            )
        };
        let mut dsse = self
            .federation_dsse_envelopes
            .lock()
            .map_err(|_| unavailable())?
            .get(&receipt.id, now)
            .cloned();
        if dsse.is_none() {
            if let Some(store) = self.federation_artifact_store.as_ref() {
                dsse = store.get_dsse(&receipt.id)?;
            }
        }
        let Some(dsse) = dsse else {
            return Ok(false);
        };
        let attests = dsse
            .attests_receipt(receipt)
            .map_err(|error| KernelError::ReceiptSigningFailed(error.to_string()))?;
        if !attests {
            return Err(KernelError::Internal(
                "terminal refusal federation artifact conflicts with its receipt".into(),
            ));
        }
        Ok(true)
    }

    pub(super) fn replay_durable_refusal(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        verified: &VerifiedCapability,
        admission: &DurableToolAdmission,
        request: &ToolCallRequest,
    ) -> Result<ToolCallResponse, KernelError> {
        let operation = admission.operation();
        if !matches!(
            operation.state(),
            AdmissionOperationState::CompensatedBeforeDispatch
                | AdmissionOperationState::OutcomeUnknownAfterDispatch
        ) {
            return Err(KernelError::DurableAdmission(
                "invalid terminal refusal state".into(),
            ));
        }
        let runtime = self.durable_runtime()?;
        let historical = runtime.terminal_authority(
            snapshot,
            verified,
            admission,
            request,
            AdmissionAuthorityUse::Historical,
        )?;
        let mutation_guard = runtime.lock_mutations()?;
        let now = runtime.refresh_trusted_time(0)?;
        let original = self.terminal_refusal_original(operation, now)?;
        original
            .validate_request_material(request)
            .map_err(durable_store_error)?;
        let receipt_id = match operation.terminal_replay() {
            Some(AdmissionTerminalReplay::Receipt { receipt_id, .. }) => receipt_id,
            _ => {
                return Err(KernelError::DurableAdmission(
                    "terminal refusal receipt is absent".into(),
                ))
            }
        };
        let receipt = runtime
            .store
            .load_chio_receipt(receipt_id.as_str())?
            .ok_or_else(|| {
                KernelError::DurableAdmission("terminal refusal receipt is absent".into())
            })?;
        if runtime
            .outcome_store
            .lookup_by_operation(operation.binding().operation_id())
            .map_err(durable_outcome_store_error)?
            .is_some()
        {
            return Err(KernelError::DurableAdmission(
                "terminal refusal conflicts with a durable tool outcome".into(),
            ));
        }
        drop(mutation_guard);
        let mismatch = || {
            KernelError::DurableAdmission(
                "terminal refusal receipt conflicts with its admission".into(),
            )
        };
        let metadata: AdmissionReceiptMetadataV1 = serde_json::from_value(
            receipt
                .metadata
                .as_ref()
                .and_then(|value| value.get(ADMISSION_RECEIPT_METADATA_KEY))
                .cloned()
                .ok_or_else(mismatch)?,
        )
        .map_err(|_| mismatch())?;
        let binding = operation.binding().to_persisted();
        let tenant = (binding.authenticated_tenant_id.as_str() != LOCAL_SYSTEM_TENANT_ID)
            .then_some(binding.authenticated_tenant_id.as_str());
        let action = ToolCallAction::from_parameters(request.arguments.clone())
            .map_err(chio_core::canonical::UntrustedJsonError::Canonicalization)?;
        let pinned = historical.receipt_key();
        let compensation =
            if operation.state() == AdmissionOperationState::CompensatedBeforeDispatch {
                AdmissionCompensationStatus::CompensatedBeforeDispatch
            } else {
                AdmissionCompensationStatus::NotCompensated
            };
        if receipt.id != receipt_id.as_str()
            || !original
                .frozen_receipt_signing_identity()
                .matches_receipt_key(pinned)
            || receipt.signer != pinned.id()
            || receipt.subject != Some(verified.subject())
            || receipt.capability_id != request.capability.id
            || receipt.tool_server != request.server_id
            || receipt.tool_name != request.tool_name
            || canonical_json_bytes(&receipt.action)
                .map_err(chio_core::canonical::UntrustedJsonError::Canonicalization)?
                != canonical_json_bytes(&action)
                    .map_err(chio_core::canonical::UntrustedJsonError::Canonicalization)?
            || receipt.policy_hash != operation.binding().policy_hash().as_str()
            || receipt.tenant_id.as_deref() != tenant
            || receipt.content_hash != receipt_content_for_output(None, None)?.content_hash
            || receipt.timestamp != metadata.trusted_time_unix_ms / 1_000
            || metadata.operation_id != *operation.binding().operation_id()
            || metadata.request_id != *operation.binding().request_id()
            || metadata.request_namespace_digest != *operation.binding().request_namespace_digest()
            || metadata.request_binding_hash != *operation.binding().request_binding_hash()
            || metadata.projected_operation_version != operation.version()
            || metadata.projected_state != operation.state()
            || metadata.projected_dispatch_state != operation.dispatch_state()
            || metadata.coordinator_lease_epoch != operation.coordinator_lease_epoch()
            || metadata.retained_dispatch_commit.as_ref() != operation.dispatch_commit()
            || metadata.compensation_status != compensation
            || metadata.tool_outcome_id.is_some()
            || metadata.tool_outcome_version.is_some()
            || metadata.trusted_time_unix_ms == 0
            || metadata.store_fence.store_uuid != runtime.fence.store_uuid
            || metadata.store_fence.owner_epoch > runtime.fence.owner_epoch
            || receipt
                .metadata
                .as_ref()
                .and_then(|value| value.get("chio_runtime"))
                .and_then(|runtime| runtime.get(crate::kernel::runtime_field::IDENTITY_DISPOSITION))
                .and_then(serde_json::Value::as_str)
                != Some("terminal")
            || receipt
                .metadata
                .as_ref()
                .and_then(|value| value.pointer("/receipt_context/request_namespace_digest"))
                .and_then(serde_json::Value::as_str)
                != Some(operation.binding().request_namespace_digest().as_str())
        {
            return Err(mismatch());
        }
        if !receipt
            .verify_signature(pinned)
            .map_err(KernelError::ReceiptVerificationFailed)?
        {
            return Err(mismatch());
        }
        let signed_code = receipt
            .metadata
            .as_ref()
            .and_then(|value| value.get("chio_kernel"))
            .and_then(|kernel| kernel.get(CLIENT_DENIAL_CODE_FIELD));
        let code = match (receipt.decision.as_ref(), signed_code) {
            (Some(Decision::Deny { .. } | Decision::Cancelled { .. }), Some(code)) => code
                .as_str()
                .and_then(ClientDenialCode::from_code)
                .ok_or_else(mismatch)?,
            _ => return Err(mismatch()),
        };
        crate::receipt_store::verify_retained_terminal_receipt(
            runtime.store.as_ref(),
            admission.operation(),
            &runtime.fence,
            &receipt,
        )?;
        // Delivery can append the receipt or enqueue a settlement observation.
        // Historical verification alone cannot authorize those effects.
        self.deliver_replayed_refusal(
            operation,
            &original,
            &historical,
            request,
            refusal_response(request, receipt, code)?,
        )
    }
}

const CLIENT_DENIAL_CODE_FIELD: &str = "client_denial_code";

fn refusal_response(
    request: &ToolCallRequest,
    receipt: ChioReceipt,
    code: ClientDenialCode,
) -> Result<ToolCallResponse, KernelError> {
    let (reason, terminal_state, denial_code) = match receipt.decision.as_ref() {
        Some(Decision::Deny { reason, guard }) if guard == "kernel" => (
            reason.clone(),
            OperationTerminalState::Completed,
            Some(code),
        ),
        Some(Decision::Cancelled { reason }) => (
            reason.clone(),
            OperationTerminalState::Cancelled {
                reason: reason.clone(),
            },
            Some(code),
        ),
        _ => {
            return Err(KernelError::DurableAdmission(
                "terminal refusal receipt has no refusal decision".into(),
            ))
        }
    };
    Ok(ToolCallResponse {
        request_id: request.request_id.clone(),
        verdict: Verdict::Deny,
        output: None,
        reason: Some(reason),
        denial_code,
        terminal_state,
        receipt,
        execution_nonce: None,
    })
}
