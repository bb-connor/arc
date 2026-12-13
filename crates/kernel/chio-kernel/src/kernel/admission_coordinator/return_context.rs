//! Admission facts are fixed before dispatch; return observations remain separate.

use super::*;
use crate::admission_operation::RetainedToolAdmissionRequestV1;
use crate::kernel::authorities::KernelAuthoritySnapshot;
use crate::kernel::delivery_contract;
use chio_kernel_core::VerifiedCapability;

#[path = "return_context/caller.rs"]
mod caller;
pub use caller::OriginalCallerReconciliation;

#[path = "return_context/participants.rs"]
mod participants;
use participants::FrozenDispatchParticipants;

/// A local freeze rejection proves that no dispatch commit was attempted.
/// Errors from the store path do not provide that evidence and retain custody.
#[derive(Debug, thiserror::Error)]
pub(crate) enum DurableDispatchCommitError {
    #[error(transparent)]
    RejectedBeforeCommit(KernelError),
    #[error(transparent)]
    CommitUnconfirmed(KernelError),
}

/// Kernel-owned frozen return material. This is one component of the complete
/// caller snapshot, not an execution permit or a durable custody certificate.
/// Its request-material digest deliberately excludes transient credentials.
pub(crate) struct DurableToolReturnContext {
    operation_id: crate::admission_operation::AdmissionOperationId,
    request_binding_hash: AdmissionDigest,
    request_id: String,
    request_material_digest: AdmissionDigest,
    pub(super) matched_grant_index: usize,
    pub(super) stream_limits: InvocationStreamLimitsV1,
    admitted_metadata: Option<serde_json::Value>,
    purchase_replay_metadata: Option<serde_json::Value>,
    recovery_replay_metadata: Option<serde_json::Value>,
    pub(super) pre_invocation_guard_output: crate::kernel::PreInvocationGuardOutput,
    pub(super) security_invocation_context: Option<SecurityInvocationContext>,
    pub(super) security_release_required: bool,
    pub(super) original_security_dispatch_binding:
        Option<Box<crate::tool_outcome::OriginalSecurityDispatchBindingV1>>,
    // Set only after authenticating a returned caller report. Never frozen as
    // pre-dispatch evidence or serialized into the caller admission snapshot.
    pub(super) caller_delivery_evidence:
        Option<Box<crate::caller_delivery::CallerDeliveryEvidenceV1>>,
    pub(super) federation_context: Option<FrozenFederationContext>,
    pub(super) receipt_signing_identity: crate::tool_outcome::FrozenReceiptSigningIdentityV1,
    participants: Box<FrozenDispatchParticipants>,
    caller_participant_custody: Option<caller::CallerParticipantCustody>,
}

pub(crate) struct DurableToolReturnContextInput<'a> {
    pub(crate) request: &'a ToolCallRequest,
    pub(crate) matched_grant_index: usize,
    pub(crate) extra_receipt_metadata: Option<serde_json::Value>,
    pub(crate) pre_invocation_guard_output: &'a crate::kernel::PreInvocationGuardOutput,
    pub(crate) governed_admission: Option<&'a ValidatedGovernedAdmission>,
    pub(crate) verified_purchase: Option<&'a crate::finding_purchase::VerifiedFindingPurchase>,
    pub(crate) verified_recovery: Option<&'a delivery_contract::VerifiedFindingRecoveryAdmission>,
    pub(crate) trusted_now_unix_ms: u64,
    pub(crate) security_invocation_context: Option<&'a SecurityInvocationContext>,
    pub(crate) security_release_required: bool,
}

impl DurableToolReturnContext {
    pub(super) fn metadata_with_return_observation(
        &self,
        memory_read_metadata: Option<serde_json::Value>,
    ) -> Option<serde_json::Value> {
        merge_metadata_objects(
            merge_metadata_objects(
                merge_metadata_objects(
                    merge_metadata_objects(self.admitted_metadata.clone(), memory_read_metadata),
                    self.purchase_replay_metadata.clone(),
                ),
                self.recovery_replay_metadata.clone(),
            ),
            Some(serde_json::json!({"receipt_context": {
                "request_id": self.request_id
            }})),
        )
    }

    pub(super) fn validate_binding(
        &self,
        admission: &DurableToolAdmission,
        request: &ToolCallRequest,
    ) -> Result<(), KernelError> {
        if &self.operation_id != admission.operation.binding().operation_id()
            || &self.request_binding_hash != admission.operation.binding().request_binding_hash()
        {
            return Err(KernelError::DurableAdmission(
                "frozen return context belongs to another operation".into(),
            ));
        }
        if self.request_material_digest
            != RetainedToolAdmissionRequestV1::request_material_digest(request)
                .map_err(durable_store_error)?
        {
            return Err(KernelError::DurableAdmission(
                "request differs from its frozen admission material".into(),
            ));
        }
        if self
            .original_security_dispatch_binding
            .as_ref()
            .is_some_and(|binding| {
                !self.security_release_required
                    || binding.native_dispatch_ledger_digest()
                        != admission.operation.native_dispatch_ledger_digest()
            })
        {
            return Err(KernelError::DurableAdmission(
                "frozen return context changed its original dispatch binding".into(),
            ));
        }
        if !admission.permits_grant(self.matched_grant_index) {
            return Err(KernelError::DurableAdmission(
                "frozen return context lost its selected grant".into(),
            ));
        }
        self.participants.validate(&admission.operation)?;
        Ok(())
    }

    pub(super) fn bind_native_dispatch(
        &mut self,
        ledger: &crate::admission_operation::NativeSecurityDispatchLedgerRecordV1,
    ) -> Result<(), KernelError> {
        if !self.security_release_required || ledger.operation_id != self.operation_id {
            return Err(KernelError::DurableAdmission(
                "native dispatch binding requires the original security release context".into(),
            ));
        }
        let context = self.security_invocation_context.as_ref().ok_or_else(|| {
            KernelError::DurableAdmission("native dispatch lost its original context".into())
        })?;
        let mut binding = self
            .original_security_dispatch_binding
            .clone()
            .ok_or_else(|| {
                KernelError::DurableAdmission("native dispatch lost its original commitment".into())
            })?;
        binding
            .bind_native_ledger(ledger, context)
            .map_err(tool_outcome_error)?;
        self.participants
            .bind_native_dispatch(&ledger.record_digest)?;
        self.original_security_dispatch_binding = Some(binding);
        Ok(())
    }
}

impl ChioKernel {
    pub(super) fn require_fresh_return_authority(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        admitted: &VerifiedCapability,
        admission: &DurableToolAdmission,
        request: &ToolCallRequest,
    ) -> Result<(), KernelError> {
        self.durable_runtime()?.terminal_authority(
            snapshot,
            admitted,
            admission,
            request,
            AdmissionAuthorityUse::Fresh,
        )?;
        Ok(())
    }

    /// Carry the authenticated admission snapshot through both frame creation
    /// and committed readback, even if the active selection changes.
    pub(crate) fn freeze_and_commit_durable_dispatch(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        admitted: &VerifiedCapability,
        admission: &mut DurableToolAdmission,
        capability: &CapabilityToken,
        budget_mutation: &mut PreExecutionBudgetMutation,
        mut input: DurableToolReturnContextInput<'_>,
    ) -> Result<DurableToolReturnContext, DurableDispatchCommitError> {
        input.trusted_now_unix_ms = self
            .trusted_now_millis()
            .map_err(DurableDispatchCommitError::RejectedBeforeCommit)?
            .get()
            .max(input.trusted_now_unix_ms);
        let now = input.trusted_now_unix_ms;
        let request = input.request;
        let context = self
            .freeze_durable_tool_return_context(snapshot, admitted, admission, input)
            .map_err(DurableDispatchCommitError::RejectedBeforeCommit)?;
        let caller_context = self
            .frame_caller_return_context(snapshot, admission, request, &context, now)
            .map_err(DurableDispatchCommitError::RejectedBeforeCommit)?;
        if caller_context.is_some() && budget_mutation.durable_hold_result().is_none() {
            return Err(DurableDispatchCommitError::RejectedBeforeCommit(
                KernelError::DurableAdmission(
                    "caller context requires atomic invocation capture".into(),
                ),
            ));
        }
        // Frame construction may call participants. Recheck before mutation.
        self.require_fresh_return_authority(snapshot, admitted, admission, request)
            .map_err(DurableDispatchCommitError::RejectedBeforeCommit)?;
        if budget_mutation.durable_hold_result().is_some() {
            self.capture_and_commit_durable_dispatch(
                admission,
                capability,
                budget_mutation,
                caller_context.as_ref(),
                now,
            )
            .map_err(DurableDispatchCommitError::CommitUnconfirmed)?;
        } else {
            self.commit_durable_dispatch(admission, now)
                .map_err(DurableDispatchCommitError::CommitUnconfirmed)?;
        }
        context
            .validate_binding(admission, request)
            .map_err(DurableDispatchCommitError::CommitUnconfirmed)?;
        if let Some(expected) = caller_context.as_ref() {
            self.restore_caller_return_context(snapshot, admission, expected, now)
                .map_err(DurableDispatchCommitError::CommitUnconfirmed)
        } else {
            Ok(context)
        }
    }

    pub(crate) fn freeze_durable_tool_return_context(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        admitted: &VerifiedCapability,
        admission: &DurableToolAdmission,
        input: DurableToolReturnContextInput<'_>,
    ) -> Result<DurableToolReturnContext, KernelError> {
        if input
            .extra_receipt_metadata
            .as_ref()
            .and_then(serde_json::Value::as_object)
            .is_some_and(|metadata| metadata.contains_key(CALLER_DELIVERY_METADATA_KEY))
        {
            return Err(KernelError::InvalidReceiptMetadata(
                "caller_delivery is reserved for authenticated post-return evidence".into(),
            ));
        }
        if admission.operation.state() != AdmissionOperationState::CapturePending {
            return Err(KernelError::DurableAdmission(
                "return context must be frozen before dispatch commitment".into(),
            ));
        }
        self.validate_return_context_admission(
            snapshot,
            admission,
            input.request,
            input.matched_grant_index,
            input.security_invocation_context,
        )?;
        // The retained identity is evidence only after the operation-bound
        // provider and the original request selection agree on both roles.
        self.require_fresh_return_authority(snapshot, admitted, admission, input.request)?;
        let original = admission
            .original_retained_request()
            .ok_or_else(DurableAdmissionRuntime::authority_mismatch)?;
        let mut approval = super::refusal::durable_approval_evidence(
            self,
            super::refusal::ApprovalPurpose::Return,
            admission.operation(),
            original,
            input.request,
            input.governed_admission,
        )?;
        let receipt_signing_identity = original.frozen_receipt_signing_identity().clone();
        if input.security_release_required {
            self.durable_runtime()?
                .outcome_store
                .require_security_release_checkpoint_support()
                .map_err(durable_outcome_store_error)?;
        }
        let DurableToolReturnContextInput {
            request,
            matched_grant_index,
            extra_receipt_metadata,
            pre_invocation_guard_output,
            governed_admission,
            verified_purchase,
            verified_recovery,
            trusted_now_unix_ms,
            security_invocation_context,
            security_release_required,
        } = input;
        let grant = admitted
            .scope()
            .grants
            .get(matched_grant_index)
            .ok_or_else(DurableAdmissionRuntime::authority_mismatch)?;
        let caller = self
            .bind_finding_caller(
                (snapshot, admitted),
                Some(admission),
                request,
                grant,
                crate::finding_purchase::PurchaseSubjectUse::Historical,
            )
            .map_err(KernelError::FindingDenied)?;
        let binding = caller.as_ref().map(|caller| caller.binding());
        let purchase_replay_metadata = self.capture_purchase_replay_metadata(
            request,
            matched_grant_index,
            verified_purchase,
            binding.as_ref(),
        )?;
        let recovery_replay_metadata = self.capture_recovery_replay_metadata(
            request,
            matched_grant_index,
            verified_recovery,
            binding.as_ref(),
        )?;
        approval.renew(self, admission.operation())?;
        let request_metadata = request_receipt_metadata_with_payee_binding(
            request,
            self.attestation_trust_policy.as_ref(),
            trusted_now_unix_ms / 1_000,
            extra_receipt_metadata.as_ref(),
            governed_admission.and_then(|value| value.verified_payee_binding.as_ref()),
            crate::receipt_support::ReceiptApprovalEvidence::Authenticated(approval.as_ref()),
        )?;
        let admitted_metadata = merge_metadata_objects(
            merge_metadata_objects(request_metadata, extra_receipt_metadata),
            receipt_attribution_metadata(&request.capability, Some(matched_grant_index))?,
        );
        let original_security_dispatch_binding = if security_release_required {
            let context = security_invocation_context.ok_or_else(|| {
                KernelError::DurableAdmission("original dispatch requires security context".into())
            })?;
            let binding = crate::admission_operation::NativeSecurityDispatchRequestBindingV1::from_live_request(request, context)
                .map_err(durable_store_error)?;
            Some(Box::new(
                crate::tool_outcome::OriginalSecurityDispatchBindingV1::new(&binding)
                    .map_err(tool_outcome_error)?,
            ))
        } else {
            None
        };
        let context = DurableToolReturnContext {
            operation_id: admission.operation.binding().operation_id().clone(),
            request_binding_hash: admission.operation.binding().request_binding_hash().clone(),
            request_id: request.request_id.clone(),
            request_material_digest: RetainedToolAdmissionRequestV1::request_material_digest(
                request,
            )
            .map_err(durable_store_error)?,
            matched_grant_index,
            stream_limits: self.durable_stream_limits()?,
            admitted_metadata,
            purchase_replay_metadata,
            recovery_replay_metadata,
            pre_invocation_guard_output: pre_invocation_guard_output.clone(),
            security_invocation_context: security_invocation_context.cloned(),
            security_release_required,
            original_security_dispatch_binding,
            caller_delivery_evidence: None,
            federation_context: self.freeze_federation_return_context(
                admission,
                request,
                trusted_now_unix_ms,
            )?,
            receipt_signing_identity,
            participants: Box::new(FrozenDispatchParticipants::from_operation(
                &admission.operation,
            )?),
            caller_participant_custody: if admission
                .operation
                .provider_attempt()
                .is_some_and(is_caller_report_attempt)
            {
                Some(self.read_caller_participant_custody(
                    admission,
                    matched_grant_index,
                    trusted_now_unix_ms,
                )?)
            } else {
                None
            },
        };
        context.validate_binding(admission, request)?;
        approval.renew(self, admission.operation())?;
        Ok(context)
    }

    fn validate_return_context_admission(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        admission: &DurableToolAdmission,
        request: &ToolCallRequest,
        matched_grant_index: usize,
        security_context: Option<&SecurityInvocationContext>,
    ) -> Result<(), KernelError> {
        self.validate_security_invocation_context_binding(
            request,
            security_context,
            None,
            snapshot,
        )?;
        let security_binding = self.admission_security_binding(security_context)?;
        if let Some(original) = admission.retained_request.as_ref() {
            self.validate_original_authority_profile(original)?;
            original
                .validate_security_binding(security_binding.as_ref())
                .map_err(durable_store_error)?;
            original
                .validate_binding(admission.operation.binding())
                .map_err(durable_store_error)?;
            original
                .validate_request_material(request)
                .map_err(durable_store_error)?;
            if self.durable_post_return_plan()?.frozen_steps.as_slice()
                != original.post_return_steps()
            {
                return Err(KernelError::DurableAdmission(
                    "post-return evaluation plan changed after admission".into(),
                ));
            }
            if original
                .retained_matching_grant(matched_grant_index)
                .is_some()
            {
                return Ok(());
            }
        } else {
            return Err(KernelError::DurableAdmission(
                "return context lost its original admission request".into(),
            ));
        }
        Err(KernelError::DurableAdmission(
            "return context request or selected grant differs from admission".into(),
        ))
    }
}
