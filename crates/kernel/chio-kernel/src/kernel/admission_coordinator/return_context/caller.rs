//! Private persistence of the frozen return component. The surrounding frame
//! binds physical dispatch capture; this payload is not an external permit or
//! a certificate of credential or security-hook custody.

use super::*;
use crate::admission_operation::{
    AdmissionCallerDispatchContextV1, AdmissionExecutionNonceReservationV1,
    NativeCallerReleaseCustodyV1, CALLER_RETURN_CONTEXT_SCHEMA,
};
use crate::kernel::authorities::KernelAuthoritySnapshot;
use crate::kernel::receipt_identity::ReceiptTenant;
use chio_core_types::crypto::{AuthorityRole, KeyId};
use serde::{Deserialize, Serialize};

#[cfg(test)]
#[test]
fn caller_return_wire_pins_its_v1_schema_identity() {
    assert_eq!(
        CALLER_RETURN_CONTEXT_SCHEMA,
        "chio.kernel-caller-return-context.v1"
    );
}

#[path = "caller/custody.rs"]
mod custody;
#[path = "caller/deadline.rs"]
mod deadline;
#[path = "caller/report.rs"]
mod report;
pub(super) use custody::CallerParticipantCustody;
pub use report::OriginalCallerReconciliation;

#[cfg(test)]
#[path = "caller/tests.rs"]
mod tests;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CallerReturnWire {
    schema: String,
    signer: KeyId,
    frozen_at_unix_ms: u64,
    operation_id: crate::admission_operation::AdmissionOperationId,
    request_binding_hash: AdmissionDigest,
    request_material_digest: AdmissionDigest,
    request_id: String,
    matched_grant_index: usize,
    stream_limits: InvocationStreamLimitsV1,
    admitted_metadata: Option<serde_json::Value>,
    purchase_replay_metadata: Option<serde_json::Value>,
    recovery_replay_metadata: Option<serde_json::Value>,
    pre_invocation_guard_output: crate::kernel::PreInvocationGuardOutput,
    security_invocation_context: Option<SecurityInvocationContext>,
    federation_context_json: Option<String>,
    runtime_participant_ledger_digest: Option<AdmissionDigest>,
    receipt_signing_identity: crate::tool_outcome::FrozenReceiptSigningIdentityV1,
    participants: Box<FrozenDispatchParticipants>,
    participant_custody: CallerParticipantCustody,
    native_custody: Option<NativeCallerReleaseCustodyV1>,
    start_valid_until_unix_ms: u64,
}

// The store supplies a signature-checked reservation at its original observation
// time. Neither the presented nonce nor the private frame may select a key.
fn require_caller_selection(
    snapshot: &KernelAuthoritySnapshot,
    operation: &AdmissionOperationV1,
    original: &RetainedToolAdmissionRequestV1,
    reservation: &AdmissionExecutionNonceReservationV1,
) -> Result<(), KernelError> {
    operation.validate()?;
    original
        .validate_binding(operation.binding())
        .map_err(durable_store_error)?;
    reservation
        .require_operation_bound_profile()
        .map_err(durable_store_error)?;
    // Corroborate the precise physical record attached at issuance. No nonce
    // or authorization is re-signed to reproduce this stored digest.
    let issuance = AdmissionDigest::try_new(
        "execution_nonce_issuance_digest",
        chio_core::crypto::sha256_hex(reservation.canonical_bytes()),
    )?;
    if operation.execution_nonce_issuance_digest() != Some(&issuance)
        || operation.execution_nonce_id() != Some(reservation.nonce_id())
        || reservation.issuer() != snapshot.dispatch_key()
        || reservation.issuer().id() != snapshot.dispatch_id()
        || snapshot.authorities().dispatch().role() != AuthorityRole::Dispatch
        || snapshot.authorities().key_id(AuthorityRole::Dispatch) != Some(snapshot.dispatch_id())
    {
        return Err(invalid(
            "caller nonce differs from the original Dispatch selection",
        ));
    }
    let receipt = original.frozen_receipt_signing_identity().public_key();
    if !snapshot
        .authorities()
        .slot_keys()
        .any(|(role, key)| role == AuthorityRole::Receipt && key == receipt)
    {
        return Err(invalid(
            "caller receipt identity differs from the original Receipt selection",
        ));
    }
    Ok(())
}

impl ChioKernel {
    /// Publication requires the authenticated admission snapshot and tenant,
    /// plus the fenced physical original records. A restart lacking either
    /// original input cannot reconstruct it from the current installation.
    /// The presented nonce is a selector, never a substitute for custody.
    pub(crate) fn committed_caller_authorization(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        tenant: ReceiptTenant<'_>,
        nonce: &crate::execution_nonce::SignedExecutionNonce,
        arguments: &serde_json::Value,
    ) -> Result<Option<crate::caller_delivery::SignedCallerDispatchAuthorizationV1>, KernelError>
    {
        self.committed_caller_authorization_body(snapshot, tenant, nonce, arguments)?
            .map(|body| {
                crate::caller_delivery::SignedCallerDispatchAuthorizationV1::sign(body, snapshot)
            })
            .transpose()
            .map_err(|error| invalid(error.to_string()))
    }

    /// Reconstruct only the expected body. Historical delivery must verify the
    /// submitted signature independently and must never invoke a signer.
    pub(super) fn committed_caller_authorization_body(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        tenant: ReceiptTenant<'_>,
        nonce: &crate::execution_nonce::SignedExecutionNonce,
        arguments: &serde_json::Value,
    ) -> Result<Option<crate::caller_delivery::CallerDispatchAuthorizationBodyV1>, KernelError>
    {
        use crate::caller_delivery::{
            CallerCommittedDispatchV1, CallerDispatchAuthorizationBodyV1,
            CallerInvocationBindingV1, CALLER_DISPATCH_AUTHORIZATION_SCHEMA,
        };
        let namespace = self.receipt_namespace_for_tenant(snapshot, tenant)?;
        let runtime = self.durable_runtime()?;
        let guard = runtime.lock_mutations()?;
        let now = runtime.refresh_trusted_time(0)?;
        let selector = AdmissionIdentifier::try_new("execution_nonce_id", nonce.nonce_id())?;
        let (operation, original) = custody::custody_call(|| {
            runtime.store.load_retained_tool_request_by_execution_nonce(
                &selector,
                &runtime.fence,
                now,
            )
        })?
        .ok_or_else(|| invalid("caller start original request is absent"))?;
        if operation.binding().request_namespace_digest() != namespace.digest() {
            return Err(invalid(
                "caller start differs from the original authenticated namespace",
            ));
        }
        let reservation = custody::custody_call(|| {
            runtime.store.load_execution_nonce_reservation(
                operation.binding().operation_id(),
                &runtime.fence,
                now,
            )
        })?
        .ok_or_else(|| invalid("caller start original nonce is absent"))?;
        require_caller_selection(snapshot, &operation, &original, &reservation)?;
        if reservation.signed_nonce() != nonce {
            return Err(invalid(
                "caller start nonce differs from the original issuance",
            ));
        }
        let request = original.request_for_revalidation();
        let action = crate::ToolCallAction::from_parameters(arguments.clone())
            .map_err(|_| invalid("caller start arguments cannot be hashed"))?;
        if action.parameter_hash != operation.binding().action_parameter_hash().as_str() {
            return Err(invalid(
                "caller start arguments differ from the original request",
            ));
        }
        let executor = original
            .authority_profile()
            .caller_executor()
            .cloned()
            .ok_or_else(|| invalid("caller start requires an originally pinned executor"))?;
        if self.caller_executor.as_ref() != Some(&executor)
            || !operation
                .provider_attempt()
                .is_some_and(is_caller_report_attempt)
        {
            return Err(invalid(
                "caller start executor or transport differs from original admission",
            ));
        }
        let Some(commit) = operation.dispatch_commit().cloned() else {
            if operation.state() != AdmissionOperationState::ReadyToDispatch {
                return Err(invalid(
                    "caller start requires a ready original reservation",
                ));
            }
            return Ok(None);
        };
        let frame = custody::custody_call(|| {
            runtime.store.load_caller_dispatch_context(
                operation.binding().operation_id(),
                &runtime.fence,
                now,
            )
        })?
        .ok_or_else(|| invalid("caller start physical context is absent"))?;
        let invocation = CallerInvocationBindingV1 {
            operation_id: operation.binding().operation_id().clone(),
            request_id: operation.binding().request_id().clone(),
            request_binding_hash: operation.binding().request_binding_hash().clone(),
            capability_id: operation.binding().capability_id().clone(),
            capability_digest: AdmissionDigest::try_new(
                "capability_digest",
                chio_core::crypto::sha256_hex(
                    &chio_core::canonical::canonical_json_bytes(&request.capability)
                        .map_err(|_| invalid("original capability cannot be hashed"))?,
                ),
            )?,
            server_id: AdmissionIdentifier::try_new("server_id", request.server_id.clone())?,
            tool_name: AdmissionIdentifier::try_new("tool_name", request.tool_name.clone())?,
            parameters_digest: operation.binding().action_parameter_hash().clone(),
        };
        let committed = CallerCommittedDispatchV1 {
            execution_nonce_id: operation
                .execution_nonce_id()
                .cloned()
                .ok_or_else(|| invalid("caller start lost its nonce identity"))?,
            budget_hold_id: operation
                .budget_hold_id()
                .cloned()
                .ok_or_else(|| invalid("caller start lost its captured hold"))?,
            dispatch_commit: commit,
            frozen_context_digest: frame.digest().clone(),
        };
        // The physical frozen frame already carries the original nonce or
        // approval deadline. Historical reconstruction never resamples it.
        let expires_at_unix_ms = request
            .capability
            .expires_at
            .checked_mul(1_000)
            .ok_or_else(|| invalid("caller start expiry is invalid"))?;
        let admission = DurableToolAdmission {
            attempt_launch: crate::admission_operation::AdmissionDispatchLaunchV1::default(),
            operation,
            retained_request: Some(original),
            issued_nonce: Some(reservation),
            aggregate_quota: None,
            supplemental_quota: None,
            nonce_preflight: None,
            _live_owner: None,
        };
        drop(guard);
        self.restore_caller_return_context(snapshot, &admission, &frame, now)?;
        // Decode only after the private codec, physical custody, original
        // profile and signer checks have all succeeded.
        let wire: CallerReturnWire = chio_core::canonical::UntrustedJsonText::from_wire(
            frame.kernel_context_json(),
            crate::admission_operation::AdmissionCallerDispatchContextV1::MAX_KERNEL_CONTEXT_BYTES,
        )
        .and_then(|input| input.decode_signed())
        .map_err(crate::KernelError::from)?;
        if wire.schema != CALLER_RETURN_CONTEXT_SCHEMA || wire.signer != snapshot.dispatch_id() {
            return Err(invalid("caller context cannot acquire start authority"));
        }
        let expires_at_unix_ms = expires_at_unix_ms.min(wire.start_deadline()?);
        Ok(Some(CallerDispatchAuthorizationBodyV1 {
            schema: CALLER_DISPATCH_AUTHORIZATION_SCHEMA.into(),
            signer: snapshot.dispatch_id(),
            executor,
            invocation,
            committed,
            not_before_unix_ms: wire.frozen_at_unix_ms,
            expires_at_unix_ms,
        }))
    }

    pub(super) fn frame_caller_return_context(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        admission: &DurableToolAdmission,
        request: &ToolCallRequest,
        context: &DurableToolReturnContext,
        now: u64,
    ) -> Result<Option<AdmissionCallerDispatchContextV1>, KernelError> {
        self.frame_caller_return_context_with_native(
            snapshot, admission, request, context, now, None,
        )
    }

    pub(in crate::kernel::admission_coordinator) fn frame_caller_return_context_with_native(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        admission: &DurableToolAdmission,
        request: &ToolCallRequest,
        context: &DurableToolReturnContext,
        now: u64,
        native_custody: Option<NativeCallerReleaseCustodyV1>,
    ) -> Result<Option<AdmissionCallerDispatchContextV1>, KernelError> {
        if !admission
            .operation
            .provider_attempt()
            .is_some_and(is_caller_report_attempt)
        {
            return Ok(None);
        }
        let original = admission
            .retained_request
            .as_ref()
            .ok_or_else(|| invalid("caller return context lost the original request"))?;
        if context.security_release_required != native_custody.is_some() {
            return Err(invalid(
                "caller snapshot cannot retain a live-only security release owner",
            ));
        }
        let issued = admission
            .issued_execution_nonce()
            .ok_or_else(|| invalid("caller return context lost its original nonce"))?;
        require_caller_selection(snapshot, &admission.operation, original, issued)?;
        if request.execution_nonce.as_ref() != Some(issued.signed_nonce())
            || &context.receipt_signing_identity != original.frozen_receipt_signing_identity()
        {
            return Err(invalid(
                "caller return context changed its original credentials",
            ));
        }
        let wire = CallerReturnWire {
            start_valid_until_unix_ms: match native_custody.as_ref() {
                Some(custody) => custody.valid_until_unix_ms(),
                None => {
                    self.freeze_caller_start_deadline(snapshot, admission, request, context, now)?
                }
            },
            schema: CALLER_RETURN_CONTEXT_SCHEMA.into(),
            native_custody,
            signer: snapshot.dispatch_id(),
            receipt_signing_identity: context.receipt_signing_identity.clone(),
            participants: context.participants.clone(),
            participant_custody: context
                .caller_participant_custody
                .clone()
                .ok_or_else(|| invalid("caller return context lost participant custody"))?,
            frozen_at_unix_ms: now,
            operation_id: context.operation_id.clone(),
            request_binding_hash: context.request_binding_hash.clone(),
            request_material_digest: context.request_material_digest.clone(),
            request_id: context.request_id.clone(),
            matched_grant_index: context.matched_grant_index,
            stream_limits: context.stream_limits,
            admitted_metadata: context.admitted_metadata.clone(),
            purchase_replay_metadata: context.purchase_replay_metadata.clone(),
            recovery_replay_metadata: context.recovery_replay_metadata.clone(),
            pre_invocation_guard_output: context.pre_invocation_guard_output.clone(),
            security_invocation_context: context.security_invocation_context.clone(),
            federation_context_json: context
                .federation_context
                .as_ref()
                .map(|value| value.canonical_json().to_owned()),
            runtime_participant_ledger_digest: admission
                .operation
                .runtime_participant_ledger_digest()
                .cloned(),
        };
        let bytes = canonical_json_bytes(&wire).map_err(|error| invalid(error.to_string()))?;
        let frame =
            AdmissionCallerDispatchContextV1::prepare(&admission.operation, original, &bytes)
                .map_err(durable_store_error)?;
        // Reject an undecodable component before any capture is attempted.
        if !context.security_release_required {
            self.decode_caller_return_context(snapshot, admission, &frame, now)?;
        }
        Ok(Some(frame))
    }

    pub(in crate::kernel::admission_coordinator) fn restore_caller_return_context(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        admission: &DurableToolAdmission,
        expected: &AdmissionCallerDispatchContextV1,
        now: u64,
    ) -> Result<DurableToolReturnContext, KernelError> {
        if admission.operation.dispatch_commit().is_none()
            || admission.operation.caller_dispatch_context_digest() != Some(expected.digest())
        {
            return Err(invalid("caller capture did not commit its frozen context"));
        }
        let runtime = self.durable_runtime()?;
        let mutation_guard = runtime.lock_mutations()?;
        let now = runtime.refresh_trusted_time(now)?;
        let retained = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            runtime.store.load_caller_dispatch_context(
                admission.operation.binding().operation_id(),
                &runtime.fence,
                now,
            )
        }))
        .map_err(|_| invalid("caller context read callback panicked"))?
        .map_err(durable_store_error)?
        .ok_or_else(|| invalid("caller capture lost its physical frozen context"))?;
        if retained.canonical_bytes() != expected.canonical_bytes() {
            return Err(invalid(
                "caller capture readback changed its frozen context",
            ));
        }
        // Workload and federation validation may call participant code. The
        // exact physical frame has been read back; decode outside the sequencer.
        drop(mutation_guard);
        self.decode_caller_return_context(snapshot, admission, &retained, now)
    }

    fn decode_caller_return_context(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        admission: &DurableToolAdmission,
        frame: &AdmissionCallerDispatchContextV1,
        observed_at_unix_ms: u64,
    ) -> Result<DurableToolReturnContext, KernelError> {
        let original = admission
            .retained_request
            .as_ref()
            .ok_or_else(|| invalid("caller decoding lost the original request"))?;
        let frame = AdmissionCallerDispatchContextV1::from_canonical_bytes(
            frame.canonical_bytes(),
            &admission.operation,
            original,
        )
        .map_err(durable_store_error)?;
        self.decode_caller_return_payload(
            snapshot,
            admission,
            frame.kernel_context_json(),
            observed_at_unix_ms,
        )
    }

    fn decode_caller_return_payload(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        admission: &DurableToolAdmission,
        bytes: &[u8],
        observed_at_unix_ms: u64,
    ) -> Result<DurableToolReturnContext, KernelError> {
        if bytes.is_empty()
            || bytes.len() > AdmissionCallerDispatchContextV1::MAX_KERNEL_CONTEXT_BYTES
        {
            return Err(invalid("caller return component exceeds its payload bound"));
        }
        let original = admission
            .retained_request
            .as_ref()
            .ok_or_else(|| invalid("caller decoding lost the original request"))?;
        let wire: CallerReturnWire = chio_core::canonical::UntrustedJsonText::from_wire(
            bytes,
            crate::admission_operation::AdmissionCallerDispatchContextV1::MAX_KERNEL_CONTEXT_BYTES,
        )
        .and_then(|input| input.decode_signed())
        .map_err(crate::KernelError::from)?;
        if canonical_json_bytes(&wire).map_err(|error| invalid(error.to_string()))? != bytes {
            return Err(invalid(
                "caller return component is not exact typed canonical JSON",
            ));
        }
        if wire.schema != CALLER_RETURN_CONTEXT_SCHEMA
            || !wire.valid_deadline_shape()
            || admission.operation.provider_attempt().is_some_and(
                crate::admission_operation::ProviderAttemptBindingV1::is_native_caller_report,
            ) != wire.native_custody.is_some()
            || wire.signer != snapshot.dispatch_id()
            || &wire.receipt_signing_identity != original.frozen_receipt_signing_identity()
            || wire.frozen_at_unix_ms == 0
            || wire.frozen_at_unix_ms > I_JSON_MAX_SAFE_INTEGER
            || wire.frozen_at_unix_ms > observed_at_unix_ms
            || wire.runtime_participant_ledger_digest.as_ref()
                != admission.operation.runtime_participant_ledger_digest()
        {
            return Err(invalid(
                "caller return component lost its admission binding",
            ));
        }
        let issued = admission
            .issued_execution_nonce()
            .ok_or_else(|| invalid("caller decoding lost its original nonce"))?;
        require_caller_selection(snapshot, &admission.operation, original, issued)?;
        {
            let custody = &wire.participant_custody;
            let retained = self.read_caller_participant_custody(
                admission,
                wire.matched_grant_index,
                observed_at_unix_ms,
            )?;
            if custody != &retained {
                return Err(invalid(
                    "caller context changed its original participant episodes",
                ));
            }
        }
        let request = original.request_for_revalidation();
        self.validate_original_authority_profile(original)?;
        self.validate_security_invocation_context_binding(
            request,
            wire.security_invocation_context.as_ref(),
            None,
        )?;
        let security_binding =
            self.admission_security_binding(wire.security_invocation_context.as_ref())?;
        original
            .validate_security_binding(security_binding.as_ref())
            .map_err(durable_store_error)?;
        if wire.request_id != request.request_id
            || wire.federation_context_json.is_some()
                != request.federated_origin_kernel_id.is_some()
        {
            return Err(invalid(
                "caller return component changed its request or federation identity",
            ));
        }
        let stream_limits = InvocationStreamLimitsV1::new(
            wire.stream_limits.max_total_bytes,
            wire.stream_limits.max_chunks,
            wire.stream_limits.max_duration_secs,
        )
        .map_err(tool_outcome_error)?;
        let federation_context = wire
            .federation_context_json
            .map(|canonical| {
                self.restore_frozen_federation_return_context(
                    canonical,
                    &admission.operation,
                    request,
                    observed_at_unix_ms,
                )
            })
            .transpose()?;
        let original_security_dispatch_binding = wire
            .native_custody
            .as_ref()
            .map(|custody| {
                let ledger = crate::admission_operation::NativeSecurityDispatchLedgerRecordV1 {
                    operation_id: admission.operation.binding().operation_id().clone(),
                    record_digest: custody.ledger_digest().clone(),
                    canonical_record: custody.ledger_bytes().to_vec(),
                };
                crate::tool_outcome::OriginalSecurityDispatchBindingV1::from_ledger(
                    &ledger,
                    custody.security_context(),
                )
                .map(Box::new)
                .map_err(tool_outcome_error)
            })
            .transpose()?;
        let context = DurableToolReturnContext {
            operation_id: wire.operation_id,
            request_binding_hash: wire.request_binding_hash,
            request_id: wire.request_id,
            request_material_digest: wire.request_material_digest,
            matched_grant_index: wire.matched_grant_index,
            stream_limits,
            admitted_metadata: wire.admitted_metadata,
            purchase_replay_metadata: wire.purchase_replay_metadata,
            recovery_replay_metadata: wire.recovery_replay_metadata,
            pre_invocation_guard_output: wire.pre_invocation_guard_output,
            security_invocation_context: wire.security_invocation_context,
            security_release_required: wire.native_custody.is_some(),
            original_security_dispatch_binding,
            caller_delivery_evidence: None,
            federation_context,
            receipt_signing_identity: wire.receipt_signing_identity,
            participants: wire.participants,
            caller_participant_custody: Some(wire.participant_custody),
        };
        context.validate_binding(admission, request)?;
        Ok(context)
    }
}

fn invalid(reason: impl Into<String>) -> KernelError {
    KernelError::DurableAdmission(reason.into())
}
