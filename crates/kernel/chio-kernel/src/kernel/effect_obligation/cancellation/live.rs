//! In-flight cancellations use the authority and evidence reserved by this
//! dispatch. Queued recovery keeps its own admission and unsigned template.

use super::{
    select_grant, AuthorityRole, ChioKernel, ChioReceiptBody, KernelError,
    NativeCancellationBinding, OriginalEconomics, PostEffectInputs, ReceiptSigningError,
    ReceiptSigningHandle, RecoveryBinding, Value,
};
use crate::kernel::effect_obligation::PostDispatchRefusal;
use crate::kernel::receipt_identity::ReceiptTenant;
use crate::kernel::responses::{PreparedResponse, ReceiptRecordMode};
use crate::kernel::{runtime_field, PreInvocationGuardOutput, RUNTIME_ADMISSION_METADATA_KEY};
use crate::payment::PaymentAuthorizationState;
use crate::{Decision, OperationTerminalState, ToolCallResponse, Verdict};
use chio_core_types::receipt::metadata::GOVERNED_TRANSACTION_METADATA_KEY;
use chio_kernel_core::NativeCancellationReturn;

/// Only this module can supply an observed return to the Receipt slot.
pub(in crate::kernel) struct ReturnAttempt<'a>(NativeCancellationReturn<'a>);

impl<'a> ReturnAttempt<'a> {
    pub(in crate::kernel) fn project(
        self,
    ) -> Result<NativeCancellationReturn<'a>, ReceiptSigningError> {
        Ok(self.0)
    }
}

/// Bind even the fields that are deliberately absent from a queued fault.
/// No signing capability or caller payload is retained by this commitment.
#[derive(PartialEq, Eq)]
pub(super) struct ReturnSeal(chio_core::Hash);

impl ReturnSeal {
    pub(super) fn capture(
        metadata: &Option<Value>,
        evidence: &PreInvocationGuardOutput,
        governed: Option<&Value>,
        template: &ChioReceiptBody,
    ) -> Result<Self, KernelError> {
        let bytes = chio_core::canonical_json_bytes(&(metadata, evidence, governed, template))
            .map_err(|_| RecoveryBinding::mismatch())?;
        Ok(Self(chio_core::sha256(&bytes)))
    }

    fn project(
        self,
        inputs: &PostEffectInputs<'_>,
        reason: &str,
    ) -> Result<ChioReceiptBody, KernelError> {
        let mismatch = RecoveryBinding::mismatch;
        let fault = inputs.prepared.fault.as_ref().ok_or_else(mismatch)?;
        let template = &fault.body;
        let governed = template
            .metadata
            .as_ref()
            .and_then(|m| m.get(GOVERNED_TRANSACTION_METADATA_KEY));
        if fault.canonical_content.as_slice() != b"null"
            || self != Self::capture(&inputs.metadata, &inputs.evidence, governed, template)?
        {
            return Err(mismatch());
        }

        // Keep the original session anchor, verified subject, witness, approval,
        // payee, rail state and retention evidence. Never look them up again.
        let mut body = template.clone();
        body.id = crate::next_receipt_id("rcpt")?;
        if body.id == template.id {
            return Err(mismatch());
        }
        body.timestamp = inputs.prepared.evaluation_timestamp;
        body.decision = Some(Decision::Cancelled {
            reason: reason.to_owned(),
        });
        let fields = body
            .metadata
            .as_mut()
            .and_then(Value::as_object_mut)
            .ok_or_else(mismatch)?;
        fields
            .get_mut(RUNTIME_ADMISSION_METADATA_KEY)
            .and_then(Value::as_object_mut)
            .and_then(|runtime| runtime.remove(runtime_field::POST_EFFECT_FAULT))
            .ok_or_else(mismatch)?;
        // Restore admission-time extras (including launch provenance) without
        // allowing any to overwrite the kernel's authenticated projections.
        if let Some(extra) = &inputs.metadata {
            for (key, value) in extra.as_object().ok_or_else(mismatch)? {
                if key == RUNTIME_ADMISSION_METADATA_KEY {
                    continue;
                }
                if fields.contains_key(key)
                    || (key != crate::kernel::MANIFEST_SECURITY_METADATA_KEY
                        && chio_core::receipt::metadata::reserved_receipt_metadata_keys()
                            .any(|reserved| key == reserved))
                {
                    return Err(mismatch());
                }
                fields.insert(key.clone(), value.clone());
            }
        }
        Ok(body)
    }
}

pub(in crate::kernel::effect_obligation) fn prepare(
    kernel: &ChioKernel,
    inputs: &mut PostEffectInputs<'_>,
    error: &KernelError,
) -> Result<PreparedResponse, KernelError> {
    let mismatch = RecoveryBinding::mismatch;
    let refusal =
        PostDispatchRefusal::classify(kernel, inputs.parent_context, "transport_return", error);
    let cancellation = refusal.cancellation.ok_or_else(mismatch)?;
    // Claim just the live path. A signing failure must leave the original
    // fault admission intact, including after an ambiguous acknowledgement.
    let seal = inputs
        .prepared
        .original
        .cancellation
        .as_mut()
        .filter(|armed| armed.failure.is_none())
        .and_then(|armed| armed.reserved.live.take())
        .ok_or_else(mismatch)?;
    inputs.prepared.close_allow_for_cancellation()?;
    let original = inputs.original_binding()?;
    let reserved = &original
        .cancellation
        .as_ref()
        .ok_or_else(mismatch)?
        .reserved;
    let binding = &inputs.prepared.binding;
    let holds = OriginalEconomics::capture(kernel, &inputs.budget, inputs.payment.as_ref())?;
    let slots = inputs.snapshot.authorities();
    let pin = reserved
        .frozen
        .original_receipt_key(slots)
        .ok_or_else(mismatch)?;
    if pin.id() != original.key().id()
        || pin.as_bytes() != original.key().as_bytes()
        || !inputs
            .snapshot
            .matches_active_key(AuthorityRole::Receipt, pin)
        || reserved.evaluation_id != binding.evaluation_id
        || inputs.prepared.evaluation_timestamp != reserved.started_at_ms / 1_000
        || holds.digest()? != reserved.holds
    {
        return Err(mismatch());
    }
    let request = inputs.request;
    let selected = select_grant(request, inputs.verified, binding.grant_index)?;
    let body = seal.project(inputs, &refusal.reason)?;
    if let KernelError::RequestCancelled { request_id, .. } = error {
        if let Some(parent) = inputs
            .parent_context
            .filter(|parent| &parent.request_id == request_id)
        {
            kernel.with_session_mut(&parent.session_id, |session| {
                session.request_cancellation(&parent.request_id)?;
                Ok(())
            })?;
        }
    }
    kernel.note_retained_ambiguous_hold(
        !matches!(inputs.budget, super::PreExecutionBudgetMutation::None)
            || matches!(holds.payment, Some((_, PaymentAuthorizationState::Held))),
    );
    let tenant_id = match inputs.tenant {
        ReceiptTenant::LocalSystem => None,
        ReceiptTenant::Authenticated(id) => Some(id),
    };
    let governed_request = inputs
        .prepared
        .fault
        .as_ref()
        .and_then(|fault| fault.body.metadata.as_ref())
        .and_then(|m| m.get(GOVERNED_TRANSACTION_METADATA_KEY));
    let signer = slots
        .returned_cancellation_receipt()
        .map_err(|_| mismatch())?;
    let receipt = signer
        .sign(ReturnAttempt(NativeCancellationReturn {
            binding: NativeCancellationBinding {
                verified: inputs.verified,
                signer: pin.id(),
                request_id: &request.request_id,
                tenant_id,
                namespace: &binding.namespace,
                evaluation_id: &binding.evaluation_id,
                policy_hash: &binding.policy_hash,
                server_id: &request.server_id,
                tool_name: &request.tool_name,
                arguments: &request.arguments,
                grant_index: binding.grant_index,
                security_binding: request
                    .capability
                    .security_binding()
                    .map_err(|_| mismatch())?,
                payment: holds.payment(),
                budget_authority: holds.budget.as_ref(),
                governed_request,
                started_at_ms: reserved.started_at_ms,
            },
            selected,
            reason: &refusal.reason,
            body,
            content: ReceiptSigningHandle::from_content_preimage(b"null".to_vec()),
        }))
        .map_err(|error| {
            KernelError::ReceiptSigningFailed(format!("live cancellation: {error:?}"))
        })?;
    Ok(PreparedResponse::terminal(
        ToolCallResponse {
            request_id: request.request_id.clone(),
            verdict: Verdict::Deny,
            output: None,
            reason: Some(refusal.reason.clone()),
            denial_code: Some(cancellation.code()),
            terminal_state: OperationTerminalState::Cancelled {
                reason: refusal.reason,
            },
            receipt,
            execution_nonce: None,
        },
        ReceiptRecordMode::WithFederation,
    ))
}
