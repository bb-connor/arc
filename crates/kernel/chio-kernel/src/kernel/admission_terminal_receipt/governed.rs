//! Fresh governed publication keeps the admitted tenant, verified operator,
//! original kernel slot and executor evidence separate through durable ACK.
use super::{
    security_admission_operation_metadata, AdmissionCleanupAction, AdmissionCleanupActionKind,
    AdmissionDispatchState, AdmissionOperation, AdmissionOperationKind, AdmissionOperationState,
    ChioKernel, ChioReceipt, KernelError, TerminalReceiptOutboxPayload,
    TERMINAL_RECEIPT_OUTBOX_SCHEMA,
};
use crate::kernel::active_response_coordinator::IssuedGovernedTerminal;
use chio_core_types::crypto::{AuthorityRole, PublicKey};
use chio_core_types::receipt::body::ChioReceiptBody;
use chio_core_types::receipt::decision::Decision;
use chio_core_types::receipt::kinds::{
    BoundaryClass, ReceiptKind, RedactionMode, ToolOrigin, TrustLevel,
};
use chio_core_types::receipt::signing::ReceiptSigningHandle;
use chio_kernel_core::VerifiedCapability;

pub(in crate::kernel) struct GovernedTerminalDraft {
    pub(in crate::kernel) terminal: AdmissionOperation,
    pub(in crate::kernel) body: ChioReceiptBody,
    pub(in crate::kernel) visible: ReceiptSigningHandle,
}

fn mismatch() -> KernelError {
    KernelError::ReceiptSigningFailed("governed terminal receipt lost its original binding".into())
}

fn checked_terminal_transition(
    dispatch: &AdmissionOperation,
    policy_hash: &str,
) -> Result<AdmissionOperation, KernelError> {
    if dispatch.kind() != AdmissionOperationKind::GovernedActiveResponse
        || dispatch.state() != AdmissionOperationState::DispatchCommitted
        || dispatch.dispatch_state() != AdmissionDispatchState::Committed
        || dispatch.policy_hash() != policy_hash
        || dispatch.approval_set_hash().is_none()
        || dispatch.last_error().is_some()
    {
        return Err(mismatch());
    }
    Ok(dispatch.transition_checked(
        AdmissionOperationState::Completed,
        AdmissionDispatchState::EffectCompleted,
        dispatch.coordinator_lease_epoch(),
        None,
    )?)
}

impl ChioKernel {
    pub(in crate::kernel) fn prepare_governed_terminal(
        &self,
        dispatch: &AdmissionOperation,
        executor_receipt: &ChioReceipt,
        operator: &VerifiedCapability,
        tenant: &str,
        kernel_pin: &PublicKey,
    ) -> Result<GovernedTerminalDraft, KernelError> {
        let terminal = checked_terminal_transition(dispatch, &self.config.policy_hash)?;
        if operator.id() != terminal.capability_id()
            || executor_receipt.signer != operator.subject()
            || executor_receipt.tenant_id.as_deref() != Some(tenant)
            || tenant.is_empty()
        {
            return Err(mismatch());
        }
        let store = self
            .admission_operation_store
            .as_deref()
            .ok_or_else(mismatch)?;
        let evidence = self.verified_terminal_executor(store, &terminal, executor_receipt)?;
        // Explicit metadata only. Session-scoped identity, witnesses or
        // unrelated guard output cannot enter this governed projection.
        let mut metadata = security_admission_operation_metadata(&terminal);
        metadata["receipt_context"] = serde_json::json!({ "request_id": terminal.request_id() });
        metadata["active_response_terminal_evidence"] = evidence.metadata;
        let body = ChioReceiptBody {
            id: crate::next_receipt_id("rcpt")?,
            timestamp: self.read_authority_time()?.as_secs(),
            capability_id: operator.id().to_owned(),
            tool_server: "chio.kernel".into(),
            tool_name: "governed_active_response".into(),
            action: evidence.action,
            decision: Some(Decision::Allow),
            receipt_kind: ReceiptKind::MediatedDecision,
            boundary_class: BoundaryClass::Prevent,
            observation_outcome: None,
            tool_origin: ToolOrigin::CallerExecuted,
            redaction_mode: RedactionMode::None,
            actor_chain: Vec::new(),
            content_hash: evidence.body_ref,
            policy_hash: terminal.policy_hash().to_owned(),
            evidence: Vec::new(),
            metadata: Some(metadata),
            trust_level: TrustLevel::Mediated,
            tenant_id: Some(tenant.to_owned()),
            signer: kernel_pin.id(),
            subject: Some(operator.subject()),
        };
        Ok(GovernedTerminalDraft {
            terminal,
            body,
            visible: ReceiptSigningHandle::from_content_preimage(evidence.preimage),
        })
    }

    pub(in crate::kernel) fn publish_governed_terminal(
        &self,
        issued: IssuedGovernedTerminal<'_>,
    ) -> Result<(), KernelError> {
        let original = issued.original;
        let owner = original.authorities();
        let kernel_pin = owner
            .freeze(AuthorityRole::Receipt)
            .map_err(|_| mismatch())?
            .original_receipt_key(owner)
            .filter(|pin| original.matches_active_key(AuthorityRole::Receipt, pin))
            .ok_or_else(mismatch)?;
        if !std::ptr::eq(self.authority_snapshot().as_ref(), original) {
            return Err(mismatch());
        }
        let store = self
            .admission_operation_store
            .as_deref()
            .ok_or_else(mismatch)?;
        let current = issued.current;
        let terminal = checked_terminal_transition(current, &self.config.policy_hash)?;
        let payload = TerminalReceiptOutboxPayload {
            schema: TERMINAL_RECEIPT_OUTBOX_SCHEMA.to_owned(),
            operation_id: terminal.operation_id().to_owned(),
            request_binding_hash: terminal.request_binding_hash().to_owned(),
            terminal_state: terminal.state(),
            terminal_dispatch_state: terminal.dispatch_state(),
            terminal_coordinator_lease_epoch: terminal.coordinator_lease_epoch(),
            terminal_version: terminal.version(),
            terminal_last_error: None,
            receipt_authority_id: format!("kernel:{}", kernel_pin.id().to_hex()),
            receipt: issued.receipt,
            executor_receipt: Some(issued.executor_receipt.clone()),
        };
        self.ensure_receipt_persistence_ready()?;
        self.validate_anchored_terminal_payload(store, &terminal, &payload, kernel_pin)?;
        let action = AdmissionCleanupAction::pending(
            current,
            AdmissionCleanupActionKind::TerminalReceipt,
            &payload,
        )?;
        let staged =
            self.swap_terminal_receipt_with_action(store, current, &terminal, action.clone())?;
        // This operation cannot report success while another lease holder
        // still owes the publication, even if the CAS has committed.
        if !self.claim_and_publish_terminal_receipt(store, &staged, &action, || {
            self.validate_anchored_terminal_payload(store, &staged, &payload, kernel_pin)?;
            self.record_terminal_outbox_receipt(original, &payload.receipt)
        })? {
            return Err(KernelError::Internal(
                "governed terminal receipt is pending under another lease".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
