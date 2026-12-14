//! Governed pre-dispatch compensation. Only a winning cancellation can
//! supply the signed envelope. Recovery compares the exact retained action.
use super::{
    security_admission_operation_metadata, validate_terminal_receipt_payload,
    AdmissionCleanupAction, AdmissionCleanupActionKind, AdmissionDispatchState, AdmissionOperation,
    AdmissionOperationKind, AdmissionOperationState, ChioKernel, KernelError, OriginalTerminal,
    TerminalReceiptOutboxPayload, TERMINAL_RECEIPT_OUTBOX_SCHEMA,
};
use crate::kernel::active_response_coordinator::IssuedGovernedCompensation;
use chio_core_types::crypto::{sha256_hex, PublicKey};
use chio_core_types::receipt::body::ChioReceiptBody;
use chio_core_types::receipt::decision::{Decision, ToolCallAction};
use chio_core_types::receipt::kinds::{
    BoundaryClass, ReceiptKind, RedactionMode, ToolOrigin, TrustLevel,
};
use chio_core_types::receipt::signing::ReceiptSigningHandle;
use chio_kernel_core::VerifiedCapability;

pub(in crate::kernel) struct GovernedCompensationDraft {
    pub(in crate::kernel) pending: AdmissionOperation,
    pub(in crate::kernel) terminal: AdmissionOperation,
    pub(in crate::kernel) body: ChioReceiptBody,
    pub(in crate::kernel) visible: ReceiptSigningHandle,
}

fn changed() -> KernelError {
    KernelError::Internal("governed cancellation lost its original binding".into())
}

fn projections(
    current: &AdmissionOperation,
    policy_hash: &str,
    reason: &str,
) -> Result<(AdmissionOperation, AdmissionOperation), KernelError> {
    if current.kind() != AdmissionOperationKind::GovernedActiveResponse
        || current.state() != AdmissionOperationState::ApprovalReserved
        || current.dispatch_state() != AdmissionDispatchState::NotStarted
        || current.version() != 1
        || current.policy_hash() != policy_hash
        || current.approval_set_hash().is_none()
        || current.last_error().is_some()
        || reason.is_empty()
        || reason.len() > 1_024
        || reason.contains('\0')
    {
        return Err(changed());
    }
    let project = |from: &AdmissionOperation, state| {
        from.transition_checked(
            state,
            AdmissionDispatchState::NotStarted,
            current.coordinator_lease_epoch(),
            Some(reason.to_owned()),
        )
    };
    let pending = project(current, AdmissionOperationState::CompensationPending)?;
    let terminal = project(&pending, AdmissionOperationState::CompensatedBeforeDispatch)?;
    Ok((pending, terminal))
}

impl ChioKernel {
    pub(in crate::kernel) fn prepare_governed_compensation(
        &self,
        current: &AdmissionOperation,
        operator: &VerifiedCapability,
        tenant: &str,
        reason: &str,
        key: &PublicKey,
        approval_action_id: &str,
    ) -> Result<GovernedCompensationDraft, KernelError> {
        let (pending, terminal) = projections(current, &self.config.policy_hash, reason)?;
        if operator.id() != current.capability_id() || tenant.is_empty() {
            return Err(changed());
        }
        let mut metadata = security_admission_operation_metadata(&terminal);
        metadata["receipt_context"] = serde_json::json!({ "request_id": terminal.request_id() });
        metadata["protocol_admission"]["admission_operation"]["approval_action_id"] =
            serde_json::Value::String(approval_action_id.to_owned());
        let metadata = crate::kernel::receipt_identity::with_identity_disposition(
            Some(metadata),
            crate::kernel::receipt_identity::IdentityDisposition::Terminal,
        );
        let content = b"null".to_vec();
        let body = ChioReceiptBody {
            id: crate::next_receipt_id("rcpt")?,
            timestamp: self.read_authority_time()?.as_secs(),
            capability_id: operator.id().to_owned(),
            tool_server: "chio.kernel".into(),
            tool_name: "admission_compensation".into(),
            action: ToolCallAction::from_parameters(serde_json::json!({
                "operation_id": terminal.operation_id(),
                "request_binding_hash": terminal.request_binding_hash(),
                "terminal_state": terminal.state().as_str(),
            }))
            .map_err(|error| KernelError::ReceiptSigningFailed(error.to_string()))?,
            decision: Some(Decision::Deny {
                reason: reason.to_owned(),
                guard: "kernel.admission_compensation".into(),
            }),
            receipt_kind: ReceiptKind::MediatedDecision,
            boundary_class: BoundaryClass::Prevent,
            observation_outcome: None,
            tool_origin: ToolOrigin::CallerExecuted,
            redaction_mode: RedactionMode::None,
            actor_chain: Vec::new(),
            content_hash: sha256_hex(&content),
            policy_hash: terminal.policy_hash().to_owned(),
            evidence: Vec::new(),
            metadata,
            trust_level: TrustLevel::Mediated,
            tenant_id: Some(tenant.to_owned()),
            signer: key.id(),
            subject: Some(operator.subject()),
        };
        Ok(GovernedCompensationDraft {
            pending,
            terminal,
            body,
            visible: ReceiptSigningHandle::from_content_preimage(content),
        })
    }

    pub(in crate::kernel) fn publish_governed_compensation(
        &self,
        issued: IssuedGovernedCompensation<'_>,
    ) -> Result<(), KernelError> {
        let IssuedGovernedCompensation {
            origin,
            current,
            pending,
            terminal,
            receipt,
            ..
        } = issued;
        let reason = terminal.last_error().ok_or_else(changed)?;
        let (expected_pending, expected_terminal) =
            projections(current, &self.config.policy_hash, reason)?;
        if expected_pending != pending || expected_terminal != terminal {
            return Err(changed());
        }
        let key = super::original::receipt_pin(origin.original)?;
        let payload = TerminalReceiptOutboxPayload {
            schema: TERMINAL_RECEIPT_OUTBOX_SCHEMA.to_owned(),
            operation_id: terminal.operation_id().to_owned(),
            request_binding_hash: terminal.request_binding_hash().to_owned(),
            terminal_state: terminal.state(),
            terminal_dispatch_state: terminal.dispatch_state(),
            terminal_coordinator_lease_epoch: terminal.coordinator_lease_epoch(),
            terminal_version: terminal.version(),
            terminal_last_error: Some(reason.to_owned()),
            receipt_authority_id: format!("kernel:{}", key.id().to_hex()),
            receipt,
            executor_receipt: None,
        };
        validate_terminal_receipt_payload(&terminal, &payload, key)?;
        let action = AdmissionCleanupAction::pending(
            current,
            AdmissionCleanupActionKind::TerminalReceipt,
            &payload,
        )?;
        let held =
            OriginalTerminal::retain(self, origin, current, Some(pending), terminal, action)?;
        let store = self
            .admission_operation_store
            .as_deref()
            .ok_or_else(changed)?;
        let staged = held.stage_first(self, store)?;
        if !self.recover_compensated_admission_operation(staged.operation_id())? {
            return Err(KernelError::Internal(
                "governed cancellation is pending".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
