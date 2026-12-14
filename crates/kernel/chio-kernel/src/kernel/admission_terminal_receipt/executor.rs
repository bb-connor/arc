//! Validate the executor statement before signing or replaying its kernel wrapper.
use super::{AdmissionOperation, AdmissionOperationStore, ChioKernel, KernelError};
use crate::kernel::active_response_coordinator::validate_active_response_terminal_executor_receipt;
use crate::kernel::active_response_operation_binding::{
    derive_active_response_operation_request_binding_hash, ActiveResponseOperationSeed,
};
use chio_core::receipt::body::ChioReceipt;
use chio_core::receipt::decision::{Decision, ToolCallAction};
use chio_core::receipt::kinds::{BoundaryClass, ReceiptKind, RedactionMode, ToolOrigin};
use chio_core::receipt::receipt_body_ref;
use chio_core::{canonical_json_bytes, sha256_hex};

/// Only the exact, already authenticated executor statement is projected.
/// The cleanup action separately retains the full signed envelope.
pub(super) struct ExecutorEvidence {
    pub(super) action: ToolCallAction,
    pub(super) metadata: serde_json::Value,
    pub(super) body_ref: String,
    pub(super) preimage: Vec<u8>,
    tenant_id: String,
    executor_id: chio_core_types::crypto::KeyId,
}

impl ChioKernel {
    pub(super) fn verified_terminal_executor(
        &self,
        store: &dyn AdmissionOperationStore,
        operation: &AdmissionOperation,
        receipt: &ChioReceipt,
    ) -> Result<ExecutorEvidence, KernelError> {
        let installed = self.active_response_executor.as_ref().ok_or_else(|| {
            KernelError::Internal("active-response executor authority is not installed".to_string())
        })?;
        let anchor = self.load_active_response_operation_anchor_with_store(store, operation)?;
        let binding = derive_active_response_operation_request_binding_hash(
            ActiveResponseOperationSeed {
                plan_hash: &anchor.plan_hash,
                executor_authority_id: &anchor.executor_authority_id,
                executor_authority_generation: anchor.executor_authority_generation,
                authorization_capability_hash: &anchor.authorization_capability_hash,
                governed_intent_hash: &anchor.governed_intent_hash,
                approval_set_hash: &anchor.approval_set_hash,
                admission_artifact_fingerprint: &anchor.admission_artifact_fingerprint,
            },
            operation.policy_hash(),
        )?;
        if binding != operation.request_binding_hash()
            || anchor.authorization_capability_hash != operation.authorization_capability_hash()
            || Some(anchor.approval_set_hash.as_str()) != operation.approval_set_hash()
        {
            return Err(KernelError::Internal(
                "active-response dispatch anchor changed the admitted request".to_string(),
            ));
        }
        // Use the identity captured at installation. An executor callback,
        // the operation journal and the receipt itself cannot introduce a key.
        validate_active_response_terminal_executor_receipt(
            operation,
            &anchor,
            receipt,
            &installed.identity,
        )?;
        let invalid = || {
            KernelError::Internal(
                "active-response executor statement could not be bound".to_string(),
            )
        };
        let tenant_id = receipt.tenant_id.clone().ok_or_else(invalid)?;
        let action = ToolCallAction::from_parameters(serde_json::json!({
            "operation_id": operation.operation_id(),
            "request_binding_hash": operation.request_binding_hash(),
            "executor_receipt_id": receipt.id,
        }))
        .map_err(|_| invalid())?;
        // ReceiptSigningHandle consumes the exact preimage. Refuse a change
        // to the core reference domain instead of signing a different digest.
        let body_ref = receipt_body_ref(receipt).map_err(|_| invalid())?.to_hex();
        let mut preimage = b"chio.kernel.receipt-body-ref.v1\0".to_vec();
        preimage.extend(canonical_json_bytes(&receipt.body()).map_err(|_| invalid())?);
        if sha256_hex(&preimage) != body_ref {
            return Err(invalid());
        }
        let metadata = serde_json::json!({
            "executor_receipt_id": receipt.id,
            "executor_receipt_hash": body_ref,
            "executor_receipt_key": receipt.signer.to_hex(),
        });
        Ok(ExecutorEvidence {
            action,
            metadata,
            body_ref,
            preimage,
            tenant_id,
            executor_id: installed.identity.subject().id(),
        })
    }
}

impl ExecutorEvidence {
    pub(super) fn require_wrapper(&self, wrapper: &ChioReceipt) -> Result<(), KernelError> {
        // Admission requires the verified operator subject to be the
        // installed executor. Check the signed claim against that constraint.
        // This comparison cannot supply a subject for issuance.
        if wrapper.subject != Some(self.executor_id)
            || wrapper.tenant_id.as_ref() != Some(&self.tenant_id)
            || wrapper.tool_server != "chio.kernel"
            || wrapper.tool_name != "governed_active_response"
            || !matches!(wrapper.decision, Some(Decision::Allow))
            || wrapper.receipt_kind != ReceiptKind::MediatedDecision
            || wrapper.boundary_class != BoundaryClass::Prevent
            || wrapper.tool_origin != ToolOrigin::CallerExecuted
            || wrapper.redaction_mode != RedactionMode::None
            || wrapper.observation_outcome.is_some()
            || wrapper.content_hash != self.body_ref
            || wrapper.action.parameters != self.action.parameters
            || wrapper.action.parameter_hash != self.action.parameter_hash
            || wrapper
                .metadata
                .as_ref()
                .and_then(|metadata| metadata.get("active_response_terminal_evidence"))
                != Some(&self.metadata)
        {
            return Err(KernelError::Internal(
                "active-response terminal wrapper changed its canonical executor evidence"
                    .to_string(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
