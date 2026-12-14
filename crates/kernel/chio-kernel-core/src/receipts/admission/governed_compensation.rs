//! A fresh governed reservation can be compensated only before dispatch.
//! The host classifies the original approval cancellation. The portable
//! signer can produce only the corresponding terminal denial.

use alloc::string::String;

use chio_core_types::capability::governance::GovernedResponseEffect;
use chio_core_types::capability::token::CapabilityToken;
use chio_core_types::crypto::{canonical_json_bytes, sha256_hex, PublicKey, RoleSigner};
use chio_core_types::receipt::body::{ChioReceipt, ChioReceiptBody};
use chio_core_types::receipt::decision::Decision;
use chio_core_types::receipt::kinds::{
    BoundaryClass, ReceiptKind, RedactionMode, ToolOrigin, TrustLevel,
};
use chio_core_types::receipt::signing::ReceiptSigningHandle;
use serde::Serialize;
use serde_json::json;

use super::{
    check_content, sign_checked_body, valid_digest, valid_text,
    validate_governed_terminal_operator, ReceiptOperation, ReceiptSigner, ReceiptSigningError,
};
use crate::capability_verify::VerifiedCapability;
use ReceiptSigningError::AdmissionMismatch;

// Prepared (0) -> ApprovalReserved (1) -> CompensationPending (2) ->
// CompensatedBeforeDispatch (3). Recovery leases are outside this live path.
const TERMINAL_VERSION: u64 = 3;
const TERMINAL_STATE: &str = "compensated_before_dispatch";

/// Projection of a consumed, host-private cancellation attempt. The host
/// checks the original reservation, lease, approval cancellation and live
/// installation before projecting. No field is resolved from the receipt.
pub struct GovernedCompensationBinding<'a> {
    pub verified: &'a VerifiedCapability,
    pub operator_token: &'a CapabilityToken,
    pub operation: ReceiptOperation<'a>,
    pub ordered_effects: &'a [GovernedResponseEffect],
    pub coordinator_authority_id: &'a str,
    pub request_binding_hash: &'a str,
    pub policy_hash: &'a str,
    pub authorization_capability_hash: &'a str,
    /// Original pending approval action authenticated by the host before cancellation.
    pub approval_action_id: &'a str,
    pub terminal_version: u64,
    pub reason: &'a str,
    pub executor_key: &'a PublicKey,
    pub receipt_key: &'a PublicKey,
    pub body: ChioReceiptBody,
    pub visible: ReceiptSigningHandle,
}

// Reproduce security_admission_operation::derive_operation_id, fixing its
// kind to GovernedActiveResponse. A tool operation with otherwise identical
// inputs must not authorize this wrapper.
fn governed_operation_id(
    coordinator_authority_id: &str,
    request_id: &str,
    capability_id: &str,
    authorization_capability_hash: &str,
    request_binding_hash: &str,
) -> Result<String, ReceiptSigningError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct OperationIdentity<'a> {
        kind: &'static str,
        coordinator_authority_id: &'a str,
        request_id: &'a str,
        capability_id: &'a str,
        authorization_capability_hash: &'a str,
        request_binding_hash: &'a str,
    }
    let canonical = canonical_json_bytes(&OperationIdentity {
        kind: "governed_active_response",
        coordinator_authority_id,
        request_id,
        capability_id,
        authorization_capability_hash,
        request_binding_hash,
    })
    .map_err(|_| AdmissionMismatch)?;
    let mut bytes = b"chio.security-admission-operation.v1\0".to_vec();
    bytes.extend_from_slice(&canonical);
    Ok(sha256_hex(&bytes))
}

impl GovernedCompensationBinding<'_> {
    fn check(&self) -> Result<(), ReceiptSigningError> {
        let body = &self.body;
        if body.signer != self.operation.signer || body.signer != self.receipt_key.id() {
            return Err(ReceiptSigningError::SignerKeyMismatch);
        }
        validate_governed_terminal_operator(
            self.verified,
            self.operator_token,
            self.ordered_effects,
            self.executor_key,
            self.receipt_key,
        )?;
        let metadata = body.metadata.as_ref().ok_or(AdmissionMismatch)?;
        let request_id = metadata
            .pointer("/receipt_context/request_id")
            .and_then(serde_json::Value::as_str)
            .ok_or(AdmissionMismatch)?;
        self.operation.validate(request_id)?;
        let operation_id = self.operation.operation_id.ok_or(AdmissionMismatch)?;
        let tenant = self.operation.tenant_id.ok_or(AdmissionMismatch)?;
        let token = canonical_json_bytes(self.operator_token).map_err(|_| AdmissionMismatch)?;
        if self.terminal_version != TERMINAL_VERSION
            || self.verified.id().is_empty()
            || self.verified.id().len() > 512
            || self.verified.id().contains('\0')
            || !valid_digest(self.coordinator_authority_id)
            || !valid_digest(self.request_binding_hash)
            || !valid_digest(self.policy_hash)
            || !valid_digest(self.approval_action_id)
            || sha256_hex(&token) != self.authorization_capability_hash
            || operation_id
                != governed_operation_id(
                    self.coordinator_authority_id,
                    self.operation.request_id,
                    self.verified.id(),
                    self.authorization_capability_hash,
                    self.request_binding_hash,
                )?
            || body.policy_hash != self.policy_hash
            || body.capability_id != self.verified.id()
            || body.subject != Some(self.verified.subject())
            || body.tenant_id.as_deref() != Some(tenant)
        {
            return Err(AdmissionMismatch);
        }

        // The host already applied bounded_admission_error. Preserve the
        // exact UTF-8 bytes in both the decision and the terminal projection.
        if self.reason.is_empty()
            || self.reason.len() > 1_024
            || self.reason.contains('\0')
            || !matches!(&body.decision, Some(Decision::Deny { reason, guard })
                if reason == self.reason && guard == "kernel.admission_compensation")
            || !valid_text(&body.id, 512)
            || body.tool_server != "chio.kernel"
            || body.tool_name != "admission_compensation"
            || body.receipt_kind != ReceiptKind::MediatedDecision
            || body.boundary_class != BoundaryClass::Prevent
            || body.observation_outcome.is_some()
            || body.tool_origin != ToolOrigin::CallerExecuted
            || body.redaction_mode != RedactionMode::None
            || !body.actor_chain.is_empty()
            || !body.evidence.is_empty()
            || body.trust_level != TrustLevel::Mediated
            || self.visible.canonical_content() != b"null"
        {
            return Err(AdmissionMismatch);
        }
        if body.action.parameters
            != json!({
                "operation_id": operation_id,
                "request_binding_hash": self.request_binding_hash,
                "terminal_state": TERMINAL_STATE,
            })
            || !body.action.verify_hash().unwrap_or(false)
            || metadata
                != &json!({
                    "receipt_context": { "request_id": request_id },
                    "protocol_admission": { "admission_operation": {
                        "operation_id": operation_id,
                        "approval_action_id": self.approval_action_id,
                        "state": TERMINAL_STATE,
                        "dispatch_state": "not_started",
                        "version": self.terminal_version,
                        "last_error": self.reason,
                    }},
                    "chio_runtime": { "identity_disposition": "terminal" },
                })
        {
            return Err(AdmissionMismatch);
        }
        Ok(())
    }
}

type Projection<'a, Attempt> =
    fn(Attempt) -> Result<GovernedCompensationBinding<'a>, ReceiptSigningError>;

/// A Receipt slot restricted to live governed pre-dispatch compensation.
pub struct GovernedCompensationSigner<'key, 'request, Attempt> {
    signer: ReceiptSigner<'key>,
    project: Projection<'request, Attempt>,
}

impl<'key, 'request, Attempt> GovernedCompensationSigner<'key, 'request, Attempt> {
    /// Install the original host's projector without querying the backend.
    ///
    /// # Errors
    /// Refuses any role other than Receipt.
    pub fn new(
        signer: &'key RoleSigner,
        project: Projection<'request, Attempt>,
    ) -> Result<Self, ReceiptSigningError> {
        Ok(Self {
            signer: ReceiptSigner::new(signer)?,
            project,
        })
    }

    /// Consume the host attempt once, checking every field before any key read.
    ///
    /// # Errors
    /// Refuses a conflicting operator, denial, operation, content or original key.
    pub fn sign(&self, attempt: Attempt) -> Result<ChioReceipt, ReceiptSigningError> {
        let binding = (self.project)(attempt)?;
        binding.check()?;
        let (_, content) = binding.visible.into_parts();
        let body = check_content(binding.body, &content)?;
        if self.signer.public_key()?.as_bytes() != binding.receipt_key.as_bytes() {
            return Err(ReceiptSigningError::SignerKeyMismatch);
        }
        let receipt = sign_checked_body(body, &self.signer)?;
        if !receipt
            .verify_signature(binding.receipt_key)
            .unwrap_or(false)
            || self.signer.public_key()?.as_bytes() != binding.receipt_key.as_bytes()
        {
            return Err(ReceiptSigningError::SignerKeyMismatch);
        }
        Ok(receipt)
    }
}

#[cfg(test)]
mod tests;
