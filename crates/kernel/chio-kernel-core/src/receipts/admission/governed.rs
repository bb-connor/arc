//! One classified, already committed active response can produce one kernel
//! wrapper of its authenticated executor completion. No ordinary Allow permit,
//! compensation, or replay of stored evidence can supply the host attempt.

use alloc::string::String;
use alloc::vec::Vec;

use chio_core_types::capability::governance::{GovernedResponseEffect, ACTIVE_RESPONSE_SERVER_ID};
use chio_core_types::capability::scope::Operation;
use chio_core_types::capability::token::CapabilityToken;
use chio_core_types::crypto::{canonical_json_bytes, sha256_hex, KeyId, PublicKey, RoleSigner};
use chio_core_types::receipt::body::{ChioReceipt, ChioReceiptBody};
use chio_core_types::receipt::decision::Decision;
use chio_core_types::receipt::kinds::{
    BoundaryClass, ObservationOutcome, ReceiptKind, RedactionMode, ToolOrigin, TrustLevel,
};
use chio_core_types::receipt::receipt_body_ref;
use chio_core_types::receipt::security::{
    ActiveDefenseEffectOutcomeCommitment, ActiveDefenseReceiptBody,
};
use chio_core_types::receipt::signing::ReceiptSigningHandle;
use chio_core_types::Hash;
use chio_security_types::ports::ResponseDispatchApproval;
use chio_security_types::ResponseEffectKind;
use serde::Deserialize;
use serde_json::json;

use super::{
    check_content, sign_checked_body, valid_digest, valid_text, ReceiptOperation, ReceiptSigner,
    ReceiptSigningError,
};
use crate::capability_verify::{SecurityBindingState, VerifiedCapability};
use ReceiptSigningError::AdmissionMismatch;

/// Borrowed projection of the live host's original classified commit. The
/// host checks the installation, lease, approval and exact dispatch before
/// projecting. Neither receipt may supply a key or select an operation.
pub struct GovernedTerminalBinding<'a> {
    pub verified: &'a VerifiedCapability,
    pub operator_token: &'a CapabilityToken,
    pub operation: ReceiptOperation<'a>,
    pub ordered_effects: &'a [GovernedResponseEffect],
    pub request_binding_hash: &'a str,
    pub policy_hash: &'a str,
    pub terminal_version: u64,
    pub executor_key: &'a PublicKey,
    pub executor_receipt: &'a ChioReceipt,
    pub body: ChioReceiptBody,
    pub visible: ReceiptSigningHandle,
}

/// Check that the original operator can be represented by a governed terminal
/// receipt before the host reserves the operation or dispatches any effect.
/// The host supplies the authenticated token, verified intent and independent
/// installation keys. Success grants no authority to dispatch or sign.
///
/// # Errors
/// Returns [`ReceiptSigningError::AdmissionMismatch`] for an unsupported
/// operator, an inconsistent identity or a missing exact effect grant.
pub fn validate_governed_terminal_operator(
    verified: &VerifiedCapability,
    operator_token: &CapabilityToken,
    ordered_effects: &[GovernedResponseEffect],
    executor_key: &PublicKey,
    receipt_key: &PublicKey,
) -> Result<(), ReceiptSigningError> {
    check_operator(
        verified,
        operator_token,
        ordered_effects,
        executor_key,
        receipt_key.id(),
    )
}

fn check_operator(
    operator: &VerifiedCapability,
    operator_token: &CapabilityToken,
    ordered_effects: &[GovernedResponseEffect],
    executor_key: &PublicKey,
    receipt_key: KeyId,
) -> Result<(), ReceiptSigningError> {
    if !operator.matches_verified_token_body(operator_token)
        || operator.delegation_depth() != 0
        || operator.uses_aggregate_budget()
        || operator_token.budget_share_bps.is_some()
        || !matches!(operator.security_binding(), SecurityBindingState::Absent)
        || operator.subject() != executor_key.id()
        || operator.issuer() == executor_key.id()
        || operator.issuer() == receipt_key
        || ordered_effects.is_empty()
    {
        return Err(AdmissionMismatch);
    }

    // Keep the same exact, unconditional effect grants as live admission.
    // An ordinary tool grant or wildcard cannot authorize containment.
    for effect in ordered_effects {
        if !operator.scope().grants.iter().any(|grant| {
            grant.server_id == ACTIVE_RESPONSE_SERVER_ID
                && grant.tool_name == effect.tool_name()
                && grant.operations.contains(&Operation::Invoke)
                && grant.constraints.is_empty()
                && grant.max_invocations.is_none()
                && grant.max_cost_per_invocation.is_none()
                && grant.max_total_cost.is_none()
                && grant.dpop_required.is_none()
        }) {
            return Err(AdmissionMismatch);
        }
    }
    Ok(())
}

impl GovernedTerminalBinding<'_> {
    fn check_executor(
        &self,
        operation_id: &str,
        tenant: &str,
    ) -> Result<String, ReceiptSigningError> {
        let receipt = self.executor_receipt;
        if receipt.signer != self.executor_key.id()
            || receipt.subject.is_some()
            || receipt.tenant_id.as_deref() != Some(tenant)
            || receipt.policy_hash != self.policy_hash
            || receipt.capability_id != "chio.active-defense.system"
            || receipt.tool_server != "chio.kernel"
            || receipt.receipt_kind != ReceiptKind::TraceObservation
            || receipt.boundary_class != BoundaryClass::DetectOnly
            || receipt.observation_outcome != Some(ObservationOutcome::Observed)
            || receipt.decision.is_some()
            || receipt.tool_origin != ToolOrigin::ChioInternal
            || receipt.redaction_mode != RedactionMode::Redacted
            || receipt.trust_level != TrustLevel::Verified
            || !receipt.actor_chain.is_empty()
            || !receipt.evidence.is_empty()
            || !receipt.verify_signature(self.executor_key).unwrap_or(false)
        {
            return Err(AdmissionMismatch);
        }

        let metadata = receipt.metadata.as_ref().ok_or(AdmissionMismatch)?;
        let evidence = ActiveDefenseReceiptBody::deserialize(
            metadata
                .get("active_defense_body")
                .ok_or(AdmissionMismatch)?,
        )
        .map_err(|_| AdmissionMismatch)?;
        let (response, dispatch, effects) = match &evidence {
            ActiveDefenseReceiptBody::ResponseCompletion(body) => {
                (&body.response, &body.execution_dispatch, &body.effects)
            }
            ActiveDefenseReceiptBody::LiftRollbackCompletion(body) => {
                (&body.response, &body.execution_dispatch, &body.effects)
            }
            _ => return Err(AdmissionMismatch),
        };
        let dispatch = dispatch.as_ref().ok_or(AdmissionMismatch)?;
        let ResponseDispatchApproval::Governed {
            admission_operation_id,
            admission_operation_version,
            ..
        } = &dispatch.approval
        else {
            return Err(AdmissionMismatch);
        };
        let token = canonical_json_bytes(self.operator_token).map_err(|_| AdmissionMismatch)?;
        let header = evidence.header();
        if admission_operation_id.as_str() != operation_id
            || admission_operation_version.checked_add(1) != Some(self.terminal_version)
            || Hash::from_bytes(*dispatch.authorization_capability_hash.as_bytes()).to_hex()
                != sha256_hex(&token)
            || response.action_id.as_str() != self.operation.request_id
            || Hash::from_bytes(*response.policy.policy_hash.as_bytes()).to_hex()
                != self.policy_hash
            || containment_effects(effects.as_slice()) != self.ordered_effects
            || header.tenant_id.as_str() != tenant
            || receipt.timestamp != header.occurred_at_unix_ms / 1_000
            || receipt.tool_name != evidence.kind().as_str()
        {
            return Err(AdmissionMismatch);
        }

        let evidence_id = evidence.evidence_id().map_err(|_| AdmissionMismatch)?;
        let digest = evidence.body_digest().map_err(|_| AdmissionMismatch)?;
        if receipt.content_hash != Hash::from_bytes(*digest.as_bytes()).to_hex()
            || receipt.action.parameters
                != json!({
                    "evidence_id": evidence_id.as_str(),
                    "kind": evidence.kind().as_str(),
                    "transition_id": header.transition_id.as_str(),
                })
            || !receipt.action.verify_hash().unwrap_or(false)
            || metadata
                != &json!({
                    "active_defense_body": evidence,
                    "active_defense_evidence_id": evidence_id.as_str(),
                    "occurred_at_unix_ms": header.occurred_at_unix_ms,
                })
        {
            return Err(AdmissionMismatch);
        }

        // The reference excludes the hedged signature. Verify the exact
        // envelope first, and independently bind the handle to this domain.
        let canonical = canonical_json_bytes(&receipt.body()).map_err(|_| AdmissionMismatch)?;
        if self
            .visible
            .canonical_content()
            .strip_prefix(b"chio.kernel.receipt-body-ref.v1\0")
            != Some(canonical.as_slice())
        {
            return Err(AdmissionMismatch);
        }
        Ok(receipt_body_ref(receipt)
            .map_err(|_| AdmissionMismatch)?
            .to_hex())
    }

    fn check_wrapper(&self) -> Result<(), ReceiptSigningError> {
        let body = &self.body;
        if body.signer != self.operation.signer {
            return Err(ReceiptSigningError::SignerKeyMismatch);
        }
        let operation_id = self.operation.operation_id.ok_or(AdmissionMismatch)?;
        let tenant = self.operation.tenant_id.ok_or(AdmissionMismatch)?;
        let metadata = body.metadata.as_ref().ok_or(AdmissionMismatch)?;
        let request_id = metadata
            .pointer("/receipt_context/request_id")
            .and_then(serde_json::Value::as_str)
            .ok_or(AdmissionMismatch)?;
        self.operation.validate(request_id)?;
        if !valid_digest(self.request_binding_hash)
            || !valid_digest(self.policy_hash)
            || body.policy_hash != self.policy_hash
            || !valid_text(&body.id, 512)
            || body.subject != Some(self.verified.subject())
            || body.capability_id != self.verified.id()
            || body.tenant_id.as_deref() != Some(tenant)
            || body.tool_server != "chio.kernel"
            || body.tool_name != "governed_active_response"
            || body.decision != Some(Decision::Allow)
            || body.receipt_kind != ReceiptKind::MediatedDecision
            || body.boundary_class != BoundaryClass::Prevent
            || body.tool_origin != ToolOrigin::CallerExecuted
            || body.redaction_mode != RedactionMode::None
            || body.observation_outcome.is_some()
            || !body.actor_chain.is_empty()
            || !body.evidence.is_empty()
            || body.trust_level != TrustLevel::Mediated
            || body.action.parameters
                != json!({
                    "operation_id": operation_id,
                    "request_binding_hash": self.request_binding_hash,
                    "executor_receipt_id": self.executor_receipt.id,
                })
            || !body.action.verify_hash().unwrap_or(false)
        {
            return Err(AdmissionMismatch);
        }
        check_operator(
            self.verified,
            self.operator_token,
            self.ordered_effects,
            self.executor_key,
            self.operation.signer,
        )?;
        let reference = self.check_executor(operation_id, tenant)?;
        if body.content_hash != reference
            || metadata
                != &json!({
                    "receipt_context": { "request_id": request_id },
                    "protocol_admission": { "admission_operation": {
                        "operation_id": operation_id,
                        "state": "completed",
                        "dispatch_state": "effect_completed",
                        "version": self.terminal_version,
                        "last_error": null,
                    }},
                    "active_response_terminal_evidence": {
                        "executor_receipt_id": self.executor_receipt.id,
                        "executor_receipt_hash": reference,
                        "executor_receipt_key": self.executor_receipt.signer.to_hex(),
                    },
                })
        {
            return Err(AdmissionMismatch);
        }
        Ok(())
    }
}

// The governed intent records the first occurrence of each containment
// effect. Escalation alone never grants the operator a containment action.
fn containment_effects(
    effects: &[ActiveDefenseEffectOutcomeCommitment],
) -> Vec<GovernedResponseEffect> {
    let mut ordered = Vec::new();
    for effect in effects {
        let kind = match effect.effect.kind {
            ResponseEffectKind::EscalateAlert => continue,
            ResponseEffectKind::ThrottleSession => GovernedResponseEffect::ThrottleSession,
            ResponseEffectKind::RestrictEgress => GovernedResponseEffect::RestrictEgress,
            ResponseEffectKind::SuspendSession => GovernedResponseEffect::SuspendSession,
            ResponseEffectKind::SuspendCapabilitySet => {
                GovernedResponseEffect::SuspendCapabilitySet
            }
            ResponseEffectKind::FreezeIssuance => GovernedResponseEffect::FreezeIssuance,
        };
        if !ordered.contains(&kind) {
            ordered.push(kind);
        }
    }
    ordered
}

type Projection<'a, Attempt> =
    fn(Attempt) -> Result<GovernedTerminalBinding<'a>, ReceiptSigningError>;

/// A Receipt slot that accepts only the host's move-only, live completion attempt.
pub struct GovernedTerminalSigner<'key, 'request, Attempt> {
    signer: ReceiptSigner<'key>,
    project: Projection<'request, Attempt>,
}

impl<'key, 'request, Attempt> GovernedTerminalSigner<'key, 'request, Attempt> {
    /// Install the host projector for the original Receipt backend.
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

    /// Consume the classified attempt and the bound executor preimage.
    ///
    /// # Errors
    /// Refuses a conflicting grant, operation, executor proof, content or signer.
    pub fn sign(&self, attempt: Attempt) -> Result<ChioReceipt, ReceiptSigningError> {
        let binding = (self.project)(attempt)?;
        binding.check_wrapper()?;
        let (_, content) = binding.visible.into_parts();
        let body = check_content(binding.body, &content)?;
        sign_checked_body(body, &self.signer)
    }
}

#[cfg(test)]
mod tests;
