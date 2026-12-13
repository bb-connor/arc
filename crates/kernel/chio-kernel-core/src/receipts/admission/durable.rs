//! A durable dispatch has a committed outcome and a separate terminal
//! projection. Neither a serialized projection nor a native Allow permit
//! conveys the host's authority to sign that outcome.

use chio_core_types::capability::scope::{Constraint, Operation};
use chio_core_types::crypto::{sha256_hex, RoleSigner};
use chio_core_types::receipt::body::{ChioReceipt, ChioReceiptBody};
use chio_core_types::receipt::decision::Decision;
use chio_core_types::receipt::kinds::{
    BoundaryClass, ReceiptKind, RedactionMode, ToolOrigin, TrustLevel,
};
use chio_core_types::receipt::metadata::{
    DeliveryContract, DeliveryResult, CHANNEL_METADATA_KEY, DELIVERY_CONTRACT_METADATA_KEY,
    DELIVERY_CONTRACT_SCHEMA,
};
use chio_core_types::receipt::signing::{
    ReceiptSigningHandle, CHIO_RECEIPT_SIGNING_NONCE_METADATA_KEY,
};
use serde_json::Value;

use super::{
    check_content, sign_checked_body, valid_digest, valid_text, ReceiptOperation, ReceiptSigner,
    ReceiptSigningError,
};
use crate::capability_verify::{SecurityBindingState, VerifiedCapability};
use crate::scope::MatchedGrant;

/// Projection of the host's consumed attempt. The host supplies the actual
/// grant from the original full verification, authenticated caller, committed
/// operation metadata and decision independently of the body. Only the owner
/// of the underlying role signer can install a projection function.
pub struct DurableTerminalBinding<'a> {
    pub verified: &'a VerifiedCapability,
    pub selected: MatchedGrant<'a>,
    pub agent_id: &'a str,
    pub operation: ReceiptOperation<'a>,
    pub namespace: &'a str,
    pub policy_hash: &'a str,
    pub server_id: &'a str,
    pub tool_name: &'a str,
    pub arguments: &'a Value,
    pub projection: &'a Value,
    pub decision: &'a Decision,
    pub resolved: &'a [u8],
    pub delivered_value: bool,
    pub body: ChioReceiptBody,
    pub visible: ReceiptSigningHandle,
}

impl DurableTerminalBinding<'_> {
    fn check_admission(&self) -> Result<(), ReceiptSigningError> {
        let mismatch = || ReceiptSigningError::AdmissionMismatch;
        let grant = self
            .verified
            .scope()
            .grants
            .get(self.selected.index)
            .ok_or_else(mismatch)?;
        let body = &self.body;
        if body.signer != self.operation.signer {
            return Err(ReceiptSigningError::SignerKeyMismatch);
        }
        if !self.verified.has_full_verification()
            || !matches!(
                self.verified.security_binding(),
                SecurityBindingState::Absent
            )
            || self.agent_id != self.verified.subject().to_hex()
            || !core::ptr::eq(grant, self.selected.grant)
            || (grant.server_id != self.server_id && grant.server_id != "*")
            || (grant.tool_name != self.tool_name && grant.tool_name != "*")
            || !grant.operations.contains(&Operation::Invoke)
            || body.subject != Some(self.verified.subject())
            || body.capability_id != self.verified.id()
            || body.tenant_id.as_deref() != self.operation.tenant_id
            || body.tool_server != self.server_id
            || body.tool_name != self.tool_name
            || &body.action.parameters != self.arguments
            || !body.action.verify_hash().unwrap_or(false)
            || !valid_digest(self.policy_hash)
            || body.policy_hash != self.policy_hash
            || !valid_text(&body.id, 512)
            || body.receipt_kind != ReceiptKind::MediatedDecision
            || body.boundary_class != BoundaryClass::Prevent
            || body.observation_outcome.is_some()
            || body.tool_origin != ToolOrigin::CallerExecuted
            || body.redaction_mode != RedactionMode::None
            || !body.actor_chain.is_empty()
            || body.trust_level != TrustLevel::Mediated
            || body.decision.as_ref() != Some(self.decision)
        {
            return Err(mismatch());
        }
        let metadata = body.metadata.as_ref().ok_or_else(mismatch)?;
        let context = metadata.get("receipt_context").ok_or_else(mismatch)?;
        self.operation.validate(
            context
                .get("request_id")
                .and_then(Value::as_str)
                .ok_or_else(mismatch)?,
        )?;
        let operation_id = self.operation.operation_id.ok_or_else(mismatch)?;
        let attribution = metadata.get("attribution").ok_or_else(mismatch)?;
        let index = u32::try_from(self.selected.index).map_err(|_| mismatch())?;
        let depth = u32::try_from(self.verified.delegation_depth()).map_err(|_| mismatch())?;
        let projection = self.projection;
        let time = projection
            .get("trusted_time_unix_ms")
            .and_then(Value::as_u64)
            .ok_or_else(mismatch)?;
        if !valid_digest(self.namespace)
            || context
                .get("request_namespace_digest")
                .and_then(Value::as_str)
                != Some(self.namespace)
            || metadata.get("admission_operation") != Some(projection)
            || metadata.get("protocol_admission").is_some()
            || metadata.get(CHANNEL_METADATA_KEY).is_some()
            || metadata
                .get(CHIO_RECEIPT_SIGNING_NONCE_METADATA_KEY)
                .is_some()
            || projection.get("operation_id").and_then(Value::as_str) != Some(operation_id)
            || projection.get("request_id").and_then(Value::as_str)
                != Some(self.operation.request_id)
            || projection
                .get("request_namespace_digest")
                .and_then(Value::as_str)
                != Some(self.namespace)
            || !projection
                .get("retained_dispatch_commit")
                .is_some_and(Value::is_object)
            || time == 0
            || body.timestamp != time / 1000
            || attribution
                .as_object()
                .is_none_or(|fields| fields.len() != 4)
            || attribution.get("grant_index").and_then(Value::as_u64) != Some(u64::from(index))
            || attribution.get("delegation_depth").and_then(Value::as_u64) != Some(u64::from(depth))
            || attribution.get("subject_key").and_then(Value::as_str) != Some(self.agent_id)
            || attribution.get("issuer_key").and_then(Value::as_str)
                != Some(self.verified.issuer().to_hex().as_str())
        {
            return Err(mismatch());
        }
        Ok(())
    }

    // Only a failed digest contract permits a different public preimage.
    // The payload and its digest must stay out of the mismatch commitment.
    fn check_delivery(&self, visible: &[u8]) -> Result<(), ReceiptSigningError> {
        let mismatch = || ReceiptSigningError::AdmissionMismatch;
        let mut digest = None;
        for constraint in &self.selected.grant.constraints {
            if let Constraint::OutputDigestSha256(value) = constraint {
                if !valid_digest(value) || digest.replace(value.as_str()).is_some() {
                    return Err(mismatch());
                }
            }
        }
        let denied = crate::formal_core::delivery_denies_settlement(
            digest,
            &sha256_hex(self.resolved),
            self.delivered_value,
        );
        let expected_block = digest
            .map(|expected| {
                serde_json::to_value(DeliveryContract {
                    schema: DELIVERY_CONTRACT_SCHEMA.into(),
                    expected_digest: expected.into(),
                    observed_digest: sha256_hex(visible),
                    result: if denied {
                        DeliveryResult::Mismatched
                    } else {
                        DeliveryResult::Matched
                    },
                })
            })
            .transpose()
            .map_err(|_| mismatch())?;
        if self
            .body
            .metadata
            .as_ref()
            .and_then(|m| m.get(DELIVERY_CONTRACT_METADATA_KEY))
            != expected_block.as_ref()
        {
            return Err(mismatch());
        }
        let state = self
            .projection
            .get("projected_state")
            .and_then(Value::as_str);
        if denied {
            if !matches!(self.decision, Decision::Deny { guard, .. } if guard == "delivery_contract")
                || state != Some("denied_after_delivery")
                || visible.strip_prefix(b"chio.delivery-mismatch.redacted.v1\0")
                    != digest.map(str::as_bytes)
            {
                return Err(mismatch());
            }
        } else if state != Some("completed")
            || visible != self.resolved
            || !matches!(self.decision, Decision::Allow)
                && !matches!(self.decision, Decision::Incomplete { .. } if !self.delivered_value)
        {
            return Err(mismatch());
        }
        Ok(())
    }
}

type Projection<'a, Attempt> =
    fn(Attempt) -> Result<DurableTerminalBinding<'a>, ReceiptSigningError>;

/// A Receipt slot accepting one private, move-only attempt per signature.
/// The caller cannot swap a body or output after the host has classified it.
pub struct DurableTerminalSigner<'key, 'request, Attempt> {
    signer: ReceiptSigner<'key>,
    project: Projection<'request, Attempt>,
}

impl<'key, 'request, Attempt> DurableTerminalSigner<'key, 'request, Attempt> {
    /// Install the durable host's projector at its original role backend.
    ///
    /// # Errors
    /// Refuses a non-Receipt role.
    pub fn new(
        signer: &'key RoleSigner,
        project: Projection<'request, Attempt>,
    ) -> Result<Self, ReceiptSigningError> {
        Ok(Self {
            signer: ReceiptSigner::new(signer)?,
            project,
        })
    }

    /// Consume the original attempt and the checked public content.
    ///
    /// # Errors
    /// Refuses conflicting evidence, content, role or signing key.
    pub fn sign(&self, attempt: Attempt) -> Result<ChioReceipt, ReceiptSigningError> {
        let binding = (self.project)(attempt)?;
        binding.check_admission()?;
        binding.check_delivery(binding.visible.canonical_content())?;
        let (_, content) = binding.visible.into_parts();
        let body = check_content(binding.body, &content)?;
        sign_checked_body(body, &self.signer)
    }
}

#[cfg(test)]
#[path = "durable_tests.rs"]
mod tests;
