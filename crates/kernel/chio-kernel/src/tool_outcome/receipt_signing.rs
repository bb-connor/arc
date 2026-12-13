//! Retained public signing selection, never a signing permit or private key.

use super::*;
use crate::admission_operation::{
    AdmissionCompensationStatus, AdmissionReceiptMetadataV1, AdmissionReceiptSchema,
    AdmissionTerminalReplay, OriginalAdmissionAuthority, RetainedToolAdmissionRequestV1,
    ADMISSION_RECEIPT_METADATA_KEY, LOCAL_SYSTEM_TENANT_ID, MAX_ADMISSION_TERMINAL_RECORD_BYTES,
};
use chio_core::receipt::{
    body::ChioReceipt,
    decision::{Decision, ToolCallAction},
    signing::CHIO_RECEIPT_SIGNING_NONCE_METADATA_KEY,
};
use chio_core::PublicKey;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrozenReceiptSigningIdentityV1 {
    public_key: PublicKey,
}

impl FrozenReceiptSigningIdentityV1 {
    pub(crate) fn new(public_key: PublicKey) -> Self {
        Self { public_key }
    }

    pub(crate) fn public_key(&self) -> &PublicKey {
        &self.public_key
    }
}

impl RawInvocationOutcomeV1 {
    /// Request equality only. A false result holds raw custody;
    /// the enclosing store must separately verify the retained begin commit.
    pub fn matches_compacted_original_request(
        &self,
        retained: &RetainedToolAdmissionRequestV1,
    ) -> bool {
        self.recovery_request()
            .is_ok_and(|request| retained.validate_request_material(&request).is_ok())
    }

    /// Data-only retention qualification. The fenced store must separately
    /// authenticate the Completed record, original request and sealed evidence.
    /// Signing selections outside the basic profile retain their raw identity material.
    pub fn supports_compacted_value_replay(&self) -> bool {
        self.recovery_request()
            .is_ok_and(|request| self.compactable_request(&request))
    }

    fn compactable_request(&self, request: &ToolCallRequest) -> bool {
        self.receipt_signing_identity.public_key.id() != request.capability.issuer
            && request.federated_origin_kernel_id.is_none()
            && matches!(self.output, InvocationOutputV1::Value { .. })
            && self.security_invocation_context.is_none()
            && self.original_security_dispatch_binding.is_none()
            && self.requires_security_release() == Ok(false)
            && self.federation_context_json.is_none()
            && self.caller_delivery_evidence.is_none()
            && self
                .receipt_metadata_snapshot
                .as_ref()
                .is_none_or(compactable_receipt_metadata)
    }

    /// A receipt alone cannot prove original custody or the independently
    /// sealed signature bytes. Legacy callers must retain the raw value.
    #[must_use]
    pub fn supports_compacted_value_receipt(&self, _receipt: &ChioReceipt) -> bool {
        false
    }

    /// Historical comparison only. Supply the independently projected receipt
    /// and the exact signed bytes from the qualified terminal record, never a
    /// receipt reconstructed from those same bytes.
    ///
    /// This does not authorize erasure. For every owner the fenced transaction
    /// must authenticate the begin and terminal commitments, resolved value,
    /// evaluation and financial evidence, and require Fresh custody through
    /// commit. Missing proof retains the raw bytes.
    #[must_use]
    pub fn supports_compacted_value_receipt_with_evidence(
        &self,
        operation: &AdmissionOperationV1,
        outcome: &ToolOutcomeRecordV1,
        retained: &RetainedToolAdmissionRequestV1,
        (authority, recovery): (&OriginalAdmissionAuthority, &crate::OriginalToolRecovery),
        receipt: &ChioReceipt,
        sealed_bytes: &[u8],
    ) -> bool {
        let binding = operation.binding();
        let Ok(request) = self.recovery_request() else {
            return false;
        };
        if !self.compactable_request(&request)
            || operation.state() != AdmissionOperationState::Completed
            || operation.dispatch_state() != AdmissionDispatchState::Terminal
            || operation.caller_dispatch_context_digest().is_some()
            || operation.native_dispatch_ledger_digest().is_some()
            || self
                .matched_grant_index()
                .ok()
                .and_then(|index| retained.retained_matching_grant(index))
                .is_none()
            || retained.native_security_authority_binding().is_some()
            || retained.validate_binding(binding).is_err()
            || retained.validate_request_material(&request).is_err()
            || recovery
                .require_original_historical(binding, &request, authority)
                .is_err()
        {
            return false;
        }
        let pin = authority.receipt_key();
        let matches_pin = |identity: &FrozenReceiptSigningIdentityV1| {
            identity.public_key().id() == pin.id()
                && identity.public_key().as_bytes() == pin.as_bytes()
        };
        if !matches_pin(&self.receipt_signing_identity)
            || !matches_pin(retained.frozen_receipt_signing_identity())
            || !exact_signed_receipt(receipt, sealed_bytes, pin, &request.capability.subject)
        {
            return false;
        }
        let Ok(blob) = self.canonical_blob() else {
            return false;
        };
        let Some(AdmissionTerminalReplay::Receipt { receipt_id, .. }) = operation.terminal_replay()
        else {
            return false;
        };
        let Some((output, _)) = outcome.resolved_output_ref() else {
            return false;
        };
        let Ok(action) = ToolCallAction::from_parameters(request.arguments.clone()) else {
            return false;
        };
        let persisted = binding.to_persisted();
        let tenant = persisted.authenticated_tenant_id.as_str();
        outcome.validate_canonical_blob(operation, &blob).is_ok()
            && receipt.id == receipt_id.as_str()
            && receipt.capability_id == request.capability.id
            && receipt.tool_server == request.server_id
            && receipt.tool_name == request.tool_name
            && receipt.action.parameters == action.parameters
            && receipt.action.parameter_hash == action.parameter_hash
            && receipt.policy_hash == binding.policy_hash().as_str()
            && receipt.tenant_id.as_deref() == (tenant != LOCAL_SYSTEM_TENANT_ID).then_some(tenant)
            && receipt.content_hash == output.digest().as_str()
            && matches!(
                receipt.decision,
                Some(Decision::Allow | Decision::Incomplete { .. })
            )
            && matches_terminal_metadata(receipt, operation, outcome)
    }

    pub(crate) fn receipt_signing_identity(&self) -> &FrozenReceiptSigningIdentityV1 {
        &self.receipt_signing_identity
    }
}

fn exact_signed_receipt(
    receipt: &ChioReceipt,
    sealed_bytes: &[u8],
    pin: &PublicKey,
    subject: &chio_core_types::crypto::KeyId,
) -> bool {
    let Ok(sealed) = chio_core::canonical::UntrustedJsonText::from_wire(
        sealed_bytes,
        MAX_ADMISSION_TERMINAL_RECORD_BYTES,
    )
    .and_then(|input| input.decode_canonical::<ChioReceipt>()) else {
        return false;
    };
    sealed.id == receipt.id
        && receipt.signer == pin.id()
        && chio_core::canonical::canonical_json_bytes(receipt)
            .is_ok_and(|bytes| bytes == sealed_bytes)
        && receipt
            .verify_signature_for_subject(pin, subject)
            .is_ok_and(|valid| valid)
}

fn matches_terminal_metadata(
    receipt: &ChioReceipt,
    operation: &AdmissionOperationV1,
    outcome: &ToolOutcomeRecordV1,
) -> bool {
    let Some(metadata) = receipt
        .metadata
        .as_ref()
        .filter(|value| compactable_receipt_metadata(value))
    else {
        return false;
    };
    if metadata
        .get(CHIO_RECEIPT_SIGNING_NONCE_METADATA_KEY)
        .and_then(Value::as_str)
        .is_none_or(str::is_empty)
    {
        return false;
    }
    let Some(record) = metadata.get(ADMISSION_RECEIPT_METADATA_KEY) else {
        return false;
    };
    let Ok(record) = serde_json::from_value::<AdmissionReceiptMetadataV1>(record.clone()) else {
        return false;
    };
    let Some(dispatch) = operation.dispatch_commit() else {
        return false;
    };
    let binding = operation.binding();
    record.schema == AdmissionReceiptSchema::V1
        && record.operation_id == *binding.operation_id()
        && record.request_id == *binding.request_id()
        && record.request_namespace_digest == *binding.request_namespace_digest()
        && record.request_binding_hash == *binding.request_binding_hash()
        && record.projected_operation_version == operation.version()
        && record.projected_state == AdmissionOperationState::Completed
        && record.projected_dispatch_state == AdmissionDispatchState::Terminal
        && record.coordinator_lease_epoch == operation.coordinator_lease_epoch()
        && record.retained_dispatch_commit.as_ref() == Some(dispatch)
        && record.compensation_status == AdmissionCompensationStatus::NotCompensated
        && record.tool_outcome_id.as_ref() == Some(outcome.outcome_id())
        && record.tool_outcome_version == Some(outcome.version())
        && record.trusted_time_unix_ms > 0
        && receipt.timestamp == record.trusted_time_unix_ms / 1_000
        && record.store_fence.store_uuid == dispatch.store_fence.store_uuid
        && record.store_fence.owner_epoch >= dispatch.store_fence.owner_epoch
}

fn compactable_receipt_metadata(metadata: &Value) -> bool {
    metadata.get("stream").is_none()
        && metadata.get("caller_delivery").is_none()
        && metadata
            .get(crate::finding_purchase::FINDING_PURCHASE_REPLAY_SNAPSHOT_METADATA_KEY)
            .is_none()
        && metadata
            .get(crate::finding_recovery::FINDING_RECOVERY_REPLAY_SNAPSHOT_METADATA_KEY)
            .is_none()
}

#[test]
fn compaction_requires_exact_signature_bytes_and_independent_pins(
) -> Result<(), Box<dyn std::error::Error>> {
    use chio_core_types::canonical::canonical_json_bytes;
    use chio_core_types::receipt::{
        body::ChioReceiptBody,
        kinds::{BoundaryClass, ReceiptKind, RedactionMode, ToolOrigin, TrustLevel},
        receipt_body_ref,
    };
    use chio_core_types::{AuthorityRole, Keypair, RoleSigner, Signature};
    use std::sync::Arc;
    let other = Keypair::from_seed(&[18; 32]).public_key();
    let subject = other.id();
    let key = Keypair::from_seed(&[17; 32]);
    let pin = key.public_key();
    let receipt = ChioReceipt::sign(
        ChioReceiptBody {
            id: "replay".into(),
            timestamp: 100,
            capability_id: "cap-1".into(),
            tool_server: "docs".into(),
            tool_name: "read".into(),
            action: ToolCallAction::from_parameters(serde_json::json!({}))?,
            decision: Some(Decision::Allow),
            receipt_kind: ReceiptKind::MediatedDecision,
            boundary_class: BoundaryClass::Prevent,
            observation_outcome: None,
            tool_origin: ToolOrigin::CallerExecuted,
            redaction_mode: RedactionMode::None,
            actor_chain: Vec::new(),
            content_hash: sha256_hex(b"content"),
            policy_hash: sha256_hex(b"policy"),
            evidence: Vec::new(),
            metadata: None,
            trust_level: TrustLevel::Mediated,
            tenant_id: None,
            signer: pin.id(),
            subject: Some(subject),
        },
        &RoleSigner::new(AuthorityRole::Receipt, Arc::new(key)),
    )?;
    let bytes = canonical_json_bytes(&receipt)?;
    assert!(exact_signed_receipt(&receipt, &bytes, &pin, &subject));
    assert!(!exact_signed_receipt(&receipt, &bytes, &pin, &pin.id()));
    assert!(!exact_signed_receipt(&receipt, &bytes, &other, &subject));
    let mut noncanonical = bytes.clone();
    noncanonical.push(b' ');
    assert!(!exact_signed_receipt(
        &receipt,
        &noncanonical,
        &pin,
        &subject
    ));
    let mut changed = receipt.clone();
    let mut signature = *changed.signature.as_bytes();
    signature[0] ^= 1;
    changed.signature = Signature::from_bytes(&signature)?;
    let changed_bytes = canonical_json_bytes(&changed)?;
    assert_eq!(receipt_body_ref(&receipt)?, receipt_body_ref(&changed)?);
    assert!(!exact_signed_receipt(
        &receipt,
        &changed_bytes,
        &pin,
        &subject
    ));
    assert!(!exact_signed_receipt(
        &changed,
        &changed_bytes,
        &pin,
        &subject
    ));
    Ok(())
}
