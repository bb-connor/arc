//! A failed release before dispatch is evidence of unfinished cleanup.
//! It can never issue a decision, complete an operation or authorize a charge.

use chio_core_types::capability::caveat::CapabilitySecurityBinding;
use chio_core_types::capability::scope::Operation;
use chio_core_types::crypto::{canonical_json_bytes, KeyId, RoleSigner};
use chio_core_types::receipt::body::{ChioReceipt, ChioReceiptBody};
use chio_core_types::receipt::governance::GovernedTransactionReceiptMetadata;
use chio_core_types::receipt::kinds::{
    BoundaryClass, ObservationOutcome, ReceiptKind, RedactionMode, ToolOrigin, TrustLevel,
};
use chio_core_types::receipt::metadata::{
    BUDGET_AUTHORITY_METADATA_KEY, CHANNEL_METADATA_KEY, FINANCIAL_METADATA_KEY,
    GOVERNED_TRANSACTION_METADATA_KEY,
};
use chio_core_types::receipt::signing::ReceiptSigningHandle;
use serde_json::Value;

use super::{
    check_content, sign_checked_body, valid_digest, ReceiptOperation, ReceiptSigner,
    ReceiptSigningError,
};
use crate::capability_verify::{SecurityBindingState, VerifiedCapability};
use crate::scope::{grant_covers, MatchedGrant};

/// Original inputs of the failed cleanup, projected from the host guard.
/// The verified capability identifies whose grant was being unwound. It
/// provides no authorization to dispatch the request or sign an Allow.
pub struct NativeCleanupBinding<'a> {
    pub verified: &'a VerifiedCapability,
    pub signer: KeyId,
    pub request_id: &'a str,
    pub namespace: &'a str,
    pub tenant_id: Option<&'a str>,
    pub server_id: &'a str,
    pub tool_name: &'a str,
    pub arguments: &'a Value,
    pub policy_hash: &'a str,
    /// Digest of the host's original, canonical fault report.
    pub metadata_hash: &'a str,
    pub grant_index: usize,
    /// Independently corroborated by the original invocation context.
    pub security_binding: Option<CapabilitySecurityBinding>,
}

// Only the signer installation chooses which matcher supplies the proof.
// In particular a portable refusal can never fall through to native matching.
enum Coverage<'a> {
    Portable,
    Native(MatchedGrant<'a>),
}

impl<'a> NativeCleanupBinding<'a> {
    fn matches_session(&self) -> bool {
        match (self.verified.security_binding(), &self.security_binding) {
            (SecurityBindingState::Absent, None) => true,
            (SecurityBindingState::Bound(signed), Some(expected)) => {
                signed.as_ref() == expected
                    && Some(signed.tenant_id.as_str()) == self.tenant_id
                    && signed.principal_id == self.verified.subject().to_hex()
                    && signed.server_id == self.server_id
            }
            _ => false,
        }
    }

    // A failed release may identify the original governed request and
    // its lineage. It cannot attest to approval, billing or settlement.
    fn matches_provenance(&self, metadata: &Value) -> bool {
        let Some(value) = metadata.get(GOVERNED_TRANSACTION_METADATA_KEY) else {
            return true;
        };
        let Ok(record) =
            serde_json::from_value::<GovernedTransactionReceiptMetadata>(value.clone())
        else {
            return false;
        };
        record.server_id == self.server_id
            && record.tool_name == self.tool_name
            && !record.intent_id.is_empty()
            && valid_digest(&record.intent_hash)
            && record.economic_authorization.is_none()
            && record.approval.is_none()
            && record.metered_billing.is_none()
            && record.commerce.is_none()
            && record.autonomy.is_none()
            && record.max_amount.is_none()
            // Refuse extra or null-valued authority fields even when
            // deserialization would ignore them.
            && serde_json::to_value(&record).is_ok_and(|canonical| &canonical == value)
    }

    fn matches_metadata(&self, metadata: &Value) -> bool {
        let (Ok(index), Ok(depth)) = (
            u32::try_from(self.grant_index),
            u32::try_from(self.verified.delegation_depth()),
        ) else {
            return false;
        };
        let (Some(context), Some(attribution), Some(runtime)) = (
            metadata.get("receipt_context").and_then(Value::as_object),
            metadata.get("attribution").and_then(Value::as_object),
            metadata.get("chio_runtime").and_then(Value::as_object),
        ) else {
            return false;
        };
        context.len() == 2
            && context.get("request_id").and_then(Value::as_str) == Some(self.request_id)
            && context
                .get("request_namespace_digest")
                .and_then(Value::as_str)
                == Some(self.namespace)
            && attribution.len() == 4
            && attribution.get("grant_index").and_then(Value::as_u64) == Some(u64::from(index))
            && attribution.get("delegation_depth").and_then(Value::as_u64) == Some(u64::from(depth))
            && attribution.get("subject_key").and_then(Value::as_str)
                == Some(self.verified.subject().to_hex().as_str())
            && attribution.get("issuer_key").and_then(Value::as_str)
                == Some(self.verified.issuer().to_hex().as_str())
            && runtime
                .get("pre_dispatch_cleanup_failed")
                .and_then(Value::as_bool)
                == Some(true)
            && runtime
                .get("pre_dispatch_cleanup_faults")
                .and_then(Value::as_array)
                .is_some_and(|faults| !faults.is_empty())
            && !runtime.contains_key("identity_disposition")
            && metadata.get("admission_operation").is_none()
            && metadata.get("protocol_admission").is_none()
            && metadata.get(FINANCIAL_METADATA_KEY).is_none()
            && metadata.get(BUDGET_AUTHORITY_METADATA_KEY).is_none()
            && metadata.get(CHANNEL_METADATA_KEY).is_none()
            && self.matches_provenance(metadata)
    }

    fn bind(
        self,
        body: ChioReceiptBody,
        content: &[u8],
        coverage: Coverage<'a>,
    ) -> Result<ChioReceiptBody, ReceiptSigningError> {
        if body.signer != self.signer {
            return Err(ReceiptSigningError::SignerKeyMismatch);
        }
        let metadata = body
            .metadata
            .as_ref()
            .ok_or(ReceiptSigningError::AdmissionMismatch)?;
        // This observation is scoped to the request. The durable operation,
        // when present, retains exclusive ownership of its terminal projection.
        ReceiptOperation {
            request_id: self.request_id,
            tenant_id: self.tenant_id,
            operation_id: None,
            signer: self.signer,
        }
        .validate(
            metadata
                .pointer("/receipt_context/request_id")
                .and_then(Value::as_str)
                .ok_or(ReceiptSigningError::AdmissionMismatch)?,
        )?;
        let grant = self
            .verified
            .scope()
            .grants
            .get(self.grant_index)
            .ok_or(ReceiptSigningError::AdmissionMismatch)?;
        let covered = match coverage {
            Coverage::Portable => matches!(
                grant_covers(grant, self.tool_name, self.server_id, self.arguments),
                Ok(true)
            ),
            // The native matcher checked the original argument object, model
            // metadata and route. It must return this exact verified grant.
            Coverage::Native(selected) => {
                selected.index == self.grant_index
                    && core::ptr::eq(grant, selected.grant)
                    && (grant.tool_name == self.tool_name || grant.tool_name == "*")
                    && (grant.server_id == self.server_id || grant.server_id == "*")
                    && grant.operations.contains(&Operation::Invoke)
            }
        };
        let subject = self.verified.subject();
        if !self.verified.has_full_verification()
            || !valid_digest(self.namespace)
            || !self.matches_session()
            || self.policy_hash.is_empty()
            || body.policy_hash != self.policy_hash
            || body.content_hash != self.metadata_hash
            || body.tenant_id.as_deref() != self.tenant_id
            || body.capability_id != self.verified.id()
            || body.subject != Some(subject)
            || body.tool_server != self.server_id
            || body.tool_name != self.tool_name
            || &body.action.parameters != self.arguments
            || !body.action.verify_hash().unwrap_or(false)
            || !covered
            || body.receipt_kind != ReceiptKind::TraceObservation
            || body.boundary_class != BoundaryClass::DetectOnly
            || body.observation_outcome != Some(ObservationOutcome::Observed)
            || body.tool_origin != ToolOrigin::ChioInternal
            || body.redaction_mode != RedactionMode::None
            || body.trust_level != TrustLevel::Verified
            || body.decision.is_some()
            || !body.actor_chain.is_empty()
            || !self.matches_metadata(metadata)
            || !canonical_json_bytes(metadata).is_ok_and(|bytes| bytes.as_slice() == content)
        {
            return Err(ReceiptSigningError::AdmissionMismatch);
        }
        Ok(body)
    }
}

type NativeProjector<'a, Fault> =
    fn(Fault) -> Result<(NativeCleanupBinding<'a>, MatchedGrant<'a>), ReceiptSigningError>;

enum Projector<'a, Fault> {
    Portable(fn(Fault) -> NativeCleanupBinding<'a>),
    Native(NativeProjector<'a, Fault>),
}

/// Receipt authority usable only with a consumed host cleanup fault.
/// The host installs the projector alongside its Receipt slot. It never
/// exposes the role signer to the code that assembles the proposed body.
pub struct NativeCleanupSigner<'key, 'request, Fault> {
    signer: ReceiptSigner<'key>,
    project: Projector<'request, Fault>,
}

impl<'key, 'request, Fault> NativeCleanupSigner<'key, 'request, Fault> {
    /// Bind the dedicated cleanup path to the host's frozen signing slot.
    ///
    /// # Errors
    /// Rejects a role other than Receipt.
    pub fn new(
        signer: &'key RoleSigner,
        project: fn(Fault) -> NativeCleanupBinding<'request>,
    ) -> Result<Self, ReceiptSigningError> {
        Ok(Self {
            signer: ReceiptSigner::new(signer)?,
            project: Projector::Portable(project),
        })
    }

    /// Install the native kernel's grant resolver with its Receipt slot.
    /// The projector must consume a failed release and resolve the selected
    /// grant on the original, verified request, including host constraints.
    /// It cannot supply a decision or a second grant on a failed match.
    ///
    /// # Errors
    /// Rejects a role other than Receipt.
    pub fn for_native_match(
        signer: &'key RoleSigner,
        project: NativeProjector<'request, Fault>,
    ) -> Result<Self, ReceiptSigningError> {
        Ok(Self {
            signer: ReceiptSigner::new(signer)?,
            project: Projector::Native(project),
        })
    }

    /// Consume the failure and its original canonical metadata.
    ///
    /// # Errors
    /// Refuses a different grant, tenant, content, purpose, request or signer.
    pub fn sign_with_handle(
        &self,
        fault: Fault,
        body: ChioReceiptBody,
        handle: ReceiptSigningHandle,
    ) -> Result<ChioReceipt, ReceiptSigningError> {
        let (_, content) = handle.into_parts();
        let body = check_content(body, &content)?;
        let (binding, coverage) = match &self.project {
            Projector::Portable(project) => (project(fault), Coverage::Portable),
            Projector::Native(project) => {
                let (binding, selected) = project(fault)?;
                (binding, Coverage::Native(selected))
            }
        };
        let body = binding.bind(body, &content, coverage)?;
        sign_checked_body(body, &self.signer)
    }
}
