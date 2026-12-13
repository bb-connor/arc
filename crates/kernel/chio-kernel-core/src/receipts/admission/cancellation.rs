//! Evidence for cancellation after an ordinary native tool dispatch.
//!
//! Capture the grant before dispatch. The queue can later report a fault
//! under that same Receipt identity. It cannot convert the capture to an
//! Allow, supply a new subject, or issue a durable operation's terminal.

use alloc::string::String;
use chio_core_types::capability::caveat::CapabilitySecurityBinding;
use chio_core_types::capability::scope::Operation;
use chio_core_types::crypto::{canonical_json_bytes, sha256_hex, KeyId, RoleSigner};
use chio_core_types::receipt::body::{ChioReceipt, ChioReceiptBody};
use chio_core_types::receipt::decision::Decision;
use chio_core_types::receipt::economics::FinancialBudgetAuthorityReceiptMetadata;
use chio_core_types::receipt::governance::GovernedTransactionReceiptMetadata;
use chio_core_types::receipt::kinds::{
    BoundaryClass, ReceiptKind, RedactionMode, ToolOrigin, TrustLevel,
};
use chio_core_types::receipt::metadata::{
    BUDGET_AUTHORITY_METADATA_KEY, CHANNEL_METADATA_KEY, FINANCIAL_METADATA_KEY,
    GOVERNED_TRANSACTION_METADATA_KEY,
};
use chio_core_types::receipt::signing::ReceiptSigningHandle;
use serde_json::Value;

use super::{
    check_content, sign_checked_body, valid_digest, valid_text, ReceiptOperation, ReceiptSigner,
    ReceiptSigningError,
};
use crate::capability_verify::{SecurityBindingState, VerifiedCapability};
use crate::scope::MatchedGrant;

const FAILURE: &str = "post-effect finalization failed; output withheld";
const CREDENTIAL_FAILURE: &str = "dispatch credential commit failed after tool execution";
const FAULT: &str = "post_effect_fault";
const UNKNOWN: &str = "dispatch_credential_retention_outcome_unknown";
const DISPOSITION: &str = "payment_credential_disposition";

/// Payment information already established by the rail before dispatch.
/// Neither case grants permission to capture or refund a payment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeCancellationPayment<'a> {
    /// A reversible authorization still in custody.
    Held(&'a str),
    /// The rail already confirmed final prepayment.
    PrepaidFinal(&'a str),
}

/// Original dispatch inputs, independent of the candidate receipt.
/// The native resolver matches the request, including host constraints,
/// and projects that same grant from the fully verified capability.
pub struct NativeCancellationBinding<'a> {
    pub verified: &'a VerifiedCapability,
    pub signer: KeyId,
    pub request_id: &'a str,
    pub tenant_id: Option<&'a str>,
    pub namespace: &'a str,
    pub evaluation_id: &'a str,
    pub policy_hash: &'a str,
    pub server_id: &'a str,
    pub tool_name: &'a str,
    pub arguments: &'a Value,
    pub grant_index: usize,
    pub security_binding: Option<CapabilitySecurityBinding>,
    /// Original rail outcome, independent of the candidate's financial block.
    pub payment: Option<NativeCancellationPayment<'a>>,
    /// Native projection of the authorized hold, derived from the original budget mutation.
    pub budget_authority: Option<&'a Value>,
    /// Provenance produced by the host's validated governed request projection.
    pub governed_request: Option<&'a Value>,
    pub started_at_ms: u64,
}

impl NativeCancellationBinding<'_> {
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

    fn matches_grant(&self, selected: MatchedGrant<'_>) -> bool {
        let Some(grant) = self.verified.scope().grants.get(self.grant_index) else {
            return false;
        };
        self.verified.has_full_verification()
            && selected.index == self.grant_index
            && core::ptr::eq(selected.grant, grant)
            && (grant.server_id == self.server_id || grant.server_id == "*")
            && (grant.tool_name == self.tool_name || grant.tool_name == "*")
            && grant.operations.contains(&Operation::Invoke)
    }

    fn check_ordinary(
        &self,
        selected: MatchedGrant<'_>,
        template: &ChioReceiptBody,
    ) -> Result<(), ReceiptSigningError> {
        if template.signer != self.signer {
            return Err(ReceiptSigningError::SignerKeyMismatch);
        }
        if !self.matches_grant(selected)
            || !self.matches_session()
            || template.subject != Some(self.verified.subject())
            || template.capability_id != self.verified.id()
            || template.tenant_id.as_deref() != self.tenant_id
            || template.tool_server != self.server_id
            || template.tool_name != self.tool_name
            || template.policy_hash != self.policy_hash
            || self.policy_hash.is_empty()
            || &template.action.parameters != self.arguments
            || !template.action.verify_hash().unwrap_or(false)
            || !valid_text(&template.id, 512)
            || template.receipt_kind != ReceiptKind::MediatedDecision
            || template.boundary_class != BoundaryClass::Prevent
            || template.observation_outcome.is_some()
            || template.tool_origin != ToolOrigin::CallerExecuted
            || template.redaction_mode != RedactionMode::None
            || !template.actor_chain.is_empty()
            || template.trust_level != TrustLevel::Mediated
            || template.content_hash != sha256_hex(b"null")
        {
            return Err(ReceiptSigningError::AdmissionMismatch);
        }
        self.check_metadata(
            template
                .metadata
                .as_ref()
                .ok_or(ReceiptSigningError::AdmissionMismatch)?,
        )?;
        Ok(())
    }

    fn check_metadata(&self, metadata: &Value) -> Result<(), ReceiptSigningError> {
        let mismatch = ReceiptSigningError::AdmissionMismatch;
        let context = metadata.get("receipt_context").ok_or(mismatch)?;
        ReceiptOperation {
            request_id: self.request_id,
            tenant_id: self.tenant_id,
            operation_id: None,
            signer: self.signer,
        }
        .validate(
            context
                .get("request_id")
                .and_then(Value::as_str)
                .ok_or(ReceiptSigningError::AdmissionMismatch)?,
        )?;
        let (Ok(index), Ok(depth)) = (
            u32::try_from(self.grant_index),
            u32::try_from(self.verified.delegation_depth()),
        ) else {
            return Err(ReceiptSigningError::AdmissionMismatch);
        };
        let attribution = metadata
            .get("attribution")
            .and_then(Value::as_object)
            .ok_or(ReceiptSigningError::AdmissionMismatch)?;
        if !valid_digest(self.namespace)
            || !valid_text(self.evaluation_id, 512)
            || context
                .get("request_namespace_digest")
                .and_then(Value::as_str)
                != Some(self.namespace)
            || context.get("evaluation_id").and_then(Value::as_str) != Some(self.evaluation_id)
            || attribution.len() != 4
            || attribution.get("grant_index").and_then(Value::as_u64) != Some(u64::from(index))
            || attribution.get("delegation_depth").and_then(Value::as_u64) != Some(u64::from(depth))
            || attribution.get("subject_key").and_then(Value::as_str)
                != Some(self.verified.subject().to_hex().as_str())
            || attribution.get("issuer_key").and_then(Value::as_str)
                != Some(self.verified.issuer().to_hex().as_str())
            || metadata.get("admission_operation").is_some()
            || metadata.get("protocol_admission").is_some()
            || metadata.get(CHANNEL_METADATA_KEY).is_some()
            || !original_payment(metadata, self.payment)
            || !retained_budget_only(metadata, self.budget_authority)
            || !original_governed_request(
                metadata,
                self.governed_request,
                self.server_id,
                self.tool_name,
            )
        {
            return Err(ReceiptSigningError::AdmissionMismatch);
        }
        Ok(())
    }
}

// Only an exact statement about the original rail result belongs here.
// The two cases have distinct, closed two-field representations.
fn original_payment(metadata: &Value, original: Option<NativeCancellationPayment<'_>>) -> bool {
    let Some(block) = metadata.get(FINANCIAL_METADATA_KEY) else {
        return original.is_none();
    };
    let Some(payment) = original else {
        return false;
    };
    let (id, matches_state) = match payment {
        NativeCancellationPayment::Held(id) => (
            id,
            block
                .get("payment_authorization_retained")
                .and_then(Value::as_bool)
                == Some(true),
        ),
        NativeCancellationPayment::PrepaidFinal(id) => (
            id,
            block.get("settlement_status").and_then(Value::as_str) == Some("settled"),
        ),
    };
    matches_state
        && !id.is_empty()
        && block.as_object().is_some_and(|fields| fields.len() == 2)
        && block.get("payment_reference").and_then(Value::as_str) == Some(id)
}

// Independently projected by the host from the original charge. Only
// pre-dispatch events may accompany the held authorization. A later
// release, settlement or mediated spend requires its own evidence.
fn retained_budget_only(metadata: &Value, original: Option<&Value>) -> bool {
    let Some(block) = metadata.get(BUDGET_AUTHORITY_METADATA_KEY) else {
        return original.is_none();
    };
    if Some(block) != original {
        return false;
    }
    let mut budget = block.clone();
    let Some(native) = budget.as_object_mut() else {
        return false;
    };
    if !matches!(
        native
            .remove("cleanup_custody")
            .as_ref()
            .and_then(Value::as_str),
        Some("fresh" | "replayed" | "unknown")
    ) {
        return false;
    }
    if let Some(capture) = native.remove("invocation_capture") {
        let Some(fields) = capture.as_object() else {
            return false;
        };
        if !fields
            .get("invocation_count_after")
            .is_some_and(Value::is_u64)
            || !fields.iter().all(|(key, value)| match key.as_str() {
                "event_id" => value.is_string(),
                "budget_commit_index" | "invocation_count_after" => value.is_u64(),
                _ => false,
            })
        {
            return false;
        }
    }
    let Ok(hold) =
        serde_json::from_value::<FinancialBudgetAuthorityReceiptMetadata>(budget.clone())
    else {
        return false;
    };
    hold.terminal.is_none()
        && !hold.hold_id.is_empty()
        && serde_json::to_value(&hold).is_ok_and(|typed| typed == budget)
}

// The original validated request may identify an approved intent. Its
// projection cannot supply a new economic authorization at cancellation.
fn original_governed_request(
    metadata: &Value,
    original: Option<&Value>,
    server_id: &str,
    tool_name: &str,
) -> bool {
    let Some(block) = metadata.get(GOVERNED_TRANSACTION_METADATA_KEY) else {
        return original.is_none();
    };
    let Ok(record) = serde_json::from_value::<GovernedTransactionReceiptMetadata>(block.clone())
    else {
        return false;
    };
    Some(block) == original
        && record.server_id == server_id
        && record.tool_name == tool_name
        && !record.intent_id.is_empty()
        && valid_digest(&record.intent_hash)
        && record.economic_authorization.is_none()
        && serde_json::to_value(&record).is_ok_and(|typed| &typed == block)
}

/// Opaque record of the original, fully verified cancellation template.
/// It has no signer, serialization or conversion to a successful admission.
pub struct NativeCancellationAdmission {
    signer: KeyId,
    started_at_ms: u64,
    fingerprint: String,
}

impl NativeCancellationAdmission {
    /// Check the matched grant and freeze the native fault template.
    ///
    /// # Errors
    /// Refuses a changed identity, operation, grant, payload or fault purpose.
    pub fn from_native_match(
        binding: NativeCancellationBinding<'_>,
        selected: MatchedGrant<'_>,
        template: &ChioReceiptBody,
    ) -> Result<Self, ReceiptSigningError> {
        binding.check_ordinary(selected, template)?;
        if template.timestamp != 0 {
            return Err(ReceiptSigningError::AdmissionMismatch);
        }
        Ok(Self {
            signer: binding.signer,
            started_at_ms: binding.started_at_ms,
            fingerprint: fingerprint(template, binding.started_at_ms, true)?,
        })
    }

    fn check(&self, body: &ChioReceiptBody) -> Result<(), ReceiptSigningError> {
        if body.signer != self.signer {
            return Err(ReceiptSigningError::SignerKeyMismatch);
        }
        if body.timestamp < self.started_at_ms / 1_000
            || fingerprint(body, self.started_at_ms, false)? != self.fingerprint
        {
            return Err(ReceiptSigningError::AdmissionMismatch);
        }
        Ok(())
    }
}

// The host can record the failure step and time after dispatch. Hash every
// other field, including the original nonce, approval, session and economic
// evidence. This comparison never supplies the bytes sent to the signer.
fn fingerprint(
    body: &ChioReceiptBody,
    started_at_ms: u64,
    preparing: bool,
) -> Result<String, ReceiptSigningError> {
    let refuse = || ReceiptSigningError::AdmissionMismatch;
    let Some(Decision::Cancelled { reason }) = &body.decision else {
        return Err(refuse());
    };
    let mut frozen = body.clone();
    let runtime = frozen
        .metadata
        .as_mut()
        .and_then(|v| v.get_mut("chio_runtime"))
        .and_then(Value::as_object_mut)
        .ok_or_else(refuse)?;
    if runtime.get("identity_disposition").and_then(Value::as_str) != Some("terminal")
        || runtime.get("evaluation_started_at").and_then(Value::as_u64) != Some(started_at_ms)
    {
        return Err(refuse());
    }
    let fault = runtime.remove(FAULT).ok_or_else(refuse)?;
    let fields = fault.as_object().ok_or_else(refuse)?;
    let step = fields
        .get("step")
        .and_then(Value::as_str)
        .ok_or_else(refuse)?;
    let code = fields
        .get("code")
        .and_then(Value::as_str)
        .ok_or_else(refuse)?;
    let prior = fields.get("original_receipt_id").ok_or_else(refuse)?;
    if !valid_text(step, 128)
        || !valid_text(code, 512)
        || (!prior.is_null() && !prior.as_str().is_some_and(|id| valid_text(id, 512)))
        || fields.keys().any(|key| {
            !matches!(
                key.as_str(),
                "step" | "code" | "original_receipt_id" | "observed_at"
            )
        })
        || fields.get("observed_at").is_some_and(|t| {
            !t.as_u64()
                .is_some_and(|ms| ms >= started_at_ms && ms / 1_000 <= body.timestamp)
        })
        || ((step == "drop") != (code == "CHIO-KERNEL-POST-EFFECT-DROP"))
        || (step == "drop" && (!prior.is_null() || fields.len() != 3))
        || (preparing && step != "drop")
    {
        return Err(refuse());
    }
    if step == "credential_commit" {
        if reason != CREDENTIAL_FAILURE
            || runtime.remove(UNKNOWN) != Some(Value::Bool(true))
            || runtime.remove(DISPOSITION).as_ref().and_then(Value::as_str)
                != Some("retention_outcome_unknown")
        {
            return Err(refuse());
        }
    } else if reason != FAILURE
        || runtime.contains_key(UNKNOWN)
        || runtime.contains_key(DISPOSITION)
    {
        return Err(refuse());
    }
    // Both recognized reasons are exclusively cancellations.
    frozen.decision = None;
    frozen.timestamp = 0;
    let bytes = canonical_json_bytes(&frozen).map_err(|_| refuse())?;
    Ok(sha256_hex(&bytes))
}

type FaultProjection<'a, Fault> =
    fn(Fault) -> Result<&'a NativeCancellationAdmission, ReceiptSigningError>;

/// A Receipt slot with a host-installed projection from a queued fault.
/// The host owns the fault type. Only its recovery worker can submit it.
pub struct NativeCancellationSigner<'key, 'evidence, Fault> {
    signer: ReceiptSigner<'key>,
    project: FaultProjection<'evidence, Fault>,
}

impl<'key, 'evidence, Fault> NativeCancellationSigner<'key, 'evidence, Fault> {
    /// Install the projection beside the selected Receipt slot.
    ///
    /// # Errors
    /// Rejects a signer allocated to another role.
    pub fn new(
        signer: &'key RoleSigner,
        project: FaultProjection<'evidence, Fault>,
    ) -> Result<Self, ReceiptSigningError> {
        Ok(Self {
            signer: ReceiptSigner::new(signer)?,
            project,
        })
    }

    /// Consume the host's fault attempt with a verified null preimage.
    ///
    /// # Errors
    /// Refuses any mismatch with the prepared cancellation or signing key.
    pub fn sign_with_handle(
        &self,
        fault: Fault,
        body: ChioReceiptBody,
        handle: ReceiptSigningHandle,
    ) -> Result<ChioReceipt, ReceiptSigningError> {
        let (_, content) = handle.into_parts();
        let body = check_content(body, &content)?;
        if content.as_slice() != b"null" {
            return Err(ReceiptSigningError::AdmissionMismatch);
        }
        (self.project)(fault)?.check(&body)?;
        sign_checked_body(body, &self.signer)
    }
}

/// Original live dispatch and the cancellation assembled by its owner.
/// The host supplies the kernel-classified reason independently of the
/// candidate. It also owns the verified grant and the actual null preimage.
/// No field here can stand in for a queued recovery authorization.
pub struct NativeCancellationReturn<'a> {
    pub binding: NativeCancellationBinding<'a>,
    pub selected: MatchedGrant<'a>,
    pub reason: &'a str,
    pub body: ChioReceiptBody,
    pub content: ReceiptSigningHandle,
}

type ReturnProjection<'a, Attempt> =
    fn(Attempt) -> Result<NativeCancellationReturn<'a>, ReceiptSigningError>;

/// A Receipt slot for a cancellation observed while the original invocation
/// is still live. The projection consumes the host's private attempt. The
/// caller cannot pass a different body or handle after classification.
pub struct NativeCancellationReturnSigner<'key, 'request, Attempt> {
    signer: ReceiptSigner<'key>,
    project: ReturnProjection<'request, Attempt>,
}

impl<'key, 'request, Attempt> NativeCancellationReturnSigner<'key, 'request, Attempt> {
    /// Install the original owner's projection at the Receipt role.
    ///
    /// # Errors
    /// Rejects a signer allocated to any other role.
    pub fn new(
        signer: &'key RoleSigner,
        project: ReturnProjection<'request, Attempt>,
    ) -> Result<Self, ReceiptSigningError> {
        Ok(Self {
            signer: ReceiptSigner::new(signer)?,
            project,
        })
    }

    /// Consume an actual transport return from the host. The admission clock
    /// and original classification are fixed. Recovery has a separate clock
    /// and fault record and cannot submit a live return.
    ///
    /// # Errors
    /// Rejects a change in signing identity, grant, decision, time or content.
    pub fn sign(&self, attempt: Attempt) -> Result<ChioReceipt, ReceiptSigningError> {
        let NativeCancellationReturn {
            binding,
            selected,
            reason,
            body,
            content,
        } = (self.project)(attempt)?;
        let (_, content) = content.into_parts();
        let body = check_content(body, &content)?;
        binding.check_ordinary(selected, &body)?;
        let runtime = body
            .metadata
            .as_ref()
            .and_then(|metadata| metadata.get("chio_runtime"))
            .and_then(Value::as_object)
            .ok_or(ReceiptSigningError::AdmissionMismatch)?;
        if content.as_slice() != b"null"
            || body.timestamp != binding.started_at_ms / 1_000
            || reason.is_empty()
            || !matches!(body.decision.as_ref(), Some(Decision::Cancelled { reason: actual }) if actual == reason)
            || runtime.get("identity_disposition").and_then(Value::as_str) != Some("terminal")
            || runtime.contains_key(FAULT)
            || runtime.contains_key(UNKNOWN)
            || runtime.contains_key(DISPOSITION)
            || runtime
                .get("evaluation_started_at")
                .is_some_and(|value| value.as_u64() != Some(binding.started_at_ms))
        {
            return Err(ReceiptSigningError::AdmissionMismatch);
        }
        sign_checked_body(body, &self.signer)
    }
}
