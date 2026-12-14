//! Evidence for signing the result of a particular allowed invocation.

use alloc::string::{String, ToString};

use chio_core_types::crypto::{canonical_json_bytes, sha256_hex, KeyId};
use chio_core_types::receipt::body::{
    prepare_receipt_body_for_signing, ChioReceipt, ChioReceiptBody,
};
use chio_core_types::receipt::decision::Decision;
use chio_core_types::receipt::kinds::ReceiptKind;
use chio_core_types::receipt::metadata::{FinancialBlock, FINANCIAL_METADATA_KEY};
use chio_core_types::receipt::signing::ReceiptSigningHandle;
use serde_json::Value;

use super::{check_content, sign_checked_body, ReceiptSigner, ReceiptSigningError};
use crate::{
    evaluate_full_with_evidence, BudgetRegistry, CapabilityEvidenceContext, EvaluateInput,
    EvaluationVerdict, TrustRootResolver,
};

mod cancellation;
pub use cancellation::{
    NativeCancellationAdmission, NativeCancellationBinding, NativeCancellationPayment,
    NativeCancellationReturn, NativeCancellationReturnSigner, NativeCancellationSigner,
};

mod cleanup;
pub use cleanup::{NativeCleanupBinding, NativeCleanupSigner};

mod durable;
pub use durable::{DurableTerminalBinding, DurableTerminalSigner};

mod governed;
pub use governed::{
    validate_governed_terminal_operator, GovernedTerminalBinding, GovernedTerminalSigner,
};

mod governed_compensation;
pub use governed_compensation::{GovernedCompensationBinding, GovernedCompensationSigner};

mod native;
pub use native::{NativeReceiptBinding, NativeReceiptSigner};

/// Trusted inputs frozen by the host for this invocation. The host authenticates
/// the session, proves subject possession and selects the Receipt role key.
/// Never assemble these values by reading the proposed receipt.
#[derive(Debug, Clone, Copy)]
pub struct ReceiptOperation<'a> {
    /// Request in the authenticated session's namespace.
    pub request_id: &'a str,
    /// Authenticated tenant, absent only for a single-tenant deployment.
    pub tenant_id: Option<&'a str>,
    /// Original durable admission id, if the host uses durable admission.
    pub operation_id: Option<&'a str>,
    /// Receipt key selected from the request's authority snapshot.
    pub signer: KeyId,
}

// Match the native admission identifier and tenant limits. Padded values must
// fail rather than alias a different operation after normalization.
fn valid_text(value: &str, limit: usize) -> bool {
    !value.is_empty()
        && value.len() <= limit
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl ReceiptOperation<'_> {
    fn validate(&self, request_id: &str) -> Result<(), ReceiptSigningError> {
        if self.request_id != request_id
            || !valid_text(self.request_id, 512)
            || self
                .tenant_id
                .is_some_and(|tenant| !valid_text(tenant, 256))
            || self.operation_id.is_some_and(|id| !valid_digest(id))
        {
            return Err(ReceiptSigningError::AdmissionMismatch);
        }
        Ok(())
    }
}

/// One signing attempt for a verified allow decision. Private fields and no
/// deserializer prevent a mutable verdict, request or serialized body from
/// granting signing authority. The host can move this value to a signing task.
pub struct ReceiptAdmission {
    request_id: String,
    tenant_id: Option<String>,
    operation_id: Option<String>,
    signer: KeyId,
    capability_id: String,
    subject: KeyId,
    issuer: KeyId,
    grant_index: usize,
    delegation_depth: usize,
    host_evaluation: Option<HostEvaluation>,
    server_id: String,
    tool_name: String,
    parameter_hash: String,
}

struct HostEvaluation {
    namespace: String,
    evaluation_id: String,
}

impl core::fmt::Debug for ReceiptAdmission {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ReceiptAdmission").finish_non_exhaustive()
    }
}

/// Evaluate once and capture signing evidence before returning the verdict.
/// A denial has no admission, even when an earlier step verified a signature.
/// The normal full evaluator checks the subject, grant, guards and budget.
///
/// # Errors
///
/// Invalid host context or noncanonical arguments fail before budget admission.
pub fn evaluate_for_receipt(
    input: EvaluateInput<'_>,
    evidence: CapabilityEvidenceContext<'_>,
    trust_root: &dyn TrustRootResolver,
    budgets: &mut dyn BudgetRegistry,
    operation: ReceiptOperation<'_>,
) -> Result<(EvaluationVerdict, Option<ReceiptAdmission>), ReceiptSigningError> {
    let request = input.request;
    operation.validate(&request.request_id)?;
    let parameter_hash = sha256_hex(
        &canonical_json_bytes(&request.arguments)
            .map_err(|_| ReceiptSigningError::AdmissionMismatch)?,
    );
    let verdict = evaluate_full_with_evidence(input, evidence, trust_root, budgets);
    if !verdict.is_allow() {
        return Ok((verdict, None));
    }
    let (Some(verified), Some(grant_index)) = (&verdict.verified, verdict.matched_grant_index)
    else {
        return Err(ReceiptSigningError::AdmissionMismatch);
    };
    let admission = ReceiptAdmission {
        request_id: operation.request_id.to_string(),
        tenant_id: operation.tenant_id.map(ToString::to_string),
        operation_id: operation.operation_id.map(ToString::to_string),
        signer: operation.signer,
        capability_id: verified.id().to_string(),
        subject: verified.subject(),
        issuer: verified.issuer(),
        grant_index,
        delegation_depth: verified.delegation_depth(),
        host_evaluation: None,
        server_id: request.server_id.clone(),
        tool_name: request.tool_name.clone(),
        parameter_hash,
    };
    Ok((verdict, Some(admission)))
}

impl ReceiptAdmission {
    // A fresh charge records the signed capability issuer, just as the host
    // does when reserving a hold. Recovery uses the original reservation
    // instead and cannot mint a fresh admission to reconstruct its holder.
    fn matches_financial(&self, metadata: &Value, index: u32, depth: u32) -> bool {
        let Some(value) = metadata.get(FINANCIAL_METADATA_KEY) else {
            return true;
        };
        if !value.is_object() {
            return false;
        }
        let Ok(Some(FinancialBlock::Charged(charge))) =
            FinancialBlock::from_metadata(Some(metadata))
        else {
            return false;
        };
        // Keep the same currency representation as the SQLite cost projection.
        // The host still owns the accounting transition and settlement proof.
        charge.grant_index == index
            && charge.delegation_depth == depth
            && charge.root_budget_holder == self.issuer.to_hex()
            && charge.currency.len() == 3
            && charge
                .currency
                .bytes()
                .all(|byte| byte.is_ascii_uppercase())
    }

    // The claim log reads both projections. Neither may contradict the
    // effective capability, even if the other one is absent or correct.
    fn matches_attribution(&self, metadata: &Value) -> bool {
        let (Ok(index), Ok(depth)) = (
            u32::try_from(self.grant_index),
            u32::try_from(self.delegation_depth),
        ) else {
            return false;
        };
        if !self.matches_financial(metadata, index, depth) {
            return false;
        }
        let Some(attribution) = metadata.get("attribution") else {
            return self.host_evaluation.is_none();
        };
        attribution
            .as_object()
            .is_some_and(|fields| fields.len() == 4)
            && attribution.get("grant_index").and_then(Value::as_u64) == Some(u64::from(index))
            && attribution.get("delegation_depth").and_then(Value::as_u64) == Some(u64::from(depth))
            && attribution.get("subject_key").and_then(Value::as_str)
                == Some(self.subject.to_hex().as_str())
            && attribution.get("issuer_key").and_then(Value::as_str)
                == Some(self.issuer.to_hex().as_str())
    }

    fn matches_context(&self, context: &Value) -> bool {
        if context.get("request_id").and_then(Value::as_str) != Some(self.request_id.as_str()) {
            return false;
        }
        let namespace = context.get("request_namespace_digest");
        let evaluation = context.get("evaluation_id");
        match &self.host_evaluation {
            None => namespace.is_none() && evaluation.is_none(),
            Some(host) => {
                namespace.and_then(Value::as_str) == Some(host.namespace.as_str())
                    && evaluation.and_then(Value::as_str) == Some(host.evaluation_id.as_str())
            }
        }
    }

    // Metadata is only checked against the independent admission. It can
    // neither identify the subject nor upgrade a portable request to durable.
    fn matches_operation(&self, body: &ChioReceiptBody) -> bool {
        let Some(metadata) = body.metadata.as_ref() else {
            return false;
        };
        let request_id = Some(self.request_id.as_str());
        // The protocol outbox has a different nested operation format and
        // needs its own original evidence. Never treat it as a plain request.
        if metadata.get("protocol_admission").is_some()
            || !metadata
                .get("receipt_context")
                .is_some_and(|context| self.matches_context(context))
            || !self.matches_attribution(metadata)
        {
            return false;
        }
        match (&self.operation_id, metadata.get("admission_operation")) {
            (None, None) => true,
            (Some(id), Some(record)) => {
                record.get("operation_id").and_then(Value::as_str) == Some(id.as_str())
                    && record.get("request_id").and_then(Value::as_str) == request_id
            }
            _ => false,
        }
    }

    fn bind(self, mut body: ChioReceiptBody) -> Result<ChioReceiptBody, ReceiptSigningError> {
        if body.signer != self.signer {
            return Err(ReceiptSigningError::SignerKeyMismatch);
        }
        if body.capability_id != self.capability_id
            || body.tenant_id != self.tenant_id
            || body.tool_server != self.server_id
            || body.tool_name != self.tool_name
            || body.receipt_kind != ReceiptKind::MediatedDecision
            || body.decision != Some(Decision::Allow)
            || body.subject.is_some_and(|subject| subject != self.subject)
            || body.action.parameter_hash != self.parameter_hash
            || !self.matches_operation(&body)
            || !body.action.verify_hash().unwrap_or(false)
        {
            return Err(ReceiptSigningError::AdmissionMismatch);
        }
        // The core folds this into the id input before it signs the wrapper.
        body.subject = Some(self.subject);
        Ok(body)
    }

    /// Sign a fresh receipt after checking its evaluated content.
    ///
    /// # Errors
    ///
    /// Refuses mismatched content, operation, signer or signing failure.
    pub fn sign(
        self,
        body: ChioReceiptBody,
        signer: &ReceiptSigner<'_>,
        canonical_content: &[u8],
    ) -> Result<ChioReceipt, ReceiptSigningError> {
        let body = self.bind(check_content(body, canonical_content)?)?;
        sign_checked_body(body, signer)
    }

    /// Consume both the admission and the one-time evaluated artifact.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::sign`].
    pub fn sign_with_handle(
        self,
        body: ChioReceiptBody,
        signer: &ReceiptSigner<'_>,
        handle: ReceiptSigningHandle,
    ) -> Result<ChioReceipt, ReceiptSigningError> {
        let (_, canonical_content) = handle.into_parts();
        self.sign(body, signer, &canonical_content)
    }

    /// Relay the original unsigned body (including its signing nonce).
    /// The trusted producer must independently supply the expected id after
    /// checking the evaluated content. Never derive it from the relay input.
    ///
    /// # Errors
    ///
    /// A missing or inconsistent subject, operation, or receipt id fails
    /// before accessing the signer. Key and signing errors are propagated.
    pub fn sign_relayed(
        self,
        body: ChioReceiptBody,
        signer: &ReceiptSigner<'_>,
        expected_receipt_id: &str,
    ) -> Result<ChioReceipt, ReceiptSigningError> {
        if body.subject.is_none() {
            return Err(ReceiptSigningError::AdmissionMismatch);
        }
        let body = self.bind(body)?;
        let prepared = prepare_receipt_body_for_signing(body.clone())
            .map_err(|_| ReceiptSigningError::AdmissionMismatch)?;
        if prepared.id != expected_receipt_id {
            return Err(ReceiptSigningError::AdmissionMismatch);
        }
        sign_checked_body(body, signer)
    }
}
