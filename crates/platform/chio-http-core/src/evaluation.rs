//! Shared HTTP substrate response types.

use chio_kernel::SignedExecutionNonce;
use serde::{Deserialize, Serialize};

use chio_core_types::receipt::body::CHIO_RECEIPT_SCHEMA;
use chio_core_types::receipt::decision::Decision;
use chio_core_types::receipt::kinds::{BoundaryClass, ReceiptKind, TrustLevel};
use chio_core_types::{Hash, KeyId};

use crate::receipt::{
    ReceiptVerifyError, SignatureVerifiedChioReceipt, SignatureVerifiedHttpReceipt,
    CHIO_HTTP_RECEIPT_SCHEMA,
};
use crate::{GuardEvidence, HttpReceipt, Verdict};

/// Response body for sidecar HTTP request evaluation.
///
/// On an `Allow` verdict from a kernel configured with
/// `ExecutionNonceConfig`, the response carries a short-lived signed nonce
/// that the client MUST re-present as `ToolCallRequest::execution_nonce`
/// before executing the tool call. In strict mode, nonce preflight responses
/// carry `Verdict::Incomplete` plus this field; callers must retry with the
/// nonce before any side effect is authorized. The field is `None` on
/// `Deny`/`Cancel`, on deployments without a nonce config, and on advisory
/// sidecar aliases that do not perform kernel dispatch.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvaluateResponse {
    pub verdict: Verdict,
    pub receipt: HttpReceipt,
    #[serde(default)]
    pub evidence: Vec<GuardEvidence>,
    /// Optional signed execution nonce. Present only when the kernel
    /// issues one (allow verdict + strict/opt-in nonce mode). See
    /// `docs/protocols/STRUCTURAL-SECURITY-FIXES.md` section 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_nonce: Option<SignedExecutionNonce>,
}

/// The two verification results of CHIO-PQ-1 section 12. The sidecar verify
/// routes construct only the first: `archive-verified` is added only with the
/// two-proof type, so no code here can name it.
///
/// ```compile_fail
/// let _ = chio_http_core::VerificationLevel::ArchiveVerified;
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum VerificationLevel {
    /// The signature verified under a key pinned for the Receipt role.
    SignatureVerified,
}

/// Closed decision label of a verified receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionLabel {
    Allow,
    Deny,
    Cancelled,
    Incomplete,
    Observed,
}

impl DecisionLabel {
    fn from_verdict(verdict: &Verdict) -> Self {
        match verdict {
            Verdict::Allow => Self::Allow,
            Verdict::Deny { .. } => Self::Deny,
            Verdict::Cancel { .. } => Self::Cancelled,
            Verdict::Incomplete { .. } => Self::Incomplete,
        }
    }

    fn from_decision(decision: Option<&Decision>) -> Self {
        match decision {
            Some(Decision::Allow) => Self::Allow,
            Some(Decision::Deny { .. }) => Self::Deny,
            Some(Decision::Cancelled { .. }) => Self::Cancelled,
            Some(Decision::Incomplete { .. }) => Self::Incomplete,
            None => Self::Observed,
        }
    }
}

/// Closed authorization label of a verified receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuthorizationLabel {
    Authorizes,
    DoesNotAuthorize,
}

impl AuthorizationLabel {
    fn from_authorized(authorized: bool) -> Self {
        if authorized {
            Self::Authorizes
        } else {
            Self::DoesNotAuthorize
        }
    }
}

/// Successful verification result of the sidecar verify routes (HTTP 200).
///
/// Unsigned and not an attestation: it must not be stored or forwarded as
/// evidence. Built only from a signature-verified receipt; `artifact_digest`
/// is the server-computed body ref of that receipt.
#[derive(Debug, Clone, Serialize)]
pub struct ReceiptVerification {
    level: VerificationLevel,
    artifact_schema: &'static str,
    artifact_digest: Hash,
    receipt_id: String,
    signer: KeyId,
    decision: DecisionLabel,
    receipt_kind: ReceiptKind,
    boundary_class: BoundaryClass,
    trust_level: TrustLevel,
    authorization: AuthorizationLabel,
}

impl ReceiptVerification {
    /// Result for an HTTP receipt verified by `verify_http_receipt`.
    #[must_use]
    pub fn signature_verified(verified: &SignatureVerifiedHttpReceipt<'_>) -> Self {
        let receipt = verified.receipt();
        let decision = if receipt.receipt_kind == ReceiptKind::AdvisoryEvaluation {
            DecisionLabel::Observed
        } else {
            DecisionLabel::from_verdict(&receipt.verdict)
        };
        Self {
            level: VerificationLevel::SignatureVerified,
            artifact_schema: CHIO_HTTP_RECEIPT_SCHEMA,
            artifact_digest: verified.body_ref(),
            receipt_id: receipt.id.clone(),
            signer: verified.signer(),
            decision,
            receipt_kind: receipt.receipt_kind,
            boundary_class: receipt.boundary_class,
            trust_level: receipt.trust_level,
            authorization: AuthorizationLabel::from_authorized(receipt.is_authorized()),
        }
    }

    /// Result for a core receipt verified by `verify_chio_receipt`.
    #[must_use]
    pub fn signature_verified_chio(verified: &SignatureVerifiedChioReceipt<'_>) -> Self {
        let receipt = verified.receipt();
        Self {
            level: VerificationLevel::SignatureVerified,
            artifact_schema: CHIO_RECEIPT_SCHEMA,
            artifact_digest: verified.body_ref(),
            receipt_id: receipt.id.clone(),
            signer: verified.signer(),
            decision: DecisionLabel::from_decision(receipt.decision.as_ref()),
            receipt_kind: receipt.receipt_kind,
            boundary_class: receipt.boundary_class,
            trust_level: receipt.trust_level,
            authorization: AuthorizationLabel::from_authorized(receipt.is_allowed()),
        }
    }

    #[must_use]
    pub fn level(&self) -> VerificationLevel {
        self.level
    }

    #[must_use]
    pub fn artifact_schema(&self) -> &'static str {
        self.artifact_schema
    }

    #[must_use]
    pub fn artifact_digest(&self) -> Hash {
        self.artifact_digest
    }

    #[must_use]
    pub fn signer(&self) -> KeyId {
        self.signer
    }

    #[must_use]
    pub fn authorization(&self) -> AuthorizationLabel {
        self.authorization
    }
}

/// Closed reason of a refused verification. A refusal never echoes the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RefusalReason {
    SignatureInvalid,
    SignerUntrusted,
    RoleMismatch,
    ReceiptIdMismatch,
    ParameterHashMismatch,
    NotAuthoritative,
    ExpectedDecisionMismatch,
    ExpectedCapabilityMismatch,
}

impl From<&ReceiptVerifyError> for RefusalReason {
    fn from(error: &ReceiptVerifyError) -> Self {
        match error {
            ReceiptVerifyError::RoleMismatch => Self::RoleMismatch,
            ReceiptVerifyError::UntrustedSigner => Self::SignerUntrusted,
            ReceiptVerifyError::ReceiptIdMismatch => Self::ReceiptIdMismatch,
            ReceiptVerifyError::ParameterHashMismatch => Self::ParameterHashMismatch,
            ReceiptVerifyError::SignatureInvalid | ReceiptVerifyError::Canonical(_) => {
                Self::SignatureInvalid
            }
        }
    }
}

/// Refused verification of the sidecar verify routes (HTTP 422).
#[derive(Debug, Clone, Serialize)]
pub struct ReceiptRefusal {
    error: &'static str,
    reason: RefusalReason,
    /// Present only when the submitted body decoded.
    #[serde(skip_serializing_if = "Option::is_none")]
    artifact_digest: Option<Hash>,
}

impl ReceiptRefusal {
    /// HTTP status of every refusal.
    pub const HTTP_STATUS: u16 = 422;

    #[must_use]
    pub fn new(reason: RefusalReason, artifact_digest: Option<Hash>) -> Self {
        Self {
            error: "chio_receipt_refused",
            reason,
            artifact_digest,
        }
    }

    #[must_use]
    pub fn reason(&self) -> RefusalReason {
        self.reason
    }

    /// HTTP status of this refusal: always 422, never 200.
    #[must_use]
    pub fn http_status(&self) -> u16 {
        Self::HTTP_STATUS
    }
}

/// Sidecar health states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SidecarStatus {
    Healthy,
    Degraded,
    Unhealthy,
}

/// Response body for sidecar health checks.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: SidecarStatus,
    pub version: String,
    /// Backend of the embedded kernel's receipt log ("durable" or "ephemeral").
    #[serde(default)]
    pub receipt_backend: String,
    /// Backend of the embedded kernel's revocation state ("durable", "remote",
    /// or "ephemeral").
    #[serde(default)]
    pub revocation_backend: String,
}
