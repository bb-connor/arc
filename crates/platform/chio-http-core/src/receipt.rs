//! HTTP receipt: signed proof that an HTTP request was evaluated by Chio.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use chio_core_types::crypto::{
    sign_wrapped_for_identity, verify_wrapped, AuthorityRole, PublicKey, RoleSigner, Signature,
    Signer,
};
use chio_core_types::receipt::{
    body::{
        chio_receipt_id, prepare_receipt_body_for_signing, ChioReceipt, ChioReceiptBody,
        CHIO_RECEIPT_SCHEMA,
    },
    kinds::BoundaryClass,
    kinds::ObservationOutcome,
    kinds::ReceiptKind,
    kinds::RedactionMode,
    kinds::ToolOrigin,
    kinds::TrustLevel,
    metadata::ActorRef,
    metadata::GuardEvidence,
    receipt_body_ref,
};
use chio_core_types::{
    canonical_json_bytes, ensure_schema_role, sha256_hex, Error, Hash, KeyId, RoleKeyResolver,
    Sha256State,
};

use crate::method::HttpMethod;
use crate::verdict::Verdict;

/// Signing-wrapper schema id of an HTTP receipt.
pub const CHIO_HTTP_RECEIPT_SCHEMA: &str = "chio.http-receipt.v1";

pub const CHIO_HTTP_STATUS_SCOPE_KEY: &str = "chio_http_status_scope";
pub const CHIO_DECISION_RECEIPT_ID_KEY: &str = "chio_decision_receipt_id";
pub const CHIO_KERNEL_RECEIPT_ID_KEY: &str = "chio_kernel_receipt_id";
pub const CHIO_HTTP_STATUS_SCOPE_DECISION: &str = "decision";
pub const CHIO_HTTP_STATUS_SCOPE_FINAL: &str = "final";

/// Signed receipt for an HTTP request evaluation.
/// Binds the request identity, route, method, verdict, and guard evidence
/// under an ML-DSA-87 signature from the kernel's Receipt key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpReceipt {
    /// Authoritative content-addressed receipt id.
    pub id: String,

    /// Unique request ID this receipt covers.
    pub request_id: String,

    /// The matched route pattern (e.g., "/pets/{petId}").
    pub route_pattern: String,

    /// HTTP method of the evaluated request.
    pub method: HttpMethod,

    /// SHA-256 hash of the caller identity.
    pub caller_identity_hash: String,

    /// Session ID the request belonged to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,

    /// The kernel's verdict.
    pub verdict: Verdict,

    /// Signed semantic class for this HTTP receipt.
    pub receipt_kind: ReceiptKind,

    /// Signed boundary class for this HTTP receipt.
    pub boundary_class: BoundaryClass,

    /// Observation outcome. Mediated HTTP receipts must omit this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observation_outcome: Option<ObservationOutcome>,

    /// Where the protected effect executes relative to Chio.
    pub tool_origin: ToolOrigin,

    /// Redaction mode applied to signed receipt details.
    pub redaction_mode: RedactionMode,

    /// Actor chain associated with the HTTP decision.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actor_chain: Vec<ActorRef>,

    /// Per-guard evidence collected during evaluation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<GuardEvidence>,

    /// HTTP status Chio associated with the evaluation outcome at receipt-signing
    /// time.
    ///
    /// For deny receipts this is the concrete error status Chio will emit.
    /// For allow receipts produced before an upstream or inner response exists,
    /// this is evaluation-time status metadata rather than guaranteed
    /// downstream response evidence.
    pub response_status: u16,

    /// Unix timestamp (seconds) when the receipt was created.
    pub timestamp: u64,

    /// SHA-256 hash binding the request content to this receipt.
    pub content_hash: String,

    /// SHA-256 hash of the policy that was applied.
    pub policy_hash: String,

    /// Trust level of the signed decision.
    pub trust_level: TrustLevel,

    /// Capability ID that was exercised, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability_id: Option<String>,

    /// Metadata presence and value are signed, including explicit null.
    #[serde(
        default,
        deserialize_with = "deserialize_metadata",
        skip_serializing_if = "Option::is_none"
    )]
    pub metadata: Option<serde_json::Value>,

    /// The kernel's public key (for verification without out-of-band lookup).
    pub kernel_key: PublicKey,

    /// ML-DSA-87 `sig1.` signature over the versioned wrapper of the body.
    pub signature: Signature,
}

/// The body of an HTTP receipt (everything except the signature).
/// Used for signing and verification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpReceiptBody {
    pub id: String,
    pub request_id: String,
    pub route_pattern: String,
    pub method: HttpMethod,
    pub caller_identity_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub verdict: Verdict,
    pub receipt_kind: ReceiptKind,
    pub boundary_class: BoundaryClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observation_outcome: Option<ObservationOutcome>,
    pub tool_origin: ToolOrigin,
    pub redaction_mode: RedactionMode,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actor_chain: Vec<ActorRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<GuardEvidence>,
    pub response_status: u16,
    pub timestamp: u64,
    pub content_hash: String,
    pub policy_hash: String,
    pub trust_level: TrustLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability_id: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_metadata",
        skip_serializing_if = "Option::is_none"
    )]
    pub metadata: Option<serde_json::Value>,
    pub kernel_key: PublicKey,
}

fn deserialize_metadata<'de, D>(deserializer: D) -> Result<Option<Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Value::deserialize(deserializer).map(Some)
}

impl HttpReceiptBody {
    fn validate_authority_semantics(&self) -> chio_core_types::Result<()> {
        let mediated = self.receipt_kind == ReceiptKind::MediatedDecision
            && self.boundary_class == BoundaryClass::Prevent
            && self.observation_outcome.is_none()
            && self.trust_level == TrustLevel::Mediated;
        let observation = self.receipt_kind == ReceiptKind::AdvisoryEvaluation
            && self.boundary_class == BoundaryClass::AdvisoryOnly
            && self.observation_outcome == Some(ObservationOutcome::Observed)
            && self.trust_level == TrustLevel::Advisory
            && self.tool_origin == ToolOrigin::HostExecutedUnmediated
            && matches!(self.verdict, Verdict::Incomplete { .. });
        if mediated || observation {
            Ok(())
        } else {
            Err(chio_core_types::Error::CanonicalJson(
                "HTTP receipts must be mediated_decision receipts or non-authorizing operator observations".into(),
            ))
        }
    }
}

impl HttpReceipt {
    /// Sign a receipt body with the kernel's Receipt-role signer. The signer's
    /// key must be the body's `kernel_key`.
    pub fn sign(mut body: HttpReceiptBody, signer: &RoleSigner) -> chio_core_types::Result<Self> {
        ensure_receipt_role(signer)?;
        body.id = compute_http_receipt_id(&body)?;
        body.validate_authority_semantics()?;
        let (outcome, _) =
            sign_wrapped_for_identity(signer, &body.kernel_key, CHIO_HTTP_RECEIPT_SCHEMA, &body)?;
        let signature = outcome.signature;
        Ok(Self {
            id: body.id,
            request_id: body.request_id,
            route_pattern: body.route_pattern,
            method: body.method,
            caller_identity_hash: body.caller_identity_hash,
            session_id: body.session_id,
            verdict: body.verdict,
            receipt_kind: body.receipt_kind,
            boundary_class: body.boundary_class,
            observation_outcome: body.observation_outcome,
            tool_origin: body.tool_origin,
            redaction_mode: body.redaction_mode,
            actor_chain: body.actor_chain,
            evidence: body.evidence,
            response_status: body.response_status,
            timestamp: body.timestamp,
            content_hash: body.content_hash,
            policy_hash: body.policy_hash,
            trust_level: body.trust_level,
            capability_id: body.capability_id,
            metadata: body.metadata,
            kernel_key: body.kernel_key,
            signature,
        })
    }

    /// Extract the body for re-verification.
    #[must_use]
    pub fn body(&self) -> HttpReceiptBody {
        HttpReceiptBody {
            id: self.id.clone(),
            request_id: self.request_id.clone(),
            route_pattern: self.route_pattern.clone(),
            method: self.method,
            caller_identity_hash: self.caller_identity_hash.clone(),
            session_id: self.session_id.clone(),
            verdict: self.verdict.clone(),
            receipt_kind: self.receipt_kind,
            boundary_class: self.boundary_class,
            observation_outcome: self.observation_outcome,
            tool_origin: self.tool_origin,
            redaction_mode: self.redaction_mode,
            actor_chain: self.actor_chain.clone(),
            evidence: self.evidence.clone(),
            response_status: self.response_status,
            timestamp: self.timestamp,
            content_hash: self.content_hash.clone(),
            policy_hash: self.policy_hash.clone(),
            trust_level: self.trust_level,
            capability_id: self.capability_id.clone(),
            metadata: self.metadata.clone(),
            kernel_key: self.kernel_key.clone(),
        }
    }

    /// Verify the receipt signature against the embedded kernel key.
    ///
    /// Verifies integrity under the embedded key; the caller must bind that key
    /// to a trusted source before acting on the result.
    pub fn verify_integrity_embedded_key(&self) -> chio_core_types::Result<bool> {
        let body = self.body();
        if body.validate_authority_semantics().is_err() {
            return Ok(false);
        }
        if compute_http_receipt_id(&body)? != self.id {
            return Ok(false);
        }
        match verify_wrapped(
            &self.kernel_key,
            CHIO_HTTP_RECEIPT_SCHEMA,
            &body,
            &self.signature,
        ) {
            Ok(()) => Ok(true),
            Err(Error::SignatureRejected) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Recompute the content-addressed HTTP receipt id.
    pub fn recompute_id(&self) -> chio_core_types::Result<String> {
        compute_http_receipt_id(&self.body())
    }

    /// Whether this receipt id matches the canonical body fields.
    pub fn receipt_id_valid(&self) -> chio_core_types::Result<bool> {
        Ok(self.recompute_id()? == self.id)
    }

    /// Whether this receipt records an authoritative allow.
    #[must_use]
    pub fn is_allowed(&self) -> bool {
        self.is_authorized()
    }

    /// Whether this receipt is an authoritative Chio authorization.
    #[must_use]
    pub fn is_authorized(&self) -> bool {
        self.receipt_kind == ReceiptKind::MediatedDecision
            && self.boundary_class == BoundaryClass::Prevent
            && self.observation_outcome.is_none()
            && self.trust_level == TrustLevel::Mediated
            && self.verdict.is_allowed()
    }

    /// Whether this receipt records a deny verdict.
    #[must_use]
    pub fn is_denied(&self) -> bool {
        self.verdict.is_denied()
    }

    fn chio_receipt_body(&self) -> chio_core_types::Result<ChioReceiptBody> {
        let action = chio_core_types::receipt::decision::ToolCallAction::from_parameters(
            serde_json::json!({
                "method": self.method.to_string(),
                "route": self.route_pattern,
                "request_id": self.request_id,
            }),
        )?;

        let mut chio_body = ChioReceiptBody {
            id: self.id.clone(),
            timestamp: self.timestamp,
            capability_id: self.capability_id.clone().unwrap_or_default(),
            tool_server: "http".to_string(),
            tool_name: format!("{} {}", self.method, self.route_pattern),
            action,
            decision: (self.receipt_kind == ReceiptKind::MediatedDecision)
                .then(|| self.verdict.to_decision()),
            receipt_kind: self.receipt_kind,
            boundary_class: self.boundary_class,
            observation_outcome: self.observation_outcome,
            tool_origin: self.tool_origin,
            redaction_mode: self.redaction_mode,
            actor_chain: self.actor_chain.clone(),
            content_hash: self.content_hash.clone(),
            policy_hash: self.policy_hash.clone(),
            evidence: self.evidence.clone(),
            metadata: self.metadata.clone(),
            trust_level: self.trust_level,
            tenant_id: None,
            signer: self.kernel_key.id(),
            subject: None,
        };
        let mut metadata = match chio_body.metadata.take() {
            Some(Value::Object(metadata)) => metadata,
            Some(value) => Map::from_iter([("original_metadata".into(), value)]),
            None => Map::new(),
        };
        metadata.insert("chio_http_receipt_v1".into(), serde_json::to_value(self)?);
        chio_body.metadata = Some(Value::Object(metadata));
        let canonical = canonical_json_bytes(&chio_body)?;
        chio_body.content_hash = sha256_hex(&canonical);
        Ok(chio_body)
    }

    /// Convert this HTTP receipt into a core ChioReceipt for unified storage,
    /// signed by the same Receipt-role signer that signed this receipt.
    pub fn to_chio_receipt(&self, signer: &RoleSigner) -> chio_core_types::Result<ChioReceipt> {
        ensure_receipt_role(signer)?;
        if !self.verify_integrity_embedded_key()? || signer.public_key()? != self.kernel_key {
            return Err(chio_core_types::Error::InvalidSignature(
                "HTTP evidence projection requires an authentic receipt and its matching signer"
                    .into(),
            ));
        }
        ChioReceipt::sign(self.chio_receipt_body()?, signer)
    }

    /// Verify both signatures, signer equality, and the complete canonical projection.
    /// Signer trust must be established separately.
    pub fn verify_chio_receipt_projection(
        &self,
        projected: &ChioReceipt,
    ) -> chio_core_types::Result<bool> {
        if self.kernel_key.id() != projected.signer || !self.verify_integrity_embedded_key()? {
            return Ok(false);
        }
        if !projected
            .verify_signature(&self.kernel_key)
            .map_err(|error| {
                chio_core_types::Error::InvalidSignature(format!(
                    "HTTP evidence outer signature verification failed: {error}"
                ))
            })?
        {
            return Ok(false);
        }
        let expected = prepare_receipt_body_for_signing(self.chio_receipt_body()?)?;
        Ok(canonical_json_bytes(&expected)? == canonical_json_bytes(&projected.body())?)
    }
}

fn ensure_receipt_role(signer: &RoleSigner) -> chio_core_types::Result<()> {
    match signer.role() {
        AuthorityRole::Receipt => Ok(()),
        role => Err(Error::RoleRefusedSchema { role }),
    }
}

/// Domain prefix of [`http_receipt_body_ref`].
pub const HTTP_RECEIPT_BODY_REF_DOMAIN: &[u8] = b"chio.http-receipt-body-ref.v1\0";

/// SHA-256 reference to the canonical HTTP receipt body, independent of its
/// signature: SHA-256(`"chio.http-receipt-body-ref.v1\0"` || canonical body).
///
/// Before relying on the reference, verify the receipt with
/// [`verify_http_receipt`].
pub fn http_receipt_body_ref(receipt: &HttpReceipt) -> chio_core_types::Result<Hash> {
    // Same construction as `chio_core_types::receipt::receipt_body_ref`, whose
    // domain-taking helper is private to chio-core-types.
    let mut hash = Sha256State::new();
    hash.update(HTTP_RECEIPT_BODY_REF_DOMAIN);
    hash.update(&canonical_json_bytes(&receipt.body())?);
    Ok(hash.finalize())
}

/// Why a receipt did not verify under a key resolved for the Receipt role.
#[derive(Debug, thiserror::Error)]
pub enum ReceiptVerifyError {
    /// The receipt schema is not registered for the Receipt role.
    #[error("receipt schema is not registered for the Receipt role")]
    RoleMismatch,
    /// No key is pinned for the receipt signer under the Receipt role.
    #[error("receipt signer is not trusted for the Receipt role")]
    UntrustedSigner,
    /// The signature did not verify under the resolved key.
    #[error("receipt signature did not verify")]
    SignatureInvalid,
    /// The receipt id does not match the receipt body.
    #[error("receipt id does not match the receipt body")]
    ReceiptIdMismatch,
    /// The receipt parameter or content hash is malformed or does not match.
    #[error("receipt parameter hash does not match")]
    ParameterHashMismatch,
    /// The receipt body could not be canonicalized.
    #[error("receipt body could not be canonicalized: {0}")]
    Canonical(#[source] Error),
}

/// An HTTP receipt whose signature verified under a key resolved for the
/// Receipt role. Built only by [`verify_http_receipt`].
#[derive(Debug, Clone, Copy)]
pub struct SignatureVerifiedHttpReceipt<'a> {
    receipt: &'a HttpReceipt,
    signer: KeyId,
    body_ref: Hash,
}

impl<'a> SignatureVerifiedHttpReceipt<'a> {
    /// The verified receipt.
    #[must_use]
    pub fn receipt(&self) -> &'a HttpReceipt {
        self.receipt
    }

    /// Id of the resolved key that verified the signature.
    #[must_use]
    pub fn signer(&self) -> KeyId {
        self.signer
    }

    /// [`http_receipt_body_ref`] of the verified receipt.
    #[must_use]
    pub fn body_ref(&self) -> Hash {
        self.body_ref
    }
}

/// A core receipt whose signature verified under a key resolved for the
/// Receipt role. Built only by [`verify_chio_receipt`].
#[derive(Debug, Clone, Copy)]
pub struct SignatureVerifiedChioReceipt<'a> {
    receipt: &'a ChioReceipt,
    signer: KeyId,
    body_ref: Hash,
}

impl<'a> SignatureVerifiedChioReceipt<'a> {
    /// The verified receipt.
    #[must_use]
    pub fn receipt(&self) -> &'a ChioReceipt {
        self.receipt
    }

    /// Id of the resolved key that verified the signature.
    #[must_use]
    pub fn signer(&self) -> KeyId {
        self.signer
    }

    /// `receipt_body_ref` of the verified receipt.
    #[must_use]
    pub fn body_ref(&self) -> Hash {
        self.body_ref
    }
}

/// Verify an HTTP receipt under the key that `keys` pins for its signer in the
/// Receipt role. The embedded `kernel_key` only names the signer; it is never
/// used to verify.
pub fn verify_http_receipt<'a>(
    receipt: &'a HttpReceipt,
    keys: &dyn RoleKeyResolver,
) -> Result<SignatureVerifiedHttpReceipt<'a>, ReceiptVerifyError> {
    ensure_schema_role(CHIO_HTTP_RECEIPT_SCHEMA, AuthorityRole::Receipt)
        .map_err(|_| ReceiptVerifyError::RoleMismatch)?;
    let signer = receipt.kernel_key.id();
    let pinned = keys
        .resolve(AuthorityRole::Receipt, &signer)
        .ok_or(ReceiptVerifyError::UntrustedSigner)?;
    let body = receipt.body();
    if body.validate_authority_semantics().is_err() {
        return Err(ReceiptVerifyError::SignatureInvalid);
    }
    match verify_wrapped(&pinned, CHIO_HTTP_RECEIPT_SCHEMA, &body, &receipt.signature) {
        Ok(()) => {}
        Err(Error::SignatureRejected) => return Err(ReceiptVerifyError::SignatureInvalid),
        Err(error) => return Err(ReceiptVerifyError::Canonical(error)),
    }
    if compute_http_receipt_id(&body).map_err(ReceiptVerifyError::Canonical)? != receipt.id {
        return Err(ReceiptVerifyError::ReceiptIdMismatch);
    }
    if !is_lower_hex_64(&receipt.content_hash) {
        return Err(ReceiptVerifyError::ParameterHashMismatch);
    }
    let body_ref = http_receipt_body_ref(receipt).map_err(ReceiptVerifyError::Canonical)?;
    Ok(SignatureVerifiedHttpReceipt {
        receipt,
        signer,
        body_ref,
    })
}

/// Verify a core receipt under the key that `keys` pins for its signer in the
/// Receipt role.
pub fn verify_chio_receipt<'a>(
    receipt: &'a ChioReceipt,
    keys: &dyn RoleKeyResolver,
) -> Result<SignatureVerifiedChioReceipt<'a>, ReceiptVerifyError> {
    ensure_schema_role(CHIO_RECEIPT_SCHEMA, AuthorityRole::Receipt)
        .map_err(|_| ReceiptVerifyError::RoleMismatch)?;
    let signer = receipt.signer;
    let pinned = keys
        .resolve(AuthorityRole::Receipt, &signer)
        .ok_or(ReceiptVerifyError::UntrustedSigner)?;
    match receipt.verify_signature(&pinned) {
        Ok(true) => {}
        Ok(false) => {
            let expected_id =
                chio_receipt_id(&receipt.body()).map_err(ReceiptVerifyError::Canonical)?;
            return Err(if expected_id == receipt.id {
                ReceiptVerifyError::SignatureInvalid
            } else {
                ReceiptVerifyError::ReceiptIdMismatch
            });
        }
        Err(Error::SignerKeyMismatch) => return Err(ReceiptVerifyError::UntrustedSigner),
        Err(error) => return Err(ReceiptVerifyError::Canonical(error)),
    }
    if !receipt
        .action
        .verify_hash()
        .map_err(ReceiptVerifyError::Canonical)?
    {
        return Err(ReceiptVerifyError::ParameterHashMismatch);
    }
    let body_ref = receipt_body_ref(receipt).map_err(ReceiptVerifyError::Canonical)?;
    Ok(SignatureVerifiedChioReceipt {
        receipt,
        signer,
        body_ref,
    })
}

fn is_lower_hex_64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn compute_http_receipt_id(body: &HttpReceiptBody) -> chio_core_types::Result<String> {
    let mut value = serde_json::to_value(body)?;
    let Some(object) = value.as_object_mut() else {
        return Err(chio_core_types::Error::CanonicalJson(
            "HTTP receipt body did not serialize to an object".to_string(),
        ));
    };
    object.remove("id");
    let canonical = canonical_json_bytes(&value)?;
    Ok(sha256_hex(&canonical))
}

#[must_use]
pub fn http_status_metadata_decision() -> Value {
    let mut map = Map::new();
    map.insert(
        CHIO_HTTP_STATUS_SCOPE_KEY.to_string(),
        Value::String(CHIO_HTTP_STATUS_SCOPE_DECISION.to_string()),
    );
    Value::Object(map)
}

#[must_use]
pub fn http_status_metadata_final(decision_receipt_id: Option<&str>) -> Value {
    let mut map = Map::new();
    map.insert(
        CHIO_HTTP_STATUS_SCOPE_KEY.to_string(),
        Value::String(CHIO_HTTP_STATUS_SCOPE_FINAL.to_string()),
    );
    if let Some(id) = decision_receipt_id {
        map.insert(
            CHIO_DECISION_RECEIPT_ID_KEY.to_string(),
            Value::String(id.to_string()),
        );
    }
    Value::Object(map)
}

#[must_use]
pub fn http_status_scope(metadata: Option<&Value>) -> Option<&str> {
    metadata
        .and_then(Value::as_object)
        .and_then(|object| object.get(CHIO_HTTP_STATUS_SCOPE_KEY))
        .and_then(Value::as_str)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verdict::Verdict;

    use chio_core_types::crypto::Keypair;
    use chio_core_types::CanonicalBytes;
    use chio_test_support::prelude::*;
    use std::sync::Arc;

    fn test_keypair() -> Keypair {
        Keypair::generate()
    }

    fn signer(keypair: &Keypair) -> RoleSigner {
        RoleSigner::new(AuthorityRole::Receipt, Arc::new(keypair.clone()))
    }

    #[test]
    fn sign_refuses_a_signer_outside_the_receipt_role() {
        let kp = test_keypair();
        let capability = RoleSigner::new(AuthorityRole::Capability, Arc::new(kp.clone()));
        assert!(matches!(
            HttpReceipt::sign(sample_body(&kp), &capability),
            Err(Error::RoleRefusedSchema {
                role: AuthorityRole::Capability
            })
        ));
        let receipt = HttpReceipt::sign(sample_body(&kp), &signer(&kp)).test_unwrap();
        assert!(matches!(
            receipt.to_chio_receipt(&capability),
            Err(Error::RoleRefusedSchema {
                role: AuthorityRole::Capability
            })
        ));
    }

    fn sample_body(keypair: &Keypair) -> HttpReceiptBody {
        HttpReceiptBody {
            id: "receipt-001".to_string(),
            request_id: "req-001".to_string(),
            route_pattern: "/pets/{petId}".to_string(),
            method: HttpMethod::Get,
            caller_identity_hash: "abc123".to_string(),
            session_id: Some("sess-001".to_string()),
            verdict: Verdict::Allow,
            receipt_kind: ReceiptKind::MediatedDecision,
            boundary_class: BoundaryClass::Prevent,
            observation_outcome: None,
            tool_origin: ToolOrigin::CallerExecuted,
            redaction_mode: RedactionMode::None,
            actor_chain: Vec::new(),
            evidence: vec![],
            response_status: 200,
            timestamp: 1700000000,
            content_hash: "deadbeef".to_string(),
            policy_hash: "cafebabe".to_string(),
            trust_level: TrustLevel::Mediated,
            capability_id: None,
            metadata: None,
            kernel_key: keypair.public_key(),
        }
    }

    #[test]
    fn sign_and_verify() {
        let kp = test_keypair();
        let body = sample_body(&kp);
        let receipt = HttpReceipt::sign(body, &signer(&kp)).test_unwrap();
        assert!(receipt.verify_integrity_embedded_key().test_unwrap());
        assert!(receipt.is_allowed());
        assert!(!receipt.is_denied());
    }

    #[test]
    fn deny_receipt() {
        let kp = test_keypair();
        let mut body = sample_body(&kp);
        body.verdict = Verdict::deny("no capability", "CapabilityGuard");
        body.response_status = 403;
        let receipt = HttpReceipt::sign(body, &signer(&kp)).test_unwrap();
        assert!(receipt.is_denied());
        assert!(receipt.verify_integrity_embedded_key().test_unwrap());
    }

    #[test]
    fn sign_rejects_unsigned_authority_shape_drift() {
        let kp = test_keypair();
        let mut body = sample_body(&kp);
        body.receipt_kind = ReceiptKind::TraceObservation;
        body.boundary_class = BoundaryClass::DetectOnly;
        body.observation_outcome = Some(ObservationOutcome::Observed);
        body.trust_level = TrustLevel::Verified;

        let error = HttpReceipt::sign(body, &signer(&kp)).test_unwrap_err();
        assert!(error
            .to_string()
            .contains("HTTP receipts must be mediated_decision receipts"));
    }

    #[test]
    fn verify_signature_rejects_signed_authority_shape_drift() {
        let kp = test_keypair();
        let body = sample_body(&kp);
        let mut receipt = HttpReceipt::sign(body, &signer(&kp)).test_unwrap();
        receipt.receipt_kind = ReceiptKind::TraceObservation;
        receipt.boundary_class = BoundaryClass::DetectOnly;
        receipt.observation_outcome = Some(ObservationOutcome::Observed);
        receipt.trust_level = TrustLevel::Verified;
        receipt.signature = kp
            .sign_wrapped(
                CHIO_HTTP_RECEIPT_SCHEMA,
                &CanonicalBytes::from_serializable(&receipt.body()).test_unwrap(),
            )
            .test_unwrap();

        assert!(!receipt.verify_integrity_embedded_key().test_unwrap());
    }

    #[test]
    fn body_roundtrip() {
        let kp = test_keypair();
        let body = sample_body(&kp);
        let receipt = HttpReceipt::sign(body.clone(), &signer(&kp)).test_unwrap();
        let extracted = receipt.body();
        // sign() overwrites body.id with the content-addressed id, so the
        // extracted body carries the signed id rather than the caller-supplied
        // value.
        assert_eq!(extracted.id, receipt.id);
        assert_ne!(extracted.id, body.id);
        assert_eq!(extracted.route_pattern, body.route_pattern);
    }

    #[test]
    fn serde_roundtrip() {
        let kp = test_keypair();
        let body = sample_body(&kp);
        let receipt = HttpReceipt::sign(body, &signer(&kp)).test_unwrap();
        let json = serde_json::to_string(&receipt).test_unwrap();
        let back: HttpReceipt = serde_json::from_str(&json).test_unwrap();
        assert!(back.verify_integrity_embedded_key().test_unwrap());
    }

    #[test]
    fn receipt_with_evidence_entries() {
        let kp = test_keypair();
        let mut body = sample_body(&kp);
        body.evidence = vec![
            GuardEvidence {
                guard_name: "PolicyGuard".to_string(),
                verdict: true,
                details: Some("session-scoped allow".to_string()),
            },
            GuardEvidence {
                guard_name: "RateLimitGuard".to_string(),
                verdict: true,
                details: None,
            },
        ];
        let receipt = HttpReceipt::sign(body, &signer(&kp)).test_unwrap();
        assert!(receipt.verify_integrity_embedded_key().test_unwrap());
        assert_eq!(receipt.evidence.len(), 2);
        assert_eq!(receipt.evidence[0].guard_name, "PolicyGuard");
        assert!(receipt.evidence[0].verdict);
    }

    #[test]
    fn receipt_with_metadata() {
        let kp = test_keypair();
        let mut body = sample_body(&kp);
        body.metadata = Some(serde_json::json!({
            "trace_id": "abc123",
            "tags": ["production", "v2"]
        }));
        let receipt = HttpReceipt::sign(body, &signer(&kp)).test_unwrap();
        assert!(receipt.verify_integrity_embedded_key().test_unwrap());
        let meta = receipt.metadata.as_ref().test_unwrap();
        assert_eq!(meta["trace_id"], "abc123");
    }

    #[test]
    fn receipt_with_capability_id() {
        let kp = test_keypair();
        let mut body = sample_body(&kp);
        body.capability_id = Some("cap-xyz-789".to_string());
        let receipt = HttpReceipt::sign(body, &signer(&kp)).test_unwrap();
        assert!(receipt.verify_integrity_embedded_key().test_unwrap());
        assert_eq!(receipt.capability_id.as_deref(), Some("cap-xyz-789"));
        let chio_receipt = receipt.to_chio_receipt(&signer(&kp)).test_unwrap();
        assert_eq!(chio_receipt.capability_id, "cap-xyz-789");
        assert!(chio_receipt.verify_integrity_embedded_key().test_unwrap());
    }

    #[test]
    fn converted_receipt_has_a_verifiable_action_hash() {
        // A durable receipt store recomputes the action parameter hash and
        // rejects a receipt whose hash does not match its parameters. Signing
        // alone is not enough: a receipt can carry a valid signature yet still be
        // refused for a mismatched action hash, which would fail every durable
        // append closed. The converted core receipt must therefore verify both.
        let kp = test_keypair();
        let body = sample_body(&kp);
        let receipt = HttpReceipt::sign(body, &signer(&kp)).test_unwrap();
        let chio_receipt = receipt.to_chio_receipt(&signer(&kp)).test_unwrap();
        assert!(
            chio_receipt.verify_integrity_embedded_key().test_unwrap(),
            "converted receipt signature must verify"
        );
        assert!(
            chio_receipt.action.verify_hash().test_unwrap(),
            "converted receipt action hash must match its parameters so a durable store accepts it"
        );
    }

    #[test]
    fn tampered_receipt_fails_verification() {
        let kp = test_keypair();
        let body = sample_body(&kp);
        let mut receipt = HttpReceipt::sign(body, &signer(&kp)).test_unwrap();
        // Tamper with the response status
        receipt.response_status = 500;
        assert!(!receipt.verify_integrity_embedded_key().test_unwrap());
    }

    #[test]
    fn receipt_metadata_scope_roundtrip_and_signature_verifies() {
        let kp = test_keypair();
        let mut body = sample_body(&kp);
        body.metadata = Some(http_status_metadata_final(Some("decision-001")));

        let receipt = HttpReceipt::sign(body, &signer(&kp)).test_unwrap();
        assert_eq!(
            http_status_scope(receipt.metadata.as_ref()),
            Some(CHIO_HTTP_STATUS_SCOPE_FINAL)
        );
        assert!(receipt.verify_integrity_embedded_key().test_unwrap());
    }

    #[test]
    fn tampering_with_status_scope_metadata_breaks_signature() {
        let kp = test_keypair();
        let mut body = sample_body(&kp);
        body.metadata = Some(http_status_metadata_decision());

        let mut receipt = HttpReceipt::sign(body, &signer(&kp)).test_unwrap();
        receipt.metadata = Some(http_status_metadata_final(Some("decision-001")));

        assert!(!receipt.verify_integrity_embedded_key().test_unwrap());
    }

    #[test]
    fn evidence_projection_retains_the_complete_signed_http_record() {
        let kp = test_keypair();
        let mut body = sample_body(&kp);
        body.session_id = Some("retained-session".into());
        body.caller_identity_hash = "caller-commitment".into();
        body.response_status = 207;
        let receipt = HttpReceipt::sign(body, &signer(&kp)).test_unwrap();
        let projected = receipt.to_chio_receipt(&signer(&kp)).test_unwrap();
        let original = &projected.metadata.as_ref().test_unwrap()["chio_http_receipt_v1"];
        assert_eq!(original, &serde_json::to_value(&receipt).test_unwrap());
        assert!(projected.verify_integrity_embedded_key().test_unwrap());
        assert!(projected.action.verify_hash().test_unwrap());
        assert!(receipt
            .verify_chio_receipt_projection(&projected)
            .test_unwrap());
    }

    #[test]
    fn projection_verifier_rejects_outer_signature_substitution() {
        let kp = test_keypair();
        let receipt = HttpReceipt::sign(sample_body(&kp), &signer(&kp)).test_unwrap();
        let mut projected = receipt.to_chio_receipt(&signer(&kp)).test_unwrap();
        let mut other_body = sample_body(&kp);
        other_body.request_id = "other-request".into();
        let other = HttpReceipt::sign(other_body, &signer(&kp)).test_unwrap();
        projected.signature = other.to_chio_receipt(&signer(&kp)).test_unwrap().signature;
        assert!(matches!(
            receipt.verify_chio_receipt_projection(&projected),
            Ok(false)
        ));
    }

    #[test]
    fn projection_verifier_rejects_outer_signature_from_wrong_key() {
        let kp = test_keypair();
        let receipt = HttpReceipt::sign(sample_body(&kp), &signer(&kp)).test_unwrap();
        let mut projected = receipt.to_chio_receipt(&signer(&kp)).test_unwrap();
        let wrong = Keypair::generate();
        let mut wrong_body = projected.body();
        wrong_body.signer = wrong.public_key().id();
        projected.signature = ChioReceipt::sign(wrong_body, &wrong)
            .test_unwrap()
            .signature;
        assert!(matches!(
            receipt.verify_chio_receipt_projection(&projected),
            Ok(false)
        ));
    }

    #[test]
    fn evidence_projection_refuses_a_tampered_http_record() {
        let kp = test_keypair();
        let mut receipt = HttpReceipt::sign(sample_body(&kp), &signer(&kp)).test_unwrap();
        assert!(matches!(
            receipt.to_chio_receipt(&signer(&Keypair::generate())),
            Err(chio_core_types::Error::InvalidSignature(_))
        ));
        receipt.response_status = 418;
        assert!(matches!(
            receipt.to_chio_receipt(&signer(&kp)),
            Err(chio_core_types::Error::InvalidSignature(_))
        ));
    }

    #[test]
    fn observation_projection_cannot_mint_an_authorization_decision() {
        let kp = test_keypair();
        let mut body = sample_body(&kp);
        body.receipt_kind = ReceiptKind::AdvisoryEvaluation;
        body.boundary_class = BoundaryClass::AdvisoryOnly;
        body.observation_outcome = Some(ObservationOutcome::Observed);
        body.trust_level = TrustLevel::Advisory;
        body.tool_origin = ToolOrigin::HostExecutedUnmediated;
        body.verdict = Verdict::Incomplete {
            reason: "reported by operator".into(),
        };
        let observation = HttpReceipt::sign(body.clone(), &signer(&kp)).test_unwrap();
        assert!(observation.verify_integrity_embedded_key().test_unwrap());
        assert!(!observation.is_authorized());
        let projection = observation.to_chio_receipt(&signer(&kp)).test_unwrap();
        assert_eq!(projection.receipt_kind, ReceiptKind::AdvisoryEvaluation);
        assert_eq!(projection.decision, None);
        assert!(!projection.is_allowed());
        for drift in 0..4 {
            let mut changed = body.clone();
            match drift {
                0 => changed.verdict = Verdict::Allow,
                1 => changed.trust_level = TrustLevel::Mediated,
                2 => changed.boundary_class = BoundaryClass::Prevent,
                _ => changed.tool_origin = ToolOrigin::CallerExecuted,
            }
            assert!(matches!(
                HttpReceipt::sign(changed, &signer(&kp)),
                Err(chio_core_types::Error::CanonicalJson(_))
            ));
        }
    }

    #[test]
    fn http_receipt_signs_and_verifies_through_the_wrapper() {
        let kp = test_keypair();
        let receipt = HttpReceipt::sign(sample_body(&kp), &signer(&kp)).test_unwrap();
        assert!(receipt.verify_integrity_embedded_key().test_unwrap());
        verify_wrapped(
            &kp.public_key(),
            CHIO_HTTP_RECEIPT_SCHEMA,
            &receipt.body(),
            &receipt.signature,
        )
        .test_unwrap();
    }

    #[test]
    fn http_receipt_signature_rejected_under_another_schema_id() {
        let kp = test_keypair();
        let mut receipt = HttpReceipt::sign(sample_body(&kp), &signer(&kp)).test_unwrap();
        receipt.signature = kp
            .sign_wrapped(
                chio_core_types::receipt::body::CHIO_RECEIPT_SCHEMA,
                &CanonicalBytes::from_serializable(&receipt.body()).test_unwrap(),
            )
            .test_unwrap();
        assert!(matches!(
            verify_wrapped(
                &kp.public_key(),
                CHIO_HTTP_RECEIPT_SCHEMA,
                &receipt.body(),
                &receipt.signature,
            ),
            Err(Error::SignatureRejected)
        ));
        assert!(!receipt.verify_integrity_embedded_key().test_unwrap());
    }
}
