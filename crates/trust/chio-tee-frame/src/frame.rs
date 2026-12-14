//! `chio-tee-frame.v1` types.
//!
//! Mirrors the v1 JSON schema defined in `spec/PROTOCOL.md`. A frame is
//! the unit of capture that the chio-tee shadow runner emits per kernel
//! evaluation. Each frame is signed by a tenant `CaptureFrame` key and
//! serialized with RFC 8785 canonical JSON so downstream replay can
//! re-verify the signature byte-for-byte.
//!
//! A decoded frame is an [`UnverifiedFrame`]. Only
//! [`crate::schema::verify_tenant_sig`] turns one into a [`VerifiedFrame`].
//!
//! The serializer is reused from `chio-core::canonical`; this module owns
//! only the strongly-typed shape and a thin error wrapper.

use core::str::FromStr;

use serde::{Deserialize, Serialize};

use chio_core::canonical::{canonical_json_bytes, CanonicalBytes};
use chio_core::crypto::{KeyId, Signature, SIGNATURE_TEXT_LEN};

use crate::schema::{prepare_body, validate, SchemaError, SCHEMA_VERSION};

// Missing fields take the serde default. Decode any present member as its
// actual type so that null cannot disappear before body reconstruction.
fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

/// Strongly-typed view of a `chio-tee-frame.v1` capture event whose tenant
/// signature has not been checked. Parsing produces this type; nothing in it
/// is trusted until [`crate::schema::verify_tenant_sig`] returns a
/// [`VerifiedFrame`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnverifiedFrame {
    /// Pinned literal `"1"` per the schema lock.
    pub schema_version: String,
    /// 26-char Crockford base32 ULID.
    pub event_id: String,
    /// RFC3339 UTC timestamp with millisecond precision and trailing `Z`.
    pub ts: String,
    /// Stable tee identifier per deployment.
    pub tee_id: String,
    /// Upstream system + operation descriptor.
    pub upstream: Upstream,
    /// Canonical-JSON ToolInvocation per the canonical schema. Opaque
    /// here; the canonical-JSON validator is the source of truth.
    pub invocation: serde_json::Value,
    /// Provenance envelope (W3C trace context + optional supply-chain
    /// provenance).
    pub provenance: Provenance,
    /// Lowercase hex SHA-256 of the redacted request blob.
    pub request_blob_sha256: String,
    /// Lowercase hex SHA-256 of the redacted response blob.
    pub response_blob_sha256: String,
    /// Identifier for the redactor pipeline that produced the frame.
    pub redaction_pass_id: String,
    /// Kernel verdict observed by the tee.
    pub verdict: Verdict,
    /// Required iff `verdict` is `deny` or `rewrite`. Namespaced lowercase
    /// reason code (e.g. `guard:pii.email_in_response`).
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub deny_reason: Option<String>,
    /// True iff the kernel would have denied/rewritten under the resolved
    /// policy. Always present; equals `verdict != allow` in shadow/enforce,
    /// always `false` in verdict-only mode.
    pub would_have_blocked: bool,
    /// ML-DSA-87 `sig1.` signature under the tenant's `CaptureFrame` key,
    /// over the signing wrapper of the canonical JSON of every other field.
    pub tenant_sig: Signature,
}

/// A frame whose tenant signature verified under a pinned `CaptureFrame`
/// key. Built only by [`crate::schema::verify_tenant_sig`]; it has private
/// fields and no `Deserialize`.
///
/// Constructing the result directly is a compile-time error.
///
/// ```compile_fail,E0451
/// use chio_tee_frame::{UnverifiedFrame, VerifiedFrame};
/// use chio_core::crypto::KeyId;
/// fn forge(frame: UnverifiedFrame) -> VerifiedFrame {
///     VerifiedFrame { frame, tenant: KeyId::from_bytes([0; 32]) }
/// }
/// ```
///
/// An unverified frame cannot be passed to a consumer requiring verification.
///
/// ```compile_fail,E0308
/// use chio_tee_frame::{UnverifiedFrame, VerifiedFrame};
/// fn replay(_frame: &VerifiedFrame) {}
/// fn caller(frame: &UnverifiedFrame) {
///     replay(frame);
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedFrame {
    frame: UnverifiedFrame,
    tenant: KeyId,
}

impl VerifiedFrame {
    pub(crate) fn new(frame: UnverifiedFrame, tenant: KeyId) -> Self {
        Self { frame, tenant }
    }

    /// The verified frame.
    #[must_use]
    pub fn frame(&self) -> &UnverifiedFrame {
        &self.frame
    }

    /// The `KeyId` of the tenant key the signature verified under.
    #[must_use]
    pub fn tenant(&self) -> KeyId {
        self.tenant
    }

    /// Consume the verification result and return the mutable, unverified data.
    #[must_use]
    pub fn into_frame(self) -> UnverifiedFrame {
        self.frame
    }
}

/// Upstream system + operation descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Upstream {
    pub system: UpstreamSystem,
    pub operation: String,
    pub api_version: String,
}

/// Closed enum of upstream systems. Wire form matches the schema enum
/// (lowercase, dotted for `aws.bedrock`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UpstreamSystem {
    #[serde(rename = "openai")]
    Openai,
    #[serde(rename = "anthropic")]
    Anthropic,
    #[serde(rename = "aws.bedrock")]
    AwsBedrock,
    #[serde(rename = "mcp")]
    Mcp,
    #[serde(rename = "a2a")]
    A2a,
    #[serde(rename = "acp")]
    Acp,
}

impl UpstreamSystem {
    /// Wire-form string for this variant.
    pub fn as_str(&self) -> &'static str {
        match self {
            UpstreamSystem::Openai => "openai",
            UpstreamSystem::Anthropic => "anthropic",
            UpstreamSystem::AwsBedrock => "aws.bedrock",
            UpstreamSystem::Mcp => "mcp",
            UpstreamSystem::A2a => "a2a",
            UpstreamSystem::Acp => "acp",
        }
    }

    /// Inverse of [`UpstreamSystem::as_str`]; returns `None` for unknown
    /// values rather than producing a wildcard variant.
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "openai" => UpstreamSystem::Openai,
            "anthropic" => UpstreamSystem::Anthropic,
            "aws.bedrock" => UpstreamSystem::AwsBedrock,
            "mcp" => UpstreamSystem::Mcp,
            "a2a" => UpstreamSystem::A2a,
            "acp" => UpstreamSystem::Acp,
            _ => return None,
        })
    }
}

/// `FromStr` mirror of [`UpstreamSystem::parse`]. Errors are unit-typed
/// because every failure shape is `unknown variant`; callers needing
/// richer diagnostics can use [`UpstreamSystem::parse`] directly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownUpstreamSystem;

impl core::fmt::Display for UnknownUpstreamSystem {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("unknown upstream system")
    }
}

impl std::error::Error for UnknownUpstreamSystem {}

impl FromStr for UpstreamSystem {
    type Err = UnknownUpstreamSystem;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        UpstreamSystem::parse(value).ok_or(UnknownUpstreamSystem)
    }
}

/// Provenance envelope mounted on every frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provenance {
    pub otel: Otel,
    /// Optional SBOM-style supply-chain provenance superset; opaque here.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub supply_chain: Option<serde_json::Value>,
}

/// W3C trace-context fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Otel {
    /// W3C trace-id, 32 lowercase hex chars.
    pub trace_id: String,
    /// W3C span-id, 16 lowercase hex chars.
    pub span_id: String,
}

/// Closed enum of kernel verdicts captured by the tee.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Allow,
    Deny,
    Rewrite,
}

/// Errors returned by [`canonicalize`] and [`parse`].
#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    /// Rejected bounded original JSON, retaining its local cause.
    #[error(transparent)]
    Input(#[from] chio_core::canonical::UntrustedJsonError),
    /// JSON serialization failure (pre-canonicalization).
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    /// Canonical-JSON serialization failure (RFC 8785).
    #[error("canonical json error: {0}")]
    Canonical(String),
    /// v1 schema invariant violation (post-decode for [`parse`],
    /// pre-encode for [`canonicalize`]).
    #[error("schema violation: {0}")]
    Schema(#[from] SchemaError),
}

/// Capture fields before validation. The schema version is fixed by the builder.
#[derive(Debug, Clone)]
pub struct FrameInputs {
    pub event_id: String,
    pub ts: String,
    pub tee_id: String,
    pub upstream: Upstream,
    pub invocation: serde_json::Value,
    pub provenance: Provenance,
    pub request_blob_sha256: String,
    pub response_blob_sha256: String,
    pub redaction_pass_id: String,
    pub verdict: Verdict,
    pub deny_reason: Option<String>,
    pub would_have_blocked: bool,
}

/// Structurally validated capture data and the exact canonical bytes to sign.
/// Only the builder creates this value. It contains no signature or trust claim.
///
/// ```compile_fail,E0308
/// use chio_tee_frame::{UnsignedFrame, UnverifiedFrame};
/// fn substitute(parsed: UnverifiedFrame) -> UnsignedFrame { parsed }
/// ```
#[derive(Debug)]
pub struct UnsignedFrame {
    inputs: FrameInputs,
    body: CanonicalBytes,
}

impl UnsignedFrame {
    /// Validate the supplied fields and freeze their canonical signing body.
    pub fn build(inputs: FrameInputs) -> Result<Self, SchemaError> {
        let body = prepare_body(&inputs)?;
        Ok(Self { inputs, body })
    }

    /// The bytes covered by the signing wrapper.
    #[must_use]
    pub fn signing_body(&self) -> &CanonicalBytes {
        &self.body
    }

    pub(crate) fn with_signature(self, signature: Signature) -> UnverifiedFrame {
        let inputs = self.inputs;
        UnverifiedFrame {
            schema_version: SCHEMA_VERSION.to_string(),
            event_id: inputs.event_id,
            ts: inputs.ts,
            tee_id: inputs.tee_id,
            upstream: inputs.upstream,
            invocation: inputs.invocation,
            provenance: inputs.provenance,
            request_blob_sha256: inputs.request_blob_sha256,
            response_blob_sha256: inputs.response_blob_sha256,
            redaction_pass_id: inputs.redaction_pass_id,
            verdict: inputs.verdict,
            deny_reason: inputs.deny_reason,
            would_have_blocked: inputs.would_have_blocked,
            tenant_sig: signature,
        }
    }
}

/// Encode a frame to canonical JSON bytes (RFC 8785) using
/// [`chio_core::canonical::canonical_json_bytes`]. Validates the frame
/// against the v1 schema before encoding.
pub fn canonicalize(frame: &UnverifiedFrame) -> Result<Vec<u8>, FrameError> {
    validate(frame)?;
    let bytes = canonical_json_bytes(frame).map_err(|e| FrameError::Canonical(e.to_string()))?;
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(SchemaError::FrameTooLarge.into());
    }
    Ok(bytes)
}

/// The encoded frame permits 16 MiB for the body and field framing, plus
/// the fixed [`SIGNATURE_TEXT_LEN`] characters of the tenant signature.
pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024 + SIGNATURE_TEXT_LEN;

/// Parse canonical-JSON bytes into an [`UnverifiedFrame`]. The result is
/// then validated against the v1 schema; bytes that decode but violate an
/// invariant return [`FrameError::Schema`]. A `tenant_sig` that is not
/// `sig1.` text of exactly [`SIGNATURE_TEXT_LEN`] characters is refused as
/// [`FrameError::Input`].
pub fn parse(bytes: &[u8]) -> Result<UnverifiedFrame, FrameError> {
    let frame: UnverifiedFrame =
        chio_core::canonical::UntrustedJsonText::from_wire(bytes, MAX_FRAME_BYTES)?
            .decode_signed()?;
    validate(&frame)?;
    Ok(frame)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use chio_core::canonical::{canonical_json_bytes, UntrustedJsonError};
    use chio_core::crypto::{
        AuthorityRole, DisjointRoleKeys, Keypair, RoleSigner, SIGNATURE_TEXT_LEN,
    };
    use serde_json::json;

    use super::{
        canonicalize, parse, FrameError, FrameInputs, Otel, Provenance, UnsignedFrame,
        UnverifiedFrame, Upstream, UpstreamSystem, Verdict, MAX_FRAME_BYTES,
    };
    use crate::schema::{sign_frame_body, verify_tenant_sig, SchemaError, SCHEMA_VERSION};

    type TestResult = Result<(), Box<dyn std::error::Error>>;
    const TENANT_SEED: [u8; 32] = [42; 32];

    fn inputs() -> FrameInputs {
        FrameInputs {
            event_id: "01H7ZZZZZZZZZZZZZZZZZZZZZZ".to_string(),
            ts: "2026-04-25T18:02:11.418Z".to_string(),
            tee_id: "tee-prod-1".to_string(),
            upstream: Upstream {
                system: UpstreamSystem::Openai,
                operation: "responses.create".to_string(),
                api_version: "2025-10-01".to_string(),
            },
            invocation: json!({"tool": "noop"}),
            provenance: Provenance {
                otel: Otel {
                    trace_id: "0".repeat(32),
                    span_id: "0".repeat(16),
                },
                supply_chain: None,
            },
            request_blob_sha256: "a".repeat(64),
            response_blob_sha256: "b".repeat(64),
            redaction_pass_id: "redactors@1.5.0+default".to_string(),
            verdict: Verdict::Allow,
            deny_reason: None,
            would_have_blocked: false,
        }
    }

    fn capture_signer() -> RoleSigner {
        RoleSigner::new(
            AuthorityRole::CaptureFrame,
            Arc::new(Keypair::from_seed(&TENANT_SEED)),
        )
    }

    fn good_frame() -> Result<UnverifiedFrame, SchemaError> {
        sign_frame_body(UnsignedFrame::build(inputs())?, &capture_signer())
    }

    fn with_tenant_sig(frame: &UnverifiedFrame, text: &str) -> serde_json::Result<Vec<u8>> {
        let mut value = serde_json::to_value(frame)?;
        value["tenant_sig"] = json!(text);
        serde_json::to_vec(&value)
    }

    #[test]
    fn explicit_null_cannot_replace_an_omitted_signed_field() -> TestResult {
        let pinned = Keypair::from_seed(&TENANT_SEED).public_key();
        let tenant = pinned.id();
        let keys = DisjointRoleKeys::from_pins([(AuthorityRole::CaptureFrame, pinned)])?;
        let original = good_frame()?;
        let wire = serde_json::to_value(&original)?;
        assert!(wire.get("deny_reason").is_none());
        assert!(wire["provenance"].get("supply_chain").is_none());
        verify_tenant_sig(parse(&serde_json::to_vec(&wire)?)?, tenant, &keys)?;

        let mut altered = wire.clone();
        altered["deny_reason"] = json!(null);
        assert!(parse(&serde_json::to_vec(&altered)?).is_err());
        assert!(serde_json::from_value::<UnverifiedFrame>(altered).is_err());

        let mut altered = wire;
        altered["provenance"]["supply_chain"] = json!(null);
        assert!(parse(&serde_json::to_vec(&altered)?).is_err());
        if let Ok(decoded) = serde_json::from_value::<UnverifiedFrame>(altered) {
            assert!(verify_tenant_sig(decoded, tenant, &keys).is_err());
        }
        Ok(())
    }

    #[test]
    fn supplied_provenance_requires_an_object_before_signing_or_verification() -> TestResult {
        let pinned = Keypair::from_seed(&TENANT_SEED).public_key();
        let tenant = pinned.id();
        let keys = DisjointRoleKeys::from_pins([(AuthorityRole::CaptureFrame, pinned)])?;
        for value in [json!(null), json!(42), json!(false), json!(""), json!([])] {
            let mut input = inputs();
            input.provenance.supply_chain = Some(value.clone());
            assert!(UnsignedFrame::build(input).is_err());

            let mut frame = good_frame()?;
            frame.provenance.supply_chain = Some(value);
            assert!(parse(&serde_json::to_vec(&frame)?).is_err());
            assert!(canonicalize(&frame).is_err());
            assert!(verify_tenant_sig(frame, tenant, &keys).is_err());
        }

        let mut input = inputs();
        input.provenance.supply_chain = Some(json!({"details":null,"items":[1,2]}));
        let frame = sign_frame_body(UnsignedFrame::build(input)?, &capture_signer())?;
        let verified = verify_tenant_sig(parse(&canonicalize(&frame)?)?, tenant, &keys)?;
        assert_eq!(verified.frame(), &frame);
        Ok(())
    }

    #[test]
    fn legacy_labelled_tenant_sig_is_refused_at_parse() -> TestResult {
        let frame = good_frame()?;
        let text = frame.tenant_sig.to_text();
        let payload = text
            .strip_prefix("sig1.")
            .ok_or("missing signature prefix")?;
        // Exercise both a short labelled value and a wrong prefix at full length.
        let labelled = format!("legacy:{}", payload.get(..86).ok_or("short signature")?);
        for candidate in [labelled, format!("sig0.{payload}")] {
            assert!(matches!(
                parse(&with_tenant_sig(&frame, &candidate)?),
                Err(FrameError::Input(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn wrong_length_tenant_sig_is_refused() -> TestResult {
        let frame = good_frame()?;
        let text = frame.tenant_sig.to_text();
        assert_eq!(text.len(), SIGNATURE_TEXT_LEN);
        let short = text
            .get(..SIGNATURE_TEXT_LEN - 1)
            .ok_or("short signature")?;
        let long = format!("{text}A");
        for candidate in [short, long.as_str(), "sig1."] {
            assert!(matches!(
                parse(&with_tenant_sig(&frame, candidate)?),
                Err(FrameError::Input(_))
            ));
        }
        assert_eq!(parse(&with_tenant_sig(&frame, &text)?)?, frame);
        Ok(())
    }

    #[test]
    fn largest_signature_fits_the_frame_cap() -> TestResult {
        let frame = good_frame()?;
        let bytes = canonicalize(&frame)?;
        assert!(bytes.len() < MAX_FRAME_BYTES);
        assert_eq!(
            MAX_FRAME_BYTES,
            16 * 1024 * 1024 + frame.tenant_sig.to_text().len()
        );
        Ok(())
    }

    #[test]
    fn round_trip_canonicalize_parse() -> TestResult {
        let pinned = Keypair::from_seed(&TENANT_SEED).public_key();
        let tenant = pinned.id();
        let keys = DisjointRoleKeys::from_pins([(AuthorityRole::CaptureFrame, pinned)])?;
        let frame = good_frame()?;
        let bytes = canonicalize(&frame)?;
        let parsed = parse(&bytes)?;
        assert_eq!(parsed, frame);
        let verified = verify_tenant_sig(parsed, tenant, &keys)?;
        assert_eq!(verified.tenant(), tenant);
        assert_eq!(verified.frame(), &frame);
        assert_eq!(verified.into_frame(), frame);
        Ok(())
    }

    #[test]
    fn signing_body_is_the_wire_frame_without_tenant_sig() -> TestResult {
        let mut denied = inputs();
        denied.verdict = Verdict::Deny;
        denied.deny_reason = Some("guard:pii.email_in_response".to_string());
        denied.would_have_blocked = true;
        denied.provenance.supply_chain = Some(json!({"build": {"z": 2, "a": 1}}));
        let signer = capture_signer();
        for input in [inputs(), denied] {
            let unsigned = UnsignedFrame::build(input)?;
            let body = unsigned.signing_body().as_bytes().to_vec();
            let frame = sign_frame_body(unsigned, &signer)?;
            let mut wire = serde_json::to_value(&frame)?;
            let signature = wire
                .as_object_mut()
                .ok_or("expected frame object")?
                .remove("tenant_sig")
                .ok_or("missing tenant signature")?;
            assert_eq!(signature, json!(frame.tenant_sig.to_text()));
            assert_eq!(wire["schema_version"], SCHEMA_VERSION);
            assert_eq!(body, canonical_json_bytes(&wire)?);
        }
        Ok(())
    }

    #[test]
    fn canonicalize_is_idempotent() -> TestResult {
        let frame = good_frame()?;
        let a = canonicalize(&frame)?;
        let parsed = parse(&a)?;
        let b = canonicalize(&parsed)?;
        assert_eq!(a, b);
        Ok(())
    }

    #[test]
    fn parse_rejects_unknown_field() -> TestResult {
        let mut value = serde_json::to_value(good_frame()?)?;
        value["extra_field"] = json!("boom");
        let bytes = serde_json::to_vec(&value)?;
        assert!(matches!(parse(&bytes), Err(FrameError::Input(_))));
        Ok(())
    }

    #[test]
    fn parse_rejects_bad_event_id() -> TestResult {
        let mut invalid = inputs();
        invalid.event_id = "lowercase-id-not-ulid".to_string();
        let mut frame = good_frame()?;
        frame.event_id = invalid.event_id.clone();
        assert!(matches!(
            UnsignedFrame::build(invalid),
            Err(SchemaError::EventId(_))
        ));
        // Bypass canonicalize to exercise the decoder's own structural validation.
        let bytes = serde_json::to_vec(&frame)?;
        assert!(matches!(
            parse(&bytes),
            Err(FrameError::Schema(SchemaError::EventId(_)))
        ));
        assert!(matches!(
            canonicalize(&frame),
            Err(FrameError::Schema(SchemaError::EventId(_)))
        ));
        Ok(())
    }

    #[test]
    fn canonicalize_uses_sorted_keys() -> TestResult {
        let bytes = canonicalize(&good_frame()?)?;
        let s = std::str::from_utf8(&bytes)?;
        assert!(!s.contains("\"deny_reason\""));
        let pos_event = s.find("\"event_id\"").ok_or("missing event_id")?;
        let pos_schema = s
            .find("\"schema_version\"")
            .ok_or("missing schema_version")?;
        assert!(pos_event < pos_schema);
        Ok(())
    }

    #[test]
    fn frame_preserves_native_invocation_and_rejects_nested_duplicates() -> TestResult {
        let mut input = inputs();
        input.invocation = json!({"counter": u64::MAX});
        let frame = sign_frame_body(UnsignedFrame::build(input)?, &capture_signer())?;
        let bytes = canonicalize(&frame)?;
        assert_eq!(
            parse(&bytes)?.invocation["counter"].as_u64(),
            Some(u64::MAX)
        );
        let raw = String::from_utf8(bytes)?.replace("\"counter\":", "\"counter\":0,\"counter\":");
        assert!(matches!(parse(raw.as_bytes()), Err(FrameError::Input(_))));
        assert!(matches!(
            parse(&vec![b' '; MAX_FRAME_BYTES + 1]),
            Err(FrameError::Input(UntrustedJsonError::TooLarge { .. }))
        ));
        Ok(())
    }
}
