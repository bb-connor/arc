//! Schema invariants for `chio-tee-frame.v1`.
//!
//! The JSON schema is defined in `spec/PROTOCOL.md`. This module
//! mirrors the structural and pattern constraints in pure Rust so that
//! constructors and parsers can fail-closed on malformed frames without
//! having to drag in a JSON-Schema validator at runtime.
//!
//! Each `validate_*` helper takes a `&str` slice of the candidate field and
//! returns a [`SchemaError`] on the first violation it finds. The intent is
//! diagnostic clarity, not byte-for-byte JSON-Schema parity: a frame that
//! survives [`validate`] is strictly a subset of frames that survive the
//! published JSON-Schema, so downstream consumers can layer schema-level
//! validation on top without contradicting these checks.

use chio_core::canonical::CanonicalBytes;
use chio_core::crypto::{
    ensure_schema_role, sign_wrapped_bytes, verify_wrapped_bytes, AuthorityRole, KeyId,
    RoleKeyResolver, RoleSigner, SIGNATURE_TEXT_LEN,
};

use crate::frame::{
    FrameInputs, Provenance, UnsignedFrame, UnverifiedFrame, Upstream, UpstreamSystem, Verdict,
    VerifiedFrame, MAX_FRAME_BYTES,
};

/// Pinned schema version literal. The wire field is the string `"1"`,
/// distinct from the schema name `chio-tee-frame.v1`.
pub const SCHEMA_VERSION: &str = "1";

/// `$id` URI for the v1 schema (informational; surfaced in error messages
/// and may be used by external validators).
pub const SCHEMA_ID: &str = "https://chio.world/schemas/chio-tee-frame/v1.json";

/// Signing-wrapper schema id of a tenant-signed capture frame. The
/// schema-to-role table gives it the [`AuthorityRole::CaptureFrame`] role.
pub const TEE_CAPTURE_FRAME_SCHEMA: &str = "chio.tee-capture-frame.v1";

/// All ways a frame can violate the v1 schema invariants or fail its tenant
/// signature check.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SchemaError {
    #[error("capture frame exceeds the wire size limit")]
    FrameTooLarge,
    #[error("schema_version must be \"1\", got {0:?}")]
    SchemaVersion(String),
    #[error("event_id must be a 26-char Crockford ULID, got {0:?}")]
    EventId(String),
    #[error("ts must be RFC3339 UTC with millisecond precision and trailing Z, got {0:?}")]
    Timestamp(String),
    #[error("tee_id violates pattern (3..=64 of [a-z0-9-]; cannot start/end with -): {0:?}")]
    TeeId(String),
    #[error("upstream.operation violates pattern (^[a-z][a-z0-9_.]*$, 1..=128): {0:?}")]
    UpstreamOperation(String),
    #[error("upstream.api_version length must be 1..=32, got {0:?}")]
    UpstreamApiVersion(String),
    #[error("invocation must be a JSON object")]
    InvocationObject,
    #[error("provenance.supply_chain must be a JSON object when present")]
    SupplyChainObject,
    #[error("provenance.otel.trace_id must be 32 lowercase hex chars, got {0:?}")]
    TraceId(String),
    #[error("provenance.otel.span_id must be 16 lowercase hex chars, got {0:?}")]
    SpanId(String),
    #[error("request_blob_sha256 must be 64 lowercase hex chars, got {0:?}")]
    RequestBlobSha256(String),
    #[error("response_blob_sha256 must be 64 lowercase hex chars, got {0:?}")]
    ResponseBlobSha256(String),
    #[error("redaction_pass_id violates pattern (^[a-z0-9][a-z0-9._@+-]*$, 1..=128): {0:?}")]
    RedactionPassId(String),
    #[error("deny_reason violates pattern (namespaced lowercase identifier): {0:?}")]
    DenyReason(String),
    #[error("deny_reason MUST be present iff verdict is deny or rewrite (verdict={verdict:?})")]
    DenyReasonGate { verdict: Verdict },
    #[error("tenant_sig signing payload failed: {0}")]
    TenantSigPayload(String),
    #[error("a {0} signer cannot sign a capture frame; it needs the capture_frame role")]
    TenantSigRole(AuthorityRole),
    #[error("schema {TEE_CAPTURE_FRAME_SCHEMA} is not registered to the capture_frame role")]
    TenantSigSchemaRole,
    #[error("tenant key {0} is not a pinned capture_frame key")]
    UnknownTenantKey(KeyId),
    #[error("tenant_sig verification failed: {0}")]
    TenantSigVerification(String),
}

/// A borrowed view shared by the builder and verifier. Only the signed fields
/// are projected, and the wire encoding of optional members is preserved.
#[derive(serde::Serialize)]
struct FrameBody<'a> {
    schema_version: &'a str,
    event_id: &'a str,
    ts: &'a str,
    tee_id: &'a str,
    upstream: &'a Upstream,
    invocation: &'a serde_json::Value,
    provenance: &'a Provenance,
    request_blob_sha256: &'a str,
    response_blob_sha256: &'a str,
    redaction_pass_id: &'a str,
    verdict: Verdict,
    #[serde(skip_serializing_if = "Option::is_none")]
    deny_reason: Option<&'a str>,
    would_have_blocked: bool,
}

macro_rules! frame_body {
    ($version:expr, $fields:ident) => {
        FrameBody {
            schema_version: $version,
            event_id: &$fields.event_id,
            ts: &$fields.ts,
            tee_id: &$fields.tee_id,
            upstream: &$fields.upstream,
            invocation: &$fields.invocation,
            provenance: &$fields.provenance,
            request_blob_sha256: &$fields.request_blob_sha256,
            response_blob_sha256: &$fields.response_blob_sha256,
            redaction_pass_id: &$fields.redaction_pass_id,
            verdict: $fields.verdict,
            deny_reason: $fields.deny_reason.as_deref(),
            would_have_blocked: $fields.would_have_blocked,
        }
    };
}

impl FrameBody<'_> {
    fn validate(&self) -> Result<(), SchemaError> {
        validate_schema_version(self.schema_version)?;
        validate_event_id(self.event_id)?;
        validate_timestamp(self.ts)?;
        validate_tee_id(self.tee_id)?;
        validate_upstream_operation(&self.upstream.operation)?;
        validate_upstream_api_version(&self.upstream.api_version)?;
        validate_invocation(self.invocation)?;
        validate_trace_id(&self.provenance.otel.trace_id)?;
        validate_span_id(&self.provenance.otel.span_id)?;
        if self
            .provenance
            .supply_chain
            .as_ref()
            .is_some_and(|value| !value.is_object())
        {
            return Err(SchemaError::SupplyChainObject);
        }
        validate_blob_hash(self.request_blob_sha256)
            .map_err(|s| SchemaError::RequestBlobSha256(s.to_string()))?;
        validate_blob_hash(self.response_blob_sha256)
            .map_err(|s| SchemaError::ResponseBlobSha256(s.to_string()))?;
        validate_redaction_pass_id(self.redaction_pass_id)?;
        validate_deny_reason_gate(self.verdict, self.deny_reason)
    }

    fn canonical(&self) -> Result<CanonicalBytes, SchemaError> {
        let body = CanonicalBytes::from_serializable(self)
            .map_err(|error| SchemaError::TenantSigPayload(error.to_string()))?;
        // The signed object adds one comma, the field name, a colon and
        // the quoted, fixed-width ASCII signature. Reject oversize before signing.
        const OVERHEAD: usize = SIGNATURE_TEXT_LEN + br#","tenant_sig":"""#.len();
        if body.as_bytes().len() > MAX_FRAME_BYTES - OVERHEAD {
            return Err(SchemaError::FrameTooLarge);
        }
        Ok(body)
    }
}

pub(crate) fn prepare_body(inputs: &FrameInputs) -> Result<CanonicalBytes, SchemaError> {
    let body = frame_body!(SCHEMA_VERSION, inputs);
    body.validate()?;
    body.canonical()
}

/// Check structural constraints only. Use [`verify_tenant_sig`] for trust.
pub fn validate(frame: &UnverifiedFrame) -> Result<(), SchemaError> {
    frame_body!(&frame.schema_version, frame).validate()
}

/// Canonical JSON of every frame field except `tenant_sig`. Re-signing
/// the same body preserves these bytes.
pub fn signing_body(frame: &UnverifiedFrame) -> Result<CanonicalBytes, SchemaError> {
    frame_body!(&frame.schema_version, frame).canonical()
}

/// Sign the frozen body with a CaptureFrame signer. Signing alone grants
/// no trust in the resulting wire frame.
pub fn sign_frame_body(
    frame: UnsignedFrame,
    signer: &RoleSigner,
) -> Result<UnverifiedFrame, SchemaError> {
    if signer.role() != AuthorityRole::CaptureFrame {
        return Err(SchemaError::TenantSigRole(signer.role()));
    }
    ensure_schema_role(TEE_CAPTURE_FRAME_SCHEMA, AuthorityRole::CaptureFrame)
        .map_err(|_| SchemaError::TenantSigSchemaRole)?;
    let outcome = sign_wrapped_bytes(signer, TEE_CAPTURE_FRAME_SCHEMA, frame.signing_body())
        .map_err(|error| SchemaError::TenantSigPayload(error.to_string()))?;
    Ok(frame.with_signature(outcome.signature))
}

/// Verify a frame for the expected tenant chosen by the host. Reject
/// malformed fields, a mismatched role, an unknown key and substitution
/// by a resolver before checking the signature. Wire data never selects
/// the trust anchor.
pub fn verify_tenant_sig(
    frame: UnverifiedFrame,
    tenant: KeyId,
    keys: &dyn RoleKeyResolver,
) -> Result<VerifiedFrame, SchemaError> {
    validate(&frame)?;
    ensure_schema_role(TEE_CAPTURE_FRAME_SCHEMA, AuthorityRole::CaptureFrame)
        .map_err(|_| SchemaError::TenantSigSchemaRole)?;
    let key = keys
        .resolve(AuthorityRole::CaptureFrame, &tenant)
        .filter(|key| key.id() == tenant)
        .ok_or(SchemaError::UnknownTenantKey(tenant))?;
    let body = signing_body(&frame)?;
    verify_wrapped_bytes(&key, TEE_CAPTURE_FRAME_SCHEMA, &body, &frame.tenant_sig)
        .map_err(|error| SchemaError::TenantSigVerification(error.to_string()))?;
    Ok(VerifiedFrame::new(frame, tenant))
}

fn validate_schema_version(value: &str) -> Result<(), SchemaError> {
    if value == SCHEMA_VERSION {
        Ok(())
    } else {
        Err(SchemaError::SchemaVersion(value.to_string()))
    }
}

fn validate_event_id(value: &str) -> Result<(), SchemaError> {
    if value.len() != 26 || !value.chars().all(is_crockford_base32_upper) {
        return Err(SchemaError::EventId(value.to_string()));
    }
    Ok(())
}

/// Crockford base32 (uppercase ULID alphabet): 0-9, A-H, J, K, M, N, P-T, V-Z.
/// Excludes I, L, O, U.
fn is_crockford_base32_upper(c: char) -> bool {
    matches!(
        c,
        '0'..='9'
            | 'A'..='H'
            | 'J'
            | 'K'
            | 'M'
            | 'N'
            | 'P'..='T'
            | 'V'..='Z'
    )
}

fn validate_timestamp(value: &str) -> Result<(), SchemaError> {
    // Pattern: ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$
    let bytes = value.as_bytes();
    if bytes.len() != 24 {
        return Err(SchemaError::Timestamp(value.to_string()));
    }
    // YYYY-MM-DDTHH:MM:SS.mmmZ
    let separators = [
        (4, b'-'),
        (7, b'-'),
        (10, b'T'),
        (13, b':'),
        (16, b':'),
        (19, b'.'),
        (23, b'Z'),
    ];
    let digit_positions = [
        0, 1, 2, 3, // year
        5, 6, // month
        8, 9, // day
        11, 12, // hour
        14, 15, // minute
        17, 18, // second
        20, 21, 22, // millisecond
    ];
    for (pos, expected) in separators {
        if bytes[pos] != expected {
            return Err(SchemaError::Timestamp(value.to_string()));
        }
    }
    for pos in digit_positions {
        if !bytes[pos].is_ascii_digit() {
            return Err(SchemaError::Timestamp(value.to_string()));
        }
    }
    chrono::DateTime::parse_from_rfc3339(value)
        .map_err(|_| SchemaError::Timestamp(value.to_string()))?;
    Ok(())
}

fn validate_tee_id(value: &str) -> Result<(), SchemaError> {
    let len = value.len();
    if !(3..=64).contains(&len) {
        return Err(SchemaError::TeeId(value.to_string()));
    }
    let bytes = value.as_bytes();
    let head = bytes[0];
    let tail = bytes[len - 1];
    if !is_lower_alnum(head) || !is_lower_alnum(tail) {
        return Err(SchemaError::TeeId(value.to_string()));
    }
    for &b in &bytes[1..len - 1] {
        if !(is_lower_alnum(b) || b == b'-') {
            return Err(SchemaError::TeeId(value.to_string()));
        }
    }
    Ok(())
}

fn is_lower_alnum(b: u8) -> bool {
    b.is_ascii_digit() || b.is_ascii_lowercase()
}

fn validate_upstream_operation(value: &str) -> Result<(), SchemaError> {
    let len = value.len();
    if !(1..=128).contains(&len) {
        return Err(SchemaError::UpstreamOperation(value.to_string()));
    }
    let bytes = value.as_bytes();
    if !bytes[0].is_ascii_lowercase() {
        return Err(SchemaError::UpstreamOperation(value.to_string()));
    }
    for &b in &bytes[1..] {
        if !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'.') {
            return Err(SchemaError::UpstreamOperation(value.to_string()));
        }
    }
    Ok(())
}

fn validate_upstream_api_version(value: &str) -> Result<(), SchemaError> {
    let len = value.len();
    if !(1..=32).contains(&len) {
        return Err(SchemaError::UpstreamApiVersion(value.to_string()));
    }
    Ok(())
}

fn validate_invocation(value: &serde_json::Value) -> Result<(), SchemaError> {
    if value.is_object() {
        Ok(())
    } else {
        Err(SchemaError::InvocationObject)
    }
}

fn validate_trace_id(value: &str) -> Result<(), SchemaError> {
    if !is_lower_hex_len(value, 32) {
        return Err(SchemaError::TraceId(value.to_string()));
    }
    Ok(())
}

fn validate_span_id(value: &str) -> Result<(), SchemaError> {
    if !is_lower_hex_len(value, 16) {
        return Err(SchemaError::SpanId(value.to_string()));
    }
    Ok(())
}

fn validate_blob_hash(value: &str) -> Result<(), &str> {
    if is_lower_hex_len(value, 64) {
        Ok(())
    } else {
        Err(value)
    }
}

fn is_lower_hex_len(value: &str, expected_len: usize) -> bool {
    value.len() == expected_len
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn validate_redaction_pass_id(value: &str) -> Result<(), SchemaError> {
    let len = value.len();
    if !(1..=128).contains(&len) {
        return Err(SchemaError::RedactionPassId(value.to_string()));
    }
    let bytes = value.as_bytes();
    if !is_lower_alnum(bytes[0]) {
        return Err(SchemaError::RedactionPassId(value.to_string()));
    }
    for &b in &bytes[1..] {
        if !(is_lower_alnum(b) || b == b'.' || b == b'_' || b == b'@' || b == b'+' || b == b'-') {
            return Err(SchemaError::RedactionPassId(value.to_string()));
        }
    }
    Ok(())
}

fn validate_deny_reason(value: &str) -> Result<(), SchemaError> {
    let len = value.len();
    if !(1..=256).contains(&len) {
        return Err(SchemaError::DenyReason(value.to_string()));
    }
    // Pattern: ^[a-z][a-z0-9_]*(:[a-z][a-z0-9_.]*)*$
    let mut segments = value.split(':');
    let head = segments.next().unwrap_or("");
    if !is_head_segment(head, /* allow_dot */ false) {
        return Err(SchemaError::DenyReason(value.to_string()));
    }
    for seg in segments {
        if !is_head_segment(seg, /* allow_dot */ true) {
            return Err(SchemaError::DenyReason(value.to_string()));
        }
    }
    Ok(())
}

fn is_head_segment(seg: &str, allow_dot: bool) -> bool {
    if seg.is_empty() {
        return false;
    }
    let bytes = seg.as_bytes();
    if !bytes[0].is_ascii_lowercase() {
        return false;
    }
    for &b in &bytes[1..] {
        let ok =
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || (allow_dot && b == b'.');
        if !ok {
            return false;
        }
    }
    true
}

fn validate_deny_reason_gate(verdict: Verdict, reason: Option<&str>) -> Result<(), SchemaError> {
    match (verdict, reason) {
        (Verdict::Allow, None) => Ok(()),
        (Verdict::Allow, Some(_)) => Err(SchemaError::DenyReasonGate {
            verdict: Verdict::Allow,
        }),
        (Verdict::Deny, Some(reason)) | (Verdict::Rewrite, Some(reason)) => {
            validate_deny_reason(reason)
        }
        (verdict, None) => Err(SchemaError::DenyReasonGate { verdict }),
    }
}

/// Convenience: the [`UpstreamSystem`] enum has fixed string values defined
/// in [`UpstreamSystem::as_str`]. Not used by [`validate`] directly because
/// the type system already constrains the variants, but downstream code
/// constructing frames from raw strings can call this for symmetry.
pub fn upstream_system_from_str(value: &str) -> Option<UpstreamSystem> {
    UpstreamSystem::parse(value)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::sync::Arc;

    use chio_core::crypto::{
        sign_wrapped_bytes, verify_wrapped_bytes, AuthorityRole, DisjointRoleKeys, KeyId, Keypair,
        PublicKey, RoleKeyResolver, RoleSigner,
    };

    use super::{
        is_lower_hex_len, sign_frame_body, signing_body, upstream_system_from_str, validate,
        verify_tenant_sig, SchemaError, TEE_CAPTURE_FRAME_SCHEMA,
    };
    use crate::frame::{
        FrameInputs, Otel, Provenance, UnsignedFrame, UnverifiedFrame, Upstream, UpstreamSystem,
        Verdict,
    };

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
    const CAPTURE: AuthorityRole = AuthorityRole::CaptureFrame;

    // Select the tenant and provision each key independently of the wire frame.
    fn tenant_key(seed: u8) -> PublicKey {
        Keypair::from_seed(&[seed; 32]).public_key()
    }

    fn role_signer(role: AuthorityRole, seed: u8) -> RoleSigner {
        RoleSigner::new(role, Arc::new(Keypair::from_seed(&[seed; 32])))
    }

    struct PinnedKeys {
        pins: DisjointRoleKeys,
        lookups: RefCell<Vec<(AuthorityRole, KeyId)>>,
    }

    impl PinnedKeys {
        fn new(pins: impl IntoIterator<Item = (AuthorityRole, PublicKey)>) -> TestResult<Self> {
            Ok(Self {
                pins: DisjointRoleKeys::from_pins(pins)?,
                lookups: RefCell::new(Vec::new()),
            })
        }
    }

    impl RoleKeyResolver for PinnedKeys {
        fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey> {
            self.lookups.borrow_mut().push((role, *id));
            self.pins.resolve(role, id)
        }
    }

    struct AnswersWith(PublicKey);

    impl RoleKeyResolver for AnswersWith {
        fn resolve(&self, _role: AuthorityRole, _id: &KeyId) -> Option<PublicKey> {
            Some(self.0.clone())
        }
    }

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
            invocation: serde_json::json!({"tool":"x"}),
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

    fn good_frame() -> Result<UnverifiedFrame, SchemaError> {
        sign_frame_body(UnsignedFrame::build(inputs())?, &role_signer(CAPTURE, 7))
    }

    #[test]
    fn good_frame_validates() -> TestResult {
        validate(&good_frame()?)?;
        Ok(())
    }

    #[test]
    fn schema_version_must_be_one() -> TestResult {
        let mut f = good_frame()?;
        f.schema_version = "2".to_string();
        assert!(matches!(validate(&f), Err(SchemaError::SchemaVersion(_))));
        Ok(())
    }

    #[test]
    fn event_id_rejects_lowercase() -> TestResult {
        let mut f = good_frame()?;
        f.event_id = "abcdefghijklmnopqrstuvwxyz".to_string();
        assert!(matches!(validate(&f), Err(SchemaError::EventId(_))));
        Ok(())
    }

    #[test]
    fn event_id_rejects_excluded_letters() -> TestResult {
        let mut f = good_frame()?;
        // `I` is excluded from Crockford base32.
        f.event_id = "01H7IZZZZZZZZZZZZZZZZZZZZZ".to_string();
        assert!(matches!(validate(&f), Err(SchemaError::EventId(_))));
        Ok(())
    }

    #[test]
    fn timestamp_must_have_millis() -> TestResult {
        let mut f = good_frame()?;
        f.ts = "2026-04-25T18:02:11Z".to_string();
        assert!(matches!(validate(&f), Err(SchemaError::Timestamp(_))));
        Ok(())
    }

    #[test]
    fn timestamp_must_parse_as_real_rfc3339() -> TestResult {
        let mut f = good_frame()?;
        f.ts = "2026-13-99T25:99:99.999Z".to_string();
        assert!(matches!(validate(&f), Err(SchemaError::Timestamp(_))));
        Ok(())
    }

    #[test]
    fn tee_id_rejects_leading_dash() -> TestResult {
        let mut f = good_frame()?;
        f.tee_id = "-bad-id".to_string();
        assert!(matches!(validate(&f), Err(SchemaError::TeeId(_))));
        Ok(())
    }

    #[test]
    fn deny_requires_deny_reason() -> TestResult {
        let mut f = good_frame()?;
        f.verdict = Verdict::Deny;
        f.deny_reason = None;
        assert!(matches!(
            validate(&f),
            Err(SchemaError::DenyReasonGate { .. })
        ));
        Ok(())
    }

    #[test]
    fn allow_forbids_deny_reason() -> TestResult {
        let mut f = good_frame()?;
        f.deny_reason = Some("guard:pii".to_string());
        assert!(matches!(
            validate(&f),
            Err(SchemaError::DenyReasonGate { .. })
        ));
        Ok(())
    }

    #[test]
    fn deny_reason_namespaced() -> TestResult {
        let mut f = good_frame()?;
        f.verdict = Verdict::Rewrite;
        f.deny_reason = Some("guard:pii.email_in_response".to_string());
        validate(&f)?;
        Ok(())
    }

    #[test]
    fn deny_reason_rejects_uppercase() -> TestResult {
        let mut f = good_frame()?;
        f.verdict = Verdict::Deny;
        f.deny_reason = Some("Guard:Bad".to_string());
        assert!(matches!(validate(&f), Err(SchemaError::DenyReason(_))));
        Ok(())
    }

    #[test]
    fn invocation_must_be_json_object() -> TestResult {
        let mut f = good_frame()?;
        f.invocation = serde_json::Value::String("not-an-object".to_string());
        assert!(matches!(validate(&f), Err(SchemaError::InvocationObject)));
        Ok(())
    }

    #[test]
    fn lower_hex_len_accepts_only_exact_lowercase_ascii_hex() {
        assert!(is_lower_hex_len(&"a".repeat(64), 64));
        assert!(is_lower_hex_len("0123456789abcdef0123456789abcdef", 32));
        assert!(!is_lower_hex_len(&"a".repeat(63), 64));
        assert!(!is_lower_hex_len(&"A".repeat(64), 64));
        assert!(!is_lower_hex_len(&"g".repeat(64), 64));
    }

    #[test]
    fn tenant_sig_requires_sig1_prefix() -> TestResult {
        let frame = good_frame()?;
        let mut wire = serde_json::to_value(&frame)?;
        assert_eq!(
            serde_json::from_value::<UnverifiedFrame>(wire.clone())?,
            frame
        );
        let text = frame.tenant_sig.to_text();
        let payload = text.strip_prefix("sig1.").ok_or("missing sig1. prefix")?;
        for malformed in [
            payload.to_owned(),
            format!("sig0.{payload}"),
            format!("legacy:{payload}"),
        ] {
            wire["tenant_sig"] = serde_json::Value::String(malformed);
            assert!(serde_json::from_value::<UnverifiedFrame>(wire.clone()).is_err());
        }
        Ok(())
    }

    #[test]
    fn frame_signed_by_a_capture_frame_key_verifies() -> TestResult {
        let key = tenant_key(7);
        let tenant = key.id();
        let keys = PinnedKeys::new([(CAPTURE, key)])?;
        let frame = good_frame()?;
        let verified = verify_tenant_sig(frame.clone(), tenant, &keys)?;
        assert_eq!(verified.frame(), &frame);
        assert_eq!(verified.tenant(), tenant);
        assert_eq!(*keys.lookups.borrow(), [(CAPTURE, tenant)]);
        Ok(())
    }

    #[test]
    fn frame_signed_by_an_unpinned_key_is_refused() -> TestResult {
        let tenant = tenant_key(7).id();
        let keys = PinnedKeys::new([(CAPTURE, tenant_key(8))])?;
        assert_eq!(
            verify_tenant_sig(good_frame()?, tenant, &keys),
            Err(SchemaError::UnknownTenantKey(tenant))
        );
        assert_eq!(*keys.lookups.borrow(), [(CAPTURE, tenant)]);
        Ok(())
    }

    #[test]
    fn frame_naming_a_pinned_key_id_but_signed_by_another_key_is_refused() -> TestResult {
        // Only the caller names the tenant, even when the signature is valid for another key.
        let other = tenant_key(8);
        let selected = other.id();
        let keys = PinnedKeys::new([(CAPTURE, other)])?;
        assert!(matches!(
            verify_tenant_sig(good_frame()?, selected, &keys),
            Err(SchemaError::TenantSigVerification(_))
        ));
        Ok(())
    }

    #[test]
    fn two_enrolled_tenants_cannot_substitute_for_each_other() -> TestResult {
        let first = tenant_key(7);
        let second = tenant_key(8);
        let (tenant, wrong) = (first.id(), second.id());
        let keys = PinnedKeys::new([(CAPTURE, first), (CAPTURE, second)])?;
        let frame = good_frame()?;
        assert_eq!(
            verify_tenant_sig(frame.clone(), tenant, &keys)?.tenant(),
            tenant
        );
        assert!(matches!(
            verify_tenant_sig(frame.clone(), wrong, &keys),
            Err(SchemaError::TenantSigVerification(_))
        ));
        assert_eq!(verify_tenant_sig(frame, tenant, &keys)?.tenant(), tenant);
        assert_eq!(
            *keys.lookups.borrow(),
            [(CAPTURE, tenant), (CAPTURE, wrong), (CAPTURE, tenant)]
        );
        Ok(())
    }

    #[test]
    fn resolver_answering_with_another_key_is_refused() -> TestResult {
        let frame = good_frame()?;
        let actual = tenant_key(7);
        let other = tenant_key(8);
        // The second answer would pass signature verification if the requested ID were ignored.
        for (tenant, answer) in [(actual.id(), other.clone()), (other.id(), actual)] {
            assert_eq!(
                verify_tenant_sig(frame.clone(), tenant, &AnswersWith(answer)),
                Err(SchemaError::UnknownTenantKey(tenant))
            );
        }
        Ok(())
    }

    #[test]
    fn frame_key_resolvable_only_under_another_role_is_refused() -> TestResult {
        let key = tenant_key(7);
        let tenant = key.id();
        let keys = PinnedKeys::new([(AuthorityRole::Receipt, key)])?;
        assert_eq!(
            verify_tenant_sig(good_frame()?, tenant, &keys),
            Err(SchemaError::UnknownTenantKey(tenant))
        );
        assert_eq!(*keys.lookups.borrow(), [(CAPTURE, tenant)]);
        Ok(())
    }

    #[test]
    fn receipt_role_signer_cannot_sign_a_capture_frame() -> TestResult {
        let receipt = role_signer(AuthorityRole::Receipt, 9);
        let unsigned = UnsignedFrame::build(inputs())?;
        assert!(
            sign_wrapped_bytes(&receipt, TEE_CAPTURE_FRAME_SCHEMA, unsigned.signing_body())
                .is_err()
        );
        assert_eq!(
            sign_frame_body(unsigned, &receipt),
            Err(SchemaError::TenantSigRole(AuthorityRole::Receipt))
        );
        Ok(())
    }

    #[test]
    fn frame_signature_under_another_schema_is_refused() -> TestResult {
        let key = tenant_key(7);
        let tenant = key.id();
        let mut frame = good_frame()?;
        let body = signing_body(&frame)?;
        // Isolate the schema by signing the same bytes with the same test key.
        frame.tenant_sig = Keypair::from_seed(&[7; 32]).sign_wrapped("chio.receipt.v1", &body)?;
        verify_wrapped_bytes(&key, "chio.receipt.v1", &body, &frame.tenant_sig)?;
        let keys = PinnedKeys::new([(CAPTURE, key)])?;
        assert!(matches!(
            verify_tenant_sig(frame, tenant, &keys),
            Err(SchemaError::TenantSigVerification(_))
        ));
        Ok(())
    }

    #[test]
    fn signed_validation_rejects_tampered_body() -> TestResult {
        let key = tenant_key(7);
        let tenant = key.id();
        let keys = PinnedKeys::new([(CAPTURE, key)])?;
        let mut frame = good_frame()?;
        frame.request_blob_sha256 = "c".repeat(64);
        validate(&frame)?;
        assert!(matches!(
            verify_tenant_sig(frame, tenant, &keys),
            Err(SchemaError::TenantSigVerification(_))
        ));
        Ok(())
    }

    #[test]
    fn structurally_invalid_frame_is_refused_before_signature_work() -> TestResult {
        let key = tenant_key(7);
        let tenant = key.id();
        let keys = PinnedKeys::new([(CAPTURE, key)])?;
        let mut invalid = inputs();
        invalid.tee_id = "-bad".to_string();
        assert!(matches!(
            UnsignedFrame::build(invalid),
            Err(SchemaError::TeeId(_))
        ));
        let mut frame = good_frame()?;
        frame.tee_id = "-bad".to_string();
        assert!(matches!(
            verify_tenant_sig(frame, tenant, &keys),
            Err(SchemaError::TeeId(_))
        ));
        assert!(keys.lookups.borrow().is_empty());
        Ok(())
    }

    #[test]
    fn re_signing_a_frame_leaves_its_signing_body_unchanged() -> TestResult {
        let unsigned = UnsignedFrame::build(inputs())?;
        let original = unsigned.signing_body().as_bytes().to_vec();
        let first = sign_frame_body(unsigned, &role_signer(CAPTURE, 7))?;
        let second = good_frame()?;
        let other = sign_frame_body(UnsignedFrame::build(inputs())?, &role_signer(CAPTURE, 8))?;
        assert_ne!(first.tenant_sig, other.tenant_sig);
        for frame in [first, second, other] {
            assert_eq!(signing_body(&frame)?.as_bytes(), original.as_slice());
        }
        Ok(())
    }

    #[test]
    fn upstream_system_from_str_round_trips() {
        for s in ["openai", "anthropic", "aws.bedrock", "mcp", "a2a", "acp"] {
            assert_eq!(
                upstream_system_from_str(s).map(|system| system.as_str()),
                Some(s)
            );
        }
        assert!(upstream_system_from_str("unknown").is_none());
    }
}
