// Frame validation pipeline for `chio replay traffic`.
//
// Four independent passes applied to every frame:
// 1. Schema-version gate: rejects unknown `schema_version`.
// 2. Tenant-sig verifier: the ML-DSA-87 `CaptureFrame` signature under the
//    host-pinned tenant key, through `chio_tee_frame::verify_tenant_sig`.
// 3. Redaction-pass gate: rejects frames whose redaction pass this build
//    cannot replay.
// 4. Invocation validator: proves `frame.invocation` is RFC 8785
//    canonical by round-tripping through `ToolInvocation`.
//
// All passes fail-closed; errors map to canonical exit codes 20/30/40/50.

use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, PublicKey};
use chio_tee_frame::{UnverifiedFrame, VerifiedFrame};

/// Canonical exit code: schema mismatch (`schema_version` unknown or
/// `invocation` fails validation).
pub const EXIT_SCHEMA_MISMATCH: i32 = 40;

/// Canonical exit code: tenant-sig verification failed.
pub const EXIT_BAD_TENANT_SIG: i32 = 20;

/// Canonical exit code: redaction pass unavailable or mismatch.
pub const EXIT_REDACTION_MISMATCH: i32 = 50;

/// Redaction pass this binary can re-run for local traffic fixtures.
const SUPPORTED_REDACTION_PASS_ID: &str = chio_replay_corpus::DEFAULT_REDACTION_PASS_ID;

/// Categorized validation failure for a single frame.
#[derive(Debug, thiserror::Error)]
pub enum ValidateError {
    #[error("invocation input rejected: {0}")]
    Input(#[from] chio_core::canonical::UntrustedJsonError),
    /// Frame `schema_version` is not the pinned literal `"1"`, or the
    /// pinned schema name does not match the caller-supplied
    /// `--schema` flag.
    #[error("schema-version gate failed: {0}")]
    SchemaVersion(String),

    /// Full schema invariants from `chio_tee_frame::validate` failed.
    #[error("frame schema violation: {0}")]
    Schema(#[from] chio_tee_frame::SchemaError),

    /// Tenant signature failed verification (mismatch, malformed
    /// signature bytes, or canonicalization error).
    #[error("tenant signature verification failed: {0}")]
    TenantSig(String),

    /// The captured redaction pass cannot be replayed by this binary.
    #[error("redaction mismatch: {0}")]
    Redaction(String),

    /// `invocation` does not deserialize into a
    /// `chio_tool_call_fabric::ToolInvocation` or is not RFC 8785
    /// canonical.
    #[error("invocation validation failed: {0}")]
    Invocation(String),
}

impl ValidateError {
    /// Map this error to the canonical exit code.
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Input(_) | Self::SchemaVersion(_) | Self::Schema(_) | Self::Invocation(_) => {
                EXIT_SCHEMA_MISMATCH
            }
            Self::TenantSig(_) => EXIT_BAD_TENANT_SIG,
            Self::Redaction(_) => EXIT_REDACTION_MISMATCH,
        }
    }
}

/// Schema-version gate.
///
/// Rejects frames whose schema name or wire `schema_version` does not match
/// the pinned literals, then runs [`chio_tee_frame::validate`].
pub fn schema_version_gate(
    frame: &UnverifiedFrame,
    expected_schema_name: &str,
) -> Result<(), ValidateError> {
    if expected_schema_name != chio_tee_frame::FRAME_VERSION {
        return Err(ValidateError::SchemaVersion(format!(
            "expected schema name {:?}, got {:?}",
            chio_tee_frame::FRAME_VERSION,
            expected_schema_name,
        )));
    }
    if frame.schema_version != chio_tee_frame::SCHEMA_VERSION {
        return Err(ValidateError::SchemaVersion(format!(
            "frame schema_version {:?} differs from pinned {:?}",
            frame.schema_version,
            chio_tee_frame::SCHEMA_VERSION,
        )));
    }
    chio_tee_frame::validate(frame).map_err(ValidateError::Schema)?;
    Ok(())
}

/// Tenant-sig verifier.
///
/// Verifies the frame under the `CaptureFrame` key the host pinned with
/// `--tenant-pubkey`. Wire data never selects the key. A tampered body or a
/// different key produces [`ValidateError::TenantSig`].
pub fn verify_frame_tenant(
    frame: &UnverifiedFrame,
    tenant: &PublicKey,
) -> Result<VerifiedFrame, ValidateError> {
    let keys = DisjointRoleKeys::from_pins([(AuthorityRole::CaptureFrame, tenant.clone())])
        .map_err(|_| ValidateError::TenantSig("tenant key could not be pinned".to_string()))?;
    chio_tee_frame::verify_tenant_sig(frame.clone(), tenant.id(), &keys)
        .map_err(|error| ValidateError::TenantSig(error.to_string()))
}

/// Read one canonical `pk1.` tenant `CaptureFrame` key file. The file must
/// contain exactly the key text, without whitespace or a newline.
pub fn load_tenant_pubkey(path: &std::path::Path) -> Result<PublicKey, ValidateError> {
    read_pk1_file(path, "tenant")
}

/// Read one canonical `pk1.` public key from a trusted kernel key file.
/// The file must contain exactly the key text, without whitespace or a newline.
pub fn load_trusted_receipt_key(path: &std::path::Path) -> Result<PublicKey, ValidateError> {
    read_pk1_file(path, "trusted kernel")
}

fn read_pk1_file(path: &std::path::Path, label: &str) -> Result<PublicKey, ValidateError> {
    let text = crate::input::read_text_bounded(path, chio_core::crypto::PUBLIC_KEY_TEXT_LEN)
        .map_err(|e| {
            ValidateError::TenantSig(format!(
                "failed to read {label} pubkey file {}: {e}",
                path.display()
            ))
        })?;
    PublicKey::from_text(&text).map_err(|e| {
        ValidateError::TenantSig(format!("invalid {label} pubkey {}: {e}", path.display()))
    })
}

#[cfg(test)]
#[path = "validate/kernel_key_tests.rs"]
mod kernel_key_tests;

/// Assert that `frame.invocation` deserializes into a
/// `chio_tool_call_fabric::ToolInvocation` and that re-canonicalizing the
/// round-tripped value produces byte-identical RFC 8785 bytes.
pub fn validate_invocation_canonical(frame: &UnverifiedFrame) -> Result<(), ValidateError> {
    let invocation: chio_tool_call_fabric::ToolInvocation =
        serde_json::from_value(frame.invocation.clone())
            .map_err(|e| ValidateError::Invocation(format!("deserialize ToolInvocation: {e}")))?;

    // Canonical-JSON round-trip stability proof. Re-encoding the
    // typed value must agree with the already parsed original value. This
    // checks the supported field set; it cannot prove original wire formatting.
    // The nested argument byte string has its own exact canonical check below.
    let typed_bytes = chio_core::canonical::canonical_json_bytes(&invocation)
        .map_err(|e| ValidateError::Invocation(format!("canonicalize typed invocation: {e}")))?;
    let raw_bytes = chio_core::canonical::canonical_json_bytes(&frame.invocation).map_err(|e| {
        ValidateError::Invocation(format!("canonicalize raw invocation value: {e}"))
    })?;
    if typed_bytes != raw_bytes {
        return Err(ValidateError::Invocation(
            "invocation is not RFC 8785 canonical (typed/raw byte mismatch)".to_string(),
        ));
    }
    let _: serde_json::Value = chio_core::canonical::UntrustedJsonText::from_wire(
        &invocation.arguments,
        super::ndjson::MAX_LINE_BYTES,
    )?
    .decode_canonical()?;
    Ok(())
}

/// Redaction-pass availability gate.
///
/// Fails closed for captures whose `redaction_pass_id` this build cannot
/// replay (exit code 50).
pub fn validate_redaction_pass(frame: &UnverifiedFrame) -> Result<(), ValidateError> {
    if frame.redaction_pass_id == SUPPORTED_REDACTION_PASS_ID {
        return Ok(());
    }
    Err(ValidateError::Redaction(format!(
        "redaction_pass_id {:?} is unavailable in this build",
        frame.redaction_pass_id,
    )))
}

/// Run the full validation pipeline against a single frame. The tenant
/// signature is always verified; a frame is never passed on structure alone.
pub fn validate_frame(
    frame: &UnverifiedFrame,
    expected_schema_name: &str,
    tenant: &PublicKey,
) -> Result<VerifiedFrame, ValidateError> {
    schema_version_gate(frame, expected_schema_name)?;
    validate_redaction_pass(frame)?;
    let verified = verify_frame_tenant(frame, tenant)?;
    validate_invocation_canonical(frame)?;
    Ok(verified)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod replay_validate_tests {
    use super::*;
    use crate::replay_cli::frame_fixture::{invocation, signed_frame, tenant_key};

    const EVENT_ID: &str = "01H7ZZZZZZZZZZZZZZZZZZZZZZ";

    fn frame() -> UnverifiedFrame {
        signed_frame(&tenant_key(7), EVENT_ID)
    }

    #[test]
    fn schema_version_gate_accepts_pinned_v1() {
        schema_version_gate(&frame(), "chio-tee-frame.v1").unwrap();
    }

    #[test]
    fn schema_version_gate_rejects_unknown_schema_name() {
        let err = schema_version_gate(&frame(), "chio-tee-frame.v2").unwrap_err();
        assert!(matches!(err, ValidateError::SchemaVersion(_)));
        assert_eq!(err.exit_code(), EXIT_SCHEMA_MISMATCH);
    }

    #[test]
    fn schema_version_gate_rejects_wrong_wire_version() {
        let mut frame = frame();
        frame.schema_version = "2".to_string();
        let err = schema_version_gate(&frame, "chio-tee-frame.v1").unwrap_err();
        assert!(matches!(err, ValidateError::SchemaVersion(_)));
    }

    #[test]
    fn schema_version_gate_rejects_invalid_inner_invariant() {
        let mut frame = frame();
        // Lowercase ULID violates the Crockford-base32-upper rule the
        // chio-tee-frame schema enforces.
        frame.event_id = "abcdefghijklmnopqrstuvwxyz".to_string();
        let err = schema_version_gate(&frame, "chio-tee-frame.v1").unwrap_err();
        assert!(matches!(err, ValidateError::Schema(_)));
    }

    #[test]
    fn tenant_sig_verifier_accepts_valid_signature() {
        let tenant = tenant_key(7);
        let verified = verify_frame_tenant(&frame(), &tenant.public_key()).unwrap();
        assert_eq!(verified.tenant(), tenant.public_key().id());
    }

    #[test]
    fn tenant_sig_verifier_rejects_tampered_body() {
        let mut frame = frame();
        // Mutate a frame field after signing; the signing body no longer
        // matches the signature.
        frame.tee_id = "tee-prod-2".to_string();
        let err = verify_frame_tenant(&frame, &tenant_key(7).public_key()).unwrap_err();
        assert!(matches!(err, ValidateError::TenantSig(_)));
        assert_eq!(err.exit_code(), EXIT_BAD_TENANT_SIG);
    }

    #[test]
    fn tenant_sig_verifier_rejects_wrong_key() {
        let err = verify_frame_tenant(&frame(), &tenant_key(8).public_key()).unwrap_err();
        assert!(matches!(err, ValidateError::TenantSig(_)));
    }

    #[test]
    fn tenant_sig_verifier_rejects_a_signature_moved_from_another_frame() {
        let tenant = tenant_key(7);
        let mut frame = frame();
        frame.tenant_sig = signed_frame(&tenant, "01H7ZZZZZZZZZZZZZZZZZZZZZA").tenant_sig;
        let err = verify_frame_tenant(&frame, &tenant.public_key()).unwrap_err();
        assert!(matches!(err, ValidateError::TenantSig(_)));
    }

    #[test]
    fn invocation_validator_accepts_canonical() {
        validate_invocation_canonical(&frame()).unwrap();
    }

    #[test]
    fn invocation_validator_rejects_noncanonical_argument_bytes() {
        let mut frame = frame();
        frame.invocation = invocation("search", br#"{"z":1,"a":2}"#);
        let err = validate_invocation_canonical(&frame).unwrap_err();
        assert!(matches!(
            err,
            ValidateError::Input(chio_core::canonical::UntrustedJsonError::NonCanonical)
        ));
        assert_eq!(err.exit_code(), EXIT_SCHEMA_MISMATCH);
    }

    #[test]
    fn invocation_validator_rejects_non_toolinvocation_value() {
        // An empty object cannot deserialize into ToolInvocation: the
        // `provider`, `tool_name`, `arguments`, and `provenance` fields
        // are required.
        let mut frame = frame();
        frame.invocation = serde_json::json!({});
        let err = validate_invocation_canonical(&frame).unwrap_err();
        assert!(matches!(err, ValidateError::Invocation(_)));
        assert_eq!(err.exit_code(), EXIT_SCHEMA_MISMATCH);
    }

    #[test]
    fn validate_frame_runs_full_pipeline() {
        let tenant = tenant_key(7);
        let verified = validate_frame(&frame(), "chio-tee-frame.v1", &tenant.public_key()).unwrap();
        assert_eq!(verified.frame(), &frame());
    }

    #[test]
    fn validate_frame_never_passes_a_frame_on_structure_alone() {
        let mut frame = frame();
        frame.tee_id = "tee-prod-2".to_string();
        let err =
            validate_frame(&frame, "chio-tee-frame.v1", &tenant_key(7).public_key()).unwrap_err();
        assert_eq!(err.exit_code(), EXIT_BAD_TENANT_SIG);
    }

    #[test]
    fn exit_code_constants_match_canonical_registry() {
        assert_eq!(EXIT_SCHEMA_MISMATCH, 40);
        assert_eq!(EXIT_BAD_TENANT_SIG, 20);
        assert_eq!(EXIT_REDACTION_MISMATCH, 50);
    }

    #[test]
    fn load_tenant_pubkey_reads_exact_pk1_text() {
        let dir = tempfile::tempdir().unwrap();
        let tenant = tenant_key(7);
        let path = crate::replay_cli::frame_fixture::write_tenant_pubkey(dir.path(), &tenant);
        assert_eq!(load_tenant_pubkey(&path).unwrap(), tenant.public_key());
    }

    #[test]
    fn load_tenant_pubkey_refuses_legacy_raw_and_hex_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pk.bad");
        for invalid in [
            vec![9u8; 32],
            "ab".repeat(32).into_bytes(),
            b"garbage".to_vec(),
        ] {
            std::fs::write(&path, invalid).unwrap();
            let err = load_tenant_pubkey(&path).unwrap_err();
            assert!(matches!(err, ValidateError::TenantSig(_)));
        }
    }
}
