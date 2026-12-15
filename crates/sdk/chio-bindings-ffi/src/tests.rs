use super::*;
use chio_core::{
    crypto::{Keypair, RoleKeyResolver, RoleSigner, Signer},
    receipt::{
        body::{ChioReceipt, ChioReceiptBody},
        decision::{Decision, ToolCallAction},
        metadata::GuardEvidence,
    },
    sha256_hex,
};
use chio_manifest::{LatencyHint, SignedManifest, ToolDefinition, ToolManifest};
use std::{ffi::CString, sync::Arc};

thread_local! {
    static LOOKUPS: std::cell::RefCell<Vec<(AuthorityRole, KeyId)>> = const { std::cell::RefCell::new(Vec::new()) };
}

pub(super) struct Observed(pub(super) chio_core::crypto::DisjointRoleKeys);
impl RoleKeyResolver for Observed {
    fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey> {
        LOOKUPS.with(|calls| calls.borrow_mut().push((role, *id)));
        self.0.resolve(role, id)
    }
}

#[test]
fn abi2_error_numbers() {
    assert_eq!(CHIO_FFI_ERROR_NONE, 0);
    assert_eq!(CHIO_FFI_ERROR_INVALID_PUBLIC_KEY, 1);
    assert_eq!(
        ffi_error_code_from_helper_code(ErrorCode::InvalidPublicKey),
        1
    );
    assert_eq!(CHIO_FFI_ERROR_INVALID_HEX, 2);
    assert_eq!(ffi_error_code_from_helper_code(ErrorCode::InvalidHex), 2);
    assert_eq!(CHIO_FFI_ERROR_INVALID_SIGNATURE, 3);
    assert_eq!(
        ffi_error_code_from_helper_code(ErrorCode::InvalidSignature),
        3
    );
    assert_eq!(CHIO_FFI_ERROR_JSON, 4);
    assert_eq!(ffi_error_code_from_helper_code(ErrorCode::Json), 4);
    assert_eq!(CHIO_FFI_ERROR_CANONICAL_JSON, 5);
    assert_eq!(ffi_error_code_from_helper_code(ErrorCode::CanonicalJson), 5);
    assert_eq!(CHIO_FFI_ERROR_CAPABILITY_EXPIRED, 6);
    assert_eq!(
        ffi_error_code_from_helper_code(ErrorCode::CapabilityExpired),
        6
    );
    assert_eq!(CHIO_FFI_ERROR_CAPABILITY_NOT_YET_VALID, 7);
    assert_eq!(
        ffi_error_code_from_helper_code(ErrorCode::CapabilityNotYetValid),
        7
    );
    assert_eq!(CHIO_FFI_ERROR_CAPABILITY_REVOKED, 8);
    assert_eq!(
        ffi_error_code_from_helper_code(ErrorCode::CapabilityRevoked),
        8
    );
    assert_eq!(CHIO_FFI_ERROR_DELEGATION_CHAIN_BROKEN, 9);
    assert_eq!(
        ffi_error_code_from_helper_code(ErrorCode::DelegationChainBroken),
        9
    );
    assert_eq!(CHIO_FFI_ERROR_ATTENUATION_VIOLATION, 10);
    assert_eq!(
        ffi_error_code_from_helper_code(ErrorCode::AttenuationViolation),
        10
    );
    assert_eq!(CHIO_FFI_ERROR_SCOPE_MISMATCH, 11);
    assert_eq!(
        ffi_error_code_from_helper_code(ErrorCode::ScopeMismatch),
        11
    );
    assert_eq!(CHIO_FFI_ERROR_SIGNATURE_VERIFICATION_FAILED, 12);
    assert_eq!(
        ffi_error_code_from_helper_code(ErrorCode::SignatureVerificationFailed),
        12
    );
    assert_eq!(CHIO_FFI_ERROR_DELEGATION_DEPTH_EXCEEDED, 13);
    assert_eq!(
        ffi_error_code_from_helper_code(ErrorCode::DelegationDepthExceeded),
        13
    );
    assert_eq!(CHIO_FFI_ERROR_INVALID_HASH_LENGTH, 14);
    assert_eq!(
        ffi_error_code_from_helper_code(ErrorCode::InvalidHashLength),
        14
    );
    assert_eq!(CHIO_FFI_ERROR_MERKLE_PROOF_FAILED, 15);
    assert_eq!(
        ffi_error_code_from_helper_code(ErrorCode::MerkleProofFailed),
        15
    );
    assert_eq!(CHIO_FFI_ERROR_EMPTY_TREE, 16);
    assert_eq!(ffi_error_code_from_helper_code(ErrorCode::EmptyTree), 16);
    assert_eq!(CHIO_FFI_ERROR_INVALID_PROOF_INDEX, 17);
    assert_eq!(
        ffi_error_code_from_helper_code(ErrorCode::InvalidProofIndex),
        17
    );
    assert_eq!(CHIO_FFI_ERROR_EMPTY_MANIFEST, 18);
    assert_eq!(
        ffi_error_code_from_helper_code(ErrorCode::EmptyManifest),
        18
    );
    assert_eq!(CHIO_FFI_ERROR_DUPLICATE_TOOL_NAME, 19);
    assert_eq!(
        ffi_error_code_from_helper_code(ErrorCode::DuplicateToolName),
        19
    );
    assert_eq!(CHIO_FFI_ERROR_UNSUPPORTED_SCHEMA, 20);
    assert_eq!(
        ffi_error_code_from_helper_code(ErrorCode::UnsupportedSchema),
        20
    );
    assert_eq!(CHIO_FFI_ERROR_MANIFEST_VERIFICATION_FAILED, 21);
    assert_eq!(
        ffi_error_code_from_helper_code(ErrorCode::ManifestVerificationFailed),
        21
    );
    assert_eq!(CHIO_FFI_ERROR_DUPLICATE_SERVER_TOOL, 22);
    assert_eq!(
        ffi_error_code_from_helper_code(ErrorCode::DuplicateServerTool),
        22
    );
    assert_eq!(CHIO_FFI_ERROR_INVALID_TOOL_NAME, 23);
    assert_eq!(
        ffi_error_code_from_helper_code(ErrorCode::InvalidToolName),
        23
    );
    assert_eq!(CHIO_FFI_ERROR_INVALID_INPUT_SCHEMA, 24);
    assert_eq!(
        ffi_error_code_from_helper_code(ErrorCode::InvalidInputSchema),
        24
    );
    assert_eq!(CHIO_FFI_ERROR_INVALID_OUTPUT_SCHEMA, 25);
    assert_eq!(
        ffi_error_code_from_helper_code(ErrorCode::InvalidOutputSchema),
        25
    );
    assert_eq!(CHIO_FFI_ERROR_INVALID_MANIFEST_FIELD, 26);
    assert_eq!(
        ffi_error_code_from_helper_code(ErrorCode::InvalidManifestField),
        26
    );
    assert_eq!(CHIO_FFI_ERROR_INVALID_REQUIRED_PERMISSION, 27);
    assert_eq!(
        ffi_error_code_from_helper_code(ErrorCode::InvalidRequiredPermission),
        27
    );
    assert_eq!(CHIO_FFI_ERROR_DUPLICATE_REQUIRED_PERMISSION, 28);
    assert_eq!(
        ffi_error_code_from_helper_code(ErrorCode::DuplicateRequiredPermission),
        28
    );
    assert_eq!(CHIO_FFI_ERROR_UNTRUSTED_INPUT, 29);
    assert_eq!(
        ffi_error_code_from_helper_code(ErrorCode::UntrustedInput),
        29
    );
    assert_eq!(CHIO_FFI_ERROR_UNREGISTERED_SCHEMA_ID, 30);
    assert_eq!(
        ffi_error_code_from_helper_code(ErrorCode::UnregisteredSchemaId),
        30
    );
    assert_eq!(CHIO_FFI_ERROR_SIGNATURE_REJECTED, 32);
    assert_eq!(
        ffi_error_code_from_helper_code(ErrorCode::SignatureRejected),
        32
    );
    assert_eq!(CHIO_FFI_ERROR_RECEIPT_PARAMETER_HASH_MISMATCH, 44);
    assert_eq!(
        ffi_error_code_from_helper_code(ErrorCode::ReceiptParameterHashMismatch),
        44
    );
    assert_eq!(CHIO_FFI_ERROR_SIGNER_KEY_MISMATCH, 33);
    assert_eq!(
        ffi_error_code_from_helper_code(ErrorCode::SignerKeyMismatch),
        33
    );
    assert_eq!(CHIO_FFI_ERROR_ROLE_REFUSED_SCHEMA, 34);
    assert_eq!(
        ffi_error_code_from_helper_code(ErrorCode::RoleRefusedSchema),
        34
    );
    assert_eq!(CHIO_FFI_ERROR_NOT_OWN_CUSTODY_SCHEMA, 35);
    assert_eq!(
        ffi_error_code_from_helper_code(ErrorCode::NotOwnCustodySchema),
        35
    );
    assert_eq!(CHIO_FFI_ERROR_SIGNING_FAILED, 36);
    assert_eq!(
        ffi_error_code_from_helper_code(ErrorCode::SigningFailed),
        36
    );
    assert_eq!(CHIO_FFI_ERROR_ENTROPY_UNAVAILABLE, 37);
    assert_eq!(
        ffi_error_code_from_helper_code(ErrorCode::EntropyUnavailable),
        37
    );
    assert_eq!(CHIO_FFI_ERROR_INVALID_KEY_ID, 38);
    assert_eq!(ffi_error_code_from_helper_code(ErrorCode::InvalidKeyId), 38);
    assert_eq!(CHIO_FFI_ERROR_EXEMPT_FORMAT_REJECTED, 39);
    assert_eq!(
        ffi_error_code_from_helper_code(ErrorCode::ExemptFormatRejected),
        39
    );
    assert_eq!(CHIO_FFI_ERROR_THRESHOLD_APPROVAL_REFUSED, 40);
    assert_eq!(
        ffi_error_code_from_helper_code(ErrorCode::ThresholdApprovalRefused),
        40
    );
    assert_eq!(CHIO_FFI_ERROR_UNRESOLVED_SIGNER, 41);
    assert_eq!(
        ffi_error_code_from_helper_code(ErrorCode::UnresolvedSigner),
        41
    );
    // Signing-service failures have no ABI 2 code of their own. No ABI 2 entry
    // point signs, so they surface only as a signing failure.
    for code in [ErrorCode::Transport, ErrorCode::ServiceRefused] {
        assert_eq!(ffi_error_code_from_helper_code(code), 36);
    }
    assert_eq!(CHIO_FFI_ERROR_INTERNAL, 255);
}

fn result_to_string(buffer: ChioFfiBuffer) -> String {
    let bytes = if buffer.len == 0 {
        Vec::new()
    } else {
        // SAFETY: test consumes a buffer returned by this crate exactly once.
        unsafe { std::slice::from_raw_parts(buffer.ptr, buffer.len).to_vec() }
    };
    chio_buffer_free(buffer);
    match String::from_utf8(bytes) {
        Ok(value) => value,
        Err(error) => panic!("ffi output must be utf8: {error}"),
    }
}

fn c_string(value: &str) -> CString {
    match CString::new(value) {
        Ok(value) => value,
        Err(error) => panic!("test input contained interior nul: {error}"),
    }
}

#[test]
fn canonicalize_roundtrips_over_c_abi() {
    let input = c_string(r#"{"z":1,"a":2}"#);
    let result = chio_canonicalize_json(input.as_ptr());
    assert_eq!(result.status, CHIO_FFI_STATUS_OK);
    assert_eq!(result_to_string(result.data), r#"{"a":2,"z":1}"#);
}

#[test]
fn canonicalize_normalizes_rfc8785_numbers_over_c_abi() {
    let input = c_string("[4.50,1E30,2e-3]");
    let result = chio_canonicalize_json(input.as_ptr());
    assert_eq!(result.status, CHIO_FFI_STATUS_OK);
    assert_eq!(result_to_string(result.data), "[4.5,1e+30,0.002]");
}

#[test]
fn hashing_roundtrips_over_c_abi() {
    let input = c_string("hello");
    let result = chio_sha256_hex_utf8(input.as_ptr());
    assert_eq!(result.status, CHIO_FFI_STATUS_OK);
    assert_eq!(
        result_to_string(result.data),
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    );
}

#[test]
fn abi_version_is_stable_two() {
    assert_eq!(chio_ffi_abi_version(), 2);
}

#[test]
fn build_info_reports_version_target_and_features() {
    let result = chio_ffi_build_info();
    assert_eq!(result.status, CHIO_FFI_STATUS_OK);
    let output = result_to_string(result.data);
    let parsed: serde_json::Value = match serde_json::from_str(&output) {
        Ok(value) => value,
        Err(error) => panic!("build info must be valid json: {error}; output={output}"),
    };

    assert_eq!(parsed["crate_name"], "chio-bindings-ffi");
    assert_eq!(parsed["crate_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(parsed["abi_version"], 2);
    assert!(parsed["target"]
        .as_str()
        .is_some_and(|value| !value.is_empty()));
    assert!(parsed["features"].as_array().is_some());
}

#[test]
fn null_string_argument_returns_null_argument_status() {
    let result = chio_canonicalize_json(std::ptr::null());
    assert_eq!(result.status, CHIO_FFI_STATUS_NULL_ARGUMENT);
    assert!(result_to_string(result.data).contains("input_json must not be null"));
}

#[test]
fn null_bytes_with_nonzero_len_returns_null_argument_status() {
    let result = chio_sha256_hex_bytes(std::ptr::null(), 1);
    assert_eq!(result.status, CHIO_FFI_STATUS_NULL_ARGUMENT);
    assert!(result_to_string(result.data).contains("input pointer must not be null"));
}

#[test]
fn null_bytes_with_zero_len_hashes_empty_buffer() {
    let result = chio_sha256_hex_bytes(std::ptr::null(), 0);
    assert_eq!(result.status, CHIO_FFI_STATUS_OK);
    assert_eq!(
        result_to_string(result.data),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn invalid_utf8_argument_returns_error_status() {
    let input = [0xff_u8, 0x00_u8];
    let result = chio_sha256_hex_utf8(input.as_ptr().cast::<c_char>());
    assert_eq!(result.status, CHIO_FFI_STATUS_ERROR);
    assert!(result_to_string(result.data).contains("input_utf8 must be valid UTF-8"));
}

#[test]
fn malformed_json_returns_error_status() {
    let input = c_string(r#"{"unterminated": true"#);
    let result = chio_canonicalize_json(input.as_ptr());
    assert_eq!(result.status, CHIO_FFI_STATUS_ERROR);
    assert_ne!(result.error_code, 0);
    assert!(!result_to_string(result.data).is_empty());
}

#[test]
fn freeing_empty_and_null_buffers_is_noop() {
    chio_buffer_free(ChioFfiBuffer {
        ptr: std::ptr::null_mut(),
        len: 0,
    });
    chio_buffer_free(ChioFfiBuffer {
        ptr: std::ptr::null_mut(),
        len: 16,
    });
}

#[test]
fn returned_buffer_can_be_read_modified_and_freed() {
    let mut value = String::with_capacity(64);
    value.push_str("data");
    let buffer = ChioFfiBuffer::from_string(value);
    assert_eq!(buffer.len, 4);
    // SAFETY: this buffer owns four initialized bytes and has not been freed.
    let bytes = unsafe { std::slice::from_raw_parts_mut(buffer.ptr, buffer.len) };
    assert_eq!(bytes, b"data");
    bytes[0] = b'D';
    assert_eq!(bytes, b"Data");
    chio_buffer_free(buffer);
}

fn signer(role: AuthorityRole, byte: u8) -> RoleSigner {
    RoleSigner::new(role, Arc::new(Keypair::from_seed(&[byte; 32])))
}

fn check(result: ChioFfiResult, code: i32) -> String {
    let text = result_to_string(result.data);
    assert_eq!(
        result.status,
        if code == 0 {
            CHIO_FFI_STATUS_OK
        } else {
            CHIO_FFI_STATUS_ERROR
        }
    );
    assert_ne!(result.error_code, 31);
    assert_eq!(result.error_code, code);
    text
}

#[test]
fn abi2_resolution_errors_preserve_privacy() -> helpers::Result<()> {
    let role = AuthorityRole::Receipt;
    let schema = "chio.receipt.v1";
    let signing = signer(role, 7);
    let key = signing.public_key()?;
    let other = signer(role, 8).public_key()?;
    let id = key.id();
    let signed = helpers::sign_json(schema, "[]", &signing)?;
    let signature = &signed.signature;
    let keys = json(&[(id, key.to_text()), (other.id(), other.to_text())])?;
    let call = |schema: &str, body: &str, keys: &str, pins: &str, sig: &str| {
        let args = [schema, body, "receipt", &id.to_hex(), keys, pins, sig].map(c_string);
        let [schema, body, role, id, keys, pins, sig] = args.each_ref().map(|s| s.as_ptr());
        chio_verify_json(schema, body, role, id, keys, pins, sig)
    };
    let pins = json(&[(role, id)])?;
    assert_eq!(
        check(call(schema, "[]", &keys, &pins, signature), 0),
        "true"
    );
    LOOKUPS.with(|calls| calls.borrow_mut().clear());
    check(call(schema, "{}", &keys, &pins, signature), 32);
    assert_eq!(LOOKUPS.with(|calls| calls.take()), [(role, id)]);
    check(
        call("chio.http-receipt.v1", "[]", &keys, &pins, signature),
        32,
    );
    check(
        call("chio.capability.v1", "[]", &keys, &pins, signature),
        34,
    );
    check(
        call(schema, r#"{"x":1,"x":2}"#, &keys, &pins, signature),
        29,
    );
    LOOKUPS.with(|calls| calls.borrow_mut().clear());
    let custody_ids = chio_core::signed_artifact::any_role_schemas();
    assert_eq!(custody_ids.len(), 2);
    for custody in custody_ids {
        check(call(custody, "[]", &keys, &pins, signature), 30);
    }
    for refused in [
        "DSSE",
        "JWS",
        "chio.unregistered-fixture.v1",
        "chio.federation.transport.peer-auth.v1",
        "chio.agent-web.external-projection-manifest.v1",
    ] {
        check(call(refused, "[]", &keys, &pins, signature), 30);
    }
    assert!(LOOKUPS.with(|calls| calls.borrow().is_empty()));
    let bad_keys = json(&[(id, "bad.")])?;
    assert_eq!(
        check(call(schema, "{}", &bad_keys, &pins, signature), 1),
        "invalid public key"
    );
    assert_eq!(
        check(call(schema, "{}", &keys, &pins, "bad."), 3),
        "invalid signature"
    );
    check(
        call(
            schema,
            "[]",
            &keys,
            &pins,
            &signature.replace("sig1.", "SIG1."),
        ),
        3,
    );
    check(
        call(
            schema,
            "[]",
            &keys.replace("pk1.", "PK1."),
            &pins,
            signature,
        ),
        1,
    );
    assert!(LOOKUPS.with(|calls| calls.borrow().is_empty()));
    check(call(schema, "[]", &keys, "[]", signature), 38);
    check(
        call(
            schema,
            "[]",
            &keys,
            &json(&[(role, id), (AuthorityRole::Manifest, id)])?,
            signature,
        ),
        38,
    );
    check(
        call(
            schema,
            "[]",
            &json(&[(id, other.to_text())])?,
            &pins,
            signature,
        ),
        38,
    );

    // A different enrolled Receipt key leaves this id absent. A pin in
    // another set must give the same public result, even for a bad body.
    for assignment in [(role, other.id()), (AuthorityRole::Manifest, id)] {
        LOOKUPS.with(|calls| calls.borrow_mut().clear());
        let policy = json(&[assignment])?;
        assert_eq!(
            check(call(schema, "{}", &keys, &policy, signature), 41),
            "unresolved signer"
        );
        assert_eq!(LOOKUPS.with(|calls| calls.take()), [(role, id)]);
    }

    // A resolver violating its contract is distinct from an absent pin.
    struct WrongKey(PublicKey);
    impl RoleKeyResolver for WrongKey {
        fn resolve(&self, _: AuthorityRole, _: &KeyId) -> Option<PublicKey> {
            Some(self.0.clone())
        }
    }
    check(
        run_ffi(|| {
            helpers::verify_json(schema, "[]", role, &id, &WrongKey(other), signature)?;
            Ok("true".into())
        }),
        33,
    );
    Ok(())
}

#[test]
fn economic_anchor_cannot_substitute_for_receipt() -> helpers::Result<()> {
    assert_eq!(AuthorityRole::ALL.len(), 40, "requires B3 and B2");
    let signing = signer(AuthorityRole::Receipt, 7);
    let key = signing.public_key()?;
    let id = key.id();
    let signed = helpers::sign_json("chio.receipt.v1", "{}", &signing)?;
    let keys = c_string(&json(&[(id, key.to_text())])?);
    let pins = c_string(&json(&[("economic_anchor", id)])?);
    let signer_id = c_string(&id.to_hex());
    let signature = c_string(&signed.signature);
    let result = chio_verify_json(
        c"chio.receipt.v1".as_ptr(),
        c"{}".as_ptr(),
        c"receipt".as_ptr(),
        signer_id.as_ptr(),
        keys.as_ptr(),
        pins.as_ptr(),
        signature.as_ptr(),
    );
    assert_eq!(check(result, 41), "unresolved signer");
    Ok(())
}

// Exercise the same typed constructors as w3x, without stored signatures.
fn sample_receipt(signer: &RoleSigner, decision: Decision) -> helpers::Result<ChioReceipt> {
    let action = ToolCallAction::from_parameters(serde_json::json!({
        "path": "/workspace/docs/roadmap.md",
        "mode": "read"
    }))?;
    let body = ChioReceiptBody {
        id: "rcpt-bindings-allow".to_string(),
        timestamp: 1710000100,
        capability_id: "cap-bindings-001".to_string(),
        tool_server: "srv-files".to_string(),
        tool_name: "file_read".to_string(),
        action,
        decision: Some(decision),
        receipt_kind: chio_core::receipt::kinds::ReceiptKind::MediatedDecision,
        boundary_class: chio_core::receipt::kinds::BoundaryClass::Prevent,
        observation_outcome: None,
        tool_origin: chio_core::receipt::kinds::ToolOrigin::CallerExecuted,
        redaction_mode: chio_core::receipt::kinds::RedactionMode::None,
        actor_chain: Vec::new(),
        content_hash: sha256_hex(br#"{"ok":true}"#),
        policy_hash: "policy-bindings-v1".to_string(),
        evidence: vec![GuardEvidence {
            guard_name: "ForbiddenPathGuard".to_string(),
            verdict: true,
            details: Some("path allowed".to_string()),
        }],
        metadata: Some(serde_json::json!({
            "surface": "bindings-test"
        })),
        trust_level: chio_core::receipt::kinds::TrustLevel::default(),
        tenant_id: None,
        signer: signer.public_key()?.id(),
        subject: None,
    };
    Ok(ChioReceipt::sign(body, signer)?)
}

fn sample_manifest(signer: KeyId) -> ToolManifest {
    ToolManifest {
        schema: chio_manifest::TOOL_MANIFEST_SCHEMA.to_string(),
        server_id: "srv-bindings-demo".to_string(),
        name: "Bindings Demo".to_string(),
        description: Some("Bindings manifest verification sample".to_string()),
        version: "1.0.0".to_string(),
        tools: vec![ToolDefinition {
            name: "file_read".to_string(),
            description: "Reads a file from the workspace".to_string(),
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" }
                },
                "required": ["path"]
            }),
            output_schema: Some(serde_json::json!({
                "type": "object",
                "properties": {
                    "content": { "type": "string" }
                }
            })),
            pricing: None,
            annotations: chio_manifest::ToolAnnotations {
                read_only: true,
                destructive: false,
                idempotent: false,
                requires_approval: false,
            },
            latency_hint: Some(LatencyHint::Fast),
            flow: None,
        }],
        server_tools: Vec::new(),
        required_permissions: None,
        signer,
    }
}

#[test]
fn typed_artifacts_require_independent_pins() -> helpers::Result<()> {
    let receipt_signer = signer(AuthorityRole::Receipt, 7);
    let manifest_signer = signer(AuthorityRole::Manifest, 21);
    let receipt_key = receipt_signer.public_key()?;
    let manifest_key = manifest_signer.public_key()?;
    let keys = c_string(&json(&[
        (receipt_key.id(), receipt_key.to_text()),
        (manifest_key.id(), manifest_key.to_text()),
    ])?);
    let receipts = c_string(&json(&[(AuthorityRole::Receipt, receipt_key.id())])?);
    let manifests = c_string(&json(&[(AuthorityRole::Manifest, manifest_key.id())])?);
    let receipt = c_string(&json(&sample_receipt(
        &receipt_signer,
        Decision::Deny {
            reason: "denied".into(),
            guard: "guard".into(),
        },
    )?)?);
    let verify_receipt =
        |pins: &CString| chio_verify_receipt_json(receipt.as_ptr(), keys.as_ptr(), pins.as_ptr());
    let evidence: serde_json::Value = serde_json::from_str(&check(verify_receipt(&receipts), 0))?;
    assert_eq!(evidence["decision"], "deny");
    assert!(evidence.get("authorized").is_none());
    assert_eq!(check(verify_receipt(&manifests), 41), "unresolved signer");
    let manifest = sample_manifest(manifest_key.id());
    let (outcome, _) = chio_core::crypto::sign_wrapped(
        &manifest_signer,
        chio_manifest::TOOL_MANIFEST_SCHEMA,
        &manifest,
    )?;
    let signed = c_string(&json(&SignedManifest {
        manifest,
        signature: outcome.signature,
    })?);
    let verify_manifest = |server: &str, pins: &CString| {
        let server = c_string(server);
        chio_verify_signed_manifest_json(
            signed.as_ptr(),
            server.as_ptr(),
            keys.as_ptr(),
            pins.as_ptr(),
        )
    };
    let server = "srv-bindings-demo";
    let evidence: serde_json::Value =
        serde_json::from_str(&check(verify_manifest(server, &manifests), 0))?;
    assert_eq!(evidence["manifest"]["signer"], manifest_key.id().to_hex());
    check(verify_manifest("other", &manifests), 21);
    assert_eq!(
        check(verify_manifest(server, &receipts), 41),
        "unresolved signer"
    );
    Ok(())
}

#[test]
fn abi_symbol_snapshot_lists_exported_functions() {
    let snapshot = include_str!("../../../../tests/abi/chio-bindings-ffi.symbols");
    let expected = [
        "chio_buffer_free",
        "chio_canonicalize_json",
        "chio_ffi_abi_version",
        "chio_ffi_build_info",
        "chio_sha256_hex_bytes",
        "chio_sha256_hex_utf8",
        "chio_verify_capability_json",
        "chio_verify_json",
        "chio_verify_receipt_json",
        "chio_verify_signed_manifest_json",
    ];

    let actual: Vec<&str> = snapshot
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
        .collect();
    assert_eq!(actual, expected);
    assert!(!snapshot.contains("_ed25519"));
    let header = include_str!("../include/chio/chio_ffi.h");
    assert!(!header.contains("_ed25519"));
    assert!(!header
        .lines()
        .any(|line| line.starts_with("#define CHIO_FFI_ERROR_") && line.ends_with(" 31")));
}

fn take_bytes(buffer: ChioFfiBuffer) -> Vec<u8> {
    let bytes = if buffer.len == 0 {
        Vec::new()
    } else {
        // SAFETY: test consumes a buffer returned by this crate exactly once.
        unsafe { std::slice::from_raw_parts(buffer.ptr, buffer.len).to_vec() }
    };
    chio_buffer_free(buffer);
    bytes
}

fn generated_seed() -> [u8; CHIO_FFI_SEED_LEN] {
    let mut seed = [0u8; CHIO_FFI_SEED_LEN];
    let result = chio_generate_seed(seed.as_mut_ptr(), seed.len());
    assert_eq!(check(result, CHIO_FFI_ERROR_NONE), "");
    assert_ne!(seed, [0u8; CHIO_FFI_SEED_LEN]);
    seed
}

#[test]
fn seed_and_buffer_error_numbers() {
    assert_eq!(CHIO_FFI_SEED_LEN, 32);
    assert_eq!(CHIO_FFI_ERROR_INVALID_SEED, 42);
    assert_eq!(CHIO_FFI_ERROR_BUFFER_TOO_SMALL, 43);
}

#[test]
fn seed_sign_and_verify_round_trip_over_c_abi() {
    let seed = generated_seed();
    assert_ne!(generated_seed(), seed);
    let public_key = check(
        chio_public_key_from_seed(seed.as_ptr(), seed.len()),
        CHIO_FFI_ERROR_NONE,
    );
    assert_eq!(
        check(
            chio_public_key_from_seed(seed.as_ptr(), seed.len()),
            CHIO_FFI_ERROR_NONE
        ),
        public_key
    );
    let key = c_string(&public_key);
    let key_id = check(chio_key_id(key.as_ptr()), CHIO_FFI_ERROR_NONE);
    assert_eq!(key_id.len(), 64);

    let schema = c_string("chio.receipt.v1");
    let body = c_string(r#"{"z":1,"a":2}"#);
    let wrapper = chio_signing_input(schema.as_ptr(), body.as_ptr());
    assert_eq!(wrapper.status, CHIO_FFI_STATUS_OK);
    assert_eq!(take_bytes(wrapper.data).len(), 152);

    let role = c_string("receipt");
    let signed = check(
        chio_sign_json(
            schema.as_ptr(),
            body.as_ptr(),
            role.as_ptr(),
            seed.as_ptr(),
            seed.len(),
        ),
        CHIO_FFI_ERROR_NONE,
    );
    let signed: serde_json::Value = match serde_json::from_str(&signed) {
        Ok(value) => value,
        Err(error) => panic!("signed output must be json: {error}"),
    };
    assert_eq!(signed["key_id"], key_id.as_str());
    assert_eq!(signed["canonical_json"], r#"{"a":2,"z":1}"#);
    let signature = signed["signature"].as_str().unwrap_or_default();
    assert_eq!(signature.len(), 6175);

    let keys = c_string(&serde_json::json!([[key_id, public_key]]).to_string());
    let pins = c_string(&serde_json::json!([["receipt", key_id]]).to_string());
    let signer = c_string(&key_id);
    let signature = c_string(signature);
    let verified = chio_verify_json(
        schema.as_ptr(),
        body.as_ptr(),
        role.as_ptr(),
        signer.as_ptr(),
        keys.as_ptr(),
        pins.as_ptr(),
        signature.as_ptr(),
    );
    assert_eq!(check(verified, CHIO_FFI_ERROR_NONE), "true");

    // No returned buffer carries the seed.
    let seed_hex: String = seed.iter().map(|byte| format!("{byte:02x}")).collect();
    assert!(!public_key.contains(&seed_hex));
    assert!(!signed.to_string().contains(&seed_hex));
}

#[test]
fn signing_under_a_role_the_schema_does_not_register_is_refused() {
    let seed = generated_seed();
    let schema = c_string("chio.receipt.v1");
    let body = c_string("{}");
    for role in ["capability", "checkpoint", "exempt_dsse"] {
        let role = c_string(role);
        let refused = chio_sign_json(
            schema.as_ptr(),
            body.as_ptr(),
            role.as_ptr(),
            seed.as_ptr(),
            seed.len(),
        );
        check(refused, CHIO_FFI_ERROR_ROLE_REFUSED_SCHEMA);
    }
    let unknown = c_string("not_a_role");
    let refused = chio_sign_json(
        schema.as_ptr(),
        body.as_ptr(),
        unknown.as_ptr(),
        seed.as_ptr(),
        seed.len(),
    );
    check(refused, CHIO_FFI_ERROR_INVALID_KEY_ID);
}

#[test]
fn seed_buffers_of_the_wrong_length_are_refused_and_zeroed() {
    let mut short = [0xAA_u8; CHIO_FFI_SEED_LEN - 1];
    let refused = chio_generate_seed(short.as_mut_ptr(), short.len());
    check(refused, CHIO_FFI_ERROR_BUFFER_TOO_SMALL);
    assert_eq!(short, [0u8; CHIO_FFI_SEED_LEN - 1]);

    let mut long = [0xAA_u8; CHIO_FFI_SEED_LEN + 1];
    let refused = chio_generate_seed(long.as_mut_ptr(), long.len());
    check(refused, CHIO_FFI_ERROR_INVALID_SEED);
    assert_eq!(long, [0u8; CHIO_FFI_SEED_LEN + 1]);

    let null = chio_generate_seed(std::ptr::null_mut(), CHIO_FFI_SEED_LEN);
    assert_eq!(null.status, CHIO_FFI_STATUS_NULL_ARGUMENT);
    chio_buffer_free(null.data);

    let schema = c_string("chio.receipt.v1");
    let body = c_string("{}");
    let role = c_string("receipt");
    for len in [0, CHIO_FFI_SEED_LEN - 1, CHIO_FFI_SEED_LEN + 1] {
        let seed = [7_u8; CHIO_FFI_SEED_LEN + 1];
        check(
            chio_public_key_from_seed(seed.as_ptr(), len),
            CHIO_FFI_ERROR_INVALID_SEED,
        );
        check(
            chio_sign_json(
                schema.as_ptr(),
                body.as_ptr(),
                role.as_ptr(),
                seed.as_ptr(),
                len,
            ),
            CHIO_FFI_ERROR_INVALID_SEED,
        );
    }
    let null = chio_sign_json(
        schema.as_ptr(),
        body.as_ptr(),
        role.as_ptr(),
        std::ptr::null(),
        CHIO_FFI_SEED_LEN,
    );
    assert_eq!(null.status, CHIO_FFI_STATUS_NULL_ARGUMENT);
    chio_buffer_free(null.data);
}

#[test]
fn text_checks_accept_only_canonical_forms() {
    let seed = [9_u8; CHIO_FFI_SEED_LEN];
    let public_key = check(
        chio_public_key_from_seed(seed.as_ptr(), seed.len()),
        CHIO_FFI_ERROR_NONE,
    );
    let key = c_string(&public_key);
    let key_id = check(chio_key_id(key.as_ptr()), CHIO_FFI_ERROR_NONE);
    let schema = c_string("chio.receipt.v1");
    let body = c_string("{}");
    let role = c_string("receipt");
    let signed = check(
        chio_sign_json(
            schema.as_ptr(),
            body.as_ptr(),
            role.as_ptr(),
            seed.as_ptr(),
            seed.len(),
        ),
        CHIO_FFI_ERROR_NONE,
    );
    let signed: serde_json::Value = match serde_json::from_str(&signed) {
        Ok(value) => value,
        Err(error) => panic!("signed output must be json: {error}"),
    };
    let signature = signed["signature"].as_str().unwrap_or_default().to_string();
    let cases: [(&str, extern "C" fn(*const c_char) -> ChioFfiResult, &str); 6] = [
        (public_key.as_str(), chio_is_valid_public_key, "true"),
        ("PK1.short", chio_is_valid_public_key, "false"),
        (signature.as_str(), chio_is_valid_signature, "true"),
        (public_key.as_str(), chio_is_valid_signature, "false"),
        (key_id.as_str(), chio_is_valid_key_id, "true"),
        ("0xABC", chio_is_valid_key_id, "false"),
    ];
    for (text, check_text, expected) in cases {
        let text = c_string(text);
        assert_eq!(
            check(check_text(text.as_ptr()), CHIO_FFI_ERROR_NONE),
            expected
        );
    }
}

#[test]
fn a_seed_length_above_isize_max_is_refused_without_touching_the_buffer() {
    let mut seed = [0xAA_u8; CHIO_FFI_SEED_LEN];
    let refused = chio_generate_seed(seed.as_mut_ptr(), usize::MAX);
    check(refused, CHIO_FFI_ERROR_INVALID_SEED);
    assert_eq!(seed, [0xAA_u8; CHIO_FFI_SEED_LEN]);
}
