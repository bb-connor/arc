//! Binding vector corpora and the generators that write them.
//!
//! The checked-in corpora are untrusted case data. Each carries its verifier
//! policy beside the cases as `trust`: a key table and role pins in the ABI 2
//! `keys_json` and `pins_json` pair shapes. Positive cases are signed with the
//! deterministic KAT signer under the role the schema requires, so a
//! regenerated corpus is byte for byte repeatable.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chio_binding_helpers::{
    canonicalize_json_str, capability_signing_body_canonical_json, parse_receipt_json,
    receipt_body_canonical_json, sha256_hex_utf8, sign_json, signed_manifest_body_canonical_json,
    trusted_keys, verify_capability, verify_json, verify_receipt, verify_receipt_json,
    verify_signed_manifest, ErrorCode, Result as HelperResult,
};
use chio_core::{
    capability::{
        attenuation::{scope_hash, DelegationLink, DelegationLinkBody},
        scope::{ChioScope, Constraint, Operation, ToolGrant},
        token::{CapabilityToken, CapabilityTokenBody, CHIO_CAPABILITY_SCHEMA},
    },
    crypto::{
        kat::KatSigner, sign_wrapped, sign_wrapped_for_identity, AuthorityRole, KeyId, KeySet,
        Keypair, PublicKey, RoleSigner, Signer,
    },
    receipt::body::{chio_receipt_id, ChioReceipt, ChioReceiptBody, CHIO_RECEIPT_SCHEMA},
    receipt::decision::{Decision, ToolCallAction},
    receipt::kinds::BoundaryClass,
    receipt::kinds::ReceiptKind,
    receipt::kinds::RedactionMode,
    receipt::kinds::ToolOrigin,
    receipt::kinds::TrustLevel,
    receipt::metadata::GuardEvidence,
    receipt::signing::{bind_receipt_signing_nonce, ChioReceiptSigningBody},
    sha256_hex,
};
use chio_manifest::{
    sign_manifest, LatencyHint, RequiredPermissions, SignedManifest,
    ToolDefinition as SignedManifestToolDefinition, ToolManifest as SignedToolManifest,
};
use serde::Serialize;
use serde_json::{json, Value};

use chio_test_support::ctx::TestUnwrap;

const CANONICAL_CORPUS: &str = "tests/bindings/vectors/canonical/v1.json";
const HASHING_CORPUS: &str = "tests/bindings/vectors/hashing/v1.json";
const RECEIPT_CORPUS: &str = "tests/bindings/vectors/receipt/v1.json";
const SIGNING_CORPUS: &str = "tests/bindings/vectors/signing/v1.json";
const CAPABILITY_CORPUS: &str = "tests/bindings/vectors/capability/v1.json";
const MANIFEST_CORPUS: &str = "tests/bindings/vectors/manifest/v1.json";
const PROTOCOL_PRIMITIVES_CORPUS: &str = "tests/bindings/fixtures/protocol-primitives-v1.json";

/// Checked-in corpora still in the pre-PQ format, each with a member only that
/// format has. Wave 8 regenerates them (`cargo xtask regen-signed --write`).
/// Until then every test that reads one stops before its first comparison;
/// generators still run. `wave8_pending_corpora_are_still_pre_pq` fails once a
/// listed file is regenerated, so the entry leaves this list with the
/// regeneration.
const WAVE8_PENDING: &[(&str, &str)] = &[
    (RECEIPT_CORPUS, "kernel_key"),
    (SIGNING_CORPUS, "public_key_hex"),
    (CAPABILITY_CORPUS, "signature_valid"),
    (MANIFEST_CORPUS, "signer_key"),
    (PROTOCOL_PRIMITIVES_CORPUS, "kernel_key"),
];

const RECEIPT_SEED: u8 = 7;
const SIGNING_SEED: u8 = 9;
const ISSUER_SEED: u8 = 11;
const SUBJECT_SEED: u8 = 12;
const DELEGATEE_SEED: u8 = 13;
const SERVER_SEED: u8 = 21;
const ALTERNATE_SEED: u8 = 22;
const MANIFEST_SERVER_ID: &str = "srv-bindings-demo";
/// The unbounded depth policy (ABI 2 `CHIO_FFI_NO_MAX_DELEGATION_DEPTH`).
const NO_MAX_DEPTH: u32 = u32::MAX;
/// Capability cases whose links are left broken when the corpus is re-signed.
const BROKEN_LINK_CASES: &[&str] = &["broken_delegation_chain_signature"];

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .test_unwrap("crate is nested under repo root")
        .to_path_buf()
}

fn wave8_pending(relative: &str) -> bool {
    let pending = WAVE8_PENDING.iter().any(|(path, _)| *path == relative);
    if pending {
        eprintln!("wave 8 pending: {relative}");
    }
    pending
}

fn read_json_fixture(path: &Path) -> Value {
    let raw = fs::read_to_string(path).test_unwrap("read fixture");
    serde_json::from_str(&raw).test_unwrap("parse fixture")
}

/// The corpus at `relative`, or `None` while wave 8 has it pending.
fn corpus(relative: &str) -> Option<Value> {
    (!wave8_pending(relative)).then(|| read_json_fixture(&repo_root().join(relative)))
}

fn pretty_json(value: &Value) -> String {
    let canonical = chio_core::canonical_json_string(value).test_unwrap("sort fixture keys");
    let sorted: Value = serde_json::from_str(&canonical).test_unwrap("parse sorted fixture");
    let rendered = serde_json::to_string_pretty(&sorted).test_unwrap("serialize fixture");
    format!("{rendered}\n")
}

fn assert_fixture_matches(relative: &str, actual: &Value) {
    if wave8_pending(relative) {
        return;
    }
    let path = repo_root().join(relative);
    let expected = fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("failed to read fixture {}: {error}", path.display()));
    assert_eq!(
        expected,
        pretty_json(actual),
        "fixture {} is out of date",
        path.display()
    );
}

fn seed(byte: u8) -> [u8; 32] {
    [byte; 32]
}

fn seed_hex(byte: u8) -> String {
    Keypair::from_seed(&seed(byte)).seed_hex()
}

/// A fixture signer: the deterministic KAT signer, bound to `role`.
fn kat(role: AuthorityRole, seed: [u8; 32]) -> RoleSigner {
    RoleSigner::new(role, Arc::new(KatSigner::from_seed(&seed)))
}

fn public(signer: &RoleSigner) -> PublicKey {
    signer.public_key().test_unwrap("fixture public key")
}

/// Verifier policy for a corpus, in the ABI 2 pair shapes.
fn trust_value(pins: &[(AuthorityRole, &PublicKey)]) -> Value {
    json!({
        "keys": pins
            .iter()
            .map(|(_, key)| json!([key.id().to_hex(), key.to_text()]))
            .collect::<Vec<_>>(),
        "pins": pins
            .iter()
            .map(|(role, key)| json!([role.as_str(), key.id().to_hex()]))
            .collect::<Vec<_>>(),
    })
}

struct Trust {
    keys: Vec<(KeyId, PublicKey)>,
    pins: Vec<(AuthorityRole, KeyId)>,
}

impl Trust {
    fn of(pins: &[(AuthorityRole, &PublicKey)]) -> Self {
        Self::parse(&trust_value(pins))
    }

    fn parse(value: &Value) -> Self {
        let pairs = |member: &str| -> Vec<(String, String)> {
            serde_json::from_value(value[member].clone()).test_unwrap("trust pairs")
        };
        Self {
            keys: pairs("keys")
                .into_iter()
                .map(|(id, key)| {
                    (
                        KeyId::from_hex(&id).test_unwrap("trust key id"),
                        PublicKey::from_text(&key).test_unwrap("trust key"),
                    )
                })
                .collect(),
            pins: pairs("pins")
                .into_iter()
                .map(|(role, id)| {
                    (
                        serde_json::from_value(Value::String(role)).test_unwrap("pin role"),
                        KeyId::from_hex(&id).test_unwrap("pin id"),
                    )
                })
                .collect(),
        }
    }
}

/// A verification result as corpus data: the evidence, or the refusal code.
fn outcome<T: Serialize>(result: HelperResult<T>) -> Value {
    match result {
        Ok(evidence) => {
            json!({ "evidence": serde_json::to_value(evidence).test_unwrap("serialize evidence") })
        }
        Err(error) => json!({ "error": error.code() }),
    }
}

fn canonical_vector_fixture() -> Value {
    json!({
        "version": 1,
        "generated_by": "chio-binding-helpers",
        "cases": [
            {
                "id": "object_key_sorting",
                "description": "Object keys are sorted lexicographically in canonical output.",
                "input_json": "{\"z\":1,\"a\":2,\"m\":3}",
                "canonical_json": "{\"a\":2,\"m\":3,\"z\":1}"
            },
            {
                "id": "nested_structures",
                "description": "Nested objects and arrays preserve structure while object keys are canonicalized.",
                "input_json": "{\"tool\":\"read\",\"params\":{\"path\":\"/tmp/demo\",\"flags\":[\"read\",\"text\"]},\"enabled\":true}",
                "canonical_json": "{\"enabled\":true,\"params\":{\"flags\":[\"read\",\"text\"],\"path\":\"/tmp/demo\"},\"tool\":\"read\"}"
            },
            {
                "id": "number_formatting",
                "description": "Numbers follow RFC 8785 / ECMAScript shortest-form rendering.",
                "input_json": "{\"whole\":1.0,\"small\":1e-7,\"big\":1e21,\"negative_zero\":-0.0}",
                "canonical_json": "{\"big\":1e+21,\"negative_zero\":0,\"small\":1e-7,\"whole\":1}"
            },
            {
                "id": "utf16_key_ordering",
                "description": "Object keys are sorted by UTF-16 code units, not UTF-8 bytes.",
                "input_json": "{\"\\ue000\":1,\"\\ud800\\udc00\":2}",
                "canonical_json": "{\"\u{10000}\":2,\"\u{e000}\":1}"
            },
            {
                "id": "string_escaping",
                "description": "Strings use minimal JSON escaping in canonical output.",
                "input_json": "{\"text\":\"line\\n\\\"quoted\\\"\\\\path\"}",
                "canonical_json": "{\"text\":\"line\\n\\\"quoted\\\"\\\\path\"}"
            }
        ]
    })
}

fn base_receipt_body(
    id: &str,
    action: ToolCallAction,
    decision: Decision,
    signer: KeyId,
) -> ChioReceiptBody {
    ChioReceiptBody {
        id: id.to_string(),
        timestamp: 1710000200,
        capability_id: "cap-bindings-001".to_string(),
        tool_server: "srv-files".to_string(),
        tool_name: "file_read".to_string(),
        action,
        decision: Some(decision),
        receipt_kind: ReceiptKind::MediatedDecision,
        boundary_class: BoundaryClass::Prevent,
        observation_outcome: None,
        tool_origin: ToolOrigin::CallerExecuted,
        redaction_mode: RedactionMode::None,
        actor_chain: Vec::new(),
        content_hash: sha256_hex(br#"{"ok":true}"#),
        policy_hash: "policy-bindings-v1".to_string(),
        evidence: vec![
            GuardEvidence {
                guard_name: "ForbiddenPathGuard".to_string(),
                verdict: true,
                details: Some("path allowed".to_string()),
            },
            GuardEvidence {
                guard_name: "SecretLeakGuard".to_string(),
                verdict: true,
                details: Some("no secrets detected".to_string()),
            },
        ],
        metadata: Some(json!({
            "surface": "bindings-vectors",
            "version": 1
        })),
        trust_level: TrustLevel::default(),
        tenant_id: None,
        signer,
        subject: None,
    }
}

fn hashing_vector_fixture() -> Value {
    json!({
        "version": 1,
        "generated_by": "chio-binding-helpers",
        "cases": [
            {
                "id": "empty_utf8",
                "description": "SHA-256 of the empty UTF-8 string.",
                "input_utf8": "",
                "sha256_hex": sha256_hex_utf8("")
            },
            {
                "id": "hello_utf8",
                "description": "SHA-256 of a simple ASCII string.",
                "input_utf8": "hello",
                "sha256_hex": sha256_hex_utf8("hello")
            },
            {
                "id": "unicode_utf8",
                "description": "SHA-256 operates on UTF-8 bytes for non-ASCII strings too.",
                "input_utf8": "chio 🔐",
                "sha256_hex": sha256_hex_utf8("chio 🔐")
            }
        ]
    })
}

#[allow(clippy::too_many_arguments)]
fn signing_json_case_value(
    id: &str,
    description: &str,
    schema_id: &str,
    role: AuthorityRole,
    input_json: &str,
    canonical_json: &str,
    public_key: &PublicKey,
    signature: &str,
    expected_verify: bool,
) -> Value {
    json!({
        "id": id,
        "description": description,
        "schema_id": schema_id,
        "role": role.as_str(),
        "input_json": input_json,
        "canonical_json": canonical_json,
        "public_key": public_key.to_text(),
        "key_id": public_key.id().to_hex(),
        "signature": signature,
        "expected_verify": expected_verify,
    })
}

const SIGNING_VECTOR_SCHEMA_ID: &str = "chio.receipt.v1";
/// Another Receipt-role id: verification under it is a signature refusal.
const SIGNING_VECTOR_SUBSTITUTE_SCHEMA_ID: &str = "chio.http-receipt.v1";
const SIGNING_VECTOR_ROLE: AuthorityRole = AuthorityRole::Receipt;

fn signing_vector_fixture() -> Value {
    let signer = kat(SIGNING_VECTOR_ROLE, seed(SIGNING_SEED));
    let key = public(&signer);
    let signed = sign_json(SIGNING_VECTOR_SCHEMA_ID, "{\"z\":1,\"a\":2}", &signer)
        .test_unwrap("sign json string");

    json!({
        "version": 1,
        "generated_by": "chio-binding-helpers",
        "signing_key_seed_hex": seed_hex(SIGNING_SEED),
        "trust": trust_value(&[(SIGNING_VECTOR_ROLE, &key)]),
        "json_cases": [
            signing_json_case_value(
                "valid_wrapped_json_message",
                "Signing raw JSON canonicalizes it, then signs the signing wrapper under the schema id.",
                SIGNING_VECTOR_SCHEMA_ID,
                SIGNING_VECTOR_ROLE,
                "{\"z\":1,\"a\":2}",
                &signed.canonical_json,
                &key,
                &signed.signature,
                true,
            ),
            signing_json_case_value(
                "tampered_wrapped_json_message",
                "Verification fails if the JSON payload changes after signing.",
                SIGNING_VECTOR_SCHEMA_ID,
                SIGNING_VECTOR_ROLE,
                "{\"z\":2,\"a\":2}",
                &canonicalize_json_str("{\"z\":2,\"a\":2}").test_unwrap("canonicalize tampered json"),
                &key,
                &signed.signature,
                false,
            ),
            signing_json_case_value(
                "substituted_schema_id",
                "Verification fails if the signature is checked under another schema id of the same role.",
                SIGNING_VECTOR_SUBSTITUTE_SCHEMA_ID,
                SIGNING_VECTOR_ROLE,
                "{\"z\":1,\"a\":2}",
                &signed.canonical_json,
                &key,
                &signed.signature,
                false,
            ),
        ],
    })
}

fn sample_scope() -> ChioScope {
    ChioScope {
        grants: vec![ToolGrant {
            server_id: "srv-files".to_string(),
            tool_name: "file_read".to_string(),
            operations: vec![
                Operation::Invoke,
                Operation::ReadResult,
                Operation::Delegate,
            ],
            constraints: vec![Constraint::PathPrefix("/workspace/".to_string())],
            max_invocations: Some(3),
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }],
        resource_grants: vec![],
        prompt_grants: vec![],
    }
}

fn signed_delegation_link(
    capability_id: &str,
    delegator: &RoleSigner,
    delegatee: KeyId,
    timestamp: u64,
) -> DelegationLink {
    DelegationLink::sign(
        DelegationLinkBody {
            capability_id: capability_id.to_string(),
            delegator: public(delegator).id(),
            delegatee,
            attenuations: vec![],
            timestamp,
            scope_hash: scope_hash(&sample_scope()).test_unwrap("scope hash"),
            aggregate_budget: None,
            cumulative_approval: None,
        },
        delegator,
    )
    .test_unwrap("delegation link")
}

fn base_capability_body(
    id: &str,
    issuer: &RoleSigner,
    subject: KeyId,
    issued_at: u64,
    expires_at: u64,
) -> CapabilityTokenBody {
    CapabilityTokenBody {
        id: id.to_string(),
        issuer: public(issuer).id(),
        subject,
        scope: sample_scope(),
        issued_at,
        expires_at,
        delegation_chain: vec![],
        aggregate_invocation_budget: None,
    }
}

/// Re-sign the outer body after a field the issuer did not sign changed.
fn resign_outer_body(token: &mut CapabilityToken, issuer: &RoleSigner) {
    let (outcome, _) = sign_wrapped_for_identity(
        issuer,
        &public(issuer),
        CHIO_CAPABILITY_SCHEMA,
        &token.signing_body(),
    )
    .test_unwrap("re-sign capability outer body");
    token.signature = outcome.signature;
}

fn capability_case_value(
    id: &str,
    description: &str,
    capability: &CapabilityToken,
    verify_at: u64,
    trust: &Trust,
) -> Value {
    json!({
        "id": id,
        "description": description,
        "verify_at": verify_at,
        "capability": capability,
        "capability_signing_body_canonical_json": capability_signing_body_canonical_json(capability).test_unwrap("canonical capability signing body"),
        "expected": outcome(verify_capability(capability, &trust.keys, &trust.pins, verify_at, NO_MAX_DEPTH)),
    })
}

fn capability_issuer() -> RoleSigner {
    kat(AuthorityRole::Capability, seed(ISSUER_SEED))
}

fn capability_cases() -> Vec<Value> {
    let issuer = capability_issuer();
    let trust = Trust::of(&[(AuthorityRole::Capability, &public(&issuer))]);
    let subject = kat(AuthorityRole::Subject, seed(SUBJECT_SEED));
    let delegatee = public(&kat(AuthorityRole::Subject, seed(DELEGATEE_SEED))).id();
    let sign = |body: CapabilityTokenBody| {
        CapabilityToken::sign(body, &issuer).test_unwrap("sign capability")
    };
    let delegated = |id: &str, timestamp: u64| {
        // Issuance cannot precede the final delegation link.
        let mut body = base_capability_body(id, &issuer, delegatee, timestamp, 1710000800);
        body.delegation_chain = vec![signed_delegation_link(id, &subject, delegatee, timestamp)];
        CapabilityToken::sign_with_keys(
            body,
            KeySet::from_untrusted_keys([public(&subject)]).test_unwrap("link key set"),
            &issuer,
        )
        .test_unwrap("sign delegated capability")
    };
    let subject_id = public(&subject).id();

    let valid_capability = delegated("cap-bindings-valid", 1710000250);
    let expired_capability = sign(base_capability_body(
        "cap-bindings-expired",
        &issuer,
        subject_id,
        1710000000,
        1710000100,
    ));
    let not_yet_valid_capability = sign(base_capability_body(
        "cap-bindings-not-yet-valid",
        &issuer,
        subject_id,
        1710000600,
        1710001200,
    ));
    let mut tampered_capability = sign(base_capability_body(
        "cap-bindings-invalid-signature",
        &issuer,
        subject_id,
        1710000200,
        1710000800,
    ));
    tampered_capability.scope.grants[0].tool_name = "file_write".to_string();
    let mut broken_chain_capability = delegated("cap-bindings-broken-chain", 1710000300);
    broken_chain_capability.delegation_chain[0].timestamp = 1710000301;
    resign_outer_body(&mut broken_chain_capability, &issuer);
    let verify_at = 1710000400;

    vec![
        capability_case_value(
            "valid_delegated_capability",
            "Capability is signed correctly and carries a valid delegation link. The binding helper verifies direct issuance only, so it refuses the chain.",
            &valid_capability,
            verify_at,
            &trust,
        ),
        capability_case_value(
            "expired_capability",
            "Capability signature is valid, but the token is expired at verification time.",
            &expired_capability,
            verify_at,
            &trust,
        ),
        capability_case_value(
            "not_yet_valid_capability",
            "Capability signature is valid, but the token is not yet valid at verification time.",
            &not_yet_valid_capability,
            verify_at,
            &trust,
        ),
        capability_case_value(
            "tampered_capability_signature",
            "Capability payload was modified after signing, so signature verification fails.",
            &tampered_capability,
            verify_at,
            &trust,
        ),
        capability_case_value(
            "broken_delegation_chain_signature",
            "Capability was signed after embedding a delegation link whose own signature no longer matches.",
            &broken_chain_capability,
            verify_at,
            &trust,
        ),
    ]
}

fn capability_vector_fixture() -> Value {
    json!({
        "version": 1,
        "generated_by": "chio-binding-helpers",
        "issuer_seed_hex": seed_hex(ISSUER_SEED),
        "subject_seed_hex": seed_hex(SUBJECT_SEED),
        "delegatee_seed_hex": seed_hex(DELEGATEE_SEED),
        "trust": trust_value(&[(AuthorityRole::Capability, &public(&capability_issuer()))]),
        "cases": capability_cases(),
    })
}

fn sample_signed_manifest(signer: KeyId, tool_names: &[&str]) -> SignedToolManifest {
    SignedToolManifest {
        schema: chio_manifest::TOOL_MANIFEST_SCHEMA.to_string(),
        server_id: "srv-bindings-demo".to_string(),
        name: "Bindings Demo".to_string(),
        description: Some("Manifest vector for bindings-core SDK fixtures".to_string()),
        version: "1.0.0".to_string(),
        tools: tool_names
            .iter()
            .map(|tool_name| SignedManifestToolDefinition {
                name: (*tool_name).to_string(),
                description: format!("Tool definition for {tool_name}"),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" }
                    },
                    "required": ["path"]
                }),
                output_schema: Some(json!({
                    "type": "object",
                    "properties": {
                        "ok": { "type": "boolean" }
                    }
                })),
                pricing: None,
                annotations: chio_manifest::ToolAnnotations {
                    read_only: *tool_name != "file_write",
                    destructive: *tool_name == "file_write",
                    idempotent: false,
                    requires_approval: *tool_name == "file_write",
                },
                latency_hint: Some(if *tool_name == "file_read" {
                    LatencyHint::Fast
                } else {
                    LatencyHint::Moderate
                }),
                flow: Some(chio_manifest::ToolFlowDeclaration::public_egress()),
            })
            .collect(),
        server_tools: Vec::new(),
        required_permissions: Some(RequiredPermissions {
            read_paths: Some(vec!["/workspace".to_string()]),
            write_paths: Some(vec!["/workspace/output".to_string()]),
            network_destinations: Some(vec![chio_manifest::NetworkDestination::new(
                "api.example.com",
                443,
            )
            .test_unwrap("valid network destination")]),
            environment_variables: Some(vec![chio_manifest::EnvironmentVariableName::new(
                "CHIO_ENV",
            )
            .test_unwrap("valid environment variable")]),
            native_syscall_profile: chio_manifest::NativeSyscallProfile::NativeStandardV1,
        }),
        signer,
    }
}

fn signed_manifest_with_manual_signature(
    manifest: SignedToolManifest,
    signer: &RoleSigner,
) -> SignedManifest {
    let (outcome, _) = sign_wrapped(signer, chio_manifest::TOOL_MANIFEST_SCHEMA, &manifest)
        .test_unwrap("manual manifest signature");
    SignedManifest {
        manifest,
        signature: outcome.signature,
    }
}

fn manifest_case_value(
    id: &str,
    description: &str,
    signed_manifest: &SignedManifest,
    trust: &Trust,
) -> Value {
    json!({
        "id": id,
        "description": description,
        "signed_manifest": signed_manifest,
        "manifest_body_canonical_json": signed_manifest_body_canonical_json(signed_manifest).test_unwrap("canonical manifest body"),
        "expected": outcome(verify_signed_manifest(signed_manifest, MANIFEST_SERVER_ID, &trust.keys, &trust.pins)),
    })
}

fn manifest_server() -> RoleSigner {
    kat(AuthorityRole::Manifest, seed(SERVER_SEED))
}

fn manifest_cases() -> Vec<Value> {
    let server = manifest_server();
    let server_id = public(&server).id();
    let alternate = public(&kat(AuthorityRole::Manifest, seed(ALTERNATE_SEED))).id();
    let trust = Trust::of(&[(AuthorityRole::Manifest, &public(&server))]);

    let valid_signed_manifest =
        sign_manifest(&sample_signed_manifest(server_id, &["file_read"]), &server)
            .test_unwrap("valid signed manifest");

    let mut tampered_signed_manifest = valid_signed_manifest.clone();
    tampered_signed_manifest.manifest.version = "1.0.1".to_string();

    let mismatched_key_signed_manifest = signed_manifest_with_manual_signature(
        sample_signed_manifest(alternate, &["file_read"]),
        &server,
    );

    let duplicate_tool_signed_manifest = signed_manifest_with_manual_signature(
        sample_signed_manifest(server_id, &["file_read", "file_read"]),
        &server,
    );

    vec![
        manifest_case_value(
            "valid_signed_manifest",
            "Signed manifest is structurally valid, signed by the pinned Manifest key its signer field names.",
            &valid_signed_manifest,
            &trust,
        ),
        manifest_case_value(
            "tampered_manifest_signature",
            "Manifest payload was modified after signing, so signature verification fails.",
            &tampered_signed_manifest,
            &trust,
        ),
        manifest_case_value(
            "mismatched_embedded_public_key",
            "Manifest is signed by the pinned server key, but manifest.signer names another key.",
            &mismatched_key_signed_manifest,
            &trust,
        ),
        manifest_case_value(
            "duplicate_tool_name_manifest",
            "Manifest signature is valid, but validation fails because tool names are not unique.",
            &duplicate_tool_signed_manifest,
            &trust,
        ),
    ]
}

fn manifest_vector_fixture() -> Value {
    json!({
        "version": 1,
        "generated_by": "chio-binding-helpers",
        "server_seed_hex": seed_hex(SERVER_SEED),
        "alternate_seed_hex": seed_hex(ALTERNATE_SEED),
        "server_id": MANIFEST_SERVER_ID,
        "trust": trust_value(&[(AuthorityRole::Manifest, &public(&manifest_server()))]),
        "cases": manifest_cases(),
    })
}

#[test]
fn wave8_pending_corpora_are_still_pre_pq() {
    for (relative, retired) in WAVE8_PENDING {
        let text = fs::read_to_string(repo_root().join(relative)).test_unwrap("read corpus");
        assert!(
            text.contains(&format!("\"{retired}\"")),
            "{relative} no longer carries `{retired}`: remove it from WAVE8_PENDING"
        );
    }
}

#[test]
#[ignore = "on-disk canonical corpus is the source of truth; run to regenerate after editing the fixture builder"]
fn canonical_vector_fixture_matches_checked_in_json() {
    assert_fixture_matches(CANONICAL_CORPUS, &canonical_vector_fixture());
}

#[test]
#[ignore = "on-disk JSON is the source of truth; the in-Rust generator is a regenerator helper"]
fn hashing_vector_fixture_matches_checked_in_json() {
    assert_fixture_matches(HASHING_CORPUS, &hashing_vector_fixture());
}

fn receipt_signer() -> RoleSigner {
    kat(AuthorityRole::Receipt, seed(RECEIPT_SEED))
}

fn receipt_trust() -> Trust {
    Trust::of(&[(AuthorityRole::Receipt, &public(&receipt_signer()))])
}

fn receipt_expectation(receipt: &ChioReceipt, trust: &Trust) -> Value {
    outcome(verify_receipt(receipt, &trust.keys, &trust.pins))
}

fn indented_pretty_json(value: &Value, indent: &str) -> String {
    serde_json::to_string_pretty(value)
        .test_unwrap("render receipt fixture fragment")
        .replace('\n', &format!("\n{indent}"))
}

fn null_observation_outcome_case(signer: &RoleSigner, trust: &Trust) -> Value {
    let action = ToolCallAction::from_parameters(json!({
        "path": "/workspace/docs/roadmap.md",
        "mode": "read"
    }))
    .test_unwrap("null observation action");
    let receipt = ChioReceipt::sign(
        base_receipt_body(
            "rcpt-bindings-null-observation",
            action,
            Decision::Allow,
            public(signer).id(),
        ),
        signer,
    )
    .test_unwrap("sign null observation receipt");
    let mut receipt_json =
        serde_json::to_value(&receipt).test_unwrap("serialize null observation receipt");
    receipt_json["observation_outcome"] = Value::Null;
    let decoded: ChioReceipt =
        serde_json::from_value(receipt_json.clone()).test_unwrap("decode null observation receipt");
    json!({
        "id": "mediated_decision_with_null_observation_outcome",
        "description": "An explicit null observation outcome is absent, so a signed mediated allow keeps its authorization label.",
        "receipt": receipt_json,
        "receipt_body_canonical_json": receipt_body_canonical_json(&decoded).test_unwrap("canonical null observation body"),
        "expected": receipt_expectation(&decoded, trust),
    })
}

fn mediated_allow_with_trust_level_case(
    signer: &RoleSigner,
    trust: &Trust,
    trust_level: TrustLevel,
) -> Value {
    let action = ToolCallAction::from_parameters(json!({
        "path": "/workspace/docs/roadmap.md",
        "mode": "read"
    }))
    .test_unwrap("trust level action");
    let mut body = base_receipt_body(
        &format!("rcpt-bindings-{}-trust", trust_level.as_str()),
        action,
        Decision::Allow,
        public(signer).id(),
    );
    body.trust_level = trust_level;
    bind_receipt_signing_nonce(&mut body);
    body.id = chio_receipt_id(&body).test_unwrap("trust level receipt id");
    let (outcome, _) = sign_wrapped(
        signer,
        CHIO_RECEIPT_SCHEMA,
        &ChioReceiptSigningBody::from(&body),
    )
    .test_unwrap("sign trust level receipt body");
    let mut receipt_json = serde_json::to_value(&body).test_unwrap("serialize trust level body");
    receipt_json["signature"] =
        serde_json::to_value(&outcome.signature).test_unwrap("serialize trust level signature");
    let decoded: ChioReceipt =
        serde_json::from_value(receipt_json).test_unwrap("decode trust level receipt");
    json!({
        "id": format!("mediated_decision_with_{}_trust_level", trust_level.as_str()),
        "description": format!(
            "A mediated allow with {} trust has a valid id but is not signable and is not authorization.",
            trust_level.as_str()
        ),
        "receipt": serde_json::to_value(&decoded).test_unwrap("serialize trust level receipt"),
        "receipt_body_canonical_json": receipt_body_canonical_json(&decoded).test_unwrap("canonical trust level body"),
        "expected": receipt_expectation(&decoded, trust),
    })
}

/// Re-signs every receipt case with the corpus signer over the case's own
/// signing body and moves every occurrence of each old signature in `raw` to
/// the new one. Each case is then rejected only by the rule it names.
fn resign_corpus_receipts(mut raw: String, fixture: &Value, signer: &RoleSigner) -> String {
    let corpus_key = public(signer).id().to_hex();
    for case in fixture["cases"]
        .as_array()
        .test_unwrap("receipt cases array")
    {
        let id = case["id"].as_str().test_unwrap("receipt case id");
        assert_eq!(
            case["receipt"]["signer"].as_str(),
            Some(corpus_key.as_str()),
            "receipt case {id} is not under the corpus key"
        );
        let receipt: ChioReceipt =
            serde_json::from_value(case["receipt"].clone()).test_unwrap("parse receipt case");
        let (outcome, _) = sign_wrapped(
            signer,
            CHIO_RECEIPT_SCHEMA,
            &ChioReceiptSigningBody::from(&receipt.body()),
        )
        .test_unwrap("re-sign receipt");
        let old_signature = case["receipt"]["signature"]
            .as_str()
            .test_unwrap("receipt signature")
            .to_string();
        raw = raw.replace(&old_signature, &outcome.signature.to_text());
    }
    raw
}

#[test]
#[ignore = "regenerator: rewrite each expected block of the checked-in receipt corpus in place from verify_receipt and append missing cases; run with --ignored, then `cargo xtask freeze-vectors`"]
fn refresh_receipt_vector_fixture() {
    let path = repo_root().join(RECEIPT_CORPUS);
    let mut raw = fs::read_to_string(&path).test_unwrap("read receipt fixture");
    let mut fixture: Value = serde_json::from_str(&raw).test_unwrap("parse receipt fixture");
    let signer = receipt_signer();
    let trust = receipt_trust();
    assert_eq!(fixture["signing_key_seed_hex"], seed_hex(RECEIPT_SEED));
    raw = resign_corpus_receipts(raw, &fixture, &signer);
    fixture = serde_json::from_str(&raw).test_unwrap("parse re-signed receipt fixture");

    let cases = fixture["cases"]
        .as_array_mut()
        .test_unwrap("receipt cases array");
    let mut cursor = 0;
    for case in cases.iter_mut() {
        let receipt: ChioReceipt =
            serde_json::from_value(case["receipt"].clone()).test_unwrap("parse receipt case");
        let expected = receipt_expectation(&receipt, &trust);
        let old_block = format!(
            "\"expected\": {}",
            indented_pretty_json(&case["expected"], "      ")
        );
        let new_block = format!(
            "\"expected\": {}",
            indented_pretty_json(&expected, "      ")
        );
        let start = cursor
            + raw[cursor..]
                .find(&old_block)
                .test_unwrap("locate expected block");
        raw.replace_range(start..start + old_block.len(), &new_block);
        cursor = start + new_block.len();
        case["expected"] = expected;
    }

    let appended = [
        null_observation_outcome_case(&signer, &trust),
        mediated_allow_with_trust_level_case(&signer, &trust, TrustLevel::Verified),
        mediated_allow_with_trust_level_case(&signer, &trust, TrustLevel::Advisory),
    ];
    for extra in appended {
        if cases.iter().any(|case| case["id"] == extra["id"]) {
            continue;
        }
        let close = raw.find("\n  ]").test_unwrap("locate end of receipt cases");
        raw.insert_str(
            close,
            &format!(",\n    {}", indented_pretty_json(&extra, "    ")),
        );
        cases.push(extra);
    }

    let rewritten: Value = serde_json::from_str(&raw).test_unwrap("parse rewritten fixture");
    assert_eq!(
        rewritten, fixture,
        "in-place rewrite must equal the refreshed corpus"
    );
    fs::write(&path, raw).test_unwrap("write receipt fixture");
}

/// One receipt case of the pre-PQ corpus moved to the PQ wire form: the
/// carried `kernel_key` becomes the corpus signer's key id, the body gets the
/// signing nonce and its content-addressed id, and the case is signed with
/// the deterministic corpus signer. Each case keeps the one defect it names:
/// the parameter-hash case keeps its wrong hash and the tampered case gets a
/// flipped signature bit.
fn migrate_receipt_case(case: &Value, signer: &RoleSigner, trust: &Trust) -> Value {
    let id = case["id"].as_str().test_unwrap("receipt case id");
    let placeholder = KatSigner::from_seed(&seed(RECEIPT_SEED))
        .sign_message(&[0u8; chio_core::crypto::SIGNING_WRAPPER_LEN])
        .test_unwrap("placeholder signature");
    let mut receipt_json = case["receipt"].clone();
    let object = receipt_json
        .as_object_mut()
        .test_unwrap("receipt case object");
    object.remove("kernel_key");
    if object.get("observation_outcome") == Some(&Value::Null) {
        object.remove("observation_outcome");
    }
    object.insert("signer".into(), json!(public(signer).id().to_hex()));
    object.insert("signature".into(), json!(placeholder.to_text()));
    let decoded: ChioReceipt =
        serde_json::from_value(receipt_json.clone()).test_unwrap("decode migrated receipt");
    let mut body = decoded.body();
    let has_nonce = body
        .metadata
        .as_ref()
        .is_some_and(|metadata| metadata.get("chio_receipt_signing_nonce").is_some());
    if !has_nonce {
        body.id = format!("rcpt-bindings-{id}");
        bind_receipt_signing_nonce(&mut body);
    }
    body.id = chio_receipt_id(&body).test_unwrap("migrated receipt id");
    let (outcome, _) = sign_wrapped(
        signer,
        CHIO_RECEIPT_SCHEMA,
        &ChioReceiptSigningBody::from(&body),
    )
    .test_unwrap("sign migrated receipt");
    let mut signature = outcome.signature;
    if id == "tampered_receipt_signature" {
        let mut bytes = signature.as_bytes().to_vec();
        let middle = bytes.len() / 2;
        bytes[middle] ^= 0x01;
        signature =
            chio_core::crypto::Signature::from_bytes(&bytes).test_unwrap("tampered signature");
    }
    let mut migrated = serde_json::to_value(&body).test_unwrap("serialize migrated body");
    migrated["signature"] = json!(signature.to_text());
    if case["receipt"].get("observation_outcome") == Some(&Value::Null) {
        migrated["observation_outcome"] = Value::Null;
    }
    let receipt: ChioReceipt =
        serde_json::from_value(migrated.clone()).test_unwrap("decode signed migrated receipt");
    let mut out = case.clone();
    out["receipt"] = migrated;
    out["receipt_body_canonical_json"] =
        json!(receipt_body_canonical_json(&receipt).test_unwrap("canonical migrated body"));
    out["expected"] = receipt_expectation(&receipt, trust);
    out
}

#[test]
#[ignore = "one-shot migrator: rewrite the pre-PQ receipt corpus in the PQ wire form; run with --ignored"]
fn migrate_receipt_vector_fixture_to_pq() {
    let path = repo_root().join(RECEIPT_CORPUS);
    let fixture = read_json_fixture(&path);
    let signer = receipt_signer();
    let trust = receipt_trust();
    let cases: Vec<Value> = fixture["cases"]
        .as_array()
        .test_unwrap("receipt cases array")
        .iter()
        .map(|case| migrate_receipt_case(case, &signer, &trust))
        .collect();
    let migrated = json!({
        "version": fixture["version"],
        "generated_by": "chio-binding-helpers",
        "signing_key_seed_hex": seed_hex(RECEIPT_SEED),
        "trust": trust_value(&[(AuthorityRole::Receipt, &public(&signer))]),
        "cases": cases,
    });
    fs::write(&path, pretty_json(&migrated)).test_unwrap("write receipt fixture");
}

#[test]
#[ignore = "regenerator: rewrite the capability vector fixture from capability_vector_fixture(); run with --ignored"]
fn regenerate_capability_vector_fixture() {
    fs::write(
        repo_root().join(CAPABILITY_CORPUS),
        pretty_json(&capability_vector_fixture()),
    )
    .test_unwrap("write capability vector fixture");
}

#[test]
fn signing_vector_fixture_matches_checked_in_json() {
    assert_fixture_matches(SIGNING_CORPUS, &signing_vector_fixture());
}

#[test]
#[ignore = "regenerator: rewrite the signing vector fixture from signing_vector_fixture(); run with --ignored, then `cargo xtask freeze-vectors`"]
fn regenerate_signing_vector_fixture() {
    fs::write(
        repo_root().join(SIGNING_CORPUS),
        pretty_json(&signing_vector_fixture()),
    )
    .test_unwrap("write signing vector fixture");
}

#[test]
#[ignore = "on-disk JSON is the source of truth; the in-Rust generator is a regenerator helper"]
fn capability_vector_fixture_matches_checked_in_json() {
    assert_fixture_matches(CAPABILITY_CORPUS, &capability_vector_fixture());
}

#[test]
fn manifest_vector_fixture_matches_checked_in_json() {
    assert_fixture_matches(MANIFEST_CORPUS, &manifest_vector_fixture());
}

#[test]
#[ignore = "regenerator: rewrite the manifest vector fixture from manifest_vector_fixture(); run with --ignored, then `cargo xtask freeze-vectors`"]
fn regenerate_manifest_vector_fixture() {
    fs::write(
        repo_root().join(MANIFEST_CORPUS),
        pretty_json(&manifest_vector_fixture()),
    )
    .test_unwrap("write manifest vector fixture");
}

// Re-sign the checked-in capability corpus in place after a capability
// signing-schema change. The signed body carries the schema string, so a
// schema change invalidates every stored signature. Links are re-signed
// unless the case names a broken link; a token is re-signed unless its case
// expects a signature refusal. Run with `--ignored`, then refreeze the
// manifest with `cargo xtask freeze-vectors`.
#[test]
#[ignore = "regenerator: re-sign capability vectors after a signing-schema change; run with --ignored"]
fn rebless_capability_vector_signatures() {
    use std::collections::{BTreeMap, HashMap};
    let path = repo_root().join(CAPABILITY_CORPUS);
    let raw = fs::read_to_string(&path).test_unwrap("read capability fixture");
    let fixture: Value = serde_json::from_str(&raw).test_unwrap("parse capability fixture");

    let mut seeds: HashMap<KeyId, [u8; 32]> = HashMap::new();
    for seed_field in [
        "issuer_seed_hex",
        "subject_seed_hex",
        "delegatee_seed_hex",
        "alt_seed_1_hex",
        "alt_seed_2_hex",
        "alt_seed_3_hex",
        "alt_seed_4_hex",
    ] {
        if let Some(hex) = fixture[seed_field].as_str() {
            let keypair = Keypair::from_seed_hex(hex).test_unwrap("seed hex");
            seeds.insert(keypair.public_key().id(), keypair.seed_bytes());
        }
    }
    let signer_for = |role: AuthorityRole, id: &KeyId| {
        let seed = seeds
            .get(id)
            .unwrap_or_else(|| panic!("no seed for {}", id.to_hex()));
        kat(role, *seed)
    };

    let mut replacements: BTreeMap<String, String> = BTreeMap::new();
    let mut kept: Vec<String> = Vec::new();
    for case in fixture["cases"].as_array().test_unwrap("cases array") {
        let mut token: CapabilityToken =
            serde_json::from_value(case["capability"].clone()).test_unwrap("parse capability");
        let id = case["id"].as_str().test_unwrap("case id");
        let resign_links = !BROKEN_LINK_CASES.contains(&id);
        let resign_token = case["expected"]["error"] != json!(ErrorCode::SignatureRejected);
        for link in &mut token.delegation_chain {
            let old = link.signature.to_text();
            if resign_links {
                *link = DelegationLink::sign(
                    link.body(),
                    &signer_for(AuthorityRole::Subject, &link.delegator),
                )
                .test_unwrap("re-sign delegation link");
                replacements.insert(old, link.signature.to_text());
            } else {
                kept.push(old);
            }
        }
        let old = token.signature.to_text();
        if resign_token {
            let issuer = signer_for(AuthorityRole::Capability, &token.issuer);
            resign_outer_body(&mut token, &issuer);
            replacements.insert(old, token.signature.to_text());
        } else {
            kept.push(old);
        }
    }
    for old in &kept {
        assert!(
            !replacements.contains_key(old),
            "signature {old} is both re-signed and kept invalid"
        );
    }

    let mut text = raw;
    for (old, new) in &replacements {
        text = text.replace(old.as_str(), new.as_str());
    }
    fs::write(&path, text).test_unwrap("write capability fixture");
}

#[test]
fn canonical_fixture_cases_round_trip_through_public_api() {
    let fixture = canonical_vector_fixture();
    for case in fixture["cases"].as_array().test_unwrap("cases array") {
        let input = case["input_json"].as_str().test_unwrap("input_json");
        let expected = case["canonical_json"]
            .as_str()
            .test_unwrap("canonical_json");
        let actual = canonicalize_json_str(input).test_unwrap("canonicalize case");
        assert_eq!(actual, expected, "canonical case {}", case["id"]);
    }
}

#[test]
fn hashing_fixture_cases_round_trip_through_public_api() {
    // Read the on-disk corpus so the test exercises every case regardless of
    // whether the in-Rust generator has been updated.
    let raw =
        fs::read_to_string(repo_root().join(HASHING_CORPUS)).test_unwrap("read hashing fixture");
    let fixture: Value = serde_json::from_str(&raw).test_unwrap("parse hashing fixture");
    for case in fixture["cases"].as_array().test_unwrap("cases array") {
        let input = case["input_utf8"].as_str().test_unwrap("input_utf8");
        let expected = case["sha256_hex"].as_str().test_unwrap("sha256_hex");
        let actual = sha256_hex_utf8(input);
        assert_eq!(actual, expected, "hashing case {}", case["id"]);
    }
}

fn receipt_cases(fixture: &Value) -> &Vec<Value> {
    fixture["cases"].as_array().test_unwrap("cases array")
}

fn allow_case(fixture: &Value) -> &Value {
    receipt_cases(fixture)
        .iter()
        .find(|case| case["id"] == "allow_receipt")
        .test_unwrap("allow case")
}

fn assert_authorized_allow(evidence: &chio_binding_helpers::ReceiptVerification, signer: &KeyId) {
    assert_eq!(evidence.signer, *signer);
    assert_eq!(
        evidence.decision,
        chio_binding_helpers::ReceiptDecisionKind::Allow
    );
    assert_eq!(evidence.result, "Authorized");
}

#[test]
fn receipt_fixture_cases_round_trip_through_public_api() {
    // Read the on-disk corpus so the round-trip covers every case.
    let Some(fixture) = corpus(RECEIPT_CORPUS) else {
        return;
    };
    let trust = Trust::parse(&fixture["trust"]);
    for case in receipt_cases(&fixture) {
        let receipt: ChioReceipt =
            serde_json::from_value(case["receipt"].clone()).test_unwrap("parse receipt case");
        let actual = receipt_expectation(&receipt, &trust);
        if let Some(evidence) = actual.get("evidence") {
            assert_eq!(
                evidence["trust_level"], case["receipt"]["trust_level"],
                "receipt case {}",
                case["id"]
            );
        }
        assert_eq!(actual, case["expected"], "receipt case {}", case["id"]);
    }
}

#[test]
fn receipt_fixture_allow_case_passes_with_trusted_signer() {
    let Some(fixture) = corpus(RECEIPT_CORPUS) else {
        return;
    };
    let trust = Trust::parse(&fixture["trust"]);
    let receipt: ChioReceipt = serde_json::from_value(allow_case(&fixture)["receipt"].clone())
        .test_unwrap("parse receipt case");
    let actual = verify_receipt(&receipt, &trust.keys, &trust.pins)
        .test_unwrap("verify receipt with trusted signer");
    assert_authorized_allow(&actual, &receipt.signer);
}

#[test]
fn receipt_fixture_allow_case_passes_with_json_trusted_signer_hex() {
    let Some(fixture) = corpus(RECEIPT_CORPUS) else {
        return;
    };
    let trust = Trust::parse(&fixture["trust"]);
    let case = allow_case(&fixture);
    let receipt_json =
        serde_json::to_string(&case["receipt"]).test_unwrap("serialize receipt case");
    let actual = verify_receipt_json(&receipt_json, &trust.keys, &trust.pins)
        .test_unwrap("verify receipt json with trusted signer");
    let signer = KeyId::from_hex(case["receipt"]["signer"].as_str().test_unwrap("signer"))
        .test_unwrap("signer id");
    assert_authorized_allow(&actual, &signer);
}

/// Duplicate members are refused at decoding, before any trust lookup.
fn assert_receipt_json_rejected(input: &str, label: &str) {
    match verify_receipt_json(input, &[], &[]) {
        Err(error) => assert_eq!(error.code(), ErrorCode::UntrustedInput, "{label}"),
        Ok(verification) => panic!("duplicate keys in {label} were decoded: {verification:?}"),
    }
}

#[test]
fn receipt_json_rejects_raw_duplicate_key_corpus_cases_at_original_bytes() {
    let Some(corpus) = corpus(PROTOCOL_PRIMITIVES_CORPUS) else {
        return;
    };
    let valid = corpus["cases"]
        .as_array()
        .test_unwrap("cases array")
        .iter()
        .find(|case| case["name"] == "receipt-internal-origin")
        .test_unwrap("valid receipt case");
    assert_eq!(valid["valid"], json!(true));
    let mut rejected = Vec::new();
    for case in corpus["raw_cases"]
        .as_array()
        .test_unwrap("raw_cases array")
    {
        if case["schema_file"] != "receipt/record.schema.json" {
            continue;
        }
        let name = case["name"].as_str().test_unwrap("raw case name");
        let text = case["instance_text"]
            .as_str()
            .test_unwrap("raw case instance_text");
        let collapsed: Value = serde_json::from_str(text).test_unwrap("raw case is JSON");
        assert_eq!(collapsed, valid["instance"], "raw case {name} collapses");
        for input in [
            serde_json::to_string(&collapsed).test_unwrap("compact"),
            serde_json::to_string_pretty(&collapsed).test_unwrap("pretty"),
        ] {
            parse_receipt_json(&input).test_unwrap("valid corpus receipt decodes");
        }
        assert_receipt_json_rejected(text, name);
        rejected.push(name.to_string());
    }
    assert_eq!(
        rejected,
        ["receipt-duplicate-id", "receipt-duplicate-parameter"]
    );
}

#[test]
fn receipt_json_rejects_duplicate_keys_in_a_validly_signed_receipt() {
    let Some(fixture) = corpus(RECEIPT_CORPUS) else {
        return;
    };
    let trust = Trust::parse(&fixture["trust"]);
    let case = allow_case(&fixture);
    let compact = serde_json::to_string(&case["receipt"]).test_unwrap("compact receipt");
    verify_receipt_json(&compact, &trust.keys, &trust.pins).test_unwrap("signed vector verifies");

    for (label, anchor, inserted) in [
        (
            "nested action.parameters",
            r#""parameters":{"#,
            r#""path":"/etc/shadow","#,
        ),
        (
            "nested metadata",
            r#""metadata":{"#,
            r#""surface":"forged","#,
        ),
        ("top-level tool_name", "{", r#""tool_name":"shell_exec","#),
    ] {
        let forged = compact.replacen(anchor, &format!("{anchor}{inserted}"), 1);
        let collapsed: Value = serde_json::from_str(&forged).test_unwrap("forged is JSON");
        assert_eq!(collapsed, case["receipt"], "{label} collapses last-wins");
        assert_receipt_json_rejected(&forged, label);
    }
}

#[test]
fn receipt_json_fixture_cases_match_expected_verification() {
    let Some(fixture) = corpus(RECEIPT_CORPUS) else {
        return;
    };
    let trust = Trust::parse(&fixture["trust"]);
    for case in receipt_cases(&fixture) {
        for input in [
            serde_json::to_string(&case["receipt"]).test_unwrap("compact"),
            serde_json::to_string_pretty(&case["receipt"]).test_unwrap("pretty"),
        ] {
            let actual = outcome(verify_receipt_json(&input, &trust.keys, &trust.pins));
            assert_eq!(actual, case["expected"], "receipt case {}", case["id"]);
        }
    }
}

#[test]
fn receipt_json_accepts_full_width_integers_and_nested_parameters() {
    let signer = kat(AuthorityRole::Receipt, seed(23));
    let trust = Trust::of(&[(AuthorityRole::Receipt, &public(&signer))]);
    let action = ToolCallAction::from_parameters(json!({
        "limits": {"max": u64::MAX, "min": i64::MIN, "zero": 0},
        "nested": [{"path": "/workspace/a", "flags": [true, false, null]}, [1, [2, [3]]]],
        "ratio": 0.25,
        "unicode": "caf\u{e9} \u{2028}",
    }))
    .test_unwrap("full-width parameters hash");
    let mut body = base_receipt_body(
        "rcpt-full-width",
        action,
        Decision::Allow,
        public(&signer).id(),
    );
    body.timestamp = u64::MAX;
    body.metadata = Some(json!({"sequence": u64::MAX, "window": {"offset": i64::MIN}}));
    let receipt = ChioReceipt::sign(body, &signer).test_unwrap("sign full-width receipt");
    for input in [
        serde_json::to_string(&receipt).test_unwrap("compact"),
        serde_json::to_string_pretty(&receipt).test_unwrap("pretty"),
    ] {
        assert!(input.contains("18446744073709551615"));
        let verification = verify_receipt_json(&input, &trust.keys, &trust.pins)
            .test_unwrap("full-width receipt verifies");
        assert_authorized_allow(&verification, &receipt.signer);
    }
}

#[test]
fn signing_fixture_cases_round_trip_through_public_api() {
    // Read the on-disk corpus. Per-case `signing_key_seed_hex` overrides pin
    // the signer for cases that use an alternate seed; honoring them makes the
    // round-trip exact for those cases.
    let Some(fixture) = corpus(SIGNING_CORPUS) else {
        return;
    };
    let global_seed_hex = fixture["signing_key_seed_hex"]
        .as_str()
        .test_unwrap("signing_key_seed_hex");

    for case in fixture["json_cases"]
        .as_array()
        .test_unwrap("json_cases array")
    {
        let text = |member: &str| case[member].as_str().test_unwrap(member);
        let schema_id = text("schema_id");
        let input = text("input_json");
        let canonical_json = text("canonical_json");
        let public_key = PublicKey::from_text(text("public_key")).test_unwrap("public_key");
        let key_id = KeyId::from_hex(text("key_id")).test_unwrap("key_id");
        let signature = text("signature");
        let role: AuthorityRole = serde_json::from_value(case["role"].clone()).test_unwrap("role");
        let expected_verify = case["expected_verify"]
            .as_bool()
            .test_unwrap("expected_verify");
        let seed_hex = case["signing_key_seed_hex"]
            .as_str()
            .unwrap_or(global_seed_hex);

        assert_eq!(key_id, public_key.id(), "json key id {}", case["id"]);
        assert_eq!(
            canonicalize_json_str(input).test_unwrap("canonicalize json case"),
            canonical_json,
            "json canonical {}",
            case["id"]
        );

        if expected_verify {
            let seed = Keypair::from_seed_hex(seed_hex)
                .test_unwrap("seed hex")
                .seed_bytes();
            let signed =
                sign_json(schema_id, input, &kat(role, seed)).test_unwrap("sign json case");
            assert_eq!(
                signed.canonical_json, canonical_json,
                "json sign {}",
                case["id"]
            );
            assert_eq!(signed.key_id, key_id.to_hex(), "json sign {}", case["id"]);
            assert_eq!(signed.signature, signature, "json sign {}", case["id"]);
        }

        let resolver =
            trusted_keys(&[(key_id, public_key)], &[(role, key_id)]).test_unwrap("trust");
        let actual = verify_json(schema_id, input, role, &key_id, &resolver, signature);
        assert_eq!(
            actual.is_ok(),
            expected_verify,
            "json verify {}",
            case["id"]
        );
        if !expected_verify {
            assert!(
                matches!(
                    actual,
                    Err(chio_binding_helpers::Error::Core(
                        chio_core::Error::SignatureRejected
                    ))
                ),
                "json verify refusal {}",
                case["id"]
            );
        }
    }
}

#[test]
fn capability_fixture_cases_round_trip_through_public_api() {
    // Read the on-disk corpus. The shared `expected` field uses no depth limit
    // so cross-language consumers can compare against the same vectors. Cases
    // with depth-aware behavior carry an optional `max_delegation_depth` plus
    // `expected_with_max_delegation_depth` pair; this test asserts both
    // branches when present. The generator runs first so it stays exercised.
    capability_vector_fixture();
    let Some(fixture) = corpus(CAPABILITY_CORPUS) else {
        return;
    };
    let trust = Trust::parse(&fixture["trust"]);
    for case in fixture["cases"].as_array().test_unwrap("cases array") {
        let capability: CapabilityToken =
            serde_json::from_value(case["capability"].clone()).test_unwrap("parse capability case");
        assert_eq!(
            capability_signing_body_canonical_json(&capability)
                .test_unwrap("canonical capability signing body"),
            case["capability_signing_body_canonical_json"]
                .as_str()
                .test_unwrap("capability_signing_body_canonical_json"),
            "capability case {} signing body",
            case["id"]
        );
        let verify_at = case["verify_at"].as_u64().test_unwrap("verify_at");
        let verify = |max_depth| {
            outcome(verify_capability(
                &capability,
                &trust.keys,
                &trust.pins,
                verify_at,
                max_depth,
            ))
        };

        // Depth-agnostic verification: every consumer in the cross-language
        // matrix (chio-go, chio-py, chio-ts) runs this exact assertion.
        assert_eq!(
            verify(NO_MAX_DEPTH),
            case["expected"],
            "capability case {} (no max depth)",
            case["id"]
        );

        if let Some(max_depth) = case.get("max_delegation_depth").and_then(Value::as_u64) {
            let max_depth = u32::try_from(max_depth).test_unwrap("max_delegation_depth");
            let depth_expected = case
                .get("expected_with_max_delegation_depth")
                .unwrap_or(&case["expected"]);
            assert_eq!(
                &verify(max_depth),
                depth_expected,
                "capability case {} (max_delegation_depth={})",
                case["id"],
                max_depth
            );
        }
    }
}

#[test]
fn old_manifest_shape_under_the_current_id_is_refused_structurally() {
    let server = manifest_server();
    let signer = public(&server).id();
    let old_tool = json!({
        "name": "file_read",
        "description": "Tool definition for file_read",
        "input_schema": {"type": "object"},
        "has_side_effects": false
    });
    let current_tool =
        serde_json::to_value(&sample_signed_manifest(signer, &["file_read"]).tools[0])
            .test_unwrap("current tool definition");
    let signed = |manifest: Value| {
        let (outcome, _) = sign_wrapped(&server, chio_manifest::TOOL_MANIFEST_SCHEMA, &manifest)
            .test_unwrap("sign old-shape manifest");
        chio_core::canonical_json_string(&json!({
            "manifest": manifest,
            "signature": outcome.signature,
        }))
        .test_unwrap("render signed manifest")
    };
    let cases = [
        (
            signed(json!({
                "schema": chio_manifest::TOOL_MANIFEST_SCHEMA,
                "server_id": MANIFEST_SERVER_ID,
                "name": "Bindings Demo",
                "version": "1.0.0",
                "tools": [old_tool],
                "signer": signer,
            })),
            "unknown field `has_side_effects`, expected one of `name`, `description`, `input_schema`, `output_schema`, `pricing`, `annotations`, `latency_hint`, `flow` at line 1 column 246",
        ),
        (
            signed(json!({
                "schema": chio_manifest::TOOL_MANIFEST_SCHEMA,
                "server_id": MANIFEST_SERVER_ID,
                "name": "Bindings Demo",
                "version": "1.0.0",
                "tools": [current_tool],
                "required_permissions": {"network_hosts": ["api.example.com"]},
                "signer": signer,
            })),
            "unknown field `network_hosts`, expected one of `read_paths`, `write_paths`, `network_destinations`, `environment_variables`, `native_syscall_profile` at line 1 column 96",
        ),
    ];
    for (input, expected) in cases {
        let error = match chio_binding_helpers::parse_signed_manifest_json(&input) {
            Ok(_) => panic!("old-shape manifest must be refused"),
            Err(error) => error,
        };
        // The message is redacted; the typed error keeps the decoder detail.
        assert_eq!(error.code(), ErrorCode::Json);
        assert_eq!(error.to_string(), "invalid JSON");
        let chio_binding_helpers::Error::Json(detail) = error else {
            panic!("old-shape manifest refused outside the decoder");
        };
        assert_eq!(detail.to_string(), expected);
    }
}

#[test]
fn retired_manifest_id_is_refused_as_unsupported_schema() {
    let server = manifest_server();
    let trust = Trust::of(&[(AuthorityRole::Manifest, &public(&server))]);
    let mut manifest = sample_signed_manifest(public(&server).id(), &["file_read"]);
    manifest.schema = "chio.manifest.v2".to_string();
    let error = match sign_manifest(&manifest, &server) {
        Ok(_) => panic!("retired manifest id must be refused"),
        Err(error) => error,
    };
    assert!(
        matches!(&error, chio_manifest::ManifestError::UnsupportedSchema(id) if id == "chio.manifest.v2"),
        "{error}"
    );
    let error = chio_binding_helpers::Error::from(error);
    assert_eq!(error.code(), ErrorCode::UnsupportedSchema);
    assert_eq!(
        error.to_string(),
        "manifest schema version is not supported"
    );
    let refused = verify_signed_manifest(
        &signed_manifest_with_manual_signature(manifest, &server),
        MANIFEST_SERVER_ID,
        &trust.keys,
        &trust.pins,
    );
    assert_eq!(
        refused.err().map(|error| error.code()),
        Some(ErrorCode::UnsupportedSchema)
    );
}

#[test]
#[ignore = "helper for regenerating checked-in vector fixtures during development"]
fn print_vector_fixtures_for_bootstrap() {
    println!("--- canonical fixture ---");
    println!("{}", pretty_json(&canonical_vector_fixture()));
    println!("--- hashing fixture ---");
    println!("{}", pretty_json(&hashing_vector_fixture()));
    println!("--- signing fixture ---");
    println!("{}", pretty_json(&signing_vector_fixture()));
    println!("--- capability fixture ---");
    println!("{}", pretty_json(&capability_vector_fixture()));
    println!("--- manifest fixture ---");
    println!("{}", pretty_json(&manifest_vector_fixture()));
}
