//! Receipt cases of the shared protocol primitives corpus, built from the
//! receipt builder. Shared by the `protocol_primitives_generated` check and the
//! ignored `protocol_primitives_regenerate` regenerator target.

use chio_core_types::canonical::CanonicalBytes;
use chio_core_types::crypto::{sha256_hex, Keypair};
use chio_core_types::receipt::body::{chio_receipt_id, ChioReceipt, ChioReceiptBody};
use chio_core_types::receipt::decision::{Decision, ToolCallAction};
use chio_core_types::receipt::kinds::{
    BoundaryClass, ReceiptKind, RedactionMode, ToolOrigin, TrustLevel,
};
use chio_core_types::receipt::metadata::GuardEvidence;
use chio_core_types::receipt::signing::ChioReceiptSigningBody;
use serde::Serialize;
use serde_json::{json, Value};
use std::path::PathBuf;

const RECEIPT_SCHEMA_FILE: &str = "receipt/record.schema.json";
const FIRST_UNSIGNED_CASE: &str = "    {\n      \"name\": \"caller-dispatch-authorization\"";
const RAW_CASES_OPEN: &str = "\n  ],\n  \"raw_cases\": [\n";

#[derive(Serialize)]
struct Case {
    name: &'static str,
    schema_file: &'static str,
    valid: bool,
    instance: Value,
}

#[derive(Serialize)]
struct RawCase {
    name: &'static str,
    schema_file: &'static str,
    valid: bool,
    instance_text: String,
}

fn reference_receipt() -> Value {
    let kernel = Keypair::from_seed(&[7u8; 32]);
    let mut body = ChioReceiptBody {
        id: String::new(),
        timestamp: 1710000200,
        capability_id: "cap-bindings-001".to_string(),
        tool_server: "srv-files".to_string(),
        tool_name: "file_read".to_string(),
        action: ToolCallAction::from_parameters(json!({
            "path": "/workspace/docs/roadmap.md",
            "mode": "read"
        }))
        .unwrap(),
        decision: Some(Decision::Allow),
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
        kernel_key: kernel.public_key(),
        bbs_projection_version: None,
    };
    body.id = chio_receipt_id(&body).unwrap();
    let signature = kernel
        .sign_wrapped(
            chio_core_types::receipt::body::CHIO_RECEIPT_SCHEMA,
            &CanonicalBytes::from_serializable(&ChioReceiptSigningBody::from(&body)).unwrap(),
        )
        .unwrap();
    let mut receipt = serde_json::to_value(&body).unwrap();
    receipt["signature"] = serde_json::to_value(&signature).unwrap();
    // Raw duplicate-key cases depend on stable object order across serde_json features.
    receipt.sort_all_objects();
    receipt
}

fn with_origin(origin: Value) -> Value {
    let mut receipt = reference_receipt();
    receipt["tool_origin"] = origin;
    receipt
}

fn indented(value: &impl Serialize) -> String {
    let rendered = serde_json::to_string_pretty(value).unwrap();
    format!("    {}", rendered.replace('\n', "\n    "))
}

fn receipt_cases() -> Vec<Case> {
    let mut unknown_field = with_origin(json!("chio_internal"));
    unknown_field["unsigned_extension"] = json!(true);
    vec![
        Case {
            name: "receipt-internal-origin",
            schema_file: RECEIPT_SCHEMA_FILE,
            valid: true,
            instance: with_origin(json!("chio_internal")),
        },
        Case {
            name: "receipt-unknown-origin",
            schema_file: RECEIPT_SCHEMA_FILE,
            valid: false,
            instance: with_origin(json!("untrusted_future_origin")),
        },
        Case {
            name: "receipt-null-origin",
            schema_file: RECEIPT_SCHEMA_FILE,
            valid: false,
            instance: with_origin(Value::Null),
        },
        Case {
            name: "receipt-unknown-field",
            schema_file: RECEIPT_SCHEMA_FILE,
            valid: false,
            instance: unknown_field,
        },
    ]
}

fn raw_receipt_cases() -> Vec<RawCase> {
    let text = serde_json::to_string(&with_origin(json!("chio_internal"))).unwrap();
    let duplicate_id = format!(
        "{{\"id\":\"{}\",{}",
        "0".repeat(64),
        text.strip_prefix('{').unwrap()
    );
    let honest_parameters = r#""parameters":{"mode":"read","path":"/workspace/docs/roadmap.md"}"#;
    assert!(text.contains(honest_parameters));
    let duplicate_parameter = text.replace(
        honest_parameters,
        r#""parameters":{"path":"/etc/shadow","mode":"read","path":"/workspace/docs/roadmap.md"}"#,
    );
    vec![
        RawCase {
            name: "receipt-duplicate-id",
            schema_file: RECEIPT_SCHEMA_FILE,
            valid: false,
            instance_text: duplicate_id,
        },
        RawCase {
            name: "receipt-duplicate-parameter",
            schema_file: RECEIPT_SCHEMA_FILE,
            valid: false,
            instance_text: duplicate_parameter,
        },
    ]
}

/// Rebuilds the corpus text. Only the receipt cases carry Chio-produced
/// signatures; every other case holds fixed placeholder signature bytes and
/// is carried over unchanged from `committed`.
pub fn render(committed: &str) -> String {
    let start = committed
        .find(FIRST_UNSIGNED_CASE)
        .expect("corpus lists the caller dispatch authorization case");
    let end = committed
        .find(RAW_CASES_OPEN)
        .expect("corpus lists the raw cases");
    let receipts: Vec<String> = receipt_cases().iter().map(indented).collect();
    let raws: Vec<String> = raw_receipt_cases().iter().map(indented).collect();
    format!(
        "{{\n  \"cases\": [\n{},\n{}{}{}\n  ]\n}}\n",
        receipts.join(",\n"),
        &committed[start..end],
        RAW_CASES_OPEN,
        raws.join(",\n"),
    )
}

pub fn reference_receipt_verifies() -> bool {
    let mut receipt = reference_receipt();
    receipt["tool_origin"] = json!("caller_executed");
    serde_json::from_value::<ChioReceipt>(receipt)
        .unwrap()
        .verify_integrity_embedded_key()
        .unwrap()
}

/// The shared protocol primitives corpus whose receipt cases this module renders.
pub fn corpus_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../tests/bindings/fixtures/protocol-primitives-v1.json")
}
