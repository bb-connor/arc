#![allow(
    clippy::clone_on_copy,
    clippy::derivable_impls,
    clippy::enum_variant_names,
    clippy::expect_used,
    clippy::large_enum_variant,
    clippy::unwrap_used
)]

use std::{fs, path::PathBuf};

use chio_core_types::canonical::UntrustedJsonText;
use serde::{de::DeserializeOwned, Serialize};
use serde_json::{json, Value};

#[allow(dead_code)]
#[path = "../src/_generated/chio_wire_v1.rs"]
mod generated;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

const ACTIVE_RESPONSE_SCHEMA: &str = "agent/active-response-governed-intent.schema.json";

/// Raw fixtures whose duplicate key sits inside a `serde_json::Value` member
/// (`action.parameters`, `metadata`). Plain typed serde keeps the last value
/// there, so only the signed-wire decoder rejects them.
const TYPED_SERDE_LAST_WINS: &[&str] = &["receipt-duplicate-parameter"];

/// Decoder input. `Value` has already collapsed duplicate keys last-wins; the
/// text variants hand the original bytes to typed serde or to the signed-wire
/// decoder, which rejects duplicate keys at every depth.
#[derive(Clone, Copy)]
enum Wire<'a> {
    Value(&'a Value),
    Text(&'a str),
    SignedText(&'a str),
}

fn round_trip<T>(instance: Wire<'_>) -> Result<Value, String>
where
    T: DeserializeOwned + Serialize,
{
    let parsed: T = match instance {
        Wire::Value(value) => {
            serde_json::from_value(value.clone()).map_err(|error| error.to_string())?
        }
        Wire::Text(text) => serde_json::from_str(text).map_err(|error| error.to_string())?,
        Wire::SignedText(text) => UntrustedJsonText::new(text)
            .decode_signed()
            .map_err(|error| error.code().to_string())?,
    };
    serde_json::to_value(parsed).map_err(|error| error.to_string())
}

fn generated_instance(schema_file: &str, instance: Value) -> Value {
    if schema_file == ACTIVE_RESPONSE_SCHEMA {
        json!({
            "id": "intent-1",
            "server_id": "chio.control-plane.active-response",
            "tool_name": "execute_response_plan",
            "purpose": "containment",
            "body": { "kind": "active_response_plan", "value": instance }
        })
    } else {
        instance
    }
}

fn parse_generated(schema_file: &str, instance: Wire<'_>) -> Result<Value, String> {
    match schema_file {
        "receipt/record.schema.json" => {
            round_trip::<generated::shared::ChioReceiptRecord>(instance)
        }
        "kernel/caller_dispatch_authorization.schema.json" => round_trip::<
            generated::kernel_caller_dispatch_authorization::ChioSignedCallerDispatchAuthorization,
        >(instance),
        "kernel/caller_delivery_report.schema.json" => round_trip::<
            generated::kernel_caller_delivery_report::ChioSignedCallerDeliveryReport,
        >(instance),
        "result/pending_approval.schema.json" => round_trip::<
            generated::kernel_tool_call_response::ChioKernelMessageToolCallResponseResult,
        >(instance),
        "kernel/execution_nonce.schema.json" => {
            round_trip::<generated::shared::ChioSignedExecutionNonce>(instance)
        }
        "capability/token.schema.json" => {
            round_trip::<generated::shared::ChioCapabilityToken>(instance)
        }
        "capability/aggregate-invocation-budget.schema.json" => {
            round_trip::<generated::shared::ChioAggregateInvocationBudget>(instance)
        }
        "capability/threshold-approval-proposal.schema.json" => {
            round_trip::<generated::shared::ChioThresholdApprovalProposal>(instance)
        }
        "capability/governed-approval-token.schema.json" => {
            round_trip::<generated::shared::ChioGovernedApprovalToken>(instance)
        }
        "agent/active-response-governed-intent.schema.json" => round_trip::<
            generated::agent_tool_call_request::ChioGovernedTransactionIntent,
        >(instance),
        "kernel/combined-capture-metadata.schema.json" => round_trip::<
            generated::kernel_combined_capture_metadata::ChioCombinedAdmissionCaptureMetadata,
        >(instance),
        "capability/supplemental-authorization.schema.json" => round_trip::<
            generated::agent_tool_call_request::ChioOpaqueSupplementalAuthorization,
        >(instance),
        other => panic!("unmapped protocol-primitives fixture schema: {other}"),
    }
}

#[test]
#[ignore = "pq-cutover-wave-8: tests/bindings/fixtures/protocol-primitives-v1.json"]
fn generated_rust_shapes_parse_reject_and_round_trip_shared_fixtures() {
    let corpus: Value = serde_json::from_str(
        &fs::read_to_string(
            repo_root().join("tests/bindings/fixtures/protocol-primitives-v1.json"),
        )
        .expect("protocol-primitives fixture corpus exists"),
    )
    .expect("protocol-primitives fixture corpus parses");

    for case in corpus["cases"]
        .as_array()
        .expect("fixture cases are an array")
    {
        let schema_file = case["schema_file"]
            .as_str()
            .expect("fixture schema_file is a string");
        let instance = generated_instance(schema_file, case["instance"].clone());
        let result = parse_generated(schema_file, Wire::Value(&instance));
        let valid = case["valid"].as_bool().expect("fixture valid is a boolean");
        assert_eq!(
            result.is_ok(),
            valid,
            "generated Rust fixture result mismatch for {}",
            case["name"].as_str().expect("fixture name is a string")
        );
        if valid {
            assert_eq!(
                chio_core_types::canonical_json_bytes(&result.expect("valid fixture parsed"))
                    .expect("round trip canonicalizes"),
                chio_core_types::canonical_json_bytes(&instance).expect("fixture canonicalizes"),
                "generated Rust round trip changed canonical bytes for {}",
                case["name"].as_str().expect("fixture name is a string")
            );
        }
    }

    let raw_cases = corpus["raw_cases"]
        .as_array()
        .expect("raw fixture cases are an array");
    assert!(!raw_cases.is_empty(), "raw fixture cases exist");
    for case in raw_cases {
        let name = case["name"].as_str().expect("raw fixture name is a string");
        let schema_file = case["schema_file"]
            .as_str()
            .expect("raw fixture schema_file is a string");
        let text = case["instance_text"]
            .as_str()
            .expect("raw fixture instance_text is a string");
        assert_eq!(
            case["valid"],
            json!(false),
            "raw fixture {name} must reject"
        );
        assert_ne!(
            schema_file, ACTIVE_RESPONSE_SCHEMA,
            "raw fixture {name} cannot be wrapped as a generated intent"
        );
        let collapsed: Value = serde_json::from_str(text).expect("raw fixture text is JSON");
        assert!(
            parse_generated(schema_file, Wire::Value(&collapsed)).is_ok(),
            "raw fixture {name} must be valid once duplicate keys collapse last-wins"
        );
        assert!(
            parse_generated(schema_file, Wire::SignedText(text)).is_err(),
            "signed-wire decoder accepted duplicate keys in raw fixture {name}"
        );
        match (
            parse_generated(schema_file, Wire::Text(text)),
            TYPED_SERDE_LAST_WINS.contains(&name),
        ) {
            (Err(_), false) | (Ok(_), true) => {}
            (Ok(_), false) => panic!("typed serde accepted duplicate keys in raw fixture {name}"),
            (Err(error), true) => panic!(
                "typed serde now rejects raw fixture {name} ({error}); remove it from TYPED_SERDE_LAST_WINS"
            ),
        }
    }
}

mod receipt_fixture {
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

    /// A receipt signed by the corpus kernel key (seed 7) with `origin`.
    /// Signing is hedged, so every call yields a different signature.
    fn signed_receipt(origin: ToolOrigin) -> Value {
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
            tool_origin: origin,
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
            signer: kernel.public_key().id(),
            subject: None,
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
        receipt
    }

    /// `valid` with its signed origin replaced by `origin`.
    fn with_origin(valid: &Value, origin: Value) -> Value {
        let mut receipt = valid.clone();
        receipt["tool_origin"] = origin;
        receipt
    }

    fn indented(value: &impl Serialize) -> String {
        let rendered = serde_json::to_string_pretty(value).unwrap();
        format!("    {}", rendered.replace('\n', "\n    "))
    }

    /// Every receipt case derives from `valid`, the one signed internal-origin
    /// receipt, so the raw cases collapse to exactly the valid instance.
    fn receipt_cases(valid: &Value) -> Vec<Case> {
        let mut unknown_field = valid.clone();
        unknown_field["unsigned_extension"] = json!(true);
        vec![
            Case {
                name: "receipt-internal-origin",
                schema_file: RECEIPT_SCHEMA_FILE,
                valid: true,
                instance: valid.clone(),
            },
            Case {
                name: "receipt-unknown-origin",
                schema_file: RECEIPT_SCHEMA_FILE,
                valid: false,
                instance: with_origin(valid, json!("untrusted_future_origin")),
            },
            Case {
                name: "receipt-null-origin",
                schema_file: RECEIPT_SCHEMA_FILE,
                valid: false,
                instance: with_origin(valid, Value::Null),
            },
            Case {
                name: "receipt-unknown-field",
                schema_file: RECEIPT_SCHEMA_FILE,
                valid: false,
                instance: unknown_field,
            },
        ]
    }

    fn raw_receipt_cases(valid: &Value) -> Vec<RawCase> {
        let text = serde_json::to_string(valid).unwrap();
        let duplicate_id = format!(
            "{{\"id\":\"{}\",{}",
            "0".repeat(64),
            text.strip_prefix('{').unwrap()
        );
        let honest_parameters =
            r#""parameters":{"mode":"read","path":"/workspace/docs/roadmap.md"}"#;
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
        let valid = signed_receipt(ToolOrigin::ChioInternal);
        let receipts: Vec<String> = receipt_cases(&valid).iter().map(indented).collect();
        let raws: Vec<String> = raw_receipt_cases(&valid).iter().map(indented).collect();
        format!(
            "{{\n  \"cases\": [\n{},\n{}{}{}\n  ]\n}}\n",
            receipts.join(",\n"),
            &committed[start..end],
            RAW_CASES_OPEN,
            raws.join(",\n"),
        )
    }

    /// Replace every `sig1.` signature with a fixed token. Hedged signing
    /// makes signature bytes differ between runs; everything else must not.
    pub fn without_signatures(text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(at) = rest.find("sig1.") {
            out.push_str(&rest[..at]);
            out.push_str("sig1.SIGNATURE");
            let tail = &rest[at + "sig1.".len()..];
            let end = tail
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
                .unwrap_or(tail.len());
            rest = &tail[end..];
        }
        out.push_str(rest);
        out
    }

    /// The committed valid receipt case verifies under `pinned`.
    pub fn committed_receipt_verifies(
        committed: &str,
        pinned: &chio_core_types::PublicKey,
    ) -> bool {
        let corpus: Value = serde_json::from_str(committed).unwrap();
        let valid = corpus["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["name"] == "receipt-internal-origin")
            .unwrap();
        serde_json::from_value::<ChioReceipt>(valid["instance"].clone())
            .unwrap()
            .verify_signature(pinned)
            .unwrap()
    }
}

fn corpus_path() -> PathBuf {
    repo_root().join("tests/bindings/fixtures/protocol-primitives-v1.json")
}

#[test]
#[ignore = "pq-cutover-wave-8: tests/bindings/fixtures/protocol-primitives-v1.json"]
fn protocol_primitives_receipt_cases_are_current() {
    let path = corpus_path();
    let committed = fs::read_to_string(&path).unwrap();
    assert_eq!(
        receipt_fixture::without_signatures(&committed),
        receipt_fixture::without_signatures(&receipt_fixture::render(&committed)),
        "fixture {} is out of date",
        path.display()
    );
    let pinned = chio_core_types::Keypair::from_seed(&[7; 32]).public_key();
    assert!(receipt_fixture::committed_receipt_verifies(
        &committed, &pinned
    ));
}

#[test]
#[ignore = "regenerator: rewrite the receipt cases of tests/bindings/fixtures/protocol-primitives-v1.json from the receipt builder; run with --ignored"]
fn regenerate_protocol_primitives_receipt_cases() {
    let path = corpus_path();
    let committed = fs::read_to_string(&path).unwrap();
    fs::write(&path, receipt_fixture::render(&committed)).unwrap();
}

/// Signature members in the schema-shape cases after the receipt cases are
/// placeholders. Under every registered wrapper id and every public key the
/// instance names, a verifier refuses each one.
#[test]
#[ignore = "pq-cutover-wave-8: tests/bindings/fixtures/protocol-primitives-v1.json"]
fn placeholder_case_signatures_are_refused() {
    use chio_core_types::signed_artifact::KNOWN_SIGNED_ARTIFACT_SCHEMAS;
    use chio_core_types::{verify_wrapped, PublicKey, Signature};

    fn keys(value: &Value, found: &mut Vec<PublicKey>) {
        match value {
            Value::String(text) if text.starts_with("pk1.") => {
                if let Ok(key) = PublicKey::from_text(text) {
                    found.push(key);
                }
            }
            Value::Array(items) => items.iter().for_each(|item| keys(item, found)),
            Value::Object(members) => members.values().for_each(|item| keys(item, found)),
            _ => {}
        }
    }

    let corpus: Value = serde_json::from_str(&fs::read_to_string(corpus_path()).unwrap()).unwrap();
    let mut refused = 0;
    for case in corpus["cases"].as_array().unwrap() {
        if case["schema_file"] == "receipt/record.schema.json" {
            continue;
        }
        let Some(mut signed) = case["instance"].as_object().cloned() else {
            continue;
        };
        let Some(Value::String(signature)) = signed.remove("signature") else {
            continue;
        };
        let Ok(signature) = Signature::from_text(&signature) else {
            continue;
        };
        let mut candidates = Vec::new();
        keys(&Value::Object(signed.clone()), &mut candidates);
        for key in &candidates {
            for schema_id in KNOWN_SIGNED_ARTIFACT_SCHEMAS {
                assert!(
                    verify_wrapped(key, schema_id, &signed, &signature).is_err(),
                    "{} placeholder signature verifies under {schema_id}",
                    case["name"]
                );
            }
        }
        refused += 1;
    }
    assert!(refused > 0);
}

#[path = "support/active_response_keys.rs"]
mod active_response_keys;

#[test]
fn active_response_generated_executor_matches_native() {
    let corpus: Value =
        serde_json::from_str(&fs::read_to_string(corpus_path()).expect("read protocol fixtures"))
            .expect("parse protocol fixtures");
    let cases = corpus["cases"].as_array().expect("cases");
    let base = cases
        .iter()
        .find(|case| case["name"] == "active-response-intent")
        .expect("active response positive")["instance"]
        .clone();
    let parse = |body: &Value| {
        let wrapped = generated_instance(ACTIVE_RESPONSE_SCHEMA, body.clone());
        parse_generated(ACTIVE_RESPONSE_SCHEMA, Wire::Value(&wrapped))
    };
    let roundtrip = parse(&base).expect("generated active response accepts canonical key");
    assert_eq!(roundtrip["body"]["value"], base);
    let text = base["executor_subject"].as_str().expect("executor key");
    let native = chio_core_types::PublicKey::from_text(text).expect("native executor key");
    assert_eq!(native.to_text(), text);
    let mut nonstring = base.clone();
    nonstring["ordered_effects"] = json!([7]);
    assert!(parse(&nonstring).is_err());
    for (name, malformed) in active_response_keys::malformed_keys(text) {
        assert!(
            chio_core_types::PublicKey::from_text(&malformed).is_err(),
            "native accepted {name}"
        );
        let mut body = base.clone();
        body["executor_subject"] = json!(malformed);
        assert!(parse(&body).is_err(), "generated accepted {name}");
    }
}
