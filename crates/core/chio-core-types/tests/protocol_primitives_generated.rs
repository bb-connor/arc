#![allow(
    clippy::clone_on_copy,
    clippy::derivable_impls,
    clippy::enum_variant_names,
    clippy::expect_used,
    clippy::large_enum_variant,
    clippy::unwrap_used
)]

use std::fs;

use chio_core_types::canonical::UntrustedJsonText;
use serde::{de::DeserializeOwned, Serialize};
use serde_json::{json, Value};

#[allow(dead_code)]
#[path = "../src/_generated/chio_wire_v1.rs"]
mod generated;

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
fn generated_rust_shapes_parse_reject_and_round_trip_shared_fixtures() {
    let corpus: Value = serde_json::from_str(
        &fs::read_to_string(receipt_fixture::corpus_path())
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

#[path = "protocol_primitives_generated/receipt_fixture.rs"]
mod receipt_fixture;

#[test]
fn protocol_primitives_receipt_cases_are_current() {
    let path = receipt_fixture::corpus_path();
    let committed = fs::read_to_string(&path).unwrap();
    assert_eq!(
        committed,
        receipt_fixture::render(&committed),
        "fixture {} is out of date",
        path.display()
    );
    assert!(receipt_fixture::reference_receipt_verifies());
}

/// Signature members in the schema-shape cases after the receipt cases are
/// placeholders. Under every registered wrapper id and every Ed25519 key the
/// instance names, a verifier refuses each one.
#[test]
fn placeholder_case_signatures_are_refused() {
    use chio_core_types::signed_artifact::KNOWN_SIGNED_ARTIFACT_SCHEMAS;
    use chio_core_types::{verify_wrapped, PublicKey, Signature};

    fn keys(value: &Value, found: &mut Vec<PublicKey>) {
        match value {
            Value::String(text) if text.len() == 64 => {
                if let Ok(key) = PublicKey::from_hex(text) {
                    found.push(key);
                }
            }
            Value::Array(items) => items.iter().for_each(|item| keys(item, found)),
            Value::Object(members) => members.values().for_each(|item| keys(item, found)),
            _ => {}
        }
    }

    let corpus: Value =
        serde_json::from_str(&fs::read_to_string(receipt_fixture::corpus_path()).unwrap()).unwrap();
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
        let Ok(signature) = Signature::from_hex(&signature) else {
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
