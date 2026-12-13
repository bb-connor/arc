#![cfg(target_arch = "wasm32")]
#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Node-compatible wasm coverage of pinned receipt verification.
use chio_core_types::crypto::{Keypair, PublicKey};
use chio_kernel_browser::wasm::{sign_receipt, PortableKernel};
use serde_json::{json, Value};
use wasm_bindgen::JsValue;
use wasm_bindgen_test::wasm_bindgen_test;

#[path = "support/receipt.rs"]
mod receipt;

const VECTORS: &str = include_str!("../../../../tests/bindings/vectors/receipt/v1.json");

fn fixture_envelope_for(id: &str) -> String {
    let corpus: Value = serde_json::from_str(VECTORS).unwrap();
    let case = corpus["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .unwrap();
    case["receipt"].to_string()
}

// Independent test pin used by the chio-binding-helpers receipt generator.
fn fixture_pin() -> PublicKey {
    Keypair::from_seed(&[7; 32]).public_key()
}

fn kernel(signer: &PublicKey) -> PortableKernel {
    let config = json!({
        "capability_issuers": [Keypair::from_seed(&[20;32]).public_key().to_text()],
        "receipt_signers": [signer.to_text()],
        "proof_replay_authority": {
            "destination_store_uuid": "12a40249-af54-4264-af69-b3dcb16ef244",
            "dpop_authority_id": "receipt-tests", "expectation_id": "node",
            "proof_ttl_secs": 300, "max_clock_skew_secs": 30
        }
    });
    PortableKernel::new(&config.to_string()).unwrap()
}

fn value(js: JsValue) -> Value {
    serde_wasm_bindgen::from_value(js).unwrap()
}

#[wasm_bindgen_test]
fn verify_receipt_allow_fixture_passes_with_pinned_signer() {
    let signer = fixture_pin();
    let result = value(
        kernel(&signer)
            .verify_receipt(&fixture_envelope_for("allow_receipt"))
            .unwrap(),
    );
    assert_eq!(result["verification"], "signature_verified");
    assert_eq!(result["signer_key_id"], signer.id().to_hex());
    assert_eq!(result["authorized"], true);
}

#[wasm_bindgen_test]
fn verify_receipt_rejects_untrusted_signer_when_pinned() {
    let other = Keypair::from_seed(&[18; 32]).public_key();
    let error = kernel(&other)
        .verify_receipt(&fixture_envelope_for("allow_receipt"))
        .unwrap_err();
    assert_eq!(value(error)["code"], "receipt_signer_untrusted");
}

#[wasm_bindgen_test]
fn verify_receipt_tampered_signature_fixture_marks_invalid() {
    let text = fixture_envelope_for("tampered_receipt_signature");
    assert_eq!(
        value(kernel(&fixture_pin()).verify_receipt(&text).unwrap_err())["code"],
        "receipt_signature_invalid"
    );
}

#[wasm_bindgen_test]
fn verify_receipt_rejects_malformed_envelope() {
    let error = kernel(&fixture_pin())
        .verify_receipt("not a receipt")
        .unwrap_err();
    assert_eq!(value(error)["code"], "invalid_receipt_envelope");
}

#[wasm_bindgen_test]
fn freshly_signed_receipt_requires_the_configured_role_pin() {
    let input =
        json!({"body": receipt::signable_body().unwrap(), "canonical_content": receipt::CONTENT});
    let result = value(sign_receipt(&input.to_string(), &mut [7; 32]).unwrap());
    let text = result["receipt_json"].as_str().unwrap();
    let trusted = kernel(&fixture_pin());
    let checked = value(trusted.verify_receipt(text).unwrap());
    assert_eq!(checked["verification"], "signature_verified");
    assert_eq!(checked["authorized"], true);
    let altered = text.replacen("\"tool_name\":\"echo\"", "\"tool_name\":\"ech0\"", 1);
    assert_ne!(text, altered);
    assert_eq!(
        value(trusted.verify_receipt(&altered).unwrap_err())["code"],
        "receipt_signature_invalid"
    );
    drop(trusted);
    let other = kernel(&Keypair::from_seed(&[18; 32]).public_key());
    assert_eq!(
        value(other.verify_receipt(text).unwrap_err())["code"],
        "receipt_signer_untrusted"
    );
}
