use chio_core_types::crypto::SigningWrapper;
use chio_core_types::{canonical_json_bytes, CanonicalBytes, Keypair};
use chio_decoy::{SignedWatermarkEnvelope, WatermarkPayload, MAX_IJSON_INTEGER};
use chio_test_support::prelude::*;
use serde::Serialize;

pub(super) const WATERMARK_ENVELOPE_SCHEMA: &str = "chio.signed-watermark-envelope.v1";

const SIGNING_KEY_SEED_HEX: &str =
    "0909090909090909090909090909090909090909090909090909090909090909";

#[derive(Serialize)]
struct GeneratedVectors {
    schema: &'static str,
    signing_key_seed_hex: &'static str,
    cases: Vec<GeneratedVector>,
}

#[derive(Serialize)]
struct GeneratedVector {
    id: &'static str,
    description: &'static str,
    payload: WatermarkPayload,
    canonical_payload_json: String,
    signing_message_hex: String,
    encoded_payload: String,
    public_key_hex: String,
    signature_hex: String,
    envelope: SignedWatermarkEnvelope,
    canonical_envelope_json: String,
    token: String,
}

fn max_safe_sequence_payload() -> WatermarkPayload {
    serde_json::from_value(serde_json::json!({
        "tenant_id": "tenant-alpha",
        "application_id": "app-support",
        "session_id": "session-2026-07-13-001",
        "source_receipt_id": "receipt-000042",
        "tool_id": "tool.crm.lookup",
        "sequence": MAX_IJSON_INTEGER,
        "issued_at_unix_ms": 1_783_951_200_000_u64,
        "expires_at_unix_ms": 1_783_954_800_000_u64,
        "marker_ref": "wm-marker-7f3c2a",
        "key_id": "wm-key-2026-07",
        "encoding": "base64_url_canonical_json"
    }))
    .test_expect("typed watermark payload")
}

pub(super) fn generated_positive_vectors() -> String {
    let payload = max_safe_sequence_payload();
    let keypair =
        Keypair::from_seed_hex(SIGNING_KEY_SEED_HEX).test_expect("valid fixed Ed25519 seed");
    let canonical_payload = canonical_json_bytes(&payload).test_expect("canonical payload");
    let wrapper_body = CanonicalBytes::from_serializable(&payload).test_expect("wrapper body");
    let wrapper = SigningWrapper::new(WATERMARK_ENVELOPE_SCHEMA, &wrapper_body)
        .test_expect("registered watermark schema id");
    let signature = keypair
        .sign_wrapped(WATERMARK_ENVELOPE_SCHEMA, &wrapper_body)
        .test_expect("sign watermark wrapper");
    let encoded_payload =
        SignedWatermarkEnvelope::encode_payload(&payload).test_expect("encode watermark payload");
    let envelope = SignedWatermarkEnvelope {
        schema: WATERMARK_ENVELOPE_SCHEMA.to_string(),
        payload: payload.clone(),
        encoded_payload: encoded_payload.clone(),
        signature: signature.clone(),
    };
    let document = GeneratedVectors {
        schema: "chio.signed-watermark-vectors.v1",
        signing_key_seed_hex: SIGNING_KEY_SEED_HEX,
        cases: vec![GeneratedVector {
            id: "max_safe_sequence",
            description: "A signed watermark at the I-JSON safe-integer boundary pins every canonical and cryptographic byte surface.",
            canonical_payload_json: String::from_utf8(canonical_payload)
                .test_expect("canonical payload is UTF-8"),
            signing_message_hex: hex::encode(wrapper.as_bytes()),
            encoded_payload,
            public_key_hex: keypair.public_key().to_hex(),
            signature_hex: signature.to_hex(),
            canonical_envelope_json: String::from_utf8(
                canonical_json_bytes(&envelope).test_expect("canonical envelope"),
            )
            .test_expect("canonical envelope is UTF-8"),
            token: envelope.encode_token().test_expect("encode watermark token"),
            envelope,
            payload,
        }],
    };
    let mut text = serde_json::to_string_pretty(&document).test_expect("serialize vectors");
    text.push('\n');
    text
}
