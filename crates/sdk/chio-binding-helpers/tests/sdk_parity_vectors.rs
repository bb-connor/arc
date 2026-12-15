//! SDK parity vectors for ML-DSA-87 signing primitives.
//!
//! `spec/vectors/signing/mldsa87-sdk.v1.json` pins what every SDK port must
//! reproduce byte for byte: seed to `pk1.` key and key id, the signing wrapper
//! for a schema and canonical body, deterministic signatures (FIPS 204 with
//! `rnd` fixed to zero, from the KAT signer), verify outcomes, and text forms
//! that must be refused. Production signing is hedged, so no SDK test may pin
//! a production signature; deterministic signatures appear here only.
//!
//! The checked-in file is the source of truth. Regenerate it with
//! `regenerate_sdk_parity_vectors` (ignored) after a deliberate change.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chio_binding_helpers::{
    is_valid_key_id, is_valid_public_key, is_valid_signature, key_id, public_key_from_seed,
    sign_json, signing_input,
};
use chio_core::canonical::CanonicalBytes;
use chio_core::crypto::{
    kat::KatSigner, registered_wrapper_schema_role, verify_wrapped_bytes, PublicKey, RoleSigner,
    Signature, SIGNING_WRAPPER_PREFIX,
};
use chio_test_support::ctx::TestUnwrap;
use chio_test_support::stack::on_big_stack;
use serde_json::{json, Value};
use zeroize::Zeroizing;

const CORPUS: &str = "spec/vectors/signing/mldsa87-sdk.v1.json";

/// Wrapper and signature cases: (case id, schema id, input JSON).
const BODIES: &[(&str, &str, &str)] = &[
    ("receipt_body", "chio.receipt.v1", r#"{"z":1,"a":2}"#),
    (
        "capability_body",
        "chio.capability.v1",
        r#"{"id":"cap-1","scope":{"grants":[]}}"#,
    ),
    (
        "dpop_body",
        "chio.dpop_proof.v1",
        r#"{"nonce":"n-1","htu":"https://a.example/x"}"#,
    ),
];

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .test_unwrap("crate is nested under the repo root")
        .to_path_buf()
}

fn sequence_seed() -> [u8; 32] {
    let mut seed = [0u8; 32];
    for (index, byte) in seed.iter_mut().enumerate() {
        *byte = u8::try_from(index).test_unwrap("sdk parity vector");
    }
    seed
}

fn seeds() -> Vec<(&'static str, [u8; 32])> {
    vec![
        ("seed_sequence", sequence_seed()),
        ("seed_07", [0x07; 32]),
        ("seed_09", [0x09; 32]),
    ]
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn canonical(json: &str) -> CanonicalBytes {
    let value: Value = serde_json::from_str(json).test_unwrap("sdk parity vector");
    CanonicalBytes::from_value(&value).test_unwrap("sdk parity vector")
}

fn verifies(key: &PublicKey, schema_id: &str, canonical_json: &str, signature: &str) -> bool {
    let Ok(signature) = Signature::from_text(signature) else {
        return false;
    };
    verify_wrapped_bytes(key, schema_id, &canonical(canonical_json), &signature).is_ok()
}

/// Flip one bit in the middle of the signature bytes and re-encode, so the
/// text stays well formed and only the signature check can refuse it.
fn flipped(signature: &str) -> String {
    let parsed = Signature::from_text(signature).test_unwrap("sdk parity vector");
    let mut bytes = parsed.as_bytes().to_vec();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 0x01;
    Signature::from_bytes(&bytes)
        .test_unwrap("sdk parity vector")
        .to_text()
}

fn parity_vectors() -> Value {
    let keys: Vec<Value> = seeds()
        .into_iter()
        .map(|(id, seed)| {
            let text = public_key_from_seed(&Zeroizing::new(seed));
            json!({
                "id": id,
                "seed_hex": hex(&seed),
                "public_key": text,
                "key_id": key_id(&text).test_unwrap("sdk parity vector"),
            })
        })
        .collect();

    let wrappers: Vec<Value> = BODIES
        .iter()
        .map(|(id, schema_id, input)| {
            let wrapper = signing_input(schema_id, input).test_unwrap("sdk parity vector");
            json!({
                "id": id,
                "schema_id": schema_id,
                "input_json": input,
                "canonical_json": String::from_utf8(canonical(input).into_vec()).test_unwrap("sdk parity vector"),
                "wrapper_hex": hex(&wrapper),
            })
        })
        .collect();

    let signer_seed = [0x09; 32];
    let other_key = PublicKey::from_text(&public_key_from_seed(&Zeroizing::new([0x07; 32])))
        .test_unwrap("sdk parity vector");
    let mut signatures = Vec::new();
    let mut verify_cases = Vec::new();
    for (id, schema_id, input) in BODIES {
        let role = registered_wrapper_schema_role(schema_id).test_unwrap("schema has one role");
        let signer = RoleSigner::new(role, Arc::new(KatSigner::from_seed(&signer_seed)));
        let signed = sign_json(schema_id, input, &signer).test_unwrap("sdk parity vector");
        let key = PublicKey::from_text(&public_key_from_seed(&Zeroizing::new(signer_seed)))
            .test_unwrap("sdk parity vector");
        signatures.push(json!({
            "id": format!("{id}_deterministic"),
            "seed_hex": hex(&signer_seed),
            "schema_id": schema_id,
            "canonical_json": signed.canonical_json,
            "key_id": signed.key_id,
            "signature": signed.signature,
        }));
        let tampered = signed.canonical_json.replacen('1', "2", 1);
        let other_schema = BODIES
            .iter()
            .map(|(_, other, _)| *other)
            .find(|other| other != schema_id)
            .test_unwrap("sdk parity vector");
        let cases = [
            (
                "valid",
                *schema_id,
                signed.canonical_json.clone(),
                &key,
                signed.signature.clone(),
            ),
            (
                "tampered_body",
                *schema_id,
                tampered,
                &key,
                signed.signature.clone(),
            ),
            (
                "substituted_schema",
                other_schema,
                signed.canonical_json.clone(),
                &key,
                signed.signature.clone(),
            ),
            (
                "other_key",
                *schema_id,
                signed.canonical_json.clone(),
                &other_key,
                signed.signature.clone(),
            ),
            (
                "flipped_signature_bit",
                *schema_id,
                signed.canonical_json.clone(),
                &key,
                flipped(&signed.signature),
            ),
        ];
        for (suffix, schema, body, pinned, signature) in cases {
            verify_cases.push(json!({
                "id": format!("{id}_{suffix}"),
                "schema_id": schema,
                "canonical_json": body,
                "public_key": pinned.to_text(),
                "signature": signature,
                "expected_verify": verifies(pinned, schema, &body, &signature),
            }));
        }
    }

    let key_text = public_key_from_seed(&Zeroizing::new([0x09; 32]));
    let signature_text = signatures[0]["signature"]
        .as_str()
        .test_unwrap("sdk parity vector")
        .to_string();
    let id_text = key_id(&key_text).test_unwrap("sdk parity vector");
    let last_changed = |text: &str| {
        let mut chars: Vec<char> = text.chars().collect();
        let last = chars.len() - 1;
        chars[last] = if chars[last] == 'B' { 'C' } else { 'B' };
        chars.into_iter().collect::<String>()
    };
    let text_cases = vec![
        ("public_key", "valid", key_text.clone()),
        (
            "public_key",
            "upper_label",
            key_text.replacen("pk1.", "PK1.", 1),
        ),
        ("public_key", "leading_space", format!(" {key_text}")),
        ("public_key", "padded", format!("{key_text}=")),
        (
            "public_key",
            "truncated",
            key_text[..key_text.len() - 1].to_string(),
        ),
        ("public_key", "last_char_changed", last_changed(&key_text)),
        (
            "public_key",
            "signature_label",
            key_text.replacen("pk1.", "sig1.", 1),
        ),
        ("signature", "valid", signature_text.clone()),
        (
            "signature",
            "upper_label",
            signature_text.replacen("sig1.", "SIG1.", 1),
        ),
        ("signature", "padded", format!("{signature_text}=")),
        (
            "signature",
            "truncated",
            signature_text[..signature_text.len() - 1].to_string(),
        ),
        (
            "signature",
            "last_char_changed",
            last_changed(&signature_text),
        ),
        ("key_id", "valid", id_text.clone()),
        ("key_id", "upper_hex", id_text.to_uppercase()),
        ("key_id", "prefixed", format!("0x{id_text}")),
        ("key_id", "short", id_text[..63].to_string()),
    ];
    let text_cases: Vec<Value> = text_cases
        .into_iter()
        .map(|(kind, id, text)| {
            let valid = match kind {
                "public_key" => is_valid_public_key(&text),
                "signature" => is_valid_signature(&text),
                _ => is_valid_key_id(&text),
            };
            json!({ "id": format!("{kind}_{id}"), "kind": kind, "text": text, "valid": valid })
        })
        .collect();

    json!({
        "version": 1,
        "generated_by": "crates/sdk/chio-binding-helpers/tests/sdk_parity_vectors.rs",
        "algorithm": "ML-DSA-87",
        "signing_wrapper_prefix_hex": hex(SIGNING_WRAPPER_PREFIX),
        "keys": keys,
        "wrappers": wrappers,
        "deterministic_signatures": signatures,
        "verify_cases": verify_cases,
        "text_cases": text_cases,
    })
}

fn rendered() -> String {
    let value = on_big_stack(parity_vectors);
    format!(
        "{}\n",
        serde_json::to_string_pretty(&value).test_unwrap("sdk parity vector")
    )
}

#[test]
fn sdk_parity_vectors_match_checked_in_json() {
    let path = repo_root().join(CORPUS);
    let expected = fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    assert_eq!(expected, rendered(), "{CORPUS} is out of date");
}

#[test]
#[ignore = "regenerator: rewrite spec/vectors/signing/mldsa87-sdk.v1.json; run with --ignored"]
fn regenerate_sdk_parity_vectors() {
    let path = repo_root().join(CORPUS);
    fs::create_dir_all(path.parent().test_unwrap("sdk parity vector"))
        .test_unwrap("sdk parity vector");
    fs::write(&path, rendered()).test_unwrap("sdk parity vector");
}
