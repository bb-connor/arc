//! The committed root-authority examples pin Ed25519 hex keys and hex
//! signatures until the schema freeze regenerates them. These helpers rewrite
//! only for decoding tests. Each legacy public key seeds a deterministic
//! ML-DSA-87 key. Presentation tokens carry its id, while public-key fields
//! carry its full text. Legacy signatures become well-formed zero signatures.
#![allow(dead_code)]

use chio_core_types::{
    capability::token::CHIO_CAPABILITY_SCHEMA, root_authority::CHIO_CAPABILITY_PRESENTATION_SCHEMA,
    Keypair, PublicKey, SIGNATURE_TEXT_LEN,
};
use serde_json::Value;

/// Members that hold a public key, a list of keys or a map of keys.
const KEY_MEMBERS: &[&str] = &[
    "checkpoint_keys",
    "exchange_key",
    "exchange_keys",
    "kernel_key",
    "kernel_keys",
    "kernels",
    "pep_keys",
    "policy_key",
    "revoker_key",
    "root_policy_keys",
];

fn is_lower_hex(text: &str, len: usize) -> bool {
    text.len() == len
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn pq_key(hex_key: &str) -> PublicKey {
    let mut seed = [0_u8; 32];
    for (index, byte) in seed.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex_key[2 * index..2 * index + 2], 16).unwrap();
    }
    Keypair::from_seed(&seed).public_key()
}

/// A well-formed `sig1.` text over 4,627 zero bytes.
pub fn zero_signature() -> String {
    format!("sig1.{}", "A".repeat(SIGNATURE_TEXT_LEN - "sig1.".len()))
}

fn rewrite_keys(value: &mut Value) {
    match value {
        Value::String(text) if is_lower_hex(text, 64) => {
            *value = Value::String(pq_key(text).to_text())
        }
        Value::Array(items) => items.iter_mut().for_each(rewrite_keys),
        Value::Object(members) => members.values_mut().for_each(rewrite_keys),
        _ => {}
    }
}

fn rewrite_capability_ids(token: &mut Value) {
    // KeyIds also have 64 hex digits. The original signature distinguishes
    // an unconverted example from a previously adapted token.
    if token.get("schema").and_then(Value::as_str) != Some(CHIO_CAPABILITY_SCHEMA)
        || !token
            .get("signature")
            .and_then(Value::as_str)
            .is_some_and(|s| is_lower_hex(s, 128))
    {
        return;
    }
    for field in ["issuer", "subject"] {
        if let Some(Value::String(text)) = token.get_mut(field) {
            if is_lower_hex(text, 64) {
                *text = pq_key(text).id().to_hex();
            }
        }
    }
}

/// Adapt the known legacy fields of a root-authority example.
pub fn with_pq_keys(value: &mut Value) {
    if value.get("schema").and_then(Value::as_str) == Some(CHIO_CAPABILITY_PRESENTATION_SCHEMA) {
        if let Some(leaf) = value.get_mut("leaf") {
            rewrite_capability_ids(leaf);
        }
        if let Some(Value::Array(ancestors)) = value.get_mut("ancestors") {
            ancestors.iter_mut().for_each(rewrite_capability_ids);
        }
    }
    rewrite_public_keys_and_signatures(value);
}

fn rewrite_public_keys_and_signatures(value: &mut Value) {
    match value {
        Value::Object(members) => {
            for (name, member) in members.iter_mut() {
                if KEY_MEMBERS.contains(&name.as_str()) {
                    rewrite_keys(member);
                } else if name == "signature" {
                    if let Value::String(text) = member {
                        if is_lower_hex(text, 128) {
                            *member = Value::String(zero_signature());
                        }
                    }
                }
                rewrite_public_keys_and_signatures(member);
            }
        }
        Value::Array(items) => items
            .iter_mut()
            .for_each(rewrite_public_keys_and_signatures),
        _ => {}
    }
}
