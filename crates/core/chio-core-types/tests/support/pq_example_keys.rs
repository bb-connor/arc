//! The committed root-authority examples pin Ed25519 hex keys and hex
//! signatures until the schema freeze regenerates them. These helpers rewrite
//! them in place so the rest of each example is still exercised: every
//! 64-hex key becomes the ML-DSA-87 key whose seed is those 32 bytes (equal
//! keys stay equal, distinct keys stay distinct), and every 128-hex signature
//! becomes a well-formed all-zero `sig1.` text.
#![allow(dead_code)]

use chio_core_types::{Keypair, SIGNATURE_TEXT_LEN};
use serde_json::Value;

/// Members that hold a public key, a list of keys or a map of keys.
const KEY_MEMBERS: &[&str] = &[
    "checkpoint_keys",
    "exchange_key",
    "exchange_keys",
    "issuer",
    "kernel_key",
    "kernel_keys",
    "pep_keys",
    "policy_key",
    "revoker_key",
    "root_policy_keys",
    "subject",
];

fn is_lower_hex(text: &str, len: usize) -> bool {
    text.len() == len
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn pq_key(hex_key: &str) -> Value {
    let mut seed = [0_u8; 32];
    for (index, byte) in seed.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex_key[2 * index..2 * index + 2], 16).unwrap();
    }
    Value::String(Keypair::from_seed(&seed).public_key().to_text())
}

/// A well-formed `sig1.` text over 4,627 zero bytes.
pub fn zero_signature() -> String {
    format!("sig1.{}", "A".repeat(SIGNATURE_TEXT_LEN - "sig1.".len()))
}

fn rewrite_keys(value: &mut Value) {
    match value {
        Value::String(text) if is_lower_hex(text, 64) => *value = pq_key(text),
        Value::Array(items) => items.iter_mut().for_each(rewrite_keys),
        Value::Object(members) => members.values_mut().for_each(rewrite_keys),
        _ => {}
    }
}

/// Rewrite every hex key and hex signature in `value` to its PQ text form.
pub fn with_pq_keys(value: &mut Value) {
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
                with_pq_keys(member);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(with_pq_keys),
        _ => {}
    }
}
