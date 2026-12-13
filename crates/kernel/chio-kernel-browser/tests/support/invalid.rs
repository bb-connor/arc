use std::{format, string::String, vec, vec::Vec};

/// Retired wire member, used only in rejection tests.
pub const CALLER_ID: &str = "agent_id";

pub fn malformed_keys(valid: &str) -> Vec<String> {
    let mut unicode = String::from(valid);
    unicode.replace_range(4..6, "é");
    let mut nul = String::from(valid);
    nul.replace_range(4..5, "\0");
    vec![
        String::from("pk1.short"),
        valid.replacen("pk1.", "sig.", 1),
        valid.replacen("pk1.", "PK1.", 1),
        "a".repeat(64),
        format!(" {valid}"),
        format!("{valid}="),
        unicode,
        nul,
    ]
}
