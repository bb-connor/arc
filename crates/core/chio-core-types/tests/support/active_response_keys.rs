//! Invalid executor key texts shared by native, JSON Schema and generated tests.
pub(super) fn malformed_keys(text: &str) -> [(&'static str, String); 9] {
    let payload = text.strip_prefix("pk1.").expect("public key label");
    let short = text
        .get(..chio_core_types::PUBLIC_KEY_TEXT_LEN - 1)
        .expect("ASCII key without last byte");
    [
        ("legacy hex", "c".repeat(64)),
        ("wrong label", format!("pk2.{payload}")),
        ("short", short.to_owned()),
        ("long", format!("{text}A")),
        ("standard base64 alphabet", format!("{short}+")),
        ("padding", format!("{short}=")),
        ("trailing newline", format!("{text}\n")),
        ("final byte replaced by newline", format!("{short}\n")),
        ("non-ASCII", format!("{short}é")),
    ]
}
