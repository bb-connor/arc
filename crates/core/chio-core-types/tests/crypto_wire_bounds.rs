//! Untrusted key and signature text must have exactly one accepted spelling,
//! and its size is checked before any decoding.

use chio_core_types::crypto::ExemptFormat;
use chio_core_types::{
    Hash, Keypair, PublicKey, Signature, PUBLIC_KEY_LEN, PUBLIC_KEY_TEXT_LEN, SIGNATURE_LEN,
    SIGNATURE_TEXT_LEN,
};
use serde::Deserialize;

type TestResult = Result<(), Box<dyn std::error::Error>>;

// Test decoding alone. Signature verification has its own role-pinned tests.
#[test]
fn export_envelope_and_body_require_named_fields() -> TestResult {
    use chio_core_types::receipt::lineage::SignedExportEnvelope;
    use serde_json::json;
    #[derive(Debug, PartialEq, Eq, serde::Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        value: u32,
    }
    type Export = SignedExportEnvelope<Body>;
    let (key, signature) = fixture()?;
    let signer = key.id();
    let good = json!({"body": {"value": 9}, "signer": signer, "signature": signature});
    let record: Export = serde_json::from_value(good.clone())?;
    assert_eq!(record.body.value, 9);
    assert_eq!(serde_json::to_value(&record)?, good);
    for invalid in [
        json!([{"value": 9}, signer, signature]),
        json!({"body": [9], "signer": signer, "signature": signature}),
        json!({"body": {"value": 9}, "signer": signer, "signature": signature, "signerKey": key}),
        json!({"body": {"value": 9, "extra": 0}, "signer": signer, "signature": signature}),
    ] {
        assert!(serde_json::from_slice::<Export>(&serde_json::to_vec(&invalid)?).is_err());
        assert!(serde_json::from_value::<Export>(invalid).is_err());
    }
    let signature = serde_json::to_string(&signature)?;
    let signer = serde_json::to_string(&signer)?;
    for duplicate in [
        format!(
            r#"{{"body":{{"value":9}},"signer":{signer},"signer":{signer},"signature":{signature}}}"#
        ),
        format!(r#"{{"body":{{"value":9,"value":9}},"signer":{signer},"signature":{signature}}}"#),
    ] {
        assert!(serde_json::from_str::<Export>(&duplicate).is_err());
    }
    Ok(())
}

const JWS: &[u8] = b"aGVhZGVy.cGF5bG9hZA";
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn fixture() -> Result<(PublicKey, Signature), Box<dyn std::error::Error>> {
    let signer = Keypair::from_seed(&[7; 32]);
    let signature = signer.sign_exempt(ExemptFormat::JwsSigningInput, JWS)?;
    Ok((signer.public_key(), signature))
}

fn key_error(text: &str) -> String {
    match PublicKey::from_text(text) {
        Err(chio_core_types::Error::InvalidPublicKey(reason)) => reason,
        Err(other) => panic!("{text:.40}: expected InvalidPublicKey, got {other:?}"),
        Ok(_) => panic!("{text:.40}: expected a refusal, text decoded"),
    }
}

fn signature_error(text: &str) -> String {
    match Signature::from_text(text) {
        Err(chio_core_types::Error::InvalidSignature(reason)) => reason,
        Err(other) => panic!("{text:.40}: expected InvalidSignature, got {other:?}"),
        Ok(_) => panic!("{text:.40}: expected a refusal, text decoded"),
    }
}

/// Replace the character at `index` (ASCII text only).
fn with_char_at(text: &str, index: usize, replacement: char) -> String {
    let mut chars: Vec<char> = text.chars().collect();
    chars[index] = replacement;
    chars.into_iter().collect()
}

#[test]
fn oversized_text_is_refused_before_decoding() {
    // Characters outside the alphabet would be an alphabet error if decoding
    // ran; the length error proves the size check comes first.
    let oversized = "\u{0}".repeat(100_000);
    assert_eq!(
        key_error(&oversized),
        "public key text has the wrong length"
    );
    assert_eq!(
        signature_error(&oversized),
        "signature text has the wrong length"
    );
    for len in [
        0,
        PUBLIC_KEY_TEXT_LEN - 1,
        PUBLIC_KEY_TEXT_LEN + 1,
        SIGNATURE_TEXT_LEN,
    ] {
        let text = format!("pk1.{}", "!".repeat(len.saturating_sub(4)));
        if text.len() != PUBLIC_KEY_TEXT_LEN {
            assert_eq!(key_error(&text), "public key text has the wrong length");
        }
    }
    for len in [
        0,
        SIGNATURE_TEXT_LEN - 1,
        SIGNATURE_TEXT_LEN + 1,
        PUBLIC_KEY_TEXT_LEN,
    ] {
        let text = format!("sig1.{}", "!".repeat(len.saturating_sub(5)));
        if text.len() != SIGNATURE_TEXT_LEN {
            assert_eq!(
                signature_error(&text),
                "signature text has the wrong length"
            );
        }
    }
    // A JSON string of the wrong size is refused the same way.
    let json = format!("\"{oversized}\"");
    assert!(serde_json::from_str::<PublicKey>(&json).is_err());
    assert!(serde_json::from_str::<Signature>(&json).is_err());
}

// A legacy envelope could put another key or signature inside a prefix.
// The text readers must reject the entire input at the size boundary, even
// when a valid current value occurs inside thousands of such prefixes.
fn deeply_nested_text(inner: &str) -> String {
    format!(
        "{}{inner}{}",
        "hybrid:".repeat(20_000),
        ":00".repeat(20_000)
    )
}

#[test]
fn deeply_nested_key_wire_returns_an_error_without_crashing() -> TestResult {
    let (key, _) = fixture()?;
    assert_eq!(
        key_error(&deeply_nested_text(&key.to_text())),
        KEY_TEXT_REASONS[0]
    );
    Ok(())
}

#[test]
fn deeply_nested_signature_wire_returns_an_error_without_crashing() -> TestResult {
    let (_, signature) = fixture()?;
    assert_eq!(
        signature_error(&deeply_nested_text(&signature.to_text())),
        SIGNATURE_TEXT_REASONS[0]
    );
    Ok(())
}

#[test]
fn deeply_nested_key_json_returns_an_error_without_crashing() -> TestResult {
    let (key, _) = fixture()?;
    let json = serde_json::to_string(&deeply_nested_text(&key.to_text()))?;
    let err = serde_json::from_str::<PublicKey>(&json)
        .err()
        .ok_or("accepted a nested key")?;
    assert!(err
        .to_string()
        .starts_with("invalid public key: public key text has the wrong length"));
    Ok(())
}

#[test]
fn deeply_nested_signature_json_returns_an_error_without_crashing() -> TestResult {
    let (_, signature) = fixture()?;
    let json = serde_json::to_string(&deeply_nested_text(&signature.to_text()))?;
    let err = serde_json::from_str::<Signature>(&json)
        .err()
        .ok_or("accepted a nested signature")?;
    assert!(err
        .to_string()
        .starts_with("invalid signature: signature text has the wrong length"));
    Ok(())
}

#[test]
fn wrong_length_precedes_wrong_label() -> TestResult {
    fn check(
        valid: &str,
        label: &str,
        len: usize,
        reject: fn(&str) -> String,
        [length_error, label_error, alphabet_error]: [&str; 3],
    ) {
        assert_eq!(valid.len(), len);
        assert!(valid.starts_with(label));
        let wrong_label = with_char_at(valid, 0, 'X');
        assert_eq!(reject(&wrong_label), label_error);

        // A forbidden first payload byte would fail decoding immediately.
        // The label error must win at the exact length, and length must
        // win over both other faults one byte to either side.
        let both = with_char_at(&wrong_label, label.len(), '!');
        assert_eq!(reject(&both[..len - 1]), length_error);
        assert_eq!(reject(&format!("{both}A")), length_error);
        assert_eq!(reject(&both), label_error);
        assert_eq!(
            reject(&with_char_at(valid, label.len(), '!')),
            alphabet_error
        );

        // One two-byte code point in place of one ASCII character keeps
        // the character count exact but makes the wire one byte too long.
        let wide = with_char_at(&wrong_label, label.len(), '\u{e9}');
        assert_eq!(wide.chars().count(), len);
        assert_eq!(wide.len(), len + 1);
        assert_eq!(reject(&wide), length_error);
        assert_eq!(reject(&wide[..len]), label_error);
        let exact = sized_text(label, "\u{e9}", len);
        assert_eq!(exact.len(), len);
        assert_eq!(exact.chars().count(), len - 1);
        assert_eq!(reject(&exact), alphabet_error);
    }

    let (key, signature) = fixture()?;
    let key_text = key.to_text();
    let signature_text = signature.to_text();
    assert_eq!(PublicKey::from_text(&key_text)?, key);
    assert_eq!(Signature::from_text(&signature_text)?, signature);
    check(
        &key_text,
        "pk1.",
        PUBLIC_KEY_TEXT_LEN,
        key_error,
        KEY_TEXT_REASONS,
    );
    check(
        &signature_text,
        "sig1.",
        SIGNATURE_TEXT_LEN,
        signature_error,
        SIGNATURE_TEXT_REASONS,
    );
    Ok(())
}

#[test]
fn wrong_label_padding_whitespace_and_case_are_refused() -> TestResult {
    let (key, signature) = fixture()?;
    let key_text = key.to_text();
    let signature_text = signature.to_text();
    assert_eq!(key_text.len(), PUBLIC_KEY_TEXT_LEN);
    assert_eq!(signature_text.len(), SIGNATURE_TEXT_LEN);

    let bad_label = "public key text must start with pk1.";
    let bad_body = "public key text is not canonical base64url";
    let wrong_length = "public key text has the wrong length";
    for (text, expected) in [
        (key_text.replacen("pk1.", "PK1.", 1), bad_label),
        (key_text.replacen("pk1.", "pk2.", 1), bad_label),
        (key_text.replacen("pk1.", "pk1:", 1), bad_label),
        (key_text.to_uppercase(), bad_label),
        (
            with_char_at(&key_text, PUBLIC_KEY_TEXT_LEN - 1, '='),
            bad_body,
        ),
        (with_char_at(&key_text, 100, ' '), bad_body),
        (with_char_at(&key_text, 100, '\n'), bad_body),
        (with_char_at(&key_text, 100, '+'), bad_body),
        (with_char_at(&key_text, 100, '/'), bad_body),
        (format!("{key_text}="), wrong_length),
        (format!(" {key_text}"), wrong_length),
        (format!("{key_text}\n"), wrong_length),
        (key_text.replacen("pk1.", "", 1), wrong_length),
    ] {
        assert_eq!(key_error(&text), expected);
    }

    let bad_label = "signature text must start with sig1.";
    let bad_body = "signature text is not canonical base64url";
    let wrong_length = "signature text has the wrong length";
    for (text, expected) in [
        (signature_text.replacen("sig1.", "SIG1.", 1), bad_label),
        (signature_text.replacen("sig1.", "sig2.", 1), bad_label),
        (signature_text.to_uppercase(), bad_label),
        (
            with_char_at(&signature_text, SIGNATURE_TEXT_LEN - 1, '='),
            bad_body,
        ),
        (with_char_at(&signature_text, 200, ' '), bad_body),
        (with_char_at(&signature_text, 200, '+'), bad_body),
        (format!("{signature_text}=="), wrong_length),
        (format!("{signature_text} "), wrong_length),
    ] {
        assert_eq!(signature_error(&text), expected);
    }

    // A key's text is not a signature's text, and the other way round.
    assert!(Signature::from_text(&key_text).is_err());
    assert!(PublicKey::from_text(&signature_text).is_err());
    Ok(())
}

#[test]
fn nonzero_trailing_bits_are_refused() -> TestResult {
    // 4,627 bytes leave one byte after the last full group: two characters,
    // the second carrying four unused bits that must be zero.
    assert_eq!(SIGNATURE_LEN % 3, 1);
    let (_, signature) = fixture()?;
    let text = signature.to_text();
    let last = text.as_bytes()[SIGNATURE_TEXT_LEN - 1];
    let value = ALPHABET
        .iter()
        .position(|candidate| *candidate == last)
        .ok_or("last character is outside the alphabet")?;
    assert_eq!(value & 0x0f, 0, "the encoder writes zero trailing bits");
    for unused in 1..16 {
        let tampered = with_char_at(
            &text,
            SIGNATURE_TEXT_LEN - 1,
            char::from(ALPHABET[value | unused]),
        );
        assert_eq!(
            signature_error(&tampered),
            "signature text is not canonical base64url"
        );
    }
    Ok(())
}

#[test]
fn hex_and_legacy_prefixed_forms_are_refused() -> TestResult {
    let (key, signature) = fixture()?;
    let key_hex = hex::encode(key.as_bytes());
    let signature_hex = hex::encode(signature.as_bytes());
    for text in [
        "00".repeat(32),
        format!("0x{}", "00".repeat(32)),
        format!("ed25519:{}", "00".repeat(32)),
        format!("p256:04{}", "00".repeat(64)),
        format!("p384:04{}", "00".repeat(96)),
        format!(
            "hybrid:{}:{}:ed25519+mldsa65",
            "00".repeat(32),
            "00".repeat(1952)
        ),
        key_hex.clone(),
        format!("0x{key_hex}"),
    ] {
        assert!(PublicKey::from_text(&text).is_err(), "{text:.40}");
        assert!(serde_json::from_value::<PublicKey>(serde_json::json!(text)).is_err());
    }
    for text in [
        "00".repeat(64),
        format!("0x{}", "00".repeat(64)),
        format!("p256:30{}", "00".repeat(70)),
        format!("p384:30{}", "00".repeat(102)),
        format!(
            "hybrid:{}:{}:ed25519+mldsa65",
            "00".repeat(64),
            "00".repeat(3309)
        ),
        signature_hex.clone(),
        format!("0x{signature_hex}"),
    ] {
        assert!(Signature::from_text(&text).is_err(), "{text:.40}");
        assert!(serde_json::from_value::<Signature>(serde_json::json!(text)).is_err());
    }
    Ok(())
}

/// The refusal reasons the text decoders give. Any other error, or a panic,
/// is a bug in the decoder.
const KEY_TEXT_REASONS: [&str; 3] = [
    "public key text has the wrong length",
    "public key text must start with pk1.",
    "public key text is not canonical base64url",
];
const SIGNATURE_TEXT_REASONS: [&str; 3] = [
    "signature text has the wrong length",
    "signature text must start with sig1.",
    "signature text is not canonical base64url",
];

/// What the key and signature text decoders, and their serde paths, make of
/// `text`: `Ok(())` when every path refused it with a text-decoding error,
/// `Err` with a description otherwise. A panic propagates and fails the test.
fn text_refusal(text: &str) -> Result<(), String> {
    let json = serde_json::to_string(text).map_err(|error| error.to_string())?;
    match PublicKey::from_text(text) {
        Err(chio_core_types::Error::InvalidPublicKey(reason))
            if KEY_TEXT_REASONS.contains(&reason.as_str()) =>
        {
            let error = serde_json::from_str::<PublicKey>(&json)
                .err()
                .ok_or("serde decoded a key from_text refused")?;
            if !error
                .to_string()
                .starts_with(&format!("invalid public key: {reason}"))
            {
                return Err(format!("serde key error is not a text refusal: {error}"));
            }
        }
        Err(other) => return Err(format!("key: not a text-decoding refusal: {other:?}")),
        Ok(_) => return Err("key: text decoded".to_string()),
    }
    match Signature::from_text(text) {
        Err(chio_core_types::Error::InvalidSignature(reason))
            if SIGNATURE_TEXT_REASONS.contains(&reason.as_str()) =>
        {
            let error = serde_json::from_str::<Signature>(&json)
                .err()
                .ok_or("serde decoded a signature from_text refused")?;
            if !error
                .to_string()
                .starts_with(&format!("invalid signature: {reason}"))
            {
                return Err(format!(
                    "serde signature error is not a text refusal: {error}"
                ));
            }
        }
        Err(other) => return Err(format!("signature: not a text-decoding refusal: {other:?}")),
        Ok(_) => return Err("signature: text decoded".to_string()),
    }
    Ok(())
}

/// `label` followed by `body`, then cut back to a character boundary or
/// padded with `A` until it is exactly `len` bytes long.
fn sized_text(label: &str, body: &str, len: usize) -> String {
    let mut text = format!("{label}{body}");
    while text.len() > len {
        text.pop();
    }
    while text.len() < len {
        text.push('A');
    }
    text
}

#[test]
fn malformed_text_is_refused_without_panicking() -> TestResult {
    let mut cases = Vec::new();
    for (label, len) in [("pk1.", PUBLIC_KEY_TEXT_LEN), ("sig1.", SIGNATURE_TEXT_LEN)] {
        let body = len - label.len();
        // Multi-byte characters at the exact byte length: the character
        // count is one, two or three short of the byte count.
        cases.push(format!("{label}{}\u{e9}", "A".repeat(body - 2)));
        cases.push(format!("{label}{}\u{fffd}", "A".repeat(body - 3)));
        cases.push(format!("{label}{}\u{1f4a5}", "A".repeat(body - 4)));
        cases.push(format!("{label}\u{e9}{}", "A".repeat(body - 2)));
        cases.push(format!("{label}{}", "\u{1f4a5}".repeat(body / 4)) + &"A".repeat(body % 4));
        // NUL and the replacement character inside an otherwise valid body.
        cases.push(format!(
            "{label}{}\u{0}{}",
            "A".repeat(10),
            "A".repeat(body - 11)
        ));
        cases.push(format!(
            "{label}{}\u{fffd}{}",
            "A".repeat(10),
            "A".repeat(body - 13)
        ));
        // Non-ASCII in the label, and a multi-byte character straddling the
        // label boundary, both at the exact length.
        let non_ascii_label = label.replacen('1', "\u{b9}", 1);
        cases.push(sized_text(&non_ascii_label, "", len));
        cases.push(sized_text(&label[..label.len() - 1], "\u{e9}", len));
        cases.push(sized_text("\u{1f4a5}", "", len));
    }
    for text in &cases {
        text_refusal(text).map_err(|reason| format!("{text:.40}: {reason}"))?;
    }
    Ok(())
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(256))]

    #[test]
    fn arbitrary_text_is_refused_without_panicking(
        text in proptest::prelude::any::<String>(),
    ) {
        if let Err(reason) = text_refusal(&text) {
            proptest::prop_assert!(false, "{:.40}: {}", text, reason);
        }
    }

    #[test]
    fn arbitrary_text_at_the_exact_lengths_never_panics(
        label in proptest::sample::select(vec!["", "pk1.", "sig1.", "pk1", "sig1"]),
        body in proptest::prelude::any::<String>(),
    ) {
        for len in [PUBLIC_KEY_TEXT_LEN, SIGNATURE_TEXT_LEN] {
            let text = sized_text(label, &body, len);
            // Text that is entirely canonical base64url behind the right
            // label is a real encoding; it must decode and re-encode to
            // itself. Everything else must be refused as text.
            if let Ok(key) = PublicKey::from_text(&text) {
                proptest::prop_assert_eq!(key.to_text(), text.clone());
            } else if let Ok(signature) = Signature::from_text(&text) {
                proptest::prop_assert_eq!(signature.to_text(), text.clone());
            } else if let Err(reason) = text_refusal(&text) {
                proptest::prop_assert!(false, "{:.40}: {}", text, reason);
            }
        }
    }
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]

    #[test]
    fn text_round_trips_for_keys_and_signatures(
        key_bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), PUBLIC_KEY_LEN),
        signature_bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), SIGNATURE_LEN),
    ) {
        let key = PublicKey::from_bytes(&key_bytes).map_err(|error| {
            proptest::test_runner::TestCaseError::fail(error.to_string())
        })?;
        let key_text = key.to_text();
        proptest::prop_assert_eq!(key_text.len(), PUBLIC_KEY_TEXT_LEN);
        proptest::prop_assert!(key_text.starts_with("pk1."));
        let decoded = PublicKey::from_text(&key_text).ok();
        proptest::prop_assert_eq!(decoded.as_ref().map(PublicKey::as_bytes), Some(key.as_bytes()));
        proptest::prop_assert_eq!(decoded.map(|decoded| decoded.id()), Some(key.id()));

        let signature = Signature::from_bytes(&signature_bytes).map_err(|error| {
            proptest::test_runner::TestCaseError::fail(error.to_string())
        })?;
        let signature_text = signature.to_text();
        proptest::prop_assert_eq!(signature_text.len(), SIGNATURE_TEXT_LEN);
        proptest::prop_assert!(signature_text.starts_with("sig1."));
        proptest::prop_assert_eq!(Signature::from_text(&signature_text).ok(), Some(signature));
    }
}

struct BorrowedStringOnly<'a>(&'a str);

impl<'de> serde::Deserializer<'de> for BorrowedStringOnly<'de> {
    type Error = serde::de::value::Error;

    fn deserialize_str<V: serde::de::Visitor<'de>>(
        self,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        visitor.visit_borrowed_str(self.0)
    }

    fn deserialize_any<V: serde::de::Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
        Err(serde::de::Error::custom(
            "owned or non-string input was requested",
        ))
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 u8 u16 u32 u64 f32 f64 char string bytes byte_buf
        option unit unit_struct newtype_struct seq tuple tuple_struct map struct
        enum identifier ignored_any
    }
}

#[test]
fn hash_wire_size_is_checked_before_hex_decoding() {
    assert!(matches!(
        Hash::from_hex(&"g".repeat(100_000)),
        Err(chio_core_types::Error::InvalidHashLength { .. }),
    ));
    for length in [0, 31, 33] {
        assert!(matches!(
            Hash::from_hex(&"00".repeat(length)),
            Err(chio_core_types::Error::InvalidHashLength { expected: 32, actual })
                if actual == length,
        ));
    }
    for wire in ["0".to_string(), "g".repeat(64)] {
        assert!(matches!(
            Hash::from_hex(&wire),
            Err(chio_core_types::Error::InvalidHex(_)),
        ));
    }
}

#[test]
fn hash_serde_borrows_input_and_preserves_prefixed_wire_format() -> TestResult {
    let hash = chio_core_types::sha256(b"hash wire contract");
    assert_eq!(
        Hash::deserialize(BorrowedStringOnly(&hash.to_hex_prefixed()))?,
        hash
    );
    assert_eq!(Hash::deserialize(BorrowedStringOnly(&hash.to_hex()))?, hash);
    assert_eq!(Hash::from_hex(&hash.to_hex().to_uppercase())?, hash);
    assert_eq!(
        serde_json::to_string(&hash)?,
        format!("\"{}\"", hash.to_hex_prefixed())
    );
    assert_eq!(
        serde_json::from_value::<Hash>(serde_json::json!(hash.to_hex_prefixed()))?,
        hash
    );
    Ok(())
}

#[test]
fn serde_accepts_borrowed_and_owned_strings_without_requesting_a_copy() -> TestResult {
    let (key, signature) = fixture()?;
    assert_eq!(
        PublicKey::deserialize(BorrowedStringOnly(&key.to_text()))?,
        key
    );
    assert_eq!(
        Signature::deserialize(BorrowedStringOnly(&signature.to_text()))?,
        signature
    );
    assert_eq!(
        serde_json::from_value::<PublicKey>(serde_json::json!(key.to_text()))?,
        key
    );
    assert_eq!(
        serde_json::from_value::<Signature>(serde_json::json!(signature.to_text()))?,
        signature,
    );
    assert_eq!(
        serde_json::to_string(&key)?,
        format!("\"{}\"", key.to_text())
    );
    assert_eq!(
        serde_json::to_string(&signature)?,
        format!("\"{}\"", signature.to_text())
    );
    // Escaped JSON strings use the deserializer's scratch buffer rather than
    // borrowing the original input. They must retain the same key semantics.
    let escaped = key
        .to_text()
        .bytes()
        .map(|byte| format!("\\u{byte:04x}"))
        .collect::<String>();
    assert_eq!(
        serde_json::from_str::<PublicKey>(&format!("\"{escaped}\""))?,
        key
    );
    for (json, found) in [
        ("null", "invalid type: null"),
        ("1", "invalid type: integer `1`"),
        ("[]", "invalid type: sequence"),
        ("{}", "invalid type: map"),
        ("true", "invalid type: boolean `true`"),
    ] {
        for (error, expected) in [
            (
                serde_json::from_str::<PublicKey>(json).err(),
                "expected a pk1. public key",
            ),
            (
                serde_json::from_str::<Signature>(json).err(),
                "expected a sig1. signature",
            ),
        ] {
            let message = error.map(|error| error.to_string());
            assert!(
                message
                    .as_deref()
                    .is_some_and(|message| message.contains(found) && message.contains(expected)),
                "{json}: {message:?}",
            );
        }
    }
    Ok(())
}
