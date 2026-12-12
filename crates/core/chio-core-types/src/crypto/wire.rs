//! Text forms of keys and signatures, and the hex seed form.
//!
//! `pk1.` and `sig1.` followed by unpadded base64url. Decoding checks, in
//! this order: the total length against the suite constant (before any
//! decoding), the label, the alphabet, and that unused trailing bits are
//! zero. There is no other accepted spelling.

use alloc::string::{String, ToString};

use super::base64url;
use super::suite::{
    PUBLIC_KEY_LABEL, PUBLIC_KEY_LEN, PUBLIC_KEY_TEXT_LEN, SIGNATURE_LABEL, SIGNATURE_LEN,
    SIGNATURE_TEXT_LEN,
};
use crate::error::{Error, Result};

pub(super) fn decode_public_key_text(text: &str) -> Result<[u8; PUBLIC_KEY_LEN]> {
    let invalid = |reason: &str| Error::InvalidPublicKey(reason.to_string());
    if text.len() != PUBLIC_KEY_TEXT_LEN {
        return Err(invalid("public key text has the wrong length"));
    }
    let Some(encoded) = text.strip_prefix(PUBLIC_KEY_LABEL) else {
        return Err(invalid("public key text must start with pk1."));
    };
    let mut bytes = [0u8; PUBLIC_KEY_LEN];
    base64url::decode_exact(encoded, &mut bytes)
        .map_err(|_| invalid("public key text is not canonical base64url"))?;
    Ok(bytes)
}

pub(super) fn decode_signature_text(text: &str) -> Result<[u8; SIGNATURE_LEN]> {
    let invalid = |reason: &str| Error::InvalidSignature(reason.to_string());
    if text.len() != SIGNATURE_TEXT_LEN {
        return Err(invalid("signature text has the wrong length"));
    }
    let Some(encoded) = text.strip_prefix(SIGNATURE_LABEL) else {
        return Err(invalid("signature text must start with sig1."));
    };
    let mut bytes = [0u8; SIGNATURE_LEN];
    base64url::decode_exact(encoded, &mut bytes)
        .map_err(|_| invalid("signature text is not canonical base64url"))?;
    Ok(bytes)
}

pub(super) fn labelled_text(label: &str, bytes: &[u8], text_len: usize) -> String {
    let mut text = String::with_capacity(text_len);
    text.push_str(label);
    base64url::encode_into(bytes, &mut text);
    text
}

/// A 32-byte seed in hex, with an optional `0x` prefix.
pub(super) fn seed_from_hex(wire: &str) -> Result<[u8; 32]> {
    let wire = wire.strip_prefix("0x").unwrap_or(wire);
    if wire.len() > 64 {
        return Err(Error::InvalidSignature(
            "crypto hex input exceeds its encoded size limit".into(),
        ));
    }
    if wire.bytes().any(|byte| !byte.is_ascii_hexdigit()) {
        return Err(Error::InvalidHex(
            "crypto hex input contains non-hex characters".into(),
        ));
    }
    if wire.len() != 64 {
        return Err(Error::InvalidSignature(
            "crypto hex input has an incorrect encoded length".into(),
        ));
    }
    let mut bytes = [0u8; 32];
    hex::decode_to_slice(wire, &mut bytes).map_err(|error| Error::InvalidHex(error.to_string()))?;
    Ok(bytes)
}
