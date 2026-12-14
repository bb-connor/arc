//! `KeyId`: the 32-byte name of a public key.
//!
//! ```text
//! KeyId = SHA-256("chio.key-id.v1\0" || kind constant || key bytes)
//! ```
//!
//! The kind constant separates key types that could share a byte length; it
//! is private to this module, and the Rust type of a key decides which one
//! applies. There is no kind byte in any binary or text form.

use alloc::string::String;

use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

use super::suite::{PUBLIC_KEY_LEN, SEAL_PUBLIC_KEY_LEN};

/// Domain tag that opens every key-id preimage.
const KEY_ID_DOMAIN: &[u8] = b"chio.key-id.v1\0";

/// Kind constant of an ML-DSA-87 signing public key (`pk1.` text).
const PUBLIC_KEY_KIND: &[u8] = b"pk1\0";

/// Kind constant of an SLH-DSA-SHA2-256s seal public key (`rpk1.` text). A
/// seal key and a signing key never share an id, even over equal bytes.
const SEAL_PUBLIC_KEY_KIND: &[u8] = b"rpk1\0";

/// Length of a key id in lowercase hex.
const KEY_ID_HEX_LEN: usize = 64;

/// The SHA-256 name of a public key; 64 lowercase hex characters in text.
///
/// # Why 32 bytes is enough
///
/// An honest key holder needs only second-preimage resistance: no one can
/// find another key with the same id as an existing key, which SHA-256
/// gives at about 2^256 work. Collision resistance (about 2^128) matters
/// only to a key owner who builds two keys with one id on purpose, and that
/// owner gains nothing: ML-DSA hashes the full public key into the message
/// representative (FIPS 204 section 3.1, `tr = H(pk)`), so a signature made
/// under one of the two keys does not verify under the other. Equality of
/// [`super::PublicKey`] values rests on this id, and therefore on SHA-256
/// collision resistance.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KeyId([u8; 32]);

impl KeyId {
    /// Wrap 32 bytes that already are a key id.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The 32 id bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Parse exactly 64 characters of `[0-9a-f]`. No `0x`, no upper case,
    /// no whitespace.
    pub fn from_hex(text: &str) -> Result<Self> {
        if text.len() != KEY_ID_HEX_LEN {
            return Err(Error::InvalidKeyId(alloc::format!(
                "expected {KEY_ID_HEX_LEN} lowercase hex characters, got {}",
                text.len()
            )));
        }
        if !text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(Error::InvalidKeyId("key id must be lowercase hex".into()));
        }
        let mut bytes = [0u8; 32];
        hex::decode_to_slice(text, &mut bytes)
            .map_err(|error| Error::InvalidKeyId(alloc::string::ToString::to_string(&error)))?;
        Ok(Self(bytes))
    }

    /// 64 lowercase hex characters.
    #[must_use]
    pub fn to_hex(&self) -> String {
        super::encoding::lower_hex(&self.0)
    }
}

impl core::fmt::Debug for KeyId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "KeyId({})", self.to_hex())
    }
}

impl core::fmt::Display for KeyId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl serde::Serialize for KeyId {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> core::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> serde::Deserialize<'de> for KeyId {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> core::result::Result<Self, D::Error> {
        crate::wire_text::deserialize(
            deserializer,
            "a 64-character lowercase hex key id",
            Self::from_hex,
        )
    }
}

/// The id of an ML-DSA-87 public key.
pub(crate) fn of_public_key(bytes: &[u8; PUBLIC_KEY_LEN]) -> KeyId {
    let mut hasher = Sha256::new();
    hasher.update(KEY_ID_DOMAIN);
    hasher.update(PUBLIC_KEY_KIND);
    hasher.update(bytes);
    KeyId(hasher.finalize().into())
}

/// The id of an SLH-DSA-SHA2-256s seal public key.
pub(crate) fn of_seal_public_key(bytes: &[u8; SEAL_PUBLIC_KEY_LEN]) -> KeyId {
    let mut hasher = Sha256::new();
    hasher.update(KEY_ID_DOMAIN);
    hasher.update(SEAL_PUBLIC_KEY_KIND);
    hasher.update(bytes);
    KeyId(hasher.finalize().into())
}
