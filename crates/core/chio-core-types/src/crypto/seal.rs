//! Verify-only SLH-DSA-SHA2-256s seals (FIPS 205).
//!
//! A seal is SLH-DSA-SHA2-256s, pure, with an empty context, over the
//! 152-byte [`SigningWrapper`] of the sealed subject. Seals are made on the
//! sealing host by OpenSSL; this crate only verifies them. There is no seal
//! keypair, no seal signing function and no [`super::Signer`] for a seal key.
//!
//! A [`SealPublicKey`] is a different type from [`super::PublicKey`] and its
//! [`KeyId`] uses a different kind constant, so a seal key never resolves
//! where a signing key is expected, and the reverse.
//!
//! Text forms are `rpk1.` and `rsig1.` followed by unpadded base64url, and
//! they decode under the same rules as `pk1.` and `sig1.`: the total length
//! first, then the label, the alphabet, and zero unused trailing bits.

use alloc::string::{String, ToString};
use alloc::vec;

use serde::{Deserialize, Serialize};
use slh_dsa::{Sha2_256s, Signature as SlhSignature, VerifyingKey as SlhVerifyingKey};

use super::suite::{
    SEAL_PUBLIC_KEY_LABEL, SEAL_PUBLIC_KEY_LEN, SEAL_PUBLIC_KEY_TEXT_LEN, SEAL_SIGNATURE_LABEL,
    SEAL_SIGNATURE_LEN, SEAL_SIGNATURE_TEXT_LEN,
};
use super::{base64url, key_id, wire, KeyId, Shared, SigningWrapper};
use crate::canonical::CanonicalBytes;
use crate::error::{Error, Result};

/// An SLH-DSA-SHA2-256s public key and its [`KeyId`].
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SealPublicKey {
    bytes: [u8; SEAL_PUBLIC_KEY_LEN],
    id: KeyId,
}

impl SealPublicKey {
    /// Exactly [`SEAL_PUBLIC_KEY_LEN`] bytes; the id is computed from them.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let array: [u8; SEAL_PUBLIC_KEY_LEN] = bytes.try_into().map_err(|_| {
            Error::InvalidPublicKey(alloc::format!(
                "expected a {SEAL_PUBLIC_KEY_LEN}-byte SLH-DSA-SHA2-256s public key, got {} bytes",
                bytes.len()
            ))
        })?;
        Ok(Self::from_array(array))
    }

    fn from_array(bytes: [u8; SEAL_PUBLIC_KEY_LEN]) -> Self {
        Self {
            id: key_id::of_seal_public_key(&bytes),
            bytes,
        }
    }

    /// The encoded key: `PK.seed || PK.root`.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; SEAL_PUBLIC_KEY_LEN] {
        &self.bytes
    }

    /// The key's id, under the seal kind constant.
    #[must_use]
    pub fn id(&self) -> KeyId {
        self.id
    }

    /// Parse `rpk1.` text. Refuses every other spelling.
    pub fn from_text(text: &str) -> Result<Self> {
        let invalid = |reason: &str| Error::InvalidPublicKey(reason.to_string());
        if text.len() != SEAL_PUBLIC_KEY_TEXT_LEN {
            return Err(invalid("seal public key text has the wrong length"));
        }
        let Some(encoded) = text.strip_prefix(SEAL_PUBLIC_KEY_LABEL) else {
            return Err(invalid("seal public key text must start with rpk1."));
        };
        let mut bytes = [0u8; SEAL_PUBLIC_KEY_LEN];
        base64url::decode_exact(encoded, &mut bytes)
            .map_err(|_| invalid("seal public key text is not canonical base64url"))?;
        Ok(Self::from_array(bytes))
    }

    /// `rpk1.` followed by unpadded base64url.
    #[must_use]
    pub fn to_text(&self) -> String {
        wire::labelled_text(
            SEAL_PUBLIC_KEY_LABEL,
            self.as_bytes(),
            SEAL_PUBLIC_KEY_TEXT_LEN,
        )
    }
}

impl core::fmt::Debug for SealPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SealPublicKey({})", self.id.to_hex())
    }
}

impl core::fmt::Display for SealPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.to_text())
    }
}

impl Serialize for SealPublicKey {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> core::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_text())
    }
}

impl<'de> Deserialize<'de> for SealPublicKey {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> core::result::Result<Self, D::Error> {
        crate::wire_text::deserialize(deserializer, "an rpk1. seal public key", Self::from_text)
    }
}

/// An SLH-DSA-SHA2-256s seal: 29,792 bytes, shared on clone.
#[derive(Clone, PartialEq, Eq)]
pub struct SealSignature {
    bytes: Shared<[u8]>,
}

impl SealSignature {
    /// Exactly [`SEAL_SIGNATURE_LEN`] bytes. Validity is the verifier's
    /// question.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != SEAL_SIGNATURE_LEN {
            return Err(Error::InvalidSignature(alloc::format!(
                "expected a {SEAL_SIGNATURE_LEN}-byte SLH-DSA-SHA2-256s seal, got {} bytes",
                bytes.len()
            )));
        }
        Ok(Self {
            bytes: Shared::from(bytes),
        })
    }

    /// The encoded seal, [`SEAL_SIGNATURE_LEN`] bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Parse `rsig1.` text. Refuses every other spelling.
    pub fn from_text(text: &str) -> Result<Self> {
        let invalid = |reason: &str| Error::InvalidSignature(reason.to_string());
        if text.len() != SEAL_SIGNATURE_TEXT_LEN {
            return Err(invalid("seal text has the wrong length"));
        }
        let Some(encoded) = text.strip_prefix(SEAL_SIGNATURE_LABEL) else {
            return Err(invalid("seal text must start with rsig1."));
        };
        let mut bytes = vec![0u8; SEAL_SIGNATURE_LEN];
        base64url::decode_exact(encoded, &mut bytes)
            .map_err(|_| invalid("seal text is not canonical base64url"))?;
        Ok(Self {
            bytes: Shared::from(bytes),
        })
    }

    /// `rsig1.` followed by unpadded base64url.
    #[must_use]
    pub fn to_text(&self) -> String {
        wire::labelled_text(
            SEAL_SIGNATURE_LABEL,
            self.as_bytes(),
            SEAL_SIGNATURE_TEXT_LEN,
        )
    }
}

impl core::fmt::Debug for SealSignature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "SealSignature(sha256:{})",
            super::sha256_hex(self.as_bytes())
        )
    }
}

impl Serialize for SealSignature {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> core::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_text())
    }
}

impl<'de> Deserialize<'de> for SealSignature {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> core::result::Result<Self, D::Error> {
        crate::wire_text::deserialize(deserializer, "an rsig1. seal", Self::from_text)
    }
}

/// Verify `seal` over `wrapper` under the pinned seal key: SLH-DSA-SHA2-256s,
/// pure, with an empty context. A sealer calls this on every seal before it
/// releases it; a verifier calls it on every seal it accepts.
///
/// Only a [`SealSignature`] is a seal. An ML-DSA [`super::Signature`] does
/// not type-check here:
///
/// ```compile_fail,E0308
/// use chio_core_types::crypto::{verify_seal, SealPublicKey, Signature, SigningWrapper};
///
/// fn check(pinned: &SealPublicKey, wrapper: &SigningWrapper, signature: &Signature) {
///     let _ = verify_seal(pinned, wrapper, signature);
/// }
/// ```
pub fn verify_seal(
    pinned: &SealPublicKey,
    wrapper: &SigningWrapper,
    seal: &SealSignature,
) -> Result<()> {
    let key = SlhVerifyingKey::<Sha2_256s>::try_from(pinned.as_bytes().as_slice())
        .map_err(|_| Error::InvalidPublicKey("seal public key does not decode".to_string()))?;
    let signature = SlhSignature::<Sha2_256s>::try_from(seal.as_bytes())
        .map_err(|_| Error::InvalidSignature("seal does not decode".to_string()))?;
    key.try_verify_with_context(wrapper.as_bytes(), &[], &signature)
        .map_err(|_| Error::SignatureRejected)?;
    wrapper.capture_sealed();
    Ok(())
}

/// [`verify_seal`] over the wrapper of the canonical JSON of `value` under
/// `schema_id`. Refuses an unregistered schema id before any check.
pub fn verify_sealed<T: Serialize>(
    pinned: &SealPublicKey,
    schema_id: &str,
    value: &T,
    seal: &SealSignature,
) -> Result<()> {
    let canonical = CanonicalBytes::from_serializable(value)?;
    let wrapper = SigningWrapper::new(schema_id, &canonical)?;
    verify_seal(pinned, &wrapper, seal)
}
