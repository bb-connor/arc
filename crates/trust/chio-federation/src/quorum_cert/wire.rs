use chio_core_types::canonical::{canonical_json_bytes, UntrustedJsonText};
use serde::{de::DeserializeOwned, Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

use super::{QuorumAuthorizationError, QuorumVerificationError};

/// A quorum SHA-256 value. Its wire spelling has no 0x prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Digest32([u8; 32]);

impl Digest32 {
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(self) -> String {
        hex::encode(self.0)
    }

    pub fn from_hex(text: &str) -> Result<Self, QuorumAuthorizationError> {
        super::types::validate_digest(text, "digest")?;
        let mut bytes = [0; 32];
        hex::decode_to_slice(text, &mut bytes).map_err(|_| {
            QuorumAuthorizationError::InvalidField {
                field: "digest",
                detail: "expected lowercase SHA-256 hex",
            }
        })?;
        Ok(Self(bytes))
    }

    pub(super) fn hash(bytes: &[u8]) -> Self {
        Self(Sha256::digest(bytes).into())
    }
}

impl std::fmt::Display for Digest32 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl Serialize for Digest32 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Digest32 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        Self::from_hex(&text).map_err(serde::de::Error::custom)
    }
}

// Optional members may be absent. A present JSON null has no wire meaning.
pub(super) fn present<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

pub(super) fn canonical<T: Serialize>(value: &T) -> Result<Vec<u8>, QuorumAuthorizationError> {
    canonical_json_bytes(value)
        .map_err(|error| QuorumAuthorizationError::Canonical(error.to_string()))
}

pub(super) fn prefixed<T: Serialize>(
    domain: &[u8],
    value: &T,
) -> Result<Digest32, QuorumAuthorizationError> {
    let body = canonical(value)?;
    Ok(Digest32(
        Sha256::new()
            .chain_update(domain)
            .chain_update(body)
            .finalize()
            .into(),
    ))
}

// Called on a typed unsigned body. Removing exactly its own id ensures that
// a future field cannot accidentally be left out of the identity preimage.
pub(super) fn identity<T: Serialize>(
    domain: &[u8],
    body: &T,
    field: &'static str,
) -> Result<Digest32, QuorumAuthorizationError> {
    let mut value = serde_json::to_value(body)
        .map_err(|error| QuorumAuthorizationError::Canonical(error.to_string()))?;
    value
        .as_object_mut()
        .and_then(|map| map.remove(field))
        .ok_or(QuorumAuthorizationError::ContractMismatch(
            "missing identity field",
        ))?;
    prefixed(domain, &value)
}

pub(super) fn decode<T: DeserializeOwned + Serialize>(
    wire: &[u8],
) -> Result<T, QuorumVerificationError> {
    UntrustedJsonText::from_wire(wire, 4 * 1024 * 1024)
        .and_then(|text| text.decode_canonical())
        .map_err(|_| QuorumVerificationError::InvalidEncoding)
}
