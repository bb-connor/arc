//! Decode instance trust settings once, before processing any tool calls.
//!
//! Adapters own the platform clock and the lifetime of the replay-store
//! reservation. Capability and receipt keys come from the host's configuration,
//! never from the signed object being verified.

use alloc::{string::String, vec::Vec};
use chio_core_types::{
    canonical::{JsonObject, UntrustedJsonText},
    AuthorityRole, DisjointRoleKeys, PublicKey,
};
use core::fmt;
use serde::{Deserialize, Deserializer};

use crate::subject_proof::{
    PortableNonceStore, ProofReplayAuthority, SubjectProofError, SubjectProofPolicy,
    DEFAULT_PORTABLE_NONCE_CAPACITY,
};
use crate::Clock;

/// Maximum UTF-8 bytes accepted at the JSON configuration boundary.
pub const MAX_CONFIG_BYTES: usize = 1024 * 1024;

/// Stable failures shared by every portable binding. Input bytes are never echoed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortableConfigError {
    Malformed,
    InvalidKey,
    EmptyRole,
    DuplicateKey,
    Policy,
    Capacity,
    Clock,
}

impl fmt::Display for PortableConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Malformed => "invalid portable kernel configuration",
            Self::InvalidKey => "invalid pk1 public key",
            Self::EmptyRole => "configured role has no keys",
            Self::DuplicateKey => "key appears more than once in the configured roles",
            Self::Policy => "invalid proof replay authority",
            Self::Capacity => "invalid proof nonce capacity",
            Self::Clock => "platform clock unavailable",
        })
    }
}

impl core::error::Error for PortableConfigError {}

// Absent options have defaults. Explicit null is a malformed setting.
fn present<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigWire {
    capability_issuers: Vec<String>,
    #[serde(default, deserialize_with = "present")]
    receipt_signers: Option<Vec<String>>,
    proof_replay_authority: ProofReplayAuthority,
    #[serde(default, deserialize_with = "present")]
    proof_nonce_capacity: Option<usize>,
}

/// Object-only configuration. Decode directly from the host's original bytes
/// so duplicate members cannot be silently overwritten during normalization.
pub struct KernelConfigJson(ConfigWire);

/// A binding reserves the destination store before exposing these parts to callers.
pub struct PortableConfigParts {
    pub keys: DisjointRoleKeys,
    pub policy: SubjectProofPolicy,
    pub nonces: PortableNonceStore,
    pub has_receipt_signers: bool,
}

impl KernelConfigJson {
    /// Read one bounded, duplicate-free object and reject legacy field names.
    pub fn decode(text: &str) -> Result<Self, PortableConfigError> {
        let JsonObject(config) = UntrustedJsonText::from_wire(text.as_bytes(), MAX_CONFIG_BYTES)
            .and_then(|wire| wire.decode_signed::<JsonObject<ConfigWire>>())
            .map_err(|_| PortableConfigError::Malformed)?;
        Ok(Self(config))
    }

    /// Resolve all host pins before acquiring a replay store. A key can be
    /// registered exactly once across the complete set of roles.
    pub fn into_parts(self, clock: &dyn Clock) -> Result<PortableConfigParts, PortableConfigError> {
        let ConfigWire {
            capability_issuers,
            receipt_signers,
            proof_replay_authority,
            proof_nonce_capacity,
        } = self.0;
        if capability_issuers.is_empty() || receipt_signers.as_ref().is_some_and(Vec::is_empty) {
            return Err(PortableConfigError::EmptyRole);
        }
        let has_receipt_signers = receipt_signers.is_some();
        let mut pins = Vec::new();
        for (role, texts) in [
            (AuthorityRole::Capability, capability_issuers),
            (AuthorityRole::Receipt, receipt_signers.unwrap_or_default()),
        ] {
            for text in texts {
                let key =
                    PublicKey::from_text(&text).map_err(|_| PortableConfigError::InvalidKey)?;
                pins.push((role, key));
            }
        }
        let keys =
            DisjointRoleKeys::from_pins(pins).map_err(|_| PortableConfigError::DuplicateKey)?;
        let nonces = PortableNonceStore::new(
            proof_nonce_capacity.unwrap_or(DEFAULT_PORTABLE_NONCE_CAPACITY),
        )
        .map_err(|_| PortableConfigError::Capacity)?;
        let policy =
            SubjectProofPolicy::new(proof_replay_authority, clock).map_err(
                |error| match error {
                    SubjectProofError::Clock => PortableConfigError::Clock,
                    _ => PortableConfigError::Policy,
                },
            )?;
        Ok(PortableConfigParts {
            keys,
            policy,
            nonces,
            has_receipt_signers,
        })
    }
}

#[cfg(test)]
mod tests;
