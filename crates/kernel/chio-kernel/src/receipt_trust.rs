//! The enrolled kernel key set that receipt admission and every stored-receipt
//! consumer check against.
//!
//! A stored receipt counts only when its `kernel_key` is in the current set and
//! its signature verifies under the enrolled key. Storage is not trust: the
//! signature a store checks at append is a self-consistency check under the
//! receipt's own embedded key.

use std::collections::BTreeMap;

use chio_core::crypto::PublicKey;
use chio_core::hashing::{sha256, Hash};
use chio_core::receipt::body::ChioReceipt;
use chio_core::receipt::crypto_floor::ReceiptCryptoFloor;
use chio_core::receipt::lineage::ChildRequestReceipt;

/// Index identity of a kernel public key: SHA-256 over the key's
/// algorithm-tagged wire encoding ([`PublicKey::to_hex`]).
///
/// It is an index for filtering stored receipts, never a trust decision on its
/// own: membership is always resolved back to the enrolled [`PublicKey`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KernelKeyId([u8; 32]);

impl KernelKeyId {
    /// The index identity of `key`.
    #[must_use]
    pub fn of(key: &PublicKey) -> Self {
        Self(*sha256(key.to_hex().as_bytes()).as_bytes())
    }

    /// Lowercase hex, 64 characters: the stored `kernel_key_id` column form.
    #[must_use]
    pub fn to_hex(&self) -> String {
        Hash::from_bytes(self.0).to_hex()
    }
}

/// Why a receipt does not count under the trusted kernel set.
///
/// No variant carries key material, so a refusal never echoes a key.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ReceiptTrustError {
    /// The trusted kernel key set is empty. Nothing is trusted, and a consumer
    /// reports this rather than an empty result.
    #[error("trusted kernel key set is empty")]
    TrustedKernelSetEmpty,
    /// The receipt's kernel key is not in the trusted set.
    #[error("receipt {receipt_id} is not signed by an enrolled kernel key")]
    UnenrolledKernelKey { receipt_id: String },
    /// The receipt names an enrolled key but its signature or parameter hash
    /// does not verify under that key.
    #[error("receipt {receipt_id} does not verify under its enrolled kernel key")]
    InvalidSignature { receipt_id: String },
    /// A signed artifact (behavioral feed or checkpoint) would cover a receipt
    /// that does not verify under a trusted kernel key. The whole artifact is
    /// refused.
    #[error(
        "signed artifact refused: receipt {receipt_id} does not verify under a trusted kernel key"
    )]
    UnverifiedReceiptInSignedArtifact { receipt_id: String },
}

impl ReceiptTrustError {
    /// Map an admission refusal onto the signed-artifact refusal for the same
    /// receipt. An empty-set error stays as it is.
    #[must_use]
    pub fn in_signed_artifact(self) -> Self {
        match self {
            Self::UnenrolledKernelKey { receipt_id } | Self::InvalidSignature { receipt_id } => {
                Self::UnverifiedReceiptInSignedArtifact { receipt_id }
            }
            other => other,
        }
    }
}

/// A non-empty set of enrolled kernel public keys.
///
/// An empty set is not representable: [`TrustedKernelKeys::new`] refuses it
/// with [`ReceiptTrustError::TrustedKernelSetEmpty`]. Read it once per query
/// or signing operation and use the same value for both the stored-row filter
/// and the signature re-verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedKernelKeys {
    keys: BTreeMap<KernelKeyId, PublicKey>,
}

impl TrustedKernelKeys {
    /// Build the set from explicitly enrolled keys. Nothing is added
    /// implicitly.
    pub fn new(keys: impl IntoIterator<Item = PublicKey>) -> Result<Self, ReceiptTrustError> {
        let keys: BTreeMap<KernelKeyId, PublicKey> = keys
            .into_iter()
            .map(|key| (KernelKeyId::of(&key), key))
            .collect();
        if keys.is_empty() {
            return Err(ReceiptTrustError::TrustedKernelSetEmpty);
        }
        Ok(Self { keys })
    }

    /// The set holding exactly one key: a kernel checkpointing its own log.
    #[must_use]
    pub fn single(key: PublicKey) -> Self {
        let mut keys = BTreeMap::new();
        keys.insert(KernelKeyId::of(&key), key);
        Self { keys }
    }

    /// The enrolled key equal to `key`, if `key` is enrolled.
    #[must_use]
    pub fn enrolled(&self, key: &PublicKey) -> Option<&PublicKey> {
        self.keys
            .get(&KernelKeyId::of(key))
            .filter(|enrolled| *enrolled == key)
    }

    /// The index identities of every enrolled key, in a stable order.
    pub fn ids(&self) -> impl Iterator<Item = &KernelKeyId> {
        self.keys.keys()
    }

    /// Every enrolled key, in index-identity order.
    pub fn keys(&self) -> impl Iterator<Item = &PublicKey> {
        self.keys.values()
    }

    /// The enrolled keys in their wire hex form, for verifiers that take a
    /// hex trust list.
    #[must_use]
    pub fn to_hex_keys(&self) -> Vec<String> {
        self.keys.values().map(PublicKey::to_hex).collect()
    }

    /// The `kernel_key_id` values of the set as a JSON array, for a single
    /// bound SQL parameter read through `json_each`.
    #[must_use]
    pub fn id_json_array(&self) -> String {
        let ids: Vec<String> = self.keys.keys().map(KernelKeyId::to_hex).collect();
        serde_json::Value::from(ids).to_string()
    }

    /// Require `receipt.kernel_key` to be enrolled, then verify the signature
    /// and parameter hash under the ENROLLED key, never the embedded one.
    pub fn verify_tool_receipt(&self, receipt: &ChioReceipt) -> Result<(), ReceiptTrustError> {
        let enrolled = self.enrolled(&receipt.kernel_key).ok_or_else(|| {
            ReceiptTrustError::UnenrolledKernelKey {
                receipt_id: receipt.id.clone(),
            }
        })?;
        let invalid = || ReceiptTrustError::InvalidSignature {
            receipt_id: receipt.id.clone(),
        };
        if !matches!(
            receipt.verify_signature_with_floor(enrolled, ReceiptCryptoFloor::AllowHybrid),
            Ok(true)
        ) {
            return Err(invalid());
        }
        if !matches!(receipt.action.verify_hash(), Ok(true)) {
            return Err(invalid());
        }
        Ok(())
    }

    /// Require `receipt.kernel_key` to be enrolled, then verify the signature
    /// under the ENROLLED key.
    pub fn verify_child_receipt(
        &self,
        receipt: &ChildRequestReceipt,
    ) -> Result<(), ReceiptTrustError> {
        let enrolled = self.enrolled(&receipt.kernel_key).ok_or_else(|| {
            ReceiptTrustError::UnenrolledKernelKey {
                receipt_id: receipt.id.clone(),
            }
        })?;
        if !matches!(
            receipt.verify_signature_with_floor(enrolled, ReceiptCryptoFloor::AllowHybrid),
            Ok(true)
        ) {
            return Err(ReceiptTrustError::InvalidSignature {
                receipt_id: receipt.id.clone(),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "receipt_trust_tests.rs"]
mod tests;
