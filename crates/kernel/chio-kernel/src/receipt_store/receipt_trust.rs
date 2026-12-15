//! An operator-selected kernel enrollment, pinned per role, for a query or a
//! signed artifact. The same immutable snapshot supplies the index filter and
//! verifies each row under the role its wrapper schema names.

use std::collections::BTreeMap;

use chio_core::crypto::{
    AuthorityRole, DisjointRoleKeys, KeyId, KeySet, PublicKey, RoleKeyResolver,
};
use chio_core::receipt::body::{ChioReceipt, CHIO_RECEIPT_SCHEMA};
use chio_core::receipt::lineage::{ChildRequestReceipt, CHIO_CHILD_REQUEST_RECEIPT_SCHEMA};
use chio_core_types::registered_wrapper_schema_role;

/// Receipt trust refusals contain no public key material.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ReceiptTrustError {
    #[error("trusted kernel key set is empty")]
    TrustedKernelSetEmpty,
    #[error("duplicate or ambiguous kernel key")]
    DuplicateKernelKey,
    #[error("kernel key is not enrolled for its selected role")]
    InvalidKernelEnrollment,
    #[error("receipt {receipt_id} has the wrong signing purpose")]
    WrongReceiptPurpose { receipt_id: String },
    #[error("receipt {receipt_id} is not signed by an enrolled kernel key")]
    UnenrolledKernelKey { receipt_id: String },
    #[error("receipt {receipt_id} does not verify under its enrolled kernel key")]
    InvalidSignature { receipt_id: String },
    #[error("receipt {receipt_id} has an inconsistent action parameter hash")]
    InvalidActionHash { receipt_id: String },
    #[error("receipt {receipt_id} has a missing or inconsistent stored identity")]
    StoredReceiptIdMismatch { receipt_id: String },
    #[error("receipt {receipt_id} does not match the indexed signer")]
    IndexedSignerMismatch { receipt_id: String },
    #[error("signed artifact refused for unverified receipt {receipt_id}")]
    UnverifiedReceiptInSignedArtifact { receipt_id: String },
}

impl ReceiptTrustError {
    /// Refuse the entire signed artifact on any unverified receipt.
    #[must_use]
    pub fn in_signed_artifact(self) -> Self {
        match self {
            Self::WrongReceiptPurpose { receipt_id }
            | Self::UnenrolledKernelKey { receipt_id }
            | Self::InvalidSignature { receipt_id }
            | Self::InvalidActionHash { receipt_id }
            | Self::StoredReceiptIdMismatch { receipt_id }
            | Self::IndexedSignerMismatch { receipt_id } => {
                Self::UnverifiedReceiptInSignedArtifact { receipt_id }
            }
            other => other,
        }
    }
}

/// Explicit nonempty subsets of the host's independently enrolled kernel
/// keys, one per selected role. Every snapshot pins Receipt keys; a store that
/// also holds pool mutation receipts adds its FindingPool keys. Roles stay
/// disjoint: a key pinned for one role never verifies another role's schema.
/// A new operation after a policy change must use a fresh snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrustedKernelKeys {
    pins: BTreeMap<AuthorityRole, KeySet>,
}

impl TrustedKernelKeys {
    /// Select Receipt keys. Reject the entire selection if any key is
    /// duplicated, unknown, or assigned another role. The caller supplies both
    /// inputs from operator configuration.
    pub fn new(
        keys: impl IntoIterator<Item = PublicKey>,
        enrolled: &DisjointRoleKeys,
    ) -> Result<Self, ReceiptTrustError> {
        let pins = BTreeMap::from([(
            AuthorityRole::Receipt,
            selected_role_keys(AuthorityRole::Receipt, keys, enrolled)?,
        )]);
        Ok(Self { pins })
    }

    /// Add the selected keys for one more role, under the same rules as
    /// [`Self::new`]. A role is selected once, and a key belongs to one role.
    pub fn with_role(
        mut self,
        role: AuthorityRole,
        keys: impl IntoIterator<Item = PublicKey>,
        enrolled: &DisjointRoleKeys,
    ) -> Result<Self, ReceiptTrustError> {
        let selected = selected_role_keys(role, keys, enrolled)?;
        if self.pins.contains_key(&role)
            || selected
                .iter()
                .any(|(id, _)| self.pins.values().any(|pinned| pinned.get(id).is_some()))
        {
            return Err(ReceiptTrustError::DuplicateKernelKey);
        }
        self.pins.insert(role, selected);
        Ok(self)
    }

    /// Selected public keys of every role, by role and then by stable ID.
    pub fn keys(&self) -> impl Iterator<Item = &PublicKey> {
        self.pins
            .values()
            .flat_map(|keys| keys.iter().map(|(_, key)| key))
    }

    /// Selected signer IDs in the same order as [`Self::keys`].
    pub fn ids(&self) -> impl Iterator<Item = &KeyId> {
        self.pins
            .values()
            .flat_map(|keys| keys.iter().map(|(id, _)| id))
    }

    /// Canonical signer IDs for a bound SQL index filter. Each resulting row
    /// still requires verification under this snapshot.
    #[must_use]
    pub fn id_json_array(&self) -> String {
        let ids: Vec<_> = self.ids().map(KeyId::to_hex).collect();
        serde_json::Value::from(ids).to_string()
    }

    /// Resolve the signer only among the pins of the role that `schema` names.
    fn receipt_key(
        &self,
        schema: &str,
        signer: &KeyId,
        receipt_id: &str,
    ) -> Result<&PublicKey, ReceiptTrustError> {
        let pins = registered_wrapper_schema_role(schema)
            .and_then(|role| self.pins.get(&role))
            .ok_or_else(|| ReceiptTrustError::WrongReceiptPurpose {
                receipt_id: receipt_id.to_owned(),
            })?;
        if receipt_id.trim().is_empty() {
            return Err(ReceiptTrustError::StoredReceiptIdMismatch {
                receipt_id: receipt_id.to_owned(),
            });
        }
        pins.get(signer)
            .ok_or_else(|| ReceiptTrustError::UnenrolledKernelKey {
                receipt_id: receipt_id.to_owned(),
            })
    }

    /// Verify a tool receipt under [`CHIO_RECEIPT_SCHEMA`].
    pub fn verify_tool_receipt(&self, receipt: &ChioReceipt) -> Result<(), ReceiptTrustError> {
        self.verify_receipt(CHIO_RECEIPT_SCHEMA, receipt)
    }

    /// Verify a receipt's canonical ID, signed body and action parameters
    /// under the wrapper schema it was signed with. Only the pins of that
    /// schema's role can verify it.
    pub fn verify_receipt(
        &self,
        schema: &str,
        receipt: &ChioReceipt,
    ) -> Result<(), ReceiptTrustError> {
        let pinned = self.receipt_key(schema, &receipt.signer, &receipt.id)?;
        match receipt.verify_signature_under(schema, pinned) {
            Ok(true) => Ok(()),
            Err(chio_core::Error::ReceiptParameterHashMismatch) => {
                Err(ReceiptTrustError::InvalidActionHash {
                    receipt_id: receipt.id.clone(),
                })
            }
            Ok(false) | Err(_) => Err(ReceiptTrustError::InvalidSignature {
                receipt_id: receipt.id.clone(),
            }),
        }
    }

    /// A child receipt carries key bytes. Its signer must match the selected
    /// Receipt pin byte for byte before verifying the signed child body.
    pub fn verify_child_receipt(
        &self,
        receipt: &ChildRequestReceipt,
    ) -> Result<(), ReceiptTrustError> {
        let signer = receipt.kernel_key.id();
        let pinned = self.receipt_key(CHIO_CHILD_REQUEST_RECEIPT_SCHEMA, &signer, &receipt.id)?;
        if pinned.id() != signer || pinned.as_bytes() != receipt.kernel_key.as_bytes() {
            return Err(ReceiptTrustError::UnenrolledKernelKey {
                receipt_id: receipt.id.clone(),
            });
        }
        if !matches!(receipt.verify_signature(pinned), Ok(true)) {
            return Err(ReceiptTrustError::InvalidSignature {
                receipt_id: receipt.id.clone(),
            });
        }
        Ok(())
    }

    /// Supply both expected values from the independently selected row.
    pub fn verify_stored_tool_receipt(
        &self,
        receipt: &ChioReceipt,
        stored_receipt_id: &str,
        indexed_signer: &KeyId,
    ) -> Result<(), ReceiptTrustError> {
        self.verify_stored_receipt(
            CHIO_RECEIPT_SCHEMA,
            receipt,
            stored_receipt_id,
            indexed_signer,
        )
    }

    /// As [`Self::verify_receipt`], against the row ID and signer the store
    /// selected.
    pub fn verify_stored_receipt(
        &self,
        schema: &str,
        receipt: &ChioReceipt,
        stored_receipt_id: &str,
        indexed_signer: &KeyId,
    ) -> Result<(), ReceiptTrustError> {
        check_row(
            &receipt.id,
            &receipt.signer,
            stored_receipt_id,
            indexed_signer,
        )?;
        self.verify_receipt(schema, receipt)
    }

    /// Check a child record against the row ID and signer selected by the store.
    pub fn verify_stored_child_receipt(
        &self,
        receipt: &ChildRequestReceipt,
        stored_receipt_id: &str,
        indexed_signer: &KeyId,
    ) -> Result<(), ReceiptTrustError> {
        check_row(
            &receipt.id,
            &receipt.kernel_key.id(),
            stored_receipt_id,
            indexed_signer,
        )?;
        self.verify_child_receipt(receipt)
    }
}

impl RoleKeyResolver for TrustedKernelKeys {
    fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey> {
        self.pins.get(&role)?.get(id).cloned()
    }
}

/// A nonempty selection whose every key is enrolled for `role`, byte for byte.
fn selected_role_keys(
    role: AuthorityRole,
    keys: impl IntoIterator<Item = PublicKey>,
    enrolled: &DisjointRoleKeys,
) -> Result<KeySet, ReceiptTrustError> {
    let keys =
        KeySet::from_untrusted_keys(keys).map_err(|_| ReceiptTrustError::DuplicateKernelKey)?;
    if keys.is_empty() {
        return Err(ReceiptTrustError::TrustedKernelSetEmpty);
    }
    for (id, key) in keys.iter() {
        let pinned = enrolled
            .resolve(role, id)
            .ok_or(ReceiptTrustError::InvalidKernelEnrollment)?;
        if pinned.id() != *id || pinned.as_bytes() != key.as_bytes() {
            return Err(ReceiptTrustError::InvalidKernelEnrollment);
        }
    }
    Ok(keys)
}

fn check_row(
    receipt_id: &str,
    signer: &KeyId,
    stored_receipt_id: &str,
    indexed_signer: &KeyId,
) -> Result<(), ReceiptTrustError> {
    if stored_receipt_id != receipt_id {
        return Err(ReceiptTrustError::StoredReceiptIdMismatch {
            receipt_id: receipt_id.to_owned(),
        });
    }
    if indexed_signer != signer {
        return Err(ReceiptTrustError::IndexedSignerMismatch {
            receipt_id: receipt_id.to_owned(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests;
