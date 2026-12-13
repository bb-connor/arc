use std::collections::BTreeMap;
use std::sync::Arc;

use chio_core_types::crypto::{
    ensure_schema_role, verify_wrapped, AuthorityRole, KeyId, PublicKey, RoleKeyResolver, Signature,
};
use serde::Serialize;

use super::{
    types::validate_identifier, Digest32, CHIO_QUORUM_EPOCH_CHECKPOINT_SCHEMA,
    CHIO_QUORUM_SLOT_CHECKPOINT_SCHEMA,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum QuorumTrustError {
    #[error("invalid, missing or repeated genesis pin")]
    Genesis,
    #[error("each anchor role requires a nonempty set of distinct locally pinned keys")]
    AnchorPin,
    #[error("anchor signature or schema role rejected")]
    AnchorSignature,
    #[error("an anchor key cannot also be a member key")]
    RoleOverlap,
}

/// A snapshot of local pins, resolved once under the indicated roles.
/// The token scopes prefix caches to this exact trust installation.
pub struct QuorumTrustStore {
    genesis: BTreeMap<String, Digest32>,
    anchors: BTreeMap<KeyId, (AuthorityRole, PublicKey)>,
    pub(super) snapshot: Arc<()>,
}

impl QuorumTrustStore {
    pub fn new(
        genesis: impl IntoIterator<Item = (String, Digest32)>,
        anchors: &dyn RoleKeyResolver,
        epoch_anchor_keys: Vec<KeyId>,
        slot_anchor_keys: Vec<KeyId>,
    ) -> Result<Self, QuorumTrustError> {
        let mut pins = BTreeMap::new();
        for (scope, digest) in genesis {
            if validate_identifier(&scope, "scopeId").is_err()
                || pins.insert(scope, digest).is_some()
            {
                return Err(QuorumTrustError::Genesis);
            }
        }
        if pins.is_empty() {
            return Err(QuorumTrustError::Genesis);
        }
        let mut keys = BTreeMap::new();
        for (role, schema, ids) in [
            (
                AuthorityRole::EpochAnchor,
                CHIO_QUORUM_EPOCH_CHECKPOINT_SCHEMA,
                epoch_anchor_keys,
            ),
            (
                AuthorityRole::SlotAnchor,
                CHIO_QUORUM_SLOT_CHECKPOINT_SCHEMA,
                slot_anchor_keys,
            ),
        ] {
            ensure_schema_role(schema, role).map_err(|_| QuorumTrustError::AnchorPin)?;
            if ids.is_empty() {
                return Err(QuorumTrustError::AnchorPin);
            }
            for id in ids {
                let key = anchors
                    .resolve(role, &id)
                    .ok_or(QuorumTrustError::AnchorPin)?;
                if key.id() != id || keys.insert(id, (role, key)).is_some() {
                    return Err(QuorumTrustError::AnchorPin);
                }
            }
        }
        Ok(Self {
            genesis: pins,
            anchors: keys,
            snapshot: Arc::new(()),
        })
    }

    pub(super) fn check_genesis(
        &self,
        scope: &str,
        digest: Digest32,
    ) -> Result<(), QuorumTrustError> {
        if self.genesis.get(scope) != Some(&digest) {
            return Err(QuorumTrustError::Genesis);
        }
        Ok(())
    }

    pub(super) fn check_member(&self, id: &KeyId) -> Result<(), QuorumTrustError> {
        if self.anchors.contains_key(id) {
            return Err(QuorumTrustError::RoleOverlap);
        }
        Ok(())
    }

    pub(super) fn verify_anchor(
        &self,
        schema: &str,
        role: AuthorityRole,
        id: &KeyId,
        body: &impl Serialize,
        signature: &Signature,
    ) -> Result<(), QuorumTrustError> {
        ensure_schema_role(schema, role).map_err(|_| QuorumTrustError::AnchorSignature)?;
        let (pinned_role, key) = self.anchors.get(id).ok_or(QuorumTrustError::AnchorPin)?;
        if *pinned_role != role || key.id() != *id {
            return Err(QuorumTrustError::AnchorPin);
        }
        verify_wrapped(key, schema, body, signature).map_err(|_| QuorumTrustError::AnchorSignature)
    }
}
