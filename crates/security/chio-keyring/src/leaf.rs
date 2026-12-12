//! Leaf kinds of the key log and inclusion by kind.
//!
//! Every leaf is hashed as SHA-256(`0x00` || kind domain || canonical
//! unsigned body), and every interior node as SHA-256(`0x01` || left ||
//! right): RFC 6962 leaf and node separation, with the kind's domain inside
//! the leaf. No leaf of one kind can be presented as a leaf of another, and
//! no interior node as a leaf. The key log interprets only key-event leaves;
//! the three quorum kinds belong to the federation (card w2d), which proves
//! their inclusion through [`verify_key_log_leaf_inclusion`].

use chio_core_types::{Hash, MerkleProof};

use crate::{KeyringError, Result};

/// The kind of one key-log leaf. Closed: a new kind is a change here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyLogLeafKind {
    /// A key-log event ([`crate::SignedKeyLogEvent`]).
    KeyEvent,
    /// A federation quorum roster link.
    QuorumRosterLink,
    /// A federation quorum epoch checkpoint.
    QuorumEpochCheckpoint,
    /// A completed federation quorum authorization slot.
    QuorumCompletedSlot,
}

impl KeyLogLeafKind {
    /// Every kind, in a fixed order.
    pub const ALL: [Self; 4] = [
        Self::KeyEvent,
        Self::QuorumRosterLink,
        Self::QuorumEpochCheckpoint,
        Self::QuorumCompletedSlot,
    ];

    /// The NUL-terminated domain that opens this kind's leaf input.
    #[must_use]
    pub const fn domain(self) -> &'static [u8] {
        match self {
            Self::KeyEvent => b"chio.key-log.leaf.key-event.v1\0",
            Self::QuorumRosterLink => b"chio.key-log.leaf.quorum-roster-link.v1\0",
            Self::QuorumEpochCheckpoint => b"chio.key-log.leaf.quorum-epoch-checkpoint.v1\0",
            Self::QuorumCompletedSlot => b"chio.key-log.leaf.quorum-completed-slot.v1\0",
        }
    }

    /// Domain || canonical unsigned body: the bytes the Merkle tree hashes
    /// behind its `0x00` leaf prefix.
    pub fn leaf_input(self, canonical_body: &[u8]) -> Result<Vec<u8>> {
        let domain = self.domain();
        let capacity = domain
            .len()
            .checked_add(canonical_body.len())
            .ok_or(KeyringError::NumericRange)?;
        let mut input = Vec::with_capacity(capacity);
        input.extend_from_slice(domain);
        input.extend_from_slice(canonical_body);
        Ok(input)
    }

    /// SHA-256(`0x00` || domain || canonical unsigned body).
    pub fn leaf_hash(self, canonical_body: &[u8]) -> Result<Hash> {
        Ok(chio_core_types::leaf_hash(
            &self.leaf_input(canonical_body)?,
        ))
    }
}

/// Verifies that the leaf of `kind` over `canonical_body` is included under
/// `root`. A body hashed under another kind's domain, or an interior node
/// offered as a body, does not verify.
pub fn verify_key_log_leaf_inclusion(
    kind: KeyLogLeafKind,
    canonical_body: &[u8],
    proof: &MerkleProof,
    root: &Hash,
) -> Result<()> {
    if proof.verify(&kind.leaf_input(canonical_body)?, root) {
        Ok(())
    } else {
        Err(KeyringError::InvalidCheckpoint(
            "leaf is not included under the key-log root",
        ))
    }
}
