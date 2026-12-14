//! Sealed, witnessed key-log evidence. Leaf positions follow the shared
//! key-event sequence. The proof tree size is evidence, never an ordering key.
use super::{wire, Digest32, QuorumVerificationError};
use chio_core_types::{Hash, MerkleProof};
use chio_keyring::{KeyLogLeafKind, SqlitePinnedKeyLogVerifier};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct LogPosition(u64);

impl LogPosition {
    pub const fn get(self) -> u64 {
        self.0
    }

    pub(super) fn leaf_index(self) -> Result<usize, QuorumLogError> {
        self.0
            .checked_sub(1)
            .and_then(|index| usize::try_from(index).ok())
            .ok_or(QuorumLogError::MissingHistory)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuorumLogInclusion {
    pub proof: MerkleProof,
    pub leaf_kind: QuorumLogLeafKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuorumLogLeafKind {
    RosterLink,
    EpochCheckpoint,
    CompletedSlot,
}

impl QuorumLogLeafKind {
    pub const fn key_log_kind(self) -> KeyLogLeafKind {
        match self {
            Self::RosterLink => KeyLogLeafKind::QuorumRosterLink,
            Self::EpochCheckpoint => KeyLogLeafKind::QuorumEpochCheckpoint,
            Self::CompletedSlot => KeyLogLeafKind::QuorumCompletedSlot,
        }
    }

    pub(super) fn hash(self, body: &impl Serialize) -> Result<Digest32, QuorumVerificationError> {
        let canonical = wire::canonical(body)?;
        let hash = self
            .key_log_kind()
            .leaf_hash(&canonical)
            .map_err(|_| QuorumLogError::Inclusion)?;
        Ok(Digest32::new(*hash.as_bytes()))
    }

    pub(super) fn verify(
        self,
        log: &dyn SealedLogRoots,
        hash: Digest32,
        inclusion: &QuorumLogInclusion,
    ) -> Result<LogPosition, QuorumVerificationError> {
        if inclusion.leaf_kind != self {
            return Err(QuorumLogError::Inclusion.into());
        }
        Ok(log.verify_inclusion(hash.as_bytes(), inclusion)?)
    }
}

#[derive(Debug, thiserror::Error, Clone, Copy, PartialEq, Eq)]
pub enum QuorumLogError {
    #[error("the key-log verifier has no authenticated sealed snapshot")]
    Unsealed,
    #[error("the proof is not an inclusion of this leaf kind under the sealed root")]
    Inclusion,
    #[error("the sealed key log lacks an authenticated continuous prefix")]
    MissingHistory,
    #[error("different log or trust snapshot")]
    ContextMismatch,
}

// The only implementations live here or in this module's tests. A caller
// cannot substitute an unauthenticated root or choose a log position.
pub(super) mod sealed {
    use super::*;

    pub trait Reader {
        /// Identity of a frozen view, including expected log id, authority
        /// role, trust pins, witnessed checkpoint and verified delegated seal.
        fn sealed_snapshot(&self) -> Result<Digest32, QuorumLogError>;
        /// The kind at the exact index, and the root of this proof's tree
        /// size, with prefix consistency to the same authenticated snapshot.
        fn sealed_leaf(
            &self,
            index: usize,
            size: usize,
        ) -> Result<(KeyLogLeafKind, Hash), QuorumLogError>;
        /// Latest roster of the scope strictly before this position and its
        /// zero-based leaf index. Requires authenticated coverage of every
        /// intervening leaf of every kind.
        fn preceding_roster(
            &self,
            scope: &str,
            position: LogPosition,
        ) -> Result<(Digest32, usize), QuorumLogError>;
        /// First zero-based index of this roster in the same sealed view.
        /// Refuse if the prefix through that occurrence is incomplete.
        fn first_roster_index(
            &self,
            scope: &str,
            digest: Digest32,
        ) -> Result<usize, QuorumLogError>;
    }
}

pub trait SealedLogRoots: sealed::Reader {
    fn snapshot_id(&self) -> Result<Digest32, QuorumLogError> {
        self.sealed_snapshot()
    }

    fn verify_inclusion(
        &self,
        leaf_hash: &[u8; 32],
        inclusion: &QuorumLogInclusion,
    ) -> Result<LogPosition, QuorumLogError> {
        self.snapshot_id()?;
        let proof = &inclusion.proof;
        if proof.leaf_index >= proof.tree_size {
            return Err(QuorumLogError::Inclusion);
        }
        let (kind, root) = self.sealed_leaf(proof.leaf_index, proof.tree_size)?;
        if kind != inclusion.leaf_kind.key_log_kind()
            || proof
                .compute_root_from_hash(Hash::from_bytes(*leaf_hash))
                .map_err(|_| QuorumLogError::Inclusion)?
                != root
        {
            return Err(QuorumLogError::Inclusion);
        }
        let position = u64::try_from(proof.leaf_index)
            .ok()
            .and_then(|index| index.checked_add(1))
            .ok_or(QuorumLogError::Inclusion)?;
        Ok(LogPosition(position))
    }

    fn roster_before(
        &self,
        scope_id: &str,
        position: LogPosition,
    ) -> Result<Digest32, QuorumLogError> {
        self.snapshot_id()?;
        let (digest, latest) = self.preceding_roster(scope_id, position)?;
        // A later copy of a leaf cannot reinstate a retired roster, even
        // when the resolver still supplies the original inclusion proof.
        if latest >= position.leaf_index()?
            || latest != self.first_roster_index(scope_id, digest)?
        {
            return Err(QuorumLogError::MissingHistory);
        }
        Ok(digest)
    }
}

impl<T: sealed::Reader> SealedLogRoots for T {}

// w2a currently refuses delegated seals. Neither a bare key-log pin, a
// witnessed (unsealed) checkpoint nor an archive key-status result proves
// inclusion. All three methods must come from one frozen reader when available.
impl sealed::Reader for SqlitePinnedKeyLogVerifier {
    fn sealed_snapshot(&self) -> Result<Digest32, QuorumLogError> {
        Err(QuorumLogError::Unsealed)
    }
    fn sealed_leaf(&self, _: usize, _: usize) -> Result<(KeyLogLeafKind, Hash), QuorumLogError> {
        Err(QuorumLogError::Unsealed)
    }
    fn preceding_roster(
        &self,
        _: &str,
        _: LogPosition,
    ) -> Result<(Digest32, usize), QuorumLogError> {
        Err(QuorumLogError::Unsealed)
    }
    fn first_roster_index(&self, _: &str, _: Digest32) -> Result<usize, QuorumLogError> {
        Err(QuorumLogError::Unsealed)
    }
}
