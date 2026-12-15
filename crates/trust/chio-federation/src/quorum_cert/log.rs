//! Sealed, witnessed key-log evidence. Leaf positions follow the shared
//! key-event sequence. The proof tree size is evidence, never an ordering key.
use super::{wire, Digest32, QuorumRosterV1, QuorumVerificationError};
use chio_core_types::{Hash, MerkleProof};
use chio_keyring::{KeyLogLeafKind, SealedKeyLog};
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

/// The quorum reader over a key log whose head is sealed under a cold-root
/// delegation (w2a B1, w2d B1). It reads only the sealed prefix, which holds
/// every leaf of every kind from genesis, so a roster query never skips an
/// intervening leaf. Built only from a [`SealedKeyLog`], which only
/// verification builds.
#[derive(Debug)]
pub struct SealedQuorumLog {
    log: SealedKeyLog,
    snapshot: Digest32,
    /// Scope and digest of the roster at each roster-link index.
    rosters: Vec<Option<(String, Digest32)>>,
}

impl SealedQuorumLog {
    /// Decode every roster-link body of the sealed prefix. A body that is
    /// not a valid canonical roster refuses the whole log.
    pub fn new(log: SealedKeyLog) -> Result<Self, QuorumVerificationError> {
        let mut rosters = Vec::with_capacity(log.leaf_count());
        for index in 0..log.leaf_count() {
            let roster = match log.leaf_kind(index) {
                Some(KeyLogLeafKind::QuorumRosterLink) => {
                    let body = log
                        .quorum_body(index)
                        .ok_or(QuorumLogError::MissingHistory)?;
                    let roster: QuorumRosterV1 = wire::decode(body)?;
                    Some((roster.scope_id, roster.roster_digest))
                }
                Some(_) => None,
                None => return Err(QuorumLogError::MissingHistory.into()),
            };
            rosters.push(roster);
        }
        Ok(Self {
            snapshot: Digest32::new(*log.snapshot_id().as_bytes()),
            log,
            rosters,
        })
    }

    /// The verified sealed key log this reader serves.
    pub fn key_log(&self) -> &SealedKeyLog {
        &self.log
    }
}

impl sealed::Reader for SealedQuorumLog {
    fn sealed_snapshot(&self) -> Result<Digest32, QuorumLogError> {
        Ok(self.snapshot)
    }

    fn sealed_leaf(
        &self,
        index: usize,
        size: usize,
    ) -> Result<(KeyLogLeafKind, Hash), QuorumLogError> {
        if index >= size {
            return Err(QuorumLogError::Inclusion);
        }
        let kind = self.log.leaf_kind(index).ok_or(QuorumLogError::Inclusion)?;
        let root = self
            .log
            .prefix_root(size)
            .map_err(|_| QuorumLogError::Inclusion)?;
        Ok((kind, root))
    }

    fn preceding_roster(
        &self,
        scope: &str,
        position: LogPosition,
    ) -> Result<(Digest32, usize), QuorumLogError> {
        let end = position.leaf_index()?;
        if end >= self.rosters.len() {
            return Err(QuorumLogError::MissingHistory);
        }
        self.rosters
            .get(..end)
            .ok_or(QuorumLogError::MissingHistory)?
            .iter()
            .enumerate()
            .rev()
            .find_map(|(index, roster)| {
                let (name, digest) = roster.as_ref()?;
                (name == scope).then_some((*digest, index))
            })
            .ok_or(QuorumLogError::MissingHistory)
    }

    fn first_roster_index(&self, scope: &str, digest: Digest32) -> Result<usize, QuorumLogError> {
        self.rosters
            .iter()
            .position(|roster| {
                roster
                    .as_ref()
                    .is_some_and(|(name, id)| name == scope && *id == digest)
            })
            .ok_or(QuorumLogError::MissingHistory)
    }
}

/// A sealed quorum log that may move to a newer sealed view of the same key
/// log, as a host's log does when a later head is sealed. Each read uses one
/// whole view. [`Self::advance`] accepts only a view of the same log whose
/// sealed prefix extends the current one, so every earlier inclusion and
/// roster position still holds. Test support only.
#[cfg(feature = "test-support")]
#[derive(Debug)]
pub struct AdvancingSealedQuorumLog {
    current: std::sync::RwLock<std::sync::Arc<SealedQuorumLog>>,
}

#[cfg(feature = "test-support")]
impl AdvancingSealedQuorumLog {
    pub fn new(log: SealedQuorumLog) -> Self {
        Self {
            current: std::sync::RwLock::new(std::sync::Arc::new(log)),
        }
    }

    fn view(&self) -> Result<std::sync::Arc<SealedQuorumLog>, QuorumLogError> {
        self.current
            .read()
            .map(|view| std::sync::Arc::clone(&view))
            .map_err(|_| QuorumLogError::Unsealed)
    }

    /// Move to `next`, a sealed view of the same log that extends this one.
    pub fn advance(&self, next: SealedQuorumLog) -> Result<(), QuorumLogError> {
        let mut current = self.current.write().map_err(|_| QuorumLogError::Unsealed)?;
        let size = current.log.leaf_count();
        if next.log.log_id() != current.log.log_id()
            || next.log.leaf_count() < size
            || next.log.prefix_root(size).ok() != current.log.prefix_root(size).ok()
        {
            return Err(QuorumLogError::ContextMismatch);
        }
        *current = std::sync::Arc::new(next);
        Ok(())
    }
}

#[cfg(feature = "test-support")]
impl sealed::Reader for AdvancingSealedQuorumLog {
    fn sealed_snapshot(&self) -> Result<Digest32, QuorumLogError> {
        self.view()?.sealed_snapshot()
    }

    fn sealed_leaf(
        &self,
        index: usize,
        size: usize,
    ) -> Result<(KeyLogLeafKind, Hash), QuorumLogError> {
        self.view()?.sealed_leaf(index, size)
    }

    fn preceding_roster(
        &self,
        scope: &str,
        position: LogPosition,
    ) -> Result<(Digest32, usize), QuorumLogError> {
        self.view()?.preceding_roster(scope, position)
    }

    fn first_roster_index(&self, scope: &str, digest: Digest32) -> Result<usize, QuorumLogError> {
        self.view()?.first_roster_index(scope, digest)
    }
}
