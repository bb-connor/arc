//! Complete in-memory key-log histories. Every leaf advances the log position,
//! while only a key event changes the key-event predecessor.

use chio_core_types::{CanonicalBytes, Hash};

use super::{KeyLogPolicy, KeyLogState, WitnessedActivationSet};
use crate::seal::SealedHead;
use crate::{
    KeyLogLeafKind, Result, SignedKeyActivationCommit, SignedKeyLogCheckpoint, SignedKeyLogEvent,
};

/// One leaf in sequence order, starting at genesis. Quorum bodies must be the
/// canonical unsigned bodies used to compute their domain-separated leaf hashes.
/// The key log authenticates their inclusion. Federation checks their semantics.
#[derive(Clone, Copy, Debug)]
pub enum KeyLogHistoryLeaf<'a> {
    KeyEvent(&'a SignedKeyLogEvent),
    QuorumRosterLink(&'a CanonicalBytes),
    QuorumEpochCheckpoint(&'a CanonicalBytes),
    QuorumCompletedSlot(&'a CanonicalBytes),
}

impl<'a> KeyLogHistoryLeaf<'a> {
    pub(super) fn key_event(self) -> Option<&'a SignedKeyLogEvent> {
        match self {
            Self::KeyEvent(event) => Some(event),
            Self::QuorumRosterLink(_)
            | Self::QuorumEpochCheckpoint(_)
            | Self::QuorumCompletedSlot(_) => None,
        }
    }

    /// The leaf kind, which selects its hash domain.
    pub(crate) fn kind(self) -> KeyLogLeafKind {
        match self {
            Self::KeyEvent(_) => KeyLogLeafKind::KeyEvent,
            Self::QuorumRosterLink(_) => KeyLogLeafKind::QuorumRosterLink,
            Self::QuorumEpochCheckpoint(_) => KeyLogLeafKind::QuorumEpochCheckpoint,
            Self::QuorumCompletedSlot(_) => KeyLogLeafKind::QuorumCompletedSlot,
        }
    }

    /// The canonical unsigned body of a quorum leaf. `None` for a key event.
    pub(crate) fn quorum_body(self) -> Option<&'a CanonicalBytes> {
        match self {
            Self::KeyEvent(_) => None,
            Self::QuorumRosterLink(body)
            | Self::QuorumEpochCheckpoint(body)
            | Self::QuorumCompletedSlot(body) => Some(body),
        }
    }

    pub(crate) fn merkle_leaf_input(self) -> Result<Vec<u8>> {
        match self {
            Self::KeyEvent(event) => event.merkle_leaf_input(),
            Self::QuorumRosterLink(body) => {
                KeyLogLeafKind::QuorumRosterLink.leaf_input(body.as_bytes())
            }
            Self::QuorumEpochCheckpoint(body) => {
                KeyLogLeafKind::QuorumEpochCheckpoint.leaf_input(body.as_bytes())
            }
            Self::QuorumCompletedSlot(body) => {
                KeyLogLeafKind::QuorumCompletedSlot.leaf_input(body.as_bytes())
            }
        }
    }
}

// Share the prefix verifier with event-only callers without allocating a second
// collection proportional to the log length. The two implementations are private.
pub(super) trait HistoryEntry {
    fn as_leaf(&self) -> KeyLogHistoryLeaf<'_>;
}

impl HistoryEntry for SignedKeyLogEvent {
    fn as_leaf(&self) -> KeyLogHistoryLeaf<'_> {
        KeyLogHistoryLeaf::KeyEvent(self)
    }
}

impl HistoryEntry for KeyLogHistoryLeaf<'_> {
    fn as_leaf(&self) -> KeyLogHistoryLeaf<'_> {
        *self
    }
}

/// Continuity of key events is independent of the number of intervening leaves.
/// A structural prefix check and lifecycle replay each maintain their own tip.
#[derive(Default)]
pub(super) struct KeyEventTip {
    pub(super) body_hash: Option<Hash>,
    issued_at: Option<u64>,
}

impl KeyEventTip {
    pub(super) fn check(
        &self,
        event: &SignedKeyLogEvent,
        sequence: u64,
        policy: &KeyLogPolicy,
    ) -> Result<()> {
        event.validate_common(
            sequence,
            self.body_hash.as_ref(),
            &policy.log_id,
            &policy.authority_id,
            self.issued_at,
        )
    }

    pub(super) fn advance(&mut self, event: &SignedKeyLogEvent) -> Result<()> {
        self.body_hash = Some(event.event_hash()?);
        self.issued_at = Some(event.body.issued_at);
        Ok(())
    }
}

impl KeyLogState {
    /// Verify every checkpoint and replay the complete history under one policy.
    ///
    /// The position of a leaf is its one-based index in this slice. Supply every
    /// intervening quorum body, including those after the final key event. The
    /// witnessed activations stay scoped to this same immutable history. This
    /// operation neither seals a head nor updates a retained pin.
    ///
    /// # Errors
    ///
    /// Returns an error for incomplete or inconsistent history, a bad signature,
    /// or a transition that violates the key lifecycle.
    pub fn replay_complete(
        leaves: &[KeyLogHistoryLeaf<'_>],
        checkpoints: &[SignedKeyLogCheckpoint],
        activation_commits: &[SignedKeyActivationCommit],
        policy: &KeyLogPolicy,
    ) -> Result<Self> {
        Self::replay_complete_sealed(leaves, checkpoints, activation_commits, policy, None)
    }

    /// [`Self::replay_complete`] under `sealed_through`, the highest position
    /// the caller's verified seals over this same history cover.
    pub(crate) fn replay_complete_sealed(
        leaves: &[KeyLogHistoryLeaf<'_>],
        checkpoints: &[SignedKeyLogCheckpoint],
        activation_commits: &[SignedKeyActivationCommit],
        policy: &KeyLogPolicy,
        sealed_through: Option<SealedHead>,
    ) -> Result<Self> {
        let verified = WitnessedActivationSet::verify_history(
            leaves,
            checkpoints,
            activation_commits,
            policy,
        )?;
        Self::replay_verified(leaves.iter().copied(), &verified, policy, sealed_through)
    }
}
