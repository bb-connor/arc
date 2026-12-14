//! Positions in the key log.

use serde::{Deserialize, Serialize};

use crate::{KeyringError, Result};

/// One position in the key log: a tree size. The key log has one checkpoint
/// per event, so the event at sequence `n` is first included at tree size
/// `n + 1`, and an artifact anchored to the checkpoint at sequence `n` sits
/// at position `n + 1`.
///
/// One unit for every comparison: an artifact at position `p` is judged by
/// the events with `sequence < p`, and a key verifies it iff
/// `activated_position <= p < deactivated_position`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LogPosition(u64);

impl LogPosition {
    /// The position of a tree of `tree_size` leaves.
    #[must_use]
    pub const fn from_tree_size(tree_size: u64) -> Self {
        Self(tree_size)
    }

    /// The tree size that first includes the event or checkpoint at
    /// `sequence`.
    pub fn including_sequence(sequence: u64) -> Result<Self> {
        sequence
            .checked_add(1)
            .map(Self)
            .ok_or(KeyringError::NumericRange)
    }

    /// The tree size this position names.
    #[must_use]
    pub const fn tree_size(self) -> u64 {
        self.0
    }
}

impl core::fmt::Display for LogPosition {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(formatter, "tree size {}", self.0)
    }
}
