//! The two results of a key-status verification (master plan 5.1).

use crate::{KeyLogPin, KeyRecord, KeyringError, LogPosition, Result};

/// A key judged valid for an artifact at the artifact's anchored position.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedKey {
    record: KeyRecord,
    anchor_position: LogPosition,
    provisional_after: Option<LogPosition>,
}

impl VerifiedKey {
    pub(crate) fn new(
        record: KeyRecord,
        anchor_position: LogPosition,
        provisional_after: Option<LogPosition>,
    ) -> Self {
        Self {
            record,
            anchor_position,
            provisional_after,
        }
    }

    /// The key's record as replayed from the retained log.
    #[must_use]
    pub fn record(&self) -> &KeyRecord {
        &self.record
    }

    /// The key-log position the artifact is anchored at.
    #[must_use]
    pub fn anchor_position(&self) -> LogPosition {
        self.anchor_position
    }

    /// `Some(s)`: no sealed head covers the log after position `s`, so a
    /// status change after `s` is provisional and a sealed head that
    /// disagrees may still drop it. `s` is position zero when nothing is
    /// sealed. `None`: a sealed head covers the anchor position.
    #[must_use]
    pub fn provisional_after(&self) -> Option<LogPosition> {
        self.provisional_after
    }
}

/// The result of every keyring entry point that verifies an artifact's key.
/// There is no third result and no bare success.
///
/// `KeyStatusArchiveVerified` proves only the key's status at the anchored
/// position, from a retained log that a sealed head at or after that position
/// covers. It does not prove the artifact itself: the anchor that gives the
/// artifact its position is an ML-DSA `KeyLogTimeAnchor` signature, which a
/// lattice break could forge to backdate a new artifact to an old, sealed
/// position. An artifact is archive-verified only when its own hash is also
/// included in a sealed log at or before that position; that result belongs
/// to the receipt-log verifier, which must require both proofs.
#[must_use]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyStatusVerification {
    /// Every check passed, but no sealed head covers the anchor position.
    SignatureVerified(VerifiedKey),
    /// A sealed head at or after the anchor position covers the key's
    /// status, and no provisional event decides the verdict.
    KeyStatusArchiveVerified {
        key: VerifiedKey,
        sealed_head: KeyLogPin,
    },
}

impl KeyStatusVerification {
    /// The verified key, whichever result this is.
    #[must_use]
    pub fn key(&self) -> &VerifiedKey {
        match self {
            Self::SignatureVerified(key) | Self::KeyStatusArchiveVerified { key, .. } => key,
        }
    }

    #[must_use]
    pub fn is_key_status_archive_verified(&self) -> bool {
        matches!(self, Self::KeyStatusArchiveVerified { .. })
    }

    /// The key and the sealed head that covers it, or
    /// [`KeyringError::NotArchiveVerified`].
    pub fn require_key_status_archive_verified(self) -> Result<(VerifiedKey, KeyLogPin)> {
        match self {
            Self::KeyStatusArchiveVerified { key, sealed_head } => Ok((key, sealed_head)),
            Self::SignatureVerified(_) => Err(KeyringError::NotArchiveVerified),
        }
    }
}
