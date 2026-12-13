//! The one-time state store: the durable record that a release key was
//! issued here and which message, if any, it signed.

use std::collections::HashMap;
use std::sync::Mutex;

use subtle::ConstantTimeEq;

use crate::derive::{MasterId, MasterSecret, CONTEXT_INFO_LEN};
use crate::key::{LmotsIdentifier, LmotsPublicKey, LmotsSignature};

/// Names one release key in a store: the master it derives from and its
/// identifier `I`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KeyTag {
    /// The master secret the key derives from.
    pub master: MasterId,
    /// The key's identifier `I`.
    pub identifier: LmotsIdentifier,
}

/// The record a store keeps when it issues a key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuedKey {
    /// The key's tag.
    pub tag: KeyTag,
    /// The key's public key.
    pub public_key: LmotsPublicKey,
    /// The 137-byte HKDF `info` the key was derived from.
    pub context_info: [u8; CONTEXT_INFO_LEN],
}

/// The one-time state of an issued key. A key only moves forward:
/// `Issued` to `Signed` or `Issued` to `Abandoned`, never back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyState {
    /// Issued; has signed nothing.
    Issued,
    /// Signed exactly one message.
    Signed {
        /// SHA-256 of the message.
        message_digest: [u8; 32],
        /// The one signature.
        signature: LmotsSignature,
    },
    /// Abandoned after a restore; never signs.
    Abandoned,
}

/// Result of a successful [`OneTimeStateStore::commit`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommitOutcome {
    /// This call recorded the signature, durably.
    Committed,
    /// The same message was already committed; the stored signature is
    /// returned and the offered one is discarded.
    AlreadyCommittedSame(LmotsSignature),
}

/// Why a store refuses to open as a rollback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RollbackReason {
    /// The marker file is missing beside an existing database.
    MarkerMissing,
    /// The database is missing beside an existing marker file.
    DatabaseMissing,
    /// The marker names a different store instance.
    InstanceMismatch,
    /// The database's commit counter is lower than the marker's.
    CounterBehind,
}

/// Every way a state store can fail. Each one denies.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The store, or the tag, belongs to a different master secret.
    #[error("the state store is bound to a different master secret")]
    WrongMaster,
    /// The store's files are older than its marker, or one of them is
    /// missing: a restored backup cannot re-arm a used key.
    #[error("the state store was rolled back or partly removed: {0:?}")]
    RolledBack(RollbackReason),
    /// A different record already exists under this tag.
    #[error("a different key is already recorded under this tag")]
    IssueConflict,
    /// An issued-key record whose public key does not match its tag, or
    /// whose `q` is not 0.
    #[error("the issued-key record is inconsistent")]
    InvalidRecord,
    /// `commit` named a key this store never issued.
    #[error("the key was not issued by this store")]
    KeyNotIssued,
    /// `commit` named an abandoned key.
    #[error("the key is abandoned")]
    KeyAbandoned,
    /// The key already signed a different message.
    #[error("the key already signed a different message")]
    AlreadySignedDifferentMessage,
    /// Stored data does not parse, or has an unknown schema.
    #[error("the state store is corrupt: {0}")]
    Corrupt(&'static str),
    /// A lock was poisoned by a panic in another thread.
    #[error("the state store lock is poisoned")]
    Poisoned,
    /// A file operation failed.
    #[error("state store I/O: {0}")]
    Io(#[from] std::io::Error),
    /// The operating system's random number source failed.
    #[cfg(feature = "sqlite-store")]
    #[error("operating system randomness: {0}")]
    Randomness(String),
    /// SQLite failed.
    #[cfg(feature = "sqlite-store")]
    #[error("state store SQLite: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

/// A durable record of one-time key use, bound to one master secret.
pub trait OneTimeStateStore: Send + Sync {
    /// The identity of the master secret this store is bound to.
    ///
    /// # Errors
    ///
    /// A [`StoreError`] if the store cannot answer.
    fn master(&self) -> Result<MasterId, StoreError>;

    /// Records `key` as issued. Idempotent for an identical record; a
    /// different record under the same tag is [`StoreError::IssueConflict`].
    /// Never changes the state of a key that exists.
    ///
    /// # Errors
    ///
    /// A [`StoreError`].
    fn issue(&self, key: &IssuedKey) -> Result<(), StoreError>;

    /// The state of the key, or `None` if this store never issued it.
    ///
    /// # Errors
    ///
    /// A [`StoreError`].
    fn state(&self, tag: &KeyTag) -> Result<Option<KeyState>, StoreError>;

    /// Records that the key signed the message with this digest. Durable
    /// before it returns. Moves `Issued` to `Signed`; returns the stored
    /// signature if the same digest is already recorded.
    ///
    /// # Errors
    ///
    /// [`StoreError::AlreadySignedDifferentMessage`],
    /// [`StoreError::KeyAbandoned`], [`StoreError::KeyNotIssued`] or another
    /// [`StoreError`].
    fn commit(
        &self,
        tag: &KeyTag,
        message_digest: &[u8; 32],
        signature: &LmotsSignature,
    ) -> Result<CommitOutcome, StoreError>;
}

/// Decides a commit against the current state of the key. Shared by both
/// stores so they agree exactly.
pub(crate) fn decide_commit(
    state: Option<&KeyState>,
    message_digest: &[u8; 32],
) -> Result<Option<CommitOutcome>, StoreError> {
    match state {
        None => Err(StoreError::KeyNotIssued),
        Some(KeyState::Abandoned) => Err(StoreError::KeyAbandoned),
        Some(KeyState::Issued) => Ok(None),
        Some(KeyState::Signed {
            message_digest: stored,
            signature,
        }) => {
            if bool::from(stored.as_slice().ct_eq(message_digest.as_slice())) {
                Ok(Some(CommitOutcome::AlreadyCommittedSame(signature.clone())))
            } else {
                Err(StoreError::AlreadySignedDifferentMessage)
            }
        }
    }
}

/// Checks that an issued-key record is internally consistent: the public
/// key carries the tag's identifier and Chio's `q = 0`.
pub(crate) fn validate_issued(key: &IssuedKey) -> Result<(), StoreError> {
    if key.public_key.identifier() == &key.tag.identifier && key.public_key.q() == 0 {
        Ok(())
    } else {
        Err(StoreError::InvalidRecord)
    }
}

struct MemoryEntry {
    key: IssuedKey,
    state: KeyState,
}

/// An in-memory store, for tests and single-process tools. Nothing survives
/// the process, so it must not back real release keys.
pub struct MemoryStateStore {
    master: MasterId,
    keys: Mutex<HashMap<LmotsIdentifier, MemoryEntry>>,
}

impl MemoryStateStore {
    /// An empty store bound to `master`.
    #[must_use]
    pub fn new(master: &MasterSecret) -> Self {
        Self {
            master: master.id(),
            keys: Mutex::new(HashMap::new()),
        }
    }

    /// Moves every `Issued` key to `Abandoned` and returns how many moved.
    ///
    /// # Errors
    ///
    /// [`StoreError::Poisoned`].
    pub fn abandon_unsigned(&self) -> Result<u64, StoreError> {
        let mut keys = self.keys.lock().map_err(|_| StoreError::Poisoned)?;
        let mut moved = 0_u64;
        for entry in keys.values_mut() {
            if entry.state == KeyState::Issued {
                entry.state = KeyState::Abandoned;
                moved += 1;
            }
        }
        Ok(moved)
    }

    fn check_master(&self, tag: &KeyTag) -> Result<(), StoreError> {
        if tag.master == self.master {
            Ok(())
        } else {
            Err(StoreError::WrongMaster)
        }
    }
}

impl OneTimeStateStore for MemoryStateStore {
    fn master(&self) -> Result<MasterId, StoreError> {
        Ok(self.master)
    }

    fn issue(&self, key: &IssuedKey) -> Result<(), StoreError> {
        self.check_master(&key.tag)?;
        validate_issued(key)?;
        let mut keys = self.keys.lock().map_err(|_| StoreError::Poisoned)?;
        match keys.get(&key.tag.identifier) {
            Some(entry) if entry.key == *key => Ok(()),
            Some(_) => Err(StoreError::IssueConflict),
            None => {
                keys.insert(
                    key.tag.identifier,
                    MemoryEntry {
                        key: key.clone(),
                        state: KeyState::Issued,
                    },
                );
                Ok(())
            }
        }
    }

    fn state(&self, tag: &KeyTag) -> Result<Option<KeyState>, StoreError> {
        self.check_master(tag)?;
        let keys = self.keys.lock().map_err(|_| StoreError::Poisoned)?;
        Ok(keys.get(&tag.identifier).map(|entry| entry.state.clone()))
    }

    fn commit(
        &self,
        tag: &KeyTag,
        message_digest: &[u8; 32],
        signature: &LmotsSignature,
    ) -> Result<CommitOutcome, StoreError> {
        self.check_master(tag)?;
        let mut keys = self.keys.lock().map_err(|_| StoreError::Poisoned)?;
        let entry = keys.get_mut(&tag.identifier);
        let current = entry.as_ref().map(|entry| &entry.state);
        if let Some(outcome) = decide_commit(current, message_digest)? {
            return Ok(outcome);
        }
        let entry = entry.ok_or(StoreError::KeyNotIssued)?;
        entry.state = KeyState::Signed {
            message_digest: *message_digest,
            signature: signature.clone(),
        };
        Ok(CommitOutcome::Committed)
    }
}
