//! The one-time rule: a key signs one message, the record of it is durable
//! before the signature is returned, a key signs only in the store that
//! issued it, and a restored database cannot re-arm a used key.
//!
//! Each store test runs against `MemoryStateStore` and, with the default
//! `sqlite-store` feature, against `SqliteStateStore`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use chio_lms::{
    verify, CommitOutcome, IssuedKey, KeyState, KeyTag, LmotsSignature, LmsError, MasterSecret,
    MemoryStateStore, OneTimeSigner, OneTimeStateStore, ReleaseKeyContext, ReleasePurpose,
    StoreError,
};
#[cfg(feature = "sqlite-store")]
use chio_lms::{RollbackReason, SqliteStateStore};
use sha2::{Digest, Sha256};
#[cfg(feature = "sqlite-store")]
use std::path::{Path, PathBuf};

fn master() -> MasterSecret {
    MasterSecret::from_bytes([0x42; 32]).unwrap()
}

fn other_master() -> MasterSecret {
    MasterSecret::from_bytes([0x24; 32]).unwrap()
}

fn context(nonce: u8) -> ReleaseKeyContext {
    ReleaseKeyContext {
        purpose: ReleasePurpose::Escrow,
        chain_id: [0x01; 32],
        contract: [0x02; 20],
        subject: [0x03; 32],
        party: [0x04; 20],
        nonce: [nonce; 32],
    }
}

fn digest(message: &[u8]) -> [u8; 32] {
    Sha256::digest(message).into()
}

const FIRST: &[u8] = b"release escrow to beneficiary";
const SECOND: &[u8] = b"release escrow to someone else";

/// A store under test, with its files when it has any.
enum Store {
    Memory(MemoryStateStore),
    #[cfg(feature = "sqlite-store")]
    Sqlite {
        store: SqliteStateStore,
        files: Files,
    },
}

#[cfg(feature = "sqlite-store")]
struct Files {
    _dir: tempfile::TempDir,
    db: PathBuf,
    marker: PathBuf,
}

#[cfg(feature = "sqlite-store")]
impl Files {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("lmots.sqlite3");
        let marker = dir.path().join("lmots.marker");
        Self {
            _dir: dir,
            db,
            marker,
        }
    }

    fn open(&self, master: &MasterSecret) -> Result<SqliteStateStore, StoreError> {
        SqliteStateStore::open(&self.db, &self.marker, master)
    }
}

impl Store {
    #[cfg(feature = "sqlite-store")]
    fn all(master: &MasterSecret) -> Vec<Self> {
        let files = Files::new();
        let store = files.open(master).unwrap();
        vec![
            Self::Memory(MemoryStateStore::new(master)),
            Self::Sqlite { store, files },
        ]
    }

    #[cfg(not(feature = "sqlite-store"))]
    fn all(master: &MasterSecret) -> Vec<Self> {
        vec![Self::Memory(MemoryStateStore::new(master))]
    }

    fn name(&self) -> &'static str {
        match self {
            Self::Memory(_) => "memory",
            #[cfg(feature = "sqlite-store")]
            Self::Sqlite { .. } => "sqlite",
        }
    }

    fn as_dyn(&self) -> &dyn OneTimeStateStore {
        match self {
            Self::Memory(store) => store,
            #[cfg(feature = "sqlite-store")]
            Self::Sqlite { store, .. } => store,
        }
    }

    fn abandon_unsigned(&self) -> u64 {
        match self {
            Self::Memory(store) => store.abandon_unsigned().unwrap(),
            #[cfg(feature = "sqlite-store")]
            Self::Sqlite { store, .. } => store.abandon_unsigned().unwrap(),
        }
    }

    /// Drops a durable store, then opens its files as `wrong` and as
    /// `right`. `None` for a memory store, which has no files.
    fn reopen_as(
        self,
        wrong: &MasterSecret,
        right: &MasterSecret,
    ) -> Option<(Result<(), StoreError>, Result<(), StoreError>)> {
        match self {
            Self::Memory(_) => {
                let _ = (wrong, right);
                None
            }
            #[cfg(feature = "sqlite-store")]
            Self::Sqlite { store, files } => {
                drop(store);
                let as_wrong = files.open(wrong).map(drop);
                let as_right = files.open(right).map(drop);
                Some((as_wrong, as_right))
            }
        }
    }

    /// Drops and reopens a durable store; a memory store stays as it is.
    fn reopen(self, master: &MasterSecret) -> Self {
        match self {
            Self::Memory(store) => {
                let _ = master;
                Self::Memory(store)
            }
            #[cfg(feature = "sqlite-store")]
            Self::Sqlite { store, files } => {
                drop(store);
                let store = files.open(master).unwrap();
                Self::Sqlite { store, files }
            }
        }
    }
}

fn tag_for(
    master: &MasterSecret,
    signer: &OneTimeSigner<'_>,
    context: &ReleaseKeyContext,
) -> KeyTag {
    KeyTag {
        master: master.id(),
        identifier: *signer.public_key(context).unwrap().identifier(),
    }
}

#[test]
fn sign_requires_an_issued_key() {
    let master = master();
    for store in Store::all(&master) {
        let signer = OneTimeSigner::new(&master, store.as_dyn()).unwrap();
        let result = signer.sign(&context(1), FIRST);
        assert!(
            matches!(result, Err(LmsError::KeyNotIssuedHere)),
            "{}: {result:?}",
            store.name()
        );
        // Issuing another key does not make this one signable.
        signer.issue(&context(2)).unwrap();
        assert!(matches!(
            signer.sign(&context(1), FIRST),
            Err(LmsError::KeyNotIssuedHere)
        ));
    }
}

#[test]
fn public_key_lookup_never_issues() {
    let master = master();
    for store in Store::all(&master) {
        let signer = OneTimeSigner::new(&master, store.as_dyn()).unwrap();
        for _ in 0..2 {
            assert!(
                matches!(
                    signer.public_key(&context(1)),
                    Err(LmsError::KeyNotIssuedHere)
                ),
                "{}",
                store.name()
            );
        }
        // The lookup left nothing behind: signing still refuses.
        assert!(matches!(
            signer.sign(&context(1), FIRST),
            Err(LmsError::KeyNotIssuedHere)
        ));
        let issued = signer.issue(&context(1)).unwrap();
        assert_eq!(signer.public_key(&context(1)).unwrap(), issued);
        let tag = tag_for(&master, &signer, &context(1));
        assert_eq!(store.as_dyn().state(&tag).unwrap(), Some(KeyState::Issued));
    }
}

#[test]
fn same_message_returns_the_same_signature() {
    let master = master();
    for store in Store::all(&master) {
        let signer = OneTimeSigner::new(&master, store.as_dyn()).unwrap();
        let public_key = signer.issue(&context(1)).unwrap();
        let first = signer.sign(&context(1), FIRST).unwrap();
        let again = signer.sign(&context(1), FIRST).unwrap();
        assert_eq!(first, again, "{}", store.name());
        verify(&public_key, FIRST, first.as_bytes()).unwrap();
        // Issuing again is idempotent and returns the same key.
        assert_eq!(signer.issue(&context(1)).unwrap(), public_key);
    }
}

#[test]
fn second_message_is_refused_and_no_signature_is_returned() {
    let master = master();
    for store in Store::all(&master) {
        let signer = OneTimeSigner::new(&master, store.as_dyn()).unwrap();
        signer.issue(&context(1)).unwrap();
        let first = signer.sign(&context(1), FIRST).unwrap();
        let second = signer.sign(&context(1), SECOND);
        assert!(
            matches!(second, Err(LmsError::KeyAlreadyUsed)),
            "{}: {second:?}",
            store.name()
        );
        // Re-issuing does not re-arm the key.
        signer.issue(&context(1)).unwrap();
        assert!(matches!(
            signer.sign(&context(1), SECOND),
            Err(LmsError::KeyAlreadyUsed)
        ));
        let tag = tag_for(&master, &signer, &context(1));
        assert_eq!(
            store.as_dyn().state(&tag).unwrap(),
            Some(KeyState::Signed {
                message_digest: digest(FIRST),
                signature: first,
            })
        );
    }
}

/// Forwards everything except `commit`, which fails without recording.
struct FailingCommit<'a> {
    inner: &'a dyn OneTimeStateStore,
}

impl OneTimeStateStore for FailingCommit<'_> {
    fn master(&self) -> Result<chio_lms::MasterId, StoreError> {
        self.inner.master()
    }
    fn issue(&self, key: &IssuedKey) -> Result<(), StoreError> {
        self.inner.issue(key)
    }
    fn state(&self, tag: &KeyTag) -> Result<Option<KeyState>, StoreError> {
        self.inner.state(tag)
    }
    fn commit(
        &self,
        _tag: &KeyTag,
        _message_digest: &[u8; 32],
        _signature: &LmotsSignature,
    ) -> Result<CommitOutcome, StoreError> {
        Err(StoreError::Io(std::io::Error::other("disk full")))
    }
}

#[test]
fn signature_is_durable_before_it_is_returned() {
    let master = master();
    for store in Store::all(&master) {
        let failing = FailingCommit {
            inner: store.as_dyn(),
        };
        let signer = OneTimeSigner::new(&master, &failing).unwrap();
        signer.issue(&context(1)).unwrap();
        let result = signer.sign(&context(1), FIRST);
        assert!(
            matches!(result, Err(LmsError::Store(StoreError::Io(_)))),
            "{}: {result:?}",
            store.name()
        );
        let tag = tag_for(&master, &signer, &context(1));
        assert_eq!(store.as_dyn().state(&tag).unwrap(), Some(KeyState::Issued));

        // The key is still unused, so the real store can sign either message
        // once; the failed attempt released nothing.
        let real = OneTimeSigner::new(&master, store.as_dyn()).unwrap();
        let signature = real.sign(&context(1), SECOND).unwrap();
        let public_key = real.public_key(&context(1)).unwrap();
        verify(&public_key, SECOND, signature.as_bytes()).unwrap();
    }
}

#[test]
fn abandoned_keys_cannot_sign() {
    let master = master();
    for store in Store::all(&master) {
        let signer = OneTimeSigner::new(&master, store.as_dyn()).unwrap();
        signer.issue(&context(1)).unwrap();
        signer.issue(&context(2)).unwrap();
        let used = signer.sign(&context(2), FIRST).unwrap();

        assert_eq!(store.abandon_unsigned(), 1, "{}", store.name());
        assert_eq!(store.abandon_unsigned(), 0);

        for message in [FIRST, SECOND] {
            assert!(matches!(
                signer.sign(&context(1), message),
                Err(LmsError::KeyAbandoned)
            ));
        }
        assert!(matches!(
            signer.issue(&context(1)),
            Err(LmsError::KeyAbandoned)
        ));
        let tag = tag_for(&master, &signer, &context(1));
        assert_eq!(
            store.as_dyn().state(&tag).unwrap(),
            Some(KeyState::Abandoned)
        );
        // A direct commit is refused too.
        assert!(matches!(
            store.as_dyn().commit(&tag, &digest(FIRST), &used),
            Err(StoreError::KeyAbandoned)
        ));

        // The signed key keeps its one signature.
        assert_eq!(signer.sign(&context(2), FIRST).unwrap(), used);

        // Still abandoned after a reopen.
        let store = store.reopen(&master);
        let signer = OneTimeSigner::new(&master, store.as_dyn()).unwrap();
        assert!(matches!(
            signer.sign(&context(1), FIRST),
            Err(LmsError::KeyAbandoned)
        ));
        assert_eq!(signer.sign(&context(2), FIRST).unwrap(), used);
    }
}

#[test]
fn store_refuses_another_master() {
    let master = master();
    let other = other_master();
    for store in Store::all(&master) {
        assert!(
            matches!(
                OneTimeSigner::new(&other, store.as_dyn()),
                Err(LmsError::WrongMaster)
            ),
            "{}",
            store.name()
        );
        let signer = OneTimeSigner::new(&master, store.as_dyn()).unwrap();
        let public_key = signer.issue(&context(1)).unwrap();
        let foreign = KeyTag {
            master: other.id(),
            identifier: *public_key.identifier(),
        };
        assert!(matches!(
            store.as_dyn().state(&foreign),
            Err(StoreError::WrongMaster)
        ));
        if let Some((as_other, as_master)) = store.reopen_as(&other, &master) {
            assert!(matches!(as_other, Err(StoreError::WrongMaster)));
            as_master.unwrap();
        }
    }
}

#[test]
fn fresh_store_refuses_keys_issued_elsewhere() {
    let master = master();
    let issued_here = Store::all(&master);
    let fresh = Store::all(&master);
    for (here, elsewhere) in issued_here.iter().zip(&fresh) {
        let signer = OneTimeSigner::new(&master, here.as_dyn()).unwrap();
        signer.issue(&context(1)).unwrap();
        signer.issue(&context(2)).unwrap();
        signer.sign(&context(2), FIRST).unwrap();

        let restored = OneTimeSigner::new(&master, elsewhere.as_dyn()).unwrap();
        for nonce in [1, 2] {
            for message in [FIRST, SECOND] {
                assert!(
                    matches!(
                        restored.sign(&context(nonce), message),
                        Err(LmsError::KeyNotIssuedHere)
                    ),
                    "{}",
                    elsewhere.name()
                );
            }
            assert!(matches!(
                restored.public_key(&context(nonce)),
                Err(LmsError::KeyNotIssuedHere)
            ));
        }
    }
}

#[test]
fn issue_conflict_and_inconsistent_records_are_refused() {
    let master = master();
    for store in Store::all(&master) {
        let signer = OneTimeSigner::new(&master, store.as_dyn()).unwrap();
        let public_key = signer.issue(&context(1)).unwrap();
        let tag = tag_for(&master, &signer, &context(1));
        let mut info = context(1).to_info();
        info[136] ^= 1;
        let conflicting = IssuedKey {
            tag,
            public_key,
            context_info: info,
        };
        assert!(
            matches!(
                store.as_dyn().issue(&conflicting),
                Err(StoreError::IssueConflict)
            ),
            "{}",
            store.name()
        );

        let other_key = signer.issue(&context(2)).unwrap();
        let mismatched = IssuedKey {
            tag,
            public_key: other_key,
            context_info: context(1).to_info(),
        };
        assert!(matches!(
            store.as_dyn().issue(&mismatched),
            Err(StoreError::InvalidRecord)
        ));
        assert_eq!(store.as_dyn().state(&tag).unwrap(), Some(KeyState::Issued));
    }
}

#[test]
fn illegal_state_transitions_are_refused() {
    let master = master();
    for store in Store::all(&master) {
        let name = store.name();
        let signer = OneTimeSigner::new(&master, store.as_dyn()).unwrap();
        let used_key = signer.issue(&context(1)).unwrap();
        let abandoned_key = signer.issue(&context(2)).unwrap();
        let used_signature = signer.sign(&context(1), FIRST).unwrap();
        assert_eq!(store.abandon_unsigned(), 1, "{name}");
        let used = KeyTag {
            master: master.id(),
            identifier: *used_key.identifier(),
        };
        let abandoned = KeyTag {
            master: master.id(),
            identifier: *abandoned_key.identifier(),
        };
        let never_issued = KeyTag {
            master: master.id(),
            identifier: chio_lms::LmotsIdentifier::from_bytes([0xee; 16]),
        };
        let backend = store.as_dyn();
        let used_state = Some(KeyState::Signed {
            message_digest: digest(FIRST),
            signature: used_signature.clone(),
        });

        // used -> used with another message.
        assert!(
            matches!(
                backend.commit(&used, &digest(SECOND), &used_signature),
                Err(StoreError::AlreadySignedDifferentMessage)
            ),
            "{name}"
        );
        // used -> used with the same message returns the stored signature
        // and does not replace it.
        let other_bytes = {
            let mut bytes = *used_signature.as_bytes();
            bytes[40] ^= 1;
            LmotsSignature::from_bytes(&bytes).unwrap()
        };
        assert_eq!(
            backend.commit(&used, &digest(FIRST), &other_bytes).unwrap(),
            CommitOutcome::AlreadyCommittedSame(used_signature.clone())
        );
        // used -> abandoned: abandoning leaves a used key used.
        assert_eq!(store.abandon_unsigned(), 0, "{name}");
        // abandoned -> used.
        assert!(matches!(
            backend.commit(&abandoned, &digest(FIRST), &used_signature),
            Err(StoreError::KeyAbandoned)
        ));
        // used -> issued and abandoned -> issued: re-issuing changes nothing.
        signer.issue(&context(1)).unwrap();
        assert!(matches!(
            signer.issue(&context(2)),
            Err(LmsError::KeyAbandoned)
        ));
        // nothing -> used: a commit cannot create a key.
        assert!(matches!(
            backend.commit(&never_issued, &digest(FIRST), &used_signature),
            Err(StoreError::KeyNotIssued)
        ));

        assert_eq!(backend.state(&used).unwrap(), used_state, "{name}");
        assert_eq!(
            backend.state(&abandoned).unwrap(),
            Some(KeyState::Abandoned)
        );
        assert_eq!(backend.state(&never_issued).unwrap(), None);

        // The same holds after a reopen.
        let store = store.reopen(&master);
        assert_eq!(store.as_dyn().state(&used).unwrap(), used_state, "{name}");
        assert_eq!(
            store.as_dyn().state(&abandoned).unwrap(),
            Some(KeyState::Abandoned)
        );
    }
}

#[test]
fn concurrent_signers_release_one_message() {
    let master = master();
    for store in Store::all(&master) {
        let signer = OneTimeSigner::new(&master, store.as_dyn()).unwrap();
        let public_key = signer.issue(&context(1)).unwrap();

        let results: Vec<(usize, Result<LmotsSignature, LmsError>)> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|thread| {
                    let master = &master;
                    let store = &store;
                    scope.spawn(move || {
                        let message = if thread % 2 == 0 { FIRST } else { SECOND };
                        let signer = OneTimeSigner::new(master, store.as_dyn()).unwrap();
                        (thread, signer.sign(&context(1), message))
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect()
        });

        let tag = tag_for(&master, &signer, &context(1));
        let Some(KeyState::Signed {
            message_digest,
            signature,
        }) = store.as_dyn().state(&tag).unwrap()
        else {
            panic!("{}: the key must be signed", store.name());
        };
        let winner = if message_digest == digest(FIRST) {
            FIRST
        } else {
            assert_eq!(message_digest, digest(SECOND));
            SECOND
        };
        verify(&public_key, winner, signature.as_bytes()).unwrap();

        let mut released = 0;
        for (thread, result) in results {
            let message = if thread % 2 == 0 { FIRST } else { SECOND };
            match result {
                Ok(returned) => {
                    assert_eq!(
                        message,
                        winner,
                        "{}: a losing message was signed",
                        store.name()
                    );
                    assert_eq!(returned, signature);
                    released += 1;
                }
                Err(LmsError::KeyAlreadyUsed) => assert_ne!(message, winner),
                Err(error) => panic!("{}: unexpected {error:?}", store.name()),
            }
        }
        assert_eq!(released, 4, "{}", store.name());
    }
}

#[cfg(feature = "sqlite-store")]
mod sqlite {
    use super::*;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    // Inspect both durable records before any store call can repair the marker.
    impl Files {
        fn reader(&self) -> rusqlite::Result<rusqlite::Connection> {
            rusqlite::Connection::open_with_flags(
                &self.db,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
        }

        fn head(&self) -> rusqlite::Result<(Vec<u8>, i64)> {
            self.reader()?
                .query_row("SELECT instance_id, commit_counter FROM meta", [], |row| {
                    Ok((row.get(0)?, row.get(1)?))
                })
        }

        fn check_counters(&self, committed: i64, published: u64) -> TestResult {
            let (instance, counter) = self.head()?;
            assert_eq!(counter, committed);
            let bytes = std::fs::read(&self.marker)?;
            assert_eq!(bytes.len(), 56);
            let (magic, rest) = bytes.split_at(16);
            let (marker_instance, marker_counter) = rest.split_at(32);
            assert_eq!(magic, b"chio.lms.marker1");
            assert_eq!(marker_instance, instance.as_slice());
            assert_eq!(u64::from_be_bytes(marker_counter.try_into()?), published);
            Ok(())
        }
    }

    /// Forwards to the inner store, and panics after the inner `commit` has
    /// returned `Committed`: a crash between the durable record and the
    /// release of the signature.
    struct CrashAfterCommit<'a> {
        inner: &'a SqliteStateStore,
    }

    impl OneTimeStateStore for CrashAfterCommit<'_> {
        fn master(&self) -> Result<chio_lms::MasterId, StoreError> {
            self.inner.master()
        }
        fn issue(&self, key: &IssuedKey) -> Result<(), StoreError> {
            self.inner.issue(key)
        }
        fn state(&self, tag: &KeyTag) -> Result<Option<KeyState>, StoreError> {
            self.inner.state(tag)
        }
        fn commit(
            &self,
            tag: &KeyTag,
            message_digest: &[u8; 32],
            signature: &LmotsSignature,
        ) -> Result<CommitOutcome, StoreError> {
            let outcome = self.inner.commit(tag, message_digest, signature)?;
            assert_eq!(outcome, CommitOutcome::Committed);
            panic!("simulated crash after a durable commit");
        }
    }

    fn copy(from: &Path, to: &Path) {
        std::fs::copy(from, to).unwrap();
    }

    fn assert_no_wal(files: &Files) {
        // The last connection to close checkpoints and removes the WAL, so
        // the database file alone is the whole database.
        let mut wal = files.db.clone().into_os_string();
        wal.push("-wal");
        assert!(!Path::new(&wal).exists());
    }

    /// Forwards to the inner store, and panics in `commit` before calling
    /// it: a crash before the `used` mark is written.
    struct CrashBeforeCommit<'a> {
        inner: &'a SqliteStateStore,
    }

    impl OneTimeStateStore for CrashBeforeCommit<'_> {
        fn master(&self) -> Result<chio_lms::MasterId, StoreError> {
            self.inner.master()
        }
        fn issue(&self, key: &IssuedKey) -> Result<(), StoreError> {
            self.inner.issue(key)
        }
        fn state(&self, tag: &KeyTag) -> Result<Option<KeyState>, StoreError> {
            self.inner.state(tag)
        }
        fn commit(
            &self,
            _tag: &KeyTag,
            _message_digest: &[u8; 32],
            _signature: &LmotsSignature,
        ) -> Result<CommitOutcome, StoreError> {
            panic!("simulated crash before the used mark");
        }
    }

    #[test]
    fn crash_before_commit_yields_no_signature() {
        let master = master();
        let files = Files::new();
        let store = files.open(&master).unwrap();
        let public_key = OneTimeSigner::new(&master, &store)
            .unwrap()
            .issue(&context(1))
            .unwrap();

        let crashing = CrashBeforeCommit { inner: &store };
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let signer = OneTimeSigner::new(&master, &crashing).unwrap();
            signer.sign(&context(1), FIRST)
        }));
        assert!(outcome.is_err(), "no signature may reach the caller");
        drop(store);

        // After the restart the key is still unused: nothing was released,
        // so it may sign one message, and then only that one.
        let store = files.open(&master).unwrap();
        let tag = KeyTag {
            master: master.id(),
            identifier: *public_key.identifier(),
        };
        assert_eq!(store.state(&tag).unwrap(), Some(KeyState::Issued));
        let signer = OneTimeSigner::new(&master, &store).unwrap();
        let signature = signer.sign(&context(1), SECOND).unwrap();
        verify(&public_key, SECOND, signature.as_bytes()).unwrap();
        assert!(matches!(
            signer.sign(&context(1), FIRST),
            Err(LmsError::KeyAlreadyUsed)
        ));
    }

    #[test]
    fn schema_refuses_unrepresentable_rows() {
        let master = master();
        let files = Files::new();
        let (issued, used) = {
            let store = files.open(&master).unwrap();
            let signer = OneTimeSigner::new(&master, &store).unwrap();
            let issued = signer.issue(&context(1)).unwrap();
            let used = signer.issue(&context(2)).unwrap();
            signer.sign(&context(2), FIRST).unwrap();
            (issued, used)
        };
        {
            let connection = rusqlite::Connection::open(&files.db).unwrap();
            let issued_id = issued.identifier().as_bytes().to_vec();
            let used_id = used.identifier().as_bytes().to_vec();
            for (sql, identifier) in [
                // Not one of the three states.
                (
                    "UPDATE lmots_keys SET state = 'signed' WHERE identifier = ?1",
                    &issued_id,
                ),
                // Used without a signature.
                (
                    "UPDATE lmots_keys SET state = 'used' WHERE identifier = ?1",
                    &issued_id,
                ),
                // Used and abandoned at once.
                (
                    "UPDATE lmots_keys SET state = 'abandoned' WHERE identifier = ?1",
                    &used_id,
                ),
                // Issued but holding a signature.
                (
                    "UPDATE lmots_keys SET state = 'issued' WHERE identifier = ?1",
                    &used_id,
                ),
                // A signature without its digest.
                (
                    "UPDATE lmots_keys SET message_digest = NULL WHERE identifier = ?1",
                    &used_id,
                ),
            ] {
                assert!(
                    connection.execute(sql, [identifier]).is_err(),
                    "the schema accepted: {sql}"
                );
            }
        }
        let store = files.open(&master).unwrap();
        let signer = OneTimeSigner::new(&master, &store).unwrap();
        assert!(matches!(
            signer.sign(&context(2), SECOND),
            Err(LmsError::KeyAlreadyUsed)
        ));
        signer.sign(&context(1), SECOND).unwrap();
    }

    /// A durable `used` row cannot release bytes on either open handle
    /// until the marker catches up, including on direct commit replay.
    #[cfg(unix)]
    #[test]
    fn marker_failure_after_the_mark_releases_nothing_and_the_key_stays_used() -> TestResult {
        use std::io::ErrorKind::PermissionDenied;
        use std::os::unix::fs::PermissionsExt;

        fn committed_signature(files: &Files, tag: &KeyTag) -> TestResult<LmotsSignature> {
            let bytes: Vec<u8> = files.reader()?.query_row(
                "SELECT signature FROM lmots_keys WHERE identifier = ?1
                 AND state = 'used' AND message_digest = ?2",
                rusqlite::params![
                    tag.identifier.as_bytes().as_slice(),
                    digest(FIRST).as_slice()
                ],
                |row| row.get(0),
            )?;
            Ok(LmotsSignature::from_bytes(&bytes)?)
        }

        fn assert_blocked(result: Result<LmotsSignature, LmsError>) {
            assert!(matches!(
                result,
                Err(LmsError::Store(StoreError::Io(e))) if e.kind() == PermissionDenied
            ));
        }

        let master = master();
        let marker_dir = tempfile::tempdir()?;
        let mut files = Files::new();
        files.marker = marker_dir.path().join("lmots.marker");
        let store = files.open(&master)?;
        let peer = files.open(&master)?;
        let signer = OneTimeSigner::new(&master, &store)?;
        let other = OneTimeSigner::new(&master, &peer)?;
        let public_key = signer.issue(&context(1))?;
        let tag = KeyTag {
            master: master.id(),
            identifier: *public_key.identifier(),
        };
        files.check_counters(0, 0)?;

        let original = marker_dir.path().metadata()?.permissions();
        std::fs::set_permissions(marker_dir.path(), std::fs::Permissions::from_mode(0o555))?;
        match std::fs::write(marker_dir.path().join("probe"), b"x") {
            Ok(()) => {
                std::fs::set_permissions(marker_dir.path(), original)?;
                eprintln!("skipped: directory permissions are not enforced for this user");
                return Ok(());
            }
            Err(error) if error.kind() == PermissionDenied => {}
            Err(error) => {
                std::fs::set_permissions(marker_dir.path(), original)?;
                return Err(error.into());
            }
        }
        let first = signer.sign(&context(1), FIRST);
        // Only offer the original, committed signature to raw commit.
        let attempts = committed_signature(&files, &tag).map(|stored| {
            let retries = [(&store, &signer), (&peer, &other)].map(|(handle, retry)| {
                (
                    retry.sign(&context(1), FIRST),
                    handle.state(&tag),
                    handle.commit(&tag, &digest(FIRST), &stored),
                )
            });
            (stored, retries)
        });
        std::fs::set_permissions(marker_dir.path(), original)?;
        assert_blocked(first);
        let (stored, retries) = attempts?;
        for (signed, state, commit) in retries {
            assert_blocked(signed);
            assert!(matches!(state, Err(StoreError::Io(e)) if e.kind() == PermissionDenied));
            assert!(matches!(commit, Err(StoreError::Io(e)) if e.kind() == PermissionDenied));
        }
        files.check_counters(1, 0)?;
        verify(&public_key, FIRST, stored.as_bytes())?;
        assert_eq!(signer.sign(&context(1), FIRST)?, stored);
        files.check_counters(1, 1)?;
        assert_eq!(other.sign(&context(1), FIRST)?, stored);
        assert_eq!(
            peer.commit(&tag, &digest(FIRST), &stored)?,
            CommitOutcome::AlreadyCommittedSame(stored.clone())
        );
        files.check_counters(1, 1)?;
        drop(peer);
        drop(store);

        let store = files.open(&master)?;
        let signer = OneTimeSigner::new(&master, &store)?;
        assert!(matches!(
            signer.sign(&context(1), SECOND),
            Err(LmsError::KeyAlreadyUsed)
        ));
        assert_eq!(signer.sign(&context(1), FIRST)?, stored);
        files.check_counters(1, 1)
    }

    #[test]
    fn crash_after_commit_leaves_the_key_used() {
        let master = master();
        let files = Files::new();
        let store = files.open(&master).unwrap();
        let public_key = OneTimeSigner::new(&master, &store)
            .unwrap()
            .issue(&context(1))
            .unwrap();

        let crashing = CrashAfterCommit { inner: &store };
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let signer = OneTimeSigner::new(&master, &crashing).unwrap();
            signer.sign(&context(1), FIRST)
        }));
        assert!(outcome.is_err(), "no signature may reach the caller");
        drop(store);

        let store = files.open(&master).unwrap();
        let signer = OneTimeSigner::new(&master, &store).unwrap();
        let tag = KeyTag {
            master: master.id(),
            identifier: *public_key.identifier(),
        };
        let Some(KeyState::Signed { message_digest, .. }) = store.state(&tag).unwrap() else {
            panic!("the key must be recorded as signed");
        };
        assert_eq!(message_digest, digest(FIRST));
        assert!(matches!(
            signer.sign(&context(1), SECOND),
            Err(LmsError::KeyAlreadyUsed)
        ));
        let stored = signer.sign(&context(1), FIRST).unwrap();
        verify(&public_key, FIRST, stored.as_bytes()).unwrap();
    }

    #[test]
    fn reopened_store_still_refuses_a_second_message() {
        let master = master();
        let files = Files::new();
        let first = {
            let store = files.open(&master).unwrap();
            let signer = OneTimeSigner::new(&master, &store).unwrap();
            signer.issue(&context(1)).unwrap();
            signer.sign(&context(1), FIRST).unwrap()
        };
        for _ in 0..2 {
            let store = files.open(&master).unwrap();
            let signer = OneTimeSigner::new(&master, &store).unwrap();
            assert!(matches!(
                signer.sign(&context(1), SECOND),
                Err(LmsError::KeyAlreadyUsed)
            ));
            assert_eq!(signer.sign(&context(1), FIRST).unwrap(), first);
        }
    }

    #[test]
    fn database_restored_from_an_earlier_copy_is_refused() {
        let master = master();
        let files = Files::new();
        let backup = files.db.with_extension("backup");
        {
            let store = files.open(&master).unwrap();
            OneTimeSigner::new(&master, &store)
                .unwrap()
                .issue(&context(1))
                .unwrap();
        }
        assert_no_wal(&files);
        copy(&files.db, &backup);
        {
            let store = files.open(&master).unwrap();
            OneTimeSigner::new(&master, &store)
                .unwrap()
                .sign(&context(1), FIRST)
                .unwrap();
        }
        assert_no_wal(&files);
        let marker_after_commit = std::fs::read(&files.marker).unwrap();
        copy(&backup, &files.db);

        assert!(matches!(
            files.open(&master),
            Err(StoreError::RolledBack(RollbackReason::CounterBehind))
        ));
        // The refusal changed nothing: the marker still records the commit.
        assert_eq!(std::fs::read(&files.marker).unwrap(), marker_after_commit);
        assert!(matches!(
            files.open(&master),
            Err(StoreError::RolledBack(RollbackReason::CounterBehind))
        ));
    }

    #[test]
    fn database_restored_before_an_abandonment_is_refused() {
        let master = master();
        let files = Files::new();
        let backup = files.db.with_extension("backup");
        {
            let store = files.open(&master).unwrap();
            OneTimeSigner::new(&master, &store)
                .unwrap()
                .issue(&context(1))
                .unwrap();
        }
        copy(&files.db, &backup);
        {
            let store = files.open(&master).unwrap();
            assert_eq!(store.abandon_unsigned().unwrap(), 1);
        }
        copy(&backup, &files.db);
        assert!(matches!(
            files.open(&master),
            Err(StoreError::RolledBack(RollbackReason::CounterBehind))
        ));
    }

    #[test]
    fn missing_marker_beside_an_existing_database_is_refused() {
        let master = master();
        let files = Files::new();
        {
            let store = files.open(&master).unwrap();
            let signer = OneTimeSigner::new(&master, &store).unwrap();
            signer.issue(&context(1)).unwrap();
            signer.sign(&context(1), FIRST).unwrap();
        }
        std::fs::remove_file(&files.marker).unwrap();
        for _ in 0..2 {
            assert!(matches!(
                files.open(&master),
                Err(StoreError::RolledBack(RollbackReason::MarkerMissing))
            ));
            assert!(
                !files.marker.exists(),
                "the marker is never recreated silently"
            );
        }
    }

    #[test]
    fn missing_database_beside_an_existing_marker_is_refused() {
        let master = master();
        let files = Files::new();
        drop(files.open(&master).unwrap());
        std::fs::remove_file(&files.db).unwrap();
        assert!(matches!(
            files.open(&master),
            Err(StoreError::RolledBack(RollbackReason::DatabaseMissing))
        ));
        assert!(
            !files.db.exists(),
            "the database is never recreated silently"
        );
    }

    #[test]
    fn marker_of_another_instance_is_refused() {
        let master = master();
        let first = Files::new();
        let second = Files::new();
        drop(first.open(&master).unwrap());
        drop(second.open(&master).unwrap());
        copy(&second.marker, &first.marker);
        assert!(matches!(
            first.open(&master),
            Err(StoreError::RolledBack(RollbackReason::InstanceMismatch))
        ));
    }

    #[test]
    fn corrupt_marker_is_refused() {
        let master = master();
        let files = Files::new();
        drop(files.open(&master).unwrap());
        let good = std::fs::read(&files.marker).unwrap();
        for bad in [
            Vec::new(),
            good[..good.len() - 1].to_vec(),
            {
                let mut longer = good.clone();
                longer.push(0);
                longer
            },
            {
                let mut wrong_magic = good.clone();
                wrong_magic[0] ^= 1;
                wrong_magic
            },
        ] {
            std::fs::write(&files.marker, &bad).unwrap();
            assert!(matches!(files.open(&master), Err(StoreError::Corrupt(_))));
        }
        std::fs::write(&files.marker, &good).unwrap();
        files.open(&master).unwrap();
    }

    #[test]
    fn marker_behind_the_database_is_brought_forward() {
        // A crash after a durable commit and before the marker rewrite
        // leaves the database ahead. That is not a rollback.
        let master = master();
        let files = Files::new();
        drop(files.open(&master).unwrap());
        let stale_marker = std::fs::read(&files.marker).unwrap();
        {
            let store = files.open(&master).unwrap();
            let signer = OneTimeSigner::new(&master, &store).unwrap();
            signer.issue(&context(1)).unwrap();
            signer.sign(&context(1), FIRST).unwrap();
        }
        let current_marker = std::fs::read(&files.marker).unwrap();
        assert_ne!(stale_marker, current_marker);
        std::fs::write(&files.marker, &stale_marker).unwrap();
        let store = files.open(&master).unwrap();
        assert_eq!(std::fs::read(&files.marker).unwrap(), current_marker);
        let signer = OneTimeSigner::new(&master, &store).unwrap();
        assert!(matches!(
            signer.sign(&context(1), SECOND),
            Err(LmsError::KeyAlreadyUsed)
        ));
    }

    #[test]
    fn independent_handles_publish_the_highest_distinct_commit_counter() -> TestResult {
        let master = master();
        let files = Files::new();
        let first = files.open(&master)?;
        let second = files.open(&master)?;
        let left = OneTimeSigner::new(&master, &first)?;
        let right = OneTimeSigner::new(&master, &second)?;
        let start = std::sync::Barrier::new(2);
        for nonce in [1_u8, 3, 5, 7] {
            let a = context(nonce);
            let b = context(nonce + 1);
            let key_a = left.issue(&a)?;
            let key_b = right.issue(&b)?;
            let (sig_a, sig_b) = std::thread::scope(|scope| -> TestResult<_> {
                let worker = scope.spawn(|| {
                    start.wait();
                    left.sign(&a, FIRST)
                });
                start.wait();
                let signed = right.sign(&b, SECOND);
                Ok((
                    worker.join().map_err(|_| "signing worker panicked")??,
                    signed?,
                ))
            })?;
            // Inspect before a reopen or replay can conceal a regressed marker.
            files.check_counters(i64::from(nonce + 1), u64::from(nonce + 1))?;
            verify(&key_a, FIRST, sig_a.as_bytes())?;
            verify(&key_b, SECOND, sig_b.as_bytes())?;
            assert_eq!(left.sign(&b, SECOND)?, sig_b);
            assert_eq!(right.sign(&a, FIRST)?, sig_a);
        }
        files.check_counters(8, 8)
    }

    #[test]
    fn replay_repairs_the_marker_after_a_peer_abandons_unsigned_keys() -> TestResult {
        let master = master();
        let files = Files::new();
        let first = files.open(&master)?;
        let second = files.open(&master)?;
        let signer = OneTimeSigner::new(&master, &first)?;
        let used = signer.issue(&context(1))?;
        signer.issue(&context(2))?;
        let signature = signer.sign(&context(1), FIRST)?;
        let tag = KeyTag {
            master: master.id(),
            identifier: *used.identifier(),
        };
        let stale = std::fs::read(&files.marker)?;
        assert_eq!(second.abandon_unsigned()?, 1);
        files.check_counters(2, 2)?;
        let latest = std::fs::read(&files.marker)?;

        std::fs::write(&files.marker, &stale)?;
        files.check_counters(2, 1)?;
        assert_eq!(signer.sign(&context(1), FIRST)?, signature);
        assert_eq!(std::fs::read(&files.marker)?, latest);
        std::fs::write(&files.marker, &stale)?;
        assert_eq!(
            first.commit(&tag, &digest(FIRST), &signature)?,
            CommitOutcome::AlreadyCommittedSame(signature)
        );
        assert_eq!(std::fs::read(&files.marker)?, latest);
        assert!(matches!(
            signer.sign(&context(2), SECOND),
            Err(LmsError::KeyAbandoned)
        ));
        files.check_counters(2, 2)
    }

    #[test]
    fn open_handles_refuse_rollback_before_replay_issue_commit_or_abandonment() -> TestResult {
        fn refused<T>(result: Result<T, StoreError>, expected: RollbackReason) {
            assert!(matches!(result, Err(StoreError::RolledBack(reason)) if reason == expected));
        }

        let master = master();
        let files = Files::new();
        let (used, pending, signature) = {
            let store = files.open(&master)?;
            let signer = OneTimeSigner::new(&master, &store)?;
            signer.issue(&context(1))?;
            signer.issue(&context(2))?;
            (
                tag_for(&master, &signer, &context(1)),
                tag_for(&master, &signer, &context(2)),
                signer.sign(&context(1), FIRST)?,
            )
        };
        assert_no_wal(&files);
        files.check_counters(1, 1)?;
        let original = std::fs::read(&files.marker)?;
        let head = files.head()?;

        // Advance a consistent copy once. The second signature and both
        // mismatched markers are genuine store outputs.
        let advanced = Files::new();
        copy(&files.db, &advanced.db);
        copy(&files.marker, &advanced.marker);
        let pending_signature =
            OneTimeSigner::new(&master, &advanced.open(&master)?)?.sign(&context(2), SECOND)?;
        advanced.check_counters(2, 2)?;
        let foreign = Files::new();
        let unrelated = foreign.open(&master)?;
        OneTimeSigner::new(&master, &unrelated)?.issue(&context(3))?;
        assert_eq!(unrelated.abandon_unsigned()?, 1);
        foreign.check_counters(1, 1)?;

        let first = files.open(&master)?;
        let second = files.open(&master)?;
        let left = OneTimeSigner::new(&master, &first)?;
        let right = OneTimeSigner::new(&master, &second)?;
        for (source, reason) in [
            (&advanced, RollbackReason::CounterBehind),
            (&foreign, RollbackReason::InstanceMismatch),
        ] {
            let invalid = std::fs::read(&source.marker)?;
            std::fs::write(&files.marker, &invalid)?;
            for (store, signer) in [(&first, &left), (&second, &right)] {
                refused(store.state(&used), reason);
                assert!(matches!(signer.sign(&context(1), FIRST),
                    Err(LmsError::Store(StoreError::RolledBack(r))) if r == reason));
                refused(store.commit(&used, &digest(FIRST), &signature), reason);
                refused(
                    store.commit(&pending, &digest(SECOND), &pending_signature),
                    reason,
                );
                refused(store.abandon_unsigned(), reason);
                assert!(matches!(signer.issue(&context(3)),
                    Err(LmsError::Store(StoreError::RolledBack(r))) if r == reason));
                assert_eq!(files.head()?, head);
                assert_eq!(std::fs::read(&files.marker)?, invalid);
            }
            std::fs::write(&files.marker, &original)?;
            assert_eq!(left.sign(&context(1), FIRST)?, signature);
            assert_eq!(second.state(&pending)?, Some(KeyState::Issued));
            assert!(matches!(
                left.public_key(&context(3)),
                Err(LmsError::KeyNotIssuedHere)
            ));
            files.check_counters(1, 1)?;
        }
        Ok(())
    }

    #[test]
    fn concurrent_stores_on_one_database_release_one_message() {
        let master = master();
        let files = Files::new();
        let public_key = {
            let store = files.open(&master).unwrap();
            OneTimeSigner::new(&master, &store)
                .unwrap()
                .issue(&context(1))
                .unwrap()
        };
        let results: Vec<(usize, Result<LmotsSignature, LmsError>)> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|thread| {
                    let master = &master;
                    let files = &files;
                    scope.spawn(move || {
                        let message = if thread % 2 == 0 { FIRST } else { SECOND };
                        let store = files.open(master).unwrap();
                        let signer = OneTimeSigner::new(master, &store).unwrap();
                        (thread, signer.sign(&context(1), message))
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect()
        });
        let mut digests = std::collections::BTreeSet::new();
        for (thread, result) in results {
            let message = if thread % 2 == 0 { FIRST } else { SECOND };
            match result {
                Ok(signature) => {
                    verify(&public_key, message, signature.as_bytes()).unwrap();
                    digests.insert(digest(message));
                }
                Err(LmsError::KeyAlreadyUsed) => {}
                Err(error) => panic!("unexpected {error:?}"),
            }
        }
        assert_eq!(digests.len(), 1, "exactly one message may be released");
    }
}
