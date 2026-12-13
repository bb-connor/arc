//! The durable one-time state store: SQLite in WAL mode with
//! `synchronous = FULL`, plus a marker file that detects a database restored
//! from an earlier copy.
//!
//! The marker holds the store's random `instance_id` and the last
//! `commit_counter`. Every commit and every abandonment increments the
//! counter in the same SQLite transaction that changes the key, then
//! rewrites the marker (temporary file, `fsync`, rename, `fsync` of the
//! directory) once that transaction is durable. `open` refuses a database
//! whose counter is lower than the marker's, a marker for another instance,
//! and either file missing beside the other.
//!
//! Every handle reads and publishes the marker under the SQLite writer
//! lock. The transaction that consumes a key must commit before its marker
//! can be published. A second immediate transaction reads the latest
//! durable counter, even if another writer committed first in that gap.
//! Reads of stored signatures also complete this check before returning.
//!
//! A whole-volume snapshot restore rolls both files back together and is not
//! detected, and after any restore every issued and unsigned key is
//! abandoned ([`SqliteStateStore::abandon_unsigned`]).

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use rusqlite::{
    params, Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior,
};

use crate::derive::{MasterId, MasterSecret};
use crate::key::{LmotsIdentifier, LmotsSignature};
use crate::store::{
    decide_commit, validate_issued, CommitOutcome, IssuedKey, KeyState, KeyTag, OneTimeStateStore,
    RollbackReason, StoreError,
};

/// `PRAGMA user_version` of the schema below. Any other value is refused.
const SCHEMA_VERSION: i64 = 1;

/// A key's `state` is one column, so "used and abandoned" cannot be stored.
/// The only transitions are `issued` to `used` (`commit`) and `issued` to
/// `abandoned` (`abandon_unsigned`), each one `UPDATE ... WHERE state =
/// 'issued'` whose affected-row count is checked.
const SCHEMA: &str = "
CREATE TABLE meta (
    instance_id BLOB NOT NULL CHECK (length(instance_id) = 32),
    master_id BLOB NOT NULL CHECK (length(master_id) = 32),
    commit_counter INTEGER NOT NULL CHECK (commit_counter >= 0)
) STRICT;
CREATE TABLE lmots_keys (
    identifier BLOB PRIMARY KEY NOT NULL CHECK (length(identifier) = 16),
    public_key BLOB NOT NULL CHECK (length(public_key) = 56),
    context_info BLOB NOT NULL CHECK (length(context_info) = 137),
    message_digest BLOB CHECK (message_digest IS NULL OR length(message_digest) = 32),
    signature BLOB CHECK (signature IS NULL OR length(signature) = 2180),
    state TEXT NOT NULL CHECK (state IN ('issued', 'used', 'abandoned')),
    CHECK ((state = 'used') = (message_digest IS NOT NULL)),
    CHECK ((state = 'used') = (signature IS NOT NULL))
) STRICT, WITHOUT ROWID;
";

/// Marker file layout: magic (16) || `instance_id` (32) || counter (8, BE).
const MARKER_MAGIC: &[u8; 16] = b"chio.lms.marker1";
const MARKER_LEN: usize = 16 + 32 + 8;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Marker {
    instance_id: [u8; 32],
    counter: u64,
}

impl Marker {
    fn encode(&self) -> [u8; MARKER_LEN] {
        let mut out = [0_u8; MARKER_LEN];
        let (magic, rest) = out.split_at_mut(MARKER_MAGIC.len());
        magic.copy_from_slice(MARKER_MAGIC);
        let (instance_id, counter) = rest.split_at_mut(32);
        instance_id.copy_from_slice(&self.instance_id);
        counter.copy_from_slice(&self.counter.to_be_bytes());
        out
    }

    fn decode(bytes: &[u8]) -> Result<Self, StoreError> {
        let corrupt = || StoreError::Corrupt("marker file");
        let bytes = <&[u8; MARKER_LEN]>::try_from(bytes).map_err(|_| corrupt())?;
        let (magic, rest) = bytes.split_at(MARKER_MAGIC.len());
        if magic != MARKER_MAGIC {
            return Err(corrupt());
        }
        let (instance_id, counter) = rest.split_at(32);
        Ok(Self {
            instance_id: <[u8; 32]>::try_from(instance_id).map_err(|_| corrupt())?,
            counter: u64::from_be_bytes(<[u8; 8]>::try_from(counter).map_err(|_| corrupt())?),
        })
    }
}

/// Counts marker writes in this process, to name temporary files.
static MARKER_WRITES: AtomicU64 = AtomicU64::new(0);

fn read_marker(path: &Path) -> Result<Option<Marker>, StoreError> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let mut bytes = Vec::with_capacity(MARKER_LEN);
    // One byte more than a marker, so an oversized file is refused.
    file.take(MARKER_LEN as u64 + 1).read_to_end(&mut bytes)?;
    Marker::decode(&bytes).map(Some)
}

/// Writes the marker atomically and durably: a temporary file in the same
/// directory, `fsync`, rename over the marker, `fsync` of the directory.
fn write_marker(path: &Path, marker: &Marker) -> Result<(), StoreError> {
    let file_name = path
        .file_name()
        .ok_or(StoreError::Corrupt("marker path has no file name"))?;
    let directory = parent_directory(path);
    // Unique per write, so concurrent writers in one process or several
    // never share a temporary file.
    let sequence = MARKER_WRITES.fetch_add(1, Ordering::Relaxed);
    let mut temporary_name = OsString::from(file_name);
    temporary_name.push(format!(".tmp-{}-{sequence}", std::process::id()));
    let temporary = directory.join(temporary_name);

    let written = replace_durably(&temporary, path, &directory, &marker.encode());
    if written.is_err() {
        // Best effort: the temporary file is never read, so a leftover one
        // is harmless, and the original error is the one to report.
        let _ = fs::remove_file(&temporary);
    }
    written.map_err(StoreError::from)
}

fn replace_durably(
    temporary: &Path,
    path: &Path,
    directory: &Path,
    contents: &[u8],
) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(temporary)?;
    file.write_all(contents)?;
    // Order matters, and each step must finish before the next:
    // 1. `sync_all` the temporary file, so its contents are on disk before
    //    any name points at it. On Apple platforms `sync_all` is
    //    `F_FULLFSYNC`, which also flushes the drive cache; a plain `fsync`
    //    there does not.
    // 2. Rename it over the marker, which is atomic within one directory.
    // 3. `sync_all` the parent directory, so the rename itself is durable.
    //    Without this step a crash can bring back the old marker.
    // Only then does the caller report success.
    file.sync_all()?;
    drop(file);
    fs::rename(temporary, path)?;
    File::open(directory)?.sync_all()
}

/// The directory holding `path`; `.` for a bare file name.
fn parent_directory(path: &Path) -> PathBuf {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

/// `fsync` of a directory, so a file created or renamed in it stays after a
/// crash.
fn sync_directory(directory: &Path) -> Result<(), StoreError> {
    File::open(directory)?.sync_all()?;
    Ok(())
}

fn exists(path: &Path) -> Result<bool, StoreError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn configure(connection: &Connection) -> Result<(), StoreError> {
    connection.busy_timeout(Duration::from_secs(5))?;
    connection.execute_batch("PRAGMA trusted_schema = OFF;")?;
    let mode: String =
        connection.pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get(0))?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(StoreError::Corrupt("the database refused WAL journal mode"));
    }
    connection.pragma_update(None, "synchronous", "FULL")?;
    let synchronous: i64 = connection.pragma_query_value(None, "synchronous", |row| row.get(0))?;
    // 2 is FULL.
    if synchronous != 2 {
        return Err(StoreError::Corrupt(
            "the database refused synchronous = FULL",
        ));
    }
    Ok(())
}

fn blob32(bytes: Vec<u8>, what: &'static str) -> Result<[u8; 32], StoreError> {
    <[u8; 32]>::try_from(bytes).map_err(|_| StoreError::Corrupt(what))
}

fn counter_from_db(value: i64) -> Result<u64, StoreError> {
    u64::try_from(value).map_err(|_| StoreError::Corrupt("negative commit counter"))
}

/// Increments the commit counter inside the caller's transaction and
/// returns the new value.
fn bump_counter(transaction: &Transaction<'_>) -> Result<u64, StoreError> {
    let changed = transaction.execute("UPDATE meta SET commit_counter = commit_counter + 1", [])?;
    if changed != 1 {
        return Err(StoreError::Corrupt("meta must hold exactly one row"));
    }
    let counter: i64 =
        transaction.query_row("SELECT commit_counter FROM meta", [], |row| row.get(0))?;
    counter_from_db(counter)
}

type StoredKeyState = (Option<Vec<u8>>, Option<Vec<u8>>, String);

fn read_state(
    connection: &Connection,
    identifier: &LmotsIdentifier,
) -> Result<Option<KeyState>, StoreError> {
    let row: Option<StoredKeyState> = connection
        .query_row(
            "SELECT message_digest, signature, state FROM lmots_keys WHERE identifier = ?1",
            params![identifier.as_bytes().as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    let Some(row) = row else {
        return Ok(None);
    };
    let (digest, signature, state) = row;
    let state = match (digest, signature, state.as_str()) {
        (None, None, "issued") => KeyState::Issued,
        (None, None, "abandoned") => KeyState::Abandoned,
        (Some(digest), Some(signature), "used") => KeyState::Signed {
            message_digest: blob32(digest, "stored message digest")?,
            signature: LmotsSignature::from_bytes(&signature)
                .map_err(|_| StoreError::Corrupt("stored signature"))?,
        },
        _ => return Err(StoreError::Corrupt("key row state")),
    };
    Ok(Some(state))
}

/// Run before any changes in an IMMEDIATE transaction. The database
/// counter must already be durable. The same writer lock serializes marker
/// publication across connections, including open-time crash recovery.
fn ensure_marker(
    transaction: &Transaction<'_>,
    marker_path: &Path,
    master: MasterId,
    expected: Marker,
) -> Result<(), StoreError> {
    let rows: i64 = transaction.query_row("SELECT count(*) FROM meta", [], |row| row.get(0))?;
    if rows != 1 {
        return Err(StoreError::Corrupt("meta must hold exactly one row"));
    }
    let (instance_id, master_id, counter): (Vec<u8>, Vec<u8>, i64) = transaction.query_row(
        "SELECT instance_id, master_id, commit_counter FROM meta",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    let instance_id = blob32(instance_id, "instance id")?;
    let counter = counter_from_db(counter)?;
    if MasterId::from_bytes(blob32(master_id, "master id")?) != master {
        return Err(StoreError::WrongMaster);
    }
    let marker =
        read_marker(marker_path)?.ok_or(StoreError::RolledBack(RollbackReason::MarkerMissing))?;
    if instance_id != expected.instance_id || instance_id != marker.instance_id {
        return Err(StoreError::RolledBack(RollbackReason::InstanceMismatch));
    }
    if counter < expected.counter || counter < marker.counter {
        return Err(StoreError::RolledBack(RollbackReason::CounterBehind));
    }
    if counter > marker.counter {
        return write_marker(
            marker_path,
            &Marker {
                instance_id,
                counter,
            },
        );
    }
    // A previous rename may be visible even if its directory sync failed.
    // Complete that sync before trusting the matching marker for replay.
    sync_directory(&parent_directory(marker_path))
}

/// The durable one-time state store. Bound to one master secret and one
/// marker file.
pub struct SqliteStateStore {
    connection: Mutex<Connection>,
    marker_path: PathBuf,
    master: MasterId,
    instance_id: [u8; 32],
}

impl SqliteStateStore {
    /// Opens the store at `db_path` with its marker at `marker_path`, or
    /// creates both if neither exists.
    ///
    /// # Errors
    ///
    /// [`StoreError::WrongMaster`] if the database belongs to another master
    /// secret; [`StoreError::RolledBack`] if the database is older than the
    /// marker, the marker names another instance, or one of the two files
    /// is missing; [`StoreError::Corrupt`] for an unknown schema; I/O and
    /// SQLite errors otherwise.
    pub fn open(
        db_path: &Path,
        marker_path: &Path,
        master: &MasterSecret,
    ) -> Result<Self, StoreError> {
        if db_path == marker_path {
            return Err(StoreError::Corrupt("database and marker paths must differ"));
        }
        let database_exists = exists(db_path)?;
        let marker = read_marker(marker_path)?;
        match (database_exists, marker) {
            (false, None) => Self::create(db_path, marker_path, master),
            (false, Some(_)) => Err(StoreError::RolledBack(RollbackReason::DatabaseMissing)),
            (true, None) => Err(StoreError::RolledBack(RollbackReason::MarkerMissing)),
            (true, Some(marker)) => Self::open_existing(db_path, marker_path, master, marker),
        }
    }

    fn create(
        db_path: &Path,
        marker_path: &Path,
        master: &MasterSecret,
    ) -> Result<Self, StoreError> {
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let mut connection = Connection::open_with_flags(db_path, flags)?;
        configure(&connection)?;
        // The one place this crate reads operating-system randomness.
        let mut instance_id = [0_u8; 32];
        getrandom::fill(&mut instance_id)
            .map_err(|error| StoreError::Randomness(error.to_string()))?;
        let master_id = master.id();

        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute_batch(SCHEMA)?;
        transaction.execute(
            "INSERT INTO meta (instance_id, master_id, commit_counter) VALUES (?1, ?2, 0)",
            params![instance_id.as_slice(), master_id.as_bytes().as_slice()],
        )?;
        transaction.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        transaction.commit()?;
        // The database (and its WAL) were just created: make their directory
        // entries durable before the marker names this instance.
        sync_directory(&parent_directory(db_path))?;

        write_marker(
            marker_path,
            &Marker {
                instance_id,
                counter: 0,
            },
        )?;
        Ok(Self {
            connection: Mutex::new(connection),
            marker_path: marker_path.to_path_buf(),
            master: master_id,
            instance_id,
        })
    }

    fn open_existing(
        db_path: &Path,
        marker_path: &Path,
        master: &MasterSecret,
        marker: Marker,
    ) -> Result<Self, StoreError> {
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let mut connection = Connection::open_with_flags(db_path, flags)?;
        configure(&connection)?;

        let version: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
        if version != SCHEMA_VERSION {
            return Err(StoreError::Corrupt("unknown schema version"));
        }
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure_marker(&transaction, marker_path, master.id(), marker)?;
        transaction.commit()?;
        Ok(Self {
            connection: Mutex::new(connection),
            marker_path: marker_path.to_path_buf(),
            master: master.id(),
            instance_id: marker.instance_id,
        })
    }

    /// Moves every `Issued` key to `Abandoned`, durably and with a counter
    /// increment, and returns how many moved. Run it after any restore. No
    /// call moves a key out of `Abandoned`.
    ///
    /// # Errors
    ///
    /// I/O and SQLite errors, or [`StoreError::Poisoned`].
    pub fn abandon_unsigned(&self) -> Result<u64, StoreError> {
        let mut connection = self.lock()?;
        let transaction = self.checked_transaction(&mut connection, 0)?;
        let moved = transaction.execute(
            "UPDATE lmots_keys SET state = 'abandoned' WHERE state = 'issued'",
            [],
        )?;
        let counter = bump_counter(&transaction)?;
        transaction.commit()?;
        self.checked_transaction(&mut connection, counter)?
            .commit()?;
        u64::try_from(moved).map_err(|_| StoreError::Corrupt("row count"))
    }

    fn lock(&self) -> Result<MutexGuard<'_, Connection>, StoreError> {
        self.connection.lock().map_err(|_| StoreError::Poisoned)
    }

    fn checked_transaction<'a>(
        &self,
        connection: &'a mut Connection,
        minimum_counter: u64,
    ) -> Result<Transaction<'a>, StoreError> {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure_marker(
            &transaction,
            &self.marker_path,
            self.master,
            Marker {
                instance_id: self.instance_id,
                counter: minimum_counter,
            },
        )?;
        Ok(transaction)
    }

    fn check_master(&self, tag: &KeyTag) -> Result<(), StoreError> {
        if tag.master == self.master {
            Ok(())
        } else {
            Err(StoreError::WrongMaster)
        }
    }
}

impl OneTimeStateStore for SqliteStateStore {
    fn master(&self) -> Result<MasterId, StoreError> {
        Ok(self.master)
    }

    fn issue(&self, key: &IssuedKey) -> Result<(), StoreError> {
        self.check_master(&key.tag)?;
        validate_issued(key)?;
        let public_key = key.public_key.to_bytes();
        let mut connection = self.lock()?;
        let transaction = self.checked_transaction(&mut connection, 0)?;
        let existing: Option<(Vec<u8>, Vec<u8>)> = transaction
            .query_row(
                "SELECT public_key, context_info FROM lmots_keys WHERE identifier = ?1",
                params![key.tag.identifier.as_bytes().as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        match existing {
            Some((stored_key, stored_info)) => {
                if stored_key.as_slice() == public_key.as_slice()
                    && stored_info.as_slice() == key.context_info.as_slice()
                {
                    Ok(())
                } else {
                    Err(StoreError::IssueConflict)
                }
            }
            None => {
                transaction.execute(
                    "INSERT INTO lmots_keys
                        (identifier, public_key, context_info, message_digest, signature, state)
                     VALUES (?1, ?2, ?3, NULL, NULL, 'issued')",
                    params![
                        key.tag.identifier.as_bytes().as_slice(),
                        public_key.as_slice(),
                        key.context_info.as_slice(),
                    ],
                )?;
                transaction.commit()?;
                Ok(())
            }
        }
    }

    fn state(&self, tag: &KeyTag) -> Result<Option<KeyState>, StoreError> {
        self.check_master(tag)?;
        let mut connection = self.lock()?;
        let transaction = self.checked_transaction(&mut connection, 0)?;
        let state = read_state(&transaction, &tag.identifier)?;
        transaction.commit()?;
        Ok(state)
    }

    fn commit(
        &self,
        tag: &KeyTag,
        message_digest: &[u8; 32],
        signature: &LmotsSignature,
    ) -> Result<CommitOutcome, StoreError> {
        self.check_master(tag)?;
        let mut connection = self.lock()?;
        let transaction = self.checked_transaction(&mut connection, 0)?;
        let changed = transaction.execute(
            "UPDATE lmots_keys SET state = 'used', message_digest = ?1, signature = ?2
             WHERE identifier = ?3 AND state = 'issued'",
            params![
                message_digest.as_slice(),
                signature.as_bytes().as_slice(),
                tag.identifier.as_bytes().as_slice(),
            ],
        )?;
        if changed > 1 {
            return Err(StoreError::Corrupt("one identifier matched several rows"));
        }
        if changed == 0 {
            // Not `issued`: the transition is refused, and the current state
            // decides whether this is the same message again or an error.
            let state = read_state(&transaction, &tag.identifier)?;
            // Dropping the transaction rolls it back; nothing was written.
            drop(transaction);
            return decide_commit(state.as_ref(), message_digest)?
                .ok_or(StoreError::Corrupt("unsigned key did not accept a commit"));
        }
        let counter = bump_counter(&transaction)?;
        // `synchronous = FULL` in WAL mode: when `commit` returns, the `used`
        // mark is on disk. Only after that, and after the marker is durable,
        // does this function return `Committed`, and only then does the
        // signer release the signature. If the marker rewrite fails the
        // caller gets the error and releases nothing. A later read or
        // reopen must synchronize the marker before it can return bytes.
        transaction.commit()?;
        self.checked_transaction(&mut connection, counter)?
            .commit()?;
        Ok(CommitOutcome::Committed)
    }
}
