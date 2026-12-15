//! Transactional history shared by the witness and verifier.
//!
//! Both stores index signed records by redundant SQLite columns. Check those
//! projections before use. Replay authenticates the records, while readback
//! confirms that the bytes we are about to commit represent that same history.

use chio_core_types::{canonical_json_bytes, Hash};
use rusqlite::{params, Connection, Transaction};

use crate::gossip::Archive;
use crate::seal::SealedHead;
use crate::sync::{RetainedKeyLog, VerifiedKeyLog};
use crate::{
    verify_retained_history, verify_sync_update, KeyLogPin, KeyLogPolicy, KeyLogSyncResponse,
    KeyringError, Result, SignedKeyActivationCommit, SignedKeyLogCheckpoint, SignedKeyLogEvent,
    MAX_CANONICAL_RECORD_BYTES,
};

pub(crate) struct StoredHistory {
    archive: Archive,
    events: Vec<SignedKeyLogEvent>,
    checkpoints: Vec<SignedKeyLogCheckpoint>,
    commits: Vec<SignedKeyActivationCommit>,
    pin: Option<KeyLogPin>,
}

fn sql_index(value: u64) -> Result<i64> {
    i64::try_from(value).map_err(|_| KeyringError::NumericRange)
}

fn read_index(value: i64) -> Result<u64> {
    u64::try_from(value).map_err(|_| KeyringError::NumericRange)
}

// The sole SQL identifier substitution comes from the closed Archive enum.
// Bound the BLOB in SQLite before copying it into the process.
impl Archive {
    fn prefix(self) -> &'static str {
        match self {
            Self::Verifier => "verifier",
            Self::Witness => "witness",
        }
    }

    pub(crate) fn load_pin(self, connection: &Connection) -> Result<Option<KeyLogPin>> {
        let table = self.prefix();
        let sql = format!(
            "SELECT checkpoint_sequence, tree_size, checkpoint_hash, root_hash, signing_epoch
             FROM {table}_pin WHERE singleton = 1"
        );
        let mut stmt = connection.prepare(&sql)?;
        let mut rows = stmt.query([])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        Ok(Some(KeyLogPin {
            checkpoint_sequence: read_index(row.get(0)?)?,
            tree_size: read_index(row.get(1)?)?,
            checkpoint_hash: Hash::from_hex(&row.get::<_, String>(2)?)?,
            root_hash: Hash::from_hex(&row.get::<_, String>(3)?)?,
            signing_epoch: read_index(row.get(4)?)?,
        }))
    }

    pub(crate) fn load_checkpoints(
        self,
        connection: &Connection,
    ) -> Result<Vec<SignedKeyLogCheckpoint>> {
        let table = self.prefix();
        let sql = format!(
            "SELECT checkpoint_sequence, tree_size, checkpoint_hash, root_hash,
             CASE WHEN length(canonical_checkpoint) <= ?1 THEN canonical_checkpoint END
             FROM {table}_checkpoints ORDER BY checkpoint_sequence"
        );
        read_records(connection, &sql, |row, bytes| {
            let record = SignedKeyLogCheckpoint::from_canonical_bytes(bytes)?;
            if read_index(row.get(0)?)? != record.body.checkpoint_sequence
                || read_index(row.get(1)?)? != record.body.tree_size
                || row.get::<_, String>(2)? != record.checkpoint_hash()?.to_string()
                || row.get::<_, String>(3)? != record.body.root_hash.to_string()
            {
                return Err(KeyringError::StateInvariant(
                    "checkpoint index differs from its body",
                ));
            }
            Ok(record)
        })
    }

    pub(crate) fn load_history(self, connection: &Connection) -> Result<StoredHistory> {
        let table = self.prefix();
        let events = read_records(
            connection,
            &format!(
            "SELECT sequence, CASE WHEN length(canonical_envelope) <= ?1 THEN canonical_envelope END
             FROM {table}_events ORDER BY sequence"
        ),
            |row, bytes| {
                let event = SignedKeyLogEvent::from_canonical_envelope_bytes(bytes)?;
                if read_index(row.get(0)?)? != event.body.sequence {
                    return Err(KeyringError::StateInvariant(
                        "event sequence differs from its body",
                    ));
                }
                Ok(event)
            },
        )?;
        let checkpoints = self.load_checkpoints(connection)?;
        let commits = read_records(connection, &format!(
            "SELECT signing_epoch, CASE WHEN length(canonical_commit) <= ?1 THEN canonical_commit END
             FROM {table}_activation_commits ORDER BY signing_epoch"
        ), |row, bytes| {
            let commit = SignedKeyActivationCommit::from_canonical_bytes(bytes)?;
            if read_index(row.get(0)?)? != commit.body.signing_epoch {
                return Err(KeyringError::StateInvariant("activation epoch differs from its body"));
            }
            Ok(commit)
        })?;
        let pin = self.load_pin(connection)?;
        let history = StoredHistory {
            archive: self,
            events,
            checkpoints,
            commits,
            pin,
        };
        history.check_pin()?;
        // A witness can advance its pin only to a checkpoint it decided.
        // Check this even on the path that is about to sign a newer head.
        if matches!(self, Archive::Witness) {
            let latest: Option<i64> = connection.query_row(
                "SELECT MAX(checkpoint_sequence) FROM witness_decisions",
                [],
                |row| row.get(0),
            )?;
            if latest.map(read_index).transpose()?
                != history.pin.as_ref().map(|pin| pin.checkpoint_sequence)
            {
                return Err(KeyringError::StateInvariant(
                    "witness pin has no corresponding decision",
                ));
            }
        }
        Ok(history)
    }
}

fn read_records<T>(
    connection: &Connection,
    sql: &str,
    decode: impl Fn(&rusqlite::Row<'_>, &[u8]) -> Result<T>,
) -> Result<Vec<T>> {
    let mut stmt = connection.prepare(sql)?;
    let bytes_column = stmt
        .column_count()
        .checked_sub(1)
        .ok_or(KeyringError::NumericRange)?;
    let limit =
        i64::try_from(MAX_CANONICAL_RECORD_BYTES).map_err(|_| KeyringError::NumericRange)?;
    let mut rows = stmt.query([limit])?;
    let mut records = Vec::new();
    while let Some(row) = rows.next()? {
        let bytes = row.get_ref(bytes_column)?.as_blob().map_err(|_| {
            KeyringError::StateInvariant("retained record is oversized or not a blob")
        })?;
        records.push(decode(row, bytes)?);
    }
    Ok(records)
}

impl StoredHistory {
    pub(crate) fn checkpoints(&self) -> &[SignedKeyLogCheckpoint] {
        &self.checkpoints
    }

    // Check the old cut before adding a page. The combined replay below
    // verifies all signatures, tree roots and contiguous signing epochs.
    fn check_pin(&self) -> Result<()> {
        let count = u64::try_from(self.events.len()).map_err(|_| KeyringError::NumericRange)?;
        let epoch = u64::try_from(self.commits.len()).map_err(|_| KeyringError::NumericRange)?;
        match (&self.pin, self.checkpoints.last()) {
            (None, None) if count == 0 && epoch == 0 => Ok(()),
            (Some(pin), Some(head))
                if self.checkpoints.len() == self.events.len()
                    && pin.checkpoint_sequence == head.body.checkpoint_sequence
                    && pin.tree_size == count
                    && pin.tree_size == head.body.tree_size
                    && pin.root_hash == head.body.root_hash
                    && pin.checkpoint_hash == head.checkpoint_hash()?
                    && pin.signing_epoch == epoch =>
            {
                Ok(())
            }
            _ => Err(KeyringError::StateInvariant(
                "pin does not match retained history",
            )),
        }
    }

    /// Replay the retained history. `sealed_through` is the highest
    /// position the caller's verified seals over it cover.
    pub(crate) fn replay(
        &self,
        policy: &KeyLogPolicy,
        now: u64,
        sealed_through: Option<SealedHead>,
    ) -> Result<Option<VerifiedKeyLog>> {
        let Some(pin) = &self.pin else {
            return Ok(None);
        };
        let verified = verify_retained_history(
            &self.events,
            &self.checkpoints,
            &self.commits,
            policy,
            now,
            matches!(self.archive, Archive::Verifier),
            sealed_through,
        )?;
        if &verified.pin != pin {
            return Err(KeyringError::StateInvariant(
                "pin differs from replayed history",
            ));
        }
        Ok(Some(verified))
    }

    pub(crate) fn advance(
        &self,
        response: &KeyLogSyncResponse,
        policy: &KeyLogPolicy,
        now: u64,
        sealed_through: Option<SealedHead>,
    ) -> Result<VerifiedKeyLog> {
        verify_sync_update(
            RetainedKeyLog {
                events: &self.events,
                checkpoints: &self.checkpoints,
                activation_commits: &self.commits,
            },
            response,
            policy,
            now,
            matches!(self.archive, Archive::Verifier),
            sealed_through,
        )
    }

    pub(crate) fn persist(&self, tx: &Transaction<'_>, verified: &VerifiedKeyLog) -> Result<()> {
        let table = self.archive.prefix();
        // Updates are verified contiguous extensions. Never rewrite the
        // retained prefix or treat an ignored insert as durable evidence.
        let mut events = tx.prepare(&format!(
            "INSERT INTO {table}_events (sequence, canonical_envelope) VALUES (?1, ?2)"
        ))?;
        for event in verified.events.iter().skip(self.events.len()) {
            require_write(events.execute(params![
                sql_index(event.body.sequence)?,
                event.canonical_envelope_bytes()?,
            ])?)?;
        }
        let mut checkpoints = tx.prepare(&format!(
            "INSERT INTO {table}_checkpoints
             (checkpoint_sequence, tree_size, checkpoint_hash, root_hash, canonical_checkpoint)
             VALUES (?1, ?2, ?3, ?4, ?5)"
        ))?;
        for checkpoint in verified.checkpoints.iter().skip(self.checkpoints.len()) {
            require_write(checkpoints.execute(params![
                sql_index(checkpoint.body.checkpoint_sequence)?,
                sql_index(checkpoint.body.tree_size)?,
                checkpoint.checkpoint_hash()?.to_string(),
                checkpoint.body.root_hash.to_string(),
                canonical_json_bytes(checkpoint)?,
            ])?)?;
        }
        let mut commits = tx.prepare(&format!(
            "INSERT INTO {table}_activation_commits (signing_epoch, canonical_commit) VALUES (?1, ?2)"
        ))?;
        for commit in verified.activation_commits.iter().skip(self.commits.len()) {
            require_write(commits.execute(params![
                sql_index(commit.body.signing_epoch)?,
                commit.canonical_bytes()?,
            ])?)?;
        }
        let pin = &verified.pin;
        require_write(tx.execute(
            &format!(
                "INSERT INTO {table}_pin (singleton, checkpoint_sequence, tree_size, checkpoint_hash, root_hash, signing_epoch)
                 VALUES (1, ?1, ?2, ?3, ?4, ?5) ON CONFLICT(singleton) DO UPDATE SET
                 checkpoint_sequence = excluded.checkpoint_sequence, tree_size = excluded.tree_size,
                 checkpoint_hash = excluded.checkpoint_hash, root_hash = excluded.root_hash,
                 signing_epoch = excluded.signing_epoch"
            ),
            params![sql_index(pin.checkpoint_sequence)?, sql_index(pin.tree_size)?,
                pin.checkpoint_hash.to_string(), pin.root_hash.to_string(), sql_index(pin.signing_epoch)?],
        )?)?;
        let saved = self.archive.load_history(tx)?;
        if saved.pin.as_ref() != Some(pin)
            || saved.checkpoints != verified.checkpoints
            || saved.events != verified.events
            || saved.commits != verified.activation_commits
        {
            return Err(KeyringError::StateInvariant(
                "retained history differs from verified page",
            ));
        }
        Ok(())
    }
}

impl StoredHistory {
    /// Discard the retained checkpoints, events and activation commits from
    /// checkpoint `sequence` on, and move the pin back to the checkpoint
    /// before it. Only a verifier drops a branch, and only for a sealed head.
    pub(crate) fn drop_from(&self, tx: &Transaction<'_>, sequence: u64) -> Result<()> {
        if !matches!(self.archive, Archive::Verifier) {
            return Err(KeyringError::StateInvariant(
                "only a verifier drops an unsealed branch",
            ));
        }
        let kept = usize::try_from(sequence).map_err(|_| KeyringError::NumericRange)?;
        if kept >= self.checkpoints.len() || self.events.len() != self.checkpoints.len() {
            return Err(KeyringError::StateInvariant(
                "no retained checkpoint to drop",
            ));
        }
        let kept_commits = self
            .commits
            .iter()
            .take_while(|commit| commit.body.checkpoint_sequence < sequence)
            .count();
        let table = self.archive.prefix();
        let from = sql_index(sequence)?;
        tx.execute(
            &format!("DELETE FROM {table}_events WHERE sequence >= ?1"),
            [from],
        )?;
        tx.execute(
            &format!("DELETE FROM {table}_checkpoints WHERE checkpoint_sequence >= ?1"),
            [from],
        )?;
        let kept_epoch = u64::try_from(kept_commits).map_err(|_| KeyringError::NumericRange)?;
        tx.execute(
            &format!("DELETE FROM {table}_activation_commits WHERE signing_epoch > ?1"),
            [sql_index(kept_epoch)?],
        )?;
        match kept
            .checked_sub(1)
            .and_then(|index| self.checkpoints.get(index))
        {
            None => {
                tx.execute(&format!("DELETE FROM {table}_pin"), [])?;
            }
            Some(head) => {
                require_write(tx.execute(
                    &format!(
                        "UPDATE {table}_pin SET checkpoint_sequence = ?1, tree_size = ?2,
                         checkpoint_hash = ?3, root_hash = ?4, signing_epoch = ?5 WHERE singleton = 1"
                    ),
                    params![
                        sql_index(head.body.checkpoint_sequence)?,
                        sql_index(head.body.tree_size)?,
                        head.checkpoint_hash()?.to_string(),
                        head.body.root_hash.to_string(),
                        sql_index(kept_epoch)?,
                    ],
                )?)?;
            }
        }
        let saved = self.archive.load_history(tx)?;
        if Some(saved.checkpoints.as_slice()) != self.checkpoints.get(..kept)
            || Some(saved.events.as_slice()) != self.events.get(..kept)
            || Some(saved.commits.as_slice()) != self.commits.get(..kept_commits)
        {
            return Err(KeyringError::StateInvariant(
                "retained history differs from the kept prefix",
            ));
        }
        Ok(())
    }
}

pub(crate) fn require_write(rows: usize) -> Result<()> {
    if rows != 1 {
        return Err(KeyringError::StateInvariant(
            "history write did not retain one row",
        ));
    }
    Ok(())
}
