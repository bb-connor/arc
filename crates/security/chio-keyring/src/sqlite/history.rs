//! Bounded historical observations from the local key log.

use super::*;
use crate::{LogId, LogPosition};

impl SqliteKeyLogStore {
    /// Read the exact witnessed checkpoint and its immediate predecessor
    /// (absent only at sequence zero) under one SQLite read snapshot.
    ///
    /// This checks signed checkpoint bodies and their immediate body-hash link.
    /// It does not establish Merkle consistency, seal delegation or
    /// freshness through publication. Callers must verify those independently.
    pub fn historical_checkpoint(
        &self,
        log: &LogId,
        sequence: u64,
    ) -> Result<(StoredCheckpoint, Option<StoredCheckpoint>)> {
        if log != self.policy.log_id() {
            return Err(KeyringError::IdentityMismatch);
        }
        // Both sequence and tree size are persisted as SQLite integers.
        to_i64(LogPosition::including_sequence(sequence)?.tree_size())?;
        let (current, previous) = {
            let mut connection = self.connection()?;
            let tx = connection.transaction_with_behavior(TransactionBehavior::Deferred)?;
            let current = read_checkpoint(&tx, sequence)?;
            let previous = sequence
                .checked_sub(1)
                .map(|older| read_checkpoint(&tx, older))
                .transpose()?;
            tx.commit()?;
            (current, previous)
        };

        // All inputs below are owned snapshot values or independent policy.
        let now = self.clock.unix_millis()?.get();
        for row in previous.iter().chain(std::iter::once(&current)) {
            let checkpoint = &row.checkpoint;
            if &checkpoint.body.log_id != log {
                return Err(KeyringError::IdentityMismatch);
            }
            self.policy
                .validate_checkpoint_time(checkpoint.body.issued_at, now)?;
            checkpoint.verify_operator(self.policy.operator_public_key())?;
            checkpoint.verify_witnesses(self.policy.witness_public_keys())?;
        }
        if let Some(older) = &previous {
            if current.checkpoint.body.previous_checkpoint_hash
                != Some(older.checkpoint.checkpoint_hash()?)
            {
                return Err(KeyringError::InvalidCheckpoint(
                    "checkpoint predecessor mismatch",
                ));
            }
            if current.checkpoint.body.issued_at < older.checkpoint.body.issued_at {
                return Err(KeyringError::InvalidTimeOrdering);
            }
        }
        Ok((current, previous))
    }
}

fn read_checkpoint(connection: &Connection, sequence: u64) -> Result<StoredCheckpoint> {
    // INTEGER PRIMARY KEY lookup. Bound all variable-width columns before
    // copying them into Rust, including text with embedded NUL bytes.
    const LOOKUP: &str = "SELECT checkpoint_sequence,
                CASE WHEN length(CAST(checkpoint_hash AS BLOB)) = 66 THEN checkpoint_hash END,
                tree_size,
                CASE WHEN length(CAST(root_hash AS BLOB)) = 66 THEN root_hash END,
                CASE WHEN typeof(canonical_body) = 'blob' AND length(canonical_body) <= ?2 THEN canonical_body END,
                CASE WHEN length(CAST(operator_key_id AS BLOB)) = 64 THEN operator_key_id END,
                CASE WHEN length(CAST(operator_signature AS BLOB)) = ?3 THEN operator_signature END,
                CASE WHEN stage IN ('witnessed', 'activated', 'pending') THEN stage END
         FROM key_checkpoints WHERE checkpoint_sequence = ?1";
    let row = connection
        .query_row(
            LOOKUP,
            params![
                to_i64(sequence)?,
                i64::try_from(crate::MAX_CANONICAL_RECORD_BYTES)
                    .map_err(|_| KeyringError::NumericRange)?,
                i64::try_from(chio_core_types::crypto::SIGNATURE_TEXT_LEN)
                    .map_err(|_| KeyringError::NumericRange)?
            ],
            StoredCheckpointRow::read,
        )
        .optional()?
        .ok_or(KeyringError::InvalidCheckpoint(
            "historical checkpoint absent",
        ))?;
    if Hash::from_hex(&row.checkpoint_hash)?.to_string() != row.checkpoint_hash {
        return Err(KeyringError::InvalidCheckpoint(
            "noncanonical checkpoint hash",
        ));
    }
    let stored = decode_stored_checkpoint(connection, row)?;
    if stored.stage == CheckpointStage::Pending {
        return Err(KeyringError::InvalidCheckpoint(
            "historical checkpoint pending",
        ));
    }
    let body = &stored.checkpoint.body;
    if body.schema != KEY_LOG_CHECKPOINT_SCHEMA
        || body.checkpoint_sequence != sequence
        || body.tree_size != LogPosition::including_sequence(sequence)?.tree_size()
        || body.previous_checkpoint_hash.is_some() != (sequence != 0)
    {
        return Err(KeyringError::InvalidCheckpoint(
            "invalid historical checkpoint position",
        ));
    }
    Ok(stored)
}
