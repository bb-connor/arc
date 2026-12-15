//! Epoch advance needs a drained collection store: no live collection of
//! the old epoch and the exact burn set, checked in the same step as the
//! anchor compare-and-swap. A staged row refuses new claims for the epoch.
use chio_core::{sha256_hex, StoreMutationFence};
use chio_federation::quorum_cert::{
    Digest32, QuorumAnchoredEpoch, QuorumEpochAnchorWriter, QuorumEpochCheckpointV1,
    QuorumSessionBurnSummaryV1, VerifiedQuorumEpochAdvance,
};
use rusqlite::{params, Connection, OptionalExtension, Row, Transaction};
use serde::Serialize;

use super::commit::{append_projection_commit, prefixed_digest, ProjectionMutation};
use super::{
    canonical, decode_record, invalid, read_u64, sqlite_error, sqlite_read_u64, sqlite_u64,
    validate_time, QuorumRotationRecord, QuorumRotationState, QuorumStoreError, SqliteQuorumStore,
};

const ROTATION_ID_PREFIX: &[u8] = b"chio.quorum.rotation.id.v1\0";
const ROTATION_RECORD_PREFIX: &[u8] = b"chio.quorum.rotation-record.digest.v1\0";

const ROTATION_COLUMNS: &str = r#"
    rotation_id, scope_id, key_epoch, state, state_version, burn_summary_json,
    burn_root, anchored_checkpoint_id, anchored_checkpoint_json, source_store_uuid,
    source_lease_id, source_owner_epoch, created_at_unix_ms, updated_at_unix_ms,
    record_digest
"#;

#[derive(Debug, Clone)]
struct StoredRotation {
    rotation_id: String,
    scope_id: String,
    key_epoch: u64,
    state: QuorumRotationState,
    state_version: u64,
    burn_summary_json: Vec<u8>,
    burn_root: String,
    anchored_checkpoint_id: Option<String>,
    anchored_checkpoint_json: Option<Vec<u8>>,
    source_fence: StoreMutationFence,
    created_at_unix_ms: u64,
    updated_at_unix_ms: u64,
    record_digest: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RotationIdPreimage<'a> {
    scope_id: &'a str,
    key_epoch: u64,
    burn_root: &'a str,
    created_at_unix_ms: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RotationRecordPreimage<'a> {
    format: &'static str,
    rotation_id: &'a str,
    scope_id: &'a str,
    key_epoch: u64,
    state: QuorumRotationState,
    state_version: u64,
    burn_summary_json_digest: String,
    burn_root: &'a str,
    anchored_checkpoint_id: Option<&'a str>,
    anchored_checkpoint_json_digest: Option<String>,
    source_store_uuid: &'a str,
    source_lease_id: &'a str,
    source_owner_epoch: u64,
    created_at_unix_ms: u64,
    updated_at_unix_ms: u64,
}

impl SqliteQuorumStore {
    /// Drain `(scope_id, key_epoch)`: refuse while any collection of that
    /// epoch is live, block new claims, and return the exact burn summary
    /// the rotation action must commit to.
    pub fn stage_rotation(
        &self,
        scope_id: &str,
        key_epoch: u64,
        fence: &StoreMutationFence,
        trusted_now_unix_ms: u64,
    ) -> Result<(QuorumRotationRecord, QuorumSessionBurnSummaryV1), QuorumStoreError> {
        validate_time(trusted_now_unix_ms)?;
        let mut connection = self.connection()?;
        let transaction = self.begin_write(&mut connection, fence)?;
        if let Some(staged) = load_staged(&transaction, scope_id)? {
            let summary: QuorumSessionBurnSummaryV1 = decode_record(&staged.burn_summary_json)?;
            if staged.key_epoch != key_epoch
                || drained_summary(&transaction, scope_id, key_epoch)? != summary
            {
                return Err(QuorumStoreError::Conflict(
                    "another rotation is staged for the scope",
                ));
            }
            transaction.commit().map_err(sqlite_error)?;
            return Ok((public_record(&staged), summary));
        }
        if anchored_exists(&transaction, scope_id, key_epoch)? {
            return Err(QuorumStoreError::Conflict(
                "the roster epoch has already advanced",
            ));
        }
        let summary = drained_summary(&transaction, scope_id, key_epoch)?;
        let burn_root = summary.burn_root.to_hex();
        let mut stored = StoredRotation {
            rotation_id: prefixed_digest(
                ROTATION_ID_PREFIX,
                &RotationIdPreimage {
                    scope_id,
                    key_epoch,
                    burn_root: &burn_root,
                    created_at_unix_ms: trusted_now_unix_ms,
                },
            )?,
            scope_id: scope_id.to_owned(),
            key_epoch,
            state: QuorumRotationState::Staged,
            state_version: 1,
            burn_summary_json: canonical(&summary)?,
            burn_root,
            anchored_checkpoint_id: None,
            anchored_checkpoint_json: None,
            source_fence: fence.clone(),
            created_at_unix_ms: trusted_now_unix_ms,
            updated_at_unix_ms: trusted_now_unix_ms,
            record_digest: String::new(),
        };
        stored.record_digest = rotation_record_digest(&stored)?;
        insert_rotation(&transaction, &stored)?;
        append_rotation_commit(&transaction, self, &stored, "quorum.rotation.stage", fence)?;
        self.commit_write(transaction)?;
        self.sync_after_write(&connection)?;
        Ok((public_record(&stored), summary))
    }

    /// Advance the epoch anchor for a staged, still drained epoch and record
    /// the exact anchored successor. A refused swap leaves the stage live.
    pub fn advance_rotation(
        &self,
        advance: VerifiedQuorumEpochAdvance,
        anchor: &dyn QuorumEpochAnchorWriter,
        fence: &StoreMutationFence,
        trusted_now_unix_ms: u64,
    ) -> Result<QuorumAnchoredEpoch, QuorumStoreError> {
        validate_time(trusted_now_unix_ms)?;
        let summary = advance.burn_summary().clone();
        let rotation_id = {
            let mut connection = self.connection()?;
            let transaction = self.begin_read(&mut connection, Some(fence))?;
            let staged = load_staged(&transaction, &summary.scope_id)?
                .ok_or(QuorumStoreError::Conflict("rotation stage is absent"))?;
            if staged.key_epoch != summary.key_epoch
                || staged.burn_summary_json != canonical(&summary)?
                || drained_summary(&transaction, &summary.scope_id, summary.key_epoch)? != summary
            {
                return Err(QuorumStoreError::Conflict(
                    "rotation stage differs from the verified advance",
                ));
            }
            transaction.commit().map_err(sqlite_error)?;
            staged.rotation_id
        };
        let expected = ExpectedSuccessor::from_advance(&advance)?;
        let anchored = anchor
            .compare_and_swap_epoch(advance)
            .map_err(|error| QuorumStoreError::Unavailable(error.to_string()))?;
        expected.check(&anchored.checkpoint)?;
        self.persist_anchored(
            &rotation_id,
            &anchored.checkpoint,
            fence,
            trusted_now_unix_ms,
        )?;
        Ok(anchored)
    }

    /// Reopen claims for a staged epoch whose anchor did not advance. A
    /// collection under a superseded roster still fails its anchor checks.
    pub fn discard_rotation(
        &self,
        rotation_id: &str,
        fence: &StoreMutationFence,
        trusted_now_unix_ms: u64,
    ) -> Result<QuorumRotationRecord, QuorumStoreError> {
        validate_time(trusted_now_unix_ms)?;
        let mut connection = self.connection()?;
        let transaction = self.begin_write(&mut connection, fence)?;
        let mut stored = load_rotation_query(&transaction, rotation_id)?
            .ok_or(QuorumStoreError::Conflict("rotation stage is absent"))?;
        if stored.state != QuorumRotationState::Staged {
            return Err(QuorumStoreError::Conflict("rotation stage is not live"));
        }
        stored.state = QuorumRotationState::Discarded;
        advance_record(&mut stored, fence, trusted_now_unix_ms)?;
        update_rotation(&transaction, &stored)?;
        append_rotation_commit(
            &transaction,
            self,
            &stored,
            "quorum.rotation.discard",
            fence,
        )?;
        self.commit_write(transaction)?;
        self.sync_after_write(&connection)?;
        Ok(public_record(&stored))
    }

    pub fn load_rotation(
        &self,
        rotation_id: &str,
    ) -> Result<Option<QuorumRotationRecord>, QuorumStoreError> {
        let mut connection = self.connection()?;
        let transaction = self.begin_read(&mut connection, None)?;
        let stored = load_rotation_query(&transaction, rotation_id)?;
        transaction.commit().map_err(sqlite_error)?;
        Ok(stored.as_ref().map(public_record))
    }

    fn persist_anchored(
        &self,
        rotation_id: &str,
        checkpoint: &QuorumEpochCheckpointV1,
        fence: &StoreMutationFence,
        trusted_now_unix_ms: u64,
    ) -> Result<(), QuorumStoreError> {
        let mut connection = self.connection()?;
        let transaction = self.begin_write(&mut connection, fence)?;
        let mut stored = load_rotation_query(&transaction, rotation_id)?
            .ok_or(QuorumStoreError::Conflict("rotation stage is absent"))?;
        if stored.state != QuorumRotationState::Staged {
            return Err(QuorumStoreError::Conflict("rotation stage is not live"));
        }
        stored.state = QuorumRotationState::Anchored;
        stored.anchored_checkpoint_id = Some(checkpoint.checkpoint_id()?.to_hex());
        stored.anchored_checkpoint_json = Some(canonical(checkpoint)?);
        advance_record(&mut stored, fence, trusted_now_unix_ms)?;
        update_rotation(&transaction, &stored)?;
        transaction
            .execute(
                r#"
                INSERT INTO quorum_active_rosters (
                    scope_id, key_epoch, roster_digest, epoch_checkpoint_id, rotation_id,
                    activated_at_unix_ms
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                "#,
                params![
                    &checkpoint.body.scope_id,
                    sqlite_u64(checkpoint.body.key_epoch, "activated key epoch")?,
                    checkpoint.body.active_roster_digest.to_hex(),
                    stored.anchored_checkpoint_id.as_deref(),
                    &stored.rotation_id,
                    sqlite_u64(trusted_now_unix_ms, "activation time")?,
                ],
            )
            .map_err(sqlite_error)?;
        append_rotation_commit(
            &transaction,
            self,
            &stored,
            "quorum.rotation.anchored",
            fence,
        )?;
        self.commit_write(transaction)?;
        self.sync_after_write(&connection)
    }
}

/// The successor fields the verified advance fixes before it is consumed.
struct ExpectedSuccessor {
    scope_id: String,
    key_epoch: u64,
    active_roster_digest: Digest32,
    checkpoint_sequence: u64,
    predecessor_checkpoint_id: Digest32,
    activation_fence: u64,
    clock_high_water: u64,
    rotation_authorization_id: Digest32,
    rotation_signer_set_digest: Digest32,
}

impl ExpectedSuccessor {
    fn from_advance(advance: &VerifiedQuorumEpochAdvance) -> Result<Self, QuorumStoreError> {
        let target = advance.target_roster();
        Ok(Self {
            scope_id: target.scope_id.clone(),
            key_epoch: target.key_epoch,
            active_roster_digest: target.roster_digest,
            checkpoint_sequence: advance.expected_checkpoint_sequence(),
            predecessor_checkpoint_id: advance.predecessor().checkpoint_id()?,
            activation_fence: advance.activation_fence(),
            clock_high_water: advance.clock_high_water(),
            rotation_authorization_id: advance.rotation_authorization_id(),
            rotation_signer_set_digest: advance.rotation_signer_set_digest(),
        })
    }

    fn check(&self, checkpoint: &QuorumEpochCheckpointV1) -> Result<(), QuorumStoreError> {
        let body = &checkpoint.body;
        body.validate()?;
        if body.scope_id != self.scope_id
            || body.key_epoch != self.key_epoch
            || body.active_roster_digest != self.active_roster_digest
            || body.checkpoint_sequence != self.checkpoint_sequence
            || body.predecessor_checkpoint_id != Some(self.predecessor_checkpoint_id)
            || body.activation_fence != self.activation_fence
            || body.clock_high_water != self.clock_high_water
            || body.rotation_authorization_id != Some(self.rotation_authorization_id)
            || body.rotation_signer_set_digest != Some(self.rotation_signer_set_digest)
        {
            return Err(QuorumStoreError::Conflict(
                "epoch anchor returned another successor",
            ));
        }
        Ok(())
    }
}

/// A staged or anchored rotation of this epoch refuses new collections.
pub(super) fn live_rotation_blocks(
    connection: &Connection,
    scope_id: &str,
    key_epoch: u64,
) -> Result<bool, QuorumStoreError> {
    connection
        .query_row(
            r#"
            SELECT EXISTS(
                SELECT 1 FROM quorum_roster_rotations
                WHERE scope_id = ?1 AND key_epoch = ?2 AND state IN ('staged', 'anchored')
            )
            "#,
            params![scope_id, sqlite_u64(key_epoch, "rotation key epoch")?],
            |row| row.get::<_, bool>(0),
        )
        .map_err(sqlite_error)
}

/// The burn summary of a drained epoch, or a refusal while one is live.
fn drained_summary(
    connection: &Connection,
    scope_id: &str,
    key_epoch: u64,
) -> Result<QuorumSessionBurnSummaryV1, QuorumStoreError> {
    let epoch = sqlite_u64(key_epoch, "rotation key epoch")?;
    let live: bool = connection
        .query_row(
            r#"
            SELECT EXISTS(
                SELECT 1 FROM quorum_collection_sessions
                WHERE scope_id = ?1 AND key_epoch = ?2
                  AND state IN ('collecting', 'certificate_ready')
            )
            "#,
            params![scope_id, epoch],
            |row| row.get(0),
        )
        .map_err(sqlite_error)?;
    if live {
        return Err(QuorumStoreError::Conflict(
            "the roster epoch has live collections",
        ));
    }
    let mut statement = connection
        .prepare(
            r#"
            SELECT session_id FROM quorum_collection_sessions
            WHERE scope_id = ?1 AND key_epoch = ?2 AND state = 'burned'
            ORDER BY session_id
            "#,
        )
        .map_err(sqlite_error)?;
    let burned = statement
        .query_map(params![scope_id, epoch], |row| row.get::<_, String>(0))
        .map_err(sqlite_error)?
        .map(|id| {
            let id = id.map_err(sqlite_error)?;
            Digest32::from_hex(&id).map_err(|_| invalid("burned session id is invalid"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(QuorumSessionBurnSummaryV1::new(
        scope_id, key_epoch, burned,
    )?)
}

fn anchored_exists(
    connection: &Connection,
    scope_id: &str,
    key_epoch: u64,
) -> Result<bool, QuorumStoreError> {
    connection
        .query_row(
            r#"
            SELECT EXISTS(
                SELECT 1 FROM quorum_roster_rotations
                WHERE scope_id = ?1 AND key_epoch = ?2 AND state = 'anchored'
            )
            "#,
            params![scope_id, sqlite_u64(key_epoch, "rotation key epoch")?],
            |row| row.get(0),
        )
        .map_err(sqlite_error)
}

fn advance_record(
    stored: &mut StoredRotation,
    fence: &StoreMutationFence,
    trusted_now_unix_ms: u64,
) -> Result<(), QuorumStoreError> {
    if trusted_now_unix_ms < stored.updated_at_unix_ms {
        return Err(QuorumStoreError::Conflict(
            "trusted time regressed behind the rotation",
        ));
    }
    stored.state_version = 2;
    stored.source_fence = fence.clone();
    stored.updated_at_unix_ms = trusted_now_unix_ms;
    stored.record_digest = rotation_record_digest(stored)?;
    Ok(())
}

fn rotation_record_digest(stored: &StoredRotation) -> Result<String, QuorumStoreError> {
    prefixed_digest(
        ROTATION_RECORD_PREFIX,
        &RotationRecordPreimage {
            format: "chio.quorum.rotation-record.v1",
            rotation_id: &stored.rotation_id,
            scope_id: &stored.scope_id,
            key_epoch: stored.key_epoch,
            state: stored.state,
            state_version: stored.state_version,
            burn_summary_json_digest: sha256_hex(&stored.burn_summary_json),
            burn_root: &stored.burn_root,
            anchored_checkpoint_id: stored.anchored_checkpoint_id.as_deref(),
            anchored_checkpoint_json_digest: stored
                .anchored_checkpoint_json
                .as_deref()
                .map(sha256_hex),
            source_store_uuid: &stored.source_fence.store_uuid,
            source_lease_id: &stored.source_fence.lease_id,
            source_owner_epoch: stored.source_fence.owner_epoch,
            created_at_unix_ms: stored.created_at_unix_ms,
            updated_at_unix_ms: stored.updated_at_unix_ms,
        },
    )
}

fn rotation_projection_key(rotation_id: &str) -> String {
    format!("rotation/{rotation_id}")
}

fn public_record(stored: &StoredRotation) -> QuorumRotationRecord {
    QuorumRotationRecord {
        rotation_id: stored.rotation_id.clone(),
        scope_id: stored.scope_id.clone(),
        key_epoch: stored.key_epoch,
        state: stored.state,
        state_version: stored.state_version,
        burn_root: stored.burn_root.clone(),
        anchored_checkpoint_id: stored.anchored_checkpoint_id.clone(),
    }
}

fn append_rotation_commit(
    transaction: &Transaction<'_>,
    store: &SqliteQuorumStore,
    stored: &StoredRotation,
    mutation_kind: &str,
    fence: &StoreMutationFence,
) -> Result<(), QuorumStoreError> {
    append_projection_commit(
        transaction,
        store,
        &rotation_projection_key(&stored.rotation_id),
        ProjectionMutation {
            sequence: stored.state_version,
            projection_type: "rotation",
            mutation_kind,
            record_digest: &stored.record_digest,
        },
        fence,
    )
}

fn insert_rotation(
    transaction: &Transaction<'_>,
    stored: &StoredRotation,
) -> Result<(), QuorumStoreError> {
    transaction
        .execute(
            &format!(
                "INSERT INTO quorum_roster_rotations ({ROTATION_COLUMNS}) VALUES (
                    ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15
                )"
            ),
            params![
                &stored.rotation_id,
                &stored.scope_id,
                sqlite_u64(stored.key_epoch, "rotation key epoch")?,
                stored.state.as_str(),
                sqlite_u64(stored.state_version, "rotation state version")?,
                &stored.burn_summary_json,
                &stored.burn_root,
                stored.anchored_checkpoint_id.as_deref(),
                stored.anchored_checkpoint_json.as_deref(),
                &stored.source_fence.store_uuid,
                &stored.source_fence.lease_id,
                sqlite_u64(stored.source_fence.owner_epoch, "rotation owner epoch")?,
                sqlite_u64(stored.created_at_unix_ms, "rotation created time")?,
                sqlite_u64(stored.updated_at_unix_ms, "rotation updated time")?,
                &stored.record_digest,
            ],
        )
        .map_err(sqlite_error)?;
    Ok(())
}

fn update_rotation(
    transaction: &Transaction<'_>,
    stored: &StoredRotation,
) -> Result<(), QuorumStoreError> {
    let changed = transaction
        .execute(
            r#"
            UPDATE quorum_roster_rotations
            SET state = ?1, state_version = ?2, anchored_checkpoint_id = ?3,
                anchored_checkpoint_json = ?4, source_store_uuid = ?5,
                source_lease_id = ?6, source_owner_epoch = ?7,
                updated_at_unix_ms = ?8, record_digest = ?9
            WHERE rotation_id = ?10 AND state = 'staged'
            "#,
            params![
                stored.state.as_str(),
                sqlite_u64(stored.state_version, "rotation state version")?,
                stored.anchored_checkpoint_id.as_deref(),
                stored.anchored_checkpoint_json.as_deref(),
                &stored.source_fence.store_uuid,
                &stored.source_fence.lease_id,
                sqlite_u64(stored.source_fence.owner_epoch, "rotation owner epoch")?,
                sqlite_u64(stored.updated_at_unix_ms, "rotation updated time")?,
                &stored.record_digest,
                &stored.rotation_id,
            ],
        )
        .map_err(sqlite_error)?;
    if changed != 1 {
        return Err(QuorumStoreError::Conflict(
            "rotation changed during transition",
        ));
    }
    Ok(())
}

fn load_staged(
    connection: &Connection,
    scope_id: &str,
) -> Result<Option<StoredRotation>, QuorumStoreError> {
    connection
        .query_row(
            &format!(
                "SELECT {ROTATION_COLUMNS} FROM quorum_roster_rotations WHERE scope_id = ?1 AND state = 'staged'"
            ),
            [scope_id],
            rotation_from_row,
        )
        .optional()
        .map_err(sqlite_error)
}

fn load_rotation_query(
    connection: &Connection,
    rotation_id: &str,
) -> Result<Option<StoredRotation>, QuorumStoreError> {
    connection
        .query_row(
            &format!(
                "SELECT {ROTATION_COLUMNS} FROM quorum_roster_rotations WHERE rotation_id = ?1"
            ),
            [rotation_id],
            rotation_from_row,
        )
        .optional()
        .map_err(sqlite_error)
}

fn rotation_from_row(row: &Row<'_>) -> rusqlite::Result<StoredRotation> {
    let state = QuorumRotationState::parse(row.get::<_, String>(3)?.as_str()).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(3, rusqlite::types::Type::Text, Box::new(error))
    })?;
    Ok(StoredRotation {
        rotation_id: row.get(0)?,
        scope_id: row.get(1)?,
        key_epoch: sqlite_read_u64(row, 2)?,
        state,
        state_version: sqlite_read_u64(row, 4)?,
        burn_summary_json: row.get(5)?,
        burn_root: row.get(6)?,
        anchored_checkpoint_id: row.get(7)?,
        anchored_checkpoint_json: row.get(8)?,
        source_fence: StoreMutationFence {
            store_uuid: row.get(9)?,
            lease_id: row.get(10)?,
            owner_epoch: sqlite_read_u64(row, 11)?,
        },
        created_at_unix_ms: sqlite_read_u64(row, 12)?,
        updated_at_unix_ms: sqlite_read_u64(row, 13)?,
        record_digest: row.get(14)?,
    })
}

pub(super) fn verify_rotation_invariants(connection: &Connection) -> Result<(), QuorumStoreError> {
    let mut statement = connection
        .prepare(&format!(
            "SELECT {ROTATION_COLUMNS} FROM quorum_roster_rotations ORDER BY rotation_id"
        ))
        .map_err(sqlite_error)?;
    let rows = statement
        .query_map([], rotation_from_row)
        .map_err(sqlite_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(sqlite_error)?;
    drop(statement);
    for stored in rows {
        let summary: QuorumSessionBurnSummaryV1 = decode_record(&stored.burn_summary_json)?;
        summary.validate()?;
        let expected_id = prefixed_digest(
            ROTATION_ID_PREFIX,
            &RotationIdPreimage {
                scope_id: &stored.scope_id,
                key_epoch: stored.key_epoch,
                burn_root: &stored.burn_root,
                created_at_unix_ms: stored.created_at_unix_ms,
            },
        )?;
        let anchored_ok = match stored.anchored_checkpoint_json.as_deref() {
            None => stored.anchored_checkpoint_id.is_none(),
            Some(json) => {
                let checkpoint: QuorumEpochCheckpointV1 = decode_record(json)?;
                stored.anchored_checkpoint_id.as_deref()
                    == Some(checkpoint.checkpoint_id()?.to_hex().as_str())
                    && checkpoint.body.scope_id == stored.scope_id
                    && checkpoint.body.key_epoch == stored.key_epoch.saturating_add(1)
            }
        };
        if summary.scope_id != stored.scope_id
            || summary.key_epoch != stored.key_epoch
            || summary.burn_root.to_hex() != stored.burn_root
            || stored.rotation_id != expected_id
            || !anchored_ok
            || rotation_record_digest(&stored)? != stored.record_digest
        {
            return Err(invalid("rotation record binding is invalid"));
        }
        let activation = connection
            .query_row(
                "SELECT scope_id, key_epoch, roster_digest, epoch_checkpoint_id FROM quorum_active_rosters WHERE rotation_id = ?1",
                [&stored.rotation_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                    ))
                },
            )
            .optional()
            .map_err(sqlite_error)?;
        let activation_ok = match (stored.anchored_checkpoint_json.as_deref(), activation) {
            (None, None) => true,
            (Some(json), Some((scope_id, key_epoch, roster_digest, checkpoint_id))) => {
                let checkpoint: QuorumEpochCheckpointV1 = decode_record(json)?;
                scope_id == checkpoint.body.scope_id
                    && read_u64(key_epoch, "activated key epoch")? == checkpoint.body.key_epoch
                    && roster_digest == checkpoint.body.active_roster_digest.to_hex()
                    && stored.anchored_checkpoint_id.as_deref() == Some(checkpoint_id.as_str())
            }
            _ => false,
        };
        if !activation_ok {
            return Err(invalid("roster activation diverges from its rotation"));
        }
        let (sequence, digest) = connection
            .query_row(
                r#"
                SELECT projection_sequence, record_digest FROM quorum_projection_commits
                WHERE projection_key = ?1 ORDER BY projection_sequence DESC LIMIT 1
                "#,
                [rotation_projection_key(&stored.rotation_id)],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()
            .map_err(sqlite_error)?
            .ok_or_else(|| invalid("rotation lacks a projection commit"))?;
        if read_u64(sequence, "rotation projection sequence")? != stored.state_version
            || digest != stored.record_digest
        {
            return Err(invalid("rotation diverges from its projection head"));
        }
    }
    let orphaned: bool = connection
        .query_row(
            r#"
            SELECT EXISTS(
                SELECT 1 FROM quorum_active_rosters AS a
                LEFT JOIN quorum_roster_rotations AS r ON r.rotation_id = a.rotation_id
                WHERE r.state IS NOT 'anchored'
            )
            "#,
            [],
            |row| row.get(0),
        )
        .map_err(sqlite_error)?;
    if orphaned {
        return Err(invalid("roster activation lacks an anchored rotation"));
    }
    Ok(())
}
