use std::collections::BTreeMap;

use chio_core::StoreMutationFence;
use chio_federation::quorum_cert::QuorumMemberSignatureV1;
use rusqlite::{params, Connection, OptionalExtension, Row, Transaction};

use super::{collection_projection_key, signatures_json, StoredCollection};
use crate::quorum_store::commit::{append_projection_commit, ProjectionMutation};
use crate::quorum_store::{
    decode_record, invalid, read_u64, sqlite_error, sqlite_read_u64, sqlite_u64,
    QuorumCollectionState, QuorumStoreError, SqliteQuorumStore,
};

const COLLECTION_COLUMNS: &str = r#"
    session_id, authorization_slot_id, scope_id, key_epoch, authorization_id,
    signing_message_digest, roster_digest, coordinator_id, resource_fence,
    authorization_body_json, bound_checkpoint_id, bound_checkpoint_json,
    state, row_version, signatures_json, authorization_blob, signer_set_digest,
    availability_receipt, burn_reason, coordinator_worker_id, coordinator_lease_id,
    coordinator_owner_epoch, lease_expires_at_unix_ms, source_store_uuid,
    source_lease_id, source_owner_epoch, created_at_unix_ms, updated_at_unix_ms,
    record_digest
"#;

pub(super) fn insert_collection(
    transaction: &Transaction<'_>,
    stored: &StoredCollection,
) -> Result<(), QuorumStoreError> {
    transaction
        .execute(
            &format!(
                "INSERT INTO quorum_collection_sessions ({COLLECTION_COLUMNS}) VALUES (
                    ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15,
                    ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29
                )"
            ),
            params![
                &stored.session_id,
                &stored.authorization_slot_id,
                &stored.scope_id,
                sqlite_u64(stored.key_epoch, "collection key epoch")?,
                &stored.authorization_id,
                &stored.signing_message_digest,
                &stored.roster_digest,
                &stored.coordinator_id,
                sqlite_u64(stored.resource_fence, "collection resource fence")?,
                &stored.authorization_body_json,
                &stored.bound_checkpoint_id,
                &stored.bound_checkpoint_json,
                stored.state.as_str(),
                sqlite_u64(stored.row_version, "collection row version")?,
                &signatures_json(stored)?,
                stored.authorization_blob.as_deref(),
                stored.signer_set_digest.as_deref(),
                stored.availability_receipt.as_deref(),
                stored.burn_reason.as_deref(),
                &stored.coordinator_worker_id,
                &stored.coordinator_lease_id,
                sqlite_u64(stored.coordinator_owner_epoch, "collection lease epoch")?,
                sqlite_u64(stored.lease_expires_at_unix_ms, "collection lease expiry")?,
                &stored.source_fence.store_uuid,
                &stored.source_fence.lease_id,
                sqlite_u64(stored.source_fence.owner_epoch, "collection owner epoch")?,
                sqlite_u64(stored.created_at_unix_ms, "collection created time")?,
                sqlite_u64(stored.updated_at_unix_ms, "collection updated time")?,
                &stored.record_digest,
            ],
        )
        .map_err(sqlite_error)?;
    Ok(())
}

pub(super) fn update_collection(
    transaction: &Transaction<'_>,
    stored: &StoredCollection,
    previous_version: u64,
) -> Result<(), QuorumStoreError> {
    let changed = transaction
        .execute(
            r#"
            UPDATE quorum_collection_sessions
            SET state = ?1, row_version = ?2, signatures_json = ?3,
                authorization_blob = ?4, signer_set_digest = ?5,
                availability_receipt = ?6, burn_reason = ?7,
                coordinator_worker_id = ?8, coordinator_lease_id = ?9,
                coordinator_owner_epoch = ?10, lease_expires_at_unix_ms = ?11,
                source_store_uuid = ?12, source_lease_id = ?13,
                source_owner_epoch = ?14, updated_at_unix_ms = ?15,
                record_digest = ?16
            WHERE session_id = ?17 AND row_version = ?18
            "#,
            params![
                stored.state.as_str(),
                sqlite_u64(stored.row_version, "collection row version")?,
                &signatures_json(stored)?,
                stored.authorization_blob.as_deref(),
                stored.signer_set_digest.as_deref(),
                stored.availability_receipt.as_deref(),
                stored.burn_reason.as_deref(),
                &stored.coordinator_worker_id,
                &stored.coordinator_lease_id,
                sqlite_u64(stored.coordinator_owner_epoch, "collection lease epoch")?,
                sqlite_u64(stored.lease_expires_at_unix_ms, "collection lease expiry")?,
                &stored.source_fence.store_uuid,
                &stored.source_fence.lease_id,
                sqlite_u64(stored.source_fence.owner_epoch, "collection owner epoch")?,
                sqlite_u64(stored.updated_at_unix_ms, "collection updated time")?,
                &stored.record_digest,
                &stored.session_id,
                sqlite_u64(previous_version, "previous collection row version")?,
            ],
        )
        .map_err(sqlite_error)?;
    if changed != 1 {
        return Err(QuorumStoreError::Conflict(
            "collection session changed during transition",
        ));
    }
    Ok(())
}

pub(super) fn append_collection_commit(
    transaction: &Transaction<'_>,
    store: &SqliteQuorumStore,
    stored: &StoredCollection,
    mutation_kind: &str,
    fence: &StoreMutationFence,
) -> Result<(), QuorumStoreError> {
    append_projection_commit(
        transaction,
        store,
        &collection_projection_key(&stored.session_id),
        ProjectionMutation {
            sequence: stored.row_version,
            projection_type: "collection",
            mutation_kind,
            record_digest: &stored.record_digest,
        },
        fence,
    )
}

pub(super) fn load_collection_by_slot(
    connection: &Connection,
    slot_id: &str,
) -> Result<Option<StoredCollection>, QuorumStoreError> {
    connection
        .query_row(
            &format!(
                "SELECT {COLLECTION_COLUMNS} FROM quorum_collection_sessions WHERE authorization_slot_id = ?1"
            ),
            [slot_id],
            collection_from_row,
        )
        .optional()
        .map_err(sqlite_error)
}

pub(super) fn load_collection(
    connection: &Connection,
    session_id: &str,
) -> Result<Option<StoredCollection>, QuorumStoreError> {
    connection
        .query_row(
            &format!(
                "SELECT {COLLECTION_COLUMNS} FROM quorum_collection_sessions WHERE session_id = ?1"
            ),
            [session_id],
            collection_from_row,
        )
        .optional()
        .map_err(sqlite_error)
}

pub(super) fn load_all_collections(
    connection: &Connection,
) -> Result<Vec<StoredCollection>, QuorumStoreError> {
    let mut statement = connection
        .prepare(&format!(
            "SELECT {COLLECTION_COLUMNS} FROM quorum_collection_sessions ORDER BY session_id"
        ))
        .map_err(sqlite_error)?;
    let rows = statement
        .query_map([], collection_from_row)
        .map_err(sqlite_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(sqlite_error)?;
    Ok(rows)
}

pub(super) fn verify_projection_head(
    connection: &Connection,
    stored: &StoredCollection,
) -> Result<(), QuorumStoreError> {
    let (sequence, digest) = connection
        .query_row(
            r#"
            SELECT projection_sequence, record_digest
            FROM quorum_projection_commits
            WHERE projection_key = ?1
            ORDER BY projection_sequence DESC LIMIT 1
            "#,
            [collection_projection_key(&stored.session_id)],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()
        .map_err(sqlite_error)?
        .ok_or_else(|| invalid("collection session lacks a projection commit"))?;
    if read_u64(sequence, "collection projection sequence")? != stored.row_version
        || digest != stored.record_digest
    {
        return Err(invalid(
            "collection session diverges from its projection head",
        ));
    }
    Ok(())
}

fn collection_from_row(row: &Row<'_>) -> rusqlite::Result<StoredCollection> {
    let state = QuorumCollectionState::parse(row.get::<_, String>(12)?.as_str())
        .map_err(|error| conversion(12, rusqlite::types::Type::Text, error))?;
    let entries: Vec<QuorumMemberSignatureV1> = decode_record(&row.get::<_, Vec<u8>>(14)?)
        .map_err(|error| conversion(14, rusqlite::types::Type::Blob, error))?;
    let mut signatures = BTreeMap::new();
    for entry in entries {
        if signatures
            .last_key_value()
            .is_some_and(|(last, _)| *last >= entry.member_id)
        {
            return Err(conversion(
                14,
                rusqlite::types::Type::Blob,
                invalid("collection signatures are not strictly ascending"),
            ));
        }
        signatures.insert(entry.member_id, entry.signature);
    }
    Ok(StoredCollection {
        session_id: row.get(0)?,
        authorization_slot_id: row.get(1)?,
        scope_id: row.get(2)?,
        key_epoch: sqlite_read_u64(row, 3)?,
        authorization_id: row.get(4)?,
        signing_message_digest: row.get(5)?,
        roster_digest: row.get(6)?,
        coordinator_id: row.get(7)?,
        resource_fence: sqlite_read_u64(row, 8)?,
        authorization_body_json: row.get(9)?,
        bound_checkpoint_id: row.get(10)?,
        bound_checkpoint_json: row.get(11)?,
        state,
        row_version: sqlite_read_u64(row, 13)?,
        signatures,
        authorization_blob: row.get(15)?,
        signer_set_digest: row.get(16)?,
        availability_receipt: row.get(17)?,
        burn_reason: row.get(18)?,
        coordinator_worker_id: row.get(19)?,
        coordinator_lease_id: row.get(20)?,
        coordinator_owner_epoch: sqlite_read_u64(row, 21)?,
        lease_expires_at_unix_ms: sqlite_read_u64(row, 22)?,
        source_fence: StoreMutationFence {
            store_uuid: row.get(23)?,
            lease_id: row.get(24)?,
            owner_epoch: sqlite_read_u64(row, 25)?,
        },
        created_at_unix_ms: sqlite_read_u64(row, 26)?,
        updated_at_unix_ms: sqlite_read_u64(row, 27)?,
        record_digest: row.get(28)?,
    })
}

fn conversion(
    column: usize,
    kind: rusqlite::types::Type,
    error: QuorumStoreError,
) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(column, kind, Box::new(error))
}
