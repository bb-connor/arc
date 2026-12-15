//! Durable roster links and the activation history of anchored epochs.
//!
//! A stored link is evidence, never trust: `verify_roster_chain` checks every
//! link it is handed, and the epoch anchor alone says which roster is
//! current. Activations record each anchored successor so the activation
//! history can be revalidated; no row here is read as "current".
use chio_core::{sha256_hex, StoreMutationFence};
use chio_federation::quorum_cert::{QuorumRosterLinkV1, QuorumRosterRotateActionV1};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;

use super::commit::{append_projection_commit, prefixed_digest, ProjectionMutation};
use super::{
    canonical, decode_record, invalid, read_u64, sqlite_error, sqlite_u64, validate_time,
    QuorumStoreError, SqliteQuorumStore,
};

const ROSTER_LINK_RECORD_PREFIX: &[u8] = b"chio.quorum.roster-link-record.digest.v1\0";

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RosterLinkRecordPreimage<'a> {
    format: &'static str,
    roster_digest: &'a str,
    scope_id: &'a str,
    key_epoch: u64,
    predecessor_roster_digest: Option<&'a str>,
    link_blob_digest: String,
    rotation_action_json_digest: Option<String>,
    recorded_at_unix_ms: u64,
    source_store_uuid: &'a str,
    source_lease_id: &'a str,
    source_owner_epoch: u64,
}

/// A stored link and the rotation action that names it as successor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredQuorumRosterLink {
    pub link: QuorumRosterLinkV1,
    pub rotation_action: Option<QuorumRosterRotateActionV1>,
}

impl SqliteQuorumStore {
    /// Retain a structurally valid link by its roster digest. Recording the
    /// same link again is idempotent; another link under the same digest
    /// is refused.
    pub fn record_roster_link(
        &self,
        link: &QuorumRosterLinkV1,
        rotation_action: Option<&QuorumRosterRotateActionV1>,
        fence: &StoreMutationFence,
        trusted_now_unix_ms: u64,
    ) -> Result<(), QuorumStoreError> {
        validate_time(trusted_now_unix_ms)?;
        check_link(link, rotation_action)?;
        let roster_digest = link.roster.roster_digest.to_hex();
        let link_blob = canonical(link)?;
        let rotation_action_json = rotation_action.map(canonical).transpose()?;
        let mut connection = self.connection()?;
        let transaction = self.begin_write(&mut connection, fence)?;
        let existing = transaction
            .query_row(
                "SELECT link_blob, rotation_action_json FROM quorum_roster_links WHERE roster_digest = ?1",
                [&roster_digest],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Option<Vec<u8>>>(1)?)),
            )
            .optional()
            .map_err(sqlite_error)?;
        if let Some((stored_blob, stored_action)) = existing {
            transaction.commit().map_err(sqlite_error)?;
            return if stored_blob == link_blob && stored_action == rotation_action_json {
                Ok(())
            } else {
                Err(QuorumStoreError::Conflict(
                    "another roster link is stored under this digest",
                ))
            };
        }
        let predecessor = link
            .roster
            .predecessor_roster_digest
            .map(|digest| digest.to_hex());
        let record_digest = roster_link_record_digest(
            &roster_digest,
            &link.roster.scope_id,
            link.roster.key_epoch,
            predecessor.as_deref(),
            &link_blob,
            rotation_action_json.as_deref(),
            trusted_now_unix_ms,
            fence,
        )?;
        transaction
            .execute(
                r#"
                INSERT INTO quorum_roster_links (
                    roster_digest, scope_id, key_epoch, predecessor_roster_digest,
                    link_blob, rotation_action_json, source_store_uuid, source_lease_id,
                    source_owner_epoch, recorded_at_unix_ms, record_digest
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                "#,
                params![
                    &roster_digest,
                    &link.roster.scope_id,
                    sqlite_u64(link.roster.key_epoch, "roster link key epoch")?,
                    predecessor.as_deref(),
                    &link_blob,
                    rotation_action_json.as_deref(),
                    &fence.store_uuid,
                    &fence.lease_id,
                    sqlite_u64(fence.owner_epoch, "roster link owner epoch")?,
                    sqlite_u64(trusted_now_unix_ms, "roster link time")?,
                    &record_digest,
                ],
            )
            .map_err(sqlite_error)?;
        append_projection_commit(
            &transaction,
            self,
            &roster_link_projection_key(&roster_digest),
            ProjectionMutation {
                sequence: 1,
                projection_type: "roster_link",
                mutation_kind: "quorum.roster_link.record",
                record_digest: &record_digest,
            },
            fence,
        )?;
        self.commit_write(transaction)?;
        self.sync_after_write(&connection)
    }

    /// The stored link for `roster_digest`. The caller still verifies it
    /// through `verify_roster_chain` with sealed inclusion.
    pub fn load_roster_link(
        &self,
        roster_digest: &str,
    ) -> Result<Option<StoredQuorumRosterLink>, QuorumStoreError> {
        let mut connection = self.connection()?;
        let transaction = self.begin_read(&mut connection, None)?;
        let row = transaction
            .query_row(
                "SELECT link_blob, rotation_action_json FROM quorum_roster_links WHERE roster_digest = ?1",
                [roster_digest],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Option<Vec<u8>>>(1)?)),
            )
            .optional()
            .map_err(sqlite_error)?;
        transaction.commit().map_err(sqlite_error)?;
        row.map(|(blob, action)| decode_link(&blob, action.as_deref()))
            .transpose()
    }
}

/// Structural checks only: the link, its recomputed digest, and the
/// rotation action that must name exactly this successor.
fn check_link(
    link: &QuorumRosterLinkV1,
    rotation_action: Option<&QuorumRosterRotateActionV1>,
) -> Result<(), QuorumStoreError> {
    link.validate()?;
    if link.roster.recompute_roster_digest()? != link.roster.roster_digest {
        return Err(invalid("roster link digest does not match its roster"));
    }
    match (link.roster.predecessor_roster_digest, rotation_action) {
        (None, None) => Ok(()),
        (Some(predecessor), Some(action))
            if action.new_roster_digest == link.roster.roster_digest.to_hex()
                && action.predecessor_roster_digest == predecessor.to_hex()
                && action.scope_id == link.roster.scope_id
                && action.new_key_epoch == link.roster.key_epoch
                && action.current_key_epoch.checked_add(1) == Some(link.roster.key_epoch) =>
        {
            Ok(())
        }
        _ => Err(invalid("roster rotation action does not name this link")),
    }
}

fn decode_link(
    blob: &[u8],
    rotation_action: Option<&[u8]>,
) -> Result<StoredQuorumRosterLink, QuorumStoreError> {
    let link = QuorumRosterLinkV1::decode_canonical(blob)?;
    let rotation_action = rotation_action.map(decode_record).transpose()?;
    check_link(&link, rotation_action.as_ref())?;
    Ok(StoredQuorumRosterLink {
        link,
        rotation_action,
    })
}

#[allow(
    clippy::too_many_arguments,
    reason = "Each field is a distinct part of the record preimage."
)]
fn roster_link_record_digest(
    roster_digest: &str,
    scope_id: &str,
    key_epoch: u64,
    predecessor_roster_digest: Option<&str>,
    link_blob: &[u8],
    rotation_action_json: Option<&[u8]>,
    recorded_at_unix_ms: u64,
    fence: &StoreMutationFence,
) -> Result<String, QuorumStoreError> {
    prefixed_digest(
        ROSTER_LINK_RECORD_PREFIX,
        &RosterLinkRecordPreimage {
            format: "chio.quorum.roster-link-record.v1",
            roster_digest,
            scope_id,
            key_epoch,
            predecessor_roster_digest,
            link_blob_digest: sha256_hex(link_blob),
            rotation_action_json_digest: rotation_action_json.map(sha256_hex),
            recorded_at_unix_ms,
            source_store_uuid: &fence.store_uuid,
            source_lease_id: &fence.lease_id,
            source_owner_epoch: fence.owner_epoch,
        },
    )
}

fn roster_link_projection_key(roster_digest: &str) -> String {
    format!("roster_link/{roster_digest}")
}

pub(super) fn verify_roster_link_invariants(
    connection: &Connection,
) -> Result<(), QuorumStoreError> {
    let mut statement = connection
        .prepare(
            r#"
            SELECT l.roster_digest, l.scope_id, l.key_epoch, l.predecessor_roster_digest,
                   l.link_blob, l.rotation_action_json, l.source_store_uuid,
                   l.source_lease_id, l.source_owner_epoch, l.recorded_at_unix_ms,
                   l.record_digest, p.record_digest
            FROM quorum_roster_links AS l
            LEFT JOIN quorum_projection_commits AS p
              ON p.projection_key = 'roster_link/' || l.roster_digest
             AND p.projection_sequence = 1
            "#,
        )
        .map_err(sqlite_error)?;
    let mut rows = statement.query([]).map_err(sqlite_error)?;
    while let Some(row) = rows.next().map_err(sqlite_error)? {
        let roster_digest: String = row.get(0).map_err(sqlite_error)?;
        let scope_id: String = row.get(1).map_err(sqlite_error)?;
        let key_epoch = read_u64(row.get(2).map_err(sqlite_error)?, "roster link epoch")?;
        let predecessor: Option<String> = row.get(3).map_err(sqlite_error)?;
        let link_blob: Vec<u8> = row.get(4).map_err(sqlite_error)?;
        let action: Option<Vec<u8>> = row.get(5).map_err(sqlite_error)?;
        let fence = StoreMutationFence {
            store_uuid: row.get(6).map_err(sqlite_error)?,
            lease_id: row.get(7).map_err(sqlite_error)?,
            owner_epoch: read_u64(row.get(8).map_err(sqlite_error)?, "roster link owner")?,
        };
        let recorded_at = read_u64(row.get(9).map_err(sqlite_error)?, "roster link time")?;
        let stored_digest: String = row.get(10).map_err(sqlite_error)?;
        let committed: Option<String> = row.get(11).map_err(sqlite_error)?;
        let decoded = decode_link(&link_blob, action.as_deref())?;
        let roster = &decoded.link.roster;
        let expected = roster_link_record_digest(
            &roster_digest,
            &scope_id,
            key_epoch,
            predecessor.as_deref(),
            &link_blob,
            action.as_deref(),
            recorded_at,
            &fence,
        )?;
        if roster.roster_digest.to_hex() != roster_digest
            || roster.scope_id != scope_id
            || roster.key_epoch != key_epoch
            || roster
                .predecessor_roster_digest
                .map(|digest| digest.to_hex())
                != predecessor
            || canonical(&decoded.link)? != link_blob
            || stored_digest != expected
            || committed.as_deref() != Some(expected.as_str())
        {
            return Err(invalid("roster link diverges from its record"));
        }
    }
    Ok(())
}
