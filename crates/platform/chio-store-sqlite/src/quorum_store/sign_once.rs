//! Durable `SignOnceLedger` for a member host: (slot, member) is bound to
//! one authorization before the member signs, and never reset.
use chio_core::StoreMutationFence;
use chio_federation::quorum_cert::{AlreadySignedOther, Digest32, MemberId, SignOnceLedger};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;

use super::commit::{append_projection_commit, prefixed_digest, ProjectionMutation};
use super::{
    invalid, sqlite_error, sqlite_u64, validate_time, QuorumStoreError, SqliteQuorumStore,
};

const SIGN_ONCE_RECORD_PREFIX: &[u8] = b"chio.quorum.sign-once-record.digest.v1\0";

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SignOnceRecordPreimage<'a> {
    format: &'static str,
    slot_id: &'a str,
    member_id: &'a str,
    authorization_id: &'a str,
    recorded_at_unix_ms: u64,
    source_store_uuid: &'a str,
    source_lease_id: &'a str,
    source_owner_epoch: u64,
}

/// Borrowed for one member signing call under the caller's write fence.
pub struct SqliteQuorumSignOnceLedger<'a> {
    store: &'a SqliteQuorumStore,
    fence: &'a StoreMutationFence,
    trusted_now_unix_ms: u64,
}

impl SqliteQuorumStore {
    #[must_use]
    pub fn sign_once_ledger<'a>(
        &'a self,
        fence: &'a StoreMutationFence,
        trusted_now_unix_ms: u64,
    ) -> SqliteQuorumSignOnceLedger<'a> {
        SqliteQuorumSignOnceLedger {
            store: self,
            fence,
            trusted_now_unix_ms,
        }
    }

    fn record_sign_once(
        &self,
        slot_id: Digest32,
        member_id: &MemberId,
        authorization_id: Digest32,
        fence: &StoreMutationFence,
        trusted_now_unix_ms: u64,
    ) -> Result<(), QuorumStoreError> {
        validate_time(trusted_now_unix_ms)?;
        let slot_id = slot_id.to_hex();
        let authorization_id = authorization_id.to_hex();
        let mut connection = self.connection()?;
        let transaction = self.begin_write(&mut connection, fence)?;
        let existing = transaction
            .query_row(
                "SELECT authorization_id FROM quorum_member_sign_once WHERE slot_id = ?1 AND member_id = ?2",
                params![&slot_id, member_id.as_str()],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(sqlite_error)?;
        if let Some(existing) = existing {
            transaction.commit().map_err(sqlite_error)?;
            return if existing == authorization_id {
                Ok(())
            } else {
                Err(QuorumStoreError::Conflict(
                    "member already signed another authorization for this slot",
                ))
            };
        }
        let record_digest = sign_once_record_digest(
            &slot_id,
            member_id.as_str(),
            &authorization_id,
            trusted_now_unix_ms,
            fence,
        )?;
        transaction
            .execute(
                r#"
                INSERT INTO quorum_member_sign_once (
                    slot_id, member_id, authorization_id, recorded_at_unix_ms,
                    source_store_uuid, source_lease_id, source_owner_epoch, record_digest
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                "#,
                params![
                    &slot_id,
                    member_id.as_str(),
                    &authorization_id,
                    sqlite_u64(trusted_now_unix_ms, "sign-once time")?,
                    &fence.store_uuid,
                    &fence.lease_id,
                    sqlite_u64(fence.owner_epoch, "sign-once owner epoch")?,
                    &record_digest,
                ],
            )
            .map_err(sqlite_error)?;
        append_projection_commit(
            &transaction,
            self,
            &sign_once_projection_key(&slot_id, member_id.as_str()),
            ProjectionMutation {
                sequence: 1,
                projection_type: "sign_once",
                mutation_kind: "quorum.sign_once.record",
                record_digest: &record_digest,
            },
            fence,
        )?;
        self.commit_write(transaction)?;
        self.sync_after_write(&connection)
    }
}

impl SignOnceLedger for SqliteQuorumSignOnceLedger<'_> {
    fn record(
        &self,
        slot_id: Digest32,
        member_id: &MemberId,
        authorization_id: Digest32,
    ) -> Result<(), AlreadySignedOther> {
        self.store
            .record_sign_once(
                slot_id,
                member_id,
                authorization_id,
                self.fence,
                self.trusted_now_unix_ms,
            )
            .map_err(|_| AlreadySignedOther)
    }
}

fn sign_once_record_digest(
    slot_id: &str,
    member_id: &str,
    authorization_id: &str,
    recorded_at_unix_ms: u64,
    fence: &StoreMutationFence,
) -> Result<String, QuorumStoreError> {
    prefixed_digest(
        SIGN_ONCE_RECORD_PREFIX,
        &SignOnceRecordPreimage {
            format: "chio.quorum.sign-once-record.v1",
            slot_id,
            member_id,
            authorization_id,
            recorded_at_unix_ms,
            source_store_uuid: &fence.store_uuid,
            source_lease_id: &fence.lease_id,
            source_owner_epoch: fence.owner_epoch,
        },
    )
}

fn sign_once_projection_key(slot_id: &str, member_id: &str) -> String {
    format!("sign_once/{slot_id}/{member_id}")
}

pub(super) fn verify_sign_once_invariants(connection: &Connection) -> Result<(), QuorumStoreError> {
    let mut statement = connection
        .prepare(
            r#"
            SELECT s.slot_id, s.member_id, s.authorization_id, s.recorded_at_unix_ms,
                   s.source_store_uuid, s.source_lease_id, s.source_owner_epoch,
                   s.record_digest, p.record_digest
            FROM quorum_member_sign_once AS s
            LEFT JOIN quorum_projection_commits AS p
              ON p.projection_key = 'sign_once/' || s.slot_id || '/' || s.member_id
             AND p.projection_sequence = 1
            "#,
        )
        .map_err(sqlite_error)?;
    let mut rows = statement.query([]).map_err(sqlite_error)?;
    while let Some(row) = rows.next().map_err(sqlite_error)? {
        let slot_id: String = row.get(0).map_err(sqlite_error)?;
        let member_id: String = row.get(1).map_err(sqlite_error)?;
        let authorization_id: String = row.get(2).map_err(sqlite_error)?;
        let recorded_at = super::read_u64(row.get(3).map_err(sqlite_error)?, "sign-once time")?;
        let fence = StoreMutationFence {
            store_uuid: row.get(4).map_err(sqlite_error)?,
            lease_id: row.get(5).map_err(sqlite_error)?,
            owner_epoch: super::read_u64(row.get(6).map_err(sqlite_error)?, "sign-once epoch")?,
        };
        let stored: String = row.get(7).map_err(sqlite_error)?;
        let committed: Option<String> = row.get(8).map_err(sqlite_error)?;
        MemberId::try_from(member_id.as_str())
            .map_err(|_| invalid("sign-once member id is invalid"))?;
        let expected = sign_once_record_digest(
            &slot_id,
            &member_id,
            &authorization_id,
            recorded_at,
            &fence,
        )?;
        if stored != expected || committed.as_deref() != Some(expected.as_str()) {
            return Err(invalid("sign-once record diverges from its projection"));
        }
    }
    Ok(())
}
