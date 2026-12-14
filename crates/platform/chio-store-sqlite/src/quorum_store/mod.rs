//! Durable coordinator, member and rotation state for ML-DSA-87 quorum
//! certificates (`chio_federation::quorum_cert`).
//!
//! The store keeps no secret. Authority always comes from a fresh
//! `chio_federation` verification against the epoch and slot anchors and
//! the sealed log: no row here grants anything by itself.
use std::sync::Arc;

use chio_core::StoreMutationFence;
use rusqlite::{Connection, Transaction, TransactionBehavior};
use serde::{de::DeserializeOwned, Deserialize, Serialize};

use crate::admission_operation_store::verify_active_owner;
use crate::serving_owner::SqliteServingOwner;
use crate::store_connection::{StoreConnection, StoreGuard};

mod collection;
mod commit;
mod roster;
mod rotation;
mod schema;
mod sign_once;

pub use collection::QuorumCollectionRequest;
pub use roster::StoredQuorumRosterLink;
pub use sign_once::SqliteQuorumSignOnceLedger;

use schema::QUORUM_STORE_SCHEMA;

const QUORUM_STORE_SCHEMA_KEY: &str = "quorum";

#[derive(Debug, thiserror::Error)]
pub enum QuorumStoreError {
    #[error(transparent)]
    SignedInput(#[from] chio_core::canonical::UntrustedJsonError),
    #[error("sqlite quorum store is fenced")]
    Fenced,
    #[error("sqlite quorum store conflict: {0}")]
    Conflict(&'static str),
    #[error("sqlite quorum store state is invalid: {0}")]
    InvalidState(String),
    #[error("quorum verification refused: {0}")]
    Verification(#[from] chio_federation::quorum_cert::QuorumVerificationError),
    #[error("sqlite quorum store unavailable: {0}")]
    Unavailable(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuorumCollectionState {
    Collecting,
    CertificateReady,
    Completed,
    Burned,
}

impl QuorumCollectionState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Collecting => "collecting",
            Self::CertificateReady => "certificate_ready",
            Self::Completed => "completed",
            Self::Burned => "burned",
        }
    }

    fn parse(value: &str) -> Result<Self, QuorumStoreError> {
        match value {
            "collecting" => Ok(Self::Collecting),
            "certificate_ready" => Ok(Self::CertificateReady),
            "completed" => Ok(Self::Completed),
            "burned" => Ok(Self::Burned),
            _ => Err(invalid("unknown quorum collection state")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QuorumCollectionLease {
    pub session_id: String,
    pub authorization_slot_id: String,
    pub coordinator_id: String,
    pub worker_id: String,
    pub lease_id: String,
    pub owner_epoch: u64,
    pub expires_at_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QuorumCollectionSessionRecord {
    pub session_id: String,
    pub authorization_slot_id: String,
    pub state: QuorumCollectionState,
    pub row_version: u64,
    pub signature_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QuorumCollectionCancellation {
    pub session: QuorumCollectionSessionRecord,
    pub member_ids: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuorumRotationState {
    Staged,
    Anchored,
    Discarded,
}

impl QuorumRotationState {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Staged => "staged",
            Self::Anchored => "anchored",
            Self::Discarded => "discarded",
        }
    }

    fn parse(value: &str) -> Result<Self, QuorumStoreError> {
        match value {
            "staged" => Ok(Self::Staged),
            "anchored" => Ok(Self::Anchored),
            "discarded" => Ok(Self::Discarded),
            _ => Err(invalid("unknown quorum rotation state")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuorumRotationRecord {
    pub rotation_id: String,
    pub scope_id: String,
    pub key_epoch: u64,
    pub state: QuorumRotationState,
    pub state_version: u64,
    pub burn_root: String,
    pub anchored_checkpoint_id: Option<String>,
}

#[derive(Clone)]
pub struct SqliteQuorumStore {
    connection: Arc<StoreConnection>,
    serving_owner: Arc<SqliteServingOwner>,
}

impl SqliteQuorumStore {
    pub(crate) fn open_alongside(
        connection: Arc<StoreConnection>,
        serving_owner: Arc<SqliteServingOwner>,
    ) -> Self {
        Self {
            connection,
            serving_owner,
        }
    }

    fn connection(&self) -> Result<StoreGuard<'_>, QuorumStoreError> {
        self.connection
            .lock()
            .map_err(|fenced| QuorumStoreError::Unavailable(fenced.to_string()))
    }

    fn begin<'a>(
        &self,
        connection: &'a mut Connection,
        behavior: TransactionBehavior,
        fence: Option<&StoreMutationFence>,
    ) -> Result<Transaction<'a>, QuorumStoreError> {
        let transaction = connection
            .transaction_with_behavior(behavior)
            .map_err(sqlite_error)?;
        verify_active_owner(&transaction, &self.serving_owner, fence).map_err(owner_error)?;
        self.serving_owner
            .verify_authority_anchor(&transaction)
            .map_err(|error| QuorumStoreError::Unavailable(error.to_string()))?;
        Ok(transaction)
    }

    fn begin_read<'a>(
        &self,
        connection: &'a mut Connection,
        fence: Option<&StoreMutationFence>,
    ) -> Result<Transaction<'a>, QuorumStoreError> {
        self.begin(connection, TransactionBehavior::Deferred, fence)
    }

    fn begin_write<'a>(
        &self,
        connection: &'a mut Connection,
        fence: &StoreMutationFence,
    ) -> Result<Transaction<'a>, QuorumStoreError> {
        self.begin(connection, TransactionBehavior::Immediate, Some(fence))
    }

    fn commit_write(&self, transaction: Transaction<'_>) -> Result<(), QuorumStoreError> {
        transaction.commit().map_err(|error| {
            QuorumStoreError::Unavailable(
                self.serving_owner
                    .outcome_unknown(format!("sqlite quorum commit outcome is unknown: {error}"))
                    .to_string(),
            )
        })
    }

    fn sync_after_write(&self, connection: &Connection) -> Result<(), QuorumStoreError> {
        self.serving_owner
            .sync_authority_anchor(connection)
            .map_err(|error| QuorumStoreError::Unavailable(error.to_string()))
    }
}

pub(crate) fn initialize_quorum_schema(
    schema: &crate::schema_version::SchemaTransaction<'_>,
) -> Result<(), QuorumStoreError> {
    let transaction = schema.connection();
    if schema.is_fresh() {
        transaction
            .execute_batch(QUORUM_STORE_SCHEMA)
            .map_err(sqlite_error)?;
        schema
            .stamp(QUORUM_STORE_SCHEMA_KEY)
            .map_err(|error| invalid(error.to_string()))?;
    }
    verify_quorum_store_invariants(transaction)
}

pub(crate) fn verify_quorum_store_invariants(
    connection: &Connection,
) -> Result<(), QuorumStoreError> {
    let expected = Connection::open_in_memory().map_err(sqlite_error)?;
    expected
        .execute_batch(QUORUM_STORE_SCHEMA)
        .map_err(sqlite_error)?;
    if schema_catalog(connection)? != schema_catalog(&expected)? {
        return Err(invalid(
            "quorum store schema differs from the canonical definition",
        ));
    }
    commit::verify_projection_commit_chains(connection)?;
    collection::verify_collection_invariants(connection)?;
    sign_once::verify_sign_once_invariants(connection)?;
    roster::verify_roster_link_invariants(connection)?;
    rotation::verify_rotation_invariants(connection)
}

type SchemaCatalogEntry = (String, String, String, Option<String>);

fn schema_catalog(connection: &Connection) -> Result<Vec<SchemaCatalogEntry>, QuorumStoreError> {
    let mut statement = connection
        .prepare(
            r#"
            SELECT type, name, tbl_name, sql FROM sqlite_schema
            WHERE name GLOB 'quorum_*' OR tbl_name GLOB 'quorum_*'
            ORDER BY type, name, tbl_name
            "#,
        )
        .map_err(sqlite_error)?;
    let catalog = statement
        .query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })
        .map_err(sqlite_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(sqlite_error)?;
    Ok(catalog)
}

/// Exact canonical JSON is the persistent quorum record contract.
fn decode_record<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T, QuorumStoreError> {
    chio_core::canonical::UntrustedJsonText::from_wire(bytes, 32 * 1024 * 1024)?
        .decode_canonical()
        .map_err(Into::into)
}

fn canonical<T: Serialize>(value: &T) -> Result<Vec<u8>, QuorumStoreError> {
    chio_core::canonical::canonical_json_bytes(value).map_err(|error| invalid(error.to_string()))
}

fn sqlite_u64(value: u64, field: &'static str) -> Result<i64, QuorumStoreError> {
    i64::try_from(value).map_err(|_| invalid(format!("{field} exceeds SQLite range")))
}

fn read_u64(value: i64, field: &'static str) -> Result<u64, QuorumStoreError> {
    u64::try_from(value).map_err(|_| invalid(format!("{field} is negative")))
}

fn sqlite_read_u64(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<u64> {
    u64::try_from(row.get::<_, i64>(index)?).map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            index,
            rusqlite::types::Type::Integer,
            "negative quorum store integer".into(),
        )
    })
}

fn validate_time(trusted_now_unix_ms: u64) -> Result<(), QuorumStoreError> {
    if trusted_now_unix_ms == 0 {
        Err(invalid("trusted time must be positive"))
    } else {
        Ok(())
    }
}

fn sqlite_error(error: rusqlite::Error) -> QuorumStoreError {
    QuorumStoreError::Unavailable(error.to_string())
}

fn invalid(detail: impl Into<String>) -> QuorumStoreError {
    QuorumStoreError::InvalidState(detail.into())
}

fn owner_error(
    error: chio_kernel::admission_operation::AdmissionOperationStoreError,
) -> QuorumStoreError {
    if matches!(
        error,
        chio_kernel::admission_operation::AdmissionOperationStoreError::Fenced
    ) {
        QuorumStoreError::Fenced
    } else {
        QuorumStoreError::Unavailable(error.to_string())
    }
}

#[cfg(test)]
mod tests;
