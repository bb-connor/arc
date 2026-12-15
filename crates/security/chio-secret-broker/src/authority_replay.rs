//! Durable single-use reservation of authenticated authority request ids.
//!
//! The authority server reserves each verified request id, within its trusted
//! broker and authority namespace, before its handler runs. A reservation is
//! retained through the request's inclusive validity interval and at least
//! twice the skew after first acceptance. Live entries are never evicted.
//! Saturation, clock rollback and storage failure all refuse the request.

use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use chio_core_types::KeyId;
use chio_store_sqlite::schema_version::SchemaTransaction;
use chio_store_sqlite::SchemaVersionError;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};

use crate::sqlite::DurableBrokerDatabaseFile;
use crate::{validate_identifier, BrokerError, Result};

/// Upper bound on live reservations. A full set refuses new requests rather
/// than evicting an entry that could still be replayed.
pub(crate) const MAX_AUTHORITY_REPLAY_ENTRIES: u64 = 1_048_576;

const REPLAY_SCHEMA_KEY: &str = "broker_authority_replay";
const REPLAY_SCHEMA: &str = r#"
CREATE TABLE broker_authority_replay (
    broker_key_id BLOB NOT NULL CHECK(typeof(broker_key_id) = 'blob' AND length(broker_key_id) = 32),
    authority_key_id BLOB NOT NULL CHECK(typeof(authority_key_id) = 'blob' AND length(authority_key_id) = 32),
    request_id TEXT NOT NULL,
    retain_until INTEGER NOT NULL CHECK(retain_until >= 0),
    PRIMARY KEY (broker_key_id, authority_key_id, request_id)
) STRICT;

CREATE INDEX idx_broker_authority_replay_retention
    ON broker_authority_replay(retain_until);

CREATE TABLE broker_authority_replay_clock (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    latest_accepted_at INTEGER NOT NULL CHECK(latest_accepted_at >= 0)
) STRICT;
"#;

/// The trusted namespace a request id is unique within.
pub(crate) struct ReplayNamespace<'a> {
    pub(crate) broker: &'a KeyId,
    pub(crate) authority: &'a KeyId,
}

pub(crate) struct AuthorityReplayStore {
    connection: Mutex<Connection>,
    durable_file: Option<DurableBrokerDatabaseFile>,
}

impl AuthorityReplayStore {
    /// Open or create the durable reservation set at `path`.
    pub(crate) fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let durable_file = DurableBrokerDatabaseFile::open(path)?;
        let connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(storage)?;
        durable_file.validate_path_binding(path)?;
        let store = Self {
            connection: Mutex::new(connection),
            durable_file: Some(durable_file),
        };
        store.initialize_schema()?;
        Ok(store)
    }

    #[cfg(test)]
    pub(crate) fn open_in_memory() -> Result<Self> {
        let store = Self {
            connection: Mutex::new(Connection::open_in_memory().map_err(storage)?),
            durable_file: None,
        };
        store.initialize_schema()?;
        Ok(store)
    }

    fn connection(&self) -> Result<MutexGuard<'_, Connection>> {
        let connection = self.connection.lock().map_err(|_| {
            BrokerError::Storage("authority replay store lock is poisoned".to_string())
        })?;
        if let Some(durable_file) = self.durable_file.as_ref() {
            durable_file.validate()?;
        }
        Ok(connection)
    }

    fn initialize_schema(&self) -> Result<()> {
        let mut connection = self.connection()?;
        connection
            .busy_timeout(std::time::Duration::from_secs(5))
            .map_err(storage)?;
        let schema = SchemaTransaction::begin(&mut connection, &[REPLAY_SCHEMA_KEY])
            .map_err(schema_error)?;
        if schema.is_fresh() {
            schema
                .connection()
                .execute_batch(REPLAY_SCHEMA)
                .map_err(storage)?;
            schema.stamp(REPLAY_SCHEMA_KEY).map_err(schema_error)?;
        }
        schema
            .validate_catalog(REPLAY_SCHEMA)
            .map_err(schema_error)?;
        schema.commit().map_err(schema_error)?;
        connection
            .execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;")
            .map_err(storage)
    }

    /// Atomically consume `request_id` in `namespace` for a request issued at
    /// `issued_at` and verified at `now` under `skew`. Refuses a replay, a
    /// clock behind the latest acceptance, a full set and any storage error.
    /// Call only for live requests; historical verification never reserves.
    pub(crate) fn reserve(
        &self,
        namespace: &ReplayNamespace<'_>,
        request_id: &str,
        issued_at: u64,
        now: u64,
        skew: u64,
    ) -> Result<()> {
        validate_identifier(request_id, "authority request id", 512)?;
        let doubled_skew = skew.checked_mul(2).ok_or_else(overflow)?;
        let retain_until = issued_at
            .checked_add(skew)
            .ok_or_else(overflow)?
            .max(now.checked_add(doubled_skew).ok_or_else(overflow)?);
        let now_sql = sqlite_u64(now)?;
        let retain_sql = sqlite_u64(retain_until)?;
        let mut connection = self.connection()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        let latest: Option<i64> = transaction
            .query_row(
                "SELECT latest_accepted_at FROM broker_authority_replay_clock WHERE singleton = 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(storage)?;
        if latest.is_some_and(|latest| now_sql < latest) {
            return Err(BrokerError::AuthorityUnavailable(
                "authority clock is behind the latest accepted request".to_string(),
            ));
        }
        // Only entries whose whole retention has passed are removed.
        transaction
            .execute(
                "DELETE FROM broker_authority_replay WHERE retain_until < ?1",
                params![now_sql],
            )
            .map_err(storage)?;
        let live: i64 = transaction
            .query_row("SELECT COUNT(*) FROM broker_authority_replay", [], |row| {
                row.get(0)
            })
            .map_err(storage)?;
        if u64::try_from(live)
            .map_err(|_| BrokerError::Storage("authority replay count is negative".to_string()))?
            >= MAX_AUTHORITY_REPLAY_ENTRIES
        {
            return Err(BrokerError::AuthorityUnavailable(
                "authority replay set is full".to_string(),
            ));
        }
        let inserted = transaction
            .execute(
                r#"
                INSERT INTO broker_authority_replay
                    (broker_key_id, authority_key_id, request_id, retain_until)
                VALUES (?1, ?2, ?3, ?4)
                ON CONFLICT DO NOTHING
                "#,
                params![
                    namespace.broker.as_bytes().as_slice(),
                    namespace.authority.as_bytes().as_slice(),
                    request_id,
                    retain_sql,
                ],
            )
            .map_err(storage)?;
        if inserted != 1 {
            return Err(BrokerError::AuthorizationDenied(
                "authority request id was already used".to_string(),
            ));
        }
        transaction
            .execute(
                r#"
                INSERT INTO broker_authority_replay_clock (singleton, latest_accepted_at)
                VALUES (1, ?1)
                ON CONFLICT(singleton) DO UPDATE SET latest_accepted_at = excluded.latest_accepted_at
                "#,
                params![now_sql],
            )
            .map_err(storage)?;
        transaction.commit().map_err(storage)
    }
}

fn overflow() -> BrokerError {
    BrokerError::AuthorizationDenied("authority replay retention overflow".to_string())
}

fn sqlite_u64(value: u64) -> Result<i64> {
    i64::try_from(value).map_err(|_| {
        BrokerError::AuthorizationDenied("authority replay time exceeds SQLite range".to_string())
    })
}

fn storage(error: rusqlite::Error) -> BrokerError {
    BrokerError::Storage(format!("authority replay store operation failed: {error}"))
}

fn schema_error(error: SchemaVersionError) -> BrokerError {
    BrokerError::Storage(format!("authority replay store schema: {error}"))
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Barrier};
    use std::thread;

    use chio_test_support::prelude::*;

    use super::*;

    const BROKER: KeyId = KeyId::from_bytes([0x11; 32]);
    const AUTHORITY: KeyId = KeyId::from_bytes([0x22; 32]);

    fn namespace() -> ReplayNamespace<'static> {
        ReplayNamespace {
            broker: &BROKER,
            authority: &AUTHORITY,
        }
    }

    #[test]
    fn replay_reservation_is_atomic_across_restart() {
        let directory = crate::private_tempdir().test_expect("temporary directory");
        let trusted =
            std::fs::canonicalize(directory.path()).test_expect("canonicalize replay directory");
        let path = trusted.join("authority-replay.sqlite3");

        // Two workers, one request id: exactly one reservation succeeds.
        let store = Arc::new(AuthorityReplayStore::open(&path).test_expect("store"));
        let barrier = Arc::new(Barrier::new(2));
        let workers = (0..2)
            .map(|_| {
                let store = Arc::clone(&store);
                let barrier = Arc::clone(&barrier);
                thread::spawn(move || {
                    barrier.wait();
                    store.reserve(&namespace(), "request-a", 100, 100, 30)
                })
            })
            .collect::<Vec<_>>();
        let accepted = workers
            .into_iter()
            .map(|worker| worker.join().test_expect("join"))
            .filter(Result::is_ok)
            .count();
        assert_eq!(accepted, 1);
        drop(store);

        // Reopening keeps the reservation through the skew boundary.
        let store = AuthorityReplayStore::open(&path).test_expect("reopen");
        assert!(matches!(
            store.reserve(&namespace(), "request-a", 100, 130, 30),
            Err(BrokerError::AuthorizationDenied(_))
        ));
        assert!(matches!(
            store.reserve(&namespace(), "request-a", 100, 160, 30),
            Err(BrokerError::AuthorizationDenied(_))
        ));
        // The same id in another namespace is a different request.
        let other = KeyId::from_bytes([0x33; 32]);
        store
            .reserve(
                &ReplayNamespace {
                    broker: &other,
                    authority: &AUTHORITY,
                },
                "request-a",
                100,
                160,
                30,
            )
            .test_expect("separate namespace");
        // Clock rollback refuses before any reservation.
        assert!(matches!(
            store.reserve(&namespace(), "request-b", 100, 159, 30),
            Err(BrokerError::AuthorityUnavailable(_))
        ));
        // Past its whole retention the entry is gone; the request itself
        // would already fail freshness verification.
        store
            .reserve(&namespace(), "request-a", 200, 200, 30)
            .test_expect("retention passed");
    }

    #[test]
    fn replay_set_refuses_when_full_instead_of_evicting() {
        let store = AuthorityReplayStore::open_in_memory().test_expect("store");
        store
            .connection()
            .test_expect("connection")
            .execute(
                r#"
                WITH RECURSIVE counter(value) AS (
                    SELECT 0 UNION ALL SELECT value + 1 FROM counter WHERE value + 1 < ?1
                )
                INSERT INTO broker_authority_replay
                    (broker_key_id, authority_key_id, request_id, retain_until)
                SELECT ?2, ?3, 'filled-' || value, 1000 FROM counter
                "#,
                params![
                    i64::try_from(MAX_AUTHORITY_REPLAY_ENTRIES).test_expect("capacity"),
                    BROKER.as_bytes().as_slice(),
                    AUTHORITY.as_bytes().as_slice(),
                ],
            )
            .test_expect("fill");
        assert!(matches!(
            store.reserve(&namespace(), "request-overflow", 10, 10, 30),
            Err(BrokerError::AuthorityUnavailable(_))
        ));
    }
}
