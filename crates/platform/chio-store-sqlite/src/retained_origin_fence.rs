//! The durable fence under the kernel's in-process tool custody.
//!
//! A retained original is a live allocation that never leaves its process.
//! This file records every binding whose original was ever installed, so a
//! binding stays reserved across a restart: after reopening, its operation is
//! fenced and unavailable, and no second original can be installed for it.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use chio_core::canonical_json_bytes;
use chio_core::crypto::sha256_hex;
use chio_kernel::admission_operation::{
    AdmissionOperationBindingV1, AdmissionOperationStoreError, FenceStore,
};
use chio_sqlite_file_identity::{main_database_file_identity, SqliteFileIdentity};
use rusqlite::{params, Connection, ErrorCode, OpenFlags};

use crate::private_db_path as path;
pub use crate::private_db_path::PrivateDbPathError;
use crate::{SchemaTransaction, SchemaVersionError};

const SCHEMA_KEY: &str = "retained_origin_fence";

const SCHEMA: &str = r#"
CREATE TABLE retained_origin_fence (
    operation_id TEXT NOT NULL PRIMARY KEY CHECK (
        octet_length(operation_id) BETWEEN 1 AND 256
        AND instr(operation_id, char(0)) = 0
    ),
    binding_sha256 TEXT NOT NULL CHECK (
        length(binding_sha256) = 64
        AND binding_sha256 NOT GLOB '*[^0-9a-f]*'
    )
) STRICT;
"#;

#[derive(Debug, thiserror::Error)]
pub enum SqliteRetainedOriginFenceError {
    #[error("retained origin fence requires an owned, unaliased durable file")]
    InvalidPath,
    #[error("retained origin fence file identity changed")]
    FileIdentityChanged,
    #[error("retained origin fence filesystem error: {0}")]
    Io(#[from] std::io::Error),
    #[error("retained origin fence schema refused: {0}")]
    Schema(#[from] SchemaVersionError),
    #[error("retained origin fence SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

impl From<PrivateDbPathError> for SqliteRetainedOriginFenceError {
    fn from(error: PrivateDbPathError) -> Self {
        match error {
            PrivateDbPathError::InvalidPath => Self::InvalidPath,
            PrivateDbPathError::FileIdentityChanged => Self::FileIdentityChanged,
            PrivateDbPathError::Io(error) => Self::Io(error),
        }
    }
}

/// Insert-only, owner-only SQLite record of reserved bindings.
pub struct SqliteRetainedOriginFence {
    connection: Mutex<Connection>,
    path: PathBuf,
    identity: SqliteFileIdentity,
}

impl SqliteRetainedOriginFence {
    /// Open or create the fence file. Every reservation made by an earlier
    /// process stays in force.
    ///
    /// # Errors
    /// Refuse an aliased, shared or foreign file, or a schema this version
    /// does not recognize.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, SqliteRetainedOriginFenceError> {
        let path = path::prepare(path.as_ref())?;
        let mut connection = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        connection.busy_timeout(Duration::from_secs(5))?;
        let identity = main_database_file_identity(&connection)
            .map_err(|_| PrivateDbPathError::InvalidPath)?;
        path::verify(&path, identity)?;
        let schema = SchemaTransaction::begin(&mut connection, &[SCHEMA_KEY])?;
        if schema.is_fresh() {
            schema.connection().execute_batch(SCHEMA)?;
            schema.stamp(SCHEMA_KEY)?;
        }
        schema.validate_catalog(SCHEMA)?;
        schema.commit()?;
        connection.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;")?;
        path::verify(&path, identity)?;
        Ok(Self {
            connection: Mutex::new(connection),
            path,
            identity,
        })
    }
}

/// Every storage failure refuses the same way: the binding is not reserved.
fn unavailable<E>(_: E) -> AdmissionOperationStoreError {
    AdmissionOperationStoreError::Unavailable("retained origin fence is unavailable".into())
}

impl FenceStore for SqliteRetainedOriginFence {
    fn reserve(
        &self,
        binding: &AdmissionOperationBindingV1,
    ) -> Result<(), AdmissionOperationStoreError> {
        binding.validate()?;
        let digest = sha256_hex(&canonical_json_bytes(binding).map_err(unavailable)?);
        let mut connection = self.connection.lock().map_err(unavailable)?;
        if main_database_file_identity(&connection).map_err(unavailable)? != self.identity {
            return Err(unavailable(()));
        }
        path::verify(&self.path, self.identity).map_err(unavailable)?;
        let schema =
            SchemaTransaction::begin(&mut connection, &[SCHEMA_KEY]).map_err(unavailable)?;
        if schema.is_fresh() {
            return Err(unavailable(()));
        }
        schema.validate_catalog(SCHEMA).map_err(unavailable)?;
        match schema.connection().execute(
            "INSERT INTO retained_origin_fence (operation_id, binding_sha256) VALUES (?1, ?2)",
            params![binding.operation_id().as_str(), digest],
        ) {
            Ok(_) => {}
            Err(rusqlite::Error::SqliteFailure(error, _))
                if error.code == ErrorCode::ConstraintViolation =>
            {
                return Err(AdmissionOperationStoreError::Fenced);
            }
            Err(error) => return Err(unavailable(error)),
        }
        schema.commit().map_err(unavailable)
    }
}

#[cfg(test)]
#[path = "retained_origin_fence_tests.rs"]
mod tests;
