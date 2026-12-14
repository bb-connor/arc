use super::*;

pub(super) fn authority_sqlite_integer(
    value: u64,
    field: &str,
) -> Result<i64, AuthorityStoreError> {
    i64::try_from(value).map_err(|_| {
        AuthorityStoreError::Fence(format!("authority {field} exceeds SQLite INTEGER range"))
    })
}

pub(super) fn authority_unsigned(value: i64, field: &str) -> Result<u64, AuthorityStoreError> {
    u64::try_from(value).map_err(|_| {
        AuthorityStoreError::Fence(format!("persisted authority {field} must be nonnegative"))
    })
}

pub(super) fn authority_generation(value: u64) -> Result<i64, AuthorityStoreError> {
    if value == 0 {
        return Err(AuthorityStoreError::Fence(
            "authority generation must be positive".to_owned(),
        ));
    }
    authority_sqlite_integer(value, "generation")
}

/// Every write belongs to the caller's transaction. SQLite can report
/// success even if a stale predicate or an ignored write changed no rows.
pub(super) fn write_authority_row(
    connection: &Connection,
    sql: &str,
    parameters: impl rusqlite::Params,
) -> Result<(), AuthorityStoreError> {
    if connection.is_autocommit() {
        return Err(AuthorityStoreError::Fence(
            "authority mutation requires a transaction".into(),
        ));
    }
    let affected = connection.execute(sql, parameters)?;
    if affected != 1 {
        return Err(AuthorityStoreError::Fence(
            "authority mutation must affect exactly one row".into(),
        ));
    }
    Ok(())
}

pub(super) fn persist_trusted_key(
    connection: &Connection,
    key_id: KeyId,
    generation: u64,
    activated_at: u64,
    lifecycle: &AuthorityKeyLifecycle,
) -> Result<(), AuthorityStoreError> {
    write_authority_row(
        connection,
        "INSERT INTO authority_trusted_keys (key_id, generation, activated_at, lifecycle_json)
         VALUES (?1, ?2, ?3, ?4)",
        params![
            key_id.to_hex(),
            authority_generation(generation)?,
            authority_sqlite_integer(activated_at, "activation time")?,
            replication::encode_lifecycle(lifecycle)?
        ],
    )
}
