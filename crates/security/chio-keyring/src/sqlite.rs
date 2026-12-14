include!("sqlite_parts/part_01.rs");
include!("sqlite_parts/part_02.rs");

mod consistency;
mod history;
mod opening;
mod synchronization;
pub use synchronization::KeyLogSyncSnapshot;

#[cfg(test)]
#[path = "sqlite/canonical_bounds_tests.rs"]
mod canonical_bounds_tests;
#[cfg(test)]
#[path = "sqlite/synchronization_tests.rs"]
mod synchronization_tests;

fn persist_state(connection: &Connection, head: &KeyLogHead) -> Result<()> {
    let written = connection.execute(
        r#"
        INSERT INTO key_state (
            singleton, active_key_id, selector_suspended, pending_key_id, pending_event_id,
            signing_epoch, last_sequence, last_event_hash, tree_size, root_hash
        ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
        ON CONFLICT(singleton) DO UPDATE SET
            active_key_id = excluded.active_key_id,
            selector_suspended = excluded.selector_suspended,
            pending_key_id = excluded.pending_key_id,
            pending_event_id = excluded.pending_event_id,
            signing_epoch = excluded.signing_epoch,
            last_sequence = excluded.last_sequence,
            last_event_hash = excluded.last_event_hash,
            tree_size = excluded.tree_size,
            root_hash = excluded.root_hash
        "#,
        params![
            head.active_key_id.to_string(),
            head.suspended,
            head.pending_key_id.map(|id| id.to_string()),
            head.pending_event_id.as_ref().map(EventId::as_str),
            to_i64(head.signing_epoch)?,
            to_i64(head.last_sequence)?,
            head.last_event_hash.to_string(),
            to_i64(head.tree_size)?,
            head.root_hash.to_string(),
        ],
    )?;
    if written != 1 {
        return Err(KeyringError::StateInvariant("key state was not persisted"));
    }
    Ok(())
}
