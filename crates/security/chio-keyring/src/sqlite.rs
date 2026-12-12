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

fn persist_state(
    connection: &Connection,
    state: &KeyLogState,
    events: &[SignedKeyLogEvent],
    root_hash: Hash,
) -> Result<()> {
    let last = events.last().ok_or(KeyringError::StateInvariant(
        "cannot persist state for an empty event log",
    ))?;
    connection.execute(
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
            state.current_key()?.key_id.to_string(),
            state.is_suspended()?,
            state
                .pending_rotation_key()
                .map(|record| record.key_id.to_string()),
            state.pending_event_id().map(EventId::as_str),
            to_i64(state.signing_epoch())?,
            to_i64(last.body.sequence)?,
            last.event_hash()?.to_string(),
            to_i64(u64::try_from(events.len()).map_err(|_| KeyringError::NumericRange)?)?,
            root_hash.to_string(),
        ],
    )?;
    Ok(())
}
