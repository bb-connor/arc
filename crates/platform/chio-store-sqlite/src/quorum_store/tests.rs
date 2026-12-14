use rusqlite::{params, Connection};

use super::{initialize_quorum_schema, QuorumStoreError, QUORUM_STORE_SCHEMA_KEY};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const HEX_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const HEX_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn fresh() -> Result<Connection, Box<dyn std::error::Error>> {
    let mut connection = Connection::open_in_memory()?;
    crate::test_schema::apply(
        &mut connection,
        &[QUORUM_STORE_SCHEMA_KEY],
        initialize_quorum_schema,
        |error| QuorumStoreError::InvalidState(error.to_string()),
    )?;
    Ok(connection)
}

fn insert_sign_once(connection: &Connection, member: &str) -> rusqlite::Result<usize> {
    connection.execute(
        r#"
        INSERT INTO quorum_member_sign_once (
            slot_id, member_id, authorization_id, recorded_at_unix_ms,
            source_store_uuid, source_lease_id, source_owner_epoch, record_digest
        ) VALUES (?1, ?2, ?3, 1, 'store', 'lease', 1, ?1)
        "#,
        params![HEX_A, member, HEX_B],
    )
}

#[test]
fn obsolete_quorum_schema_is_refused_without_rewriting() -> TestResult {
    let mut connection = fresh()?;
    crate::test_schema::write_version(&connection, QUORUM_STORE_SCHEMA_KEY, 0)?;
    let error = crate::test_schema::apply(
        &mut connection,
        &[QUORUM_STORE_SCHEMA_KEY],
        initialize_quorum_schema,
        |error| QuorumStoreError::InvalidState(error.to_string()),
    )
    .err()
    .ok_or("an obsolete quorum schema opened")?;
    assert_eq!(
        error.to_string(),
        QuorumStoreError::InvalidState(
            "database schema version 0 is not the current schema version 1; refusing to open"
                .to_string()
        )
        .to_string()
    );
    let version: i32 = connection.query_row(
        "SELECT version FROM chio_store_schema_versions WHERE store_key = ?1",
        [QUORUM_STORE_SCHEMA_KEY],
        |row| row.get(0),
    )?;
    assert_eq!(version, 0);
    Ok(())
}

#[test]
fn sign_once_rows_are_immutable_and_bound_to_printable_member_ids() -> TestResult {
    let connection = fresh()?;
    assert_eq!(insert_sign_once(&connection, "member-001")?, 1);
    assert!(insert_sign_once(&connection, "member-001").is_err());
    assert!(insert_sign_once(&connection, "member 002").is_err());
    assert!(insert_sign_once(&connection, &"m".repeat(65)).is_err());
    assert!(connection
        .execute(
            "UPDATE quorum_member_sign_once SET authorization_id = ?1",
            [HEX_A],
        )
        .is_err());
    assert!(connection
        .execute("DELETE FROM quorum_member_sign_once", [])
        .is_err());
    Ok(())
}

#[test]
fn rotation_rows_only_leave_the_staged_state_once() -> TestResult {
    let connection = fresh()?;
    connection.execute(
        r#"
        INSERT INTO quorum_roster_rotations (
            rotation_id, scope_id, key_epoch, state, state_version, burn_summary_json,
            burn_root, source_store_uuid, source_lease_id, source_owner_epoch,
            created_at_unix_ms, updated_at_unix_ms, record_digest
        ) VALUES (?1, 'scope', 1, 'staged', 1, X'7B7D', ?1, 'store', 'lease', 1, 1, 1, ?1)
        "#,
        [HEX_A],
    )?;
    assert_eq!(
        connection.execute(
            "UPDATE quorum_roster_rotations SET state = 'discarded', state_version = 2",
            [],
        )?,
        1
    );
    assert!(connection
        .execute(
            "UPDATE quorum_roster_rotations SET state = 'staged', state_version = 1",
            [],
        )
        .is_err());
    assert!(connection
        .execute("DELETE FROM quorum_roster_rotations", [])
        .is_err());
    Ok(())
}
