use super::*;

#[test]
fn serving_open_rejects_noncanonical_projection_members() {
    let (_temp, database, lock_root) = fixture();
    provision_structured_authority(&database, &lock_root);
    let connection = Connection::open(&database).expect("tamper connection");
    connection
        .execute_batch("PRAGMA ignore_check_constraints = ON;")
        .expect("disable checks for corruption fixture");
    connection
        .execute(
            r#"
            UPDATE budget_hold_authorization_artifacts
            SET artifact_digest = ?1 WHERE hold_id = 'hold-structured'
            "#,
            params!["A".repeat(64)],
        )
        .expect("corrupt artifact");
    drop(connection);

    assert!(matches!(
        SqliteAuthorityStore::open_serving_with_clock(&database, &lock_root, chio_test_support::clock::clock()),
        Err(SqliteServingOwnerError::BudgetSchema(BudgetStoreError::Invariant(message)))
            if message == "budget hold `hold-structured` has non-canonical artifact members"
    ));

    let (_temp, database, lock_root) = fixture();
    provision_structured_authority(&database, &lock_root);
    let connection = Connection::open(&database).expect("tamper connection");
    connection
        .execute(
            r#"
            UPDATE budget_hold_revocation_members
            SET member_index = 2 WHERE hold_id = 'hold-structured'
            "#,
            [],
        )
        .expect("corrupt revocation order");
    drop(connection);
    assert!(matches!(
        SqliteAuthorityStore::open_serving_with_clock(&database, &lock_root, chio_test_support::clock::clock()),
        Err(SqliteServingOwnerError::BudgetSchema(BudgetStoreError::Invariant(message)))
            if message == "budget hold `hold-structured` has non-canonical revocation members"
    ));
}

#[test]
fn serving_open_rejects_invalid_revocation_commit_metadata() {
    let (_temp, database, lock_root) = fixture();
    let active = provision_structured_authority(&database, &lock_root);
    let connection = Connection::open(&database).expect("tamper connection");
    connection
        .execute_batch("PRAGMA foreign_keys = ON; PRAGMA ignore_check_constraints = ON;")
        .expect("configure corruption fixture");
    connection
        .execute(
            r#"
            INSERT INTO budget_hold_revocation_commits (
                hold_id, authority_id, lease_id, lease_epoch,
                guarantee_level, commit_index
            ) VALUES ('hold-structured', ?1, ?2, ?3, 'single_node_atomic', 0)
            "#,
            params![
                active.authority_id,
                active.lease_id,
                i64::try_from(active.lease_epoch).expect("lease epoch")
            ],
        )
        .expect("corrupt commit metadata");
    drop(connection);

    assert!(matches!(
        SqliteAuthorityStore::open_serving_with_clock(
            &database,
            &lock_root,
            chio_test_support::clock::clock()
        )
        ,
        Err(SqliteServingOwnerError::BudgetSchema(BudgetStoreError::Invariant(message))) if message == "budget hold `hold-structured` has an incomplete composite projection contract"
    ));
}

#[test]
fn serving_open_rejects_partial_supplemental_projection() {
    let (_temp, database, lock_root) = fixture();
    provision_structured_authority(&database, &lock_root);
    let connection = Connection::open(&database).expect("tamper connection");
    connection
        .execute(
            r#"
            UPDATE budget_authorization_holds
            SET supplemental_verifier_id = 'partial-verifier'
            WHERE hold_id = 'hold-structured'
            "#,
            [],
        )
        .expect("corrupt supplemental projection");
    drop(connection);
    assert!(matches!(
        SqliteAuthorityStore::open_serving_with_clock(&database, &lock_root, chio_test_support::clock::clock()),
        Err(SqliteServingOwnerError::BudgetSchema(BudgetStoreError::Invariant(message)))
            if message == "budget hold `hold-structured` has an incomplete supplemental authority binding"
    ));
}

#[test]
fn normalized_schema_rejects_cross_hold_operations_and_invalid_quota_indices() {
    let (_temp, database, lock_root) = fixture();
    provision_structured_authority(&database, &lock_root);
    let connection = Connection::open(&database).expect("direct connection");
    connection
        .execute_batch("PRAGMA foreign_keys = ON;")
        .expect("enable foreign keys");
    assert!(connection
        .execute(
            r#"
            INSERT INTO budget_invocation_quotas (
                profile, owner_id, grant_index, max_invocations
            ) VALUES ('chio.grant-invocation.v1', 'bad-quota', -1, 1)
            "#,
            [],
        )
        .is_err());
    assert!(connection
        .execute(
            r#"
            INSERT INTO budget_hold_authorization_artifacts (
                hold_id, artifact_index, artifact_digest
            ) VALUES ('hold-structured', 8, ?1)
            "#,
            params!["b".repeat(64)],
        )
        .is_err());
    assert!(connection
        .execute(
            r#"
            INSERT INTO budget_hold_revocation_members (
                hold_id, member_index, capability_id
            ) VALUES ('hold-structured', 256, 'out-of-range')
            "#,
            [],
        )
        .is_err());
    assert!(connection
        .execute(
            r#"
            INSERT INTO budget_hold_revocation_members (
                hold_id, member_index, capability_id
            ) VALUES ('hold-structured', 1, ?1)
            "#,
            params!["x".repeat(513)],
        )
        .is_err());
    connection
        .execute(
            r#"
            INSERT INTO budget_cumulative_approval_accounts (
                authority_id, owner_id, approval_budget_id,
                approval_budget_epoch, root_grant_hash, currency,
                authority_threshold_units
            ) VALUES ('approval-authority', 'owner', 'budget', 1,
                      'root-hash', 'USD', 10)
            "#,
            [],
        )
        .expect("approval account");
    assert!(connection
        .execute(
            r#"
            UPDATE budget_cumulative_approval_accounts
            SET currency = 'EUR'
            WHERE authority_id = 'approval-authority'
              AND owner_id = 'owner' AND approval_budget_id = 'budget'
              AND approval_budget_epoch = 1
            "#,
            [],
        )
        .is_err());
    connection
        .execute(
            r#"
            UPDATE budget_cumulative_approval_accounts
            SET reserved_authorized_units = 1, version = 1
            WHERE authority_id = 'approval-authority'
              AND owner_id = 'owner' AND approval_budget_id = 'budget'
              AND approval_budget_epoch = 1
            "#,
            [],
        )
        .expect("mutable cumulative counters");
    assert!(connection
        .execute(
            r#"
            UPDATE budget_invocation_quotas SET max_invocations = 2
            WHERE profile = 'chio.grant-invocation.v1'
              AND owner_id = 'cap-structured' AND grant_index = 0
            "#,
            [],
        )
        .is_err());
    assert!(connection
        .execute(
            r#"
            INSERT INTO budget_cumulative_approval_operations (
                operation_id, hold_id, authority_id, owner_id,
                approval_budget_id, approval_budget_epoch,
                effective_threshold_units, requested_authorized_units,
                state, account_version
            ) VALUES ('different-operation', 'hold-structured',
                      'approval-authority', 'owner', 'budget', 1,
                      10, 1, 'pending_approval', 0)
            "#,
            [],
        )
        .is_err());
}

#[test]
fn serving_open_rejects_substituted_lease_history_trigger() {
    let (_temp, database, lock_root) = fixture();
    SqliteAuthorityStore::provision(&database, &lock_root).expect("provision");
    Connection::open(&database)
        .expect("tamper connection")
        .execute_batch(
            r#"
            DROP TRIGGER chio_serving_leases_close_only;
            CREATE TRIGGER chio_serving_leases_close_only
            BEFORE UPDATE ON chio_serving_leases
            BEGIN
                SELECT 1;
            END;
            "#,
        )
        .expect("replace lease trigger");

    assert!(matches!(
        SqliteAuthorityStore::open_serving_with_clock(&database, &lock_root, chio_test_support::clock::clock()),
        Err(SqliteServingOwnerError::Invalid(message))
            if message.contains("serving lease schema")
    ));
}

#[test]
fn serving_open_rejects_unexpected_lease_history_trigger() {
    let (_temp, database, lock_root) = fixture();
    SqliteAuthorityStore::provision(&database, &lock_root).expect("provision");
    Connection::open(&database)
        .expect("tamper connection")
        .execute_batch(
            r#"
            CREATE TRIGGER unrelated_lease_delete_hook
            BEFORE DELETE ON chio_serving_leases
            BEGIN
                SELECT 1;
            END;
            "#,
        )
        .expect("add lease trigger");

    assert!(matches!(
        SqliteAuthorityStore::open_serving_with_clock(&database, &lock_root, chio_test_support::clock::clock()),
        Err(SqliteServingOwnerError::Invalid(message))
            if message.contains("serving lease schema")
    ));
}

#[test]
fn serving_open_rejects_owner_update_trigger_before_epoch_mutation() {
    let (_temp, database, lock_root) = fixture();
    SqliteAuthorityStore::provision(&database, &lock_root).expect("provision");
    Connection::open(&database)
        .expect("tamper connection")
        .execute_batch(
            r#"
            CREATE TABLE owner_update_probe (value INTEGER NOT NULL);
            INSERT INTO owner_update_probe (value) VALUES (0);
            CREATE TRIGGER capture_trusted_owner_epoch
            AFTER UPDATE ON chio_serving_owner
            BEGIN
                UPDATE owner_update_probe SET value = NEW.owner_epoch;
            END;
            "#,
        )
        .expect("install owner update trigger");

    assert!(matches!(
        SqliteAuthorityStore::open_serving_with_clock(&database, &lock_root, chio_test_support::clock::clock()),
        Err(SqliteServingOwnerError::Invalid(message))
            if message.contains("serving owner schema")
    ));
    let connection = Connection::open(&database).expect("verify no mutation");
    let (owner_epoch, probe, leases): (i64, i64, i64) = connection
        .query_row(
            r#"
            SELECT
                (SELECT owner_epoch FROM chio_serving_owner WHERE singleton = 1),
                (SELECT value FROM owner_update_probe),
                (SELECT COUNT(*) FROM chio_serving_leases)
            "#,
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .expect("unchanged owner state");
    assert_eq!((owner_epoch, probe, leases), (0, 0, 0));
}

#[test]
fn serving_open_rejects_weakened_lease_history_table() {
    let (_temp, database, lock_root) = fixture();
    SqliteAuthorityStore::provision(&database, &lock_root).expect("provision");
    let connection = Connection::open(&database).expect("tamper connection");
    connection
        .execute_batch("PRAGMA writable_schema = ON")
        .expect("enable writable schema");
    assert_eq!(
        connection
            .execute(
                r#"
                UPDATE sqlite_schema
                SET sql = 'CREATE TABLE chio_serving_leases (store_uuid TEXT)'
                WHERE type = 'table' AND name = 'chio_serving_leases'
                "#,
                [],
            )
            .expect("weaken lease table"),
        1
    );
    connection
        .execute_batch("PRAGMA writable_schema = OFF")
        .expect("disable writable schema");
    drop(connection);

    assert!(SqliteAuthorityStore::open_serving_with_clock(
        &database,
        &lock_root,
        chio_test_support::clock::clock()
    )
    .is_err());
}
