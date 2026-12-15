//! Locked deletion preserves data when archival races a concurrent writer.

use super::*;

#[test]
fn p0p1_delete_rechecks_exact_prefix_eligibility() -> Result<(), Box<dyn std::error::Error>> {
    use crate::receipt_store::evidence_retention::{
        copy_archived_prefix, create_archive_schema, delete_archived_prefix_in_tx,
    };
    for dependency in ["open", "retry_scheduled", "lineage"] {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("live.db");
        let archive = directory.path().join("archive.db");
        let archive_path = archive.to_str().ok_or("archive path invalid")?.to_string();
        let keypair = super::super::support::receipt_test_keypair();
        let store = SqliteReceiptStore::open(&path, store_trust()).map(with_test_keys)?;
        store.enable_background_checkpoints(super::super::support::signer(
            &checkpoint_test_keypair(),
            2,
        ))?;
        for i in 0..4 {
            store.append_chio_receipt_returning_seq(
                &super::super::support::sample_receipt_with_keypair_and_timestamp(
                    &format!("eligible-{i}"),
                    i + 1,
                    100,
                    &keypair,
                ),
            )?;
        }
        store.flush_receipt_writes()?;
        let refusal = store.writer_handle().run_write(move |connection| {
            // W=2 was selected before this new dependency. W=4 remains eligible
            // for lineage, so checking an unbounded maximum cannot validate W=2.
            add_new_prefix_dependency(connection, dependency)?;
            connection.execute("ATTACH DATABASE ?1 AS archive", [&archive_path])?;
            create_archive_schema(connection)?;
            copy_archived_prefix(connection, 2)?;
            let result = delete_archived_prefix_in_tx(
                connection,
                2,
                150,
                &archive_path,
                None,
                &crate::store_clock::StoreClock::new(chio_test_support::clock::clock()),
                crate::receipt_store::support::ReceiptVerifyKeys {
                    trusted: test_trusted(),
                    checkpoints: &test_checkpoints(),
                },
            );
            connection.execute_batch("DETACH DATABASE archive")?;
            Ok(matches!(result, Err(ReceiptStoreError::Conflict(_))))
        })?;
        assert!(refusal, "selected prefix became ineligible: {dependency}");
        let live = store.reader_connection_for_test()?;
        assert_eq!(
            live.query_row("SELECT COUNT(*) FROM chio_tool_receipts", [], |r| r
                .get::<_, i64>(0))?,
            4
        );
        assert_eq!(
            crate::receipt_store::support::retention_watermark(&live)?,
            None
        );
        if dependency != "lineage" {
            assert_eq!(
                live.query_row(
                    "SELECT reconciliation_state FROM settlement_reconciliations",
                    [],
                    |r| r.get::<_, String>(0)
                )?,
                dependency
            );
        }
    }
    Ok(())
}

fn add_new_prefix_dependency(
    connection: &rusqlite::Connection,
    dependency: &str,
) -> Result<(), ReceiptStoreError> {
    let parent: String = connection.query_row(
        "SELECT receipt_id FROM claim_receipt_log_entries WHERE entry_seq = 1",
        [],
        |r| r.get(0),
    )?;
    if dependency == "lineage" {
        connection.execute(
            "INSERT INTO receipt_lineage_statements
             (receipt_id, statement_id, chain_id, parent_receipt_id, evidence_class,
              verified_session_anchor, verified_parent_request, verified_parent_receipt,
              replay_protected, recorded_at, source_kind, json_sha256, raw_json)
             SELECT receipt_id, 'new-lineage', 'chain', ?1, 'delegated',
                    0, 0, 1, 0, 100, 'test', 'sha', '{}' FROM claim_receipt_log_entries WHERE entry_seq = 3",
            [parent],
        )?;
    } else {
        connection.execute(
            "INSERT INTO settlement_reconciliations (receipt_id, reconciliation_state, updated_at) VALUES (?1, ?2, 1)",
            rusqlite::params![parent, dependency],
        )?;
    }
    Ok(())
}

#[test]
fn p0p1_rotation_validates_dependencies_within_verified_ceiling(
) -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let archive = directory.path().join("archive.db");
    let store = SqliteReceiptStore::open(directory.path().join("live.db"), store_trust())
        .map(with_test_keys)?;
    let keypair = super::super::support::receipt_test_keypair();
    store.enable_background_checkpoints(super::super::support::signer(
        &checkpoint_test_keypair(),
        2,
    ))?;
    for i in 0..4 {
        store.append_chio_receipt_returning_seq(
            &super::super::support::sample_receipt_with_keypair_and_timestamp(
                &format!("ceiling-{i}"),
                i + 1,
                100,
                &keypair,
            ),
        )?;
    }
    store.flush_receipt_writes()?;
    let config = RetentionConfig {
        archive_path: archive.to_str().ok_or("archive path invalid")?.into(),
        explicit_cutoff_unix_secs: Some(150),
        ..RetentionConfig::default()
    };
    let archived = store.writer_handle().run_write(move |connection| {
        add_new_prefix_dependency(connection, "lineage")?;
        crate::receipt_store::evidence_retention::rotate_on_writer_connection(
            connection,
            &config,
            Some(2),
            None,
            &crate::store_clock::StoreClock::new(chio_test_support::clock::clock()),
            crate::receipt_store::support::ReceiptVerifyKeys {
                trusted: test_trusted(),
                checkpoints: &test_checkpoints(),
            },
        )
    })?;
    assert_eq!(
        archived, 0,
        "the verified boundary splits a live dependency"
    );
    // A subsequent verified rotation can co-archive both endpoints.
    assert_eq!(
        store.archive_receipts_before(150, archive.to_str().ok_or("archive path invalid")?)?,
        4
    );
    Ok(())
}

/// A dependent row that a second store handle commits into the archived prefix
/// AFTER the co-archival copy but BEFORE the delete transaction takes its write
/// lock must never be deleted un-archived. The delete re-checks co-archival
/// completeness under the BEGIN IMMEDIATE lock and fails closed, so the prefix
/// and the newly inserted row survive for a later rotation to re-copy.
#[test]
fn delete_fails_closed_when_a_dependent_row_escapes_the_copy(
) -> Result<(), Box<dyn std::error::Error>> {
    use crate::receipt_store::evidence_retention::{
        copy_archived_prefix, create_archive_schema, delete_archived_prefix_in_tx,
    };
    let (_path_dir, path) = temp_sqlite_path("toctou-delete");
    let (_archive_dir, archive) = temp_sqlite_path("toctou-archive");
    let archive_path = archive.to_str().ok_or("archive path invalid")?;
    let keypair = super::super::support::receipt_test_keypair();

    let store = SqliteReceiptStore::open(&path, store_trust()).map(with_test_keys)?;
    store.enable_background_checkpoints(super::super::support::signer(
        &checkpoint_test_keypair(),
        2,
    ))?;
    for i in 0..2u64 {
        let receipt = super::super::support::sample_receipt_with_keypair_and_timestamp(
            &format!("toctou-{i}"),
            i + 1,
            100,
            &keypair,
        );
        store.append_chio_receipt_returning_seq(&receipt)?;
    }
    store.flush_receipt_writes()?;
    let receipt_id = super::super::support::first_tool_receipt_id(&store)?;

    // Co-archive the aged [1,2] prefix, then simulate a concurrent handle
    // committing a settlement reconciliation for a receipt in that prefix after
    // the copy has run, and only then attempt the delete.
    let fail_closed = store.writer_handle().run_write({
        let archive_path = archive_path.to_string();
        let receipt_id = receipt_id.clone();
        move |connection| {
            let escaped = archive_path.replace('\'', "''");
            connection.execute_batch(&format!("ATTACH DATABASE '{escaped}' AS archive"))?;
            create_archive_schema(connection)?;
            copy_archived_prefix(connection, 2)?;
            // The archive now faithfully holds [1,2]. A second writer commits a
            // dependent row into the archived prefix, unseen by the copy above.
            connection.execute(
                "INSERT INTO settlement_reconciliations (receipt_id, reconciliation_state, note, updated_at) \
                 VALUES (?1, 'settled', NULL, 1)",
                rusqlite::params![receipt_id],
            )?;
            let result = delete_archived_prefix_in_tx(connection, 2, 150, &archive_path, None, &crate::store_clock::StoreClock::new(chio_test_support::clock::clock()), crate::receipt_store::support::ReceiptVerifyKeys { trusted: test_trusted(), checkpoints: &test_checkpoints() });
            connection.execute_batch("DETACH DATABASE archive")?;
            Ok(result.is_err())
        }
    })?;
    assert!(
        fail_closed,
        "the delete must fail closed when a dependent row is not in the archive"
    );

    // Fail-closed: the prefix and the un-archived reconciliation both survive.
    let live = store.reader_connection_for_test()?;
    let live_receipts: i64 = live.query_row(
        "SELECT COUNT(*) FROM chio_tool_receipts WHERE seq <= 2",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(
        live_receipts, 2,
        "the archived prefix must survive the refusal"
    );
    let live_settlement: i64 = live.query_row(
        "SELECT COUNT(*) FROM settlement_reconciliations",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(
        live_settlement, 1,
        "the un-archived reconciliation must survive the refusal"
    );

    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&archive);
    Ok(())
}

/// The archive-path pin is checked before the delete transaction takes the write
/// lock, so two store handles rotating concurrently to DIFFERENT archives can
/// split the prefix: one commits `[1, W1]` to archive A after the outer check,
/// then the other copies only the surviving suffix to archive B and records a
/// higher watermark naming B, leaving the ledger pointing at a file that lacks
/// the earlier prefix. The delete must re-read and re-enforce the ledger archive
/// path AFTER acquiring the write lock and fail closed, so the split is caught
/// and the surviving suffix is preserved for a later rotation.
#[test]
fn delete_rechecks_archive_path_under_the_write_lock() -> Result<(), Box<dyn std::error::Error>> {
    use crate::receipt_store::evidence_retention::{
        copy_archived_prefix, create_archive_schema, delete_archived_prefix_in_tx,
    };
    let (_path_dir, path) = temp_sqlite_path("toctou-path-split");
    let (_archive_a_dir, archive_a) = temp_sqlite_path("toctou-path-split-a");
    let (_archive_b_dir, archive_b) = temp_sqlite_path("toctou-path-split-b");
    let archive_a_path = archive_a.to_str().ok_or("archive path invalid")?;
    let archive_b_path = archive_b.to_str().ok_or("archive path invalid")?;
    let keypair = super::super::support::receipt_test_keypair();

    let store = SqliteReceiptStore::open(&path, store_trust()).map(with_test_keys)?;
    store.enable_background_checkpoints(super::super::support::signer(
        &checkpoint_test_keypair(),
        2,
    ))?;
    // Two aged batches: [1,2] at timestamp 100, [3,4] at timestamp 200.
    for i in 0..2u64 {
        let r = super::super::support::sample_receipt_with_keypair_and_timestamp(
            &format!("a-{i}"),
            i + 1,
            100,
            &keypair,
        );
        store.append_chio_receipt_returning_seq(&r)?;
    }
    for i in 2..4u64 {
        let r = super::super::support::sample_receipt_with_keypair_and_timestamp(
            &format!("b-{i}"),
            i + 1,
            200,
            &keypair,
        );
        store.append_chio_receipt_returning_seq(&r)?;
    }
    store.flush_receipt_writes()?;
    assert!(store.load_checkpoint_by_seq(2)?.is_some());

    // A concurrent rotation commits [1,2] to archive A: the ledger now pins the
    // archive path to A and the live prefix [1,2] is gone.
    let first = store.archive_receipts_before(150, archive_a_path)?;
    assert_eq!(first, 2, "the aged [1,2] batch archives to A");

    // This rotation, in flight against a DIFFERENT archive B, has already copied
    // the surviving suffix [3,4] into B and now reaches its locked delete for
    // W=4. Under the write lock the ledger names A, so the delete must refuse the
    // path split rather than strand [1,2] in A behind a ledger pointing at B.
    let refusal = store.writer_handle().run_write({
        let archive_b_path = archive_b_path.to_string();
        move |connection| {
            let escaped = archive_b_path.replace('\'', "''");
            connection.execute_batch(&format!("ATTACH DATABASE '{escaped}' AS archive"))?;
            create_archive_schema(connection)?;
            copy_archived_prefix(connection, 4)?;
            let result = delete_archived_prefix_in_tx(
                connection,
                4,
                250,
                &archive_b_path,
                None,
                &crate::store_clock::StoreClock::new(chio_test_support::clock::clock()),
                crate::receipt_store::support::ReceiptVerifyKeys {
                    trusted: test_trusted(),
                    checkpoints: &test_checkpoints(),
                },
            );
            connection.execute_batch("DETACH DATABASE archive")?;
            Ok(result.err().map(|error| error.to_string()))
        }
    })?;
    let message = refusal
        .ok_or("the delete must fail closed when a concurrent rotation split the archive path")?;
    assert!(
        message.contains("differs from the archive"),
        "expected the archive-path pin to fire under the write lock, got: {message}"
    );

    // Fail-closed: the surviving [3,4] suffix is intact for a later rotation.
    let live = store.reader_connection_for_test()?;
    let live_log: i64 = live.query_row(
        "SELECT COUNT(*) FROM claim_receipt_log_entries WHERE entry_seq > 2",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(
        live_log, 2,
        "no [3,4] rows may be deleted when the locked path re-check rejects the split"
    );

    drop(live);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&archive_a);
    let _ = std::fs::remove_file(&archive_b);
    Ok(())
}
