use super::super::*;
use super::support::*;
use chio_credit::IouEnvelopeStore as _;

#[cfg(unix)]
#[test]
fn qualified_receipt_sink_binds_validation_to_the_borrowed_database_file(
) -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt as _;

    let directory = tempfile::tempdir()?;
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))?;
    let database = directory.path().join("qualified-original.sqlite3");
    let replacement = directory.path().join("qualified-copy.sqlite3");
    let store = SqliteReceiptStore::open(&database, store_trust()).map(with_test_keys)?;
    store.flush_receipt_writes()?;
    let connection = rusqlite::Connection::open(&database)?;
    connection.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    let sink_id = connection.query_row(
        "SELECT sink_id FROM chio_receipt_sink_identity WHERE singleton = 1",
        [],
        |row| row.get::<_, String>(0),
    )?;
    drop(connection);
    drop(store);
    std::fs::copy(&database, &replacement)?;

    let qualification = ReceiptSinkQualification::capture(&database, &sink_id)?;
    let borrowed_replacement = rusqlite::Connection::open(&replacement)?;
    let error = qualification
        .validate_connection(&borrowed_replacement)
        .err()
        .ok_or("qualified validation accepted a different borrowed SQLite file")?;
    assert!(
        matches!(error, ReceiptStoreError::Conflict(ref message) if message.contains("borrowed file identity changed")),
        "unexpected borrowed-file identity error: {error}"
    );
    Ok(())
}

#[test]
fn qualified_receipt_sink_rejects_atomic_database_replacement(
) -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let anchor_directory = rollback_anchor_tempdir("chio-receipt-replacement-anchor")?;
    #[cfg(unix)]
    for root in [directory.path(), anchor_directory.path()] {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700))?;
    }
    let database = directory.path().join("qualified-replacement.sqlite3");
    let replacement = directory.path().join("qualified-replacement-copy.sqlite3");
    let store = SqliteReceiptStore::open_for_finding_pool(
        &database,
        anchor_directory.path(),
        store_trust(),
    )
    .map(with_test_keys)?;
    let iou_store = crate::SqliteIouEnvelopeStore::open_alongside(&store, no_subject_keys())?;
    let receipt = super::support::sample_receipt_with_id("qualified-before-replacement");
    chio_kernel::ReceiptStore::append_chio_receipt_returning_seq(&store, &receipt)?;
    store.flush_receipt_writes()?;
    let connection = rusqlite::Connection::open(&database)?;
    connection.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    drop(connection);
    std::fs::copy(&database, &replacement)?;
    std::fs::rename(&replacement, &database)?;

    let error = store
        .max_tool_receipt_seq()
        .err()
        .ok_or("atomically replaced qualified receipt database was served")?;
    assert!(
        matches!(error, ReceiptStoreError::Conflict(ref message) if message.contains("filesystem identity changed")),
        "unexpected replacement error: {error}"
    );
    let error = iou_store
        .get_by_receipt_id("qualified-before-replacement")
        .err()
        .ok_or("shared qualified receipt pool served an atomically replaced database")?;
    assert!(
        matches!(error, chio_credit::IouEnvelopeStoreError::Backend(ref message) if message.contains("filesystem identity changed")),
        "unexpected shared-pool replacement error: {error}"
    );
    let replacement_receipt = super::support::sample_receipt_with_id("qualified-after-replacement");
    let error =
        chio_kernel::ReceiptStore::append_chio_receipt_returning_seq(&store, &replacement_receipt)
            .err()
            .ok_or("atomically replaced qualified receipt database accepted a write")?;
    assert!(
        matches!(error, ReceiptStoreError::Conflict(ref message) if message.contains("filesystem identity changed")),
        "unexpected replacement write error: {error}"
    );
    Ok(())
}

#[test]
fn qualified_receipt_sink_rejects_internal_sink_identity_change(
) -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let anchor_directory = rollback_anchor_tempdir("chio-receipt-sink-id-anchor")?;
    #[cfg(unix)]
    for root in [directory.path(), anchor_directory.path()] {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700))?;
    }
    let database = directory.path().join("qualified-sink-id.sqlite3");
    let store = SqliteReceiptStore::open_for_finding_pool(
        &database,
        anchor_directory.path(),
        store_trust(),
    )
    .map(with_test_keys)?;
    let connection = rusqlite::Connection::open(&database)?;
    connection.execute(
        "UPDATE chio_receipt_sink_identity SET sink_id = ?1 WHERE singleton = 1",
        [uuid::Uuid::now_v7().to_string()],
    )?;
    drop(connection);

    let error = store
        .max_tool_receipt_seq()
        .err()
        .ok_or("qualified receipt store accepted a changed internal sink identity")?;
    assert!(
        matches!(error, ReceiptStoreError::Conflict(ref message) if message.contains("internal sink identity changed")),
        "unexpected sink identity error: {error}"
    );
    Ok(())
}

#[test]
fn qualified_receipt_sink_rejects_read_only_sqlite_uris() -> Result<(), Box<dyn std::error::Error>>
{
    let directory = tempfile::tempdir()?;
    let anchor_directory = rollback_anchor_tempdir("chio-receipt-read-only-anchor")?;
    #[cfg(unix)]
    for root in [directory.path(), anchor_directory.path()] {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700))?;
    }
    let database = directory.path().join("read-only.sqlite3");
    let store = SqliteReceiptStore::open_for_finding_pool(
        &database,
        anchor_directory.path(),
        store_trust(),
    )
    .map(with_test_keys)?;
    store.flush_receipt_writes()?;
    drop(store);

    for query in [
        "mode=ro",
        "immutable=1",
        "immutable=true",
        "immutable=2",
        "immutable=01",
        "immutable=-1",
        "immutable=",
        "immutable=maybe",
    ] {
        let uri = format!("file:{}?{query}", database.display());
        let error = match SqliteReceiptStore::open_existing_for_finding_pool(
            std::path::PathBuf::from(uri),
            anchor_directory.path(),
            store_trust(),
        )
        .map(with_test_keys)
        {
            Ok(_) => return Err("read-only URI was accepted".into()),
            Err(error) => error,
        };
        assert!(matches!(
            error,
            ReceiptStoreError::Conflict(message) if message.contains("read-only")
        ));
    }
    Ok(())
}

#[test]
fn qualified_receipt_sink_allows_explicitly_false_immutable_sqlite_uris(
) -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let anchor_directory = rollback_anchor_tempdir("chio-receipt-mutable-uri-anchor")?;
    #[cfg(unix)]
    for root in [directory.path(), anchor_directory.path()] {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700))?;
    }
    let database = directory.path().join("mutable.sqlite3");
    let store = SqliteReceiptStore::open_for_finding_pool(
        &database,
        anchor_directory.path(),
        store_trust(),
    )
    .map(with_test_keys)?;
    store.flush_receipt_writes()?;
    drop(store);

    for value in ["0", "off", "false", "no", "FALSE"] {
        let uri = format!("file:{}?immutable={value}", database.display());
        let store = SqliteReceiptStore::open_existing_for_finding_pool(
            std::path::PathBuf::from(uri),
            anchor_directory.path(),
            store_trust(),
        )
        .map(with_test_keys)?;
        store.flush_receipt_writes()?;
    }
    Ok(())
}

#[test]
fn qualified_receipt_sink_rejects_nonlocal_sqlite_uri_authorities(
) -> Result<(), Box<dyn std::error::Error>> {
    let anchor_directory = rollback_anchor_tempdir("chio-receipt-uri-authority-anchor")?;
    for uri in [
        "file://remote-host/var/lib/chio/receipts.db",
        "file://%72emote-host/var/lib/chio/receipts.db",
    ] {
        let error = SqliteReceiptStore::open_for_finding_pool(
            std::path::PathBuf::from(uri),
            anchor_directory.path(),
            store_trust(),
        )
        .map(with_test_keys)
        .err()
        .ok_or("non-local SQLite URI authority was accepted")?;
        assert!(matches!(
            error,
            ReceiptStoreError::Conflict(message) if message.contains("non-local authority")
        ));
    }
    Ok(())
}

#[test]
fn qualified_receipt_sink_rejects_anchor_on_the_database_snapshot_device(
) -> Result<(), Box<dyn std::error::Error>> {
    for use_database_root in [true, false] {
        let directory = tempfile::tempdir()?;
        let sibling_anchor = tempfile::tempdir()?;
        #[cfg(unix)]
        for root in [directory.path(), sibling_anchor.path()] {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700))?;
        }
        let anchor_root = if use_database_root {
            directory.path()
        } else {
            sibling_anchor.path()
        };
        let error = SqliteReceiptStore::open_for_finding_pool(
            directory.path().join("receipts.sqlite3"),
            anchor_root,
            store_trust(),
        )
        .map(with_test_keys)
        .err()
        .ok_or("co-located receipt rollback anchor qualified")?;
        assert!(matches!(
            error,
            ReceiptStoreError::Conflict(message)
                if message.contains("shares the protected database snapshot domain")
        ));
    }
    Ok(())
}

type GovernedAppendResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn signed_governed_append_receipt(
    timestamp: u64,
    metadata: serde_json::Value,
) -> GovernedAppendResult<(ChioReceipt, Arc<CanonicalBytes>)> {
    let key = receipt_test_keypair();
    let pinned = key.public_key();
    let receipt = ChioReceipt::sign(
        ChioReceiptBody {
            id: String::new(),
            timestamp,
            capability_id: "cap-governed-append".into(),
            tool_server: "server".into(),
            tool_name: "tool".into(),
            action: ToolCallAction::from_parameters(serde_json::json!({}))?,
            decision: Some(Decision::Allow),
            receipt_kind: Default::default(),
            boundary_class: Default::default(),
            observation_outcome: None,
            tool_origin: Default::default(),
            redaction_mode: Default::default(),
            actor_chain: Vec::new(),
            content_hash: sha256_hex(b"result"),
            policy_hash: sha256_hex(b"policy"),
            evidence: Vec::new(),
            metadata: Some(metadata),
            trust_level: Default::default(),
            tenant_id: None,
            signer: pinned.id(),
            subject: None,
        },
        &key,
    )?;
    let canonical = Arc::new(CanonicalBytes::from_serializable(&receipt)?);
    let decoded = decode_canonical_chio_receipt(canonical.as_ref())?;
    assert!(decoded.verify_signature(&pinned)?);
    assert!(decoded.action.verify_hash()?);
    Ok((receipt, canonical))
}

fn assert_governed_append_state(
    store: &SqliteReceiptStore,
    rows: i64,
    lineage: i64,
) -> Result<(), ReceiptStoreError> {
    // Compare both durable sequences and their next-id counters. A rolled-back
    // projection must not leave a gap for the following valid append.
    let state: [i64; 7] = store.connection()?.query_row(
        "SELECT
            (SELECT COUNT(*) FROM chio_tool_receipts),
            (SELECT COALESCE(MAX(seq), 0) FROM chio_tool_receipts),
            COALESCE((SELECT seq FROM sqlite_sequence WHERE name = 'chio_tool_receipts'), 0),
            (SELECT COUNT(*) FROM claim_receipt_log_entries),
            (SELECT COALESCE(MAX(entry_seq), 0) FROM claim_receipt_log_entries),
            COALESCE((SELECT seq FROM sqlite_sequence WHERE name = 'claim_receipt_log_entries'), 0),
            (SELECT COUNT(*) FROM receipt_lineage_statements)",
        [],
        |row| {
            Ok([
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
                row.get(6)?,
            ])
        },
    )?;
    assert_eq!(state, [rows, rows, rows, rows, rows, rows, lineage]);
    Ok(())
}

fn check_governed_append(
    append: impl Fn(
        &SqliteReceiptStore,
        &ChioReceipt,
        Arc<CanonicalBytes>,
    ) -> Result<(), ReceiptStoreError>,
    materializes_lineage: bool,
) -> GovernedAppendResult {
    use serde_json::{json, Value};

    let (_directory, path) = temp_db("governed-append")?;
    let store = SqliteReceiptStore::open(&path, store_trust()).map(with_test_keys)?;
    let valid = json!({
        "governed_transaction": {
            "intent_id": "intent",
            "intent_hash": "hash",
            "purpose": "audit",
            "server_id": "server",
            "tool_name": "tool",
            "call_chain": {
                "chainId": "chain",
                "parentRequestId": "parent",
                "originSubject": "origin",
                "delegatorSubject": "delegator",
                "evidenceClass": "observed",
                "evidenceSources": ["session_parent_request_lineage"]
            }
        },
        "governed_transaction_diagnostics": {
            "lineageReferences": {"sessionAnchorId": "anchor"}
        }
    });
    let lineage = sqlite_bool(materializes_lineage);
    let (first, canonical) = signed_governed_append_receipt(1, valid.clone())?;
    append(&store, &first, canonical)?;
    // The stored row keeps the signed receipt id the lineage lookup uses.
    let stored_id: String = store.connection()?.query_row(
        "SELECT receipt_id FROM chio_tool_receipts WHERE seq = 1",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(stored_id, first.id);
    assert_governed_append_state(&store, 1, lineage)?;

    let mut retired = valid.clone();
    retired["governed_transaction"]["call_chain"]["evidenceSources"] =
        json!(["session_parent_request_lineage", "upstream_delegator_proof"]);
    let mut null_proof = valid.clone();
    null_proof["governed_transaction"]["call_chain"]["upstreamProof"] = Value::Null;
    let mut retired_continuation = valid.clone();
    retired_continuation["governed_transaction"]["call_chain"]["continuationTokenId"] =
        json!("private-token-must-not-appear-in-errors");
    let mut bad_diagnostics = valid.clone();
    bad_diagnostics["governed_transaction_diagnostics"]["assertedCallChain"] = json!({
        "chainId": "chain",
        "parentRequestId": "parent",
        "originSubject": "origin",
        "delegatorSubject": "delegator",
        "evidenceClass": "asserted",
        "evidenceSources": ["private-source-must-not-appear-in-errors"]
    });
    let metadata_error = "invalid stored governed transaction metadata";
    let diagnostics_error = "invalid stored governed transaction diagnostics";
    for (invalid, expected) in [
        (json!({"governed_transaction": null}), metadata_error),
        (retired, metadata_error),
        (null_proof, metadata_error),
        (retired_continuation, metadata_error),
        (bad_diagnostics, diagnostics_error),
        (
            json!({"governed_transaction_diagnostics": null}),
            diagnostics_error,
        ),
    ] {
        let (receipt, canonical) = signed_governed_append_receipt(2, invalid)?;
        assert!(matches!(
            append(&store, &receipt, canonical),
            Err(ReceiptStoreError::Canonical(message)) if message == expected
        ));
        assert_governed_append_state(&store, 1, lineage)?;
    }

    let (last, canonical) = signed_governed_append_receipt(3, valid)?;
    append(&store, &last, Arc::clone(&canonical))?;
    assert_governed_append_state(&store, 2, 2 * lineage)?;
    if !materializes_lineage {
        // A trait retry of the same valid bytes fills in deferred lineage.
        chio_kernel::ReceiptStore::append_chio_receipt_canonical(
            &store,
            &last,
            canonical.as_ref(),
        )?;
        let count: i64 = store.connection()?.query_row(
            "SELECT COUNT(*) FROM receipt_lineage_statements WHERE receipt_id = ?1",
            [last.id.as_str()],
            |row| row.get(0),
        )?;
        assert_eq!(count, 1);
        assert_eq!(store.max_tool_receipt_seq()?, 2);
    }
    Ok(())
}

#[test]
fn governed_canonical_and_bytes_appends_validate_before_deferred_lineage() -> GovernedAppendResult {
    check_governed_append(
        |store, _, canonical| store.append_chio_receipt_canonical(canonical),
        false,
    )?;
    check_governed_append(
        |store, _, canonical| store.append_chio_receipt_canonical_bytes(canonical),
        false,
    )
}

#[test]
fn governed_trait_appends_validate_before_materializing_lineage() -> GovernedAppendResult {
    check_governed_append(
        |store, receipt, canonical| {
            chio_kernel::ReceiptStore::append_chio_receipt_canonical(
                store,
                receipt,
                canonical.as_ref(),
            )
        },
        true,
    )?;
    check_governed_append(
        |store, receipt, _| chio_kernel::ReceiptStore::append_chio_receipt(store, receipt),
        true,
    )
}

#[test]
fn qualified_receipt_sink_anchors_lineage_only_duplicate_mutations(
) -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let anchor_directory = rollback_anchor_tempdir("chio-receipt-lineage-anchor")?;
    #[cfg(unix)]
    for root in [directory.path(), anchor_directory.path()] {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700))?;
    }
    let database = directory.path().join("qualified-lineage.sqlite3");
    let snapshot = directory.path().join("before-lineage.sqlite3");
    let store = SqliteReceiptStore::open_for_finding_pool(
        &database,
        anchor_directory.path(),
        store_trust(),
    )
    .map(with_test_keys)?;
    let receipt =
        super::insert::sample_receipt_with_id_and_call_chain("anchored-lineage-duplicate");
    let value = serde_json::to_value(&receipt)?;
    let canonical = Arc::new(CanonicalBytes::from_value(&value)?);

    store.append_chio_receipt_canonical_returning_seq(Arc::clone(&canonical))?;
    store.flush_receipt_writes()?;
    let connection = rusqlite::Connection::open(&database)?;
    let lineage_before: i64 = connection.query_row(
        "SELECT COUNT(*) FROM receipt_lineage_statements WHERE receipt_id = ?1",
        [receipt.id.as_str()],
        |row| row.get(0),
    )?;
    assert_eq!(lineage_before, 0);
    connection.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    drop(connection);
    std::fs::copy(&database, &snapshot)?;

    chio_kernel::ReceiptStore::append_chio_receipt_canonical(&store, &receipt, canonical.as_ref())?;
    store.flush_receipt_writes()?;
    let connection = rusqlite::Connection::open(&database)?;
    let lineage_after: i64 = connection.query_row(
        "SELECT COUNT(*) FROM receipt_lineage_statements WHERE receipt_id = ?1",
        [receipt.id.as_str()],
        |row| row.get(0),
    )?;
    assert_eq!(lineage_after, 1);
    connection.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    drop(connection);

    std::fs::copy(&snapshot, &database)?;
    let error = store
        .max_child_receipt_seq()
        .err()
        .ok_or("lineage-only rollback must fail a qualified receipt read")?;
    assert!(
        matches!(error, ReceiptStoreError::Conflict(ref message) if message.contains("rollback protection")),
        "unexpected lineage-only rollback error: {error}"
    );
    Ok(())
}

#[test]
fn qualified_receipt_sink_verifies_rollback_anchor_before_metadata_jobs(
) -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let anchor_directory = rollback_anchor_tempdir("chio-receipt-metadata-anchor")?;
    #[cfg(unix)]
    for root in [directory.path(), anchor_directory.path()] {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700))?;
    }
    let database = directory.path().join("qualified-metadata.sqlite3");
    let snapshot = directory.path().join("before-receipt.sqlite3");
    let store = SqliteReceiptStore::open_for_finding_pool(
        &database,
        anchor_directory.path(),
        store_trust(),
    )
    .map(with_test_keys)?;
    store.flush_receipt_writes()?;
    let checkpoint = rusqlite::Connection::open(&database)?;
    checkpoint.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    drop(checkpoint);
    std::fs::copy(&database, &snapshot)?;

    let receipt = super::support::sample_receipt_with_id("metadata-anchor-advance");
    chio_kernel::ReceiptStore::append_chio_receipt_returning_seq(&store, &receipt)?;
    store.flush_receipt_writes()?;
    let checkpoint = rusqlite::Connection::open(&database)?;
    checkpoint.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    drop(checkpoint);
    std::fs::copy(&snapshot, &database)?;

    let ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let ran_in_job = Arc::clone(&ran);
    let error = store
        .writer_handle()
        .run_write(move |_connection| {
            ran_in_job.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        })
        .err()
        .ok_or("metadata job ran against a rolled-back qualified database")?;
    assert!(
        matches!(error, ReceiptStoreError::Conflict(ref message) if message.contains("rollback protection")),
        "unexpected metadata rollback error: {error}"
    );
    assert!(!ran.load(std::sync::atomic::Ordering::SeqCst));
    Ok(())
}

#[test]
fn qualified_receipt_sink_anchors_standalone_lineage_mutations(
) -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let anchor_directory = rollback_anchor_tempdir("chio-receipt-standalone-lineage-anchor")?;
    #[cfg(unix)]
    for root in [directory.path(), anchor_directory.path()] {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700))?;
    }
    let database = directory
        .path()
        .join("qualified-standalone-lineage.sqlite3");
    let snapshot = directory.path().join("before-standalone-lineage.sqlite3");
    let store = SqliteReceiptStore::open_for_finding_pool(
        &database,
        anchor_directory.path(),
        store_trust(),
    )
    .map(with_test_keys)?;
    let receipt = super::support::sample_receipt_with_id("anchored-standalone-lineage");
    chio_kernel::ReceiptStore::append_chio_receipt_returning_seq(&store, &receipt)?;
    store.flush_receipt_writes()?;
    let connection = rusqlite::Connection::open(&database)?;
    connection.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    drop(connection);
    std::fs::copy(&database, &snapshot)?;

    store.record_receipt_lineage_statement_record(
        &receipt.id,
        None,
        None,
        None,
        None,
        None,
        Some("standalone-lineage-chain"),
        2_101,
        &serde_json::json!({"evidenceClass": "standalone"}),
    )?;
    let connection = rusqlite::Connection::open(&database)?;
    let lineage_after: i64 = connection.query_row(
        "SELECT COUNT(*) FROM receipt_lineage_statements WHERE receipt_id = ?1",
        [receipt.id.as_str()],
        |row| row.get(0),
    )?;
    assert_eq!(lineage_after, 1);
    connection.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    drop(connection);

    std::fs::copy(&snapshot, &database)?;
    let error = store
        .max_child_receipt_seq()
        .err()
        .ok_or("standalone lineage rollback must fail a qualified receipt read")?;
    assert!(
        matches!(error, ReceiptStoreError::Conflict(ref message) if message.contains("rollback protection")),
        "unexpected standalone lineage rollback error: {error}"
    );
    Ok(())
}

#[test]
fn qualified_settlement_state_writes_advance_the_rollback_anchor(
) -> Result<(), Box<dyn std::error::Error>> {
    use chio_settle::{
        RetryPolicy, SettlementOutcomeStore as _, SettlementRoute, SettlementRoutingInput,
    };

    let directory = tempfile::tempdir()?;
    let anchor_directory = rollback_anchor_tempdir("chio-settlement-state-anchor")?;
    #[cfg(unix)]
    for root in [directory.path(), anchor_directory.path()] {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700))?;
    }
    let database = directory.path().join("qualified-settlement-state.sqlite3");
    let snapshot = directory.path().join("before-terminal-settlement.sqlite3");
    let store = SqliteReceiptStore::open_for_finding_pool(
        &database,
        anchor_directory.path(),
        store_trust(),
    )
    .map(with_test_keys)?;
    let outcomes = crate::SqliteSettlementOutcomeStore::open_alongside(&store)?;
    let receipt =
        super::support::sample_receipt_with_id_and_timestamp("qualified-settlement-state", 1);
    let pending = chio_kernel::PendingSettlementObservation {
        next_visible_at_ms: 1,
    };
    chio_kernel::ReceiptStore::append_chio_receipt_with_pending_observation_and_timeout(
        &store,
        &receipt,
        &pending,
        std::time::Duration::from_secs(2),
    )?;
    store.flush_receipt_writes()?;
    let connection = rusqlite::Connection::open(&database)?;
    connection.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    drop(connection);
    std::fs::copy(&database, &snapshot)?;

    let claim = outcomes
        .claim_receipt(&receipt.id, "qualified-settlement-worker", 1, 100)?
        .ok_or("qualified settlement attempt was not claimable")?;
    assert_eq!(
        outcomes.record_claimed_outcome(
            &claim,
            &SettlementRoutingInput::Accepted,
            RetryPolicy::default(),
            2,
        )?,
        SettlementRoute::NoAction
    );
    store.flush_receipt_writes()?;
    let connection = rusqlite::Connection::open(&database)?;
    connection.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    drop(connection);
    std::fs::copy(&snapshot, &database)?;

    let error = store
        .max_tool_receipt_seq()
        .err()
        .ok_or("rolled-back terminal settlement state was served")?;
    assert!(
        matches!(error, ReceiptStoreError::Conflict(ref message) if message.contains("rollback protection")),
        "unexpected settlement-state rollback error: {error}"
    );
    Ok(())
}

#[test]
fn qualified_receipt_sink_anchors_standalone_checkpoint_commits(
) -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let anchor_directory = rollback_anchor_tempdir("chio-receipt-checkpoint-anchor")?;
    #[cfg(unix)]
    for root in [directory.path(), anchor_directory.path()] {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700))?;
    }
    let database = directory.path().join("qualified-checkpoint.sqlite3");
    let snapshot = directory.path().join("before-checkpoint.sqlite3");
    let store = SqliteReceiptStore::open_for_finding_pool(
        &database,
        anchor_directory.path(),
        store_trust(),
    )
    .map(with_test_keys)?;
    let receipt = super::support::sample_receipt_with_id("anchored-standalone-checkpoint");
    chio_kernel::ReceiptStore::append_chio_receipt_returning_seq(&store, &receipt)?;
    store.flush_receipt_writes()?;
    let connection = rusqlite::Connection::open(&database)?;
    connection.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    drop(connection);
    std::fs::copy(&database, &snapshot)?;

    let report =
        store.create_next_receipt_checkpoint(1, checkpoint_signer(&checkpoint_role_signer()))?;
    assert!(report.created);
    let connection = rusqlite::Connection::open(&database)?;
    connection.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    drop(connection);

    std::fs::copy(&snapshot, &database)?;
    let error = store
        .max_child_receipt_seq()
        .err()
        .ok_or("standalone checkpoint rollback must fail a qualified receipt read")?;
    assert!(
        matches!(error, ReceiptStoreError::Conflict(ref message) if message.contains("rollback protection")),
        "unexpected standalone checkpoint rollback error: {error}"
    );
    Ok(())
}

#[test]
fn qualified_receipt_sink_anchors_imported_checkpoint_commits(
) -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let anchor_directory = rollback_anchor_tempdir("chio-receipt-import-checkpoint-anchor")?;
    #[cfg(unix)]
    for root in [directory.path(), anchor_directory.path()] {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700))?;
    }
    let database = directory.path().join("qualified-import-checkpoint.sqlite3");
    let snapshot = directory.path().join("before-import-checkpoint.sqlite3");
    let store = SqliteReceiptStore::open_for_finding_pool(
        &database,
        anchor_directory.path(),
        store_trust(),
    )
    .map(with_test_keys)?;
    let receipt = super::support::sample_receipt_with_id("anchored-import-checkpoint");
    let seq = chio_kernel::ReceiptStore::append_chio_receipt_returning_seq(&store, &receipt)?
        .ok_or("qualified receipt store did not return a sequence")?;
    store.flush_receipt_writes()?;
    let connection = rusqlite::Connection::open(&database)?;
    connection.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    drop(connection);
    std::fs::copy(&database, &snapshot)?;

    let checkpoint = build_checkpoint(
        1,
        seq,
        seq,
        &canonical_receipt_bytes(&store, seq, seq),
        checkpoint_signer(&checkpoint_role_signer()),
    )?;
    store.store_checkpoint(&checkpoint)?;
    let connection = rusqlite::Connection::open(&database)?;
    connection.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    drop(connection);

    std::fs::copy(&snapshot, &database)?;
    let error = store
        .max_child_receipt_seq()
        .err()
        .ok_or("imported checkpoint rollback must fail a qualified receipt read")?;
    assert!(
        matches!(error, ReceiptStoreError::Conflict(ref message) if message.contains("rollback protection")),
        "unexpected imported checkpoint rollback error: {error}"
    );
    Ok(())
}

#[test]
fn qualified_receipt_sink_anchors_checkpoint_publication_bindings(
) -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let anchor_directory = rollback_anchor_tempdir("chio-receipt-publication-anchor")?;
    #[cfg(unix)]
    for root in [directory.path(), anchor_directory.path()] {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700))?;
    }
    let database = directory
        .path()
        .join("qualified-publication-binding.sqlite3");
    let snapshot = directory.path().join("before-publication-binding.sqlite3");
    let store = SqliteReceiptStore::open_for_finding_pool(
        &database,
        anchor_directory.path(),
        store_trust(),
    )
    .map(with_test_keys)?;
    let receipt = super::support::sample_receipt_with_id("anchored-publication-binding");
    chio_kernel::ReceiptStore::append_chio_receipt_returning_seq(&store, &receipt)?;
    let report =
        store.create_next_receipt_checkpoint(1, checkpoint_signer(&checkpoint_role_signer()))?;
    let checkpoint_seq = report
        .checkpoint_seq
        .ok_or("qualified receipt store did not create a checkpoint")?;
    let checkpoint = store
        .load_checkpoint_by_seq(checkpoint_seq)?
        .ok_or("qualified receipt store did not retain its checkpoint")?;
    let publication = build_checkpoint_publication(&checkpoint, &**static_role_keys())?;
    let connection = rusqlite::Connection::open(&database)?;
    connection.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    drop(connection);
    std::fs::copy(&database, &snapshot)?;

    let binding = chio_core::receipt::checkpoint::CheckpointPublicationTrustAnchorBinding {
        publication_identity: chio_core::receipt::checkpoint::CheckpointPublicationIdentity::new(
            chio_core::receipt::checkpoint::CheckpointPublicationIdentityKind::LocalLog,
            publication.log_id,
        ),
        trust_anchor_identity: chio_core::receipt::checkpoint::CheckpointTrustAnchorIdentity::new(
            chio_core::receipt::checkpoint::CheckpointTrustAnchorIdentityKind::TransparencyRoot,
            "qualified-root-set",
        ),
        trust_anchor_ref: "qualified-anchor-root".to_owned(),
        signer_cert_ref: "qualified-cert-chain".to_owned(),
        publication_profile_version: "phase4-pilot".to_owned(),
    };
    store.record_checkpoint_publication_trust_anchor_binding(checkpoint_seq, &binding)?;
    let connection = rusqlite::Connection::open(&database)?;
    connection.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    drop(connection);

    std::fs::copy(&snapshot, &database)?;
    let error = store
        .max_child_receipt_seq()
        .err()
        .ok_or("publication binding rollback must fail a qualified receipt read")?;
    assert!(
        matches!(error, ReceiptStoreError::Conflict(ref message) if message.contains("rollback protection")),
        "unexpected publication binding rollback error: {error}"
    );
    Ok(())
}

#[test]
fn qualified_receipt_sink_anchors_background_checkpoint_commits(
) -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let anchor_directory = rollback_anchor_tempdir("chio-receipt-background-anchor")?;
    #[cfg(unix)]
    for root in [directory.path(), anchor_directory.path()] {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700))?;
    }
    let database = directory.path().join("qualified-background.sqlite3");
    let snapshot = directory
        .path()
        .join("before-background-checkpoint.sqlite3");
    let store = SqliteReceiptStore::open_for_finding_pool(
        &database,
        anchor_directory.path(),
        store_trust(),
    )
    .map(with_test_keys)?;
    let receipt = super::support::sample_receipt_with_id("anchored-background-checkpoint");
    chio_kernel::ReceiptStore::append_chio_receipt_returning_seq(&store, &receipt)?;
    store.flush_receipt_writes()?;
    let connection = rusqlite::Connection::open(&database)?;
    connection.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    drop(connection);
    std::fs::copy(&database, &snapshot)?;

    store.enable_background_checkpoints(BackgroundCheckpointSigner {
        signer: Arc::new(super::support::checkpoint_role_signer()),
        max_batch: 1,
    })?;
    store.flush_receipt_writes()?;
    assert!(store.load_checkpoint_by_seq(1)?.is_some());
    let connection = rusqlite::Connection::open(&database)?;
    connection.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    drop(connection);

    std::fs::copy(&snapshot, &database)?;
    let error = store
        .max_child_receipt_seq()
        .err()
        .ok_or("background checkpoint rollback must fail a qualified receipt read")?;
    assert!(
        matches!(error, ReceiptStoreError::Conflict(ref message) if message.contains("rollback protection")),
        "unexpected background checkpoint rollback error: {error}"
    );
    Ok(())
}

#[test]
fn qualified_receipt_sink_refuses_to_seed_an_archive_only_store(
) -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let anchor_directory = rollback_anchor_tempdir("chio-receipt-archive-only-anchor")?;
    #[cfg(unix)]
    for root in [directory.path(), anchor_directory.path()] {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700))?;
    }
    let database = directory.path().join("archive-only.sqlite3");
    let archive = directory.path().join("archive.sqlite3");
    let archive_path = archive.to_str().ok_or("archive path is not UTF-8")?;
    let keypair = receipt_test_keypair();
    let store = SqliteReceiptStore::open(&database, store_trust()).map(with_test_keys)?;
    store.enable_background_checkpoints(signer(&checkpoint_test_keypair(), 1))?;
    let receipt = sample_receipt_with_keypair_and_timestamp("archive-only", 1, 100, &keypair);
    chio_kernel::ReceiptStore::append_chio_receipt_returning_seq(&store, &receipt)?;
    store.flush_receipt_writes()?;
    assert!(store.load_checkpoint_by_seq(1)?.is_some());
    assert_eq!(store.archive_receipts_before(150, archive_path)?, 1);
    drop(store);

    let error = SqliteReceiptStore::open_existing_for_finding_pool(
        &database,
        anchor_directory.path(),
        store_trust(),
    )
    .map(with_test_keys)
    .err()
    .ok_or("archive-only receipt evidence was adopted without a rollback anchor")?;
    assert!(
        matches!(error, ReceiptStoreError::Conflict(ref message) if message.contains("protected rollback generation is absent")),
        "unexpected archive-only qualification error: {error}"
    );
    Ok(())
}

#[test]
fn qualified_receipt_sink_anchors_retention_rotation() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let anchor_directory = rollback_anchor_tempdir("chio-receipt-rotation-anchor")?;
    #[cfg(unix)]
    for root in [directory.path(), anchor_directory.path()] {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700))?;
    }
    let database = directory.path().join("qualified-rotation.sqlite3");
    let snapshot = directory.path().join("before-rotation.sqlite3");
    let archive = directory.path().join("archive.sqlite3");
    let archive_path = archive.to_str().ok_or("archive path is not UTF-8")?;
    let keypair = receipt_test_keypair();
    let store = SqliteReceiptStore::open_for_finding_pool(
        &database,
        anchor_directory.path(),
        store_trust(),
    )
    .map(with_test_keys)?;
    store.enable_background_checkpoints(signer(&checkpoint_test_keypair(), 1))?;
    let receipt = sample_receipt_with_keypair_and_timestamp("anchored-rotation", 1, 100, &keypair);
    chio_kernel::ReceiptStore::append_chio_receipt_returning_seq(&store, &receipt)?;
    store.flush_receipt_writes()?;
    assert!(store.load_checkpoint_by_seq(1)?.is_some());
    let connection = rusqlite::Connection::open(&database)?;
    connection.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    drop(connection);
    std::fs::copy(&database, &snapshot)?;

    assert_eq!(store.archive_receipts_before(150, archive_path)?, 1);
    // Close every pooled connection before replacing the file, so the
    // rollback is a whole-database restore and not a torn live file.
    drop(store);
    let connection = rusqlite::Connection::open(&database)?;
    connection.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    drop(connection);
    std::fs::copy(&snapshot, &database)?;

    // The anchor refuses the restored generation at open, before any read.
    let error = SqliteReceiptStore::open_for_finding_pool(
        &database,
        anchor_directory.path(),
        receipt_trust(),
    )
    .err()
    .ok_or("a retention rollback must refuse the qualified receipt store at open")?;
    assert!(
        matches!(&error, ReceiptStoreError::Conflict(message)
            if message.starts_with("receipt rollback protection failed: ")),
        "unexpected retention rollback error: {error}"
    );
    Ok(())
}

/// No Subject key is enrolled: these stores only open and refuse.
fn no_subject_keys() -> std::sync::Arc<chio_core::crypto::DisjointRoleKeys> {
    match chio_core::crypto::DisjointRoleKeys::from_pins([]) {
        Ok(keys) => std::sync::Arc::new(keys),
        Err(error) => panic!("empty Subject key set: {error}"),
    }
}
