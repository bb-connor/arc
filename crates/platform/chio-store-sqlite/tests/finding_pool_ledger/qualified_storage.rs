use super::*;
use chio_kernel::finding_pool::{FindingPoolTerminalBinding, FindingPoolTerminalDecision};

#[test]
fn qualified_pool_rejects_percent_decoded_nul_uris() {
    for path in ["file:%00", "file::memory:%00", "file:pool?mode=memory%00"] {
        assert!(
            matches!(
                open_qualified(path, ledger_domain()),
                Err(FindingPoolLedgerError::Storage(_))
            ),
            "{path} must be rejected before SQLite opens it"
        );
    }
}

#[test]
fn qualified_pool_creates_percent_decoded_uri_parent() {
    let directory = tempfile::tempdir().test_expect("create ledger directory");
    let decoded_parent = directory.path().join("pool");
    let encoded_uri = format!(
        "file:{}%2Fpool%2Fpool.sqlite3?mode=rwc",
        directory.path().display()
    );

    drop(
        open_qualified(&encoded_uri, ledger_domain())
            .test_expect("open qualified ledger through encoded URI"),
    );

    assert!(decoded_parent.join("pool.sqlite3").is_file());
}

#[test]
fn qualified_pool_rejects_sqlite_uris_that_disable_file_locking() {
    let directory = tempfile::tempdir().test_expect("create ledger directory");
    let database = directory.path().join("pool.sqlite3");
    let base = format!("file:{}", database.display());
    for path in [
        format!("{base}?nolock=1"),
        format!("{base}?%6eolock=1"),
        format!("{base}?vfs=unix-none"),
        format!("{base}?vfs=unix%2dnone"),
    ] {
        assert!(
            matches!(
                open_qualified(&path, ledger_domain()),
                Err(FindingPoolLedgerError::Storage(_))
            ),
            "lockless SQLite URI {path:?} must not qualify"
        );
    }
}

#[test]
fn qualified_pool_rejects_read_only_sqlite_uris() {
    let directory = tempfile::tempdir().test_expect("create ledger directory");
    let database = directory.path().join("pool.sqlite3");
    drop(open_qualified(&database, ledger_domain()).test_expect("initialize writable pool ledger"));
    let base = format!("file:{}", database.display());
    for path in [
        format!("{base}?mode=ro"),
        format!("{base}?%6dode=%72o"),
        format!("{base}?immutable=1"),
    ] {
        assert!(
            matches!(
                open_qualified(&path, ledger_domain()),
                Err(FindingPoolLedgerError::Storage(_))
            ),
            "read-only SQLite URI {path:?} must not qualify"
        );
    }
}

#[cfg(unix)]
#[test]
fn qualified_pool_rejects_a_symlink_database_path() {
    use std::os::unix::fs::symlink;
    use std::os::unix::fs::PermissionsExt as _;

    let directory = tempfile::tempdir().test_expect("create ledger directory");
    let target = directory.path().join("target.sqlite3");
    let alias = directory.path().join("pool.sqlite3");
    std::fs::File::create(&target).test_expect("create target database");
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600))
        .test_expect("secure target database");
    symlink(&target, &alias).test_expect("create database symlink");

    assert!(matches!(
        open_qualified(&alias, format!("{}:symlink", ledger_domain())),
        Err(FindingPoolLedgerError::Storage(_))
    ));
}

#[cfg(unix)]
#[test]
fn qualified_pool_rejects_group_or_world_writable_database_files() {
    use std::os::unix::fs::PermissionsExt as _;

    for mode in [0o620, 0o602] {
        let directory = tempfile::tempdir().test_expect("create ledger directory");
        let database = directory.path().join("pool.sqlite3");
        std::fs::File::create(&database).test_expect("create pool database");
        std::fs::set_permissions(&database, std::fs::Permissions::from_mode(mode))
            .test_expect("set unsafe pool database mode");
        assert!(matches!(
            open_qualified(
                &database,
                format!("{}:unsafe-mode-{mode:o}", ledger_domain()),
            ),
            Err(FindingPoolLedgerError::Storage(message))
                if message.contains("unsafe ownership or permissions")
        ));
    }
}

#[test]
fn cognition_market_qualified_pool_refuses_in_memory_storage() {
    for path in [
        ":memory:",
        "",
        "file:",
        "file://",
        "file://localhost",
        "file://?mode=rwc",
        "file://localhost?mode=rwc",
        "file://other-host/tmp/pool.sqlite3",
        "file:?mode=rwc",
        "file:pool?vfs=memdb",
        "file:pool?mode%3Dmemory",
        "file:pool?mode=%6demory",
        "file:%3Amemory%3A",
        "file::memory:#fragment",
        "file:pool?mode=memory#fragment",
        "file:pool?vfs=memdb#fragment",
    ] {
        assert!(
            matches!(
                open_qualified(path, ledger_domain()),
                Err(FindingPoolLedgerError::Storage(_))
            ),
            "temporary SQLite path {path:?} must not qualify"
        );
    }
}

#[test]
fn qualified_pool_refuses_partial_unstamped_catalog_without_repair() {
    for removed_object in [
        "DROP TABLE finding_pool_receipt_outbox",
        "DROP INDEX finding_pool_receipt_outbox_pending",
    ] {
        let directory = tempfile::tempdir().test_expect("create ledger directory");
        let database = directory.path().join("pool.sqlite3");
        let domain = format!("{}:{removed_object}", ledger_domain());
        drop(open_qualified(&database, &domain).test_expect("create complete ledger"));
        let connection = rusqlite::Connection::open(&database).test_expect("open ledger fixture");
        connection
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS chio_store_schema_versions (
    store_key TEXT NOT NULL PRIMARY KEY,
    version INTEGER NOT NULL CHECK (version = 1)
) STRICT;
DELETE FROM chio_store_schema_versions WHERE store_key = 'finding_pool_ledger';
PRAGMA application_id = 1128810831;",
            )
            .test_expect("remove namespace stamp");
        connection
            .execute_batch(removed_object)
            .test_expect("remove ledger object");
        let catalog_sql = "SELECT group_concat(sql, char(10)) FROM (SELECT sql FROM sqlite_schema WHERE sql IS NOT NULL ORDER BY name)";
        let before: String = connection
            .query_row(catalog_sql, [], |row| row.get(0))
            .test_expect("capture damaged catalog");
        drop(connection);

        let error = match open_qualified(&database, &domain) {
            Ok(_) => panic!("partial unstamped ledger was accepted after {removed_object}"),
            Err(error) => error,
        };
        assert!(
            matches!(error, FindingPoolLedgerError::Storage(ref message)
                if message == "schema namespace finding_pool_ledger is missing"),
            "unexpected partial-ledger refusal: {error:?}"
        );
        let connection =
            rusqlite::Connection::open(&database).test_expect("inspect refused ledger");
        let after: String = connection
            .query_row(catalog_sql, [], |row| row.get(0))
            .test_expect("read catalog after refusal");
        assert_eq!(after, before);
        let stamp_count: i64 = connection
            .query_row(
                "SELECT count(*) FROM chio_store_schema_versions WHERE store_key = 'finding_pool_ledger'",
                [],
                |row| row.get(0),
            )
            .test_expect("read namespace stamp count");
        assert_eq!(stamp_count, 0);
    }
}

#[test]
fn qualified_pool_stamps_and_reopens_the_v1_schema_unchanged() {
    let directory = tempfile::tempdir().test_expect("create ledger directory");
    let database = directory.path().join("pool.sqlite3");
    drop(open_qualified(&database, ledger_domain()).test_expect("create v1 pool ledger"));
    let catalog = |connection: &rusqlite::Connection| {
        let mut statement = connection
            .prepare("SELECT type, name, sql FROM sqlite_schema ORDER BY type, name")
            .test_expect("prepare schema catalog");
        statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                ))
            })
            .test_expect("query schema catalog")
            .collect::<Result<Vec<_>, _>>()
            .test_expect("collect schema catalog")
    };
    let connection = rusqlite::Connection::open(&database).test_expect("inspect v1 pool ledger");
    let version: i64 = connection
        .query_row(
            "SELECT version FROM chio_store_schema_versions WHERE store_key = 'finding_pool_ledger'",
            [],
            |row| row.get(0),
        )
        .test_expect("read the pool ledger schema version");
    assert_eq!(version, 1);
    let created = catalog(&connection);
    drop(connection);

    drop(open_qualified(&database, ledger_domain()).test_expect("reopen v1 pool ledger"));
    let connection = rusqlite::Connection::open(&database).test_expect("inspect reopened ledger");
    assert_eq!(catalog(&connection), created);
}

#[test]
fn qualified_pool_refuses_legacy_identity_columns_without_repair() {
    let directory = tempfile::tempdir().test_expect("create ledger directory");
    let database = directory.path().join("pool.sqlite3");
    drop(open_qualified(&database, ledger_domain()).test_expect("create stamped ledger"));
    let connection = rusqlite::Connection::open(&database).test_expect("open stamped ledger");
    connection
        .execute_batch(
            "ALTER TABLE finding_pool_allocations
            RENAME COLUMN allocation_body_ref TO allocation_envelope_sha256;
         ALTER TABLE finding_pool_allocations
            RENAME COLUMN purchaser_key_id TO purchaser_key_json;
         ALTER TABLE finding_pool_ledger_metadata
            RENAME COLUMN receipt_authority_id TO receipt_authority_json;",
        )
        .test_expect("restore legacy identity column names without modifying the stamp");
    let catalog = |connection: &rusqlite::Connection| {
        connection
            .query_row(
                "SELECT group_concat(sql, char(10)) FROM
                (SELECT sql FROM sqlite_schema WHERE sql IS NOT NULL ORDER BY name)",
                [],
                |row| row.get::<_, String>(0),
            )
            .test_expect("snapshot ledger catalog")
    };
    let before = catalog(&connection);
    drop(connection);
    assert_eq!(
        open_qualified(&database, ledger_domain()).err(),
        Some(FindingPoolLedgerError::Storage(
            "schema catalog differs from its canonical definition".to_owned()
        ))
    );
    let connection = rusqlite::Connection::open(&database).test_expect("inspect refused ledger");
    assert_eq!(catalog(&connection), before);
}

#[test]
fn qualified_pool_refuses_a_schema_missing_a_v1_column() {
    let directory = tempfile::tempdir().test_expect("create ledger directory");
    let database = directory.path().join("pool.sqlite3");
    drop(open_qualified(&database, ledger_domain()).test_expect("create v1 pool ledger"));
    let connection = rusqlite::Connection::open(&database).test_expect("open pool ledger file");
    connection
        .execute_batch(
            "ALTER TABLE finding_pool_ledger_metadata DROP COLUMN trusted_time_high_water_unix_ms",
        )
        .test_expect("drop a v1 metadata column");
    drop(connection);

    assert_eq!(
        open_qualified(&database, ledger_domain()).err(),
        Some(FindingPoolLedgerError::Storage(
            "schema catalog differs from its canonical definition".to_owned()
        ))
    );
    let connection = rusqlite::Connection::open(&database).test_expect("inspect refused ledger");
    let restored: bool = connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('finding_pool_ledger_metadata') \
             WHERE name = 'trusted_time_high_water_unix_ms')",
            [],
            |row| row.get(0),
        )
        .test_expect("inspect metadata columns");
    assert!(!restored);
}

// An ordinary signed admission can provide the expected delivery details. It
// cannot establish a claim or authenticate the pool's mutation history.
fn admission_delivery_receipt(
    receipt_key: &Keypair,
    purchase: &VerifiedFindingPurchase,
    operation: &str,
    target: FindingPoolTerminalDecision,
) -> Result<ChioReceipt, Box<dyn std::error::Error>> {
    use chio_core::receipt::{
        body::ChioReceiptBody,
        decision::{Decision, ToolCallAction},
        economics::{FinancialReceiptMetadata, SettlementStatus},
        metadata::{
            DeliveryResult, FindingDelivery, FindingDeliverySettlementMode, FindingMediaTypeCheck,
            FindingTransformProfile, FINDING_DELIVERY_SCHEMA,
        },
    };
    use chio_kernel::admission_operation::{
        AdmissionCompensationStatus, AdmissionDigest, AdmissionDispatchState, AdmissionIdentifier,
        AdmissionOperationId, AdmissionOperationState, AdmissionReceiptMetadataV1,
        AdmissionReceiptSchema, RequestNamespaceDigest, StoreMutationFence,
    };

    let captured = target == FindingPoolTerminalDecision::Finalize;
    let admission = AdmissionReceiptMetadataV1 {
        schema: AdmissionReceiptSchema::V1,
        operation_id: AdmissionOperationId::from_persisted(operation)?,
        request_id: AdmissionIdentifier::try_new(
            "request",
            format!("request:{}", purchase.purchase_intent_id),
        )?,
        request_namespace_digest: RequestNamespaceDigest::from_persisted("b".repeat(64))?,
        request_binding_hash: AdmissionDigest::try_new("binding", "c".repeat(64))?,
        projected_operation_version: 5,
        projected_state: if captured {
            AdmissionOperationState::Completed
        } else {
            AdmissionOperationState::DeniedAfterDelivery
        },
        projected_dispatch_state: AdmissionDispatchState::Terminal,
        trusted_time_unix_ms: 3000,
        coordinator_lease_id: AdmissionIdentifier::try_new("lease", "lease-1")?,
        coordinator_lease_epoch: 1,
        store_fence: StoreMutationFence {
            store_uuid: "store-1".into(),
            lease_id: "lease-1".into(),
            owner_epoch: 1,
        },
        retained_dispatch_commit: None,
        compensation_status: AdmissionCompensationStatus::NotCompensated,
        tool_outcome_id: captured.then_some(AdmissionDigest::try_new("outcome", "d".repeat(64))?),
        tool_outcome_version: captured.then_some(1),
    };
    let delivery = FindingDelivery {
        schema: FINDING_DELIVERY_SCHEMA.into(),
        finding_id: purchase.finding_id.clone(),
        listing_id: purchase.listing_id.clone(),
        transform_profile: FindingTransformProfile::Identity,
        digest_check: if captured {
            DeliveryResult::Matched
        } else {
            DeliveryResult::Mismatched
        },
        media_type_check: if captured {
            FindingMediaTypeCheck::Matched
        } else {
            FindingMediaTypeCheck::NotEvaluated
        },
        settlement_mode: FindingDeliverySettlementMode::LocalReversibleHold,
        accepted_bid_envelope_sha256: purchase.accepted_bid_envelope_sha256.clone(),
        venue_admission_envelope_sha256: purchase.venue_admission_envelope_sha256.clone(),
        reservation_id: purchase.reservation_id.clone(),
        purchase_intent_id: purchase.purchase_intent_id.clone(),
        authoritative_payment_operation_id: purchase.authoritative_payment_operation_id.clone(),
        status_proof: None,
    };
    let financial = FinancialReceiptMetadata {
        grant_index: 0,
        cost_charged: if captured {
            purchase.accepted_price.units
        } else {
            0
        },
        currency: purchase.accepted_price.currency.clone(),
        budget_remaining: None,
        budget_total: None,
        delegation_depth: 0,
        root_budget_holder: Keypair::from_seed(&[78; 32]).public_key().id().to_hex(),
        payment_reference: Some(purchase.authoritative_payment_operation_id.clone()),
        settlement_status: SettlementStatus::Settled,
        cost_breakdown: None,
        oracle_evidence: None,
        attempted_cost: None,
    };
    let decision = if captured {
        Decision::Allow
    } else {
        Decision::Deny {
            reason: "delivery mismatch".into(),
            guard: "finding_delivery".into(),
        }
    };
    Ok(ChioReceipt::sign(
        ChioReceiptBody {
            id: String::new(),
            timestamp: 3,
            capability_id: format!("capability:{}", purchase.purchase_intent_id),
            tool_server: "finding-server".into(),
            tool_name: "read_finding".into(),
            action: ToolCallAction::from_parameters(serde_json::Value::Null)?,
            decision: Some(decision),
            receipt_kind: Default::default(),
            boundary_class: Default::default(),
            observation_outcome: None,
            tool_origin: Default::default(),
            redaction_mode: Default::default(),
            actor_chain: Vec::new(),
            content_hash: chio_core::crypto::sha256_hex(b"null"),
            policy_hash: "4".repeat(64),
            evidence: Vec::new(),
            metadata: Some(serde_json::json!({
                "admission_operation": admission,
                "finding_delivery": delivery,
                "financial": financial,
            })),
            trust_level: Default::default(),
            tenant_id: Some("tenant-A".into()),
            signer: receipt_key.public_key().id(),
            subject: None,
        },
        &signer(AuthorityRole::Receipt, receipt_key),
    )?)
}

fn assert_terminal_lookup_refused(
    database: &std::path::Path,
    ledger: &SqliteFindingPoolLedger,
    fixture: &PoolFixture,
    purchase: &VerifiedFindingPurchase,
    expected_error: FindingPoolLedgerError,
) {
    let connection = rusqlite::Connection::open(database).test_expect("inspect qualified ledger");
    let snapshot =
        || {
            connection.query_row(
            "SELECT store_generation, trusted_time_high_water_unix_ms, outbox_lease_epoch, \
                    (SELECT COUNT(*) FROM finding_pool_receipt_outbox) \
             FROM finding_pool_ledger_metadata WHERE singleton=1",
            [],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            },
        ).test_expect("read ledger and outbox generation")
        };
    let before = snapshot();
    let operation = "a".repeat(64);
    let other_operation = "b".repeat(64);
    let receipt_key = Keypair::from_seed(&[99; 32]);
    let receipt_pin = receipt_key.public_key();
    assert_ne!(receipt_pin, fixture.receipt_authority.public_key());
    for decision in [
        FindingPoolTerminalDecision::Finalize,
        FindingPoolTerminalDecision::Release,
    ] {
        let receipt = admission_delivery_receipt(&receipt_key, purchase, &operation, decision)
            .test_expect("sign ordinary admission receipt");
        assert!(receipt
            .verify_signature(&receipt_pin)
            .test_expect("authenticate the admission under its original Receipt pin"));
        let mut binding = FindingPoolTerminalBinding {
            durable_admission_operation_id: &operation,
            purchase_id: &purchase.purchase_intent_id,
            allocation_body_ref: fixture.body_ref,
            tenant_id: Some("tenant-A"),
            finding_id: &purchase.finding_id,
            listing_id: &purchase.listing_id,
            reservation_id: &purchase.reservation_id,
            authoritative_payment_operation_id: &purchase.authoritative_payment_operation_id,
            accepted_bid_envelope_sha256: &purchase.accepted_bid_envelope_sha256,
            venue_admission_envelope_sha256: &purchase.venue_admission_envelope_sha256,
            currency: &purchase.accepted_price.currency,
            amount_units: purchase.accepted_price.units,
            decision,
            receipt: &receipt,
        };
        assert_eq!(
            ledger.lookup_delivery_terminal(&binding).err(),
            Some(expected_error.clone())
        );
        binding.durable_admission_operation_id = &other_operation;
        assert!(matches!(
            ledger.lookup_delivery_terminal(&binding),
            Err(FindingPoolLedgerError::TerminalConflict)
        ));
        binding.durable_admission_operation_id = &operation;
        binding.tenant_id = Some("tenant-B");
        assert!(matches!(
            ledger.lookup_delivery_terminal(&binding),
            Err(FindingPoolLedgerError::TerminalConflict)
        ));
        binding.tenant_id = Some("tenant-A");
        binding.decision = match decision {
            FindingPoolTerminalDecision::Finalize => FindingPoolTerminalDecision::Release,
            FindingPoolTerminalDecision::Release => FindingPoolTerminalDecision::Finalize,
        };
        assert!(matches!(
            ledger.lookup_delivery_terminal(&binding),
            Err(FindingPoolLedgerError::TerminalConflict)
        ));
        assert_eq!(snapshot(), before);
    }
}

#[test]
fn delivery_lookup_without_a_reservation_cannot_create_one_from_a_signed_admission() {
    let directory = tempfile::tempdir().test_expect("create ledger directory");
    let database = directory.path().join("pool.sqlite3");
    let ledger = open_qualified(&database, ledger_domain()).test_expect("open qualified ledger");
    let fixture = fixture(100, &ledger);
    let purchase = debit_purchase(&fixture, "purchase:authenticated-tenant", 10);
    assert_terminal_lookup_refused(
        &database,
        &ledger,
        &fixture,
        &purchase,
        FindingPoolLedgerError::ReservationMissing,
    );
    assert!(!ledger
        .contains_purchase(&purchase.purchase_intent_id)
        .test_expect("read missing purchase"));
    assert_eq!(
        ledger
            .reserved_units(&fixture.body_ref)
            .test_expect("read absent balance"),
        None
    );
}

#[test]
fn delivery_lookup_never_claims_or_settles_an_unclaimed_reservation_after_reopen() {
    let directory = tempfile::tempdir().test_expect("create ledger directory");
    let database = directory.path().join("pool.sqlite3");
    let ledger = open_qualified(&database, ledger_domain()).test_expect("open qualified ledger");
    let fixture = fixture(100, &ledger);
    let purchase = debit_purchase(&fixture, "purchase:authenticated-tenant", 10);
    let receipt = debit_at_with_policy_and_authority_and_tenant(
        &ledger,
        &fixture,
        &purchase.purchase_intent_id,
        purchase.accepted_price.units,
        2_000,
        None,
        None,
        Arc::new(AtomicU64::new(0)),
        false,
        Keypair::from_seed(&[99; 32]),
        fixture.authority.public_key(),
        false,
        Some("tenant-A"),
        SessionState::Ready,
    )
    .test_expect("reserve through the authenticated pool debit path");
    assert_eq!(receipt.state, FindingPoolDebitState::Reserved);
    assert_eq!(receipt.allocation_body_ref, fixture.body_ref);
    drop(ledger);
    let ledger = open_qualified(&database, ledger_domain()).test_expect("reopen qualified ledger");
    assert_terminal_lookup_refused(
        &database,
        &ledger,
        &fixture,
        &purchase,
        FindingPoolLedgerError::TerminalConflict,
    );
    assert_eq!(
        ledger
            .reserved_units(&fixture.body_ref)
            .test_expect("read reservation"),
        Some(10)
    );
    assert_eq!(
        ledger
            .spent_units(&fixture.body_ref)
            .test_expect("read spend"),
        Some(0)
    );
}
