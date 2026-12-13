use super::*;
use chio_kernel::finding_pool::{FindingPoolDebitAuthorities, FindingPoolDebitUse};
use chio_test_support::prelude::*;

struct TestDebitAuthorities;

impl FindingPoolDebitAuthorityResolver for TestDebitAuthorities {
    fn resolve_debit_authorities(
        &self,
        purchase_id: &str,
        tenant_id: Option<&str>,
        usage: FindingPoolDebitUse,
    ) -> Result<FindingPoolDebitAuthorities, FindingPoolLedgerError> {
        if purchase_id != "purchase:pinned" || tenant_id != Some("tenant-pin") {
            return Err(FindingPoolLedgerError::ReplayConflict);
        }
        let seed = match usage {
            FindingPoolDebitUse::Fresh => 73,
            FindingPoolDebitUse::Historical => 74,
        };
        Ok(FindingPoolDebitAuthorities {
            allocation: Keypair::from_seed(&[seed; 32]).public_key(),
            purchaser: Keypair::from_seed(&[75; 32]).public_key(),
        })
    }
}

fn rollback_anchor_root() -> &'static Path {
    static ROOT: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    ROOT.get_or_init(|| {
        let root = Path::new("/dev/shm").join(format!(
            "chio-finding-pool-unit-anchors-{}",
            std::process::id()
        ));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(0o700);
        }
        if let Err(error) = builder.create(&root) {
            if error.kind() != std::io::ErrorKind::AlreadyExists {
                panic!("create test rollback anchor root: {error}");
            }
        }
        root
    })
}

#[cfg(unix)]
#[test]
fn qualified_open_rejects_anchor_on_the_database_snapshot_device() {
    use std::os::unix::fs::PermissionsExt as _;

    let identity = Keypair::from_seed(&[71_u8; 32]);
    for (suffix, use_database_root) in [("same-directory", true), ("same-device", false)] {
        let database_root = tempfile::tempdir().test_expect("create database root");
        let anchor_root = tempfile::tempdir().test_expect("create sibling anchor root");
        for root in [database_root.path(), anchor_root.path()] {
            std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700))
                .test_expect("secure qualification test root");
        }
        let selected_anchor = if use_database_root {
            database_root.path()
        } else {
            anchor_root.path()
        };
        let error = SqliteFindingPoolLedger::open_qualified(
            database_root.path().join("pool.sqlite3"),
            format!("ledger:test-snapshot-domain:{suffix}"),
            &identity,
            selected_anchor,
            Arc::new(TestDebitAuthorities),
        )
        .err()
        .test_expect("co-located rollback anchor must fail qualification");
        assert!(matches!(
            error,
            FindingPoolLedgerError::Storage(message)
                if message.contains("shares the protected database snapshot domain")
        ));
    }
}

fn open_qualified(
    path: impl AsRef<Path>,
    ledger_domain: impl Into<String>,
) -> Result<SqliteFindingPoolLedger, FindingPoolLedgerError> {
    let path = path.as_ref();
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
            .test_expect("secure pool ledger parent");
    }
    let identity = Keypair::from_seed(&[70_u8; 32]);
    SqliteFindingPoolLedger::open_qualified(
        path,
        ledger_domain,
        &identity,
        rollback_anchor_root(),
        Arc::new(TestDebitAuthorities),
    )
}

#[test]
fn qualified_schema_indexes_pending_outbox_and_expiration_reclamation() {
    let directory = tempfile::tempdir().test_expect("create pool ledger directory");
    let ledger = open_qualified(directory.path().join("pool.sqlite3"), "ledger:test-indexes")
        .test_expect("open qualified pool ledger");
    let connection = ledger.pool.get().test_expect("open pool ledger connection");
    for index in [
        "finding_pool_receipt_outbox_pending",
        "finding_pool_receipt_outbox_purchase",
        "finding_pool_receipt_outbox_delivery_sequence",
        "finding_pool_debits_expiration_reclamation",
        "finding_pool_debits_unclaimed_deadline",
    ] {
        let present = connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'index' AND name = ?1)",
                [index],
                |row| row.get::<_, bool>(0),
            )
            .test_expect("query qualified index");
        assert!(present, "qualified schema is missing {index}");
    }
    let mut plan = connection
        .prepare(
            "EXPLAIN QUERY PLAN \
             SELECT receipt_id, signed_receipt_json \
             FROM finding_pool_receipt_outbox \
             WHERE acknowledged_at_unix_ms IS NULL \
               AND (delivery_claim_epoch IS NULL \
                    OR delivery_claim_epoch < ?1 \
                    OR (delivery_claim_epoch = ?1 \
                        AND (delivery_claim_expires_at_unix_ms IS NULL \
                             OR delivery_claim_expires_at_unix_ms <= ?2))) \
             ORDER BY delivery_sequence LIMIT ?3",
        )
        .test_expect("prepare pending outbox query plan");
    let details = plan
        .query_map(params![1_i64, 1_i64, 1_i64], |row| row.get::<_, String>(3))
        .test_expect("query pending outbox plan")
        .collect::<Result<Vec<_>, _>>()
        .test_expect("collect pending outbox plan");
    assert!(details
        .iter()
        .all(|detail| !detail.contains("USE TEMP B-TREE")));
    assert!(details
        .iter()
        .any(|detail| detail.contains("finding_pool_receipt_outbox_pending")));
}

#[cfg(unix)]
#[test]
fn qualified_ledger_binds_validation_to_the_borrowed_database_file() {
    let directory = tempfile::tempdir().test_expect("create pool ledger directory");
    let database = directory.path().join("pool.sqlite3");
    let replacement = directory.path().join("replacement.sqlite3");
    let ledger = open_qualified(&database, "ledger:test-borrowed-file")
        .test_expect("open qualified pool ledger");
    {
        let connection = ledger.pool.get().test_expect("borrow qualified database");
        connection
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .test_expect("checkpoint qualified database");
    }
    std::fs::copy(&database, &replacement).test_expect("copy qualified database");
    let borrowed_replacement =
        rusqlite::Connection::open(&replacement).test_expect("open replacement database");

    let error = ledger
        .database_identity
        .validate_connection(&borrowed_replacement)
        .test_expect_err("different borrowed database file must reject");
    assert!(error.to_string().contains("borrowed file identity changed"));
}

#[test]
fn outbox_lease_clock_is_injected_checked_and_preserves_its_high_water() {
    use chio_security_types::clock::ClockError;
    let source = crate::replay_clock::tests::ManualClock::new(10_000);
    let clock = OutboxLeaseClock::new(1, source.clone());
    assert_eq!(
        clock
            .nondecreasing_now(10_000)
            .test_expect("initialize clock"),
        10_000
    );
    source.set(10_001, 1);
    assert_eq!(
        clock.nondecreasing_now(1).test_expect("elapsed clock"),
        11_000
    );
    source.fail(ClockError::Unavailable);
    assert!(matches!(
        clock.nondecreasing_now(1),
        Err(FindingPoolLedgerError::Clock(ClockError::Unavailable))
    ));
    source.set(9_999, 2);
    assert!(matches!(
        clock.nondecreasing_now(1),
        Err(FindingPoolLedgerError::Clock(
            ClockError::WallClockRegression
        ))
    ));
    let source = crate::replay_clock::tests::ManualClock::new(10_000);
    let overflow = OutboxLeaseClock::new(1, source.clone());
    assert_eq!(
        overflow
            .nondecreasing_now(u64::MAX)
            .test_expect("initial boundary"),
        u64::MAX
    );
    source.set(10_001, 1);
    assert!(matches!(
        overflow.nondecreasing_now(1),
        Err(FindingPoolLedgerError::Clock(ClockError::Overflow))
    ));
}

#[test]
fn leased_outbox_rows_remain_observable_as_pending() {
    let directory = tempfile::tempdir().test_expect("create pool ledger directory");
    let ledger = open_qualified(
        directory.path().join("pool.sqlite3"),
        "ledger:test-active-outbox-lease",
    )
    .test_expect("open qualified pool ledger");
    let connection = ledger.pool.get().test_expect("open pool ledger connection");
    connection
        .execute(
            "INSERT INTO finding_pool_receipt_outbox (\
                receipt_id, purchase_id, allocation_envelope_sha256, mutation_kind, \
                signed_receipt_json, occurred_at_unix_ms, acknowledged_at_unix_ms, \
                delivery_claim_owner, delivery_claim_expires_at_unix_ms, \
                delivery_claim_epoch, delivery_sequence\
             ) VALUES ('receipt:leased', 'purchase:leased', ?1, 'reserve', '{}', '1', \
                       NULL, 'worker:crashed', 100000, ?2, 1)",
            params![
                "a".repeat(64),
                i64::try_from(ledger.outbox_lease_clock.epoch)
                    .test_expect("lease epoch fits SQLite")
            ],
        )
        .test_expect("seed leased outbox row");
    drop(connection);

    assert!(ledger
        .claim_pending_mutation_receipts("worker:replacement", 1, 60_000, 1)
        .test_expect("active lease produces no duplicate claim")
        .is_empty());
    assert!(ledger
        .has_pending_mutation_receipts()
        .test_expect("pending outbox state remains visible"));
}

#[test]
fn qualified_ledger_rejects_unusable_domains() {
    let directory = tempfile::tempdir().test_expect("create pool ledger directory");
    for (suffix, domain) in [("unicode", "ledger:é"), ("spaces", "   ")] {
        assert!(
            open_qualified(directory.path().join(format!("{suffix}.sqlite3")), domain,).is_err()
        );
    }
}

#[cfg(unix)]
#[test]
fn qualified_ledger_rejects_a_writable_parent_directory() {
    use std::os::unix::fs::PermissionsExt as _;

    let directory = tempfile::tempdir().test_expect("create pool ledger directory");
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o777))
        .test_expect("make pool ledger parent unsafe");
    let identity = Keypair::from_seed(&[70_u8; 32]);
    let error = SqliteFindingPoolLedger::open_qualified(
        directory.path().join("pool.sqlite3"),
        "ledger:test-unsafe-parent",
        &identity,
        rollback_anchor_root(),
        Arc::new(TestDebitAuthorities),
    )
    .test_expect_err("writable parent must not qualify");
    assert!(error.to_string().contains("parent has unsafe ownership"));
}

#[test]
fn qualified_ledger_persists_one_receipt_sink() {
    let directory = tempfile::tempdir().test_expect("create pool ledger directory");
    let path = directory.path().join("pool.sqlite3");
    let ledger =
        open_qualified(&path, "ledger:test-sink").test_expect("open qualified pool ledger");
    ledger
        .bind_receipt_sink("receipt-sink:first")
        .test_expect("bind first receipt sink");
    ledger
        .bind_receipt_sink("receipt-sink:first")
        .test_expect("replay first receipt sink binding");
    assert_eq!(
        ledger.bind_receipt_sink("receipt-sink:second"),
        Err(FindingPoolLedgerError::ReceiptSinkMismatch)
    );

    let reopened =
        open_qualified(&path, "ledger:test-sink").test_expect("reopen qualified pool ledger");
    reopened
        .bind_receipt_sink("receipt-sink:first")
        .test_expect("reopen with bound receipt sink");
}

#[test]
fn claimed_admission_operation_scan_is_bounded_and_cursor_ordered() {
    let directory = tempfile::tempdir().test_expect("create pool ledger directory");
    let ledger = open_qualified(
        directory.path().join("pool.sqlite3"),
        "ledger:test-internal-scan",
    )
    .test_expect("open qualified pool ledger");
    let allocation_ref_hex = "d".repeat(64);
    let first_operation = "a".repeat(64);
    let second_operation = "c".repeat(64);
    let terminal_operation = "e".repeat(64);
    {
        let connection = ledger.pool.get().test_expect("open pool ledger connection");
        connection
            .execute(
                "INSERT INTO finding_pool_allocations (\
                    allocation_body_ref, allocation_id, pool_id, pool_sha256, \
                    purchaser_id, purchaser_key_id, currency, signed_amount_units, \
                    reserved_units, spent_units, expires_at_unix_ms\
                 ) VALUES (?1, 'allocation:scan', 'pool:scan', ?2, 'buyer:scan', ?3, \
                           'USD', '100', '20', '0', '100000')",
                params![allocation_ref_hex, "f".repeat(64), "0".repeat(64)],
            )
            .test_expect("seed scan allocation");
        for (purchase_id, state, claimed_at, operation_id) in [
            (
                "purchase:first",
                "reserved",
                Some("1000"),
                Some(first_operation.as_str()),
            ),
            (
                "purchase:second",
                "reserved",
                Some("1001"),
                Some(second_operation.as_str()),
            ),
            ("purchase:unclaimed", "reserved", None, None),
            (
                "purchase:terminal",
                "released",
                Some("1002"),
                Some(terminal_operation.as_str()),
            ),
        ] {
            connection
                .execute(
                    "INSERT INTO finding_pool_debits (\
                        purchase_id, allocation_body_ref, allocation_envelope_sha256, debit_request_binding_sha256, finding_id, listing_id, \
                        reservation_id, authoritative_payment_operation_id, \
                        accepted_bid_envelope_sha256, venue_admission_envelope_sha256, \
                        amount_units, currency, state, claim_deadline_unix_ms, \
                        claimed_at_unix_ms, durable_admission_operation_id, \
                        reserved_after_units, spent_after_units\
                     ) VALUES (?1, ?2, ?11, ?12, ?3, 'listing:scan', ?4, ?5, ?6, ?7, \
                               '5', 'USD', ?8, '30000', ?9, ?10, '20', '0')",
                    params![
                        purchase_id,
                        allocation_ref_hex,
                        "1".repeat(64),
                        format!("reservation:{purchase_id}"),
                        format!("payment:{purchase_id}"),
                        "2".repeat(64),
                        "3".repeat(64),
                        state,
                        claimed_at,
                        operation_id,
                        "9".repeat(64),
                        "8".repeat(64),
                    ],
                )
                .test_expect("seed claimed-operation scan row");
        }
    }

    assert_eq!(
        ledger
            .list_claimed_admission_operations(None, 1)
            .test_expect("read first claimed-operation page"),
        vec![first_operation.clone()]
    );
    assert_eq!(
        ledger
            .list_claimed_admission_operations(Some(&first_operation), 1)
            .test_expect("read second claimed-operation page"),
        vec![second_operation.clone()]
    );
    assert!(ledger
        .list_claimed_admission_operations(Some(&second_operation), 1)
        .test_expect("read terminal claimed-operation page")
        .is_empty());
}

#[test]
fn settlement_requires_claim_bound_to_same_admission_operation() {
    assert_eq!(
        require_terminal_claim_binding(None, None, "operation:completed"),
        Err(FindingPoolLedgerError::TerminalConflict)
    );
    assert_eq!(
        require_terminal_claim_binding(
            Some("1000"),
            Some("operation:other"),
            "operation:completed",
        ),
        Err(FindingPoolLedgerError::TerminalConflict)
    );
    assert_eq!(
        require_terminal_claim_binding(
            Some("1000"),
            Some("operation:completed"),
            "operation:completed",
        ),
        Ok(1_000)
    );
}

#[test]
fn recovered_mutation_loads_the_reservations_persisted_tenant() {
    let directory = tempfile::tempdir().test_expect("create pool ledger directory");
    let ledger = open_qualified(
        directory.path().join("pool.sqlite3"),
        "ledger:test-tenant-recovery",
    )
    .test_expect("open qualified pool ledger");
    let allocation_ref_hex = "a".repeat(64);
    let mut connection = ledger.pool.get().test_expect("open pool ledger connection");
    connection
        .execute(
            "INSERT INTO finding_pool_allocations (\
                allocation_body_ref, allocation_id, pool_id, pool_sha256, \
                purchaser_id, purchaser_key_id, currency, signed_amount_units, \
                reserved_units, spent_units, expires_at_unix_ms\
             ) VALUES (?1, 'allocation:tenant', 'pool:tenant', ?2, 'buyer:tenant', ?3, \
                       'USD', '100', '25', '0', '100000')",
            params![allocation_ref_hex, "b".repeat(64), "0".repeat(64)],
        )
        .test_expect("seed tenant allocation");
    connection
        .execute(
            "INSERT INTO finding_pool_debits (\
                purchase_id, tenant_id, allocation_body_ref, allocation_envelope_sha256, debit_request_binding_sha256, finding_id, listing_id, \
                reservation_id, authoritative_payment_operation_id, \
                accepted_bid_envelope_sha256, venue_admission_envelope_sha256, \
                amount_units, currency, state, claim_deadline_unix_ms, \
                claimed_at_unix_ms, durable_admission_operation_id, \
                reserved_after_units, spent_after_units\
             ) VALUES ('purchase:tenant', 'tenant-recovery', ?1, ?5, ?6, ?2, 'listing:tenant', \
                       'reservation:tenant', 'payment:tenant', ?3, ?4, '25', 'USD', \
                       'reserved', '30000', '2000', 'operation:tenant', '25', '0')",
            params![
                allocation_ref_hex,
                "c".repeat(64),
                "d".repeat(64),
                "e".repeat(64),
                "9".repeat(64),
                "8".repeat(64),
            ],
        )
        .test_expect("seed tenant reservation");
    let transaction = connection
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .test_expect("start tenant recovery transaction");
    let mutation = mutation_for_purchase(
        &transaction,
        "purchase:tenant",
        FindingPoolMutationKind::Release,
        3_000,
    )
    .test_expect("build recovered tenant mutation");

    assert_eq!(mutation.tenant_id.as_deref(), Some("tenant-recovery"));
    assert_eq!(mutation.allocation_envelope_sha256, "9".repeat(64));
}

#[test]
fn unknown_dispatch_exact_replay_ignores_later_allocation_totals() {
    let directory = tempfile::tempdir().test_expect("create pool ledger directory");
    let ledger = open_qualified(
        directory.path().join("pool.sqlite3"),
        "ledger:test-internal-unknown-dispatch",
    )
    .test_expect("open qualified pool ledger");
    let allocation_ref_hex = "a".repeat(64);
    let operation_id = "operation:unknown-dispatch";
    {
        let connection = ledger.pool.get().test_expect("open pool ledger connection");
        connection
            .execute(
                "INSERT INTO finding_pool_allocations (\
                    allocation_body_ref, allocation_id, pool_id, pool_sha256, \
                    purchaser_id, purchaser_key_id, currency, signed_amount_units, \
                    reserved_units, spent_units, expires_at_unix_ms\
                 ) VALUES (?1, 'allocation:test', 'pool:test', ?2, 'buyer:test', ?3, \
                           'USD', '100', '20', '10', '100000')",
                params![allocation_ref_hex, "b".repeat(64), "0".repeat(64)],
            )
            .test_expect("seed allocation with later counters");
        connection
            .execute(
                "INSERT INTO finding_pool_debits (\
                    purchase_id, allocation_body_ref, allocation_envelope_sha256, debit_request_binding_sha256, finding_id, listing_id, \
                    reservation_id, authoritative_payment_operation_id, \
                    accepted_bid_envelope_sha256, venue_admission_envelope_sha256, \
                    amount_units, currency, state, claim_deadline_unix_ms, \
                    claimed_at_unix_ms, durable_admission_operation_id, \
                    reserved_after_units, spent_after_units\
                 ) VALUES ('purchase:finalized', ?1, ?6, ?7, ?2, 'listing:test', \
                           'reservation:finalized', 'payment:finalized', ?3, ?4, \
                           '10', 'USD', 'finalized', '30000', '2000', ?5, '0', '10')",
                params![
                    allocation_ref_hex,
                    "c".repeat(64),
                    "d".repeat(64),
                    "e".repeat(64),
                    operation_id,
                    "9".repeat(64),
                    "8".repeat(64),
                ],
            )
            .test_expect("seed finalized unknown-dispatch debit");
        connection
            .execute(
                "INSERT INTO finding_pool_debits (\
                    purchase_id, allocation_body_ref, allocation_envelope_sha256, debit_request_binding_sha256, finding_id, listing_id, \
                    reservation_id, authoritative_payment_operation_id, \
                    accepted_bid_envelope_sha256, venue_admission_envelope_sha256, \
                    amount_units, currency, state, claim_deadline_unix_ms, \
                    claimed_at_unix_ms, durable_admission_operation_id, \
                    reserved_after_units, spent_after_units\
                 ) VALUES ('purchase:later', ?1, ?5, ?6, ?2, 'listing:test', \
                           'reservation:later', 'payment:later', ?3, ?4, \
                           '20', 'USD', 'reserved', '40000', NULL, NULL, '20', '10')",
                params![
                    allocation_ref_hex,
                    "f".repeat(64),
                    "1".repeat(64),
                    "2".repeat(64),
                    "7".repeat(64),
                    "6".repeat(64),
                ],
            )
            .test_expect("seed later reservation that advanced allocation totals");
    }

    // Neither the immutable debit counters nor the newer allocation totals
    // authenticate the reported finalization. Replaying cannot mint that proof.
    let before = debit_snapshot_for(&ledger, "allocation:test").test_expect("read before replay");
    assert_eq!(
        finalize_claimed_after_unknown_dispatch_by_operation(&ledger, operation_id, 3_000, &|_| {
            panic!("exact replay must not attest another mutation")
        }),
        Err(FindingPoolLedgerError::ReceiptAuthorityMissing)
    );
    assert_eq!(
        debit_snapshot_for(&ledger, "allocation:test").test_expect("read after replay"),
        before
    );

    let allocation_ref =
        SignedBodyRef::from_hex(&allocation_ref_hex).test_expect("fixture allocation reference");
    assert_eq!(
        ledger
            .reserved_units(&allocation_ref)
            .test_expect("read retained reservations"),
        Some(20)
    );
    assert_eq!(
        ledger
            .spent_units(&allocation_ref)
            .test_expect("read retained spend"),
        Some(10)
    );
}

#[test]
fn ledger_uses_the_hosts_purchase_tenant_and_usage_scoped_resolver(
) -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let ledger = open_qualified(
        directory.path().join("pool.sqlite3"),
        "ledger:test-resolver",
    )?;
    let resolver = ledger.debit_authority_resolver();
    let fresh = resolver.resolve_debit_authorities(
        "purchase:pinned",
        Some("tenant-pin"),
        FindingPoolDebitUse::Fresh,
    )?;
    let historical = resolver.resolve_debit_authorities(
        "purchase:pinned",
        Some("tenant-pin"),
        FindingPoolDebitUse::Historical,
    )?;
    assert_eq!(fresh.allocation, Keypair::from_seed(&[73; 32]).public_key());
    assert_eq!(
        historical.allocation,
        Keypair::from_seed(&[74; 32]).public_key()
    );
    assert_eq!(fresh.purchaser, historical.purchaser);
    assert!(resolver
        .resolve_debit_authorities(
            "purchase:other",
            Some("tenant-pin"),
            FindingPoolDebitUse::Fresh
        )
        .is_err());
    assert!(resolver
        .resolve_debit_authorities("purchase:pinned", None, FindingPoolDebitUse::Historical)
        .is_err());
    Ok(())
}

#[test]
fn receipt_pin_requires_a_committed_host_binding_after_every_open(
) -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("pool.sqlite3");
    let domain = "ledger:test-host-pin";
    let pinned = Keypair::from_seed(&[76; 32]).public_key();
    let other = Keypair::from_seed(&[77; 32]).public_key();
    let ledger = open_qualified(&path, domain)?;
    let clone = ledger.clone();
    ledger.bind_receipt_sink("sink:one")?;
    assert_eq!(
        ledger.bind_receipt_configuration(&other, "sink:conflict"),
        Err(FindingPoolLedgerError::ReceiptSinkMismatch)
    );
    assert!(clone.receipt_authority.get().is_none());
    ledger.bind_receipt_configuration(&pinned, "sink:one")?;
    assert_eq!(clone.receipt_authority.get(), Some(&pinned));
    drop(clone);
    drop(ledger);

    let reopened = open_qualified(&path, domain)?;
    let connection = reopened.connection()?;
    assert_eq!(
        reopened.mutation_receipt_pin(&connection),
        Err(FindingPoolLedgerError::ReceiptAuthorityMissing)
    );
    drop(connection);
    assert_eq!(
        reopened.bind_receipt_authority(&other),
        Err(FindingPoolLedgerError::ReceiptAuthorityMismatch)
    );
    assert!(reopened.receipt_authority.get().is_none());
    reopened.bind_receipt_authority(&pinned)?;
    assert_eq!(reopened.receipt_authority.get(), Some(&pinned));
    Ok(())
}

#[test]
fn different_local_store_identity_cannot_reopen_a_bound_ledger(
) -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("pool.sqlite3");
    let domain = "ledger:test-independent-store-identity";
    let ledger = open_qualified(&path, domain)?;
    let binding = ledger.ledger_store_binding_sha256().to_owned();
    drop(ledger);
    let other = Keypair::from_seed(&[79; 32]);
    assert!(SqliteFindingPoolLedger::open_qualified(
        &path,
        domain,
        &other,
        rollback_anchor_root(),
        Arc::new(TestDebitAuthorities),
    )
    .is_err());
    let original = open_qualified(&path, domain)?;
    assert_eq!(original.ledger_store_binding_sha256(), binding);
    Ok(())
}

#[test]
fn allocation_schema_refuses_envelope_identity_without_rewriting_rows(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut connection = rusqlite::Connection::open_in_memory()?;
    initialize_schema(&mut connection)?;
    connection.execute_batch(
        "ALTER TABLE finding_pool_allocations RENAME COLUMN allocation_body_ref TO allocation_envelope_sha256",
    )?;
    let digest = "a".repeat(64);
    connection.execute(
        "INSERT INTO finding_pool_allocations (\
             allocation_envelope_sha256, allocation_id, pool_id, pool_sha256, \
             purchaser_id, purchaser_key_id, currency, signed_amount_units, \
             reserved_units, spent_units, expires_at_unix_ms\
         ) VALUES (?1, 'allocation:prior', 'pool:prior', ?2, 'buyer:prior', ?3, \
                   'USD', '100', '17', '19', '50000')",
        params![digest, "b".repeat(64), "c".repeat(64)],
    )?;
    let changes = connection.total_changes();
    assert!(matches!(
        initialize_schema(&mut connection),
        Err(FindingPoolLedgerError::Storage(reason)) if reason.contains("schema catalog differs")
    ));
    assert_eq!(connection.total_changes(), changes);
    let retained: (String, String, String) = connection.query_row(
        "SELECT allocation_envelope_sha256, reserved_units, spent_units FROM finding_pool_allocations",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    assert_eq!(retained, (digest, "17".to_owned(), "19".to_owned()));
    Ok(())
}

#[test]
fn duplicate_purchase_with_different_envelope_preserves_original_evidence_and_balance(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut connection = rusqlite::Connection::open_in_memory()?;
    connection.execute_batch("PRAGMA foreign_keys = ON")?;
    initialize_schema(&mut connection)?;
    let reference = "1".repeat(64);
    let original = "2".repeat(64);
    let replacement = "3".repeat(64);
    let binding = "4".repeat(64);
    connection.execute(
        "INSERT INTO finding_pool_allocations (\
             allocation_body_ref, allocation_id, pool_id, pool_sha256, \
             purchaser_id, purchaser_key_id, currency, signed_amount_units, \
             reserved_units, spent_units, expires_at_unix_ms\
         ) VALUES (?1, 'allocation:one', 'pool:one', ?2, 'buyer:one', ?3, \
                   'USD', '100', '10', '0', '50000')",
        params![reference, "b".repeat(64), "c".repeat(64)],
    )?;
    let insert = "INSERT INTO finding_pool_debits (\
             purchase_id, allocation_body_ref, allocation_envelope_sha256, \
             debit_request_binding_sha256, finding_id, listing_id, reservation_id, \
             authoritative_payment_operation_id, accepted_bid_envelope_sha256, \
             venue_admission_envelope_sha256, amount_units, currency, state, \
             claim_deadline_unix_ms, reserved_after_units, spent_after_units\
         ) VALUES ('purchase:one', ?1, ?2, ?3, 'finding:one', 'listing:one', \
                   'reservation:one', 'payment:one', ?4, ?5, '10', 'USD', \
                   'reserved', '30000', '10', '0')";
    let bid = "5".repeat(64);
    let venue = "6".repeat(64);
    connection.execute(insert, params![reference, original, binding, bid, venue])?;
    let tx = connection.transaction()?;
    assert_eq!(tx.execute(
        "UPDATE finding_pool_allocations SET reserved_units = '20' WHERE allocation_body_ref = ?1",
        [&reference],
    )?, 1);
    let conflict = tx
        .execute(insert, params![reference, replacement, binding, bid, venue])
        .test_expect_err("one purchase cannot debit the same statement twice");
    assert_eq!(
        conflict.sqlite_error_code(),
        Some(rusqlite::ErrorCode::ConstraintViolation)
    );
    tx.rollback()?;
    let retained: (String, String, String) = connection.query_row(
        "SELECT d.allocation_body_ref, d.allocation_envelope_sha256, a.reserved_units \
         FROM finding_pool_debits d JOIN finding_pool_allocations a \
         ON a.allocation_body_ref = d.allocation_body_ref WHERE d.purchase_id = 'purchase:one'",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    assert_eq!(retained, (reference, original, "10".to_owned()));
    Ok(())
}

fn admission_delivery_receipt(
    signer: &Keypair,
    target: FindingPoolTerminalDecision,
) -> Result<ChioReceipt, Box<dyn std::error::Error>> {
    use chio_core::crypto::RoleSigner;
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
        operation_id: AdmissionOperationId::from_persisted("a".repeat(64))?,
        request_id: AdmissionIdentifier::try_new("request", "request-1")?,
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
        finding_id: "e".repeat(64),
        listing_id: "listing-1".into(),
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
        accepted_bid_envelope_sha256: "1".repeat(64),
        venue_admission_envelope_sha256: "2".repeat(64),
        reservation_id: "reservation-1".into(),
        purchase_intent_id: "purchase-1".into(),
        authoritative_payment_operation_id: "payment-1".into(),
        status_proof: None,
    };
    let financial = FinancialReceiptMetadata {
        grant_index: 0,
        cost_charged: if captured { 10 } else { 0 },
        currency: "USD".into(),
        budget_remaining: None,
        budget_total: None,
        delegation_depth: 0,
        root_budget_holder: "3".repeat(64),
        payment_reference: Some("payment-1".into()),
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
            capability_id: "cap-1".into(),
            tool_server: "server-1".into(),
            tool_name: "reveal".into(),
            action: ToolCallAction::from_parameters(serde_json::json!({}))?,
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
            tenant_id: Some("tenant-1".into()),
            signer: signer.public_key().id(),
            subject: None,
        },
        &RoleSigner::new(AuthorityRole::Receipt, Arc::new(signer.clone())),
    )?)
}

#[test]
fn delivery_lookup_checks_admission_evidence_and_never_substitutes_it_for_pool_authority(
) -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let ledger = open_qualified(
        directory.path().join("pool.sqlite3"),
        "ledger:test-terminal",
    )?;
    let connection = ledger.connection()?;
    let operation = "a".repeat(64);
    let finding = "e".repeat(64);
    let bid = "1".repeat(64);
    let venue = "2".repeat(64);
    let reference = "5".repeat(64);
    let authority = Keypair::from_seed(&[78; 32]);
    connection.execute(
        "INSERT INTO finding_pool_allocations (\
             allocation_body_ref, allocation_id, pool_id, pool_sha256, purchaser_id, \
             purchaser_key_id, currency, signed_amount_units, reserved_units, spent_units, expires_at_unix_ms\
         ) VALUES (?1,'allocation-1','pool-1',?2,'buyer-1',?3,'USD','100','10','0','90000')",
        params![reference, "b".repeat(64), "c".repeat(64)],
    )?;
    connection.execute(
        "INSERT INTO finding_pool_debits (\
             purchase_id, tenant_id, allocation_body_ref, allocation_envelope_sha256, \
             debit_request_binding_sha256, finding_id, listing_id, reservation_id, \
             authoritative_payment_operation_id, accepted_bid_envelope_sha256, venue_admission_envelope_sha256, \
             amount_units, currency, state, claim_deadline_unix_ms, claimed_at_unix_ms, \
             durable_admission_operation_id, reserved_after_units, spent_after_units\
         ) VALUES ('purchase-1','tenant-1',?1,?2,?3,?4,'listing-1','reservation-1',\
                   'payment-1',?5,?6,'10','USD','reserved','3000','2000',?7,'10','0')",
        params![reference, "6".repeat(64), "7".repeat(64), finding, bid, venue, operation],
    )?;
    let observed = || {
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
        )
    };
    let before = observed()?;
    for decision in [
        FindingPoolTerminalDecision::Finalize,
        FindingPoolTerminalDecision::Release,
    ] {
        let receipt = admission_delivery_receipt(&authority, decision)?;
        assert!(receipt.verify_signature(&authority.public_key())?);
        let mut expected = FindingPoolTerminalBinding {
            durable_admission_operation_id: &operation,
            purchase_id: "purchase-1",
            allocation_body_ref: SignedBodyRef::from_hex(&reference)?,
            tenant_id: Some("tenant-1"),
            finding_id: &finding,
            listing_id: "listing-1",
            reservation_id: "reservation-1",
            authoritative_payment_operation_id: "payment-1",
            accepted_bid_envelope_sha256: &bid,
            venue_admission_envelope_sha256: &venue,
            currency: "USD",
            amount_units: 10,
            decision,
            receipt: &receipt,
        };
        assert!(matches!(
            ledger.lookup_delivery_terminal(&expected),
            Err(FindingPoolLedgerError::ReceiptAuthorityMissing)
        ));
        expected.venue_admission_envelope_sha256 = &bid;
        assert!(matches!(
            ledger.lookup_delivery_terminal(&expected),
            Err(FindingPoolLedgerError::TerminalConflict)
        ));
        expected.venue_admission_envelope_sha256 = &venue;
        expected.decision = match decision {
            FindingPoolTerminalDecision::Finalize => FindingPoolTerminalDecision::Release,
            FindingPoolTerminalDecision::Release => FindingPoolTerminalDecision::Finalize,
        };
        assert!(matches!(
            ledger.lookup_delivery_terminal(&expected),
            Err(FindingPoolLedgerError::TerminalConflict)
        ));
        expected.decision = decision;
        let mut wrong_id = receipt.clone();
        wrong_id.id = "0".repeat(64);
        expected.receipt = &wrong_id;
        assert!(matches!(
            ledger.lookup_delivery_terminal(&expected),
            Err(FindingPoolLedgerError::TerminalConflict)
        ));
    }
    assert_eq!(observed()?, before);
    Ok(())
}

fn race_candidate(purchase_id: &str) -> DebitMatch<'_> {
    DebitMatch {
        purchase_id,
        allocation_body_ref: SignedBodyRef::from_hex(&"a".repeat(64)).test_expect("body ref"),
        allocation_id: "allocation:race",
        purchaser_key_id: "b".repeat(64),
        debit_request_binding_sha256:
            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        tenant_id: Some("tenant:race"),
        finding_id: "finding:race",
        listing_id: "listing:race",
        reservation_id: "reservation:race",
        authoritative_payment_operation_id: "payment:race",
        accepted_bid_envelope_sha256: "bid:race",
        venue_admission_envelope_sha256: "venue:race",
        debit_amount_units: 10,
        currency: "USD",
        signed_amount_units: 100,
    }
}

fn seed_expired_siblings(
    ledger: &SqliteFindingPoolLedger,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut connection = ledger.connection()?;
    let tx = ledger.transaction(&mut connection)?;
    let key = race_candidate("purchase:race");
    tx.execute(
        "INSERT INTO finding_pool_allocations (\
            allocation_body_ref, allocation_id, pool_id, pool_sha256, purchaser_id, \
            purchaser_key_id, currency, signed_amount_units, reserved_units, spent_units, expires_at_unix_ms\
         ) VALUES (?1, 'allocation:race', 'pool:race', ?2, 'buyer:race', ?3, 'USD', '100', '20', '0', '10000')",
        params![key.allocation_body_ref.to_hex(), "d".repeat(64), key.purchaser_key_id],
    )?;
    for (purchase, reserved) in [("purchase:race", "10"), ("purchase:sibling", "20")] {
        tx.execute(
            "INSERT INTO finding_pool_debits (\
                purchase_id,tenant_id,allocation_body_ref,allocation_envelope_sha256,\
                debit_request_binding_sha256,finding_id,listing_id,reservation_id,\
                authoritative_payment_operation_id,accepted_bid_envelope_sha256,venue_admission_envelope_sha256,\
                amount_units,currency,state,claim_deadline_unix_ms,reserved_after_units,spent_after_units\
             ) VALUES (?1,'tenant:race',?2,?3,?4,'finding:race','listing:race','reservation:race',\
                       'payment:race','bid:race','venue:race','10','USD','reserved','3000',?5,'0')",
            params![purchase, key.allocation_body_ref.to_hex(), "e".repeat(64), key.debit_request_binding_sha256, reserved],
        )?;
    }
    tx.commit()?;
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
struct DebitSnapshot {
    generation: String,
    floor: String,
    reserved: String,
    spent: String,
    pending: i64,
    claimed: i64,
    receipts: i64,
}

fn debit_snapshot(
    ledger: &SqliteFindingPoolLedger,
) -> Result<DebitSnapshot, Box<dyn std::error::Error>> {
    debit_snapshot_for(ledger, "allocation:race")
}

fn debit_snapshot_for(
    ledger: &SqliteFindingPoolLedger,
    allocation: &str,
) -> Result<DebitSnapshot, Box<dyn std::error::Error>> {
    Ok(ledger.connection()?.query_row(
        "SELECT store_generation, trusted_time_high_water_unix_ms, \
                (SELECT reserved_units FROM finding_pool_allocations WHERE allocation_id=?1), \
                (SELECT spent_units FROM finding_pool_allocations WHERE allocation_id=?1), \
                (SELECT COUNT(*) FROM finding_pool_debits WHERE state='reserved'), \
                (SELECT COUNT(*) FROM finding_pool_debits WHERE claimed_at_unix_ms IS NOT NULL), \
                (SELECT COUNT(*) FROM finding_pool_receipt_outbox) \
         FROM finding_pool_ledger_metadata WHERE singleton=1",
        [allocation],
        |row| {
            Ok(DebitSnapshot {
                generation: row.get(0)?,
                floor: row.get(1)?,
                reserved: row.get(2)?,
                spent: row.get(3)?,
                pending: row.get(4)?,
                claimed: row.get(5)?,
                receipts: row.get(6)?,
            })
        },
    )?)
}

#[test]
fn existing_purchase_race_skips_clock_reclaim_attestor_and_reservation_on_match_and_conflict(
) -> Result<(), Box<dyn std::error::Error>> {
    use std::cell::Cell;
    let directory = tempfile::tempdir()?;
    let ledger = open_qualified(
        directory.path().join("pool.sqlite3"),
        "ledger:test-debit-race",
    )?;
    seed_expired_siblings(&ledger)?;
    let key = race_candidate("purchase:race");
    let before = debit_snapshot(&ledger)?;
    {
        let mut connection = ledger.connection()?;
        let tx = connection.transaction()?;
        let expired = expired_unclaimed_reservations(&tx, &key.allocation_body_ref, 4_000, None)?;
        assert_eq!(expired.len(), 2);
    }
    let clock_reads = Cell::new(0);
    let attestations = Cell::new(0);
    let reservations = Cell::new(0);
    let attempt = |candidate: &DebitMatch<'_>| {
        ledger.with_debit(
            candidate,
            || {
                clock_reads.set(clock_reads.get() + 1);
                (4_000, 10_000)
            },
            &|_| {
                attestations.set(attestations.get() + 1);
                Err(FindingPoolLedgerError::TerminalConflict)
            },
            |_| {
                reservations.set(reservations.get() + 1);
                Err(FindingPoolLedgerError::AmountExceeded)
            },
        )
    };
    // An exact index match selects the history check. Unsigned database rows
    // cannot serve as a replay receipt, even when every request field matches.
    assert_eq!(
        attempt(&key),
        Err(FindingPoolLedgerError::ReceiptAuthorityMissing)
    );
    assert_eq!(debit_snapshot(&ledger)?, before);
    let mut mismatch = race_candidate("purchase:race");
    mismatch.debit_amount_units = 11;
    assert_eq!(
        attempt(&mismatch),
        Err(FindingPoolLedgerError::ReplayConflict)
    );
    let mut wrong_ref = race_candidate("purchase:race");
    wrong_ref.allocation_body_ref = SignedBodyRef::from_hex(&"f".repeat(64))?;
    assert_eq!(
        attempt(&wrong_ref),
        Err(FindingPoolLedgerError::ReplayConflict)
    );
    let mut wrong_purchaser = race_candidate("purchase:race");
    wrong_purchaser.purchaser_key_id = "f".repeat(64);
    assert_eq!(
        attempt(&wrong_purchaser),
        Err(FindingPoolLedgerError::ReplayConflict)
    );
    let mut wrong_tenant = race_candidate("purchase:race");
    wrong_tenant.tenant_id = None;
    assert_eq!(
        attempt(&wrong_tenant),
        Err(FindingPoolLedgerError::ReplayConflict)
    );
    assert_eq!(
        (clock_reads.get(), attestations.get(), reservations.get()),
        (0, 0, 0)
    );
    assert_eq!(debit_snapshot(&ledger)?, before);
    Ok(())
}

#[test]
fn replay_and_race_refuse_acknowledged_admission_receipts_as_pool_history(
) -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("pool.sqlite3");
    let domain = "ledger:test-replay-mutation-evidence";
    let ledger = open_qualified(&path, domain)?;
    seed_expired_siblings(&ledger)?;
    let key = race_candidate("purchase:race");
    let read = |ledger: &SqliteFindingPoolLedger| {
        let mut connection = ledger.connection()?;
        let snapshot = connection
            .transaction()
            .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
        verify_rollback_anchor(&snapshot, &ledger.rollback_anchor)?;
        let changes = snapshot.total_changes();
        let result = delivery::verified_debit(ledger, &snapshot, key.purchase_id);
        assert_eq!(snapshot.total_changes(), changes);
        result
    };
    let race = |ledger: &SqliteFindingPoolLedger| {
        ledger.with_debit(
            &key,
            || panic!("a matching purchase never samples the clock"),
            &|_| panic!("a replay cannot attest missing history"),
            |_| panic!("a replay cannot reserve twice"),
        )
    };
    let unpinned = debit_snapshot(&ledger)?;
    assert_eq!(
        read(&ledger),
        Err(FindingPoolLedgerError::ReceiptAuthorityMissing)
    );
    assert_eq!(debit_snapshot(&ledger)?, unpinned);

    let pool_pin = Keypair::from_seed(&[76; 32]).public_key();
    ledger.bind_receipt_authority(&pool_pin)?;
    let ordinary_key = Keypair::from_seed(&[78; 32]);
    let ordinary =
        admission_delivery_receipt(&ordinary_key, FindingPoolTerminalDecision::Finalize)?;
    assert!(ordinary.verify_signature(&ordinary_key.public_key())?);
    assert_ne!(ordinary.signer, pool_pin.id());
    let wire = String::from_utf8(chio_core::canonical::canonical_json_bytes(&ordinary)?)?;
    {
        let mut connection = ledger.connection()?;
        let tx = ledger.transaction(&mut connection)?;
        // Acknowledgement ends delivery work. It does not authorize a
        // different signed object to stand in for this purchase's reserve.
        tx.execute(
            "INSERT INTO finding_pool_receipt_outbox (\
                receipt_id, purchase_id, allocation_envelope_sha256, mutation_kind, \
                signed_receipt_json, occurred_at_unix_ms, acknowledged_at_unix_ms, delivery_sequence\
             ) SELECT ?1, purchase_id, allocation_envelope_sha256, 'reserve', ?2, '1000', '2000', 1 \
               FROM finding_pool_debits WHERE purchase_id=?3",
            params![ordinary.id, wire, key.purchase_id],
        )?;
        tx.commit()?;
    }
    assert!(!ledger.has_pending_mutation_receipts()?);
    let before = debit_snapshot(&ledger)?;
    assert_eq!(before.receipts, 1);
    // CR-6 registration is required even for retained history. Once registered,
    // the ordinary receipt still lacks the pool mutation payload.
    let rejected = read(&ledger);
    assert!(matches!(rejected, Err(FindingPoolLedgerError::Receipt(_))));
    assert_eq!(race(&ledger), rejected);
    assert_eq!(debit_snapshot(&ledger)?, before);
    drop(ledger);

    // No receipt pin can be inferred from the outbox or its stored key ID.
    let reopened = open_qualified(&path, domain)?;
    let before = debit_snapshot(&reopened)?;
    assert_eq!(
        read(&reopened),
        Err(FindingPoolLedgerError::ReceiptAuthorityMissing)
    );
    assert_eq!(
        race(&reopened),
        Err(FindingPoolLedgerError::ReceiptAuthorityMissing)
    );
    assert_eq!(debit_snapshot(&reopened)?, before);
    let retained: (String, String, Option<String>) = reopened.connection()?.query_row(
        "SELECT signed_receipt_json, acknowledged_at_unix_ms, delivery_claim_owner \
           FROM finding_pool_receipt_outbox WHERE receipt_id=?1",
        [&ordinary.id],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    assert_eq!(retained, (wire, "2000".to_owned(), None));
    Ok(())
}

#[test]
fn claimed_purchase_replay_refuses_a_replaced_pool_pin_without_advancing_the_ledger(
) -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let ledger = open_qualified(
        directory.path().join("pool.sqlite3"),
        "ledger:test-claimed-history-pin",
    )?;
    seed_expired_siblings(&ledger)?;
    ledger.bind_receipt_authority(&Keypair::from_seed(&[76; 32]).public_key())?;
    let operation = "a".repeat(64);
    let mut connection = ledger.connection()?;
    {
        let tx = ledger.transaction(&mut connection)?;
        // The catalog permits a retained operation without a timestamp. It is
        // neither an unclaimed reserve nor proof of an exact claim.
        assert_eq!(
            tx.execute(
                "UPDATE finding_pool_debits SET durable_admission_operation_id=?1 \
                 WHERE purchase_id='purchase:race'",
                [&operation],
            )?,
            1
        );
        let changes = tx.total_changes();
        assert_eq!(
            delivery::verified_debit(&ledger, &tx, "purchase:race"),
            Err(FindingPoolLedgerError::TerminalConflict)
        );
        assert_eq!(tx.total_changes(), changes);
        assert_eq!(
            tx.execute(
                "UPDATE finding_pool_debits SET claimed_at_unix_ms='2000' \
                 WHERE purchase_id='purchase:race'",
                [],
            )?,
            1
        );
        let other = Keypair::from_seed(&[77; 32]).public_key();
        assert_eq!(
            tx.execute(
                "UPDATE finding_pool_ledger_metadata SET receipt_authority_id=?1 WHERE singleton=1",
                [other.id().to_hex()],
            )?,
            1
        );
        tx.commit()?;
    }
    // A late lookup must neither accept the recorded claim on the strength
    // of its operation ID nor reclaim a reservation already marked claimed.
    assert_eq!(ledger.advance_trusted_time_floor(4_000)?, 4_000);
    let before = debit_snapshot(&ledger)?;
    assert_eq!(before.claimed, 1);
    {
        let tx = ledger.transaction(&mut connection)?;
        let changes = tx.total_changes();
        assert_eq!(
            delivery::verified_debit(&ledger, &tx, "purchase:race"),
            Err(FindingPoolLedgerError::ReceiptAuthorityMismatch)
        );
        assert_eq!(tx.total_changes(), changes);
    }
    assert_eq!(
        ledger.list_claimed_admission_operations(None, 1)?,
        vec![operation]
    );
    assert_eq!(debit_snapshot(&ledger)?, before);
    Ok(())
}

#[test]
fn claim_clock_rechecks_another_writers_floor_at_the_deadline(
) -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("pool.sqlite3");
    let domain = "ledger:test-claim-clock";
    let claimant = open_qualified(&path, domain)?;
    seed_expired_siblings(&claimant)?;
    let competing = open_qualified(&path, domain)?;
    let sampled = claimant.advance_trusted_time_floor(1_000)?;
    let mut connection = claimant.connection()?;
    for floor in [2_999, 3_000, 3_001] {
        assert_eq!(competing.advance_trusted_time_floor(floor)?, floor);
        let before = debit_snapshot(&claimant)?;
        {
            let tx = claimant.transaction(&mut connection)?;
            let deadline = tx.query_row(
                "SELECT claim_deadline_unix_ms FROM finding_pool_debits WHERE purchase_id='purchase:race'",
                [],
                |row| row.get::<_, String>(0),
            )?.parse::<u64>()?;
            assert_eq!(deadline, 3_000);
            assert!(matches!(
                claim_time(&tx, 0, deadline),
                Err(FindingPoolLedgerError::Clock(ClockError::Unavailable))
            ));
            match claim_time(&tx, sampled, deadline)? {
                ClaimTime::Eligible(at) => assert_eq!((floor, at), (2_999, 2_999)),
                ClaimTime::Expired(at) => {
                    assert!(floor >= deadline);
                    assert_eq!(at, floor);
                }
            }
            // The newer caller sample also wins. Drop without applying a claim.
            assert!(matches!(
                claim_time(&tx, 4_000, deadline)?,
                ClaimTime::Expired(4_000)
            ));
        }
        assert_eq!(debit_snapshot(&claimant)?, before);
    }
    Ok(())
}

#[test]
fn expired_debit_checks_the_purchase_before_advancing_a_restart_durable_floor(
) -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("pool.sqlite3");
    let domain = "ledger:test-expiry-observation";
    let ledger = open_qualified(&path, domain)?;
    seed_expired_siblings(&ledger)?;
    let before = debit_snapshot(&ledger)?;
    assert!(ledger.observe_expired_debit("purchase:race", 10_000)?);
    assert!(ledger.observe_expired_debit("purchase:race", 0)?);
    assert_eq!(debit_snapshot(&ledger)?, before);
    assert_eq!(
        ledger.observe_expired_debit("purchase:new", 0),
        Err(FindingPoolLedgerError::Clock(ClockError::Unavailable))
    );
    assert_eq!(debit_snapshot(&ledger)?, before);
    assert!(!ledger.observe_expired_debit("purchase:new", 10_000)?);
    let advanced = debit_snapshot(&ledger)?;
    assert_eq!(advanced.floor, "10000");
    assert_eq!(advanced.reserved, before.reserved);
    assert_eq!(advanced.pending, before.pending);
    assert_eq!(advanced.receipts, before.receipts);
    assert!(!ledger.contains_purchase("purchase:new")?);
    drop(ledger);

    let reopened = open_qualified(&path, domain)?;
    assert!(!reopened.observe_expired_debit("purchase:new", 9_999)?);
    assert_eq!(reopened.advance_trusted_time_floor(9_999)?, 10_000);
    for (expiry, error) in [
        (10_000, FindingPoolLedgerError::AllocationNotLive),
        (
            10_001,
            FindingPoolLedgerError::Clock(ClockError::WallClockRegression),
        ),
    ] {
        let result = reopened.with_debit(
            &race_candidate("purchase:new"),
            || (9_999, expiry),
            &|_| Err(FindingPoolLedgerError::TerminalConflict),
            |_| Err(FindingPoolLedgerError::AmountExceeded),
        );
        assert_eq!(result, Err(error));
    }
    assert_eq!(debit_snapshot(&reopened)?, advanced);
    Ok(())
}

#[test]
fn fresh_debit_holds_the_writer_from_negative_lookup_until_reservation_rolls_back(
) -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("pool.sqlite3");
    let ledger = open_qualified(&path, "ledger:test-single-writer")?;
    seed_expired_siblings(&ledger)?;
    let contender = rusqlite::Connection::open(&path)?;
    contender.busy_timeout(Duration::ZERO)?;
    let require_writer = || {
        let error = contender
            .execute_batch("BEGIN IMMEDIATE")
            .test_expect_err("the first writer must still own the purchase boundary");
        assert_eq!(
            error.sqlite_error_code(),
            Some(rusqlite::ErrorCode::DatabaseBusy)
        );
    };
    let before = debit_snapshot(&ledger)?;
    let outcome = ledger.with_debit(
        &race_candidate("purchase:new"),
        || {
            require_writer();
            (2_000, 10_000)
        },
        &|_| Err(FindingPoolLedgerError::TerminalConflict),
        |tx| {
            require_writer();
            tx.execute("UPDATE finding_pool_allocations SET reserved_units = '90' WHERE allocation_id='allocation:race'", [])
                .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
            Err(FindingPoolLedgerError::AmountExceeded)
        },
    );
    assert_eq!(outcome, Err(FindingPoolLedgerError::AmountExceeded));
    contender.execute_batch("BEGIN IMMEDIATE; ROLLBACK")?;
    let after = debit_snapshot(&ledger)?;
    assert_eq!(after.floor, "2000");
    assert_eq!(after.reserved, before.reserved);
    assert_eq!(after.pending, before.pending);
    assert_eq!(after.receipts, before.receipts);
    assert_ne!(after.generation, before.generation);
    Ok(())
}

#[test]
fn failed_reservation_preserves_completed_cleanup_but_discards_all_new_changes(
) -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let ledger = open_qualified(
        directory.path().join("pool.sqlite3"),
        "ledger:test-savepoint",
    )?;
    seed_expired_siblings(&ledger)?;
    let mut connection = ledger.connection()?;
    let transaction = ledger.transaction(&mut connection)?;
    // Isolate the savepoint's rollback boundary from receipt signing. The
    // preceding changes stand in for one completed expiration batch.
    transaction.execute(
        "UPDATE finding_pool_debits SET state='released', reserved_after_units='10' \
         WHERE purchase_id='purchase:sibling'",
        [],
    )?;
    transaction.execute(
        "UPDATE finding_pool_allocations SET reserved_units='10' WHERE allocation_id='allocation:race'", [],
    )?;
    let outcome = finish_new_debit(transaction, true, |tx| {
        tx.execute(
            "UPDATE finding_pool_debits SET state='released' WHERE purchase_id='purchase:race'",
            [],
        )
        .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
        tx.execute(
            "UPDATE finding_pool_allocations SET reserved_units='0' WHERE allocation_id='allocation:race'", [],
        ).map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
        Err(FindingPoolLedgerError::Receipt(
            "reservation attestation refused".to_owned(),
        ))
    });
    assert!(matches!(outcome, Err(FindingPoolLedgerError::Receipt(_))));
    let after = debit_snapshot(&ledger)?;
    assert_eq!(after.reserved, "10");
    assert_eq!(after.pending, 1);
    assert_eq!(after.receipts, 0);
    let pending = connection.query_row(
        "SELECT purchase_id FROM finding_pool_debits WHERE state='reserved'",
        [],
        |row| row.get::<_, String>(0),
    )?;
    assert_eq!(pending, "purchase:race");
    Ok(())
}

#[test]
fn settlement_time_floor_is_monotonic_and_rolls_back_with_a_failed_mutation(
) -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let ledger = open_qualified(
        directory.path().join("pool.sqlite3"),
        "ledger:test-settlement-floor",
    )?;
    seed_expired_siblings(&ledger)?;
    assert_eq!(ledger.advance_trusted_time_floor(2_000)?, 2_000);
    let before = debit_snapshot(&ledger)?;
    let mut connection = ledger.connection()?;
    {
        let transaction = ledger.transaction(&mut connection)?;
        assert_eq!(advance_time_floor(&transaction, 1_999)?, (2_000, false));
        assert_eq!(advance_time_floor(&transaction, 3_000)?, (3_000, true));
        assert_eq!(advance_time_floor(&transaction, 2_500)?, (3_000, false));
        assert_eq!(
            advance_time_floor(&transaction, 0),
            Err(FindingPoolLedgerError::Clock(ClockError::Unavailable))
        );
        // No successful settlement, so even the advanced floor must roll back.
    }
    assert_eq!(debit_snapshot(&ledger)?, before);
    assert_eq!(ledger.advance_trusted_time_floor(3_000)?, 3_000);
    assert_eq!(debit_snapshot(&ledger)?.floor, "3000");
    Ok(())
}
