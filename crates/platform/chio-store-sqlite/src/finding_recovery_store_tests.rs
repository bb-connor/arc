use std::fs;

use tempfile::TempDir;

use super::*;
use crate::SqliteAuthorityStore;

const NOW: u64 = 1_750_000_000;

struct Fixture {
    _temp: TempDir,
    database: std::path::PathBuf,
    lock_root: std::path::PathBuf,
    authority: SqliteAuthorityStore,
    store: SqliteFindingRecoveryStore,
}

fn fixture() -> Fixture {
    let temp = tempfile::tempdir().expect("tempdir");
    secure(temp.path());
    let database = temp.path().join("authority.db");
    let lock_root = temp.path().join("locks");
    fs::create_dir(&lock_root).expect("lock root");
    secure(&lock_root);
    SqliteAuthorityStore::provision(&database, &lock_root).expect("provision");
    let authority = crate::test_authority::open_serving(&database, &lock_root).expect("open");
    let store = authority.finding_recovery_store();
    seed_settled_purchase(&store);
    Fixture {
        _temp: temp,
        database,
        lock_root,
        authority,
        store,
    }
}

fn secure(path: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).expect("secure permissions");
    }
}

fn hex(character: char) -> String {
    character.to_string().repeat(64)
}

fn seed_settled_purchase(store: &SqliteFindingRecoveryStore) {
    let mut connection = store.connection().expect("connection");
    let transaction = store.begin_write(&mut connection).expect("write");
    transaction
        .execute(
            r#"
            INSERT INTO purchase_reservations (
                reservation_id, purchase_intent_id,
                authoritative_payment_operation_id, payer_hex, agent_id,
                finding_id, listing_id, bid_envelope_sha256, ask_digest,
                admission_envelope_sha256, amount_units, currency, expires_at,
                state, created_at, updated_at
            ) VALUES (
                'reservation-recovery', 'intent-recovery', 'payment-recovery',
                ?1, 'agent-recovery', ?2, 'listing-recovery', ?3, ?4, ?5,
                10, 'USD', ?6, 'consumed', ?7, ?7
            )
            "#,
            rusqlite::params![
                hex('1'),
                hex('a'),
                hex('b'),
                hex('c'),
                hex('d'),
                i64::try_from(NOW + 3600).expect("expiry"),
                i64::try_from(NOW).expect("now"),
            ],
        )
        .expect("reservation");
    transaction
        .execute(
            r#"
            INSERT INTO purchase_records (
                purchase_key, reservation_id, record_json, record_sha256,
                delivery_receipt_id, recorded_at
            ) VALUES (?1, 'reservation-recovery', X'7B7D', ?2, 'receipt-original', ?3)
            "#,
            rusqlite::params![
                hex('e'),
                chio_core::sha256_hex(b"{}"),
                i64::try_from(NOW).expect("now"),
            ],
        )
        .expect("purchase record");
    store
        .serving_owner
        .append_finding_challenge_projection_if_changed(&transaction)
        .expect("authenticate settled purchase projection");
    store.commit(transaction).expect("commit");
    store.sync(&connection).expect("sync");
}

fn issuance(max_recoveries: u32) -> FindingRecoveryIssuanceInput<'static> {
    static SUBJECT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    FindingRecoveryIssuanceInput {
        recovery_id: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        finding_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        listing_id: "listing-recovery",
        original_capability_id: "capability-original",
        original_delivery_receipt_id: "receipt-original",
        purchase_key: "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
        original_subject_key_hex: SUBJECT.get_or_init(|| {
            chio_core::Keypair::from_seed(&[0x41; 32])
                .public_key()
                .to_text()
        }),
        max_recoveries,
        issued_at: NOW,
    }
}

fn malformed_subjects() -> Vec<String> {
    let valid = issuance(2).original_subject_key_hex;
    let mut short = valid.to_owned();
    short.pop();
    let mut wrong = vec![
        hex('1'),
        chio_core::Keypair::from_seed(&[0x41; 32])
            .public_key()
            .id()
            .to_hex(),
        short,
        format!("{valid}A"),
        format!("{valid}\0trailing"),
        valid.replacen("pk1.", "PK1.", 1),
        valid.replacen("pk1.", "pk2.", 1),
        valid.replacen("pk1.", "bad.=", 1),
    ];
    for replacement in ["=", "/", "+", ".", "\0", "é"] {
        let mut malformed = valid.to_owned();
        malformed.replace_range(4..5, replacement);
        wrong.push(malformed);
    }
    wrong
}

fn insert_raw_issuance(
    connection: &Connection,
    subject: impl rusqlite::ToSql,
) -> rusqlite::Result<usize> {
    let input = issuance(2);
    connection.execute(
        "INSERT INTO finding_recovery_issuances (
             recovery_id, finding_id, listing_id, original_capability_id,
             original_delivery_receipt_id, purchase_key, original_subject_key_hex,
             max_recoveries, issued_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            input.recovery_id,
            input.finding_id,
            input.listing_id,
            input.original_capability_id,
            input.original_delivery_receipt_id,
            input.purchase_key,
            subject,
            i64::from(input.max_recoveries),
            i64::try_from(input.issued_at)
                .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?,
        ],
    )
}

#[test]
fn recovery_subject_requires_full_canonical_public_key_on_issue_and_replay(
) -> Result<(), Box<dyn std::error::Error>> {
    let fixture = fixture();
    let input = issuance(2);
    assert_eq!(input.original_subject_key_hex.len(), PUBLIC_KEY_TEXT_LEN);
    for malformed in malformed_subjects() {
        let invalid = FindingRecoveryIssuanceInput {
            original_subject_key_hex: &malformed,
            ..input
        };
        assert!(matches!(
            fixture.store.issue(&invalid),
            Err(FindingRecoveryStoreError::Invariant(_))
        ));
    }
    assert!(fixture.store.get_issuance(input.recovery_id)?.is_none());
    assert_eq!(
        fixture.store.issue(&input)?,
        FindingRecoveryWriteOutcome::Inserted
    );
    let stored = fixture
        .store
        .get_issuance(input.recovery_id)?
        .ok_or("missing issuance")?;
    assert_eq!(
        stored.original_subject_key_hex,
        input.original_subject_key_hex
    );
    assert_eq!(
        PublicKey::from_text(&stored.original_subject_key_hex)?,
        chio_core::Keypair::from_seed(&[0x41; 32]).public_key()
    );

    let replacement = chio_core::Keypair::from_seed(&[0x42; 32])
        .public_key()
        .to_text();
    let changed = FindingRecoveryIssuanceInput {
        original_subject_key_hex: &replacement,
        ..input
    };
    assert!(matches!(
        fixture.store.issue(&changed),
        Err(FindingRecoveryStoreError::Conflict(_))
    ));
    assert_eq!(
        fixture.store.issue(&input)?,
        FindingRecoveryWriteOutcome::ExistingSame
    );
    Ok(())
}

#[test]
fn recovery_sql_rejects_malformed_subject_text_and_accepts_exact_width(
) -> Result<(), Box<dyn std::error::Error>> {
    let valid = issuance(2).original_subject_key_hex;
    for encoding in ["UTF-8", "UTF-16le", "UTF-16be"] {
        let db = Connection::open_in_memory()?;
        db.pragma_update(None, "encoding", encoding)?;
        db.execute_batch("PRAGMA foreign_keys = ON; CREATE TABLE purchase_records (purchase_key TEXT PRIMARY KEY);")?;
        db.execute(
            "INSERT INTO purchase_records VALUES (?1)",
            [issuance(2).purchase_key],
        )?;
        db.execute_batch(SCHEMA)?;
        for value in malformed_subjects()
            .into_iter()
            .map(rusqlite::types::Value::Text)
            .chain([
                rusqlite::types::Value::Blob(valid.as_bytes().to_vec()),
                rusqlite::types::Value::Integer(42),
            ])
        {
            assert!(
                matches!(
                    insert_raw_issuance(&db, value),
                    Err(rusqlite::Error::SqliteFailure(code, _))
                        if code.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_CHECK
                ),
                "unexpected admission for {encoding}"
            );
        }
        assert_eq!(insert_raw_issuance(&db, valid)?, 1);
        let stored: String = db.query_row(
            "SELECT original_subject_key_hex FROM finding_recovery_issuances",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(stored, valid);
    }
    Ok(())
}

#[test]
fn recovery_corrupt_subject_blocks_reads_replays_and_new_attempts(
) -> Result<(), Box<dyn std::error::Error>> {
    let fixture = fixture();
    let input = issuance(2);
    let lineage = FindingRecoveryReceiptLineageInput {
        recovery_receipt_id: "receipt-recovery-1",
        recovery_id: input.recovery_id,
        original_delivery_receipt_id: input.original_delivery_receipt_id,
        purchase_key: input.purchase_key,
        recorded_at: NOW + 1,
    };
    {
        let mut connection = fixture.store.connection()?;
        let tx = fixture.store.begin_write(&mut connection)?;
        // Inject one full-width, noncanonical value directly into the test
        // database. The retained quota and lineage predate this read.
        let malformed = input.original_subject_key_hex.replacen("pk1.", "PK1.", 1);
        tx.pragma_update(None, "ignore_check_constraints", true)?;
        insert_raw_issuance(&tx, &malformed)?;
        tx.pragma_update(None, "ignore_check_constraints", false)?;
        tx.execute(
            "INSERT INTO finding_recovery_attempts VALUES (?1, 'request-1', 1, ?2)",
            params![input.recovery_id, i64::try_from(NOW)?],
        )?;
        tx.execute(
            "INSERT INTO finding_recovery_receipt_lineage VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                lineage.recovery_receipt_id,
                input.recovery_id,
                input.original_delivery_receipt_id,
                input.purchase_key,
                i64::try_from(NOW + 1)?
            ],
        )?;
        fixture.store.commit(tx)?;
        fixture.store.sync(&connection)?;
    }

    assert!(matches!(
        fixture.store.get_issuance(input.recovery_id),
        Err(FindingRecoveryStoreError::Invariant(_))
    ));
    assert!(matches!(
        fixture.store.issue(&input),
        Err(FindingRecoveryStoreError::Invariant(_))
    ));
    for request in ["request-1", "request-2"] {
        assert!(matches!(
            fixture
                .store
                .reserve_attempt(input.recovery_id, request, 2, NOW + 2),
            Err(FindingRecoveryStoreError::Invariant(_))
        ));
    }
    assert!(matches!(
        fixture
            .store
            .get_receipt_lineage(lineage.recovery_receipt_id),
        Err(FindingRecoveryStoreError::Invariant(_))
    ));
    assert!(matches!(
        fixture.store.record_receipt_lineage(&lineage),
        Err(FindingRecoveryStoreError::Invariant(_))
    ));
    let mut connection = fixture.store.connection()?;
    let tx = fixture.store.begin_read(&mut connection)?;
    let attempts: i64 = tx.query_row(
        "SELECT count(*) FROM finding_recovery_attempts",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(attempts, 1);
    Ok(())
}

#[test]
fn recovery_legacy_key_catalog_refuses_open_without_migration(
) -> Result<(), Box<dyn std::error::Error>> {
    let Fixture {
        _temp,
        database,
        lock_root,
        authority,
        store,
    } = fixture();
    drop(store);
    drop(authority);

    // Construct the previous table layout only in this disposable fixture.
    let current = crate::text_bounds_tests::column_definition(SCHEMA, "original_subject_key_hex")
        .ok_or("missing subject column")?;
    let legacy = SCHEMA.replacen(
        current.as_str(),
        "original_subject_key_hex TEXT NOT NULL CHECK (
            typeof(original_subject_key_hex) = 'text'
            AND length(original_subject_key_hex) = 64
            AND instr(original_subject_key_hex, char(0)) = 0
            AND octet_length(original_subject_key_hex) <= 256
            AND original_subject_key_hex NOT GLOB '*[^0-9a-f]*'
        )",
        1,
    );
    assert_ne!(legacy, SCHEMA);
    let before = {
        let mut db = Connection::open(&database)?;
        let tx = db.transaction()?;
        tx.execute_batch("DROP TABLE finding_recovery_issuances;")?;
        tx.execute_batch(&legacy)?;
        insert_raw_issuance(&tx, hex('1'))?;
        tx.commit()?;
        db.query_row(
            "SELECT sql FROM sqlite_schema WHERE name = 'finding_recovery_issuances'",
            [],
            |row| row.get::<_, String>(0),
        )?
    };

    assert!(matches!(
        crate::test_authority::open_serving(&database, &lock_root),
        Err(crate::SqliteServingOwnerError::Schema(
            crate::SchemaVersionError::CatalogMismatch
        ))
    ));
    let db = Connection::open_with_flags(&database, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let after: String = db.query_row(
        "SELECT sql FROM sqlite_schema WHERE name = 'finding_recovery_issuances'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(after, before);
    let preserved: String = db.query_row(
        "SELECT original_subject_key_hex FROM finding_recovery_issuances",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(preserved, hex('1'));
    Ok(())
}

#[test]
fn issuance_is_deterministic_and_conflicting_remint_rejects() {
    let fixture = fixture();
    assert_eq!(
        fixture.store.issue(&issuance(2)).expect("issue"),
        FindingRecoveryWriteOutcome::Inserted
    );
    assert_eq!(
        fixture.store.issue(&issuance(2)).expect("reissue"),
        FindingRecoveryWriteOutcome::ExistingSame
    );
    assert!(matches!(
        fixture.store.issue(&issuance(3)),
        Err(FindingRecoveryStoreError::Conflict(_))
    ));
}

#[test]
fn remint_and_restart_share_one_nonresettable_quota() {
    let fixture = fixture();
    fixture.store.issue(&issuance(2)).expect("issue");
    assert_eq!(
        fixture
            .store
            .reserve_attempt(issuance(2).recovery_id, "request-1", 2, NOW + 1)
            .expect("attempt 1"),
        1
    );
    fixture.store.issue(&issuance(2)).expect("same remint");
    assert_eq!(
        fixture
            .store
            .reserve_attempt(issuance(2).recovery_id, "request-2", 2, NOW + 2)
            .expect("attempt 2"),
        2
    );
    assert_eq!(
        fixture
            .store
            .reserve_attempt(issuance(2).recovery_id, "request-1", 2, NOW + 3)
            .expect("idempotent replay"),
        1
    );
    assert!(matches!(
        fixture
            .store
            .reserve_attempt(issuance(2).recovery_id, "request-3", 2, NOW + 3),
        Err(FindingRecoveryStoreError::QuotaExhausted)
    ));

    let Fixture {
        _temp,
        database,
        lock_root,
        authority,
        store,
    } = fixture;
    drop(store);
    drop(authority);
    let authority = crate::test_authority::open_serving(&database, &lock_root).expect("restart");
    let restarted = authority.finding_recovery_store();
    assert!(matches!(
        restarted.reserve_attempt(issuance(2).recovery_id, "request-3", 2, NOW + 4),
        Err(FindingRecoveryStoreError::QuotaExhausted)
    ));
    drop(_temp);
}

#[test]
fn concurrent_attempts_cannot_overdraw_shared_quota() {
    let fixture = fixture();
    fixture.store.issue(&issuance(1)).expect("issue");
    let first = fixture.store.clone();
    let second = fixture.store.clone();
    let results = std::thread::scope(|scope| {
        let first = scope.spawn(move || {
            first.reserve_attempt(issuance(1).recovery_id, "request-concurrent-a", 1, NOW + 1)
        });
        let second = scope.spawn(move || {
            second.reserve_attempt(issuance(1).recovery_id, "request-concurrent-b", 1, NOW + 1)
        });
        [
            first.join().expect("first thread"),
            second.join().expect("second thread"),
        ]
    });
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|result| matches!(result, Err(FindingRecoveryStoreError::QuotaExhausted)))
            .count(),
        1
    );
}

#[test]
fn receipt_lineage_is_idempotent_and_substitution_resistant() {
    let fixture = fixture();
    fixture.store.issue(&issuance(2)).expect("issue");
    let lineage = FindingRecoveryReceiptLineageInput {
        recovery_receipt_id: "receipt-recovery-1",
        recovery_id: issuance(2).recovery_id,
        original_delivery_receipt_id: "receipt-original",
        purchase_key: issuance(2).purchase_key,
        recorded_at: NOW + 1,
    };
    assert_eq!(
        fixture
            .store
            .record_receipt_lineage(&lineage)
            .expect("record"),
        FindingRecoveryWriteOutcome::Inserted
    );
    assert_eq!(
        fixture
            .store
            .record_receipt_lineage(&lineage)
            .expect("replay"),
        FindingRecoveryWriteOutcome::ExistingSame
    );
    let substituted_purchase_key = hex('9');
    let substituted = FindingRecoveryReceiptLineageInput {
        purchase_key: &substituted_purchase_key,
        ..lineage
    };
    assert!(matches!(
        fixture.store.record_receipt_lineage(&substituted),
        Err(FindingRecoveryStoreError::Conflict(_))
    ));
    let stored = fixture
        .store
        .get_receipt_lineage("receipt-recovery-1")
        .expect("read")
        .expect("lineage");
    assert_eq!(stored.original_delivery_receipt_id, "receipt-original");
}

#[path = "finding_recovery_store_tests/connection_recovery.rs"]
#[cfg(unix)]
mod connection_recovery;
