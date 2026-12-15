use super::test_support::TestAuthorityHost;
use super::*;
use chio_security_types::clock::{Clock, FixedClock};
use chio_security_types::schema::SchemaRefusal;
use std::collections::BTreeSet;
use std::sync::{Arc, Barrier, Mutex};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const NOW: u64 = 100;

fn provision(
    path: &Path,
    clock: Arc<dyn Clock>,
    host: &TestAuthorityHost,
) -> Result<SqliteCapabilityAuthority, AuthorityStoreError> {
    SqliteCapabilityAuthority::provision(
        path,
        clock,
        AuthorityEnvelopeClockPolicy::default(),
        host.enrollment(),
        Some(host.signers()),
    )
}

fn reopen(
    path: &Path,
    host: &TestAuthorityHost,
) -> Result<SqliteCapabilityAuthority, AuthorityStoreError> {
    SqliteCapabilityAuthority::open_issuer(
        path,
        Arc::new(FixedClock::new(NOW)),
        AuthorityEnvelopeClockPolicy::default(),
        host.enrollment(),
        host.signers(),
    )
}

// Inspect the actual stored identity and history even when a public read
// deliberately refuses a changed catalog or an unavailable clock.
fn check_persisted(connection: &Connection, expected: &AuthoritySnapshot) -> TestResult {
    let columns = |table: &str| -> rusqlite::Result<Vec<String>> {
        let mut statement =
            connection.prepare("SELECT name FROM pragma_table_xinfo(?1) ORDER BY cid")?;
        let rows = statement.query_map([table], |row| row.get(0))?;
        rows.collect()
    };
    assert_eq!(
        columns("authority_state")?,
        [
            "singleton_id",
            "signer_key_id",
            "generation",
            "rotated_at",
            "observed_ms"
        ]
    );
    assert_eq!(
        columns("authority_trusted_keys")?,
        ["key_id", "generation", "activated_at", "lifecycle_json"]
    );
    assert_eq!(
        columns("authority_replication")?,
        [
            "singleton_id",
            "anchor_json",
            "head_commitment",
            "chain_json",
            "latest_envelope_json",
            "observed_ms"
        ]
    );
    let stored: String = connection.query_row(
        "SELECT signer_key_id FROM authority_state WHERE singleton_id = 1",
        [],
        |row| row.get(0),
    )?;
    assert!(stored == expected.key_id.to_hex());
    assert_eq!(&replication::read_snapshot(connection)?, expected);
    Ok(())
}

fn replication_record(
    connection: &Connection,
) -> rusqlite::Result<(String, String, String, Option<String>, i64)> {
    connection.query_row(
        "SELECT anchor_json, head_commitment, chain_json, latest_envelope_json, observed_ms
         FROM authority_replication WHERE singleton_id = 1",
        [],
        |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        },
    )
}

#[test]
fn authority_storage_outside_schema_v1_is_refused_without_writes() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let path = directory.path().join("unstamped.db");
    let host = TestAuthorityHost::new(11, NOW)?;
    let connection = Connection::open(&path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    }
    connection.execute_batch(
        "CREATE TABLE authority_state (
            singleton_id INTEGER PRIMARY KEY, seed_hex TEXT NOT NULL,
            generation INTEGER NOT NULL, rotated_at INTEGER NOT NULL
        );",
    )?;
    connection.execute(
        "INSERT INTO authority_state VALUES (1, ?1, 1, 100)",
        ["ab".repeat(32)],
    )?;
    assert!(matches!(
        SqliteCapabilityAuthority::open_with_clock(
            &path,
            Arc::new(FixedClock::new(NOW)),
            host.observer()
        ),
        Err(AuthorityStoreError::Schema(
            SchemaRefusal::ForeignDatabase {
                found: 0,
                expected: crate::schema_version::CHIO_SQLITE_APPLICATION_ID
            }
        ))
    ));
    let trusted_keys: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name = 'authority_trusted_keys')",
        [],
        |row| row.get(0),
    )?;
    assert!(!trusted_keys, "a refused open must not provision tables");
    let unchanged: bool = connection.query_row(
        "SELECT seed_hex = ?1 AND generation = 1 AND rotated_at = 100
         FROM authority_state WHERE singleton_id = 1",
        ["ab".repeat(32)],
        |row| row.get(0),
    )?;
    assert!(unchanged);

    let path = directory.path().join("stamped.db");
    drop(provision(&path, Arc::new(FixedClock::new(NOW)), &host)?);
    let connection = Connection::open(&path)?;
    connection.execute_batch("PRAGMA ignore_check_constraints = ON;")?;
    connection.execute(
        "UPDATE chio_store_schema_versions SET version = 2 WHERE store_key = ?1",
        [AUTHORITY_STORE_SCHEMA_KEY],
    )?;
    assert!(matches!(
        SqliteCapabilityAuthority::open_with_clock(
            &path,
            Arc::new(FixedClock::new(NOW)),
            host.observer()
        ),
        Err(AuthorityStoreError::Schema(SchemaRefusal::StaleSchema {
            found: 2,
            current: 1
        }))
    ));
    connection.execute_batch("PRAGMA ignore_check_constraints = OFF;")?;
    connection.execute(
        "DELETE FROM chio_store_schema_versions WHERE store_key = ?1",
        [AUTHORITY_STORE_SCHEMA_KEY],
    )?;
    assert!(matches!(
        SqliteCapabilityAuthority::open_with_clock(&path, Arc::new(FixedClock::new(NOW)), host.observer()),
        Err(AuthorityStoreError::Schema(SchemaRefusal::MissingSchema { store_key }))
            if store_key == "authority"
    ));
    Ok(())
}

#[test]
fn rotation_rolls_back_seed_head_and_history_when_trust_insert_fails() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let path = directory.path().join("authority.db");
    let host = TestAuthorityHost::new(12, NOW)?;
    let authority = provision(&path, Arc::new(FixedClock::new(NOW)), &host)?;
    let before = host.enrollment().anchor().snapshot.clone();
    assert_eq!(authority.snapshot()?, before);
    let connection = Connection::open(&path)?;
    let initial_log = replication_record(&connection)?;
    check_persisted(&connection, &before)?;
    connection.execute_batch(
        "CREATE TRIGGER fail_trust BEFORE INSERT ON authority_trusted_keys
        BEGIN SELECT RAISE(ABORT, 'injected trust write failure'); END;",
    )?;
    assert!(matches!(
        authority.rotate(host.successor()?),
        Err(AuthorityStoreError::Schema(SchemaRefusal::CatalogMismatch))
    ));
    check_persisted(&connection, &before)?;
    assert!(replication_record(&connection)? == initial_log);
    connection.execute_batch("DROP TRIGGER fail_trust")?;

    // Fire only once the transition and the prior lifecycle change are visible
    // in the writer's transaction. A failure before either write must fail the test.
    let successor = host.successor()?;
    let planned_id = successor.key_id();
    let result = test_fault::during(
        "CREATE TEMP TRIGGER fail_trust BEFORE INSERT ON main.authority_trusted_keys
         WHEN NEW.generation = 2
          AND (SELECT json_array_length(chain_json) FROM authority_replication) = 1
          AND (SELECT json_extract(lifecycle_json, '$.state') FROM authority_trusted_keys
               WHERE generation = 1) = 'verificationOnly'
         BEGIN SELECT RAISE(ABORT, 'injected trust write failure'); END;",
        || authority.rotate(successor),
    );
    assert!(
        matches!(result, Err(AuthorityStoreError::Sqlite(rusqlite::Error::SqliteFailure(error, Some(message))))
        if error.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_TRIGGER && message == "injected trust write failure")
    );
    check_persisted(&connection, &before)?;
    assert!(replication_record(&connection)? == initial_log);
    assert_eq!(authority.snapshot()?, before);
    assert_eq!(authority.authority_key_id()?, before.key_id);
    authority.select_signer()?.require_current(&before)?;
    let rotated = authority.rotate(host.successor()?)?;
    assert_eq!(rotated.generation, before.generation + 1);
    assert_eq!(rotated.public_key.id(), planned_id);
    host.activate_successor(&rotated)?;
    drop(authority);
    assert_eq!(reopen(&path, &host)?.status()?, rotated);
    check_persisted(&connection, &rotated.issuer_state)
}

#[test]
fn concurrent_rotations_allocate_unique_generations_and_keep_all_keys() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let path = directory.path().join("authority.db");
    let host = Arc::new(TestAuthorityHost::new(13, NOW)?);
    let authority = provision(&path, Arc::new(FixedClock::new(NOW)), &host)?;
    let handles = (0..8)
        .map(|_| reopen(&path, &host))
        .collect::<Result<Vec<_>, _>>()?;
    let barrier = Arc::new(Barrier::new(9));
    // The host permits one pending successor. Each worker must finish activation
    // before another may acquire the next installation.
    let publication = Arc::new(Mutex::new(()));
    let mut threads = Vec::new();
    for handle in handles {
        let start = Arc::clone(&barrier);
        let owner = Arc::clone(&host);
        let publication = Arc::clone(&publication);
        threads.push(std::thread::spawn(move || {
            start.wait();
            let _guard = publication
                .lock()
                .map_err(|_| AuthorityStoreError::Fence("publication lock poisoned".into()))?;
            let status = handle.rotate(owner.successor()?)?;
            owner.activate_successor(&status)?;
            Ok::<_, AuthorityStoreError>(status)
        }));
    }
    barrier.wait();
    let mut generations = BTreeSet::new();
    let mut keys = BTreeSet::new();
    let mut committed = Vec::new();
    for thread in threads {
        let status = thread.join().map_err(|_| "rotation thread panicked")??;
        assert!(generations.insert(status.generation));
        assert!(keys.insert(status.public_key.id()));
        committed.push((status.generation, status.public_key.id()));
    }
    assert_eq!(generations, (2..=9).collect());
    assert_eq!(keys.len(), 8);
    let snapshot = authority.snapshot()?;
    assert_eq!(snapshot.generation, 9);
    assert_eq!(snapshot.trusted_keys.len(), 9);
    assert!(committed.iter().all(|&(generation, id)| snapshot
        .trusted_keys
        .iter()
        .any(|row| row.generation == generation && row.key_id == id)));
    assert_eq!(reopen(&path, &host)?.snapshot()?, snapshot);
    check_persisted(&Connection::open(&path)?, &snapshot)
}

#[test]
fn competing_successors_cannot_replace_the_same_generation() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let path = directory.path().join("authority.db");
    let first = TestAuthorityHost::new(14, NOW)?;
    let second = TestAuthorityHost::new(14, NOW)?;
    let a = provision(&path, Arc::new(FixedClock::new(NOW)), &first)?;
    let b = reopen(&path, &second)?;
    let next_a = first.successor()?;
    let next_b = second.alternate_successor()?;
    assert_ne!(next_a.key_id(), next_b.key_id());
    let start = Arc::new(Barrier::new(3));
    let mut workers = Vec::new();
    for (host, handle, next) in [(first, a, next_a), (second, b, next_b)] {
        let start = Arc::clone(&start);
        workers.push(std::thread::spawn(move || {
            let planned = next.key_id();
            start.wait();
            (host, planned, handle.rotate(next))
        }));
    }
    start.wait();
    let mut winner = None;
    let mut rejected = None;
    for worker in workers {
        let (host, planned, result) = worker.join().map_err(|_| "competing rotation panicked")?;
        match result {
            Ok(status) => {
                assert_eq!(status.generation, 2);
                assert_eq!(status.public_key.id(), planned);
                host.activate_successor(&status)?;
                assert!(winner.replace((host, status)).is_none());
            }
            Err(AuthorityStoreError::Fence(message)) => {
                assert_eq!(
                    message,
                    "authority signing head differs from verified state"
                );
                assert!(rejected.replace(planned).is_none());
            }
            Err(error) => return Err(error.into()),
        }
    }
    let (host, committed) = winner.ok_or("missing successful rotation")?;
    let stale = rejected.ok_or("missing stale rejection")?;
    let snapshot = reopen(&path, &host)?.snapshot()?;
    assert_eq!(snapshot, committed.issuer_state);
    assert_eq!(snapshot.trusted_keys.len(), 2);
    assert!(snapshot.trusted_keys.iter().all(|key| key.key_id != stale));
    Ok(())
}

#[test]
fn generation_exhaustion_does_not_rotate_or_lose_the_signing_seed() -> TestResult {
    use chio_kernel::authority::lifecycle::{apply_lifecycle_change, AuthorityLifecycleChange};

    let directory = chio_test_support::private_tempdir()?;
    let path = directory.path().join("authority.db");
    let host = TestAuthorityHost::new(15, NOW)?;
    let authority = provision(&path, Arc::new(FixedClock::new(NOW)), &host)?;
    let enrolled = host.enrollment().anchor().snapshot.clone();
    assert_eq!(authority.snapshot()?, enrolled);
    let connection = Connection::open(&path)?;
    let initial_log = replication_record(&connection)?;
    connection.execute("UPDATE authority_state SET generation = ?1", [i64::MAX])?;
    connection.execute(
        "UPDATE authority_trusted_keys SET generation = ?1",
        [i64::MAX],
    )?;

    // The lifecycle rule must refuse the next generation even for a
    // structurally valid predecessor at the SQLite integer boundary.
    let before = replication::read_snapshot(&connection)?;
    assert_eq!(before.generation, i64::MAX.unsigned_abs());
    chio_kernel::authority::replication::validate_state(&before)?;
    let successor = host.successor()?;
    let change = AuthorityLifecycleChange::Rotate { verify_until: NOW };
    assert!(matches!(
        apply_lifecycle_change(&before, &change, successor.key_id(), NOW),
        Err(AuthorityStoreError::Fence(message)) if message == "invalid authority state bounds"
    ));
    // Directly rewriting two counters cannot advance the enrolled chain.
    assert!(matches!(
        authority.rotate(successor),
        Err(AuthorityStoreError::Fence(message))
            if message == "local authority differs from authenticated history"
    ));
    check_persisted(&connection, &before)?;
    assert!(replication_record(&connection)? == initial_log);
    authority.select_signer()?.require_current(&enrolled)?;
    Ok(())
}

#[test]
fn failed_snapshot_head_write_rolls_back_already_inserted_history() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let host = TestAuthorityHost::new(16, NOW)?;
    let clock = Arc::new(FixedClock::new(NOW));
    let source = provision(&directory.path().join("source.db"), clock.clone(), &host)?;
    let path = directory.path().join("follower.db");
    let authority = SqliteCapabilityAuthority::provision(
        &path,
        clock,
        AuthorityEnvelopeClockPolicy::default(),
        host.observer(),
        None,
    )?;
    let before = host.enrollment().anchor().snapshot.clone();
    assert_eq!(authority.snapshot()?, before);
    let rotated = source.rotate(host.successor()?)?;
    host.activate_successor(&rotated)?;
    let snapshot = source.signed_snapshot()?;
    let connection = Connection::open(&path)?;
    let initial_log = replication_record(&connection)?;
    connection.execute_batch("CREATE TRIGGER fail_head BEFORE UPDATE ON authority_state BEGIN SELECT RAISE(ABORT, 'injected head write failure'); END;")?;
    assert!(matches!(
        authority.apply_signed_snapshot(&snapshot),
        Err(AuthorityStoreError::Schema(SchemaRefusal::CatalogMismatch))
    ));
    check_persisted(&connection, &before)?;
    assert!(replication_record(&connection)? == initial_log);
    connection.execute_batch("DROP TRIGGER fail_head")?;

    let result = test_fault::during(
        "CREATE TEMP TRIGGER fail_head BEFORE UPDATE OF signer_key_id ON main.authority_state
         WHEN NEW.generation = 2 AND EXISTS (
             SELECT 1 FROM authority_trusted_keys
             WHERE key_id = NEW.signer_key_id AND generation = NEW.generation)
         BEGIN SELECT RAISE(ABORT, 'injected head write failure'); END;",
        || authority.apply_signed_snapshot(&snapshot),
    );
    assert!(matches!(
        result,
        Err(AuthorityStoreError::Sqlite(rusqlite::Error::SqliteFailure(error, Some(message))))
            if error.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_TRIGGER
                && message == "injected head write failure"
    ));
    check_persisted(&connection, &before)?;
    assert!(replication_record(&connection)? == initial_log);
    assert_eq!(authority.snapshot()?, before);
    assert!(authority.apply_signed_snapshot(&snapshot)?);
    assert_eq!(authority.snapshot()?, source.snapshot()?);
    check_persisted(&connection, &rotated.issuer_state)?;
    assert!(matches!(
        authority.select_signer(),
        Err(AuthorityStoreError::Fence(message)) if message == "authority is verification only"
    ));
    Ok(())
}

#[test]
fn paired_status_rolls_back_the_clock_write_when_the_fence_changes() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let path = directory.path().join("authority.db");
    let host = TestAuthorityHost::new(23, NOW)?;
    let _initial_time = chio_test_support::clock::scope_unix_secs(NOW);
    let authority = provision(&path, chio_test_support::clock::clock(), &host)?;
    let connection = Connection::open(&path)?;
    let before = authority.status_and_cluster_fence()?;
    let floor = lifecycle::persisted_time_floor(&connection)?;
    assert_eq!(floor, (NOW * 1000, NOW));
    assert_eq!(before.0.issuer_state, host.enrollment().anchor().snapshot);

    // A split status commit would durably publish the corrupt fence before
    // the second read notices it. The failing read must roll back both writes.
    let _advanced_time = chio_test_support::clock::scope_unix_secs(NOW + 1);
    let result = test_fault::during(
        "CREATE TEMP TRIGGER corrupt_fence AFTER UPDATE OF observed_ms ON main.authority_state
         BEGIN UPDATE authority_cluster_fence SET election_term = -1 WHERE singleton_id = 1; END;",
        || authority.status_and_cluster_fence(),
    );
    assert!(matches!(
        result, Err(AuthorityStoreError::Fence(message))
        if message == "persisted authority election term must be nonnegative"
    ));
    assert_eq!(lifecycle::persisted_time_floor(&connection)?, floor);
    assert_eq!(authority.cluster_fence()?, before.1);
    assert_eq!(authority.status_and_cluster_fence()?, before);
    assert_eq!(
        lifecycle::persisted_time_floor(&connection)?,
        ((NOW + 1) * 1000, NOW)
    );
    Ok(())
}

#[test]
fn paired_status_requires_the_current_owner_and_exposes_a_stale_fence() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let path = directory.path().join("authority.db");
    // The cluster fence must name the election both signing heads carry.
    let election = std::num::NonZeroU64::new(7).map(|term| ("https://node-b", term));
    let host = TestAuthorityHost::with_elections(24, NOW, election, election)?;
    let authority = provision(&path, Arc::new(FixedClock::new(NOW)), &host)?;
    assert!(authority.seed_cluster_fence(Some("https://node-b"), 7)?);
    let (previous, fence) = authority.status_and_cluster_fence()?;
    assert!(fence.matches_head(&previous.issuer_state));
    assert_eq!(fence.election_term, 7);

    let rotated = authority.rotate(host.successor()?)?;
    assert!(matches!(
        authority.status_and_cluster_fence(),
        Err(AuthorityStoreError::Fence(message))
        if message == "authority signing head differs from verified state"
    ));
    host.activate_successor(&rotated)?;
    let (current, recovered) = authority.status_and_cluster_fence()?;
    assert_eq!(current, rotated);
    assert_eq!(current, authority.status()?);
    assert_eq!(recovered, fence);
    assert!(recovered.stale(&current.issuer_state));

    let observer = SqliteCapabilityAuthority::open_with_clock(
        &path,
        Arc::new(FixedClock::new(NOW)),
        host.observer(),
    )?;
    assert_eq!(observer.status_and_cluster_fence()?, (current, recovered));
    Ok(())
}

#[test]
fn same_term_competing_leaders_have_exactly_one_winner() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let path = directory.path().join("authority.db");
    let host = TestAuthorityHost::new(17, NOW)?;
    let authority = provision(&path, Arc::new(FixedClock::new(NOW)), &host)?;
    let handles = (0..8)
        .map(|_| reopen(&path, &host))
        .collect::<Result<Vec<_>, _>>()?;
    let barrier = Arc::new(Barrier::new(9));
    let mut threads = Vec::new();
    for (index, handle) in handles.into_iter().enumerate() {
        let start = Arc::clone(&barrier);
        threads.push(std::thread::spawn(move || {
            let leader = format!("https://leader-{index}");
            start.wait();
            let result = handle.enforce_cluster_fence(&leader, 7);
            (leader, result)
        }));
    }
    barrier.wait();
    let mut winners = Vec::new();
    for thread in threads {
        let (leader, result) = thread.join().map_err(|_| "fence thread panicked")?;
        match result {
            Ok(()) => winners.push(leader),
            Err(AuthorityStoreError::Fence(message)) => {
                assert!(message.contains("already fenced to leader"))
            }
            Err(error) => return Err(error.into()),
        }
    }
    assert_eq!(winners.len(), 1);
    let fence = authority.cluster_fence()?;
    assert_eq!(fence.election_term, 7);
    assert_eq!(fence.leader_url.as_ref(), winners.first());
    authority.enforce_cluster_fence(&winners[0], 7)?;
    assert!(
        matches!(authority.seed_cluster_fence(Some("https://overflow"), u64::MAX),
        Err(AuthorityStoreError::Fence(message)) if message == "authority election term exceeds SQLite INTEGER range")
    );
    assert!(
        matches!(authority.enforce_cluster_fence("https://overflow", u64::MAX),
        Err(AuthorityStoreError::Fence(message)) if message == "authority election term exceeds SQLite INTEGER range")
    );
    assert_eq!(authority.cluster_fence()?, fence);
    Ok(())
}

#[test]
fn negative_persisted_metadata_is_refused_instead_of_clamped() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let path = directory.path().join("authority.db");
    let host = TestAuthorityHost::new(18, NOW)?;
    let authority = provision(&path, Arc::new(FixedClock::new(NOW)), &host)?;
    let connection = Connection::open(&path)?;
    // Bypass only the fixture writer's CHECK constraints to exercise the reader.
    connection.execute_batch("PRAGMA ignore_check_constraints = ON;")?;
    for (table, field) in [
        ("authority_state", "generation"),
        ("authority_state", "rotated_at"),
        ("authority_trusted_keys", "generation"),
        ("authority_trusted_keys", "activated_at"),
        ("authority_cluster_fence", "election_term"),
        ("authority_cluster_fence", "updated_at"),
        ("authority_cluster_fence", "authority_generation"),
        ("authority_cluster_fence", "authority_rotated_at"),
    ] {
        let previous: i64 =
            connection.query_row(&format!("SELECT {field} FROM {table}"), [], |row| {
                row.get(0)
            })?;
        connection.execute(&format!("UPDATE {table} SET {field} = -1"), [])?;
        let result = if table == "authority_cluster_fence" {
            authority.cluster_fence().map(|_| ())
        } else {
            authority.status().map(|_| ())
        };
        assert!(
            matches!(result, Err(AuthorityStoreError::Fence(message)) if message.contains("must be nonnegative")),
            "{table}.{field}"
        );
        connection.execute(&format!("UPDATE {table} SET {field} = ?1"), [previous])?;
    }
    connection.execute_batch("PRAGMA ignore_check_constraints = OFF;")?;
    let status = authority.status()?;
    assert_eq!(authority.authority_key_id()?, status.public_key.id());
    authority
        .select_signer()?
        .require_current(&status.issuer_state)?;
    Ok(())
}

#[test]
fn capability_issuance_refuses_overflowing_expiry() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let path = directory.path().join("authority.db");
    let host = TestAuthorityHost::new(19, NOW)?;
    let authority = provision(&path, Arc::new(FixedClock::new(NOW)), &host)?;
    let before = host.enrollment().anchor().snapshot.clone();
    assert_eq!(authority.snapshot()?, before);
    let subject = chio_core::crypto::Keypair::from_seed(&[0xa5; 32]).public_key();
    let expected =
        AuthorityStoreError::Fence("capability expiry overflows the timestamp domain".into())
            .to_string();
    assert!(
        matches!(authority.issue_capability(&subject, ChioScope::default(), u64::MAX),
        Err(KernelError::CapabilityIssuanceFailed(message)) if message == expected)
    );
    assert_eq!(authority.snapshot()?, before);
    check_persisted(&Connection::open(&path)?, &before)?;
    authority.select_signer()?.require_current(&before)?;
    Ok(())
}

#[test]
fn injected_clock_failure_preserves_authority_and_cluster_fence() -> TestResult {
    use chio_security_types::clock::{ClockError, ClockReading};
    use std::sync::atomic::{AtomicBool, Ordering};
    struct ControlledClock(AtomicBool);
    impl Clock for ControlledClock {
        fn read(&self) -> Result<ClockReading, ClockError> {
            if self.0.load(Ordering::SeqCst) {
                Err(ClockError::Unavailable)
            } else {
                FixedClock::new(1_000).read()
            }
        }
    }
    let root = chio_test_support::private_tempdir()?;
    let clock = Arc::new(ControlledClock(AtomicBool::new(false)));
    let path = root.path().join("clock.db");
    let host = TestAuthorityHost::new(20, NOW)?;
    let authority = provision(&path, clock.clone(), &host)?;
    let before = host.enrollment().anchor().snapshot.clone();
    assert_eq!(authority.snapshot()?, before);
    let fence = authority.cluster_fence()?;
    clock.0.store(true, Ordering::SeqCst);
    assert!(matches!(
        authority.rotate(host.successor()?),
        Err(AuthorityStoreError::Clock(ClockError::Unavailable))
    ));
    assert!(matches!(
        authority.enforce_cluster_fence("leader", 1),
        Err(AuthorityStoreError::Clock(ClockError::Unavailable))
    ));
    assert!(matches!(
        authority.snapshot(),
        Err(AuthorityStoreError::Clock(ClockError::Unavailable))
    ));
    assert!(matches!(
        authority.status_and_cluster_fence(),
        Err(AuthorityStoreError::Clock(ClockError::Unavailable))
    ));
    check_persisted(&Connection::open(&path)?, &before)?;
    assert_eq!(authority.cluster_fence()?, fence);
    clock.0.store(false, Ordering::SeqCst);
    assert_eq!(authority.snapshot()?, before);
    let rotated = authority.rotate(host.successor()?)?;
    assert_eq!(rotated.generation, before.generation + 1);
    host.activate_successor(&rotated)?;
    assert_eq!(authority.status()?, rotated);
    Ok(())
}

#[test]
fn authority_identity_refuses_when_status_cannot_be_read() -> TestResult {
    use chio_security_types::clock::{ClockError, ClockReading};
    use std::sync::atomic::{AtomicBool, Ordering};
    struct ControlledClock(AtomicBool);
    impl Clock for ControlledClock {
        fn read(&self) -> Result<ClockReading, ClockError> {
            if self.0.load(Ordering::SeqCst) {
                Err(ClockError::Unavailable)
            } else {
                FixedClock::new(1_000).read()
            }
        }
    }
    let root = chio_test_support::private_tempdir()?;
    let clock = Arc::new(ControlledClock(AtomicBool::new(false)));
    let host = TestAuthorityHost::new(21, NOW)?;
    let authority = provision(&root.path().join("identity.db"), clock.clone(), &host)?;
    let expected_id = host.enrollment().anchor().snapshot.key_id;
    assert_eq!(authority.authority_key_id()?, expected_id);
    assert_eq!(authority.trusted_key_ids(), vec![expected_id]);
    clock.0.store(true, Ordering::SeqCst);
    let expected = AuthorityStoreError::Clock(ClockError::Unavailable).to_string();
    assert!(matches!(
        authority.authority_key_id(),
        Err(KernelError::CapabilityIssuanceFailed(message)) if message == expected
    ));
    assert!(authority.trusted_key_ids().is_empty());
    Ok(())
}

#[test]
fn authority_missing_required_state_has_distinct_typed_refusals() -> TestResult {
    for table in [
        "authority_state",
        "authority_cluster_fence",
        "authority_trusted_keys",
    ] {
        let directory = chio_test_support::private_tempdir()?;
        let path = directory.path().join("authority.db");
        let host = TestAuthorityHost::new(22, NOW)?;
        drop(provision(&path, Arc::new(FixedClock::new(NOW)), &host)?);
        let connection = Connection::open(&path)?;
        connection.execute(&format!("DELETE FROM {table}"), [])?;
        let result = reopen(&path, &host);
        match table {
            "authority_state" => {
                assert!(matches!(result, Err(AuthorityStoreError::MissingIdentity)))
            }
            "authority_cluster_fence" => assert!(matches!(
                result,
                Err(AuthorityStoreError::MissingClusterFence)
            )),
            "authority_trusted_keys" => assert!(matches!(
                result,
                Err(AuthorityStoreError::MissingIssuerHistory)
            )),
            _ => unreachable!(),
        }
        let rows: i64 =
            connection.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                row.get(0)
            })?;
        assert_eq!(rows, 0);
    }
    Ok(())
}
