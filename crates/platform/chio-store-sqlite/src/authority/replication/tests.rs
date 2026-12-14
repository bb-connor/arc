use super::*;
use crate::authority::{test_fault, test_support::TestAuthorityHost};
use chio_kernel::authority::replication::AuthorityEnvelopeClockPolicy;
use chio_security_types::clock::{Clock, ClockReading, FixedClock};
use chio_test_support::prelude::*;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Barrier,
};
type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TestClock(AtomicU64);
impl Clock for TestClock {
    fn read(&self) -> Result<ClockReading, ClockError> {
        match self.0.load(Ordering::SeqCst) {
            u64::MAX => Err(ClockError::Unavailable),
            time => FixedClock::from_millis(time).read(),
        }
    }
}
fn clock() -> Arc<TestClock> {
    Arc::new(TestClock(AtomicU64::new(100_000)))
}
fn image(
    authority: &SqliteCapabilityAuthority,
) -> Result<Vec<(String, String)>, Box<dyn std::error::Error>> {
    let connection = SqliteCapabilityAuthority::open_connection(&authority.custody)?;
    let mut result = Vec::new();
    for table in [
        "authority_state",
        "authority_trusted_keys",
        "authority_replication",
        "authority_cluster_fence",
        "authority_budget_anchor_commits",
    ] {
        let mut stmt = connection.prepare(&format!("SELECT * FROM {table} ORDER BY 1"))?;
        let width = stmt.column_count();
        let rows = stmt.query_map([], |row| {
            let cells = (0..width)
                .map(|i| row.get_ref(i).map(|v| format!("{v:?}")))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(cells.join("|"))
        })?;
        for row in rows {
            result.push((table.into(), row?));
        }
    }
    Ok(result)
}

// The plan is fixed before either store exists. Never derive a follower's
// enrollment from an exported anchor, peer proof or database row.
const PLAN: u8 = 41;
const START: u64 = 100;

fn issuer(
    path: &Path,
    time: Arc<TestClock>,
    host: &TestAuthorityHost,
) -> Result<SqliteCapabilityAuthority, AuthorityStoreError> {
    SqliteCapabilityAuthority::provision(
        path,
        time,
        AuthorityEnvelopeClockPolicy::default(),
        host.enrollment(),
        Some(host.signers()),
    )
}

fn observer(
    path: &Path,
    time: Arc<TestClock>,
    policy: AuthorityEnvelopeClockPolicy,
    host: &TestAuthorityHost,
) -> Result<SqliteCapabilityAuthority, AuthorityStoreError> {
    SqliteCapabilityAuthority::provision(path, time, policy, host.observer(), None)
}

fn source_pair(
    root: &Path,
    time: Arc<TestClock>,
) -> Result<
    (
        SqliteCapabilityAuthority,
        SqliteCapabilityAuthority,
        TestAuthorityHost,
    ),
    AuthorityStoreError,
> {
    let host = TestAuthorityHost::new(PLAN, START)?;
    let source = issuer(&root.join("source.db"), time.clone(), &host)?;
    let follower = observer(
        &root.join("follower.db"),
        time,
        AuthorityEnvelopeClockPolicy::default(),
        &host,
    )?;
    Ok((source, follower, host))
}

fn rotate(source: &SqliteCapabilityAuthority, host: &TestAuthorityHost) -> TestResult {
    let rotated = source.rotate(host.successor()?)?;
    host.activate_successor(&rotated)?;
    Ok(())
}

#[test]
fn honest_rotation_replication_relay_and_restart_preserve_local_custody() -> TestResult {
    let root = chio_test_support::private_tempdir()?;
    let time = clock();
    let (source, follower, host) = source_pair(root.path(), time.clone())?;
    let pin = host.observer();
    let anchor = pin.anchor();
    assert_eq!(source.replication_anchor()?, *anchor);
    assert_eq!(follower.replication_anchor()?, *anchor);
    assert!(follower.select_signer().is_err());
    assert!(follower.signed_snapshot().is_err());
    let first = source.signed_snapshot()?;
    assert!(!follower.apply_signed_snapshot(&first)?);
    rotate(&source, &host)?;
    rotate(&source, &host)?;
    let signed = source.signed_snapshot()?;
    assert!(follower.apply_signed_snapshot(&signed)?);
    assert!(!follower.apply_signed_snapshot(&signed)?);
    assert_eq!(follower.snapshot()?, source.snapshot()?);
    assert!(follower.enrollment.observe_head()?.is_none());
    assert!(follower.select_signer().is_err());
    assert!(follower.rotate(host.successor()?).is_err());
    assert_eq!(follower.signed_snapshot()?, signed);
    let reopened = SqliteCapabilityAuthority::open_with_clock(
        root.path().join("follower.db"),
        time,
        host.observer(),
    )?;
    assert_eq!(reopened.snapshot()?, source.snapshot()?);
    assert_eq!(reopened.replication_anchor()?, *anchor);
    assert!(!reopened.apply_signed_snapshot(&signed)?);
    assert_eq!(reopened.snapshot()?.trusted_keys.len(), 3);
    assert!(reopened.select_signer().is_err());
    assert_eq!(reopened.signed_snapshot()?, signed);
    Ok(())
}

#[test]
fn network_state_never_bootstraps_or_repins_authority() -> TestResult {
    let root = chio_test_support::private_tempdir()?;
    let time = clock();
    let host = TestAuthorityHost::new(PLAN, START)?;
    let other = TestAuthorityHost::new(PLAN + 1, START)?;
    let pin = host.observer();
    let anchor = pin.anchor();
    let path = root.path().join("follower.db");
    assert!(matches!(
        SqliteCapabilityAuthority::open_with_clock(&path, time.clone(), host.observer()),
        Err(AuthorityStoreError::MissingIdentity)
    ));
    assert!(!path.try_exists()?);
    let source = issuer(&root.path().join("source.db"), time.clone(), &host)?;
    let signed = source.signed_snapshot()?;
    let follower = observer(
        &path,
        time.clone(),
        AuthorityEnvelopeClockPolicy::default(),
        &host,
    )?;
    assert!(follower.signed_snapshot().is_err());
    assert!(!follower.pin_replication_anchor(anchor)?);
    assert_eq!(source.initialize_replication(&anchor.stream_id)?, *anchor);
    let mut wrong = anchor.clone();
    wrong.stream_id = "cluster-b".into();
    let pinned = image(&follower)?;
    assert!(follower.pin_replication_anchor(&wrong).is_err());
    assert!(source.initialize_replication("cluster-b").is_err());
    assert!(
        SqliteCapabilityAuthority::open_with_clock(&path, time.clone(), other.observer()).is_err()
    );
    assert!(observer(
        &path,
        time.clone(),
        AuthorityEnvelopeClockPolicy::default(),
        &other
    )
    .is_err());
    let stranger = issuer(&root.path().join("other.db"), time, &other)?;
    assert!(follower
        .apply_signed_snapshot(&stranger.signed_snapshot()?)
        .is_err());
    assert_eq!(image(&follower)?, pinned);
    assert!(!follower.apply_signed_snapshot(&signed)?);
    Ok(())
}

#[test]
fn missing_persisted_pin_refuses_reopen_relay_import_and_repin() -> TestResult {
    let root = chio_test_support::private_tempdir()?;
    let time = clock();
    let (source, follower, host) = source_pair(root.path(), time.clone())?;
    let signed = source.signed_snapshot()?;
    assert!(!follower.apply_signed_snapshot(&signed)?);
    for store in [&source, &follower] {
        // Model a missing row in this disposable fixture. Restore the exact
        // catalog before asking any reader or writer to inspect the damage.
        let mut connection = SqliteCapabilityAuthority::open_connection(&store.custody)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute_batch("DROP TRIGGER authority_replication_no_delete")?;
        assert_eq!(
            transaction.execute(
                "DELETE FROM authority_replication WHERE singleton_id = 1",
                []
            )?,
            1
        );
        transaction.execute_batch(AUTHORITY_SCHEMA)?;
        transaction.commit()?;
    }
    let before = image(&follower)?;
    let source_before = image(&source)?;
    let missing = |error: AuthorityStoreError| {
        assert!(matches!(error, AuthorityStoreError::Fence(message)
            if message == "authority replication requires an out-of-band pinned anchor"));
    };
    missing(
        source
            .signed_snapshot()
            .test_expect_err("missing pin allowed signing"),
    );
    missing(
        source
            .initialize_replication(&host.observer().anchor().stream_id)
            .test_expect_err("missing pin recreated by initialization"),
    );
    missing(
        source
            .rotate(host.successor()?)
            .test_expect_err("missing pin allowed rotation"),
    );
    assert_eq!(image(&source)?, source_before);
    missing(
        follower
            .apply_signed_snapshot(&signed)
            .test_expect_err("missing pin accepted on import"),
    );
    missing(
        follower
            .signed_snapshot()
            .test_expect_err("missing pin allowed relay"),
    );
    missing(
        follower
            .pin_replication_anchor(host.observer().anchor())
            .test_expect_err("missing pin was repaired"),
    );
    assert!(matches!(
        SqliteCapabilityAuthority::open_with_clock(root.path().join("follower.db"), time, host.observer()),
        Err(AuthorityStoreError::Fence(message)) if message == "authority replication requires an out-of-band pinned anchor"
    ));
    assert_eq!(image(&follower)?, before);
    Ok(())
}

#[test]
fn unsigned_substituted_stale_conflicting_and_unpinned_state_leave_every_table_unchanged(
) -> TestResult {
    let root = chio_test_support::private_tempdir()?;
    let time = clock();
    let (source, follower, host) = source_pair(root.path(), time.clone())?;
    assert!(!follower.apply_signed_snapshot(&source.signed_snapshot()?)?);
    rotate(&source, &host)?;
    let signed = source.signed_snapshot()?;
    let foreign_host = TestAuthorityHost::new(PLAN + 1, START)?;
    let foreign = issuer(&root.path().join("foreign.db"), time, &foreign_host)?;
    rotate(&foreign, &foreign_host)?;
    let foreign_signed = foreign.signed_snapshot()?;
    let wrong_id = foreign_signed.snapshot.key_id;
    let wrong_proof = foreign_signed.proof.ok_or("missing foreign proof")?;
    let before = image(&follower)?;
    let cached = follower.trusted_key_ids();
    assert_eq!(cached, vec![host.observer().anchor().snapshot.key_id]);
    for fault in [
        "unsigned",
        "history",
        "head",
        "stream",
        "root",
        "signature",
        "rotation-signature",
        "signer",
        "rotation-signer",
        "predecessor",
        "generation",
        "future",
        "expired",
        "long-lived",
        "set-digest",
    ] {
        let mut bad = signed.clone();
        if fault == "unsigned" {
            bad.proof = None;
        } else if fault == "history" {
            bad.snapshot.trusted_keys.insert(
                0,
                AuthorityTrustedKeySnapshot {
                    key_id: wrong_id,
                    generation: 1,
                    activated_at: 99,
                    lifecycle: chio_kernel::authority::lifecycle::AuthorityKeyLifecycle::Retired {
                        at: 99,
                    },
                },
            );
        } else if fault == "head" {
            bad.snapshot.key_id = wrong_id;
        } else {
            let proof = bad.proof.as_mut().ok_or("missing proof")?;
            match fault {
                "stream" => proof.stream_id = "other-stream".into(),
                "root" => proof.anchor_digest = "00".repeat(32),
                "signature" => proof.signature = wrong_proof.signature.clone(),
                "rotation-signature" => {
                    proof.transitions[0].signature = wrong_proof
                        .transitions
                        .first()
                        .ok_or("missing foreign transition")?
                        .signature
                        .clone()
                }
                "signer" => proof.signer = wrong_id,
                "rotation-signer" => proof.transitions[0].body.signer = wrong_id,
                "predecessor" => proof.transitions[0].body.previous_commitment = "00".repeat(32),
                "generation" => proof.transitions[0].body.generation = 3,
                "future" => proof.issued_at = 101,
                "expired" => proof.expires_at = 100,
                "long-lived" => proof.expires_at = 1000,
                "set-digest" => proof.transitions[0].body.issuer_set_digest = "00".repeat(32),
                _ => return Err("unknown fault".into()),
            }
        }
        assert!(
            follower.apply_signed_snapshot(&bad).is_err(),
            "accepted {fault}"
        );
        assert_eq!(image(&follower)?, before, "mutation on {fault}");
        assert_eq!(follower.trusted_key_ids(), cached);
    }
    assert!(follower.apply_signed_snapshot(&signed)?);
    let stale = signed;
    rotate(&source, &host)?;
    assert!(follower.apply_signed_snapshot(&source.signed_snapshot()?)?);
    let after = image(&follower)?;
    assert!(follower.apply_signed_snapshot(&stale).is_err());
    assert_eq!(image(&follower)?, after);
    Ok(())
}

#[test]
fn clock_failure_and_restart_regression_refuse_import_export_and_rotation() -> TestResult {
    let root = chio_test_support::private_tempdir()?;
    let time = clock();
    let (source, follower, host) = source_pair(root.path(), time.clone())?;
    let snapshot = source.signed_snapshot()?;
    let before = image(&follower)?;
    time.0.store(u64::MAX, Ordering::SeqCst);
    assert!(matches!(
        follower.apply_signed_snapshot(&snapshot),
        Err(AuthorityStoreError::Clock(ClockError::Unavailable))
    ));
    assert!(source.signed_snapshot().is_err());
    assert!(matches!(
        source.rotate(host.successor()?),
        Err(AuthorityStoreError::Clock(ClockError::Unavailable))
    ));
    assert_eq!(image(&follower)?, before);
    time.0.store(99_000, Ordering::SeqCst);
    assert!(matches!(
        SqliteCapabilityAuthority::open_with_clock(
            root.path().join("follower.db"),
            time.clone(),
            host.observer()
        ),
        Err(AuthorityStoreError::Clock(ClockError::WallClockRegression))
    ));
    assert_eq!(image(&follower)?, before);
    time.0.store(401_000, Ordering::SeqCst);
    let reopened = SqliteCapabilityAuthority::open_with_clock(
        root.path().join("follower.db"),
        time,
        host.observer(),
    )?;
    // A successful reopen advances the durable clock floor. The expired import
    // must preserve that accepted state without changing issuer authority.
    assert_eq!(reopened.snapshot()?, follower.snapshot()?);
    let after_reopen = image(&reopened)?;
    assert!(reopened.apply_signed_snapshot(&snapshot).is_err());
    assert_eq!(image(&reopened)?, after_reopen);
    Ok(())
}

#[test]
fn competing_authenticated_successors_have_one_durable_winner() -> TestResult {
    let root = chio_test_support::private_tempdir()?;
    let time = clock();
    let (source, follower, host) = source_pair(root.path(), time.clone())?;
    let alternate = TestAuthorityHost::new(PLAN, START)?;
    let fork = issuer(&root.path().join("fork.db"), time.clone(), &alternate)?;
    assert_eq!(source.replication_anchor()?, fork.replication_anchor()?);
    rotate(&source, &host)?;
    let rotated = fork.rotate(alternate.alternate_successor()?)?;
    alternate.activate_successor(&rotated)?;
    let signed = source.signed_snapshot()?;
    let other = fork.signed_snapshot()?;
    assert_ne!(signed.snapshot.key_id, other.snapshot.key_id);
    let expected = [signed.snapshot.clone(), other.snapshot.clone()];
    let second = SqliteCapabilityAuthority::open_with_clock(
        root.path().join("follower.db"),
        time.clone(),
        host.observer(),
    )?;
    let mut threads = Vec::new();
    let barrier = Arc::new(Barrier::new(3));
    for (handle, snapshot) in [(follower, signed), (second, other)] {
        let barrier = barrier.clone();
        threads.push(std::thread::spawn(move || {
            barrier.wait();
            handle.apply_signed_snapshot(&snapshot)
        }));
    }
    barrier.wait();
    let mut accepted = 0;
    let mut rejected = 0;
    for thread in threads {
        match thread.join().map_err(|_| "thread panicked")? {
            Ok(true) => accepted += 1,
            Err(AuthorityStoreError::Fence(message)) if message == "authority history conflict" => {
                rejected += 1
            }
            other => return Err(format!("unexpected import outcome: {other:?}").into()),
        }
    }
    assert_eq!((accepted, rejected), (1, 1));
    let reopened = SqliteCapabilityAuthority::open_with_clock(
        root.path().join("follower.db"),
        time,
        host.observer(),
    )?;
    assert_eq!(reopened.snapshot()?.trusted_keys.len(), 2);
    assert_eq!(reopened.status()?.generation, 2);
    assert!(expected.contains(&reopened.snapshot()?));
    Ok(())
}

const FAIL_HEAD: &str =
    "CREATE TEMP TRIGGER injected_head BEFORE UPDATE OF signer_key_id ON main.authority_state
    BEGIN SELECT RAISE(ABORT, 'injected authority head failure'); END;";
const FAIL_REPLAY: &str = "CREATE TEMP TRIGGER injected_replay BEFORE UPDATE OF head_commitment ON main.authority_replication
    BEGIN SELECT RAISE(ABORT, 'injected authority replay failure'); END;";

fn assert_trigger(error: AuthorityStoreError, expected: &str) {
    assert!(matches!(error,
        AuthorityStoreError::Sqlite(rusqlite::Error::SqliteFailure(code, Some(message)))
        if code.code == rusqlite::ErrorCode::ConstraintViolation && message == expected
    ));
}

#[test]
fn failed_head_or_replay_write_rolls_back_import_and_rotation() -> TestResult {
    let root = chio_test_support::private_tempdir()?;
    let (source, follower, host) = source_pair(root.path(), clock())?;
    rotate(&source, &host)?;
    let snapshot = source.signed_snapshot()?;
    for (trigger, message) in [
        (FAIL_HEAD, "injected authority head failure"),
        (FAIL_REPLAY, "injected authority replay failure"),
    ] {
        let before = image(&follower)?;
        let error = test_fault::during(trigger, || follower.apply_signed_snapshot(&snapshot))
            .test_expect_err("injected import write must abort");
        assert_trigger(error, message);
        assert_eq!(image(&follower)?, before);

        let before = image(&source)?;
        let successor = host.successor()?;
        let error = test_fault::during(trigger, || source.rotate(successor))
            .test_expect_err("injected rotation write must abort");
        assert_trigger(error, message);
        assert_eq!(image(&source)?, before);
    }
    assert!(follower.apply_signed_snapshot(&snapshot)?);
    assert_eq!(follower.snapshot()?, source.snapshot()?);
    rotate(&source, &host)?;
    assert_eq!(source.status()?.generation, 3);
    Ok(())
}

#[test]
fn unexpected_persistent_trigger_is_rejected_before_replication() -> TestResult {
    let root = chio_test_support::private_tempdir()?;
    let (source, follower, host) = source_pair(root.path(), clock())?;
    rotate(&source, &host)?;
    let snapshot = source.signed_snapshot()?;
    let before = image(&follower)?;
    let connection = SqliteCapabilityAuthority::open_connection(&follower.custody)?;
    connection.execute_batch(
        "CREATE TRIGGER unexpected_trigger BEFORE UPDATE ON authority_state BEGIN SELECT 1; END;",
    )?;
    assert!(matches!(
        follower.apply_signed_snapshot(&snapshot),
        Err(AuthorityStoreError::Schema(
            chio_security_types::schema::SchemaRefusal::CatalogMismatch
        ))
    ));
    connection.execute_batch("DROP TRIGGER unexpected_trigger")?;
    assert_eq!(image(&follower)?, before);
    assert!(follower.apply_signed_snapshot(&snapshot)?);
    Ok(())
}

#[test]
fn final_f11_configured_skew_imports_revocation_and_survives_relay_and_restart() -> TestResult {
    let root = chio_test_support::private_tempdir()?;
    let source_time = clock();
    let follower_time = clock();
    let host = TestAuthorityHost::new(PLAN, START)?;
    let source = issuer(&root.path().join("source.db"), source_time.clone(), &host)?;
    let follower_path = root.path().join("follower.db");
    let provisioned = observer(
        &follower_path,
        follower_time.clone(),
        AuthorityEnvelopeClockPolicy::default(),
        &host,
    )?;
    assert_eq!(provisioned.replication_anchor()?, *host.observer().anchor());
    let compromised = source.status()?.public_key;
    source_time.0.store(101_000, Ordering::SeqCst);
    rotate(&source, &host)?;
    let revoked = source.revoke_issuer(
        &compromised.id(),
        host.revocation_successor(&compromised.id())?,
    )?;
    host.activate_successor(&revoked)?;
    let signed = source.signed_snapshot()?;
    let policy = AuthorityEnvelopeClockPolicy::new(1)?;
    let follower = SqliteCapabilityAuthority::open_with_clock_and_replication_policy(
        &follower_path,
        follower_time.clone(),
        policy,
        host.observer(),
    )?;
    assert!(follower.apply_signed_snapshot(&signed)?);
    assert!(!follower.apply_signed_snapshot(&signed)?);
    assert_eq!(follower.snapshot()?, source.snapshot()?);
    assert_eq!(follower.signed_snapshot()?, signed);
    assert!(follower.select_signer().is_err());
    assert!(follower.rotate(host.successor()?).is_err());

    // The admitted remote transition must not advance the local clock floor
    // to the signer's clock, or this same-clock restart would be refused.
    let reopened = SqliteCapabilityAuthority::open_with_clock_and_replication_policy(
        &follower_path,
        follower_time.clone(),
        policy,
        host.observer(),
    )?;
    assert_eq!(reopened.snapshot()?, source.snapshot()?);
    assert!(!reopened.apply_signed_snapshot(&signed)?);
    let inspection = crate::authority::SqliteAuthorityInspection::open_existing_with_clock_and_replication_policy(
        &follower_path, follower_time.clone(), policy, host.observer(),
    )?;
    let verification = inspection.verification_status()?;
    assert!(!verification.holds_current_signing_custody);
    assert!(!verification
        .status
        .trusted_public_keys
        .contains(&compromised));
    assert!(
        verification.status.trusted_public_keys.is_empty(),
        "skew admission must not give the future-activated successor early issuer authority"
    );
    follower_time.0.store(101_000, Ordering::SeqCst);
    assert_eq!(
        inspection.verification_status()?.status.trusted_public_keys,
        vec![source.status()?.public_key]
    );
    Ok(())
}

#[test]
fn final_f11_zero_skew_refuses_future_envelopes_without_mutating_authority() -> TestResult {
    let root = chio_test_support::private_tempdir()?;
    let source_time = clock();
    let follower_time = clock();
    let host = TestAuthorityHost::new(PLAN, START)?;
    let source = issuer(&root.path().join("source.db"), source_time.clone(), &host)?;
    let follower = observer(
        &root.path().join("follower.db"),
        follower_time,
        AuthorityEnvelopeClockPolicy::default(),
        &host,
    )?;
    source_time.0.store(101_000, Ordering::SeqCst);
    let signed = source.signed_snapshot()?;
    let before = image(&follower)?;
    assert!(follower.apply_signed_snapshot(&signed).is_err());
    assert_eq!(image(&follower)?, before);
    Ok(())
}

#[test]
fn final_f11_skew_does_not_extend_expiry_or_allow_local_clock_regression() -> TestResult {
    let root = chio_test_support::private_tempdir()?;
    let source_time = clock();
    let follower_time = clock();
    let host = TestAuthorityHost::new(PLAN, START)?;
    let source = issuer(&root.path().join("source.db"), source_time.clone(), &host)?;
    let follower_path = root.path().join("follower.db");
    let policy = AuthorityEnvelopeClockPolicy::new(1)?;
    let follower = observer(&follower_path, follower_time.clone(), policy, &host)?;
    source_time.0.store(101_000, Ordering::SeqCst);
    let signed = source.signed_snapshot()?;
    assert!(!follower.apply_signed_snapshot(&signed)?);
    follower_time.0.store(401_000, Ordering::SeqCst);
    let before = image(&follower)?;
    assert!(follower.apply_signed_snapshot(&signed).is_err());
    assert!(follower.signed_snapshot().is_err());
    assert_eq!(image(&follower)?, before);
    let inspection = crate::authority::SqliteAuthorityInspection::open_existing_with_clock_and_replication_policy(
        &follower_path, follower_time.clone(), policy, host.observer(),
    )?;
    assert!(inspection.verification_status().is_err());

    // Returning to an earlier local reading stays forbidden even though the
    // configured peer skew would permit a future signed observation.
    follower_time.0.store(99_999, Ordering::SeqCst);
    assert!(follower.apply_signed_snapshot(&signed).is_err());
    assert!(
        SqliteCapabilityAuthority::open_with_clock_and_replication_policy(
            &follower_path,
            follower_time,
            policy,
            host.observer(),
        )
        .is_err()
    );
    assert_eq!(image(&follower)?, before);
    Ok(())
}

#[test]
fn a_stale_signing_owner_cannot_relay_or_import_as_an_observer() -> TestResult {
    let root = chio_test_support::private_tempdir()?;
    let time = clock();
    let (source, follower, host) = source_pair(root.path(), time.clone())?;
    let stale = TestAuthorityHost::new(PLAN, START)?;
    let old_owner = SqliteCapabilityAuthority::open_issuer(
        root.path().join("source.db"),
        time.clone(),
        AuthorityEnvelopeClockPolicy::default(),
        stale.enrollment(),
        stale.signers(),
    )?;
    assert_eq!(old_owner.status()?, source.status()?);
    rotate(&source, &host)?;
    let signed = source.signed_snapshot()?;
    let current = image(&source)?;
    assert!(old_owner.signed_snapshot().is_err());
    assert!(old_owner.apply_signed_snapshot(&signed).is_err());
    assert_eq!(image(&source)?, current);
    assert!(follower.apply_signed_snapshot(&signed)?);
    assert_eq!(follower.signed_snapshot()?, signed);
    Ok(())
}

#[test]
fn authenticated_resignatures_are_one_history_but_invalid_signatures_are_not() -> TestResult {
    let root = chio_test_support::private_tempdir()?;
    let time = clock();
    let (source, follower, host) = source_pair(root.path(), time.clone())?;
    let independent = TestAuthorityHost::new(PLAN, START)?;
    let peer = issuer(&root.path().join("peer.db"), time.clone(), &independent)?;
    rotate(&source, &host)?;
    rotate(&peer, &independent)?;
    let signed = source.signed_snapshot()?;
    let resigned = peer.signed_snapshot()?;
    let first = signed.proof.as_ref().ok_or("missing local proof")?;
    let second = resigned.proof.as_ref().ok_or("missing peer proof")?;
    let left = first
        .transitions
        .first()
        .ok_or("missing local transition")?;
    let right = second
        .transitions
        .first()
        .ok_or("missing peer transition")?;
    assert_eq!(left.body, right.body);
    assert_ne!(left.signature, right.signature);
    assert_eq!(left.commitment()?, right.commitment()?);
    assert_eq!(signed.envelope_digest()?, resigned.envelope_digest()?);
    assert!(follower.apply_signed_snapshot(&signed)?);
    let inspector = SqliteAuthorityInspection::open_existing_with_clock(
        root.path().join("follower.db"),
        time,
        host.observer(),
    )?;
    let evidence = inspector.peer_chain_evidence(&resigned)?;
    assert_eq!(evidence.history, AuthorityPeerHistory::ConsistentPrefix);
    assert!(evidence.contains_authenticated_history(&left.commitment()?));
    assert!(!follower.apply_signed_snapshot(&resigned)?);
    assert_eq!(follower.signed_snapshot()?, resigned);
    let mut invalid = resigned.clone();
    invalid
        .proof
        .as_mut()
        .ok_or("missing clone proof")?
        .transitions
        .first_mut()
        .ok_or("missing clone transition")?
        .signature = first.signature.clone();
    assert_eq!(invalid.envelope_digest()?, signed.envelope_digest()?);
    let before = image(&follower)?;
    assert!(inspector.peer_chain_evidence(&invalid).is_err());
    assert!(follower.apply_signed_snapshot(&invalid).is_err());
    assert_eq!(image(&follower)?, before);
    rotate(&peer, &independent)?;
    let newer = peer.signed_snapshot()?;
    assert_eq!(
        inspector.peer_chain_evidence(&newer)?.history,
        AuthorityPeerHistory::Newer
    );
    assert!(follower.apply_signed_snapshot(&newer)?);
    assert_eq!(
        inspector.peer_chain_evidence(&signed)?.history,
        AuthorityPeerHistory::ConsistentPrefix
    );
    Ok(())
}

#[test]
fn authority_rows_store_only_canonical_enrolled_ids() -> TestResult {
    let root = chio_test_support::private_tempdir()?;
    let (source, follower, host) = source_pair(root.path(), clock())?;
    rotate(&source, &host)?;
    assert!(follower.apply_signed_snapshot(&source.signed_snapshot()?)?);
    let current = source.status()?;
    let legacy_public = current.public_key.to_text();
    let id_blob = [b'a'; 64];
    let expected_ids: Vec<_> = current
        .issuer_state
        .trusted_keys
        .iter()
        .map(|key| key.key_id.to_hex())
        .collect();
    for store in [&source, &follower] {
        let connection = SqliteCapabilityAuthority::open_connection(&store.custody)?;
        let strings = |sql: &str| -> rusqlite::Result<Vec<String>> {
            let mut statement = connection.prepare(sql)?;
            let rows = statement.query_map([], |row| row.get(0))?;
            rows.collect()
        };
        assert_eq!(
            strings("SELECT name FROM pragma_table_xinfo('authority_state') ORDER BY cid")?,
            [
                "singleton_id",
                "signer_key_id",
                "generation",
                "rotated_at",
                "observed_ms"
            ]
        );
        assert_eq!(
            strings("SELECT name FROM pragma_table_xinfo('authority_trusted_keys') ORDER BY cid")?,
            ["key_id", "generation", "activated_at", "lifecycle_json"]
        );
        assert_eq!(
            strings("SELECT signer_key_id FROM authority_state")?,
            vec![current.public_key.id().to_hex()]
        );
        assert_eq!(
            strings("SELECT key_id FROM authority_trusted_keys ORDER BY generation")?,
            expected_ids
        );
        for value in strings(
            "SELECT anchor_json || chain_json || latest_envelope_json FROM authority_replication",
        )? {
            for forbidden in [
                r#""seed_hex":"#,
                r#""seedHex":"#,
                r#""public_key_hex":"#,
                r#""publicKeyHex":"#,
                r#""pk1."#,
            ] {
                assert!(!value.contains(forbidden));
            }
        }
        let before = image(store)?;
        for statement in [
            "UPDATE authority_state SET signer_key_id = ?1 WHERE singleton_id = 1",
            "UPDATE authority_trusted_keys SET key_id = ?1 WHERE generation = 1",
        ] {
            for invalid in [
                &legacy_public,
                &"A".repeat(64),
                &"0".repeat(63),
                &format!("{}\0", "0".repeat(63)),
            ] {
                let error = connection
                    .execute(statement, [invalid])
                    .test_expect_err("invalid key id accepted");
                assert_eq!(
                    error.sqlite_error_code(),
                    Some(rusqlite::ErrorCode::ConstraintViolation)
                );
            }
            for bytes in [current.public_key.as_bytes().as_slice(), id_blob.as_slice()] {
                let error = connection
                    .execute(statement, [bytes])
                    .test_expect_err("binary material accepted in key id column");
                assert_eq!(
                    error.sqlite_error_code(),
                    Some(rusqlite::ErrorCode::ConstraintViolation)
                );
            }
        }
        assert_eq!(image(store)?, before);
    }
    Ok(())
}

#[test]
fn replay_floor_survives_expiry_without_reauthorizing_old_envelopes() -> TestResult {
    let root = chio_test_support::private_tempdir()?;
    let time = clock();
    let (source, follower, host) = source_pair(root.path(), time.clone())?;
    let initial = source.signed_snapshot()?;
    time.0.store(101_000, Ordering::SeqCst);
    let latest = source.signed_snapshot()?;
    assert!(!follower.apply_signed_snapshot(&latest)?);
    let before = image(&follower)?;
    assert!(matches!(
        follower.apply_signed_snapshot(&initial),
        Err(AuthorityStoreError::Fence(message)) if message == "authority envelope replay regresses issuance time"
    ));
    assert_eq!(image(&follower)?, before);
    time.0.store(401_000, Ordering::SeqCst);
    let reopened = SqliteCapabilityAuthority::open_with_clock(
        root.path().join("follower.db"),
        time,
        host.observer(),
    )?;
    assert!(reopened.signed_snapshot().is_err());
    assert!(reopened.trusted_key_ids().is_empty());
    let fresh = source.signed_snapshot()?;
    assert!(!reopened.apply_signed_snapshot(&fresh)?);
    assert_eq!(reopened.signed_snapshot()?, fresh);
    assert_eq!(reopened.trusted_key_ids(), vec![fresh.snapshot.key_id]);
    Ok(())
}

#[test]
fn a_locally_leased_head_refuses_peer_replacement_and_borrowed_skew() -> TestResult {
    let root = chio_test_support::private_tempdir()?;
    let local = TestAuthorityHost::new(PLAN, START)?;
    let remote = TestAuthorityHost::new(PLAN, START)?;
    let time = clock();
    let peer_time = clock();
    let policy = AuthorityEnvelopeClockPolicy::new(1)?;
    let owner = SqliteCapabilityAuthority::provision(
        root.path().join("local.db"),
        time.clone(),
        policy,
        local.enrollment(),
        Some(local.signers()),
    )?;
    let observer = observer(
        &root.path().join("observer.db"),
        time.clone(),
        policy,
        &local,
    )?;
    let peer = issuer(&root.path().join("peer.db"), peer_time.clone(), &remote)?;
    peer_time.0.store(101_000, Ordering::SeqCst);
    let future = peer.signed_snapshot()?;
    let before = image(&owner)?;
    assert!(owner.apply_signed_snapshot(&future).is_err());
    assert_eq!(image(&owner)?, before);
    assert!(!observer.apply_signed_snapshot(&future)?);
    time.0.store(101_000, Ordering::SeqCst);
    rotate(&peer, &remote)?;
    let replacement = peer.signed_snapshot()?;
    assert!(matches!(
        owner.apply_signed_snapshot(&replacement),
        Err(AuthorityStoreError::Fence(message)) if message == "replication cannot replace a locally leased head"
    ));
    assert_eq!(image(&owner)?, before);
    assert!(observer.apply_signed_snapshot(&replacement)?);
    Ok(())
}

// Count actual signing attempts separately from identity checks.
struct SnapshotSignatures(RoleSigner, Arc<AtomicU64>);

impl Signer for SnapshotSignatures {
    fn public_key(&self) -> Result<PublicKey, chio_core::Error> {
        self.0.public_key()
    }

    fn sign(
        &self,
        message: chio_core::crypto::SigningMessage<'_>,
    ) -> Result<chio_core::crypto::SigningOutcome, chio_core::Error> {
        self.1.fetch_add(1, Ordering::SeqCst);
        self.0.sign(message)
    }
}

struct CountedSnapshotSource(Arc<dyn AuthoritySignerSource>, Arc<AtomicU64>);

impl AuthoritySignerSource for CountedSnapshotSource {
    fn acquire(&self, head: &AuthorityHeadLease) -> Result<RoleSigner, AuthorityStoreError> {
        let signer = self.0.acquire(head)?;
        Ok(RoleSigner::new(
            signer.role(),
            Arc::new(SnapshotSignatures(signer, Arc::clone(&self.1))),
        ))
    }
}

fn counted_issuer(
    path: &Path,
    time: Arc<TestClock>,
    host: &TestAuthorityHost,
) -> Result<(SqliteCapabilityAuthority, Arc<AtomicU64>), AuthorityStoreError> {
    let attempts = Arc::new(AtomicU64::new(0));
    let counted = CountedSnapshotSource(host.signers(), Arc::clone(&attempts));
    let source = SqliteCapabilityAuthority::provision(
        path,
        time,
        AuthorityEnvelopeClockPolicy::default(),
        host.enrollment(),
        Some(Arc::new(counted)),
    )?;
    Ok((source, attempts))
}

fn assert_election_refusal(source: &SqliteCapabilityAuthority, attempts: &AtomicU64) -> TestResult {
    let before = image(source)?;
    let count = attempts.load(Ordering::SeqCst);
    assert!(matches!(
        source.signed_snapshot(),
        Err(AuthorityStoreError::Fence(message))
            if message == "authority election differs from the enrolled signing head"
    ));
    assert_eq!(attempts.load(Ordering::SeqCst), count);
    assert_eq!(image(source)?, before);
    Ok(())
}

#[test]
fn snapshot_signing_requires_matching_local_and_persisted_elections() -> TestResult {
    use std::num::NonZeroU64;
    let leader = Some(("https://leader.test", NonZeroU64::MIN));
    for (local, persisted, term) in [
        (None, Some("https://leader.test"), 1),
        (None, None, 1),
        (leader, None, 0),
        (leader, Some("https://other.test"), 1),
        (leader, Some("https://leader.test"), 2),
    ] {
        let root = chio_test_support::private_tempdir()?;
        let host = TestAuthorityHost::with_elections(PLAN, START, local, local)?;
        let (source, attempts) = counted_issuer(&root.path().join("source.db"), clock(), &host)?;
        if term != 0 {
            assert!(source.seed_cluster_fence(persisted, term)?);
        }
        assert_election_refusal(&source, &attempts)?;
        assert_eq!(attempts.load(Ordering::SeqCst), 0);
    }
    Ok(())
}

#[test]
fn stale_election_blocks_export_after_rotation_and_forbids_cached_relay() -> TestResult {
    let root = chio_test_support::private_tempdir()?;
    let time = clock();
    let leader = "https://leader.test";
    let election = Some((leader, std::num::NonZeroU64::MIN));
    let host = TestAuthorityHost::with_elections(PLAN, START, election, election)?;
    let (source, attempts) = counted_issuer(&root.path().join("source.db"), time.clone(), &host)?;
    assert!(source.seed_cluster_fence(Some(leader), 1)?);
    let first = source.signed_snapshot()?;
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
    rotate(&source, &host)?;
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert_election_refusal(&source, &attempts)?;
    assert!(source.seed_cluster_fence(Some(leader), 1)?);
    let next = source.signed_snapshot()?;
    assert_eq!(next.snapshot.generation, first.snapshot.generation + 1);
    assert_eq!(attempts.load(Ordering::SeqCst), 3);

    // A local issuer losing the election cannot relay its still-fresh copy.
    assert!(source.seed_cluster_fence(Some("https://other.test"), 2)?);
    assert_election_refusal(&source, &attempts)?;
    let follower = observer(
        &root.path().join("follower.db"),
        time.clone(),
        AuthorityEnvelopeClockPolicy::default(),
        &host,
    )?;
    assert!(follower.apply_signed_snapshot(&next)?);
    assert!(follower.select_signer().is_err());
    assert_eq!(follower.signed_snapshot()?, next);
    time.0.store(401_000, Ordering::SeqCst);
    assert!(follower.signed_snapshot().is_err());
    assert_eq!(attempts.load(Ordering::SeqCst), 3);
    Ok(())
}

#[test]
fn snapshot_election_drift_during_clock_or_history_write_rolls_back() -> TestResult {
    let during_clock = "
        CREATE TEMP TRIGGER shift_term AFTER UPDATE OF observed_ms ON main.authority_state
        BEGIN UPDATE authority_cluster_fence SET election_term = election_term + 1; END;
        CREATE TEMP TRIGGER stale_write BEFORE UPDATE OF latest_envelope_json ON main.authority_replication
        BEGIN SELECT RAISE(ABORT, 'stale election reached envelope write'); END;";
    // Only the update timestamp changes. Checking leader and term alone misses it.
    let during_history = "
        CREATE TEMP TRIGGER touch_fence AFTER UPDATE OF latest_envelope_json ON main.authority_replication
        BEGIN UPDATE authority_cluster_fence SET updated_at = updated_at + 1; END;";
    for local in [
        None,
        Some(("https://leader.test", std::num::NonZeroU64::MIN)),
    ] {
        let root = chio_test_support::private_tempdir()?;
        let host = TestAuthorityHost::with_elections(PLAN, START, local, local)?;
        let time = clock();
        let (source, attempts) =
            counted_issuer(&root.path().join("source.db"), time.clone(), &host)?;
        if let Some((leader, term)) = local {
            assert!(source.seed_cluster_fence(Some(leader), term.get())?);
        }
        let original = source.signed_snapshot()?;
        let before = image(&source)?;
        time.0.store(101_000, Ordering::SeqCst);
        for (trigger, count) in [(during_clock, 2), (during_history, 3)] {
            let result = test_fault::during(trigger, || source.signed_snapshot());
            assert!(matches!(
                result,
                Err(AuthorityStoreError::Fence(message))
                    if message == "authority election changed during snapshot signing"
            ));
            assert_eq!(attempts.load(Ordering::SeqCst), count);
            assert_eq!(image(&source)?, before);
        }
        let refreshed = source.signed_snapshot()?;
        assert_eq!(refreshed.snapshot, original.snapshot);
        assert_ne!(refreshed.envelope_digest()?, original.envelope_digest()?);
        assert_eq!(attempts.load(Ordering::SeqCst), 4);
    }
    Ok(())
}

#[test]
fn election_change_after_commit_suppresses_publication_without_claiming_rollback() -> TestResult {
    struct ChangeLeader {
        remaining: AtomicU64,
        replica: SqliteCapabilityAuthority,
    }

    impl Clock for ChangeLeader {
        fn read(&self) -> Result<ClockReading, ClockError> {
            let previous = self
                .remaining
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1));
            if previous == Ok(1) {
                // Use a separate connection and clock after the writer released
                // its IMMEDIATE transaction. The new term does not change keys.
                self.replica
                    .enforce_cluster_fence("https://other.test", 2)
                    .map_err(|_| ClockError::Unavailable)?;
            }
            FixedClock::from_millis(100_000).read()
        }
    }

    let root = chio_test_support::private_tempdir()?;
    let path = root.path().join("source.db");
    let election = Some(("https://leader.test", std::num::NonZeroU64::MIN));
    let host = TestAuthorityHost::with_elections(PLAN, START, election, election)?;
    let replica = observer(
        &path,
        clock(),
        AuthorityEnvelopeClockPolicy::default(),
        &host,
    )?;
    assert!(replica.seed_cluster_fence(Some("https://leader.test"), 1)?);
    let time = Arc::new(ChangeLeader {
        remaining: AtomicU64::new(0),
        replica,
    });
    let attempts = Arc::new(AtomicU64::new(0));
    let source = SqliteCapabilityAuthority::open_issuer(
        &path,
        time.clone(),
        AuthorityEnvelopeClockPolicy::default(),
        host.enrollment(),
        Arc::new(CountedSnapshotSource(host.signers(), Arc::clone(&attempts))),
    )?;
    // The first three samples are selection, signature verification and commit.
    time.remaining.store(4, Ordering::SeqCst);
    assert!(matches!(
        source.signed_snapshot(),
        Err(AuthorityStoreError::Fence(message))
            if message == "authority election changed during snapshot signing"
    ));
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
    assert_eq!(source.cluster_fence()?.election_term, 2);
    let connection = SqliteCapabilityAuthority::open_connection(&source.custody)?;
    let durable = require_replication(&connection)?
        .latest
        .ok_or("committed envelope missing")?;
    drop(connection);
    assert_eq!(time.replica.signed_snapshot()?, durable);
    assert_election_refusal(&source, &attempts)?;
    Ok(())
}
