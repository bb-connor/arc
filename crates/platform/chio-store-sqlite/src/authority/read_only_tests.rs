use super::*;
use crate::authority::test_support::TestAuthorityHost;
use chio_security_types::clock::{ClockError, FixedClock};
use chio_security_types::schema::SchemaRefusal;
use rusqlite::OpenFlags;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const PROVISIONED_AT_MS: u64 = 1_800_000_000_000;

fn fixed(unix_millis: u64) -> Arc<dyn Clock> {
    Arc::new(FixedClock::from_millis(unix_millis))
}

type Provisioned = (
    tempfile::TempDir,
    PathBuf,
    SqliteCapabilityAuthority,
    TestAuthorityHost,
);

fn test_host() -> Result<TestAuthorityHost, AuthorityStoreError> {
    TestAuthorityHost::new(31, PROVISIONED_AT_MS / 1_000)
}

fn current_signer(
    host: &TestAuthorityHost,
) -> Result<AuthoritySigningLease, Box<dyn std::error::Error>> {
    let head = host
        .enrollment()
        .observe_head()?
        .ok_or("missing enrolled authority head")?;
    Ok(AuthoritySigningLease::acquire(
        head,
        host.signers().as_ref(),
    )?)
}

fn provisioned() -> Result<Provisioned, Box<dyn std::error::Error>> {
    let directory = chio_test_support::private_tempdir()?;
    let path = directory.path().join("authority.sqlite3");
    let host = test_host()?;
    let owner = SqliteCapabilityAuthority::provision(
        &path,
        fixed(PROVISIONED_AT_MS),
        AuthorityEnvelopeClockPolicy::default(),
        host.enrollment(),
        Some(host.signers()),
    )?;
    Ok((directory, path, owner, host))
}

fn reopen_owner(
    path: &Path,
    clock: Arc<dyn Clock>,
    host: &TestAuthorityHost,
) -> Result<SqliteCapabilityAuthority, AuthorityStoreError> {
    SqliteCapabilityAuthority::open_issuer(
        path,
        clock,
        AuthorityEnvelopeClockPolicy::default(),
        host.enrollment(),
        host.signers(),
    )
}

fn provision_follower(
    path: &Path,
    host: &TestAuthorityHost,
) -> Result<SqliteCapabilityAuthority, AuthorityStoreError> {
    SqliteCapabilityAuthority::provision(
        path,
        fixed(PROVISIONED_AT_MS),
        AuthorityEnvelopeClockPolicy::default(),
        host.observer(),
        None,
    )
}

fn assert_local_issuer(inspection: &SqliteAuthorityInspection, expected: &PublicKey) -> TestResult {
    assert!(inspection.holds_current_signing_custody()?);
    let view = inspection.verification_status()?;
    assert!(view.holds_current_signing_custody);
    assert_eq!(&view.status.public_key, expected);
    assert_eq!(view.status.public_key.as_bytes(), expected.as_bytes());
    Ok(())
}

/// A separate reader. `PRAGMA data_version` moves when another connection commits.
struct Witness(Connection);

impl Witness {
    fn open(path: &Path) -> Result<Self, rusqlite::Error> {
        Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).map(Self)
    }

    fn data_version(&self) -> rusqlite::Result<i64> {
        self.0
            .query_row("PRAGMA data_version", [], |row| row.get(0))
    }

    fn observed_ms(&self) -> rusqlite::Result<i64> {
        self.0.query_row(
            "SELECT observed_ms FROM authority_state WHERE singleton_id = 1",
            [],
            |row| row.get(0),
        )
    }
}

#[test]
fn inspection_matches_the_owner_without_committing_a_write() -> TestResult {
    let (_directory, path, owner, host) = provisioned()?;
    let expected = owner.status()?;
    let expected_signer = current_signer(&host)?.head().issuer().clone();
    let witness = Witness::open(&path)?;
    let version = witness.data_version()?;
    let floor = witness.observed_ms()?;

    let inspection = SqliteAuthorityInspection::open_existing_with_clock(
        &path,
        fixed(PROVISIONED_AT_MS + 1),
        host.enrollment(),
    )?;
    let status = inspection.status()?;
    assert_eq!(status.public_key, expected.public_key);
    assert_eq!(status.generation, expected.generation);
    assert_eq!(status.rotated_at, expected.rotated_at);
    assert_eq!(status.issuer_state, expected.issuer_state);
    assert_eq!(status.trusted_public_keys, expected.trusted_public_keys);
    assert_local_issuer(&inspection, &expected_signer)?;

    assert_eq!(
        witness.data_version()?,
        version,
        "inspection committed a write"
    );
    assert_eq!(witness.observed_ms()?, floor, "inspection moved the floor");
    Ok(())
}

#[test]
fn inspection_refuses_absent_or_uninitialized_storage_without_creating_it() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let host = test_host()?;
    let clock = fixed(PROVISIONED_AT_MS);

    let missing_parent = directory.path().join("missing");
    assert!(matches!(
        SqliteAuthorityInspection::open_existing_with_clock(
            missing_parent.join("authority.sqlite3"),
            clock.clone(),
            host.observer()
        ),
        Err(AuthorityInspectionError::Uninitialized)
    ));
    assert!(!missing_parent.exists());

    let absent = directory.path().join("absent.sqlite3");
    assert!(matches!(
        SqliteAuthorityInspection::open_existing_with_clock(
            &absent,
            clock.clone(),
            host.observer()
        ),
        Err(AuthorityInspectionError::Uninitialized)
    ));
    assert!(!absent.exists());

    let empty = directory.path().join("empty.sqlite3");
    std::fs::write(&empty, b"")?;
    std::fs::set_permissions(&empty, std::fs::Permissions::from_mode(0o600))?;
    assert!(matches!(
        SqliteAuthorityInspection::open_existing_with_clock(&empty, clock.clone(), host.observer()),
        Err(AuthorityInspectionError::Uninitialized)
    ));
    assert_eq!(std::fs::metadata(&empty)?.len(), 0);

    Ok(())
}

#[test]
fn inspection_preserves_missing_identity_without_recreating_state() -> TestResult {
    let (_directory, path, owner, host) = provisioned()?;
    drop(owner);
    Connection::open(&path)?.execute("DELETE FROM authority_state", [])?;
    let witness = Witness::open(&path)?;
    let version = witness.data_version()?;
    assert!(matches!(
        SqliteAuthorityInspection::open_existing_with_clock(
            &path,
            fixed(PROVISIONED_AT_MS),
            host.enrollment()
        ),
        Err(AuthorityInspectionError::Store(
            AuthorityStoreError::MissingIdentity
        ))
    ));
    assert_eq!(witness.data_version()?, version);
    assert!(matches!(
        reopen_owner(&path, fixed(PROVISIONED_AT_MS), &host),
        Err(AuthorityStoreError::MissingIdentity)
    ));
    assert_eq!(witness.data_version()?, version);
    let rows: i64 = witness
        .0
        .query_row("SELECT COUNT(*) FROM authority_state", [], |row| row.get(0))?;
    assert_eq!(rows, 0);
    Ok(())
}

#[test]
fn inspection_refuses_a_clock_below_the_persisted_floor_without_moving_it() -> TestResult {
    let (_directory, path, _owner, host) = provisioned()?;
    let witness = Witness::open(&path)?;
    assert!(matches!(
        SqliteAuthorityInspection::open_existing_with_clock(
            &path,
            fixed(PROVISIONED_AT_MS - 1),
            host.enrollment()
        ),
        Err(AuthorityInspectionError::Store(AuthorityStoreError::Clock(
            ClockError::WallClockRegression
        )))
    ));
    assert_eq!(u64::try_from(witness.observed_ms()?)?, PROVISIONED_AT_MS);

    let inspection = SqliteAuthorityInspection::open_existing_with_clock(
        &path,
        fixed(PROVISIONED_AT_MS),
        host.enrollment(),
    )?;
    let later = PROVISIONED_AT_MS + 10_000;
    reopen_owner(&path, fixed(later), &host)?.status()?;
    assert_eq!(u64::try_from(witness.observed_ms()?)?, later);
    assert!(matches!(
        inspection.status(),
        Err(AuthorityInspectionError::Store(AuthorityStoreError::Clock(
            ClockError::WallClockRegression
        )))
    ));
    assert!(matches!(
        inspection.holds_current_signing_custody(),
        Err(AuthorityInspectionError::Store(AuthorityStoreError::Clock(
            ClockError::WallClockRegression
        )))
    ));
    assert_eq!(
        u64::try_from(witness.observed_ms()?)?,
        later,
        "a refused inspection must leave the persisted floor in place"
    );
    Ok(())
}

#[test]
fn inspection_refuses_unsafe_custody_and_never_repairs_it() -> TestResult {
    let (directory, path, owner, host) = provisioned()?;
    drop(owner);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
    assert!(matches!(
        SqliteAuthorityInspection::open_existing_with_clock(&path, fixed(PROVISIONED_AT_MS), host.enrollment()),
        Err(AuthorityInspectionError::Store(AuthorityStoreError::Fence(message)))
            if message.contains("authority file custody")
    ));
    assert_eq!(
        std::fs::metadata(&path)?.permissions().mode() & 0o7777,
        0o644
    );
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;

    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o755))?;
    assert!(matches!(
        SqliteAuthorityInspection::open_existing_with_clock(&path, fixed(PROVISIONED_AT_MS), host.enrollment()),
        Err(AuthorityInspectionError::Store(AuthorityStoreError::Fence(message)))
            if message.contains("authority file custody")
    ));
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[test]
fn inspection_refuses_storage_outside_schema_v1() -> TestResult {
    let (_directory, path, owner, host) = provisioned()?;
    drop(owner);
    let raw = Connection::open(&path)?;
    raw.execute_batch("PRAGMA ignore_check_constraints = ON;")?;
    raw.execute(
        "UPDATE chio_store_schema_versions SET version = ?1 WHERE store_key = ?2",
        rusqlite::params![2, AUTHORITY_STORE_SCHEMA_KEY],
    )?;
    raw.execute_batch("PRAGMA ignore_check_constraints = OFF;")?;
    assert!(matches!(
        SqliteAuthorityInspection::open_existing_with_clock(
            &path,
            fixed(PROVISIONED_AT_MS),
            host.enrollment()
        ),
        Err(AuthorityInspectionError::Store(
            AuthorityStoreError::Schema(SchemaRefusal::StaleSchema {
                found: 2,
                current: 1
            })
        ))
    ));
    let version: i32 = raw.query_row(
        "SELECT version FROM chio_store_schema_versions WHERE store_key = ?1",
        [AUTHORITY_STORE_SCHEMA_KEY],
        |row| row.get(0),
    )?;
    assert_eq!(version, 2);
    Ok(())
}

#[test]
fn inspection_reads_while_an_authority_writer_holds_the_write_lock() -> TestResult {
    let (_directory, path, owner, host) = provisioned()?;
    let expected = owner.status()?;
    let expected_signer = current_signer(&host)?.head().issuer().clone();
    let writer = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    writer.busy_timeout(std::time::Duration::ZERO)?;
    writer.execute_batch("BEGIN IMMEDIATE")?;
    let inspection = SqliteAuthorityInspection::open_existing_with_clock(
        &path,
        fixed(PROVISIONED_AT_MS),
        host.enrollment(),
    )?;
    assert_eq!(inspection.status()?.public_key, expected.public_key);
    assert_local_issuer(&inspection, &expected_signer)?;
    writer.execute_batch("ROLLBACK")?;
    Ok(())
}

#[test]
fn inspection_publishes_rotation_and_lifecycle_from_the_owner() -> TestResult {
    let (_directory, path, owner, host) = provisioned()?;
    let original = owner.status()?;
    owner.initialize_replication(&host.enrollment().anchor().stream_id)?;
    let inspection = SqliteAuthorityInspection::open_existing_with_clock(
        &path,
        fixed(PROVISIONED_AT_MS),
        host.enrollment(),
    )?;

    let before = inspection.verification_status()?;
    assert!(before.is_live_at(UnixMillis::new(PROVISIONED_AT_MS)));
    let rotated = owner.rotate(host.successor()?)?;
    // The store has advanced but the host has not yet published its new head.
    assert!(matches!(
        inspection.status(),
        Err(AuthorityInspectionError::Store(AuthorityStoreError::Fence(message)))
            if message == "authority signing head differs from verified state"
    ));
    host.activate_successor(&rotated)?;
    assert!(!before.is_live_at(UnixMillis::new(PROVISIONED_AT_MS)));
    let status = inspection.status()?;
    assert_eq!(status.public_key, rotated.public_key);
    assert_eq!(status.generation, 2);
    assert_eq!(status.trusted_public_keys, rotated.trusted_public_keys);
    assert_local_issuer(&inspection, &rotated.public_key)?;

    let before_revocation = inspection.verification_status()?;
    let original_id = original.public_key.id();
    let revoked = owner.revoke_issuer(&original_id, host.revocation_successor(&original_id)?)?;
    // Revocation advances the generation without changing the current issuer.
    assert_eq!(revoked.public_key, rotated.public_key);
    assert!(matches!(
        inspection.verification_status(),
        Err(AuthorityInspectionError::Store(AuthorityStoreError::Fence(message)))
            if message == "authority signing head differs from verified state"
    ));
    host.activate_successor(&revoked)?;
    assert!(!before_revocation.is_live_at(UnixMillis::new(PROVISIONED_AT_MS)));
    let status = inspection.status()?;
    assert_eq!(status.trusted_public_keys, revoked.trusted_public_keys);
    assert!(!status.trusted_public_keys.contains(&original.public_key));
    assert_eq!(status.issuer_state, revoked.issuer_state);
    Ok(())
}

#[test]
fn final_f11_peer_prefix_inspection_preserves_actual_import_replay_refusal() -> TestResult {
    let (_directory, path, owner, host) = provisioned()?;
    owner.initialize_replication(&host.enrollment().anchor().stream_id)?;
    let older = owner.signed_snapshot()?;
    let later = reopen_owner(&path, fixed(PROVISIONED_AT_MS + 2_000), &host)?;
    let newer = later.signed_snapshot()?;
    let witness = Witness::open(&path)?;
    let version = witness.data_version()?;
    let floor = witness.observed_ms()?;
    let inspection = SqliteAuthorityInspection::open_existing_with_clock(
        &path,
        fixed(PROVISIONED_AT_MS + 2_000),
        host.enrollment(),
    )?;
    let evidence = inspection.peer_chain_evidence(&older)?;
    assert_eq!(evidence.history, AuthorityPeerHistory::ConsistentPrefix);
    assert_eq!(
        evidence.chain_commitment,
        older
            .proof
            .as_ref()
            .ok_or("missing signed proof")?
            .chain_commitment
    );
    assert_eq!(
        witness.data_version()?,
        version,
        "peer inspection wrote storage"
    );
    assert_eq!(
        witness.observed_ms()?,
        floor,
        "peer inspection advanced the clock floor"
    );
    assert!(matches!(
        later.apply_signed_snapshot(&older),
        Err(AuthorityStoreError::Fence(reason))
            if reason == "authority envelope replay regresses issuance time"
    ));
    assert_eq!(
        witness.data_version()?,
        version,
        "replay refusal committed a write"
    );
    assert_eq!(witness.observed_ms()?, floor);
    // A fresh signature may differ. Check the exact stored envelope before
    // asking the owner to attest the same history and issuance window again.
    let persisted: String = witness.0.query_row(
        "SELECT latest_envelope_json FROM authority_replication WHERE singleton_id = 1",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(persisted, serde_json::to_string(&newer)?);
    let resigned = later.signed_snapshot()?;
    assert_eq!(resigned.snapshot, newer.snapshot);
    assert_eq!(resigned.envelope_digest()?, newer.envelope_digest()?);
    Ok(())
}

#[test]
fn final_f11_peer_history_inspection_distinguishes_extension_prefix_and_fork() -> TestResult {
    use chio_kernel::authority::replication::{SignedAuthoritySnapshot, SignedAuthorityTransition};
    let (directory, path, owner, host) = provisioned()?;
    let anchor = owner.initialize_replication(&host.enrollment().anchor().stream_id)?;
    let prefix = owner.signed_snapshot()?;
    // An independently leased, pre-enrolled alternate branch must pass
    // signature verification before it can be classified as conflicting.
    let fork = {
        let fork_host = test_host()?;
        let enrollment = fork_host.enrollment();
        assert_eq!(enrollment.anchor(), &anchor);
        let original = current_signer(&fork_host)?;
        let alternate = fork_host.alternate_successor()?;
        let fork_transition = SignedAuthorityTransition::sign(
            &anchor,
            &anchor.snapshot,
            &anchor.commitment()?,
            alternate.head().issuer(),
            PROVISIONED_AT_MS / 1_000,
            original.signer(),
            enrollment.keys(),
        )?;
        SignedAuthoritySnapshot::sign(
            &anchor,
            vec![fork_transition],
            PROVISIONED_AT_MS / 1_000,
            alternate.signer(),
            enrollment.keys(),
        )?
    };
    let rotated = owner.rotate(host.successor()?)?;
    host.activate_successor(&rotated)?;
    let extension = owner.signed_snapshot()?;
    assert_ne!(fork.snapshot.key_id, extension.snapshot.key_id);
    let inspection = SqliteAuthorityInspection::open_existing_with_clock(
        &path,
        fixed(PROVISIONED_AT_MS),
        host.enrollment(),
    )?;
    assert_eq!(
        inspection.peer_chain_evidence(&prefix)?.history,
        AuthorityPeerHistory::ConsistentPrefix
    );
    assert_eq!(
        inspection.peer_chain_evidence(&fork)?.history,
        AuthorityPeerHistory::Conflicting
    );
    assert!(matches!(owner.apply_signed_snapshot(&fork),
        Err(AuthorityStoreError::Fence(reason)) if reason == "authority history conflict"
    ));
    let follower_path = directory.path().join("follower.sqlite3");
    let follower = provision_follower(&follower_path, &host)?;
    assert!(!follower.pin_replication_anchor(&anchor)?);
    follower.apply_signed_snapshot(&prefix)?;
    let follower_view = SqliteAuthorityInspection::open_existing_with_clock(
        &follower_path,
        fixed(PROVISIONED_AT_MS),
        host.observer(),
    )?;
    let evidence = follower_view.peer_chain_evidence(&extension)?;
    assert_eq!(evidence.history, AuthorityPeerHistory::Newer);
    assert!(evidence.contains_authenticated_history(&anchor.commitment()?));
    assert!(evidence.contains_authenticated_history(&evidence.chain_commitment));
    assert!(!evidence.contains_authenticated_history(
        &fork
            .proof
            .as_ref()
            .ok_or("missing fork proof")?
            .chain_commitment
    ));
    assert_eq!(evidence.authenticated_history_commitments().len(), 2);
    assert_eq!(
        follower_view.status()?.generation,
        1,
        "peer evidence imported state"
    );
    assert!(follower.apply_signed_snapshot(&extension)?);
    assert_eq!(follower.status()?.generation, 2);
    Ok(())
}

#[test]
fn final_f11_verification_view_binds_exact_envelope_history_and_exclusive_expiry() -> TestResult {
    let (directory, _path, owner, host) = provisioned()?;
    let anchor = owner.initialize_replication(&host.enrollment().anchor().stream_id)?;
    let signed = owner.signed_snapshot()?;
    let follower_path = directory.path().join("follower.sqlite3");
    let follower = provision_follower(&follower_path, &host)?;
    assert!(!follower.pin_replication_anchor(&anchor)?);
    let inspection = SqliteAuthorityInspection::open_existing_with_clock(
        &follower_path,
        fixed(PROVISIONED_AT_MS),
        host.observer(),
    )?;
    assert!(!inspection.holds_current_signing_custody()?);
    assert!(matches!(
        inspection.verification_status(),
        Err(AuthorityInspectionError::Store(AuthorityStoreError::Fence(message)))
            if message == "follower has no authenticated live envelope for authority verification"
    ));
    follower.apply_signed_snapshot(&signed)?;
    let view = inspection.replicated_verification_status()?;
    assert!(!view.holds_current_signing_custody);
    assert!(!inspection.holds_current_signing_custody()?);
    let expires_at = signed
        .proof
        .as_ref()
        .ok_or("missing signed proof")?
        .expires_at
        * 1_000;
    assert!(view.matches_imported_envelope(&signed.envelope_digest()?));
    assert!(view.contains_authenticated_history(&anchor.commitment()?));
    assert!(view.is_live_at(UnixMillis::new(expires_at - 1)));
    assert!(
        !view.is_live_at(UnixMillis::new(expires_at)),
        "exclusive expiry was extended"
    );
    assert!(
        !view.is_live_at(UnixMillis::new(PROVISIONED_AT_MS - 1)),
        "local clock rollback was accepted"
    );
    let rotated = owner.rotate(host.successor()?)?;
    host.activate_successor(&rotated)?;
    let next = owner.signed_snapshot()?;
    assert!(!view.matches_imported_envelope(&next.envelope_digest()?));
    follower.apply_signed_snapshot(&next)?;
    let updated = inspection.replicated_verification_status()?;
    assert!(updated.contains_authenticated_history(&anchor.commitment()?));
    assert!(updated.contains_authenticated_history(
        &next
            .proof
            .as_ref()
            .ok_or("missing next proof")?
            .chain_commitment
    ));
    assert!(updated.matches_imported_envelope(&next.envelope_digest()?));
    Ok(())
}

#[test]
fn inspection_preserves_unsupported_journal_mode_without_writes() -> TestResult {
    let (_directory, path, owner, host) = provisioned()?;
    drop(owner);
    let connection = Connection::open(&path)?;
    connection.execute_batch("PRAGMA journal_mode = DELETE;")?;
    let witness = Witness::open(&path)?;
    let before = witness.data_version()?;
    assert!(matches!(
        SqliteAuthorityInspection::open_existing_with_clock(&path, fixed(PROVISIONED_AT_MS), host.enrollment()),
        Err(AuthorityInspectionError::Store(AuthorityStoreError::UnsupportedJournalMode { found })) if found == "delete"
    ));
    assert_eq!(witness.data_version()?, before);
    let mode: String = connection.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
    assert_eq!(mode, "delete");
    Ok(())
}

#[test]
fn inspection_missing_issuer_history_is_typed_and_not_repaired() -> TestResult {
    let (_directory, path, owner, host) = provisioned()?;
    drop(owner);
    let connection = Connection::open(&path)?;
    connection.execute("DELETE FROM authority_trusted_keys", [])?;
    let witness = Witness::open(&path)?;
    let before = witness.data_version()?;
    assert!(matches!(
        SqliteAuthorityInspection::open_existing_with_clock(
            &path,
            fixed(PROVISIONED_AT_MS),
            host.enrollment()
        ),
        Err(AuthorityInspectionError::Store(
            AuthorityStoreError::MissingIssuerHistory
        ))
    ));
    assert_eq!(witness.data_version()?, before);
    let count: i64 =
        connection.query_row("SELECT COUNT(*) FROM authority_trusted_keys", [], |row| {
            row.get(0)
        })?;
    assert_eq!(count, 0);
    Ok(())
}

#[test]
fn inspection_missing_application_stamp_preserves_typed_refusal() -> TestResult {
    let (_directory, path, owner, host) = provisioned()?;
    drop(owner);
    let connection = Connection::open(&path)?;
    connection.execute_batch("PRAGMA application_id = 0;")?;
    let witness = Witness::open(&path)?;
    let before = witness.data_version()?;
    assert!(matches!(
        SqliteAuthorityInspection::open_existing_with_clock(
            &path,
            fixed(PROVISIONED_AT_MS),
            host.enrollment()
        ),
        Err(AuthorityInspectionError::Store(
            AuthorityStoreError::Schema(SchemaRefusal::ForeignDatabase {
                found: 0,
                expected: crate::schema_version::CHIO_SQLITE_APPLICATION_ID
            })
        ))
    ));
    assert_eq!(witness.data_version()?, before);
    let application_id: i32 =
        connection.query_row("PRAGMA application_id", [], |row| row.get(0))?;
    assert_eq!(application_id, 0);
    Ok(())
}
