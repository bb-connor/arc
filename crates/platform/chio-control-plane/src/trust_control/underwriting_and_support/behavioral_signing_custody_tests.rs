//! Report signing uses the TrustServiceAttestation custody the operator
//! already provisioned. It never reads, creates or writes the Capability
//! authority's custody.

use super::underwriting_and_support_tests::minimal_trust_service_config;
use super::*;
use crate::issuance::test_authority_head::{
    install_chain_authority, install_single_key_authority, TestAuthorityChain,
};
use chio_core::crypto::AuthorityRole;
use chio_test_support::prelude::TestResultOk;
use rusqlite::{Connection, OpenFlags};
use std::os::unix::fs::PermissionsExt;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The Capability head of the SQLite authority these tests install. It is
/// disjoint from the Receipt key (71), the test kernel key (41) and the
/// TrustServiceAttestation key (88).
const CAPABILITY_SEED: u8 = 72;
/// The enrolled Capability successor.
const SUCCESSOR_SEED: u8 = 73;

/// Write the provisioned TrustServiceAttestation seed file for the fixture
/// attestation key.
fn write_attestation_seed(path: &Path) -> Result<(), CliError> {
    let digits = format!("{:02x}", crate::test_keys::TSA_SEED).repeat(32);
    let line = format!(
        "chio-seed.v1 {} {digits}\n",
        AuthorityRole::TrustServiceAttestation.as_str()
    );
    crate::durable_admission::write_private_file_atomically(path, line.as_bytes())
}

fn attestation_pins() -> chio_core::crypto::DisjointRoleKeys {
    crate::test_keys::pins(&[(
        AuthorityRole::TrustServiceAttestation,
        crate::test_keys::TSA_SEED,
    )])
    .test_expect("test role pins")
}

fn feed_query() -> BehavioralFeedQuery {
    BehavioralFeedQuery {
        read_context: Some(chio_kernel::ReceiptReadContext::admin_service()),
        ..BehavioralFeedQuery::default()
    }
}

fn signed_feed(
    config: &TrustServiceConfig,
    store: &SqliteReceiptStore,
    signers: &ExportSigners<'_>,
) -> Result<SignedBehavioralFeed, CliError> {
    super::super::reports::build_signed_behavioral_feed(
        store,
        None,
        signers,
        &feed_query(),
        &config.receipt_trust,
    )
}

#[test]
fn behavioral_signer_reads_the_existing_attestation_seed_without_replacing_it() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let (mut config, _, store) = minimal_trust_service_config(directory.path());
    let custody = chio_test_support::private_tempdir()?;
    let seed = custody.path().join("attestation.seed");
    write_attestation_seed(&seed)?;
    let original = std::fs::read(&seed)?;
    config.trust_service_attestation_seed_path = Some(seed.clone());

    let attestation = super::super::attestation_import_signers::load_attestation_signer(&config)?
        .ok_or("the provisioned attestation seed was not loaded")?;
    assert_eq!(
        attestation.public_key(),
        &crate::test_keys::public_key(crate::test_keys::TSA_SEED)
    );
    assert_eq!(std::fs::read(&seed)?, original);

    let feed = signed_feed(
        &config,
        &store,
        &ExportSigners::new(Some(attestation.signer()), None),
    )?;
    assert_eq!(
        feed.signer,
        crate::test_keys::key_id(crate::test_keys::TSA_SEED)
    );
    feed.verify(&attestation_pins())?;
    assert_eq!(std::fs::read(&seed)?, original);
    Ok(())
}

#[test]
fn behavioral_signer_refuses_a_missing_attestation_seed_without_creating_custody() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let (mut config, _, _) = minimal_trust_service_config(directory.path());
    let custody = chio_test_support::private_tempdir()?;
    let seed = custody.path().join("attestation.seed");
    config.trust_service_attestation_seed_path = Some(seed.clone());

    let result = super::super::attestation_import_signers::load_attestation_signer(&config);
    assert!(
        matches!(result, Err(CliError::MissingSeed { .. })) && !seed.exists(),
        "report signing accepted absent seed custody or created a new seed"
    );
    assert!(std::fs::read_dir(custody.path())?.next().is_none());
    Ok(())
}

#[test]
fn behavioral_signer_refuses_a_missing_database_without_creating_files() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let (mut config, _, store) = minimal_trust_service_config(directory.path());
    let custody = chio_test_support::private_tempdir()?;
    for path in [
        custody.path().join("authority.sqlite3"),
        custody.path().join("missing/authority.sqlite3"),
    ] {
        config.authority_db_path = Some(path.clone());
        let attestation =
            super::super::attestation_import_signers::load_attestation_signer(&config)?;
        assert!(attestation.is_none());
        let result = signed_feed(&config, &store, &ExportSigners::new(None, None));
        assert!(
            matches!(&result, Err(error) if error.to_string().contains(TRUST_SERVICE_ATTESTATION_UNAVAILABLE))
                && !path.exists(),
            "report signing used Capability database custody or created a database"
        );
        assert!(std::fs::read_dir(custody.path())?.next().is_none());
    }
    Ok(())
}

#[test]
fn behavioral_signer_refuses_an_empty_database_without_creating_a_schema() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let (mut config, _, store) = minimal_trust_service_config(directory.path());
    let custody = chio_test_support::private_tempdir()?;
    let path = custody.path().join("authority.sqlite3");
    std::fs::write(&path, [])?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    config.authority_db_path = Some(path.clone());

    let result = signed_feed(&config, &store, &ExportSigners::new(None, None));
    assert!(
        matches!(&result, Err(error) if error.to_string().contains(TRUST_SERVICE_ATTESTATION_UNAVAILABLE))
            && std::fs::metadata(&path)?.len() == 0,
        "report signing bootstrapped an empty authority database"
    );
    let attestation = crate::test_keys::tsa_signer();
    let feed = signed_feed(
        &config,
        &store,
        &ExportSigners::new(Some(&attestation), None),
    )?;
    feed.verify(&attestation_pins())?;
    assert_eq!(
        std::fs::metadata(&path)?.len(),
        0,
        "attestation signing bootstrapped an empty authority database"
    );
    let entries = std::fs::read_dir(custody.path())?.collect::<Result<Vec<_>, _>>()?;
    assert_eq!(entries.len(), 1, "report signing created database sidecars");
    Ok(())
}

#[test]
fn behavioral_signer_reads_a_provisioned_database_without_committing_a_write() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let (mut config, _, store) = minimal_trust_service_config(directory.path());
    let path = directory.path().join("authority.sqlite3");
    let _kernel = install_single_key_authority(
        &mut config,
        &path,
        crate::test_keys::keypair(CAPABILITY_SEED),
        chio_test_support::clock::clock(),
        chio_test_support::clock::unix_seconds(),
    )?;
    let witness = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let data_version = || witness.query_row("PRAGMA data_version", [], |row| row.get::<_, i64>(0));
    let clock_floor = || {
        witness.query_row(
            "SELECT observed_ms FROM authority_state WHERE singleton_id = 1",
            [],
            |row| row.get::<_, i64>(0),
        )
    };
    let original_version = data_version()?;
    let original_floor = clock_floor()?;

    let attestation = crate::test_keys::tsa_signer();
    let feed = signed_feed(
        &config,
        &store,
        &ExportSigners::new(Some(&attestation), config.capability_issuance.as_deref()),
    )?;
    assert_eq!(
        feed.signer,
        crate::test_keys::key_id(crate::test_keys::TSA_SEED)
    );
    feed.verify(&attestation_pins())?;
    assert_eq!(
        data_version()?,
        original_version,
        "report signer committed a write"
    );
    assert_eq!(
        clock_floor()?,
        original_floor,
        "report signer advanced the clock floor"
    );
    Ok(())
}

#[test]
fn behavioral_signer_keeps_persisted_millisecond_floor_refusal() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let (mut config, _, store) = minimal_trust_service_config(directory.path());
    let path = directory.path().join("authority.sqlite3");
    let _kernel = install_single_key_authority(
        &mut config,
        &path,
        crate::test_keys::keypair(CAPABILITY_SEED),
        chio_test_support::clock::clock(),
        chio_test_support::clock::unix_seconds(),
    )?;
    let raw = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    let future_floor = i64::try_from(chio_test_support::clock::unix_millis())?
        .checked_add(86_400_000)
        .ok_or("fixture clock floor overflow")?;
    raw.execute(
        "UPDATE authority_state SET observed_ms = ?1 WHERE singleton_id = 1",
        [future_floor],
    )?;
    let witness = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let version: i64 = witness.query_row("PRAGMA data_version", [], |row| row.get(0))?;

    // The attestation-signed report neither consults nor repairs the
    // Capability authority's clock floor.
    let attestation = crate::test_keys::tsa_signer();
    let feed = signed_feed(
        &config,
        &store,
        &ExportSigners::new(Some(&attestation), config.capability_issuance.as_deref()),
    )?;
    feed.verify(&attestation_pins())?;
    // The Capability authority itself still refuses the regressed clock.
    let host = config
        .sqlite_authority
        .as_ref()
        .ok_or("no SQLite authority host")?;
    assert!(matches!(
        host.open_existing(),
        Err(chio_kernel::AuthorityStoreError::Clock(
            chio_security_types::clock::ClockError::WallClockRegression
        ))
    ));
    let persisted: i64 = witness.query_row(
        "SELECT observed_ms FROM authority_state WHERE singleton_id = 1",
        [],
        |row| row.get(0),
    )?;
    let after_version: i64 = witness.query_row("PRAGMA data_version", [], |row| row.get(0))?;
    assert_eq!(persisted, future_floor);
    assert_eq!(after_version, version, "clock refusal committed a write");
    Ok(())
}

#[test]
fn behavioral_report_keeps_attestation_signer_after_capability_rotation() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let (mut config, _, store) = minimal_trust_service_config(directory.path());
    let chain = TestAuthorityChain::new(
        "behavioral-local-observation",
        &[CAPABILITY_SEED, SUCCESSOR_SEED],
        chio_test_support::clock::unix_seconds(),
        None,
    )?;
    let kernel = install_chain_authority(
        &mut config,
        &directory.path().join("authority.sqlite3"),
        &chain,
        chio_test_support::clock::clock(),
    )?;
    let writer = config
        .sqlite_authority
        .as_ref()
        .ok_or("no SQLite authority host")?
        .open_existing()?;
    let original = writer.status()?;
    writer.initialize_replication("behavioral-local-observation")?;
    let rotated = kernel.rotate(&chain, &writer, SUCCESSOR_SEED, None)?;
    assert_ne!(rotated.public_key, original.public_key);
    assert_eq!(
        rotated.public_key,
        crate::test_keys::public_key(SUCCESSOR_SEED)
    );

    let attestation = crate::test_keys::tsa_signer();
    let feed = signed_feed(
        &config,
        &store,
        &ExportSigners::new(Some(&attestation), config.capability_issuance.as_deref()),
    )?;
    assert_eq!(
        feed.signer,
        crate::test_keys::key_id(crate::test_keys::TSA_SEED)
    );
    // Neither Capability head, pinned for the feed role, resolves the signer.
    for seed in [CAPABILITY_SEED, SUCCESSOR_SEED] {
        let capability_pins =
            crate::test_keys::pins(&[(AuthorityRole::TrustServiceAttestation, seed)])?;
        assert!(feed.clone().verify(&capability_pins).is_err());
    }
    feed.verify(&attestation_pins())?;
    Ok(())
}
