use super::*;
use chio_security_types::clock::{Clock, FixedClock};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn fixed(at: u64) -> Arc<dyn Clock> {
    Arc::new(FixedClock::new(at))
}

fn config() -> TrustServiceConfig {
    TrustServiceConfig {
        transport: Default::default(),
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        access: crate::trust_control::caller_credentials::tests::test_access("token"),
        receipt_trust: TrustServiceConfig::test_receipt_trust(),
        capability_issuance: None,
        sqlite_authority: None,
        receipt_db_path: None,
        receipt_query_snapshot_quota_bytes: 2_147_483_648,
        revocation_db_path: None,
        authority_seed_path: None,
        authority_db_path: None,
        authority_keyring_config_path: None,
        authority_keyring_receipt_anchor_root: None,
        budget_db_path: None,
        cluster_peer_replay_db_path: None,
        joint_authority_db_path: None,
        fiscal_runtime: None,
        enterprise_providers_file: None,
        federation_policies_file: None,
        federation_identity: None,
        runtime_attestation_import_signers_file: None,
        trust_service_attestation_seed_path: None,
        scim_lifecycle_file: None,
        verifier_policies_file: None,
        verifier_challenge_db_path: None,
        passport_statuses_file: None,
        revocation_partners_file: None,
        trusted_partner_issuers_file: None,
        trusted_passport_verifier_policy_keys_file: None,
        trusted_certifier_keys_file: None,
        trusted_checkpoint_keys_file: None,
        passport_issuance_offers_file: None,
        certification_registry_file: None,
        certification_discovery_file: None,
        issuance_policy: None,
        runtime_assurance_policy: None,
        advertise_url: None,
        allow_local_peer_urls: true,
        certification_public_metadata_ttl_seconds: 300,
        cluster_sync_interval: Duration::from_millis(25),
        authority_replication_max_future_skew_seconds: 0,
        roster_policy: None,
        capital_authority: None,
        memory_budget: chio_kernel::MemoryBudgetConfig::defaults(),
        finding_market: None,
    }
}

const ORIGINAL_SEED: u8 = 51;
const SUCCESSOR_SEED: u8 = 52;

/// A Capability enrollment pinning both peer keys, anchored at generation 1
/// activated at `anchored_at`. The observer never holds a signing handle.
#[cfg(target_os = "linux")]
fn peer_enrollment(
    anchored_at: u64,
) -> Result<Arc<chio_store_sqlite::authority::AuthorityEnrollment>, Box<dyn std::error::Error>> {
    use chio_core::crypto::AuthorityRole;
    use chio_kernel::authority::lifecycle::AuthorityKeyLifecycle;
    use chio_kernel::{AuthoritySnapshot, AuthorityTrustedKeySnapshot};

    let first = crate::test_keys::key_id(ORIGINAL_SEED);
    let anchor = chio_kernel::authority::replication::AuthorityReplicationAnchor::new(
        "startup-owner-clock".into(),
        AuthoritySnapshot {
            key_id: first,
            generation: 1,
            rotated_at: anchored_at,
            trusted_keys: vec![AuthorityTrustedKeySnapshot {
                key_id: first,
                generation: 1,
                activated_at: anchored_at,
                lifecycle: AuthorityKeyLifecycle::Active,
            }],
        },
    )?;
    let pins = crate::test_keys::pins(&[
        (AuthorityRole::Capability, ORIGINAL_SEED),
        (AuthorityRole::Capability, SUCCESSOR_SEED),
    ]);
    Ok(Arc::new(
        chio_store_sqlite::authority::AuthorityEnrollment::new(anchor, pins)?,
    ))
}

/// The peer's signed rotation to the successor key at `rotated_at`.
#[cfg(target_os = "linux")]
fn peer_rotation(
    enrollment: &chio_store_sqlite::authority::AuthorityEnrollment,
    rotated_at: u64,
) -> Result<chio_kernel::authority::replication::SignedAuthoritySnapshot, Box<dyn std::error::Error>>
{
    use chio_core::crypto::AuthorityRole;
    use chio_kernel::authority::replication::{SignedAuthoritySnapshot, SignedAuthorityTransition};

    let anchor = enrollment.anchor();
    let transition = SignedAuthorityTransition::sign(
        anchor,
        &anchor.snapshot,
        &anchor.commitment()?,
        &crate::test_keys::public_key(SUCCESSOR_SEED),
        rotated_at,
        &crate::test_keys::role_signer(ORIGINAL_SEED, AuthorityRole::Capability),
        enrollment.keys(),
    )?;
    Ok(SignedAuthoritySnapshot::sign(
        anchor,
        vec![transition],
        rotated_at,
        &crate::test_keys::role_signer(SUCCESSOR_SEED, AuthorityRole::Capability),
        enrollment.keys(),
    )?)
}

/// An observer host at `path` whose clock is the startup clock.
#[cfg(target_os = "linux")]
fn observer_host(
    config: &TrustServiceConfig,
    path: &std::path::Path,
    at: u64,
    enrollment: &Arc<chio_store_sqlite::authority::AuthorityEnrollment>,
) -> Result<Arc<crate::issuance::SqliteAuthorityHost>, Box<dyn std::error::Error>> {
    Ok(crate::issuance::SqliteAuthorityHost::observer(
        path.to_path_buf(),
        fixed(at),
        config.authority_replication_clock_policy()?,
        Arc::clone(enrollment),
    )?)
}

#[cfg(target_os = "linux")]
#[test]
fn final_f11_startup_owner_uses_configured_clock_and_skew_without_future_floor_poisoning(
) -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let follower_path = directory.path().join("follower.sqlite3");
    let enrollment = peer_enrollment(100)?;
    let rotation = peer_rotation(&enrollment, 160)?;
    let mut config = config();
    config.authority_db_path = Some(follower_path.clone());
    config.authority_replication_max_future_skew_seconds = 60;
    let host = observer_host(&config, &follower_path, 101, &enrollment)?;
    {
        let follower = SqliteCapabilityAuthority::provision(
            host.path(),
            host.clock(),
            host.policy(),
            host.enrollment(),
            None,
        )?;
        assert!(follower.apply_signed_snapshot(&rotation)?);
    }
    config.sqlite_authority = Some(Arc::clone(&host));
    provision_service_authority(&config, host.clock())?;
    let reopened = chio_store_sqlite::authority::SqliteAuthorityInspection::open_existing_with_clock_and_replication_policy(
        &follower_path, host.clock(), host.policy(), host.enrollment(),
    )?;
    let status = reopened.verification_status()?.status;
    assert_eq!(status.generation, 2);
    assert!(
        !status
            .trusted_public_keys
            .contains(&crate::test_keys::public_key(SUCCESSOR_SEED)),
        "startup activated a future issuer"
    );
    drop(reopened);
    let earlier = observer_host(&config, &follower_path, 100, &enrollment)?;
    config.sqlite_authority = Some(Arc::clone(&earlier));
    assert!(matches!(
        provision_service_authority(&config, earlier.clock()),
        Err(CliError::AuthorityStore(
            chio_kernel::AuthorityStoreError::Clock(
                chio_security_types::clock::ClockError::WallClockRegression
            )
        ))
    ));
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn final_f11_startup_owner_keeps_zero_skew_refusal_explicit() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let path = directory.path().join("source.sqlite3");
    let enrollment = peer_enrollment(90)?;
    let mut config = config();
    config.authority_db_path = Some(path.clone());
    let host = observer_host(&config, &path, 100, &enrollment)?;
    drop(SqliteCapabilityAuthority::provision(
        host.path(),
        host.clock(),
        host.policy(),
        host.enrollment(),
        None,
    )?);
    config.sqlite_authority = Some(Arc::clone(&host));
    provision_service_authority(&config, host.clock())?;
    let earlier = observer_host(&config, &path, 99, &enrollment)?;
    config.sqlite_authority = Some(Arc::clone(&earlier));
    assert!(matches!(
        provision_service_authority(&config, earlier.clock()),
        Err(CliError::AuthorityStore(
            chio_kernel::AuthorityStoreError::Clock(
                chio_security_types::clock::ClockError::WallClockRegression
            )
        ))
    ));
    Ok(())
}

#[test]
fn final_f11_startup_owner_never_recreates_keyring_owned_plain_seed() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let seed = directory.path().join("keyring-owned.seed");
    let mut config = config();
    config.authority_seed_path = Some(seed.clone());
    config.authority_keyring_config_path = Some(directory.path().join("keyring.json"));
    provision_service_authority(&config, fixed(100))?;
    assert!(
        !seed.exists(),
        "plain owner provisioning recreated keyring custody"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn missing_seed_cannot_become_a_signing_authority_during_startup() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let seed = directory.path().join("absent.seed");
    let mut config = config();
    config.authority_seed_path = Some(seed.clone());
    assert!(matches!(
        provision_service_authority(&config, fixed(100)),
        Err(CliError::MissingSeed {
            binding: crate::SeedBinding::Role(chio_core::crypto::AuthorityRole::Capability),
            path,
        }) if path == seed
    ));
    assert!(std::fs::read_dir(directory.path())?.next().is_none());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn missing_authority_database_cannot_be_bootstrapped_on_open() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let path = directory.path().join("absent.sqlite3");
    let enrollment = peer_enrollment(90)?;
    let mut config = config();
    config.authority_db_path = Some(path.clone());
    let host = observer_host(&config, &path, 100, &enrollment)?;
    config.sqlite_authority = Some(Arc::clone(&host));
    assert!(matches!(
        provision_service_authority(&config, host.clock()),
        Err(CliError::AuthorityStore(
            chio_kernel::AuthorityStoreError::MissingIdentity
        ))
    ));
    assert!(std::fs::read_dir(directory.path())?.next().is_none());
    Ok(())
}

#[test]
fn keyring_cannot_start_without_external_enrollment() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let mut config = config();
    config.authority_keyring_config_path = Some(directory.path().join("keyring.json"));
    config.authority_seed_path = Some(directory.path().join("authority.seed"));
    let Err(error) = check_keyring_enrollment(&config) else {
        return Err("a path alone must not authorize the keyring".into());
    };
    assert!(error.to_string().contains("enrolled Capability custody"));
    assert!(std::fs::read_dir(directory.path())?.next().is_none());
    Ok(())
}
