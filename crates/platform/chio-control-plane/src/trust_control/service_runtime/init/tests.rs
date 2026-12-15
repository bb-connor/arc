#![cfg(test)]

use super::cluster_join_budget;
use super::{
    await_receipt_writer, await_receipt_writer_seed, open_configured_joint_authority_store,
    open_service_receipt_store, validate_finding_purchase_runtime_dependencies,
    validate_injected_joint_authority_store, ReceiptWriterStartup, ServiceReceiptStoreKeys,
    SqliteAuthorityStore, SqliteReceiptStore, TrustServiceConfig,
};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[tokio::test]
async fn trust_transport_denies_public_plaintext_before_store_creation(
) -> Result<(), Box<dyn std::error::Error>> {
    let directory = chio_test_support::private_tempdir()?;
    let database = directory.path().join("must-not-exist.db");
    let mut config = test_config(database.clone());
    config.listen = "0.0.0.0:0".parse()?;
    let error = super::serve_async(config, None, None, None, None, None, None)
        .await
        .err()
        .ok_or("unsafe listener started")?;
    assert!(error.to_string().contains("non-loopback"));
    assert!(!database.exists());
    Ok(())
}

#[tokio::test]
async fn trust_transport_serves_authenticated_requests_over_tls(
) -> Result<(), Box<dyn std::error::Error>> {
    let directory = chio_test_support::private_tempdir()?;
    let identity = chio_pki::fixtures::chio_fixture(&["localhost"])?;
    let cert = directory.path().join("cert.pem");
    let key = directory.path().join("key.pem");
    std::fs::write(&cert, &identity.leaf_pem)?;
    std::fs::write(&key, &identity.leaf_key_pem)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600))?;
    }
    let reservation = std::net::TcpListener::bind("127.0.0.1:0")?;
    let address = reservation.local_addr()?;
    drop(reservation);
    let mut config = test_config(directory.path().join("unused.db"));
    config.joint_authority_db_path = None;
    config.revocation_db_path = Some(directory.path().join("revocations.db"));
    config.listen = address;
    config.transport = chio_http_serve::ServerTransportConfig {
        tls_cert: Some(cert),
        tls_key: Some(key),
        allow_plaintext: false,
        tls_profile: chio_http_serve::ListenerProfile::Chio,
    };
    let server = tokio::spawn(super::serve_async(
        config, None, None, None, None, None, None,
    ));
    let trust = chio_tls::ChioTrust::from_roots(vec![identity.root_der.clone()])?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .tls_backend_preconfigured(chio_tls::chio_client(&trust, None, &[b"http/1.1"])?)
        .build()?;
    let response = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(response) = client
                .get(format!(
                    "https://localhost:{}{}",
                    address.port(),
                    super::REVOCATIONS_PATH
                ))
                .bearer_auth("service-token")
                .send()
                .await
            {
                break response;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await?;
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    server.abort();
    let _ = server.await;
    Ok(())
}

fn test_config(joint_authority_db_path: PathBuf) -> TrustServiceConfig {
    TrustServiceConfig {
        transport: Default::default(),
        listen: "127.0.0.1:0"
            .parse()
            .unwrap_or_else(|error| panic!("fixed loopback address must parse: {error}")),
        access: crate::trust_control::caller_credentials::tests::test_access("service-token"),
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
        joint_authority_db_path: Some(joint_authority_db_path),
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

#[cfg(unix)]
fn secure_directory(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
}

/// The cluster-loop join must not add a second wait on top of the HTTP drain:
/// for every point at which the drain could return, the drain time already
/// spent plus the join budget it hands out stays within one drain window, so
/// the whole teardown fits the platform stop grace rather than overrunning it
/// and being escalated to a kill.
#[test]
fn cluster_join_never_extends_teardown_past_the_drain_window() {
    let drain = Duration::from_secs(25);
    // A drain that ran to its deadline leaves no budget at all.
    assert_eq!(cluster_join_budget(drain, drain), Duration::ZERO);
    for elapsed_ms in [0u64, 1_000, 12_500, 24_000, 25_000] {
        let elapsed = Duration::from_millis(elapsed_ms).min(drain);
        assert!(
            elapsed + cluster_join_budget(drain, elapsed) <= drain,
            "teardown at elapsed={elapsed:?} must stay within the drain window"
        );
    }
}

#[test]
fn purchase_runtime_requires_rail_and_authority_status_resolution() {
    assert!(validate_finding_purchase_runtime_dependencies(false, false, false).is_ok());
    assert!(validate_finding_purchase_runtime_dependencies(true, true, true).is_ok());

    let Err(missing_rail) = validate_finding_purchase_runtime_dependencies(true, false, true)
    else {
        panic!("purchase runtime without a rail must fail closed");
    };
    assert!(missing_rail.to_string().contains("settlement rail"));

    let Err(missing_status) = validate_finding_purchase_runtime_dependencies(true, true, false)
    else {
        panic!("purchase runtime without status resolution must fail closed");
    };
    assert!(missing_status
        .to_string()
        .contains("authority-status resolver"));
}

#[cfg(unix)]
#[test]
fn injected_challenge_authority_must_match_configured_database(
) -> Result<(), Box<dyn std::error::Error>> {
    let temp = chio_test_support::private_tempdir()?;
    secure_directory(temp.path())?;
    let configured_database = temp.path().join("configured.db");
    let configured_locks = temp.path().join("configured-locks");
    let injected_database = temp.path().join("injected.db");
    let injected_locks = temp.path().join("injected-locks");
    std::fs::create_dir(&configured_locks)?;
    secure_directory(&configured_locks)?;
    std::fs::create_dir(&injected_locks)?;
    secure_directory(&injected_locks)?;
    SqliteAuthorityStore::provision(&configured_database, &configured_locks)?;
    SqliteAuthorityStore::provision(&injected_database, &injected_locks)?;
    let injected = SqliteAuthorityStore::open_serving(&injected_database, &injected_locks)?;

    let matching = test_config(injected_database);
    validate_injected_joint_authority_store(&matching, &injected)?;

    let mismatched = test_config(configured_database);
    let error = match validate_injected_joint_authority_store(&mismatched, &injected) {
        Ok(()) => panic!("a different configured authority database must fail closed"),
        Err(error) => error,
    };
    assert!(error.to_string().contains("does not match"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn configured_joint_authority_hardens_an_existing_lock_root(
) -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;

    let temp = chio_test_support::private_tempdir()?;
    secure_directory(temp.path())?;
    let database = temp.path().join("joint-authority.db");
    let lock_root = crate::durable_admission_lock_root(&database)?;
    std::fs::create_dir(&lock_root)?;
    std::fs::set_permissions(&lock_root, std::fs::Permissions::from_mode(0o775))?;

    let store = open_configured_joint_authority_store(&test_config(database))?
        .ok_or("configured authority store was not opened")?;
    assert_eq!(
        std::fs::metadata(&lock_root)?.permissions().mode() & 0o077,
        0,
        "startup must remove group and other access before provisioning"
    );
    drop(store);
    Ok(())
}

/// The `Receipt` key `TrustServiceConfig::test_receipt_trust` enrolls.
const RECEIPT_SEED: u8 = 71;
/// The `Checkpoint` key of the startup history; never a `Receipt` key.
const CHECKPOINT_SEED: u8 = 72;

fn signed_receipt(
    index: usize,
) -> Result<chio_core::receipt::body::ChioReceipt, Box<dyn std::error::Error>> {
    use chio_core::receipt::body::{ChioReceipt, ChioReceiptBody};
    use chio_core::receipt::decision::{Decision, ToolCallAction};
    Ok(ChioReceipt::sign(
        ChioReceiptBody {
            id: format!("startup-receipt-{index}"),
            timestamp: 100,
            capability_id: "startup-capability".to_string(),
            tool_server: "startup-server".to_string(),
            tool_name: "startup-tool".to_string(),
            action: ToolCallAction::from_parameters(serde_json::json!({ "index": index }))?,
            decision: Some(Decision::Allow),
            receipt_kind: Default::default(),
            boundary_class: Default::default(),
            observation_outcome: None,
            tool_origin: Default::default(),
            redaction_mode: Default::default(),
            actor_chain: Vec::new(),
            content_hash: format!("content-{index}"),
            policy_hash: "startup-policy".to_string(),
            evidence: Vec::new(),
            metadata: None,
            trust_level: chio_core::receipt::kinds::TrustLevel::default(),
            tenant_id: None,
            signer: crate::test_keys::key_id(RECEIPT_SEED),
            subject: None,
        },
        &crate::test_keys::role_signer(
            RECEIPT_SEED,
            chio_core::crypto::AuthorityRole::Receipt,
        ),
    )?)
}

/// The `Checkpoint` pins of the startup history.
fn checkpoint_pins() -> std::sync::Arc<dyn chio_core::crypto::RoleKeyResolver + Send + Sync> {
    std::sync::Arc::new(crate::test_keys::pins(&[(
        chio_core::crypto::AuthorityRole::Checkpoint,
        CHECKPOINT_SEED,
    )]))
}

/// A service config whose checkpoint keys file pins `CHECKPOINT_SEED`.
fn checkpoint_pinned_config(directory: &Path) -> TrustServiceConfig {
    let pins = directory.join("trusted-checkpoint-keys.json");
    crate::test_keys::write_pinned_key_file(&pins, &[CHECKPOINT_SEED]);
    let mut config = test_config(directory.join("unused-joint.sqlite3"));
    config.joint_authority_db_path = None;
    config.trusted_checkpoint_keys_file = Some(pins);
    config
}

/// The startup history's background checkpoint signer.
fn checkpoint_signer() -> chio_store_sqlite::BackgroundCheckpointSigner {
    chio_store_sqlite::BackgroundCheckpointSigner {
        signer: crate::test_keys::shared_role_signer(
            CHECKPOINT_SEED,
            chio_core::crypto::AuthorityRole::Checkpoint,
        ),
        max_batch: 10,
    }
}

/// Persist `receipts` signed receipts under checkpoints of ten.
fn checkpointed_history(path: &Path, receipts: usize) -> Result<(), Box<dyn std::error::Error>> {
    use chio_kernel::ReceiptStore;
    let store = SqliteReceiptStore::open(
        path,
        chio_store_sqlite::ReceiptStoreTrust::new(TrustServiceConfig::test_receipt_trust())
            .with_checkpoint_signer_keys(checkpoint_pins()),
    )?;
    store.enable_background_checkpoints(checkpoint_signer())?;
    for index in 0..receipts {
        store.append_chio_receipt(&signed_receipt(index)?)?;
    }
    store.flush_receipt_writes()?;
    Ok(())
}

#[test]
fn startup_refuses_a_receipt_history_that_fails_verification(
) -> Result<(), Box<dyn std::error::Error>> {
    let temp = chio_test_support::private_tempdir()?;
    let database = temp.path().join("receipts.sqlite3");
    let receipt_trust = TrustServiceConfig::test_receipt_trust();
    let selected = receipt_trust.snapshot()?;
    checkpointed_history(&database, 20)?;
    let tamper = rusqlite::Connection::open(&database)?;
    let triggers = tamper
        .prepare(
            "SELECT name, sql FROM sqlite_master
             WHERE type = 'trigger' AND tbl_name = 'checkpoint_tree_heads'",
        )?
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    for (trigger, _) in &triggers {
        tamper.execute_batch(&format!("DROP TRIGGER \"{trigger}\""))?;
    }
    // The interior checkpoint's tree-head projection no longer mirrors its
    // signed row.
    assert_eq!(
        tamper.execute(
            "UPDATE checkpoint_tree_heads SET issued_at = issued_at + 1 WHERE checkpoint_seq = 1",
            [],
        )?,
        1
    );
    for (_, sql) in triggers {
        tamper.execute_batch(&sql)?;
    }
    drop(tamper);

    let keys = ServiceReceiptStoreKeys::load(&checkpoint_pinned_config(temp.path()))?;
    let error = match open_service_receipt_store(Some(&database), receipt_trust, &selected, &keys) {
        Ok(_) => panic!("a receipt history that fails verification must refuse startup"),
        Err(error) => error.to_string(),
    };
    // Checkpoint projections verify under the pinned Checkpoint keys, so the
    // writer's seed refuses the history rather than the open itself.
    assert!(
        error.contains("trust-control receipt writer failed startup readiness")
            && error.contains("tree head projection for checkpoint 1 diverges"),
        "{error}"
    );
    Ok(())
}

#[test]
fn startup_serves_while_its_one_writer_still_verifies_a_healthy_history(
) -> Result<(), Box<dyn std::error::Error>> {
    let receipt_trust = TrustServiceConfig::test_receipt_trust();
    let selected = receipt_trust.snapshot()?;
    let temp = chio_test_support::private_tempdir()?;
    let keys = ServiceReceiptStoreKeys::load(&checkpoint_pinned_config(temp.path()))?;
    assert!(open_service_receipt_store(None, receipt_trust.clone(), &selected, &keys)?.is_none());
    let database = temp.path().join("receipts.sqlite3");
    checkpointed_history(&database, 200)?;

    // A writer probed before its seed finishes is never a startup failure; the
    // store crate holds a seed to prove the Seeding state deterministically.
    let store = SqliteReceiptStore::open(
        &database,
        chio_store_sqlite::ReceiptStoreTrust::new(receipt_trust.clone())
            .with_checkpoint_signer_keys(checkpoint_pins()),
    )?;
    store.require_current_receipt_trust(&selected)?;
    assert!(matches!(
        await_receipt_writer(&store, Duration::ZERO)?,
        ReceiptWriterStartup::Seeding | ReceiptWriterStartup::Ready
    ));
    // The same writer finishes its seed; nothing reopened or reseeded it, and
    // polling far more often than the seed takes is never a cutoff.
    await_receipt_writer_seed(&store, Duration::from_millis(1))?;
    assert_eq!(
        await_receipt_writer(&store, Duration::from_secs(30))?,
        ReceiptWriterStartup::Ready
    );

    let shared = open_service_receipt_store(Some(&database), receipt_trust, &selected, &keys)?
        .ok_or("store was not opened")?;
    shared.require_current_receipt_trust(&selected)?;
    assert!(shared.writer_joins_on_reaper());
    Ok(())
}

/// `kernel_inputs`' Capability slot; never a `Receipt` or `Checkpoint` key.
const CAPABILITY_SEED: u8 = 43;

/// A service pinning the Checkpoint key its history signs with accepts that
/// checkpoint, and serves a signed lineage read under the runtime authority.
#[test]
fn pinned_checkpoint_keys_and_runtime_authority_serve_the_service_store(
) -> Result<(), Box<dyn std::error::Error>> {
    use chio_kernel::ReceiptStore;
    let temp = chio_test_support::private_tempdir()?;
    let kernel = crate::build_kernel_with_clock(
        crate::kernel_builder::tests::policy_fixture(),
        crate::kernel_builder::tests::inputs(crate::test_keys::keypair(41))?,
        std::sync::Arc::new(chio_security_types::clock::SystemClock),
    )?;
    let mut config = checkpoint_pinned_config(temp.path());
    config.capability_issuance = Some(std::sync::Arc::new(
        crate::issuance::CapabilityIssuanceSource::new(&kernel, || {
            Err(chio_kernel::KernelError::UntrustedIssuer)
        }),
    ));
    let keys = ServiceReceiptStoreKeys::load(&config)?;
    keys.bind_attestation(
        crate::trust_control::attestation_import_signers::test_fixture::attestation().public_key(),
    )?;
    let selected = config.receipt_trust.snapshot()?;
    let store = open_service_receipt_store(
        Some(&temp.path().join("receipts.sqlite3")),
        config.receipt_trust.clone(),
        &selected,
        &keys,
    )?
    .ok_or("store was not opened")?;

    store.enable_background_checkpoints(checkpoint_signer())?;
    for index in 0..10 {
        store.append_chio_receipt(&signed_receipt(index)?)?;
    }
    store.flush_receipt_writes()?;
    assert_ne!(store.latest_checkpointed_entry_seq()?, 0);

    let capability = chio_core::capability::token::CapabilityToken::sign(
        chio_core::capability::token::CapabilityTokenBody {
            id: "startup-lineage".to_string(),
            issuer: crate::test_keys::key_id(CAPABILITY_SEED),
            subject: crate::test_keys::key_id(74),
            scope: chio_core::capability::scope::ChioScope::default(),
            issued_at: 1_000,
            expires_at: 9_000,
            delegation_chain: vec![],
            aggregate_invocation_budget: None,
        },
        &crate::test_keys::capability_signer(CAPABILITY_SEED),
    )?;
    store.record_capability_snapshot(&capability, None)?;
    let lineage = store
        .get_lineage(&capability.id)?
        .ok_or("the service store did not serve the recorded lineage")?;
    assert_eq!(lineage.capability_id, capability.id);
    Ok(())
}

/// Without a checkpoint keys file the store refuses every checkpoint, and the
/// HTTP layer names that refusal as a 503.
#[test]
fn unpinned_checkpoint_keys_refuse_checkpoints_with_the_named_503(
) -> Result<(), Box<dyn std::error::Error>> {
    let temp = chio_test_support::private_tempdir()?;
    let mut config = test_config(temp.path().join("unused-joint.sqlite3"));
    config.joint_authority_db_path = None;
    let keys = ServiceReceiptStoreKeys::load(&config)?;
    let selected = config.receipt_trust.snapshot()?;
    let store = open_service_receipt_store(
        Some(&temp.path().join("receipts.sqlite3")),
        config.receipt_trust.clone(),
        &selected,
        &keys,
    )?
    .ok_or("store was not opened")?;
    let Err(error) = store.enable_background_checkpoints(checkpoint_signer()) else {
        return Err("a store without pinned Checkpoint keys accepted a checkpoint signer".into());
    };
    let refused = crate::trust_control::trust_http_error_from_receipt_store(error);
    assert_eq!(refused.status, axum::http::StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        refused
            .message
            .starts_with(crate::trust_control::CHECKPOINT_KEYS_UNCONFIGURED),
        "{}",
        refused.message
    );
    Ok(())
}

#[tokio::test]
async fn a_malformed_checkpoint_keys_file_refuses_startup() -> Result<(), Box<dyn std::error::Error>>
{
    let directory = chio_test_support::private_tempdir()?;
    let database = directory.path().join("must-not-exist.db");
    let pins = directory.path().join("trusted-checkpoint-keys.json");
    std::fs::write(&pins, br#"{"signerPublicKeys":["not-a-pk1-key"]}"#)?;
    let mut config = test_config(database.clone());
    config.trusted_checkpoint_keys_file = Some(pins.clone());
    let error = super::serve_async(config, None, None, None, None, None, None)
        .await
        .err()
        .ok_or("a malformed checkpoint keys file started the service")?;
    let message = error.to_string();
    assert!(
        message.contains("pinned key file") && message.contains(&pins.display().to_string()),
        "{message}"
    );
    assert!(!database.exists());
    Ok(())
}

#[cfg(target_os = "linux")]
mod snapshot_recovery {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    struct Fixture {
        directory: tempfile::TempDir,
        database: PathBuf,
        abandoned: PathBuf,
        original_database: Vec<u8>,
    }

    impl Fixture {
        /// A foreign database, plus an abandoned snapshot of the receipt
        /// database named `receipts` in the same directory.
        fn new(receipts: &str) -> Result<Self, Box<dyn std::error::Error>> {
            let directory = chio_test_support::private_tempdir()?;
            let database = directory.path().join("foreign.sqlite3");
            let connection = rusqlite::Connection::open(&database)?;
            connection.execute_batch(
                "CREATE TABLE unrelated(value INTEGER); INSERT INTO unrelated VALUES (42)",
            )?;
            drop(connection);
            fs::set_permissions(&database, fs::Permissions::from_mode(0o600))?;
            let original_database = fs::read(&database)?;

            // Model the on-disk liveness state after owner death: no handle
            // holds the child lock. Actual SIGKILL behavior is covered by the
            // backing crate's killed-owner controls.
            let digest = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(receipts.as_bytes()));
            let parent = directory.path().join(format!(
                "chio-receipt-snapshots-{}-{}",
                rustix::process::geteuid().as_raw(),
                &digest[..16]
            ));
            fs::DirBuilder::new().mode(0o700).create(&parent)?;
            let cursor = parent.join("reclaim-cursor");
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&cursor)?;
            fs::write(cursor, 0_u64.to_le_bytes())?;
            let abandoned = parent.join("01900000-0000-7000-8000-000000000001");
            fs::DirBuilder::new().mode(0o700).create(&abandoned)?;
            let snapshot = abandoned.join("snapshot.sqlite3");
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&snapshot)?;
            fs::write(snapshot, b"abandoned private projection")?;
            Ok(Self {
                directory,
                database,
                abandoned,
                original_database,
            })
        }

        fn assert_reclaimed_before_open_refusal(&self) -> TestResult {
            assert_eq!(fs::read(&self.database)?, self.original_database);
            assert!(
                !self.abandoned.exists(),
                "receipt-store open refused before abandoned snapshot space was reclaimed"
            );
            Ok(())
        }
    }

    /// Write the private `capability` role seed file of `seed`'s key.
    fn write_capability_seed(path: &Path, seed: u8) -> TestResult {
        use std::io::Write;
        let encoded = chio_keyring::seed_file::RoleSeed::encode(
            chio_keyring::seed_file::SeedBinding::Role(chio_core::crypto::AuthorityRole::Capability),
            &[seed; 32],
        );
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(&encoded)?;
        file.sync_all()?;
        assert_eq!(
            crate::load_role_seed(
                path,
                crate::SeedBinding::Role(chio_core::crypto::AuthorityRole::Capability),
            )?
            .public_key()
            .as_bytes(),
            crate::test_keys::public_key(seed).as_bytes()
        );
        Ok(())
    }

    /// The enrolled head `seed` at generation 1. It never signs.
    struct EnrolledHead(chio_core::crypto::KeyId);

    impl chio_kernel::CapabilityAuthority for EnrolledHead {
        fn authority_key_id(&self) -> Result<chio_core::crypto::KeyId, chio_kernel::KernelError> {
            Ok(self.0)
        }

        fn issue_capability(
            &self,
            _subject: &chio_core::crypto::PublicKey,
            _scope: chio_core::capability::scope::ChioScope,
            _ttl_seconds: u64,
        ) -> Result<chio_core::capability::token::CapabilityToken, chio_kernel::KernelError>
        {
            Err(chio_kernel::KernelError::UntrustedIssuer)
        }
    }

    /// The independent publication of that head: current for its exact key.
    struct PublishedHead(chio_core::crypto::PublicKey);

    impl crate::issuance::CapabilityRotationGuard for PublishedHead {
        fn require_current(
            &self,
            _slots: &chio_kernel::KernelAuthorities,
            generation: std::num::NonZeroU64,
            issuer: &chio_core::crypto::PublicKey,
        ) -> Result<(), chio_kernel::KernelError> {
            if generation.get() != 1 || issuer.as_bytes() != self.0.as_bytes() {
                return Err(chio_kernel::KernelError::UntrustedIssuer);
            }
            Ok(())
        }
    }

    /// Enroll `seed` as the Capability head of a kernel whose Capability slot
    /// holds it, and install that custody as `config`'s issuance source. The
    /// source keeps a weak view: hold the returned kernel for the test.
    fn enroll_keyring_capability(
        config: &mut TrustServiceConfig,
        seed: u8,
    ) -> Result<chio_kernel::ChioKernel, Box<dyn std::error::Error>> {
        let inputs = crate::kernel_builder::tests::inputs_with_capability(
            crate::test_keys::keypair(41),
            crate::test_keys::keypair(seed),
        )?;
        let slots = std::sync::Arc::clone(&inputs.authorities);
        let kernel = crate::build_kernel_with_clock(
            crate::kernel_builder::tests::policy_fixture(),
            inputs,
            std::sync::Arc::new(chio_security_types::clock::SystemClock),
        )?;
        config.capability_issuance = Some(std::sync::Arc::new(
            crate::issuance::CapabilityIssuanceSource::new(&kernel, move || {
                crate::issuance::SelectedCapabilityAuthority::new(
                    std::sync::Arc::clone(&slots),
                    1,
                    Box::new(EnrolledHead(crate::test_keys::key_id(seed))),
                    Box::new(PublishedHead(crate::test_keys::public_key(seed))),
                )
            }),
        ));
        Ok(kernel)
    }

    #[test]
    fn queued_startup_rejects_republished_receipt_keys_before_reclaim() -> TestResult {
        use chio_kernel::receipt_store::{ReceiptTrustController, ReceiptTrustError};
        use std::error::Error;

        let fixture = Fixture::new("foreign.sqlite3")?;
        let snapshot = fixture.abandoned.join("snapshot.sqlite3");
        let original_snapshot = fs::read(&snapshot)?;
        let enrolled = TrustServiceConfig::test_receipt_trust().snapshot()?;
        let (controller, source) = ReceiptTrustController::new(enrolled.as_ref().clone());
        let selected = source.snapshot()?;
        controller.replace(enrolled.as_ref().clone())?;
        let current = source.snapshot()?;
        assert_eq!(selected, current);
        assert!(!std::sync::Arc::ptr_eq(&selected, &current));

        for path in [None, Some(fixture.database.as_path())] {
            let Err(error) = open_service_receipt_store(
                path,
                source.clone(),
                &selected,
                &ServiceReceiptStoreKeys::default(),
            ) else {
                return Err("startup accepted a superseded Receipt selection".into());
            };
            assert_eq!(
                error
                    .source()
                    .and_then(Error::source)
                    .and_then(|cause| cause.downcast_ref::<ReceiptTrustError>()),
                Some(&ReceiptTrustError::InvalidKernelEnrollment)
            );
        }
        assert!(open_service_receipt_store(
            None,
            source,
            &current,
            &ServiceReceiptStoreKeys::default()
        )?
        .is_none());
        assert_eq!(fs::read(&fixture.database)?, fixture.original_database);
        assert_eq!(fs::read(snapshot)?, original_snapshot);
        Ok(())
    }

    #[test]
    fn final12_plain_startup_reclaims_before_receipt_store_open_can_refuse() -> TestResult {
        let fixture = Fixture::new("foreign.sqlite3")?;
        let receipt_trust = TrustServiceConfig::test_receipt_trust();
        let selected = receipt_trust.snapshot()?;
        let error = match open_service_receipt_store(
            Some(&fixture.database),
            receipt_trust,
            &selected,
            &ServiceReceiptStoreKeys::default(),
        ) {
            Ok(_) => return Err("a foreign receipt database was admitted".into()),
            Err(error) => error,
        };
        assert!(error.to_string().contains("is not a Chio store"), "{error}");
        fixture.assert_reclaimed_before_open_refusal()
    }

    async fn assert_plain_serve_reclaims_before_store_refusal(
        configure_store: impl FnOnce(&mut TrustServiceConfig, &Path),
    ) -> TestResult {
        let fixture = Fixture::new("receipts.sqlite3")?;
        let mut config = test_config(fixture.directory.path().join("unused-joint.sqlite3"));
        config.joint_authority_db_path = None;
        config.receipt_db_path = Some(fixture.directory.path().join("receipts.sqlite3"));
        configure_store(&mut config, &fixture.database);
        let joint = config.joint_authority_db_path.as_deref() == Some(&fixture.database);
        let error = tokio::time::timeout(
            Duration::from_secs(30),
            super::super::serve_async(config, None, None, None, None, None, None),
        )
        .await?
        .err()
        .ok_or("a foreign startup database was admitted")?;
        if joint {
            assert!(
                matches!(&error,
                crate::error::CliError::SqliteServingOwner(
                    chio_store_sqlite::SqliteServingOwnerError::PartialProvision(path)
                ) if path == &fixture.database.display().to_string()),
                "{error:?}"
            );
        } else {
            assert!(error.to_string().contains("is not a Chio store"), "{error}");
        }
        fixture.assert_reclaimed_before_open_refusal()
    }

    #[tokio::test]
    async fn final12_plain_serve_reclaims_before_budget_open_can_refuse() -> TestResult {
        assert_plain_serve_reclaims_before_store_refusal(|config, database| {
            config.budget_db_path = Some(database.to_owned());
        })
        .await
    }

    #[tokio::test]
    async fn final12_plain_serve_reclaims_before_revocation_open_can_refuse() -> TestResult {
        assert_plain_serve_reclaims_before_store_refusal(|config, database| {
            config.revocation_db_path = Some(database.to_owned());
        })
        .await
    }

    #[tokio::test]
    async fn final12_plain_serve_reclaims_before_authority_open_can_refuse() -> TestResult {
        assert_plain_serve_reclaims_before_store_refusal(|config, database| {
            config.authority_db_path = Some(database.to_owned());
            // An observer host enrolled for the foreign database, so startup
            // reaches the authority open instead of refusing the bare path.
            let enrollment = crate::issuance::test_authority_head::seeded_enrollment(
                "final12-authority",
                &[CAPABILITY_SEED],
                100,
            )
            .unwrap_or_else(|error| panic!("observer enrollment must build: {error}"));
            let policy = config
                .authority_replication_clock_policy()
                .unwrap_or_else(|error| panic!("replication clock policy must resolve: {error}"));
            let host = crate::issuance::SqliteAuthorityHost::observer(
                database.to_owned(),
                std::sync::Arc::new(chio_security_types::clock::SystemClock),
                policy,
                std::sync::Arc::new(enrollment),
            )
            .unwrap_or_else(|error| panic!("observer host must build: {error}"));
            config.sqlite_authority = Some(host);
        })
        .await
    }

    #[tokio::test]
    async fn final12_plain_serve_reclaims_before_joint_authority_open_can_refuse() -> TestResult {
        assert_plain_serve_reclaims_before_store_refusal(|config, database| {
            config.joint_authority_db_path = Some(database.to_owned());
        })
        .await
    }

    #[tokio::test]
    async fn final12_anchored_startup_reclaims_before_receipt_store_open_can_refuse() -> TestResult
    {
        let fixture = Fixture::new("foreign.sqlite3")?;
        let mut config = test_config(fixture.directory.path().join("unused-joint.sqlite3"));
        config.joint_authority_db_path = None;
        config.receipt_db_path = Some(fixture.database.clone());
        config.authority_keyring_config_path = Some(fixture.directory.path().join("keyring.json"));
        let seed = fixture.directory.path().join("seed");
        write_capability_seed(&seed, CAPABILITY_SEED)?;
        config.authority_seed_path = Some(seed);
        config.authority_keyring_receipt_anchor_root =
            Some(fixture.directory.path().join("anchors"));
        // The enrolled Capability custody the keyring seed matches, so startup
        // reaches the anchored receipt store open.
        let _kernel = enroll_keyring_capability(&mut config, CAPABILITY_SEED)?;
        let error = tokio::time::timeout(
            Duration::from_secs(30),
            super::super::serve_async(config, None, None, None, None, None, None),
        )
        .await?
        .err()
        .ok_or("a foreign anchored receipt database was admitted")?;
        assert!(
            matches!(&error, crate::CliError::ReceiptStore(chio_kernel::ReceiptStoreError::Schema(
                chio_security_types::schema::SchemaRefusal::ForeignDatabase { found: 0, expected }
            )) if *expected == chio_store_sqlite::CHIO_SQLITE_APPLICATION_ID),
            "{error}"
        );
        fixture.assert_reclaimed_before_open_refusal()
    }
}
