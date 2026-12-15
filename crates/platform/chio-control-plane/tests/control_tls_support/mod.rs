use chio_control_plane::test_keys;
use chio_control_plane::trust_control::{
    caller_credentials::TrustAccess, serve, TrustServiceConfig,
};
use chio_core::crypto::AuthorityRole;
use chio_kernel::receipt_store::{ReceiptTrustSource, TrustedKernelKeys};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
pub const TOKEN: &str = "service-token";

pub struct Service {
    pub url: String,
    pub root: String,
    _directory: tempfile::TempDir,
}

// Each integration test runs in its own process. The public serve API owns
// the runtime until process exit. Wait for the socket before negative probes.
pub fn service() -> TestResult<Service> {
    let directory = chio_test_support::private_tempdir()?;
    let fixture = chio_pki::fixtures::chio_fixture(&["127.0.0.1"])?;
    let cert = directory.path().join("cert.pem");
    let key = directory.path().join("key.pem");
    std::fs::write(&cert, format!("{}{}", fixture.leaf_pem, fixture.root_pem))?;
    chio_pki::write_private_new(&key, fixture.leaf_key_pem.as_bytes())?;
    let listen = TcpListener::bind("127.0.0.1:0")?.local_addr()?;
    let receipt_pins = test_keys::pins(&[(AuthorityRole::Receipt, 71)])?;
    let receipt_trust = ReceiptTrustSource::fixed(TrustedKernelKeys::new(
        [test_keys::public_key(71)],
        &receipt_pins,
    )?);
    let mut config = TrustServiceConfig {
        transport: Default::default(),
        listen,
        access: std::sync::Arc::new(TrustAccess::single_client("test", "test-client", TOKEN)?),
        receipt_trust,
        capability_issuance: None,
        sqlite_authority: None,
        receipt_db_path: None,
        receipt_query_snapshot_quota_bytes: 2_147_483_648,
        revocation_db_path: Some(directory.path().join("revocations.db")),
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
        trusted_passport_verifier_policy_keys_file: None,
        verifier_challenge_db_path: None,
        passport_statuses_file: None,
        revocation_partners_file: None,
        trusted_partner_issuers_file: None,
        passport_issuance_offers_file: None,
        certification_registry_file: None,
        trusted_certifier_keys_file: None,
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
    };
    config.transport.tls_cert = Some(cert);
    config.transport.tls_key = Some(key);
    let server = std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(move || serve(config).map_err(|error| error.to_string()))?;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if server.is_finished() {
            server.join().map_err(|_| "trust server panicked")??;
            return Err("trust server exited early".into());
        }
        if TcpStream::connect(listen).is_ok() {
            break;
        }
        if Instant::now() >= deadline {
            return Err("trust listener did not start".into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Ok(Service {
        url: format!("https://{listen}"),
        root: fixture.root_pem,
        _directory: directory,
    })
}
