#![cfg(unix)]

use chio_test_support::prelude::*;

use std::collections::BTreeMap;
use std::fs::Permissions;
use std::io::{Cursor, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chio_core_types::crypto::{ExemptFormat, SigningMessage};
use chio_core_types::{
    sign_wrapped, sign_wrapped_for_identity, AuthorityRole, Keypair, RoleSigner, Signer,
};
use chio_keyring::{
    read_canonical_frame, read_single_canonical_frame, validate_independent_operation_readiness,
    write_canonical_frame, AuditServiceConfig, AuthorityId, BootstrapAuthorization, EventId,
    EventReason, KeyLogAuthorizations, KeyLogEventBody, KeyLogOperation, KeyLogPolicyDocument,
    KeyringSigningRouter, LogId, NewKeyProofOfPossession, OldKeyAuthorization,
    UnixKeyLogAuditClient, UnixKeyLogWitnessClient, WitnessRosterId, WitnessServiceConfig,
    WitnessedRotationRuntime, KEY_LOG_EVENT_SCHEMA, KEY_LOG_POLICY_DOCUMENT_SCHEMA,
    KEY_LOG_WITNESS_SERVICE_CONFIG_SCHEMA, MAX_KEY_LOG_IPC_FRAME_BYTES,
};

mod support;

use support::{
    cold_root, keypair, private_tempdir, role_signer, trusted_temp_path, write_private_file,
    LOG_ROLE_SCHEMA,
};

const WAIT_LIMIT: Duration = Duration::from_secs(10);

struct Children(Vec<Child>);

struct RecoverableEnterpriseReceiptSink {
    fail_active: AtomicBool,
    active_attempts: AtomicUsize,
}

impl chio_keyring::KeyEnterpriseReceiptSink for RecoverableEnterpriseReceiptSink {
    fn persist(
        &self,
        receipt: &chio_keyring::SignedKeyEnterpriseReceipt,
    ) -> chio_keyring::Result<()> {
        if receipt.body.stage == chio_keyring::KeyEnterpriseReceiptStage::Active {
            self.active_attempts.fetch_add(1, Ordering::SeqCst);
            if self.fail_active.load(Ordering::SeqCst) {
                return Err(chio_keyring::KeyringError::StateInvariant(
                    "test receipt forwarding unavailable",
                ));
            }
        }
        Ok(())
    }
}

struct TestActivationGuard {
    allowed: AtomicBool,
    calls: AtomicUsize,
}

impl chio_keyring::KeyLogActivationGuard for TestActivationGuard {
    fn require_activation(&self) -> chio_keyring::Result<()> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.allowed.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(chio_keyring::KeyringError::StateInvariant(
                "test migration binding denied selector activation",
            ))
        }
    }
}

impl Drop for Children {
    fn drop(&mut self) {
        for child in &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

struct Fixture {
    directory: tempfile::TempDir,
    policy_path: PathBuf,
    operator: Arc<RoleSigner>,
    active: Arc<Keypair>,
    artifact_time: Arc<RoleSigner>,
    witness_backends: [RoleSigner; 3],
    audit_backends: [RoleSigner; 2],
    witness_ids: [&'static str; 3],
    genesis_issued_at: u64,
}

/// The unsigned Genesis of `active` at `issued_at`, before its log id is
/// derived.
fn genesis_body(active: &Keypair, issued_at: u64) -> KeyLogEventBody {
    KeyLogEventBody {
        schema: KEY_LOG_EVENT_SCHEMA.to_string(),
        log_id: LogId::new("log.independent.processes").test_unwrap(),
        sequence: 0,
        event_id: EventId::new("event.independent.genesis").test_unwrap(),
        previous_event_hash: None,
        authority_id: AuthorityId::new("authority.independent.processes").test_unwrap(),
        key_id: active.public_key().id(),
        public_key: active.public_key(),
        operation: KeyLogOperation::Genesis {
            role: support::LOG_ROLE,
        },
        effective_at: issued_at,
        verify_until: None,
        reason: Some(EventReason::new("independent service genesis").test_unwrap()),
        issued_at,
    }
}

/// [`genesis_body`] with its derived log id.
fn derived_genesis_body(active: &Keypair, issued_at: u64) -> KeyLogEventBody {
    let mut body = genesis_body(active, issued_at);
    body.log_id = chio_keyring::genesis_derived_log_id(&body).test_unwrap();
    body
}

impl Fixture {
    fn new() -> Self {
        let directory = private_tempdir().test_unwrap();
        let bootstrap = keypair(1);
        let operator = Arc::new(role_signer(AuthorityRole::KeyLogOperator, 2));
        let active = keypair(3);
        let witness_backends = [
            role_signer(AuthorityRole::KeyLogWitness, 10),
            role_signer(AuthorityRole::KeyLogWitness, 11),
            role_signer(AuthorityRole::KeyLogWitness, 12),
        ];
        let audit_backends = [
            role_signer(AuthorityRole::KeyLogAuditor, 30),
            role_signer(AuthorityRole::KeyLogAuditor, 31),
        ];
        let artifact_time = Arc::new(role_signer(AuthorityRole::KeyLogTimeAnchor, 20));
        let witness_ids = ["witness.a", "witness.b", "witness.c"];
        let policy_path = trusted_temp_path(&directory, "policy.json");
        let genesis_issued_at = now_millis();
        let log_id = derived_genesis_body(&active, genesis_issued_at).log_id;
        let policy = KeyLogPolicyDocument {
            schema: KEY_LOG_POLICY_DOCUMENT_SCHEMA.to_string(),
            role: support::LOG_ROLE,
            cold_root_public_key: cold_root().to_text(),
            log_id: log_id.as_str().to_string(),
            authority_id: "authority.independent.processes".to_string(),
            bootstrap_public_key: bootstrap.public_key().to_text(),
            operator_public_key: operator.public_key().test_unwrap().to_text(),
            witness_roster_id: "roster.independent.v1".to_string(),
            witness_public_keys: BTreeMap::from([
                (
                    witness_ids[0].to_string(),
                    witness_backends[0].public_key().test_unwrap().to_text(),
                ),
                (
                    witness_ids[1].to_string(),
                    witness_backends[1].public_key().test_unwrap().to_text(),
                ),
                (
                    witness_ids[2].to_string(),
                    witness_backends[2].public_key().test_unwrap().to_text(),
                ),
            ]),
            recovery_policy_id: "recovery.independent.v1".to_string(),
            recovery_public_keys: BTreeMap::new(),
            recovery_threshold: 0,
            artifact_time_public_keys: BTreeMap::from([(
                "clock.independent.v1".to_string(),
                artifact_time.public_key().test_unwrap().to_text(),
            )]),
            auditor_public_keys: BTreeMap::from([
                (
                    "audit.a".to_string(),
                    audit_backends[0].public_key().test_unwrap().to_text(),
                ),
                (
                    "audit.b".to_string(),
                    audit_backends[1].public_key().test_unwrap().to_text(),
                ),
            ]),
            max_checkpoint_future_skew_millis: 60_000,
            bootstrap_enrolment: Some(
                chio_keyring::test_support::enrol_bootstrap_key(
                    support::cold_root_key(),
                    &log_id,
                    &bootstrap.public_key(),
                )
                .test_unwrap(),
            ),
            bootstrap_enrolment_revocations: Vec::new(),
        };
        write_private_file(&policy_path, serde_json::to_vec(&policy).test_unwrap()).test_unwrap();
        Self {
            directory,
            policy_path,
            operator,
            active,
            artifact_time,
            witness_backends,
            audit_backends,
            witness_ids,
            genesis_issued_at,
        }
    }

    fn path(&self, relative_path: impl AsRef<std::path::Path>) -> PathBuf {
        trusted_temp_path(&self.directory, relative_path)
    }

    fn witness_config(&self, index: usize, provision: bool) -> PathBuf {
        let seed_path = self.path(format!("witness-{index}.seed"));
        if !seed_path.exists() {
            let byte = 10_u8 + u8::try_from(index).test_unwrap();
            let digits = format!("{byte:02x}").repeat(chio_core_types::crypto::SEED_LEN);
            write_private_file(
                &seed_path,
                format!(
                    "chio-seed.v1 {} {digits}\n",
                    AuthorityRole::KeyLogWitness.as_str()
                ),
            )
            .test_unwrap();
            std::fs::set_permissions(&seed_path, Permissions::from_mode(0o600)).test_unwrap();
        }
        let config_path = self.path(format!("witness-{index}.json"));
        let config = WitnessServiceConfig {
            schema: KEY_LOG_WITNESS_SERVICE_CONFIG_SCHEMA.to_string(),
            policy_path: self.policy_path.clone(),
            database_path: self.path(format!("witness-{index}.sqlite")),
            socket_path: self.path(format!("witness-{index}.sock")),
            witness_id: self.witness_ids[index].to_string(),
            seed_file_path: seed_path,
            provision,
        };
        write_private_file(
            config_path.as_path(),
            serde_json::to_vec(&config).test_unwrap(),
        )
        .test_unwrap();
        config_path
    }

    fn witness_client(&self, index: usize) -> UnixKeyLogWitnessClient {
        let policy = chio_keyring::load_key_log_policy(&self.policy_path).test_unwrap();
        UnixKeyLogWitnessClient::new(
            self.path(format!("witness-{index}.sock")),
            chio_keyring::WitnessId::new(self.witness_ids[index]).test_unwrap(),
            self.witness_backends[index].public_key().test_unwrap(),
            policy.configuration_binding().test_unwrap(),
        )
        .test_unwrap()
    }

    fn spawn_witness(&self, index: usize, provision: bool) -> Child {
        let config = self.witness_config(index, provision);
        Command::new(env!("CARGO_BIN_EXE_chio-keylog-witness"))
            .arg("--config")
            .arg(config)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .test_unwrap()
    }

    fn audit_seed_path(&self, index: usize) -> PathBuf {
        let seed_path = self.path(format!("audit-{index}.seed"));
        if !seed_path.exists() {
            let byte = 30_u8 + u8::try_from(index).test_unwrap();
            let digits = format!("{byte:02x}").repeat(chio_core_types::crypto::SEED_LEN);
            write_private_file(
                &seed_path,
                format!(
                    "chio-seed.v1 {} {digits}\n",
                    AuthorityRole::KeyLogAuditor.as_str()
                ),
            )
            .test_unwrap();
            std::fs::set_permissions(&seed_path, Permissions::from_mode(0o600)).test_unwrap();
        }
        seed_path
    }
}

fn wait_for_witness(
    client: &UnixKeyLogWitnessClient,
    nonce: &str,
) -> chio_keyring::WitnessServiceReadinessProof {
    let started = Instant::now();
    loop {
        if let Ok(proof) = client.readiness(nonce) {
            return proof;
        }
        assert!(
            started.elapsed() < WAIT_LIMIT,
            "witness did not become ready"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

fn now_millis() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .test_unwrap()
            .as_millis(),
    )
    .test_unwrap()
}

#[test]
fn canonical_framing_rejects_noncanonical_oversized_and_truncated_messages() {
    let mut encoded = Vec::new();
    write_canonical_frame(&mut encoded, &serde_json::json!({"a": 1, "b": 2})).test_unwrap();
    let decoded: serde_json::Value = read_canonical_frame(&mut Cursor::new(encoded)).test_unwrap();
    assert_eq!(decoded, serde_json::json!({"a": 1, "b": 2}));

    let noncanonical = b"{ \"a\": 1 }";
    let mut framed = Vec::new();
    framed.extend_from_slice(
        &u32::try_from(noncanonical.len())
            .test_unwrap()
            .to_be_bytes(),
    );
    framed.extend_from_slice(noncanonical);
    assert!(read_canonical_frame::<_, serde_json::Value>(&mut Cursor::new(framed)).is_err());

    let oversized = u32::try_from(MAX_KEY_LOG_IPC_FRAME_BYTES + 1)
        .test_unwrap()
        .to_be_bytes();
    assert!(read_canonical_frame::<_, serde_json::Value>(&mut Cursor::new(oversized)).is_err());

    let mut truncated = Vec::from(12_u32.to_be_bytes());
    truncated.extend_from_slice(b"{}{}");
    assert!(read_canonical_frame::<_, serde_json::Value>(&mut Cursor::new(truncated)).is_err());

    let mut trailing = Vec::new();
    write_canonical_frame(&mut trailing, &serde_json::json!({"only": "frame"})).test_unwrap();
    trailing.push(0);
    assert!(
        read_single_canonical_frame::<_, serde_json::Value>(&mut Cursor::new(trailing)).is_err()
    );
}

#[test]
fn three_witness_processes_prove_distinct_durable_identity_and_restart_recovery() {
    let fixture = Fixture::new();
    let mut children = Children(
        (0..3)
            .map(|index| fixture.spawn_witness(index, true))
            .collect(),
    );
    let clients = (0..3)
        .map(|index| fixture.witness_client(index))
        .collect::<Vec<_>>();
    let proofs = clients
        .iter()
        .enumerate()
        .map(|(index, client)| wait_for_witness(client, &format!("initial-{index}")))
        .collect::<Vec<_>>();
    let policy = chio_keyring::load_key_log_policy(&fixture.policy_path).test_unwrap();
    validate_independent_operation_readiness(
        &policy,
        &proofs,
        &[],
        &proofs
            .iter()
            .map(|proof| (proof.body.witness_id.clone(), proof.body.nonce.clone()))
            .collect(),
        &BTreeMap::from([
            ("audit.a".to_string(), "unused-audit-a".to_string()),
            ("audit.b".to_string(), "unused-audit-b".to_string()),
        ]),
        None,
        None,
    )
    .test_unwrap_err();
    assert!(matches!(
        proofs[0].verify(
            &chio_keyring::WitnessId::new(fixture.witness_ids[0]).test_unwrap(),
            &fixture.witness_backends[0].public_key().test_unwrap(),
            policy.configuration_binding().test_unwrap(),
            "different-challenge",
        ),
        Err(chio_keyring::KeyringError::InvalidSignature)
    ));
    let rebound_client = UnixKeyLogWitnessClient::new(
        fixture.path("witness-0.sock"),
        chio_keyring::WitnessId::new(fixture.witness_ids[1]).test_unwrap(),
        fixture.witness_backends[1].public_key().test_unwrap(),
        policy.configuration_binding().test_unwrap(),
    )
    .test_unwrap();
    assert!(rebound_client.readiness("identity-rebinding").is_err());

    let process_ids = proofs
        .iter()
        .map(|proof| proof.body.process_id)
        .collect::<std::collections::BTreeSet<_>>();
    let storage_ids = proofs
        .iter()
        .map(|proof| proof.body.storage_identity)
        .collect::<std::collections::HashSet<_>>();
    assert_eq!(process_ids.len(), 3);
    assert_eq!(storage_ids.len(), 3);

    let before = proofs[1].clone();
    children.0[1].kill().test_unwrap();
    children.0[1].wait().test_unwrap();
    children.0[1] = fixture.spawn_witness(1, true);
    let after = wait_for_witness(&clients[1], "restart-witness-b");
    assert_ne!(before.body.process_id, after.body.process_id);
    assert_eq!(before.body.storage_identity, after.body.storage_identity);
    assert_eq!(before.body.pin, after.body.pin);

    drop(UnixStream::connect(clients[0].socket_path()).test_unwrap());
    let mut truncated = UnixStream::connect(clients[0].socket_path()).test_unwrap();
    truncated.write_all(&64_u32.to_be_bytes()).test_unwrap();
    truncated.write_all(b"{}").test_unwrap();
    drop(truncated);
    wait_for_witness(&clients[0], "listener-survived-malformed-request");
}

#[test]
fn two_autonomous_auditors_rebuild_and_retain_the_same_witnessed_view() {
    let fixture = Fixture::new();
    let mut children = Children(
        (0..3)
            .map(|index| fixture.spawn_witness(index, true))
            .collect(),
    );
    let witness_clients = (0..3)
        .map(|index| fixture.witness_client(index))
        .collect::<Vec<_>>();
    for (index, client) in witness_clients.iter().enumerate() {
        wait_for_witness(client, &format!("audit-setup-{index}"));
    }

    let policy = chio_keyring::load_key_log_policy(&fixture.policy_path).test_unwrap();
    let operator_path = fixture.path("operator.sqlite");
    let store = Arc::new(
        chio_keyring::SqliteKeyLogStore::open(&operator_path, policy.clone()).test_unwrap(),
    );
    let body = derived_genesis_body(&fixture.active, fixture.genesis_issued_at);
    let event = chio_keyring::SignedKeyLogEvent {
        authorizations: KeyLogAuthorizations::bootstrap(
            BootstrapAuthorization::sign(&body, &*keypair(1)).test_unwrap(),
        ),
        body,
    };
    let checkpoint = store.append_event(&event, &fixture.operator).test_unwrap();
    let checkpoint_hash = checkpoint.checkpoint_hash().test_unwrap();
    for client in witness_clients.iter().take(2) {
        let response = store.synchronization_response(None).test_unwrap();
        let signature =
            chio_keyring::KeyLogWitnessClient::sign_candidate(client, &checkpoint, &response)
                .test_unwrap();
        store
            .store_witness_signature(&checkpoint_hash, &signature)
            .test_unwrap();
    }
    let expected_pin = store.head_pin().test_unwrap().test_unwrap();

    let mut audit_clients = Vec::new();
    let mut audit_config_paths = Vec::new();
    for index in 0..2 {
        let monitor_id = format!(
            "audit.{}",
            char::from(b'a' + u8::try_from(index).test_unwrap())
        );
        let socket_path = fixture.path(format!("audit-{index}.sock"));
        let config = AuditServiceConfig {
            schema: chio_keyring::KEY_LOG_AUDIT_SERVICE_CONFIG_SCHEMA.to_string(),
            policy_path: fixture.policy_path.clone(),
            database_path: fixture.path(format!("audit-{index}.sqlite")),
            operator_database_path: operator_path.clone(),
            socket_path: socket_path.clone(),
            monitor_id: monitor_id.clone(),
            seed_file_path: fixture.audit_seed_path(index),
            witness_sockets: BTreeMap::from([
                (
                    fixture.witness_ids[0].to_string(),
                    fixture.path("witness-0.sock"),
                ),
                (
                    fixture.witness_ids[1].to_string(),
                    fixture.path("witness-1.sock"),
                ),
                (
                    fixture.witness_ids[2].to_string(),
                    fixture.path("witness-2.sock"),
                ),
            ]),
            poll_interval_millis: 20,
            provision: true,
        };
        let config_path = fixture.path(format!("audit-{index}.json"));
        write_private_file(&config_path, serde_json::to_vec(&config).test_unwrap()).test_unwrap();
        audit_config_paths.push(config_path.clone());
        children.0.push(
            Command::new(env!("CARGO_BIN_EXE_chio-keylog-audit"))
                .arg("--config")
                .arg(config_path)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::inherit())
                .spawn()
                .test_unwrap(),
        );
        audit_clients.push(
            UnixKeyLogAuditClient::new(
                socket_path,
                monitor_id,
                fixture.audit_backends[index].public_key().test_unwrap(),
                policy.configuration_binding().test_unwrap(),
            )
            .test_unwrap(),
        );
    }

    let audit_proofs = audit_clients
        .iter()
        .enumerate()
        .map(|(index, client)| {
            let started = Instant::now();
            loop {
                if let Ok(proof) = client.readiness(&format!("audit-ready-{index}")) {
                    break proof;
                }
                assert!(started.elapsed() < WAIT_LIMIT, "audit did not become ready");
                thread::sleep(Duration::from_millis(20));
            }
        })
        .collect::<Vec<_>>();
    let witness_proofs = witness_clients
        .iter()
        .enumerate()
        .map(|(index, client)| wait_for_witness(client, &format!("final-{index}")))
        .collect::<Vec<_>>();
    assert_eq!(
        witness_proofs
            .iter()
            .filter(|proof| proof.body.pin.as_ref() == Some(&expected_pin))
            .count(),
        2
    );
    assert_eq!(
        witness_proofs
            .iter()
            .filter(|proof| proof.body.pin.is_none())
            .count(),
        1
    );
    let witness_challenges = witness_proofs
        .iter()
        .map(|proof| (proof.body.witness_id.clone(), proof.body.nonce.clone()))
        .collect::<BTreeMap<_, _>>();
    let audit_challenges = audit_proofs
        .iter()
        .map(|proof| (proof.body.monitor_id.clone(), proof.body.nonce.clone()))
        .collect::<BTreeMap<_, _>>();
    validate_independent_operation_readiness(
        &policy,
        &witness_proofs,
        &audit_proofs,
        &witness_challenges,
        &audit_challenges,
        Some(&expected_pin),
        Some(&expected_pin),
    )
    .test_unwrap();
    let mut unrelated_witness_proofs = witness_proofs.clone();
    let mut unrelated_body = unrelated_witness_proofs[2].body.clone();
    let mut unrelated_pin = expected_pin.clone();
    unrelated_pin.signing_epoch = unrelated_pin.signing_epoch.checked_add(1).test_unwrap();
    unrelated_body.pin = Some(unrelated_pin);
    unrelated_witness_proofs[2] = chio_keyring::WitnessServiceReadinessProof::sign(
        unrelated_body,
        &fixture.witness_backends[2],
    )
    .test_unwrap();
    assert!(matches!(
        validate_independent_operation_readiness(
            &policy,
            &unrelated_witness_proofs,
            &audit_proofs,
            &witness_challenges,
            &audit_challenges,
            Some(&expected_pin),
            Some(&expected_pin),
        ),
        Err(chio_keyring::KeyringError::InvalidWitnessActivation)
    ));
    let mut replayed_audit_challenges = audit_challenges.clone();
    replayed_audit_challenges.insert("audit.a".to_string(), "fresh-audit-a-challenge".to_string());
    assert!(validate_independent_operation_readiness(
        &policy,
        &witness_proofs,
        &audit_proofs,
        &witness_challenges,
        &replayed_audit_challenges,
        Some(&expected_pin),
        Some(&expected_pin),
    )
    .is_err());
    assert_eq!(audit_proofs[0].body.pin.as_ref(), Some(&expected_pin));
    assert_eq!(audit_proofs[1].body.pin.as_ref(), Some(&expected_pin));
    assert_ne!(
        audit_proofs[0].body.storage_identity,
        audit_proofs[1].body.storage_identity
    );
    assert_ne!(
        audit_proofs[0].body.process_id,
        audit_proofs[1].body.process_id
    );
    audit_proofs[0]
        .verify(
            "audit.a",
            &fixture.audit_backends[0].public_key().test_unwrap(),
            policy.configuration_binding().test_unwrap(),
            "audit-ready-0",
        )
        .test_unwrap();
    assert!(matches!(
        audit_proofs[0].verify(
            "audit.a",
            &fixture.audit_backends[0].public_key().test_unwrap(),
            policy.configuration_binding().test_unwrap(),
            "replayed-challenge",
        ),
        Err(chio_keyring::KeyringError::StateInvariant(_))
    ));
    assert!(matches!(
        audit_proofs[0].verify(
            "audit.a",
            &fixture.audit_backends[1].public_key().test_unwrap(),
            policy.configuration_binding().test_unwrap(),
            "audit-ready-0",
        ),
        Err(chio_keyring::KeyringError::InvalidSignature)
    ));
    let mut forged = audit_proofs[0].clone();
    forged.body.pin = None;
    assert!(matches!(
        forged.verify(
            "audit.a",
            &fixture.audit_backends[0].public_key().test_unwrap(),
            policy.configuration_binding().test_unwrap(),
            "audit-ready-0",
        ),
        Err(chio_keyring::KeyringError::InvalidSignature)
    ));

    drop(UnixStream::connect(audit_clients[1].socket_path()).test_unwrap());
    let mut truncated = UnixStream::connect(audit_clients[1].socket_path()).test_unwrap();
    truncated.write_all(&128_u32.to_be_bytes()).test_unwrap();
    truncated.write_all(b"{}").test_unwrap();
    drop(truncated);
    audit_clients[1]
        .readiness("audit-listener-survived")
        .test_unwrap();

    children.0[3].kill().test_unwrap();
    children.0[3].wait().test_unwrap();
    // Restart with the exact installed config, including first-start permission.
    children.0[3] = Command::new(env!("CARGO_BIN_EXE_chio-keylog-audit"))
        .arg("--config")
        .arg(&audit_config_paths[0])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .test_unwrap();
    let started = Instant::now();
    let restarted = loop {
        if let Ok(proof) = audit_clients[0].readiness("audit-a-restart") {
            break proof;
        }
        assert!(
            started.elapsed() < WAIT_LIMIT,
            "restarted audit did not become ready"
        );
        thread::sleep(Duration::from_millis(20));
    };
    assert_ne!(audit_proofs[0].body.process_id, restarted.body.process_id);
    assert_eq!(
        audit_proofs[0].body.storage_identity,
        restarted.body.storage_identity
    );
    assert_eq!(audit_proofs[0].body.pin, restarted.body.pin);

    let witness_endpoints = BTreeMap::from([
        (
            chio_keyring::WitnessId::new(fixture.witness_ids[0]).test_unwrap(),
            fixture.path("witness-0.sock"),
        ),
        (
            chio_keyring::WitnessId::new(fixture.witness_ids[1]).test_unwrap(),
            fixture.path("witness-1.sock"),
        ),
        (
            chio_keyring::WitnessId::new(fixture.witness_ids[2]).test_unwrap(),
            fixture.path("witness-2.sock"),
        ),
    ]);
    let audit_endpoints = BTreeMap::from([
        ("audit.a".to_string(), fixture.path("audit-0.sock")),
        ("audit.b".to_string(), fixture.path("audit-1.sock")),
    ]);
    let (services, _) = chio_keyring::IndependentKeyLogServices::connect_and_validate(
        &policy,
        witness_endpoints,
        audit_endpoints,
        &expected_pin,
        &expected_pin,
    )
    .test_unwrap();
    let router = Arc::new(
        KeyringSigningRouter::open(Arc::clone(&store), fixture.active.clone()).test_unwrap(),
    );
    let runtime = WitnessedRotationRuntime::new(
        Arc::clone(&store),
        Arc::clone(&router),
        Arc::clone(&fixture.operator),
    )
    .test_unwrap();
    let rotated = keypair(4);
    let rotation_issued_at = loop {
        let current = now_millis();
        if current > fixture.genesis_issued_at {
            break current;
        }
        thread::sleep(Duration::from_millis(1));
    };
    let rotation_body = KeyLogEventBody {
        schema: KEY_LOG_EVENT_SCHEMA.to_string(),
        log_id: event.body.log_id.clone(),
        sequence: 1,
        event_id: EventId::new("event.independent.rotation").test_unwrap(),
        previous_event_hash: Some(event.event_hash().test_unwrap()),
        authority_id: event.body.authority_id.clone(),
        key_id: rotated.public_key().id(),
        public_key: rotated.public_key(),
        operation: KeyLogOperation::Rotate {
            previous_key_id: event.body.key_id,
            witness_roster_id: WitnessRosterId::new("roster.independent.v1").test_unwrap(),
            witness_roster_binding: policy.witness_roster_binding().test_unwrap(),
        },
        effective_at: rotation_issued_at,
        verify_until: Some(rotation_issued_at.checked_add(60_000).test_unwrap()),
        reason: Some(EventReason::new("independent service rotation").test_unwrap()),
        issued_at: rotation_issued_at,
    };
    let rotation = chio_keyring::SignedKeyLogEvent {
        authorizations: KeyLogAuthorizations::rotation(
            OldKeyAuthorization::sign(&rotation_body, &*fixture.active).test_unwrap(),
            NewKeyProofOfPossession::sign(&rotation_body, &*rotated).test_unwrap(),
        ),
        body: rotation_body,
    };
    let mut pending = runtime
        .begin_rotation(&rotation, rotated.clone())
        .test_unwrap();

    children.0[1].kill().test_unwrap();
    children.0[1].wait().test_unwrap();
    children.0[2].kill().test_unwrap();
    children.0[2].wait().test_unwrap();
    assert!(runtime
        .collect_witnesses_and_activate(&mut pending, &services)
        .is_err());
    assert_eq!(
        router.active_public_key().test_unwrap(),
        fixture.active.public_key()
    );

    drop(runtime);
    drop(router);
    drop(store);
    let store = Arc::new(
        chio_keyring::SqliteKeyLogStore::open_existing(&operator_path, policy.clone())
            .test_unwrap(),
    );
    assert_eq!(
        store.head_stage().test_unwrap(),
        Some(chio_keyring::CheckpointStage::Pending)
    );
    let router = Arc::new(
        KeyringSigningRouter::open_enterprise(
            Arc::clone(&store),
            fixture.active.clone(),
            chio_keyring::AnchorId::new("clock.independent.v1").test_unwrap(),
            Arc::clone(&fixture.artifact_time),
        )
        .test_unwrap(),
    );
    let activation_guard = Arc::new(TestActivationGuard {
        allowed: AtomicBool::new(false),
        calls: AtomicUsize::new(0),
    });
    let receipt_sink = Arc::new(RecoverableEnterpriseReceiptSink {
        fail_active: AtomicBool::new(true),
        active_attempts: AtomicUsize::new(0),
    });
    let runtime = WitnessedRotationRuntime::new_enterprise(
        Arc::clone(&store),
        Arc::clone(&router),
        Arc::clone(&fixture.operator),
        receipt_sink.clone(),
        activation_guard.clone(),
    )
    .test_unwrap();
    let mut pending = runtime
        .resume_pending_rotation(rotated.clone())
        .test_unwrap();

    children.0[1] = fixture.spawn_witness(1, false);
    children.0[2] = fixture.spawn_witness(2, false);
    wait_for_witness(&witness_clients[1], "rotation-restart-b");
    wait_for_witness(&witness_clients[2], "rotation-restart-c");
    assert!(runtime
        .collect_witnesses_and_activate(&mut pending, &services)
        .is_err());
    assert_eq!(activation_guard.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        router.active_public_key().test_unwrap(),
        fixture.active.public_key()
    );
    activation_guard.allowed.store(true, Ordering::SeqCst);
    assert!(runtime
        .collect_witnesses_and_activate(&mut pending, &services)
        .is_err());
    assert_eq!(activation_guard.calls.load(Ordering::SeqCst), 3);
    assert_eq!(
        store.head_pin().test_unwrap().test_unwrap().signing_epoch,
        1
    );
    assert_eq!(receipt_sink.active_attempts.load(Ordering::SeqCst), 1);

    // Activation has committed. Recovery must still contact the independent
    // auditor quorum before forwarding a receipt or reporting completion.
    receipt_sink.fail_active.store(false, Ordering::SeqCst);
    children.0[3].kill().test_unwrap();
    children.0[3].wait().test_unwrap();
    assert!(runtime.resume_activated_rotation(&services).is_err());
    assert_eq!(receipt_sink.active_attempts.load(Ordering::SeqCst), 1);
    children.0[3] = Command::new(env!("CARGO_BIN_EXE_chio-keylog-audit"))
        .arg("--config")
        .arg(&audit_config_paths[0])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .test_unwrap();
    let started = Instant::now();
    while audit_clients[0].readiness("activated-recovery").is_err() {
        assert!(started.elapsed() < WAIT_LIMIT, "auditor did not restart");
        thread::sleep(Duration::from_millis(20));
    }
    let outcome = runtime.resume_activated_rotation(&services).test_unwrap();
    assert_eq!(receipt_sink.active_attempts.load(Ordering::SeqCst), 2);
    assert_eq!(outcome.signing_epoch, 1);
    assert_eq!(outcome.audit_pin.signing_epoch, 1);
    assert_eq!(
        router.active_public_key().test_unwrap(),
        rotated.public_key()
    );
}

#[test]
fn a_provisioned_witness_whose_store_vanished_refuses_to_reprovision() {
    let fixture = Fixture::new();
    let mut children = Children(vec![fixture.spawn_witness(0, true)]);
    wait_for_witness(&fixture.witness_client(0), "provisioned");
    children.0[0].kill().test_unwrap();
    children.0[0].wait().test_unwrap();
    let database = fixture.path("witness-0.sqlite");
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", database.display()));
    }

    children.0[0] = fixture.spawn_witness(0, true);
    let started = Instant::now();
    let status = loop {
        if let Some(status) = children.0[0].try_wait().test_unwrap() {
            break status;
        }
        assert!(
            started.elapsed() < WAIT_LIMIT,
            "witness re-provisioned an empty store and kept serving"
        );
        thread::sleep(Duration::from_millis(20));
    };
    assert!(!status.success());
    assert!(!database.exists());
}

#[test]
fn a_witness_store_replaced_by_a_copy_is_refused() {
    let fixture = Fixture::new();
    let mut children = Children(vec![fixture.spawn_witness(0, true)]);
    wait_for_witness(&fixture.witness_client(0), "provisioned");
    children.0[0].kill().test_unwrap();
    children.0[0].wait().test_unwrap();
    let database = fixture.path("witness-0.sqlite");
    let copy = fixture.path("witness-0.copy.sqlite");
    std::fs::copy(&database, &copy).test_unwrap();
    std::fs::rename(&copy, &database).test_unwrap();

    children.0[0] = fixture.spawn_witness(0, true);
    let started = Instant::now();
    let status = loop {
        if let Some(status) = children.0[0].try_wait().test_unwrap() {
            break status;
        }
        assert!(
            started.elapsed() < WAIT_LIMIT,
            "witness served a store that differs from its provisioning record"
        );
        thread::sleep(Duration::from_millis(20));
    };
    assert!(!status.success());
}

#[test]
fn a_trickling_client_cannot_hold_the_witness_past_its_request_deadline() {
    let fixture = Fixture::new();
    let _children = Children(vec![fixture.spawn_witness(0, true)]);
    let client = fixture.witness_client(0);
    wait_for_witness(&client, "before-trickle");
    let socket = client.socket_path().to_path_buf();
    let trickler = thread::spawn(move || {
        let Ok(mut stream) = UnixStream::connect(&socket) else {
            return;
        };
        if stream.write_all(&1_048_576_u32.to_be_bytes()).is_err() {
            return;
        }
        for _ in 0..15 {
            if stream.write_all(b"x").is_err() {
                return;
            }
            thread::sleep(Duration::from_secs(1));
        }
    });
    thread::sleep(Duration::from_millis(200));
    wait_for_witness(&client, "after-trickle");
    let _ = trickler.join();
}

#[test]
fn a_witness_socket_in_a_group_writable_directory_is_refused() {
    let fixture = Fixture::new();
    let shared = fixture.path("shared");
    std::fs::create_dir(&shared).test_unwrap();
    std::fs::set_permissions(&shared, Permissions::from_mode(0o770)).test_unwrap();
    let config_path = fixture.witness_config(0, true);
    let mut config: WitnessServiceConfig =
        serde_json::from_slice(&std::fs::read(&config_path).test_unwrap()).test_unwrap();
    config.socket_path = shared.join("witness.sock");
    std::fs::remove_file(&config_path).test_unwrap();
    write_private_file(
        config_path.as_path(),
        serde_json::to_vec(&config).test_unwrap(),
    )
    .test_unwrap();
    let mut children = Children(vec![Command::new(env!(
        "CARGO_BIN_EXE_chio-keylog-witness"
    ))
    .arg("--config")
    .arg(&config_path)
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::inherit())
    .spawn()
    .test_unwrap()]);
    let started = Instant::now();
    let status = loop {
        if let Some(status) = children.0[0].try_wait().test_unwrap() {
            break status;
        }
        assert!(
            started.elapsed() < WAIT_LIMIT,
            "witness served from a socket other users can replace"
        );
        thread::sleep(Duration::from_millis(20));
    };
    assert!(!status.success());
}

#[test]
fn a_same_user_client_completes_a_witness_exchange_and_a_foreign_expectation_is_refused() {
    let fixture = Fixture::new();
    let _children = Children(vec![fixture.spawn_witness(0, true)]);
    let client = fixture.witness_client(0);
    let proof = wait_for_witness(&client, "same-user-exchange");
    assert_eq!(proof.body.nonce, "same-user-exchange");

    let other_user = rustix::process::geteuid().as_raw().wrapping_add(1);
    let result = fixture
        .witness_client(0)
        .with_service_uid(other_user)
        .readiness("foreign-expectation");
    assert!(
        matches!(result, Err(chio_keyring::KeyringError::StateInvariant(_))),
        "{result:?}"
    );
    wait_for_witness(&client, "after-foreign-expectation");
}

impl Fixture {
    fn audit_config(&self, index: usize, operator_path: &std::path::Path) -> PathBuf {
        let config = AuditServiceConfig {
            schema: chio_keyring::KEY_LOG_AUDIT_SERVICE_CONFIG_SCHEMA.to_string(),
            policy_path: self.policy_path.clone(),
            database_path: self.path(format!("audit-{index}.sqlite")),
            operator_database_path: operator_path.to_path_buf(),
            socket_path: self.path(format!("audit-{index}.sock")),
            monitor_id: format!(
                "audit.{}",
                char::from(b'a' + u8::try_from(index).test_unwrap())
            ),
            seed_file_path: self.audit_seed_path(index),
            witness_sockets: (0..3)
                .map(|witness| {
                    (
                        self.witness_ids[witness].to_string(),
                        self.path(format!("witness-{witness}.sock")),
                    )
                })
                .collect(),
            poll_interval_millis: 20,
            provision: true,
        };
        let config_path = self.path(format!("audit-{index}.json"));
        write_private_file(&config_path, serde_json::to_vec(&config).test_unwrap()).test_unwrap();
        config_path
    }

    fn audit_client(&self, index: usize) -> UnixKeyLogAuditClient {
        let policy = chio_keyring::load_key_log_policy(&self.policy_path).test_unwrap();
        UnixKeyLogAuditClient::new(
            self.path(format!("audit-{index}.sock")),
            format!(
                "audit.{}",
                char::from(b'a' + u8::try_from(index).test_unwrap())
            ),
            self.audit_backends[index].public_key().test_unwrap(),
            policy.configuration_binding().test_unwrap(),
        )
        .test_unwrap()
    }

    /// Writes a genesis checkpoint to a new operator store and has witnesses
    /// 0 and 1 sign it, so an auditor can complete a full poll.
    fn witnessed_genesis(
        &self,
        witness_clients: &[UnixKeyLogWitnessClient],
    ) -> (Arc<chio_keyring::SqliteKeyLogStore>, PathBuf) {
        let policy = chio_keyring::load_key_log_policy(&self.policy_path).test_unwrap();
        let operator_path = self.path("operator.sqlite");
        let store =
            Arc::new(chio_keyring::SqliteKeyLogStore::open(&operator_path, policy).test_unwrap());
        let body = derived_genesis_body(&self.active, self.genesis_issued_at);
        let event = chio_keyring::SignedKeyLogEvent {
            authorizations: KeyLogAuthorizations::bootstrap(
                BootstrapAuthorization::sign(&body, &*keypair(1)).test_unwrap(),
            ),
            body,
        };
        let checkpoint = store.append_event(&event, &self.operator).test_unwrap();
        let checkpoint_hash = checkpoint.checkpoint_hash().test_unwrap();
        for client in witness_clients.iter().take(2) {
            let response = store.synchronization_response(None).test_unwrap();
            let signature =
                chio_keyring::KeyLogWitnessClient::sign_candidate(client, &checkpoint, &response)
                    .test_unwrap();
            store
                .store_witness_signature(&checkpoint_hash, &signature)
                .test_unwrap();
        }
        (store, operator_path)
    }
}

fn spawn_audit(config_path: &std::path::Path) -> Child {
    Command::new(env!("CARGO_BIN_EXE_chio-keylog-audit"))
        .arg("--config")
        .arg(config_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .test_unwrap()
}

fn wait_for_audit(client: &UnixKeyLogAuditClient, nonce: &str) {
    let started = Instant::now();
    while client.readiness(nonce).is_err() {
        assert!(started.elapsed() < WAIT_LIMIT, "audit did not become ready");
        thread::sleep(Duration::from_millis(20));
    }
}

fn wait_for_exit(child: &mut Child, still_running: &str) -> std::process::ExitStatus {
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait().test_unwrap() {
            return status;
        }
        assert!(started.elapsed() < WAIT_LIMIT, "{still_running}");
        thread::sleep(Duration::from_millis(20));
    }
}

/// Starts three witnesses, a witnessed genesis and auditor 0, and waits until
/// the auditor has completed a full poll. Children are witnesses 0..3 then
/// the auditor.
fn audited_witnesses(
    fixture: &Fixture,
) -> (
    Children,
    Vec<UnixKeyLogWitnessClient>,
    Arc<chio_keyring::SqliteKeyLogStore>,
    PathBuf,
) {
    let mut children = Children(
        (0..3)
            .map(|index| fixture.spawn_witness(index, true))
            .collect(),
    );
    let witness_clients = (0..3)
        .map(|index| fixture.witness_client(index))
        .collect::<Vec<_>>();
    for (index, client) in witness_clients.iter().enumerate() {
        wait_for_witness(client, &format!("audited-setup-{index}"));
    }
    let (store, operator_path) = fixture.witnessed_genesis(&witness_clients);
    let audit_config = fixture.audit_config(0, &operator_path);
    children.0.push(spawn_audit(&audit_config));
    wait_for_audit(&fixture.audit_client(0), "audited-setup");
    (children, witness_clients, store, audit_config)
}

#[test]
fn an_auditor_refuses_a_witness_reprovisioned_under_its_name_across_a_restart() {
    let fixture = Fixture::new();
    let (mut children, witness_clients, _store, audit_config) = audited_witnesses(&fixture);
    let auditor = fixture.audit_client(0);

    children.0[3].kill().test_unwrap();
    children.0[3].wait().test_unwrap();
    children.0[3] = spawn_audit(&audit_config);
    wait_for_audit(&auditor, "restart-keeps-pins");

    children.0[0].kill().test_unwrap();
    children.0[0].wait().test_unwrap();
    let database = fixture.path("witness-0.sqlite");
    for suffix in ["", "-wal", "-shm", ".provisioned"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", database.display()));
    }
    children.0[0] = fixture.spawn_witness(0, true);
    let fresh = wait_for_witness(&witness_clients[0], "reprovisioned");
    assert!(fresh.body.pin.is_none());

    let status = wait_for_exit(
        &mut children.0[3],
        "auditor kept serving after a witness was re-provisioned under its name",
    );
    assert!(!status.success());
    children.0[3] = spawn_audit(&audit_config);
    let status = wait_for_exit(
        &mut children.0[3],
        "restarted auditor accepted a witness re-provisioned under its name",
    );
    assert!(!status.success());
}

#[test]
fn an_auditor_refuses_a_witness_store_replaced_by_an_adopted_copy_across_a_restart() {
    let fixture = Fixture::new();
    let (mut children, witness_clients, _store, audit_config) = audited_witnesses(&fixture);
    let before = wait_for_witness(&witness_clients[0], "before-copy");

    children.0[0].kill().test_unwrap();
    children.0[0].wait().test_unwrap();
    let database = fixture.path("witness-0.sqlite");
    let copy = fixture.path("witness-0.copy.sqlite");
    std::fs::copy(&database, &copy).test_unwrap();
    std::fs::rename(&copy, &database).test_unwrap();
    std::fs::remove_file(fixture.path("witness-0.sqlite.provisioned")).test_unwrap();
    children.0[0] = fixture.spawn_witness(0, true);
    let adopted = wait_for_witness(&witness_clients[0], "adopted-copy");
    assert_ne!(before.body.storage_identity, adopted.body.storage_identity);

    let status = wait_for_exit(
        &mut children.0[3],
        "auditor kept serving after a witness store was replaced by a copy",
    );
    assert!(!status.success());
    children.0[3] = spawn_audit(&audit_config);
    let status = wait_for_exit(
        &mut children.0[3],
        "restarted auditor accepted a witness store replaced by a copy",
    );
    assert!(!status.success());
}

#[test]
fn a_private_witness_layout_provisions_once_and_restarts_without_provisioning() {
    let fixture = Fixture::new();
    let mut children = Children(vec![fixture.spawn_witness(0, true)]);
    let client = fixture.witness_client(0);
    let first = wait_for_witness(&client, "first-start");
    let record = fixture.path("witness-0.sqlite.provisioned");
    let metadata = std::fs::symlink_metadata(&record).test_unwrap();
    assert!(metadata.file_type().is_file());
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);

    children.0[0].kill().test_unwrap();
    children.0[0].wait().test_unwrap();
    children.0[0] = fixture.spawn_witness(0, false);
    let restarted = wait_for_witness(&client, "restart-without-provisioning");
    assert_eq!(first.body.storage_identity, restarted.body.storage_identity);
    assert_ne!(first.body.process_id, restarted.body.process_id);
}

/// Panics inside the router's selector write section once armed, the way any
/// panic while that lock is held poisons it.
struct PoisoningActivationGuard {
    armed: AtomicBool,
}

impl chio_keyring::KeyLogActivationGuard for PoisoningActivationGuard {
    fn require_activation(&self) -> chio_keyring::Result<()> {
        assert!(
            !self.armed.load(Ordering::SeqCst),
            "activation guard panicked inside the selector write section"
        );
        Ok(())
    }
}

#[test]
fn authority_current_selector_refuses_after_router_poison() {
    let fixture = Fixture::new();
    let mut children = Children(
        (0..3)
            .map(|index| fixture.spawn_witness(index, true))
            .collect(),
    );
    let witness_clients = (0..3)
        .map(|index| fixture.witness_client(index))
        .collect::<Vec<_>>();
    for (index, client) in witness_clients.iter().enumerate() {
        wait_for_witness(client, &format!("poison-witness-{index}"));
    }
    let (store, operator_path) = fixture.witnessed_genesis(&witness_clients);
    let expected_pin = store.head_pin().test_unwrap().test_unwrap();
    for index in 0..2 {
        children
            .0
            .push(spawn_audit(&fixture.audit_config(index, &operator_path)));
    }
    let policy = chio_keyring::load_key_log_policy(&fixture.policy_path).test_unwrap();
    let services = {
        let started = Instant::now();
        loop {
            let witness_endpoints = (0..3)
                .map(|index| {
                    (
                        chio_keyring::WitnessId::new(fixture.witness_ids[index]).test_unwrap(),
                        fixture.path(format!("witness-{index}.sock")),
                    )
                })
                .collect();
            let audit_endpoints = BTreeMap::from([
                ("audit.a".to_string(), fixture.path("audit-0.sock")),
                ("audit.b".to_string(), fixture.path("audit-1.sock")),
            ]);
            if let Ok((services, _)) = chio_keyring::IndependentKeyLogServices::connect_and_validate(
                &policy,
                witness_endpoints,
                audit_endpoints,
                &expected_pin,
                &expected_pin,
            ) {
                break Arc::new(services);
            }
            assert!(
                started.elapsed() < WAIT_LIMIT,
                "independent services did not reach the genesis pin"
            );
            thread::sleep(Duration::from_millis(20));
        }
    };

    let router = Arc::new(
        KeyringSigningRouter::open_enterprise(
            Arc::clone(&store),
            fixture.active.clone(),
            chio_keyring::AnchorId::new("clock.independent.v1").test_unwrap(),
            Arc::clone(&fixture.artifact_time),
        )
        .test_unwrap(),
    );
    let authority = chio_keyring::KeyringAuthoritySigner::new_enterprise(
        Arc::clone(&router),
        Arc::clone(&services),
    )
    .test_unwrap();
    let guard = Arc::new(PoisoningActivationGuard {
        armed: AtomicBool::new(false),
    });
    let runtime = WitnessedRotationRuntime::new_enterprise(
        Arc::clone(&store),
        Arc::clone(&router),
        Arc::clone(&fixture.operator),
        Arc::new(RecoverableEnterpriseReceiptSink {
            fail_active: AtomicBool::new(false),
            active_attempts: AtomicUsize::new(0),
        }),
        guard.clone(),
    )
    .test_unwrap();

    let genesis = store.load_events().test_unwrap().remove(0);
    let rotated = keypair(4);
    let rotation_issued_at = genesis.body.issued_at.checked_add(1).test_unwrap();
    let rotation_body = KeyLogEventBody {
        schema: KEY_LOG_EVENT_SCHEMA.to_string(),
        log_id: genesis.body.log_id.clone(),
        sequence: 1,
        event_id: EventId::new("event.independent.poison-rotation").test_unwrap(),
        previous_event_hash: Some(genesis.event_hash().test_unwrap()),
        authority_id: genesis.body.authority_id.clone(),
        key_id: rotated.public_key().id(),
        public_key: rotated.public_key(),
        operation: KeyLogOperation::Rotate {
            previous_key_id: genesis.body.key_id,
            witness_roster_id: WitnessRosterId::new("roster.independent.v1").test_unwrap(),
            witness_roster_binding: policy.witness_roster_binding().test_unwrap(),
        },
        effective_at: rotation_issued_at,
        verify_until: Some(rotation_issued_at.checked_add(60_000).test_unwrap()),
        reason: Some(EventReason::new("poisoned selector rotation").test_unwrap()),
        issued_at: rotation_issued_at,
    };
    let rotation = chio_keyring::SignedKeyLogEvent {
        authorizations: KeyLogAuthorizations::rotation(
            OldKeyAuthorization::sign(&rotation_body, &*fixture.active).test_unwrap(),
            NewKeyProofOfPossession::sign(&rotation_body, &*rotated).test_unwrap(),
        ),
        body: rotation_body,
    };
    let mut pending = runtime
        .begin_rotation(&rotation, rotated.clone())
        .test_unwrap();
    runtime
        .collect_witnesses_and_activate(&mut pending, &services)
        .test_unwrap();
    assert_eq!(
        router.active_public_key().test_unwrap(),
        rotated.public_key()
    );

    // Re-activation reaches the guard while the selector write lock is held.
    guard.armed.store(true, Ordering::SeqCst);
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        runtime.collect_witnesses_and_activate(&mut pending, &services)
    }));
    assert!(matches!(panicked, Err(payload)
        if payload.downcast_ref::<&str>().copied()
            .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
            == Some("activation guard panicked inside the selector write section")));
    assert!(matches!(
        router.active_public_key(),
        Err(chio_keyring::KeyringError::Synchronization)
    ));

    assert!(matches!(
        authority.public_key(),
        Err(chio_core_types::Error::InvalidPublicKey(message))
            if message == chio_keyring::KeyringError::Synchronization.to_string()
    ));
    let refused = |result: chio_core_types::Result<()>| {
        matches!(
            result,
            Err(chio_core_types::Error::SigningFailed(message))
                if message == chio_keyring::KeyringError::Synchronization.to_string()
        )
    };
    let message = SigningMessage::exempt(
        ExemptFormat::JwsSigningInput,
        b"eyJhbGciOiJNTC1EU0EtODcifQ.cG9pc29uZWQ",
    )
    .test_unwrap();
    assert!(refused(authority.sign(message).map(drop)));
    assert!(refused(
        sign_wrapped(&authority, LOG_ROLE_SCHEMA, &"poisoned").map(drop)
    ));
    assert!(refused(
        sign_wrapped_for_identity(
            &authority,
            &rotated.public_key(),
            LOG_ROLE_SCHEMA,
            &"poisoned",
        )
        .map(drop)
    ));
}
