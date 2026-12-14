//! Real witness and auditor executables for the confined broker invocation.
use super::*;
use chio_core_types::SigningBackend;
use chio_keyring::{
    AuditServiceConfig, KeyLogPolicy, KeyLogPolicyDocument, UnixKeyLogWitnessClient, WitnessId,
    WitnessServiceConfig,
};
use std::collections::BTreeMap;

pub(super) struct KeyServices {
    _children: Vec<ManagedChild>,
    pub witnesses: Vec<UnixKeyLogWitnessClient>,
    pub witness_endpoints: BTreeMap<String, PathBuf>,
    pub audit_endpoints: BTreeMap<String, PathBuf>,
}

pub(super) fn backend(seed: u8) -> Ed25519Backend {
    Ed25519Backend::new(Keypair::from_seed(&[seed; 32]))
}

fn public_key_hex(seed: u8) -> TestResult<String> {
    Ok(backend(seed).public_key()?.to_hex())
}

pub(super) fn policy_document() -> TestResult<KeyLogPolicyDocument> {
    Ok(KeyLogPolicyDocument {
        schema: chio_keyring::KEY_LOG_POLICY_DOCUMENT_SCHEMA.into(),
        log_id: "log.native.broker".into(),
        authority_id: "authority.native.broker".into(),
        bootstrap_public_key: public_key_hex(230)?,
        operator_public_key: public_key_hex(231)?,
        witness_roster_id: "witnesses.native.broker".into(),
        witness_public_keys: (0..3_u8)
            .map(|i| Ok((format!("witness.{i}"), public_key_hex(240 + i)?)))
            .collect::<TestResult<_>>()?,
        recovery_policy_id: "recovery.native.broker".into(),
        recovery_public_keys: BTreeMap::new(),
        recovery_threshold: 0,
        artifact_time_public_keys: BTreeMap::from([(
            "clock.native.broker".into(),
            public_key_hex(233)?,
        )]),
        auditor_public_keys: (0..2_u8)
            .map(|i| Ok((format!("audit.{i}"), public_key_hex(250 + i)?)))
            .collect::<TestResult<_>>()?,
        max_checkpoint_future_skew_millis: 60_000,
    })
}

fn spawn_service(variable: &str, config: &Path) -> TestResult<ManagedChild> {
    let binary = fs::canonicalize(std::env::var_os(variable).ok_or_else(|| {
        format!("{variable} must identify the owning candidate's key-log executable")
    })?)?;
    Ok(ManagedChild::new(
        Command::new(binary)
            .env_clear()
            .arg("--config")
            .arg(config)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()?,
    ))
}

impl KeyServices {
    pub fn witnesses(directory: &Path, policy: &KeyLogPolicy) -> TestResult<Self> {
        let mut services = Self {
            _children: Vec::new(),
            witnesses: Vec::new(),
            witness_endpoints: BTreeMap::new(),
            audit_endpoints: BTreeMap::new(),
        };
        for index in 0..3_u8 {
            let identifier = format!("witness.{index}");
            let seed = directory.join(format!("witness-{index}.seed"));
            write_private(&seed, &[240 + index; 32]);
            let socket = directory.join(format!("witness-{index}.sock"));
            let config_path = directory.join(format!("witness-{index}.json"));
            let config = WitnessServiceConfig {
                schema: chio_keyring::KEY_LOG_WITNESS_SERVICE_CONFIG_SCHEMA.into(),
                policy_path: directory.join("policy.json"),
                database_path: directory.join(format!("witness-{index}.sqlite3")),
                socket_path: socket.clone(),
                witness_id: identifier.clone(),
                seed_file_path: seed,
                provision: true,
            };
            write_private(&config_path, &canonical_json_bytes(&config)?);
            services
                ._children
                .push(spawn_service("CHIO_KEYLOG_WITNESS", &config_path)?);
            let client = UnixKeyLogWitnessClient::new(
                socket.clone(),
                WitnessId::new(&identifier)?,
                backend(240 + index).public_key()?,
                policy.configuration_binding()?,
            )?;
            let started = Instant::now();
            while client.readiness(&format!("native-start-{index}")).is_err() {
                if started.elapsed() >= Duration::from_secs(10) {
                    return Err("native witness did not become ready".into());
                }
                thread::sleep(Duration::from_millis(20));
            }
            services.witness_endpoints.insert(identifier, socket);
            services.witnesses.push(client);
        }
        Ok(services)
    }

    pub(super) fn stop_auditor(&mut self, index: usize) {
        self._children[3 + index].kill_and_output();
    }

    pub(super) fn restart_auditor(&mut self, directory: &Path, index: usize) -> TestResult {
        let socket = directory.join(format!("audit-{index}.sock"));
        if socket.try_exists()? {
            fs::remove_file(socket)?;
        }
        self._children[3 + index] = spawn_service(
            "CHIO_KEYLOG_AUDIT",
            &directory.join(format!("audit-{index}.json")),
        )?;
        Ok(())
    }

    pub fn start_auditors(&mut self, directory: &Path) -> TestResult {
        for index in 0..2_u8 {
            let identifier = format!("audit.{index}");
            let seed = directory.join(format!("audit-{index}.seed"));
            write_private(&seed, &[250 + index; 32]);
            let socket = directory.join(format!("audit-{index}.sock"));
            let config_path = directory.join(format!("audit-{index}.json"));
            let config = AuditServiceConfig {
                schema: chio_keyring::KEY_LOG_AUDIT_SERVICE_CONFIG_SCHEMA.into(),
                policy_path: directory.join("policy.json"),
                database_path: directory.join(format!("audit-{index}.sqlite3")),
                operator_database_path: directory.join("operator.sqlite3"),
                socket_path: socket.clone(),
                monitor_id: identifier.clone(),
                seed_file_path: seed,
                witness_sockets: self.witness_endpoints.clone(),
                poll_interval_millis: 20,
                provision: true,
            };
            write_private(&config_path, &canonical_json_bytes(&config)?);
            self._children
                .push(spawn_service("CHIO_KEYLOG_AUDIT", &config_path)?);
            self.audit_endpoints.insert(identifier, socket);
        }
        Ok(())
    }
}

pub(super) fn migration_config(
    directory: &Path,
    policy: &KeyLogPolicy,
) -> TestResult<serde_json::Value> {
    let (pin, enrolled, signer) = crate::migration::test_operator::enroll(234)?;
    let key = EnterpriseMigrationKey {
        deployment_id: RecordId::new("deployment.native.keyring")?,
        scope_kind: EnterpriseMigrationScopeKind::Deployment,
        scope_id: RecordId::new("deployment.native.keyring")?,
        control: EnterpriseMigrationControl::KeyLogVerification,
    };
    let binding = policy.configuration_binding()?;
    let posture = chio_control_plane::key_log_verification_migration_posture_digest(
        &key.deployment_id,
        binding,
    )?;
    let digest = Digest32::new(Sha256::digest(b"native keyring fixture provisioning").into());
    let path = directory.join("migration.sqlite3");
    let ledger_policy =
        SqliteEnterpriseMigrationOpenPolicy::new(vec![pin.clone()], Vec::new(), &enrolled)?;
    let store = SqliteEnterpriseMigrationStateStore::open(&path, ledger_policy.clone())?;
    let registration = EnterpriseMigrationTransitionBody::enforced(
        key.clone(),
        posture,
        digest,
        digest,
        digest,
        1,
        pin.to_text(),
    )?;
    store.register(&sign_enterprise_migration_transition(
        registration,
        &signer,
        &ledger_policy,
    )?)?;
    let state = store
        .load(&key)?
        .ok_or("key-log migration registration absent")?;
    Ok(serde_json::json!({
        "state_database_path": path, "deployment_id": key.deployment_id,
        "trusted_transition_signers": [pin.to_text()],
        "heads": [state.head()],
    }))
}
