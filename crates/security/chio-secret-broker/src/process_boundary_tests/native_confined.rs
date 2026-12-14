//! Real cage lifecycle around the same native authority and TLS provider case.
use super::*;
use chio_cage::{
    CageEnforcementState, CageReceiptSigningContext, ExecutionIdentity, OperatorCeilings,
    RuntimeResourcePaths,
};
use chio_core_types::{AuthorityRole, DisjointRoleKeys, RoleSigner};
use chio_kernel::receipt_store::{ReceiptTrustSource, TrustedKernelKeys};
use chio_manifest::{NativeSyscallProfile, VerifiedManifestRegistry};
use chio_mcp_adapter::edge::AdapterError;
use chio_mcp_adapter::transport::{
    CageReceiptPersistence, CageRequiredLaunch, NativeMcpLaunchFactory,
};
use chio_security_types::{
    CageLaunchContractDigests, EnterpriseMigrationRuntimeBinding, EnterpriseMigrationStateStore,
};
use chio_store_sqlite::SqliteReceiptStore;
use std::collections::{BTreeMap, BTreeSet};

type TestResult<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

#[test]
#[cfg_attr(
    not(target_arch = "x86_64"),
    ignore = "requires Linux x86_64 cage enforcement"
)]
fn native_kernel_confined_broker_mcp_preserves_capture_and_terminal_receipts() -> TestResult {
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    run_native_delivery(DeliveryRoute::ConfinedMcp, None)
}

pub(super) struct ConfinedDelivery {
    pub tool: Arc<crate::native_mcp::NativeBrokerMcpTool>,
    pub registry: Arc<VerifiedManifestRegistry>,
    receipts: PathBuf,
    anchor: tempfile::TempDir,
    receipt_pin: PublicKey,
    receipt_trust: ReceiptTrustSource,
    contract: String,
}

impl ConfinedDelivery {
    pub fn new(directory: &Path, broker: &BrokerDaemonConfig, broker_pid: u32) -> TestResult<Self> {
        let target = fs::canonicalize(
            std::env::var_os("CHIO_BROKER_MCP_TOOL")
                .ok_or("CHIO_BROKER_MCP_TOOL must identify the actual static tool")?,
        )?;
        let helper = fs::canonicalize(
            std::env::var_os("CHIO_CAGE_TEST_HELPER")
                .ok_or("CHIO_CAGE_TEST_HELPER must identify the actual static cage-init")?,
        )?;
        let directory = fs::canonicalize(directory)?;
        let anchor = tempfile::Builder::new()
            .prefix("chio-confined-broker-anchor-")
            .tempdir_in("/dev/shm")?;
        fs::set_permissions(anchor.path(), fs::Permissions::from_mode(0o700))?;
        let receipts = directory.join("cage-receipts.sqlite3");
        // Enroll the two launch roles before constructing a signer or
        // accepting a manifest. Neither role inherits the broker's authority.
        let manifest_key = Keypair::generate();
        let receipt_key = Keypair::generate();
        let manifest_pin = manifest_key.public_key();
        let receipt_pin = receipt_key.public_key();
        let enrolled = DisjointRoleKeys::from_pins([
            (AuthorityRole::Manifest, manifest_pin.clone()),
            (AuthorityRole::Receipt, receipt_pin.clone()),
            (AuthorityRole::Dispatch, broker.trusted_authority.clone()),
            (AuthorityRole::SecretBroker, broker.broker_identity.clone()),
            (
                AuthorityRole::Capability,
                broker.trusted_capability_issuer.clone(),
            ),
            (
                AuthorityRole::AuditRunner,
                broker.trusted_audit_runner.clone(),
            ),
        ])?;
        let receipt_trust =
            ReceiptTrustSource::fixed(TrustedKernelKeys::new([receipt_pin.clone()], &enrolled)?);
        let manifest_signer = RoleSigner::new(AuthorityRole::Manifest, Arc::new(manifest_key));
        let receipt_signer = RoleSigner::new(AuthorityRole::Receipt, Arc::new(receipt_key));
        let registry = host::manifests(&manifest_signer, &manifest_pin, true)?;
        let authorization = registry.authorize_cage_manifest(host::SERVER)?;
        chio_manifest::verify_manifest(authorization.signed_manifest(), &manifest_pin)?;
        assert!(
            chio_manifest::verify_manifest(authorization.signed_manifest(), &receipt_pin).is_err()
        );
        let args = vec![
            "--tenant-scope".into(),
            broker.tenant_scope.clone(),
            "--tool-name".into(),
            host::TOOL.into(),
            "--receipt-signer".into(),
            broker.broker_identity.to_text(),
        ];
        let receipt_store = Arc::new(SqliteReceiptStore::open_for_finding_pool(
            &receipts,
            anchor.path(),
            receipt_trust.clone(),
        )?);
        receipt_store.wait_for_writer_ready(Duration::from_secs(30))?;
        let mut factory = ConfinedFactory {
            target: target.clone(),
            helper,
            args: args.clone(),
            directory,
            receipts: receipts.clone(),
            anchor: anchor.path().to_path_buf(),
            manifest_pin,
            manifest_digest: authorization.manifest_digest().to_owned(),
            receipt_pin: receipt_pin.clone(),
            receipt_writer: std::sync::Mutex::new((Arc::new(receipt_signer), receipt_store)),
            migration: std::sync::Mutex::new(None),
            contract: String::new(),
            peer: chio_cage::BrokerPeerIdentity {
                pid: broker_pid,
                uid: broker.trusted_service_uid,
                gid: rustix::process::getegid().as_raw(),
            },
        };
        factory.contract = factory.authorization_contract_digest()?;
        let admitted = chio_cage::admit(authorization, &factory.ceilings())?;
        *factory
            .migration
            .lock()
            .map_err(|_| "cage migration lock poisoned")? =
            Some(factory.provision_migration(&admitted, &factory.contract)?);
        let contract = factory.contract.clone();
        let factory = Arc::new(factory);
        let tool = Arc::new(crate::native_mcp::NativeBrokerMcpTool::new(
            target.to_str().ok_or("tool path is not UTF-8")?.into(),
            args,
            host::SERVER,
            registry.clone(),
            factory,
        )?);
        Ok(Self {
            tool,
            registry,
            receipts,
            anchor,
            receipt_pin,
            receipt_trust,
            contract,
        })
    }

    pub fn verify_receipts(&self, canary: &[u8]) -> TestResult {
        let store = SqliteReceiptStore::open_existing_for_finding_pool(
            &self.receipts,
            self.anchor.path(),
            self.receipt_trust.clone(),
        )?;
        let connection = rusqlite::Connection::open(&self.receipts)?;
        let count: i64 = connection.query_row(
            "SELECT COUNT(*) FROM claim_receipt_log_entries",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(count, 2, "one enforcement receipt and one terminal receipt");
        let rows = store.receipts_canonical_bytes_range(1, count.try_into()?)?;
        assert_eq!(
            rows.len(),
            2,
            "one enforcement receipt and one terminal receipt"
        );
        let authorization = self.registry.authorize_cage_manifest(host::SERVER)?;
        assert_ne!(authorization.signer(), self.receipt_pin.id());
        let mut bodies = Vec::new();
        for (_, bytes) in rows {
            assert_raw_absent(canary, &bytes, "persisted cage receipt");
            let receipt = serde_json::from_slice(&bytes)?;
            let body = chio_cage::verify_signed_cage_receipt_with_trusted_key(
                &receipt,
                &self.receipt_pin,
            )?;
            assert_eq!(receipt.tool_server, host::SERVER);
            assert_eq!(receipt.tenant_id.as_deref(), Some(TENANT_SCOPE));
            assert_eq!(
                body.admitted_policy_digest.as_deref(),
                Some(self.contract.as_str())
            );
            let bindings = body
                .bindings
                .as_ref()
                .ok_or("cage receipt missing bindings")?;
            assert_eq!(bindings.manifest_digest, authorization.manifest_digest());
            bodies.push(body);
        }
        assert_eq!(
            bodies[0].enforcement_record.state,
            CageEnforcementState::FullyEnforced
        );
        assert_eq!(
            bodies[1].enforcement_record.state,
            CageEnforcementState::Exited
        );
        assert_eq!(bodies[0].attempt_id, bodies[1].attempt_id);
        assert_eq!(bodies[0].bindings, bodies[1].bindings);
        assert_eq!(
            bodies[0].admitted_policy_digest,
            bodies[1].admitted_policy_digest
        );
        assert!(bodies[0].admitted_policy_digest.is_some());
        Ok(())
    }

    pub fn diagnose_preparation(&self, broker: &BrokerDaemonConfig) {
        let diagnose = || -> TestResult {
            if !self.receipts.exists() {
                eprintln!("confined cage receipt store was not opened");
                return Ok(());
            }
            let connection = rusqlite::Connection::open(&self.receipts)?;
            let mut statement = connection
                .prepare("SELECT raw_json FROM claim_receipt_log_entries ORDER BY entry_seq")?;
            for raw in statement.query_map([], |row| row.get::<_, String>(0))? {
                let receipt = serde_json::from_str(&raw?)?;
                let body = chio_cage::verify_signed_cage_receipt_with_trusted_key(
                    &receipt,
                    &self.receipt_pin,
                )?;
                eprintln!(
                    "confined cage preparation record: {:?}",
                    body.enforcement_record
                );
            }
            let connection = rusqlite::Connection::open(&broker.databases.receipt_database_path)?;
            let mut statement =
                connection.prepare("SELECT canonical_receipt FROM broker_failure_receipts")?;
            for raw in statement.query_map([], |row| row.get::<_, Vec<u8>>(0))? {
                let receipt = serde_json::from_slice(&raw?)?;
                crate::receipt::verify_failure_receipt(&receipt, &broker.broker_identity)?;
                eprintln!("confined broker failure: {}", receipt.body.diagnostic_code);
            }
            Ok(())
        };
        if let Err(error) = diagnose() {
            eprintln!("confined cage diagnosis failed: {error}");
        }
    }
}

// This fixture composes the public production cage and adapter APIs. It never
// synthesizes an enforcement record or substitutes a tool for the real binary.
struct ConfinedFactory {
    target: PathBuf,
    helper: PathBuf,
    args: Vec<String>,
    directory: PathBuf,
    receipts: PathBuf,
    anchor: PathBuf,
    manifest_pin: PublicKey,
    manifest_digest: String,
    receipt_pin: PublicKey,
    peer: chio_cage::BrokerPeerIdentity,
    receipt_writer: std::sync::Mutex<(Arc<RoleSigner>, Arc<SqliteReceiptStore>)>,
    migration: std::sync::Mutex<Option<EnterpriseMigrationRuntimeBinding>>,
    contract: String,
}

impl ConfinedFactory {
    fn runtime(&self) -> TestResult<chio_cage::RetainedRuntimeResources> {
        let identity = ExecutionIdentity::from_observed_credentials(
            rustix::process::geteuid().as_raw(),
            rustix::process::getegid().as_raw(),
            rustix::process::getgroups()?
                .into_iter()
                .map(|gid| gid.as_raw())
                .collect(),
        )?;
        let argv = std::iter::once(
            self.target
                .to_str()
                .ok_or("target path is not UTF-8")?
                .into(),
        )
        .chain(self.args.clone())
        .collect();
        Ok(chio_cage::retain_runtime_resources(
            &RuntimeResourcePaths::new(
                self.helper.clone(),
                self.target.clone(),
                self.directory.clone(),
                BTreeSet::new(),
                identity,
            )
            .with_target_argv(argv),
        )?)
    }

    fn build(
        &self,
        command: &str,
        args: &[&str],
        server: &str,
        registry: Arc<VerifiedManifestRegistry>,
        stream: UnixStream,
    ) -> TestResult<CageRequiredLaunch> {
        if Path::new(command) != self.target || args != self.args || server != host::SERVER {
            return Err("confined launch input changed".into());
        }
        let admitted =
            chio_cage::admit(registry.authorize_cage_manifest(server)?, &self.ceilings())?;
        if admitted.signer() != self.manifest_pin.id()
            || admitted.manifest_digest() != self.manifest_digest
        {
            return Err("confined manifest registration changed".into());
        }
        let runtime = self.runtime()?;
        let broker_contract = canonical_json_bytes(&self.peer)?;
        let socket = chio_cage::retain_broker_ipc(
            File::from(OwnedFd::from(stream)),
            hex::encode(Sha256::digest(&broker_contract)),
            self.peer,
        )?;
        let compiled = chio_cage::compile(admitted, runtime, &BTreeMap::new(), Some(socket))?;
        let contract = self.authorization_contract_digest()?;
        if contract != self.contract || compiled.plan().resource_limits != Self::limits() {
            return Err("provisioned cage configuration changed".into());
        }
        let migration = self
            .migration
            .lock()
            .map_err(|_| "cage migration lock poisoned")?
            .clone()
            .ok_or("cage migration was not provisioned")?;
        let context = CageReceiptSigningContext::new(
            "native-parent-process-boundary",
            server,
            "cage-launch",
            compiled.profile_digest(),
            Some(TENANT_SCOPE.into()),
        )?
        .with_admitted_policy_digest(&contract)?;
        let (receipt_signer, receipt_store) = self
            .receipt_writer
            .lock()
            .map_err(|_| "cage receipt store lock poisoned")?
            .clone();
        let persistence = CageReceiptPersistence::new(
            format!("native-broker-cage-{}", compiled.plan_digest()),
            context,
            receipt_signer,
            self.receipt_pin.clone(),
            receipt_store,
        )?;
        Ok(CageRequiredLaunch::new(
            registry,
            server,
            compiled,
            persistence,
            migration,
        )?)
    }

    fn limits() -> chio_cage::ResourceLimitPlan {
        chio_cage::ResourceLimitPlan {
            nofile_soft: 192,
            nofile_hard: 192,
        }
    }

    fn ceilings(&self) -> OperatorCeilings {
        OperatorCeilings::new(
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::from([NativeSyscallProfile::BrokeredNativeV1]),
        )
        .with_forbidden_paths(BTreeSet::from([
            self.directory.clone(),
            self.anchor.clone(),
        ]))
    }

    fn provision_migration(
        &self,
        admitted: &chio_cage::AdmittedManifest,
        contract: &str,
    ) -> TestResult<EnterpriseMigrationRuntimeBinding> {
        let digest = |value: &[u8]| Digest32::new(Sha256::digest(value).into());
        let key = EnterpriseMigrationKey {
            deployment_id: RecordId::new(DEPLOYMENT_ID)?,
            scope_kind: EnterpriseMigrationScopeKind::ToolServer,
            scope_id: RecordId::new(host::SERVER)?,
            control: EnterpriseMigrationControl::CageEnforcement,
        };
        let (pin, enrolled, operator) = crate::migration::test_operator::enroll(235)?;
        if pin.id() == self.manifest_pin.id() || pin.id() == self.receipt_pin.id() {
            return Err("cage operator overlaps a launch authority".into());
        }
        let mut manifest_digest = [0; 32];
        hex::decode_to_slice(admitted.manifest_digest(), &mut manifest_digest)?;
        let inputs = CageLaunchContractDigests {
            policy_schema_digest: digest(b"chio.native-broker-process-cage.v1"),
            policy_signer_digest: digest(&canonical_json_bytes(&pin.id())?),
            signed_manifest_digest: Digest32::new(manifest_digest),
            registered_public_key_digest: digest(&canonical_json_bytes(&self.manifest_pin.id())?),
            operator_ceilings_digest: digest(admitted.operator_ceiling_digest().as_bytes()),
            runtime_digest: digest(contract.as_bytes()),
            limits_digest: digest(&canonical_json_bytes(&Self::limits())?),
            receipt_digest: digest(&canonical_json_bytes(&(
                &self.receipts,
                &self.anchor,
                self.receipt_pin.id(),
            ))?),
            broker_binding_digest: digest(&canonical_json_bytes(&self.peer)?),
            migration_ledger_digest: digest(&canonical_json_bytes(&key)?),
        };
        let posture = chio_security_types::cage_migration_posture_digest(
            &key.deployment_id,
            &key.scope_id,
            &inputs,
        )?;
        let path = self.directory.join("cage-migration.sqlite3");
        let policy =
            SqliteEnterpriseMigrationOpenPolicy::new(vec![pin.clone()], Vec::new(), &enrolled)?;
        let store = SqliteEnterpriseMigrationStateStore::open(&path, policy.clone())?;
        let registration = EnterpriseMigrationTransitionBody::enforced(
            key.clone(),
            posture,
            digest(contract.as_bytes()),
            digest(b"boundary cage approval"),
            digest(b"boundary cage evidence"),
            1,
            pin.to_text(),
        )?;
        store.register(&sign_enterprise_migration_transition(
            registration,
            &operator,
            &policy,
        )?)?;
        let head = store.load(&key)?.ok_or("cage registration absent")?.head();
        drop(store);
        let store: Arc<dyn EnterpriseMigrationStateStore> =
            Arc::new(SqliteEnterpriseMigrationStateStore::open(
                &path,
                SqliteEnterpriseMigrationOpenPolicy::new(vec![pin], vec![head], &enrolled)?,
            )?);
        Ok(EnterpriseMigrationRuntimeBinding::load(
            &store, &key, posture,
        )?)
    }
}

impl NativeMcpLaunchFactory for ConfinedFactory {
    fn authorization_contract_digest(&self) -> std::result::Result<String, AdapterError> {
        let contract = || -> TestResult<String> {
            let runtime = self.runtime()?;
            Ok(hex::encode(Sha256::digest(canonical_json_bytes(
                &serde_json::json!({
                    "schema": "chio.native-broker-process-cage.v1",
                    "helper": runtime.helper().binding_digest(),
                    "target": runtime.target().binding_digest(),
                    "argv": self.args, "directory": self.directory, "peer": self.peer,
                    "receipts": self.receipts, "anchor": self.anchor,
                    "manifestDigest": self.manifest_digest,
                    "manifestSigner": self.manifest_pin.id(),
                    "receiptSigner": self.receipt_pin.id(),
                }),
            )?)))
        };
        contract().map_err(|error| AdapterError::ConnectionFailed(error.to_string()))
    }

    fn prepare_launch(
        &self,
        _: &str,
        _: &[&str],
        _: &str,
        _: Arc<VerifiedManifestRegistry>,
    ) -> std::result::Result<CageRequiredLaunch, AdapterError> {
        Err(AdapterError::ConnectionFailed(
            "prepared broker stream is required".into(),
        ))
    }

    fn prepare_broker_launch(
        &self,
        command: &str,
        args: &[&str],
        server: &str,
        registry: Arc<VerifiedManifestRegistry>,
        stream: UnixStream,
    ) -> std::result::Result<CageRequiredLaunch, AdapterError> {
        self.build(command, args, server, registry, stream)
            .map_err(|error| {
                eprintln!("confined cage preparation failed: {error}");
                AdapterError::ConnectionFailed(error.to_string())
            })
    }
}
