#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

use chio_core::capability::scope::{ChioScope, Constraint, MonetaryAmount, Operation, ToolGrant};
use chio_core::{AuthorityRole, KeySet, Keypair, PublicKey, RoleSigner};
use chio_kernel::budget_store::BudgetQuotaKey;
use chio_kernel::execution_nonce::{ExecutionNonceConfig, InMemoryExecutionNonceStore};
use chio_kernel::{
    AuthorityProfile, BudgetStore, ChioKernel, DurableFinalizationCutpoint, KernelAuthorities,
    KernelAuthoritiesSpec, KernelAuthoritySnapshot, KernelConfig, KernelError, NestedFlowBridge,
    ToolCallRequest, ToolServerConnection,
};

/// Builds the tool server a runtime registers when a test replaces the
/// in-process counting server, for example with a transport over a socket.
pub type ToolServerFactory =
    Box<dyn Fn() -> Result<Box<dyn ToolServerConnection>, KernelError> + Send + Sync>;
use chio_store_sqlite::{SqliteAuthorityStore, SqliteReceiptStore};

pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

pub const SERVER_ID: &str = "nonce-server";
pub const TOOL_NAME: &str = "mutate";
pub const FIXTURE_SEEDS_ENV: &str = "CHIO_NONCE_TEST_FIXTURE_SEEDS";

/// Only the crash-test subprocess receives these generated fixture keys.
/// Every role is required so a restart cannot silently rotate a missing key.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct FixtureSeeds {
    receipt: String,
    dispatch: String,
    capability: String,
    checkpoint: String,
    agent: String,
}

/// The fixture directory: owned by the process that provisioned it, or
/// borrowed by a child process that attaches to an existing one.
pub enum FixtureDirectory {
    Owned(tempfile::TempDir),
    Borrowed(PathBuf),
}

impl FixtureDirectory {
    pub fn path(&self) -> &Path {
        match self {
            Self::Owned(directory) => directory.path(),
            Self::Borrowed(path) => path,
        }
    }
}

pub struct Fixture {
    pub directory: FixtureDirectory,
    receipt: Arc<Keypair>,
    dispatch: Arc<Keypair>,
    capability: Arc<Keypair>,
    checkpoint: Arc<Keypair>,
    pub agent: Keypair,
    pub invocations: Arc<AtomicUsize>,
    /// When set, every tool invocation signals `started` and then parks until
    /// `release` fires, so a test can drop the evaluation mid-dispatch.
    pub parking: Option<Arc<Parking>>,
    pub nonce_ttl_secs: u64,
    pub require_nonce: bool,
    /// Whether the strict nonce profile is installed at all. A fixture without
    /// it runs the ordinary durable admission path for the same grant.
    pub nonce_enabled: bool,
    /// Replaces the counting server for every runtime the fixture opens.
    pub tool_server: Option<ToolServerFactory>,
    /// When set, the process aborts the moment finalization reaches this
    /// cutpoint. Only the child process of a crash test sets it.
    pub finalization_cutpoint: Option<DurableFinalizationCutpoint>,
    pub caller_executor: Option<chio_kernel::caller_delivery::CallerExecutorIdentityV1>,
    pub caller_executor_key: Option<Keypair>,
    /// Real durable fixed-price local-credit rail, never external currency.
    pub local_payment_rail: bool,
    /// Host custody of retained tool originals, kept across in-process
    /// reopens. It is process-local, so an attached child starts empty.
    origins: Arc<chio_kernel::test_support::RetainedTestOrigins>,
}

pub struct Runtime {
    pub kernel: Arc<ChioKernel>,
    pub authority: SqliteAuthorityStore,
    pub slots: Arc<KernelAuthorities>,
    pub executor: Option<chio_kernel::caller_delivery::CallerExecutorIdentityV1>,
    /// Installed before the call. Callers retain this Arc at reservation.
    pub snapshot: Arc<KernelAuthoritySnapshot>,
}

pub fn nonce_policy_hash() -> String {
    chio_core::sha256_hex(b"kernel-nonce-lifecycle-policy")
}

impl Fixture {
    pub fn new() -> TestResult<Self> {
        Self::with_nonce_ttl(30)
    }

    pub fn with_nonce_ttl(nonce_ttl_secs: u64) -> TestResult<Self> {
        let directory = tempfile::tempdir()?;
        std::fs::create_dir(directory.path().join("locks"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))?;
            std::fs::set_permissions(
                directory.path().join("locks"),
                std::fs::Permissions::from_mode(0o700),
            )?;
        }
        let fixture = Self {
            directory: FixtureDirectory::Owned(directory),
            receipt: Arc::new(Keypair::generate()),
            dispatch: Arc::new(Keypair::generate()),
            capability: Arc::new(Keypair::generate()),
            checkpoint: Arc::new(Keypair::generate()),
            agent: Keypair::generate(),
            invocations: Arc::new(AtomicUsize::new(0)),
            parking: None,
            nonce_ttl_secs,
            require_nonce: true,
            nonce_enabled: true,
            tool_server: None,
            finalization_cutpoint: None,
            caller_executor: None,
            caller_executor_key: None,
            local_payment_rail: false,
            origins: chio_kernel::test_support::RetainedTestOrigins::new(),
        };
        SqliteAuthorityStore::provision(
            fixture.database(),
            fixture.directory.path().join("locks"),
        )?;
        Ok(fixture)
    }

    pub fn child_seeds(&self) -> TestResult<String> {
        Ok(serde_json::to_string(&FixtureSeeds {
            receipt: self.receipt.seed_hex(),
            dispatch: self.dispatch.seed_hex(),
            capability: self.capability.seed_hex(),
            checkpoint: self.checkpoint.seed_hex(),
            agent: self.agent.seed_hex(),
        })?)
    }

    /// Attach to the parent's existing authority with its original four
    /// role signers and its separate subject.
    pub fn attach(directory: PathBuf, child_seeds: &str) -> TestResult<Self> {
        let seeds: FixtureSeeds = serde_json::from_str(child_seeds)?;
        Ok(Self {
            directory: FixtureDirectory::Borrowed(directory),
            receipt: Arc::new(Keypair::from_seed_hex(&seeds.receipt)?),
            dispatch: Arc::new(Keypair::from_seed_hex(&seeds.dispatch)?),
            capability: Arc::new(Keypair::from_seed_hex(&seeds.capability)?),
            checkpoint: Arc::new(Keypair::from_seed_hex(&seeds.checkpoint)?),
            agent: Keypair::from_seed_hex(&seeds.agent)?,
            invocations: Arc::new(AtomicUsize::new(0)),
            parking: None,
            nonce_ttl_secs: 30,
            require_nonce: true,
            nonce_enabled: true,
            tool_server: None,
            finalization_cutpoint: None,
            caller_executor: None,
            caller_executor_key: None,
            local_payment_rail: false,
            origins: chio_kernel::test_support::RetainedTestOrigins::new(),
        })
    }

    /// The fixture's host custody, for a test that installs its own durable
    /// admission store on an open runtime.
    pub fn origins(&self) -> Arc<chio_kernel::test_support::RetainedTestOrigins> {
        self.origins.clone()
    }

    /// Open the receipt store under this fixture's pinned Receipt and
    /// Checkpoint keys. Capability lineage resolves the fixture's pinned
    /// Capability issuer.
    fn open_receipts(&self) -> TestResult<SqliteReceiptStore> {
        let issuers = chio_core::crypto::DisjointRoleKeys::from_pins([(
            chio_core::crypto::AuthorityRole::Capability,
            self.capability.public_key(),
        )])?;
        let pins = || {
            chio_core::crypto::DisjointRoleKeys::from_pins([
                (
                    chio_core::crypto::AuthorityRole::Receipt,
                    self.receipt.public_key(),
                ),
                (
                    chio_core::crypto::AuthorityRole::Checkpoint,
                    self.checkpoint.public_key(),
                ),
            ])
        };
        let trusted = chio_kernel::receipt_store::TrustedKernelKeys::new(
            [self.receipt.public_key()],
            &pins()?,
        )?;
        Ok(SqliteReceiptStore::open(
            self.directory.path().join("receipts.db"),
            chio_kernel::receipt_store::ReceiptTrustSource::fixed(trusted),
        )?
        .with_checkpoint_signer_keys(Arc::new(pins()?))
        .with_export_signer_keys(Arc::new(issuers)))
    }

    pub fn database(&self) -> PathBuf {
        self.directory.path().join("admission.db")
    }

    pub fn receipt_key(&self) -> PublicKey {
        self.receipt.public_key()
    }

    pub fn dispatch_key(&self) -> PublicKey {
        self.dispatch.public_key()
    }

    pub fn capability_key(&self) -> PublicKey {
        self.capability.public_key()
    }

    pub fn capability_signer(&self) -> RoleSigner {
        RoleSigner::new(AuthorityRole::Capability, self.capability.clone())
    }

    pub fn authorities(&self) -> TestResult<KernelAuthorities> {
        Ok(KernelAuthorities::new(
            KernelAuthoritiesSpec {
                receipt: RoleSigner::new(AuthorityRole::Receipt, self.receipt.clone()),
                dispatch: RoleSigner::new(AuthorityRole::Dispatch, self.dispatch.clone()),
                capability: self.capability_signer(),
                checkpoint: Some(RoleSigner::new(
                    AuthorityRole::Checkpoint,
                    self.checkpoint.clone(),
                )),
                finding_pool: None,
                exempt_dsse: None,
            },
            AuthorityProfile::Checkpointing,
        )?)
    }

    pub fn open(&self) -> TestResult<Runtime> {
        self.open_with_reconcile(true)
    }

    pub fn kernel_config(&self) -> TestResult<KernelConfig> {
        Ok(KernelConfig {
            authorities: Arc::new(self.authorities()?),
            verify_only_keys: Default::default(),
            capability_issuers: KeySet::from_untrusted_keys([self.capability_key()])?,
            capability_trust_roots: Default::default(),
            max_delegation_depth: 5,
            policy_hash: nonce_policy_hash(),
            allow_sampling: false,
            allow_sampling_tool_use: false,
            allow_elicitation: false,
            max_stream_duration_secs: chio_kernel::DEFAULT_MAX_STREAM_DURATION_SECS,
            max_stream_total_bytes: chio_kernel::DEFAULT_MAX_STREAM_TOTAL_BYTES,
            require_web3_evidence: false,
            allow_ephemeral_receipt_log: false,
            allow_ephemeral_revocation_store: false,
            checkpoint_batch_size: chio_kernel::DEFAULT_CHECKPOINT_BATCH_SIZE,
            retention_config: None,
            memory_budget: chio_kernel::MemoryBudgetConfig::defaults(),
            deadlines: chio_kernel::HotPathDeadlineConfig::default(),
        })
    }

    pub fn snapshot(config: &KernelConfig) -> TestResult<Arc<KernelAuthoritySnapshot>> {
        Ok(Arc::new(KernelAuthoritySnapshot::new_with_roots(
            config.authorities.clone(),
            &config.verify_only_keys,
            &config.capability_issuers,
            &config.capability_trust_roots,
        )?))
    }

    pub fn open_with_reconcile(&self, reconcile: bool) -> TestResult<Runtime> {
        let authority = SqliteAuthorityStore::open_serving_with_clock(
            self.database(),
            self.directory.path().join("locks"),
            chio_test_support::clock::clock(),
        )?;
        let config = self.kernel_config()?;
        let slots = config.authorities.clone();
        let snapshot = Self::snapshot(&config)?;
        let mut kernel = ChioKernel::new_with_clock(config, chio_test_support::clock::clock())?;
        let receipts = self.open_receipts()?;
        // Match production startup: opening spawns the writer, but does not
        // publish readiness until it has verified its durable head.
        receipts.wait_for_writer_ready(std::time::Duration::from_secs(30))?;
        kernel.set_receipt_store_handle(Arc::new(receipts))?;
        kernel.set_durable_admission_store(
            Arc::new(authority.admission_operation_store()),
            Arc::new(authority.tool_outcome_store()),
            authority.mutation_fence(),
            self.origins.clone(),
            self.origins.clone(),
        )?;
        kernel.set_budget_store_handle(Arc::new(authority.budget_store()));
        kernel.set_revocation_store_handle(Arc::new(authority.revocation_store()));
        if self.nonce_enabled {
            let config = ExecutionNonceConfig {
                nonce_ttl_secs: self.nonce_ttl_secs,
                nonce_store_capacity: 64,
                require_nonce: self.require_nonce,
            };
            kernel.set_execution_nonce_store(
                config.clone(),
                Box::new(InMemoryExecutionNonceStore::from_config(&config)),
            );
        }
        match self.tool_server.as_ref() {
            Some(factory) => kernel.register_tool_server(factory()?),
            None => kernel.register_tool_server(Box::new(CountingServer {
                invocations: self.invocations.clone(),
                parking: self.parking.clone(),
            })),
        }
        if let Some(cutpoint) = self.finalization_cutpoint {
            kernel.install_durable_finalization_cutpoint(Arc::new(move |reached| {
                if reached == cutpoint {
                    std::process::abort();
                }
            }));
        }
        if let Some(executor) = &self.caller_executor {
            kernel.set_caller_executor(executor.clone())?;
        }
        if self.local_payment_rail {
            chio_store_sqlite::initialize_finding_operator_database(
                self.directory.path().join("local-payments.db"),
            )?;
            kernel.set_payment_adapter(Box::new(
                chio_store_sqlite::SqliteFindingOperatorPaymentAdapter::open(
                    self.directory.path().join("local-payments.db"),
                )?,
            ));
        }
        if reconcile {
            kernel.reconcile_durable_admission_startup()?;
        }
        Ok(Runtime {
            kernel: Arc::new(kernel),
            authority,
            slots,
            executor: self.caller_executor.clone(),
            snapshot,
        })
    }

    pub fn request(&self, runtime: &Runtime, id: &str) -> TestResult<ToolCallRequest> {
        self.request_with_constraints(runtime, id, Vec::new())
    }

    pub fn request_with_constraints(
        &self,
        runtime: &Runtime,
        id: &str,
        constraints: Vec<Constraint>,
    ) -> TestResult<ToolCallRequest> {
        let agent = self.agent.public_key();
        let capability = runtime.kernel.issue_capability(
            &agent,
            ChioScope {
                grants: vec![ToolGrant {
                    server_id: SERVER_ID.into(),
                    tool_name: TOOL_NAME.into(),
                    operations: vec![Operation::Invoke],
                    constraints,
                    max_invocations: Some(1),
                    max_cost_per_invocation: None,
                    max_total_cost: None,
                    dpop_required: None,
                }],
                ..ChioScope::default()
            },
            600,
        )?;
        assert_eq!(capability.issuer, self.capability_key().id());
        assert_eq!(capability.subject, agent.id());
        Ok(serde_json::from_value(serde_json::json!({
            "request_id": id, "capability": capability, "tool_name": TOOL_NAME, "server_id": SERVER_ID,
            "agent_id": agent.id().to_hex(), "arguments": {"record": id}
        }))?)
    }

    pub fn cumulative_constraint() -> Constraint {
        Constraint::RequireCumulativeApprovalAbove {
            threshold: MonetaryAmount {
                units: 100,
                currency: "USD".into(),
            },
            approval_budget_id: "collection-budget".into(),
            approval_budget_epoch: 1,
            cumulative_approval_root_binding: None,
        }
    }
}

/// `(operation_id, state)` of the retained operation for a request id.
pub fn operation_state(
    fixture: &Fixture,
    request_id: &str,
) -> TestResult<Option<(String, String)>> {
    let connection = rusqlite::Connection::open(fixture.database())?;
    let mut statement = connection
        .prepare("SELECT operation_id, state FROM admission_operations WHERE request_id = ?1")?;
    let rows = statement
        .query_map([request_id], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<Result<Vec<(String, String)>, _>>()?;
    assert!(rows.len() <= 1, "one operation per request id");
    Ok(rows.into_iter().next())
}

pub fn count_rows(fixture: &Fixture, table: &str) -> TestResult<i64> {
    assert!(matches!(
        table,
        "admission_nonce_preflight_holds"
            | "admission_execution_nonce_issuances"
            | "admission_execution_nonce_reservations"
            | "admission_execution_nonce_transitions"
            | "budget_authorization_holds"
    ));
    Ok(rusqlite::Connection::open(fixture.database())?.query_row(
        &format!("SELECT COUNT(*) FROM {table}"),
        [],
        |row| row.get(0),
    )?)
}

/// `(reserved, captured)` invocation counters of the request's grant quota.
pub fn grant_quota(runtime: &Runtime, request: &ToolCallRequest) -> TestResult<(u32, u32)> {
    let usage = runtime
        .authority
        .budget_store()
        .get_invocation_quota_usage(&BudgetQuotaKey::grant(request.capability.id.as_str(), 0))?;
    Ok(usage
        .map(|usage| (usage.reserved_invocations, usage.captured_invocations))
        .unwrap_or((0, 0)))
}

pub fn execute_sql(fixture: &Fixture, sql: &str) -> TestResult {
    rusqlite::Connection::open(fixture.database())?.execute_batch(sql)?;
    Ok(())
}

#[derive(Default)]
pub struct Parking {
    pub started: tokio::sync::Notify,
    pub release: tokio::sync::Notify,
}

struct CountingServer {
    invocations: Arc<AtomicUsize>,
    parking: Option<Arc<Parking>>,
}

#[async_trait::async_trait]
impl ToolServerConnection for CountingServer {
    fn server_id(&self) -> &str {
        SERVER_ID
    }

    fn tool_names(&self) -> Vec<String> {
        vec![TOOL_NAME.into()]
    }

    async fn invoke(
        &self,
        _: &str,
        arguments: serde_json::Value,
        _: Option<&mut dyn NestedFlowBridge>,
    ) -> Result<serde_json::Value, KernelError> {
        self.invocations.fetch_add(1, Ordering::SeqCst);
        if let Some(parking) = self.parking.as_ref() {
            parking.started.notify_one();
            parking.release.notified().await;
        }
        Ok(arguments)
    }
}
