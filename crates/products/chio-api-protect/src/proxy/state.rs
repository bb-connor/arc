use super::*;

use chio_http_serve::{
    apply_server_hygiene, run_until_drained, ServeError, ServeHygieneConfig, ShutdownController,
};
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

#[path = "state/admission_maintenance.rs"]
mod admission_maintenance;
use admission_maintenance::AdmissionMaintenance;

/// Interval between reserved-hold reaper sweeps. A hold reserved on
/// `/v1/evaluate` but never reconciled is released once its execution-nonce TTL
/// lapses; sweeping on this cadence bounds how long abandoned budget stays held.
const RESERVED_HOLD_REAP_INTERVAL_SECS: u64 = 30;

/// Keep native work attached to one owner until its current tick joins.
pub(crate) fn spawn_reserved_hold_reaper(
    state: &Arc<ProxyState>,
    controller: Arc<ShutdownController>,
) -> Result<Option<AdmissionMaintenance>, ProtectError> {
    state
        .mediation_kernel
        .as_ref()
        .map(|kernel| {
            AdmissionMaintenance::spawn(
                kernel.clone(),
                state.mediation_hold_capable,
                controller,
                Duration::from_secs(RESERVED_HOLD_REAP_INTERVAL_SECS),
            )
        })
        .transpose()
}

/// Extra window the drain holds open beyond the upstream hop ceiling so a hop
/// that trips its own deadline still has time to record its receipt before the
/// forced drain closes the connection.
const PROXY_DRAIN_MARGIN: Duration = Duration::from_secs(5);

fn authority_sibling_paths(receipt_path: &str) -> (PathBuf, PathBuf) {
    let base = chio_store_sqlite::sqlite_filesystem_path(receipt_path);
    let mut lock_root = base.as_os_str().to_os_string();
    lock_root.push(".authority-locks");
    let lock_root = PathBuf::from(lock_root);
    (lock_root.join("authority.db"), lock_root)
}

/// Install the kernel settlement ledger for a configured payment adapter.
/// Startup refuses when the durable receipt store cannot carry it.
///
/// The drain trusts the enrolled Receipt key from operator custody, the key
/// every settlement receipt of this sidecar is signed under.
fn install_settlement_ledger(
    kernel: &mut chio_kernel::ChioKernel,
    receipt_store: Option<&Arc<chio_store_sqlite::SqliteReceiptStore>>,
    enrolled_receipt_key: &PublicKey,
) -> Result<(), ProtectError> {
    let Some(receipt_store) = receipt_store else {
        return Err(ProtectError::Config(
            "a payment adapter requires a durable receipt store for its settlement ledger".into(),
        ));
    };
    let outcome_store = chio_store_sqlite::SqliteSettlementOutcomeStore::open_alongside(
        receipt_store,
    )
    .map_err(|error| {
        ProtectError::Config(format!(
            "failed to open the settlement outcome store: {error}"
        ))
    })?;
    kernel
        .install_settlement_ledger(
            Arc::new(outcome_store),
            Default::default(),
            chio_kernel::SettlementDrainTrust::from(enrolled_receipt_key.clone()),
        )
        .map_err(|error| {
            ProtectError::Config(format!("failed to install the settlement ledger: {error}"))
        })
}

fn prepare_authority_lock_root(path: &std::path::Path) -> Result<(), ProtectError> {
    fs::create_dir_all(path).map_err(|error| ProtectError::Config(error.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|error| ProtectError::Config(error.to_string()))?;
    }
    Ok(())
}

pub(super) fn open_durable_admission(
    path: &str,
    clock: Arc<dyn chio_security_types::clock::Clock>,
    origins: Option<&OriginalAdmissionCustody>,
) -> Result<DurableAdmissionStores, ProtectError> {
    let origins = origins.cloned().ok_or_else(|| {
        ProtectError::Config(
            "durable admission requires host custody of original admission authorities \
             and tool recoveries"
                .into(),
        )
    })?;
    let (database, lock_root) = authority_sibling_paths(path);
    prepare_authority_lock_root(&lock_root)?;
    chio_store_sqlite::SqliteAuthorityStore::provision(&database, &lock_root)
        .map_err(|error| ProtectError::ReceiptStore(error.to_string()))?;
    let authority = chio_store_sqlite::SqliteAuthorityStore::open_serving_with_clock(
        &database, &lock_root, clock,
    )
    .map_err(|error| ProtectError::ReceiptStore(error.to_string()))?;
    Ok(DurableAdmissionStores::serving(&authority, origins))
}

/// Drain window for the proxy serve site, derived from the configured upstream
/// hop ceiling.
///
/// The proxy records its receipt inside the request handler, after the upstream
/// call returns (success or failure), and runs with no generic request timeout:
/// that outer layer would drop the handler mid-hop and skip the receipt entirely.
/// Bounding the upstream call is what keeps a stalled upstream from becoming an
/// unbounded handler, and holding the drain a margin above that ceiling is what
/// lets an in-flight hop resolve and record its receipt before a shutdown
/// force-closes the connection. Deriving the drain from the (configurable) hop
/// ceiling preserves that ordering for any configured value, not just the default.
fn proxy_drain_timeout(upstream_request_timeout: Duration) -> Duration {
    upstream_request_timeout.saturating_add(PROXY_DRAIN_MARGIN)
}

/// Derive the revocation store path that sits beside a receipt store path.
///
/// The revocation store lives in a sibling database so a revoked capability
/// survives a restart. When the receipt path is a SQLite URI carrying query
/// parameters (for example `file:/var/lib/chio/receipts.db?mode=rwc`), the
/// `.revocations` suffix must land on the database filename, not inside the
/// query string, or the revocation store opens the wrong URI. Split any URI
/// query off first and re-attach it after the suffix, matching how the receipt
/// store itself interprets the path, so a plain filesystem path and a URI both
/// resolve to a distinct sibling database.
fn revocation_sibling_path(receipt_path: &str) -> String {
    match receipt_path.split_once('?') {
        Some((base, query)) => format!("{base}.revocations?{query}"),
        None => format!("{receipt_path}.revocations"),
    }
}

#[cfg(test)]
pub(crate) struct ReceiptLog {
    pub(crate) receipts: Vec<HttpReceipt>,
}
#[cfg(test)]
pub(crate) struct ToolReceiptLog {
    pub(crate) receipts: Vec<ChioReceipt>,
}

/// Shared proxy state.
pub(crate) struct ProxyState {
    pub(crate) clock: clock::ProxyClock,
    pub(crate) evaluator: RequestEvaluator,
    /// The stop control every kernel of this sidecar enforces.
    pub(crate) stop: chio_kernel::stop::StopControl,
    /// The Receipt, Dispatch and Capability signers loaded from custody.
    pub(crate) signers: ProtectSigners,
    pub(crate) upstream: String,
    pub(crate) http_client: chio_http_core::ContractClient,
    pub(crate) egress_contract: HttpEgressContract,
    pub(crate) approval_admin: ApprovalAdmin,
    pub(crate) approval_config: Option<super::approval_authority::ProtectApprovalConfig>,
    #[cfg(test)]
    pub(crate) receipt_log: Mutex<ReceiptLog>,
    #[cfg(test)]
    pub(crate) tool_receipt_log: Mutex<ToolReceiptLog>,
    pub(crate) receipt_store: Option<Mutex<SqliteReceiptStore>>,
    /// Revocation store shared with the embedded kernel. With a receipt database
    /// it is the durable sibling file, so releases persist and a sibling replica
    /// on the same volume observes them even though its in-memory set is loaded
    /// once at boot and never reloaded. In ephemeral mode it is an in-memory
    /// store, so a release is still honored in-process rather than leaving the
    /// token live until it expires.
    pub(crate) revocation_store: Option<Arc<dyn chio_kernel::RevocationStore>>,
    pub(crate) revoked_capability_ids: Mutex<HashSet<String>>,
    /// Operator-configured capability issuers. The sidecar's own Capability
    /// key is not among them unless the operator configured it.
    pub(crate) trusted_capability_issuers: Vec<PublicKey>,
    /// Role resolver of the installed authority snapshot, read once per verify
    /// request. It resolves the Receipt role to the installed Receipt key.
    pub(crate) receipt_signers: Arc<dyn chio_core_types::crypto::RoleKeyResolver + Send + Sync>,
    pub(crate) sidecar_control_token: Option<String>,
    pub(crate) budget_store: Option<Arc<dyn chio_kernel::budget_store::BudgetStore>>,
    /// Whether the configured `budget_store` implements the pre-execution hold
    /// APIs the mediated reservation path depends on. `true` for the local SQLite
    /// store, `false` for the remote control-plane store (which forwards only
    /// charge/reverse/reconcile and cannot persist a durable reserved hold). The
    /// mediated `/v1/evaluate` and `/v1/reconcile` routes reject fail-closed when
    /// this is `false`, rather than mint a reserved nonce that can never be
    /// reconciled by nonce or reclaimed by the TTL reaper.
    pub(crate) mediation_hold_capable: bool,
    /// The process-lifetime kernel-mediation authority, built once when the
    /// sidecar has a budget authority (durable admission or a configured budget
    /// store). Held behind a `Mutex` because admitting the
    /// caller-named tool server (registration) needs `&mut self`, and reused
    /// across requests so the approval-token and DPoP replay stores stay
    /// authoritative, and so the nonce it mints on `/v1/evaluate` is the one it
    /// verifies and consumes on `/v1/reconcile`.
    pub(crate) mediation_kernel: Option<Arc<Mutex<chio_kernel::ChioKernel>>>,
    /// Request ids claimed for a live reservation window on `/v1/evaluate`. The
    /// kernel derives the durable budget hold identity from the request id, so
    /// each id is admitted at most once inside its window; a reuse is rejected
    /// fail-closed (409) to preserve the over-subscription guard. Entries expire
    /// with the reservation (execution-nonce) TTL and are pruned lazily, so the
    /// set stays bounded rather than growing on every request.
    pub(crate) minted_request_ids: Mutex<MintedRequestIdWindow>,
    pub(crate) allow_advisory: bool,
    pub(crate) receipt_backend: &'static str,
    pub(crate) revocation_backend: &'static str,
}

impl ProxyState {
    /// Whether a capability has been revoked. The in-memory set is loaded once at
    /// boot, so a revocation a sibling replica recorded after this process
    /// started is only visible in the shared durable store; consult it as well.
    /// Fails closed: if the durable store cannot be queried, treat the capability
    /// as revoked rather than admit one that may have been released.
    pub(crate) async fn capability_is_revoked(&self, capability_id: &str) -> bool {
        if self
            .revoked_capability_ids
            .lock()
            .await
            .contains(capability_id)
        {
            return true;
        }
        if let Some(revocation_store) = &self.revocation_store {
            match revocation_store.is_revoked(capability_id) {
                Ok(false) => {}
                Ok(true) => return true,
                Err(error) => {
                    warn!("failed to query durable revocation store: {error}");
                    return true;
                }
            }
        }
        false
    }
}

impl ProxyState {
    /// Dependency-aware readiness for the `/chio/health` probe.
    ///
    /// Unlike liveness, this reports the state of the runtime dependencies the
    /// sidecar needs to serve honestly. When the durable receipt store's supervised
    /// commit writer has stopped serving, every mediated call would be denied fail
    /// closed, so readiness reports unhealthy and a platform probe pulls the instance
    /// from rotation rather than routing traffic to a sidecar that can only deny.
    pub(crate) async fn readiness_status(&self) -> SidecarStatus {
        if let Some(store) = &self.receipt_store {
            let store = store.lock().await;
            if !store.is_reachable() {
                return SidecarStatus::Unhealthy;
            }
        }
        SidecarStatus::Healthy
    }
}

/// The protect proxy.
pub struct ProtectProxy {
    config: ProtectConfig,
    /// Operator-configured payment rail for the kernel-mediated authorization
    /// path. Installed on the mediation kernel so a governed `MustPrepay`
    /// (x402/ACP) quote is authorized before a reserved nonce is minted. `None`
    /// by default, which keeps governed `MustPrepay` denied fail-closed: only a
    /// configured adapter enables prepayment.
    payment_adapter: Option<Box<dyn chio_kernel::PaymentAdapter>>,
    caller_executor: Option<chio_kernel::caller_delivery::CallerExecutorIdentityV1>,
    threshold_approvals: Option<ProtectThresholdApprovals>,
    original_admission_custody: Option<OriginalAdmissionCustody>,
}

/// Threshold approval collection, configured independently of the sidecar's
/// signing custody. No local signing key is ever enrolled as an approver.
#[derive(Clone)]
pub struct ProtectThresholdApprovals {
    /// The policy authority the active policy selects for threshold proposals.
    pub policy_authority: chio_core_types::crypto::KeyId,
    /// The role snapshot that pins the policy authority and the approvers.
    pub keys: Arc<dyn chio_core_types::crypto::RoleKeyResolver + Send + Sync>,
    /// The operator's authenticated request source. HTTP bodies cannot
    /// configure approval policy or submitter identity.
    pub context_resolver: Arc<dyn ThresholdApprovalContextResolver>,
}

impl ProtectProxy {
    pub fn new(config: ProtectConfig) -> Self {
        Self {
            config,
            payment_adapter: None,
            caller_executor: None,
            threshold_approvals: None,
            original_admission_custody: None,
        }
    }

    /// Install the host's custody of original admission authorities and tool
    /// recoveries. Durable serving refuses to start without it.
    #[must_use]
    pub fn with_original_admission_custody(mut self, custody: OriginalAdmissionCustody) -> Self {
        self.original_admission_custody = Some(custody);
        self
    }

    /// Pin the trusted executor before admitting caller reservations. Start and
    /// report require durable admission; requests cannot select this identity.
    #[must_use]
    pub fn with_caller_executor(
        mut self,
        executor: chio_kernel::caller_delivery::CallerExecutorIdentityV1,
    ) -> Self {
        self.caller_executor = Some(executor);
        self
    }

    /// Install the operator's payment adapter for the kernel-mediated route.
    ///
    /// The sidecar CLI resolves this from the operator's payment configuration
    /// and threads it here before `run`. With an adapter installed, an approved
    /// governed `MustPrepay`/x402 request authorizes (the quote is prepaid before
    /// a reserved nonce is minted); with `None` it stays denied fail-closed.
    #[must_use]
    pub fn with_payment_adapter(
        mut self,
        payment_adapter: Option<Box<dyn chio_kernel::PaymentAdapter>>,
    ) -> Self {
        self.payment_adapter = payment_adapter;
        self
    }

    /// Enable threshold collection with an independently configured policy
    /// authority, approver pins and authenticated request source. Without
    /// this configuration the threshold endpoints remain unavailable.
    #[must_use]
    pub fn with_threshold_approvals(mut self, approvals: ProtectThresholdApprovals) -> Self {
        self.threshold_approvals = Some(approvals);
        self
    }

    async fn load_spec_content(&self) -> Result<spec_authority::LoadedSpec, ProtectError> {
        spec_authority::load(&self.config).await
    }

    /// Build the route table from the OpenAPI spec.
    /// Parses the spec directly to preserve path and method information.
    pub(super) fn build_routes(
        spec_content: &str,
        pinned: bool,
    ) -> Result<Vec<RouteEntry>, ProtectError> {
        let spec = chio_openapi::OpenApiSpec::parse(spec_content).map_err(|error| {
            warn!(
                code = %error,
                diagnostic = %error.operator_diagnostic(),
                "operator OpenAPI route specification rejected"
            );
            ProtectError::SpecParse(error)
        })?;
        let mut routes = Vec::new();

        for (path, path_item) in &spec.paths {
            for (method_str, operation) in &path_item.operations {
                let method = match method_str.as_str() {
                    "GET" => HttpMethod::Get,
                    "POST" => HttpMethod::Post,
                    "PUT" => HttpMethod::Put,
                    "PATCH" => HttpMethod::Patch,
                    "DELETE" => HttpMethod::Delete,
                    "HEAD" => HttpMethod::Head,
                    "OPTIONS" => HttpMethod::Options,
                    _ => continue,
                };

                let mut extensions = ChioExtensions::from_operation(&operation.raw)?;
                // An upstream may tighten its classification, but cannot remove
                // side effects without the operator pinning these exact bytes.
                if !pinned && extensions.side_effects == Some(false) {
                    extensions.side_effects = None;
                }
                let policy = DefaultPolicy::for_method_with_extensions(method, &extensions);
                routes.push(RouteEntry {
                    pattern: path.clone(),
                    method,
                    operation_id: operation.operation_id.clone(),
                    policy,
                });
            }
        }

        Ok(routes)
    }

    /// Start the proxy server. This blocks until the server shuts down.
    pub async fn run(self) -> Result<(), ProtectError> {
        self.run_with_observer(|_| {}).await
    }

    /// Start the proxy server, invoking `observer` once the listener is
    /// bound (with the resolved local `SocketAddr`).
    ///
    /// Used by `chio start` so the friendly banner can report the actual
    /// bound port when the operator passes `--listen 127.0.0.1:0`. The
    /// observer fires before `axum::serve` enters its accept loop, so
    /// callers can forward the address to stdout, write a sentinel file,
    /// or signal readiness over an out-of-band channel.
    pub async fn run_with_observer<F>(self, observer: F) -> Result<(), ProtectError>
    where
        F: FnOnce(SocketAddr),
    {
        let listen: SocketAddr = self.config.listen_addr.parse().map_err(|error| {
            ProtectError::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, error))
        })?;
        let transport =
            chio_control_plane::server_transport::prepare(&self.config.transport, listen)
                .map_err(std::io::Error::other)?;
        spec_authority::validate_source(&self.config)?;
        validate_sidecar_control_token(self.config.sidecar_control_token.as_deref())
            .map_err(|error| ProtectError::Config(error.to_string()))?;
        // Durable-by-default: a missing receipt store means in-memory receipts
        // and revocations that are lost on every restart, so refuse to start
        // unless the embedder explicitly opted into ephemeral operation. This
        // mirrors the CLI boot gate for library callers that construct
        // `ProtectConfig` directly and would otherwise silently lose audit
        // evidence.
        //
        // An in-memory SQLite path (`:memory:` or a `file:...?mode=memory` URI)
        // opens a database that vanishes on restart just like a missing path, so
        // it is filtered out here. The gate and every store opened below key off
        // this durable path; treating an in-memory path as durable would open
        // in-memory stores yet advertise a durable receipt backend and silently
        // lose audit evidence.
        let durable_receipt_db: Option<&str> = self
            .config
            .receipt_db
            .as_deref()
            .filter(|path| !chio_store_sqlite::is_in_memory_sqlite_path(path));

        if self.payment_adapter.is_some() && durable_receipt_db.is_none() {
            return Err(ProtectError::Config(
                "a payment adapter requires a durable receipt store for its settlement ledger"
                    .into(),
            ));
        }

        if durable_receipt_db.is_none() && !self.config.allow_ephemeral_receipts {
            return Err(ProtectError::Config(
                "refusing to start without a durable receipt store: set receipt_db to a durable \
                 SQLite path, or set allow_ephemeral_receipts to run with in-memory receipts that \
                 are lost on every restart"
                    .to_string(),
            ));
        }

        // Durable admission reserves, starts and settles every operation inside
        // the authority beside the receipt store; no external budget can take
        // part in that transaction.
        if durable_receipt_db.is_some()
            && (self.config.budget_db.is_some() || self.config.control_url.is_some())
        {
            return Err(ProtectError::ExternalBudgetWithDurableAdmission);
        }

        if durable_receipt_db.is_some() {
            chio_store_sqlite::SqliteAuthorityStore::ensure_serving_supported()
                .map_err(|error| ProtectError::ReceiptStore(error.to_string()))?;
        }

        let retention_config = self
            .config
            .receipt_retention
            .as_ref()
            .map(|policy| policy.validate(durable_receipt_db))
            .transpose()?;
        let signers = ProtectSigners::load(&self.config)?;

        let spec_content = self.load_spec_content().await?;
        let routes = Self::build_routes(spec_content.content(), spec_content.is_pinned())?;
        let route_count = routes.len();

        let policy_hash = spec_content.policy_hash(self.config.allow_anonymous_reads)?;

        if let Some(path) = durable_receipt_db {
            chio_store_sqlite::initialize_receipt_approval_database(path)
                .map_err(|error| ProtectError::ReceiptStore(error.to_string()))?;
        }
        let durable_receipt_store: Option<Arc<chio_store_sqlite::SqliteReceiptStore>> =
            match durable_receipt_db {
                Some(path) => Some(Arc::new(
                    chio_store_sqlite::SqliteReceiptStore::open(path, signers.receipt_trust()?)
                        .map_err(|error| ProtectError::ReceiptStore(error.to_string()))?,
                )),
                None => None,
            };
        if let Some(store) = &durable_receipt_store {
            if store.holds_revocation_table()? {
                return Err(ProtectError::RevocationsInReceiptStore);
            }
        }

        let approval_store: Arc<dyn ApprovalStore> = if let Some(path) = durable_receipt_db {
            Arc::new(
                SqliteApprovalStore::open_colocated_with_receipt_store(path)
                    .map_err(|error| ProtectError::ReceiptStore(error.to_string()))?,
            )
        } else {
            Arc::new(InMemoryApprovalStore::new())
        };
        let threshold_collector = if let Some(approvals) = &self.threshold_approvals {
            let threshold_collector_store: Arc<dyn ThresholdApprovalCollectorStore> =
                if let Some(path) = durable_receipt_db {
                    Arc::new(
                        SqliteApprovalStore::open_colocated_with_receipt_store(path)
                            .map_err(|error| ProtectError::ReceiptStore(error.to_string()))?,
                    )
                } else {
                    Arc::new(InMemoryThresholdApprovalCollectorStore::new())
                };
            Some(ThresholdApprovalCollector::new(
                threshold_collector_store,
                policy_hash.clone(),
                approvals.policy_authority,
                Arc::clone(&approvals.keys),
                Arc::clone(&approvals.context_resolver),
            ))
        } else {
            None
        };

        let trusted_capability_issuers = self.config.trusted_capability_issuers.clone();
        let receipt_signers = signers.receipt_signers()?;

        // The revocation store lives in a sibling file so a revoked capability
        // survives a restart. In ephemeral mode there is no durable file, but a
        // shared in-memory store still makes a release effective for the running
        // process: the same handle backs the embedded kernel's mediated checks
        // and the sidecar's release endpoint, so a token can be revoked in-process
        // rather than staying live until it expires.
        let revocation_store: Option<Arc<dyn chio_kernel::RevocationStore>> =
            match durable_receipt_db {
                Some(path) => Some(Arc::new(
                    chio_store_sqlite::SqliteRevocationStore::open(revocation_sibling_path(path))
                        .map_err(|error| ProtectError::ReceiptStore(error.to_string()))?,
                )),
                None => Some(Arc::new(chio_kernel::InMemoryRevocationStore::new())),
            };

        let clock = clock::ProxyClock::default();
        let durable_admission = match durable_receipt_db {
            Some(path) => Some(open_durable_admission(
                path,
                Arc::new(clock.clone()),
                self.original_admission_custody.as_ref(),
            )?),
            None if self.caller_executor.is_some() || self.config.approval.is_some() => {
                return Err(ProtectError::Config(
                    "authenticated caller execution requires a durable budget authority".into(),
                ));
            }
            None => None,
        };

        let evaluator = RequestEvaluator::new_with_durable_stores_and_admission(
            routes,
            signers.http_authority_signers(),
            policy_hash.clone(),
            Arc::clone(&approval_store),
            self.config.trusted_capability_issuers.clone(),
            durable_receipt_store
                .clone()
                .map(|store| store as Arc<dyn chio_kernel::ReceiptStore>),
            revocation_store.clone(),
            durable_admission.clone(),
            self.config.dpop_replay_authority.clone(),
            self.config.allow_ephemeral_receipts,
            Arc::new(clock.clone()),
        )
        .map_err(|error| ProtectError::Config(error.to_string()))?;
        let evaluator = evaluator.with_anonymous_reads(self.config.allow_anonymous_reads);
        let stop = evaluator.stop_control().clone();
        let receipt_backend = evaluator.receipt_backend();
        let revocation_backend = evaluator.revocation_backend();

        let receipt_store = durable_receipt_store
            .as_ref()
            .map(|store| Mutex::new(SqliteReceiptStore::from_shared(Arc::clone(store))));
        let mut revoked_capability_ids = HashSet::new();

        // Enforce operator revocations recorded through the durable revocation
        // store that `chio trust revoke --revocation-db <path>` writes. Merging
        // them into the shared revoked set covers every path that consults it
        // (mediated `/v1/evaluate`, validate, proxy, advisory) uniformly. This
        // load is fail-closed: `load_revocation_db_ids` returns an error and the
        // sidecar refuses to start if the configured store cannot be read.
        if let Some(path) = self.config.revocation_db.as_deref() {
            let durable = load_revocation_db_ids(&self.config)?;
            let loaded = durable.len();
            revoked_capability_ids.extend(durable);
            info!(
                revocation_db = path,
                loaded,
                enforced = revoked_capability_ids.len(),
                "chio api protect: loaded durable revocations from --revocation-db; \
                 enforced on /v1/evaluate and every revoked-capability path. \
                 Revocations recorded after startup are not observed here: they \
                 require a sidecar restart or the in-process \
                 /v1/capabilities/release (or --control-url) channel"
            );
        }

        let egress_contract = default_upstream_egress_contract(&self.config.upstream)?;
        let http_client = client_builder_with_contract(&egress_contract)
            .timeout(self.config.upstream_request_timeout)
            .build()?;
        let (mediation_budget, mediation_hold_capable) = match durable_admission {
            Some(durable) => (Some(MediationBudget::Durable(durable)), true),
            None => match build_budget_store(&self.config, Arc::new(clock.clone()))? {
                Some(configured) => (
                    Some(MediationBudget::Configured(configured.store)),
                    configured.hold_capable,
                ),
                None => (None, false),
            },
        };
        let budget_store = mediation_budget.as_ref().map(MediationBudget::store);

        // Automatic reconcile/reverse of open holds requires the durable receipt
        // log (ADR-0013) to build the realized-spend arbitration map. Without
        // that map, calling reap_orphaned_holds with an empty map would reverse
        // every open hold, enabling double-spend: a hold left open by a crash
        // after the spend but before reconcile represents real spent budget.
        // Holds are left reserved (fail-closed) until receipt-log arbitration
        // is wired at this startup point. Use reap_orphaned_holds via the
        // control plane with a realized-spend map from the durable receipt log
        // to reconcile crash-orphaned holds.
        if let Some(store) = budget_store.as_ref() {
            match store.count_open_holds() {
                Ok(0) => {}
                Ok(count) => {
                    warn!(
                        count,
                        "startup: open budget hold(s) left reserved pending \
                         receipt-log arbitration; automatic reconcile requires \
                         the durable receipt log (ADR-0013) arbitration map"
                    );
                }
                Err(error) => {
                    warn!("startup: failed to count open budget holds: {error}");
                }
            }
        }

        // Build the kernel-mediation authority once, for the process lifetime, so
        // the approval-token and DPoP replay stores it carries stay authoritative
        // across `/v1/evaluate` requests and the nonce it mints is the one it
        // verifies and consumes on `/v1/reconcile`. It exists exactly when a
        // budget authority exists; without one, `/v1/evaluate` and
        // `/v1/reconcile` deny fail-closed.
        let payment_adapter = self.payment_adapter;
        let settlement_ledger_required = payment_adapter.is_some();
        let mediation_kernel = match mediation_budget {
            Some(budget) => {
                let mut kernel = build_mediation_kernel(
                    &signers,
                    budget,
                    super::mediated::MediationPolicy {
                        dpop_replay_authority: self.config.dpop_replay_authority.as_ref(),
                        issuers: &trusted_capability_issuers,
                        hash: Some(&policy_hash),
                        receipt_store: durable_receipt_store
                            .clone()
                            .map(|store| store as Arc<dyn chio_kernel::ReceiptStore>),
                    },
                    Vec::new(),
                    payment_adapter,
                    Arc::new(clock.clone()),
                )?;
                if settlement_ledger_required {
                    install_settlement_ledger(
                        &mut kernel,
                        durable_receipt_store.as_ref(),
                        signers.receipt_key(),
                    )?;
                }
                kernel.set_stop_control(stop.clone());
                if let Some(store) = revocation_store.as_ref() {
                    for capability_id in &revoked_capability_ids {
                        store
                            .revoke(capability_id)
                            .map_err(|error| ProtectError::Config(error.to_string()))?;
                    }
                    kernel.set_revocation_store_handle(Arc::clone(store));
                }
                if let Some(approval) = &self.config.approval {
                    super::approval_authority::configure(&mut kernel, approval)?;
                }
                let authenticated_caller =
                    self.caller_executor.is_some() || self.config.approval.is_some();
                if let Some(executor) = self.caller_executor {
                    if self
                        .config
                        .approval
                        .as_ref()
                        .is_some_and(|approval| approval.caller_executor != executor)
                    {
                        return Err(ProtectError::Config(
                            "caller executor conflicts with approval authority configuration"
                                .into(),
                        ));
                    }
                    if !kernel.has_durable_admission_store() {
                        return Err(ProtectError::Config(
                            "authenticated caller execution requires durable admission".into(),
                        ));
                    }
                    kernel
                        .set_caller_executor(executor)
                        .map_err(|error| ProtectError::Config(error.to_string()))?;
                }
                if authenticated_caller {
                    kernel
                        .reconcile_durable_admission_startup()
                        .map_err(|error| ProtectError::Config(error.to_string()))?;
                }
                Some(Arc::new(Mutex::new(kernel)))
            }
            None if self.caller_executor.is_some() || self.config.approval.is_some() => {
                return Err(ProtectError::Config(
                    "authenticated caller execution requires a durable budget authority".into(),
                ));
            }
            None => None,
        };

        let state = Arc::new(ProxyState {
            clock,
            stop,
            evaluator,
            signers,
            upstream: self.config.upstream.clone(),
            http_client,
            egress_contract,
            approval_config: self.config.approval.clone(),
            approval_admin: match threshold_collector {
                Some(collector) => {
                    ApprovalAdmin::with_threshold_collector(approval_store, collector)
                }
                None => ApprovalAdmin::new(approval_store),
            },
            #[cfg(test)]
            receipt_log: Mutex::new(ReceiptLog {
                receipts: Vec::new(),
            }),
            #[cfg(test)]
            tool_receipt_log: Mutex::new(ToolReceiptLog {
                receipts: Vec::new(),
            }),
            receipt_store,
            revocation_store,
            revoked_capability_ids: Mutex::new(revoked_capability_ids),
            trusted_capability_issuers,
            receipt_signers,
            sidecar_control_token: self.config.sidecar_control_token.clone(),
            budget_store,
            mediation_hold_capable,
            mediation_kernel,
            minted_request_ids: Mutex::new(MintedRequestIdWindow::new(
                chio_kernel::DEFAULT_EXECUTION_NONCE_TTL_SECS,
            )),
            allow_advisory: self.config.allow_advisory,
            receipt_backend,
            revocation_backend,
        });

        let app = build_app(Arc::clone(&state));

        let listener = transport.bind(listen).await.map_err(|e| {
            ProtectError::Config(format!("cannot bind {}: {e}", self.config.listen_addr))
        })?;

        let local_addr = listener.local_addr().map_err(|error| {
            ProtectError::Config(format!("cannot resolve bound address: {error}"))
        })?;

        info!(
            has_budget_store = state.budget_store.is_some(),
            "chio api protect: mediation layer ready"
        );
        info!(
            "chio api protect: proxying {} routes to {} on {}",
            route_count, self.config.upstream, local_addr
        );

        let retention_maintenance = match (durable_receipt_store.as_ref(), retention_config) {
            (Some(store), Some(config)) => {
                Some(super::retention::start_maintenance(store.clone(), config)?)
            }
            _ => None,
        };
        let controller = Arc::new(ShutdownController::install());
        let mut reaper_owner = spawn_reserved_hold_reaper(&state, controller.clone())?;
        let reaper_control = reaper_owner.as_ref().map(AdmissionMaintenance::control);
        observer(local_addr);

        // No generic request timeout: every proxied call writes its receipt
        // synchronously in the handler after the upstream hop returns, and that
        // hop is already bounded by the configured upstream timeout. An outer
        // timeout layer would drop the handler while it awaits the upstream,
        // skipping receipt finalization for a call that may already have reached
        // the upstream. The drain window is held a margin above that upstream
        // ceiling so an in-flight hop is receipted before a forced drain closes
        // it. Body size, concurrency, and the connection cap still apply.
        let hygiene = ServeHygieneConfig {
            request_timeout: None,
            drain_timeout: proxy_drain_timeout(self.config.upstream_request_timeout),
            ..ServeHygieneConfig::default()
        };
        let app = apply_server_hygiene(app, &hygiene);
        // Cap simultaneously accepted connections at the accept loop so a slow or
        // idle connection flood cannot exhaust file descriptors before any request
        // reaches the concurrency limit. The peer address remains transport
        // metadata, never a substitute for operator credentials.
        let listener =
            MaxConnListener::new(listener, hygiene.max_connections.unwrap_or(usize::MAX));
        let server = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<CappedPeerAddr>(),
        )
        .with_graceful_shutdown(controller.signalled());

        // Drain handlers first, stop rotation, then flush all accepted receipt
        // writes and checkpoint work before reporting shutdown complete.
        let flush_store = durable_receipt_store.clone();
        let serve_result = run_until_drained(
            server,
            controller.subscribe(),
            hygiene.drain_timeout,
            async move {
                if let Some(owner) = reaper_owner.as_mut() {
                    owner.stop_and_join(PROXY_DRAIN_MARGIN).await;
                }
                drop(reaper_owner);
                drop(retention_maintenance);
                if let Some(store) = flush_store {
                    tokio::task::spawn_blocking(move || {
                        chio_kernel::ReceiptStore::flush_receipt_writes_with_timeout(
                            store.as_ref(),
                            Duration::from_secs(5),
                        )
                    })
                    .await
                    .map_err(|error| error.to_string())?
                    .map_err(|error| error.to_string())?;
                }
                Ok::<(), String>(())
            },
        )
        .await
        .map(|_outcome| ())
        .map_err(protect_serve_error);

        if let Some(control) = reaper_control {
            let health = control.health();
            info!(
                ticks_attempted = health.ticks_attempted,
                ticks_completed = health.ticks_completed,
                recovered = health.recovered,
                reaped = health.reaped,
                settlement_drained = health.settlement_drained,
                busy_skips = health.busy_skips,
                worker_running = health.worker_running,
                worker_joined = health.worker_joined,
                shutdown_overdue = health.shutdown_overdue,
                last_error_code = ?health.last_error_code,
                "owned mediation maintenance shutdown health"
            );
            if let Some(failure) = control.failure() {
                return Err(ProtectError::MediationMaintenance(failure));
            }
            if health.worker_panicked {
                return Err(ProtectError::Config(
                    "owned mediation maintenance worker panicked".into(),
                ));
            }
        }
        serve_result?;

        Ok(())
    }

    /// Build routes from spec content for testing.
    pub fn routes_from_spec(spec_content: &str) -> Result<Vec<RouteEntry>, ProtectError> {
        Self::build_routes(spec_content, false)
    }
}

#[cfg(test)]
#[path = "state/tests/proxy_builder.rs"]
mod proxy_builder_tests;

#[cfg(test)]
#[path = "state/admission_maintenance_tests.rs"]
mod admission_maintenance_tests;

#[cfg(all(test, windows))]
mod windows_authority_tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[tokio::test]
    async fn durable_startup_rejects_windows_before_api_protect_mutation(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let state_parent = directory.path().join("state");
        let receipt_database = state_parent.join("receipts.sqlite3");
        let receipt_database_string = receipt_database.to_string_lossy().into_owned();
        let (authority_database, authority_lock_root) =
            authority_sibling_paths(&receipt_database_string);
        let missing_spec = directory.path().join("missing-openapi.json");
        let observer_called = AtomicBool::new(false);

        let result = ProtectProxy::new(ProtectConfig {
            transport: Default::default(),
            upstream: "http://127.0.0.1:1".to_string(),
            spec_content: None,
            spec_sha256: None,
            allow_anonymous_reads: false,
            spec_path: Some(missing_spec.to_string_lossy().into_owned()),
            listen_addr: "127.0.0.1:0".to_string(),
            receipt_db: Some(receipt_database_string),
            allow_ephemeral_receipts: false,
            sidecar_control_token: None,
            dpop_replay_authority: None,
            receipt_retention: None,
            role_custody: None,
            trusted_capability_issuers: Vec::new(),
            approval: None,
            control_url: None,
            control_token: None,
            budget_db: None,
            revocation_db: None,
            allow_advisory: false,
            upstream_request_timeout: crate::DEFAULT_UPSTREAM_REQUEST_TIMEOUT,
        })
        .run_with_observer(|_| observer_called.store(true, Ordering::SeqCst))
        .await;

        let error = match result {
            Ok(()) => {
                return Err(std::io::Error::other(
                    "Windows durable API-protect startup unexpectedly succeeded",
                )
                .into());
            }
            Err(error) => error,
        };

        assert!(
            matches!(
                &error,
                ProtectError::ReceiptStore(message)
                    if message.contains(
                        "sqlite authority serving requires Unix file identity and positioned I/O"
                    )
            ),
            "the platform preflight must fail before attempting to load the missing spec: {error}"
        );
        assert!(!observer_called.load(Ordering::SeqCst));
        assert!(!state_parent.exists());
        assert!(!receipt_database.exists());
        assert!(!authority_database.exists());
        assert!(!authority_lock_root.exists());
        Ok(())
    }
}

fn protect_serve_error(error: ServeError) -> ProtectError {
    match error {
        ServeError::Io(source) => ProtectError::Io(source),
        ServeError::Flush(message) => ProtectError::Io(std::io::Error::other(message)),
    }
}

#[cfg(test)]
mod durability_tests {
    use super::{authority_sibling_paths, revocation_sibling_path, SqliteReceiptStore};
    use chio_test_support::prelude::*;

    #[test]
    fn revocation_sibling_path_appends_suffix_to_a_plain_path() {
        assert_eq!(
            revocation_sibling_path("/var/lib/chio/receipts.db"),
            "/var/lib/chio/receipts.db.revocations"
        );
    }

    #[test]
    fn revocation_sibling_path_keeps_the_uri_query_after_the_suffix() {
        // The suffix must land on the database filename, not inside the query,
        // so the revocation store opens a distinct sibling database rather than
        // a bad `mode=rwc.revocations` URI or the receipt database itself.
        assert_eq!(
            revocation_sibling_path("file:/var/lib/chio/receipts.db?mode=rwc"),
            "file:/var/lib/chio/receipts.db.revocations?mode=rwc"
        );
    }

    #[test]
    fn authority_sibling_paths_resolve_the_receipt_uri_to_filesystem_paths() {
        let (database, lock_root) =
            authority_sibling_paths("file:/var/lib/chio/receipts.db?mode=rwc");
        assert_eq!(
            database,
            std::path::Path::new("/var/lib/chio/receipts.db.authority-locks/authority.db")
        );
        assert_eq!(
            lock_root,
            std::path::Path::new("/var/lib/chio/receipts.db.authority-locks")
        );
    }

    #[test]
    fn shared_evidence_store_uses_wal_and_a_healthy_writer() {
        let dir = tempfile::Builder::new()
            .prefix("chio-http-receipts-")
            .tempdir_in(std::fs::canonicalize(std::env::temp_dir()).test_unwrap())
            .test_unwrap();
        let path = dir.path().join("receipts.db");
        let path_str = path.to_string_lossy().into_owned();

        let store = SqliteReceiptStore::open(
            &path_str,
            crate::proxy::test_custody::signers()
                .receipt_trust()
                .test_unwrap(),
        )
        .test_unwrap();

        // Flush acknowledges actor initialization before checking steady readiness.
        store.core.flush_receipt_writes().test_unwrap();
        assert!(
            store.is_reachable(),
            "shared receipt writer must be healthy"
        );
        let reader = rusqlite::Connection::open(&path).test_unwrap();
        let journal_mode: String = reader
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .test_unwrap();
        assert!(journal_mode.eq_ignore_ascii_case("wal"));
        drop(reader);
        drop(store);
    }
}

#[cfg(test)]
mod tests {
    use super::{proxy_drain_timeout, PROXY_DRAIN_MARGIN};
    use crate::DEFAULT_UPSTREAM_REQUEST_TIMEOUT;
    use chio_http_serve::DEFAULT_DRAIN_TIMEOUT;
    use std::time::Duration;

    /// The drain window must always outlast the upstream hop ceiling so a hop that
    /// is still in flight at shutdown resolves and records its receipt before the
    /// forced drain closes the connection. This must hold for any configured
    /// timeout, including values raised above the default drain window.
    #[test]
    fn drain_window_always_outlasts_the_configured_upstream_timeout() {
        for secs in [1u64, 20, 30, 60, 300] {
            let upstream = Duration::from_secs(secs);
            assert!(
                proxy_drain_timeout(upstream) > upstream,
                "drain window must outlast a {secs}s upstream timeout"
            );
            assert_eq!(proxy_drain_timeout(upstream), upstream + PROXY_DRAIN_MARGIN);
        }
    }

    /// The default configuration keeps the historical 20s hop / 25s drain pairing,
    /// so making the timeout configurable does not shift default behavior.
    #[test]
    fn default_upstream_timeout_preserves_the_default_drain_window() {
        assert_eq!(
            proxy_drain_timeout(DEFAULT_UPSTREAM_REQUEST_TIMEOUT),
            DEFAULT_DRAIN_TIMEOUT
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod reservation_boundary_tests {
    use super::*;

    #[test]
    fn reservation_capacity_preserves_live_ids_and_reclaims_only_expired_ids() {
        let mut window = MintedRequestIdWindow::new(30);
        for id in 0..MAX_LIVE_REQUEST_IDS {
            assert_eq!(window.claim(&id.to_string(), 1000).map(|_| ()), Ok(()));
        }
        assert_eq!(
            window.claim("extra", 1000),
            Err(RequestIdClaimError::Capacity)
        );
        assert_eq!(window.claim("0", 1000), Err(RequestIdClaimError::Reused));
        assert_eq!(window.len(), MAX_LIVE_REQUEST_IDS);
        assert_eq!(window.claim("extra", 1030).map(|_| ()), Ok(()));
        assert_eq!(window.len(), 1);
    }

    #[test]
    fn invalid_time_cannot_prune_or_claim_reservations() {
        for (ttl, now) in [(0, 1), (u64::MAX, 1), (30, i64::MAX), (30, -1)] {
            let mut window = MintedRequestIdWindow::new(ttl);
            assert_eq!(window.claim("id", now), Err(RequestIdClaimError::Time));
            assert_eq!(window.len(), 0);
        }
        let mut window = MintedRequestIdWindow::new(30);
        assert_eq!(window.claim("id", 100).map(|_| ()), Ok(()));
        assert_eq!(window.claim("another", 99), Err(RequestIdClaimError::Time));
        assert_eq!(window.claim("id", 100), Err(RequestIdClaimError::Reused));
    }
}

#[cfg(test)]
#[path = "state/tests/local_diagnostics.rs"]
mod local_diagnostic_tests;
