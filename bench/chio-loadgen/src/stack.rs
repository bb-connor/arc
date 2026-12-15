use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chio_core::capability::attenuation::scope_hash;
use chio_core::capability::scope::{ChioScope, Operation, ToolGrant};
use chio_core::capability::token::CapabilityToken;
use chio_core::crypto::{
    AuthorityRole, DisjointRoleKeys, Keypair, PublicKey, RoleSigner, Signer as _,
};
use chio_core::receipt::body::ChioReceipt;
use chio_kernel::receipt_store::{ReceiptTrustSource, TrustedKernelKeys};
use chio_kernel::{
    AuthorityProfile, ChioKernel, Guard, HotPathDeadlineConfig, KernelAuthorities,
    KernelAuthoritiesSpec, KernelConfig, KernelError, NestedFlowBridge, ToolCallRequest,
    ToolServerConnection, Verdict, DEFAULT_MAX_STREAM_DURATION_SECS,
    DEFAULT_MAX_STREAM_TOTAL_BYTES,
};
use chio_store_sqlite::SqliteReceiptStore;
use tokio::runtime::{Builder, Runtime};

use crate::{LoadgenConfig, LoadgenError, StoreBacking};

const LOADGEN_SERVER_ID: &str = "chio-loadgen-fixture";
const LOADGEN_TOOL_NAME: &str = "loadgen_dispatch";
const REQUEST_ID_PREFIX: &str = "chio-loadgen-";

/// Seconds added on top of the run duration when minting the driving
/// capability, so it cannot expire during a full-length run.
const CAPABILITY_TTL_HEADROOM_SECONDS: u64 = 300;

/// Raw outcome of a single dispatch through the real kernel. Chaos scenarios
/// assert on this directly: `verdict` is the kernel's decision, `reason` carries
/// the denial reason (populated on a deny), `receipt` is the signed receipt and
/// `elapsed` is the measured end-to-end latency.
#[derive(Debug, Clone)]
pub struct DispatchOutcome {
    pub verdict: Verdict,
    pub reason: Option<String>,
    pub receipt: ChioReceipt,
    pub elapsed: Duration,
}

/// A booted real stack: a live kernel, an optional durable receipt store, the
/// driving capability, and the fixture tool server's shared latency control.
pub struct StackHarness {
    kernel: ChioKernel,
    receipt_key: PublicKey,
    runtime: Runtime,
    store: Option<Arc<SqliteReceiptStore>>,
    subject: PublicKey,
    capability: CapabilityToken,
    tool_latency_nanos: Arc<AtomicU64>,
    request_counter: AtomicU64,
}

impl StackHarness {
    /// Total attempts across both dispatch paths for this boot. The kernel
    /// tracks each numbered request once, including denials and cancellations.
    pub const MAX_REQUESTS: u64 = crate::sustained::MAX_SCHEDULED_DISPATCHES;

    /// Gating entry point: rejects [`StoreBacking::Memory`] (fail-closed).
    pub fn boot(config: &LoadgenConfig) -> Result<Self, LoadgenError> {
        Self::boot_inner(config, false, HotPathDeadlineConfig::default())
    }

    /// Local smoke entry point: permits [`StoreBacking::Memory`].
    pub fn boot_smoke(config: &LoadgenConfig) -> Result<Self, LoadgenError> {
        Self::boot_inner(config, true, HotPathDeadlineConfig::default())
    }

    /// Gating boot with explicit hot-path deadline overrides. Used by chaos
    /// scenarios that drive the guard-pipeline or dispatch budget; otherwise
    /// identical to [`StackHarness::boot`] (a durable store is still required).
    pub fn boot_with_deadlines(
        config: &LoadgenConfig,
        deadlines: HotPathDeadlineConfig,
    ) -> Result<Self, LoadgenError> {
        Self::boot_inner(config, false, deadlines)
    }

    fn boot_inner(
        config: &LoadgenConfig,
        allow_memory: bool,
        deadlines: HotPathDeadlineConfig,
    ) -> Result<Self, LoadgenError> {
        // Dispatch workers call `block_on` concurrently to preserve the configured
        // open-loop arrival schedule. A multi-thread runtime is therefore part of
        // the load contract, not an optimization.
        let runtime = Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .map_err(|error| {
                LoadgenError::KernelBoot(format!("tokio runtime build failed: {error}"))
            })?;

        let scope = loadgen_scope();
        let (mut kernel, pins) = boot_kernel(deadlines, &scope)?;
        let receipt_key = pins.receipt.clone();

        let tool_latency_nanos = Arc::new(AtomicU64::new(duration_as_nanos(config.tool_latency)));
        kernel.register_tool_server(Box::new(FixtureToolServer {
            latency_nanos: Arc::clone(&tool_latency_nanos),
        }));

        let store = match &config.store {
            StoreBacking::Memory => {
                if !allow_memory {
                    return Err(LoadgenError::MemoryStoreRejectedInGate);
                }
                None
            }
            StoreBacking::Sqlite { path } => {
                // A durable gate must not advertise persistence that a transient
                // SQLite path silently voids at exit. Reject, before opening:
                // `:memory:` / `file:...?mode=memory`, an empty filename, and a
                // `file:` URI whose main-database name is empty (e.g. `file:` or
                // `file:?mode=rwc`) - all of which SQLite opens as a private
                // temporary on-disk database deleted on close. The smoke path may
                // still use one. A non-UTF8 path cannot be a transient URI, so it
                // opens.
                let transient = path.as_os_str().is_empty()
                    || path.to_str().is_some_and(|raw| {
                        chio_store_sqlite::is_in_memory_sqlite_path(raw)
                            || sqlite_file_uri_names_empty_main_db(raw)
                    });
                if !allow_memory && transient {
                    return Err(LoadgenError::MemoryStoreRejectedInGate);
                }
                let opened = SqliteReceiptStore::open(path, receipt_trust(&pins.receipt)?)
                    .map_err(|error| LoadgenError::StoreOpen(error.to_string()))?
                    .with_export_signer_keys(lineage_issuers(&pins.capability)?);
                let handle = Arc::new(opened);
                let kernel_handle: Arc<dyn chio_kernel::ReceiptStore> = handle.clone();
                kernel
                    .set_receipt_store_handle(kernel_handle)
                    .map_err(|error| LoadgenError::KernelBoot(error.to_string()))?;
                // Block until the async verified-head seed clears. A freshly opened
                // store serves closed (head-poisoned) until the commit writer seeds
                // the verified head on its actor thread, and the kernel's
                // pre-dispatch gate denies while the writer serves closed, so the
                // first dispatch would otherwise race the seed and fail closed
                // instead of measuring the allow path. Only the durable path has a
                // writer to seed.
                wait_for_writer_health(&handle)?;
                Some(handle)
            }
        };

        let subject = Keypair::generate().public_key();
        let ttl_seconds = config
            .duration
            .as_secs()
            .saturating_add(CAPABILITY_TTL_HEADROOM_SECONDS);
        // Chaos rounds are independent of the pacer's rate and duration. Use
        // one bounded bitmap per boot, allocated before latency/RSS sampling.
        let capacity = usize::try_from(Self::MAX_REQUESTS)
            .map_err(|_| LoadgenError::KernelBoot("request capacity exceeds usize".into()))?;
        let capability = kernel
            .enroll_local_tool_calls(&subject, scope, ttl_seconds, REQUEST_ID_PREFIX, capacity)
            .map_err(|error| LoadgenError::KernelBoot(error.to_string()))?;
        if capability.subject != subject.id() {
            return Err(LoadgenError::KernelBoot(
                "local capability differs from the enrolled subject".into(),
            ));
        }

        Ok(Self {
            kernel,
            receipt_key,
            runtime,
            store,
            subject,
            capability,
            tool_latency_nanos,
            request_counter: AtomicU64::new(0),
        })
    }

    /// One allow-path dispatch through the real kernel; returns the measured
    /// end-to-end latency. A non-allow verdict or a kernel error is a
    /// mid-run dispatch failure.
    pub fn dispatch_allow_once(&self) -> Result<Duration, LoadgenError> {
        let request = self.build_request()?;
        let started = Instant::now();
        let response = self
            .runtime
            .block_on(self.kernel.evaluate_local_tool_call(&request));
        let elapsed = started.elapsed();

        match response {
            Ok(response) if response.verdict == Verdict::Allow => Ok(elapsed),
            Ok(response) => {
                Err(LoadgenError::Dispatch(response.reason.unwrap_or_else(
                    || "allow lane received a non-allow verdict".to_string(),
                )))
            }
            Err(error) => Err(LoadgenError::Dispatch(error.to_string())),
        }
    }

    /// Register a guard on the booted kernel before any dispatch. Used by chaos
    /// scenarios that inject a blocking guard to exercise the guard-pipeline
    /// deadline.
    pub fn add_guard(&mut self, guard: Box<dyn Guard>) {
        self.kernel.add_guard(guard);
    }

    /// One dispatch through the real kernel returning the raw verdict, reason,
    /// and measured latency, for chaos scenarios that assert on a fail-closed
    /// deny/timeout rather than an allow. A kernel error is surfaced as a typed
    /// dispatch failure, not a hang.
    pub fn dispatch_once_verdict(&self) -> Result<DispatchOutcome, LoadgenError> {
        let request = self.build_request()?;
        let started = Instant::now();
        let response = self
            .runtime
            .block_on(self.kernel.evaluate_local_tool_call(&request))
            .map_err(|error| LoadgenError::Dispatch(error.to_string()))?;
        Ok(DispatchOutcome {
            verdict: response.verdict,
            reason: response.reason,
            receipt: response.receipt,
            elapsed: started.elapsed(),
        })
    }

    /// The Receipt public key pinned at boot for verifying this run's receipts.
    pub fn receipt_signing_key(&self) -> Result<PublicKey, LoadgenError> {
        Ok(self.receipt_key.clone())
    }

    /// Direct access to the durable store for chaos scenarios. `None` under a
    /// [`StoreBacking::Memory`] boot.
    pub fn store(&self) -> Option<&SqliteReceiptStore> {
        self.store.as_deref()
    }

    /// Force-flush pending receipt writes; returns the latest committed entry
    /// seq. A memory-backed harness has no durable log and reports 0.
    pub fn flush_durable(&self) -> Result<u64, LoadgenError> {
        match &self.store {
            Some(store) => {
                let report = store.flush_receipt_writes().map_err(|error| {
                    LoadgenError::Dispatch(format!("receipt flush failed: {error}"))
                })?;
                Ok(report.latest_committed_entry_seq)
            }
            None => Ok(0),
        }
    }

    /// Override the fixture tool server's per-invoke latency for the next
    /// dispatches; used by per-scenario fault injection. The knob is milliseconds
    /// (chaos scenarios drive whole-millisecond stalls) but is stored internally
    /// as nanoseconds so the fixture server honors sub-millisecond baselines.
    pub fn set_tool_latency_ms(&self, milliseconds: u64) {
        self.tool_latency_nanos
            .store(milliseconds.saturating_mul(1_000_000), Ordering::Relaxed);
    }

    fn build_request(&self) -> Result<ToolCallRequest, LoadgenError> {
        // Reserve before evaluation. A failed dispatch never returns its ID.
        let sequence = self
            .request_counter
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
                (next < Self::MAX_REQUESTS).then(|| next + 1)
            })
            .map_err(|_| LoadgenError::Dispatch("local request capacity exhausted".into()))?;
        Ok(ToolCallRequest {
            request_id: format!("{REQUEST_ID_PREFIX}{sequence}"),
            capability: self.capability.clone(),
            tool_name: LOADGEN_TOOL_NAME.to_string(),
            server_id: LOADGEN_SERVER_ID.to_string(),
            agent_id: self.subject.id().to_hex(),
            arguments: serde_json::json!({ "sequence": sequence }),
            dpop_proof: None,
            execution_nonce: None,
            governed_intent: None,
            approval_token: None,
            approval_tokens: Vec::new(),
            threshold_approval_proposal: None,
            supplemental_authorization: None,
            model_metadata: None,
            federated_origin_kernel_id: None,
            declassification_grant: None,
        })
    }
}

/// The kernel keys the durable store pins at boot.
struct BootPins {
    /// Verifies appended and read receipts.
    receipt: PublicKey,
    /// Verifies the issuer of each capability lineage snapshot.
    capability: PublicKey,
}

fn boot_kernel(
    deadlines: HotPathDeadlineConfig,
    scope: &ChioScope,
) -> Result<(ChioKernel, BootPins), LoadgenError> {
    let signer = |role| RoleSigner::new(role, Arc::new(Keypair::generate()));
    let authorities = KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: signer(AuthorityRole::Receipt),
            dispatch: signer(AuthorityRole::Dispatch),
            capability: signer(AuthorityRole::Capability),
            checkpoint: None,
            finding_pool: None,
            exempt_dsse: None,
        },
        AuthorityProfile::Local,
    )
    .map_err(|error| LoadgenError::KernelBoot(error.to_string()))?;
    let issuer = authorities
        .key_id(AuthorityRole::Capability)
        .ok_or_else(|| LoadgenError::KernelBoot("missing Capability slot".into()))?;
    let root = scope_hash(scope).map_err(|error| LoadgenError::KernelBoot(error.to_string()))?;
    let config = KernelConfig {
        authorities: Arc::new(authorities),
        verify_only_keys: Default::default(),
        capability_issuers: Default::default(),
        capability_trust_roots: [(issuer, root)].into(),
        max_delegation_depth: 5,
        policy_hash: "chio-loadgen-policy".to_string(),
        allow_sampling: false,
        allow_sampling_tool_use: false,
        allow_elicitation: false,
        max_stream_duration_secs: DEFAULT_MAX_STREAM_DURATION_SECS,
        max_stream_total_bytes: DEFAULT_MAX_STREAM_TOTAL_BYTES,
        require_web3_evidence: false,
        allow_ephemeral_receipt_log: true,
        allow_ephemeral_revocation_store: true,
        // Automatic checkpointing disabled: the load generator drives receipt
        // appends and durability accounting, not the Web3 checkpoint chain, so
        // the store attaches with no background signer.
        checkpoint_batch_size: 0,
        retention_config: None,
        memory_budget: chio_kernel::MemoryBudgetConfig::defaults(),
        deadlines,
    };
    let receipt_key = config
        .authorities
        .receipt()
        .map_err(|error| LoadgenError::KernelBoot(error.to_string()))?
        .public_key()
        .map_err(|_| LoadgenError::KernelBoot("Receipt public key unavailable".to_string()))?;
    let capability_key =
        config.authorities.capability().public_key().map_err(|_| {
            LoadgenError::KernelBoot("Capability public key unavailable".to_string())
        })?;
    let kernel =
        ChioKernel::new(config).map_err(|error| LoadgenError::KernelBoot(error.to_string()))?;
    if kernel.key_id(AuthorityRole::Receipt) != Some(receipt_key.id()) {
        return Err(LoadgenError::KernelBoot(
            "kernel Receipt identity differs from the boot pin".to_string(),
        ));
    }
    Ok((
        kernel,
        BootPins {
            receipt: receipt_key,
            capability: capability_key,
        },
    ))
}

/// The durable store verifies appended and read receipts under the boot pin.
fn receipt_trust(receipt_key: &PublicKey) -> Result<ReceiptTrustSource, LoadgenError> {
    let enrolled = DisjointRoleKeys::from_pins([(AuthorityRole::Receipt, receipt_key.clone())])
        .map_err(|error| LoadgenError::StoreOpen(error.to_string()))?;
    let trusted = TrustedKernelKeys::new([receipt_key.clone()], &enrolled)
        .map_err(|error| LoadgenError::StoreOpen(error.to_string()))?;
    Ok(ReceiptTrustSource::fixed(trusted))
}

/// The store verifies capability lineage snapshots under the kernel's
/// Capability key. Without the pin, every lineage write is refused.
fn lineage_issuers(
    capability_key: &PublicKey,
) -> Result<Arc<dyn chio_core::crypto::RoleKeyResolver + Send + Sync>, LoadgenError> {
    let issuers =
        DisjointRoleKeys::from_pins([(AuthorityRole::Capability, capability_key.clone())])
            .map_err(|error| LoadgenError::StoreOpen(error.to_string()))?;
    Ok(Arc::new(issuers))
}

fn loadgen_scope() -> ChioScope {
    ChioScope {
        grants: vec![ToolGrant {
            server_id: LOADGEN_SERVER_ID.to_string(),
            tool_name: LOADGEN_TOOL_NAME.to_string(),
            operations: vec![Operation::Invoke],
            constraints: vec![],
            max_invocations: None,
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }],
        ..ChioScope::default()
    }
}

fn duration_as_nanos(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

/// Bound on how long a freshly opened durable store may take to seed its verified
/// head before boot fails closed. The commit writer seeds asynchronously and
/// serves closed until then; a store still unserved at this deadline is a boot
/// failure, not a first-dispatch flake to be exported into a measured run.
const WRITER_HEALTH_TIMEOUT: Duration = Duration::from_secs(10);

/// Poll interval while waiting for the async verified-head seed to clear.
const WRITER_HEALTH_POLL_INTERVAL: Duration = Duration::from_millis(5);

/// Poll a freshly opened durable store until its writer is serving and its health
/// report reads healthy, or fail closed at [`WRITER_HEALTH_TIMEOUT`]. This mirrors
/// the bounded wait the chaos scenarios use after a reopen, so the first sustained
/// dispatch measures the allow path instead of racing the async head seed.
fn wait_for_writer_health(store: &SqliteReceiptStore) -> Result<(), LoadgenError> {
    let deadline = Instant::now() + WRITER_HEALTH_TIMEOUT;
    loop {
        let serving = !store.writer_serving_closed();
        let healthy = store
            .receipt_store_health()
            .is_ok_and(|report| report.healthy);
        if serving && healthy {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(LoadgenError::KernelBoot(
                "receipt store writer did not become healthy before the boot deadline".to_string(),
            ));
        }
        std::thread::sleep(WRITER_HEALTH_POLL_INTERVAL);
    }
}

/// A tool server whose only behavior is to sleep for a runtime-configurable
/// latency before returning a fixed allow payload, so a dispatch measures the
/// real kernel path plus a controllable tool cost. The latency is held in
/// nanoseconds so a sub-millisecond configured cost is exercised rather than
/// truncated to a zero-latency invoke.
struct FixtureToolServer {
    latency_nanos: Arc<AtomicU64>,
}

#[async_trait::async_trait]
impl ToolServerConnection for FixtureToolServer {
    fn server_id(&self) -> &str {
        LOADGEN_SERVER_ID
    }

    fn tool_names(&self) -> Vec<String> {
        vec![LOADGEN_TOOL_NAME.to_string()]
    }

    async fn invoke(
        &self,
        tool_name: &str,
        arguments: serde_json::Value,
        _nested_flow_bridge: Option<&mut dyn NestedFlowBridge>,
    ) -> Result<serde_json::Value, KernelError> {
        let latency_nanos = self.latency_nanos.load(Ordering::Relaxed);
        if latency_nanos > 0 {
            tokio::time::sleep(Duration::from_nanos(latency_nanos)).await;
        }
        Ok(serde_json::json!({
            "tool": tool_name,
            "allowed": true,
            "echo": arguments,
        }))
    }
}

/// Whether a SQLite `file:` URI names an empty main database, which SQLite opens
/// as a private temporary on-disk database (deleted on close) rather than a
/// durable file. The main-database name is what remains after the `file:`
/// scheme and an optional `//authority`, taken before the `?query`; when it is
/// empty the database is transient. A plain filesystem path carries no `file:`
/// scheme and returns false here (it is handled by the empty and in-memory
/// checks at the call site).
fn sqlite_file_uri_names_empty_main_db(raw: &str) -> bool {
    let Some(after_scheme) = raw
        .strip_prefix("file:")
        .or_else(|| raw.strip_prefix("FILE:"))
    else {
        return false;
    };
    // Drop an optional `//authority`; the path begins at the authority's first
    // `/`, or is empty when the authority runs to the end of the string.
    let after_authority = match after_scheme.strip_prefix("//") {
        Some(rest) => rest.find('/').map_or("", |slash| &rest[slash..]),
        None => after_scheme,
    };
    // The main-database name is everything before the query string.
    after_authority.split('?').next().unwrap_or("").is_empty()
}

#[cfg(test)]
mod tests {
    use super::{
        sqlite_file_uri_names_empty_main_db, AuthorityRole, Duration, LoadgenConfig, LoadgenError,
        Ordering, StackHarness, StoreBacking, Verdict,
    };

    fn smoke_harness() -> Result<StackHarness, LoadgenError> {
        StackHarness::boot_smoke(&LoadgenConfig {
            arrival_rate_hz: 1,
            duration: Duration::from_secs(1),
            tool_latency: Duration::ZERO,
            store: StoreBacking::Memory,
            p99_budget: Duration::from_secs(1),
            rss_growth_budget_bytes: 0,
        })
    }

    #[test]
    fn smoke_boot_pins_the_receipt_role_independently_of_the_issuer_and_dispatch(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let harness = smoke_harness()?;
        let receipt = harness.receipt_signing_key()?;
        let dispatch = harness
            .kernel
            .key_id(AuthorityRole::Dispatch)
            .ok_or("missing Dispatch slot")?;
        assert_eq!(
            harness.kernel.key_id(AuthorityRole::Receipt),
            Some(receipt.id())
        );
        assert_eq!(
            harness.kernel.key_id(AuthorityRole::Capability),
            Some(harness.capability.issuer)
        );
        assert_ne!(receipt.id(), harness.capability.issuer);
        assert_ne!(receipt.id(), dispatch);
        assert_eq!(harness.kernel.key_id(AuthorityRole::Checkpoint), None);
        Ok(())
    }

    #[test]
    fn local_dispatches_share_one_enrollment_and_reject_replay(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let harness = smoke_harness()?;
        let delayed = harness.build_request()?;
        assert_eq!(delayed.request_id, "chio-loadgen-0");
        assert_eq!(delayed.agent_id, harness.subject.id().to_hex());

        // Workers can reach the kernel in a different order from reservation.
        harness.dispatch_allow_once()?;
        let outcome = harness.dispatch_once_verdict()?;
        assert_eq!(outcome.verdict, Verdict::Allow);
        assert_eq!(outcome.receipt.capability_id, delayed.capability.id);
        assert!(outcome.receipt.verify_signature(&harness.receipt_key)?);
        let evaluate = || {
            harness
                .runtime
                .block_on(harness.kernel.evaluate_local_tool_call(&delayed))
        };
        assert_eq!(evaluate()?.verdict, Verdict::Allow);
        assert!(evaluate().is_err());
        assert_eq!(harness.request_counter.load(Ordering::Relaxed), 3);
        Ok(())
    }

    #[test]
    fn both_dispatch_paths_stop_when_the_last_request_id_is_reserved(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let harness = smoke_harness()?;
        let last = StackHarness::MAX_REQUESTS - 1;
        harness.request_counter.store(last, Ordering::Relaxed);
        let request = harness.build_request()?;
        assert_eq!(request.request_id, format!("chio-loadgen-{last}"));
        assert!(matches!(
            harness.dispatch_allow_once(),
            Err(LoadgenError::Dispatch(_))
        ));
        assert!(matches!(
            harness.dispatch_once_verdict(),
            Err(LoadgenError::Dispatch(_))
        ));
        assert_eq!(
            harness.request_counter.load(Ordering::Relaxed),
            StackHarness::MAX_REQUESTS
        );
        Ok(())
    }

    #[test]
    fn empty_main_db_file_uris_are_transient() {
        for raw in ["file:", "file:?mode=rwc", "file://", "file://localhost"] {
            assert!(
                sqlite_file_uri_names_empty_main_db(raw),
                "{raw} names an empty main database and must read transient"
            );
        }
    }

    #[test]
    fn named_paths_are_not_transient() {
        for raw in [
            "file:receipts.db",
            "file:/abs/receipts.db",
            "file:///abs/receipts.db",
            "file:receipts.db?mode=rwc",
            "receipts.db",
            "/abs/receipts.db",
        ] {
            assert!(
                !sqlite_file_uri_names_empty_main_db(raw),
                "{raw} names a durable database and must not read transient"
            );
        }
    }
}
