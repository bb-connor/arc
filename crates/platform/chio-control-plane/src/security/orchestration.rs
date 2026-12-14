use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, Weak};
use std::time::Duration;

use chio_kernel::{ActiveResponseFindingAuthority, IndexedSecurityEvidenceStore};
use chio_quarantine::{CorrelationPolicy, TemporalRule};
use chio_security_kernel::Clock;
use chio_security_types::ports::{
    AttestedFindingBatchStore, AttestedFindingResponseOutboxStore, BlastRadiusPort,
    CorrelationIngressStore, DeclassificationEvidenceCommitStore, Digest32, EffectPort,
    ExactSecurityReceiptSink, PortError, RecordId, ResponseStore, SchedulerHealthPort,
    SecurityAlertPort, SecurityReceiptSink, UnverifiedSecurityEvent,
};
use chio_store_sqlite::security_state::{ActiveDefenseOverlayInventory, SqliteSecurityStateStore};
use thiserror::Error;
use tokio::sync::watch;

use super::adapters::{
    DeclassificationReceiptDrainReport, DeclassificationReceiptOutboxDrainer,
    NativeActiveResponseFindingAuthority, NativeFindingAuthorityConfigError,
    NativeSchedulerHealthPort, NativeSecurityReceiptSink, SqliteSiemOutbox,
};
use super::event_consumer::{
    AttestedFindingBatchPlanner, AttestedFindingResponseCoordinator,
    AttestedFindingResponsePolicyPlanner, AttestedFindingResponseRecoveryLimits,
    CorrelationConsumerReport, DurableAttestedFindingBatchPlanner, DurableCorrelationIngress,
    KernelAttestedFindingResponseCoordinator, NativeSecurityEventVerifier,
    ProductionCorrelationConsumer, SecurityEventVerifierConfigError, TrustedSecurityEventProducer,
    TrustedSecurityEventReceiptProducer,
};
use super::scheduler_worker::{
    ActiveDefenseServiceRegistry, ActiveDefenseServices, ProductionDeclassificationReceiptOutbox,
    ProductionResponseSchedulerConfig, ProductionResponseWorker, ProductionResponseWorkerHandle,
    ProductionResponseWorkerLoopConfig, ResponseWorkerHealth, ResponseWorkerLifecycle,
    ResponseWorkerPort, ResponseWorkerTick, ResponseWorkerTickError, SecurityAlertDelivery,
    SqliteResponseWorkerPort,
};
use super::{AttestedCorrelationWriter, SecurityReceiptAuthority};

const MAX_RETAINED_ACTIVE_DEFENSE_TEARDOWNS: usize = 64;
const MAX_ACTIVE_DEFENSE_TEARDOWN_SERVICE_SPAWN_ATTEMPTS: usize = 3;
const ACTIVE_DEFENSE_TEARDOWN_RETRY_INTERVAL: Duration = Duration::from_millis(100);
const ACTIVE_DEFENSE_TEARDOWN_ATTEMPTS_BEFORE_PARK: u32 = 50;
const ACTIVE_DEFENSE_TEARDOWN_PARKED_RETRY_INTERVAL: Duration = Duration::from_secs(5);
const ACTIVE_DEFENSE_TEARDOWN_RUNTIME_WORKERS: usize = 2;

#[derive(Clone)]
pub struct ProductionActiveDefenseConfig {
    pub scheduler: ProductionResponseSchedulerConfig,
    pub correlation_policy: CorrelationPolicy,
    pub rules: Vec<TemporalRule>,
    pub policy_hashes: BTreeMap<RecordId, Digest32>,
    pub trusted_event_producers: Vec<TrustedSecurityEventProducer>,
    pub trusted_event_receipt_producers: Vec<TrustedSecurityEventReceiptProducer>,
    pub max_event_age_ms: u64,
    pub max_future_skew_ms: u64,
    pub response_recovery_limits: AttestedFindingResponseRecoveryLimits,
    /// Monotonic time for the progress deadline of every response worker
    /// these services start.
    #[cfg(test)]
    pub(in crate::security) worker_progress_clock:
        Option<Arc<super::scheduler_worker::ManualProgressClock>>,
}

#[derive(Debug, Error)]
pub enum ProductionActiveDefenseBuildError {
    #[error("active-defense finding authority configuration failed: {0}")]
    FindingAuthority(#[from] NativeFindingAuthorityConfigError),
    #[error("security event verifier configuration failed: {0}")]
    EventVerifier(#[from] SecurityEventVerifierConfigError),
    #[error("active-defense service port failed: {0}")]
    Port(#[from] PortError),
    #[error("active-defense response worker failed: {0}")]
    Worker(#[from] ResponseWorkerTickError),
}

#[derive(Clone)]
pub struct ProductionActiveDefenseHostConfig {
    pub(crate) durability: super::durability::SecurityDurability,
    pub(crate) security_state_authority: ProductionSecurityStateAuthority,
    pub(crate) indexed_evidence_store: Arc<dyn IndexedSecurityEvidenceStore>,
    pub(crate) signer: Arc<SecurityReceiptAuthority>,
    pub(crate) alert_outbox: Arc<SqliteSiemOutbox>,
    pub(crate) blast_radius: Arc<dyn BlastRadiusPort>,
    pub(crate) scheduler_health: Arc<dyn SchedulerHealthPort>,
    pub(crate) response_policy_planner: Arc<dyn AttestedFindingResponsePolicyPlanner>,
    pub(crate) response_coordinator: Arc<dyn AttestedFindingResponseCoordinator>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) active_defense: ProductionActiveDefenseConfig,
    pub(crate) worker_loop: ProductionResponseWorkerLoopConfig,
}

impl ProductionActiveDefenseHostConfig {
    #[allow(
        clippy::too_many_arguments,
        reason = "Keep the existing explicit boundary parameters together; changing the owning API is separate from enforcing unsafe and panic rules."
    )]
    pub fn new(
        durability: super::durability::SecurityDurability,
        security_state_authority: ProductionSecurityStateAuthority,
        indexed_evidence_store: Arc<dyn IndexedSecurityEvidenceStore>,
        signer: Arc<SecurityReceiptAuthority>,
        alert_outbox: Arc<SqliteSiemOutbox>,
        blast_radius: Arc<dyn BlastRadiusPort>,
        scheduler_health: Arc<dyn SchedulerHealthPort>,
        response_policy_planner: Arc<dyn AttestedFindingResponsePolicyPlanner>,
        response_coordinator: Arc<KernelAttestedFindingResponseCoordinator>,
        clock: Arc<dyn Clock>,
        active_defense: ProductionActiveDefenseConfig,
        worker_loop: ProductionResponseWorkerLoopConfig,
    ) -> Self {
        Self {
            durability,
            security_state_authority,
            indexed_evidence_store,
            signer,
            alert_outbox,
            blast_radius,
            scheduler_health,
            response_policy_planner,
            response_coordinator,
            clock,
            active_defense,
            worker_loop,
        }
    }
}

pub trait ProductionSecurityStateLifecycleOwner: Send + Sync {
    fn ensure_owned(&self) -> Result<(), ResponseWorkerTickError>;
    fn reset_for_startup_takeover(&self) -> Result<(), ResponseWorkerTickError>;
}

#[derive(Clone)]
pub struct ProductionSecurityStateAuthority {
    store: Arc<SqliteSecurityStateStore>,
    lifecycle_owner: Arc<dyn ProductionSecurityStateLifecycleOwner>,
    ownership_failed: Arc<AtomicBool>,
    lifecycle_claimed: Arc<AtomicBool>,
}

struct ProductionSecurityStateLifecycleClaim {
    claimed: Arc<AtomicBool>,
    active: AtomicBool,
}

impl ProductionSecurityStateLifecycleClaim {
    fn release(&self) {
        if self.active.swap(false, Ordering::AcqRel) {
            self.claimed.store(false, Ordering::Release);
        }
    }
}

impl Drop for ProductionSecurityStateLifecycleClaim {
    fn drop(&mut self) {
        self.release();
    }
}

impl ProductionSecurityStateAuthority {
    pub fn new(
        store: Arc<SqliteSecurityStateStore>,
        lifecycle_owner: Arc<dyn ProductionSecurityStateLifecycleOwner>,
    ) -> Self {
        Self {
            store,
            lifecycle_owner,
            ownership_failed: Arc::new(AtomicBool::new(false)),
            lifecycle_claimed: Arc::new(AtomicBool::new(false)),
        }
    }

    #[cfg(test)]
    pub(crate) fn open_with_trusted_clock(
        path: impl AsRef<std::path::Path>,
        clock: Arc<dyn chio_store_sqlite::security_state::Clock>,
    ) -> Result<Self, ResponseWorkerTickError> {
        struct TestLifecycleOwner;

        impl ProductionSecurityStateLifecycleOwner for TestLifecycleOwner {
            fn ensure_owned(&self) -> Result<(), ResponseWorkerTickError> {
                Ok(())
            }

            fn reset_for_startup_takeover(&self) -> Result<(), ResponseWorkerTickError> {
                Ok(())
            }
        }

        let store = SqliteSecurityStateStore::open_with_trusted_clock(path, clock)
            .map_err(ResponseWorkerTickError::Port)?;
        Ok(Self::new(Arc::new(store), Arc::new(TestLifecycleOwner)))
    }

    #[must_use]
    pub(super) fn store(&self) -> &Arc<SqliteSecurityStateStore> {
        &self.store
    }

    fn ensure_owned(&self) -> Result<(), ResponseWorkerTickError> {
        if self.ownership_failed.load(Ordering::Acquire) {
            return Err(ResponseWorkerTickError::RuntimeAdmissionClosed);
        }
        if let Err(error) = self.lifecycle_owner.ensure_owned() {
            self.ownership_failed.store(true, Ordering::Release);
            return Err(error);
        }
        Ok(())
    }

    fn reset_for_startup_takeover(&self) -> Result<(), ResponseWorkerTickError> {
        self.ensure_owned()?;
        if let Err(error) = self.lifecycle_owner.reset_for_startup_takeover() {
            self.ownership_failed.store(true, Ordering::Release);
            return Err(error);
        }
        self.ensure_owned()
    }

    fn claim_lifecycle(
        &self,
    ) -> Result<Arc<ProductionSecurityStateLifecycleClaim>, ResponseWorkerTickError> {
        self.ensure_owned()?;
        self.lifecycle_claimed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| ResponseWorkerTickError::RuntimeAdmissionClosed)?;
        Ok(Arc::new(ProductionSecurityStateLifecycleClaim {
            claimed: Arc::clone(&self.lifecycle_claimed),
            active: AtomicBool::new(true),
        }))
    }

    fn is_exact(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.store, &other.store)
            && Arc::ptr_eq(&self.lifecycle_owner, &other.lifecycle_owner)
            && Arc::ptr_eq(&self.ownership_failed, &other.ownership_failed)
            && Arc::ptr_eq(&self.lifecycle_claimed, &other.lifecycle_claimed)
    }
}

#[derive(Debug, Error)]
pub enum ProductionActiveDefenseHostError {
    #[error("production active-defense host requires filesystem-backed authorities")]
    EphemeralAuthority,
    #[error("active-defense host construction failed: {0}")]
    Build(#[from] ProductionActiveDefenseBuildError),
    #[error("active-defense host worker lifecycle failed: {0}")]
    Worker(#[from] ResponseWorkerTickError),
    #[error("active-defense response worker is not ready: {health:?}")]
    UnhealthyWorker { health: ResponseWorkerHealth },
    #[error("active-defense response worker task is not running")]
    WorkerTaskUnavailable,
    #[error("active-defense retained teardown supervisor is at capacity")]
    TeardownSupervisorCapacity,
    #[error("active-defense retained teardown supervisor is unavailable: {0}")]
    TeardownSupervisorUnavailable(String),
    #[error("active-defense teardown ownership is unavailable")]
    TeardownOwnershipUnavailable,
    #[error("active-defense teardown storage worker failed")]
    TeardownStorageWorkerFailed,
    #[error("active-defense overlay inventory failed: {0}")]
    OverlayInventory(#[from] PortError),
    #[error("active-defense services retain active overlay contributions: {inventory:?}")]
    ActiveOverlayContributions {
        inventory: ActiveDefenseOverlayInventory,
    },
    #[error("active-defense startup rollback failed after `{cause}`: {rollback}")]
    StartupRollback { cause: String, rollback: String },
    #[error("security alerts that exhausted SIEM delivery: {exhausted}")]
    ExhaustedSecurityAlerts { exhausted: u64 },
    #[error("security alert delivery failed: {0}")]
    SecurityAlertDelivery(String),
}

struct ProductionRuntimeLeaseState {
    control: Mutex<ProductionRuntimeLeaseControl>,
    lease_counts: watch::Sender<ProductionLifecycleLeaseCounts>,
    worker: Mutex<Option<Weak<ProductionResponseWorker>>>,
    security_state_authority: ProductionSecurityStateAuthority,
}

impl ProductionRuntimeLeaseState {
    fn new(security_state_authority: ProductionSecurityStateAuthority) -> Self {
        Self {
            control: Mutex::new(ProductionRuntimeLeaseControl::default()),
            lease_counts: watch::channel(ProductionLifecycleLeaseCounts::default()).0,
            worker: Mutex::new(None),
            security_state_authority,
        }
    }
}

#[derive(Default)]
struct ProductionRuntimeLeaseControl {
    phase: ProductionRuntimeAdmissionPhase,
    consumer_leases: u64,
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
struct ProductionLifecycleLeaseCounts {
    consumers: u64,
}

impl ProductionRuntimeLeaseControl {
    fn lock_for_publication<'a>(
        control: &'a Mutex<Self>,
        signer: &SecurityReceiptAuthority,
    ) -> Result<MutexGuard<'a, Self>, ResponseWorkerTickError> {
        // Recheck the enrolled key after startup. The backend may block, so
        // take the control lock and validate the phase only after it returns.
        signer.check_ready().map_err(|_| PortError::unavailable())?;
        let control = control.lock().map_err(|_| PortError::unavailable())?;
        if !matches!(control.phase, ProductionRuntimeAdmissionPhase::Reconciled) {
            return Err(ResponseWorkerTickError::RuntimeAdmissionClosed);
        }
        ensure_runtime_quiescent(&control)?;
        Ok(control)
    }

    fn lease_counts(&self) -> ProductionLifecycleLeaseCounts {
        ProductionLifecycleLeaseCounts {
            consumers: self.consumer_leases,
        }
    }
}

impl ProductionRuntimeLeaseState {
    fn ensure_worker_bound(&self) -> Result<(), ResponseWorkerTickError> {
        if self
            .worker
            .lock()
            .map_err(|_| PortError::unavailable())?
            .as_ref()
            .and_then(Weak::upgrade)
            .is_some()
        {
            Ok(())
        } else {
            Err(ResponseWorkerTickError::RuntimeAdmissionClosed)
        }
    }

    /// Reaches lifecycle-owner and worker port I/O, so callers never hold
    /// the control mutex across it.
    fn ensure_worker_admission_ready(
        &self,
        worker: &ProductionResponseWorker,
    ) -> Result<(), ResponseWorkerTickError> {
        self.security_state_authority.ensure_owned()?;
        worker
            .ensure_ready()
            .map_err(|_| ResponseWorkerTickError::RuntimeAdmissionClosed)?;
        if worker.health().lifecycle.is_ready() {
            Ok(())
        } else {
            Err(ResponseWorkerTickError::RuntimeAdmissionClosed)
        }
    }

    fn ensure_published_worker(
        &self,
        control: &ProductionRuntimeLeaseControl,
        worker: &Arc<ProductionResponseWorker>,
    ) -> Result<(), ResponseWorkerTickError> {
        if !matches!(control.phase, ProductionRuntimeAdmissionPhase::Published) {
            return Err(ResponseWorkerTickError::RuntimeAdmissionClosed);
        }
        if Arc::ptr_eq(worker, &self.bound_worker()?) {
            Ok(())
        } else {
            Err(ResponseWorkerTickError::RuntimeAdmissionClosed)
        }
    }

    fn published_worker(&self) -> Result<Arc<ProductionResponseWorker>, ResponseWorkerTickError> {
        let control = self.control.lock().map_err(|_| PortError::unavailable())?;
        if !matches!(control.phase, ProductionRuntimeAdmissionPhase::Published) {
            return Err(ResponseWorkerTickError::RuntimeAdmissionClosed);
        }
        self.bound_worker()
    }

    fn admission_published(&self) -> bool {
        self.control.lock().is_ok_and(|control| {
            matches!(control.phase, ProductionRuntimeAdmissionPhase::Published)
        })
    }

    fn bound_worker(&self) -> Result<Arc<ProductionResponseWorker>, ResponseWorkerTickError> {
        self.worker
            .lock()
            .map_err(|_| PortError::unavailable())?
            .as_ref()
            .and_then(Weak::upgrade)
            .ok_or(ResponseWorkerTickError::RuntimeAdmissionClosed)
    }
}

impl ProductionLifecycleLeaseCounts {
    fn is_quiescent(self) -> bool {
        self.consumers == 0
    }
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
enum ProductionRuntimeAdmissionPhase {
    #[default]
    Closed,
    Prepared,
    Reconciled,
    Published,
}

struct ProductionLifecycleLease {
    state: Arc<ProductionRuntimeLeaseState>,
    active: bool,
}

pub(super) struct ProductionConsumerLease {
    _lease: ProductionLifecycleLease,
}

impl ProductionConsumerLease {
    fn new(lease: ProductionLifecycleLease) -> Self {
        Self { _lease: lease }
    }
}

impl Drop for ProductionLifecycleLease {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        if let Ok(mut control) = self.state.control.lock() {
            control.consumer_leases = control.consumer_leases.saturating_sub(1);
            self.active = false;
            let _ = self.state.lease_counts.send_replace(control.lease_counts());
        }
    }
}

#[derive(Clone)]
pub(super) struct ProductionDeclassificationReceiptLifecycle {
    authority_claim: Arc<ProductionSecurityStateLifecycleClaim>,
    security_state_authority: ProductionSecurityStateAuthority,
    security_store: Arc<SqliteSecurityStateStore>,
    indexed_evidence_store: Arc<dyn IndexedSecurityEvidenceStore>,
    signer: Arc<SecurityReceiptAuthority>,
    clock: Arc<dyn Clock>,
    receipt_sink: Arc<NativeSecurityReceiptSink>,
    outbox: ProductionDeclassificationReceiptOutbox,
    runtime_leases: Arc<ProductionRuntimeLeaseState>,
}

impl ProductionDeclassificationReceiptLifecycle {
    pub(super) fn new(
        security_state_authority: ProductionSecurityStateAuthority,
        indexed_evidence_store: Arc<dyn IndexedSecurityEvidenceStore>,
        signer: Arc<SecurityReceiptAuthority>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, ResponseWorkerTickError> {
        security_state_authority.ensure_owned()?;
        let authority_claim = security_state_authority.claim_lifecycle()?;
        let security_store = Arc::clone(security_state_authority.store());
        let receipt_sink = Arc::new(NativeSecurityReceiptSink::new(
            Arc::clone(&indexed_evidence_store),
            Arc::clone(&signer),
        ));
        let evidence_store: Arc<dyn DeclassificationEvidenceCommitStore> = security_store.clone();
        let receipt_port: Arc<dyn ExactSecurityReceiptSink> = receipt_sink.clone();
        let drainer = Arc::new(DeclassificationReceiptOutboxDrainer::new_with_clock(
            Arc::clone(&evidence_store),
            receipt_port,
            Arc::clone(&clock),
        )?);
        let outbox = ProductionDeclassificationReceiptOutbox::new(evidence_store, drainer);
        Ok(Self {
            authority_claim,
            security_state_authority: security_state_authority.clone(),
            security_store,
            indexed_evidence_store,
            signer,
            clock,
            receipt_sink,
            outbox,
            runtime_leases: Arc::new(ProductionRuntimeLeaseState::new(security_state_authority)),
        })
    }

    pub(super) fn ensure_authority(
        &self,
        security_state_authority: &ProductionSecurityStateAuthority,
        indexed_evidence_store: &Arc<dyn IndexedSecurityEvidenceStore>,
        signer: &Arc<SecurityReceiptAuthority>,
        clock: &Arc<dyn Clock>,
    ) -> Result<(), ResponseWorkerTickError> {
        self.security_state_authority.ensure_owned()?;
        if !self
            .security_state_authority
            .is_exact(security_state_authority)
            || !Arc::ptr_eq(&self.indexed_evidence_store, indexed_evidence_store)
            || !Arc::ptr_eq(&self.signer, signer)
            || !Arc::ptr_eq(&self.clock, clock)
        {
            return Err(ResponseWorkerTickError::Port(PortError::integrity_failure()));
        }
        Ok(())
    }

    pub(super) fn reconcile_and_drain_startup(
        &self,
    ) -> Result<DeclassificationReceiptDrainReport, ResponseWorkerTickError> {
        self.prepare_startup()?;
        let report = self.outbox.reconcile_and_drain_startup()?;
        self.security_store.seal_declassification_live_dispatch()?;
        self.security_store
            .ensure_declassification_evidence_ready()?;
        self.security_state_authority.ensure_owned()?;
        let mut control = self
            .runtime_leases
            .control
            .lock()
            .map_err(|_| PortError::unavailable())?;
        if !matches!(control.phase, ProductionRuntimeAdmissionPhase::Prepared) {
            return Err(ResponseWorkerTickError::RuntimeAdmissionClosed);
        }
        ensure_runtime_quiescent(&control)?;
        control.phase = ProductionRuntimeAdmissionPhase::Reconciled;
        Ok(report)
    }

    pub(super) fn prepare_startup(&self) -> Result<(), ResponseWorkerTickError> {
        {
            let mut control = self
                .runtime_leases
                .control
                .lock()
                .map_err(|_| PortError::unavailable())?;
            control.phase = ProductionRuntimeAdmissionPhase::Closed;
            ensure_runtime_quiescent(&control)?;
        }
        self.security_state_authority.ensure_owned()?;
        self.security_state_authority.reset_for_startup_takeover()?;
        self.security_state_authority.ensure_owned()?;
        let mut control = self
            .runtime_leases
            .control
            .lock()
            .map_err(|_| PortError::unavailable())?;
        if !matches!(control.phase, ProductionRuntimeAdmissionPhase::Closed) {
            return Err(ResponseWorkerTickError::RuntimeAdmissionClosed);
        }
        ensure_runtime_quiescent(&control)?;
        control.phase = ProductionRuntimeAdmissionPhase::Prepared;
        Ok(())
    }

    pub(super) fn publish_runtime_admission(&self) -> Result<(), ResponseWorkerTickError> {
        self.security_state_authority.ensure_owned()?;
        let mut control = ProductionRuntimeLeaseControl::lock_for_publication(
            &self.runtime_leases.control,
            &self.signer,
        )?;
        self.runtime_leases.ensure_worker_bound()?;
        control.phase = ProductionRuntimeAdmissionPhase::Published;
        Ok(())
    }

    pub(super) fn close_runtime_admission(&self) -> Result<(), ResponseWorkerTickError> {
        let mut control = self
            .runtime_leases
            .control
            .lock()
            .map_err(|_| PortError::unavailable())?;
        control.phase = ProductionRuntimeAdmissionPhase::Closed;
        ensure_runtime_quiescent(&control)
    }

    fn release_authority_claim(&self) {
        self.authority_claim.release();
    }

    pub(super) fn ensure_runtime_admission_published(&self) -> Result<(), ResponseWorkerTickError> {
        if self.runtime_leases.admission_published() {
            Ok(())
        } else {
            Err(ResponseWorkerTickError::RuntimeAdmissionClosed)
        }
    }

    pub(super) fn ensure_runtime_admission_open(&self) -> Result<(), ResponseWorkerTickError> {
        let worker = self.runtime_leases.published_worker()?;
        self.runtime_leases.ensure_worker_admission_ready(&worker)?;
        if Arc::ptr_eq(&worker, &self.runtime_leases.published_worker()?) {
            Ok(())
        } else {
            Err(ResponseWorkerTickError::RuntimeAdmissionClosed)
        }
    }

    /// The lease is counted before readiness is probed outside the control
    /// mutex, so a concurrent close observes it. A failed probe or a phase or
    /// worker change seen on the recheck drops the counted lease.
    pub(super) fn acquire_consumer_lease_for(
        &self,
        worker: &Arc<ProductionResponseWorker>,
    ) -> Result<ProductionConsumerLease, ResponseWorkerTickError> {
        let lease = {
            let mut control = self
                .runtime_leases
                .control
                .lock()
                .map_err(|_| PortError::unavailable())?;
            self.runtime_leases
                .ensure_published_worker(&control, worker)?;
            control.consumer_leases = control
                .consumer_leases
                .checked_add(1)
                .ok_or(ResponseWorkerTickError::InvalidConfig)?;
            let _ = self
                .runtime_leases
                .lease_counts
                .send_replace(control.lease_counts());
            ProductionConsumerLease::new(ProductionLifecycleLease {
                state: Arc::clone(&self.runtime_leases),
                active: true,
            })
        };
        self.runtime_leases.ensure_worker_admission_ready(worker)?;
        {
            let control = self
                .runtime_leases
                .control
                .lock()
                .map_err(|_| PortError::unavailable())?;
            self.runtime_leases
                .ensure_published_worker(&control, worker)?;
        }
        Ok(lease)
    }

    pub(super) fn bind_worker(
        &self,
        worker: &Arc<ProductionResponseWorker>,
    ) -> Result<(), ResponseWorkerTickError> {
        self.security_state_authority.ensure_owned()?;
        let control = self
            .runtime_leases
            .control
            .lock()
            .map_err(|_| PortError::unavailable())?;
        if !matches!(control.phase, ProductionRuntimeAdmissionPhase::Reconciled) {
            return Err(ResponseWorkerTickError::RuntimeAdmissionClosed);
        }
        let mut retained = self
            .runtime_leases
            .worker
            .lock()
            .map_err(|_| PortError::unavailable())?;
        if let Some(existing) = retained.as_ref().and_then(Weak::upgrade) {
            if Arc::ptr_eq(&existing, worker) {
                return Ok(());
            }
            if !matches!(
                existing.health().lifecycle,
                ResponseWorkerLifecycle::Failed | ResponseWorkerLifecycle::Stopped
            ) {
                return Err(ResponseWorkerTickError::Port(PortError::integrity_failure()));
            }
        }
        *retained = Some(Arc::downgrade(worker));
        Ok(())
    }

    pub(super) fn drain_to_zero(
        &self,
    ) -> Result<DeclassificationReceiptDrainReport, ResponseWorkerTickError> {
        self.security_state_authority.ensure_owned()?;
        self.outbox.drain_to_zero()
    }

    pub(super) async fn wait_for_operation_quiescence(&self) {
        let mut lease_counts = self.runtime_leases.lease_counts.subscribe();
        if lease_counts.borrow_and_update().is_quiescent() {
            return;
        }
        while lease_counts.changed().await.is_ok() {
            if lease_counts.borrow_and_update().is_quiescent() {
                return;
            }
        }
    }

    #[must_use]
    pub(super) fn receipt_sink(&self) -> Arc<dyn SecurityReceiptSink> {
        self.receipt_sink.clone()
    }

    #[must_use]
    pub(super) fn outbox(&self) -> ProductionDeclassificationReceiptOutbox {
        self.outbox.clone()
    }
}

fn ensure_runtime_quiescent(
    control: &ProductionRuntimeLeaseControl,
) -> Result<(), ResponseWorkerTickError> {
    if control.consumer_leases != 0 {
        return Err(ResponseWorkerTickError::ConsumerLeasesActive(
            control.consumer_leases,
        ));
    }
    Ok(())
}

/// One bounded pass of new response work: durable correlation ingress
/// followed by resumption of incomplete planning.
trait ResponseAdmissionPass: Send + Sync {
    fn ensure_ready(&self) -> Result<(), ResponseWorkerTickError>;

    fn run_once(&self) -> Result<(), ResponseWorkerTickError>;
}

struct DurableResponseAdmissionPass {
    planner: Arc<DurableAttestedFindingBatchPlanner>,
    correlation_ingress: Arc<DurableCorrelationIngress>,
    recovery_limits: AttestedFindingResponseRecoveryLimits,
    runtime_leases: Arc<ProductionRuntimeLeaseState>,
}

impl ResponseAdmissionPass for DurableResponseAdmissionPass {
    fn ensure_ready(&self) -> Result<(), ResponseWorkerTickError> {
        self.planner.ensure_bootstrap_ready()?;
        self.correlation_ingress.ensure_ready()?;
        Ok(())
    }

    fn run_once(&self) -> Result<(), ResponseWorkerTickError> {
        // Only published runtime admission starts ingress or planning work;
        // pending events and outbox records wait for restart. An ingress
        // event that cannot be acknowledged never stalls planning recovery.
        if !(self.runtime_leases.admission_published()
            && self.planner.response_coordinator_is_ready())
        {
            return Ok(());
        }
        let drained = self
            .correlation_ingress
            .drain_once(self.recovery_limits.max_records_per_pass());
        let resumed = self
            .planner
            .resume_incomplete_pass(self.recovery_limits.max_records_per_pass());
        drained?;
        resumed?;
        Ok(())
    }
}

/// Production active-defense services built around one durable security store
/// and one indexed evidence authority.
///
/// The receipt sink and finding authority intentionally receive clones of the
/// same indexed evidence store. A finding therefore cannot reach planning
/// without first being signed, appended, reloaded, and verified from that
/// authority. The durable batch planner is always constructed here from the
/// exact production security store. Callers provide policy selection and
/// signed authorization artifacts only; the retained production kernel is the
/// sole admission and execution coordinator.
struct PlanningRecoveryResponseWorkerPort {
    inner: Arc<dyn ResponseWorkerPort>,
    admission: Arc<dyn ResponseAdmissionPass>,
}

impl PlanningRecoveryResponseWorkerPort {
    fn new(inner: Arc<dyn ResponseWorkerPort>, admission: Arc<dyn ResponseAdmissionPass>) -> Self {
        Self { inner, admission }
    }
}

impl ResponseWorkerPort for PlanningRecoveryResponseWorkerPort {
    fn ensure_ready(&self) -> Result<(), ResponseWorkerTickError> {
        self.inner.ensure_ready()?;
        self.admission.ensure_ready()
    }

    fn ensure_recovery_ready(&self) -> Result<(), ResponseWorkerTickError> {
        self.inner.ensure_recovery_ready()
    }

    fn tick(
        &self,
        tick_sequence: u64,
        shutdown_requested: bool,
    ) -> Result<ResponseWorkerTick, ResponseWorkerTickError> {
        // Existing dispatches retain their original authority. Service their
        // expiry, rollback and receipt recovery before admitting new response
        // work, so a failed ingress or planner cannot strand an active overlay.
        // Planning errors still reach the worker and keep host readiness closed.
        let recovery = self.inner.tick(tick_sequence, shutdown_requested);
        if shutdown_requested {
            return recovery;
        }
        match recovery {
            Ok(tick) => {
                self.admission.run_once()?;
                Ok(tick)
            }
            // This bounded cleanup pass committed; only its terminal-lease
            // backlog remains. Admit durable work for a later claim, while
            // retaining the pending error to keep worker readiness closed.
            Err(error @ ResponseWorkerTickError::TerminalSchedulerCleanupPending) => {
                if let Err(admission_error) = self.admission.run_once() {
                    tracing::warn!(
                        error = %admission_error,
                        "active-defense response admission failed during terminal scheduler cleanup"
                    );
                }
                Err(error)
            }
            Err(error) => Err(error),
        }
    }

    fn shutdown(&self) -> Result<(), ResponseWorkerTickError> {
        self.inner.shutdown()
    }

    fn declassification_outbox_status(&self) -> (bool, Option<u64>, Option<String>) {
        self.inner.declassification_outbox_status()
    }
}

pub struct ProductionActiveDefenseOrchestrator {
    worker: Arc<ProductionResponseWorker>,
    worker_port: Arc<dyn ResponseWorkerPort>,
    consumer: Arc<ProductionCorrelationConsumer>,
    correlation_ingress: Arc<DurableCorrelationIngress>,
    response_planner: Arc<DurableAttestedFindingBatchPlanner>,
    response_recovery_limits: AttestedFindingResponseRecoveryLimits,
    lifecycle: ProductionDeclassificationReceiptLifecycle,
    alert_delivery: Arc<SecurityAlertDelivery>,
}

pub(super) struct ProductionActiveDefenseOrchestratorContext {
    security_state_authority: ProductionSecurityStateAuthority,
    indexed_evidence_store: Arc<dyn IndexedSecurityEvidenceStore>,
    signer: Arc<SecurityReceiptAuthority>,
    scheduler_health: Arc<dyn SchedulerHealthPort>,
    response_policy_planner: Arc<dyn AttestedFindingResponsePolicyPlanner>,
    response_coordinator: Arc<dyn AttestedFindingResponseCoordinator>,
    clock: Arc<dyn Clock>,
    config: ProductionActiveDefenseConfig,
    lifecycle: ProductionDeclassificationReceiptLifecycle,
}

impl ProductionActiveDefenseOrchestrator {
    pub(super) fn new_with_production_effects_and_lifecycle(
        context: ProductionActiveDefenseOrchestratorContext,
        alert_outbox: Arc<SqliteSiemOutbox>,
        blast_radius: Arc<dyn BlastRadiusPort>,
    ) -> Result<Self, ProductionActiveDefenseBuildError> {
        context.lifecycle.ensure_authority(
            &context.security_state_authority,
            &context.indexed_evidence_store,
            &context.signer,
            &context.clock,
        )?;
        let security_store = Arc::clone(context.security_state_authority.store());
        let effects = super::response_simulation::production_response_effects(
            context.response_coordinator.execution_mode(),
            security_store,
            Arc::clone(&alert_outbox),
            blast_radius,
            Arc::clone(&context.clock),
        )?;
        let alert_delivery = Arc::new(SecurityAlertDelivery::new(
            Arc::clone(&alert_outbox),
            Arc::clone(&context.clock),
        ));
        let alerts: Arc<dyn SecurityAlertPort> = alert_outbox;
        Self::new_with_lifecycle(context, effects, alerts, alert_delivery)
    }

    fn new_with_lifecycle(
        context: ProductionActiveDefenseOrchestratorContext,
        effects: Arc<dyn EffectPort>,
        alerts: Arc<dyn SecurityAlertPort>,
        alert_delivery: Arc<SecurityAlertDelivery>,
    ) -> Result<Self, ProductionActiveDefenseBuildError> {
        let ProductionActiveDefenseOrchestratorContext {
            security_state_authority,
            indexed_evidence_store,
            signer,
            scheduler_health,
            response_policy_planner,
            response_coordinator,
            clock,
            config,
            lifecycle,
        } = context;
        let rule_policy_versions: BTreeSet<_> = config
            .rules
            .iter()
            .map(|rule| rule.policy_version().clone())
            .collect();
        if config.max_future_skew_ms > config.correlation_policy.bounded_lateness_ms()
            || config
                .trusted_event_producers
                .iter()
                .any(|producer| !rule_policy_versions.contains(&producer.policy_version))
            || config
                .trusted_event_receipt_producers
                .iter()
                .any(|producer| !rule_policy_versions.contains(&producer.policy_version))
        {
            return Err(PortError::invalid_data().into());
        }
        // The worker claims and expires work only for the scheduler tenant.
        let scheduler_tenant_id = &config.scheduler.tenant_id;
        if config
            .trusted_event_producers
            .iter()
            .any(|producer| &producer.tenant_id != scheduler_tenant_id)
            || config
                .trusted_event_receipt_producers
                .iter()
                .any(|producer| &producer.tenant_id != scheduler_tenant_id)
        {
            return Err(PortError::invalid_data().into());
        }
        let response_recovery_limits = config.response_recovery_limits;
        lifecycle.ensure_authority(
            &security_state_authority,
            &indexed_evidence_store,
            &signer,
            &clock,
        )?;
        let security_store = Arc::clone(security_state_authority.store());
        let receipt_sink = lifecycle.receipt_sink();
        let response_store: Arc<dyn ResponseStore> = security_store.clone();
        let scheduler_health: Arc<dyn SchedulerHealthPort> =
            Arc::new(NativeSchedulerHealthPort::new(
                response_store,
                scheduler_health,
                Arc::clone(&receipt_sink),
            ));
        let finding_authority: Arc<dyn ActiveResponseFindingAuthority> =
            Arc::new(NativeActiveResponseFindingAuthority::new(
                Arc::clone(&indexed_evidence_store),
                vec![lifecycle.signer.pinned().clone()],
            )?);
        let attestor = Arc::new(AttestedCorrelationWriter::new(
            Arc::clone(&receipt_sink),
            Arc::clone(&finding_authority),
            config.policy_hashes,
        ));
        let verifier = Arc::new(NativeSecurityEventVerifier::new(
            Arc::clone(&clock),
            config.trusted_event_producers,
            config.trusted_event_receipt_producers,
            config.max_event_age_ms,
            config.max_future_skew_ms,
        )?);
        let finding_batch_store: Arc<dyn AttestedFindingBatchStore> = security_store.clone();
        let finding_response_outbox_store: Arc<dyn AttestedFindingResponseOutboxStore> =
            security_store.clone();
        let durable_planner = Arc::new(DurableAttestedFindingBatchPlanner::new(
            finding_batch_store,
            finding_response_outbox_store,
            finding_authority,
            response_policy_planner,
            response_coordinator,
            Arc::clone(&clock),
        )?);
        let consumer = Arc::new(ProductionCorrelationConsumer::new(
            Arc::clone(&verifier),
            Arc::clone(&security_store),
            config.correlation_policy,
            config.rules,
            attestor,
            Arc::clone(&durable_planner),
        )?);
        let correlation_ingress_store: Arc<dyn CorrelationIngressStore> = security_store.clone();
        let correlation_ingress = Arc::new(DurableCorrelationIngress::new(
            correlation_ingress_store,
            Arc::clone(&consumer),
        )?);
        let scheduler_worker_port: Arc<dyn ResponseWorkerPort> =
            Arc::new(SqliteResponseWorkerPort::new_with_declassification_outbox(
                Arc::clone(&security_store),
                lifecycle.outbox(),
                effects,
                receipt_sink,
                alerts,
                scheduler_health,
                clock,
                config.scheduler,
            )?);
        let worker_port: Arc<dyn ResponseWorkerPort> =
            Arc::new(PlanningRecoveryResponseWorkerPort::new(
                scheduler_worker_port,
                Arc::new(DurableResponseAdmissionPass {
                    planner: Arc::clone(&durable_planner),
                    correlation_ingress: Arc::clone(&correlation_ingress),
                    recovery_limits: response_recovery_limits,
                    runtime_leases: Arc::clone(&lifecycle.runtime_leases),
                }),
            ));
        let worker = Arc::new(ProductionResponseWorker::new_with_alert_delivery(
            Arc::clone(&worker_port),
            Some(Arc::clone(&alert_delivery)),
        )?);
        #[cfg(test)]
        if let Some(clock) = config.worker_progress_clock {
            worker.use_progress_clock_for_test(clock);
        }
        lifecycle.bind_worker(&worker)?;
        let services = Self {
            worker,
            worker_port,
            consumer,
            correlation_ingress,
            response_planner: durable_planner,
            response_recovery_limits,
            lifecycle,
            alert_delivery,
        };
        services.ensure_bootstrap_ready()?;
        Ok(services)
    }

    fn ensure_bootstrap_ready(&self) -> Result<(), ResponseWorkerTickError> {
        self.consumer.ensure_bootstrap_ready()?;
        self.worker.ensure_bootstrap_ready()
    }

    pub fn consume(
        &self,
        event: &UnverifiedSecurityEvent,
    ) -> Result<CorrelationConsumerReport, PortError> {
        let _consumer_lease = self
            .lifecycle
            .acquire_consumer_lease_for(&self.worker)
            .map_err(|_| PortError::unavailable())?;
        self.correlation_ingress.consume(event)
    }

    pub(super) async fn start_worker_parked(
        &self,
        config: ProductionResponseWorkerLoopConfig,
    ) -> Result<ProductionResponseWorkerHandle, ResponseWorkerTickError> {
        self.worker.start_parked(config).await
    }

    pub(crate) fn resume_incomplete_until_drained(
        &self,
    ) -> Result<(), ProductionActiveDefenseHostError> {
        self.lifecycle.ensure_runtime_admission_published()?;
        self.correlation_ingress
            .drain_until_empty(self.response_recovery_limits)?;
        self.lifecycle.ensure_runtime_admission_published()?;
        self.response_planner
            .resume_incomplete_until_drained(self.response_recovery_limits)?;
        Ok(())
    }

    async fn start_teardown_recovery_worker(
        &self,
        config: ProductionResponseWorkerLoopConfig,
    ) -> Result<
        (
            Arc<ProductionResponseWorker>,
            ProductionResponseWorkerHandle,
        ),
        ResponseWorkerTickError,
    > {
        let worker = Arc::new(ProductionResponseWorker::new_with_alert_delivery(
            Arc::clone(&self.worker_port),
            Some(Arc::clone(&self.alert_delivery)),
        )?);
        #[cfg(test)]
        if let Some(clock) = self.worker.progress_clock_for_test() {
            worker.use_progress_clock_for_test(clock);
        }
        let mut handle = worker.start_parked(config).await?;
        if let Err(error) = handle.arm().await {
            let _ = handle.shutdown().await;
            return Err(error);
        }
        if let Err(error) = handle.release_publication() {
            let _ = handle.shutdown().await;
            return Err(error);
        }
        if let Err(error) = handle.wait_for_publication_readiness().await {
            let _ = handle.shutdown().await;
            return Err(error);
        }
        Ok((worker, handle))
    }

    #[must_use]
    pub fn worker(&self) -> &Arc<ProductionResponseWorker> {
        &self.worker
    }

    /// Parked security alerts and a failed delivery pass close host
    /// readiness. Neither reaches the worker, so expiry, rollback and
    /// recovery keep running through a delivery outage. Parked alerts stay
    /// parked until an operator resolves them.
    pub(super) fn ensure_security_alerts_delivered(
        &self,
    ) -> Result<(), ProductionActiveDefenseHostError> {
        let backlog = self.alert_delivery.backlog().map_err(|error| {
            ProductionActiveDefenseHostError::SecurityAlertDelivery(error.to_string())
        })?;
        if backlog.parked > 0 {
            return Err(ProductionActiveDefenseHostError::ExhaustedSecurityAlerts {
                exhausted: backlog.parked,
            });
        }
        match self.alert_delivery.health().last_error {
            Some(error) => Err(ProductionActiveDefenseHostError::SecurityAlertDelivery(
                error,
            )),
            None => Ok(()),
        }
    }
}

impl ActiveDefenseServices for ProductionActiveDefenseOrchestrator {
    fn ensure_ready(&self) -> Result<(), ResponseWorkerTickError> {
        self.consumer.ensure_ready()?;
        self.worker.ensure_ready()
    }

    fn ensure_bootstrap_ready(&self) -> Result<(), ResponseWorkerTickError> {
        ProductionActiveDefenseOrchestrator::ensure_bootstrap_ready(self)
    }

    fn worker_health(&self) -> ResponseWorkerHealth {
        self.worker.health()
    }
}

mod teardown;

pub use teardown::ProductionActiveDefenseHost;

#[cfg(test)]
mod authority_tests;

#[cfg(test)]
mod runtime_lease_tests;

#[cfg(test)]
mod planning_recovery_tests;
