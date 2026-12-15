use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, OnceLock};
use std::thread;
use std::time::Duration;

use chacha20poly1305::aead::rand_core::{OsRng, RngCore};
use chio_core::canonical::{canonical_json_bytes, CanonicalBytes};
use chio_core::capability::{scope::ChioScope, token::CapabilityToken};
use chio_core::crypto::{sha256_hex, Signature};
use chio_core::receipt::checkpoint::{KernelCheckpoint, KernelCheckpointBody};
use chio_core::receipt::evidence::ReceiptReadBoundary;
use chio_core::receipt::evidence::{
    CapabilitySnapshot, EvidenceChildReceiptScope, EvidenceExportQuery,
};
use chio_core::receipt::security::ActiveDefenseReceiptBody;
use chio_core::receipt::{
    body::ChioReceipt, decision::Decision, economics::FinancialReceiptMetadata,
    economics::SettlementStatus, governance::GovernedTransactionReceiptMetadata,
    lineage::ChildRequestReceipt, metadata::ReceiptAttributionMetadata,
};
use chio_core::session::{
    OperationTerminalState, RequestLineageMode, RequestLineageRecord, SessionAnchorReference,
};
use chio_kernel::cost_attribution::{
    CostAttributionChainHop, CostAttributionQuery, CostAttributionReceiptRow,
    CostAttributionReport, CostAttributionSummary, LeafCostAttributionRow, RootCostAttributionRow,
    MAX_COST_ATTRIBUTION_LIMIT,
};
use chio_kernel::dpop::DPOP_SCHEMA;
use chio_kernel::operator_report::{
    AuthorizationContextReport, AuthorizationContextRow, AuthorizationContextSenderConstraint,
    AuthorizationContextSummary, BehavioralFeedGovernedActionSummary,
    BehavioralFeedMeteredBillingRow, BehavioralFeedMeteredBillingSummary, BehavioralFeedQuery,
    BehavioralFeedReceiptRow, BehavioralFeedReceiptSelection, BehavioralFeedSettlementSummary,
    ChioOAuthAuthorizationDiscoveryMetadata, ChioOAuthAuthorizationExampleMapping,
    ChioOAuthAuthorizationMetadataReport, ChioOAuthAuthorizationProfile,
    ChioOAuthAuthorizationReviewPack, ChioOAuthAuthorizationReviewPackRecord,
    ChioOAuthAuthorizationReviewPackSummary, ChioOAuthAuthorizationSupportBoundary,
    ComplianceReport, EconomicCompletionFlowReport, EconomicCompletionFlowSummary,
    EconomicReceiptMeteringProjection, EconomicReceiptProjectionReport,
    EconomicReceiptProjectionRow, EconomicReceiptProjectionSummary,
    EconomicReceiptSettlementProjection, GovernedAuthorizationCommerceDetail,
    GovernedAuthorizationDetail, GovernedAuthorizationMeteredBillingDetail,
    GovernedAuthorizationTransactionContext, MeteredBillingEvidenceRecord,
    MeteredBillingReconciliationReport, MeteredBillingReconciliationRow,
    MeteredBillingReconciliationState, MeteredBillingReconciliationSummary, OperatorReportQuery,
    SettlementReconciliationReport, SettlementReconciliationRow, SettlementReconciliationState,
    SettlementReconciliationSummary, SharedEvidenceQuery, SharedEvidenceReferenceReport,
    SharedEvidenceReferenceRow, SharedEvidenceReferenceSummary,
    CHIO_OAUTH_AUTHORIZATION_COMMERCE_DETAIL_TYPE, CHIO_OAUTH_AUTHORIZATION_CONTEXT_REPORT_SCHEMA,
    CHIO_OAUTH_AUTHORIZATION_METADATA_SCHEMA, CHIO_OAUTH_AUTHORIZATION_METERED_BILLING_DETAIL_TYPE,
    CHIO_OAUTH_AUTHORIZATION_REVIEW_PACK_SCHEMA, CHIO_OAUTH_AUTHORIZATION_TOOL_DETAIL_TYPE,
    ECONOMIC_COMPLETION_FLOW_SCHEMA,
};
use chio_kernel::receipt_analytics::{
    AgentAnalyticsRow, AnalyticsTimeBucket, ReceiptAnalyticsMetrics, ReceiptAnalyticsQuery,
    ReceiptAnalyticsResponse, TimeAnalyticsRow, ToolAnalyticsRow, MAX_ANALYTICS_GROUP_LIMIT,
};
use chio_kernel::receipt_query::{
    ReceiptQuery, ReceiptQueryResult, ReceiptReadContext, MAX_QUERY_LIMIT,
};
use chio_kernel::receipt_store::{
    ReceiptLineageStatementLink, ReceiptLineageVerification, ReceiptTrustSource, TrustedKernelKeys,
};
use chio_kernel::{
    AtomicReceiptProjection, AuthorizationReceiptConsumption, CreditBondDisposition,
    CreditBondLifecycleState, CreditBondListQuery, CreditBondListReport, CreditBondListSummary,
    CreditBondRow, CreditFacilityDisposition, CreditFacilityLifecycleState,
    CreditFacilityListQuery, CreditFacilityListReport, CreditFacilityListSummary,
    CreditFacilityRow, CreditLossLifecycleEventKind, CreditLossLifecycleListQuery,
    CreditLossLifecycleListReport, CreditLossLifecycleListSummary, CreditLossLifecycleRow,
    ExposureLedgerQuery, FederatedEvidenceShareImport, FederatedEvidenceShareSummary,
    IndexedSecurityEvidenceStore, LiabilityAutoBindDisposition,
    LiabilityClaimPayoutReconciliationState, LiabilityClaimResponseDisposition,
    LiabilityClaimSettlementReconciliationState, LiabilityClaimWorkflowQuery,
    LiabilityClaimWorkflowReport, LiabilityClaimWorkflowRow, LiabilityClaimWorkflowSummary,
    LiabilityMarketWorkflowQuery, LiabilityMarketWorkflowReport, LiabilityMarketWorkflowRow,
    LiabilityMarketWorkflowSummary, LiabilityProviderLifecycleState, LiabilityProviderListQuery,
    LiabilityProviderListReport, LiabilityProviderListSummary, LiabilityProviderResolutionQuery,
    LiabilityProviderResolutionReport, LiabilityProviderRow, LiabilityQuoteDisposition,
    PendingSettlementObservation, ReceiptCheckpointCreateReport, ReceiptCheckpointRange,
    ReceiptCheckpointStatusReport, ReceiptFlushReport, ReceiptStore, ReceiptStoreError,
    ReceiptStoreHealthReport, ReceiptWalCheckpointReport, ReceiptWriterCounters,
    RetainedReceiptCommitment, RetentionConfig, SignedCreditBond, SignedCreditFacility,
    SignedCreditLossLifecycle, SignedLiabilityAutoBindDecision, SignedLiabilityBoundCoverage,
    SignedLiabilityClaimAdjudication, SignedLiabilityClaimDispute, SignedLiabilityClaimPackage,
    SignedLiabilityClaimPayoutInstruction, SignedLiabilityClaimPayoutReceipt,
    SignedLiabilityClaimResponse, SignedLiabilityClaimSettlementInstruction,
    SignedLiabilityClaimSettlementReceipt, SignedLiabilityPlacement,
    SignedLiabilityPricingAuthority, SignedLiabilityProvider, SignedLiabilityQuoteRequest,
    SignedLiabilityQuoteResponse, SignedUnderwritingDecision, StoredChildReceipt,
    StoredToolReceipt, UnderwritingAppealCreateRequest, UnderwritingAppealRecord,
    UnderwritingAppealResolution, UnderwritingAppealResolveRequest, UnderwritingAppealStatus,
    UnderwritingDecisionLifecycleState, UnderwritingDecisionListReport,
    UnderwritingDecisionOutcome, UnderwritingDecisionQuery, UnderwritingDecisionRow,
    UnderwritingDecisionSummary, CREDIT_BOND_LIST_REPORT_SCHEMA,
    CREDIT_FACILITY_LIST_REPORT_SCHEMA, CREDIT_LOSS_LIFECYCLE_LIST_REPORT_SCHEMA,
    LIABILITY_CLAIM_WORKFLOW_REPORT_SCHEMA, LIABILITY_MARKET_WORKFLOW_REPORT_SCHEMA,
    LIABILITY_PROVIDER_LIST_REPORT_SCHEMA, LIABILITY_PROVIDER_RESOLUTION_REPORT_SCHEMA,
};
use chio_kernel_core::evidence_verify::CheckpointChainFrontier;
use chio_security_types::ports::OpaqueReceiptRef;
use chio_supervisor::{
    HealthFlag, HealthLevel, SupervisedOutcome, SupervisedThread, SupervisorConfig,
};
mod enrollment;
mod writer_accounting;
mod writer_policy;
mod writer_snapshot;
use writer_accounting::*;
use writer_snapshot::*;

use r2d2::{Pool, PooledConnection};
use r2d2_sqlite::SqliteConnectionManager;
use rusqlite::{params, Connection, OptionalExtension};

use bootstrap::*;

pub(crate) use bootstrap::{receipt_pool_connection, verify_rollback, ReceiptSinkQualification};

pub struct SqliteReceiptStore {
    receipt_trust: ReceiptTrustSource,
    clock: crate::store_clock::StoreClock,
    pub(crate) pool: Pool<SqliteConnectionManager>,
    receipt_commit_actor: ReceiptCommitActor,
    pub(crate) rollback_anchor: Option<Arc<chio_rollback_anchor::RollbackGenerationAnchor>>,
    settlement_store_binding: Option<chio_settle::SettlementStoreBinding>,
    durable_sink_id: Option<String>,
    pub(crate) receipt_sink_qualification: Option<Arc<ReceiptSinkQualification>>,
    /// Staged-rollout flag: read-only after open.
    pub(crate) incremental_verification: bool,
    /// The service's role-scoped keys for signed export artifacts. Absent,
    /// every signed export write and read refuses.
    export_signer_keys: Option<Arc<dyn chio_core::crypto::RoleKeyResolver + Send + Sync>>,
    /// The service's trusted `Checkpoint` role keys, shared with the writer
    /// actor. Empty, every checkpoint read, write and verification refuses.
    checkpoint_signer_keys: CheckpointKeySlot,
}

type CheckpointSignerKeys = Arc<dyn chio_core::crypto::RoleKeyResolver + Send + Sync>;

/// The store's pinned `Checkpoint` role keys, fixed at open and shared
/// between store handles and the writer actor. The writer's first seed runs
/// under them, so no later pin can race it.
#[derive(Clone, Default)]
pub(crate) struct CheckpointKeySlot(Option<CheckpointSignerKeys>);

impl CheckpointKeySlot {
    pub(crate) fn new(keys: Option<CheckpointSignerKeys>) -> Self {
        Self(keys)
    }

    /// The pinned keys, or `None` when none are configured.
    pub(crate) fn get(&self) -> Option<CheckpointSignerKeys> {
        self.0.clone()
    }
}

/// What a receipt store verifies under from the writer's first seed: the
/// receipt trust source and the pinned `Checkpoint` role keys.
///
/// Fail closed: a store opened without `Checkpoint` keys refuses every
/// checkpoint write, read and verification, so no checkpoint is accepted on
/// the strength of a key it names. A checkpoint signer that also resolves as
/// a `Receipt` key is refused: a checkpoint signature never establishes
/// receipt authority.
#[derive(Clone)]
pub struct ReceiptStoreTrust {
    receipts: ReceiptTrustSource,
    checkpoints: Option<CheckpointSignerKeys>,
}

impl ReceiptStoreTrust {
    #[must_use]
    pub fn new(receipts: ReceiptTrustSource) -> Self {
        Self {
            receipts,
            checkpoints: None,
        }
    }

    /// Pin the service's trusted `Checkpoint` role keys for kernel checkpoints.
    #[must_use]
    pub fn with_checkpoint_signer_keys(mut self, keys: CheckpointSignerKeys) -> Self {
        self.checkpoints = Some(keys);
        self
    }
}

impl From<ReceiptTrustSource> for ReceiptStoreTrust {
    fn from(receipts: ReceiptTrustSource) -> Self {
        Self::new(receipts)
    }
}

type FederatedShareSubjectCorpus = (
    FederatedEvidenceShareSummary,
    Vec<StoredToolReceipt>,
    Vec<CapabilitySnapshot>,
);
pub(crate) type SqliteStoreConnection = PooledConnection<SqliteConnectionManager>;

const RECEIPT_GROUP_COMMIT_MAX_BATCH: usize = 64;
const RECEIPT_GROUP_COMMIT_FLUSH_DELAY: Duration = Duration::from_micros(500);
const RECEIPT_COMMIT_ACTOR_CHANNEL_CAPACITY: usize = RECEIPT_GROUP_COMMIT_MAX_BATCH * 16;
const RECEIPT_APPEND_TIMEOUT_MARKER: &str = "sqlite receipt commit append timed out";
const RECEIPT_WRITE_TIMEOUT_MARKER: &str = "sqlite receipt commit write timed out";
const RECEIPT_ROLLBACK_GENERATION_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS chio_receipt_sink_generation (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    store_generation TEXT NOT NULL
) STRICT;
INSERT OR IGNORE INTO chio_receipt_sink_generation (singleton, store_generation)
VALUES (1, '0');
"#;

fn initialize_receipt_rollback_generation(
    connection: &Connection,
) -> Result<u64, ReceiptStoreError> {
    connection.execute_batch(RECEIPT_ROLLBACK_GENERATION_SCHEMA)?;
    load_receipt_rollback_generation(connection)
}

fn load_receipt_rollback_generation(connection: &Connection) -> Result<u64, ReceiptStoreError> {
    let generation = connection.query_row(
        "SELECT store_generation FROM chio_receipt_sink_generation WHERE singleton = 1",
        [],
        |row| row.get::<_, String>(0),
    )?;
    if generation.is_empty()
        || (generation.len() > 1 && generation.starts_with('0'))
        || !generation.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(ReceiptStoreError::Conflict(
            "receipt rollback generation is not canonical".to_string(),
        ));
    }
    generation.parse::<u64>().map_err(|error| {
        ReceiptStoreError::Conflict(format!("receipt rollback generation is invalid: {error}"))
    })
}

fn receipt_store_has_receipts(connection: &Connection) -> Result<bool, ReceiptStoreError> {
    connection
        .query_row(
            "SELECT EXISTS(\
                 SELECT 1 FROM claim_receipt_log_entries \
                 UNION ALL SELECT 1 FROM chio_tool_receipts \
                 UNION ALL SELECT 1 FROM chio_child_receipts \
                 UNION ALL SELECT 1 FROM kernel_checkpoints \
                 UNION ALL SELECT 1 FROM receipt_retention_watermark \
                     WHERE archived_through_entry_seq > 0 \
                 UNION ALL SELECT 1 FROM receipt_retention_tombstones\
             )",
            [],
            |row| row.get::<_, bool>(0),
        )
        .map_err(ReceiptStoreError::from)
}

fn is_receipt_writer_timeout_marker(message: &str) -> bool {
    matches!(
        message,
        RECEIPT_APPEND_TIMEOUT_MARKER | RECEIPT_WRITE_TIMEOUT_MARKER
    )
}

struct ReceiptCommitActor {
    sender: ReceiptCommitSender,
    health: Arc<ReceiptCommitWriterHealth>,
    /// Retains the supervised writer until the last store or writer handle drops.
    /// The sender precedes this field so channel disconnect drains queued work
    /// before the final owner joins the writer.
    worker: Arc<ReceiptCommitWorker>,
}

struct ReceiptCommitWorker {
    join: Option<SupervisedReceiptWriter>,
}

struct SupervisedReceiptWriter {
    supervisor: Option<SupervisedThread>,
    health: HealthFlag,
    thread_id: Arc<OnceLock<thread::ThreadId>>,
    join_on_reaper: AtomicBool,
}

impl ReceiptCommitWorker {
    fn health(&self) -> Option<&HealthFlag> {
        self.join.as_ref().map(|writer| &writer.health)
    }

    fn writer_dead_error(&self) -> ReceiptStoreError {
        let Some(health) = self.health() else {
            return ReceiptStoreError::WriterDead {
                restarts: 0,
                last_error: "receipt commit writer channel disconnected".to_string(),
            };
        };
        let snapshot = health.snapshot();
        ReceiptStoreError::WriterDead {
            restarts: snapshot.restart_total,
            last_error: snapshot
                .reason
                .unwrap_or_else(|| "receipt commit writer channel disconnected".to_string()),
        }
    }
}

struct ReceiptCommitWriterHealth {
    clock: crate::store_clock::StoreClock,
    accepted_total: AtomicU64,
    committed_total: AtomicU64,
    failed_total: AtomicU64,
    saturated_total: AtomicU64,
    inflight: AtomicU64,
    /// Caller-timed-out commands that are still owned by the actor. This is
    /// command-specific liveness state; terminal outcome counters remain owned
    /// by the actor and are updated only when each command actually drains.
    timed_out_inflight: AtomicU64,
    timed_out_total: AtomicU64,
    /// Commands currently sitting in the commit-actor channel, not yet pulled
    /// for processing. Incremented before every send and decremented when the
    /// actor pulls a command, so it tracks true channel occupancy rather than
    /// `inflight`, which stays elevated through the commit of a drained batch.
    /// The saturation gate reads this: a drained but still-committing batch must
    /// not read as a full channel when the next send would in fact succeed.
    queue_depth: AtomicU64,
    last_commit_unix_ms: AtomicU64,
    /// Wall-clock (unix-ms) of the first accepted append, set once (0 = unset).
    /// Retained for operator display of when this writer first did work.
    first_accept_unix_ms: AtomicU64,
    /// Wall-clock (unix-ms) at which the CURRENT unserviced backlog began, i.e.
    /// the enqueue that took `inflight` from 0 to 1 (0 = no backlog yet). The
    /// wedged-writer stall clock anchors here so a writer that was merely idle
    /// (an old last commit) is not judged wedged the instant fresh work arrives;
    /// it re-stamps on each new backlog and a growing backlog keeps its start.
    backlog_started_unix_ms: AtomicU64,
    last_error: Mutex<Option<String>>,
    // Last background-retention rotation failure, set by the kernel maintenance
    // worker via `record_retention_rotation_outcome` and cleared on the next
    // successful rotation. Surfaced by `receipt_store_health` so a silently
    // failing background retention task is observable rather than healthy.
    retention_error: Mutex<Option<String>>,
    // Verified-head snapshot, written only by the actor thread; read by
    // flush_report / receipt_store_health / kernel counters.
    published_head: Mutex<WriterHeadSnapshot>,
    // Mirror of the actor thread's `WriterHeadState` poison bit. The head lives
    // only on the actor thread, so a poisoned head (every append rejected with a
    // Conflict) is invisible to the supervised thread flag: the writer thread is
    // still alive. Publishing it here lets `writer_serving_closed` deny at the
    // pre-dispatch gate, so a tool is never executed against a store that cannot
    // persist its receipt.
    head_poisoned: AtomicBool,
    /// Whether this run's seed has verified or poisoned the head.
    seed_settled: Mutex<bool>,
    seed_settled_changed: Condvar,
    critical_write_poisoned: AtomicBool,
    accounting_poisoned: AtomicBool,
}

impl ReceiptCommitWriterHealth {
    /// Record accept-time liveness anchors. `first_accept_unix_ms` is set once,
    /// for operator display. `backlog_started_unix_ms` is (re)stamped whenever an
    /// enqueue takes `inflight` from 0 to 1 (`previous_inflight == 0`), marking
    /// the start of the current unserviced backlog. A backlog that only grows
    /// keeps its original start; the next backlog after the writer fully drains
    /// resets it. The stall clock reads this so a writer that wedges before its
    /// first commit is still caught, while a writer resuming after an idle period
    /// is measured from the fresh work rather than a stale last commit.
    fn note_accept(&self, previous_inflight: u64) -> Result<(), ReceiptStoreError> {
        let now = self.clock.unix_millis()?.get();
        let _ =
            self.first_accept_unix_ms
                .compare_exchange(0, now, Ordering::SeqCst, Ordering::SeqCst);
        if previous_inflight == 0 {
            self.backlog_started_unix_ms.store(now, Ordering::SeqCst);
        }
        Ok(())
    }

    /// Record that the commit actor has disconnected so the liveness classifier
    /// reports the writer `Dead`. The classifier keys the dead verdict on the
    /// "unavailable" marker in `last_error`, so an actor observed gone at enqueue
    /// time must set it: otherwise the next liveness sample can still read
    /// `Healthy` and admit a tool side effect whose receipt can never be
    /// persisted.
    fn note_writer_unavailable(&self) {
        if let Ok(mut last_error) = self.last_error.lock() {
            *last_error = Some("sqlite receipt commit actor is unavailable".to_string());
        }
    }

    fn note_timeout(&self, message: &str) {
        if let Ok(mut last_error) = self.last_error.lock() {
            if last_error
                .as_deref()
                .is_none_or(is_receipt_writer_timeout_marker)
            {
                *last_error = Some(message.to_string());
            }
        }
    }

    fn clear_timeout_error_if_drained(&self) {
        if let Ok(mut last_error) = self.last_error.lock() {
            if self.timed_out_inflight.load(Ordering::SeqCst) == 0
                && last_error
                    .as_deref()
                    .is_some_and(is_receipt_writer_timeout_marker)
            {
                *last_error = None;
            }
        }
    }

    /// Publish whether the writer head is poisoned. Written only by the actor
    /// thread at every head-state transition (seed, post-write resync, reseed)
    /// and read by `writer_serving_closed` from other threads.
    fn set_head_poisoned(&self, poisoned: bool) {
        self.head_poisoned.store(poisoned, Ordering::SeqCst);
    }

    fn store_head_snapshot(&self, head: &VerifiedHead) {
        // Publish counters with their selection in a single critical section.
        // No store access, callbacks or cryptographic operations under this lock.
        if let Ok(mut published) = self.published_head.lock() {
            *published = WriterHeadSnapshot {
                verified_under: head.verified_under.clone(),
                checkpoint_seq: head.checkpoint_seq(),
                checkpointed_entry_seq: head.checkpointed_entry_seq(),
            };
        }
    }
}

const WRITER_COMMAND_PENDING: u8 = 0;
const WRITER_COMMAND_TIMED_OUT: u8 = 1;
const WRITER_COMMAND_COMPLETED: u8 = 2;

struct WriterCommandCompletion {
    state: Arc<AtomicU8>,
    health: Arc<ReceiptCommitWriterHealth>,
}

struct WriterCommandTimeout {
    state: Arc<AtomicU8>,
    health: Arc<ReceiptCommitWriterHealth>,
}

fn writer_command_tracker(
    health: &Arc<ReceiptCommitWriterHealth>,
) -> (WriterCommandCompletion, WriterCommandTimeout) {
    let state = Arc::new(AtomicU8::new(WRITER_COMMAND_PENDING));
    (
        WriterCommandCompletion {
            state: Arc::clone(&state),
            health: Arc::clone(health),
        },
        WriterCommandTimeout {
            state,
            health: Arc::clone(health),
        },
    )
}

impl WriterCommandCompletion {
    fn complete(&mut self) {
        if self.state.swap(WRITER_COMMAND_COMPLETED, Ordering::SeqCst) == WRITER_COMMAND_TIMED_OUT {
            self.health.subtract_counter(
                &self.health.timed_out_inflight,
                1,
                "timeout inflight underflow",
            );
            self.health.clear_timeout_error_if_drained();
        }
    }
}

impl Drop for WriterCommandCompletion {
    fn drop(&mut self) {
        self.complete();
    }
}

impl WriterCommandTimeout {
    /// Register a caller-visible timeout only while the actor still owns this
    /// command. Increment-before-CAS prevents actor completion from racing past
    /// the outstanding count; a completion that won first undoes the increment.
    fn note_timeout(&self, message: &str) {
        if self
            .health
            .add_counter(&self.health.timed_out_total, 1, "timeout total overflow")
            .is_err()
            || self
                .health
                .add_counter(
                    &self.health.timed_out_inflight,
                    1,
                    "timeout inflight overflow",
                )
                .is_err()
        {
            return;
        }
        if self
            .state
            .compare_exchange(
                WRITER_COMMAND_PENDING,
                WRITER_COMMAND_TIMED_OUT,
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_err()
        {
            self.health.subtract_counter(
                &self.health.timed_out_inflight,
                1,
                "timeout inflight underflow",
            );
            self.health.clear_timeout_error_if_drained();
            return;
        }

        self.health.note_timeout(message);
        // Completion may have won immediately after the CAS and cleared the
        // count before the descriptive marker was published.
        if self.state.load(Ordering::SeqCst) == WRITER_COMMAND_COMPLETED {
            self.health.clear_timeout_error_if_drained();
        }
    }
}

struct ReceiptCommitRequest {
    trusted: Arc<TrustedKernelKeys>,
    receipt: ChioReceipt,
    raw_json: String,
    /// When true, `ensure_receipt_lineage_statement_for_receipt_id_tx` runs
    /// inside the same batch transaction as the receipt insert (trait-append
    /// paths). Canonical inherent paths defer lineage only. The shared insert
    /// validates governed metadata and diagnostics regardless of this flag.
    ensure_lineage: bool,
    response: mpsc::SyncSender<Result<u64, ReceiptStoreError>>,
}

/// Deferred response sender for a `Write` job. The
/// actor invokes it AFTER `resync_head_after_write` so a committed write whose
/// head resync then fails returns the resync error instead of a stale `Ok`.
/// Called with `Ok(())` when resync succeeded (or never ran) to send the job's
/// own outcome, or `Err(resync_error)` to override a committed job's `Ok` with
/// the resync failure.
///
/// Returns `true` when the job's FINAL outcome (after any resync override) was
/// `Ok`, so the actor can reconcile `committed_total` / `failed_total` for
/// writer-routed receipts. This responder is the
/// only place that knows the resync-adjusted outcome, so it reports the signal
/// out of band (the actual `Result` still travels to the caller's channel).
type WriterResponder = Box<
    dyn FnOnce(Result<(), ReceiptStoreError>, &mut WriterCommandPermit) -> bool + Send + 'static,
>;

/// A single-writer job. Runs the caller's closure on the writer connection and
/// returns a [`WriterResponder`] so the ACTOR controls when the caller's result
/// is sent: the response is withheld until the post-write head resync outcome
/// is known.
type MetadataWriterClosure = Box<
    dyn FnOnce(Result<&mut Connection, ReceiptStoreError>) -> (WriterResponder, bool)
        + Send
        + 'static,
>;
type ReceiptWriterClosure = Box<
    dyn FnOnce(Result<&rusqlite::Transaction<'_>, ReceiptStoreError>) -> (WriterResponder, bool)
        + Send
        + 'static,
>;

enum WriterClosure {
    Metadata(MetadataWriterClosure),
    Receipt(ReceiptWriterClosure),
}

impl WriterClosure {
    fn reject(self, error: ReceiptStoreError) -> (WriterResponder, bool) {
        match self {
            Self::Metadata(job) => job(Err(error)),
            Self::Receipt(job) => job(Err(error)),
        }
    }
}

enum ReceiptCommitCommand {
    Append(Box<ReceiptCommitRequest>),
    AppendWithTimeout {
        request: Box<ReceiptCommitRequest>,
        completion: WriterCommandCompletion,
    },
    Flush(mpsc::SyncSender<Result<(), ReceiptStoreError>>),
    /// Generic single-writer job. Runs on the writer connection after any
    /// in-flight append batch has committed. The closure receives `Err` when
    /// the actor cannot provide a healthy writer connection (fail-closed).
    ///
    /// `appends_receipts` is true for jobs that insert tool/child receipt rows
    /// (child receipts, authorization-consuming appends), which populate
    /// `claim_receipt_log_entries` via the projection triggers. On a
    /// non-incremental (full-verification) store, the pre-write check runs the
    /// full claim-log validation for these. Metadata-only Write jobs leave it
    /// false and skip the O(N) scan.
    Write {
        trusted: Arc<TrustedKernelKeys>,
        job: WriterClosure,
        appends_receipts: bool,
        fail_closed_on_error: bool,
        completion: WriterCommandCompletion,
    },
    /// Rerun the full verification on the writer connection and, on success,
    /// adopt the fresh head (clears a poisoned head). Audit-repair path.
    ReseedHead(mpsc::SyncSender<Result<(), ReceiptStoreError>>),
    /// Install (or replace) the background checkpoint signer on the actor
    /// thread. Delivered over the command channel: no shared state, no lock.
    InstallSigner(BackgroundCheckpointSigner),
    #[cfg(test)]
    RestartSupervisor,
    /// Run a checkpoint-aligned co-archive-and-delete on the writer connection.
    /// Serialized with appends by the single writer; drains any in-flight
    /// append batch first. Returns the number of tool-receipt rows archived.
    Rotate {
        trusted: Arc<TrustedKernelKeys>,
        config: Box<RetentionConfig>,
        response: mpsc::SyncSender<Result<u64, ReceiptStoreError>>,
        completion: WriterCommandCompletion,
    },
    /// Recover a store whose claim-log rows survived a source-row delete:
    /// remove the orphaned projection rows. Runs unconditionally regardless of
    /// head state, like `ReseedHead`
    /// (the entire point is to repair a poisoned head), and on success
    /// reseeds the head so the same store instance is appendable again
    /// without requiring a fresh open. Returns the number of rows removed.
    RetentionRepair {
        trusted: Arc<TrustedKernelKeys>,
        archive_path: String,
        response: mpsc::SyncSender<Result<u64, ReceiptStoreError>>,
    },
}

impl ReceiptCommitCommand {
    fn into_append(
        self,
    ) -> Result<(Box<ReceiptCommitRequest>, Option<WriterCommandCompletion>), Self> {
        match self {
            Self::Append(request) => Ok((request, None)),
            Self::AppendWithTimeout {
                request,
                completion,
            } => Ok((request, Some(completion))),
            other => Err(other),
        }
    }
}

impl ReceiptCommitActor {
    fn start(
        pool: Pool<SqliteConnectionManager>,
        clock: crate::store_clock::StoreClock,
        incremental_verification: bool,
        rollback_anchor: Option<Arc<chio_rollback_anchor::RollbackGenerationAnchor>>,
        sink_qualification: Option<Arc<ReceiptSinkQualification>>,
        trust: ReceiptTrustSource,
        checkpoint_keys: CheckpointKeySlot,
    ) -> Self {
        let (sender, receiver) = receipt_commit_channel_with_clock(clock);
        let health = Arc::clone(&sender.health);
        let actor_health = Arc::clone(&health);
        let thread_id = Arc::new(OnceLock::new());
        let actor_thread_id = Arc::clone(&thread_id);
        let config = SupervisorConfig {
            name: "chio-receipt-writer",
            // Durable receipt persistence is on the money path: a degraded writer must
            // fail evaluations closed rather than execute tools without a receipt.
            tcb_critical: true,
            // Any writer fault is immediately operator-visible on this surface.
            trip_after: 1,
            max_restarts: 5,
            base_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_secs(30),
        };
        // The loop body borrows the receiver so it survives a restart with the same
        // still-open channel; the caller's sender stays valid across restarts. The
        // pool and health handle are cheap to clone (an Arc bump each) per attempt.
        let mut checkpoint_signer = None;
        let actor_rollback_anchor = rollback_anchor.clone();
        let actor_sink_qualification = sink_qualification.clone();
        let supervisor = SupervisedThread::spawn(config, move |_shutdown| {
            let _ = actor_thread_id.set(thread::current().id());
            receipt_commit_actor_loop(
                pool.clone(),
                &receiver,
                Arc::clone(&actor_health),
                ReceiptWriterQualification {
                    incremental_verification,
                    rollback_anchor: actor_rollback_anchor.as_deref(),
                    sink_qualification: actor_sink_qualification.as_deref(),
                    trust: &trust,
                    checkpoint_keys: &checkpoint_keys,
                },
                &mut checkpoint_signer,
            )
        });
        let supervisor_health = supervisor.health();
        Self {
            sender,
            health,
            worker: Arc::new(ReceiptCommitWorker {
                join: Some(SupervisedReceiptWriter {
                    supervisor: Some(supervisor),
                    health: supervisor_health,
                    join_on_reaper: AtomicBool::new(false),
                    thread_id,
                }),
            }),
        }
    }

    /// Typed error for a commit writer that is no longer serving, carrying the
    /// supervisor's restart count and last recorded reason so the condition is
    /// inspectable rather than an opaque pool-error string.
    fn writer_dead_error(&self) -> ReceiptStoreError {
        self.worker.writer_dead_error()
    }

    /// True when durable persistence can no longer be trusted, so the kernel
    /// pre-dispatch gate must fail closed. This is either the supervised writer
    /// thread leaving the healthy state, or a poisoned verified head: the thread
    /// is alive but every append is rejected with a Conflict until an operator
    /// reseeds, which the thread flag alone cannot see.
    fn writer_serving_closed(&self) -> bool {
        self.worker
            .health()
            .is_none_or(HealthFlag::is_serving_closed)
            || self.health.head_poisoned.load(Ordering::SeqCst)
            || self.health.accounting_poisoned.load(Ordering::SeqCst)
    }

    /// The supervised writer's severity and cumulative restart count, for the
    /// health report.
    fn writer_health_summary(&self) -> (HealthLevel, u64) {
        match self.worker.health() {
            Some(health) => {
                let snapshot = health.snapshot();
                (snapshot.level, snapshot.restart_total)
            }
            None => (HealthLevel::Failed, 0),
        }
    }

    fn append(
        &self,
        receipt: ChioReceipt,
        raw_json: String,
        ensure_lineage: bool,
        trusted: Arc<TrustedKernelKeys>,
    ) -> Result<u64, ReceiptStoreError> {
        let (response, result) = mpsc::sync_channel(1);
        let command = ReceiptCommitCommand::Append(Box::new(ReceiptCommitRequest {
            trusted,
            receipt,
            raw_json,
            ensure_lineage,
            response,
        }));
        self.enqueue_command(command)?;
        match result.recv() {
            Ok(result) => result,
            Err(_) => {
                self.health.note_writer_unavailable();
                Err(self.writer_dead_error())
            }
        }
    }

    /// Bounded variant of `append`: identical up to the response wait, which is
    /// capped at `timeout`. On expiry it does NOT decrement `inflight`. The
    /// `try_send` succeeded, so the command is still queued or running on the
    /// worker, which owns `inflight` and decrements it exactly once when it
    /// drains the batch. Decrementing here too would double-count a slow-but-live
    /// append and, under concurrency, could drive `inflight` to zero while work
    /// is still queued, making writer health look drained before the actor
    /// catches up. The timeout still fails this caller loudly and records this
    /// specific command as timed out until the actor drains it. Terminal
    /// committed/failed counters remain actor-owned and are updated exactly once.
    fn append_with_timeout(
        &self,
        receipt: ChioReceipt,
        raw_json: String,
        ensure_lineage: bool,
        timeout: Duration,
        trusted: Arc<TrustedKernelKeys>,
    ) -> Result<u64, ReceiptStoreError> {
        let (response, result) = mpsc::sync_channel(1);
        let (completion, timeout_tracker) = writer_command_tracker(&self.health);
        let command = ReceiptCommitCommand::AppendWithTimeout {
            request: Box::new(ReceiptCommitRequest {
                trusted,
                receipt,
                raw_json,
                ensure_lineage,
                response,
            }),
            completion,
        };
        self.enqueue_command(command)?;
        match result.recv_timeout(timeout) {
            Ok(result) => result,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                timeout_tracker.note_timeout(RECEIPT_APPEND_TIMEOUT_MARKER);
                Err(receipt_actor_append_timeout_error(timeout))
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                if let Ok(mut last_error) = self.health.last_error.lock() {
                    *last_error = Some("sqlite receipt commit actor is unavailable".to_string());
                }
                Err(receipt_actor_unavailable_error())
            }
        }
    }

    fn flush(&self) -> Result<(), ReceiptStoreError> {
        self.flush_with_receiver(|receiver| {
            receiver.recv().map_err(|_| self.writer_dead_error())?
        })
    }

    fn flush_with_timeout(&self, timeout: Duration) -> Result<(), ReceiptStoreError> {
        self.flush_with_receiver(|receiver| match receiver.recv_timeout(timeout) {
            Ok(result) => result,
            Err(mpsc::RecvTimeoutError::Timeout) => Err(receipt_actor_flush_timeout_error(timeout)),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(self.writer_dead_error()),
        })
    }

    fn flush_with_receiver(
        &self,
        receive: impl FnOnce(
            mpsc::Receiver<Result<(), ReceiptStoreError>>,
        ) -> Result<(), ReceiptStoreError>,
    ) -> Result<(), ReceiptStoreError> {
        let (response, result) = mpsc::sync_channel(1);
        self.enqueue_command(ReceiptCommitCommand::Flush(response))?;
        receive(result)
    }

    #[cfg(test)]
    fn reseed_head(&self) -> Result<(), ReceiptStoreError> {
        let (response, result) = mpsc::sync_channel(1);
        self.enqueue_command(ReceiptCommitCommand::ReseedHead(response))?;
        result.recv().map_err(|_| self.writer_dead_error())?
    }

    #[cfg(test)]
    fn install_signer(&self, signer: BackgroundCheckpointSigner) -> Result<(), ReceiptStoreError> {
        self.enqueue_command(ReceiptCommitCommand::InstallSigner(signer))
    }

    /// Wall-clock (unix-ms) at which the current unserviced backlog began, or
    /// `None` when no backlog has started. The liveness classifier anchors its
    /// stall clock here so idle-then-fresh work is not mistaken for a wedge.
    fn backlog_started_unix_ms(&self) -> Option<u64> {
        match self.health.backlog_started_unix_ms.load(Ordering::SeqCst) {
            0 => None,
            value => Some(value),
        }
    }

    fn writer_counters(&self) -> ReceiptWriterCounters {
        let last_commit_unix_ms = match self.health.last_commit_unix_ms.load(Ordering::SeqCst) {
            0 => None,
            value => Some(value),
        };
        let first_accept_unix_ms = match self.health.first_accept_unix_ms.load(Ordering::SeqCst) {
            0 => None,
            value => Some(value),
        };
        let last_error = self
            .health
            .last_error
            .lock()
            .map(|error| error.clone())
            .unwrap_or_else(|_| Some("receipt commit writer health lock poisoned".to_string()));
        let last_error = if self.health.accounting_poisoned.load(Ordering::SeqCst) {
            Some("receipt writer accounting is unavailable; reopen the store".to_string())
        } else {
            last_error
        };
        ReceiptWriterCounters {
            accepted_total: self.health.accepted_total.load(Ordering::SeqCst),
            committed_total: self.health.committed_total.load(Ordering::SeqCst),
            failed_total: self.health.failed_total.load(Ordering::SeqCst),
            saturated_total: self.health.saturated_total.load(Ordering::SeqCst),
            inflight: self.health.inflight.load(Ordering::SeqCst),
            timed_out_total: self.health.timed_out_total.load(Ordering::SeqCst),
            timed_out_inflight: self.health.timed_out_inflight.load(Ordering::SeqCst),
            queue_depth: self.health.queue_depth.load(Ordering::SeqCst),
            last_commit_unix_ms,
            first_accept_unix_ms,
            last_error,
        }
    }
}

impl Drop for SupervisedReceiptWriter {
    fn drop(&mut self) {
        let Some(supervisor) = self.supervisor.take() else {
            return;
        };
        #[cfg(test)]
        let releasing = thread::current().name().map(str::to_owned);
        if self.join_on_reaper.load(Ordering::SeqCst)
            || self.thread_id.get() == Some(&thread::current().id())
        {
            let _ = thread::Builder::new()
                .name("chio-receipt-writer-reaper".to_string())
                .spawn(move || {
                    let _ = supervisor.join();
                    #[cfg(test)]
                    test_hooks::observe_writer_join(releasing);
                });
        } else {
            let _ = supervisor.join();
            #[cfg(test)]
            test_hooks::observe_writer_join(releasing);
        }
    }
}

/// Cloneable handle for running arbitrary write transactions on the single
/// writer connection. Closures MUST NOT call back into `SqliteReceiptStore`
/// methods that enqueue writer commands (that would deadlock the actor on
/// itself); they receive the writer connection directly instead.
pub(crate) struct WriterHandle {
    enrollment: enrollment::Selection,
    sender: ReceiptCommitSender,
    health: Arc<ReceiptCommitWriterHealth>,
    worker: Arc<ReceiptCommitWorker>,
    settlement_store_binding: Option<chio_settle::SettlementStoreBinding>,
}

impl WriterHandle {
    pub(crate) const fn settlement_store_binding(
        &self,
    ) -> Option<chio_settle::SettlementStoreBinding> {
        self.settlement_store_binding
    }

    /// Run one write job on the single writer connection and return its
    /// typed result. Fail-closed on saturation or a dead writer. Use for
    /// metadata-only writes (capability, liability, underwriting, IOU,
    /// session anchors) that do not insert receipt rows.
    pub(crate) fn run_write<T, F>(&self, job: F) -> Result<T, ReceiptStoreError>
    where
        F: FnOnce(&mut Connection) -> Result<T, ReceiptStoreError> + Send + 'static,
        T: Send + 'static,
    {
        self.run_write_kind(job, false)
    }

    /// Run one receipt-appending write job (child receipts,
    /// authorization-consuming appends). These insert `claim_receipt_log_entries`
    /// rows via the projection triggers, so the non-incremental fallback
    /// pre-check runs the full claim-log validation (fail-closed). The closure
    /// receives the actor-owned transaction and must not commit independently;
    /// qualified stores advance the database generation and external rollback
    /// anchor around that same transaction.
    pub(crate) fn run_write_receipt<T, F>(&self, job: F) -> Result<T, ReceiptStoreError>
    where
        F: FnOnce(&rusqlite::Transaction<'_>) -> Result<T, ReceiptStoreError> + Send + 'static,
        T: Send + 'static,
    {
        self.run_receipt_write_kind(job, false)
    }

    /// Run a rollback-protected metadata mutation on the same anchored
    /// transaction path as receipt appends. Use this for metadata whose loss
    /// would change the authenticated meaning of a persisted receipt, such as
    /// standalone receipt-lineage materialization or refreshes.
    pub(crate) fn run_write_anchored_metadata<T, F>(&self, job: F) -> Result<T, ReceiptStoreError>
    where
        F: FnOnce(&rusqlite::Transaction<'_>) -> Result<T, ReceiptStoreError> + Send + 'static,
        T: Send + 'static,
    {
        self.run_receipt_write_kind(job, false)
    }

    /// Bounded variant of [`run_write_anchored_metadata`]. The writer owns the
    /// anchored transaction after caller timeout, so a successful late commit
    /// still advances the external rollback generation.
    pub(crate) fn run_write_anchored_metadata_with_timeout<T, F>(
        &self,
        job: F,
        timeout: Duration,
    ) -> Result<T, ReceiptStoreError>
    where
        F: FnOnce(&rusqlite::Transaction<'_>) -> Result<T, ReceiptStoreError> + Send + 'static,
        T: Send + 'static,
    {
        self.run_receipt_write_kind_with_timeout(job, false, timeout)
    }

    /// Bounded variant of [`run_write_receipt`]: identical up to the response
    /// wait, which is capped at `timeout`. On expiry it fails this caller loudly
    /// without decrementing `inflight` (the actor still owns the queued job and
    /// decrements it exactly once when it drains). A genuinely wedged writer
    /// therefore keeps `inflight` elevated, which is the signal the liveness
    /// probe reads, and this caller does not pin the kernel-wide receipt write
    /// lock waiting on it.
    pub(crate) fn run_write_receipt_with_timeout<T, F>(
        &self,
        job: F,
        timeout: Duration,
    ) -> Result<T, ReceiptStoreError>
    where
        F: FnOnce(&rusqlite::Transaction<'_>) -> Result<T, ReceiptStoreError> + Send + 'static,
        T: Send + 'static,
    {
        self.run_receipt_write_kind_with_timeout(job, false, timeout)
    }

    /// Transaction failures poison the critical receipt writer. The caller's
    /// response wait is capped at `timeout`; the writer retains the queued job.
    fn run_critical_receipt_write_with_timeout<T, F>(
        &self,
        job: F,
        timeout: Duration,
    ) -> Result<T, ReceiptStoreError>
    where
        F: FnOnce(&rusqlite::Transaction<'_>) -> Result<T, ReceiptStoreError> + Send + 'static,
        T: Send + 'static,
    {
        self.run_receipt_write_kind_with_timeout(job, true, timeout)
    }

    /// Bounded variant of [`run_write`]: a metadata-only write (capability
    /// lineage, session anchors) whose response wait is capped at `timeout`.
    /// Fail-closed and inflight-preserving on expiry exactly like
    /// [`run_write_receipt_with_timeout`], so a hot-path metadata write cannot
    /// hang the caller on a wedged writer.
    #[cfg(test)]
    pub(crate) fn run_write_with_timeout<T, F>(
        &self,
        job: F,
        timeout: Duration,
    ) -> Result<T, ReceiptStoreError>
    where
        F: FnOnce(&mut Connection) -> Result<T, ReceiptStoreError> + Send + 'static,
        T: Send + 'static,
    {
        self.run_write_kind_with_timeout(job, false, timeout)
    }

    #[cfg(test)]
    fn run_write_kind_with_timeout<T, F>(
        &self,
        job: F,
        fail_closed_on_error: bool,
        timeout: Duration,
    ) -> Result<T, ReceiptStoreError>
    where
        F: FnOnce(&mut Connection) -> Result<T, ReceiptStoreError> + Send + 'static,
        T: Send + 'static,
    {
        let (result, timeout_tracker) =
            self.enqueue_metadata_write_job(job, fail_closed_on_error)?;
        self.wait_for_write(result, timeout_tracker, Some(timeout))
    }

    fn run_write_kind<T, F>(
        &self,
        job: F,
        fail_closed_on_error: bool,
    ) -> Result<T, ReceiptStoreError>
    where
        F: FnOnce(&mut Connection) -> Result<T, ReceiptStoreError> + Send + 'static,
        T: Send + 'static,
    {
        let (result, timeout_tracker) =
            self.enqueue_metadata_write_job(job, fail_closed_on_error)?;
        self.wait_for_write(result, timeout_tracker, None)
    }

    fn run_receipt_write_kind_with_timeout<T, F>(
        &self,
        job: F,
        fail_closed_on_error: bool,
        timeout: Duration,
    ) -> Result<T, ReceiptStoreError>
    where
        F: FnOnce(&rusqlite::Transaction<'_>) -> Result<T, ReceiptStoreError> + Send + 'static,
        T: Send + 'static,
    {
        let (result, timeout_tracker) =
            self.enqueue_receipt_write_job(job, fail_closed_on_error)?;
        self.wait_for_write(result, timeout_tracker, Some(timeout))
    }

    fn run_receipt_write_kind<T, F>(
        &self,
        job: F,
        fail_closed_on_error: bool,
    ) -> Result<T, ReceiptStoreError>
    where
        F: FnOnce(&rusqlite::Transaction<'_>) -> Result<T, ReceiptStoreError> + Send + 'static,
        T: Send + 'static,
    {
        let (result, timeout_tracker) =
            self.enqueue_receipt_write_job(job, fail_closed_on_error)?;
        self.wait_for_write(result, timeout_tracker, None)
    }

    fn wait_for_write<T>(
        &self,
        result: mpsc::Receiver<Result<T, ReceiptStoreError>>,
        timeout_tracker: WriterCommandTimeout,
        timeout: Option<Duration>,
    ) -> Result<T, ReceiptStoreError> {
        let received = match timeout {
            Some(timeout) => match result.recv_timeout(timeout) {
                Ok(outcome) => return outcome,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    timeout_tracker.note_timeout(RECEIPT_WRITE_TIMEOUT_MARKER);
                    return Err(receipt_actor_write_timeout_error(timeout));
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => None,
            },
            None => result.recv().ok(),
        };
        if let Some(outcome) = received {
            return outcome;
        }
        self.health.note_writer_unavailable();
        Err(self.worker.writer_dead_error())
    }

    /// Box a write job, speculatively account it as in-flight, and enqueue it on
    /// the commit actor. Returns the response receiver on a successful enqueue;
    /// the caller decides how long to wait. A `Full`/`Disconnected` send undoes
    /// the speculative `inflight` increment before returning (fail-closed).
    fn enqueue_metadata_write_job<T, F>(
        &self,
        job: F,
        fail_closed_on_error: bool,
    ) -> Result<
        (
            mpsc::Receiver<Result<T, ReceiptStoreError>>,
            WriterCommandTimeout,
        ),
        ReceiptStoreError,
    >
    where
        F: FnOnce(&mut Connection) -> Result<T, ReceiptStoreError> + Send + 'static,
        T: Send + 'static,
    {
        let (response, result) = mpsc::sync_channel(1);
        let (completion, timeout_tracker) = writer_command_tracker(&self.health);
        let writer_health = Arc::clone(&self.health);
        let boxed = WriterClosure::Metadata(Box::new(move |connection| {
            let outcome = match connection {
                // Panic isolation: `job` is one of the many rerouted write
                // families (lineage, liability,
                // underwriting, reconciliation, capability, federated, IOU,
                // checkpoint, reseed) now running on the single writer
                // thread. `AssertUnwindSafe` is sound here because the
                // writer actor re-acquires a fresh connection from the pool
                // for every command (see `handle_non_append_command`); a
                // caught panic fails only THIS job (fail-closed) and no
                // state from the panicking closure is reused afterward.
                Ok(connection) => {
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| job(connection)))
                        .unwrap_or_else(|payload| Err(receipt_writer_job_panic_error(&payload)))
                }
                Err(error) => Err(error),
            };
            let succeeded = outcome.is_ok();
            // Defer the send: the actor calls this
            // responder with the post-write head resync outcome. A resync
            // failure overrides a committed job's `Ok` with the resync error; a
            // job that already failed keeps its own error.
            let responder: WriterResponder = Box::new(
                move |resync: Result<(), ReceiptStoreError>, permit: &mut WriterCommandPermit| {
                    let final_outcome = match (outcome, resync) {
                        (job_outcome, Ok(())) => job_outcome,
                        (Err(job_error), Err(_)) => Err(job_error),
                        (Ok(_), Err(resync_error)) => Err(resync_error),
                    };
                    if fail_closed_on_error {
                        if let Err(error) = &final_outcome {
                            if let Ok(mut last_error) = writer_health.last_error.lock() {
                                *last_error = Some(error.to_string());
                            }
                            writer_health
                                .critical_write_poisoned
                                .store(true, Ordering::SeqCst);
                            writer_health.set_head_poisoned(true);
                        }
                    }
                    // Report the resync-adjusted outcome to the actor so it can
                    // reconcile committed/failed for this writer-routed job,
                    // then send the caller's result.
                    let committed = final_outcome.is_ok();
                    permit.finish(committed);
                    let _ = response.send(final_outcome);
                    committed
                },
            );
            (responder, succeeded)
        }));
        self.enqueue_boxed_write_job(
            boxed,
            false,
            fail_closed_on_error,
            completion,
            result,
            timeout_tracker,
        )
    }

    fn enqueue_receipt_write_job<T, F>(
        &self,
        job: F,
        fail_closed_on_error: bool,
    ) -> Result<
        (
            mpsc::Receiver<Result<T, ReceiptStoreError>>,
            WriterCommandTimeout,
        ),
        ReceiptStoreError,
    >
    where
        F: FnOnce(&rusqlite::Transaction<'_>) -> Result<T, ReceiptStoreError> + Send + 'static,
        T: Send + 'static,
    {
        let (response, result) = mpsc::sync_channel(1);
        let (completion, timeout_tracker) = writer_command_tracker(&self.health);
        let writer_health = Arc::clone(&self.health);
        let boxed = WriterClosure::Receipt(Box::new(move |connection| {
            let outcome = match connection {
                Ok(connection) => {
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| job(connection)))
                        .unwrap_or_else(|payload| Err(receipt_writer_job_panic_error(&payload)))
                }
                Err(error) => Err(error),
            };
            let succeeded = outcome.is_ok();
            let responder: WriterResponder = Box::new(
                move |resync: Result<(), ReceiptStoreError>, permit: &mut WriterCommandPermit| {
                    let final_outcome = match (outcome, resync) {
                        (job_outcome, Ok(())) => job_outcome,
                        (Err(job_error), Err(_)) => Err(job_error),
                        (Ok(_), Err(resync_error)) => Err(resync_error),
                    };
                    if fail_closed_on_error {
                        if let Err(error) = &final_outcome {
                            if let Ok(mut last_error) = writer_health.last_error.lock() {
                                *last_error = Some(error.to_string());
                            }
                            writer_health
                                .critical_write_poisoned
                                .store(true, Ordering::SeqCst);
                            writer_health.set_head_poisoned(true);
                        }
                    }
                    let committed = final_outcome.is_ok();
                    permit.finish(committed);
                    let _ = response.send(final_outcome);
                    committed
                },
            );
            (responder, succeeded)
        }));
        self.enqueue_boxed_write_job(
            boxed,
            true,
            fail_closed_on_error,
            completion,
            result,
            timeout_tracker,
        )
    }

    fn enqueue_boxed_write_job<T>(
        &self,
        boxed: WriterClosure,
        appends_receipts: bool,
        fail_closed_on_error: bool,
        completion: WriterCommandCompletion,
        result: mpsc::Receiver<Result<T, ReceiptStoreError>>,
        timeout_tracker: WriterCommandTimeout,
    ) -> Result<
        (
            mpsc::Receiver<Result<T, ReceiptStoreError>>,
            WriterCommandTimeout,
        ),
        ReceiptStoreError,
    > {
        self.enqueue_command(ReceiptCommitCommand::Write {
            trusted: self.enrollment.snapshot()?,
            job: boxed,
            appends_receipts,
            fail_closed_on_error,
            completion,
        })?;
        Ok((result, timeout_tracker))
    }
}

fn receipt_actor_flush_timeout_error(timeout: Duration) -> ReceiptStoreError {
    ReceiptStoreError::Timeout {
        operation: "sqlite receipt commit flush".to_string(),
        timeout_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
    }
}

fn receipt_actor_append_timeout_error(timeout: Duration) -> ReceiptStoreError {
    ReceiptStoreError::Timeout {
        operation: "sqlite receipt commit append".to_string(),
        timeout_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
    }
}

fn receipt_actor_write_timeout_error(timeout: Duration) -> ReceiptStoreError {
    ReceiptStoreError::Timeout {
        operation: "sqlite receipt commit write".to_string(),
        timeout_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
    }
}

/// Last verified position of the writer connection's view of the receipt
/// chain, owned exclusively by the commit-actor thread.
enum WriterHeadState {
    // Boxed: `VerifiedHead` embeds an `Option<KernelCheckpoint>`, which makes
    // this variant far larger than `Poisoned(String)` (clippy::large_enum_variant).
    Verified(Box<VerifiedHead>),
    /// Seeding or resync failed: every write is rejected with Conflict until
    /// `chio receipt audit --repair` reseeds (fail-closed).
    Poisoned(String),
}

fn poisoned_head_error(message: &str) -> ReceiptStoreError {
    ReceiptStoreError::Conflict(format!(
        "receipt store verified head is unavailable ({message}); run `chio receipt audit --repair`"
    ))
}

fn poison_head_from_writer_error(
    head_state: &mut WriterHeadState,
    health: &ReceiptCommitWriterHealth,
) {
    health.set_head_poisoned(true);
    *head_state = WriterHeadState::Poisoned(critical_writer_error_message(health));
}

fn critical_writer_error_message(health: &ReceiptCommitWriterHealth) -> String {
    health
        .last_error
        .lock()
        .map(|error| error.clone())
        .unwrap_or_else(|poisoned| poisoned.into_inner().clone())
        .unwrap_or_else(|| "critical receipt writer job failed".to_string())
}

fn receipt_commit_actor_loop(
    pool: Pool<SqliteConnectionManager>,
    receiver: &mpsc::Receiver<QueuedWriterCommand>,
    health: Arc<ReceiptCommitWriterHealth>,
    qualification: ReceiptWriterQualification<'_>,
    checkpoint_signer: &mut Option<BackgroundCheckpointSigner>,
) -> SupervisedOutcome {
    let ReceiptWriterQualification {
        trust,
        incremental_verification,
        rollback_anchor,
        sink_qualification,
        checkpoint_keys,
    } = qualification;
    health.set_seed_settled(false);
    let mut head_state =
        match trust
            .snapshot()
            .map_err(ReceiptStoreError::from)
            .and_then(|trusted| {
                let connection = receipt_pool_connection(&pool, sink_qualification)?;
                trust.require_current(&trusted)?;
                #[cfg(test)]
                test_hooks::fail_seed(&connection)?;
                let checkpoint_resolver = checkpoint_keys.get();
                let checkpoints =
                    CheckpointKeys::from_slot(checkpoint_resolver.as_deref(), &trusted);
                if incremental_verification {
                    seed_verified_head(&connection, &trusted, &checkpoints)
                } else {
                    seed_head_snapshot(&connection, &checkpoints)
                }
            }) {
            Ok(head) if health.critical_write_poisoned.load(Ordering::SeqCst) => {
                health.store_head_snapshot(&head);
                health.set_head_poisoned(true);
                WriterHeadState::Poisoned(critical_writer_error_message(&health))
            }
            Ok(head) => {
                health.store_head_snapshot(&head);
                // Seeding is authoritative: clear any poison a prior thread run (a
                // panic-then-restart of the supervised writer) may have published.
                health.set_head_poisoned(false);
                WriterHeadState::Verified(Box::new(head))
            }
            Err(error) => {
                if let Ok(mut last_error) = health.last_error.lock() {
                    *last_error = Some(error.to_string());
                }
                health.set_head_poisoned(true);
                WriterHeadState::Poisoned(error.to_string())
            }
        };
    health.set_seed_settled(true);

    let mut pending_flush_error: Option<ReceiptStoreError> = None;
    while let Ok(command) = receiver.recv() {
        let (command, permit) = command.dequeue();
        match command.into_append() {
            Ok((request, completion)) => {
                let mut requests = vec![*request];
                let mut permits = vec![permit];
                let mut completions: Vec<_> = completion.into_iter().collect();
                let mut flushes = Vec::new();
                let mut deferred: Option<(ReceiptCommitCommand, WriterCommandPermit)> = None;
                while requests.len() < RECEIPT_GROUP_COMMIT_MAX_BATCH {
                    let next = receiver.recv_timeout(RECEIPT_GROUP_COMMIT_FLUSH_DELAY);
                    match next {
                        Ok(command) => {
                            let (command, permit) = command.dequeue();
                            match command.into_append() {
                                Ok((request, completion)) => {
                                    requests.push(*request);
                                    permits.push(permit);
                                    completions.extend(completion);
                                }
                                Err(ReceiptCommitCommand::Flush(response)) => {
                                    flushes.push(response);
                                    break;
                                }
                                Err(other) => {
                                    // Non-append commands (Write, InstallSigner,
                                    // ReseedHead) execute strictly after the batch
                                    // they interrupted commits.
                                    deferred = Some((other, permit));
                                    break;
                                }
                            }
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => break,
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
                // Panic isolation: `commit_receipt_batch` runs on the single
                // writer thread. A
                // panic anywhere inside it (the append transaction, the
                // lineage fold) must fail THIS batch, not kill the thread.
                // Clone the response channels before handing `requests` /
                // `flushes` to the panicking call: if it unwinds, those
                // values are dropped mid-function and the only way left to
                // answer every caller is through these pre-cloned senders.
                let request_responses: Vec<_> = requests
                    .iter()
                    .map(|request| request.response.clone())
                    .collect();
                // The co-drained Flush waiters are NOT passed into
                // `commit_receipt_batch`; they are released below, AFTER the
                // checkpoint build, so a flush is a genuine checkpoint
                // barrier. Keeping them in the loop lets the
                // success and panic paths fan them out at one point, and
                // because they are not moved into the panicking call they
                // survive an unwind untouched.
                pending_flush_error =
                    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        commit_receipt_batch_with_completions(
                            &pool,
                            &mut head_state,
                            qualification,
                            requests,
                            &health,
                            completions,
                            permits,
                        )
                    })) {
                        Ok(flush_error) => flush_error,
                        Err(payload) => {
                            // A panic inside the append or lineage commit is at
                            // least as serious as the store-wide append faults
                            // `commit_receipt_batch` already poisons on: the
                            // batch's durable position can no longer be trusted.
                            // Poison the head so the pre-dispatch gate fails closed
                            // rather than admitting more tools whose receipts may
                            // not persist, until an operator reseeds.
                            let panic_error = receipt_writer_job_panic_error(&payload);
                            health.set_head_poisoned(true);
                            head_state = WriterHeadState::Poisoned(panic_error.to_string());
                            Some(fan_out_batch_panic_error(
                                &health,
                                request_responses,
                                panic_error,
                            ))
                        }
                    };
                // Checkpoint construction runs AFTER commit_receipt_batch has
                // already sent every APPEND durability response, so ADR-0013
                // append latency is not extended by checkpoint building; but it
                // runs BEFORE the co-drained Flush waiters are released, so a
                // flush cannot return until the owed checkpoints for the drained
                // appends are built (the flush-as-checkpoint barrier). A
                // build failure is recorded via `last_error` and does not poison
                // the head, and is surfaced to the co-drained Flush waiters of
                // THIS batch via `flush_barrier_error`. It is deliberately NOT
                // written back into `pending_flush_error`: that keeps the build
                // error scoped to this batch's barrier and preserves the
                // established contract of a later STANDALONE flush (which
                // reflects append durability; background-build health is already
                // surfaced through `last_error`/`receipt_store_health`).
                let mut flush_barrier_error = pending_flush_error
                    .as_ref()
                    .map(receipt_store_error_snapshot);
                if pending_flush_error.is_none() {
                    if let WriterHeadState::Verified(head) = &mut head_state {
                        if let Some(error) = build_due_checkpoints_and_record(
                            &pool,
                            head,
                            checkpoint_signer,
                            &health,
                            rollback_anchor,
                            sink_qualification,
                            WriterCheckpointTrust {
                                trust,
                                keys: checkpoint_keys,
                            },
                        ) {
                            flush_barrier_error = Some(error);
                        }
                    }
                }
                // Release the co-drained Flush waiters now that owed checkpoints
                // are built (the checkpoint barrier). An append error or a
                // checkpoint-build failure reaches them as an Err; otherwise Ok.
                for response in flushes {
                    let result = match &flush_barrier_error {
                        Some(error) => Err(receipt_store_error_snapshot(error)),
                        None => Ok(()),
                    };
                    let _ = response.send(result);
                }
                if let Some((command, permit)) = deferred {
                    if let Some(outcome) = handle_non_append_command(
                        &pool,
                        &mut head_state,
                        qualification,
                        &health,
                        checkpoint_signer,
                        &mut pending_flush_error,
                        (command, permit),
                    ) {
                        return outcome;
                    }
                }
            }
            Err(ReceiptCommitCommand::Flush(response)) => {
                let result = match &pending_flush_error {
                    Some(error) => Err(receipt_store_error_snapshot(error)),
                    None => Ok(()),
                };
                let _ = response.send(result);
            }
            Err(other) => {
                if let Some(outcome) = handle_non_append_command(
                    &pool,
                    &mut head_state,
                    qualification,
                    &health,
                    checkpoint_signer,
                    &mut pending_flush_error,
                    (other, permit),
                ) {
                    return outcome;
                }
            }
        }
    }
    SupervisedOutcome::Shutdown
}

fn handle_non_append_command(
    pool: &Pool<SqliteConnectionManager>,
    head_state: &mut WriterHeadState,
    qualification: ReceiptWriterQualification<'_>,
    health: &ReceiptCommitWriterHealth,
    checkpoint_signer: &mut Option<BackgroundCheckpointSigner>,
    pending_flush_error: &mut Option<ReceiptStoreError>,
    (command, mut permit): (ReceiptCommitCommand, WriterCommandPermit),
) -> Option<SupervisedOutcome> {
    let ReceiptWriterQualification {
        trust,
        incremental_verification,
        rollback_anchor,
        sink_qualification,
        checkpoint_keys,
    } = qualification;
    match command {
        ReceiptCommitCommand::Write {
            trusted,
            job,
            appends_receipts,
            fail_closed_on_error,
            mut completion,
        } => {
            // The command permit owns accounting through resync and response.
            let mut connection = match trust
                .require_current(&trusted)
                .map_err(ReceiptStoreError::from)
                .and_then(|()| receipt_pool_connection(pool, sink_qualification))
                .and_then(|connection| {
                    trust.require_current(&trusted)?;
                    Ok(connection)
                }) {
                Ok(connection) => connection,
                Err(error) => {
                    // No write ran (no connection), so there is no resync to
                    // gate on: send the pool error now (`Ok(())` = nothing to
                    // override). Count the failed outcome.
                    let (respond, _) = job.reject(error);
                    // Decrement before the response reaches the caller.

                    let committed = respond(Ok(()), &mut permit);
                    completion.complete();
                    if fail_closed_on_error && !committed {
                        poison_head_from_writer_error(head_state, health);
                    }
                    return None;
                }
            };
            let checkpoint_resolver = checkpoint_keys.get();
            let checkpoints = CheckpointKeys::from_slot(checkpoint_resolver.as_deref(), &trusted);
            match head_state {
                WriterHeadState::Poisoned(message) => {
                    let (respond, _) = job.reject(poisoned_head_error(message));
                    respond(Ok(()), &mut permit);
                    completion.complete();
                }
                WriterHeadState::Verified(head) => {
                    // Pre-check (fail-closed): same predecessor check the
                    // append path runs, so writer-routed appends (child
                    // receipts, consuming auth) are equally protected. On the
                    // non-incremental (full-verification) fallback, a
                    // receipt-appending job also runs the full claim-log
                    // validation, so uncheckpointed projection drift is caught
                    // before the
                    // write commits. Metadata-only Write jobs skip the O(N)
                    // scan.
                    let pre_check = if incremental_verification {
                        // Verify the checkpoint head, THEN validate the adopted
                        // claim-log delta before the job commits: a
                        // receipt-appending writer job must reject a
                        // stale/invalid baseline BEFORE its durable insert, the
                        // same way the append path does, not durably write and
                        // only poison the head in the post-write resync.
                        match verify_head_against_latest_checkpoint(
                            &connection,
                            head,
                            &trusted,
                            &checkpoints,
                        ) {
                            Ok(()) => validate_writer_adopted_claim_log_baseline(
                                &connection,
                                head,
                                appends_receipts,
                                &trusted,
                                &checkpoints,
                            ),
                            Err(error) => Err(error),
                        }
                    } else {
                        verify_latest_checkpoint_integrity(&connection, &trusted, &checkpoints)
                            .and_then(|()| {
                                if appends_receipts {
                                    validate_claim_receipt_log_entries(&connection)
                                } else {
                                    Ok(())
                                }
                            })
                    }
                    .and_then(|()| verify_rollback(&connection, rollback_anchor, appends_receipts))
                    .and_then(|()| {
                        health
                            .clock
                            .unix_millis()
                            .map(|_| ())
                            .map_err(ReceiptStoreError::from)
                    })
                    .and_then(|()| {
                        trust
                            .require_current(&trusted)
                            .map_err(ReceiptStoreError::from)
                    });
                    if let Err(error) = pre_check {
                        let (respond, _) = job.reject(error);
                        // Decrement before the response reaches the caller.

                        let committed = respond(Ok(()), &mut permit);
                        completion.complete();
                        if fail_closed_on_error && !committed {
                            poison_head_from_writer_error(head_state, health);
                        }
                        return None;
                    }
                    // Capture the head's checkpoint position BEFORE the job
                    // runs: a writer-routed recovery
                    // (`create_next_receipt_checkpoint`) that creates/adopts the
                    // missing checkpoint advances this during the resync below.
                    let pre_checkpoint_seq = head.checkpoint_seq();
                    // Run the job but DEFER its response: the caller must not
                    // observe `Ok` until
                    // `resync_head_after_write` confirms the head. A committed
                    // write whose resync then fails receives the resync error,
                    // not a stale `Ok`.
                    let (respond, write_state) = if appends_receipts {
                        execute_anchored_receipt_write(
                            &mut connection,
                            head,
                            incremental_verification,
                            rollback_anchor,
                            job,
                            trust,
                            ReceiptVerifyKeys {
                                trusted: &trusted,
                                checkpoints: &checkpoints,
                            },
                        )
                    } else {
                        let (respond, succeeded) = match job {
                            WriterClosure::Metadata(job) => job(Ok(&mut connection)),
                            WriterClosure::Receipt(job) => job(Err(ReceiptStoreError::Conflict(
                                "receipt writer job kind mismatch".to_string(),
                            ))),
                        };
                        let state = if succeeded {
                            ReceiptWriterJobState::Committed
                        } else {
                            ReceiptWriterJobState::Failed
                        };
                        (respond, state)
                    };
                    if matches!(write_state, ReceiptWriterJobState::Failed) {
                        let committed = respond(Ok(()), &mut permit);
                        completion.complete();
                        if fail_closed_on_error && !committed {
                            poison_head_from_writer_error(head_state, health);
                        }
                        return None;
                    }
                    if let ReceiptWriterJobState::CommitFailed(error) = write_state {
                        if let Ok(mut last_error) = health.last_error.lock() {
                            *last_error = Some(error.to_string());
                        }
                        health.set_head_poisoned(true);
                        *head_state = WriterHeadState::Poisoned(error.to_string());
                        respond(Err(error), &mut permit);
                        completion.complete();
                        return None;
                    }
                    // Post-resync: absorb whatever the closure committed
                    // (claim-log rows via projection triggers, checkpoint
                    // rows via the manual path) so the next append's
                    // cross-check cannot false-Conflict.
                    match resync_head_after_write(&connection, head, &trusted, &checkpoints) {
                        Ok(()) => {
                            // Health reflects the resynced head before the
                            // caller observes the response, so a caller that
                            // reads health after its write returns never sees
                            // the pre-write state.
                            health.store_head_snapshot(head);
                            // A writer-routed recovery such as
                            // `create_next_receipt_checkpoint` builds or adopts
                            // the missing checkpoint inside the job, advancing
                            // the head's checkpoint seq during the resync above.
                            // `build_due_checkpoints_and_record` below then finds
                            // nothing due and would leave a prior background-build
                            // `last_error` in place. Clear it only when the
                            // checkpoint chain actually advanced; a later build
                            // failure sets it again.
                            if head.checkpoint_seq() > pre_checkpoint_seq {
                                if let Ok(mut last_error) = health.last_error.lock() {
                                    *last_error = None;
                                }
                            }
                            let committed = respond(Ok(()), &mut permit);
                            completion.complete();
                            if fail_closed_on_error && !committed {
                                poison_head_from_writer_error(head_state, health);
                                return None;
                            }
                            // Writer-routed appends (child receipts, consuming
                            // auth) can cross the threshold too; no
                            // pending_flush_error guard here since a Write job is
                            // not part of a batch. The writer pool holds exactly
                            // one connection (DEFAULT_WRITER_POOL_MAX_SIZE = 1):
                            // drop this one before build_due_checkpoints_and_record
                            // acquires its own, or `pool.get()` would block on
                            // itself.
                            drop(connection);
                            // Gate the catch-up build on a full-verified head,
                            // mirroring the InstallSigner defer. On a
                            // non-incremental (suspect)
                            // store `seed_head_snapshot` leaves the head
                            // UNVALIDATED; only a receipt-appending Write reran the
                            // full claim-log validation in the pre-check above, so
                            // a metadata-only `run_write` did NOT. Building here
                            // would checkpoint unaudited claim-log rows before the
                            // deferred full validation ever runs (fail-closed
                            // violation). Build only when the head is genuinely
                            // verified: incremental mode (seed_verified_head +
                            // per-append verify) OR a receipt-appending job that
                            // just ran the full validation.
                            if incremental_verification || appends_receipts {
                                build_due_checkpoints_and_record(
                                    pool,
                                    head,
                                    checkpoint_signer,
                                    health,
                                    rollback_anchor,
                                    sink_qualification,
                                    WriterCheckpointTrust {
                                        trust,
                                        keys: checkpoint_keys,
                                    },
                                );
                            }
                        }
                        Err(error) => {
                            if let Ok(mut last_error) = health.last_error.lock() {
                                *last_error = Some(error.to_string());
                            }
                            // Surface the resync failure to the caller: a write
                            // that returned `Ok` from its closure must not report
                            // success when the head is poisoned. The poison is
                            // recorded before the caller observes the error.
                            health.set_head_poisoned(true);
                            *head_state = WriterHeadState::Poisoned(error.to_string());
                            respond(Err(error), &mut permit);
                            completion.complete();
                        }
                    }
                }
            }
        }
        ReceiptCommitCommand::Rotate {
            trusted,
            config,
            response,
            completion,
        } => {
            // Retain timeout ownership through every return and panic unwind.
            let mut completion = completion;
            // Adopt the dispatcher's in-flight ownership until the response,
            // including pool acquisition, integrity checks and archive fsync.
            // Fail-closed: rotation deletes evidence, so it must never run on a
            // store whose chain integrity is unverified. Refuse on a poisoned
            // head (mirrors the Write arm) and point at the repair path.
            if let WriterHeadState::Poisoned(message) = head_state {
                completion.complete();
                permit.finish(false);
                let _ = response.send(Err(poisoned_head_error(message)));
                return None;
            }
            let mut connection = match trust
                .require_current(&trusted)
                .map_err(ReceiptStoreError::from)
                .and_then(|()| receipt_pool_connection(pool, sink_qualification))
                .and_then(|connection| {
                    trust.require_current(&trusted)?;
                    Ok(connection)
                }) {
                Ok(connection) => connection,
                Err(error) => {
                    completion.complete();
                    permit.finish(false);
                    let _ = response.send(Err(error));
                    return None;
                }
            };
            if let Err(error) = verify_rollback(&connection, rollback_anchor, false) {
                completion.complete();
                permit.finish(false);
                let _ = response.send(Err(error));
                return None;
            }
            // Fail-closed: rotation deletes evidence, so it must audit the FULL
            // persisted checkpoint chain against the live claim log before pruning,
            // in BOTH verification modes. A non-incremental store seeds its head
            // via `seed_head_snapshot`, which defers the checkpoint-chain audit to
            // the next append, so its Verified state is not proof of integrity. An
            // incremental store maintains a per-append verified head, but that head
            // only attests NEW appends: it never notices a retroactive deletion of
            // a checkpoint-covered source row AND its claim-log projection row after
            // the store was opened. That drift leaves the source and projection sets
            // matching (so the projection audit below passes) while the covering
            // checkpoint's claim-log range falls short of its signed tree_size, and
            // rotating over it would co-archive only the survivors, delete the rest,
            // and stamp a watermark the archive cannot back. The full chain audit
            // rejects exactly that. Rotation is off the append hot path, so the O(N)
            // rebuild is affordable here even in incremental mode.
            let checkpoint_resolver = checkpoint_keys.get();
            let checkpoints = CheckpointKeys::from_slot(checkpoint_resolver.as_deref(), &trusted);
            let verified_latest_checkpoint =
                match verify_checkpoint_chain_integrity(&connection, &trusted, &checkpoints) {
                    Ok(latest) => latest,
                    Err(error) => {
                        completion.complete();
                        permit.finish(false);
                        let _ = response.send(Err(error));
                        return None;
                    }
                };
            // The claim-log projection audit runs before EVERY rotation,
            // regardless of verification mode. A store in the drift shape (source
            // receipts deleted but their claim-log rows left behind, the shape
            // `retention_repair` recovers from) is NOT caught by the per-append
            // verified head an incremental store maintains: that head verifies new
            // appends, never a retroactive source-row deletion. Rotating over such
            // a store would co-archive orphaned claim-log rows without their
            // receipts (`verify_co_archival_complete` only compares surviving
            // source rows) and then delete the live claim log, destroying the
            // evidence repair needs to recover. Refuse fail-closed instead.
            if let Err(error) = validate_claim_receipt_log_entries(&connection) {
                completion.complete();
                permit.finish(false);
                let _ = response.send(Err(error));
                return None;
            }
            // In incremental mode the rotation trusts the per-append verified head
            // rather than an O(N) rebuild on the append hot path, but that head can
            // lag `kernel_checkpoints`: a second store instance or an operator
            // import may have appended checkpoint rows this handle has not yet
            // adopted, so `head.checkpointed_entry_seq()` stays at the boundary the
            // head was seeded at until a later append catches it up. Capping the
            // archival watermark at that stale boundary would make a quiet store
            // archive nothing on every retention interval despite holding aged,
            // checkpointed receipts. The full chain audit just above validated
            // every persisted checkpoint, so cap instead at the freshest VERIFIED
            // boundary: the latest persisted checkpoint's batch_end_seq (pinned
            // from that audit, so a checkpoint appended after it cannot widen the
            // cap). Non-incremental mode runs the same audit in its rotation path
            // and computes the watermark from every persisted checkpoint, so it
            // needs no cap.
            let verified_ceiling = if incremental_verification {
                Some(
                    verified_latest_checkpoint
                        .as_ref()
                        .map_or(0, |checkpoint| checkpoint.body.batch_end_seq),
                )
            } else {
                None
            };
            // Panic isolation: the writer actor re-acquires a fresh connection
            // for every command, so a caught panic fails only THIS rotation
            // (fail-closed) and no state from the panicking closure is reused
            // afterward.
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                trust.require_current(&trusted)?;
                evidence_retention::rotate_on_writer_connection(
                    &mut connection,
                    &config,
                    verified_ceiling,
                    rollback_anchor,
                    &health.clock,
                    ReceiptVerifyKeys {
                        trusted: &trusted,
                        checkpoints: &checkpoints,
                    },
                )
            }))
            .unwrap_or_else(|payload| Err(receipt_writer_job_panic_error(&payload)));
            // After a successful bottom-of-log delete the cached head's
            // latest_checkpoint and claim_log_max_seq are unchanged (rotation
            // never deletes checkpoints and never touches the max entry_seq),
            // but claim_log_count shrank. Refresh it so the cached count
            // matches the table; correctness does not depend on this (no hot
            // path asserts count equality).
            if outcome.is_ok() {
                if let WriterHeadState::Verified(head) = head_state {
                    if let Ok((count, max_seq)) = claim_log_delta_count_and_max_seq(&connection, 0)
                    {
                        head.claim_log_count = count;
                        head.claim_log_max_seq = max_seq;
                    }
                    health.store_head_snapshot(head);
                }
            }

            completion.complete();
            permit.finish(outcome.is_ok());
            let _ = response.send(outcome);
        }
        ReceiptCommitCommand::InstallSigner(signer) => {
            *checkpoint_signer = Some(signer);
            // Install-time catch-up. The store can
            // open on a DB that already has >= max_batch uncheckpointed
            // claim-log entries (a crash between the durable append response and
            // the background build, or enabling checkpointing on an existing
            // store). Without building here, the owed checkpoint waits for some
            // future Append/Write, so a quiet restarted store stays
            // uncheckpointed indefinitely despite checkpointing being enabled.
            // Run the existing bounded builder now so any already-owed
            // checkpoints (head.claim_log_max_seq - checkpointed_entry_seq >=
            // max_batch) are built at install time (O(b) per checkpoint, loops
            // until caught up; NOT a full verify). Fail-closed:
            // build_due_checkpoints_and_record records last_error and never
            // panics the actor.
            //
            // Deferred-seed gate: only build at
            // install when the head has actually been VALIDATED. With
            // `incremental_verification = false` the actor seeds via
            // `seed_head_snapshot`, which INTENTIONALLY skips the full claim-log
            // + checkpoint-chain audit (deferred to the next append/verify), so
            // the seeded head is `Verified` but UNVALIDATED. Building catch-up
            // checkpoints over that range would checkpoint unaudited data (a
            // fail-closed violation), so defer it in that mode: the next
            // receipt-appending append/Write runs the deferred full validation
            // and THEN builds the owed checkpoints. In the normal incremental
            // mode the seeded head is genuinely verified, so the owed
            // checkpoints still build here.
            if incremental_verification {
                if let WriterHeadState::Verified(head) = head_state {
                    build_due_checkpoints_and_record(
                        pool,
                        head,
                        checkpoint_signer,
                        health,
                        rollback_anchor,
                        sink_qualification,
                        WriterCheckpointTrust {
                            trust,
                            keys: checkpoint_keys,
                        },
                    );
                }
            }
        }
        ReceiptCommitCommand::ReseedHead(response) => {
            let outcome = if health.critical_write_poisoned.load(Ordering::SeqCst) {
                Err(ReceiptStoreError::Conflict(format!(
                    "{}; repair the critical receipt projection and reopen the receipt store",
                    critical_writer_error_message(health)
                )))
            } else {
                trust
                    .snapshot()
                    .map_err(ReceiptStoreError::from)
                    .and_then(|trusted| {
                        let connection = receipt_pool_connection(pool, sink_qualification)?;
                        trust.require_current(&trusted)?;
                        support::audit_receipt_cost_projection(&connection, &trusted)?;
                        // Reseed always runs the FULL verification. This is the
                        // `chio receipt audit --repair`
                        // recovery path: it clears a poisoned head and must establish
                        // a genuinely CLEAN, fully-verified head, so it runs
                        // `seed_verified_head` (full claim-log validation +
                        // checkpoint-chain audit) regardless of the hot-path
                        // `incremental_verification` mode. Using the cheap
                        // `seed_head_snapshot` here would let `--repair` clear
                        // `last_error` and mark the head `Verified` while the on-disk
                        // log is still corrupt (repair theater). This is the recovery
                        // path, not per-append, so it is a recovery-path cost. NOTE
                        // the deliberate difference from the InstallSigner catch-up:
                        // that path DEFERS in
                        // `incremental_verification = false` because `seed_head_snapshot`
                        // leaves the head UNVALIDATED; reseed full-verifies, so it does
                        // not defer.
                        let checkpoint_resolver = checkpoint_keys.get();
                        let checkpoints =
                            CheckpointKeys::from_slot(checkpoint_resolver.as_deref(), &trusted);
                        let head = seed_verified_head(&connection, &trusted, &checkpoints)?;
                        trust.require_current(&trusted)?;
                        Ok::<_, ReceiptStoreError>(head)
                    })
            };
            let result = match outcome {
                Ok(head) => {
                    health.store_head_snapshot(&head);
                    if let Ok(mut last_error) = health.last_error.lock() {
                        *last_error = None;
                    }
                    // Clear the actor loop's stale flush error: a prior append
                    // poisoned the head and set
                    // `pending_flush_error`, but this reseed has just revalidated
                    // the DB and replaced the head. Without clearing it, a
                    // subsequent STANDALONE `flush_receipt_writes()` (no queued
                    // writes) would keep returning the stale append error even
                    // though the store recovered. Fail-closed is unaffected: a
                    // real later batch failure re-sets `pending_flush_error`.
                    *pending_flush_error = None;
                    health.set_head_poisoned(false);
                    *head_state = WriterHeadState::Verified(Box::new(head));
                    // Build owed checkpoints after a successful reseed. If the
                    // background signer was installed
                    // while the head was poisoned, its install-time catch-up
                    // was skipped, so a quiet store with >= max_batch
                    // uncheckpointed claim-log entries would stay uncheckpointed
                    // until some future write. Run the SAME bounded builder now.
                    // Unlike the InstallSigner catch-up (which gates on
                    // `incremental_verification` because its deferred seed is
                    // unvalidated), this is unconditional: the reseed just
                    // full-verified the head, so building over that range never
                    // checkpoints unaudited data. Bounded (O(b) per owed
                    // checkpoint), a recovery-path build (not per-append).
                    // No-op when no signer is present. Fail-closed:
                    // `build_due_checkpoints_and_record` records `last_error` on a
                    // build failure and never re-poisons the freshly verified head.
                    if let WriterHeadState::Verified(head) = head_state {
                        build_due_checkpoints_and_record(
                            pool,
                            head,
                            checkpoint_signer,
                            health,
                            rollback_anchor,
                            sink_qualification,
                            WriterCheckpointTrust {
                                trust,
                                keys: checkpoint_keys,
                            },
                        );
                    }
                    Ok(())
                }
                Err(error) => {
                    if let Ok(mut last_error) = health.last_error.lock() {
                        *last_error = Some(error.to_string());
                    }
                    health.set_head_poisoned(true);
                    *head_state = WriterHeadState::Poisoned(error.to_string());
                    Err(error)
                }
            };
            let _ = response.send(result);
        }
        ReceiptCommitCommand::RetentionRepair {
            trusted,
            archive_path,
            response,
        } => {
            // Retain ownership through archive I/O and full head revalidation.
            // Runs regardless of `head_state` (like ReseedHead): the whole
            // point of this command is to repair a store whose head is
            // already Poisoned by the drift the repair removes, so gating it
            // on `WriterHeadState::Verified` (the Write arm's guard) would
            // make it unusable on exactly the store it exists to fix.
            let outcome = trust
                .require_current(&trusted)
                .map_err(ReceiptStoreError::from)
                .and_then(|()| {
                    let mut connection = receipt_pool_connection(pool, sink_qualification)?;
                    trust.require_current(&trusted)?;
                    let checkpoint_resolver = checkpoint_keys.get();
                    let checkpoints =
                        CheckpointKeys::from_slot(checkpoint_resolver.as_deref(), &trusted);
                    evidence_retention::retention_repair_on_writer(
                        &mut connection,
                        &archive_path,
                        &health.clock,
                        &trusted,
                        &checkpoints,
                    )
                });
            if outcome.is_ok() {
                // Reseed the head so this same store instance is appendable
                // immediately, mirroring ReseedHead: the repair just removed
                // the drift that poisoned it (or was a no-op on an already
                // healthy store). A reseed failure here does not change the
                // repair's own outcome -- the archive rows are already
                // committed -- but it does update head_state/health so a
                // subsequent health check or write surfaces the real cause
                // instead of a stale poisoned message.
                let reseed = if health.critical_write_poisoned.load(Ordering::SeqCst) {
                    Err(ReceiptStoreError::Conflict(format!(
                        "{}; repair the critical receipt projection and reopen the receipt store",
                        critical_writer_error_message(health)
                    )))
                } else {
                    trust
                        .require_current(&trusted)
                        .map_err(ReceiptStoreError::from)
                        .and_then(|()| {
                            let connection = receipt_pool_connection(pool, sink_qualification)?;
                            trust.require_current(&trusted)?;
                            // Recovery must prove a clean head in both modes. The
                            // cheap snapshot defers integrity checks to an append.
                            support::audit_receipt_cost_projection(&connection, &trusted)?;
                            let checkpoint_resolver = checkpoint_keys.get();
                            let checkpoints = CheckpointKeys::from_slot(
                                checkpoint_resolver.as_deref(),
                                &trusted,
                            );
                            let head = seed_verified_head(&connection, &trusted, &checkpoints)?;
                            trust.require_current(&trusted)?;
                            Ok::<_, ReceiptStoreError>(head)
                        })
                };
                match reseed {
                    Ok(head) => {
                        health.store_head_snapshot(&head);
                        if let Ok(mut last_error) = health.last_error.lock() {
                            *last_error = None;
                        }
                        // Clear the actor loop's stale flush error, mirroring the
                        // ReseedHead recovery path: if an earlier append poisoned
                        // the head and set `pending_flush_error`, the repair has
                        // now reseeded a revalidated head, so a subsequent
                        // STANDALONE `flush_receipt_writes()` must not keep
                        // returning the pre-repair append error. Fail-closed is
                        // unaffected: a real later batch failure re-sets it.
                        *pending_flush_error = None;
                        health.set_head_poisoned(false);
                        *head_state = WriterHeadState::Verified(Box::new(head));
                    }
                    Err(error) => {
                        if let Ok(mut last_error) = health.last_error.lock() {
                            *last_error = Some(error.to_string());
                        }
                        health.set_head_poisoned(true);
                        *head_state = WriterHeadState::Poisoned(error.to_string());
                    }
                }
            }

            permit.finish(outcome.is_ok());
            let _ = response.send(outcome);
        }
        // Append/Flush are handled by the main loop; reaching here is
        // impossible by construction but must stay fail-safe.
        ReceiptCommitCommand::Append(request) => {
            let _ = request
                .response
                .send(Err(receipt_actor_unavailable_error()));
        }
        ReceiptCommitCommand::AppendWithTimeout {
            request,
            mut completion,
        } => {
            completion.complete();
            let _ = request
                .response
                .send(Err(receipt_actor_unavailable_error()));
        }
        ReceiptCommitCommand::Flush(response) => {
            let _ = response.send(Err(receipt_actor_unavailable_error()));
        }
        #[cfg(test)]
        ReceiptCommitCommand::RestartSupervisor => return Some(SupervisedOutcome::Restart),
    }
    None
}

/// Build every checkpoint the head owes and, on success, refresh the health
/// head snapshot; on failure, record the error without poisoning the head or
/// failing the append/write that triggered it (checkpoint construction never
/// blocks an already-durable commit). Returns the recorded
/// error (if any) so a flush-as-checkpoint-barrier caller can surface it to its
/// co-drained flush waiters; the durable append/write path ignores the return
/// and stays fail-closed via `last_error`.
/// Receipt trust and the checkpoint key slot a writer checkpoint build reads.
#[derive(Clone, Copy)]
struct WriterCheckpointTrust<'a> {
    trust: &'a ReceiptTrustSource,
    keys: &'a CheckpointKeySlot,
}

fn build_due_checkpoints_and_record(
    pool: &Pool<SqliteConnectionManager>,
    head: &mut VerifiedHead,
    checkpoint_signer: &Option<BackgroundCheckpointSigner>,
    health: &ReceiptCommitWriterHealth,
    rollback_anchor: Option<&chio_rollback_anchor::RollbackGenerationAnchor>,
    sink_qualification: Option<&ReceiptSinkQualification>,
    checkpoint_trust: WriterCheckpointTrust<'_>,
) -> Option<ReceiptStoreError> {
    let signer = checkpoint_signer.as_ref()?;
    // Panic isolation: a panic mid-build
    // (Merkle build, ML-DSA sign, serde) must not kill the writer thread.
    // A committed or peer-adopted checkpoint can advance the verified head
    // before a later panic drops its frontier. Record `last_error` and rebuild.
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        build_due_checkpoints(
            pool,
            head,
            signer,
            rollback_anchor,
            sink_qualification,
            &health.clock,
            checkpoint_trust,
        )
    }))
    .unwrap_or_else(|payload| Err(receipt_writer_job_panic_error(&payload)));
    match result {
        Ok(advanced) => {
            health.store_head_snapshot(head);
            // Clear a stale background error only after this attempt advances
            // the verified head, whether through our commit or peer-winner
            // adoption. An idle refresh must not mask a current error.
            if advanced {
                if let Ok(mut last_error) = health.last_error.lock() {
                    *last_error = None;
                }
            }
            None
        }
        Err(error) => {
            if let Ok(mut last_error) = health.last_error.lock() {
                *last_error = Some(error.to_string());
            }
            Some(error)
        }
    }
}

fn build_due_checkpoints(
    pool: &Pool<SqliteConnectionManager>,
    head: &mut VerifiedHead,
    signer: &BackgroundCheckpointSigner,
    rollback_anchor: Option<&chio_rollback_anchor::RollbackGenerationAnchor>,
    sink_qualification: Option<&ReceiptSinkQualification>,
    clock: &crate::store_clock::StoreClock,
    checkpoint_trust: WriterCheckpointTrust<'_>,
) -> Result<bool, ReceiptStoreError> {
    let WriterCheckpointTrust {
        trust,
        keys: checkpoint_keys,
    } = checkpoint_trust;
    if signer.max_batch == 0 {
        return Ok(false); // ADR-0008: batch_size 0 disables checkpointing
    }
    let trusted = trust.snapshot()?;
    let checkpoint_resolver = checkpoint_keys.get();
    let checkpoints = CheckpointKeys::from_slot(checkpoint_resolver.as_deref(), &trusted);
    checkpoints.require_configured()?;
    let mut connection = receipt_pool_connection(pool, sink_qualification)?;
    trust.require_current(&trusted)?;
    let checkpoint_seq_before_refresh = head.checkpoint_seq();
    // Shared-file freshness: on a shared receipt DB
    // another writer can commit a checkpoint AFTER this actor's append
    // pre-check but BEFORE its batch tx. `append_receipt_batch` then adopts that
    // writer's claim-log rows via the baseline delta yet leaves
    // `head.latest_checkpoint` stale, so building from the stale position would
    // try to rebuild an already-committed checkpoint and fail with "already
    // exists with different content" (the clock-skew case the idempotent-
    // identical guard does not cover). Refresh the head against the latest
    // persisted checkpoint first so that checkpoint is ADOPTED, not rebuilt.
    // This is an O(1) latest-row read + digest adopt (plus bounded catch-up),
    // NOT a full chain verify, so the incremental hot path stays flat per
    // append.
    verify_head_against_latest_checkpoint(&connection, head, &trusted, &checkpoints)?;
    let refreshed = head.checkpoint_seq() > checkpoint_seq_before_refresh;
    maybe_build_checkpoint(
        &mut connection,
        head,
        signer,
        rollback_anchor,
        clock,
        trust,
        ReceiptVerifyKeys {
            trusted: &trusted,
            checkpoints: &checkpoints,
        },
    )
    .map(|advanced| refreshed || advanced)
}

/// Build every checkpoint the head owes: count-based ADR-0008 trigger, range
/// derived from the cached head (NOT next_checkpoint_range_for_connection,
/// which runs a full chain verify). Cost per checkpoint is O(b) over the batch
/// plus O(log n) over the cached chain frontier; the frontier is rebuilt from
/// the database only on a cache miss (first issuance after seed or resync).
/// Returns true when this builder commits or boundedly adopts a checkpoint.
fn maybe_build_checkpoint(
    connection: &mut SqliteStoreConnection,
    head: &mut VerifiedHead,
    signer: &BackgroundCheckpointSigner,
    rollback_anchor: Option<&chio_rollback_anchor::RollbackGenerationAnchor>,
    clock: &crate::store_clock::StoreClock,
    trust: &ReceiptTrustSource,
    keys: ReceiptVerifyKeys<'_>,
) -> Result<bool, ReceiptStoreError> {
    let ReceiptVerifyKeys {
        trusted,
        checkpoints,
    } = keys;
    if signer.max_batch == 0 {
        return Ok(false);
    }
    // A fully archived live prefix has max_seq zero below its retained checkpoint.
    // That represents no pending entries, so this range length intentionally clamps.
    if head
        .claim_log_max_seq
        .saturating_sub(head.checkpointed_entry_seq())
        < signer.max_batch
    {
        return Ok(false);
    }
    // Chain leaves for every persisted checkpoint, extended in-loop as new
    // checkpoints commit; the cached head and the persisted chain must agree
    // on length before any of them are committed to a new chain_root.
    // O(n) exactly once per head, then extended in place. A cache miss runs the
    // full semantic chain audit before reusing its returned frontier. The
    // frontier still reproduces the predecessor's signed chain_root inside the
    // builder, so caching it does not weaken the check it replaces.
    trust.require_current(trusted)?;
    let cached = head
        .chain_frontier
        .as_ref()
        .filter(|frontier| frontier.leaf_count() == head.checkpoint_seq())
        .cloned();
    let mut advanced = false;
    let mut chain_frontier = match cached {
        Some(frontier) => frontier,
        None => {
            let (frontier, cache_advanced) = build_checkpoint_after_frontier_cache_miss(
                connection,
                head,
                signer,
                clock,
                trusted,
                checkpoints,
            )?;
            advanced = cache_advanced;
            frontier
        }
    };
    if chain_frontier.leaf_count() != head.checkpoint_seq() {
        return Err(ReceiptStoreError::Conflict(format!(
            "persisted chain covers {} checkpoints but the head is at {}",
            chain_frontier.leaf_count(),
            head.checkpoint_seq()
        )));
    }
    // The same empty-live-prefix bound applies after a checkpoint is adopted.
    while head
        .claim_log_max_seq
        .saturating_sub(head.checkpointed_entry_seq())
        >= signer.max_batch
    {
        trust.require_current(trusted)?;
        let start_seq = head
            .checkpointed_entry_seq()
            .checked_add(1)
            .ok_or_else(|| {
                ReceiptStoreError::Conflict("checkpoint start sequence exhausted".to_owned())
            })?;
        let end_seq = start_seq.checked_add(signer.max_batch - 1).ok_or_else(|| {
            ReceiptStoreError::Conflict("checkpoint end sequence exhausted".to_owned())
        })?;
        ensure_claim_log_range_contiguous(connection, start_seq, end_seq, "checkpoint range")?;
        let receipt_bytes =
            load_claim_tree_canonical_bytes_range(connection, start_seq, end_seq, trusted)?
                .into_iter()
                .map(|(_, bytes)| bytes)
                .collect::<Vec<_>>();
        let checkpoint_seq = head
            .checkpoint_seq()
            .checked_add(1)
            .ok_or_else(|| ReceiptStoreError::Conflict("checkpoint_seq overflow".to_string()))?;
        // O(b) Merkle build over the batch, plus O(log n) over the chain
        // frontier; the predecessor digest comes from the cached head.
        let predecessor = head
            .latest_checkpoint
            .as_ref()
            .map(|checkpoint| verify_trusted_checkpoint(checkpoint, checkpoints))
            .transpose()?;
        let checkpoint_signer =
            chio_kernel_core::evidence_verify::CheckpointSigner::new(&signer.signer)
                .map_err(checkpoint_error_to_receipt_store)?;
        trust.require_current(trusted)?;
        let checkpoint =
            chio_kernel_core::evidence_verify::build_checkpoint_with_chain_frontier_at(
                checkpoint_seq,
                start_seq,
                end_seq,
                &receipt_bytes,
                chio_kernel_core::evidence_verify::CheckpointSigningContext {
                    signer: checkpoint_signer,
                    issued_at: clock.unix_millis()?,
                },
                predecessor.as_ref(),
                &chain_frontier,
            )
            .map_err(checkpoint_error_to_receipt_store)?;
        #[cfg(test)]
        if test_hooks::panic_during_checkpoint_build(signer.max_batch) {
            panic!("injected test panic during background checkpoint build");
        }
        #[cfg(test)]
        if test_hooks::fail_checkpoint_build(signer.max_batch) {
            return Err(ReceiptStoreError::Conflict(
                "injected test checkpoint build failure".to_string(),
            ));
        }
        // The insert returns the checkpoint now persisted at this seq: either
        // the one we just built, or a concurrently committed winner (clock-skew
        // sibling) it validated and adopted. Catch the cached head up to THAT
        // checkpoint so a later verify_head_against_latest_checkpoint does not
        // see our discarded byte-different build diverge from the persisted row.
        trust.require_current(trusted)?;
        let (adopted, adopted_frontier) = insert_background_checkpoint_guarded(
            connection,
            head.latest_checkpoint.as_ref(),
            &chain_frontier,
            &checkpoint,
            rollback_anchor,
            trusted,
            checkpoints,
        )?;
        chain_frontier = adopted_frontier;
        head.latest_checkpoint = Some(adopted);
        advanced = true;
    }
    head.chain_frontier = Some(chain_frontier);
    Ok(advanced)
}

/// Head-resync rule: one indexed delta aggregate plus one
/// latest-checkpoint row read after every Write closure.
fn resync_head_after_write(
    connection: &Connection,
    head: &mut VerifiedHead,
    trusted: &Arc<TrustedKernelKeys>,
    checkpoints: &CheckpointKeys<'_>,
) -> Result<(), ReceiptStoreError> {
    let pre_resync_max = head.claim_log_max_seq;
    let (delta_count, post_max) = claim_log_delta_count_and_max_seq(connection, pre_resync_max)?;
    // Validate the ADOPTED resync delta before advancing the head. A Write
    // closure can commit claim_receipt_log_entries rows
    // past this actor's head (another shared-DB writer, or a receipt-appending
    // Write job), and this resync absorbs them via COUNT/MAX. Without
    // validating them, an orphan/divergent row would be trusted and later
    // appends would skip it as already-verified, so a background checkpoint
    // could cover an unaudited entry. Re-validate JUST the
    // (pre_resync_max, post_max] delta against the source receipt tables
    // (O(delta)); the full-log validator is NOT called. Single-writer common
    // case: no other writer, empty delta, no-op. Fail-closed: an
    // orphan/divergent delta returns the error, which the Write arm turns into
    // a poisoned head.
    if delta_count > 0 {
        validate_adopted_claim_log_delta(
            connection,
            pre_resync_max,
            post_max,
            trusted,
            checkpoints,
        )?;
    }
    head.claim_log_count = checked_claim_count(head.claim_log_count, &[delta_count])?;
    head.claim_log_max_seq = post_max;
    verify_head_against_latest_checkpoint(connection, head, trusted, checkpoints)
}

fn commit_receipt_batch_with_completions(
    pool: &Pool<SqliteConnectionManager>,
    head_state: &mut WriterHeadState,
    qualification: ReceiptWriterQualification<'_>,
    requests: Vec<ReceiptCommitRequest>,
    health: &ReceiptCommitWriterHealth,
    mut completions: Vec<WriterCommandCompletion>,
    mut permits: Vec<WriterCommandPermit>,
) -> Option<ReceiptStoreError> {
    let batch_outcome = match head_state {
        WriterHeadState::Verified(head) => {
            match health
                .clock
                .unix_millis()
                .map_err(ReceiptStoreError::from)
                .and_then(|_| append_receipt_batch(pool, head, qualification, &requests))
            {
                Ok(results) => {
                    health.store_head_snapshot(head);
                    Ok(results)
                }
                Err(error) => Err(error),
            }
        }
        WriterHeadState::Poisoned(message) => Ok(receipt_batch_error_results(
            requests.len(),
            poisoned_head_error(message),
        )),
    };
    let results = match batch_outcome {
        Ok(results) => results,
        Err(error) => {
            // A store-wide append fault (a failed checkpoint or predecessor
            // verification, a transaction that will not open, a disk-full commit)
            // rejects every receipt in this batch and will reject every future
            // append until an operator reseeds. Poison the head so the
            // pre-dispatch gate fails closed rather than letting tools run against
            // a store that can no longer persist their receipts.
            let message = error.to_string();
            let results = receipt_batch_error_results(requests.len(), error);
            health.set_head_poisoned(true);
            *head_state = WriterHeadState::Poisoned(message);
            results
        }
    };
    let flush_error = results
        .iter()
        .find_map(|result| result.as_ref().err().map(receipt_store_error_snapshot));
    for (permit, result) in permits.iter_mut().zip(&results) {
        permit.finish(result.is_ok());
    }
    for completion in &mut completions {
        completion.complete();
    }
    if let Some(error) = &flush_error {
        if let Ok(mut last_error) = health.last_error.lock() {
            *last_error = Some(error.to_string());
        }
    } else {
        health.clear_timeout_error_if_drained();
    }
    // APPEND durability responses fan out here (ADR-0013): a durable append
    // response is never delayed by checkpoint construction. The co-drained
    // Flush waiters are released by the caller AFTER the checkpoint build, so a
    // flush is a genuine checkpoint barrier.
    for (request, result) in requests.into_iter().zip(results) {
        let _ = request.response.send(result);
    }
    flush_error
}

#[cfg(test)]
fn current_unix_ms() -> Result<u64, chio_security_types::clock::ClockError> {
    chio_security_types::clock::Clock::unix_millis(&chio_security_types::clock::SystemClock)
        .map(|value| value.get())
}

/// Classify commit-writer liveness from a counter snapshot. Kept pure so the
/// wedged / saturated / dead transitions are unit-testable without a live actor.
///
/// - `Dead`: the actor channel has disconnected (its last error reports the
///   writer unavailable). Nothing can drain, so admission must stop.
/// - `Wedged`: work is still queued or running (`inflight > 0`, or more appends
///   were accepted than have completed) and no progress has been made within
///   `stall_threshold_ms`. The stall clock is anchored to the more recent of the
///   last commit and the start of the current backlog, so a writer that wedges
///   before its first commit is caught, while a writer resuming after an idle
///   period (an old last commit but freshly enqueued work) is measured from that
///   fresh work rather than judged wedged the instant it accepts. A timed-out
///   command is tracked separately until that exact command drains, so a
///   timeout closes liveness immediately without corrupting terminal counters.
/// - `Saturated`: the commit channel is full right now (`queue_depth` has
///   reached the channel capacity), so the next send would be rejected. This
///   reads `queue_depth` rather than `inflight` so a drained but still-committing
///   batch, whose slots are already free, does not read as a full channel and
///   deny admission when the next append would in fact be accepted. Deny
///   admission rather than run a side effect whose receipt cannot be enqueued.
/// - `Healthy`: none of the above.
fn classify_writer_liveness(
    counters: &ReceiptWriterCounters,
    stall_threshold_ms: u64,
    channel_capacity: u64,
    backlog_started_unix_ms: Option<u64>,
    now_unix_ms: u64,
) -> chio_kernel::ReceiptWriterLiveness {
    use chio_kernel::ReceiptWriterLiveness as Liveness;
    if counters
        .last_error
        .as_deref()
        .is_some_and(|error| error.contains("unavailable"))
    {
        return Liveness::Dead;
    }
    if counters.timed_out_inflight > 0 {
        return Liveness::Wedged;
    }
    let Some(completed) = counters.committed_total.checked_add(counters.failed_total) else {
        return Liveness::Dead;
    };
    let backlogged = counters.inflight > 0 || counters.accepted_total > completed;
    // Anchor to the more recent of the last commit and the current backlog
    // start. Using the last commit alone marks a writer wedged after any idle
    // period (its last commit is naturally old); using the backlog start alone
    // would ignore progress a busy writer is still making.
    let progress_reference = counters
        .last_commit_unix_ms
        .into_iter()
        .chain(backlog_started_unix_ms)
        .max();
    let stalled = match progress_reference {
        Some(reference) => now_unix_ms
            .checked_sub(reference)
            .is_none_or(|elapsed| elapsed >= stall_threshold_ms),
        None => false,
    };
    if backlogged && stalled {
        return Liveness::Wedged;
    }
    if counters.queue_depth >= channel_capacity {
        return Liveness::Saturated;
    }
    Liveness::Healthy
}

/// Fold the writer-liveness verdict into the store's top-level health boolean.
/// A wedged, saturated, or dead writer makes the store unhealthy even when the
/// checkpoint chain is intact and no error has been recorded yet: the
/// pre-dispatch gate is already denying tool calls against that writer, so a
/// health surface that stayed green would contradict it. `Healthy` and the
/// permissive `Unknown` (no async writer, or a read-only observer that cannot
/// see writer liveness) do not downgrade health.
fn receipt_store_healthy(
    checkpoint_healthy: bool,
    writer_last_error: Option<&str>,
    writer_liveness: chio_kernel::ReceiptWriterLiveness,
) -> bool {
    use chio_kernel::ReceiptWriterLiveness as Liveness;
    checkpoint_healthy
        && writer_last_error.is_none()
        && !matches!(
            writer_liveness,
            Liveness::Wedged | Liveness::Saturated | Liveness::Dead
        )
}

/// Background checkpoint signer, installed once by the kernel after `open`
/// and before serving. `max_batch = 0` disables
/// checkpointing (ADR-0008 semantics).
#[derive(Clone)]
pub struct BackgroundCheckpointSigner {
    /// Bound to the `Checkpoint` role; any other role is refused at install
    /// and at every build.
    pub signer: Arc<chio_core::crypto::RoleSigner>,
    pub max_batch: u64,
}

/// Last verified position of the receipt chain. Owned exclusively by the
/// commit-actor thread; never shared, never locked.
#[derive(Clone, Debug, Default)]
pub(crate) struct VerifiedHead {
    // Never carry an authenticated frontier across operator publications.
    verified_under: std::sync::Weak<TrustedKernelKeys>,
    /// The newest checkpoint the actor has verified, already parsed and
    /// signature-checked once. `None` before the first checkpoint.
    latest_checkpoint: Option<KernelCheckpoint>,
    /// Frontier of the checkpoint-chain tree as of `latest_checkpoint`, kept
    /// so issuing a checkpoint costs O(log n) hashes instead of rehashing the
    /// whole chain. `None` means "not known here": catch-up or issuance rebuilds
    /// it from the persisted chain once and caches it again. Every path that
    /// moves `latest_checkpoint` without extending this must clear it.
    chain_frontier: Option<CheckpointChainFrontier>,
    /// Row count of `claim_receipt_log_entries` as last verified.
    claim_log_count: u64,
    /// MAX(entry_seq) of `claim_receipt_log_entries` as last verified.
    claim_log_max_seq: u64,
}

impl VerifiedHead {
    pub(crate) fn checkpoint_seq(&self) -> u64 {
        self.latest_checkpoint
            .as_ref()
            .map_or(0, |checkpoint| checkpoint.body.checkpoint_seq)
    }

    pub(crate) fn checkpointed_entry_seq(&self) -> u64 {
        self.latest_checkpoint
            .as_ref()
            .map_or(0, |checkpoint| checkpoint.body.batch_end_seq)
    }
}

/// Writer-actor head snapshot exposed to `flush_report` and diagnostics.
/// Only the actor publishes these values.
#[derive(Clone, Default)]
pub(crate) struct WriterHeadSnapshot {
    verified_under: std::sync::Weak<TrustedKernelKeys>,
    pub(crate) checkpoint_seq: u64,
    pub(crate) checkpointed_entry_seq: u64,
}

/// Insert one receipt (and, when requested, its lineage statement) within the
/// caller's transaction, returning the claim-log `entry_seq`. Split out of
/// `append_receipt_batch` so each record can run inside its own SAVEPOINT: a
/// per-receipt failure is returned as this record's `Err`
/// instead of aborting the whole coalesced batch. Receipt + lineage stay one
/// unit - a lineage failure returns `Err`, and the caller's savepoint rollback
/// undoes the receipt too, so no receipt-without-lineage state is possible.
fn append_single_receipt_record(
    tx: &rusqlite::Transaction<'_>,
    request: &ReceiptCommitRequest,
) -> Result<u64, ReceiptStoreError> {
    let seq = append_chio_receipt_tx(tx, &request.receipt, &request.raw_json, &request.trusted)?;
    if request.ensure_lineage {
        #[cfg(test)]
        if test_hooks::fail_between_receipt_and_lineage() {
            return Err(ReceiptStoreError::Conflict(
                "injected failure between receipt insert and lineage insert".to_string(),
            ));
        }
        ensure_receipt_lineage_statement_for_receipt_id_tx(
            tx,
            &request.receipt.id,
            &request.trusted,
        )?;
    }
    Ok(seq)
}

/// Append a coalesced group-commit batch.
///
/// `Err` is a STORE-WIDE fault that rejects the batch and poisons the head until
/// an operator reseeds. `Ok` carries one result per request; a malformed receipt
/// fails only its own savepoint and leaves the head intact.
fn append_receipt_batch(
    pool: &Pool<SqliteConnectionManager>,
    head: &mut VerifiedHead,
    qualification: ReceiptWriterQualification<'_>,
    requests: &[ReceiptCommitRequest],
) -> Result<Vec<Result<u64, ReceiptStoreError>>, ReceiptStoreError> {
    let ReceiptWriterQualification {
        trust,
        incremental_verification,
        rollback_anchor,
        sink_qualification,
        checkpoint_keys,
    } = qualification;
    let trusted = match writer_policy::batch_selection(
        trust,
        requests.iter().map(|request| &request.trusted),
    ) {
        Ok(Some(selected)) => selected,
        Ok(None) => return Ok(Vec::new()),
        // Reject the whole mixed or stale batch without poisoning a sound head.
        Err(error) => return Ok(receipt_batch_error_results(requests.len(), error)),
    };
    let checkpoint_resolver = checkpoint_keys.get();
    let checkpoints = CheckpointKeys::from_slot(checkpoint_resolver.as_deref(), trusted);
    let mut connection = receipt_pool_connection(pool, sink_qualification)?;
    if let Err(error) = trust.require_current(trusted) {
        return Ok(receipt_batch_error_results(requests.len(), error.into()));
    }
    ensure_checkpoint_transparency_guards(&connection)?;
    if incremental_verification {
        // O(1) predecessor check (+ bounded catch-up), not a chain rebuild.
        verify_head_against_latest_checkpoint(&connection, head, trusted, &checkpoints)?;
    } else {
        validate_claim_receipt_log_entries(&connection)?;
    }
    let tx = connection
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(ReceiptStoreError::Sqlite)?;
    if let Err(error) = trust.require_current(trusted) {
        return Ok(receipt_batch_error_results(requests.len(), error.into()));
    }
    let rollback_generation = rollback_anchor
        .map(|anchor| {
            let generation = load_receipt_rollback_generation(&tx)?;
            anchor.verify(generation).map_err(|error| {
                ReceiptStoreError::Conflict(format!("receipt rollback protection failed: {error}"))
            })?;
            Ok::<_, ReceiptStoreError>(generation)
        })
        .transpose()?;
    if !incremental_verification {
        verify_latest_checkpoint_integrity(&tx, trusted, &checkpoints)?;
    }
    // Baseline inside the IMMEDIATE tx: rows another store instance committed
    // since our last look are adopted as pre-existing, so the cross-check
    // below measures exactly what THIS batch inserted.
    let (pre_delta, baseline_max) = claim_log_delta_count_and_max_seq(&tx, head.claim_log_max_seq)?;
    // Validate the ADOPTED baseline delta before trusting it. Rows another
    // store instance committed since our last look
    // (head.claim_log_max_seq + 1 ..= baseline_max) are absorbed as
    // pre-existing baseline. A full per-append validation would reject an
    // out-of-band mismatched/orphan claim_receipt_log_entries row
    // in that range. Re-validate JUST that bounded delta against the source
    // receipt tables (O(delta)); the full-log validator is NOT called. In the
    // single-writer hot path the head is never stale, so pre_delta is 0 and
    // this is a no-op (zero added cost).
    if pre_delta > 0 {
        validate_adopted_claim_log_delta(
            &tx,
            head.claim_log_max_seq,
            baseline_max,
            trusted,
            &checkpoints,
        )?;
    }
    if let Err(error) = trust.require_current(trusted) {
        return Ok(receipt_batch_error_results(requests.len(), error.into()));
    }
    let mut results = Vec::with_capacity(requests.len());
    let mut database_mutated = false;
    for request in requests {
        #[cfg(test)]
        if test_hooks::panic_during_append_batch(&request.receipt.content_hash) {
            panic!("injected test panic during append batch");
        }
        // Per-record SAVEPOINT: a coalesced group-commit
        // batch mixes independent producers. A per-receipt failure (a conflicting
        // duplicate raw JSON, a lineage insert failure) must fail ONLY that
        // record, not every unrelated append in the group. A failed savepoint
        // rolls back only that record and its projection. Two extra SQL
        // statements per record: O(1) per record, O(b) per batch, never a
        // full-history scan, so the flat per-append cost holds.
        tx.execute_batch("SAVEPOINT chio_append_record")
            .map_err(ReceiptStoreError::Sqlite)?;
        let changes_before = tx.total_changes();
        match append_single_receipt_record(&tx, request) {
            Ok(seq) => {
                tx.execute_batch("RELEASE chio_append_record")
                    .map_err(ReceiptStoreError::Sqlite)?;
                database_mutated |= tx.total_changes() != changes_before;
                results.push(Ok(seq));
            }
            Err(error) => {
                // Fail THIS record closed and undo only its work, then keep going
                // for the others. A savepoint that will not unwind is a
                // transaction-integrity fault, so fail the whole batch closed in
                // that (unexpected) case.
                tx.execute_batch("ROLLBACK TO chio_append_record; RELEASE chio_append_record")
                    .map_err(ReceiptStoreError::Sqlite)?;
                results.push(Err(error));
            }
        }
    }
    // Idempotent duplicates return the existing entry_seq without adding a
    // projection row (append_chio_receipt_tx: ON CONFLICT(receipt_id) DO
    // NOTHING at receipt_store.rs:972, byte-identical duplicate branch at
    // :992-1011). Only entry_seqs beyond the baseline count as new rows, and
    // only DISTINCT ones: two byte-identical receipts landing in a single
    // group-commit batch (a concurrent duplicate append) both return the SAME
    // entry_seq from the idempotent branch while inserting exactly one
    // projection row. Deduplicating the new seqs keeps `inserted` equal to the
    // distinct row count so the cross-check below does not false-trigger the
    // projection-drift Conflict and roll back a valid idempotent batch.
    let inserted = crate::integer::count(
        results
            .iter()
            .filter_map(|result| result.as_ref().ok())
            .filter(|seq| **seq > baseline_max)
            .copied()
            .collect::<std::collections::BTreeSet<u64>>()
            .len(),
    );
    #[cfg(feature = "chaos-test-hooks")]
    chaos_test_hooks::pause_after_receipt_write_before_commit(database_mutated)?;
    // O(b) projection cross-check over the delta only: the claim-log
    // projection triggers (bootstrap/open.rs:676 tool, :711 child) must have
    // advanced the projection by exactly the rows this batch inserted.
    let (delta_count, post_max) = claim_log_delta_count_and_max_seq(&tx, baseline_max)?;
    if delta_count != inserted || post_max < baseline_max {
        return Err(ReceiptStoreError::Conflict(
            "claim receipt log projection drift on append; run `chio receipt audit`".to_string(),
        ));
    }
    // Validate the NEWLY-projected rows before advancing the head. The
    // count/MAX cross-check above only proves the projection
    // advanced by the right NUMBER of rows; `append_chio_receipt_tx` verifies
    // only the projected `receipt_id`/`raw_json`, so a tampered projection
    // trigger could emit one row per insert whose `timestamp`, `tool_name`, or
    // attribution columns diverge from the source receipt and still pass here.
    // A full per-append validation would reject that drift on the next
    // append; without validating it now the head advances and future
    // appends treat the bad row as already verified. Re-validate JUST the
    // (baseline_max, post_max] delta this batch projected with the same
    // full-field validator (O(delta): the batch inserts a bounded number of
    // rows, so the flat per-append cost holds and the full-log validator is
    // NEVER called). Gated on a non-empty delta (an all-idempotent
    // batch projects nothing, so this is a no-op). Fail-closed: a divergent row
    // returns the Conflict before `tx.commit()`, so the head never advances.
    if delta_count > 0 {
        validate_adopted_claim_log_delta(&tx, baseline_max, post_max, trusted, &checkpoints)?;
    }
    let next_claim_count = checked_claim_count(head.claim_log_count, &[pre_delta, delta_count])?;
    // A duplicate can still mutate lineage, so anchor every successful write.
    // Keep this exact enrollment through both commit and anchor finalization.
    // All policy reads and caller code must precede the hold.
    let enrollment = match trust.hold_current(trusted) {
        Ok(hold) => hold,
        Err(error) => return Ok(receipt_batch_error_results(requests.len(), error.into())),
    };
    match (rollback_anchor, rollback_generation, database_mutated) {
        (Some(anchor), Some(generation), true) => {
            let next = generation.checked_add(1).ok_or_else(|| {
                ReceiptStoreError::Conflict("receipt rollback generation overflowed".to_string())
            })?;
            let changed = tx.execute(
                "UPDATE chio_receipt_sink_generation SET store_generation = ?1 \
                 WHERE singleton = 1 AND store_generation = ?2",
                params![next.to_string(), generation.to_string()],
            )?;
            if changed != 1 {
                return Err(ReceiptStoreError::Conflict(
                    "receipt rollback generation compare-and-set failed".to_string(),
                ));
            }
            anchor
                .advance_while(generation, next, || {
                    tx.commit()
                        .map_err(|error| format!("SQLite commit failed: {error}"))
                })
                .map_err(|error| {
                    ReceiptStoreError::Conflict(format!(
                        "receipt rollback protection failed: {error}"
                    ))
                })?;
        }
        _ => tx.commit().map_err(ReceiptStoreError::Sqlite)?,
    }
    drop(enrollment);
    head.claim_log_count = next_claim_count;
    head.claim_log_max_seq = post_max.max(baseline_max);
    Ok(results)
}

fn receipt_batch_error_results(
    count: usize,
    error: ReceiptStoreError,
) -> Vec<Result<u64, ReceiptStoreError>> {
    let snapshot = receipt_store_error_snapshot(&error);
    let mut original = Some(error);
    (0..count)
        .map(|_| {
            Err(original
                .take()
                .unwrap_or_else(|| receipt_store_error_snapshot(&snapshot)))
        })
        .collect()
}

enum ReceiptWriterJobState {
    Failed,
    Committed,
    CommitFailed(ReceiptStoreError),
}

fn execute_anchored_receipt_write(
    connection: &mut Connection,
    head: &mut VerifiedHead,
    incremental_verification: bool,
    rollback_anchor: Option<&chio_rollback_anchor::RollbackGenerationAnchor>,
    job: WriterClosure,
    trust: &ReceiptTrustSource,
    keys: ReceiptVerifyKeys<'_>,
) -> (WriterResponder, ReceiptWriterJobState) {
    let ReceiptVerifyKeys {
        trusted,
        checkpoints,
    } = keys;
    let tx = match connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
        Ok(tx) => tx,
        Err(error) => {
            let (respond, _) = job.reject(ReceiptStoreError::Sqlite(error));
            return (respond, ReceiptWriterJobState::Failed);
        }
    };
    if let Err(error) = trust.require_current(trusted) {
        let (respond, _) = job.reject(error.into());
        return (respond, ReceiptWriterJobState::Failed);
    }
    let pre_check = if incremental_verification {
        verify_head_against_latest_checkpoint(&tx, head, trusted, checkpoints).and_then(|()| {
            validate_writer_adopted_claim_log_baseline(&tx, head, true, trusted, checkpoints)
        })
    } else {
        verify_latest_checkpoint_integrity(&tx, trusted, checkpoints)
            // The actor already owns an IMMEDIATE transaction. Validate in
            // that snapshot instead of trying to open a nested transaction.
            .and_then(|()| validate_claim_receipt_log_entries_in_transaction(&tx))
    };
    let generation = match pre_check.and_then(|()| {
        rollback_anchor
            .map(|anchor| {
                let generation = load_receipt_rollback_generation(&tx)?;
                anchor.verify(generation).map_err(|error| {
                    ReceiptStoreError::Conflict(format!(
                        "receipt rollback protection failed: {error}"
                    ))
                })?;
                Ok::<_, ReceiptStoreError>(generation)
            })
            .transpose()
    }) {
        Ok(generation) => generation,
        Err(error) => {
            let (respond, _) = job.reject(error);
            return (respond, ReceiptWriterJobState::Failed);
        }
    };
    if let Err(error) = trust.require_current(trusted) {
        let (respond, _) = job.reject(error.into());
        return (respond, ReceiptWriterJobState::Failed);
    }
    let (respond, succeeded) = match job {
        WriterClosure::Receipt(job) => job(Ok(&tx)),
        WriterClosure::Metadata(job) => job(Err(ReceiptStoreError::Conflict(
            "metadata writer job kind mismatch".to_string(),
        ))),
    };
    if !succeeded {
        return (respond, ReceiptWriterJobState::Failed);
    }
    // The job is finished. No caller code runs while we hold the publication
    // across the generation update, SQLite commit and anchor finalization.
    let enrollment = match trust.hold_current(trusted) {
        Ok(hold) => hold,
        Err(error) => return (respond, ReceiptWriterJobState::CommitFailed(error.into())),
    };
    let commit = match (rollback_anchor, generation) {
        (Some(anchor), Some(generation)) => {
            let next = match generation.checked_add(1) {
                Some(next) => next,
                None => {
                    return (
                        respond,
                        ReceiptWriterJobState::CommitFailed(ReceiptStoreError::Conflict(
                            "receipt rollback generation overflowed".to_string(),
                        )),
                    );
                }
            };
            match tx.execute(
                "UPDATE chio_receipt_sink_generation SET store_generation = ?1 \
                 WHERE singleton = 1 AND store_generation = ?2",
                params![next.to_string(), generation.to_string()],
            ) {
                Ok(1) => anchor
                    .advance_while(generation, next, || {
                        tx.commit()
                            .map_err(|error| format!("SQLite commit failed: {error}"))
                    })
                    .map_err(|error| {
                        ReceiptStoreError::Conflict(format!(
                            "receipt rollback protection failed: {error}"
                        ))
                    }),
                Ok(_) => Err(ReceiptStoreError::Conflict(
                    "receipt rollback generation compare-and-set failed".to_string(),
                )),
                Err(error) => Err(ReceiptStoreError::Sqlite(error)),
            }
        }
        _ => tx.commit().map_err(ReceiptStoreError::Sqlite),
    };
    drop(enrollment);
    match commit {
        Ok(()) => (respond, ReceiptWriterJobState::Committed),
        Err(error) => (respond, ReceiptWriterJobState::CommitFailed(error)),
    }
}

fn receipt_store_error_snapshot(error: &ReceiptStoreError) -> ReceiptStoreError {
    match error {
        ReceiptStoreError::Schema(error) => ReceiptStoreError::Schema(error.clone()),
        ReceiptStoreError::OutputWithheld => ReceiptStoreError::OutputWithheld,
        ReceiptStoreError::ReceiptTrust(error) => ReceiptStoreError::ReceiptTrust(error.clone()),
        ReceiptStoreError::Clock(error) => ReceiptStoreError::Clock(*error),
        ReceiptStoreError::UntrustedInput(error) => {
            ReceiptStoreError::UntrustedInput(Arc::clone(error))
        }
        ReceiptStoreError::ReadAuthorization(error) => {
            ReceiptStoreError::ReadAuthorization(error.clone())
        }
        ReceiptStoreError::Sqlite(error) => {
            ReceiptStoreError::Sqlite(rusqlite::Error::ToSqlConversionFailure(Box::new(
                std::io::Error::other(error.to_string()),
            )))
        }
        ReceiptStoreError::Pool(message) => ReceiptStoreError::Pool(message.clone()),
        ReceiptStoreError::Timeout {
            operation,
            timeout_ms,
        } => ReceiptStoreError::Timeout {
            operation: operation.clone(),
            timeout_ms: *timeout_ms,
        },
        ReceiptStoreError::Json(error) => ReceiptStoreError::Json(serde_json::Error::io(
            std::io::Error::other(error.to_string()),
        )),
        ReceiptStoreError::Io(error) => {
            ReceiptStoreError::Io(std::io::Error::new(error.kind(), error.to_string()))
        }
        ReceiptStoreError::CryptoDecode(message) => {
            ReceiptStoreError::CryptoDecode(message.clone())
        }
        ReceiptStoreError::Canonical(message) => ReceiptStoreError::Canonical(message.clone()),
        ReceiptStoreError::InvalidOutcome(message) => {
            ReceiptStoreError::InvalidOutcome(message.clone())
        }
        ReceiptStoreError::ReadBoundary(message) => {
            ReceiptStoreError::ReadBoundary(message.clone())
        }
        ReceiptStoreError::Conflict(message) => ReceiptStoreError::Conflict(message.clone()),
        ReceiptStoreError::NotFound(message) => ReceiptStoreError::NotFound(message.clone()),
        ReceiptStoreError::Unsupported(message) => ReceiptStoreError::Unsupported(message.clone()),
        ReceiptStoreError::Fenced => ReceiptStoreError::Fenced,
        ReceiptStoreError::StoreIdMissing => ReceiptStoreError::StoreIdMissing,
        ReceiptStoreError::StoreIdChanged => ReceiptStoreError::StoreIdChanged,
        ReceiptStoreError::CorruptOpeningRow(message) => {
            ReceiptStoreError::CorruptOpeningRow(message.clone())
        }
        ReceiptStoreError::ReceiptNotPublished(receipt_id) => {
            ReceiptStoreError::ReceiptNotPublished(receipt_id.clone())
        }
        ReceiptStoreError::OutcomeUnknown(message) => {
            ReceiptStoreError::OutcomeUnknown(message.clone())
        }
        ReceiptStoreError::RetentionArchiveIncomplete {
            table,
            live,
            archived,
        } => ReceiptStoreError::RetentionArchiveIncomplete {
            table,
            live: *live,
            archived: *archived,
        },
        ReceiptStoreError::RetentionWatermarkRegression { attempted, current } => {
            ReceiptStoreError::RetentionWatermarkRegression {
                attempted: *attempted,
                current: *current,
            }
        }
        ReceiptStoreError::RetentionTenantScopeUnsupported => {
            ReceiptStoreError::RetentionTenantScopeUnsupported
        }
        ReceiptStoreError::QuerySnapshot(error) => ReceiptStoreError::QuerySnapshot(error.clone()),
        ReceiptStoreError::WriterDead {
            restarts,
            last_error,
        } => ReceiptStoreError::WriterDead {
            restarts: *restarts,
            last_error: last_error.clone(),
        },
    }
}

/// Convert a caught panic payload into a typed, fail-closed error. Panic
/// payloads are almost always `&'static str` (a `panic!("literal")`) or
/// `String` (a formatted `panic!("{}", ..)`); anything else degrades to a
/// generic message rather than unwrapping (house rule: no unwrap/expect in
/// non-test code).
fn receipt_writer_job_panic_error(payload: &(dyn std::any::Any + Send)) -> ReceiptStoreError {
    let message = payload
        .downcast_ref::<&str>()
        .map(|message| (*message).to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "non-string panic payload".to_string());
    ReceiptStoreError::Canonical(format!("receipt writer job panicked: {message}"))
}

/// Panic isolation: `commit_receipt_batch`
/// runs on the single writer thread, so a panic anywhere inside it (append
/// transaction, lineage fold) must not kill that thread. By the time this
/// runs, `requests` has already been moved into the panicking call and dropped
/// during unwind, so the pre-cloned request response senders are the only way
/// left to answer every appender in the batch. The co-drained Flush waiters are
/// NOT moved into the panicking call: they survive
/// the unwind in the actor loop, which fans out the returned error to them
/// after this. This mirrors `receipt_batch_error_results`'s uniform fan-out and
/// the health bookkeeping `commit_receipt_batch` would otherwise have performed
/// itself.
fn fan_out_batch_panic_error(
    health: &ReceiptCommitWriterHealth,
    request_responses: Vec<mpsc::SyncSender<Result<u64, ReceiptStoreError>>>,
    error: ReceiptStoreError,
) -> ReceiptStoreError {
    if let Ok(mut last_error) = health.last_error.lock() {
        *last_error = Some(error.to_string());
    }
    for response in request_responses {
        let _ = response.send(Err(receipt_store_error_snapshot(&error)));
    }
    error
}

#[cfg(test)]
#[path = "receipt_store/test_hooks.rs"]
pub(crate) mod test_hooks;

#[path = "receipt_store/append.rs"]
mod append;
#[path = "receipt_store/bootstrap.rs"]
mod bootstrap;
use append::{append_chio_receipt_tx, append_chio_receipt_tx_with_insert_status};
pub use bootstrap::initialize_receipt_approval_database;
#[cfg(test)]
pub(crate) use bootstrap::initialize_test_receipt_database;
pub(crate) use bootstrap::{validate_receipt_catalog, validate_receipt_database};
mod chaos_test_hooks;
#[path = "receipt_store/openings.rs"]
pub(crate) mod openings;
#[path = "receipt_store/query_snapshot_access.rs"]
mod query_snapshot_access;
#[path = "receipt_store/retained_read.rs"]
pub(crate) mod retained_read;
#[path = "receipt_store/session_certificate_read.rs"]
mod session_certificate_read;
pub use session_certificate_read::{
    collect_retained_session_receipts_read_only, RetainedSessionReceipt, RetainedSessionReceipts,
    RetainedSessionSnapshotCoverage, SessionReadTrust,
};

#[path = "receipt_store/evidence_retention.rs"]
mod evidence_retention;
#[path = "receipt_store/liability_claims.rs"]
mod liability_claims;
#[path = "receipt_store/liability_market.rs"]
mod liability_market;
#[path = "receipt_store/reports.rs"]
mod reports;
#[path = "receipt_store/support.rs"]
pub(crate) mod support;
#[cfg(test)]
#[path = "receipt_store/tests.rs"]
mod tests;
#[path = "receipt_store/underwriting_credit.rs"]
mod underwriting_credit;
#[cfg(test)]
#[path = "receipt_store/writer_liveness_classifier_tests.rs"]
mod writer_liveness_classifier_tests;

use support::*;
pub(crate) use support::{
    decode_indexed_chio_receipt, decode_verified_child_receipt, decode_verified_chio_receipt,
    sqlite_u64,
};

impl SqliteReceiptStore {
    /// Reader-pool connection. READS ONLY: every write transaction must go
    /// through `writer_handle().run_write` (single-writer discipline). The
    /// reader pool is asserted read-only by
    /// `reader_pool_never_begins_a_write_transaction` in tests.
    pub(crate) fn connection(&self) -> Result<SqliteStoreConnection, ReceiptStoreError> {
        if let Some(qualification) = self.receipt_sink_qualification.as_deref() {
            qualification.validate_filesystem_identity()?;
        }
        let connection =
            receipt_pool_connection(&self.pool, self.receipt_sink_qualification.as_deref())?;
        if let Some(anchor) = self.rollback_anchor.as_deref() {
            anchor
                .verify_while(|| {
                    load_receipt_rollback_generation(&connection).map_err(|error| error.to_string())
                })
                .map_err(|error| {
                    ReceiptStoreError::Conflict(format!(
                        "receipt rollback protection failed: {error}"
                    ))
                })?;
        }
        Ok(connection)
    }

    #[cfg(test)]
    pub(crate) fn reader_connection_for_test(
        &self,
    ) -> Result<SqliteStoreConnection, ReceiptStoreError> {
        self.connection()
    }

    pub(crate) fn writer_handle(&self) -> WriterHandle {
        self.writer_with(enrollment::Selection::Live(self.receipt_trust.clone()))
    }

    fn writer_with(&self, enrollment: enrollment::Selection) -> WriterHandle {
        WriterHandle {
            enrollment,
            sender: self.receipt_commit_actor.sender.clone(),
            health: Arc::clone(&self.receipt_commit_actor.health),
            worker: Arc::clone(&self.receipt_commit_actor.worker),
            settlement_store_binding: self.settlement_store_binding,
        }
    }

    /// Highest tool-receipt replication seq, or 0 on an empty store. Single
    /// indexed MAX read; does not materialize the store.
    pub fn max_tool_receipt_seq(&self) -> Result<u64, ReceiptStoreError> {
        let connection = self.connection()?;
        let seq: i64 = connection.query_row(
            "SELECT COALESCE(MAX(seq), 0) FROM chio_tool_receipts",
            [],
            |row| row.get(0),
        )?;
        Ok(u64::try_from(seq.max(0)).unwrap_or_default())
    }

    /// Highest child-receipt replication seq, or 0 on an empty store.
    pub fn max_child_receipt_seq(&self) -> Result<u64, ReceiptStoreError> {
        let connection = self.connection()?;
        let seq: i64 = connection.query_row(
            "SELECT COALESCE(MAX(seq), 0) FROM chio_child_receipts",
            [],
            |row| row.get(0),
        )?;
        Ok(u64::try_from(seq.max(0)).unwrap_or_default())
    }

    /// Read-only after open (staged-rollout flag).
    #[must_use]
    pub fn incremental_verification_enabled(&self) -> bool {
        self.incremental_verification
    }

    pub(crate) fn writer_head_snapshot(&self) -> WriterHeadSnapshot {
        self.receipt_commit_actor
            .health
            .published_head
            .lock()
            .map(|snapshot| snapshot.clone())
            .unwrap_or_default()
    }

    pub fn append_chio_receipt_canonical(
        &self,
        canonical: Arc<CanonicalBytes>,
    ) -> Result<(), ReceiptStoreError> {
        self.append_chio_receipt_canonical_returning_seq(canonical)
            .map(|_| ())
    }

    pub fn append_chio_receipt_canonical_bytes(
        &self,
        canonical: Arc<CanonicalBytes>,
    ) -> Result<(), ReceiptStoreError> {
        self.append_chio_receipt_canonical(canonical)
    }

    pub fn append_chio_receipt_canonical_returning_seq(
        &self,
        canonical: Arc<CanonicalBytes>,
    ) -> Result<u64, ReceiptStoreError> {
        let receipt = decode_canonical_chio_receipt(canonical.as_ref())?;
        let raw_json = canonical_receipt_json(canonical.as_ref())?;
        self.append_verified_chio_receipt_record(&receipt, raw_json, false)
    }

    pub fn append_chio_receipt_canonical_bytes_returning_seq(
        &self,
        canonical: Arc<CanonicalBytes>,
    ) -> Result<u64, ReceiptStoreError> {
        self.append_chio_receipt_canonical_returning_seq(canonical)
    }

    fn append_verified_chio_receipt_record(
        &self,
        receipt: &ChioReceipt,
        raw_json: &str,
        ensure_lineage: bool,
    ) -> Result<u64, ReceiptStoreError> {
        let trusted = self.trusted_kernel_keys()?;
        self.append_receipt_under(receipt, raw_json, ensure_lineage, trusted)
    }

    fn append_receipt_under(
        &self,
        receipt: &ChioReceipt,
        raw_json: &str,
        ensure_lineage: bool,
        trusted: Arc<TrustedKernelKeys>,
    ) -> Result<u64, ReceiptStoreError> {
        self.require_current_receipt_trust(&trusted)?;
        ensure_chio_receipt_verified(receipt, &trusted)?;
        sqlite_i64(receipt.timestamp, "receipt timestamp")?;
        self.receipt_commit_actor.append(
            receipt.clone(),
            raw_json.to_string(),
            ensure_lineage,
            trusted,
        )
    }

    fn append_verified_chio_receipt_record_with_timeout(
        &self,
        receipt: &ChioReceipt,
        raw_json: &str,
        ensure_lineage: bool,
        timeout: Duration,
    ) -> Result<u64, ReceiptStoreError> {
        let trusted = self.trusted_kernel_keys()?;
        ensure_chio_receipt_verified(receipt, &trusted)?;
        sqlite_i64(receipt.timestamp, "receipt timestamp")?;
        self.receipt_commit_actor.append_with_timeout(
            receipt.clone(),
            raw_json.to_string(),
            ensure_lineage,
            timeout,
            trusted,
        )
    }

    /// Best-effort writer liveness derived from the commit-actor counters,
    /// assessed against the operator-configured `stall_threshold`. See
    /// [`classify_writer_liveness`] for the transition rules.
    pub fn writer_liveness(&self, stall_threshold: Duration) -> chio_kernel::ReceiptWriterLiveness {
        let Ok(now) = self.clock.unix_millis().map(|time| time.get()) else {
            return chio_kernel::ReceiptWriterLiveness::Wedged;
        };
        let Ok(threshold) = u64::try_from(stall_threshold.as_millis()) else {
            return chio_kernel::ReceiptWriterLiveness::Wedged;
        };
        classify_writer_liveness(
            &self.receipt_commit_actor.writer_counters(),
            threshold,
            crate::integer::count(RECEIPT_COMMIT_ACTOR_CHANNEL_CAPACITY),
            self.receipt_commit_actor.backlog_started_unix_ms(),
            now,
        )
    }

    pub fn append_chio_receipt_consuming_authorization(
        &self,
        receipt: &ChioReceipt,
        consumption: &AuthorizationReceiptConsumption,
    ) -> Result<(), ReceiptStoreError> {
        let trusted = self.trusted_kernel_keys()?;
        ensure_chio_receipt_verified(receipt, &trusted)?;
        if receipt.id != consumption.consumer_receipt_id {
            return Err(ReceiptStoreError::Conflict(
                "authorization consumption consumer receipt id does not match appended receipt"
                    .to_string(),
            ));
        }
        if receipt.tenant_id.as_deref() != consumption.tenant_id.as_deref() {
            return Err(ReceiptStoreError::Conflict(
                "authorization consumption tenant id does not match appended receipt".to_string(),
            ));
        }
        sqlite_i64(receipt.timestamp, "receipt timestamp")?;
        let raw_json = canonical_json_bytes(receipt)
            .map_err(|error| ReceiptStoreError::Canonical(error.to_string()))?;
        let raw_json = std::str::from_utf8(raw_json.as_slice()).map_err(|error| {
            ReceiptStoreError::Canonical(format!("canonical receipt bytes are not UTF-8: {error}"))
        })?;
        let raw_json = raw_json.to_string();
        let receipt = receipt.clone();
        let consumption = consumption.clone();
        self.writer_handle_with_trust(&trusted)
            .run_write_receipt(move |connection| {
                ensure_checkpoint_transparency_guards(connection)?;
                consume_authorization_receipt_tx(connection, &consumption)?;
                append_chio_receipt_tx(connection, &receipt, &raw_json, &trusted)?;
                ensure_receipt_lineage_statement_for_receipt_id_tx(
                    connection,
                    &receipt.id,
                    &trusted,
                )?;
                Ok(())
            })
    }

    pub fn flush_receipt_writes(&self) -> Result<ReceiptFlushReport, ReceiptStoreError> {
        let trusted = self.trusted_kernel_keys()?;
        self.receipt_commit_actor.flush()?;
        let wal_checkpoint = Some(self.wal_checkpoint_passive()?);
        self.flush_report(wal_checkpoint, &trusted)
    }

    /// Recover a store whose claim-log projection rows survived a source-row
    /// delete. Fail-closed: only removes claim-log `extra` rows (absent from
    /// both source tables) that are (a) present in the named archive and (b) at
    /// or below the smallest checkpoint batch_end_seq that covers them, so the
    /// uncheckpointed suffix is never touched. Returns the number of rows
    /// removed.
    ///
    /// Dispatched as its own writer-actor command (`RetentionRepair`), not
    /// `writer_handle().run_write`: a `Write` job is rejected outright while
    /// the head is `Poisoned` (see `handle_non_append_command`'s `Write`
    /// arm), which is exactly the state a bricked store's writer actor is in
    /// on open, so `run_write` can never reach the store this method exists
    /// to repair. `RetentionRepair` runs unconditionally on the single writer
    /// connection (still fully serialized with every other writer command,
    /// same single-writer discipline as `run_write`), like `ReseedHead` and
    /// `Rotate`, and reseeds the head on success so the same store instance
    /// is appendable again without requiring a fresh open.
    pub fn retention_repair(&self, archive_path: &str) -> Result<u64, ReceiptStoreError> {
        let (response, result) = mpsc::sync_channel(1);
        self.receipt_commit_actor
            .sender
            .try_send(ReceiptCommitCommand::RetentionRepair {
                trusted: self.trusted_kernel_keys()?,
                archive_path: archive_path.to_string(),
                response,
            })?;
        result
            .recv()
            .map_err(|_| self.receipt_commit_actor.writer_dead_error())?
    }

    pub fn audit_receipt_cost_projection(&self) -> Result<(), ReceiptStoreError> {
        let trusted = self.trusted_kernel_keys()?;
        let connection = self.connection()?;
        support::audit_receipt_cost_projection(&connection, &trusted)
    }

    /// Revalidate the durable head on the writer, including a poisoned store.
    pub fn reseed_verified_head(&self) -> Result<(), ReceiptStoreError> {
        let (response, result) = mpsc::sync_channel(1);
        self.receipt_commit_actor
            .sender
            .try_send(ReceiptCommitCommand::ReseedHead(response))?;
        result
            .recv()
            .map_err(|_| self.receipt_commit_actor.writer_dead_error())?
    }

    /// Install the background checkpoint signer. Idempotent per store (a
    /// second call replaces the signer). Until called, the store appends
    /// without producing checkpoints.
    pub fn enable_background_checkpoints(
        &self,
        signer: BackgroundCheckpointSigner,
    ) -> Result<(), ReceiptStoreError> {
        chio_kernel_core::evidence_verify::CheckpointSigner::new(&signer.signer)
            .map_err(checkpoint_error_to_receipt_store)?;
        if self.checkpoint_signer_keys().is_none() {
            return Err(ReceiptStoreError::Conflict(
                "checkpoint signer keys are not configured".to_owned(),
            ));
        }
        self.receipt_commit_actor
            .sender
            .try_send(ReceiptCommitCommand::InstallSigner(signer))
    }

    pub fn flush_receipt_writes_with_timeout(
        &self,
        timeout: Duration,
    ) -> Result<ReceiptFlushReport, ReceiptStoreError> {
        let trusted = self.trusted_kernel_keys()?;
        self.receipt_commit_actor.flush_with_timeout(timeout)?;
        let wal_checkpoint = Some(self.wal_checkpoint_passive()?);
        self.flush_report(wal_checkpoint, &trusted)
    }

    /// Record the outcome of a background retention rotation into health.
    /// `None` clears a prior failure after a successful rotation; `Some(message)`
    /// records a rotation error or panic so a persistently failing background
    /// maintenance task surfaces as unhealthy in `receipt_store_health` instead
    /// of the failure living only in the worker's logs. Called by the kernel
    /// maintenance worker on the store handle it holds; the health snapshot is
    /// shared across all handles of this store, so the failure is visible to any
    /// other handle sampling health.
    pub fn record_retention_rotation_outcome(&self, failure: Option<&str>) {
        if let Ok(mut retention_error) = self.receipt_commit_actor.health.retention_error.lock() {
            *retention_error = failure.map(ToString::to_string);
        }
    }

    pub fn receipt_store_health(&self) -> Result<ReceiptStoreHealthReport, ReceiptStoreError> {
        let trusted = self.trusted_kernel_keys()?;
        let status = self.receipt_checkpoint_status_with_trust(Some(1), &trusted)?;
        // A checkpoint-chain error already produced an unhealthy status: the
        // checkpointed boundary drops to 0, so the committed floor (which folds
        // in a retention watermark whose live prefix rows were archived and
        // deleted) reads as a whole-log backlog. Re-probing that range would
        // decode rows retention intentionally removed and turn the prepared
        // unhealthy report (carrying the checkpoint_error operators need) into a
        // hard error. Only decode-probe the uncheckpointed suffix when the
        // checkpoint status itself is clean.
        if status.checkpoint_error.is_none()
            && status.latest_committed_entry_seq > status.latest_checkpointed_entry_seq
        {
            let reader = self.connection()?;
            let connection = reader.unchecked_transaction()?;
            let start_seq = status.latest_checkpointed_entry_seq + 1;
            verify_reported_claim_range(
                &connection,
                start_seq,
                status.latest_committed_entry_seq,
                &trusted,
            )?;
        }
        let writer_counters = self.receipt_commit_actor.writer_counters();
        let (writer_level, writer_restart_total) =
            self.receipt_commit_actor.writer_health_summary();
        // The authoritative pre-dispatch gate reads the watchdog verdict against
        // the operator-configured stall threshold; this report has no config in
        // scope, so it both labels and folds health against the shipped default.
        let writer_liveness = self.writer_liveness(std::time::Duration::from_millis(
            chio_kernel::DEFAULT_RECEIPT_WRITER_STALL_MS,
        ));
        let retention_error = self
            .receipt_commit_actor
            .health
            .retention_error
            .lock()
            .ok()
            .and_then(|guard| guard.clone());
        // A writer that cannot be trusted to persist can never read green. This is
        // the same predicate the pre-dispatch gate denies on, so readiness and the
        // gate never disagree: it covers a wedged, saturated, or dead writer by
        // liveness, a dead or degraded supervised thread by level, and a poisoned
        // verified head via `writer_serving_closed`, where the thread is still
        // Healthy and no batch recorded a `last_error` yet every append is already
        // rejected. A persistently failing background retention rotation also
        // forces unhealthy so a silently unenforced retention policy is not masked.
        let healthy = receipt_store_healthy(
            status.healthy,
            writer_counters.last_error.as_deref(),
            writer_liveness,
        ) && !self.receipt_commit_actor.writer_serving_closed()
            && matches!(writer_level, HealthLevel::Healthy)
            && retention_error.is_none();
        let (uncheckpointed_start_seq, uncheckpointed_end_seq) = uncheckpointed_range(
            status.latest_checkpointed_entry_seq,
            status.latest_committed_entry_seq,
        );
        Ok(ReceiptStoreHealthReport {
            healthy,
            writer: writer_counters,
            writer_liveness: writer_liveness.as_label().to_string(),
            latest_committed_entry_seq: status.latest_committed_entry_seq,
            latest_checkpoint_seq: status.latest_checkpoint_seq,
            latest_checkpointed_entry_seq: status.latest_checkpointed_entry_seq,
            uncheckpointed_start_seq,
            uncheckpointed_end_seq,
            checkpoint_error: status.checkpoint_error,
            db_size_bytes: self.db_size_bytes().ok(),
            retention_watermark_entry_seq: status.retention_watermark_entry_seq,
            retention_error,
            writer_level,
            writer_restart_total,
        })
    }

    /// Whether the commit writer can no longer be trusted to persist receipts, so
    /// the kernel pre-dispatch gate must deny before a tool executes. True when the
    /// supervised writer thread has left the healthy state, and also when the
    /// writer's verified head is poisoned: the thread is alive but every append is
    /// rejected until an operator reseeds.
    pub fn writer_serving_closed(&self) -> bool {
        self.receipt_trust.snapshot().is_err() || self.receipt_commit_actor.writer_serving_closed()
    }

    /// Sample receipt-store health from a READ-ONLY connection.
    ///
    /// The SIEM serve-mode watchdog observes a receipt DB the kernel owns; it
    /// must not create it, switch it to WAL, or spin a writer pool on it,
    /// matching the read-only receipt-polling contract. `open` does all three, so
    /// it cannot be used on a read-only mount and would create an empty DB on a
    /// mistyped path. This opens a single READ_ONLY connection instead: a missing
    /// file reports `NotFound` rather than being created, and a read-only mount
    /// is sampled without any write attempt.
    ///
    /// A read-only observer cannot see the owning writer's in-memory counters, so
    /// `writer` is defaulted; the checkpoint-progress fields the watchdog gauges
    /// consume (committed/checkpointed seqs and the uncheckpointed range) are
    /// computed from the read connection with the same helpers as
    /// `receipt_store_health`.
    pub fn receipt_store_health_read_only(
        path: &Path,
        receipt_trust: &ReceiptTrustSource,
        checkpoint_signer_keys: &(dyn chio_core::crypto::RoleKeyResolver + Send + Sync),
    ) -> Result<ReceiptStoreHealthReport, ReceiptStoreError> {
        let trusted = receipt_trust.snapshot()?;
        let checkpoints = CheckpointKeys::new(checkpoint_signer_keys, &trusted);
        let connection = Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|error| {
            if error.sqlite_error_code() == Some(rusqlite::ErrorCode::CannotOpen) {
                ReceiptStoreError::NotFound(format!(
                    "receipt database {} does not exist",
                    path.display()
                ))
            } else {
                ReceiptStoreError::Sqlite(error)
            }
        })?;
        let connection = connection.unchecked_transaction()?;
        let live_committed_entry_seq = latest_claim_log_entry_seq(&connection)?;
        let retention_watermark_entry_seq = support::retention_watermark(&connection)?;
        // A full rotation deletes every live claim-log row, so the live
        // MAX(entry_seq) drops to 0 while the latest checkpoint still sits at the
        // archived watermark. Committed progress must fold in the archived prefix,
        // otherwise this read-only watchdog reports a healthy, fully-archived
        // store as behind its checkpoints (committed 0 < checkpointed W). Floor
        // the committed seq at the watermark.
        let latest_committed_entry_seq =
            live_committed_entry_seq.max(retention_watermark_entry_seq.unwrap_or(0));
        // Catch a checkpoint-chain-integrity failure into a report with the
        // checkpoint_error set rather than propagating Err. The watchdog samples
        // this on a fixed interval; if corruption made this return Err, the
        // sampler would log-and-skip with NO gauge update, so a corrupt store
        // would look silent instead of alarming. Mirror the
        // fail-open shape of `receipt_checkpoint_status` so the watchdog still
        // emits a large-backlog gauge (checkpointed defaults to 0 -> the
        // uncheckpointed range spans the whole committed log) with the
        // checkpoint_error attached.
        match verify_checkpoint_chain_integrity(&connection, &trusted, &checkpoints) {
            Ok(latest) => {
                let latest_checkpoint_seq = latest
                    .as_ref()
                    .map(|checkpoint| checkpoint.body.checkpoint_seq);
                let latest_checkpointed_entry_seq = latest
                    .as_ref()
                    .map_or(0, |checkpoint| checkpoint.body.batch_end_seq);
                let (uncheckpointed_start_seq, uncheckpointed_end_seq) =
                    uncheckpointed_range(latest_checkpointed_entry_seq, latest_committed_entry_seq);
                Ok(ReceiptStoreHealthReport {
                    healthy: latest_committed_entry_seq >= latest_checkpointed_entry_seq,
                    writer: ReceiptWriterCounters::default(),
                    // A read-only observer cannot see the owning writer's
                    // in-memory liveness, so it is reported as unknown.
                    writer_liveness: chio_kernel::ReceiptWriterLiveness::Unknown
                        .as_label()
                        .to_string(),
                    latest_committed_entry_seq,
                    latest_checkpoint_seq,
                    latest_checkpointed_entry_seq,
                    uncheckpointed_start_seq,
                    uncheckpointed_end_seq,
                    checkpoint_error: None,
                    db_size_bytes: None,
                    retention_watermark_entry_seq,
                    // A read-only observer cannot see the owning writer's
                    // in-memory background-retention state, so it is defaulted
                    // like the writer counters above.
                    retention_error: None,
                    // A read-only observer cannot see the owning writer's supervisor.
                    writer_level: HealthLevel::default(),
                    writer_restart_total: 0,
                })
            }
            Err(error) => {
                let (uncheckpointed_start_seq, uncheckpointed_end_seq) =
                    uncheckpointed_range(0, latest_committed_entry_seq);
                Ok(ReceiptStoreHealthReport {
                    healthy: false,
                    writer: ReceiptWriterCounters::default(),
                    writer_liveness: chio_kernel::ReceiptWriterLiveness::Unknown
                        .as_label()
                        .to_string(),
                    latest_committed_entry_seq,
                    latest_checkpoint_seq: None,
                    latest_checkpointed_entry_seq: 0,
                    uncheckpointed_start_seq,
                    uncheckpointed_end_seq,
                    checkpoint_error: Some(error.to_string()),
                    db_size_bytes: None,
                    retention_watermark_entry_seq,
                    retention_error: None,
                    writer_level: HealthLevel::default(),
                    writer_restart_total: 0,
                })
            }
        }
    }

    pub fn latest_committed_entry_seq(&self) -> Result<u64, ReceiptStoreError> {
        let connection = self.connection()?;
        // After a full-prefix rotation the live claim-log table is empty, so
        // MAX(entry_seq) drops to 0 while the latest checkpoint and the
        // retention watermark still sit at the archived boundary W. Committed
        // progress must fold in the archived prefix; floor the live committed
        // seq at the watermark so a direct trait caller does not see committed
        // regress to 0 behind its checkpoints. Mirrors receipt_checkpoint_status,
        // receipt_store_health_read_only, and flush_report.
        let live = latest_claim_log_entry_seq(&connection)?;
        let watermark = support::retention_watermark(&connection)?.unwrap_or(0);
        Ok(live.max(watermark))
    }

    pub fn latest_checkpointed_entry_seq(&self) -> Result<u64, ReceiptStoreError> {
        let trusted = self.trusted_kernel_keys()?;
        let reader = self.connection()?;
        let connection = reader.unchecked_transaction()?;
        let checkpoint_resolver = self.checkpoint_signer_keys();
        let checkpoints = CheckpointKeys::from_slot(checkpoint_resolver.as_deref(), &trusted);
        latest_checkpointed_entry_seq(&connection, &trusted, &checkpoints)
    }

    pub fn next_checkpoint_range(
        &self,
        max_batch: u64,
    ) -> Result<Option<ReceiptCheckpointRange>, ReceiptStoreError> {
        let trusted = self.trusted_kernel_keys()?;
        let reader = self.connection()?;
        let connection = reader.unchecked_transaction()?;
        let checkpoint_resolver = self.checkpoint_signer_keys();
        let checkpoints = CheckpointKeys::from_slot(checkpoint_resolver.as_deref(), &trusted);
        verified_next_range(&connection, max_batch, &trusted, &checkpoints)
    }

    pub fn receipt_checkpoint_status(
        &self,
        max_batch: Option<u64>,
    ) -> Result<ReceiptCheckpointStatusReport, ReceiptStoreError> {
        let trusted = self.trusted_kernel_keys()?;
        self.receipt_checkpoint_status_with_trust(max_batch, &trusted)
    }

    fn receipt_checkpoint_status_with_trust(
        &self,
        max_batch: Option<u64>,
        trusted: &TrustedKernelKeys,
    ) -> Result<ReceiptCheckpointStatusReport, ReceiptStoreError> {
        let checkpoint_resolver = self.checkpoint_signer_keys();
        let checkpoints = CheckpointKeys::from_slot(checkpoint_resolver.as_deref(), trusted);
        let reader = self.connection()?;
        let connection = reader.unchecked_transaction()?;
        validate_claim_receipt_log_entries_in_transaction(&connection)?;
        // Read once and reuse across every branch below: the watermark is
        // reported even on an error/unhealthy status so retention visibility
        // does not depend on checkpoint health.
        let retention_watermark_entry_seq = support::retention_watermark(&connection)?;
        // After a full-prefix rotation the live claim-log table is empty, so
        // MAX(entry_seq) drops to 0 while the latest checkpoint and the
        // retention watermark still sit at the archived boundary W. Committed
        // progress must fold in the archived prefix; floor the live committed
        // seq at the watermark so a fully-archived store does not report
        // committed regressing to 0 behind its checkpoints. Mirrors
        // receipt_store_health_read_only.
        let latest_committed_entry_seq = latest_claim_log_entry_seq(&connection)?
            .max(retention_watermark_entry_seq.unwrap_or(0));
        match verify_checkpoint_chain_integrity(&connection, trusted, &checkpoints) {
            Ok(latest) => {
                let latest_checkpoint_seq = latest
                    .as_ref()
                    .map(|checkpoint| checkpoint.body.checkpoint_seq);
                let latest_checkpointed_entry_seq = latest
                    .as_ref()
                    .map_or(0, |checkpoint| checkpoint.body.batch_end_seq);
                if latest_committed_entry_seq > latest_checkpointed_entry_seq {
                    let start_seq = latest_checkpointed_entry_seq + 1;
                    if let Err(error) = ensure_claim_log_range_contiguous(
                        &connection,
                        start_seq,
                        latest_committed_entry_seq,
                        "uncheckpointed range",
                    ) {
                        return Ok(ReceiptCheckpointStatusReport {
                            healthy: false,
                            latest_committed_entry_seq,
                            latest_checkpoint_seq,
                            latest_checkpointed_entry_seq,
                            next_range: None,
                            checkpoint_error: Some(error.to_string()),
                            retention_watermark_entry_seq,
                        });
                    }
                }
                let next_range = match max_batch {
                    Some(max_batch) => {
                        verified_next_range(&connection, max_batch, trusted, &checkpoints)?
                    }
                    None => None,
                };
                Ok(ReceiptCheckpointStatusReport {
                    healthy: true,
                    latest_committed_entry_seq,
                    latest_checkpoint_seq,
                    latest_checkpointed_entry_seq,
                    next_range,
                    checkpoint_error: None,
                    retention_watermark_entry_seq,
                })
            }
            Err(error) => Ok(ReceiptCheckpointStatusReport {
                healthy: false,
                latest_committed_entry_seq,
                latest_checkpoint_seq: None,
                latest_checkpointed_entry_seq: 0,
                next_range: None,
                checkpoint_error: Some(error.to_string()),
                retention_watermark_entry_seq,
            }),
        }
    }

    /// Build, sign and persist the next due checkpoint. The candidate is
    /// signed on this thread from one read snapshot; the writer then
    /// re-verifies the chain and the candidate before it persists, so a chain
    /// that moved in between refuses the candidate.
    pub fn create_next_receipt_checkpoint(
        &self,
        max_batch: u64,
        signer: chio_kernel_core::evidence_verify::CheckpointSigner<'_>,
    ) -> Result<ReceiptCheckpointCreateReport, ReceiptStoreError> {
        let trusted = self.trusted_kernel_keys()?;
        let checkpoint_resolver = self.checkpoint_signer_keys();
        let next = {
            let checkpoints = CheckpointKeys::from_slot(checkpoint_resolver.as_deref(), &trusted);
            let reader = self.connection()?;
            let connection = reader.unchecked_transaction()?;
            sign_next_receipt_checkpoint(
                &connection,
                max_batch,
                signer,
                &self.clock,
                &trusted,
                &checkpoints,
            )?
        };
        let checkpoint = match next {
            NextReceiptCheckpoint::NotDue(report) => return Ok(report),
            NextReceiptCheckpoint::Signed(checkpoint) => checkpoint,
        };
        let anchor = self.rollback_anchor.clone();
        let job_trusted = Arc::clone(&trusted);
        self.writer_handle_with_trust(&trusted)
            .run_write(move |connection| {
                let checkpoints =
                    CheckpointKeys::from_slot(checkpoint_resolver.as_deref(), &job_trusted);
                store_signed_receipt_checkpoint_anchored(
                    connection,
                    &checkpoint,
                    anchor.as_deref(),
                    &job_trusted,
                    &checkpoints,
                )
            })
    }

    fn flush_report(
        &self,
        wal_checkpoint: Option<ReceiptWalCheckpointReport>,
        trusted: &Arc<TrustedKernelKeys>,
    ) -> Result<ReceiptFlushReport, ReceiptStoreError> {
        self.require_current_receipt_trust(trusted)?;
        let head = self.writer_head_snapshot().under(trusted);
        let reader = self.connection()?;
        let connection = reader.unchecked_transaction()?;
        // After a full-prefix rotation the live claim-log table is empty, so
        // MAX(entry_seq) drops to 0 while the latest checkpoint and the retention
        // watermark still sit at the archived boundary W. Committed progress must
        // fold in the archived prefix; floor the live committed seq at the
        // watermark so a fully-archived store does not report committed
        // regressing to 0 behind its checkpoints and corrupt operators' flush
        // metrics. Mirrors receipt_checkpoint_status and
        // receipt_store_health_read_only.
        let latest_committed_entry_seq = latest_claim_log_entry_seq(&connection)?
            .max(support::retention_watermark(&connection)?.unwrap_or(0));
        // The writer head snapshot is only refreshed by this handle's own
        // appends/writes. When another store instance or the operator CLI
        // extends the checkpoint chain and this handle has had no intervening
        // local write, the head atomics are stale and would overstate the
        // uncheckpointed range. Read the persisted checkpoint head from the DB
        // (read-only reader-pool query, not a writer-head mutation) and take
        // the higher of the two so the report reflects the current chain.
        // Only trust the persisted latest checkpoint if its signed body
        // VERIFIES: `parse_persisted_checkpoint_row` checks
        // column/body agreement AND the signature, so a tampered or out-of-band
        // row with an inflated `batch_end_seq` cannot make the flush report a
        // false `checkpointed_entry_seq` and hide the uncheckpointed range. On a
        // verification failure fall back to ONLY the actor's verified head (via
        // the `.max` below). Reader-pool READ, no write; single latest-row
        // body verification, not a full chain verify.
        //
        // Chain-connectivity guard: a single-row parse
        // does NOT catch a latest checkpoint that individually verifies yet is
        // DISCONNECTED from the chain (skipped `checkpoint_seq` or wrong
        // predecessor), which a full `verify_checkpoint_chain_integrity`
        // catches. Additionally require
        // the latest checkpoint to link to its immediate predecessor before
        // trusting its `batch_end_seq`; a disconnected latest is dropped (fall
        // back to the actor's verified head). This is a bounded O(1) predecessor
        // read on the operator/health surface, NOT a full O(N) chain walk on the
        // per-append hot path.
        //
        // Claim-log content guard: a separate process
        // advancing `kernel_checkpoints` on a shared DB can persist a latest row
        // that parses (columns match its signed body) AND links to its predecessor
        // yet whose `merkle_root`/`tree_size`/`batch_end_seq` describe a batch this
        // database's `claim_receipt_log_entries` never actually contained (an
        // imported/foreign checkpoint). A full `verify_checkpoint_chain_integrity`
        // rebuilds the checkpoint Merkle range from the local claim log; without
        // that content check here an
        // inflated `batch_end_seq` would make this report advertise a false
        // `checkpointed_entry_seq` and hide the uncheckpointed range. Rebuild the
        // latest checkpoint's Merkle range from the LOCAL claim log and drop it on
        // mismatch (fall back to the actor's verified head). Bounded O(b) over the
        // single latest checkpoint's own batch on the operator/health surface, NOT
        // a full O(N) chain walk on the per-append hot path.
        //
        // Watermark exemption: a checkpoint fully covered by a TRUSTED archival
        // watermark has had its claim-log rows co-archived and deleted, so a live
        // Merkle rebuild would fail for a perfectly valid checkpoint. Mirror the
        // full chain verification (`verify_checkpoint_chain_integrity`): skip only
        // the live rebuild for a watermark-covered checkpoint and trust the archive
        // to serve that deep verification; its signature, column agreement, and
        // chain connectivity above still run. Without this, a fully-archived latest
        // checkpoint is discarded and flush reports a stale `checkpointed_entry_seq`
        // and a spurious uncheckpointed range until a later write catches the head
        // up. `trusted_retention_watermark` is fail-closed (0 unless the boundary,
        // the absent live prefix, and the backing archive all check out), so a
        // forged watermark cannot suppress the rebuild for an unarchived range.
        let checkpoint_resolver = self.checkpoint_signer_keys();
        let checkpoints = CheckpointKeys::from_slot(checkpoint_resolver.as_deref(), trusted);
        let trusted_watermark = trusted_retention_watermark(&connection, trusted, &checkpoints)?;
        let verified_persisted = match load_latest_persisted_checkpoint_row(&connection)?
            .and_then(|row| parse_persisted_checkpoint_row(row, &checkpoints).ok())
        {
            Some(checkpoint)
                if latest_checkpoint_is_chain_connected(&connection, &checkpoint, &checkpoints)
                    .is_ok() =>
            {
                if checkpoint.body.batch_end_seq <= trusted_watermark {
                    Some(checkpoint)
                } else {
                    match validate_checkpoint_against_claim_log(&connection, &checkpoint, trusted) {
                        Ok(()) => Some(checkpoint),
                        Err(error @ ReceiptStoreError::ReceiptTrust(_)) => return Err(error),
                        Err(_) => None,
                    }
                }
            }
            _ => None,
        };
        let persisted_checkpoint_seq = verified_persisted
            .as_ref()
            .map_or(0, |checkpoint| checkpoint.body.checkpoint_seq);
        let persisted_checkpointed_entry_seq = verified_persisted
            .as_ref()
            .map_or(0, |checkpoint| checkpoint.body.batch_end_seq);
        let checkpoint_seq = head.checkpoint_seq.max(persisted_checkpoint_seq);
        let latest_checkpointed_entry_seq = head
            .checkpointed_entry_seq
            .max(persisted_checkpointed_entry_seq);
        let latest_checkpoint_seq = (checkpoint_seq > 0).then_some(checkpoint_seq);
        let (uncheckpointed_start_seq, uncheckpointed_end_seq) =
            uncheckpointed_range(latest_checkpointed_entry_seq, latest_committed_entry_seq);
        Ok(ReceiptFlushReport {
            writer: self.receipt_commit_actor.writer_counters(),
            latest_committed_entry_seq,
            latest_checkpoint_seq,
            latest_checkpointed_entry_seq,
            uncheckpointed_start_seq,
            uncheckpointed_end_seq,
            wal_checkpoint,
            db_size_bytes: self.db_size_bytes().ok(),
        })
    }

    fn wal_checkpoint_passive(&self) -> Result<ReceiptWalCheckpointReport, ReceiptStoreError> {
        let connection = self.connection()?;
        let (busy, log_frames, checkpointed_frames) =
            connection.query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })?;
        Ok(ReceiptWalCheckpointReport {
            busy: sqlite_u64(busy, "wal checkpoint busy")?,
            log_frames: wal_checkpoint_frame_count(log_frames, "wal checkpoint log frames")?,
            checkpointed_frames: wal_checkpoint_frame_count(
                checkpointed_frames,
                "wal checkpointed frames",
            )?,
        })
    }
}

/// `PRAGMA wal_checkpoint` reports -1 for the log/checkpointed frame columns
/// when there is nothing to checkpoint (an already-empty WAL). Under
/// concurrent `flush_receipt_writes()` callers this is routine: one caller's
/// PASSIVE checkpoint truncates the WAL, and a second caller racing right
/// behind it observes the now-empty WAL and gets -1/-1 from SQLite even
/// though `busy` is 0 (success). That is success-with-nothing-to-do, not an
/// error, so it is normalized to 0 rather than rejected by `sqlite_u64`.
fn wal_checkpoint_frame_count(value: i64, field: &str) -> Result<u64, ReceiptStoreError> {
    if value == -1 {
        return Ok(0);
    }
    sqlite_u64(value, field)
}

fn uncheckpointed_range(checkpointed: u64, committed: u64) -> (Option<u64>, Option<u64>) {
    if committed > checkpointed {
        (Some(checkpointed + 1), Some(committed))
    } else {
        (None, None)
    }
}

fn latest_claim_log_entry_seq(connection: &Connection) -> Result<u64, ReceiptStoreError> {
    connection
        .query_row(
            "SELECT COALESCE(MAX(entry_seq), 0) FROM claim_receipt_log_entries",
            [],
            |row| row.get::<_, i64>(0),
        )
        .map_err(ReceiptStoreError::from)
        .and_then(|value| sqlite_u64(value, "latest claim receipt log entry_seq"))
}

fn latest_checkpointed_entry_seq(
    connection: &Connection,
    trusted: &TrustedKernelKeys,
    checkpoints: &CheckpointKeys<'_>,
) -> Result<u64, ReceiptStoreError> {
    verify_checkpoint_chain_integrity(connection, trusted, checkpoints)
        .map(|latest| latest.map_or(0, |checkpoint| checkpoint.body.batch_end_seq))
}

fn next_checkpoint_range_for_connection(
    connection: &Connection,
    max_batch: u64,
    trusted: &TrustedKernelKeys,
    checkpoints: &CheckpointKeys<'_>,
) -> Result<Option<ReceiptCheckpointRange>, ReceiptStoreError> {
    if max_batch == 0 {
        return Err(ReceiptStoreError::Conflict(
            "checkpoint max_batch must be greater than zero".to_string(),
        ));
    }
    let latest_committed = latest_claim_log_entry_seq(connection)?;
    let latest_checkpointed = latest_checkpointed_entry_seq(connection, trusted, checkpoints)?;
    if latest_committed <= latest_checkpointed {
        return Ok(None);
    }
    let start_seq = latest_checkpointed + 1;
    // A range upper bound beyond u64 ends at the latest representable committed entry.
    let end_seq = latest_committed.min(start_seq.saturating_add(max_batch - 1));
    ensure_claim_log_range_contiguous(connection, start_seq, end_seq, "checkpoint range")?;
    Ok(Some(ReceiptCheckpointRange { start_seq, end_seq }))
}

fn ensure_claim_log_range_contiguous(
    connection: &Connection,
    start_seq: u64,
    end_seq: u64,
    context: &str,
) -> Result<(), ReceiptStoreError> {
    if end_seq < start_seq {
        return Err(ReceiptStoreError::Conflict(format!(
            "claim receipt log {context} end {end_seq} is before start {start_seq}"
        )));
    }
    let (count, min_seq, max_seq) = connection.query_row(
        r#"
        SELECT COUNT(*), MIN(entry_seq), MAX(entry_seq)
        FROM claim_receipt_log_entries
        WHERE entry_seq >= ?1 AND entry_seq <= ?2
        "#,
        params![
            sqlite_i64(start_seq, "claim log range start_seq")?,
            sqlite_i64(end_seq, "claim log range end_seq")?,
        ],
        |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, Option<i64>>(1)?,
                row.get::<_, Option<i64>>(2)?,
            ))
        },
    )?;
    let expected = end_seq - start_seq + 1;
    let count = sqlite_u64(count, "claim receipt log range count")?;
    let min_seq = min_seq
        .map(|value| sqlite_u64(value, "claim receipt log range min_seq"))
        .transpose()?;
    let max_seq = max_seq
        .map(|value| sqlite_u64(value, "claim receipt log range max_seq"))
        .transpose()?;
    if count != expected || min_seq != Some(start_seq) || max_seq != Some(end_seq) {
        return Err(ReceiptStoreError::Conflict(format!(
            "claim receipt log has a gap in {context} {start_seq}..={end_seq}"
        )));
    }
    Ok(())
}

fn claim_log_entry_seq_for_source_tx(
    tx: &rusqlite::Transaction<'_>,
    receipt_kind: &str,
    source_seq: u64,
) -> Result<u64, ReceiptStoreError> {
    let source_seq_i64 = sqlite_i64(source_seq, "claim receipt source_seq")?;
    let (entry_seq, log_receipt_id, log_raw_json, source_receipt_id, source_raw_json) =
        match receipt_kind {
            "tool_receipt" => tx.query_row(
                r#"
                SELECT l.entry_seq, l.receipt_id, l.raw_json, r.receipt_id, r.raw_json
                FROM claim_receipt_log_entries l
                JOIN chio_tool_receipts r ON r.seq = l.source_seq
                WHERE l.receipt_kind = ?1 AND l.source_seq = ?2
                "#,
                params![receipt_kind, source_seq_i64],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                    ))
                },
            ),
            "child_receipt" => tx.query_row(
                r#"
                SELECT l.entry_seq, l.receipt_id, l.raw_json, r.receipt_id, r.raw_json
                FROM claim_receipt_log_entries l
                JOIN chio_child_receipts r ON r.seq = l.source_seq
                WHERE l.receipt_kind = ?1 AND l.source_seq = ?2
                "#,
                params![receipt_kind, source_seq_i64],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                    ))
                },
            ),
            other => {
                return Err(ReceiptStoreError::Conflict(format!(
                    "unsupported claim receipt log kind `{other}`"
                )));
            }
        }
        .optional()?
        .ok_or_else(|| {
            ReceiptStoreError::Conflict(format!(
                "claim receipt log entry missing for {receipt_kind} source seq {source_seq}"
            ))
        })?;
    if log_receipt_id != source_receipt_id || log_raw_json != source_raw_json {
        return Err(ReceiptStoreError::Conflict(format!(
            "claim receipt log entry for {receipt_kind} source seq {source_seq} diverges from source row"
        )));
    }
    sqlite_positive_u64(entry_seq, "claim receipt log entry_seq")
}

fn consume_authorization_receipt_tx(
    tx: &rusqlite::Transaction<'_>,
    consumption: &AuthorizationReceiptConsumption,
) -> Result<(), ReceiptStoreError> {
    if consumption.authorization_receipt_id.trim().is_empty()
        || consumption.consumer_receipt_id.trim().is_empty()
        || consumption.request_id.trim().is_empty()
        || consumption.session_id.trim().is_empty()
        || consumption.tool_call_id.trim().is_empty()
        || consumption.parameter_hash.trim().is_empty()
    {
        return Err(ReceiptStoreError::Conflict(
            "authorization receipt consumption requires non-empty binding fields".to_string(),
        ));
    }
    // Tenant id may be `None` for non-enterprise / single-tenant deployments,
    // but if it is `Some(_)` it must not be an empty / whitespace-only string.
    if matches!(&consumption.tenant_id, Some(tenant) if tenant.trim().is_empty()) {
        return Err(ReceiptStoreError::Conflict(
            "authorization receipt consumption tenant id must not be empty when present"
                .to_string(),
        ));
    }
    let consumed_at = sqlite_i64(
        consumption.consumed_at_unix_ms,
        "authorization receipt consumed_at_unix_ms",
    )?;
    let authorization_tenant = tx
        .query_row(
            "SELECT tenant_id FROM chio_tool_receipts WHERE receipt_id = ?1",
            params![consumption.authorization_receipt_id.as_str()],
            |row| row.get::<_, Option<String>>(0),
        )
        .optional()?
        .ok_or_else(|| {
            ReceiptStoreError::NotFound(format!(
                "authorization receipt {} was not found",
                consumption.authorization_receipt_id
            ))
        })?;
    if authorization_tenant.as_deref() != consumption.tenant_id.as_deref() {
        return Err(ReceiptStoreError::Conflict(
            "authorization receipt tenant id does not match consumption tenant".to_string(),
        ));
    }
    match tx.execute(
        r#"
        INSERT INTO chio_authorization_receipt_consumptions (
            authorization_receipt_id,
            consumer_receipt_id,
            request_id,
            session_id,
            tool_call_id,
            tenant_id,
            parameter_hash,
            consumed_at_unix_ms
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
        "#,
        params![
            consumption.authorization_receipt_id.as_str(),
            consumption.consumer_receipt_id.as_str(),
            consumption.request_id.as_str(),
            consumption.session_id.as_str(),
            consumption.tool_call_id.as_str(),
            consumption.tenant_id.as_deref(),
            consumption.parameter_hash.as_str(),
            consumed_at,
        ],
    ) {
        Ok(_) => Ok(()),
        Err(error)
            if matches!(
                error.sqlite_error_code(),
                Some(rusqlite::ErrorCode::ConstraintViolation)
            ) =>
        {
            Err(ReceiptStoreError::Conflict(
                "authorization receipt already consumed".to_string(),
            ))
        }
        Err(error) => Err(ReceiptStoreError::Sqlite(error)),
    }
}

fn decode_canonical_chio_receipt(
    canonical: &CanonicalBytes,
) -> Result<ChioReceipt, ReceiptStoreError> {
    let receipt: ChioReceipt =
        chio_core::canonical::UntrustedJsonText::from_wire(canonical.as_bytes(), 64 * 1024 * 1024)
            .and_then(|input| input.decode_signed())
            .map_err(ReceiptStoreError::from)?;
    let expected = canonical_json_bytes(&receipt)
        .map_err(|error| ReceiptStoreError::Canonical(error.to_string()))?;
    if expected.as_slice() != canonical.as_bytes() {
        return Err(ReceiptStoreError::Canonical(
            "canonical receipt bytes do not match ChioReceipt serialization".to_string(),
        ));
    }
    Ok(receipt)
}

fn canonical_receipt_json(canonical: &CanonicalBytes) -> Result<&str, ReceiptStoreError> {
    std::str::from_utf8(canonical.as_bytes()).map_err(|error| {
        ReceiptStoreError::Canonical(format!("canonical receipt bytes are not UTF-8: {error}"))
    })
}
#[cfg(test)]
mod receipt_commit_actor_tests {
    use super::*;

    #[test]
    fn writer_health_starts_with_a_poisoned_head_until_seeding_clears_it() {
        // The commit writer seeds its verified head asynchronously on the actor
        // thread. Until that seed succeeds, durable persistence is unproven, so a
        // freshly constructed health mirror must report a poisoned head. Starting
        // open would let a corrupt or still-attaching store pass
        // `writer_serving_closed` and execute a tool before its first append can
        // reject, which is exactly the fail-open window the pre-dispatch gate
        // exists to prevent.
        let health = ReceiptCommitWriterHealth::default();
        assert!(
            health.head_poisoned.load(Ordering::SeqCst),
            "writer health must start head-poisoned (serving closed) until a seeded head clears it"
        );
    }

    fn idle_worker() -> Arc<ReceiptCommitWorker> {
        Arc::new(ReceiptCommitWorker { join: None })
    }

    fn actor_test_keys() -> Result<ReceiptTrustSource, Box<dyn std::error::Error>> {
        use chio_core::crypto::{AuthorityRole, DisjointRoleKeys};
        let key = chio_core::crypto::Keypair::from_seed(&[43; 32]).public_key();
        let pins = DisjointRoleKeys::from_pins([(AuthorityRole::Receipt, key.clone())])?;
        Ok(ReceiptTrustSource::fixed(TrustedKernelKeys::new(
            [key],
            &pins,
        )?))
    }

    fn actor_test_receipt() -> Result<ChioReceipt, ReceiptStoreError> {
        use chio_core::crypto::{AuthorityRole, RoleSigner};
        let keypair = chio_core::crypto::Keypair::from_seed(&[43; 32]);
        ChioReceipt::sign(
            chio_core::receipt::body::ChioReceiptBody {
                id: String::new(),
                timestamp: 1,
                capability_id: "cap-actor".to_string(),
                tool_server: "shell".to_string(),
                tool_name: "bash".to_string(),
                action: chio_core::receipt::decision::ToolCallAction::from_parameters(
                    serde_json::json!({}),
                )
                .map_err(|error| ReceiptStoreError::Canonical(error.to_string()))?,
                decision: Some(Decision::Allow),
                receipt_kind: Default::default(),
                boundary_class: Default::default(),
                observation_outcome: None,
                tool_origin: Default::default(),
                redaction_mode: Default::default(),
                actor_chain: Vec::new(),
                content_hash: sha256_hex(b"content"),
                policy_hash: sha256_hex(b"policy"),
                evidence: Vec::new(),
                metadata: None,
                trust_level: chio_core::receipt::kinds::TrustLevel::default(),
                tenant_id: None,
                signer: keypair.public_key().id(),
                subject: None,
            },
            &RoleSigner::new(AuthorityRole::Receipt, Arc::new(keypair)),
        )
        .map_err(|error| ReceiptStoreError::CryptoDecode(error.to_string()))
    }

    #[test]
    fn receipt_commit_actor_channel_has_fixed_capacity() -> Result<(), Box<dyn std::error::Error>> {
        let (sender, _receiver) = receipt_commit_channel();
        for _ in 0..RECEIPT_COMMIT_ACTOR_CHANNEL_CAPACITY {
            let (response, _result) = mpsc::sync_channel(1);
            sender.try_send(ReceiptCommitCommand::Flush(response))?;
        }

        let (response, _result) = mpsc::sync_channel(1);
        match sender.try_send(ReceiptCommitCommand::Flush(response)) {
            Err(ReceiptStoreError::Pool(message))
                if message == "sqlite receipt commit queue saturated" =>
            {
                Ok(())
            }
            Err(error) => Err(error.into()),
            Ok(()) => Err("commit actor channel accepted beyond fixed capacity".into()),
        }
    }

    #[test]
    fn receipt_commit_actor_append_fails_closed_when_queue_is_full(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (sender, _receiver) = receipt_commit_channel();
        let health = Arc::clone(&sender.health);
        for _ in 0..RECEIPT_COMMIT_ACTOR_CHANNEL_CAPACITY {
            let (response, _result) = mpsc::sync_channel(1);
            sender.try_send(ReceiptCommitCommand::Flush(response))?;
        }
        let actor = ReceiptCommitActor {
            sender,
            health,
            worker: idle_worker(),
        };

        let error = actor.append(
            actor_test_receipt()?,
            "{}".to_string(),
            false,
            actor_test_keys()?.snapshot()?,
        );

        assert!(error
            .err()
            .ok_or("expected queue saturation error")?
            .to_string()
            .contains("sqlite receipt commit queue saturated"));
        Ok(())
    }

    #[test]
    fn receipt_commit_actor_flush_honors_timeout() -> Result<(), Box<dyn std::error::Error>> {
        let (sender, _receiver) = receipt_commit_channel();
        let health = Arc::clone(&sender.health);
        let actor = ReceiptCommitActor {
            sender,
            health,
            worker: idle_worker(),
        };

        let error = actor.flush_with_timeout(Duration::from_millis(1));

        match error.err().ok_or("expected flush timeout error")? {
            ReceiptStoreError::Timeout {
                operation,
                timeout_ms,
            } => {
                assert_eq!(operation, "sqlite receipt commit flush");
                assert_eq!(timeout_ms, 1);
            }
            other => {
                return Err(
                    std::io::Error::other(format!("expected timeout error, got {other}")).into(),
                );
            }
        }
        Ok(())
    }

    #[test]
    fn append_with_timeout_maps_to_timeout_and_keeps_inflight_elevated(
    ) -> Result<(), Box<dyn std::error::Error>> {
        // A commit actor whose worker never drains: try_send queues the command,
        // but no reply ever arrives, so the bounded wait elapses.
        let (sender, _receiver) = receipt_commit_channel();
        let health = Arc::clone(&sender.health);
        let actor = ReceiptCommitActor {
            sender,
            health,
            worker: idle_worker(),
        };
        let inflight_before = actor.health.inflight.load(Ordering::SeqCst);

        let start = std::time::Instant::now();
        let error = actor.append_with_timeout(
            actor_test_receipt()?,
            "{}".to_string(),
            false,
            Duration::from_millis(250),
            actor_test_keys()?.snapshot()?,
        );
        assert!(start.elapsed() < Duration::from_secs(2));

        match error.err().ok_or("expected append timeout error")? {
            ReceiptStoreError::Timeout { operation, .. } => {
                assert_eq!(operation, "sqlite receipt commit append");
            }
            other => {
                return Err(
                    std::io::Error::other(format!("expected timeout error, got {other}")).into(),
                );
            }
        }
        // The timeout side must not decrement inflight; ownership stays with the
        // actor, so a genuinely wedged writer keeps inflight elevated.
        assert_eq!(
            actor.health.inflight.load(Ordering::SeqCst),
            inflight_before + 1
        );
        assert_eq!(actor.health.failed_total.load(Ordering::SeqCst), 0);
        assert_eq!(actor.health.timed_out_inflight.load(Ordering::SeqCst), 1);
        assert_eq!(actor.health.timed_out_total.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[test]
    fn enqueue_on_a_disconnected_actor_records_writer_dead(
    ) -> Result<(), Box<dyn std::error::Error>> {
        // The commit actor has exited, so its receiver is gone and `try_send`
        // fails Disconnected before any response channel exists. That enqueue
        // path must record the writer death, or the next liveness sample keeps
        // reporting the writer Healthy and admits a tool side effect whose
        // receipt can never be persisted.
        let (sender, receiver) = receipt_commit_channel();
        drop(receiver);
        let health = Arc::clone(&sender.health);
        let actor = ReceiptCommitActor {
            sender,
            health,
            worker: idle_worker(),
        };

        let error = actor.append_with_timeout(
            actor_test_receipt()?,
            "{}".to_string(),
            false,
            Duration::from_millis(250),
            actor_test_keys()?.snapshot()?,
        );
        assert!(matches!(error, Err(ReceiptStoreError::WriterDead { .. })));

        let counters = actor.writer_counters();
        assert!(
            counters
                .last_error
                .as_deref()
                .is_some_and(|error| error.contains("unavailable")),
            "the disconnected enqueue must record the writer death"
        );
        assert_eq!(
            classify_writer_liveness(
                &counters,
                10_000,
                RECEIPT_COMMIT_ACTOR_CHANNEL_CAPACITY as u64,
                None,
                1_000_000,
            ),
            chio_kernel::ReceiptWriterLiveness::Dead,
            "a disconnected writer must classify as Dead so admission stops"
        );
        Ok(())
    }

    #[test]
    #[allow(
        clippy::expect_used,
        reason = "The test fixture requires its injected clock sample to succeed."
    )]
    fn note_accept_restamps_backlog_start_only_on_a_fresh_backlog() {
        let health = ReceiptCommitWriterHealth::default();

        // 0 -> 1 begins a backlog and stamps a real start time.
        health.note_accept(0).expect("fixture clock");
        assert_ne!(
            health.backlog_started_unix_ms.load(Ordering::SeqCst),
            0,
            "the first enqueue of a backlog must stamp its start"
        );

        // 1 -> 2 grows an ongoing backlog and must NOT move its start.
        health.backlog_started_unix_ms.store(1, Ordering::SeqCst);
        health.note_accept(1).expect("fixture clock");
        assert_eq!(
            health.backlog_started_unix_ms.load(Ordering::SeqCst),
            1,
            "a growing backlog must keep its original start"
        );

        // 0 -> 1 after the writer drained begins a NEW backlog and restamps.
        health.backlog_started_unix_ms.store(1, Ordering::SeqCst);
        health.note_accept(0).expect("fixture clock");
        assert_ne!(
            health.backlog_started_unix_ms.load(Ordering::SeqCst),
            1,
            "a fresh backlog after draining must restamp the start"
        );
    }

    #[test]
    fn timeout_tracker_attributes_timeout_until_its_actor_token_completes() {
        let health = Arc::new(ReceiptCommitWriterHealth::default());
        let (mut completion, timeout) = writer_command_tracker(&health);

        timeout.note_timeout("sqlite receipt commit write timed out");
        assert_eq!(health.timed_out_inflight.load(Ordering::SeqCst), 1);
        assert_eq!(health.timed_out_total.load(Ordering::SeqCst), 1);
        assert!(health.last_error.lock().is_ok_and(|error| error
            .as_deref()
            .is_some_and(|message| message.contains("timed out"))));

        completion.complete();
        assert_eq!(health.timed_out_inflight.load(Ordering::SeqCst), 0);
        assert_eq!(health.timed_out_total.load(Ordering::SeqCst), 1);
        assert!(health.last_error.lock().is_ok_and(|error| error.is_none()));
    }

    #[test]
    fn timeout_tracker_undoes_registration_when_actor_completed_first() {
        let health = Arc::new(ReceiptCommitWriterHealth::default());
        let (mut completion, timeout) = writer_command_tracker(&health);

        completion.complete();
        timeout.note_timeout("sqlite receipt commit write timed out");

        assert_eq!(health.timed_out_inflight.load(Ordering::SeqCst), 0);
        assert_eq!(health.timed_out_total.load(Ordering::SeqCst), 1);
        assert!(health.last_error.lock().is_ok_and(|error| error.is_none()));
    }

    #[test]
    fn timeout_tracker_preserves_a_genuine_error_containing_timeout_words() {
        let health = Arc::new(ReceiptCommitWriterHealth::default());
        if let Ok(mut last_error) = health.last_error.lock() {
            *last_error = Some("database lock timed out".to_string());
        }
        let (mut completion, timeout) = writer_command_tracker(&health);

        timeout.note_timeout(RECEIPT_WRITE_TIMEOUT_MARKER);
        completion.complete();

        assert_eq!(health.timed_out_total.load(Ordering::SeqCst), 1);
        assert_eq!(health.timed_out_inflight.load(Ordering::SeqCst), 0);
        assert!(health
            .last_error
            .lock()
            .is_ok_and(|error| { error.as_deref() == Some("database lock timed out") }));
    }

    fn queued_test_append(
    ) -> Result<(Arc<ReceiptCommitWriterHealth>, WriterCommandPermit), Box<dyn std::error::Error>>
    {
        let (sender, receiver) = receipt_commit_channel();
        let (response, _response_receiver) = mpsc::sync_channel(1);
        sender.try_send(ReceiptCommitCommand::Append(Box::new(
            ReceiptCommitRequest {
                trusted: actor_test_keys()?.snapshot()?,
                receipt: actor_test_receipt()?,
                raw_json: "{}".to_owned(),
                ensure_lineage: false,
                response,
            },
        )))?;
        let (_, permit) = receiver.recv()?.dequeue();
        Ok((Arc::clone(&sender.health), permit))
    }

    #[test]
    fn unrelated_commit_preserves_an_outstanding_timeout_marker(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (health, mut permit) = queued_test_append()?;
        health.timed_out_inflight.store(1, Ordering::SeqCst);
        if let Ok(mut last_error) = health.last_error.lock() {
            *last_error = Some("sqlite receipt commit write timed out".to_string());
        }
        // A completed command that was ahead of the timed-out command cannot
        // clear its marker while that specific command remains queued/running.
        permit.finish(true);
        let preserved = match health.last_error.lock() {
            Ok(guard) => guard
                .as_deref()
                .is_some_and(|error| error.contains("timed out")),
            Err(_) => false,
        };
        assert!(
            preserved,
            "an unrelated earlier commit must not clear a queued command's timeout marker"
        );
        assert_eq!(health.committed_total.load(Ordering::SeqCst), 1);

        health.subtract_counter(&health.timed_out_inflight, 1, "test timeout release");
        health.clear_timeout_error_if_drained();
        assert!(health.last_error.lock().is_ok_and(|error| error.is_none()));
        Ok(())
    }

    #[test]
    fn committed_write_preserves_a_genuine_writer_error() -> Result<(), Box<dyn std::error::Error>>
    {
        let (health, mut permit) = queued_test_append()?;
        // A poisoned-head / checkpoint fault is not a stall marker and must
        // survive a later commit so the store keeps reporting the real fault.
        if let Ok(mut last_error) = health.last_error.lock() {
            *last_error = Some("receipt store verified head is unavailable".to_string());
        }
        permit.finish(true);
        let preserved = match health.last_error.lock() {
            Ok(guard) => guard.as_deref() == Some("receipt store verified head is unavailable"),
            Err(_) => false,
        };
        assert!(
            preserved,
            "a committed write must not clear an unrelated writer error"
        );
        assert_eq!(health.committed_total.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[test]
    fn run_write_receipt_with_timeout_fails_closed_when_writer_never_drains(
    ) -> Result<(), Box<dyn std::error::Error>> {
        // Child receipts persist through `run_write_receipt`. Its bounded variant
        // must fail closed on a wedged writer instead of blocking the caller (and
        // the kernel-wide receipt write lock it holds) forever.
        let (sender, _receiver) = receipt_commit_channel();
        let health = Arc::clone(&sender.health);
        let handle = WriterHandle {
            enrollment: enrollment::Selection::Live(actor_test_keys()?),
            sender,
            health: Arc::clone(&health),
            worker: idle_worker(),
            settlement_store_binding: None,
        };
        let inflight_before = health.inflight.load(Ordering::SeqCst);

        let start = std::time::Instant::now();
        let error =
            handle.run_write_receipt_with_timeout(|_connection| Ok(()), Duration::from_millis(250));
        assert!(start.elapsed() < Duration::from_secs(2));

        match error.err().ok_or("expected write timeout error")? {
            ReceiptStoreError::Timeout { operation, .. } => {
                assert_eq!(operation, "sqlite receipt commit write");
            }
            other => {
                return Err(
                    std::io::Error::other(format!("expected timeout error, got {other}")).into(),
                );
            }
        }
        // Ownership of the queued job stays with the actor, so the timeout side
        // must leave inflight elevated (the honest wedged-writer signal).
        assert_eq!(health.inflight.load(Ordering::SeqCst), inflight_before + 1);
        assert_eq!(health.failed_total.load(Ordering::SeqCst), 0);
        assert_eq!(health.timed_out_inflight.load(Ordering::SeqCst), 1);
        assert_eq!(health.timed_out_total.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[test]
    fn earlier_success_does_not_clear_a_later_queued_timeout(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (_path_dir, path) = chio_test_support::temp_sqlite_path("chio-write-timeout-ordering");
        let store = SqliteReceiptStore::open(&path, actor_test_keys()?)?;
        let baseline = store.receipt_commit_actor.writer_counters();
        let writer_a = store.writer_handle();
        let writer_b = store.writer_handle();
        let (a_started_tx, a_started_rx) = mpsc::sync_channel(1);
        let (a_release_tx, a_release_rx) = mpsc::sync_channel(1);
        let a = std::thread::spawn(move || {
            writer_a.run_write(move |_connection| {
                let _ = a_started_tx.send(());
                let _ = a_release_rx.recv();
                Ok(())
            })
        });
        a_started_rx.recv()?;

        let (b_started_tx, b_started_rx) = mpsc::sync_channel(1);
        let (b_release_tx, b_release_rx) = mpsc::sync_channel(1);
        let b_error = writer_b
            .run_write_with_timeout(
                move |_connection| {
                    let _ = b_started_tx.send(());
                    let _ = b_release_rx.recv();
                    Ok(())
                },
                Duration::from_millis(25),
            )
            .err()
            .ok_or("B must time out while queued behind A")?;
        assert!(matches!(b_error, ReceiptStoreError::Timeout { .. }));
        assert_eq!(
            store
                .receipt_commit_actor
                .health
                .timed_out_inflight
                .load(Ordering::SeqCst),
            1
        );
        assert_eq!(
            store.writer_liveness(Duration::from_secs(60)),
            chio_kernel::ReceiptWriterLiveness::Wedged
        );

        a_release_tx.send(())?;
        a.join().map_err(|_| "A writer thread panicked")??;
        b_started_rx.recv()?;
        let after_a = store.receipt_commit_actor.writer_counters();
        assert_eq!(after_a.accepted_total, baseline.accepted_total + 2);
        assert_eq!(after_a.committed_total, baseline.committed_total + 1);
        assert_eq!(after_a.failed_total, baseline.failed_total);
        assert_eq!(after_a.timed_out_total, baseline.timed_out_total + 1);
        assert_eq!(after_a.timed_out_inflight, 1);
        assert_eq!(
            store
                .receipt_commit_actor
                .health
                .timed_out_inflight
                .load(Ordering::SeqCst),
            1,
            "A's success must not clear B's outstanding timeout"
        );
        assert!(after_a
            .last_error
            .as_deref()
            .is_some_and(|error| error.contains("timed out")));
        assert_eq!(
            store.writer_liveness(Duration::from_secs(60)),
            chio_kernel::ReceiptWriterLiveness::Wedged
        );

        b_release_tx.send(())?;
        assert!(wait_until(|| {
            store
                .receipt_commit_actor
                .health
                .timed_out_inflight
                .load(Ordering::SeqCst)
                == 0
                && store
                    .receipt_commit_actor
                    .health
                    .committed_total
                    .load(Ordering::SeqCst)
                    == baseline.committed_total + 2
        }));
        let drained = store.receipt_commit_actor.writer_counters();
        assert_eq!(drained.failed_total, baseline.failed_total);
        assert_eq!(drained.timed_out_total, baseline.timed_out_total + 1);
        assert_eq!(drained.timed_out_inflight, 0);
        assert_eq!(
            drained.accepted_total,
            drained.committed_total + drained.failed_total
        );
        assert!(drained.last_error.is_none());
        assert_eq!(
            store.writer_liveness(Duration::from_secs(60)),
            chio_kernel::ReceiptWriterLiveness::Healthy
        );

        drop(store);
        let _ = fs::remove_file(path);
        Ok(())
    }

    #[test]
    fn critical_write_timeout_keeps_inflight_and_late_failure_poisoning(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (sender, receiver) = receipt_commit_channel();
        let health = Arc::clone(&sender.health);
        let handle = WriterHandle {
            enrollment: enrollment::Selection::Live(actor_test_keys()?),
            sender,
            health: Arc::clone(&health),
            worker: idle_worker(),
            settlement_store_binding: None,
        };
        let inflight_before = health.inflight.load(Ordering::SeqCst);

        let error = handle
            .run_critical_receipt_write_with_timeout(
                |_connection| Ok(()),
                Duration::from_millis(10),
            )
            .err()
            .ok_or("expected critical write timeout")?;
        assert!(matches!(error, ReceiptStoreError::Timeout { .. }));
        assert_eq!(health.inflight.load(Ordering::SeqCst), inflight_before + 1);
        assert_eq!(health.failed_total.load(Ordering::SeqCst), 0);
        assert_eq!(health.timed_out_inflight.load(Ordering::SeqCst), 1);
        assert_eq!(health.timed_out_total.load(Ordering::SeqCst), 1);
        assert!(!health.critical_write_poisoned.load(Ordering::SeqCst));

        let (command, mut permit) = receiver.recv()?.dequeue();
        match command {
            ReceiptCommitCommand::Write {
                trusted: _,
                job,
                appends_receipts,
                fail_closed_on_error,
                mut completion,
            } => {
                assert!(appends_receipts);
                assert!(fail_closed_on_error);
                let (respond, _) = job.reject(ReceiptStoreError::Conflict(
                    "late critical write failure".to_string(),
                ));
                let committed = respond(Ok(()), &mut permit);
                assert!(!committed);
                completion.complete();
            }
            _ => return Err("expected queued critical Write command".into()),
        }
        assert!(health.critical_write_poisoned.load(Ordering::SeqCst));
        assert!(health.head_poisoned.load(Ordering::SeqCst));
        assert_eq!(health.timed_out_inflight.load(Ordering::SeqCst), 0);
        assert_eq!(health.timed_out_total.load(Ordering::SeqCst), 1);
        assert_eq!(health.accepted_total.load(Ordering::SeqCst), 1);
        assert_eq!(health.committed_total.load(Ordering::SeqCst), 0);
        assert_eq!(health.failed_total.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[test]
    fn run_write_with_timeout_fails_closed_when_writer_never_drains(
    ) -> Result<(), Box<dyn std::error::Error>> {
        // The hot-path capability snapshot persists through `run_write_with_timeout`.
        // Its bounded metadata variant must fail closed on a wedged writer instead
        // of blocking the caller forever.
        let (sender, _receiver) = receipt_commit_channel();
        let health = Arc::clone(&sender.health);
        let handle = WriterHandle {
            enrollment: enrollment::Selection::Live(actor_test_keys()?),
            sender,
            health: Arc::clone(&health),
            worker: idle_worker(),
            settlement_store_binding: None,
        };
        let inflight_before = health.inflight.load(Ordering::SeqCst);

        let start = std::time::Instant::now();
        let error = handle.run_write_with_timeout(|_connection| Ok(()), Duration::from_millis(250));
        assert!(start.elapsed() < Duration::from_secs(2));

        match error.err().ok_or("expected write timeout error")? {
            ReceiptStoreError::Timeout { operation, .. } => {
                assert_eq!(operation, "sqlite receipt commit write");
            }
            other => {
                return Err(
                    std::io::Error::other(format!("expected timeout error, got {other}")).into(),
                );
            }
        }
        // Ownership of the queued job stays with the actor, so the timeout side
        // must leave inflight elevated (the honest wedged-writer signal).
        assert_eq!(health.inflight.load(Ordering::SeqCst), inflight_before + 1);
        assert_eq!(health.failed_total.load(Ordering::SeqCst), 0);
        assert_eq!(health.timed_out_inflight.load(Ordering::SeqCst), 1);
        assert_eq!(health.timed_out_total.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[test]
    #[allow(
        clippy::expect_used,
        reason = "The test fixture requires its injected clock sample to succeed."
    )]
    fn disconnected_bounded_write_records_writer_death_for_liveness(
    ) -> Result<(), Box<dyn std::error::Error>> {
        // The commit actor accepts a bounded child-receipt write, then dies
        // without responding, disconnecting the caller's response channel. The
        // write must record the writer death so the next pre-dispatch liveness
        // sample reports the writer Dead and denies admission, instead of
        // sampling Healthy once inflight is compensated and failed_total matches
        // accepted_total.
        let (sender, receiver) = receipt_commit_channel();
        let health = Arc::clone(&sender.health);
        let handle = WriterHandle {
            enrollment: enrollment::Selection::Live(actor_test_keys()?),
            sender,
            health: Arc::clone(&health),
            worker: idle_worker(),
            settlement_store_binding: None,
        };
        // Actor thread: take the one queued command and drop it (die mid-flight),
        // which drops the deferred responder and disconnects the caller.
        let actor = std::thread::spawn(move || {
            if let Ok(command) = receiver.recv() {
                drop(command);
            }
            drop(receiver);
        });

        let error =
            handle.run_write_receipt_with_timeout(|_connection| Ok(()), Duration::from_secs(5));
        actor.join().map_err(|_| "actor thread panicked")?;
        assert!(error.is_err(), "a disconnected writer must fail closed");

        let counters = ReceiptCommitActor {
            sender: receipt_commit_channel().0,
            health: Arc::clone(&health),
            worker: idle_worker(),
        }
        .writer_counters();
        assert!(
            counters
                .last_error
                .as_deref()
                .is_some_and(|reason| reason.contains("unavailable")),
            "writer death must be recorded for the liveness probe"
        );
        assert_eq!(
            classify_writer_liveness(
                &counters,
                10_000,
                RECEIPT_COMMIT_ACTOR_CHANNEL_CAPACITY as u64,
                None,
                current_unix_ms().expect("fixture clock"),
            ),
            chio_kernel::ReceiptWriterLiveness::Dead
        );
        Ok(())
    }

    #[test]
    fn disconnected_reseed_flips_writer_liveness_dead_immediately(
    ) -> Result<(), Box<dyn std::error::Error>> {
        // A disconnected admin send (reseed after the commit actor has already
        // exited) is the first observation that the writer is gone. It must flip
        // liveness to Dead now, so the pre-dispatch gate denies admission before
        // a later append reconfirms the death.
        let (_path_dir, path) = chio_test_support::temp_sqlite_path("chio-reseed-dead");
        let mut store = SqliteReceiptStore::open(&path, actor_test_keys()?)?;

        // Replace the live commit actor with one whose receiver is dropped, so
        // the next admin send observes a dead actor. Overwriting the field drops
        // the original sender, letting the original actor thread exit cleanly.
        let (sender, receiver) = receipt_commit_channel();
        drop(receiver);
        store.receipt_commit_actor = ReceiptCommitActor {
            health: Arc::clone(&sender.health),
            sender,
            worker: idle_worker(),
        };

        let error = match store.reseed_verified_head() {
            Ok(()) => return Err("reseed against a dead actor must fail closed".into()),
            Err(error) => error,
        };
        assert!(error.to_string().contains("unavailable"));

        assert_eq!(
            store.writer_liveness(Duration::from_secs(60)),
            chio_kernel::ReceiptWriterLiveness::Dead,
            "a disconnected reseed must flip writer liveness to Dead immediately"
        );

        let _ = std::fs::remove_file(&path);
        Ok(())
    }

    #[test]
    fn run_write_executes_jobs_serially_on_the_writer_thread(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (_path_dir, path) = chio_test_support::temp_sqlite_path("chio-run-write");
        let store = SqliteReceiptStore::open(&path, actor_test_keys()?)?;
        let writer = store.writer_handle();

        let first_thread = writer.run_write(|_connection| Ok(std::thread::current().id()))?;
        let second_thread = writer.run_write(|_connection| Ok(std::thread::current().id()))?;

        assert_eq!(
            first_thread, second_thread,
            "all write jobs must run on the single writer thread"
        );
        assert_ne!(
            first_thread,
            std::thread::current().id(),
            "write jobs must not run on the caller thread"
        );

        // The closure really gets a usable writer connection.
        let journal_mode = writer.run_write(|connection| {
            connection
                .query_row("PRAGMA journal_mode", [], |row| row.get::<_, String>(0))
                .map_err(ReceiptStoreError::from)
        })?;
        assert!(journal_mode.eq_ignore_ascii_case("wal"));

        // Inflight accounting drains back to zero after the jobs complete.
        assert_eq!(
            store
                .receipt_commit_actor
                .health
                .inflight
                .load(Ordering::SeqCst),
            0
        );

        let _ = fs::remove_file(path);
        Ok(())
    }

    #[test]
    fn run_write_fails_closed_when_queue_is_full() -> Result<(), Box<dyn std::error::Error>> {
        let (sender, _receiver) = receipt_commit_channel();
        let health = Arc::clone(&sender.health);
        for _ in 0..RECEIPT_COMMIT_ACTOR_CHANNEL_CAPACITY {
            let (response, _result) = mpsc::sync_channel(1);
            sender.try_send(ReceiptCommitCommand::Flush(response))?;
        }
        let handle = WriterHandle {
            enrollment: enrollment::Selection::Live(actor_test_keys()?),
            sender,
            health: Arc::clone(&health),
            worker: idle_worker(),
            settlement_store_binding: None,
        };

        let error = handle.run_write(|_connection| Ok(()));

        assert!(error
            .err()
            .ok_or("expected queue saturation error")?
            .to_string()
            .contains("sqlite receipt commit queue saturated"));
        assert_eq!(
            health.inflight.load(Ordering::SeqCst),
            0,
            "speculative inflight increment must be undone on saturation"
        );
        assert_eq!(health.saturated_total.load(Ordering::SeqCst), 1);
        Ok(())
    }

    /// A writer-routed `Write` job (liability write, manual checkpoint creation)
    /// must keep `writer_inflight` nonzero for the DURATION of the job, not just
    /// at enqueue, so a health poll during a slow or stuck Write does not report
    /// `inflight: 0` and hide active writer work. The `WriterCommandPermit`
    /// holds the count until the job completes, mirroring the Append path.
    #[test]
    fn write_job_holds_inflight_for_its_duration() -> Result<(), Box<dyn std::error::Error>> {
        let (_path_dir, path) = chio_test_support::temp_sqlite_path("chio-write-inflight");
        let store = SqliteReceiptStore::open(&path, actor_test_keys()?)?;
        let writer = store.writer_handle();

        // Drain any open-time writer activity to a known baseline before running
        // the coordinated job.
        let drained_baseline = wait_until(|| {
            store
                .receipt_commit_actor
                .health
                .inflight
                .load(Ordering::SeqCst)
                == 0
        });
        assert!(drained_baseline, "writer failed to drain to baseline");

        // Coordinate a Write job that blocks inside its closure until released.
        let (started_tx, started_rx) = mpsc::sync_channel::<()>(1);
        let (release_tx, release_rx) = mpsc::sync_channel::<()>(1);
        let worker = std::thread::spawn(move || {
            writer.run_write(move |_connection| {
                // Signal that the job is now executing on the writer thread, then
                // block until the test releases it.
                let _ = started_tx.send(());
                let _ = release_rx.recv();
                Ok(())
            })
        });

        // The job is running: inflight must be nonzero for the DURATION of the
        // Write, not merely at enqueue.
        started_rx.recv().map_err(|_| "write job never started")?;
        assert_eq!(
            store
                .receipt_commit_actor
                .health
                .inflight
                .load(Ordering::SeqCst),
            1,
            "a running Write job must report inflight > 0"
        );

        // Release the job and confirm inflight drains back to baseline. The
        // `WriterCommandPermit` decrements just BEFORE the caller's response is
        // delivered, so this is already at baseline once the worker join
        // returns; poll defensively regardless.
        release_tx.send(())?;
        worker
            .join()
            .map_err(|_| "write worker thread panicked")??;
        let drained = wait_until(|| {
            store
                .receipt_commit_actor
                .health
                .inflight
                .load(Ordering::SeqCst)
                == 0
        });
        assert!(
            drained,
            "inflight must return to baseline after the Write completes"
        );

        let _ = fs::remove_file(path);
        Ok(())
    }

    /// The `WriterCommandPermit` decrement must be SYNCHRONOUS with
    /// caller-return: the guard drops IMMEDIATELY BEFORE each `respond(...)`,
    /// matching the Append path's decrement-then-fan-out ordering
    /// (`commit_receipt_batch`), so caller-return implies the decrement already
    /// happened. If the guard instead dropped at the END of the Write arm (after
    /// `respond(...)` unblocked `run_write`), a caller could return while
    /// `inflight` was still counted, the exact window that would make
    /// `run_write_executes_jobs_serially_on_the_writer_thread` intermittently
    /// observe `inflight == 1`. This asserts the guarantee DIRECTLY and
    /// deterministically (no `wait_until`): right after `run_write` returns,
    /// `inflight` reads 0 on every one of many iterations.
    #[test]
    fn write_decrements_inflight_before_returning_to_caller(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (_path_dir, path) = chio_test_support::temp_sqlite_path("chio-write-inflight-order");
        let store = SqliteReceiptStore::open(&path, actor_test_keys()?)?;
        let writer = store.writer_handle();

        // Drain any open-time writer activity to a known baseline first.
        let drained_baseline = wait_until(|| {
            store
                .receipt_commit_actor
                .health
                .inflight
                .load(Ordering::SeqCst)
                == 0
        });
        assert!(drained_baseline, "writer failed to drain to baseline");

        // Many iterations to expose the ordering race: if the guard dropped
        // AFTER the response reached the caller (while the writer thread still
        // had the head snapshot, error clear, connection drop and catch-up build
        // to run), this load could intermittently observe 1. Because the
        // decrement precedes the response, caller-return happens-before this
        // load and it must read 0 on EVERY iteration with no polling.
        for iteration in 0..512 {
            writer.run_write(|_connection| Ok(()))?;
            let observed = store
                .receipt_commit_actor
                .health
                .inflight
                .load(Ordering::SeqCst);
            assert_eq!(
                observed, 0,
                "caller returned from run_write with inflight still counted \
                 (iteration {iteration}); the decrement must precede the response"
            );
        }

        let _ = fs::remove_file(path);
        Ok(())
    }

    /// Poll `predicate` for up to ~1s (1ms steps), returning whether it held.
    fn wait_until(predicate: impl Fn() -> bool) -> bool {
        for _ in 0..1_000 {
            if predicate() {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        predicate()
    }
}
