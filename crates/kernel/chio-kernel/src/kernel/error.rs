use super::*;

#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct StructuredErrorReport {
    pub code: String,
    pub message: String,
    pub context: serde_json::Value,
    pub suggested_fix: String,
}

impl StructuredErrorReport {
    pub fn new(
        code: impl Into<String>,
        message: impl Into<String>,
        context: serde_json::Value,
        suggested_fix: impl Into<String>,
    ) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            context,
            suggested_fix: suggested_fix.into(),
        }
    }
}

/// Which bounded resource shed. Included in the receipt deny reason and the
/// structured error report so operators can see which policy fired.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverloadResource {
    ReceiptMirror,
    FederationCache,
    VelocityBuckets,
    AdmissionKeys,
    ConcurrencyBuckets,
    SessionJournal,
    StreamBytes,
    StreamChunks,
    Allocation,
}

/// Invalid settlement-runtime installation or mutation.
#[derive(Debug, thiserror::Error, Clone, Copy, PartialEq, Eq)]
pub enum SettlementRuntimeConfigError {
    #[error("settlement drain trust does not contain the current receipt key")]
    MissingCurrentReceiptKey,
    #[error("invalid settlement retry policy: {0}")]
    InvalidRetryPolicy(#[from] chio_settle::RetryPolicyError),
    #[error("settlement observer runtime requires a receipt store")]
    MissingReceiptStore,
    #[error("receipt store lacks timeout-aware atomic settlement observation projection")]
    UnsupportedAtomicProjection,
    #[error("receipt store lacks a settlement backend binding")]
    MissingStoreBinding,
    #[error("receipt store and outcome store use different settlement backend bindings")]
    StoreBindingMismatch,
    #[error("receipt store cannot be replaced while a settlement observer runtime is installed")]
    ReceiptStoreReplacement,
    #[error("receipt store cannot record settlement reconciliations for the settlement ledger")]
    UnsupportedSettlementLedger,
}

impl SettlementRuntimeConfigError {
    const fn as_str(self) -> &'static str {
        match self {
            Self::MissingCurrentReceiptKey => "missing_current_receipt_key",
            Self::InvalidRetryPolicy(_) => "invalid_retry_policy",
            Self::MissingReceiptStore => "missing_receipt_store",
            Self::UnsupportedAtomicProjection => "unsupported_atomic_projection",
            Self::MissingStoreBinding => "missing_store_binding",
            Self::StoreBindingMismatch => "store_binding_mismatch",
            Self::ReceiptStoreReplacement => "receipt_store_replacement",
            Self::UnsupportedSettlementLedger => "unsupported_settlement_ledger",
        }
    }
}

/// A stage of the mediation hot path that can exceed its configured wall-clock
/// budget. Carried in the deadline error and the structured report so operators
/// can see which await ran long.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HotPathStage {
    GuardPipeline,
    Dispatch,
    ReceiptAppend,
}

impl std::fmt::Display for HotPathStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::GuardPipeline => "guard_pipeline",
            Self::Dispatch => "dispatch",
            Self::ReceiptAppend => "receipt_append",
        };
        f.write_str(s)
    }
}

/// Delivery work performed after a receipt is committed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptDeliveryStep {
    Trace,
    Settlement,
    Federation,
    Provenance,
    ExecutionNonce,
    SecurityOutcome,
    SecurityRelease,
}

impl std::fmt::Display for ReceiptDeliveryStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Trace => "trace",
            Self::Settlement => "settlement",
            Self::Federation => "federation",
            Self::Provenance => "provenance",
            Self::ExecutionNonce => "execution_nonce",
            Self::SecurityOutcome => "security_outcome",
            Self::SecurityRelease => "security_release",
        })
    }
}

/// Direction of a wall-clock anomaly detected by a replay store.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplayClockDirection {
    Rollback,
    ForwardJump,
}

impl std::fmt::Display for ReplayClockDirection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rollback => f.write_str("rollback"),
            Self::ForwardJump => f.write_str("forward_jump"),
        }
    }
}

/// The closed reasons a tool server may give for refusing a dispatched call.
/// The kernel signs this text and keeps the outcome unknown: a tool's claim
/// never establishes that no effect occurred.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ToolRefusal {
    #[error("caller is not one live attested process")]
    CallerNotAttested,
    #[error("request conflicts with recorded tool state")]
    Conflict,
    #[error("invalid tool operation")]
    InvalidOperation,
}

/// Errors that can occur during kernel operations.
#[derive(Debug, thiserror::Error)]
pub enum KernelError {
    #[error("durable output is withheld while the kernel is stopped")]
    OutputWithheld,
    #[error(transparent)]
    UntrustedInput(#[from] chio_core::canonical::UntrustedJsonError),
    #[error("unknown session: {0}")]
    UnknownSession(SessionId),

    #[error("session already exists: {0}")]
    SessionAlreadyExists(SessionId),

    #[error("session error: {0}")]
    Session(#[from] SessionError),

    #[error("capability has expired")]
    CapabilityExpired,

    #[error("capability not yet valid")]
    CapabilityNotYetValid,

    #[error("capability has been revoked: {0}")]
    CapabilityRevoked(CapabilityId),

    #[error("capability signature is invalid")]
    InvalidSignature,

    #[error("capability issuer is not a trusted CA")]
    UntrustedIssuer,

    #[error("recovery authority refused")]
    RecoveryAuthorityDenied,

    /// Canonical encoding refused a recovery digest preimage.
    #[error("recovery encoding refused: {0}")]
    RecoveryEncoding(#[source] chio_core::Error),

    #[error("capability issuance failed: {0}")]
    CapabilityIssuanceFailed(String),

    #[error("capability issuance denied: {0}")]
    CapabilityIssuanceDenied(String),

    #[error("requested tool {tool} on server {server} is not in capability scope")]
    OutOfScope { tool: String, server: String },

    #[error("requested resource {uri} is not in capability scope")]
    OutOfScopeResource { uri: String },

    #[error("requested prompt {prompt} is not in capability scope")]
    OutOfScopePrompt { prompt: String },

    #[error("invocation budget exhausted for capability {0}")]
    BudgetExhausted(CapabilityId),

    #[error("captured budget replay denied for capability {0}")]
    CapturedBudgetReplay(CapabilityId),

    #[error("direct tool dispatch is unavailable; use the full evaluation pipeline")]
    DirectDispatchUnavailable,

    #[error("request agent {actual} does not match capability subject {expected}")]
    SubjectMismatch { expected: String, actual: String },

    #[error("delegation chain revoked at ancestor {0}")]
    DelegationChainRevoked(CapabilityId),

    #[error("revocation view snapshot is issued in the future")]
    RevocationSnapshotFuture,
    #[error("revocation view snapshot is stale")]
    RevocationSnapshotStale,
    #[error("governed approval token lifetime exceeds the maximum")]
    GovernedApprovalLifetimeExceeded,

    #[error("delegation admission failed: {0}")]
    DelegationInvalid(String),

    #[error("invalid capability constraint: {0}")]
    InvalidConstraint(String),

    #[error("governed transaction denied: {0}")]
    GovernedTransactionDenied(String),

    #[error("active-response dispatch was rejected: {0}")]
    ResponseDispatchRejected(#[source] chio_security_types::DispatchRejection),

    #[error("active-response dispatch was never committed: {0}")]
    ActiveResponseNeverCommitted(String),

    #[error("guard denied the request: {0}")]
    GuardDenied(String),

    #[error("tool server error: {0}")]
    ToolServerError(String),

    #[error("tool refused the call: {0}")]
    ToolRefused(ToolRefusal),

    #[error("request stream incomplete: {0}")]
    RequestIncomplete(String),

    #[error("invalid receipt metadata: {0}")]
    InvalidReceiptMetadata(String),

    #[error(
        "admitted manifest flow policy or topology requires an installed active defense runtime"
    )]
    FlowRuntimeUnavailable,

    #[error("tool not registered: {0}")]
    ToolNotRegistered(String),

    #[error("resource not registered: {0}")]
    ResourceNotRegistered(String),

    #[error("resource read denied by session roots for {uri}: {reason}")]
    ResourceRootDenied { uri: String, reason: String },

    #[error("prompt not registered: {0}")]
    PromptNotRegistered(String),

    #[error("sampling is disabled by policy")]
    SamplingNotAllowedByPolicy,

    #[error("sampling was not negotiated with the client")]
    SamplingNotNegotiated,

    #[error("sampling context inclusion is not supported by the client")]
    SamplingContextNotSupported,

    #[error("sampling tool use is disabled by policy")]
    SamplingToolUseNotAllowedByPolicy,

    #[error("sampling tool use was not negotiated with the client")]
    SamplingToolUseNotNegotiated,

    #[error("elicitation is disabled by policy")]
    ElicitationNotAllowedByPolicy,

    #[error("elicitation was not negotiated with the client")]
    ElicitationNotNegotiated,

    #[error("elicitation form mode is not supported by the client")]
    ElicitationFormNotSupported,

    #[error("elicitation URL mode was not negotiated with the client")]
    ElicitationUrlNotSupported,

    #[error("{message}")]
    UrlElicitationsRequired {
        message: String,
        elicitations: Vec<CreateElicitationOperation>,
    },

    #[error("roots/list was not negotiated with the client")]
    RootsNotNegotiated,

    #[error("sampling child requests require a ready session-bound parent request")]
    InvalidChildRequestParent,

    #[error("request {request_id} was cancelled: {reason}")]
    RequestCancelled {
        request_id: RequestId,
        reason: String,
    },

    #[error("receipt signing failed: {0}")]
    ReceiptSigningFailed(String),

    #[error("receipt verification failed")]
    ReceiptVerificationFailed(#[source] chio_core::Error),

    #[error("receipt persistence failed: {0}")]
    ReceiptPersistence(#[from] ReceiptStoreError),

    /// The append entered the store, which may commit after returning an error.
    /// Reconcile this exact identity before considering replacement evidence.
    #[error("receipt append outcome unknown for {receipt_id}: {source}")]
    ReceiptAppendOutcomeUnknown {
        receipt_id: String,
        #[source]
        source: Box<KernelError>,
    },

    #[error("post-effect evidence capacity exhausted")]
    PostEffectEvidenceCapacity,

    #[error("post-effect evidence remains pending for {buffered} calls")]
    PostEffectEvidencePending { buffered: usize },

    #[error("post-effect terminal evidence is latched for request {request_id}")]
    PostEffectFaultLatched { request_id: String },

    #[error("durable outcome reconciliation remains pending for operation {operation_id}")]
    DurableOutcomePending { operation_id: String },

    /// The receipt stands even though its subsequent delivery step failed.
    #[error("delivery failed after receipt {receipt_id} at {step}: {source}")]
    DeliveryFailedAfterReceipt {
        receipt_id: String,
        step: ReceiptDeliveryStep,
        #[source]
        source: Box<KernelError>,
    },

    #[error("revocation store error: {0}")]
    RevocationStore(#[from] RevocationStoreError),

    #[error("budget store error: {0}")]
    BudgetStore(#[from] BudgetStoreError),

    #[error("durable admission failed: {0}")]
    DurableAdmission(String),

    /// The request id already names a different retained admission operation.
    #[error(
        "durable admission failed: request id conflicts with retained operation {operation_id}"
    )]
    OperationConflict { operation_id: String },

    /// Recovery preserves the deciding typed source. Global authority and
    /// integrity faults cannot be reclassified from diagnostic prose.
    #[error("durable admission failed: {0}")]
    AdmissionRecovery(#[source] Box<crate::admission_operation::AdmissionRecoveryError>),

    /// A consumed security mutation could not persist its terminal dispatch
    /// outcome, so callers must reconcile before any retry.
    #[error("security dispatch outcome requires reconciliation: {0}")]
    SecurityDispatchOutcomeRecoveryRequired(String),

    /// A finding purchase, status, or recovery gate denied, carrying the
    /// family the deciding seam chose. Reads identically to
    /// [`Self::DurableAdmission`]; the code is what evidence and telemetry
    /// consumers match on.
    #[error("durable admission failed: {0}")]
    FindingDenied(crate::finding_denial::FindingDenial),

    #[error(
        "cross-currency budget enforcement failed: no price oracle configured for {base}/{quote}"
    )]
    NoCrossCurrencyOracle { base: String, quote: String },

    #[error("cross-currency budget enforcement failed: {0}")]
    CrossCurrencyOracle(String),

    #[error("web3 evidence prerequisites unavailable: {0}")]
    Web3EvidenceUnavailable(String),

    #[error("settlement runtime configuration failed: {0}")]
    SettlementConfiguration(#[from] SettlementRuntimeConfigError),

    #[error("settlement drain failed: {0}")]
    SettlementDrain(chio_settle::SettlementRouteError),

    #[error("execution nonce verification failed: {0}")]
    ExecutionNonce(#[source] crate::execution_nonce::ExecutionNonceError),

    #[error("execution nonce store capacity exhausted")]
    ExecutionNonceCapacity,

    #[error("dispatch credential reservation failed: {cause}; {cleanup}")]
    CredentialReservationCleanup {
        #[source]
        cause: Box<KernelError>,
        cleanup: Box<KernelError>,
    },

    #[error("trusted time rejected: {0}")]
    Clock(#[from] chio_security_types::clock::ClockError),

    #[error("financial receipt accounting exceeds grant ceiling: committed {committed}, ceiling {total}")]
    FinancialBudgetExceeded { total: u64, committed: u64 },

    #[error("internal error: {0}")]
    Internal(String),

    /// The original or active local ExemptDsse signing slot is absent.
    #[error("original bilateral signing authority is unavailable")]
    FederationCosignUnavailable,

    #[error("{0}")]
    ApprovalReplay(#[from] crate::governed_approval_replay::ApprovalReplayError),

    #[error("{0}")]
    Dpop(#[from] crate::dpop::DpopError),

    #[error("DPoP proof verification failed: {0}")]
    DpopVerificationFailed(String),

    #[error("runtime admission readiness timed out after {timeout_ms}ms")]
    RuntimeAdmissionReadinessTimeout { timeout_ms: u64 },

    #[error(
        "replay clock {direction} detected in {store}: observed {observed_unix_secs}, high-water {high_water_unix_secs}, maximum tolerated skew {max_tolerated_skew_secs}s"
    )]
    ReplayClockAnomaly {
        store: &'static str,
        direction: ReplayClockDirection,
        observed_unix_secs: i64,
        high_water_unix_secs: i64,
        max_tolerated_skew_secs: u64,
    },

    /// A human-in-the-loop approval token failed to satisfy
    /// the pending approval contract (bad binding, bad signature,
    /// expired, or replayed).
    #[error("approval rejected: {0}")]
    ApprovalRejected(String),

    /// The sync `evaluate_tool_call` path was invoked from a context
    /// where the only available Tokio runtime is a current-thread
    /// runtime. The async tool-dispatch path cannot be safely driven
    /// on a current-thread runtime: bridging via
    /// `futures::executor::block_on` parks the caller's thread, and
    /// Tokio I/O timers / reactor wakers cannot progress on the same
    /// parked thread. Returning a typed error rather than deadlocking
    /// lets callers move the dispatch onto a multi-thread runtime.
    /// The public async `evaluate_tool_call` path is still backed by the
    /// blocking evaluator on this branch, so it is not a current-thread
    /// escape hatch.
    #[error(
        "sync tool-dispatch bridge cannot drive an async tool server on a current-thread \
         Tokio runtime; switch the host to a multi-thread Tokio runtime"
    )]
    SyncBridgeIncompatibleWithCurrentThreadRuntime,

    /// The reserving pre-execution authorization entry point received a request
    /// carrying a presented execution nonce. That entry point mints nonces; it
    /// never settles them. Accepting a presented nonce would silently skip the
    /// reserve path and fall through to dispatch, so it is rejected fail-closed.
    #[error(
        "reserving authorization must not receive a presented execution nonce; this entry \
         point mints nonces, it does not settle them"
    )]
    ReservingAuthorizationRejectsPresentedNonce,

    /// The kernel shed load to stay within its memory budget. Always a deny;
    /// never admits a call and never grows a collection.
    #[error("kernel overloaded: {resource:?} at capacity")]
    Overloaded { resource: OverloadResource },

    /// A mediation-path stage exceeded its configured wall-clock budget. The
    /// invocation is aborted fail-closed through the shared unwind path: budget
    /// holds are reversed and, for a dispatch expiry, the runtime-admission
    /// reservation is retained and marked auditable. Never yields Allow.
    #[error("hot-path deadline exceeded at {stage}: budget {budget_ms}ms")]
    HotPathDeadlineExceeded { stage: HotPathStage, budget_ms: u64 },

    /// The receipt commit writer is wedged, saturated, or dead, as reported by
    /// the receipt-writer watchdog. Enforced at the pre-dispatch readiness gate
    /// so no tool side effect runs while receipts cannot be durably persisted.
    #[error("receipt commit writer unavailable: {0}")]
    ReceiptWriterUnavailable(String),
}

impl KernelError {
    fn report_with_context(
        &self,
        code: &str,
        context: serde_json::Value,
        suggested_fix: impl Into<String>,
    ) -> StructuredErrorReport {
        StructuredErrorReport::new(code, self.to_string(), context, suggested_fix)
    }

    pub fn report(&self) -> StructuredErrorReport {
        match self {
            Self::OutputWithheld => self.report_with_context(
                "CHIO-KERNEL-OUTPUT-WITHHELD",
                serde_json::json!({ "retry_after_resume": true }),
                "Resume the kernel before retrying the retained request with the same identity.",
            ),
            Self::Overloaded { resource } => self.report_with_context(
                "CHIO-KERNEL-OVERLOADED",
                serde_json::json!({ "resource": format!("{resource:?}") }),
                "The kernel shed load to stay within its memory budget. Retry with backoff; \
                 if sustained, raise the process memory budget or scale out.",
            ),
            Self::UnknownSession(session_id) => self.report_with_context(
                "CHIO-KERNEL-UNKNOWN-SESSION",
                serde_json::json!({ "session_id": session_id.to_string() }),
                "Create the session first or reuse a session ID returned by the kernel before issuing follow-up operations.",
            ),
            Self::SessionAlreadyExists(session_id) => self.report_with_context(
                "CHIO-KERNEL-SESSION-ALREADY-EXISTS",
                serde_json::json!({ "session_id": session_id.to_string() }),
                "Use a fresh session ID or drop the duplicate restored record before opening the session.",
            ),
            Self::Session(error) => self.report_with_context(
                "CHIO-KERNEL-SESSION",
                serde_json::json!({ "session_error": error.to_string() }),
                "Inspect the session lifecycle and ordering of operations, then recreate the session if it is no longer valid.",
            ),
            Self::CapabilityExpired => self.report_with_context(
                "CHIO-KERNEL-CAPABILITY-EXPIRED",
                serde_json::json!({}),
                "Refresh or reissue the capability so its validity window includes the current time.",
            ),
            Self::CapabilityNotYetValid => self.report_with_context(
                "CHIO-KERNEL-CAPABILITY-NOT-YET-VALID",
                serde_json::json!({}),
                "Use a capability whose validity window has started, or correct the issuer clock skew if timestamps are wrong.",
            ),
            Self::CapabilityRevoked(capability_id) => self.report_with_context(
                "CHIO-KERNEL-CAPABILITY-REVOKED",
                serde_json::json!({ "capability_id": capability_id }),
                "Request a new non-revoked capability or inspect the revocation record for this capability lineage.",
            ),
            Self::InvalidSignature => self.report_with_context(
                "CHIO-KERNEL-INVALID-SIGNATURE",
                serde_json::json!({}),
                "Reissue the capability or receipt with the correct signing key and verify the payload was not mutated in transit.",
            ),
            Self::UntrustedIssuer => self.report_with_context(
                "CHIO-KERNEL-UNTRUSTED-ISSUER",
                serde_json::json!({}),
                "Configure the issuing CA public key in the kernel trust set or use a capability issued by a trusted authority.",
            ),
            Self::RecoveryAuthorityDenied => self.report_with_context(
                "CHIO-KERNEL-RECOVERY-AUTHORITY-DENIED",
                serde_json::json!({}),
                "Present a current recovery control capability for the selected scope and permission.",
            ),
            Self::RecoveryEncoding(_) => self.report_with_context(
                "CHIO-KERNEL-RECOVERY-ENCODING",
                serde_json::json!({}),
                "Repair the recovery deployment record so every field encodes as canonical JSON.",
            ),
            Self::CapabilityIssuanceFailed(reason) => self.report_with_context(
                "CHIO-KERNEL-CAPABILITY-ISSUANCE-FAILED",
                serde_json::json!({ "reason": reason }),
                "Inspect the issuance pipeline inputs and upstream stores, then retry once the issuing dependency is healthy.",
            ),
            Self::CapabilityIssuanceDenied(reason) => self.report_with_context(
                "CHIO-KERNEL-CAPABILITY-ISSUANCE-DENIED",
                serde_json::json!({ "reason": reason }),
                "Adjust the issuance request so it satisfies the policy, score, or trust requirements enforced by the authority.",
            ),
            Self::OutOfScope { tool, server } => self.report_with_context(
                "CHIO-KERNEL-OUT-OF-SCOPE-TOOL",
                serde_json::json!({ "tool": tool, "server": server }),
                "Issue a capability that grants this tool on this server, or call a tool already inside the granted scope.",
            ),
            Self::OutOfScopeResource { uri } => self.report_with_context(
                "CHIO-KERNEL-OUT-OF-SCOPE-RESOURCE",
                serde_json::json!({ "uri": uri }),
                "Issue a capability/resource grant that matches this URI, or request a resource already inside scope.",
            ),
            Self::OutOfScopePrompt { prompt } => self.report_with_context(
                "CHIO-KERNEL-OUT-OF-SCOPE-PROMPT",
                serde_json::json!({ "prompt": prompt }),
                "Issue a capability/prompt grant that matches this prompt, or request a prompt already inside scope.",
            ),
            Self::BudgetExhausted(capability_id) => self.report_with_context(
                "CHIO-KERNEL-BUDGET-EXHAUSTED",
                serde_json::json!({ "capability_id": capability_id }),
                "Increase the capability budget, wait for the budget window to reset, or lower the cost of the requested operation.",
            ),
            Self::CapturedBudgetReplay(capability_id) => self.report_with_context(
                "CHIO-KERNEL-CAPTURED-BUDGET-REPLAY",
                serde_json::json!({ "capability_id": capability_id }),
                "Use a new request ID. A captured budget authorization cannot be reused by another dispatch.",
            ),
            Self::DirectDispatchUnavailable => self.report_with_context(
                "CHIO-KERNEL-DIRECT-DISPATCH-UNAVAILABLE",
                serde_json::json!({}),
                "Use the full evaluation pipeline so admission, dispatch, compensation, and receipt persistence remain one lifecycle.",
            ),
            Self::SubjectMismatch { expected, actual } => self.report_with_context(
                "CHIO-KERNEL-SUBJECT-MISMATCH",
                serde_json::json!({ "expected": expected, "actual": actual }),
                "Use a capability issued to the requesting subject, or correct the agent identity bound to the request.",
            ),
            Self::DelegationChainRevoked(capability_id) => self.report_with_context(
                "CHIO-KERNEL-DELEGATION-CHAIN-REVOKED",
                serde_json::json!({ "capability_id": capability_id }),
                "Inspect the capability lineage and reissue the chain from a non-revoked ancestor.",
            ),
            Self::RevocationSnapshotFuture => self.report_with_context(
                "urn:chio:error:kernel:revocation-snapshot-future", serde_json::json!({}),
                "Restore trusted time and obtain a current revocation snapshot.",
            ),
            Self::RevocationSnapshotStale => self.report_with_context(
                "urn:chio:error:kernel:revocation-snapshot-stale", serde_json::json!({}),
                "Refresh the revocation snapshot before admitting delegation.",
            ),
            Self::GovernedApprovalLifetimeExceeded => self.report_with_context(
                "urn:chio:error:kernel:governed-approval-lifetime", serde_json::json!({}),
                "Issue an approval whose signed lifetime is within the configured maximum.",
            ),
            Self::DelegationInvalid(reason) => self.report_with_context(
                "CHIO-KERNEL-DELEGATION-INVALID",
                serde_json::json!({ "reason": reason }),
                "Reissue the delegated capability with a valid ancestor snapshot chain, delegator binding, attenuation proof, and delegated scope ceiling.",
            ),
            Self::InvalidConstraint(reason) => self.report_with_context(
                "CHIO-KERNEL-INVALID-CONSTRAINT",
                serde_json::json!({ "reason": reason }),
                "Fix the capability constraint payload so it matches the kernel's supported schema and value rules.",
            ),
            Self::GovernedTransactionDenied(reason) => self.report_with_context(
                "CHIO-KERNEL-GOVERNED-TRANSACTION-DENIED",
                serde_json::json!({ "reason": reason }),
                "Adjust the governed transaction intent so it satisfies the configured approval and policy requirements.",
            ),
            Self::ResponseDispatchRejected(rejection) => self.report_with_context(
                rejection.code(),
                serde_json::json!({ "reason": rejection.to_string() }),
                "Correct the dispatch binding through the response's admission or recovery path.",
            ),
            Self::ActiveResponseNeverCommitted(reason) => self.report_with_context(
                "active_response.never_committed",
                serde_json::json!({
                    "reason": reason,
                    "retryable": false,
                    "redispatch_allowed": false,
                }),
                "Close the expired prepared response without dispatch. The exact executor probe proved that no commit occurred.",
            ),
            Self::GuardDenied(reason) => self.report_with_context(
                "CHIO-KERNEL-GUARD-DENIED",
                serde_json::json!({ "reason": reason }),
                "Adjust the request or policy/guard configuration so the request satisfies the active guard pipeline.",
            ),
            Self::ToolServerError(reason) => self.report_with_context(
                "CHIO-KERNEL-TOOL-SERVER",
                serde_json::json!({ "reason": reason }),
                "Inspect the wrapped tool server logs and protocol compatibility, then retry once the server is healthy.",
            ),
            Self::ToolRefused(refusal) => self.report_with_context(
                "CHIO-KERNEL-TOOL-SERVER",
                serde_json::json!({ "reason": refusal.to_string() }),
                "Correct the caller, request or recorded tool state the server refused.",
            ),
            Self::RequestIncomplete(reason) => self.report_with_context(
                "CHIO-KERNEL-REQUEST-INCOMPLETE",
                serde_json::json!({ "reason": reason }),
                "Resubmit the request with all required fields and protocol state transitions present.",
            ),
            Self::InvalidReceiptMetadata(reason) => self.report_with_context(
                "CHIO-KERNEL-INVALID-RECEIPT-METADATA",
                serde_json::json!({ "reason": reason }),
                "Remove reserved kernel metadata fields; kernel entrypoints derive them from verified registry or admission state.",
            ),
            Self::FlowRuntimeUnavailable => self.report_with_context(
                "CHIO-KERNEL-FLOW-RUNTIME-UNAVAILABLE",
                serde_json::json!({}),
                "Install the governed active-defense runtime before dispatching a flow-required manifest.",
            ),
            Self::ToolNotRegistered(tool) => self.report_with_context(
                "CHIO-KERNEL-TOOL-NOT-REGISTERED",
                serde_json::json!({ "tool": tool }),
                "Register the tool on the target server or update the request to reference an exposed tool.",
            ),
            Self::ResourceNotRegistered(uri) => self.report_with_context(
                "CHIO-KERNEL-RESOURCE-NOT-REGISTERED",
                serde_json::json!({ "uri": uri }),
                "Register the resource provider for this URI or request a resource that is actually exposed by the runtime.",
            ),
            Self::ResourceRootDenied { uri, reason } => self.report_with_context(
                "CHIO-KERNEL-RESOURCE-ROOT-DENIED",
                serde_json::json!({ "uri": uri, "reason": reason }),
                "Expand the session filesystem roots if the access is intentional, or request a resource inside the approved root set.",
            ),
            Self::PromptNotRegistered(prompt) => self.report_with_context(
                "CHIO-KERNEL-PROMPT-NOT-REGISTERED",
                serde_json::json!({ "prompt": prompt }),
                "Register the prompt provider for this prompt name or request a prompt that is actually exposed.",
            ),
            Self::SamplingNotAllowedByPolicy => self.report_with_context(
                "CHIO-KERNEL-SAMPLING-NOT-ALLOWED",
                serde_json::json!({}),
                "Enable sampling in policy if this workflow requires it, or retry without a sampling request.",
            ),
            Self::SamplingNotNegotiated => self.report_with_context(
                "CHIO-KERNEL-SAMPLING-NOT-NEGOTIATED",
                serde_json::json!({}),
                "Negotiate sampling support with the client before issuing sampling operations.",
            ),
            Self::SamplingContextNotSupported => self.report_with_context(
                "CHIO-KERNEL-SAMPLING-CONTEXT-NOT-SUPPORTED",
                serde_json::json!({}),
                "Disable sampling context inclusion or upgrade the client to one that supports the negotiated feature.",
            ),
            Self::SamplingToolUseNotAllowedByPolicy => self.report_with_context(
                "CHIO-KERNEL-SAMPLING-TOOL-USE-NOT-ALLOWED",
                serde_json::json!({}),
                "Enable sampling tool use in policy or retry without delegated tool execution inside the sampling branch.",
            ),
            Self::SamplingToolUseNotNegotiated => self.report_with_context(
                "CHIO-KERNEL-SAMPLING-TOOL-USE-NOT-NEGOTIATED",
                serde_json::json!({}),
                "Negotiate sampling tool-use support with the client before attempting tool execution inside sampling.",
            ),
            Self::ElicitationNotAllowedByPolicy => self.report_with_context(
                "CHIO-KERNEL-ELICITATION-NOT-ALLOWED",
                serde_json::json!({}),
                "Enable elicitation in policy or retry without requesting user input through the kernel.",
            ),
            Self::ElicitationNotNegotiated => self.report_with_context(
                "CHIO-KERNEL-ELICITATION-NOT-NEGOTIATED",
                serde_json::json!({}),
                "Negotiate elicitation support with the client before attempting elicitation operations.",
            ),
            Self::ElicitationFormNotSupported => self.report_with_context(
                "CHIO-KERNEL-ELICITATION-FORM-NOT-SUPPORTED",
                serde_json::json!({}),
                "Switch to a supported elicitation mode or upgrade the client to one that supports form-mode elicitation.",
            ),
            Self::ElicitationUrlNotSupported => self.report_with_context(
                "CHIO-KERNEL-ELICITATION-URL-NOT-SUPPORTED",
                serde_json::json!({}),
                "Switch to a supported elicitation mode or negotiate URL-based elicitation support with the client.",
            ),
            Self::UrlElicitationsRequired {
                message,
                elicitations,
            } => self.report_with_context(
                "CHIO-KERNEL-URL-ELICITATIONS-REQUIRED",
                serde_json::json!({
                    "message": message,
                    "elicitation_count": elicitations.len()
                }),
                "Complete the required URL-based elicitation flow and resubmit the request afterward.",
            ),
            Self::RootsNotNegotiated => self.report_with_context(
                "CHIO-KERNEL-ROOTS-NOT-NEGOTIATED",
                serde_json::json!({}),
                "Negotiate roots/list support with the client before using root-scoped resource protections.",
            ),
            Self::InvalidChildRequestParent => self.report_with_context(
                "CHIO-KERNEL-INVALID-CHILD-REQUEST-PARENT",
                serde_json::json!({}),
                "Create the child request from a ready session-bound parent request that is currently in flight.",
            ),
            Self::RequestCancelled { request_id, reason } => self.report_with_context(
                "CHIO-KERNEL-REQUEST-CANCELLED",
                serde_json::json!({ "request_id": request_id.to_string(), "reason": reason }),
                "Stop using the cancelled request ID and restart the operation if the workflow still needs to continue.",
            ),
            Self::ReceiptSigningFailed(reason) => self.report_with_context(
                "CHIO-KERNEL-RECEIPT-SIGNING-FAILED",
                serde_json::json!({ "reason": reason }),
                "Inspect the kernel signing key configuration and signing payload integrity, then retry receipt generation.",
            ),
            Self::ReceiptVerificationFailed(_) => self.report_with_context(
                "urn:chio:error:attest:receipt-verification-failed",
                serde_json::json!({"rejection":"receipt_verification_failed"}),
                "Restore the authentic receipt evidence and independently selected signer before replaying.",
            ),
            Self::ReceiptPersistence(error) => self.report_with_context(
                "CHIO-KERNEL-RECEIPT-PERSISTENCE",
                serde_json::json!({ "source": error.to_string() }),
                "Check the configured receipt store connectivity, permissions, and schema health before retrying.",
            ),
            Self::ReceiptAppendOutcomeUnknown { receipt_id, source } => self.report_with_context(
                "CHIO-KERNEL-RECEIPT-APPEND-OUTCOME-UNKNOWN",
                serde_json::json!({ "receipt_id": receipt_id, "source": source.to_string() }),
                "Drain the receipt writer and authenticate this receipt's retained record before considering replacement evidence.",
            ),
            Self::PostEffectEvidenceCapacity => self.report_with_context(
                "CHIO-KERNEL-POST-EFFECT-EVIDENCE-CAPACITY",
                serde_json::json!({}),
                "Wait for retained evidence to flush before admitting another non-durable tool call.",
            ),
            Self::PostEffectEvidencePending { buffered } => self.report_with_context(
                "CHIO-KERNEL-POST-EFFECT-EVIDENCE-PENDING",
                serde_json::json!({ "buffered": buffered }),
                "Restore evidence persistence. Recovery and session reporting remain available.",
            ),
            Self::PostEffectFaultLatched { request_id } => self.report_with_context(
                "CHIO-KERNEL-POST-EFFECT-FAULT-LATCHED",
                serde_json::json!({ "request_id": request_id }),
                "Reconcile the retained evidence before permitting new dispatch. Do not repeat this tool call.",
            ),
            Self::DurableOutcomePending { operation_id } => self.report_with_context(
                "CHIO-KERNEL-DURABLE-OUTCOME-PENDING",
                serde_json::json!({ "operation_id": operation_id }),
                "Reconcile the original durable admission. Its saga remains the terminal owner.",
            ),
            Self::DeliveryFailedAfterReceipt { receipt_id, step, source } => self.report_with_context(
                "CHIO-KERNEL-DELIVERY-FAILED-AFTER-RECEIPT",
                serde_json::json!({ "receipt_id": receipt_id, "step": step, "source": source.to_string() }),
                "Reconcile delivery against the committed receipt. Do not repeat the tool call or append a replacement terminal receipt.",
            ),
            Self::RevocationStore(error) => self.report_with_context(
                "CHIO-KERNEL-REVOCATION-STORE",
                serde_json::json!({ "source": error.to_string() }),
                "Check the configured revocation store connectivity, permissions, and schema health before retrying.",
            ),
            Self::BudgetStore(error) => self.report_with_context(
                "CHIO-KERNEL-BUDGET-STORE",
                serde_json::json!({ "source": error.to_string() }),
                "Check the configured budget store connectivity, permissions, and schema health before retrying.",
            ),
            Self::FindingDenied(denial) => self.report_with_context(
                "CHIO-KERNEL-DURABLE-ADMISSION",
                serde_json::json!({ "reason": denial.detail(), "denial": denial.code().as_str() }),
                "Repair the fenced admission authority and reconcile the retained operation before retrying this request ID.",
            ),
            Self::DurableAdmission(reason) => self.report_with_context(
                "CHIO-KERNEL-DURABLE-ADMISSION",
                serde_json::json!({ "reason": reason }),
                "Repair the fenced admission authority and reconcile the retained operation before retrying this request ID.",
            ),
            Self::OperationConflict { operation_id } => self.report_with_context(
                "CHIO-KERNEL-DURABLE-ADMISSION",
                serde_json::json!({
                    "reason": format!("request id conflicts with retained operation {operation_id}"),
                }),
                "Use a new request ID; this one is bound to a different retained operation.",
            ),
            Self::AdmissionRecovery(failure) => self.report_with_context(
                "CHIO-KERNEL-DURABLE-ADMISSION",
                serde_json::json!({ "reason": failure.to_string() }),
                "Repair the fenced admission authority and reconcile the retained operation before retrying this request ID.",
            ),
            Self::SecurityDispatchOutcomeRecoveryRequired(reason) => self.report_with_context(
                "CHIO-KERNEL-SECURITY-DISPATCH-OUTCOME-RECOVERY-REQUIRED",
                serde_json::json!({
                    "reason": reason,
                    "retryable": false,
                    "redispatch_allowed": false,
                    "required_action": "reconcile",
                }),
                "Do not retry or redispatch this request. Reconcile the authoritative security outcome, dispatch phase, and admission operation before deciding any next action.",
            ),
            Self::NoCrossCurrencyOracle { base, quote } => self.report_with_context(
                "CHIO-KERNEL-NO-CROSS-CURRENCY-ORACLE",
                serde_json::json!({ "base": base, "quote": quote }),
                "Configure a price oracle for this currency pair or avoid a cross-currency budget path for this request.",
            ),
            Self::CrossCurrencyOracle(reason) => self.report_with_context(
                "CHIO-KERNEL-CROSS-CURRENCY-ORACLE",
                serde_json::json!({ "reason": reason }),
                "Inspect the price-oracle configuration and upstream quote availability for the requested currency conversion.",
            ),
            Self::Web3EvidenceUnavailable(reason) => self.report_with_context(
                "CHIO-KERNEL-WEB3-EVIDENCE-UNAVAILABLE",
                serde_json::json!({ "reason": reason }),
                "Enable the required receipt-store, checkpoint, and oracle prerequisites before running the web3 evidence path.",
            ),
            Self::SettlementConfiguration(error) => self.report_with_context(
                "CHIO-KERNEL-SETTLEMENT-CONFIGURATION",
                serde_json::json!({ "kind": error.as_str() }),
                "Install a receipt store and outcome store backed by the same atomic settlement writer, then correct the retry policy or backend capability before startup.",
            ),
            Self::SettlementDrain(error) => self.report_with_context(
                "CHIO-KERNEL-SETTLEMENT-DRAIN",
                serde_json::json!({ "class": match error.class() {
                    chio_settle::SettlementRouteErrorClass::Backend => "backend",
                    chio_settle::SettlementRouteErrorClass::Conflict => "conflict",
                    chio_settle::SettlementRouteErrorClass::InvalidRecord => "invalid_record",
                } }),
                "Restore the settlement outcome store; claimed attempts stay leased until their lease lapses and the next drain reclaims them.",
            ),
            Self::FinancialBudgetExceeded { total, committed } => self.report_with_context(
                "urn:chio:error:kernel:financial-budget-exceeded", serde_json::json!({"total": total, "committed": committed}),
                "Reconcile the grant accounting invariant before signing financial evidence.",
            ),
            // Keep the existing registered diagnostic and context on the wire.
            Self::FederationCosignUnavailable => Self::Internal(self.to_string()).report(),
            Self::Internal(reason) => self.report_with_context(
                "CHIO-KERNEL-INTERNAL",
                serde_json::json!({ "reason": reason }),
                "Capture the error report and kernel logs, then treat this as a reproducible kernel bug if it persists.",
            ),
            Self::ApprovalReplay(error) => self.report_with_context(
                error.code(), serde_json::json!({"rejection": error.code()}),
                "Restore approval custody and present an approval within its original signed window.",
            ),
            Self::Dpop(error) => self.report_with_context(
                error.code(), serde_json::json!({ "rejection": error.code() }),
                "Present a fresh proof for the exact invocation and restore replay custody before retrying.",
            ),
            Self::DpopVerificationFailed(reason) => self.report_with_context(
                "CHIO-KERNEL-DPOP-VERIFICATION-FAILED",
                serde_json::json!({ "reason": reason }),
                "Attach a valid DPoP proof bound to the current capability, request, server, and tool before retrying.",
            ),
            Self::RuntimeAdmissionReadinessTimeout { timeout_ms } => self.report_with_context(
                "CHIO-KERNEL-RUNTIME-ADMISSION-READINESS-TIMEOUT",
                serde_json::json!({ "timeout_ms": timeout_ms }),
                "Restore the runtime admission dependency or increase the bounded readiness timeout before retrying.",
            ),
            Self::ExecutionNonce(error) => self.report_with_context(
                error.code().as_ref(),
                serde_json::json!({ "rejection": error.code() }),
                "Present a fresh signed nonce bound to the exact authorized request.",
            ),
            Self::ExecutionNonceCapacity => self.report_with_context(
                "urn:chio:error:kernel:execution-nonce-capacity",
                serde_json::json!({}),
                "Wait for signed nonce windows to expire or increase replay custody capacity.",
            ),
            Self::CredentialReservationCleanup { cause, .. } => {
                let mut report = cause.report();
                if let Some(context) = report.context.as_object_mut() {
                    context.insert("cleanup_failed".into(), serde_json::json!(true));
                } else {
                    report.context = serde_json::json!({ "cause": report.context, "cleanup_failed": true });
                }
                report.message = self.to_string();
                report
            }
            Self::UntrustedInput(error) => self.report_with_context(
                error.code(),
                serde_json::json!({ "rejection": error.code() }),
                "Supply valid bounded JSON matching the admitted input contract.",
            ),
            Self::Clock(error) => self.report_with_context(
                error.code(),
                serde_json::json!({ "rejection": error.code() }),
                "Restore a valid trusted clock or authority window before retrying.",
            ),
            Self::ReplayClockAnomaly {
                store,
                direction,
                observed_unix_secs,
                high_water_unix_secs,
                max_tolerated_skew_secs,
            } => self.report_with_context(
                "CHIO-KERNEL-REPLAY-CLOCK-ANOMALY",
                serde_json::json!({
                    "store": store,
                    "direction": direction,
                    "observed_unix_secs": observed_unix_secs,
                    "high_water_unix_secs": high_water_unix_secs,
                    "max_tolerated_skew_secs": max_tolerated_skew_secs,
                }),
                "Correct the host clock or perform the store's audited replay-state recovery procedure before retrying.",
            ),
            Self::ApprovalRejected(reason) => self.report_with_context(
                "CHIO-KERNEL-APPROVAL-REJECTED",
                serde_json::json!({ "reason": reason }),
                "Obtain a fresh approval token bound to this exact request and retry once a human approver has signed it.",
            ),
            Self::SyncBridgeIncompatibleWithCurrentThreadRuntime => self.report_with_context(
                "CHIO-KERNEL-SYNC-BRIDGE-INCOMPATIBLE",
                serde_json::json!({}),
                "Move the host process to a multi-thread Tokio runtime so block_in_place can drive async tool dispatch. The public async evaluate_tool_call path is still backed by the blocking evaluator on this branch and is not a current-thread runtime workaround.",
            ),
            Self::ReservingAuthorizationRejectsPresentedNonce => self.report_with_context(
                "CHIO-KERNEL-RESERVING-AUTHORIZATION-PRESENTED-NONCE",
                serde_json::json!({}),
                "Submit the reserving authorization request without a presented execution nonce; present the minted nonce to the tool server for settlement instead.",
            ),
            Self::HotPathDeadlineExceeded { stage, budget_ms } => self.report_with_context(
                "CHIO-KERNEL-HOT-PATH-DEADLINE",
                serde_json::json!({ "stage": stage, "budget_ms": budget_ms }),
                "Raise the offending stage budget in [deadlines] if the workload is legitimately slow, or repair the slow guard, tool server, or writer. Do not retry blindly; the request already failed closed.",
            ),
            Self::ReceiptWriterUnavailable(reason) => self.report_with_context(
                "CHIO-KERNEL-RECEIPT-WRITER-UNAVAILABLE",
                serde_json::json!({ "reason": reason }),
                "The receipt commit writer is not durably accepting writes; repair or restart the writer. Requests deny until liveness recovers.",
            ),
        }
    }
}

impl KernelError {
    /// Add this error's finding-denial family to a receipt's admission
    /// metadata, when it carries one.
    ///
    /// A denial that happens at dispatch, after the status changed under a
    /// waiting call, reaches the receipt through this error rather than
    /// through the admission path, so it needs the same record.
    #[must_use]
    pub fn denied_metadata(
        &self,
        metadata: &Option<serde_json::Value>,
    ) -> Option<serde_json::Value> {
        match self {
            Self::FindingDenied(denial) => {
                crate::finding_denial::record_finding_denial(metadata.clone(), denial.code())
            }
            _ => metadata.clone(),
        }
    }
}

impl From<crate::admission_operation::AdmissionOperationError> for KernelError {
    fn from(error: crate::admission_operation::AdmissionOperationError) -> Self {
        Self::DurableAdmission(error.to_string())
    }
}

impl From<crate::security_admission_operation::AdmissionOperationError> for KernelError {
    fn from(error: crate::security_admission_operation::AdmissionOperationError) -> Self {
        match error {
            crate::security_admission_operation::AdmissionOperationError::Conflict(reason) => {
                Self::Internal(format!("security admission operation conflicted: {reason}"))
            }
            error => Self::Internal(format!("security admission operation failed: {error}")),
        }
    }
}

#[cfg(test)]
mod overload_tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "Test and proof fixtures deliberately fail on violated setup invariants."
    )]
    use super::*;

    #[test]
    fn missing_federation_signer_preserves_the_registered_diagnostic() {
        let error = KernelError::FederationCosignUnavailable;
        let report = error.report();
        assert_eq!(report.code, "CHIO-KERNEL-INTERNAL");
        assert_eq!(report.context["reason"], error.to_string());
    }

    #[test]
    fn overloaded_reports_resource_and_fail_closed_code() {
        let err = KernelError::Overloaded {
            resource: OverloadResource::AdmissionKeys,
        };
        let report = err.report();
        assert_eq!(report.code, "CHIO-KERNEL-OVERLOADED");
        assert!(
            err.to_string().contains("AdmissionKeys"),
            "display must name the shed resource: {err}"
        );
        assert_eq!(
            report.context.get("resource").and_then(|v| v.as_str()),
            Some("AdmissionKeys")
        );
    }

    #[test]
    fn settlement_drain_reports_its_failure_class() {
        let error = KernelError::SettlementDrain(chio_settle::SettlementRouteError::Backend {
            detail: "disk full".to_string(),
        });
        let report = error.report();

        assert_eq!(report.code, "CHIO-KERNEL-SETTLEMENT-DRAIN");
        assert_eq!(
            report.context.get("class").and_then(|value| value.as_str()),
            Some("backend")
        );
    }

    #[test]
    fn settlement_configuration_has_operator_guidance() {
        let error = KernelError::SettlementConfiguration(
            SettlementRuntimeConfigError::StoreBindingMismatch,
        );
        let report = error.report();

        assert_eq!(report.code, "CHIO-KERNEL-SETTLEMENT-CONFIGURATION");
        assert_eq!(
            report
                .context
                .get("kind")
                .and_then(serde_json::Value::as_str),
            Some("store_binding_mismatch")
        );
        assert!(!report.suggested_fix.contains("kernel bug"));
    }
}

#[cfg(test)]
mod hot_path_error_taxonomy_tests {
    use super::*;

    #[test]
    fn hot_path_stage_display_is_snake_case() {
        assert_eq!(HotPathStage::GuardPipeline.to_string(), "guard_pipeline");
        assert_eq!(HotPathStage::Dispatch.to_string(), "dispatch");
        assert_eq!(HotPathStage::ReceiptAppend.to_string(), "receipt_append");
    }

    #[test]
    fn hot_path_deadline_exceeded_reports_stable_code() {
        let err = KernelError::HotPathDeadlineExceeded {
            stage: HotPathStage::Dispatch,
            budget_ms: 1500,
        };
        let report = err.report();
        assert_eq!(report.code, "CHIO-KERNEL-HOT-PATH-DEADLINE");
        assert!(err.to_string().contains("dispatch"));
        assert!(err.to_string().contains("1500"));
    }

    #[test]
    fn recovery_authority_denied_reports_stable_code() {
        let err = KernelError::RecoveryAuthorityDenied;
        assert_eq!(err.to_string(), "recovery authority refused");
        let report = err.report();
        assert_eq!(report.code, "CHIO-KERNEL-RECOVERY-AUTHORITY-DENIED");
        assert_eq!(report.context, serde_json::json!({}));
    }

    #[test]
    fn recovery_encoding_retains_the_encoder_cause() {
        let err = KernelError::RecoveryEncoding(chio_core::Error::CanonicalJson(
            "unsupported JSON number".to_string(),
        ));
        assert_eq!(
            err.to_string(),
            "recovery encoding refused: canonical JSON error: unsupported JSON number"
        );
        assert!(matches!(
            std::error::Error::source(&err)
                .and_then(|source| source.downcast_ref::<chio_core::Error>()),
            Some(chio_core::Error::CanonicalJson(reason)) if reason == "unsupported JSON number"
        ));
        assert_eq!(err.report().code, "CHIO-KERNEL-RECOVERY-ENCODING");
    }

    #[test]
    fn receipt_writer_unavailable_reports_stable_code() {
        let err = KernelError::ReceiptWriterUnavailable("writer is Wedged".to_string());
        assert_eq!(err.report().code, "CHIO-KERNEL-RECEIPT-WRITER-UNAVAILABLE");
    }
}
