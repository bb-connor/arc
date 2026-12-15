//! Kernel boundary for authenticated cognition-market pool reservations.
//!
//! The deployment pins one backend that explicitly implements
//! [`QualifiedFindingPoolLedger`]. Implementations must provide atomic or
//! linearizable reservation, terminal settlement, and durable exact replay.
//! Advisory remote budget views must not implement the marker trait.

use chio_core_types::canonical_json_bytes;
use chio_core_types::crypto::{sha256_hex, AuthorityRole, DisjointRoleKeys, PublicKey};
use chio_core_types::receipt::body::ChioReceipt;
use chio_core_types::receipt::lineage::{SignedBodyRef, SignedExportEnvelope, SignedExportPayload};
use chio_core_types::session::{OperationContext, OperationKind};
use chio_swarm_authority::finding_pool::{
    verify_finding_pool_allocation, SignedFindingPoolAllocation, VerifiedFindingPoolAllocation,
};
use chio_swarm_authority::SwarmBudgetPool;
use serde_json::Value;

use crate::finding_purchase::{
    FindingBuyer, FindingCallerBinding, FindingPoolFunding, FindingPurchaseContextView,
    VerifiedFindingPurchase,
};
use crate::ChioKernel;

/// A lookup grants no mutation authority. Only the pending case carries
/// the frozen inputs needed to settle under a renewed original authority.
pub(crate) enum FindingPoolDelivery<T> {
    NonPool,
    Exact,
    Pending(T),
}

/// Maximum time a pool reservation may remain unclaimed before a durable
/// purchase admission must take ownership of it.
pub const FINDING_POOL_CLAIM_WINDOW_MS: u64 = 30_000;
#[path = "finding_pool_clock.rs"]
mod clock;
pub const FINDING_POOL_MUTATION_SCHEMA_V1: &str = "chio.finding.pool-mutation.v1";
pub const FINDING_POOL_DEBIT_AUTHORIZATION_SCHEMA_V1: &str =
    "chio.finding.pool-debit-authorization.v1";
const MAX_PURCHASE_ARGUMENT_DEPTH: usize = 32;
const MAX_PURCHASE_ARGUMENT_NODES: usize = 4_096;
const MAX_PURCHASE_ARGUMENT_BYTES: usize = 1024 * 1024;
const MAX_PURCHASE_CONTEXT_CANONICAL_BYTES: usize = 262_144;
const MAX_PURCHASE_CONTEXT_ENCODED_BYTES: usize =
    MAX_PURCHASE_CONTEXT_CANONICAL_BYTES.div_ceil(3) * 4;
const FINDING_POOL_OUTBOX_DELIVERY_LEASE_MS: u64 = 60_000;
const FINDING_POOL_OUTBOX_BATCH_LIMIT: usize = 200;

/// Purchaser-signed proof of possession for one exact pool reservation.
///
/// The body binds the immutable purchase context to the concrete runtime
/// request and signed allocation. A copied capability and purchase context
/// therefore cannot create or expire a reservation without the purchaser key.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct FindingPoolDebitAuthorization {
    pub schema: String,
    pub purchase_id: String,
    /// Exact canonical signed allocation presented for this authorization.
    pub allocation_envelope_sha256: String,
    pub purchaser_id: String,
    pub purchase_context_sha256: String,
    pub capability_id: String,
    pub server_id: String,
    pub tool_name: String,
    pub arguments_sha256: String,
    pub expected_output_digest: String,
    /// Decimal-string trusted-time deadline for starting a new reservation.
    pub expires_at_unix_ms: String,
}

pub type SignedFindingPoolDebitAuthorization = SignedExportEnvelope<FindingPoolDebitAuthorization>;

impl SignedExportPayload for FindingPoolDebitAuthorization {
    const SCHEMA_ID: &'static str = FINDING_POOL_DEBIT_AUTHORIZATION_SCHEMA_V1;
}

/// Stable subset of a debit authorization that must remain identical across
/// response-loss retries. The deadline and signatures may change. The
/// independently verified allocation body, signer and request must agree.
#[derive(serde::Serialize)]
#[serde(rename_all = "snake_case")]
struct FindingPoolDebitReplayBinding<'a> {
    schema: &'a str,
    purchase_id: &'a str,
    allocation_body_ref: SignedBodyRef,
    purchaser_id: &'a str,
    purchase_context_sha256: &'a str,
    capability_id: &'a str,
    server_id: &'a str,
    tool_name: &'a str,
    arguments_sha256: &'a str,
    expected_output_digest: &'a str,
}

/// Exact state transition committed by a qualified finding-pool ledger.
///
/// Numeric values are decimal strings so the attestation remains I-JSON safe
/// over the complete `u64` domain. A qualifying backend stores the signed Chio
/// receipt for this value in the same transaction as the mutation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct FindingPoolMutation {
    pub schema: String,
    pub kind: FindingPoolMutationKind,
    pub purchase_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    pub allocation_id: String,
    /// Digest of the exact signed allocation originally presented for this debit.
    pub allocation_envelope_sha256: String,
    pub amount_units: String,
    pub currency: String,
    pub state: FindingPoolDebitState,
    pub reserved_after_units: String,
    pub spent_after_units: String,
    pub remaining_after_units: String,
    pub occurred_at_unix_ms: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub durable_admission_operation_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingPoolMutationKind {
    Reserve,
    Claim,
    Finalize,
    Release,
    ExpiredRelease,
}

pub type FindingPoolMutationAttestor<'a> =
    dyn Fn(&FindingPoolMutation) -> Result<ChioReceipt, FindingPoolLedgerError> + 'a;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingPoolDebitReceipt {
    pub purchase_id: String,
    pub allocation_id: String,
    pub allocation_body_ref: SignedBodyRef,
    pub amount_units: u64,
    pub currency: String,
    pub state: FindingPoolDebitState,
    pub reserved_after_units: u64,
    pub spent_after_units: u64,
    pub remaining_after_units: u64,
    pub replayed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingPoolDebitState {
    Reserved,
    Finalized,
    Released,
}

pub use crate::finding_pool_error::FindingPoolLedgerError;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FindingPoolDebitError {
    #[error(transparent)]
    Clock(#[from] chio_security_types::clock::ClockError),
    #[error("kernel emergency stop blocks finding pool debits")]
    EmergencyStopped,
    #[error("finding pool allocation rejected: {0}")]
    Allocation(crate::finding_denial::FindingDenial),
    #[error("finding pool allocation envelope digest mismatch")]
    EnvelopeDigestMismatch,
    #[error("finding pool purchaser identity or key mismatch")]
    PurchaserMismatch,
    #[error("finding pool purchaser authorization rejected: {0}")]
    PurchaserAuthorization(String),
    #[error("finding pool debit currency mismatch")]
    CurrencyMismatch,
    #[error("finding pool debit amount must be positive")]
    ZeroAmount,
    #[error("finding pool allocation authority is not configured")]
    AllocationAuthorityMissing,
    #[error("qualified finding pool ledger is not configured")]
    LedgerMissing,
    #[error("finding pool debit session context rejected: {0}")]
    SessionContext(String),
    #[error("finding pool debit {0} is invalid")]
    InvalidField(&'static str),
    #[error(transparent)]
    Ledger(#[from] FindingPoolLedgerError),
}

pub struct FindingPoolDebitRequest<'a> {
    /// Authenticated session and request identity that will later dispatch the
    /// purchase. The kernel derives tenant identity from this session rather
    /// than trusting caller-provided or thread-local tenant state.
    pub operation_context: &'a OperationContext,
    pub allocation: &'a SignedFindingPoolAllocation,
    pub pool: &'a SwarmBudgetPool,
    /// SHA-256 of the exact canonical signed envelope presented in this request.
    pub expected_allocation_envelope_sha256: &'a str,
    pub purchaser_id: &'a str,
    /// Purchaser proof of possession over this exact debit request.
    pub purchaser_authorization: &'a SignedFindingPoolDebitAuthorization,
    /// Exact purchase inputs handed to the verifier.
    pub purchase_context: FindingPurchaseContextView<'a>,
    /// Canonical portable status proof required whenever the kernel has a
    /// status verifier installed. An exact committed replay does not need
    /// a fresh proof because it cannot consume the pool twice.
    pub status_proof_b64: Option<&'a str>,
}

/// Fully verified debit handed to the qualifying backend.
///
/// Fields are private so callers cannot bypass the artifact verifier and
/// manufacture an authorized debit.
#[derive(Debug, Clone)]
pub struct AuthorizedFindingPoolDebit {
    purchase_id: String,
    tenant_id: Option<String>,
    allocation_id: String,
    allocation_body_ref: SignedBodyRef,
    allocation_envelope_sha256: String,
    debit_request_binding_sha256: String,
    ledger_domain: String,
    pool_id: String,
    pool_sha256: String,
    purchaser_id: String,
    purchaser_key: PublicKey,
    finding_id: String,
    listing_id: String,
    reservation_id: String,
    authoritative_payment_operation_id: String,
    accepted_bid_envelope_sha256: String,
    venue_admission_envelope_sha256: String,
    currency: String,
    signed_amount_units: u64,
    debit_amount_units: u64,
    allocation_issued_at_unix_ms: u64,
    allocation_expires_at_unix_ms: u64,
    debit_requested_at_unix_ms: u64,
    claim_deadline_unix_ms: u64,
}

/// Exact, already-committed debit identity authenticated without consulting
/// mutable purchase-verifier trust roots.
///
/// Fields are private so only the kernel can construct this after verifying
/// the retained allocation signer and purchaser authorization. The ledger
/// compares the verified allocation body reference and stable request digest
/// with the durable reservation before it returns a prior receipt.
pub struct AuthorizedFindingPoolDebitReplay {
    purchaser_key: PublicKey,
    purchase_id: String,
    tenant_id: Option<String>,
    allocation_id: String,
    allocation_body_ref: SignedBodyRef,
    allocation_envelope_sha256: String,
    debit_request_binding_sha256: String,
}

/// Kernel-authenticated claim that moves a short-lived pool reservation into
/// the durable purchase lifecycle immediately before tool dispatch.
#[derive(Debug, Clone)]
pub struct AuthorizedFindingPoolClaim {
    allocation_body_ref: SignedBodyRef,
    purchase_id: String,
    tenant_id: Option<String>,
    finding_id: String,
    listing_id: String,
    reservation_id: String,
    authoritative_payment_operation_id: String,
    accepted_bid_envelope_sha256: String,
    venue_admission_envelope_sha256: String,
    amount_units: u64,
    currency: String,
    claimed_at_unix_ms: u64,
    durable_admission_operation_id: String,
}

/// Kernel-authenticated release for a pool claim whose durable admission has
/// verified that no provider effect occurred.
#[derive(Debug, Clone)]
pub struct AuthorizedFindingPoolRecoveryRelease {
    durable_admission_operation_id: String,
    released_at_unix_ms: u64,
}

/// Kernel-authenticated finalization for a claimed reservation whose durable
/// admission reached dispatch commitment but has no recoverable tool outcome.
#[derive(Debug, Clone)]
pub struct AuthorizedFindingPoolUnknownDispatchTerminal {
    durable_admission_operation_id: String,
    finalized_at_unix_ms: u64,
}

/// Kernel-authenticated delivery terminal for a prior pool reservation.
///
/// Fields are private so callers cannot manufacture a successful or failed
/// delivery decision. Qualified backends can inspect the exact purchase
/// binding through the accessors below.
#[derive(Debug, Clone)]
pub struct AuthorizedFindingPoolTerminal {
    tenant_id: Option<String>,
    accepted_bid_envelope_sha256: String,
    venue_admission_envelope_sha256: String,
    allocation_body_ref: SignedBodyRef,
    durable_admission_operation_id: String,
    purchase_id: String,
    finding_id: String,
    listing_id: String,
    reservation_id: String,
    authoritative_payment_operation_id: String,
    amount_units: u64,
    currency: String,
    decision: FindingPoolTerminalDecision,
    occurred_at_unix_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingPoolTerminalDecision {
    Finalize,
    Release,
}

impl AuthorizedFindingPoolTerminal {
    #[must_use]
    pub fn tenant_id(&self) -> Option<&str> {
        self.tenant_id.as_deref()
    }

    #[must_use]
    pub fn accepted_bid_envelope_sha256(&self) -> &str {
        &self.accepted_bid_envelope_sha256
    }

    #[must_use]
    pub fn venue_admission_envelope_sha256(&self) -> &str {
        &self.venue_admission_envelope_sha256
    }

    #[must_use]
    pub fn allocation_body_ref(&self) -> SignedBodyRef {
        self.allocation_body_ref
    }

    #[must_use]
    pub fn durable_admission_operation_id(&self) -> &str {
        &self.durable_admission_operation_id
    }

    #[must_use]
    pub fn purchase_id(&self) -> &str {
        &self.purchase_id
    }

    #[must_use]
    pub fn finding_id(&self) -> &str {
        &self.finding_id
    }

    #[must_use]
    pub fn listing_id(&self) -> &str {
        &self.listing_id
    }

    #[must_use]
    pub fn reservation_id(&self) -> &str {
        &self.reservation_id
    }

    #[must_use]
    pub fn authoritative_payment_operation_id(&self) -> &str {
        &self.authoritative_payment_operation_id
    }

    #[must_use]
    pub fn amount_units(&self) -> u64 {
        self.amount_units
    }

    #[must_use]
    pub fn currency(&self) -> &str {
        &self.currency
    }

    #[must_use]
    pub fn decision(&self) -> FindingPoolTerminalDecision {
        self.decision
    }

    #[must_use]
    pub fn occurred_at_unix_ms(&self) -> u64 {
        self.occurred_at_unix_ms
    }
}

impl AuthorizedFindingPoolClaim {
    #[must_use]
    pub fn allocation_body_ref(&self) -> SignedBodyRef {
        self.allocation_body_ref
    }

    #[must_use]
    pub fn purchase_id(&self) -> &str {
        &self.purchase_id
    }

    #[must_use]
    pub fn tenant_id(&self) -> Option<&str> {
        self.tenant_id.as_deref()
    }

    #[must_use]
    pub fn finding_id(&self) -> &str {
        &self.finding_id
    }

    #[must_use]
    pub fn listing_id(&self) -> &str {
        &self.listing_id
    }

    #[must_use]
    pub fn reservation_id(&self) -> &str {
        &self.reservation_id
    }

    #[must_use]
    pub fn authoritative_payment_operation_id(&self) -> &str {
        &self.authoritative_payment_operation_id
    }

    #[must_use]
    pub fn accepted_bid_envelope_sha256(&self) -> &str {
        &self.accepted_bid_envelope_sha256
    }

    #[must_use]
    pub fn venue_admission_envelope_sha256(&self) -> &str {
        &self.venue_admission_envelope_sha256
    }

    #[must_use]
    pub fn amount_units(&self) -> u64 {
        self.amount_units
    }

    #[must_use]
    pub fn currency(&self) -> &str {
        &self.currency
    }

    #[must_use]
    pub fn claimed_at_unix_ms(&self) -> u64 {
        self.claimed_at_unix_ms
    }

    #[must_use]
    pub fn durable_admission_operation_id(&self) -> &str {
        &self.durable_admission_operation_id
    }
}

impl AuthorizedFindingPoolRecoveryRelease {
    #[must_use]
    pub fn durable_admission_operation_id(&self) -> &str {
        &self.durable_admission_operation_id
    }

    #[must_use]
    pub fn released_at_unix_ms(&self) -> u64 {
        self.released_at_unix_ms
    }
}

impl AuthorizedFindingPoolUnknownDispatchTerminal {
    #[must_use]
    pub fn durable_admission_operation_id(&self) -> &str {
        &self.durable_admission_operation_id
    }

    #[must_use]
    pub fn finalized_at_unix_ms(&self) -> u64 {
        self.finalized_at_unix_ms
    }
}

impl AuthorizedFindingPoolDebit {
    #[must_use]
    pub fn purchase_id(&self) -> &str {
        &self.purchase_id
    }

    #[must_use]
    pub fn tenant_id(&self) -> Option<&str> {
        self.tenant_id.as_deref()
    }

    #[must_use]
    pub fn allocation_id(&self) -> &str {
        &self.allocation_id
    }

    /// Ledger identity across independent signatures of this allocation.
    #[must_use]
    pub fn allocation_body_ref(&self) -> SignedBodyRef {
        self.allocation_body_ref
    }

    /// Evidence for this specific presentation. Never key a debit or replay by it.
    #[must_use]
    pub fn allocation_envelope_sha256(&self) -> &str {
        &self.allocation_envelope_sha256
    }

    #[must_use]
    pub fn debit_request_binding_sha256(&self) -> &str {
        &self.debit_request_binding_sha256
    }

    #[must_use]
    pub fn ledger_domain(&self) -> &str {
        &self.ledger_domain
    }

    #[must_use]
    pub fn pool_id(&self) -> &str {
        &self.pool_id
    }

    #[must_use]
    pub fn pool_sha256(&self) -> &str {
        &self.pool_sha256
    }

    #[must_use]
    pub fn purchaser_id(&self) -> &str {
        &self.purchaser_id
    }

    #[must_use]
    pub fn purchaser_key(&self) -> &PublicKey {
        &self.purchaser_key
    }

    #[must_use]
    pub fn finding_id(&self) -> &str {
        &self.finding_id
    }

    #[must_use]
    pub fn listing_id(&self) -> &str {
        &self.listing_id
    }

    #[must_use]
    pub fn reservation_id(&self) -> &str {
        &self.reservation_id
    }

    #[must_use]
    pub fn authoritative_payment_operation_id(&self) -> &str {
        &self.authoritative_payment_operation_id
    }

    #[must_use]
    pub fn accepted_bid_envelope_sha256(&self) -> &str {
        &self.accepted_bid_envelope_sha256
    }

    #[must_use]
    pub fn venue_admission_envelope_sha256(&self) -> &str {
        &self.venue_admission_envelope_sha256
    }

    #[must_use]
    pub fn currency(&self) -> &str {
        &self.currency
    }

    #[must_use]
    pub fn signed_amount_units(&self) -> u64 {
        self.signed_amount_units
    }

    #[must_use]
    pub fn debit_amount_units(&self) -> u64 {
        self.debit_amount_units
    }

    #[must_use]
    pub fn allocation_expires_at_unix_ms(&self) -> u64 {
        self.allocation_expires_at_unix_ms
    }

    #[must_use]
    pub fn allocation_issued_at_unix_ms(&self) -> u64 {
        self.allocation_issued_at_unix_ms
    }

    #[must_use]
    pub fn debit_requested_at_unix_ms(&self) -> u64 {
        self.debit_requested_at_unix_ms
    }

    #[must_use]
    pub fn claim_deadline_unix_ms(&self) -> u64 {
        self.claim_deadline_unix_ms
    }
}

impl AuthorizedFindingPoolDebitReplay {
    /// Full Subject key resolved independently for the original purchase.
    #[must_use]
    pub fn purchaser_key(&self) -> &PublicKey {
        &self.purchaser_key
    }

    #[must_use]
    pub fn allocation_id(&self) -> &str {
        &self.allocation_id
    }

    #[must_use]
    pub fn purchase_id(&self) -> &str {
        &self.purchase_id
    }

    #[must_use]
    pub fn tenant_id(&self) -> Option<&str> {
        self.tenant_id.as_deref()
    }

    /// Ledger identity across independent signatures of this allocation.
    #[must_use]
    pub fn allocation_body_ref(&self) -> SignedBodyRef {
        self.allocation_body_ref
    }

    /// Evidence for this specific presentation. Never key a debit or replay by it.
    #[must_use]
    pub fn allocation_envelope_sha256(&self) -> &str {
        &self.allocation_envelope_sha256
    }

    #[must_use]
    pub fn debit_request_binding_sha256(&self) -> &str {
        &self.debit_request_binding_sha256
    }
}

/// Expected claim and settlement for a previously completed admission.
/// The admission receipt is independently authenticated by the caller. It
/// is not the ledger's signed mutation receipt and cannot substitute for it.
pub struct FindingPoolTerminalBinding<'a> {
    pub durable_admission_operation_id: &'a str,
    pub tenant_id: Option<&'a str>,
    pub allocation_body_ref: SignedBodyRef,
    pub purchase_id: &'a str,
    pub finding_id: &'a str,
    pub listing_id: &'a str,
    pub reservation_id: &'a str,
    pub authoritative_payment_operation_id: &'a str,
    pub accepted_bid_envelope_sha256: &'a str,
    pub venue_admission_envelope_sha256: &'a str,
    pub amount_units: u64,
    pub currency: &'a str,
    pub decision: FindingPoolTerminalDecision,
    pub receipt: &'a ChioReceipt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingPoolTerminalState {
    /// The exact claim is still open and requires fresh authorization.
    Pending,
    /// The matching terminal has independently authenticated mutation evidence.
    Exact,
}

// Borrow the selected ledger and the exact verified purchase. A callback
// cannot select another ledger, operation, tenant or allocation for the write.
pub(crate) struct PreparedFindingPoolTerminal<'a> {
    ledger: &'a dyn QualifiedFindingPoolLedger,
    operation_id: &'a str,
    tenant_id: Option<&'a str>,
    allocation_body_ref: SignedBodyRef,
    purchase: &'a VerifiedFindingPurchase,
    caller: PublicKey,
    decision: FindingPoolTerminalDecision,
}

/// The independently enrolled buyer, mandate, and exact allocation have
/// been rechecked after any intervening callbacks. Never serialized.
pub(crate) struct RevalidatedFindingPoolTerminal<'a>(PreparedFindingPoolTerminal<'a>);

pub trait FindingPoolLedger: Send + Sync {
    /// Read only. Match every claim field and the decision. Unknown, ambiguous
    /// or mismatched records must fail. Exact also requires the independently
    /// signed mutation. No clock updates, attestation or outbox work here.
    fn lookup_delivery_terminal(
        &self,
        expected: &FindingPoolTerminalBinding<'_>,
    ) -> Result<FindingPoolTerminalState, FindingPoolLedgerError>;

    /// Whether `purchase_id` already has a durable reservation. A `true`
    /// result only selects the replay path. [`Self::replay_debit`] must still
    /// compare the authenticated bindings before returning the prior receipt.
    fn contains_purchase(&self, purchase_id: &str) -> Result<bool, FindingPoolLedgerError>;

    /// Return the committed debit only for the same tenant, purchase, allocation
    /// body reference and request binding. Preserve the original signed evidence
    /// when a later presentation carries a different valid signature.
    fn replay_debit(
        &self,
        replay: &AuthorizedFindingPoolDebitReplay,
    ) -> Result<FindingPoolDebitReceipt, FindingPoolLedgerError>;

    /// Lists claimed, nonterminal pool reservations by their durable admission
    /// operation id. Results must be strictly ascending, start after the
    /// optional cursor, and contain at most `limit` entries.
    fn list_claimed_admission_operations(
        &self,
        after_operation_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<String>, FindingPoolLedgerError>;

    /// Account by allocation body reference, including on a concurrent retry.
    /// Retain the originally committed envelope digest as physical evidence.
    /// Under the writer lock check for exact replay before any clock update,
    /// cleanup or attestation. For a new debit reject an observation older
    /// than the current floor before relying on its live validity checks.
    fn debit(
        &self,
        debit: &AuthorizedFindingPoolDebit,
        attestor: &FindingPoolMutationAttestor<'_>,
    ) -> Result<FindingPoolDebitReceipt, FindingPoolLedgerError>;

    /// Claim a pending reservation for the durable purchase lifecycle.
    /// Exact replay is idempotent. A timed-out or terminal reservation rejects.
    fn claim(
        &self,
        claim: &AuthorizedFindingPoolClaim,
        attestor: &FindingPoolMutationAttestor<'_>,
    ) -> Result<(), FindingPoolLedgerError>;

    /// Release a claim when its bound durable admission is compensated before
    /// dispatch. Exact replay is idempotent; another terminal fails closed.
    fn release_claimed_before_dispatch(
        &self,
        release: &AuthorizedFindingPoolRecoveryRelease,
        attestor: &FindingPoolMutationAttestor<'_>,
    ) -> Result<(), FindingPoolLedgerError>;

    /// Release a dispatch-committed claim after the kernel durably verifies a
    /// typed no-effect transport result. Backends use the same idempotent
    /// release transition as pre-dispatch compensation.
    fn release_claimed_after_verified_no_effect(
        &self,
        release: &AuthorizedFindingPoolRecoveryRelease,
        attestor: &FindingPoolMutationAttestor<'_>,
    ) -> Result<(), FindingPoolLedgerError> {
        self.release_claimed_before_dispatch(release, attestor)
    }

    /// Finalize a claimed reservation when its durable admission is terminally
    /// outcome-unknown after dispatch commitment. Exact replay is idempotent;
    /// a prior release fails closed. An operation with no pool claim is a no-op.
    fn finalize_claimed_after_unknown_dispatch(
        &self,
        terminal: &AuthorizedFindingPoolUnknownDispatchTerminal,
        attestor: &FindingPoolMutationAttestor<'_>,
    ) -> Result<(), FindingPoolLedgerError>;

    /// Finalize or release a reservation from the kernel's durable delivery
    /// terminal. Exact replay must return the recorded terminal, while an
    /// attempted opposite terminal must fail closed. Compare the exact
    /// original claim atomically before any mutation. If another writer won,
    /// return replayed=true without calling the attestor or changing state.
    /// Only after matching an open claim may the writer advance its clock.
    /// Sign max(observed occurrence, persisted floor) in that transaction.
    fn settle(
        &self,
        terminal: &AuthorizedFindingPoolTerminal,
        attestor: &FindingPoolMutationAttestor<'_>,
    ) -> Result<FindingPoolDebitReceipt, FindingPoolLedgerError>;

    /// Transactionally claim a bounded set of signed mutation receipts that
    /// are not yet copied into the kernel's ordinary receipt log. A backend
    /// shared by several kernel instances must serialize this claim in durable
    /// storage so only one receipt sink can deliver a row during the lease.
    fn claim_pending_mutation_receipts(
        &self,
        claimant_id: &str,
        claimed_at_unix_ms: u64,
        lease_ms: u64,
        limit: usize,
    ) -> Result<Vec<ChioReceipt>, FindingPoolLedgerError>;

    /// Mark a claimed outbox receipt as copied to the ordinary receipt log.
    fn acknowledge_mutation_receipt(
        &self,
        receipt_id: &str,
        claimant_id: &str,
        acknowledged_at_unix_ms: u64,
    ) -> Result<(), FindingPoolLedgerError>;

    /// Whether any mutation receipt still awaits durable projection, including
    /// rows currently held by another live delivery lease.
    fn has_pending_mutation_receipts(&self) -> Result<bool, FindingPoolLedgerError>;
}

/// A historical selection may only authenticate a committed reservation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FindingPoolDebitUse {
    Fresh,
    Historical,
}

/// The independently enrolled allocation and purchaser keys for one purchase.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FindingPoolDebitAuthorities {
    pub allocation: PublicKey,
    pub purchaser: PublicKey,
}

impl FindingPoolDebitAuthorities {
    fn role_pins(&self) -> Result<DisjointRoleKeys, FindingPoolDebitError> {
        DisjointRoleKeys::from_pins([
            (AuthorityRole::FindingPool, self.allocation.clone()),
            (AuthorityRole::Subject, self.purchaser.clone()),
        ])
        .map_err(|_| FindingPoolDebitError::PurchaserMismatch)
    }
}

/// Host trust source installed with the qualified ledger. Scope each decision
/// to the concrete ledger, authenticated tenant, purchase and requested use.
/// Require independent enrollment for both roles. Recover the original pins
/// for historical lookups even across rotation. Reject absent or ambiguous
/// evidence. Never derive pins from a presented artifact, reservation row or
/// the current policy at replay time.
pub trait FindingPoolDebitAuthorityResolver: Send + Sync {
    fn resolve_debit_authorities(
        &self,
        purchase_id: &str,
        tenant_id: Option<&str>,
        usage: FindingPoolDebitUse,
    ) -> Result<FindingPoolDebitAuthorities, FindingPoolLedgerError>;
}

struct VerifiedDebitRequest {
    allocation: VerifiedFindingPoolAllocation,
    allocation_envelope_sha256: String,
    purchaser_key: PublicKey,
    authorization_expires_at: u64,
    debit_request_binding_sha256: String,
}

/// Marker for an audited atomic or linearizable durable backend.
///
/// Advisory or eventually consistent remote budget views must not implement
/// this trait and therefore cannot use the hard-ceiling entry point.
pub trait QualifiedFindingPoolLedger: FindingPoolLedger {
    /// Resolve pins through the deployment's independent trust source.
    fn debit_authority_resolver(&self) -> &dyn FindingPoolDebitAuthorityResolver;

    /// Stable authority-selected namespace for the one ledger deployment that
    /// may account for a signed allocation.
    fn ledger_domain(&self) -> &str;

    /// Authority-visible identity of this concrete durable store. It binds an
    /// externally held signing identity to the canonical database identity, so
    /// copying the database alone cannot copy the qualifying store identity.
    /// Allocation envelopes bind it so two stores cannot spend the same
    /// allocation merely by reusing a deployment domain string.
    fn ledger_store_binding_sha256(&self) -> &str;

    /// Persist and return a nondecreasing trusted-time floor for allocation
    /// validity. The floor must survive ledger restart so a wall-clock rollback
    /// cannot revive an allocation whose expiry was already observed.
    fn advance_trusted_time_floor(
        &self,
        observed_unix_ms: u64,
    ) -> Result<u64, FindingPoolLedgerError>;

    /// Observe a signed but expired attempt without authorizing a debit.
    /// Under the writer lock, an existing purchase returns true, untouched,
    /// and the caller must validate the full historical binding. Otherwise
    /// advance just the time floor and return false. Never attest or reclaim.
    fn observe_expired_debit(
        &self,
        purchase_id: &str,
        observed_unix_ms: u64,
    ) -> Result<bool, FindingPoolLedgerError>;

    /// Bind this ledger to the one public key authorized to sign mutation
    /// receipts. Reopening with the same key is idempotent; a different key
    /// fails closed during installation, before any mutation can run.
    fn bind_receipt_authority(
        &self,
        authority: &chio_core::crypto::PublicKey,
    ) -> Result<(), FindingPoolLedgerError>;

    /// Atomically validate and bind the mutation-receipt authority and durable
    /// sink. A failed installation must not persist either half.
    fn bind_receipt_configuration(
        &self,
        authority: &chio_core::crypto::PublicKey,
        receipt_sink_id: &str,
    ) -> Result<(), FindingPoolLedgerError>;

    /// Bind this ledger to the one durable ordinary receipt sink that receives
    /// every signed mutation receipt. Reopening with the same sink is
    /// idempotent; a different sink fails closed before any mutation can run.
    fn bind_receipt_sink(&self, receipt_sink_id: &str) -> Result<(), FindingPoolLedgerError>;
}

impl ChioKernel {
    fn require_finding_pool_debit_active(&self) -> Result<(), FindingPoolDebitError> {
        if self.is_emergency_stopped() {
            Err(FindingPoolDebitError::EmergencyStopped)
        } else {
            Ok(())
        }
    }

    /// Reserve a signed finding pool allocation through this deployment's
    /// configured ledger, verifiers, trust roots, and trusted wall clock.
    pub fn debit_finding_pool_purchase(
        &self,
        request: FindingPoolDebitRequest<'_>,
    ) -> Result<FindingPoolDebitReceipt, FindingPoolDebitError> {
        self.require_finding_pool_debit_active()?;
        let session_id = request.operation_context.session_id.clone();
        self.with_session(&session_id, |session| {
            session
                .with_operation_boundary(
                    request.operation_context,
                    OperationKind::ToolCall,
                    |snapshot| {
                        let tenant_id = crate::kernel::extract_tenant_id_from_auth_context(
                            &snapshot.auth_context,
                        );
                        self.debit_finding_pool_purchase_with_session(&request, tenant_id)
                    },
                )
                .map_err(crate::KernelError::from)
        })
        .map_err(|error| FindingPoolDebitError::SessionContext(error.to_string()))?
    }

    fn debit_finding_pool_purchase_with_session(
        &self,
        request: &FindingPoolDebitRequest<'_>,
        tenant_id: Option<String>,
    ) -> Result<FindingPoolDebitReceipt, FindingPoolDebitError> {
        if request.operation_context.agent_id
            != request.purchase_context.capability.subject.to_hex()
        {
            return Err(FindingPoolDebitError::PurchaserMismatch);
        }
        let ledger = self
            .finding_pool_ledger()
            .ok_or(FindingPoolDebitError::LedgerMissing)?;
        require_hex64(
            request.expected_allocation_envelope_sha256,
            "expected_allocation_envelope_sha256",
        )?;
        let candidate_purchase_id = &request.purchaser_authorization.body.purchase_id;
        require_identifier(candidate_purchase_id, "authorization.purchase_id")?;
        let committed_purchase = ledger
            .contains_purchase(candidate_purchase_id)
            .map_err(FindingPoolDebitError::Ledger)?;
        // Check the signed window and signatures at the allocation's own
        // issuance instant. Only the fresh branch checks liveness against
        // the trusted clock and can authorize a reservation.
        let allocation = &request.allocation.body;
        let structural_time = allocation.issued_at_unix_ms;
        // A concurrent commit can turn an admission refusal or an atomic
        // debit into a replay. Each replay requires the original pins.
        let replay = |tenant_id: Option<String>| {
            let verified = self.verify_finding_pool_debit_request(
                request,
                ledger,
                tenant_id.as_deref(),
                FindingPoolDebitUse::Historical,
                structural_time,
            )?;
            let replay = AuthorizedFindingPoolDebitReplay {
                purchase_id: candidate_purchase_id.clone(),
                tenant_id,
                allocation_id: verified.allocation.allocation_id,
                allocation_body_ref: verified.allocation.body_ref,
                allocation_envelope_sha256: verified.allocation_envelope_sha256,
                purchaser_key: verified.purchaser_key,
                debit_request_binding_sha256: verified.debit_request_binding_sha256,
            };
            Self::replay_finding_pool_debit(ledger, &replay).map_err(FindingPoolDebitError::Ledger)
        };
        if committed_purchase {
            return replay(tenant_id);
        }
        let VerifiedDebitRequest {
            allocation: verified,
            allocation_envelope_sha256,
            purchaser_key,
            authorization_expires_at,
            debit_request_binding_sha256,
        } = self.verify_finding_pool_debit_request(
            request,
            ledger,
            tenant_id.as_deref(),
            FindingPoolDebitUse::Fresh,
            structural_time,
        )?;
        let purchase = self
            .verify_purchase_context_for_pool(None, &request.purchase_context, &purchaser_key)
            .map_err(FindingPoolDebitError::Allocation)?;
        require_identifier(&purchase.purchase_intent_id, "purchase_intent_id")?;
        require_identifier(&purchase.reservation_id, "reservation_id")?;
        require_identifier(
            &purchase.authoritative_payment_operation_id,
            "authoritative_payment_operation_id",
        )?;
        require_hex64(&purchase.finding_id, "finding_id")?;
        require_identifier(&purchase.listing_id, "listing_id")?;
        require_hex64(
            &purchase.accepted_bid_envelope_sha256,
            "accepted_bid_envelope_sha256",
        )?;
        require_hex64(
            &purchase.venue_admission_envelope_sha256,
            "venue_admission_envelope_sha256",
        )?;
        if purchase.accepted_price.units == 0 {
            return Err(FindingPoolDebitError::ZeroAmount);
        }
        let payer_key = PublicKey::from_text(&purchase.payer_key_hex)
            .map_err(|_| FindingPoolDebitError::InvalidField("payer_key_hex"))?;
        if purchase.purchase_intent_id != *candidate_purchase_id
            || payer_key.as_bytes() != purchaser_key.as_bytes()
        {
            return Err(FindingPoolDebitError::PurchaserMismatch);
        }
        if verified.currency != purchase.accepted_price.currency {
            return Err(FindingPoolDebitError::CurrencyMismatch);
        }
        // Preserve the fenced observation. The ledger excludes existing
        // purchases under its writer lock before checking the floor or
        // performing cleanup. Never raise a regressed reading to the floor.
        let trusted_now_unix_ms = self.read_authority_time()?.get();
        let authorization_expired = trusted_now_unix_ms >= authorization_expires_at;
        if authorization_expired || trusted_now_unix_ms >= verified.expires_at_unix_ms {
            // An expired attempt cannot reach debit. Persist its observation
            // alone unless a concurrent purchase now requires exact replay.
            if ledger.observe_expired_debit(candidate_purchase_id, trusted_now_unix_ms)? {
                return replay(tenant_id);
            }
            if authorization_expired {
                return Err(FindingPoolDebitError::PurchaserAuthorization(
                    "authorization expired before reservation".to_owned(),
                ));
            }
            return Err(FindingPoolLedgerError::AllocationNotLive.into());
        }
        if trusted_now_unix_ms < allocation.issued_at_unix_ms {
            return Err(FindingPoolLedgerError::AllocationNotLive.into());
        }
        let debit = AuthorizedFindingPoolDebit {
            purchase_id: purchase.purchase_intent_id.clone(),
            tenant_id,
            allocation_id: verified.allocation_id,
            allocation_body_ref: verified.body_ref,
            allocation_envelope_sha256,
            debit_request_binding_sha256,
            ledger_domain: verified.ledger_domain,
            pool_id: verified.pool_id,
            pool_sha256: verified.pool_sha256,
            purchaser_id: verified.purchaser_id,
            purchaser_key,
            finding_id: purchase.finding_id.clone(),
            listing_id: purchase.listing_id.clone(),
            reservation_id: purchase.reservation_id.clone(),
            authoritative_payment_operation_id: purchase.authoritative_payment_operation_id.clone(),
            accepted_bid_envelope_sha256: purchase.accepted_bid_envelope_sha256.clone(),
            venue_admission_envelope_sha256: purchase.venue_admission_envelope_sha256.clone(),
            currency: verified.currency,
            signed_amount_units: verified.amount_units,
            debit_amount_units: purchase.accepted_price.units,
            allocation_issued_at_unix_ms: allocation.issued_at_unix_ms,
            allocation_expires_at_unix_ms: verified.expires_at_unix_ms,
            debit_requested_at_unix_ms: trusted_now_unix_ms,
            claim_deadline_unix_ms: clock::claim_deadline(
                trusted_now_unix_ms,
                verified.expires_at_unix_ms,
            )?,
        };
        if let Err(reason) = self.verify_purchase_admission_for_pool(
            None,
            &request.purchase_context,
            &purchase,
            trusted_now_unix_ms / 1_000,
        ) {
            if ledger
                .contains_purchase(debit.purchase_id())
                .map_err(FindingPoolDebitError::Ledger)?
            {
                return replay(debit.tenant_id);
            }
            return Err(FindingPoolDebitError::Allocation(reason));
        }
        if let Err(reason) = self.verify_finding_status_for_pool(
            request.status_proof_b64,
            &purchase.finding_id,
            &purchase.expected_status_feed_id,
            trusted_now_unix_ms / 1_000,
        ) {
            if ledger
                .contains_purchase(debit.purchase_id())
                .map_err(FindingPoolDebitError::Ledger)?
            {
                return replay(debit.tenant_id);
            }
            return Err(FindingPoolDebitError::Allocation(reason));
        }
        let receipt = self.commit_finding_pool_debit(ledger, &debit)?;
        if receipt.replayed {
            return replay(debit.tenant_id);
        }
        Ok(receipt)
    }

    fn verify_finding_pool_debit_request(
        &self,
        request: &FindingPoolDebitRequest<'_>,
        ledger: &dyn QualifiedFindingPoolLedger,
        tenant_id: Option<&str>,
        usage: FindingPoolDebitUse,
        structural_time: u64,
    ) -> Result<VerifiedDebitRequest, FindingPoolDebitError> {
        let purchase_id = &request.purchaser_authorization.body.purchase_id;
        let pins = ledger
            .debit_authority_resolver()
            .resolve_debit_authorities(purchase_id, tenant_id, usage)?;
        if usage == FindingPoolDebitUse::Fresh {
            // The active deployment restriction can only deny a new debit.
            let configured = self
                .finding_pool_allocation_authority()
                .ok_or(FindingPoolDebitError::AllocationAuthorityMissing)?;
            if configured.as_bytes() != pins.allocation.as_bytes() {
                return Err(FindingPoolDebitError::Allocation(
                    crate::finding_denial::FindingDenial::authority_invalid(
                        "finding pool allocation authority differs from the configured key",
                    ),
                ));
            }
        }
        let keys = pins.role_pins()?;
        if request.allocation.signer != pins.allocation.id() {
            return Err(FindingPoolDebitError::Allocation(
                crate::finding_denial::FindingDenial::authority_invalid(
                    "finding pool allocation signer differs from the pinned key",
                ),
            ));
        }
        let allocation = verify_finding_pool_allocation(
            request.allocation,
            request.pool,
            &keys,
            ledger.ledger_domain(),
            ledger.ledger_store_binding_sha256(),
            structural_time,
        )
        .map_err(|error| {
            FindingPoolDebitError::Allocation(
                crate::finding_denial::FindingDenial::authority_invalid(error.runtime_detail()),
            )
        })?;
        let allocation_envelope_sha256 = allocation_evidence_digest(request.allocation)?;
        if allocation_envelope_sha256 != request.expected_allocation_envelope_sha256 {
            return Err(FindingPoolDebitError::EnvelopeDigestMismatch);
        }
        if allocation.purchaser_id != request.purchaser_id
            || allocation.purchaser_key != request.purchase_context.capability.subject
            || allocation.purchaser_key != pins.purchaser.id()
        {
            return Err(FindingPoolDebitError::PurchaserMismatch);
        }
        let (authorization_expires_at, debit_request_binding_sha256) =
            verify_purchaser_authorization(
                request,
                purchase_id,
                &pins.purchaser,
                &keys,
                allocation.body_ref,
            )?;
        Ok(VerifiedDebitRequest {
            allocation,
            allocation_envelope_sha256,
            purchaser_key: pins.purchaser,
            authorization_expires_at,
            debit_request_binding_sha256,
        })
    }

    fn replay_finding_pool_debit(
        ledger: &dyn QualifiedFindingPoolLedger,
        replay: &AuthorizedFindingPoolDebitReplay,
    ) -> Result<FindingPoolDebitReceipt, FindingPoolLedgerError> {
        let receipt = ledger.replay_debit(replay)?;
        if !receipt.replayed
            || receipt.purchase_id != replay.purchase_id
            || receipt.allocation_id != replay.allocation_id
            || receipt.allocation_body_ref != replay.allocation_body_ref
        {
            return Err(FindingPoolLedgerError::ReplayConflict);
        }
        Ok(receipt)
    }

    fn commit_finding_pool_debit(
        &self,
        ledger: &dyn QualifiedFindingPoolLedger,
        debit: &AuthorizedFindingPoolDebit,
    ) -> Result<FindingPoolDebitReceipt, FindingPoolLedgerError> {
        let attestor = |mutation: &FindingPoolMutation| {
            self.build_finding_pool_mutation_receipt(mutation)
                .map_err(|error| FindingPoolLedgerError::Receipt(error.to_string()))
        };
        let receipt = ledger.debit(debit, &attestor)?;
        if receipt.purchase_id != debit.purchase_id
            || receipt.allocation_id != debit.allocation_id
            || receipt.allocation_body_ref != debit.allocation_body_ref
        {
            return Err(FindingPoolLedgerError::ReplayConflict);
        }
        // Leave uncertain outcomes to explicit reconciliation. A racing
        // replay must never drain the outbox.
        if !receipt.replayed {
            self.flush_finding_pool_mutation_receipts(ledger)?;
        }
        Ok(receipt)
    }

    fn flush_finding_pool_mutation_receipts(
        &self,
        ledger: &dyn QualifiedFindingPoolLedger,
    ) -> Result<(), FindingPoolLedgerError> {
        self.drain_finding_pool_mutation_receipts(ledger)
            .map(|_| ())
    }

    fn drain_finding_pool_mutation_receipts(
        &self,
        ledger: &dyn QualifiedFindingPoolLedger,
    ) -> Result<usize, FindingPoolLedgerError> {
        let _flush_guard = self
            .finding_pool_mutation_receipt_flush_lock
            .lock()
            .map_err(|_| FindingPoolLedgerError::MutationReceiptFlushPoisoned)?;
        let durable_store_configured = self
            .with_receipt_store(|_| Ok(()))
            .map_err(|error| FindingPoolLedgerError::Receipt(error.to_string()))?
            .is_some();
        if !durable_store_configured {
            return Err(FindingPoolLedgerError::DurableReceiptStoreMissing);
        }
        let mut drained = 0_usize;
        for _ in 0..FINDING_POOL_OUTBOX_BATCH_LIMIT {
            let claimed_at = self.read_authority_time()?.get();
            let mut claimed = ledger.claim_pending_mutation_receipts(
                &self.finding_pool_outbox_worker_id,
                claimed_at,
                FINDING_POOL_OUTBOX_DELIVERY_LEASE_MS,
                1,
            )?;
            let Some(receipt) = claimed.pop() else {
                break;
            };
            self.record_chio_receipt_without_settlement_once(&receipt)
                .map_err(|error| FindingPoolLedgerError::Receipt(error.to_string()))?;
            ledger.acknowledge_mutation_receipt(
                &receipt.id,
                &self.finding_pool_outbox_worker_id,
                self.read_authority_time()?.get(),
            )?;
            drained = drained.checked_add(1).ok_or_else(|| {
                FindingPoolLedgerError::Receipt(
                    "finding pool mutation receipt count overflowed".to_owned(),
                )
            })?;
        }
        Ok(drained)
    }

    pub(crate) fn reconcile_finding_pool_mutation_receipts(
        &self,
    ) -> Result<usize, crate::KernelError> {
        let Some(ledger) = self.finding_pool_ledger() else {
            return Ok(0);
        };
        let mut reconciled = 0_usize;
        loop {
            let drained = self
                .drain_finding_pool_mutation_receipts(ledger)
                .map_err(|error| {
                    crate::KernelError::DurableAdmission(format!(
                        "finding pool receipt outbox reconciliation failed: {error}"
                    ))
                })?;
            reconciled = reconciled.checked_add(drained).ok_or_else(|| {
                crate::KernelError::DurableAdmission(
                    "finding pool receipt reconciliation count overflow".to_owned(),
                )
            })?;
            if drained < FINDING_POOL_OUTBOX_BATCH_LIMIT {
                if ledger.has_pending_mutation_receipts().map_err(|error| {
                    crate::KernelError::DurableAdmission(format!(
                        "finding pool receipt outbox state check failed: {error}"
                    ))
                })? {
                    return Err(crate::KernelError::DurableAdmission(
                        "finding pool receipt outbox reconciliation is still leased".to_owned(),
                    ));
                }
                return Ok(reconciled);
            }
        }
    }

    /// Only an authenticated non-pool mandate bypasses the pool. An absent
    /// ledger or missing reservation never determines the funding route.
    fn funding_ledger(
        &self,
        binding: &FindingCallerBinding<'_>,
        purchase: &VerifiedFindingPurchase,
        operation_id: &str,
        tenant_id: Option<&str>,
        caller: &PublicKey,
    ) -> Result<Option<(&dyn QualifiedFindingPoolLedger, SignedBodyRef)>, FindingPoolLedgerError>
    {
        if operation_id.is_empty() {
            return Err(FindingPoolLedgerError::DurableAdmissionRequired);
        }
        // Funding is authenticated for the bound caller's own operation.
        if binding.durable_operation_id != operation_id || binding.tenant_id != tenant_id {
            return Err(FindingPoolLedgerError::PoolBindingConflict);
        }
        // Self-pay requires the independently enrolled Subject.
        if caller.to_text() != purchase.payer_key_hex {
            return Err(FindingPoolLedgerError::PoolBindingConflict);
        }
        let funding = self.verified_finding_pool_funding(binding, purchase, caller)?;
        let ledger = self.finding_pool_ledger();
        match funding {
            FindingPoolFunding::NonPool => {
                if let Some(ledger) = ledger {
                    if ledger.contains_purchase(&purchase.purchase_intent_id)? {
                        return Err(FindingPoolLedgerError::PoolBindingConflict);
                    }
                }
                Ok(None)
            }
            FindingPoolFunding::Pool {
                ledger_domain,
                ledger_store_binding_sha256,
                allocation_body_ref,
            } => {
                let ledger = ledger.ok_or(FindingPoolLedgerError::ReservationMissing)?;
                if ledger_domain.is_empty() || ledger_domain != ledger.ledger_domain() {
                    return Err(FindingPoolLedgerError::LedgerDomainMismatch);
                }
                if ledger_store_binding_sha256 != ledger.ledger_store_binding_sha256()
                    || ledger_store_binding_sha256.len() != 64
                    || !ledger_store_binding_sha256
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    return Err(FindingPoolLedgerError::LedgerStoreBindingMismatch);
                }
                if !ledger.contains_purchase(&purchase.purchase_intent_id)? {
                    return Err(FindingPoolLedgerError::ReservationMissing);
                }
                Ok(Some((ledger, allocation_body_ref)))
            }
        }
    }

    /// Transfer a pending pool reservation into the durable delivery
    /// lifecycle. This runs only after all immediate dispatch revalidation.
    pub(crate) fn claim_finding_pool_delivery(
        &self,
        FindingBuyer {
            binding,
            key: caller,
        }: FindingBuyer<'_>,
        purchase: &VerifiedFindingPurchase,
        tenant_id: Option<&str>,
        trusted_now_unix_ms: u64,
        durable_admission_operation_id: Option<&str>,
        mut require_fresh: impl FnMut() -> Result<(), FindingPoolLedgerError>,
    ) -> Result<(), FindingPoolLedgerError> {
        let durable_admission_operation_id = durable_admission_operation_id
            .ok_or(FindingPoolLedgerError::DurableAdmissionRequired)?;
        let Some((ledger, allocation_body_ref)) = self.funding_ledger(
            binding,
            purchase,
            durable_admission_operation_id,
            tenant_id,
            caller,
        )?
        else {
            return require_fresh();
        };
        // The floor is itself a mutation. Renew after funding and
        // ledger callbacks, then again after updating the floor.
        require_fresh()?;
        let trusted_now_unix_ms = ledger.advance_trusted_time_floor(trusted_now_unix_ms)?;
        let claim = AuthorizedFindingPoolClaim {
            purchase_id: purchase.purchase_intent_id.clone(),
            tenant_id: tenant_id.map(str::to_owned),
            allocation_body_ref,
            finding_id: purchase.finding_id.clone(),
            listing_id: purchase.listing_id.clone(),
            reservation_id: purchase.reservation_id.clone(),
            authoritative_payment_operation_id: purchase.authoritative_payment_operation_id.clone(),
            accepted_bid_envelope_sha256: purchase.accepted_bid_envelope_sha256.clone(),
            venue_admission_envelope_sha256: purchase.venue_admission_envelope_sha256.clone(),
            amount_units: purchase.accepted_price.units,
            currency: purchase.accepted_price.currency.clone(),
            claimed_at_unix_ms: trusted_now_unix_ms,
            durable_admission_operation_id: durable_admission_operation_id.to_owned(),
        };
        let attestor = |mutation: &FindingPoolMutation| {
            self.build_finding_pool_mutation_receipt(mutation)
                .map_err(|error| FindingPoolLedgerError::Receipt(error.to_string()))
        };
        // The claim and its signed outbox receipt are one backend transaction.
        // Do not copy the outbox into the ordinary receipt log here: that copy
        // is fallible work after the claim and before tool dispatch. The next
        // pool operation drains it, while the durable signed outbox already
        // preserves the audit record across a crash.
        require_fresh()?;
        ledger.claim(&claim, &attestor)?;
        require_fresh()
    }

    /// Release any pool claim bound to an admission that is durably
    /// compensated before dispatch. The pool release is committed first so a
    /// failed release leaves the admission recoverable for the next sweep.
    pub(crate) fn release_finding_pool_claim_before_dispatch(
        &self,
        durable_admission_operation_id: &str,
        trusted_now_unix_ms: u64,
    ) -> Result<(), FindingPoolLedgerError> {
        let Some(ledger) = self.finding_pool_ledger() else {
            return Ok(());
        };
        let trusted_now_unix_ms = ledger.advance_trusted_time_floor(trusted_now_unix_ms)?;
        self.flush_finding_pool_mutation_receipts(ledger)?;
        let release = AuthorizedFindingPoolRecoveryRelease {
            durable_admission_operation_id: durable_admission_operation_id.to_owned(),
            released_at_unix_ms: trusted_now_unix_ms,
        };
        let attestor = |mutation: &FindingPoolMutation| {
            self.build_finding_pool_mutation_receipt(mutation)
                .map_err(|error| FindingPoolLedgerError::Receipt(error.to_string()))
        };
        ledger.release_claimed_before_dispatch(&release, &attestor)?;
        self.flush_finding_pool_mutation_receipts(ledger)
    }

    /// Release a pool claim after a dispatch-committed admission proves that
    /// the provider requested URL elicitation before any tool effect.
    pub(crate) fn release_finding_pool_claim_after_verified_no_effect(
        &self,
        durable_admission_operation_id: &str,
        trusted_now_unix_ms: u64,
    ) -> Result<(), FindingPoolLedgerError> {
        let Some(ledger) = self.finding_pool_ledger() else {
            return Ok(());
        };
        let trusted_now_unix_ms = ledger.advance_trusted_time_floor(trusted_now_unix_ms)?;
        self.flush_finding_pool_mutation_receipts(ledger)?;
        let release = AuthorizedFindingPoolRecoveryRelease {
            durable_admission_operation_id: durable_admission_operation_id.to_owned(),
            released_at_unix_ms: trusted_now_unix_ms,
        };
        let attestor = |mutation: &FindingPoolMutation| {
            self.build_finding_pool_mutation_receipt(mutation)
                .map_err(|error| FindingPoolLedgerError::Receipt(error.to_string()))
        };
        ledger.release_claimed_after_verified_no_effect(&release, &attestor)?;
        self.flush_finding_pool_mutation_receipts(ledger)
    }

    /// Consume a claimed reservation before an outcome-unknown admission
    /// becomes terminal. The conservative finalization prevents ambiguous
    /// dispatch from authorizing the same allocation units again.
    pub(crate) fn finalize_finding_pool_claim_after_unknown_dispatch(
        &self,
        durable_admission_operation_id: &str,
        trusted_now_unix_ms: u64,
    ) -> Result<(), FindingPoolLedgerError> {
        let Some(ledger) = self.finding_pool_ledger() else {
            return Ok(());
        };
        let trusted_now_unix_ms = ledger.advance_trusted_time_floor(trusted_now_unix_ms)?;
        self.flush_finding_pool_mutation_receipts(ledger)?;
        let terminal = AuthorizedFindingPoolUnknownDispatchTerminal {
            durable_admission_operation_id: durable_admission_operation_id.to_owned(),
            finalized_at_unix_ms: trusted_now_unix_ms,
        };
        let attestor = |mutation: &FindingPoolMutation| {
            self.build_finding_pool_mutation_receipt(mutation)
                .map_err(|error| FindingPoolLedgerError::Receipt(error.to_string()))
        };
        ledger.finalize_claimed_after_unknown_dispatch(&terminal, &attestor)?;
        self.flush_finding_pool_mutation_receipts(ledger)
    }

    // Unit control for the disposition itself. Production first authenticates
    // the purchase funding and never treats a missing ledger as non-pool.
    #[cfg(test)]
    pub(crate) fn require_finding_pool_delivery_disposition(
        &self,
        purchase: &VerifiedFindingPurchase,
        disposition: &crate::tool_outcome::SettlementDispositionV1,
    ) -> Result<(), FindingPoolLedgerError> {
        Self::finding_pool_terminal_decision(purchase, disposition).map(|_| ())
    }

    fn finding_pool_terminal_decision(
        purchase: &crate::finding_purchase::VerifiedFindingPurchase,
        disposition: &crate::tool_outcome::SettlementDispositionV1,
    ) -> Result<FindingPoolTerminalDecision, FindingPoolLedgerError> {
        match disposition {
            crate::tool_outcome::SettlementDispositionV1::Capture { amount }
                if amount == &purchase.accepted_price =>
            {
                Ok(FindingPoolTerminalDecision::Finalize)
            }
            crate::tool_outcome::SettlementDispositionV1::ContractualZeroCharge { currency }
                if currency == &purchase.accepted_price.currency =>
            {
                Ok(FindingPoolTerminalDecision::Release)
            }
            crate::tool_outcome::SettlementDispositionV1::Capture { .. }
            | crate::tool_outcome::SettlementDispositionV1::ContractualZeroCharge { .. }
            | crate::tool_outcome::SettlementDispositionV1::NotApplicable => {
                Err(FindingPoolLedgerError::TerminalConflict)
            }
        }
    }

    fn prepare_finding_pool_terminal<'a>(
        &'a self,
        binding: &FindingCallerBinding<'_>,
        operation_id: &'a str,
        tenant_id: Option<&'a str>,
        purchase: &'a VerifiedFindingPurchase,
        disposition: &crate::tool_outcome::SettlementDispositionV1,
        caller: &PublicKey,
    ) -> Result<Option<PreparedFindingPoolTerminal<'a>>, FindingPoolLedgerError> {
        let Some((ledger, allocation_body_ref)) =
            self.funding_ledger(binding, purchase, operation_id, tenant_id, caller)?
        else {
            return Ok(None);
        };
        let decision = Self::finding_pool_terminal_decision(purchase, disposition)?;
        Ok(Some(PreparedFindingPoolTerminal {
            ledger,
            operation_id,
            tenant_id,
            allocation_body_ref,
            purchase,
            caller: caller.clone(),
            decision,
        }))
    }

    /// Initial payment has no admission receipt yet. Preserve the authorized
    /// terms for the atomic writer, without pretending to verify a replay.
    pub(crate) fn require_finding_pool_delivery_terminal<'a>(
        &'a self,
        binding: &FindingCallerBinding<'_>,
        operation_id: &'a str,
        tenant_id: Option<&'a str>,
        purchase: &'a VerifiedFindingPurchase,
        disposition: &crate::tool_outcome::SettlementDispositionV1,
        caller: &PublicKey,
    ) -> Result<Option<PreparedFindingPoolTerminal<'a>>, crate::KernelError> {
        self.prepare_finding_pool_terminal(
            binding,
            operation_id,
            tenant_id,
            purchase,
            disposition,
            caller,
        )
        .map_err(pool_terminal_error)
    }

    /// Only a previously verified admission receipt may reach this read.
    /// The ledger must authenticate its own mutation evidence independently.
    pub(crate) fn lookup_finding_pool_delivery_terminal<'a>(
        &'a self,
        FindingBuyer {
            binding,
            key: caller,
        }: FindingBuyer<'_>,
        operation_id: &'a str,
        tenant_id: Option<&'a str>,
        purchase: &'a VerifiedFindingPurchase,
        disposition: &crate::tool_outcome::SettlementDispositionV1,
        receipt: &ChioReceipt,
    ) -> Result<FindingPoolDelivery<PreparedFindingPoolTerminal<'a>>, crate::KernelError> {
        if receipt.tenant_id.as_deref() != tenant_id {
            return Err(pool_terminal_error(
                FindingPoolLedgerError::TerminalConflict,
            ));
        }
        let Some(pending) = self.require_finding_pool_delivery_terminal(
            binding,
            operation_id,
            tenant_id,
            purchase,
            disposition,
            caller,
        )?
        else {
            return Ok(FindingPoolDelivery::NonPool);
        };
        let expected = FindingPoolTerminalBinding {
            durable_admission_operation_id: pending.operation_id,
            tenant_id: pending.tenant_id,
            allocation_body_ref: pending.allocation_body_ref,
            purchase_id: &purchase.purchase_intent_id,
            finding_id: &purchase.finding_id,
            listing_id: &purchase.listing_id,
            reservation_id: &purchase.reservation_id,
            authoritative_payment_operation_id: &purchase.authoritative_payment_operation_id,
            accepted_bid_envelope_sha256: &purchase.accepted_bid_envelope_sha256,
            venue_admission_envelope_sha256: &purchase.venue_admission_envelope_sha256,
            amount_units: purchase.accepted_price.units,
            currency: &purchase.accepted_price.currency,
            decision: pending.decision,
            receipt,
        };
        match pending
            .ledger
            .lookup_delivery_terminal(&expected)
            .map_err(pool_terminal_error)?
        {
            FindingPoolTerminalState::Exact => Ok(FindingPoolDelivery::Exact),
            FindingPoolTerminalState::Pending => Ok(FindingPoolDelivery::Pending(pending)),
        }
    }

    fn commit_finding_pool_terminal(
        &self,
        pending: PreparedFindingPoolTerminal<'_>,
        observed_unix_ms: u64,
    ) -> Result<bool, FindingPoolLedgerError> {
        let PreparedFindingPoolTerminal {
            ledger,
            operation_id,
            tenant_id,
            allocation_body_ref,
            purchase,
            caller: _,
            decision,
        } = pending;
        let terminal = AuthorizedFindingPoolTerminal {
            durable_admission_operation_id: operation_id.to_owned(),
            tenant_id: tenant_id.map(str::to_owned),
            allocation_body_ref,
            purchase_id: purchase.purchase_intent_id.clone(),
            finding_id: purchase.finding_id.clone(),
            listing_id: purchase.listing_id.clone(),
            reservation_id: purchase.reservation_id.clone(),
            authoritative_payment_operation_id: purchase.authoritative_payment_operation_id.clone(),
            accepted_bid_envelope_sha256: purchase.accepted_bid_envelope_sha256.clone(),
            venue_admission_envelope_sha256: purchase.venue_admission_envelope_sha256.clone(),
            amount_units: purchase.accepted_price.units,
            currency: purchase.accepted_price.currency.clone(),
            decision,
            // The ledger advances the floor only after checking for a
            // racing exact replay in the same transaction.
            occurred_at_unix_ms: observed_unix_ms,
        };
        let attestor = |mutation: &FindingPoolMutation| {
            self.build_finding_pool_mutation_receipt(mutation)
                .map_err(|error| FindingPoolLedgerError::Receipt(error.to_string()))
        };
        let committed = ledger.settle(&terminal, &attestor)?;
        let expected_state = match decision {
            FindingPoolTerminalDecision::Finalize => FindingPoolDebitState::Finalized,
            FindingPoolTerminalDecision::Release => FindingPoolDebitState::Released,
        };
        if committed.purchase_id != terminal.purchase_id
            || committed.allocation_body_ref != allocation_body_ref
            || committed.amount_units != terminal.amount_units
            || committed.currency != terminal.currency
            || committed.state != expected_state
        {
            return Err(FindingPoolLedgerError::TerminalConflict);
        }
        Ok(!committed.replayed)
    }

    pub(crate) fn revalidate_finding_pool_delivery_terminal<'a>(
        &self,
        pending: PreparedFindingPoolTerminal<'a>,
        binding: &FindingCallerBinding<'_>,
        caller: &PublicKey,
    ) -> Result<RevalidatedFindingPoolTerminal<'a>, crate::KernelError> {
        // A Historical lookup can identify a pending claim. It is never
        // enough to settle one. Corroborate the same buyer, mandate and
        // allocation against the enrolled caller selected for fresh use.
        if caller.id() != pending.caller.id() || caller.as_bytes() != pending.caller.as_bytes() {
            return Err(pool_terminal_error(
                FindingPoolLedgerError::PoolBindingConflict,
            ));
        }
        let (ledger, allocation) = self
            .funding_ledger(
                binding,
                pending.purchase,
                pending.operation_id,
                pending.tenant_id,
                caller,
            )
            .map_err(pool_terminal_error)?
            .ok_or_else(|| pool_terminal_error(FindingPoolLedgerError::PoolBindingConflict))?;
        if allocation != pending.allocation_body_ref || !std::ptr::addr_eq(ledger, pending.ledger) {
            return Err(pool_terminal_error(
                FindingPoolLedgerError::PoolBindingConflict,
            ));
        }
        Ok(RevalidatedFindingPoolTerminal(pending))
    }

    pub(crate) fn settle_finding_pool_delivery_terminal(
        &self,
        revalidated: RevalidatedFindingPoolTerminal<'_>,
        require_fresh: impl FnOnce() -> Result<(), crate::KernelError>,
    ) -> Result<bool, crate::KernelError> {
        let observed = self.read_authority_time()?.get();
        require_fresh()?;
        self.commit_finding_pool_terminal(revalidated.0, observed)
            .map_err(pool_terminal_error)
    }

    /// Flush only after an actual transition and renewed original authority.
    pub(crate) fn publish_finding_pool_delivery_terminal(&self) -> Result<(), crate::KernelError> {
        let ledger = self
            .finding_pool_ledger()
            .ok_or_else(|| pool_terminal_error(FindingPoolLedgerError::ReservationMissing))?;
        self.flush_finding_pool_mutation_receipts(ledger)
            .map_err(pool_terminal_error)
    }

    #[cfg(test)]
    pub(crate) fn settle_finding_pool_delivery(
        &self,
        binding: &FindingCallerBinding<'_>,
        operation_id: &str,
        tenant_id: Option<&str>,
        purchase: &VerifiedFindingPurchase,
        disposition: &crate::tool_outcome::SettlementDispositionV1,
        caller: &PublicKey,
    ) -> Result<bool, FindingPoolLedgerError> {
        let Some(pending) = self.prepare_finding_pool_terminal(
            binding,
            operation_id,
            tenant_id,
            purchase,
            disposition,
            caller,
        )?
        else {
            return Ok(false);
        };
        let ledger = pending.ledger;
        let applied =
            self.commit_finding_pool_terminal(pending, self.read_authority_time()?.get())?;
        if applied {
            self.flush_finding_pool_mutation_receipts(ledger)?;
        }
        Ok(applied)
    }
}

fn pool_terminal_error(error: FindingPoolLedgerError) -> crate::KernelError {
    crate::KernelError::DurableAdmission(format!("finding pool terminal failed: {error}"))
}

// The purchaser signs a commitment to this exact presentation. A new
// signature can change this digest without creating another allocation.
fn allocation_evidence_digest(
    allocation: &SignedFindingPoolAllocation,
) -> Result<String, FindingPoolDebitError> {
    let bytes = canonical_json_bytes(allocation)
        .map_err(|_| FindingPoolDebitError::EnvelopeDigestMismatch)?;
    Ok(sha256_hex(&bytes))
}

fn verify_purchaser_authorization(
    request: &FindingPoolDebitRequest<'_>,
    expected_purchase_id: &str,
    purchaser: &PublicKey,
    keys: &DisjointRoleKeys,
    allocation_body_ref: SignedBodyRef,
) -> Result<(u64, String), FindingPoolDebitError> {
    let authorization = request.purchaser_authorization;
    let body = &authorization.body;
    if body.schema != FINDING_POOL_DEBIT_AUTHORIZATION_SCHEMA_V1 {
        return Err(FindingPoolDebitError::PurchaserAuthorization(
            "unsupported schema".to_owned(),
        ));
    }
    require_identifier(&body.purchase_id, "authorization.purchase_id")?;
    require_hex64(
        &body.allocation_envelope_sha256,
        "authorization.allocation_envelope_sha256",
    )?;
    require_identifier(&body.purchaser_id, "authorization.purchaser_id")?;
    require_hex64(
        &body.purchase_context_sha256,
        "authorization.purchase_context_sha256",
    )?;
    require_identifier(&body.capability_id, "authorization.capability_id")?;
    require_identifier(&body.server_id, "authorization.server_id")?;
    require_identifier(&body.tool_name, "authorization.tool_name")?;
    require_hex64(&body.arguments_sha256, "authorization.arguments_sha256")?;
    require_hex64(
        &body.expected_output_digest,
        "authorization.expected_output_digest",
    )?;
    let expires_at_unix_ms = body.expires_at_unix_ms.parse::<u64>().map_err(|_| {
        FindingPoolDebitError::PurchaserAuthorization(
            "expires_at_unix_ms is not canonical u64 decimal".to_owned(),
        )
    })?;
    if expires_at_unix_ms.to_string() != body.expires_at_unix_ms {
        return Err(FindingPoolDebitError::PurchaserAuthorization(
            "expires_at_unix_ms is not canonical u64 decimal".to_owned(),
        ));
    }
    if authorization.signer != purchaser.id() {
        return Err(FindingPoolDebitError::PurchaserMismatch);
    }
    let verified = authorization.clone().verify(keys).map_err(|_| {
        FindingPoolDebitError::PurchaserAuthorization("signature is invalid".to_owned())
    })?;
    let body = verified.body();
    validate_purchase_arguments(request.purchase_context.arguments)?;
    let canonical_arguments =
        canonical_json_bytes(request.purchase_context.arguments).map_err(|_| {
            FindingPoolDebitError::PurchaserAuthorization(
                "request arguments are not canonicalizable".to_owned(),
            )
        })?;
    if canonical_arguments.len() > MAX_PURCHASE_ARGUMENT_BYTES {
        return Err(FindingPoolDebitError::PurchaserAuthorization(
            "request arguments exceed the canonical byte limit".to_owned(),
        ));
    }
    let arguments_sha256 = sha256_hex(&canonical_arguments);
    let context_sha256 = bounded_purchase_context_sha256(request.purchase_context.context_b64)?;
    if body.purchase_id != expected_purchase_id
        || body.allocation_envelope_sha256 != request.expected_allocation_envelope_sha256
        || body.purchaser_id != request.purchaser_id
        || body.purchase_context_sha256 != context_sha256
        || body.capability_id != request.purchase_context.capability.id
        || body.server_id != request.purchase_context.server_id
        || body.tool_name != request.purchase_context.tool_name
        || body.arguments_sha256 != arguments_sha256
        || body.expected_output_digest != request.purchase_context.expected_output_digest
    {
        return Err(FindingPoolDebitError::PurchaserAuthorization(
            "authorization does not bind the debit request".to_owned(),
        ));
    }
    let replay_binding_sha256 = debit_replay_binding(body, allocation_body_ref)?;
    Ok((expires_at_unix_ms, replay_binding_sha256))
}

fn debit_replay_binding(
    body: &FindingPoolDebitAuthorization,
    allocation_body_ref: SignedBodyRef,
) -> Result<String, FindingPoolDebitError> {
    let replay_binding = FindingPoolDebitReplayBinding {
        schema: &body.schema,
        purchase_id: &body.purchase_id,
        allocation_body_ref,
        purchaser_id: &body.purchaser_id,
        purchase_context_sha256: &body.purchase_context_sha256,
        capability_id: &body.capability_id,
        server_id: &body.server_id,
        tool_name: &body.tool_name,
        arguments_sha256: &body.arguments_sha256,
        expected_output_digest: &body.expected_output_digest,
    };
    let bytes = canonical_json_bytes(&replay_binding).map_err(|_| {
        FindingPoolDebitError::PurchaserAuthorization(
            "replay binding is not canonicalizable".to_owned(),
        )
    })?;
    Ok(sha256_hex(&bytes))
}

fn bounded_purchase_context_sha256(context_b64: &str) -> Result<String, FindingPoolDebitError> {
    if context_b64.is_empty() || context_b64.len() > MAX_PURCHASE_CONTEXT_ENCODED_BYTES {
        return Err(FindingPoolDebitError::PurchaserAuthorization(
            "purchase context carrier exceeds the encoded byte limit".to_owned(),
        ));
    }
    Ok(sha256_hex(context_b64.as_bytes()))
}

fn account_purchase_argument_bytes(
    total: &mut usize,
    additional: usize,
) -> Result<(), FindingPoolDebitError> {
    let next = total.checked_add(additional).ok_or_else(|| {
        FindingPoolDebitError::PurchaserAuthorization(
            "request arguments exceed the byte limit".to_owned(),
        )
    })?;
    if next > MAX_PURCHASE_ARGUMENT_BYTES {
        return Err(FindingPoolDebitError::PurchaserAuthorization(
            "request arguments exceed the byte limit".to_owned(),
        ));
    }
    *total = next;
    Ok(())
}

fn validate_purchase_argument_value(
    value: &Value,
    depth: usize,
    nodes: &mut usize,
    bytes: &mut usize,
) -> Result<(), FindingPoolDebitError> {
    if depth > MAX_PURCHASE_ARGUMENT_DEPTH {
        return Err(FindingPoolDebitError::PurchaserAuthorization(
            "request arguments exceed the nesting depth limit".to_owned(),
        ));
    }
    *nodes = nodes.checked_add(1).ok_or_else(|| {
        FindingPoolDebitError::PurchaserAuthorization(
            "request arguments exceed the node limit".to_owned(),
        )
    })?;
    if *nodes > MAX_PURCHASE_ARGUMENT_NODES {
        return Err(FindingPoolDebitError::PurchaserAuthorization(
            "request arguments exceed the node limit".to_owned(),
        ));
    }
    account_purchase_argument_bytes(bytes, 1)?;
    match value {
        Value::Null | Value::Bool(_) => Ok(()),
        Value::Number(number) => account_purchase_argument_bytes(bytes, number.to_string().len()),
        Value::String(text) => account_purchase_argument_bytes(bytes, text.len()),
        Value::Array(values) => values
            .iter()
            .try_for_each(|value| validate_purchase_argument_value(value, depth + 1, nodes, bytes)),
        Value::Object(values) => values.iter().try_for_each(|(key, value)| {
            account_purchase_argument_bytes(bytes, key.len())?;
            validate_purchase_argument_value(value, depth + 1, nodes, bytes)
        }),
    }
}

fn validate_purchase_arguments(arguments: &Value) -> Result<(), FindingPoolDebitError> {
    let mut nodes = 0_usize;
    let mut bytes = 0_usize;
    validate_purchase_argument_value(arguments, 0, &mut nodes, &mut bytes)
}

fn require_identifier(value: &str, field: &'static str) -> Result<(), FindingPoolDebitError> {
    if value.is_empty() || value.len() > 512 || value.chars().any(char::is_control) {
        Err(FindingPoolDebitError::InvalidField(field))
    } else {
        Ok(())
    }
}

fn require_hex64(value: &str, field: &'static str) -> Result<(), FindingPoolDebitError> {
    if value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        Ok(())
    } else {
        Err(FindingPoolDebitError::InvalidField(field))
    }
}

#[cfg(test)]
#[path = "finding_pool_tests.rs"]
pub(crate) mod tests;
