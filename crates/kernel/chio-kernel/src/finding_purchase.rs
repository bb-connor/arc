//! Purchase-aware admission seam for delivery-committed finding reveals.
//!
//! A grant carrying [`Constraint::RequireFindingPurchase`] authorizes
//! exactly one purchased reveal. The kernel cannot depend on the market
//! crates that define the purchase artifacts, so verification is injected
//! behind [`FindingPurchaseVerifier`] the same way payment rails are: the
//! production implementation strict-parses the signed purchase context and
//! reads the authoritative reservation store, while the kernel owns the
//! fail-closed wiring and the cross-checks that bind the verified result
//! to the selected grant, the request, and the paying capability.
//!
//! The seam is split into a deterministic half and an admission-time half.
//! [`FindingPurchaseVerifier::verify_purchase`] must be a pure function of
//! the supplied view and pinned trust. The original authenticated caller
//! is resolved before purchase verification. Durable replay corroborates
//! the captured purchase against its original Subject selection. Funding
//! evidence also comes from the independently authenticated original
//! purchase. Neither selection may consult a mutable authority source.
//! Liveness bounds and reservation state belong in
//! [`FindingPurchaseVerifier::verify_purchase_admission`] before dispatch.

use chio_core::capability::scope::{FindingPurchaseMarkerV1, MonetaryAmount};
use chio_core::capability::token::CapabilityToken;
use chio_core::crypto::{KeyId, PublicKey};
use chio_core_types::receipt::lineage::SignedBodyRef;

use crate::finding_denial::FindingDenial;

/// Governed-intent context key carrying the base64 canonical purchase
/// context for a marked reveal.
pub const FINDING_PURCHASE_CONTEXT_KEY: &str = "chio_finding_purchase_context_b64";

/// Governed-intent context key carrying the canonical portable finding-status
/// proof. The encoded value is verified by the kernel's injected status
/// verifier before a purchase-marked request can cross the dispatch boundary.
pub const FINDING_STATUS_PROOF_CONTEXT_KEY: &str = "chio_finding_status_proof_b64";

/// Maximum base64 status-proof carrier accepted at the kernel boundary.
///
/// This matches the portable proof artifact bound without making the kernel
/// depend on the experimental market artifact crate.
pub const MAX_FINDING_STATUS_PROOF_B64_BYTES: usize = 196_608;

/// Governed-intent context key reserved for the cross-organization escrow
/// witness. The local settlement rail rejects a request that carries it.
pub const FINDING_ESCROW_WITNESS_CONTEXT_KEY: &str = "chio_finding_escrow_witness_b64";

/// Receipt-metadata key carrying the durable, admission-verified purchase
/// binding used by terminal replay after authority rotation.
pub(crate) const FINDING_PURCHASE_REPLAY_SNAPSHOT_METADATA_KEY: &str =
    "finding_purchase_replay_snapshot";
#[cfg(feature = "finding-market")]
pub(crate) const FINDING_PURCHASE_REPLAY_SNAPSHOT_SCHEMA: &str =
    "chio.finding.purchase-replay-snapshot.v1";

/// Evidence for selecting the original caller of a marked operation.
/// The host must corroborate these inputs against independent authenticated
/// authority. This view cannot by itself authorize a purchase or recovery.
#[derive(Clone, Copy)]
pub struct FindingCallerBinding<'a> {
    /// Exact request being checked.
    pub request: &'a crate::runtime::ToolCallRequest,
    /// Tenant authenticated for this operation, including its explicit absence.
    pub tenant_id: Option<&'a str>,
    /// Original durable operation selected for this request.
    pub durable_operation_id: &'a str,
    /// Full capability verification retained for this request.
    pub admission: &'a chio_kernel_core::VerifiedCapability,
}

/// The selected caller evidence together with the buyer key resolved from it.
#[derive(Clone, Copy)]
pub(crate) struct FindingBuyer<'a> {
    /// Evidence that selected the original caller.
    pub(crate) binding: &'a FindingCallerBinding<'a>,
    /// Buyer key independently resolved for that caller.
    pub(crate) key: &'a PublicKey,
}

/// Inputs to purchase verification for one marked reveal request.
pub struct FindingPurchaseContextView<'a> {
    /// Independently resolved caller, corroborated against the admitted Subject.
    pub caller_subject: KeyId,
    /// The provider-signed marker on the selected grant.
    pub marker: &'a FindingPurchaseMarkerV1,
    /// The base64 canonical purchase context from the governed intent.
    pub context_b64: &'a str,
    /// The paying capability presented with the request.
    pub capability: &'a CapabilityToken,
    /// Target tool server.
    pub server_id: &'a str,
    /// Target tool name.
    pub tool_name: &'a str,
    /// The exact request arguments.
    pub arguments: &'a serde_json::Value,
    /// The output digest the selected grant committed to.
    pub expected_output_digest: &'a str,
}

/// Purchase facts recovered from the verified context, cross-checked by
/// the kernel against the selected grant before any money movement.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedFindingPurchase {
    /// Content-addressed id of the finding being sold.
    pub finding_id: String,
    /// Listing the sale was admitted under.
    pub listing_id: String,
    /// The signed finding's payload commitment.
    pub payload_sha256: String,
    /// The signed finding's advertised reveal media type.
    pub payload_media_type: String,
    /// Status feed named by the independently verified signed finding.
    pub expected_status_feed_id: String,
    /// The accepted purchase price.
    pub accepted_price: MonetaryAmount,
    /// Canonical `pk1.` public-key text of the paying buyer bound by the
    /// reservation. The serialized field name is retained for compatibility.
    pub payer_key_hex: String,
    /// Authoritative reservation the purchase resolved through.
    pub reservation_id: String,
    /// Coordinator-preallocated purchase intent identity.
    pub purchase_intent_id: String,
    /// Coordinator-preallocated payment operation identity.
    pub authoritative_payment_operation_id: String,
    /// Canonical SHA-256 digest of the signed accepted-bid envelope.
    pub accepted_bid_envelope_sha256: String,
    /// Canonical SHA-256 digest of the venue-signed admission envelope.
    pub venue_admission_envelope_sha256: String,
    /// Kernel-verified portable live-status evidence. The option keeps older
    /// serialized receipts decodable, but new purchase admission requires it.
    pub status_proof: Option<VerifiedFindingStatusProof>,
}

/// Deterministic facts recovered from a verified portable non-inclusion
/// proof. Inclusion never produces this value: a retracted finding denies.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedFindingStatusProof {
    /// Governance-pinned status feed.
    pub feed_id: String,
    /// Fixed numeric key domain used to derive the sparse path.
    pub key_domain_nonce: u64,
    /// Monotonic signed map generation.
    pub map_epoch: u64,
    /// Content-addressed signed status epoch id.
    pub status_epoch_id: String,
    /// Digest of the exact canonical signed status epoch envelope bytes.
    pub status_epoch_artifact_sha256: String,
    /// Digest of the exact canonical portable proof input bytes.
    pub proof_sha256: String,
    /// Signed sparse-map root.
    pub root_hash: String,
    /// Trusted-time observation carried by the verified proof.
    pub non_inclusion_checked_at: u64,
    /// Governance authorization that admitted the status-operator key.
    pub operator_authorization_sha256: String,
    /// External evidence for the service bond live at verification time.
    pub service_bond_evidence_sha256: String,
}

/// Durable snapshot recorded with the authenticated raw tool return. The raw
/// outcome and immutable request hash bind this verified result to the exact
/// request that crossed dispatch, so terminal replay does not consult a newly
/// rotated authority configuration.
#[cfg(feature = "finding-market")]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FindingPurchaseReplaySnapshotV1 {
    pub schema: String,
    pub purchase: VerifiedFindingPurchase,
}

#[cfg(feature = "finding-market")]
impl FindingPurchaseReplaySnapshotV1 {
    #[must_use]
    pub(crate) fn new(purchase: VerifiedFindingPurchase) -> Self {
        Self {
            schema: FINDING_PURCHASE_REPLAY_SNAPSHOT_SCHEMA.to_owned(),
            purchase,
        }
    }
}

/// Inputs to deterministic portable status-proof verification.
pub struct FindingStatusProofContextView<'a> {
    /// Base64 of exact canonical `chio.finding.status-proof-input.v1` bytes.
    pub proof_b64: &'a str,
    /// Finding id recovered from the independently verified purchase context.
    pub expected_finding_id: &'a str,
    /// Status feed recovered from the independently verified signed finding.
    pub expected_feed_id: &'a str,
}

/// Inputs for rechecking a previously delivered Finding against the current
/// governance-pinned status floor immediately before a derived mutation.
pub struct FindingCurrentStatusContextView<'a> {
    /// Finding id recovered from the authenticated delivery receipt.
    pub expected_finding_id: &'a str,
    /// Status feed recovered from the authenticated delivery receipt.
    pub expected_feed_id: &'a str,
    /// Oldest map epoch admitted by the original delivery.
    pub minimum_map_epoch: u64,
    /// Oldest trusted non-inclusion observation admitted by the delivery.
    pub minimum_non_inclusion_checked_at: u64,
}

/// Injected status verifier for finding purchases.
///
/// The deterministic half validates exact bytes, signatures, domains,
/// cross-bindings, and the sparse path. The admission half rechecks clocked
/// freshness and atomically consults/advances the durable feed floor and
/// sticky pending/retracted state. Keeping mutable state out of the first half
/// makes durable terminal replay a function of the frozen request.
pub trait FindingStatusProofVerifier: Send + Sync {
    /// Verify the portable proof without consulting clocks or mutable stores.
    fn verify_status_proof(
        &self,
        view: &FindingStatusProofContextView<'_>,
    ) -> Result<VerifiedFindingStatusProof, FindingDenial>;

    /// Enforce freshness and the durable monotonic/sticky admission policy.
    fn verify_status_admission(
        &self,
        view: &FindingStatusProofContextView<'_>,
        verified: &VerifiedFindingStatusProof,
        now_unix_secs: u64,
    ) -> Result<(), FindingDenial>;

    /// Recheck a previously delivered Finding against the verifier's current
    /// authenticated floor. Implementations without a durable current-status
    /// view fail closed.
    fn verify_current_status_admission(
        &self,
        _view: &FindingCurrentStatusContextView<'_>,
        _now_unix_secs: u64,
    ) -> Result<(), FindingDenial> {
        Err(FindingDenial::unavailable(
            "current finding status admission is not supported by this verifier",
        ))
    }
}

/// Purpose of an independently authenticated purchase Subject lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PurchaseSubjectUse {
    /// Admission or dispatch revalidation requires a live selection.
    Fresh,
    /// Corroborate an admitted purchase during capture or restore only.
    Historical,
}

/// Authenticated funding decision for one original purchase and operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FindingPoolFunding {
    /// The original authority positively established non-pool funding.
    NonPool,
    /// Exact ledger and allocation selected by the original authority.
    Pool {
        /// Independently enrolled ledger domain.
        ledger_domain: String,
        /// SHA-256 binding of the enrolled ledger store.
        ledger_store_binding_sha256: String,
        /// Identity of the verified signed allocation body.
        allocation_body_ref: SignedBodyRef,
    },
}

/// Injected purchase-context verification for marked reveals.
///
/// Every error denies before a nonce, budget, payment authorization, or
/// dispatch mutation. A marked grant with no installed verifier denies the
/// same way.
pub trait FindingPurchaseVerifier: Send + Sync {
    /// Resolve the original caller's full Subject key before verification.
    /// Independently authenticate the exact request, tenant, durable operation,
    /// admitted capability and requested use. Reject missing or ambiguous
    /// evidence. Never derive trust from request fields, a purchase, a replay
    /// row or the current policy. Use immutable evidence without clock reads
    /// or effects. Historical comparison grants no authority to act.
    fn resolve_caller(
        &self,
        binding: &FindingCallerBinding<'_>,
        usage: PurchaseSubjectUse,
    ) -> Result<PublicKey, FindingDenial>;

    /// Deterministically verify the purchase context against the marker.
    ///
    /// This half must depend only on the supplied view and pinned trust.
    /// Implementations must not read clocks or mutable stores here.
    fn verify_purchase(
        &self,
        caller: &FindingCallerBinding<'_>,
        view: &FindingPurchaseContextView<'_>,
    ) -> Result<VerifiedFindingPurchase, FindingDenial>;

    /// Resolve the full Subject key from independent authority bound to the
    /// original authenticated tenant, exact request, capability and purchase.
    /// Inputs are selectors and evidence for comparison only. Never derive a
    /// pin from a carrier, receipt, recovery row or the supplied payer text.
    /// Refuse absent or ambiguous bindings and mismatched uses. Historical
    /// checks must retain the original selection and grant no new authority.
    /// This lookup must have no effects or live policy reads. Fresh checks
    /// precede the kernel's status-proof attachment. Historical checks use
    /// the captured purchase with its admission-verified status proof.
    fn resolve_purchase_subject(
        &self,
        caller: &FindingCallerBinding<'_>,
        purchase: &VerifiedFindingPurchase,
        usage: PurchaseSubjectUse,
    ) -> Result<PublicKey, FindingDenial>;

    /// Verify the funding decision independently authenticated with the
    /// original purchase, exact durable operation, tenant and resolved caller.
    /// Compare the full caller key against the original evidence. Self-pay
    /// requires the enrolled buyer's canonical key as payer. Every other mode
    /// requires its own authenticated mandate. Reject unsupported modes and
    /// missing, ambiguous or conflicting evidence, including a tenant mismatch.
    /// Non-pool funding requires positive evidence. Never infer funding from
    /// ledger presence or absence, a recovery row or a current policy fetch.
    fn verify_funding(
        &self,
        caller: &FindingCallerBinding<'_>,
        purchase: &VerifiedFindingPurchase,
        caller_key: &PublicKey,
    ) -> Result<FindingPoolFunding, FindingDenial>;

    /// Admission-time checks that may consult clocks and authoritative
    /// state: finding liveness bounds and the reservation being open and
    /// slot-reserved for exactly this purchase.
    fn verify_purchase_admission(
        &self,
        caller: &FindingCallerBinding<'_>,
        view: &FindingPurchaseContextView<'_>,
        verified: &VerifiedFindingPurchase,
        now_unix_secs: u64,
    ) -> Result<(), FindingDenial>;

    /// Persist the exact purchase's capture fence before the kernel calls a
    /// payment rail. Implementations must be idempotent: durable recovery can
    /// invoke this again after the payment journal has already selected the
    /// same capture.
    fn mark_capture_pending(
        &self,
        caller: &FindingCallerBinding<'_>,
        verified: &VerifiedFindingPurchase,
        now_unix_secs: u64,
    ) -> Result<(), FindingDenial>;
}
