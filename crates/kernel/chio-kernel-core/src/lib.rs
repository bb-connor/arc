#![cfg_attr(
    not(test),
    deny(
        clippy::indexing_slicing,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::dbg_macro,
        clippy::print_stdout,
        clippy::print_stderr,
        clippy::as_conversions,
    )
)]
#![forbid(unsafe_code)]
//! Portable Chio kernel core.
//!
//! This crate contains the pure-compute subset of Chio evaluation as a
//! `no_std + alloc` library so the same verdict-producing code can run
//! inside a browser (wasm32-unknown-unknown), a Cloudflare Worker
//! (wasm32-wasip1), a mobile app (UniFFI static lib), or the desktop
//! sidecar (`chio-kernel`). The contract is described in
//! `docs/protocols/PORTABLE-KERNEL-ARCHITECTURE.md`.
//!
//! # What lives here
//!
//! - [`Verdict`] -- the three-valued outcome of an evaluation.
//! - [`Guard`] -- the sync guard trait (identical signature to
//!   `chio_kernel::Guard`, modulo `Error` surface mapped onto [`KernelCoreError`]).
//! - [`GuardContext`] -- the inputs a guard sees.
//! - [`evaluate`] -- pure compute that walks a capability + request through
//!   the sync checks (signature, time, subject binding, scope, guard pipeline)
//!   and returns `Ok(Verdict::Allow)` or `Ok(Verdict::Deny { reason })`. No
//!   I/O, no budget mutation, no revocation lookup.
//! - [`verify_capability`] -- offline capability verification used by tools
//!   that only need to inspect a token (no scope, no revocation). The issuer
//!   key is resolved under the `Capability` role through a
//!   `RoleKeyResolver`, and the signature is verified under that resolved
//!   key, never under the key the token carries.
//! - [`ReceiptSigner`] -- a signer bound to the `Receipt` role; the only
//!   signer the receipt entry points accept.
//! - [`evaluate_for_receipt`] captures a [`ReceiptAdmission`] only for an
//!   allowed invocation. Its signing methods bind the verified subject to the
//!   operation and tenant before computing the receipt id.
//! - [`NativeCancellationReturnSigner`] consumes a live transport cancellation.
//! - [`NativeCancellationSigner`] records an ordinary post-dispatch
//!   cancellation under the original verified subject and Receipt slot.
//! - [`NativeCleanupSigner`] consumes a host fault and verifies the
//!   original grant for a pre-dispatch observation. It cannot issue a
//!   decision or a financial receipt.
//! - [`sign_receipt`] and [`sign_receipt_with_handle`] recompute `content_hash`
//!   for subjectless records. The handle is consumed by the signing attempt.
//! - [`sign_receipt_relaying_trusted_body`] trusts the upstream content hash
//!   for subjectless records. A relay naming a subject also needs an
//!   independent expected id and [`ReceiptAdmission::sign_relayed`].
//! - [`Clock`] -- abstract trait boundary for time so adapters on
//!   wasm/mobile can inject platform clocks. Entropy comes through
//!   `chio_core_types::rng::Rng`.
//!
//! # What stays in `chio-kernel`
//!
//! The full `chio-kernel` crate keeps every piece that actually touches I/O
//! or async: `tokio` tasks, `rusqlite` receipt/revocation/budget stores,
//! `ureq` price-oracle client, `lru` DPoP nonce cache, async session ops,
//! HTTP/stdio transport, nested-flow bridges, tool-server dispatch. Those
//! modules depend on `chio-kernel-core` for the pure-compute kernels but
//! add the IO glue around them.
//!
//! # `no_std` status
//!
//! The crate is `#![no_std]` with `extern crate alloc;`. At the source level
//! we never name `std::*`, and the portable proof is scripted in
//! `scripts/check-portable-kernel.sh`.
//!
//! That proof runs both:
//! - `cargo build -p chio-kernel-core --no-default-features`
//! - `cargo build -p chio-kernel-core --target wasm32-unknown-unknown --no-default-features`
//!
//! The browser and mobile adapter crates perform their own platform-specific
//! qualification on top of this core.

#![no_std]
#![cfg_attr(
    test,
    allow(
        clippy::expect_used,
        clippy::unwrap_used,
        reason = "Test and proof fixtures deliberately fail on violated setup invariants."
    )
)]

extern crate alloc;

pub mod accounting;
pub mod budget_split;
pub mod capability_verify;
pub mod clock;
pub mod evaluate;
pub mod evidence_verify;
#[allow(dead_code)]
pub(crate) mod formal_aeneas;
pub mod formal_core;
#[cfg(feature = "fuzz")]
pub mod fuzz;
pub mod guard;
pub mod normalized;
pub mod portable_config;
pub mod receipts;
#[cfg(feature = "revocation-view")]
pub mod revocation_view;
pub mod scope;
pub mod subject_proof;
#[cfg(test)]
mod test_keys;

/// A build without the `fuzz` feature exports no fuzz surface. The receipt
/// replay entry point exists only under that feature, and it takes the
/// pinned key as an argument: no key seed lives in this crate. The fixture
/// seed belongs to the fuzz harness crate. Check the exported signature
/// when fuzzing is enabled and the missing import otherwise.
#[cfg_attr(not(feature = "fuzz"), doc = "```compile_fail,E0432")]
#[cfg_attr(feature = "fuzz", doc = "```")]
/// use chio_kernel_core::fuzz::fuzz_receipt_log_replay;
/// let _: fn(&[u8], &chio_core_types::crypto::PublicKey) = fuzz_receipt_log_replay;
/// ```
#[cfg(doctest)]
pub struct DefaultBuildExportsNoFuzzSurface;

pub use budget_split::{
    BudgetRegistry, BudgetSplit, BudgetSplitError, InMemoryBudgetRegistry, NoopBudgetRegistry,
    MAX_BUDGET_PARENTS, MAX_BUDGET_SHARE_BPS, MAX_CHILDREN_PER_PARENT, MAX_REGISTRY_CHILD_EDGES,
    MAX_REGISTRY_RETAINED_ID_BYTES, MAX_RETAINED_CHILD_ID_BYTES,
};
pub use capability_verify::{
    verify_capability, verify_capability_full, verify_capability_full_with_evidence,
    verify_capability_full_with_root, verify_capability_with_budgets,
    verify_capability_with_negotiation, verify_capability_with_resolver,
    verify_capability_with_trust_root, CapabilityError, CapabilityEvidenceContext,
    CapabilityFeatureContext, TrustRootResolver, VerifiedCapability,
};
pub use chio_core_types::receipt::metadata::{EvidenceDisclosure, GuardEvidenceDeclaration};
pub use clock::{Clock, FixedClock};
pub use evaluate::{
    evaluate, evaluate_full, evaluate_full_with_evidence, evaluate_full_with_root,
    evaluate_with_budgets, EvaluateInput, EvaluationVerdict, KernelCoreError,
};
pub use evidence_verify::{
    CheckpointSigner, IntegrityOnlyCheckpoint, SealedCheckpoint, SignatureVerifiedCheckpoint,
};
pub use formal_core::{
    budget_charge_admits, budget_commit, budget_increment_admits, budget_precheck,
    composite_quota_authorize, dpop_admits, dpop_freshness_valid, dpop_verification_admits,
    family_binding_preserved, guard_pipeline_allows, guard_projection_allows_continuation,
    guard_step_admits, nonce_admits, quota_maximum_compatible, receipt_fields_coupled,
    revocation_lookup_denies, revocation_snapshot_denies, threshold_distinct_eligible_signers,
    BudgetAdmissionProjectionError, BudgetCommitResult, CompositeQuotaResult, GuardStep,
    RevocationCheckTarget, NOT_BEFORE_SKEW_SECS,
};
pub use guard::{Guard, GuardContext, PortableToolCallRequest};
pub use normalized::{
    NormalizationError, NormalizedCapability, NormalizedConstraint, NormalizedEvaluationVerdict,
    NormalizedMonetaryAmount, NormalizedOperation, NormalizedPromptGrant, NormalizedRequest,
    NormalizedResourceGrant, NormalizedRuntimeAssuranceTier, NormalizedScope, NormalizedToolGrant,
    NormalizedVerdict, NormalizedVerifiedCapability,
};
pub use receipts::{
    evaluate_for_receipt, sign_receipt, sign_receipt_for_verified_capability,
    sign_receipt_relaying_trusted_body, sign_receipt_with_handle, DurableTerminalBinding,
    DurableTerminalSigner, NativeCancellationAdmission, NativeCancellationBinding,
    NativeCancellationPayment, NativeCancellationReturn, NativeCancellationReturnSigner,
    NativeCancellationSigner, NativeCleanupBinding, NativeCleanupSigner, NativeReceiptBinding,
    NativeReceiptSigner, ReceiptAdmission, ReceiptOperation, ReceiptSigner, ReceiptSigningError,
};
#[cfg(feature = "revocation-view")]
pub use revocation_view::{
    RevocationSnapshot, RevocationSnapshotFreshnessError, RevocationView, RevocationViewError,
    RevocationViewSubject,
};
pub use scope::{MatchedGrant, ScopeMatchError};
pub use subject_proof::{
    verify_subject_proof, PortableNonceStore, ProvenSubject, SubjectProofError, SubjectProofPolicy,
};

#[cfg(kani)]
mod kani_harnesses;

#[cfg(kani)]
mod kani_public_harnesses;

/// Three-valued outcome of a kernel evaluation step.
///
/// This mirrors `chio_kernel::runtime::Verdict` exactly. The
/// kernel core never emits `PendingApproval` itself; the full `chio-kernel`
/// orchestration shell wraps the core verdict with the human-in-the-loop
/// approval path where needed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The action is allowed.
    Allow,
    /// The action is denied.
    Deny,
    /// The action is suspended pending a human decision. Only produced by
    /// the full `chio-kernel` shell, never by `chio-kernel-core` directly.
    PendingApproval,
}
