//! chio-reputation: deterministic local reputation scoring for Chio agents.
//!
//! This crate is intentionally pure and storage-agnostic. It scores an agent
//! from a caller-provided local corpus assembled from persisted receipts,
//! capability-lineage snapshots, and budget-usage records. It does not depend
//! on `chio-kernel`, which keeps the scoring model reusable and avoids a future
//! dependency cycle when kernel-side issuance hooks begin consuming it.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};

use chio_core::capability::scope::{ChioScope, Operation, ToolGrant};
use chio_core::crypto::{ensure_schema_role, AuthorityRole, KeyId, PublicKey, RoleKeyResolver};
use chio_core::receipt::body::CHIO_RECEIPT_SCHEMA;
use chio_core::receipt::{
    body::ChioReceipt, decision::Decision, metadata::ReceiptAttributionMetadata,
};
use chio_core::Ppm;
use serde::{Deserialize, Serialize};

const SECONDS_PER_DAY: u64 = 86_400;
const DEFAULT_HISTORY_RECEIPT_TARGET: u64 = 1_000;
const DEFAULT_HISTORY_DAY_TARGET: u64 = 30;
const DEFAULT_INCIDENT_PENALTY: f64 = 0.20;

/// One-shot guard so an empty trusted receipt key set only logs a warning the
/// first time integrity is evaluated. Repeated entries would otherwise flood
/// the log when callers iterate a large corpus of receipts.
static EMPTY_TRUSTED_KEYS_WARNED: AtomicBool = AtomicBool::new(false);

fn warn_empty_trusted_keys_once() {
    if EMPTY_TRUSTED_KEYS_WARNED
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        tracing::warn!(
            target: "chio_reputation",
            "ReputationConfig has no trusted_kernel_keys configured; all receipts will fail \
             integrity validation and reputation scoring will be unknown or zero. Populate via \
             ReputationConfig::with_trusted_kernel_keys before scoring."
        );
    }
}

#[cfg(test)]
fn reset_empty_trusted_keys_warning_for_tests() {
    EMPTY_TRUSTED_KEYS_WARNED.store(false, Ordering::Release);
}

/// Whether `receipt` counts for scoring under `config`. Evaluated at scoring
/// time against the current trust set, so a kernel key removed from
/// [`ReputationConfig::trusted_kernel_keys`] stops counting at the next score.
/// An empty trust set counts nothing.
fn receipt_integrity_valid(receipt: &ChioReceipt, config: &ReputationConfig) -> bool {
    if config.trusted_kernel_keys.is_empty() {
        warn_empty_trusted_keys_once();
        return false;
    }
    receipt_signed_by_trusted_kernel(receipt, &config.trusted_kernel_keys)
}

/// Resolves the receipt signer's [`KeyId`] under [`AuthorityRole::Receipt`]
/// through the host's current policy. The receipt supplies only the ID.
/// Refuse a resolver response for a different ID before checking the signature.
fn receipt_signed_by_trusted_kernel(receipt: &ChioReceipt, keys: &dyn RoleKeyResolver) -> bool {
    if ensure_schema_role(CHIO_RECEIPT_SCHEMA, AuthorityRole::Receipt).is_err() {
        return false;
    }
    let Some(pinned) = keys
        .resolve(AuthorityRole::Receipt, &receipt.signer)
        .filter(|key| key.id() == receipt.signer)
    else {
        return false;
    };
    // Core verifies the canonical receipt ID as part of signature verification.
    receipt.verify_signature(&pinned).unwrap_or(false)
        && receipt.action.verify_hash().unwrap_or(false)
}

fn receipt_authority_valid(receipt: &ChioReceipt, config: &ReputationConfig) -> bool {
    receipt_integrity_valid(receipt, config) && receipt.is_allowed()
}

mod input;
include!("model.rs");
include!("score.rs");
include!("compare.rs");
include!("issuance.rs");
include!("tests.rs");

pub mod feed;
pub mod feeds;
pub mod tier;
pub use feed::{compose_deltas, min_delta, ReputationFeed, ScoreDelta, MAX_FEED_DELTA};
pub use tier::{
    satisfies_floor, tier_from_deltas, tier_threshold, ReputationTier, MAX_COMPOSED_SCORE,
    TIER_1_THRESHOLD, TIER_2_THRESHOLD, TIER_3_PER_FEED_THRESHOLD, TIER_3_THRESHOLD,
};
