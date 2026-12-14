#![cfg_attr(not(test), deny(clippy::arithmetic_side_effects))]
use chio_security_types::clock::{Clock, ClockError, ClockFence, SystemClock};
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};

use chio_core::capability::scope::MonetaryAmount;
use chio_kernel::budget_store::{
    ApprovalRequiredBudgetHold, BudgetAdmissionBinding, BudgetAuthorizationOutcome,
    BudgetAuthorizeCumulativeApprovalRequest, BudgetAuthorizeHoldDecision,
    BudgetAuthorizeHoldRequest, BudgetCancelCapturedBeforeDispatchRequest,
    BudgetCaptureHoldDecision, BudgetCaptureHoldRequest, BudgetCaptureInvocationRequest,
    BudgetCapturedBeforeDispatchCancellationDecision, BudgetCommitMetadata,
    BudgetCumulativeApprovalAccountKey, BudgetCumulativeApprovalAccountUsage,
    BudgetCumulativeApprovalAuthorizationDecision, BudgetCumulativeApprovalMutation,
    BudgetCumulativeApprovalRequest, BudgetCumulativeApprovalState, BudgetCumulativeApprovalUsage,
    BudgetEventAuthority, BudgetGuaranteeLevel, BudgetHoldAuthorizationRecord,
    BudgetHoldDispositionView, BudgetHoldMutationDecision, BudgetHoldSnapshot,
    BudgetInvocationCaptureDecision, BudgetInvocationQuota, BudgetInvocationQuotaMutation,
    BudgetInvocationQuotaUsage, BudgetInvocationState, BudgetMonetaryState, BudgetMutationKind,
    BudgetMutationRecord, BudgetQuotaKey, BudgetQuotaProfile, BudgetReconcileHoldDecision,
    BudgetReconcileHoldRequest, BudgetReleaseHoldDecision, BudgetReleaseHoldRequest,
    BudgetReverseHoldDecision, BudgetReverseHoldRequest, DeniedBudgetHold, ReservedHoldEnvelope,
    RevocationCommitMetadata,
};
use chio_kernel::budget_store::{ExposureBalance, ExposureUnits, InvocationCount};
use chio_kernel::payment::{
    PaymentJournalRecord, PaymentJournalState, PaymentJournalTransition, PaymentRailMode,
    PaymentReleaseAuthorityBinding, PaymentReleaseAuthorityKind, PaymentSettleAction,
};
use chio_kernel::tool_outcome::{MonetaryReleaseEvidenceKindV1, MonetaryReleaseEvidenceV1};
use chio_kernel::{BudgetStore, BudgetStoreError, BudgetUsageRecord, CanonicalRevocationSet};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};

use crate::store_connection::{StoreConnection, StoreGuard};

mod authorization;
mod composite;
pub(crate) use composite::{
    preflight_authorization_commit_index, verify_compensated_budget_hold_tx,
    verify_nonce_budget_phase_tx, verify_preflight_hold, AdmissionAuthorizationBinding,
    AdmissionCaptureBinding, NonceBudgetPhase, NoncePreflightAuthorizationBinding,
    NoncePreflightHoldState,
};
pub(crate) mod composite_schema;
mod import_hold_state;
mod import_validation;
mod joint_guard;
mod model;
mod payment_journal;
pub(crate) use payment_journal::{
    advance_payment_journal, insert_payment_journal, load_payment_journal,
};
mod reaper;
mod replication;
mod rows;
mod schema;
mod snapshot;
mod store;
mod trait_impl;

pub use reaper::ReapSummary;
pub(crate) use snapshot::AnchorSelection;
pub use snapshot::{
    budget_snapshot_anchor_authenticator, budget_snapshot_anchor_chain_digest,
    budget_snapshot_anchor_set_digest, BudgetAnchorAuthorization, BudgetSnapshotAnchorCommitment,
    BudgetSnapshotAnchorProvenance, BudgetStoreSnapshot, SignedBudgetSnapshotAnchorCommitment,
};
#[cfg(test)]
pub(crate) use store::BUDGET_STORE_SUPPORTED_SCHEMA_VERSION;
#[cfg(test)]
use store::LIST_CAPABILITY_USAGES_SQL;

#[cfg(all(test, unix))]
#[allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "Test and proof fixtures deliberately fail on violated setup invariants."
)]
mod connection_recovery;

#[cfg(test)]
#[path = "budget_store/tests.rs"]
#[allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "Test and proof fixtures deliberately fail on violated setup invariants."
)]
mod tests;

#[cfg(test)]
#[path = "budget_store/witness_sequence_tests.rs"]
mod witness_sequence_tests;

#[cfg(test)]
#[path = "budget_store/tests/import_boundaries.rs"]
mod import_boundaries;

#[cfg(test)]
#[path = "budget_store/tests/checked_accounting.rs"]
mod checked_accounting;

use composite_schema::*;
use model::{HoldDisposition, SqliteBudgetHold};
use replication::*;
use rows::*;
use schema::*;

#[derive(Clone)]
pub struct SqliteBudgetStore {
    clock: Arc<dyn Clock>,
    clock_fence: Arc<Mutex<ClockFence>>,
    connection: Arc<StoreConnection>,
    serving_owner: Option<Arc<crate::serving_owner::SqliteServingOwner>>,
}
