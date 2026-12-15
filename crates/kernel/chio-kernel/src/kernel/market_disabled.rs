//! Fail-closed stand-ins for the finding-market lane when the
//! `finding-market` feature is compiled out.
//!
//! Integration seams (dispatch, evaluation, the durable finalizer) call the
//! same methods in both builds. Without the feature, a grant that carries a
//! purchase or recovery marker denies with a configuration error before any
//! nonce, budget, or dispatch mutation, and evidence that could only have
//! been produced by the compiled lane is rejected rather than trusted.

use chio_core::capability::scope::{Constraint, ToolGrant};

use super::delivery_contract::{DeliveryEvaluation, VerifiedFindingRecoveryAdmission};
use super::{ChioKernel, KernelError};
use crate::finding_denial::FindingDenial;
use crate::finding_purchase::VerifiedFindingPurchase;
use crate::finding_purchase::VerifiedFindingStatusProof;
use crate::finding_recovery::VerifiedFindingRecovery;
use crate::runtime::ToolCallRequest;

const MARKET_DISABLED: &str = "finding market support is not compiled into this kernel";

// No evidence can exist when the market implementation is absent.
pub(crate) struct DisabledFindingPoolTerminal {
    _private: (),
}

fn market_marked(grant: &ToolGrant) -> bool {
    grant.constraints.iter().any(|constraint| {
        matches!(
            constraint,
            Constraint::RequireFindingPurchase(_) | Constraint::RequireFindingRecovery(_)
        )
    })
}

impl ChioKernel {
    pub(crate) fn verify_purchase_admission(
        &self,
        grant: &ToolGrant,
        _request: &ToolCallRequest,
        _now_unix_secs: u64,
        _caller_binding: Option<&crate::finding_purchase::FindingCallerBinding<'_>>,
    ) -> Result<Option<VerifiedFindingPurchase>, FindingDenial> {
        if market_marked(grant) {
            return Err(FindingDenial::unavailable(MARKET_DISABLED));
        }
        Ok(None)
    }

    pub(crate) fn verify_recovery_admission(
        &self,
        grant: &ToolGrant,
        _request: &ToolCallRequest,
        _now_unix_secs: u64,
        _caller_binding: Option<&crate::finding_purchase::FindingCallerBinding<'_>>,
    ) -> Result<Option<VerifiedFindingRecovery>, FindingDenial> {
        if market_marked(grant) {
            return Err(FindingDenial::unavailable(MARKET_DISABLED));
        }
        Ok(None)
    }

    pub(crate) fn verify_recovery_status_admission(
        &self,
        grant: &ToolGrant,
        _request: &ToolCallRequest,
        _now_unix_secs: u64,
        _caller_binding: Option<&crate::finding_purchase::FindingCallerBinding<'_>>,
    ) -> Result<Option<VerifiedFindingRecoveryAdmission>, FindingDenial> {
        if market_marked(grant) {
            return Err(FindingDenial::unavailable(MARKET_DISABLED));
        }
        Ok(None)
    }

    pub(crate) fn capture_purchase_replay_metadata(
        &self,
        _request: &ToolCallRequest,
        _matched_grant_index: usize,
        verified_purchase: Option<&VerifiedFindingPurchase>,
        _caller_binding: Option<&crate::finding_purchase::FindingCallerBinding<'_>>,
    ) -> Result<Option<serde_json::Value>, KernelError> {
        if verified_purchase.is_some() {
            return Err(KernelError::DurableAdmission(MARKET_DISABLED.to_owned()));
        }
        Ok(None)
    }

    pub(crate) fn capture_recovery_replay_metadata(
        &self,
        _request: &ToolCallRequest,
        _matched_grant_index: usize,
        verified_recovery: Option<&VerifiedFindingRecoveryAdmission>,
        _caller_binding: Option<&crate::finding_purchase::FindingCallerBinding<'_>>,
    ) -> Result<Option<serde_json::Value>, KernelError> {
        if verified_recovery.is_some() {
            return Err(KernelError::DurableAdmission(MARKET_DISABLED.to_owned()));
        }
        Ok(None)
    }

    pub(crate) fn restore_purchase_replay_snapshot(
        &self,
        grant: &ToolGrant,
        _request: &ToolCallRequest,
        metadata: Option<&serde_json::Value>,
        _caller_binding: Option<&crate::finding_purchase::FindingCallerBinding<'_>>,
    ) -> Result<Option<VerifiedFindingPurchase>, KernelError> {
        let carries_snapshot =
            metadata
                .and_then(serde_json::Value::as_object)
                .is_some_and(|metadata| {
                    metadata.contains_key(
                        crate::finding_purchase::FINDING_PURCHASE_REPLAY_SNAPSHOT_METADATA_KEY,
                    )
                });
        if market_marked(grant) || carries_snapshot {
            return Err(KernelError::DurableAdmission(MARKET_DISABLED.to_owned()));
        }
        Ok(None)
    }

    pub(crate) fn restore_recovery_replay_snapshot(
        &self,
        grant: &ToolGrant,
        _request: &ToolCallRequest,
        metadata: Option<&serde_json::Value>,
        _caller_binding: Option<&crate::finding_purchase::FindingCallerBinding<'_>>,
    ) -> Result<Option<VerifiedFindingRecoveryAdmission>, KernelError> {
        let carries_snapshot =
            metadata
                .and_then(serde_json::Value::as_object)
                .is_some_and(|metadata| {
                    metadata.contains_key(
                        crate::finding_recovery::FINDING_RECOVERY_REPLAY_SNAPSHOT_METADATA_KEY,
                    )
                });
        if market_marked(grant) || carries_snapshot {
            return Err(KernelError::DurableAdmission(MARKET_DISABLED.to_owned()));
        }
        Ok(None)
    }

    pub(crate) fn revalidate_completed_purchase_status(
        &self,
        purchase: Option<&VerifiedFindingPurchase>,
        _now_unix_secs: u64,
    ) -> Result<(), String> {
        if purchase.is_some() {
            return Err(MARKET_DISABLED.to_owned());
        }
        Ok(())
    }

    pub(crate) fn revalidate_replayed_purchase_delivery(
        &self,
        _retained_decision: Option<&chio_core::receipt::decision::Decision>,
        _evaluation: &mut DeliveryEvaluation,
        purchase: Option<&VerifiedFindingPurchase>,
        _now_unix_secs: u64,
    ) -> Option<String> {
        purchase.map(|_| MARKET_DISABLED.to_owned())
    }

    pub(crate) fn revalidate_completed_recovery_status(
        &self,
        _matched_grant_index: usize,
        _request: &ToolCallRequest,
        expected: Option<&VerifiedFindingRecovery>,
        admitted_status: Option<&VerifiedFindingStatusProof>,
        _now_unix_secs: u64,
    ) -> Result<(), FindingDenial> {
        if expected.is_some() || admitted_status.is_some() {
            return Err(FindingDenial::unavailable(MARKET_DISABLED));
        }
        Ok(())
    }

    /// Startup reconciliation has nothing to reconcile without a pool
    /// ledger.
    pub(crate) fn reconcile_finding_pool_terminal_claims(&self) -> Result<usize, KernelError> {
        Ok(0)
    }

    /// Startup reconciliation has nothing to flush without a pool ledger.
    pub(crate) fn reconcile_finding_pool_mutation_receipts(&self) -> Result<usize, KernelError> {
        Ok(0)
    }

    pub(crate) fn resolve_finding_purchase_caller(
        &self,
        _binding: &crate::finding_purchase::FindingCallerBinding<'_>,
        _usage: crate::finding_purchase::PurchaseSubjectUse,
    ) -> Result<chio_core::PublicKey, FindingDenial> {
        Err(FindingDenial::unavailable(MARKET_DISABLED))
    }

    pub(crate) fn claim_finding_pool_delivery(
        &self,
        _binding: &crate::finding_purchase::FindingCallerBinding<'_>,
        _purchase: &VerifiedFindingPurchase,
        _tenant_id: Option<&str>,
        _trusted_now_unix_ms: u64,
        _durable_admission_operation_id: Option<&str>,
        _caller: &chio_core::PublicKey,
        _require_fresh: impl FnMut() -> Result<(), crate::finding_pool::FindingPoolLedgerError>,
    ) -> Result<(), crate::finding_pool::FindingPoolLedgerError> {
        Err(crate::finding_pool::FindingPoolLedgerError::Storage(
            MARKET_DISABLED.to_owned(),
        ))
    }

    pub(crate) fn release_finding_pool_claim_before_dispatch(
        &self,
        _durable_admission_operation_id: &str,
        _trusted_now_unix_ms: u64,
    ) -> Result<(), crate::finding_pool::FindingPoolLedgerError> {
        Err(crate::finding_pool::FindingPoolLedgerError::Storage(
            MARKET_DISABLED.to_owned(),
        ))
    }

    pub(crate) fn finalize_finding_pool_claim_after_unknown_dispatch(
        &self,
        _durable_admission_operation_id: &str,
        _trusted_now_unix_ms: u64,
    ) -> Result<(), crate::finding_pool::FindingPoolLedgerError> {
        Err(crate::finding_pool::FindingPoolLedgerError::Storage(
            MARKET_DISABLED.to_owned(),
        ))
    }

    pub(crate) fn require_finding_pool_delivery_terminal(
        &self,
        _binding: &crate::finding_purchase::FindingCallerBinding<'_>,
        _operation_id: &str,
        _tenant_id: Option<&str>,
        _purchase: &VerifiedFindingPurchase,
        _disposition: &crate::tool_outcome::SettlementDispositionV1,
        _caller: &chio_core::PublicKey,
    ) -> Result<Option<DisabledFindingPoolTerminal>, KernelError> {
        Err(KernelError::DurableAdmission(MARKET_DISABLED.to_owned()))
    }

    pub(crate) fn lookup_finding_pool_delivery_terminal(
        &self,
        _binding: &crate::finding_purchase::FindingCallerBinding<'_>,
        _operation_id: &str,
        _tenant_id: Option<&str>,
        _purchase: &VerifiedFindingPurchase,
        _disposition: &crate::tool_outcome::SettlementDispositionV1,
        _caller: &chio_core::PublicKey,
        _receipt: &chio_core::receipt::body::ChioReceipt,
    ) -> Result<
        crate::finding_purchase::FindingPoolDelivery<DisabledFindingPoolTerminal>,
        KernelError,
    > {
        Err(KernelError::DurableAdmission(MARKET_DISABLED.to_owned()))
    }

    pub(crate) fn revalidate_finding_pool_delivery_terminal(
        &self,
        _pending: DisabledFindingPoolTerminal,
        _binding: &crate::finding_purchase::FindingCallerBinding<'_>,
        _caller: &chio_core::PublicKey,
    ) -> Result<DisabledFindingPoolTerminal, KernelError> {
        Err(KernelError::DurableAdmission(MARKET_DISABLED.to_owned()))
    }

    pub(crate) fn settle_finding_pool_delivery_terminal(
        &self,
        _pending: DisabledFindingPoolTerminal,
        _require_fresh: impl FnOnce() -> Result<(), KernelError>,
    ) -> Result<bool, KernelError> {
        Err(KernelError::DurableAdmission(MARKET_DISABLED.to_owned()))
    }

    pub(crate) fn publish_finding_pool_delivery_terminal(&self) -> Result<(), KernelError> {
        Err(KernelError::DurableAdmission(MARKET_DISABLED.to_owned()))
    }
}
