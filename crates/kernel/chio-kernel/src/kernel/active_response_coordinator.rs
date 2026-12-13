use chio_core::capability::governance::{
    GovernedApprovalToken, GovernedResponsePlanIntentBody, ACTIVE_RESPONSE_SERVER_ID,
};
use chio_core::capability::threshold_approval::{
    ThresholdApprovalRequirement, MAX_THRESHOLD_APPROVAL_TOKENS,
};
use chio_core::receipt::body::ChioReceipt;
use chio_core::receipt::decision::ToolCallAction;
use chio_core::receipt::kinds::{
    BoundaryClass, ObservationOutcome, ReceiptKind, RedactionMode, ToolOrigin, TrustLevel,
};
use chio_core::receipt::security::{
    validate_response_snapshot_lifecycle, ActiveDefenseReceiptBody,
};
use chio_core::{canonical_json_bytes, sha256, Hash};
use chio_kernel_core::VerifiedCapability;
use chio_security_types::ports::{
    AdmissionArtifactRef, Digest32, EffectId, PreparedActiveResponseDispatchBinding, RecordId,
    ResponseDispatchApproval, RESPONSE_AFFECTED_SET_DOMAIN, RESPONSE_EFFECT_ID_DOMAIN,
};
use chio_security_types::{
    PlannedResponseEffect, ResponseApprovalRequirement, ResponseEffectSpec, ResponseMutationRecord,
    ResponsePlan, ResponseSnapshot, ResponseState,
};
use serde::Serialize;

use crate::approval::{ApprovalReservation, ApprovalSetReservationInput};
use crate::security_admission_operation::{
    AdmissionDispatchState, AdmissionOperation, AdmissionOperationCasOutcome,
    AdmissionOperationCompareAndSwap, AdmissionOperationCreateOutcome, AdmissionOperationKind,
    AdmissionOperationState, PreparedAdmissionOperation, ReplayReservationState,
};
use crate::threshold_approval::{
    verify_threshold_approval_set_with_requirement, ThresholdApprovalProposal,
    ThresholdApprovalVerificationInput, VerifiedThresholdApprovalSet,
};

use super::active_response_admission::{
    ActiveResponseAuthorizationRequest, VerifiedActiveResponseBindings,
};
use super::active_response_artifact::{self, ActiveResponseArtifactAuthorityAttestation};
use super::active_response_operation_binding::{
    active_response_dispatch_operation_version, build_active_response_operation_anchor,
    derive_active_response_operation_request_binding_hash, ActiveResponseOperationAnchor,
    ActiveResponseOperationAnchorInput, ActiveResponseOperationSeed,
};
use super::active_response_policy::VerifiedActiveResponseRequirement;
use super::active_response_proof::{
    active_response_effect_commitment, active_response_execution_dispatch_binding,
    active_response_expected_effect_outcome, active_response_response_binding,
    verify_active_response_dispatch_authorization,
};
use super::admission_cleanup::ActiveResponseOperationAnchorJournalError;
use super::authorities::KernelAuthoritySnapshot;
use super::{
    derive_active_response_dispatch_id, ActiveResponseExecutionApproval,
    ActiveResponseExecutionEvidence, ActiveResponseExecutionOutcome,
    ActiveResponseExecutionRequest, ActiveResponseExecutionRequestParts,
    ActiveResponseExecutorAuthorityIdentity,
};
use super::{ChioKernel, KernelError};

mod admission_request;
mod cancellation;
mod executor_error;
#[cfg(test)]
mod fresh_tests;
mod prepared_binding;
pub use prepared_binding::OriginalActiveResponseAuthority;
pub(in crate::kernel) use prepared_binding::{GovernedTerminalAttempt, IssuedGovernedTerminal};

pub use admission_request::{
    ActiveResponseAdmissionRequest, AutomaticActiveResponsePermit,
    GovernedActiveResponseReservation, PreparedActiveResponseAdmission,
};

const ACTIVE_RESPONSE_APPROVAL_TOOL_NAME: &str = "governed_response_plan";
const ACTIVE_RESPONSE_COORDINATOR_LEASE_EPOCH: u64 = 1;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ActiveResponseDispatchPermit {
    pub(super) operation: AdmissionOperation,
    pub(super) recovery: bool,
}

// The original is borrowed only from a classified in-memory preparation.
#[derive(Clone, Copy)]
pub(super) struct OriginalThreshold<'a> {
    owner: &'a ChioKernel,
    request: &'a ActiveResponseAdmissionRequest,
    snapshot: &'a KernelAuthoritySnapshot,
    verified: &'a VerifiedGovernedActiveResponse,
}

pub(super) enum LiveThresholdCheck<'a> {
    Initial,
    Automatic,
    Recheck(OriginalThreshold<'a>),
}

pub(super) enum ActiveThresholdSource<'a> {
    Live {
        snapshot: &'a KernelAuthoritySnapshot,
        check: LiveThresholdCheck<'a>,
    },
    Historical(OriginalThreshold<'a>),
}

pub(super) struct VerifiedGovernedActiveResponse {
    // Captured before creation. Never reconstructed from an approval, an
    // executor receipt or a historical verification of the plan.
    operator: Box<VerifiedCapability>,
    threshold_requirement: Box<ThresholdApprovalRequirement>,
    pub(super) operation: Box<AdmissionOperation>,
    pub(super) approval_set: Box<ApprovalSetReservationInput>,
    pub(super) policy_decision_hash: String,
    pub(super) admission_artifact_fingerprint: Digest32,
    pub(super) authorized_at_unix_ms: u64,
}

pub(super) enum VerifiedActiveResponseAdmission {
    Automatic(AutomaticActiveResponsePermit),
    Governed(VerifiedGovernedActiveResponse),
}

pub(super) struct ActiveResponseCasResult {
    pub(super) operation: AdmissionOperation,
    pub(super) applied: bool,
}

/// Only positive creation acknowledgement can start an in-memory handoff.
/// Existing rows and uncertain writes belong to the separate recovery path.
fn require_fresh_creation(
    outcome: AdmissionOperationCreateOutcome,
    expected: &AdmissionOperation,
) -> Result<AdmissionOperation, KernelError> {
    match outcome {
        AdmissionOperationCreateOutcome::Created(row)
            if &row == expected
                && row.kind() == AdmissionOperationKind::GovernedActiveResponse
                && row.state() == AdmissionOperationState::Prepared
                && row.dispatch_state() == AdmissionDispatchState::NotStarted =>
        {
            Ok(row)
        }
        _ => Err(active_response_denied(
            "fresh active-response operation creation not established",
        )),
    }
}

/// Readback of an equal row does not prove this attempt applied the CAS.
fn require_fresh_transition(
    outcome: ActiveResponseCasResult,
    expected: &AdmissionOperation,
) -> Result<AdmissionOperation, KernelError> {
    if !outcome.applied
        || &outcome.operation != expected
        || expected.kind() != AdmissionOperationKind::GovernedActiveResponse
        || !matches!(
            (expected.state(), expected.dispatch_state()),
            (
                AdmissionOperationState::ApprovalReserved,
                AdmissionDispatchState::NotStarted
            ) | (
                AdmissionOperationState::DispatchCommitted,
                AdmissionDispatchState::Committed
            )
        )
    {
        return Err(active_response_denied(
            "fresh active-response transition not established",
        ));
    }
    Ok(outcome.operation)
}

fn require_fresh_approval_creation(
    outcome: crate::approval::ApprovalReservationCreateOutcome,
    operation_id: &str,
    approval_set: &ApprovalSetReservationInput,
) -> Result<ApprovalReservation, KernelError> {
    match outcome {
        crate::approval::ApprovalReservationCreateOutcome::Created(row)
            if row.operation_id() == operation_id
                && row.approval_set() == approval_set
                && row.state() == ReplayReservationState::Reserved =>
        {
            Ok(row)
        }
        _ => Err(active_response_denied(
            "fresh active-response approval reservation not established",
        )),
    }
}

fn require_fresh_approval_commit(
    outcome: crate::approval::ApprovalReservationCommitOutcome,
    operation_id: &str,
    approval_set: &ApprovalSetReservationInput,
) -> Result<ApprovalReservation, KernelError> {
    match outcome {
        crate::approval::ApprovalReservationCommitOutcome::Applied(row)
            if row.operation_id() == operation_id
                && row.approval_set() == approval_set
                && row.state() == ReplayReservationState::Committed =>
        {
            Ok(row)
        }
        _ => Err(active_response_denied(
            "fresh active-response approval commit not established",
        )),
    }
}
impl ChioKernel {
    pub fn prepare_active_response_admission(
        &self,
        request: &ActiveResponseAdmissionRequest,
    ) -> Result<PreparedActiveResponseAdmission, KernelError> {
        self.require_governed_active_response_plans_enabled()?;
        let live = self.authority_snapshot();
        let verified_admission = self.verify_active_response_admission_at(
            &live,
            request,
            self.read_authority_time()?.get(),
        )?;
        self.prepare_verified_active_response_admission(&live, request, verified_admission)
    }

    pub(super) fn prepare_verified_active_response_admission(
        &self,
        live: &KernelAuthoritySnapshot,
        request: &ActiveResponseAdmissionRequest,
        verified_admission: VerifiedActiveResponseAdmission,
    ) -> Result<PreparedActiveResponseAdmission, KernelError> {
        self.require_governed_active_response_plans_enabled()?;
        match verified_admission {
            VerifiedActiveResponseAdmission::Automatic(permit) => {
                let candidate = PreparedActiveResponseAdmission::Automatic(permit)
                    .durable_dispatch_binding(request.response_plan())?;
                let installed = self.active_response_executor.as_ref().ok_or_else(|| {
                    active_response_internal("active-response executor authority is not installed")
                })?;
                let claimed = installed
                    .authority
                    .claim_automatic_preparation(request.response_plan(), &candidate)
                    .map_err(
                        super::active_response_policy::map_active_response_executor_readiness_error,
                    )?;
                if installed.authority.identity() != installed.identity {
                    return Err(active_response_internal(
                        "executor identity changed during automatic preparation claim",
                    ));
                }
                let now = self.read_authority_time()?.get();
                let expected = match self.verify_active_response_admission_with_authorized_at(
                    live,
                    request,
                    now,
                    claimed.authorized_at_unix_ms,
                    LiveThresholdCheck::Automatic,
                )? {
                    VerifiedActiveResponseAdmission::Automatic(expected) => expected,
                    VerifiedActiveResponseAdmission::Governed(_) => {
                        return Err(active_response_denied(
                            "canonical automatic preparation now requires governed approval",
                        ))
                    }
                };
                let prepared = PreparedActiveResponseAdmission::Automatic(expected);
                if prepared.durable_dispatch_binding(request.response_plan())? != claimed {
                    return Err(active_response_internal(
                        "canonical automatic preparation changed immutable identity",
                    ));
                }
                Ok(prepared)
            }
            VerifiedActiveResponseAdmission::Governed(mut verified) => {
                self.validate_active_response_coordinator_profiles()?;
                let (mut operation, created_by_this_attempt) =
                    self.create_active_response_operation(&verified.operation)?;
                let executor_authority = self.active_response_executor_identity_in(live)?;
                if operation.coordinator_authority_id() != executor_authority.authority_id() {
                    return Err(active_response_denied(
                        "persisted active-response executor authority no longer matches",
                    ));
                }
                let governed_intent_hash = request
                    .authorization()
                    .governed_intent()
                    .binding_hash()
                    .map_err(|error| {
                        active_response_denied(format!(
                            "active-response governed intent hashing failed: {error}"
                        ))
                    })?;
                let anchor =
                    build_active_response_operation_anchor(ActiveResponseOperationAnchorInput {
                        response_plan: request.response_plan(),
                        executor_authority_id: executor_authority.authority_id(),
                        executor_authority_generation: executor_authority.generation(),
                        authorized_at_unix_ms: verified.authorized_at_unix_ms,
                        authorization_capability_hash: operation.authorization_capability_hash(),
                        governed_intent_hash: &governed_intent_hash,
                        policy_decision_hash: &verified.policy_decision_hash,
                        approval_set_hash: verified.approval_set.approval_set_hash(),
                        admission_artifact_fingerprint: verified.admission_artifact_fingerprint,
                    })?;
                let retained_anchor = match self.journal_active_response_operation_anchor(
                    &operation,
                    anchor,
                    &verified.approval_set,
                ) {
                    Ok(anchor) => anchor,
                    Err(ActiveResponseOperationAnchorJournalError::Kernel(error)) => {
                        // An uncertain store result is retryable. This prepare
                        // attempt cannot cancel another worker's admission.
                        return Err(error);
                    }
                    Err(ActiveResponseOperationAnchorJournalError::Conflict) => {
                        let denial = active_response_denied(
                            "persisted active-response preparation is stale",
                        );
                        if created_by_this_attempt
                            && matches!(
                                operation.state(),
                                AdmissionOperationState::Prepared
                                    | AdmissionOperationState::ApprovalReserved
                            )
                        {
                            let _ = self.claim_pre_dispatch_compensation(
                                operation.operation_id(),
                                &denial.to_string(),
                            )?;
                        }
                        return Err(denial);
                    }
                };
                verified.authorized_at_unix_ms = retained_anchor.authorized_at_unix_ms;
                if operation.state() == AdmissionOperationState::ApprovalReserved {
                    let operation_store =
                        self.admission_operation_store.as_ref().ok_or_else(|| {
                            active_response_internal(
                                "durable active-response operation store is not installed",
                            )
                        })?;
                    if let Some(committed) = self.reconcile_governed_active_response_commit(
                        operation_store.as_ref(),
                        self.approval_store.as_deref(),
                        &operation,
                    )? {
                        operation = committed;
                    }
                }
                match operation.state() {
                    AdmissionOperationState::Prepared
                    | AdmissionOperationState::ApprovalReserved => {
                        self.reserve_active_response_approval_set(
                            operation.operation_id(),
                            &verified.approval_set,
                        )?;
                    }
                    AdmissionOperationState::DispatchCommitted
                    | AdmissionOperationState::Completed => {
                        self.commit_active_response_approval_set(
                            operation.operation_id(),
                            &verified.approval_set,
                        )?;
                    }
                    _ => {}
                }

                for _ in 0..8 {
                    operation = match operation.state() {
                        AdmissionOperationState::Prepared => {
                            self.active_response_cas(
                                &operation,
                                AdmissionOperationState::ApprovalReserved,
                                AdmissionDispatchState::NotStarted,
                                None,
                            )?
                            .operation
                        }
                        AdmissionOperationState::ApprovalReserved
                        | AdmissionOperationState::DispatchCommitted
                        | AdmissionOperationState::Completed => break,
                        AdmissionOperationState::CompensationPending
                        | AdmissionOperationState::CompensatedBeforeDispatch => {
                            if !self
                                .recover_compensated_admission_operation(operation.operation_id())?
                            {
                                return Err(active_response_internal(
                                    "active-response cleanup is owned by another recovery worker",
                                ));
                            }
                            return Err(active_response_denied(
                                "active-response admission operation was compensated",
                            ));
                        }
                        AdmissionOperationState::OutcomeUnknownAfterDispatch => {
                            return Err(active_response_denied(
                                "active-response admission outcome requires reconciliation",
                            ));
                        }
                        AdmissionOperationState::BrokerAttemptRegistered
                        | AdmissionOperationState::BudgetAuthorized
                        | AdmissionOperationState::DelegatedBudgetReserved
                        | AdmissionOperationState::PaymentAuthorized
                        | AdmissionOperationState::ReadyToDispatch
                        | AdmissionOperationState::CapturePending
                        | AdmissionOperationState::CallerReservationCapturePending
                        | AdmissionOperationState::CallerReserved => {
                            return Err(active_response_internal(
                                "governed active response entered a tool-dispatch-only state",
                            ));
                        }
                    };
                }
                if !matches!(
                    operation.state(),
                    AdmissionOperationState::ApprovalReserved
                        | AdmissionOperationState::DispatchCommitted
                        | AdmissionOperationState::Completed
                ) {
                    return Err(active_response_internal(
                        "active-response reservation did not converge",
                    ));
                }
                let dispatch_operation_version =
                    active_response_dispatch_operation_version(&operation)?;
                let execution = build_active_response_execution_request(
                    request,
                    executor_authority,
                    &verified.policy_decision_hash,
                    verified.authorized_at_unix_ms,
                    ActiveResponseExecutionApproval::Governed {
                        admission_operation_id: operation.operation_id().to_string(),
                        admission_operation_version: dispatch_operation_version,
                        approval_set_hash: verified.approval_set.approval_set_hash().to_string(),
                    },
                )?;
                Ok(PreparedActiveResponseAdmission::Governed(
                    GovernedActiveResponseReservation {
                        operation: Box::new(operation),
                        approval_set: verified.approval_set,
                        policy_decision_hash: verified.policy_decision_hash,
                        admission_artifact_fingerprint: verified.admission_artifact_fingerprint,
                        authorization_capability_hash: execution
                            .authorization_capability_hash()
                            .to_string(),
                        governed_intent_hash: execution.governed_intent_hash().to_string(),
                        executor_authority_id: execution.executor_authority_id().to_string(),
                        executor_authority_generation: execution.executor_authority_generation(),
                        authorized_at_unix_ms: execution.authorized_at_unix_ms(),
                        dispatch_operation_version,
                        dispatch_id: execution.dispatch_id().clone(),
                    },
                ))
            }
        }
    }

    /// Commits a governed prepared admission before its first idempotent response effect.
    ///
    /// This entry point is intended for trusted approval-verifier adapters. Automatic
    /// preparations are not approval reservations and therefore fail closed here.
    pub fn commit_prepared_active_response_admission(
        &self,
        original: &OriginalActiveResponseAuthority<'_>,
        request: &ActiveResponseAdmissionRequest,
        prepared: &PreparedActiveResponseAdmission,
    ) -> Result<(), KernelError> {
        self.require_governed_active_response_plans_enabled()?;
        match prepared {
            PreparedActiveResponseAdmission::Automatic(_) => Err(active_response_denied(
                "approval-only active-response commitment requires a governed preparation",
            )),
            PreparedActiveResponseAdmission::Governed(reservation) => {
                let installed = self.active_response_executor.as_ref().ok_or_else(|| {
                    active_response_internal("active-response executor authority is not installed")
                })?;
                let _dispatch_gate = installed.dispatch_gate.lock().map_err(|_| {
                    active_response_internal("active-response executor dispatch gate is poisoned")
                })?;
                self.commit_active_response_dispatch(original, request, reservation)?;
                Ok(())
            }
        }
    }

    /// Cancels one exact governed preparation before dispatch commitment.
    ///
    /// Automatic preparations have no approval reservation and fail closed.
    pub fn cancel_prepared_active_response_admission(
        &self,
        prepared: &PreparedActiveResponseAdmission,
        reason: &str,
    ) -> Result<(), KernelError> {
        match prepared {
            PreparedActiveResponseAdmission::Automatic(_) => Err(active_response_denied(
                "approval-only active-response cancellation requires a governed preparation",
            )),
            PreparedActiveResponseAdmission::Governed(reservation) => {
                let installed = self.active_response_executor.as_ref().ok_or_else(|| {
                    active_response_internal("active-response executor authority is not installed")
                })?;
                let _dispatch_gate = installed.dispatch_gate.lock().map_err(|_| {
                    active_response_internal("active-response executor dispatch gate is poisoned")
                })?;
                self.cancel_active_response_before_dispatch(reservation, reason)
            }
        }
    }

    /// The original preparation authenticates the retained binding. Live
    /// admission must use this request's independent selection.
    fn commit_active_response_dispatch(
        &self,
        original: &OriginalActiveResponseAuthority<'_>,
        request: &ActiveResponseAdmissionRequest,
        reservation: &GovernedActiveResponseReservation,
    ) -> Result<ActiveResponseDispatchPermit, KernelError> {
        self.require_governed_active_response_plans_enabled()?;
        self.validate_active_response_coordinator_profiles()?;
        let prepared = PreparedActiveResponseAdmission::Governed(reservation.clone());
        let historical = original.require_prepared(self, request, &prepared)?;
        let binding = prepared.durable_dispatch_binding(request.response_plan())?;
        // Authenticate the original before reconciliation is allowed to
        // change a durable row. Live authorization follows the gate and
        // authoritative store checks, immediately before the transition.
        self.verify_active_response_prepared_request_binding_at(
            historical,
            request,
            &binding,
            self.read_authority_time()?.get(),
        )?;
        let mut operation = self.load_active_response_operation(reservation.operation_id())?;
        if !operation.has_same_prepared_binding(&reservation.operation) {
            return Err(active_response_internal(
                "persisted active-response operation changed identity",
            ));
        }
        // Check the classified row before reconciliation can mutate it.
        // Compensation owns a separate state sequence and remains recoverable.
        if matches!(
            operation.state(),
            AdmissionOperationState::ApprovalReserved
                | AdmissionOperationState::DispatchCommitted
                | AdmissionOperationState::Completed
        ) {
            prepared_binding::require_original_operation(
                &historical.verified.operation,
                &operation,
            )?;
        }
        // A committed approval is the dispatch commit point. Reconcile it
        // before live validation can classify this attempt as uncommitted.
        if operation.state() == AdmissionOperationState::ApprovalReserved {
            let operation_store = self.admission_operation_store.as_ref().ok_or_else(|| {
                active_response_internal("durable active-response operation store is not installed")
            })?;
            if let Some(committed) = self.reconcile_governed_active_response_commit(
                operation_store.as_ref(),
                self.approval_store.as_deref(),
                &operation,
            )? {
                operation = committed;
            }
        }
        let executor_authority = self.active_response_executor_identity_in(historical.snapshot)?;
        let expected_anchor =
            build_active_response_operation_anchor(ActiveResponseOperationAnchorInput {
                response_plan: request.response_plan(),
                executor_authority_id: executor_authority.authority_id(),
                executor_authority_generation: executor_authority.generation(),
                authorized_at_unix_ms: reservation.authorized_at_unix_ms,
                authorization_capability_hash: &reservation.authorization_capability_hash,
                governed_intent_hash: &reservation.governed_intent_hash,
                policy_decision_hash: &reservation.policy_decision_hash,
                approval_set_hash: reservation.approval_set.approval_set_hash(),
                admission_artifact_fingerprint: reservation.admission_artifact_fingerprint,
            })?;
        if self.load_active_response_operation_anchor(&operation)? != expected_anchor {
            return Err(active_response_internal(
                "persisted active-response operation anchor changed before dispatch",
            ));
        }
        if matches!(
            operation.state(),
            AdmissionOperationState::Prepared
                | AdmissionOperationState::ApprovalReserved
                | AdmissionOperationState::DispatchCommitted
                | AdmissionOperationState::Completed
        ) && active_response_dispatch_operation_version(&operation)?
            != reservation.dispatch_operation_version
        {
            return Err(active_response_internal(
                "persisted active-response dispatch version changed",
            ));
        }

        match operation.state() {
            // A fresh selection is issued only after the successful reserve
            // transition. Never re-create it from a regressed prepared row.
            AdmissionOperationState::Prepared => Err(active_response_denied(
                "original active-response reservation is no longer present",
            )),
            AdmissionOperationState::ApprovalReserved => {
                let committed = original.commit_reserved(&operation, reservation)?;
                Ok(ActiveResponseDispatchPermit {
                    operation: committed,
                    recovery: false,
                })
            }
            AdmissionOperationState::DispatchCommitted | AdmissionOperationState::Completed => {
                if operation.state() == AdmissionOperationState::Completed {
                    let store = self.admission_operation_store.as_ref().ok_or_else(|| {
                        active_response_internal(
                            "active-response admission operation store is unavailable",
                        )
                    })?;
                    self.validate_terminal_receipt_binding_with_store(store.as_ref(), &operation)?;
                }
                // Irreversible commitments can be recovered only as such.
                // Neither convergence nor an acknowledgement failure can
                // produce a fresh permit here.
                original.check_committed(&operation)?;
                Ok(ActiveResponseDispatchPermit {
                    operation,
                    recovery: true,
                })
            }
            AdmissionOperationState::CompensationPending
            | AdmissionOperationState::CompensatedBeforeDispatch => {
                if !self.recover_compensated_admission_operation(operation.operation_id())? {
                    return Err(active_response_internal(
                        "active-response cleanup is owned by another recovery worker",
                    ));
                }
                Err(active_response_denied(
                    "compensated active-response admission cannot dispatch",
                ))
            }
            AdmissionOperationState::OutcomeUnknownAfterDispatch => Err(active_response_denied(
                "unknown active-response outcome cannot dispatch again",
            )),
            AdmissionOperationState::BrokerAttemptRegistered
            | AdmissionOperationState::BudgetAuthorized
            | AdmissionOperationState::DelegatedBudgetReserved
            | AdmissionOperationState::PaymentAuthorized
            | AdmissionOperationState::ReadyToDispatch
            | AdmissionOperationState::CapturePending
            | AdmissionOperationState::CallerReservationCapturePending
            | AdmissionOperationState::CallerReserved => Err(active_response_internal(
                "governed active response entered a tool-dispatch-only state",
            )),
        }
    }

    /// Requires the original in-memory authority even when the caller
    /// holds a byte-identical durable dispatch binding.
    pub fn execute_prepared_active_response(
        &self,
        original: &OriginalActiveResponseAuthority<'_>,
        request: &ActiveResponseAdmissionRequest,
        prepared: &PreparedActiveResponseAdmission,
    ) -> Result<ActiveResponseExecutionEvidence, KernelError> {
        self.require_governed_active_response_plans_enabled()?;
        let installed = self.active_response_executor.as_ref().ok_or_else(|| {
            active_response_internal("active-response executor authority is not installed")
        })?;
        let _dispatch_gate = installed.dispatch_gate.lock().map_err(|_| {
            active_response_internal("active-response executor dispatch gate is poisoned")
        })?;
        match prepared {
            PreparedActiveResponseAdmission::Automatic(expected) => {
                // Unclassified automatic claims cannot establish original
                // ownership. Never substitute an installed live selection.
                let historical = original.require_prepared(self, request, prepared)?;
                self.verify_active_response_prepared_request_binding_at(
                    historical,
                    request,
                    &prepared.durable_dispatch_binding(request.response_plan())?,
                    self.read_authority_time()?.get(),
                )?;
                let live = self.authority_snapshot();
                let validation_now_unix_ms = self.read_authority_time()?.get();
                let fresh = match self.verify_active_response_admission_with_authorized_at(
                    &live,
                    request,
                    validation_now_unix_ms,
                    expected.authorized_at_unix_ms,
                    LiveThresholdCheck::Recheck(historical),
                )? {
                    VerifiedActiveResponseAdmission::Automatic(fresh) => fresh,
                    VerifiedActiveResponseAdmission::Governed(_) => {
                        return Err(active_response_denied(
                            "automatic active response now requires governed approval",
                        ));
                    }
                };
                let executor_authority = self.active_response_executor_identity_in(&live)?;
                if &fresh != expected {
                    return Err(active_response_denied(
                        "automatic active-response permit is stale",
                    ));
                }
                if executor_authority.authority_id() != expected.executor_authority_id()
                    || executor_authority.generation() != expected.executor_authority_generation()
                {
                    return Err(active_response_denied(
                        "automatic active-response executor authority changed",
                    ));
                }
                let execution = build_active_response_execution_request(
                    request,
                    executor_authority,
                    expected.policy_decision_hash(),
                    expected.authorized_at_unix_ms,
                    ActiveResponseExecutionApproval::Automatic,
                )?;
                if execution.dispatch_id() != expected.dispatch_id() {
                    return Err(active_response_internal(
                        "automatic active-response dispatch identifier changed",
                    ));
                }
                self.execute_active_response_with_authority(&execution)
            }
            PreparedActiveResponseAdmission::Governed(reservation) => {
                let historical = original.require_prepared(self, request, prepared)?;
                let permit =
                    self.commit_active_response_dispatch(original, request, reservation)?;
                let executor_authority =
                    self.active_response_executor_identity_in(historical.snapshot)?;
                if permit.operation.coordinator_authority_id() != executor_authority.authority_id()
                {
                    return Err(active_response_denied(
                        "governed active-response executor authority changed after commitment",
                    ));
                }
                let execution = if permit.recovery {
                    self.execution_request_for_committed_preparation(
                        request.response_plan(),
                        reservation,
                        executor_authority,
                    )?
                } else {
                    build_active_response_execution_request(
                        request,
                        executor_authority,
                        &reservation.policy_decision_hash,
                        reservation.authorized_at_unix_ms,
                        ActiveResponseExecutionApproval::Governed {
                            admission_operation_id: permit.operation.operation_id().to_string(),
                            admission_operation_version: reservation.dispatch_operation_version,
                            approval_set_hash: reservation.approval_set_hash().to_string(),
                        },
                    )?
                };
                if execution.dispatch_id() != reservation.dispatch_id() {
                    return Err(active_response_internal(
                        "governed active-response dispatch identifier changed",
                    ));
                }
                let evidence = self.execute_active_response_after_readiness(&execution, || {
                    original.check_before_execution(&permit)
                })?;
                self.complete_active_response_dispatch(&permit, &execution, &evidence)?;
                Ok(evidence)
            }
        }
    }

    pub fn cancel_active_response_admission(
        &self,
        reservation: &GovernedActiveResponseReservation,
        reason: &str,
    ) -> Result<(), KernelError> {
        let installed = self.active_response_executor.as_ref().ok_or_else(|| {
            active_response_internal("active-response executor authority is not installed")
        })?;
        let _dispatch_gate = installed.dispatch_gate.lock().map_err(|_| {
            active_response_internal("active-response executor dispatch gate is poisoned")
        })?;
        self.cancel_active_response_before_dispatch(reservation, reason)
    }

    pub(super) fn complete_active_response_dispatch(
        &self,
        permit: &ActiveResponseDispatchPermit,
        execution: &ActiveResponseExecutionRequest,
        evidence: &ActiveResponseExecutionEvidence,
    ) -> Result<(), KernelError> {
        validate_active_response_execution_evidence(execution, evidence)?;
        let current = self.load_active_response_operation(permit.operation.operation_id())?;
        if current.state() == AdmissionOperationState::Completed {
            let store = self.admission_operation_store.as_ref().ok_or_else(|| {
                active_response_internal("active-response admission operation store is unavailable")
            })?;
            self.validate_terminal_receipt_binding_with_store(store.as_ref(), &current)?;
            return Ok(());
        }
        if current.state() != AdmissionOperationState::DispatchCommitted {
            return Err(active_response_internal(
                "active-response completion requires a dispatch commitment",
            ));
        }
        let store = self.admission_operation_store.as_ref().ok_or_else(|| {
            active_response_internal("active-response admission operation store is unavailable")
        })?;
        let completed = self.finalize_active_response_completion_terminal_receipt(
            store.as_ref(),
            &current,
            evidence.completion_receipt(),
        )?;
        if completed.state() != AdmissionOperationState::Completed {
            return Err(active_response_internal(
                "active-response completion and signed receipt were not persisted",
            ));
        }
        Ok(())
    }

    pub(super) fn execute_active_response_with_authority(
        &self,
        execution: &ActiveResponseExecutionRequest,
    ) -> Result<ActiveResponseExecutionEvidence, KernelError> {
        // This lower-level route serves irreversible recovery and the
        // executor's existing automatic fence. Governed fresh execution
        // always carries the classified reserve and final live check.
        if execution.origin() == crate::ActiveResponseExecutionOrigin::Fresh
            && matches!(
                execution.approval(),
                ActiveResponseExecutionApproval::Governed { .. }
            )
        {
            return Err(active_response_denied(
                "fresh governed execution requires the original reservation",
            ));
        }
        self.execute_active_response_after_readiness(execution, || Ok(()))
    }

    fn execute_active_response_after_readiness(
        &self,
        execution: &ActiveResponseExecutionRequest,
        final_check: impl FnOnce() -> Result<(), KernelError>,
    ) -> Result<ActiveResponseExecutionEvidence, KernelError> {
        let installed = self.active_response_executor.as_ref().ok_or_else(|| {
            active_response_internal("active-response executor authority is not installed")
        })?;
        installed
            .authority
            .ensure_ready()
            .map_err(super::active_response_policy::map_active_response_executor_readiness_error)?;
        if installed.identity != *execution.executor_authority()
            || installed.authority.identity() != installed.identity
        {
            return Err(active_response_denied(
                "active-response executor authority identity is stale",
            ));
        }
        // Readiness may have queued. The final check verifies the original
        // claim, live executor identity and clock before handing off.
        final_check()?;
        let evidence = installed
            .authority
            .execute_active_response(execution)
            .map_err(executor_error::map_executor_dispatch_error)?;
        if installed.authority.identity() != installed.identity {
            return Err(active_response_internal(
                "active-response executor authority identity changed during execution",
            ));
        }
        validate_active_response_execution_evidence(execution, &evidence)?;
        Ok(evidence)
    }

    fn verify_active_response_admission_at(
        &self,
        live: &KernelAuthoritySnapshot,
        request: &ActiveResponseAdmissionRequest,
        now_unix_ms: u64,
    ) -> Result<VerifiedActiveResponseAdmission, KernelError> {
        self.verify_active_response_admission_with_authorized_at(
            live,
            request,
            now_unix_ms,
            now_unix_ms,
            LiveThresholdCheck::Initial,
        )
    }

    pub(super) fn verify_active_response_admission_with_authorized_at(
        &self,
        live: &KernelAuthoritySnapshot,
        request: &ActiveResponseAdmissionRequest,
        validation_now_unix_ms: u64,
        stable_authorized_at_unix_ms: u64,
        check: LiveThresholdCheck<'_>,
    ) -> Result<VerifiedActiveResponseAdmission, KernelError> {
        if stable_authorized_at_unix_ms > validation_now_unix_ms {
            return Err(active_response_denied(
                "stable active-response authorization time is in the future",
            ));
        }
        validate_executable_response_plan(request)?;
        if let LiveThresholdCheck::Recheck(original) = &check {
            original.require_request(self, request)?;
            original.require_live_installation(live)?;
        }
        let (bindings, operator) = self.verify_live_active_response_operator_at(
            live,
            request.authorization(),
            validation_now_unix_ms,
        )?;
        if let LiveThresholdCheck::Recheck(original) = &check {
            if !original.verified.operator.same_verified_body(&operator) {
                return Err(active_response_denied("active-response operator changed"));
            }
        }
        self.verify_active_response_artifact_authority_attestation(
            request,
            &bindings,
            validation_now_unix_ms,
        )?;
        let admission_artifact_fingerprint =
            super::active_response_artifact::active_response_admission_artifact_fingerprint(
                request,
            )?;
        let requirement = self.resolve_active_response_requirement_in(live, &bindings)?;
        self.validate_live_active_response_executor_roles(requirement.executor_authority())?;
        match requirement.approval_requirement() {
            ResponseApprovalRequirement::Automatic => {
                if request.threshold_proposal().is_some() || !request.approval_tokens().is_empty() {
                    return Err(active_response_denied(
                        "automatic active response cannot carry threshold artifacts",
                    ));
                }
                let policy_decision_hash = requirement.policy_decision_hash().to_string();
                let execution = build_active_response_execution_request(
                    request,
                    requirement.executor_authority().clone(),
                    &policy_decision_hash,
                    stable_authorized_at_unix_ms,
                    ActiveResponseExecutionApproval::Automatic,
                )?;
                Ok(VerifiedActiveResponseAdmission::Automatic(
                    AutomaticActiveResponsePermit {
                        dispatch_id: execution.dispatch_id().clone(),
                        request_id: bindings.request_id().to_string(),
                        plan_body_hash: bindings.plan_body_hash().to_string(),
                        authorization_capability_hash: bindings
                            .authorization_capability_hash()
                            .to_string(),
                        governed_intent_hash: bindings.governed_intent_hash().to_string(),
                        policy_decision_hash,
                        admission_artifact_fingerprint,
                        executor_authority_id: requirement
                            .executor_authority()
                            .authority_id()
                            .to_string(),
                        executor_authority_generation: requirement
                            .executor_authority()
                            .generation(),
                        authorized_at_unix_ms: stable_authorized_at_unix_ms,
                        expires_at_unix_ms: request.response_plan().expires_at_unix_ms,
                    },
                ))
            }
            ResponseApprovalRequirement::Governed { .. } => {
                let (verified_approvals, threshold_requirement) = self
                    .verify_active_response_threshold(
                        ActiveThresholdSource::Live {
                            snapshot: live,
                            check,
                        },
                        request,
                        &bindings,
                        &requirement,
                        validation_now_unix_ms / 1_000,
                    )?;
                let (operation, approval_set) = build_governed_active_response_operation(
                    &bindings,
                    &requirement,
                    &verified_approvals,
                    admission_artifact_fingerprint,
                )?;
                Ok(VerifiedActiveResponseAdmission::Governed(
                    VerifiedGovernedActiveResponse {
                        operator: Box::new(operator),
                        threshold_requirement: Box::new(threshold_requirement),
                        operation: Box::new(operation),
                        approval_set: Box::new(approval_set),
                        policy_decision_hash: requirement.policy_decision_hash().to_string(),
                        admission_artifact_fingerprint,
                        authorized_at_unix_ms: stable_authorized_at_unix_ms,
                    },
                ))
            }
        }
    }

    pub(super) fn verify_active_response_threshold(
        &self,
        source: ActiveThresholdSource<'_>,
        request: &(impl super::active_response_simulation::ActiveResponseApprovalInputs + ?Sized),
        bindings: &VerifiedActiveResponseBindings,
        requirement: &VerifiedActiveResponseRequirement,
        now: u64,
    ) -> Result<(VerifiedThresholdApprovalSet, ThresholdApprovalRequirement), KernelError> {
        let proposal = request.threshold_proposal().ok_or_else(|| {
            active_response_denied("signed threshold approval proposal is required")
        })?;
        if request.approval_tokens().is_empty() {
            return Err(active_response_denied(
                "at least one governed approval token is required",
            ));
        }
        if request.approval_tokens().len() > MAX_THRESHOLD_APPROVAL_TOKENS {
            return Err(active_response_denied(
                "approval token set exceeds the protocol ceiling",
            ));
        }
        let (snapshot, expected_policy_authority, roster) = match source {
            ActiveThresholdSource::Historical(original) => (
                original.snapshot,
                self.threshold_proposal_signing_key(original.snapshot)?.id(),
                original.verified.threshold_requirement.as_ref().clone(),
            ),
            ActiveThresholdSource::Live { snapshot, check } => {
                if matches!(check, LiveThresholdCheck::Automatic) {
                    return Err(active_response_denied(
                        "automatic preparation now requires governed approval",
                    ));
                }
                let current_key = self.threshold_proposal_signing_key(snapshot)?;
                if !self
                    .threshold_approval_policy_authorities
                    .iter()
                    .any(|key| {
                        key.id() == current_key.id() && key.as_bytes() == current_key.as_bytes()
                    })
                {
                    return Err(active_response_denied(
                        "active proposal signer is not configured for response approval",
                    ));
                }
                let current = self
                    .threshold_approval_requirement_resolver
                    .as_deref()
                    .ok_or_else(|| {
                        active_response_denied(
                            "threshold approval requirement resolver is not configured",
                        )
                    })?
                    .resolve_requirement(
                        requirement.policy_hash(),
                        ACTIVE_RESPONSE_SERVER_ID,
                        ACTIVE_RESPONSE_APPROVAL_TOOL_NAME,
                    )
                    .map_err(active_response_denied)?
                    .ok_or_else(|| {
                        active_response_denied("threshold approval requirement is unavailable")
                    })?;
                current.validate().map_err(active_response_denied)?;
                if let LiveThresholdCheck::Recheck(original) = check {
                    // Current policy may veto a continuation, never supply its original pins.
                    let issuer = self.threshold_proposal_signing_key(original.snapshot)?;
                    if issuer.id() != current_key.id()
                        || issuer.as_bytes() != current_key.as_bytes()
                        || !prepared_binding::same_threshold(
                            &original.verified.threshold_requirement,
                            &current,
                        )
                    {
                        return Err(active_response_denied(
                            "original response approval authority changed",
                        ));
                    }
                    super::governed_validation::check_threshold_roster_roles(snapshot, &current)?;
                    (
                        original.snapshot,
                        issuer.id(),
                        original.verified.threshold_requirement.as_ref().clone(),
                    )
                } else {
                    (snapshot, current_key.id(), current)
                }
            }
        };
        super::governed_validation::check_threshold_roster_roles(snapshot, &roster)?;
        // The executor is a separately installed Receipt key. A plan's
        // subject ID cannot enroll it as an approver in the resolved roster.
        let executor = requirement.executor_authority();
        self.validate_active_response_executor_enrollment(snapshot, executor)?;
        self.validate_active_response_executor_roster(executor, &roster)?;
        let subject = requirement.executor_authority().subject().id();
        let verified = verify_threshold_approval_set_with_requirement(
            &ThresholdApprovalVerificationInput {
                request_id: bindings.request_id(),
                server_id: ACTIVE_RESPONSE_SERVER_ID,
                tool_name: ACTIVE_RESPONSE_APPROVAL_TOOL_NAME,
                governed_intent_hash: bindings.governed_intent_hash(),
                subject: &subject,
                authorization_capability_hash: bindings.authorization_capability_hash(),
                authorizing_capability_expires_at: bindings.operator_capability_expires_at(),
                governed_operation_expires_at: bindings.governed_operation_expires_at(),
                policy_hash: requirement.policy_hash(),
                proposal,
                approval_tokens: request.approval_tokens(),
                expected_policy_authority: &expected_policy_authority,
                keys: snapshot,
                now,
            },
            &roster,
        )
        .map_err(|error| active_response_denied(error.to_string()))?;
        let submitter = bindings.authenticated_submitter().id();
        if request
            .approval_tokens()
            .iter()
            .any(|token| token.approver == submitter)
        {
            return Err(active_response_denied(
                "response-plan submitter cannot count as an approver",
            ));
        }
        Ok((verified, roster))
    }

    fn validate_active_response_coordinator_profiles(&self) -> Result<(), KernelError> {
        let operation_store = self.admission_operation_store.as_ref().ok_or_else(|| {
            active_response_internal("durable active-response operation store is not installed")
        })?;
        if !operation_store
            .authority_profile()
            .supports_dispatch_workers(self.dispatch_worker_count)
        {
            return Err(active_response_internal(
                "active-response operation store cannot coordinate this worker topology",
            ));
        }
        let approval_store = self.approval_store.as_ref().ok_or_else(|| {
            active_response_internal("durable active-response approval store is not installed")
        })?;
        if !approval_store
            .authority_profile()
            .supports_dispatch_workers(self.dispatch_worker_count)
        {
            return Err(active_response_internal(
                "active-response approval store cannot coordinate this worker topology",
            ));
        }
        Ok(())
    }

    fn create_active_response_operation(
        &self,
        expected: &AdmissionOperation,
    ) -> Result<(AdmissionOperation, bool), KernelError> {
        let store = self.admission_operation_store.as_ref().ok_or_else(|| {
            active_response_internal("durable active-response operation store is not installed")
        })?;
        match store.create_prepared(expected.clone()) {
            Ok(AdmissionOperationCreateOutcome::Created(operation))
                if operation.has_same_prepared_binding(expected) =>
            {
                Ok((operation, true))
            }
            Ok(AdmissionOperationCreateOutcome::Existing(operation))
                if operation.has_same_prepared_binding(expected) =>
            {
                Ok((operation, false))
            }
            Ok(_) => Err(active_response_internal(
                "active-response operation store returned a different operation",
            )),
            Err(error) => match store.load(expected.operation_id()) {
                Ok(Some(operation)) if operation.has_same_prepared_binding(expected) => {
                    // Readback proves persistence, but not creation ownership.
                    Ok((operation, false))
                }
                _ => Err(active_response_internal(format!(
                    "active-response operation persistence failed: {error}"
                ))),
            },
        }
    }

    pub(super) fn load_active_response_operation(
        &self,
        operation_id: &str,
    ) -> Result<AdmissionOperation, KernelError> {
        self.admission_operation_store
            .as_ref()
            .ok_or_else(|| {
                active_response_internal("durable active-response operation store is not installed")
            })?
            .load(operation_id)
            .map_err(|error| {
                active_response_internal(format!(
                    "active-response operation lookup failed: {error}"
                ))
            })?
            .ok_or_else(|| active_response_internal("active-response operation is missing"))
    }

    fn reserve_active_response_approval_set(
        &self,
        operation_id: &str,
        approval_set: &ApprovalSetReservationInput,
    ) -> Result<ApprovalReservation, KernelError> {
        let store = self.approval_store.as_ref().ok_or_else(|| {
            active_response_internal("durable active-response approval store is not installed")
        })?;
        let outcome = store.reserve_approval_set(operation_id, approval_set);
        match outcome.map(crate::approval::ApprovalReservationCreateOutcome::into_reservation) {
            Ok(reservation)
                if reservation.operation_id() == operation_id
                    && reservation.approval_set() == approval_set
                    && reservation.state() == ReplayReservationState::Reserved =>
            {
                Ok(reservation)
            }
            Ok(_) => Err(active_response_internal(
                "active-response approval store returned a different or terminal reservation",
            )),
            Err(error) => match store.get_approval_reservation(operation_id) {
                Ok(Some(reservation))
                    if reservation.operation_id() == operation_id
                        && reservation.approval_set() == approval_set
                        && reservation.state() == ReplayReservationState::Reserved =>
                {
                    Ok(reservation)
                }
                Err(readback_error) => Err(active_response_internal(format!(
                    "active-response approval reservation failed ({error}); readback failed: {readback_error}"
                ))),
                _ if matches!(error, crate::approval::ApprovalStoreError::Backend(_)) => {
                    Err(active_response_internal(format!(
                        "active-response approval reservation is uncertain: {error}"
                    )))
                }
                _ => Err(active_response_denied(format!(
                    "active-response approval reservation failed: {error}"
                ))),
            },
        }
    }

    pub(super) fn commit_active_response_approval_set(
        &self,
        operation_id: &str,
        approval_set: &ApprovalSetReservationInput,
    ) -> Result<ApprovalReservation, KernelError> {
        let store = self.approval_store.as_ref().ok_or_else(|| {
            active_response_internal("durable active-response approval store is not installed")
        })?;
        match store
            .commit_approval_reservation(operation_id, approval_set)
            .map(crate::approval::ApprovalReservationCommitOutcome::into_reservation)
        {
            Ok(reservation)
                if reservation.operation_id() == operation_id
                    && reservation.approval_set() == approval_set
                    && reservation.state() == ReplayReservationState::Committed =>
            {
                Ok(reservation)
            }
            Ok(_) => Err(active_response_internal(
                "active-response approval commit returned a different reservation",
            )),
            Err(error) => match store.get_approval_reservation(operation_id) {
                Ok(Some(reservation))
                    if reservation.operation_id() == operation_id
                        && reservation.approval_set() == approval_set
                        && reservation.state() == ReplayReservationState::Committed =>
                {
                    Ok(reservation)
                }
                _ => Err(active_response_internal(format!(
                    "active-response approval commit failed: {error}"
                ))),
            },
        }
    }

    pub(super) fn active_response_cas(
        &self,
        operation: &AdmissionOperation,
        next_state: AdmissionOperationState,
        next_dispatch_state: AdmissionDispatchState,
        last_error: Option<String>,
    ) -> Result<ActiveResponseCasResult, KernelError> {
        if next_state.is_terminal() {
            return Err(active_response_internal(
                "terminal active-response transitions require an atomic signed receipt outbox",
            ));
        }
        let store = self.admission_operation_store.as_ref().ok_or_else(|| {
            active_response_internal("durable active-response operation store is not installed")
        })?;
        let expected_next = operation
            .transition_checked(
                next_state,
                next_dispatch_state,
                ACTIVE_RESPONSE_COORDINATOR_LEASE_EPOCH.max(operation.coordinator_lease_epoch()),
                last_error.clone(),
            )
            .map_err(|error| {
                active_response_internal(format!(
                    "active-response transition is invalid before persistence: {error}"
                ))
            })?;
        match store.compare_and_swap(AdmissionOperationCompareAndSwap {
            operation_id: operation.operation_id(),
            expected_version: operation.version(),
            coordinator_lease_epoch: operation.coordinator_lease_epoch(),
            next_state,
            next_dispatch_state,
            next_coordinator_lease_epoch: ACTIVE_RESPONSE_COORDINATOR_LEASE_EPOCH
                .max(operation.coordinator_lease_epoch()),
            last_error,
        }) {
            Ok(AdmissionOperationCasOutcome::Applied(next)) if next == expected_next => {
                Ok(ActiveResponseCasResult {
                    operation: next,
                    applied: true,
                })
            }
            Ok(AdmissionOperationCasOutcome::Applied(_)) => Err(active_response_internal(
                "active-response operation store returned the wrong applied transition",
            )),
            Ok(AdmissionOperationCasOutcome::Conflict(current))
                if current.has_same_prepared_binding(operation) =>
            {
                Ok(ActiveResponseCasResult {
                    operation: current,
                    applied: false,
                })
            }
            Ok(AdmissionOperationCasOutcome::Conflict(_)) => Err(active_response_internal(
                "active-response operation conflict changed immutable identity",
            )),
            Ok(AdmissionOperationCasOutcome::Missing) => Err(active_response_internal(
                "active-response operation disappeared during transition",
            )),
            Err(error) => match store.load(operation.operation_id()) {
                Ok(Some(current)) if current == expected_next => Ok(ActiveResponseCasResult {
                    operation: current,
                    applied: false,
                }),
                _ => Err(active_response_internal(format!(
                    "active-response transition acknowledgement is uncertain: {error}"
                ))),
            },
        }
    }
}

include!("active_response_coordinator/execution_validation.inc");
