//! Exact original preparation authentication before definitive cleanup.
use super::*;
use std::sync::Arc;

mod issued;
pub use issued::FreshActiveResponseFailure;
pub(in crate::kernel) use issued::{
    GovernedCompensationAttempt, GovernedTerminalOrigin, IssuedGovernedCompensation,
};
mod original;
pub use original::OriginalActiveResponseAuthority;
pub(in crate::kernel) use original::{GovernedTerminalAttempt, IssuedGovernedTerminal};

#[cfg(test)]
mod original_operator_tests;

// Identity equality alone compares key IDs. Corroborate every original
// approver's bytes as well as the complete policy and ordered roster.
pub(super) fn same_threshold(
    original: &ThresholdApprovalRequirement,
    current: &ThresholdApprovalRequirement,
) -> bool {
    original == current
        && original
            .eligible_approvers
            .iter()
            .zip(&current.eligible_approvers)
            .all(|(original, current)| {
                original.public_key.as_bytes() == current.public_key.as_bytes()
            })
}

fn require_original_operator(
    operator: &VerifiedCapability,
    token: &chio_core::capability::token::CapabilityToken,
    operation: &AdmissionOperation,
) -> Result<(), KernelError> {
    if !operator.matches_verified_token_body(token)
        || operator.id() != operation.capability_id()
        || operator.subject() != token.subject
        || operator.issuer() != token.issuer
        || crate::threshold_approval::authorization_capability_hash(token)
            .map_err(|error| active_response_denied(error.to_string()))?
            != operation.authorization_capability_hash()
    {
        return Err(active_response_denied("original response operator changed"));
    }
    Ok(())
}

impl OriginalThreshold<'_> {
    pub(super) fn require_request(
        &self,
        kernel: &ChioKernel,
        request: &ActiveResponseAdmissionRequest,
    ) -> Result<(), KernelError> {
        if !std::ptr::eq(self.owner, kernel) || !std::ptr::eq(self.request, request) {
            return Err(active_response_denied(
                "fresh active-response kernel or request changed",
            ));
        }
        require_original_operator(
            &self.verified.operator,
            request.authorization().operator_capability(),
            &self.verified.operation,
        )
    }

    pub(super) fn require_live_installation(
        &self,
        live: &KernelAuthoritySnapshot,
    ) -> Result<(), KernelError> {
        if !std::ptr::eq(self.snapshot, live) {
            return Err(active_response_denied(
                "active-response installation changed",
            ));
        }
        Ok(())
    }
}

// The immutable projection omits version, lease and last error. Accept only
// the exact row reached by the classified governed transitions. A recovery
// lease or a same-ID replacement is never evidence for the live selection.
pub(super) fn require_original_operation(
    prepared: &AdmissionOperation,
    observed: &AdmissionOperation,
) -> Result<(), KernelError> {
    if prepared.kind() == AdmissionOperationKind::GovernedActiveResponse
        && prepared.state() == AdmissionOperationState::Prepared
        && observed.has_same_prepared_binding(prepared)
        && observed.coordinator_lease_epoch() == prepared.coordinator_lease_epoch()
        && observed.last_error() == prepared.last_error()
        && active_response_dispatch_operation_version(observed)?
            == active_response_dispatch_operation_version(prepared)?
    {
        return Ok(());
    }
    Err(active_response_denied(
        "original response operation changed",
    ))
}

impl ChioKernel {
    /// Authenticate the exact prepared request before using a live denial to
    /// mutate its durable operation or dispatch fence. Historical verification
    /// authenticates evidence only and cannot authorize execution.
    pub(in crate::kernel) fn verify_active_response_prepared_request_binding_at(
        &self,
        original: OriginalThreshold<'_>,
        request: &ActiveResponseAdmissionRequest,
        binding: &PreparedActiveResponseDispatchBinding,
        now_unix_ms: u64,
    ) -> Result<u64, KernelError> {
        original.require_request(self, request)?;
        validate_executable_response_plan(request)?;
        let expected_fingerprint = binding.admission_artifact_fingerprint;
        if expected_fingerprint.is_zero() {
            return Err(KernelError::ResponseDispatchRejected(
                chio_security_types::DispatchRejection::UnboundArtifactPreparation,
            ));
        }
        if super::active_response_artifact::active_response_admission_artifact_fingerprint(request)?
            != expected_fingerprint
        {
            return Err(active_response_denied(
                "current admission artifact does not match the original preparation",
            ));
        }
        let authorization_capability_hash =
            crate::threshold_approval::authorization_capability_hash(
                request.authorization().operator_capability(),
            )
            .map_err(|error| active_response_denied(error.to_string()))?;
        let governed_intent_hash = request
            .authorization()
            .governed_intent()
            .binding_hash()
            .map_err(|error| active_response_denied(error.to_string()))?;
        if request.response_plan().plan_hash != binding.plan_hash
            || request.response_plan().tenant_id != binding.tenant_id
            || request.response_plan().action_id != binding.action_id
            || authorization_capability_hash != digest_hex(&binding.authorization_capability_hash)
            || governed_intent_hash != digest_hex(&binding.governed_intent_hash)
            || binding.authorized_at_unix_ms > now_unix_ms
        {
            return Err(active_response_denied(
                "current admission request does not match the prepared dispatch binding",
            ));
        }

        let bindings = self.verify_active_response_immutable_authorization_at(
            original.snapshot,
            request.authorization(),
            binding.authorized_at_unix_ms,
        )?;
        let requirement =
            self.resolve_active_response_requirement_in(original.snapshot, &bindings)?;
        if bindings.plan_body_hash() != digest_hex(&binding.plan_hash)
            || requirement.executor_authority().authority_id()
                != binding.executor_authority_id.as_str()
            || requirement.executor_authority().generation()
                != binding.executor_authority_generation
        {
            return Err(active_response_denied(
                "current admission request does not match the prepared dispatch binding",
            ));
        }
        let mut expires_at_unix_ms = request
            .response_plan()
            .expires_at_unix_ms
            .min(
                request
                    .response_plan()
                    .operator_capability
                    .expires_at_unix_ms,
            )
            .min(
                request
                    .authorization()
                    .submission_proof()
                    .body
                    .expires_at_unix_ms,
            );
        match (&binding.approval, requirement.approval_requirement()) {
            (ResponseDispatchApproval::Automatic, ResponseApprovalRequirement::Automatic) => {
                if request.threshold_proposal().is_some() || !request.approval_tokens().is_empty() {
                    return Err(active_response_denied(
                        "automatic prepared admission cannot carry threshold artifacts",
                    ));
                }
            }
            (
                ResponseDispatchApproval::Governed {
                    approval_set_hash, ..
                },
                ResponseApprovalRequirement::Governed { .. },
            ) => {
                let (verified, _) = self.verify_active_response_threshold(
                    ActiveThresholdSource::Historical(original),
                    request,
                    &bindings,
                    &requirement,
                    binding.authorized_at_unix_ms / 1_000,
                )?;
                if verified
                    .approval_set_hash()
                    .map_err(|error| active_response_denied(error.to_string()))?
                    != digest_hex(approval_set_hash)
                {
                    return Err(active_response_denied(
                        "current approval set does not match the prepared dispatch binding",
                    ));
                }
                let deadline_unix_ms = verified
                    .body()
                    .proposal_deadline()
                    .checked_mul(1_000)
                    .ok_or_else(|| {
                        active_response_internal(
                            "verified active-response proposal deadline overflowed milliseconds",
                        )
                    })?;
                expires_at_unix_ms = expires_at_unix_ms.min(deadline_unix_ms);
                // Every token was verified above and its digest belongs to the
                // exact prepared set. Unsigned or unrelated expiry claims never
                // participate in this immutable window.
                for token in request.approval_tokens() {
                    let token_expires_at_unix_ms =
                        token.expires_at.checked_mul(1_000).ok_or_else(|| {
                            active_response_internal(
                                "verified active-response approval expiry overflowed milliseconds",
                            )
                        })?;
                    expires_at_unix_ms = expires_at_unix_ms.min(token_expires_at_unix_ms);
                }
            }
            _ => {
                return Err(active_response_denied(
                    "current approval requirement does not match the prepared dispatch binding",
                ))
            }
        }
        Ok(expires_at_unix_ms)
    }

    pub(in crate::kernel) fn require_definitive_active_response_denial(
        &self,
        original: OriginalThreshold<'_>,
        live: &KernelAuthoritySnapshot,
        request: &ActiveResponseAdmissionRequest,
        binding: &PreparedActiveResponseDispatchBinding,
    ) -> Result<(), KernelError> {
        let now_unix_ms = self.read_authority_time()?.get();
        let authenticated_expires_at_unix_ms = self
            .verify_active_response_prepared_request_binding_at(
                original,
                request,
                binding,
                now_unix_ms,
            )?;
        // A replaced installation is not a definitive operator denial.
        original.require_live_installation(live)?;
        let denial = match self.verify_active_response_admission_with_authorized_at(
            live,
            request,
            now_unix_ms,
            now_unix_ms,
            LiveThresholdCheck::Recheck(original),
        ) {
            Ok(_) => {
                return Err(active_response_denied(
                    "current live admission remains valid and cannot be terminated",
                ))
            }
            Err(error) => error,
        };
        if matches!(
            &denial,
            KernelError::CapabilityRevoked(_) | KernelError::DelegationChainRevoked(_)
        ) || (now_unix_ms >= authenticated_expires_at_unix_ms
            && matches!(&denial, KernelError::GovernedTransactionDenied(_)))
        {
            return Ok(());
        }
        Err(denial)
    }
}

#[cfg(test)]
mod fresh_execution_tests;

fn require_fresh_execution_window(
    authorized_at_unix_ms: u64,
    expires_at_unix_ms: u64,
    now_unix_ms: u64,
) -> Result<(), KernelError> {
    if now_unix_ms < authorized_at_unix_ms || now_unix_ms >= expires_at_unix_ms {
        return Err(active_response_denied(
            "fresh active-response authorization is outside its execution window",
        ));
    }
    Ok(())
}

impl ChioKernel {
    fn fresh_execution_authority(
        &self,
        authorized_at_unix_ms: u64,
        expires_at_unix_ms: u64,
    ) -> Result<(Arc<KernelAuthoritySnapshot>, u64), KernelError> {
        let live = self.authority_snapshot();
        let now = self.read_authority_time()?.get();
        require_fresh_execution_window(authorized_at_unix_ms, expires_at_unix_ms, now)?;
        Ok((live, now))
    }
}

/// Keep both allocations alive while the host moves a phase between
/// callbacks. A durable binding alone cannot establish this provenance.
struct FreshSelection {
    kernel: Arc<ChioKernel>,
    request: Arc<ActiveResponseAdmissionRequest>,
    original: Arc<KernelAuthoritySnapshot>,
    approvals: Arc<dyn crate::approval::ApprovalStore>,
    terminal_slot: crate::kernel::admission_terminal_receipt::pending::TerminalSlot,
    anchor: ActiveResponseOperationAnchor,
    verified: VerifiedGovernedActiveResponse,
    execution: ActiveResponseExecutionRequest,
}

/// A classified, newly reserved governed operation. Consumed by commit or
/// cancellation. The projected admission carries no right to execute.
#[must_use]
pub struct FreshActiveResponsePreparation {
    selection: FreshSelection,
    reserved: AdmissionOperation,
    created: ApprovalReservation,
}

/// A single classified approval commit, bound to its original request.
/// The sole execution entry point consumes this value.
#[must_use]
pub struct FreshActiveResponseCommit {
    selection: FreshSelection,
    committed: AdmissionOperation,
    applied: ApprovalReservation,
}

/// Compensates an uncommitted reservation after a definitive live denial.
type DefinitiveDenial<'a> = &'a dyn Fn(&KernelError) -> Result<(), KernelError>;

impl FreshSelection {
    fn original_threshold(&self) -> OriginalThreshold<'_> {
        OriginalThreshold {
            owner: self.kernel.as_ref(),
            request: self.request.as_ref(),
            snapshot: &self.original,
            verified: &self.verified,
        }
    }

    fn require_owner(
        &self,
        kernel: &ChioKernel,
        request: &ActiveResponseAdmissionRequest,
    ) -> Result<(), KernelError> {
        self.original_threshold().require_request(kernel, request)
    }

    fn check_state(
        &self,
        operation: &AdmissionOperation,
        approval: &ApprovalReservation,
        expected: ReplayReservationState,
    ) -> Result<(), KernelError> {
        require_original_operation(&self.verified.operation, operation)?;
        let kernel = self.kernel.as_ref();
        let id = operation.operation_id();
        if !self.approvals.supports_classified_approval_reservations()
            || approval.operation_id() != id
            || approval.approval_set() != self.verified.approval_set.as_ref()
            || approval.state() != expected
            || kernel.load_active_response_operation(id)? != *operation
            || kernel.active_response_executor_identity_in(&self.original)?
                != *self.execution.executor_authority()
        {
            return Err(active_response_denied(
                "fresh active-response operation or approval changed",
            ));
        }
        kernel.require_fresh_active_response_anchor(
            operation,
            &self.anchor,
            &self.verified.approval_set,
        )?;
        let stored = self
            .approvals
            .get_approval_reservation(id)
            .map_err(|error| active_response_internal(error.to_string()))?;
        if stored.as_ref() != Some(approval) {
            return Err(active_response_denied(
                "fresh active-response approval no longer matches",
            ));
        }
        Ok(())
    }

    /// Both callers hold the installed executor gate and have checked the
    /// exact durable state. The original selection authenticates history only.
    /// `on_definitive` compensates an uncommitted reservation when the live
    /// recheck fails definitively. Transient failures never reach it.
    fn recheck_live(&self, on_definitive: Option<DefinitiveDenial<'_>>) -> Result<(), KernelError> {
        let kernel = self.kernel.as_ref();
        let binding = self.binding()?;
        let authorized_at = self.verified.authorized_at_unix_ms;
        let observed_at = kernel.read_authority_time()?.get();
        let authenticated_expiry = kernel.verify_active_response_prepared_request_binding_at(
            self.original_threshold(),
            self.request.as_ref(),
            &binding,
            observed_at,
        )?;
        // Governed intent expires at the plan's whole-second projection.
        // Include that cutoff even when the plan has fractional seconds.
        let plan_expiry = self.request.response_plan().expires_at_unix_ms;
        let expires_at = authenticated_expiry.min(plan_expiry - plan_expiry % 1_000);
        let compensate = |error: &KernelError| -> Result<(), KernelError> {
            match on_definitive {
                Some(compensate) => compensate(error),
                None => Ok(()),
            }
        };
        let (live, now) = match kernel.fresh_execution_authority(authorized_at, expires_at) {
            Ok(sample) => sample,
            Err(error) => {
                // Store failures and clock regressions are never definitive
                // denials. Only an authenticated expired window is terminal.
                if observed_at >= authenticated_expiry
                    && matches!(&error, KernelError::GovernedTransactionDenied(_))
                {
                    compensate(&error)?;
                }
                return Err(error);
            }
        };
        let checked = match kernel.verify_active_response_admission_with_authorized_at(
            &live,
            self.request.as_ref(),
            now,
            authorized_at,
            LiveThresholdCheck::Recheck(self.original_threshold()),
        ) {
            Ok(VerifiedActiveResponseAdmission::Governed(checked)) => checked,
            Ok(VerifiedActiveResponseAdmission::Automatic(_)) => {
                let error = active_response_denied("fresh governed response changed approval mode");
                compensate(&error)?;
                return Err(error);
            }
            Err(error) => {
                if matches!(
                    &error,
                    KernelError::CapabilityRevoked(_) | KernelError::DelegationChainRevoked(_)
                ) {
                    compensate(&error)?;
                }
                return Err(error);
            }
        };
        let ActiveResponseExecutionApproval::Governed {
            admission_operation_id,
            admission_operation_version,
            approval_set_hash,
        } = self.execution.approval()
        else {
            return Err(active_response_denied(
                "fresh governed execution lost its approval",
            ));
        };
        // Live verification checks issuer lifecycle, revocation, principal,
        // executor subject, grants, proposal and every token at the current time.
        if checked.operation != self.verified.operation
            || checked.authorized_at_unix_ms != authorized_at
            || checked.approval_set != self.verified.approval_set
            || checked.policy_decision_hash != self.verified.policy_decision_hash
            || checked.admission_artifact_fingerprint
                != self.verified.admission_artifact_fingerprint
            || admission_operation_id.as_str() != checked.operation.operation_id()
            || *admission_operation_version
                != active_response_dispatch_operation_version(&checked.operation)?
            || approval_set_hash.as_str() != checked.approval_set.approval_set_hash()
            || self.execution.origin() != crate::ActiveResponseExecutionOrigin::Fresh
            || self.execution.response_plan() != self.request.response_plan()
            || self.execution.expires_at_unix_ms() != plan_expiry
            || self.execution.authorized_at_unix_ms() != authorized_at
            || self.execution.admission_artifact_fingerprint()
                != checked.admission_artifact_fingerprint
            || self.execution.policy_decision_hash() != checked.policy_decision_hash.as_str()
            || kernel.active_response_executor_identity_in(&self.original)?
                != *self.execution.executor_authority()
        {
            let error = active_response_denied("fresh active-response authorization changed");
            compensate(&error)?;
            return Err(error);
        }
        // Resolver and readiness callbacks can wait. Recheck the shortest
        // authenticated deadline before handing off to commitment or execution.
        require_fresh_execution_window(now, expires_at, kernel.read_authority_time()?.get())
    }

    /// Called only while the executor gate is held. Readback confirms the
    /// classified results but can never stand in for a successful transition.
    fn commit_reserved(
        &self,
        reserved: &AdmissionOperation,
        created: &ApprovalReservation,
        on_definitive: Option<DefinitiveDenial<'_>>,
    ) -> Result<(AdmissionOperation, ApprovalReservation), KernelError> {
        let (_in_use, _) = self.pin_issuance()?;
        self.check_state(reserved, created, ReplayReservationState::Reserved)?;
        self.recheck_live(on_definitive)?;
        let id = reserved.operation_id();
        let set = &self.verified.approval_set;
        let outcome = self
            .approvals
            .commit_approval_reservation(id, set)
            .map_err(|error| {
                active_response_internal(format!("fresh approval commit failed: {error}"))
            })?;
        let applied = require_fresh_approval_commit(outcome, id, set)?;
        self.check_state(reserved, &applied, ReplayReservationState::Committed)?;
        let committed = self.kernel.apply_fresh_transition(
            reserved,
            AdmissionOperationState::DispatchCommitted,
            AdmissionDispatchState::Committed,
        )?;
        self.check_state(&committed, &applied, ReplayReservationState::Committed)?;
        Ok((committed, applied))
    }

    fn reservation(&self) -> Result<GovernedActiveResponseReservation, KernelError> {
        let verified = &self.verified;
        let execution = &self.execution;
        Ok(GovernedActiveResponseReservation {
            operation: verified.operation.clone(),
            approval_set: verified.approval_set.clone(),
            policy_decision_hash: verified.policy_decision_hash.clone(),
            admission_artifact_fingerprint: verified.admission_artifact_fingerprint,
            authorization_capability_hash: execution.authorization_capability_hash().to_owned(),
            governed_intent_hash: execution.governed_intent_hash().to_owned(),
            executor_authority_id: execution.executor_authority_id().to_owned(),
            executor_authority_generation: execution.executor_authority_generation(),
            authorized_at_unix_ms: verified.authorized_at_unix_ms,
            dispatch_operation_version: active_response_dispatch_operation_version(
                &verified.operation,
            )?,
            dispatch_id: execution.dispatch_id().clone(),
        })
    }

    fn binding(&self) -> Result<PreparedActiveResponseDispatchBinding, KernelError> {
        PreparedActiveResponseAdmission::Governed(self.reservation()?)
            .durable_dispatch_binding(self.request.response_plan())
    }
}

impl ChioKernel {
    /// Fresh governed admissions only. An automatic claim may return an
    /// older preparation and exposes no separate creation acknowledgement.
    fn select_fresh_active_response(
        self: &Arc<Self>,
        request: &Arc<ActiveResponseAdmissionRequest>,
    ) -> Result<FreshActiveResponsePreparation, KernelError> {
        self.require_governed_active_response_plans_enabled()?;
        self.validate_active_response_coordinator_profiles()?;
        let approvals = self
            .approval_store
            .as_ref()
            .ok_or_else(|| active_response_internal("active-response approval store missing"))?;
        if !approvals.supports_classified_approval_reservations()
            || !approvals.supports_classified_approval_cancellation()
        {
            return Err(active_response_denied(
                "fresh approval classification unavailable",
            ));
        }
        let original = self.authority_snapshot();
        let VerifiedActiveResponseAdmission::Governed(verified) = self
            .verify_active_response_admission_at(
                &original,
                request,
                self.read_authority_time()?.get(),
            )?
        else {
            return Err(active_response_denied(
                "automatic preparation lacks fresh creation evidence",
            ));
        };
        let executor = self.active_response_executor_identity_in(&original)?;
        let expected = &verified.operation;
        if expected.coordinator_authority_id() != executor.authority_id() {
            return Err(active_response_denied(
                "fresh active-response executor changed",
            ));
        }
        let execution = build_active_response_execution_request(
            request,
            executor,
            &verified.policy_decision_hash,
            verified.authorized_at_unix_ms,
            ActiveResponseExecutionApproval::Governed {
                admission_operation_id: expected.operation_id().to_owned(),
                admission_operation_version: active_response_dispatch_operation_version(expected)?,
                approval_set_hash: verified.approval_set.approval_set_hash().to_owned(),
            },
        )?;
        let anchor = build_active_response_operation_anchor(ActiveResponseOperationAnchorInput {
            response_plan: request.response_plan(),
            executor_authority_id: execution.executor_authority_id(),
            executor_authority_generation: execution.executor_authority_generation(),
            authorized_at_unix_ms: verified.authorized_at_unix_ms,
            authorization_capability_hash: execution.authorization_capability_hash(),
            governed_intent_hash: execution.governed_intent_hash(),
            policy_decision_hash: &verified.policy_decision_hash,
            approval_set_hash: verified.approval_set.approval_set_hash(),
            admission_artifact_fingerprint: verified.admission_artifact_fingerprint,
        })?;
        if !anchor.is_valid() {
            return Err(active_response_denied(
                "invalid fresh active-response operation anchor",
            ));
        }
        let selection = FreshSelection {
            kernel: Arc::clone(self),
            request: Arc::clone(request),
            original,
            approvals: Arc::clone(approvals),
            terminal_slot: self
                .pending_terminal_receipts
                .reserve(expected.operation_id())?,
            anchor,
            verified,
            execution,
        };
        selection.require_owner(self, request)?;
        let (_in_use, _) = selection.pin_issuance()?;
        selection.recheck_live(None)?;
        // After the first attempted write, conflicts, uncertain results and
        // failed readbacks all require reconciliation.
        self.reserve_selection(selection)
            .map_err(issued::unresolved)
    }

    fn reserve_selection(
        &self,
        selection: FreshSelection,
    ) -> Result<FreshActiveResponsePreparation, KernelError> {
        let approvals = &selection.approvals;
        let expected = selection.verified.operation.as_ref();
        let store = self
            .admission_operation_store
            .as_deref()
            .ok_or_else(|| active_response_internal("active-response operation store missing"))?;
        let operation = require_fresh_creation(
            store.create_prepared(expected.clone()).map_err(|error| {
                active_response_internal(format!(
                    "fresh active-response creation uncertain: {error}"
                ))
            })?,
            expected,
        )?;
        let retained = self
            .journal_fresh_active_response_operation_anchor(
                &operation,
                selection.anchor.clone(),
                &selection.verified.approval_set,
            )
            .map_err(|error| match error {
                ActiveResponseOperationAnchorJournalError::Kernel(error) => error,
                ActiveResponseOperationAnchorJournalError::Conflict => {
                    active_response_denied("fresh active-response anchor already exists or changed")
                }
            })?;
        if retained != selection.anchor {
            return Err(active_response_denied(
                "fresh active-response anchor mismatch",
            ));
        }
        let set = &selection.verified.approval_set;
        let id = operation.operation_id();
        let outcome = approvals.reserve_approval_set(id, set).map_err(|error| {
            active_response_internal(format!("fresh approval reservation failed: {error}"))
        })?;
        let created = require_fresh_approval_creation(outcome, id, set)?;
        selection.check_state(&operation, &created, ReplayReservationState::Reserved)?;
        let reserved = self.apply_fresh_transition(
            &operation,
            AdmissionOperationState::ApprovalReserved,
            AdmissionDispatchState::NotStarted,
        )?;
        selection.check_state(&reserved, &created, ReplayReservationState::Reserved)?;
        Ok(FreshActiveResponsePreparation {
            selection,
            reserved,
            created,
        })
    }

    fn apply_fresh_transition(
        &self,
        operation: &AdmissionOperation,
        state: AdmissionOperationState,
        dispatch: AdmissionDispatchState,
    ) -> Result<AdmissionOperation, KernelError> {
        let expected = operation
            .transition_checked(
                state,
                dispatch,
                ACTIVE_RESPONSE_COORDINATOR_LEASE_EPOCH.max(operation.coordinator_lease_epoch()),
                None,
            )
            .map_err(|error| {
                active_response_internal(format!(
                    "invalid fresh active-response transition: {error}"
                ))
            })?;
        require_fresh_transition(
            self.active_response_cas(operation, state, dispatch, None)?,
            &expected,
        )
    }

    /// A definitive live denial compensates the reservation before it returns.
    fn commit_selection(
        &self,
        request: &ActiveResponseAdmissionRequest,
        fresh: &FreshActiveResponsePreparation,
    ) -> Result<(AdmissionOperation, ApprovalReservation), KernelError> {
        let selection = &fresh.selection;
        fresh
            .original_authority()
            .require_binding(self, request, &selection.binding()?)?;
        self.require_governed_active_response_plans_enabled()?;
        self.validate_active_response_coordinator_profiles()?;
        let installed = self.active_response_executor.as_ref().ok_or_else(|| {
            active_response_internal("active-response executor authority is not installed")
        })?;
        let _gate = installed.dispatch_gate.lock().map_err(|_| {
            active_response_internal("active-response executor dispatch gate is poisoned")
        })?;
        // A definitive denial cancels through this preparation, which owns
        // the retained terminal slot its compensation receipt needs.
        let compensate =
            |error: &KernelError| fresh.cancel_under_gate(self, request, &error.to_string());
        selection.commit_reserved(&fresh.reserved, &fresh.created, Some(&compensate))
    }

    fn execute_selection(
        &self,
        request: &ActiveResponseAdmissionRequest,
        fresh: FreshActiveResponseCommit,
    ) -> Result<ActiveResponseExecutionEvidence, KernelError> {
        fresh
            .original_authority()
            .require_binding(self, request, &fresh.selection.binding()?)?;
        self.require_governed_active_response_plans_enabled()?;
        self.validate_active_response_coordinator_profiles()?;
        let installed = self.active_response_executor.as_ref().ok_or_else(|| {
            active_response_internal("active-response executor authority is not installed")
        })?;
        let _gate = installed.dispatch_gate.lock().map_err(|_| {
            active_response_internal("active-response executor dispatch gate is poisoned")
        })?;
        fresh.execute_and_finalize(self, request)
    }
}
