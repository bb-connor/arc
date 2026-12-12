//! Exact original preparation authentication before definitive cleanup.
use super::*;
use std::sync::Arc;

impl ChioKernel {
    /// Authenticate the exact prepared request before using a live denial to
    /// mutate its durable operation or dispatch fence. Historical verification
    /// authenticates evidence only and cannot authorize execution.
    pub(in crate::kernel) fn verify_active_response_prepared_request_binding_at(
        &self,
        original: &KernelAuthoritySnapshot,
        request: &ActiveResponseAdmissionRequest,
        binding: &PreparedActiveResponseDispatchBinding,
        now_unix_ms: u64,
    ) -> Result<u64, KernelError> {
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
            original,
            request.authorization(),
            binding.authorized_at_unix_ms,
        )?;
        self.verify_active_response_artifact_authority_attestation(
            request,
            &bindings,
            binding.authorized_at_unix_ms,
        )?;
        let requirement = self.resolve_active_response_requirement(&bindings)?;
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
            )
            .min(
                request
                    .artifact_authority_attestation()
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
                let verified = self.verify_active_response_threshold(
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
                    .proposal_deadline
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
        original: &KernelAuthoritySnapshot,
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
        let denial = match self.verify_active_response_admission_at(live, request, now_unix_ms) {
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

/// Borrow the actual kernel and request across all three phases. Nothing
/// decoded from a durable binding can construct this selection.
struct FreshSelection<'a> {
    kernel: &'a ChioKernel,
    request: &'a ActiveResponseAdmissionRequest,
    original: Arc<KernelAuthoritySnapshot>,
    approvals: Arc<dyn crate::approval::ApprovalStore>,
    anchor: ActiveResponseOperationAnchor,
    verified: VerifiedGovernedActiveResponse,
    execution: ActiveResponseExecutionRequest,
}

#[must_use]
pub(super) struct FreshActiveResponsePreparation<'a> {
    selection: FreshSelection<'a>,
    reserved: AdmissionOperation,
    created: ApprovalReservation,
}

#[must_use]
pub(super) struct FreshActiveResponseCommit<'a> {
    selection: FreshSelection<'a>,
    committed: AdmissionOperation,
    applied: ApprovalReservation,
}

impl FreshSelection<'_> {
    fn require_owner(
        &self,
        kernel: &ChioKernel,
        request: &ActiveResponseAdmissionRequest,
    ) -> Result<(), KernelError> {
        if !std::ptr::eq(self.kernel, kernel) || !std::ptr::eq(self.request, request) {
            return Err(active_response_denied(
                "fresh active-response kernel or request changed",
            ));
        }
        Ok(())
    }

    fn check_state(
        &self,
        operation: &AdmissionOperation,
        approval: &ApprovalReservation,
        expected: ReplayReservationState,
    ) -> Result<(), KernelError> {
        let kernel = self.kernel;
        let id = operation.operation_id();
        if !self.approvals.supports_classified_approval_reservations()
            || approval.operation_id() != id
            || approval.approval_set() != self.verified.approval_set.as_ref()
            || approval.state() != expected
            || active_response_dispatch_operation_version(operation)?
                != active_response_dispatch_operation_version(&self.verified.operation)?
            || kernel.load_active_response_operation(id)? != *operation
            || kernel.active_response_executor_identity()? != *self.execution.executor_authority()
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

    fn binding(&self) -> Result<PreparedActiveResponseDispatchBinding, KernelError> {
        let verified = &self.verified;
        let execution = &self.execution;
        let reservation = GovernedActiveResponseReservation {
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
        };
        PreparedActiveResponseAdmission::Governed(reservation)
            .durable_dispatch_binding(self.request.response_plan())
    }
}

impl ChioKernel {
    /// Fresh governed admissions only. An automatic claim may return an
    /// older preparation and exposes no separate creation acknowledgement.
    pub(super) fn prepare_fresh_active_response<'a>(
        &'a self,
        request: &'a ActiveResponseAdmissionRequest,
    ) -> Result<FreshActiveResponsePreparation<'a>, KernelError> {
        self.require_governed_active_response_plans_enabled()?;
        self.validate_active_response_coordinator_profiles()?;
        let approvals = self
            .approval_store
            .as_ref()
            .ok_or_else(|| active_response_internal("active-response approval store missing"))?;
        if !approvals.supports_classified_approval_reservations() {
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
        let executor = self.active_response_executor_identity()?;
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
            kernel: self,
            request,
            original,
            approvals: approvals.clone(),
            anchor,
            verified,
            execution,
        };
        selection.binding()?;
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

    pub(super) fn commit_fresh_active_response<'a>(
        &self,
        request: &ActiveResponseAdmissionRequest,
        fresh: FreshActiveResponsePreparation<'a>,
    ) -> Result<FreshActiveResponseCommit<'a>, KernelError> {
        let FreshActiveResponsePreparation {
            selection,
            reserved,
            created,
        } = fresh;
        selection.require_owner(self, request)?;
        self.require_governed_active_response_plans_enabled()?;
        self.validate_active_response_coordinator_profiles()?;
        let installed = self.active_response_executor.as_ref().ok_or_else(|| {
            active_response_internal("active-response executor authority is not installed")
        })?;
        let _gate = installed.dispatch_gate.lock().map_err(|_| {
            active_response_internal("active-response executor dispatch gate is poisoned")
        })?;
        let now = self.read_authority_time()?.get();
        let binding = selection.binding()?;
        self.verify_active_response_prepared_request_binding_at(
            &selection.original,
            request,
            &binding,
            now,
        )?;
        let VerifiedActiveResponseAdmission::Governed(checked) = self
            .verify_active_response_admission_with_authorized_at(
                &selection.original,
                request,
                now,
                selection.verified.authorized_at_unix_ms,
            )?
        else {
            return Err(active_response_denied(
                "fresh governed response changed approval mode",
            ));
        };
        if checked.operation != selection.verified.operation
            || checked.authorized_at_unix_ms != selection.verified.authorized_at_unix_ms
            || checked.approval_set != selection.verified.approval_set
            || checked.policy_decision_hash != selection.verified.policy_decision_hash
            || checked.admission_artifact_fingerprint
                != selection.verified.admission_artifact_fingerprint
        {
            return Err(active_response_denied(
                "fresh active-response authorization changed",
            ));
        }
        selection.check_state(&reserved, &created, ReplayReservationState::Reserved)?;
        let id = reserved.operation_id();
        let set = &selection.verified.approval_set;
        let outcome = selection
            .approvals
            .commit_approval_reservation(id, set)
            .map_err(|error| {
                active_response_internal(format!("fresh approval commit failed: {error}"))
            })?;
        let applied = require_fresh_approval_commit(outcome, id, set)?;
        selection.check_state(&reserved, &applied, ReplayReservationState::Committed)?;
        let committed = self.apply_fresh_transition(
            &reserved,
            AdmissionOperationState::DispatchCommitted,
            AdmissionDispatchState::Committed,
        )?;
        selection.check_state(&committed, &applied, ReplayReservationState::Committed)?;
        Ok(FreshActiveResponseCommit {
            selection,
            committed,
            applied,
        })
    }

    pub(super) fn execute_fresh_active_response(
        &self,
        request: &ActiveResponseAdmissionRequest,
        fresh: FreshActiveResponseCommit<'_>,
    ) -> Result<ActiveResponseExecutionEvidence, KernelError> {
        let FreshActiveResponseCommit {
            selection,
            committed,
            applied,
        } = fresh;
        selection.require_owner(self, request)?;
        self.require_governed_active_response_plans_enabled()?;
        self.validate_active_response_coordinator_profiles()?;
        let installed = self.active_response_executor.as_ref().ok_or_else(|| {
            active_response_internal("active-response executor authority is not installed")
        })?;
        let _gate = installed.dispatch_gate.lock().map_err(|_| {
            active_response_internal("active-response executor dispatch gate is poisoned")
        })?;
        selection.check_state(&committed, &applied, ReplayReservationState::Committed)?;
        let permit = ActiveResponseDispatchPermit {
            operation: committed,
            recovery: false,
        };
        let evidence = self.execute_active_response_with_authority(&selection.execution)?;
        self.complete_active_response_dispatch(&permit, &selection.execution, &evidence)?;
        Ok(evidence)
    }
}
