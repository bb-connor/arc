//! Kernel routing of the operation-owned execution nonce participant.
//!
//! A strict preflight owns an internal budget hold, reverses it and retains one
//! signed nonce with the still `Prepared` operation. The execution request
//! presents that nonce; the store reserves and captures it atomically with the
//! same operation. The legacy replay store never sees these nonces.

use super::*;
use crate::admission_operation::{
    AdmissionExecutionNonceReservationV1, AdmissionNoncePreflightHoldDisposition,
    AdmissionNoncePreflightIdentityV1, AdmissionNoncePreflightRecoveryV1,
    AdmissionProjectionCapabilities,
    OriginalThresholdRoute::{CumulativeParked, Direct},
    RetainedToolAdmissionRequestV1,
};
use crate::budget_store::{
    BudgetAuthorizeHoldDecision, BudgetAuthorizeHoldRequest, BudgetReverseHoldRequest,
};
use crate::execution_nonce::{ExecutionNonceError, SignedExecutionNonce};
use crate::kernel::authorities::KernelAuthoritySnapshot;
use chio_core::capability::governance::ThresholdApprovalProposal;
use chio_core_types::crypto::{AuthorityRole, PublicKey};

// For retained operations the caller must supply the authenticated original
// selection. Neither the wire issuer nor a current resolver can recover it.
fn nonce_dispatch_key(snapshot: &KernelAuthoritySnapshot) -> Result<&PublicKey, KernelError> {
    let key = snapshot.dispatch_key();
    if snapshot.authorities().dispatch().role() != AuthorityRole::Dispatch
        || snapshot.authorities().key_id(AuthorityRole::Dispatch) != Some(snapshot.dispatch_id())
        || key.id() != snapshot.dispatch_id()
    {
        return Err(KernelError::DurableAdmission(
            "operation nonce Dispatch selection is inconsistent".into(),
        ));
    }
    Ok(key)
}

// The typed store result has already passed signature verification. Require
// its operation-bound profile and original pin before reusing that evidence.
// This check supplies neither a new verification time nor a new reservation.
fn require_original_nonce_dispatch(
    snapshot: &KernelAuthoritySnapshot,
    issued: &AdmissionExecutionNonceReservationV1,
) -> Result<(), KernelError> {
    issued
        .require_operation_bound_profile()
        .map_err(durable_store_error)?;
    if issued.issuer() != nonce_dispatch_key(snapshot)?
        || issued.issuer().as_bytes() != snapshot.dispatch_key().as_bytes()
        || issued.issuer().id() != snapshot.dispatch_id()
    {
        return Err(KernelError::DurableAdmission(
            "operation nonce issuer differs from original Dispatch selection".into(),
        ));
    }
    Ok(())
}

impl DurableToolAdmission {
    pub(crate) fn requires_execution_nonce(&self) -> bool {
        self.operation
            .binding()
            .participant_requirements()
            .execution_nonce
    }

    pub(crate) fn nonce_preflight_identity(
        &self,
        grant_index: usize,
    ) -> Result<AdmissionNoncePreflightIdentityV1, KernelError> {
        let grant_index = u32::try_from(grant_index).map_err(|_| {
            KernelError::DurableAdmission("nonce preflight grant index exceeds u32".to_owned())
        })?;
        AdmissionNoncePreflightIdentityV1::for_operation(&self.operation, grant_index)
            .map_err(KernelError::from)
    }

    pub(crate) fn nonce_preflight(&self) -> Option<&AdmissionNoncePreflightRecoveryV1> {
        self.nonce_preflight.as_ref()
    }

    pub(crate) fn issued_execution_nonce(&self) -> Option<&AdmissionExecutionNonceReservationV1> {
        self.issued_nonce.as_ref()
    }

    fn retained_request(&self) -> Result<&RetainedToolAdmissionRequestV1, KernelError> {
        self.retained_request.as_ref().ok_or_else(|| {
            KernelError::DurableAdmission(
                "nonce operation lost its retained original request".to_owned(),
            )
        })
    }
}

impl ChioKernel {
    fn require_durable_nonce_signing_identity(
        &self,
        snapshot: &KernelAuthoritySnapshot,
    ) -> Result<(), KernelError> {
        let claimant = crate::admission_operation::execution_nonce_coordinator_id(
            nonce_dispatch_key(snapshot)?,
        )?;
        if self.durable_runtime()?.claimant_id != claimant {
            eprintln!(
                "FENCEDX identity nonce snapshot_dispatch={} runtime_claimant={:?} snapshot_claimant={:?}",
                snapshot.dispatch_id(),
                self.durable_runtime()?.claimant_id,
                claimant
            );
            return Err(KernelError::AdmissionRecovery(Box::new(
                crate::admission_operation::AdmissionRecoveryError::Item {
                    kind: crate::admission_operation::AdmissionRecoveryFailureKind::ContractChanged,
                    detail: "durable admission signing identity changed".into(),
                },
            )));
        }
        Ok(())
    }

    /// Check the original physically reserved nonce at its exact retained
    /// proposal binding time. This neither reacquires nor renews authority.
    pub(crate) fn verify_bound_execution_nonce_reservation(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        admission: &DurableToolAdmission,
        request: &ToolCallRequest,
        bound_at_unix_ms: u64,
        now_unix_ms: u64,
    ) -> Result<(), KernelError> {
        let operation = admission.operation();
        let original = admission.original_retained_request().ok_or_else(|| {
            KernelError::DurableAdmission("bound nonce lost its original request".into())
        })?;
        let issued = admission.issued_execution_nonce().ok_or_else(|| {
            KernelError::DurableAdmission("bound nonce lost its original issuance".into())
        })?;
        if operation.state() != AdmissionOperationState::CapturePending
            || !operation.binding().participant_requirements().approval
            || operation
                .threshold_proposal()
                .and_then(|proposal| proposal.body.proposal_created_at.checked_mul(1000))
                != Some(bound_at_unix_ms)
            || request.execution_nonce.as_ref() != Some(issued.signed_nonce())
            || operation.execution_nonce_id() != Some(issued.nonce_id())
        {
            return Err(KernelError::DurableAdmission(
                "bound nonce time differs from its original operation".into(),
            ));
        }
        let presented = request
            .threshold_approval_proposal
            .as_ref()
            .ok_or_else(|| {
                KernelError::DurableAdmission("bound nonce lost its presented proposal".into())
            })?;
        if !matches!(
            self.verified_original_threshold_route(
                operation,
                Some(presented),
                AdmissionAuthorityUse::Fresh
            )?,
            CumulativeParked
        ) {
            return Err(KernelError::DurableAdmission(
                "only a parked approval may bind nonce time".into(),
            ));
        }
        let runtime = self.durable_runtime()?;
        let physical = runtime
            .store
            .load_execution_nonce_reservation(
                operation.binding().operation_id(),
                &runtime.fence,
                now_unix_ms,
            )
            .map_err(durable_store_error)?
            .ok_or_else(|| {
                KernelError::DurableAdmission("bound nonce physical reservation is absent".into())
            })?;
        if physical.canonical_bytes() != issued.canonical_bytes() {
            return Err(KernelError::DurableAdmission(
                "bound nonce changed its exact physical reservation".into(),
            ));
        }
        issued
            .require_operation_bound_profile()
            .map_err(durable_store_error)?;
        AdmissionExecutionNonceReservationV1::from_canonical_bytes(
            issued.canonical_bytes(),
            operation,
            original,
            snapshot,
            bound_at_unix_ms,
        )
        .map_err(durable_store_error)?;
        Ok(())
    }

    /// Decide whether this admission routes execution nonces through the durable
    /// participant. Strict issuance is required: an opt-in nonce profile has no
    /// preflight identity to own, and a store without the participant cannot
    /// retain issuance, so both deny before any operation is begun.
    pub(super) fn durable_nonce_participant_required(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        capabilities: &AdmissionProjectionCapabilities,
    ) -> Result<bool, KernelError> {
        let Some(config) = self.execution_nonce_config.as_ref() else {
            return Ok(false);
        };
        if !config.require_nonce {
            return Err(KernelError::DurableAdmission(
                "durable execution nonces require strict issuance".to_owned(),
            ));
        }
        if !capabilities.execution_nonce_participant {
            return Err(KernelError::DurableAdmission(
                "admission store lacks the operation-owned execution nonce participant".to_owned(),
            ));
        }
        self.require_durable_nonce_signing_identity(snapshot)?;
        Ok(true)
    }

    /// Bind the presented nonce, if any, to the retained operation before any
    /// mutation. A preflight may only continue a `Prepared` operation; an
    /// execution request must present exactly the retained issuance while it is
    /// still live. Returns the verified issuance for execution requests.
    pub(super) fn route_durable_nonce_admission(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        operation: &AdmissionOperationV1,
        presented: Option<&SignedExecutionNonce>,
        presented_proposal: Option<&ThresholdApprovalProposal>,
        trusted_now_unix_ms: u64,
    ) -> Result<Option<AdmissionExecutionNonceReservationV1>, KernelError> {
        let Some(presented) = presented else {
            if operation.state() != AdmissionOperationState::Prepared {
                return Err(KernelError::DurableAdmission(format!(
                    "execution nonce preflight cannot replay an operation in state {:?}",
                    operation.state()
                )));
            }
            return Ok(None);
        };
        let issued = self
            .load_durable_nonce_issuance(operation, trusted_now_unix_ms)?
            .ok_or_else(|| {
                KernelError::DurableAdmission(
                    "presented execution nonce was never issued for this request".to_owned(),
                )
            })?;
        if issued.signed_nonce() != presented {
            return Err(KernelError::DurableAdmission(
                "presented execution nonce does not match its retained issuance".to_owned(),
            ));
        }
        require_original_nonce_dispatch(snapshot, &issued)?;
        // Terminal replay and finalization cannot authorize another dispatch.
        // Preserve exact issuance checks there without renewing its lifetime.
        if !matches!(
            operation.state(),
            AdmissionOperationState::Completed
                | AdmissionOperationState::DeniedAfterDelivery
                | AdmissionOperationState::Finalizing
        ) {
            self.require_nonce_resume_window(
                operation,
                &issued,
                presented_proposal,
                trusted_now_unix_ms,
            )?;
        }
        Ok(Some(issued))
    }

    /// A retained proposal alone cannot change the nonce window. Authenticate
    /// the original route and the presentation before granting an exception.
    pub(super) fn require_nonce_resume_window(
        &self,
        operation: &AdmissionOperationV1,
        issued: &AdmissionExecutionNonceReservationV1,
        presented: Option<&ThresholdApprovalProposal>,
        now: u64,
    ) -> Result<(), KernelError> {
        let mismatch = || {
            KernelError::DurableAdmission(
                "nonce resumption differs from the original approval route".into(),
            )
        };
        require_issuance_digest(operation.execution_nonce_issuance_digest(), issued)?;
        let parked = operation.state() == AdmissionOperationState::ApprovalRequired;
        if matches!(
            operation.state(),
            AdmissionOperationState::ReadyToDispatch | AdmissionOperationState::CapturePending
        ) && operation.execution_nonce_id() != Some(issued.nonce_id())
        {
            return Err(mismatch());
        }
        let Some(proposal) = operation.threshold_proposal() else {
            if parked
                || operation.threshold_approval_requirement().is_some()
                || (presented.is_some()
                    && matches!(
                        operation.state(),
                        AdmissionOperationState::ApprovalReserved
                            | AdmissionOperationState::ReadyToDispatch
                            | AdmissionOperationState::CapturePending
                    ))
            {
                return Err(mismatch());
            }
            // A first direct presentation can precede reservation.
            return require_live_nonce(issued.signed_nonce(), now);
        };
        let submitted = presented.ok_or_else(mismatch)?;
        match self.verified_original_threshold_route(
            operation,
            Some(submitted),
            AdmissionAuthorityUse::Fresh,
        )? {
            Direct if parked || operation.approval_set_hash().is_none() => Err(mismatch()),
            Direct => require_live_nonce(issued.signed_nonce(), now),
            CumulativeParked => {
                let bound_at = proposal
                    .body()
                    .proposal_created_at
                    .checked_mul(1_000)
                    .ok_or_else(mismatch)?;
                if !operation.binding().participant_requirements().approval
                    || operation.budget_hold_id().is_none()
                    || bound_at > now
                {
                    return Err(mismatch());
                }
                require_live_nonce(issued.signed_nonce(), bound_at)
            }
        }
    }

    pub(super) fn load_durable_nonce_issuance(
        &self,
        operation: &AdmissionOperationV1,
        trusted_now_unix_ms: u64,
    ) -> Result<Option<AdmissionExecutionNonceReservationV1>, KernelError> {
        if operation.execution_nonce_issuance_digest().is_none() {
            return Ok(None);
        }
        let runtime = self.durable_runtime()?;
        runtime
            .store
            .load_execution_nonce_issuance(
                operation.binding().operation_id(),
                &runtime.fence,
                trusted_now_unix_ms,
            )
            .map_err(durable_store_error)
    }

    pub(super) fn load_durable_nonce_preflight(
        &self,
        operation: &AdmissionOperationV1,
        trusted_now_unix_ms: u64,
    ) -> Result<Option<AdmissionNoncePreflightRecoveryV1>, KernelError> {
        if operation.execution_nonce_preflight_digest().is_none() {
            return Ok(None);
        }
        let runtime = self.durable_runtime()?;
        runtime
            .store
            .load_execution_nonce_preflight(
                operation.binding().operation_id(),
                &runtime.fence,
                trusted_now_unix_ms,
            )
            .map_err(durable_store_error)?
            .ok_or_else(|| {
                KernelError::DurableAdmission(
                    "nonce preflight ownership disappeared from the admission store".to_owned(),
                )
            })
            .map(Some)
    }

    /// Whether a `Prepared` operation still waits for its execution request.
    /// Startup recovery leaves such operations alone until the nonce expires.
    pub(super) fn durable_nonce_issuance_is_live(
        &self,
        operation: &AdmissionOperationV1,
        trusted_now_unix_ms: u64,
    ) -> Result<bool, KernelError> {
        if operation.state() != AdmissionOperationState::Prepared
            || !operation
                .binding()
                .participant_requirements()
                .execution_nonce
        {
            return Ok(false);
        }
        Ok(self
            .load_durable_nonce_issuance(operation, trusted_now_unix_ms)?
            .is_some_and(|issued| {
                require_live_nonce(issued.signed_nonce(), trusted_now_unix_ms).is_ok()
            }))
    }

    /// Reserve the internal preflight hold and attach its ownership to the
    /// `Prepared` operation in one store transaction.
    pub(crate) fn authorize_durable_nonce_preflight(
        &self,
        admission: &mut DurableToolAdmission,
        request: BudgetAuthorizeHoldRequest,
        trusted_now_unix_ms: u64,
    ) -> Result<BudgetAuthorizeHoldDecision, KernelError> {
        self.register_supplemental_admission(admission, &request, trusted_now_unix_ms)?;
        let runtime = self.durable_runtime()?;
        let _mutation_guard = runtime.lock_mutations()?;
        let trusted_now_unix_ms = runtime.refresh_trusted_time(trusted_now_unix_ms)?;
        if request.authority.as_ref() != Some(&runtime.authority()) {
            return Err(KernelError::DurableAdmission(
                "nonce preflight authority does not match the admission fence".to_owned(),
            ));
        }
        let expected = admission.operation.clone();
        let recovery_lease = self.claim_admission_recovery(&expected, trusted_now_unix_ms)?;
        let (decision, operation) = runtime
            .store
            .authorize_execution_nonce_preflight(
                &expected,
                &recovery_lease,
                request,
                trusted_now_unix_ms,
            )
            .map_err(|error| KernelError::DurableAdmission(error.to_string()))?;
        if operation.binding() != expected.binding()
            || operation.state() != AdmissionOperationState::Prepared
        {
            return Err(KernelError::DurableAdmission(
                "nonce preflight authorization changed the immutable operation".to_owned(),
            ));
        }
        match &decision {
            BudgetAuthorizeHoldDecision::Authorized(_)
            | BudgetAuthorizeHoldDecision::ApprovalRequired(_) => {
                if operation.execution_nonce_preflight_digest().is_none() {
                    return Err(KernelError::DurableAdmission(
                        "nonce preflight authorization returned no ownership".to_owned(),
                    ));
                }
            }
            BudgetAuthorizeHoldDecision::Denied(_) => {
                if operation != expected {
                    return Err(KernelError::DurableAdmission(
                        "denied nonce preflight mutated its operation".to_owned(),
                    ));
                }
            }
            BudgetAuthorizeHoldDecision::AlreadyCaptured(_) => {
                return Err(KernelError::DurableAdmission(
                    "nonce preflight cannot adopt captured budget".to_owned(),
                ));
            }
        }
        admission.operation = operation;
        admission.nonce_preflight =
            self.load_durable_nonce_preflight(&admission.operation, trusted_now_unix_ms)?;
        Ok(decision)
    }

    /// Replay the deterministic cleanup of an owned preflight hold. A hold that
    /// is already reversed needs nothing; a live hold is reversed with the exact
    /// rollback event derived from its authorization commit, so a retry after a
    /// lost acknowledgement cannot create a second reversal.
    pub(crate) fn release_durable_nonce_preflight_hold(
        &self,
        operation: &AdmissionOperationV1,
        recovery: &AdmissionNoncePreflightRecoveryV1,
    ) -> Result<(), KernelError> {
        if recovery.hold() == AdmissionNoncePreflightHoldDisposition::Reversed {
            return Ok(());
        }
        let identity = recovery.identity();
        if identity.parent_operation_id() != operation.binding().operation_id() {
            return Err(KernelError::DurableAdmission(
                "nonce preflight recovery names another operation".to_owned(),
            ));
        }
        let runtime = self.durable_runtime()?;
        let original = runtime.participant_release_authority(operation, None)?;
        let hold_id = identity.hold_id().as_str().to_owned();
        let snapshot = self
            .with_budget_store(|store| Ok(store.get_budget_hold(&hold_id)?))?
            .ok_or_else(|| {
                KernelError::DurableAdmission(
                    "nonce preflight hold is absent from the budget authority".to_owned(),
                )
            })?;
        if snapshot.capability_id != operation.binding().capability_id().as_str()
            || usize::try_from(identity.grant_index()) != Ok(snapshot.grant_index)
        {
            return Err(KernelError::DurableAdmission(
                "nonce preflight hold belongs to another grant".to_owned(),
            ));
        }
        if !snapshot.disposition.is_open() {
            return Ok(());
        }
        let _reversal = runtime.participant_release_authority(operation, Some(&original))?;
        let authority = runtime.authority();
        let request = BudgetReverseHoldRequest {
            capability_id: snapshot.capability_id.clone(),
            grant_index: snapshot.grant_index,
            reversed_exposure_units: snapshot.remaining_exposure_units,
            hold_id: Some(hold_id),
            event_id: Some(format!(
                "{}:rollback:{}",
                identity.authorization_event_id().as_str(),
                recovery.authorization_commit_index()
            )),
            expected_cumulative_approval_state: None,
            authority: Some(authority),
        };
        self.with_budget_store(|store| Ok(store.reverse_budget_hold(request)?))?;
        Ok(())
    }

    /// Retain one signed nonce with the `Prepared` operation, or re-deliver the
    /// retained issuance while it is still live. Issuance requires the durable
    /// ownership and physical reversal of the preflight hold; the store rechecks
    /// both inside its transaction.
    pub(crate) fn issue_durable_execution_nonce(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        admission: &mut DurableToolAdmission,
        trusted_now_unix_ms: u64,
    ) -> Result<Box<SignedExecutionNonce>, KernelError> {
        self.require_durable_nonce_signing_identity(snapshot)?;
        let config = self.execution_nonce_config.as_ref().ok_or_else(|| {
            KernelError::DurableAdmission(
                "execution nonce configuration disappeared before issuance".to_owned(),
            )
        })?;
        let runtime = self.durable_runtime()?;
        let _mutation_guard = runtime.lock_mutations()?;
        let trusted_now_unix_ms = runtime.refresh_trusted_time(trusted_now_unix_ms)?;
        // Authenticate a replay before claiming a lease or releasing any
        // participant. A missing committed issuance cannot be minted again.
        let retained =
            self.load_durable_nonce_issuance(&admission.operation, trusted_now_unix_ms)?;
        if let Some(issued) = &retained {
            require_original_nonce_dispatch(snapshot, issued)?;
            require_issuance_digest(
                admission.operation.execution_nonce_issuance_digest(),
                issued,
            )?;
            require_nonce_window(issued.signed_nonce(), trusted_now_unix_ms, RETAINED_EXPIRED)?;
        } else if admission
            .operation
            .execution_nonce_issuance_digest()
            .is_some()
        {
            return Err(KernelError::DurableAdmission(
                "retained execution nonce issuance is absent".into(),
            ));
        } else if admission.operation.state() != AdmissionOperationState::Prepared {
            return Err(KernelError::DurableAdmission(format!(
                "execution nonce issuance requires a Prepared operation, found {:?}",
                admission.operation.state()
            )));
        }
        if admission
            .operation
            .runtime_participant_ledger_digest()
            .is_some()
            || admission
                .operation
                .governed_approval_ledger_digest()
                .is_some()
            || admission.operation.dpop_replay_ledger_digest().is_some()
        {
            let lease = self.claim_admission_recovery(&admission.operation, trusted_now_unix_ms)?;
            self.release_retained_runtime_participants(
                &admission.operation,
                &lease,
                trusted_now_unix_ms,
            )?;
            self.release_retained_governed_approval(
                &admission.operation,
                &lease,
                trusted_now_unix_ms,
            )?;
            self.release_retained_dpop(&admission.operation, &lease, trusted_now_unix_ms)?;
        }
        if let Some(issued) = retained {
            admission.issued_nonce = Some(issued.clone());
            return Ok(Box::new(issued.signed_nonce().clone()));
        }
        let expected = admission.operation.clone();
        let reservation = AdmissionExecutionNonceReservationV1::mint_for_operation(
            &expected,
            admission.retained_request()?,
            snapshot,
            config,
            trusted_now_unix_ms,
        )
        .map_err(durable_store_error)?;
        let digest = AdmissionDigest::try_new(
            "execution_nonce_issuance_digest",
            sha256_hex(reservation.canonical_bytes()),
        )?;
        let lease = self.claim_admission_recovery(&expected, trusted_now_unix_ms)?;
        let command = AdmissionOperationCommand::new(
            expected.binding().operation_id().clone(),
            expected.version(),
            lease,
            vec![AdmissionAttachment::ExecutionNonceIssuanceDigest(
                digest.clone(),
            )],
            Some(AdmissionOperationState::Prepared),
            None,
            None,
        )?;
        let operation = runtime
            .store
            .issue_execution_nonce_and_commit_admission(&command, &reservation, trusted_now_unix_ms)
            .map_err(durable_store_error)?
            .into_operation();
        if operation.binding() != expected.binding()
            || operation.state() != AdmissionOperationState::Prepared
            || operation.execution_nonce_issuance_digest() != Some(&digest)
        {
            return Err(KernelError::DurableAdmission(
                "execution nonce issuance changed the immutable operation".to_owned(),
            ));
        }
        admission.operation = operation;
        let signed = Box::new(reservation.signed_nonce().clone());
        admission.issued_nonce = Some(reservation);
        Ok(signed)
    }

    /// Reserve the verified nonce with `ReadyToDispatch`, then prepare capture
    /// with `CapturePending`, each atomically with the operation.
    /// Reserve the verified nonce and advance the operation to
    /// `ReadyToDispatch`. Replaying from that state is a no-op, so a lost
    /// acknowledgement cannot reserve twice.
    pub(crate) fn reserve_durable_execution_nonce(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        admission: &mut DurableToolAdmission,
        trusted_now_unix_ms: u64,
    ) -> Result<(), KernelError> {
        let issued = admission.issued_nonce.clone().ok_or_else(|| {
            KernelError::DurableAdmission(
                "execution nonce operation reached reservation without a verified issuance"
                    .to_owned(),
            )
        })?;
        require_original_nonce_dispatch(snapshot, &issued)?;
        let runtime = self.durable_runtime()?;
        let _mutation_guard = runtime.lock_mutations()?;
        let trusted_now_unix_ms = runtime.refresh_trusted_time(trusted_now_unix_ms)?;
        let _threshold_fence = self.check_threshold_dispatch(admission, trusted_now_unix_ms)?;
        if matches!(
            admission.operation.state(),
            AdmissionOperationState::BudgetAuthorized | AdmissionOperationState::ApprovalReserved
        ) {
            let expected = admission.operation.clone();
            let lease = self.claim_admission_recovery(&expected, trusted_now_unix_ms)?;
            let command = AdmissionOperationCommand::new(
                expected.binding().operation_id().clone(),
                expected.version(),
                lease,
                vec![AdmissionAttachment::ExecutionNonceId(
                    issued.nonce_id().clone(),
                )],
                Some(AdmissionOperationState::ReadyToDispatch),
                None,
                None,
            )?;
            let operation = runtime
                .store
                .reserve_execution_nonce_and_commit_admission(
                    &command,
                    &issued,
                    trusted_now_unix_ms,
                )
                .map_err(durable_store_error)?
                .into_operation();
            if operation.binding() != expected.binding()
                || operation.state() != AdmissionOperationState::ReadyToDispatch
                || operation.execution_nonce_id() != Some(issued.nonce_id())
            {
                return Err(KernelError::DurableAdmission(
                    "execution nonce reservation changed the immutable operation".to_owned(),
                ));
            }
            admission.operation = operation;
        }
        if !matches!(
            admission.operation.state(),
            AdmissionOperationState::ReadyToDispatch | AdmissionOperationState::CapturePending
        ) {
            return Err(KernelError::DurableAdmission(format!(
                "execution nonce reservation cannot start from state {:?}",
                admission.operation.state()
            )));
        }
        Ok(())
    }

    /// Whether a `ReadyToDispatch` operation reserved for a caller still waits
    /// for that caller's report: its provider attempt names the caller-report
    /// transport and the reserved nonce has not expired.
    pub(super) fn durable_caller_reservation_is_live(
        &self,
        operation: &AdmissionOperationV1,
        trusted_now_unix_ms: u64,
    ) -> Result<bool, KernelError> {
        if !operation
            .provider_attempt()
            .is_some_and(super::is_caller_report_attempt)
        {
            return Ok(false);
        }
        let runtime = self.durable_runtime()?;
        let Some(reservation) = runtime
            .store
            .load_execution_nonce_reservation(
                operation.binding().operation_id(),
                &runtime.fence,
                trusted_now_unix_ms,
            )
            .map_err(durable_store_error)?
        else {
            return Ok(false);
        };
        Ok(require_live_nonce(reservation.signed_nonce(), trusted_now_unix_ms).is_ok())
    }

    /// The physical nonce ID selects the original caller operation. Equality
    /// with its exact signed issuance is required before using retained data.
    pub(in crate::kernel) fn caller_reserved_original(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        tenant: crate::kernel::receipt_identity::ReceiptTenant<'_>,
        nonce: &SignedExecutionNonce,
        trusted_now_unix_ms: u64,
    ) -> Result<
        (
            AdmissionOperationV1,
            crate::admission_operation::RetainedToolAdmissionRequestV1,
        ),
        KernelError,
    > {
        let namespace = self.receipt_namespace_for_tenant(snapshot, tenant)?;
        let runtime = self.durable_runtime()?;
        let _guard = runtime.lock_mutations()?;
        let now = runtime.refresh_trusted_time(trusted_now_unix_ms)?;
        let selector = AdmissionIdentifier::try_new("execution_nonce_id", nonce.nonce_id())?;
        let (operation, retained) = runtime
            .store
            .load_retained_tool_request_by_execution_nonce(&selector, &runtime.fence, now)
            .map_err(durable_store_error)?
            .ok_or_else(|| {
                KernelError::DurableAdmission("no original caller operation owns this nonce".into())
            })?;
        operation.validate()?;
        let binding = operation.binding();
        let expected_tenant = match tenant {
            crate::kernel::receipt_identity::ReceiptTenant::Authenticated(id) => id,
            crate::kernel::receipt_identity::ReceiptTenant::LocalSystem => {
                crate::admission_operation::LOCAL_SYSTEM_TENANT_ID
            }
        };
        if binding.request_namespace_digest() != namespace.digest()
            || binding.to_persisted().authenticated_tenant_id.as_str() != expected_tenant
        {
            return Err(KernelError::DurableAdmission(
                "caller reservation changed authenticated namespace".into(),
            ));
        }
        retained
            .validate_binding(binding)
            .map_err(durable_store_error)?;
        let authority = runtime.original_authority(binding, AdmissionAuthorityUse::Fresh)?;
        let receipt = retained
            .frozen_receipt_signing_identity()
            .original_receipt_key(snapshot.authorities())
            .ok_or_else(DurableAdmissionRuntime::authority_mismatch)?;
        if authority.dispatch_key().as_bytes() != snapshot.dispatch_key().as_bytes()
            || authority.dispatch_key().id() != snapshot.dispatch_id()
            || authority.receipt_key().id() != receipt.id()
            || authority.receipt_key().as_bytes() != receipt.as_bytes()
        {
            return Err(KernelError::DurableAdmission(
                "caller reservation changed original role selection".into(),
            ));
        }
        let original_nonce = runtime
            .store
            .load_execution_nonce_reservation(
                operation.binding().operation_id(),
                &runtime.fence,
                now,
            )
            .map_err(durable_store_error)?
            .ok_or_else(|| {
                KernelError::DurableAdmission("original caller nonce reservation is absent".into())
            })?;
        require_original_nonce_dispatch(snapshot, &original_nonce)?;
        require_issuance_digest(operation.execution_nonce_issuance_digest(), &original_nonce)?;
        if original_nonce.signed_nonce() != nonce
            || operation.execution_nonce_id() != Some(original_nonce.nonce_id())
            || !operation
                .provider_attempt()
                .is_some_and(super::is_caller_report_attempt)
        {
            return Err(KernelError::DurableAdmission(
                "caller nonce differs from its original operation-owned reservation".into(),
            ));
        }
        self.validate_original_authority_profile(&retained)?;
        Ok((operation, retained))
    }

    pub(super) fn mark_durable_nonce_capture_pending(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        admission: &mut DurableToolAdmission,
        trusted_now_unix_ms: u64,
    ) -> Result<(), KernelError> {
        self.reserve_durable_execution_nonce(snapshot, admission, trusted_now_unix_ms)?;
        let runtime = self.durable_runtime()?;
        let _mutation_guard = runtime.lock_mutations()?;
        let trusted_now_unix_ms = runtime.refresh_trusted_time(trusted_now_unix_ms)?;
        let _threshold_fence = self.check_threshold_dispatch(admission, trusted_now_unix_ms)?;
        if admission.operation.state() == AdmissionOperationState::ReadyToDispatch {
            let expected = admission.operation.clone();
            let lease = self.claim_admission_recovery(&expected, trusted_now_unix_ms)?;
            let command = AdmissionOperationCommand::new(
                expected.binding().operation_id().clone(),
                expected.version(),
                lease,
                admission.dispatch_launch_attachments(),
                Some(AdmissionOperationState::CapturePending),
                None,
                None,
            )?;
            let operation = runtime
                .store
                .begin_execution_nonce_capture(&command, trusted_now_unix_ms)
                .map_err(durable_store_error)?
                .into_operation();
            if operation.binding() != expected.binding()
                || operation.state() != AdmissionOperationState::CapturePending
            {
                return Err(KernelError::DurableAdmission(
                    "execution nonce capture preparation changed the immutable operation"
                        .to_owned(),
                ));
            }
            admission.operation = operation;
        }
        if admission.operation.state() != AdmissionOperationState::CapturePending {
            return Err(KernelError::DurableAdmission(format!(
                "execution nonce capture cannot start from state {:?}",
                admission.operation.state()
            )));
        }
        Ok(())
    }
}

fn require_issuance_digest(
    expected: Option<&AdmissionDigest>,
    issued: &AdmissionExecutionNonceReservationV1,
) -> Result<(), KernelError> {
    let actual = AdmissionDigest::try_new(
        "execution_nonce_issuance_digest",
        sha256_hex(issued.canonical_bytes()),
    )?;
    if expected != Some(&actual) {
        return Err(KernelError::DurableAdmission(
            "execution nonce differs from its original issuance digest".into(),
        ));
    }
    Ok(())
}

const RETAINED_EXPIRED: &str = "retained execution nonce expired; retry with a fresh request";

pub(crate) fn require_live_nonce(
    nonce: &SignedExecutionNonce,
    trusted_now_unix_ms: u64,
) -> Result<(), KernelError> {
    require_nonce_window(nonce, trusted_now_unix_ms, "execution nonce expired")
}

fn require_nonce_window(
    nonce: &SignedExecutionNonce,
    trusted_now_unix_ms: u64,
    expired: &'static str,
) -> Result<(), KernelError> {
    let now = i64::try_from(trusted_now_unix_ms / 1_000).unwrap_or(i64::MAX);
    if nonce.nonce.issued_at < 0 || nonce.expires_at() <= nonce.nonce.issued_at {
        return Err(KernelError::ExecutionNonce(
            ExecutionNonceError::InvalidWindow,
        ));
    }
    if now < nonce.nonce.issued_at {
        return Err(KernelError::ExecutionNonce(
            ExecutionNonceError::NotYetValid,
        ));
    }
    if now >= nonce.expires_at() {
        return Err(KernelError::DurableAdmission(expired.to_owned()));
    }
    Ok(())
}

#[cfg(test)]
#[path = "execution_nonce/window_tests.rs"]
mod window_tests;
