//! The operation may constrain an approval route. Only the original host
//! can establish which route was issued.

use super::{durable_store_error, ChioKernel, KernelError, ToolCallRequest};
use crate::admission_operation::{
    AdmissionAuthorityUse, AdmissionOperationBindingV1, AdmissionOperationV1,
    OriginalThresholdAuthority, OriginalThresholdRoute,
};
use crate::receipt_store::ThresholdApprovalReplayReservationV1;
use chio_core::capability::{
    governance::ThresholdApprovalProposal, threshold_approval::ThresholdApprovalRequirement,
};

fn mismatch() -> KernelError {
    KernelError::DurableAdmission("threshold evidence differs from the original issuance".into())
}

fn verify_original_packet(
    authority: &OriginalThresholdAuthority,
    binding: &AdmissionOperationBindingV1,
    usage: AdmissionAuthorityUse,
    proposal: &ThresholdApprovalProposal,
    requirement: &ThresholdApprovalRequirement,
    submitted: Option<&ThresholdApprovalProposal>,
    required_route: Option<OriginalThresholdRoute>,
) -> Result<OriginalThresholdRoute, KernelError> {
    require_route(authority, binding, proposal, required_route)?;
    authority
        .verify_proposal(binding, usage, proposal, requirement)
        .map_err(durable_store_error)?;
    if let Some(candidate) = submitted {
        authority
            .verify_proposal(binding, usage, candidate, requirement)
            .map_err(durable_store_error)?;
        if candidate.body() != proposal.body() {
            return Err(mismatch());
        }
    }
    Ok(authority.route())
}

fn require_route(
    authority: &OriginalThresholdAuthority,
    binding: &AdmissionOperationBindingV1,
    proposal: &ThresholdApprovalProposal,
    required_route: Option<OriginalThresholdRoute>,
) -> Result<(), KernelError> {
    let route = authority.route();
    if required_route.is_some_and(|expected| expected != route)
        || (route == OriginalThresholdRoute::CumulativeParked
            && proposal.body().proposal_id != binding.operation_id().as_str())
    {
        return Err(mismatch());
    }
    Ok(())
}

impl ChioKernel {
    fn original_threshold_authority(
        &self,
        operation: &AdmissionOperationV1,
        usage: AdmissionAuthorityUse,
    ) -> Result<OriginalThresholdAuthority, KernelError> {
        operation.validate().map_err(|_| mismatch())?;
        self.durable_runtime()?
            .original_authorities
            .resolve_threshold(operation.binding(), usage)
            .map_err(durable_store_error)
    }

    pub(in crate::kernel) fn verified_original_threshold_route(
        &self,
        operation: &AdmissionOperationV1,
        presented: Option<&ThresholdApprovalProposal>,
        usage: AdmissionAuthorityUse,
    ) -> Result<OriginalThresholdRoute, KernelError> {
        let authority = self.original_threshold_authority(operation, usage)?;
        if operation.approval_set_hash().is_some() {
            authenticated_reserved_set(&authority, operation, usage)?;
        }
        verify_original_packet(
            &authority,
            operation.binding(),
            usage,
            operation.threshold_proposal().ok_or_else(mismatch)?,
            operation
                .threshold_approval_requirement()
                .ok_or_else(mismatch)?,
            presented,
            // Only the parked transition can install a proposal before its set.
            operation
                .approval_set_hash()
                .is_none()
                .then_some(OriginalThresholdRoute::CumulativeParked),
        )
    }

    pub(in crate::kernel) fn require_original_cumulative_issuance(
        &self,
        operation: &AdmissionOperationV1,
        proposal: &ThresholdApprovalProposal,
        requirement: &ThresholdApprovalRequirement,
    ) -> Result<OriginalThresholdAuthority, KernelError> {
        let usage = AdmissionAuthorityUse::Fresh;
        let authority = self.original_threshold_authority(operation, usage)?;
        verify_original_packet(
            &authority,
            operation.binding(),
            usage,
            proposal,
            requirement,
            None,
            Some(OriginalThresholdRoute::CumulativeParked),
        )?;
        Ok(authority)
    }

    /// The request cannot enroll a set or replace an old one.
    pub(in crate::kernel) fn require_original_threshold_set(
        &self,
        operation: &AdmissionOperationV1,
        usage: AdmissionAuthorityUse,
        replay: &ThresholdApprovalReplayReservationV1,
        request: &ToolCallRequest,
        live_at_ms: Option<u64>,
    ) -> Result<
        (
            OriginalThresholdAuthority,
            ThresholdApprovalReplayReservationV1,
        ),
        KernelError,
    > {
        let authority = self.original_threshold_authority(operation, usage)?;
        let binding = operation.binding();
        let proposal = request
            .threshold_approval_proposal
            .as_ref()
            .ok_or_else(mismatch)?;
        let requirement = replay.requirement();
        let expected_route = match (
            operation.threshold_proposal(),
            operation.threshold_approval_requirement(),
        ) {
            (None, None)
                if operation.approval_set_hash().is_none()
                    && operation.threshold_proposal_hash().is_none() =>
            {
                Some(OriginalThresholdRoute::Direct)
            }
            (Some(stored), Some(registered)) if registered == requirement => {
                if stored.body() != replay.proposal().body() {
                    return Err(mismatch());
                }
                if operation.approval_set_hash().is_some() {
                    let original = authenticated_reserved_set(&authority, operation, usage)?;
                    if !original.same_verified_set(replay) {
                        return Err(mismatch());
                    }
                    if let Some(now) = live_at_ms {
                        require_live(&original, now)?;
                    }
                    None
                } else {
                    authority
                        .verify_proposal(binding, usage, stored, requirement)
                        .map_err(durable_store_error)?;
                    Some(OriginalThresholdRoute::CumulativeParked)
                }
            }
            _ => return Err(mismatch()),
        };
        require_route(&authority, binding, replay.proposal(), expected_route)?;
        let admitted = authority
            .verify_reservation(
                binding,
                usage,
                replay.proposal().clone(),
                requirement,
                replay.tokens().to_vec(),
            )
            .map_err(durable_store_error)?;
        let submitted = authority
            .verify_reservation(
                binding,
                usage,
                proposal.clone(),
                requirement,
                request.approval_tokens.clone(),
            )
            .map_err(durable_store_error)?;
        if !admitted.same_verified_set(replay) || !submitted.same_verified_set(replay) {
            return Err(mismatch());
        }
        if let Some(now) = live_at_ms {
            require_live(&admitted, now)?;
            require_live(&submitted, now)?;
        }
        // Keep the precise parked envelope after verifying the submitted
        // signature. A valid re-signature cannot replace physical evidence.
        let physical = match operation.threshold_proposal() {
            Some(stored) if stored != admitted.proposal() => {
                let parked = authority
                    .verify_reservation(
                        binding,
                        usage,
                        stored.clone(),
                        requirement,
                        admitted.tokens().to_vec(),
                    )
                    .map_err(durable_store_error)?;
                if !parked.same_verified_set(&admitted) {
                    return Err(mismatch());
                }
                parked
            }
            _ => admitted,
        };
        // An issuer or voter lookup can span a deadline. Historical checks
        // retain their original observation, including a missing live gate.
        if let (AdmissionAuthorityUse::Fresh, Some(floor)) = (usage, live_at_ms) {
            let now = self.refresh_admission_trusted_time(floor)?;
            require_live(&physical, now)?;
            require_live(&submitted, now)?;
        }
        Ok((authority, physical))
    }

    /// Check again under the mutation guard, including after any callback.
    /// Only the original parked challenge can bind an earlier nonce time.
    pub(in crate::kernel) fn check_threshold_dispatch(
        &self,
        admission: &super::DurableToolAdmission,
        now_ms: u64,
    ) -> Result<Option<OriginalThresholdAuthority>, KernelError> {
        let operation = admission.operation();
        operation.validate().map_err(|_| mismatch())?;
        let mut nonce_time = now_ms;
        let guard = if operation.threshold_proposal().is_some() {
            let usage = AdmissionAuthorityUse::Fresh;
            let authority = self.original_threshold_authority(operation, usage)?;
            let retained = authenticated_reserved_set(&authority, operation, usage)?;
            // Resolution and signature verification can invoke providers.
            // Refresh both direct nonce and vote time after the last lookup.
            nonce_time = self.refresh_admission_trusted_time(now_ms)?;
            require_live(&retained, nonce_time)?;
            if authority.route() == OriginalThresholdRoute::CumulativeParked {
                if operation.budget_hold_id().is_none() {
                    return Err(mismatch());
                }
                nonce_time = retained
                    .proposal()
                    .body()
                    .proposal_created_at
                    .checked_mul(1000)
                    .ok_or_else(mismatch)?;
            }
            Some(authority)
        } else {
            None
        };
        if admission.requires_execution_nonce() {
            super::require_live_nonce(admission.issued_nonce().ok_or_else(mismatch)?, nonce_time)?;
        }
        Ok(guard)
    }
}

fn require_live(
    set: &ThresholdApprovalReplayReservationV1,
    now_ms: u64,
) -> Result<(), KernelError> {
    let now = now_ms / 1000;
    let body = set.proposal().body();
    if now < body.proposal_created_at
        || now >= body.proposal_deadline
        || set
            .tokens()
            .iter()
            .any(|vote| now < vote.issued_at || now >= vote.expires_at)
    {
        return Err(mismatch());
    }
    Ok(())
}

fn authenticated_reserved_set(
    authority: &OriginalThresholdAuthority,
    operation: &AdmissionOperationV1,
    usage: AdmissionAuthorityUse,
) -> Result<ThresholdApprovalReplayReservationV1, KernelError> {
    let binding = operation.binding();
    let proposal = operation.threshold_proposal().ok_or_else(mismatch)?;
    let requirement = operation
        .threshold_approval_requirement()
        .ok_or_else(mismatch)?;
    require_route(authority, binding, proposal, None)?;
    let original = authority
        .verify_retained_set(binding, usage, proposal, requirement)
        .map_err(durable_store_error)?;
    let digest = original
        .verified_set()
        .approval_set_hash()
        .map_err(|_| mismatch())?;
    if operation
        .threshold_proposal_hash()
        .ok_or_else(mismatch)?
        .as_str()
        != original.verified_set().threshold_proposal_hash()
        || operation.approval_set_hash().ok_or_else(mismatch)?.as_str() != digest
        || original.proposal().body() != proposal.body()
        || original.requirement() != requirement
    {
        return Err(mismatch());
    }
    Ok(original)
}

/// A participant history read may cross retirement or rotation. The lease
/// constrains the operation version but does not authenticate an issuer.
pub(super) struct ParticipantReleaseAuthority {
    original: super::OriginalAdmissionAuthority,
    threshold: Option<OriginalThresholdAuthority>,
}

impl super::DurableAdmissionRuntime {
    pub(super) fn participant_release_authority(
        &self,
        operation: &AdmissionOperationV1,
        previous: Option<&ParticipantReleaseAuthority>,
    ) -> Result<ParticipantReleaseAuthority, KernelError> {
        let original =
            self.original_authority(operation.binding(), AdmissionAuthorityUse::Fresh)?;
        let threshold = self.require_refusal_threshold(operation)?;
        if let Some(previous) = previous {
            let first = &previous.original;
            if original.receipt_key() != first.receipt_key()
                || original.dispatch_key() != first.dispatch_key()
                || original.receipt_key().as_bytes() != first.receipt_key().as_bytes()
                || original.dispatch_key().as_bytes() != first.dispatch_key().as_bytes()
                || threshold.as_ref().map(OriginalThresholdAuthority::route)
                    != previous
                        .threshold
                        .as_ref()
                        .map(OriginalThresholdAuthority::route)
            {
                return Err(Self::authority_mismatch());
            }
        }
        Ok(ParticipantReleaseAuthority {
            original,
            threshold,
        })
    }
}

impl super::DurableAdmissionRuntime {
    /// Hold the original issuance while unwinding a participant. This permits
    /// cleanup of an expired challenge, never a new use of that challenge.
    pub(super) fn require_refusal_threshold(
        &self,
        operation: &AdmissionOperationV1,
    ) -> Result<Option<OriginalThresholdAuthority>, KernelError> {
        operation.validate().map_err(|_| mismatch())?;
        let Some(proposal) = operation.threshold_proposal() else {
            // A singular approval stores its one digest in both slots. Its
            // actual token and issuer are checked separately by the caller.
            if operation.threshold_approval_requirement().is_some()
                || operation.threshold_proposal_hash() != operation.approval_set_hash()
            {
                return Err(mismatch());
            }
            return Ok(None);
        };
        let usage = AdmissionAuthorityUse::Fresh;
        let binding = operation.binding();
        let authority = self
            .original_authorities
            .resolve_threshold(binding, usage)
            .map_err(durable_store_error)?;
        if operation.approval_set_hash().is_some() {
            authenticated_reserved_set(&authority, operation, usage)?;
        } else {
            let requirement = operation
                .threshold_approval_requirement()
                .ok_or_else(mismatch)?;
            verify_original_packet(
                &authority,
                binding,
                usage,
                proposal,
                requirement,
                None,
                Some(OriginalThresholdRoute::CumulativeParked),
            )?;
            if operation
                .threshold_proposal_hash()
                .ok_or_else(mismatch)?
                .as_str()
                != proposal.proposal_hash().map_err(|_| mismatch())?
            {
                return Err(mismatch());
            }
        }
        Ok(Some(authority))
    }
}

impl ChioKernel {
    pub(in crate::kernel) fn require_refusal_threshold(
        &self,
        operation: &AdmissionOperationV1,
    ) -> Result<Option<OriginalThresholdAuthority>, KernelError> {
        self.durable_runtime()?.require_refusal_threshold(operation)
    }
}

/// Retain the original provider's retirement fences across a live rail call.
/// The result can be held but exposes neither keys nor mutable state.
pub(in crate::kernel) struct PaymentAuthorityFence {
    _original: super::OriginalAdmissionAuthority,
    _approval: Option<OriginalThresholdAuthority>,
}

impl ChioKernel {
    pub(in crate::kernel) fn fresh_payment_authority(
        &self,
        admission: Option<&super::DurableToolAdmission>,
        request: &ToolCallRequest,
        evidence: Option<&crate::runtime::ApprovalArtifactEvidence<'_>>,
        now_ms: u64,
    ) -> Result<Option<PaymentAuthorityFence>, KernelError> {
        use crate::runtime::ApprovalArtifactEvidence;
        let threshold = match evidence {
            Some(ApprovalArtifactEvidence::Threshold { retained, .. }) => Some(*retained),
            _ => None,
        };
        let Some(admission) = admission else {
            // A local quote can be journal-free. A threshold payment
            // always has an independently authenticated durable operation.
            return if threshold.is_some() {
                Err(mismatch())
            } else {
                Ok(None)
            };
        };
        let runtime = self.durable_runtime()?;
        let operation = admission.operation();
        operation.validate().map_err(|_| mismatch())?;
        let original =
            runtime.original_authority(operation.binding(), AdmissionAuthorityUse::Fresh)?;
        let retained = admission.original_retained_request().ok_or_else(mismatch)?;
        retained
            .validate_binding(operation.binding())
            .map_err(durable_store_error)?;
        retained
            .validate_request_material(request)
            .map_err(durable_store_error)?;
        let receipt = retained.frozen_receipt_signing_identity().public_key();
        if receipt.id() != original.receipt_key().id()
            || receipt.as_bytes() != original.receipt_key().as_bytes()
            || operation.state().is_terminal()
            || operation.dispatch_commit().is_some()
        {
            return Err(mismatch());
        }
        let approval = match (threshold, operation.threshold_proposal()) {
            (Some(packet), Some(_)) if operation.approval_set_hash().is_some() => {
                let now = runtime.refresh_trusted_time(now_ms)?;
                let (fence, _) = self.require_original_threshold_set(
                    operation,
                    AdmissionAuthorityUse::Fresh,
                    packet,
                    request,
                    Some(now),
                )?;
                Some(fence)
            }
            (None, None) if operation.threshold_approval_requirement().is_none() => None,
            // Nonce preflight cannot establish durable vote custody merely
            // by presenting the signatures before their reservation.
            _ => return Err(mismatch()),
        };
        Ok(Some(PaymentAuthorityFence {
            _original: original,
            _approval: approval,
        }))
    }
}

#[cfg(test)]
#[path = "threshold_route/tests.rs"]
mod tests;
