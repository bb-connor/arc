//! Verification-only authority retained by the original admission host.

use std::sync::Arc;

use chio_core_types::capability::governance::{
    GovernedApprovalToken, ThresholdApprovalProposal, ThresholdApprovalProposalBody,
};
use chio_core_types::capability::threshold_approval::{
    ThresholdApprovalRequirement, MAX_THRESHOLD_APPROVAL_TOKENS,
};
use chio_core_types::crypto::{KeyId, RoleKeyResolver};

use super::{AdmissionAuthorityUse, AdmissionOperationBindingV1, AdmissionOperationStoreError};
use crate::ThresholdApprovalReplayReservationV1;

/// How the issuing host admitted the original threshold proposal.
///
/// This choice comes from the authenticated issuance, never from comparing
/// identifiers or inspecting the current operation state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OriginalThresholdRoute {
    /// A fully approved proposal presented on the original request.
    Direct,
    /// The kernel issued a challenge bound to the operation before voting.
    CumulativeParked,
}

/// Independently authenticated policy material for a single operation.
/// No signer or resolver is exported to the storage adapter.
pub struct OriginalThresholdAuthority {
    binding: AdmissionOperationBindingV1,
    usage: AdmissionAuthorityUse,
    route: OriginalThresholdRoute,
    retained: Option<Box<ThresholdApprovalReplayReservationV1>>,
    body: ThresholdApprovalProposalBody,
    requirement: ThresholdApprovalRequirement,
    issuer: KeyId,
    keys: Arc<dyn RoleKeyResolver + Send + Sync>,
}

impl OriginalThresholdAuthority {
    /// Enroll the proposal from the host's original authorized issuance.
    /// The host must correlate the subject, intent and signed time limits
    /// with that issuance before supplying the authenticated proposal.
    ///
    /// # Errors
    /// Reject a different operation, roster, time bound or Capability pin.
    pub fn new(
        binding: &AdmissionOperationBindingV1,
        usage: AdmissionAuthorityUse,
        route: OriginalThresholdRoute,
        proposal: &ThresholdApprovalProposal,
        requirement: &ThresholdApprovalRequirement,
        expected_policy_authority: &KeyId,
        keys: Arc<dyn RoleKeyResolver + Send + Sync>,
    ) -> Result<Self, AdmissionOperationStoreError> {
        let body = proposal.body();
        if requirement.eligible_approvers.len() > MAX_THRESHOLD_APPROVAL_TOKENS {
            return Err(AdmissionOperationStoreError::Fenced);
        }
        requirement
            .validate()
            .map_err(AdmissionOperationStoreError::Invariant)?;
        if !binding.participant_requirements().approval
            || (route == OriginalThresholdRoute::CumulativeParked
                && body.proposal_id != binding.operation_id().as_str())
            || binding.request_id().as_str() != body.request_id()
            || binding.authorization_capability_hash().as_str()
                != body.authorization_capability_hash()
            || binding.policy_hash().as_str() != body.policy_hash()
            || requirement.policy_hash() != body.policy_hash()
            || requirement.eligible_set_digest() != body.eligible_set_digest()
            || requirement.required() != body.required()
            || body
                .proposal_created_at
                .checked_add(requirement.proposal_timeout_seconds())
                .is_none_or(|limit| body.proposal_deadline > limit)
            || requirement
                .eligible_approvers
                .iter()
                .any(|member| member.public_key.id() == *expected_policy_authority)
            || !proposal
                .verify_signature(expected_policy_authority, keys.as_ref())
                .map_err(|_| AdmissionOperationStoreError::Fenced)?
        {
            return Err(AdmissionOperationStoreError::Fenced);
        }
        Ok(Self {
            binding: binding.clone(),
            usage,
            route,
            retained: None,
            body: body.clone(),
            requirement: requirement.clone(),
            issuer: *expected_policy_authority,
            keys,
        })
    }

    /// Return the enrolled route, including after a parked request resumes.
    #[must_use]
    pub const fn route(&self) -> OriginalThresholdRoute {
        self.route
    }

    /// Supply the original host's retained votes when a replayed request
    /// no longer carries them. This only associates evidence with its
    /// operation. Verification still uses this authority's independent pins.
    ///
    /// # Errors
    /// Reject replacement or evidence for another issuance.
    pub fn with_retained_set(
        mut self,
        reservation: ThresholdApprovalReplayReservationV1,
    ) -> Result<Self, AdmissionOperationStoreError> {
        if self.retained.is_some() {
            return Err(AdmissionOperationStoreError::Fenced);
        }
        self.require_original(
            &self.binding,
            self.usage,
            reservation.proposal(),
            reservation.requirement(),
        )?;
        self.retained = Some(Box::new(reservation));
        Ok(self)
    }

    fn require_original(
        &self,
        binding: &AdmissionOperationBindingV1,
        usage: AdmissionAuthorityUse,
        proposal: &ThresholdApprovalProposal,
        requirement: &ThresholdApprovalRequirement,
    ) -> Result<(), AdmissionOperationStoreError> {
        if &self.binding != binding
            || self.usage != usage
            || &self.body != proposal.body()
            || &self.requirement != requirement
        {
            return Err(AdmissionOperationStoreError::Fenced);
        }
        Ok(())
    }

    /// Authenticate a parked proposal before its approval set exists.
    ///
    /// # Errors
    /// Reject mismatched issuance evidence, intended use or signature.
    pub fn verify_proposal(
        &self,
        binding: &AdmissionOperationBindingV1,
        usage: AdmissionAuthorityUse,
        proposal: &ThresholdApprovalProposal,
        requirement: &ThresholdApprovalRequirement,
    ) -> Result<(), AdmissionOperationStoreError> {
        self.require_original(binding, usage, proposal, requirement)?;
        if !proposal
            .verify_signature(&self.issuer, self.keys.as_ref())
            .map_err(|_| AdmissionOperationStoreError::Fenced)?
        {
            return Err(AdmissionOperationStoreError::Fenced);
        }
        Ok(())
    }

    /// Recover a set for a request that was stripped of votes. Authenticate
    /// the presented proposal even if only its signature changed. The caller
    /// must compare both verified hashes with the original operation and
    /// enforce the time window for the intended use.
    ///
    /// # Errors
    /// Reject missing evidence, a substituted issuance or an invalid quorum.
    pub fn verify_retained_set(
        &self,
        binding: &AdmissionOperationBindingV1,
        usage: AdmissionAuthorityUse,
        proposal: &ThresholdApprovalProposal,
        requirement: &ThresholdApprovalRequirement,
    ) -> Result<ThresholdApprovalReplayReservationV1, AdmissionOperationStoreError> {
        let retained = self.retained.as_deref().ok_or_else(|| {
            AdmissionOperationStoreError::Unavailable(
                "original threshold votes are unavailable".into(),
            )
        })?;
        if retained.proposal() != proposal {
            self.verify_proposal(binding, usage, proposal, requirement)?;
        }
        self.verify_reservation(
            binding,
            usage,
            retained.proposal().clone(),
            requirement,
            retained.tokens().to_vec(),
        )
    }

    /// Rebuild the set exclusively from independently verified evidence.
    ///
    /// # Errors
    /// Refuse a different issuance, invalid signatures or insufficient votes.
    pub fn verify_reservation(
        &self,
        binding: &AdmissionOperationBindingV1,
        usage: AdmissionAuthorityUse,
        proposal: ThresholdApprovalProposal,
        requirement: &ThresholdApprovalRequirement,
        tokens: Vec<GovernedApprovalToken>,
    ) -> Result<ThresholdApprovalReplayReservationV1, AdmissionOperationStoreError> {
        self.require_original(binding, usage, &proposal, requirement)?;
        let checked = ThresholdApprovalReplayReservationV1::from_evidence(
            proposal,
            tokens,
            &self.requirement,
            &self.issuer,
            self.keys.as_ref(),
        )?;
        if self
            .retained
            .as_deref()
            .is_some_and(|previous| !previous.same_verified_set(&checked))
        {
            return Err(AdmissionOperationStoreError::Fenced);
        }
        Ok(checked)
    }
}
