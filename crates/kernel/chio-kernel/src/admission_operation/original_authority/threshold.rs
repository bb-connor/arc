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

/// Independently authenticated policy material for a single operation.
/// No signer or resolver is exported to the storage adapter.
pub struct OriginalThresholdAuthority {
    binding: AdmissionOperationBindingV1,
    usage: AdmissionAuthorityUse,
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
            body: body.clone(),
            requirement: requirement.clone(),
            issuer: *expected_policy_authority,
            keys,
        })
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
        ThresholdApprovalReplayReservationV1::from_evidence(
            proposal,
            tokens,
            &self.requirement,
            &self.issuer,
            self.keys.as_ref(),
        )
    }
}
