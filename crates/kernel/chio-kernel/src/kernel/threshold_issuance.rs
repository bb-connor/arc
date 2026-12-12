//! Threshold proposal issuance and retained authority validation.

use super::authorities::KernelAuthoritySnapshot;
use super::*;
use chio_core::capability::governance::{
    ThresholdApprovalProposal, ThresholdApprovalProposalBody, THRESHOLD_APPROVAL_PROPOSAL_SCHEMA,
};
use chio_core_types::crypto::{sign_wrapped_for_identity, AuthorityRole, PublicKey};

#[cfg(test)]
mod tests;

/// Select by the active local slot, never by an identity supplied by a proposal.
/// Other current issuers and historical verification keys cannot sign for it.
fn active_proposal_key(snapshot: &KernelAuthoritySnapshot) -> Result<PublicKey, KernelError> {
    let frozen = snapshot
        .authorities()
        .freeze(AuthorityRole::Capability)
        .map_err(|error| KernelError::GovernedTransactionDenied(error.to_string()))?;
    snapshot
        .current_capability_issuer(&frozen.key_id())
        .ok_or_else(|| {
            KernelError::GovernedTransactionDenied("active proposal signer unavailable".into())
        })
}

fn matches_authority(body: &ThresholdApprovalProposalBody, active: &PublicKey) -> bool {
    body.policy_authority.id() == active.id() && &body.policy_authority == active
}

fn sign_local_proposal(
    snapshot: &KernelAuthoritySnapshot,
    body: ThresholdApprovalProposalBody,
) -> Result<ThresholdApprovalProposal, KernelError> {
    body.validate()
        .map_err(|error| KernelError::GovernedTransactionDenied(error.to_string()))?;
    let active = active_proposal_key(snapshot)?;
    if !matches_authority(&body, &active) {
        return Err(KernelError::GovernedTransactionDenied(
            "threshold proposal does not name the active Capability signer".into(),
        ));
    }
    let (outcome, _) = sign_wrapped_for_identity(
        snapshot.authorities().capability(),
        &active,
        THRESHOLD_APPROVAL_PROPOSAL_SCHEMA,
        &body,
    )
    .map_err(|error| KernelError::GovernedTransactionDenied(error.to_string()))?;
    Ok(ThresholdApprovalProposal {
        body,
        signature: outcome.signature,
    })
}

/// Necessary local signature check only. The signed body cannot supply a
/// separate durable signer binding for the operation.
fn check_retained_signer(
    snapshot: &KernelAuthoritySnapshot,
    proposal: &ThresholdApprovalProposal,
    operation_id: &str,
) -> Result<(), KernelError> {
    let active = active_proposal_key(snapshot)?;
    if !matches_authority(&proposal.body, &active) {
        return Err(KernelError::OperationConflict {
            operation_id: operation_id.to_owned(),
        });
    }
    if !proposal
        .verify_signature(&active)
        .map_err(|error| KernelError::GovernedTransactionDenied(error.to_string()))?
    {
        return Err(KernelError::GovernedTransactionDenied(
            "retained threshold proposal signature is invalid".into(),
        ));
    }
    Ok(())
}

impl ChioKernel {
    pub fn set_threshold_approval_requirement_resolver(
        &mut self,
        resolver: Arc<dyn crate::threshold_approval::ThresholdApprovalRequirementResolver>,
    ) {
        self.threshold_approval_requirement_resolver = Some(resolver);
    }

    /// An unreadable proposal signer is a governed denial on every path.
    pub(super) fn threshold_proposal_signing_key(
        &self,
        snapshot: &KernelAuthoritySnapshot,
    ) -> Result<PublicKey, KernelError> {
        active_proposal_key(snapshot)
    }

    /// Reject incompatible retained authority before resuming acquisition or
    /// cleanup. A quiescent approval-required operation retains its hold and
    /// original proposal; this read does not claim those resources were released.
    pub(super) fn revalidate_pending_threshold_proposal(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        request: &ToolCallRequest,
        operation: &crate::admission_operation::AdmissionOperationV1,
        now: u64,
    ) -> Result<(), KernelError> {
        let proposal = operation.threshold_proposal().ok_or_else(|| {
            KernelError::DurableAdmission("approval-required operation omitted its proposal".into())
        })?;
        if proposal.body.proposal_id != operation.binding().operation_id().as_str() {
            return Err(KernelError::DurableAdmission(
                "retained threshold proposal changed its admission operation".into(),
            ));
        }
        check_retained_signer(
            snapshot,
            proposal,
            operation.binding().operation_id().as_str(),
        )?;
        let requirement = self.threshold_approval_requirement(request, now)?;
        self.validate_cumulative_threshold_proposal(snapshot, request, proposal, &requirement, now)
    }

    pub(super) fn ensure_threshold_proposal_signer_ready(
        &self,
        snapshot: &KernelAuthoritySnapshot,
    ) -> Result<(), KernelError> {
        self.threshold_proposal_signing_key(snapshot)?;
        Ok(())
    }

    pub(super) fn sign_threshold_proposal(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        body: ThresholdApprovalProposalBody,
    ) -> Result<ThresholdApprovalProposal, KernelError> {
        sign_local_proposal(snapshot, body)
    }
}
