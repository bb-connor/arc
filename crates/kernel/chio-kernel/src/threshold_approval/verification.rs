//! Pure execution-time verification of policy-bound threshold approval sets.
//!
//! Both ordinary tool admission and active response use this verifier. It does
//! not authenticate capability admission, mutate replay state, or collect votes.

use super::{
    ThresholdApprovalProposal, ThresholdApprovalRequirement, ThresholdApprovalRequirementResolver,
};
use crate::approval::{ApprovalReservationMember, ApprovalSetReservationInput, ApprovalStoreError};
use chio_core::canonical_json_bytes;
use chio_core::capability::governance::{
    verify_approvals, ApprovalSetBody, GovernedApprovalDecision, GovernedApprovalToken,
};
use chio_core::capability::token::CapabilityToken;
use chio_core::crypto::{sha256_hex, KeyId, RoleKeyResolver};

/// Pure threshold verification inputs assembled after ordinary capability admission.
pub struct ThresholdApprovalVerificationInput<'a> {
    pub request_id: &'a str,
    pub server_id: &'a str,
    pub tool_name: &'a str,
    pub governed_intent_hash: &'a str,
    /// Subject ID from the authenticated capability admission.
    pub subject: &'a KeyId,
    pub authorization_capability_hash: &'a str,
    pub authorizing_capability_expires_at: u64,
    pub governed_operation_expires_at: u64,
    pub policy_hash: &'a str,
    pub proposal: &'a ThresholdApprovalProposal,
    pub approval_tokens: &'a [GovernedApprovalToken],
    /// Exact Capability signer authorized independently by the active policy.
    pub expected_policy_authority: &'a KeyId,
    /// Role resolution captured with that policy selection.
    pub keys: &'a dyn RoleKeyResolver,
    pub now: u64,
}

/// Proposal-only authority checks after the route's requirement is resolved.
/// This input has no votes or execution-reservation authority.
pub(crate) struct ThresholdApprovalProposalVerificationInput<'a> {
    pub request_id: &'a str,
    pub governed_intent_hash: &'a str,
    /// Subject ID from the authenticated capability admission.
    pub subject: &'a KeyId,
    pub authorization_capability_hash: &'a str,
    pub authorizing_capability_expires_at: u64,
    pub governed_operation_expires_at: u64,
    pub policy_hash: &'a str,
    pub proposal: &'a ThresholdApprovalProposal,
    /// Exact Capability signer authorized independently by the active policy.
    pub expected_policy_authority: &'a KeyId,
    /// Role resolution captured with that policy selection.
    pub keys: &'a dyn RoleKeyResolver,
    pub now: u64,
}

impl ThresholdApprovalVerificationInput<'_> {
    fn proposal_input(&self) -> ThresholdApprovalProposalVerificationInput<'_> {
        ThresholdApprovalProposalVerificationInput {
            request_id: self.request_id,
            governed_intent_hash: self.governed_intent_hash,
            subject: self.subject,
            authorization_capability_hash: self.authorization_capability_hash,
            authorizing_capability_expires_at: self.authorizing_capability_expires_at,
            governed_operation_expires_at: self.governed_operation_expires_at,
            policy_hash: self.policy_hash,
            proposal: self.proposal,
            expected_policy_authority: self.expected_policy_authority,
            keys: self.keys,
            now: self.now,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ThresholdApprovalVerificationError {
    #[error("threshold approval requirement resolution failed: {0}")]
    Requirement(String),
    #[error("threshold approval verification denied: {0}")]
    Denied(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedThresholdApprovalSet {
    body: ApprovalSetBody,
    members: Vec<ApprovalReservationMember>,
}

impl VerifiedThresholdApprovalSet {
    #[must_use]
    pub fn body(&self) -> &ApprovalSetBody {
        &self.body
    }

    #[must_use]
    pub fn members(&self) -> &[ApprovalReservationMember] {
        &self.members
    }

    pub fn approval_set_hash(&self) -> Result<String, ThresholdApprovalVerificationError> {
        self.body.approval_set_hash().map_err(|error| {
            threshold_denied(&format!("verified approval set hash failed: {error}"))
        })
    }

    pub fn reservation_input(&self) -> Result<ApprovalSetReservationInput, ApprovalStoreError> {
        ApprovalSetReservationInput::new(
            self.body
                .approval_set_hash()
                .map_err(|error| ApprovalStoreError::Invalid(error.to_string()))?,
            self.members.clone(),
            self.body.proposal_deadline(),
        )
    }
}

impl core::ops::Deref for VerifiedThresholdApprovalSet {
    type Target = ApprovalSetBody;

    fn deref(&self) -> &Self::Target {
        &self.body
    }
}

pub fn authorization_capability_hash(
    capability: &CapabilityToken,
) -> Result<String, ThresholdApprovalVerificationError> {
    let canonical = canonical_json_bytes(capability).map_err(|error| {
        ThresholdApprovalVerificationError::Denied(format!(
            "authorizing capability canonicalization failed: {error}"
        ))
    })?;
    Ok(sha256_hex(&canonical))
}

/// Verify a complete threshold token set without mutating replay state.
pub fn verify_threshold_approval_set(
    input: &ThresholdApprovalVerificationInput<'_>,
    resolver: &dyn ThresholdApprovalRequirementResolver,
) -> Result<VerifiedThresholdApprovalSet, ThresholdApprovalVerificationError> {
    let token_count = input.approval_tokens.len();
    if token_count > chio_core::capability::threshold_approval::MAX_THRESHOLD_APPROVAL_TOKENS {
        return Err(threshold_denied(
            "approval token set exceeds the protocol ceiling",
        ));
    }
    let requirement = resolver
        .resolve_requirement(input.policy_hash, input.server_id, input.tool_name)
        .map_err(ThresholdApprovalVerificationError::Requirement)?
        .ok_or_else(|| threshold_denied("threshold approval requirement is unavailable"))?;
    verify_threshold_approval_set_with_requirement(input, &requirement)
}

/// Verify against one policy resolution already obtained by the kernel's
/// negotiated request path. Do not resolve mutable policy a second time.
pub(crate) fn verify_threshold_approval_set_with_requirement(
    input: &ThresholdApprovalVerificationInput<'_>,
    requirement: &ThresholdApprovalRequirement,
) -> Result<VerifiedThresholdApprovalSet, ThresholdApprovalVerificationError> {
    let token_count = input.approval_tokens.len();
    if token_count > chio_core::capability::threshold_approval::MAX_THRESHOLD_APPROVAL_TOKENS {
        return Err(threshold_denied(
            "approval token set exceeds the protocol ceiling",
        ));
    }
    requirement
        .validate()
        .map_err(|error| threshold_denied(&error))?;
    if requirement.policy_hash != input.policy_hash
        || token_count > requirement.eligible_approvers.len()
        || token_count < usize::try_from(requirement.threshold).unwrap_or(usize::MAX)
    {
        return Err(threshold_denied(
            "approval token set does not satisfy policy quorum",
        ));
    }

    // The core quorum verifier authenticates this proposal before validating
    // votes. Do not look up the policy signer twice in the execution path.
    let proposal_hash = check_proposal_context(&input.proposal_input(), requirement)?;
    let proposal = input.proposal;
    let body = proposal.body();
    // Bind every vote to the independently supplied request and current time.
    // The shared verifier also runs on historical sets and has no live clock.
    for token in input.approval_tokens {
        if token.threshold_proposal_hash.as_deref() != Some(proposal_hash.as_str())
            || token.request_id != input.request_id
            || token.governed_intent_hash != input.governed_intent_hash
            || &token.subject != input.subject
            || token.decision != GovernedApprovalDecision::Approved
            || token.id.is_empty()
            || token.id.trim() != token.id
            || token.issued_at < body.proposal_created_at
            || token.issued_at >= body.proposal_deadline
            || input.now < token.issued_at
            || token.expires_at <= token.issued_at
            || token.expires_at > body.proposal_deadline
            || input.now >= token.expires_at
        {
            return Err(threshold_denied(
                "approval token binding or validity is invalid",
            ));
        }
    }

    // The same resolved policy supplies every eligible signing key. Only
    // core verification can establish quorum or contribute replay members.
    let verified = verify_approvals(
        input.approval_tokens,
        proposal,
        requirement,
        input.expected_policy_authority,
        input.keys,
    )
    .map_err(approval_verification_error)?;
    let body = ApprovalSetBody::new(&verified, proposal)
        .map_err(|error| threshold_denied(&format!("verified approval set failed: {error}")))?;
    // Core orders the verified votes by body digest. Retain the independent
    // replay constraint that no two members may share a digest.
    if body
        .token_digests()
        .array_windows::<2>()
        .any(|pair| pair[0] == pair[1])
    {
        return Err(threshold_denied("approval token set contains a duplicate"));
    }
    let members = verified
        .approvals()
        .iter()
        .map(|approval| {
            ApprovalReservationMember::new(
                approval.token().id.clone(),
                approval.token_digest().to_owned(),
            )
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| {
            threshold_denied(&format!("approval replay member is invalid: {error}"))
        })?;
    Ok(VerifiedThresholdApprovalSet { body, members })
}

// Preserve the kernel's denial vocabulary while core checks each signature
// once under its eligible key.
fn approval_verification_error(error: chio_core::Error) -> ThresholdApprovalVerificationError {
    use chio_core::capability::threshold_approval::ThresholdApprovalRefusal as Refusal;
    use chio_core::Error;

    match error {
        Error::ThresholdApprovalRefused(reason) => threshold_denied(match reason {
            Refusal::RequirementInvalid | Refusal::RequirementMismatch => {
                "threshold proposal does not match the request, capability, or active policy"
            }
            Refusal::ProposalMismatch
            | Refusal::NotApproved
            | Refusal::InvalidTokenId
            | Refusal::OutsideProposalWindow => "approval token binding or validity is invalid",
            Refusal::IneligibleApprover | Refusal::SignatureInvalid => {
                "approval token signer is not valid"
            }
            Refusal::DuplicateApprover | Refusal::DuplicateTokenId => {
                "approval token set contains a duplicate"
            }
            Refusal::EmptySet | Refusal::BelowThreshold => {
                "approval token set does not satisfy policy quorum"
            }
            Refusal::TooManyApprovals => "approval token set exceeds the protocol ceiling",
        }),
        Error::CanonicalJson(_) | Error::Json(_) => {
            threshold_denied(&format!("approval token digest failed: {error}"))
        }
        _ => threshold_denied(&format!("approval token signature failed: {error}")),
    }
}

fn threshold_denied(reason: &str) -> ThresholdApprovalVerificationError {
    ThresholdApprovalVerificationError::Denied(reason.to_string())
}

/// Check the policy-bound proposal during issuance and retained-proposal retries.
/// This does not verify votes or authorize execution.
pub(crate) fn verify_threshold_approval_proposal(
    input: &ThresholdApprovalProposalVerificationInput<'_>,
    requirement: &ThresholdApprovalRequirement,
) -> Result<String, ThresholdApprovalVerificationError> {
    let hash = check_proposal_context(input, requirement)?;
    if !input
        .proposal
        .verify_signature(input.expected_policy_authority, input.keys)
        .map_err(|error| {
            threshold_denied(&format!("threshold proposal signature failed: {error}"))
        })?
    {
        return Err(threshold_denied("threshold proposal signer is not trusted"));
    }
    Ok(hash)
}

// Structural and live policy checks only. Both callers must still authenticate
// the signed proposal before returning an identity or replay members.
fn check_proposal_context(
    input: &ThresholdApprovalProposalVerificationInput<'_>,
    requirement: &ThresholdApprovalRequirement,
) -> Result<String, ThresholdApprovalVerificationError> {
    requirement
        .validate()
        .map_err(|error| threshold_denied(&error))?;
    if requirement.policy_hash != input.policy_hash {
        return Err(threshold_denied("threshold proposal requirement is stale"));
    }
    let proposal = input.proposal;
    let body = proposal.body();
    if proposal.policy_authority() != input.expected_policy_authority
        || requirement
            .eligible_approvers
            .iter()
            .any(|eligible| eligible.public_key.id() == *input.expected_policy_authority)
    {
        return Err(threshold_denied("threshold proposal signer is not trusted"));
    }
    if body.request_id != input.request_id
        || body.governed_intent_hash != input.governed_intent_hash
        || &body.subject != input.subject
        || body.authorizing_capability_digest != input.authorization_capability_hash
        || body.policy_hash != input.policy_hash
        || body.threshold != requirement.threshold
        || body.eligible_set_digest != requirement.eligible_set_digest
    {
        return Err(threshold_denied(
            "threshold proposal does not match the request, capability, or active policy",
        ));
    }
    let expected_deadline = body
        .proposal_created_at
        .checked_add(requirement.timeout_seconds)
        .ok_or_else(|| threshold_denied("threshold proposal deadline overflowed"))?
        .min(input.authorizing_capability_expires_at)
        .min(input.governed_operation_expires_at);
    if body.proposal_deadline != expected_deadline
        || input.now < body.proposal_created_at
        || input.now >= body.proposal_deadline
    {
        return Err(threshold_denied(
            "threshold proposal window is invalid for the active policy",
        ));
    }

    proposal
        .proposal_hash()
        .map_err(|error| threshold_denied(&format!("threshold proposal hash failed: {error}")))
}
