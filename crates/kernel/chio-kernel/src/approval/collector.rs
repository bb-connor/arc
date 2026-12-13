//! Durable threshold proposal registration, vote collection, and replay projection.

use std::collections::{BTreeMap, HashSet};

use chio_core::canonical::canonical_json_bytes;
use chio_core::capability::{
    governance::{
        verify_approvals, ApprovalSetBody, GovernedApprovalDecision, GovernedApprovalToken,
        ThresholdApprovalProposal, VerifiedApprovals,
    },
    threshold_approval::{
        ThresholdApprovalRequest, ThresholdApprovalRequirement, MAX_THRESHOLD_APPROVAL_TOKENS,
    },
};
use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, KeyId, PublicKey, RoleKeyResolver};
use serde::{Deserialize, Serialize};

use super::{
    validate_reservation_digest, ApprovalReservationMember, ApprovalSetReservationInput,
    ApprovalStoreError, MAX_RESERVATION_IDENTIFIER_BYTES,
};

const MAX_THRESHOLD_COLLECTOR_ARTIFACT_BYTES: usize = 262_144;

fn threshold_eligible_map(
    requirement: &ThresholdApprovalRequirement,
) -> Result<BTreeMap<String, PublicKey>, ApprovalStoreError> {
    let mut eligible = BTreeMap::new();
    for approver in &requirement.eligible_approvers {
        if eligible
            .insert(approver.identifier.clone(), approver.public_key.clone())
            .is_some()
        {
            return Err(ApprovalStoreError::Invalid(
                "threshold approval requirement contains a duplicate identifier".to_string(),
            ));
        }
    }
    Ok(eligible)
}

/// Durable state of one policy-authority-signed threshold proposal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThresholdApprovalCollectorStatus {
    Collecting,
    Satisfied,
    Delivered,
    Expired,
}

impl ThresholdApprovalCollectorStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Collecting => "collecting",
            Self::Satisfied => "satisfied",
            Self::Delivered => "delivered",
            Self::Expired => "expired",
        }
    }

    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "collecting" => Some(Self::Collecting),
            "satisfied" => Some(Self::Satisfied),
            "delivered" => Some(Self::Delivered),
            "expired" => Some(Self::Expired),
            _ => None,
        }
    }
}

/// Authenticated current request bindings required to create a durable proposal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThresholdApprovalProposalCreationContext {
    matched_request: ThresholdApprovalRequest,
    requirement: ThresholdApprovalRequirement,
    subject: PublicKey,
    governed_intent_hash: String,
    authorization_capability_hash: String,
    authorizing_capability_expires_at: u64,
    governed_operation_expires_at: u64,
    submitter: Option<PublicKey>,
    separation_of_duties: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThresholdApprovalProposalCreationParameters {
    pub matched_request: ThresholdApprovalRequest,
    pub requirement: ThresholdApprovalRequirement,
    pub subject: PublicKey,
    pub governed_intent_hash: String,
    pub authorization_capability_hash: String,
    pub authorizing_capability_expires_at: u64,
    pub governed_operation_expires_at: u64,
    pub submitter: Option<PublicKey>,
    pub separation_of_duties: bool,
}

impl ThresholdApprovalProposalCreationContext {
    pub fn new(
        parameters: ThresholdApprovalProposalCreationParameters,
    ) -> Result<Self, ApprovalStoreError> {
        let ThresholdApprovalProposalCreationParameters {
            matched_request,
            requirement,
            subject,
            governed_intent_hash,
            authorization_capability_hash,
            authorizing_capability_expires_at,
            governed_operation_expires_at,
            submitter,
            separation_of_duties,
        } = parameters;
        ThresholdApprovalRequest::new(
            matched_request.request_id(),
            matched_request.server_id(),
            matched_request.tool_name(),
        )
        .map_err(ApprovalStoreError::Invalid)?;
        requirement
            .validate()
            .map_err(ApprovalStoreError::Invalid)?;
        validate_reservation_digest(&governed_intent_hash, "governed_intent_hash")?;
        validate_reservation_digest(
            &authorization_capability_hash,
            "authorization_capability_hash",
        )?;
        if authorizing_capability_expires_at == 0 || governed_operation_expires_at == 0 {
            return Err(ApprovalStoreError::Invalid(
                "threshold proposal authority expiries must be nonzero".to_string(),
            ));
        }
        if separation_of_duties && submitter.is_none() {
            return Err(ApprovalStoreError::Invalid(
                "separation of duties requires an authenticated submitter".to_string(),
            ));
        }
        Ok(Self {
            matched_request,
            requirement,
            subject,
            governed_intent_hash,
            authorization_capability_hash,
            authorizing_capability_expires_at,
            governed_operation_expires_at,
            submitter,
            separation_of_duties,
        })
    }

    #[must_use]
    pub fn matched_request(&self) -> &ThresholdApprovalRequest {
        &self.matched_request
    }

    #[must_use]
    pub fn requirement(&self) -> &ThresholdApprovalRequirement {
        &self.requirement
    }

    #[must_use]
    pub fn subject(&self) -> &PublicKey {
        &self.subject
    }

    #[must_use]
    pub fn governed_intent_hash(&self) -> &str {
        &self.governed_intent_hash
    }

    #[must_use]
    pub fn authorization_capability_hash(&self) -> &str {
        &self.authorization_capability_hash
    }

    #[must_use]
    pub fn authorizing_capability_expires_at(&self) -> u64 {
        self.authorizing_capability_expires_at
    }

    #[must_use]
    pub fn governed_operation_expires_at(&self) -> u64 {
        self.governed_operation_expires_at
    }

    #[must_use]
    pub fn submitter(&self) -> Option<&PublicKey> {
        self.submitter.as_ref()
    }

    #[must_use]
    pub fn separation_of_duties(&self) -> bool {
        self.separation_of_duties
    }
}

/// Validated immutable registration material for one threshold proposal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ThresholdApprovalProposalRegistration {
    proposal: ThresholdApprovalProposal,
    server_id: String,
    tool_name: String,
    requirement: ThresholdApprovalRequirement,
    // Rebuild the index from the complete requirement. Resolve the policy
    // authority independently at creation and every reload.
    #[serde(skip)]
    eligible_approvers: BTreeMap<String, PublicKey>,
    #[serde(skip)]
    policy_authority: PublicKey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    submitter_fingerprint: Option<String>,
    separation_of_duties: bool,
}

impl ThresholdApprovalProposalRegistration {
    pub fn new(
        proposal: ThresholdApprovalProposal,
        context: &ThresholdApprovalProposalCreationContext,
        expected_policy_authority: &KeyId,
        keys: &dyn RoleKeyResolver,
        now: u64,
    ) -> Result<Self, ApprovalStoreError> {
        let registration = Self {
            proposal,
            server_id: context.matched_request.server_id().to_string(),
            tool_name: context.matched_request.tool_name().to_string(),
            eligible_approvers: threshold_eligible_map(&context.requirement)?,
            requirement: context.requirement.clone(),
            policy_authority: Self::resolve_policy(expected_policy_authority, keys, false)?,
            submitter_fingerprint: context.submitter.as_ref().map(|key| key.id().to_hex()),
            separation_of_duties: context.separation_of_duties,
        };
        registration.validate_registered_context(context, false)?;
        registration.validate_creation_time(now)?;
        Ok(registration)
    }

    /// Authenticate a stored registration before restoring replay state.
    /// The original requirement must be retained in full, including its
    /// directory version and timeout. The operator supplies the Capability
    /// pin independently of the registration and the signed proposal.
    pub fn from_persisted_parts(
        proposal: ThresholdApprovalProposal,
        route: &ThresholdApprovalRequest,
        requirement: &ThresholdApprovalRequirement,
        (submitter_fingerprint, separation_of_duties): (Option<String>, bool),
        context: &ThresholdApprovalProposalCreationContext,
        expected_policy_authority: &KeyId,
        keys: &dyn RoleKeyResolver,
    ) -> Result<Self, ApprovalStoreError> {
        if requirement.eligible_approvers.len() > MAX_THRESHOLD_APPROVAL_TOKENS {
            return Err(ApprovalStoreError::Serialization(
                "threshold approval eligible set exceeds the protocol ceiling".into(),
            ));
        }
        requirement
            .validate()
            .map_err(ApprovalStoreError::Serialization)?;
        let registration = Self {
            proposal,
            server_id: route.server_id().to_owned(),
            tool_name: route.tool_name().to_owned(),
            eligible_approvers: threshold_eligible_map(requirement)?,
            requirement: requirement.clone(),
            policy_authority: Self::resolve_policy(expected_policy_authority, keys, true)?,
            submitter_fingerprint,
            separation_of_duties,
        };
        registration.validate_registered_context(context, true)?;
        if route != context.matched_request() {
            return Err(ApprovalStoreError::Conflict(
                "threshold proposal route does not match authenticated context".into(),
            ));
        }
        Ok(registration)
    }

    fn resolve_policy(
        expected: &KeyId,
        keys: &dyn RoleKeyResolver,
        persisted: bool,
    ) -> Result<PublicKey, ApprovalStoreError> {
        keys.resolve(AuthorityRole::Capability, expected)
            .filter(|pin| pin.id() == *expected)
            .ok_or_else(|| {
                collector_validation_error(
                    persisted,
                    "threshold proposal signer is not a trusted policy authority".into(),
                )
            })
    }

    fn policy_keys(&self, persisted: bool) -> Result<DisjointRoleKeys, ApprovalStoreError> {
        DisjointRoleKeys::from_pins([(AuthorityRole::Capability, self.policy_authority.clone())])
            .map_err(|error| collector_validation_error(persisted, error.to_string()))
    }

    fn validate(&self, persisted: bool) -> Result<(), ApprovalStoreError> {
        let invalid = |message: String| collector_validation_error(persisted, message);
        let proposal_bytes = canonical_json_bytes(&self.proposal).map_err(|error| {
            invalid(format!(
                "threshold proposal canonicalization failed: {error}"
            ))
        })?;
        if proposal_bytes.len() > MAX_THRESHOLD_COLLECTOR_ARTIFACT_BYTES {
            return Err(invalid(
                "threshold proposal exceeds the collector storage limit".to_string(),
            ));
        }
        if !self
            .proposal
            .verify_signature(&self.policy_authority.id(), &self.policy_keys(persisted)?)
            .map_err(|error| invalid(format!("threshold proposal signature failed: {error}")))?
        {
            return Err(invalid(
                "threshold proposal signature did not verify".to_string(),
            ));
        }
        let eligible_bytes = canonical_json_bytes(&self.requirement).map_err(|error| {
            invalid(format!(
                "threshold eligible approvers canonicalization failed: {error}"
            ))
        })?;
        if eligible_bytes.len() > MAX_THRESHOLD_COLLECTOR_ARTIFACT_BYTES {
            return Err(invalid(
                "threshold eligible approvers exceed the collector storage limit".to_string(),
            ));
        }
        let body = self.proposal.body();
        validate_collector_identifier(&self.server_id, "server_id", persisted)?;
        validate_collector_identifier(&self.tool_name, "tool_name", persisted)?;
        let requirement = &self.requirement;
        requirement.validate().map_err(invalid)?;
        if requirement
            .eligible_approvers
            .iter()
            .any(|approver| approver.public_key.id() == self.policy_authority.id())
        {
            return Err(invalid("threshold policy and approver keys overlap".into()));
        }
        if self.eligible_approvers.len() != requirement.eligible_approvers.len()
            || requirement.eligible_approvers.iter().any(|approver| {
                self.eligible_approvers
                    .get(&approver.identifier)
                    .is_none_or(|key| {
                        key.id() != approver.public_key.id()
                            || key.as_bytes() != approver.public_key.as_bytes()
                    })
            })
            || requirement.policy_hash() != body.policy_hash()
            || requirement.required() != body.required()
            || requirement.eligible_set_digest() != body.eligible_set_digest()
        {
            return Err(invalid(
                "threshold proposal eligible-set digest does not match its approvers".to_string(),
            ));
        }
        if self.separation_of_duties && self.submitter_fingerprint.is_none() {
            return Err(invalid(
                "separation of duties requires a submitter fingerprint".to_string(),
            ));
        }
        if let Some(fingerprint) = self.submitter_fingerprint.as_deref() {
            // This is the submitter's `KeyId` hex, the same form as each
            // vote's approver fingerprint. Current authority validation
            // compares it with the authenticated typed submitter.
            validate_reservation_digest(fingerprint, "submitter_fingerprint")
                .map_err(|error| invalid(error.to_string()))?;
        }
        Ok(())
    }

    pub fn validate_current_authority(
        &self,
        current_policy_hash: &str,
        expected_policy_authority: &KeyId,
        keys: &dyn RoleKeyResolver,
    ) -> Result<(), ApprovalStoreError> {
        self.validate_policy_pin(expected_policy_authority, keys)?;
        self.validate(false)?;
        validate_reservation_digest(current_policy_hash, "current_policy_hash")?;
        if self.proposal.body().policy_hash() != current_policy_hash {
            return Err(ApprovalStoreError::Conflict(
                "threshold proposal carries a stale policy hash".to_string(),
            ));
        }
        Ok(())
    }

    fn validate_policy_pin(
        &self,
        expected_policy_authority: &KeyId,
        keys: &dyn RoleKeyResolver,
    ) -> Result<(), ApprovalStoreError> {
        let current = Self::resolve_policy(expected_policy_authority, keys, false)?;
        if current.id() != self.policy_authority.id()
            || current.as_bytes() != self.policy_authority.as_bytes()
        {
            return Err(ApprovalStoreError::Invalid(
                "threshold proposal signer is not a trusted policy authority".into(),
            ));
        }
        Ok(())
    }

    pub fn validate_for_creation(
        &self,
        context: &ThresholdApprovalProposalCreationContext,
        expected_policy_authority: &KeyId,
        keys: &dyn RoleKeyResolver,
        now: u64,
    ) -> Result<(), ApprovalStoreError> {
        self.validate_current_context(context, expected_policy_authority, keys)?;
        self.validate_creation_time(now)
    }

    fn validate_creation_time(&self, now: u64) -> Result<(), ApprovalStoreError> {
        let body = self.proposal.body();
        if now < body.proposal_created_at() {
            return Err(ApprovalStoreError::Invalid(
                "threshold proposal is not yet valid".to_string(),
            ));
        }
        if now >= body.proposal_deadline {
            return Err(ApprovalStoreError::AlreadyResolved(
                "threshold proposal has expired".to_string(),
            ));
        }
        Ok(())
    }

    pub fn validate_current_context(
        &self,
        context: &ThresholdApprovalProposalCreationContext,
        expected_policy_authority: &KeyId,
        keys: &dyn RoleKeyResolver,
    ) -> Result<(), ApprovalStoreError> {
        self.validate_policy_pin(expected_policy_authority, keys)?;
        self.validate_registered_context(context, false)
    }

    fn validate_registered_context(
        &self,
        context: &ThresholdApprovalProposalCreationContext,
        persisted: bool,
    ) -> Result<(), ApprovalStoreError> {
        self.validate(persisted)?;
        let requirement = context.requirement();
        if self.proposal.body().policy_hash() != requirement.policy_hash() {
            return Err(ApprovalStoreError::Conflict(
                "threshold proposal carries a stale policy hash".to_string(),
            ));
        }
        let body = self.proposal.body();
        if body.request_id() != context.matched_request.request_id()
            || self.server_id != context.matched_request.server_id()
            || self.tool_name != context.matched_request.tool_name()
        {
            return Err(ApprovalStoreError::Conflict(
                "threshold proposal does not match the authenticated request route".to_string(),
            ));
        }
        if &self.requirement != requirement
            || self.eligible_approvers != threshold_eligible_map(requirement)?
        {
            return Err(ApprovalStoreError::Conflict(
                "threshold proposal does not match the current approval requirement".to_string(),
            ));
        }
        if self.separation_of_duties != context.separation_of_duties {
            return Err(ApprovalStoreError::Conflict(
                "threshold proposal separation-of-duties policy changed".to_string(),
            ));
        }
        let current_submitter = context.submitter.as_ref().map(|key| key.id().to_hex());
        if self.submitter_fingerprint != current_submitter {
            return Err(ApprovalStoreError::Conflict(
                "threshold proposal authenticated submitter changed".to_string(),
            ));
        }
        if *body.subject() != context.subject.id()
            || body.governed_intent_hash() != context.governed_intent_hash
            || body.authorization_capability_hash() != context.authorization_capability_hash
        {
            return Err(ApprovalStoreError::Conflict(
                "threshold proposal does not match the authenticated request bindings".to_string(),
            ));
        }
        let exact_deadline = body
            .proposal_created_at()
            .checked_add(requirement.timeout_seconds)
            .ok_or_else(|| {
                ApprovalStoreError::Invalid(
                    "threshold proposal deadline arithmetic overflowed".to_string(),
                )
            })?
            .min(context.authorizing_capability_expires_at)
            .min(context.governed_operation_expires_at);
        if body.proposal_deadline != exact_deadline {
            return Err(ApprovalStoreError::Conflict(
                "threshold proposal deadline does not match authenticated authority bounds"
                    .to_string(),
            ));
        }
        Ok(())
    }

    #[must_use]
    pub fn proposal(&self) -> &ThresholdApprovalProposal {
        &self.proposal
    }

    #[must_use]
    pub fn requirement(&self) -> &ThresholdApprovalRequirement {
        &self.requirement
    }

    #[must_use]
    pub fn eligible_approvers(&self) -> &BTreeMap<String, PublicKey> {
        &self.eligible_approvers
    }

    #[must_use]
    pub fn server_id(&self) -> &str {
        &self.server_id
    }

    #[must_use]
    pub fn tool_name(&self) -> &str {
        &self.tool_name
    }

    #[must_use]
    pub fn submitter_fingerprint(&self) -> Option<&str> {
        self.submitter_fingerprint.as_deref()
    }

    #[must_use]
    pub fn separation_of_duties(&self) -> bool {
        self.separation_of_duties
    }
}

/// One original signed approval token and its durable collector metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThresholdApprovalVoteRecord {
    token: GovernedApprovalToken,
    token_digest: String,
    approver_fingerprint: String,
    received_at: u64,
}

impl ThresholdApprovalVoteRecord {
    pub fn validate_new(
        registration: &ThresholdApprovalProposalRegistration,
        token: GovernedApprovalToken,
        received_at: u64,
        persisted: bool,
    ) -> Result<Self, ApprovalStoreError> {
        let invalid = |message: String| collector_validation_error(persisted, message);
        let body = registration.proposal.body();
        if received_at < body.proposal_created_at() || received_at >= body.proposal_deadline {
            return Err(invalid(
                "threshold vote was received outside the proposal window".to_string(),
            ));
        }
        let proposal_hash = registration
            .proposal
            .proposal_hash()
            .map_err(|error| invalid(format!("threshold proposal hash failed: {error}")))?;
        if token.threshold_proposal_hash.as_deref() != Some(proposal_hash.as_str()) {
            return Err(invalid(
                "approval token proposal binding does not match".to_string(),
            ));
        }
        if token.request_id != body.request_id() {
            return Err(invalid(
                "approval token request binding does not match".to_string(),
            ));
        }
        if token.governed_intent_hash != body.governed_intent_hash() {
            return Err(invalid(
                "approval token intent binding does not match".to_string(),
            ));
        }
        if &token.subject != body.subject() {
            return Err(invalid(
                "approval token subject binding does not match".to_string(),
            ));
        }
        if token.decision != GovernedApprovalDecision::Approved {
            return Err(invalid(
                "threshold collector accepts only approved tokens".to_string(),
            ));
        }
        validate_collector_identifier(&token.id, "approval_token_id", persisted)?;
        if token.id.chars().any(char::is_control) {
            return Err(invalid(
                "approval_token_id contains a control character".into(),
            ));
        }
        if token.issued_at < body.proposal_created_at()
            || token.issued_at >= body.proposal_deadline
            || received_at < token.issued_at
        {
            return Err(invalid(
                "approval token issuance is outside the proposal window".to_string(),
            ));
        }
        if token.expires_at <= token.issued_at
            || token.expires_at > body.proposal_deadline
            || received_at >= token.expires_at
        {
            return Err(invalid(
                "approval token expiry is outside the proposal window".to_string(),
            ));
        }
        let approver_fingerprint = token.approver.to_hex();
        let eligible = registration
            .requirement
            .eligible_approvers
            .iter()
            .map(|entry| &entry.public_key)
            .find(|key| key.id() == token.approver)
            .ok_or_else(|| invalid("approval token signer is not policy-eligible".to_string()))?;
        let keys = DisjointRoleKeys::from_pins([(AuthorityRole::Subject, eligible.clone())])
            .map_err(|error| invalid(error.to_string()))?;
        if !token
            .verify_signature(&eligible.id(), &keys)
            .map_err(|error| invalid(format!("approval token signature failed: {error}")))?
        {
            return Err(invalid(
                "approval token signature did not verify".to_string(),
            ));
        }
        if registration.separation_of_duties
            && registration.submitter_fingerprint.as_deref() == Some(approver_fingerprint.as_str())
        {
            return Err(invalid(
                "proposal submitter cannot approve when separation of duties is required"
                    .to_string(),
            ));
        }
        let canonical = canonical_json_bytes(&token)
            .map_err(|error| invalid(format!("approval token canonicalization failed: {error}")))?;
        if canonical.len() > MAX_THRESHOLD_COLLECTOR_ARTIFACT_BYTES {
            return Err(invalid(
                "approval token exceeds the collector storage limit".to_string(),
            ));
        }
        let token_digest = token
            .artifact_digest()
            .map_err(|error| invalid(format!("approval token digest failed: {error}")))?;
        Ok(Self {
            token,
            token_digest,
            approver_fingerprint,
            received_at,
        })
    }

    pub fn from_persisted_parts(
        registration: &ThresholdApprovalProposalRegistration,
        token: GovernedApprovalToken,
        token_digest: String,
        approver_fingerprint: String,
        received_at: u64,
    ) -> Result<Self, ApprovalStoreError> {
        let validated = Self::validate_new(registration, token, received_at, true)?;
        if validated.token_digest != token_digest
            || validated.approver_fingerprint != approver_fingerprint
        {
            return Err(ApprovalStoreError::Serialization(
                "persisted threshold vote metadata does not match its signed token".to_string(),
            ));
        }
        Ok(validated)
    }

    #[must_use]
    pub fn token(&self) -> &GovernedApprovalToken {
        &self.token
    }

    #[must_use]
    pub fn token_digest(&self) -> &str {
        &self.token_digest
    }

    #[must_use]
    pub fn approver_fingerprint(&self) -> &str {
        &self.approver_fingerprint
    }

    #[must_use]
    pub fn received_at(&self) -> u64 {
        self.received_at
    }
}

/// Pure validated projection of a threshold approval set and its history.
/// This type is not a persistence owner or proof of current authorization.
/// Use `ThresholdApprovalCollector` for collection and current-context checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThresholdApprovalProposalRecord {
    registration: ThresholdApprovalProposalRegistration,
    status: ThresholdApprovalCollectorStatus,
    votes: Vec<ThresholdApprovalVoteRecord>,
    satisfied_at: Option<u64>,
    delivered_at: Option<u64>,
}

impl ThresholdApprovalProposalRecord {
    pub fn from_persisted_parts(
        registration: ThresholdApprovalProposalRegistration,
        status: ThresholdApprovalCollectorStatus,
        votes: Vec<ThresholdApprovalVoteRecord>,
        satisfied_at: Option<u64>,
        delivered_at: Option<u64>,
    ) -> Result<Self, ApprovalStoreError> {
        registration.validate(true)?;
        let record = Self {
            registration,
            status,
            votes,
            satisfied_at,
            delivered_at,
        };
        record.validate_persisted_state()?;
        Ok(record)
    }

    fn validate_persisted_state(&self) -> Result<(), ApprovalStoreError> {
        if self.votes.len() > MAX_THRESHOLD_APPROVAL_TOKENS {
            return Err(ApprovalStoreError::Serialization(
                "persisted threshold vote count exceeds the protocol ceiling".to_string(),
            ));
        }
        let mut token_ids = HashSet::new();
        let mut token_digests = HashSet::new();
        let mut approvers = HashSet::new();
        for vote in &self.votes {
            let validated = ThresholdApprovalVoteRecord::from_persisted_parts(
                &self.registration,
                vote.token.clone(),
                vote.token_digest.clone(),
                vote.approver_fingerprint.clone(),
                vote.received_at,
            )?;
            if !token_ids.insert(validated.token.id.clone())
                || !token_digests.insert(validated.token_digest)
                || !approvers.insert(validated.approver_fingerprint)
            {
                return Err(ApprovalStoreError::Serialization(
                    "persisted threshold votes contain duplicate identities".to_string(),
                ));
            }
        }
        let required =
            usize::try_from(self.registration.proposal.body().required()).map_err(|_| {
                ApprovalStoreError::Serialization(
                    "persisted threshold requirement does not fit this platform".to_string(),
                )
            })?;
        let threshold_met = self.votes.len() >= required;
        match self.status {
            ThresholdApprovalCollectorStatus::Collecting => {
                if threshold_met || self.satisfied_at.is_some() || self.delivered_at.is_some() {
                    return Err(ApprovalStoreError::Serialization(
                        "collecting threshold proposal has terminal state metadata".to_string(),
                    ));
                }
            }
            ThresholdApprovalCollectorStatus::Satisfied => {
                if !threshold_met || self.satisfied_at.is_none() || self.delivered_at.is_some() {
                    return Err(ApprovalStoreError::Serialization(
                        "satisfied threshold proposal has inconsistent state metadata".to_string(),
                    ));
                }
            }
            ThresholdApprovalCollectorStatus::Delivered => {
                if !threshold_met || self.satisfied_at.is_none() || self.delivered_at.is_none() {
                    return Err(ApprovalStoreError::Serialization(
                        "delivered threshold proposal has inconsistent state metadata".to_string(),
                    ));
                }
            }
            ThresholdApprovalCollectorStatus::Expired => {
                if self.delivered_at.is_some() || threshold_met != self.satisfied_at.is_some() {
                    return Err(ApprovalStoreError::Serialization(
                        "expired threshold proposal has inconsistent state metadata".to_string(),
                    ));
                }
            }
        }
        if threshold_met {
            // Authenticate the retained quorum even for historical expiry.
            // A partial collection has already had each vote checked above.
            self.verified_approvals()?;
        }
        // All votes above have valid signatures and distinct signers. A stored
        // satisfaction time must also be causally supported by a received quorum,
        // not merely fall inside the proposal's signed validity window. Later
        // surplus votes do not move the time at which the quorum was first met.
        let has_quorum_at = |at: u64| {
            self.votes
                .iter()
                .filter(|vote| vote.received_at <= at && vote.token.is_valid_at(at))
                .count()
                >= required
        };
        if self.satisfied_at.is_some_and(|at| !has_quorum_at(at)) {
            return Err(ApprovalStoreError::Serialization(
                "persisted threshold satisfaction precedes receipt of a quorum".to_string(),
            ));
        }
        let created_at = self.registration.proposal.body().proposal_created_at();
        let deadline = self.registration.proposal.body().proposal_deadline;
        if self
            .satisfied_at
            .is_some_and(|timestamp| timestamp < created_at || timestamp >= deadline)
            || self.delivered_at.is_some_and(|timestamp| {
                timestamp < self.satisfied_at.unwrap_or(created_at) || timestamp >= deadline
            })
        {
            return Err(ApprovalStoreError::Serialization(
                "threshold proposal transition timestamp is outside its signed window".to_string(),
            ));
        }
        // Delivery closes collection. A later vote can replace a lapsed
        // vote in the quorum only if it had arrived by the delivery time.
        if let Some(delivered_at) = self.delivered_at {
            if self
                .votes
                .iter()
                .any(|vote| vote.received_at > delivered_at)
            {
                return Err(ApprovalStoreError::Serialization(
                    "persisted threshold vote was received after delivery".to_string(),
                ));
            }
            if !has_quorum_at(delivered_at) {
                return Err(ApprovalStoreError::Serialization(
                    "persisted threshold delivery lacks a valid quorum".to_string(),
                ));
            }
        }
        Ok(())
    }

    pub fn validate_current_bindings(
        &self,
        current_context: &ThresholdApprovalProposalCreationContext,
        expected_policy_authority: &KeyId,
        keys: &dyn RoleKeyResolver,
    ) -> Result<(), ApprovalStoreError> {
        self.registration
            .validate_current_context(current_context, expected_policy_authority, keys)
    }

    pub fn existing_vote_for(
        &self,
        token: &GovernedApprovalToken,
    ) -> Result<Option<&ThresholdApprovalVoteRecord>, ApprovalStoreError> {
        self.registration.validate(true)?;
        let digest = token
            .artifact_digest()
            .map_err(|error| ApprovalStoreError::Invalid(error.to_string()))?;
        let fingerprint = token.approver.to_hex();

        for vote in &self.votes {
            if vote.token.id == token.id
                || vote.token_digest == digest
                || vote.approver_fingerprint == fingerprint
            {
                if vote.token.body() == token.body()
                    && vote.token_digest == digest
                    && vote.approver_fingerprint == fingerprint
                {
                    // A second signing may acknowledge the retained vote, but
                    // its signature must verify at the original receipt time.
                    // No retry replaces evidence or extends the vote's life.
                    ThresholdApprovalVoteRecord::validate_new(
                        &self.registration,
                        token.clone(),
                        vote.received_at,
                        false,
                    )?;
                    return Ok(Some(vote));
                }
                return Err(ApprovalStoreError::Replay(
                    "threshold vote reuses a token ID, digest, or approver".to_string(),
                ));
            }
        }
        Ok(None)
    }

    #[must_use]
    pub fn registration(&self) -> &ThresholdApprovalProposalRegistration {
        &self.registration
    }

    #[must_use]
    pub fn proposal(&self) -> &ThresholdApprovalProposal {
        self.registration.proposal()
    }

    #[must_use]
    pub fn status(&self) -> ThresholdApprovalCollectorStatus {
        self.status
    }

    #[must_use]
    pub fn votes(&self) -> &[ThresholdApprovalVoteRecord] {
        &self.votes
    }

    #[must_use]
    pub fn approval_tokens(&self) -> Vec<GovernedApprovalToken> {
        self.votes.iter().map(|vote| vote.token.clone()).collect()
    }

    #[must_use]
    pub fn satisfied_at(&self) -> Option<u64> {
        self.satisfied_at
    }

    #[must_use]
    pub fn delivered_at(&self) -> Option<u64> {
        self.delivered_at
    }

    fn verified_approvals(&self) -> Result<VerifiedApprovals, ApprovalStoreError> {
        let registration = &self.registration;
        verify_approvals(
            &self.approval_tokens(),
            registration.proposal(),
            registration.requirement(),
            &registration.policy_authority.id(),
            &registration.policy_keys(true)?,
        )
        .map_err(|error| {
            ApprovalStoreError::Serialization(format!(
                "threshold collector approval verification failed: {error}"
            ))
        })
    }

    /// Reverify the original signed set for replay identity only. A new
    /// admission must still check the current policy and live validity.
    pub fn reservation_input(&self) -> Result<ApprovalSetReservationInput, ApprovalStoreError> {
        if !matches!(
            self.status,
            ThresholdApprovalCollectorStatus::Satisfied
                | ThresholdApprovalCollectorStatus::Delivered
        ) {
            return Err(ApprovalStoreError::Conflict(
                "threshold proposal is not ready for replay reservation".to_string(),
            ));
        }
        let verified = self.verified_approvals()?;
        let body = ApprovalSetBody::new(&verified, self.proposal()).map_err(|error| {
            ApprovalStoreError::Invalid(format!(
                "threshold collector set projection failed: {error}"
            ))
        })?;
        ApprovalSetReservationInput::new(
            body.approval_set_hash().map_err(|error| {
                ApprovalStoreError::Invalid(format!("threshold collector set hash failed: {error}"))
            })?,
            verified
                .approvals()
                .iter()
                .map(|vote| {
                    ApprovalReservationMember::new(
                        vote.token().id.clone(),
                        vote.token_digest().to_owned(),
                    )
                })
                .collect::<Result<Vec<_>, _>>()?,
            body.proposal_deadline(),
        )
    }
}

fn validate_collector_identifier(
    value: &str,
    label: &'static str,
    persisted: bool,
) -> Result<(), ApprovalStoreError> {
    validate_collector_text(value, label, MAX_RESERVATION_IDENTIFIER_BYTES, persisted)
}

fn validate_collector_text(
    value: &str,
    label: &'static str,
    max_bytes: usize,
    persisted: bool,
) -> Result<(), ApprovalStoreError> {
    if value.is_empty()
        || value.len() > max_bytes
        || value.trim() != value
        || value.bytes().any(|byte| byte == 0)
    {
        return Err(collector_validation_error(
            persisted,
            format!("{label} is empty, oversized, or not normalized"),
        ));
    }
    Ok(())
}

fn collector_validation_error(persisted: bool, message: String) -> ApprovalStoreError {
    if persisted {
        ApprovalStoreError::Serialization(message)
    } else {
        ApprovalStoreError::Invalid(message)
    }
}

#[cfg(test)]
mod delivery_tests {
    use super::*;
    use chio_core::capability::governance::{
        GovernedApprovalTokenBody, ThresholdApprovalProposalBody,
        THRESHOLD_APPROVAL_PROPOSAL_SCHEMA,
    };
    use chio_core::capability::threshold_approval::ThresholdApproverIdentity;
    use chio_core::crypto::{Keypair, RoleSigner};
    use std::sync::Arc;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    #[test]
    fn delivered_record_requires_a_received_live_quorum_at_delivery() -> TestResult {
        let policy = Keypair::generate();
        let policy_id = policy.public_key().id();
        let keys = DisjointRoleKeys::from_pins([(AuthorityRole::Capability, policy.public_key())])?;
        let subject = Keypair::generate().public_key();
        let voters = [
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        ];
        let requirement = ThresholdApprovalRequirement::new(
            "a".repeat(64),
            2,
            voters
                .iter()
                .enumerate()
                .map(|(index, voter)| ThresholdApproverIdentity {
                    identifier: format!("approver-{index}"),
                    public_key: voter.public_key(),
                })
                .collect(),
            "v1".into(),
            60,
        )?;
        let context = ThresholdApprovalProposalCreationContext::new(
            ThresholdApprovalProposalCreationParameters {
                matched_request: ThresholdApprovalRequest::new("request", "server", "tool")?,
                requirement: requirement.clone(),
                subject: subject.clone(),
                governed_intent_hash: "b".repeat(64),
                authorization_capability_hash: "c".repeat(64),
                authorizing_capability_expires_at: 70,
                governed_operation_expires_at: 70,
                submitter: None,
                separation_of_duties: false,
            },
        )?;
        let proposal = ThresholdApprovalProposal::sign(
            ThresholdApprovalProposalBody {
                schema: THRESHOLD_APPROVAL_PROPOSAL_SCHEMA.into(),
                proposal_id: "proposal".into(),
                request_id: "request".into(),
                governed_intent_hash: "b".repeat(64),
                subject: subject.id(),
                authorizing_capability_digest: "c".repeat(64),
                policy_hash: requirement.policy_hash,
                threshold: 2,
                eligible_set_digest: requirement.eligible_set_digest,
                proposal_created_at: 10,
                proposal_deadline: 70,
                policy_authority: policy_id,
            },
            &RoleSigner::new(AuthorityRole::Capability, Arc::new(policy)),
        )?;
        let proposal_hash = proposal.proposal_hash()?;
        let registration =
            ThresholdApprovalProposalRegistration::new(proposal, &context, &policy_id, &keys, 10)?;
        let vote =
            |index: usize, received_at, expires_at| -> TestResult<ThresholdApprovalVoteRecord> {
                let token = GovernedApprovalToken::sign(
                    GovernedApprovalTokenBody {
                        id: format!("vote-{index}"),
                        approver: voters[index].public_key().id(),
                        subject: subject.id(),
                        governed_intent_hash: "b".repeat(64),
                        request_id: "request".into(),
                        threshold_proposal_hash: Some(proposal_hash.clone()),
                        issued_at: 11,
                        expires_at,
                        decision: GovernedApprovalDecision::Approved,
                    },
                    &RoleSigner::new(AuthorityRole::Subject, Arc::new(voters[index].clone())),
                )?;
                Ok(ThresholdApprovalVoteRecord::validate_new(
                    &registration,
                    token,
                    received_at,
                    false,
                )?)
            };
        let deliver = |votes: &[ThresholdApprovalVoteRecord], at| {
            ThresholdApprovalProposalRecord::from_persisted_parts(
                registration.clone(),
                ThresholdApprovalCollectorStatus::Delivered,
                votes.to_vec(),
                Some(12),
                Some(at),
            )
        };
        let mut votes = vec![vote(0, 11, 60)?, vote(1, 12, 70)?];
        assert_eq!(deliver(&votes, 59)?.delivered_at(), Some(59));
        for at in [60, 65] {
            assert!(matches!(
                deliver(&votes, at),
                Err(ApprovalStoreError::Serialization(reason))
                    if reason == "persisted threshold delivery lacks a valid quorum"
            ));
        }

        // A third signature is valid from 11, but only received at 61.
        votes.push(vote(2, 61, 65)?);
        for at in [59, 60] {
            assert!(matches!(
                deliver(&votes, at),
                Err(ApprovalStoreError::Serialization(reason))
                    if reason == "persisted threshold vote was received after delivery"
            ));
        }
        let delivered = deliver(&votes, 61)?;
        assert_eq!(delivered.satisfied_at(), Some(12));
        assert_eq!(delivered.votes(), votes.as_slice());
        // The original lapsed vote still authenticates its historical retry.
        assert_eq!(
            delivered.existing_vote_for(vote(0, 11, 60)?.token())?,
            Some(&votes[0])
        );
        assert!(matches!(
            deliver(&votes, 65),
            Err(ApprovalStoreError::Serialization(reason))
                if reason == "persisted threshold delivery lacks a valid quorum"
        ));
        Ok(())
    }
}
