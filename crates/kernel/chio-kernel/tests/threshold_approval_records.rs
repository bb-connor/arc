//! Public API contracts for validated durable approval records, not store wiring.

use std::sync::Arc;

use chio_core::capability::governance::{
    verify_approvals, ApprovalSetBody, GovernedApprovalDecision, GovernedApprovalToken,
    GovernedApprovalTokenBody, ThresholdApprovalProposal, ThresholdApprovalProposalBody,
    THRESHOLD_APPROVAL_PROPOSAL_SCHEMA,
};
use chio_core::capability::threshold_approval::{
    ThresholdApprovalRequest, ThresholdApprovalRequirement, ThresholdApproverIdentity,
};
use chio_core::crypto::{sha256_hex, AuthorityRole, DisjointRoleKeys, KeyId, Keypair, RoleSigner};
use chio_kernel::approval::{
    ApprovalStoreError, ThresholdApprovalCollectorStatus, ThresholdApprovalProposalCreationContext,
    ThresholdApprovalProposalCreationParameters, ThresholdApprovalProposalRecord,
    ThresholdApprovalProposalRegistration, ThresholdApprovalVoteRecord,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[test]
fn creation_context_validates_deserialized_route_and_requirement() -> TestResult {
    let fixture = Fixture::new()?;
    let mut parameters = fixture.parameters.clone();
    parameters.matched_request = serde_json::from_value(serde_json::json!({
        "requestId": "request-1", "serverId": "server\u{0000}", "toolName": "tool",
    }))?;
    assert!(ThresholdApprovalProposalCreationContext::new(parameters).is_err());
    let mut parameters = fixture.parameters;
    parameters.requirement.threshold = 0;
    assert!(ThresholdApprovalProposalCreationContext::new(parameters).is_err());
    Ok(())
}

#[test]
fn registration_preserves_algorithm_aware_submitter_keys() -> TestResult {
    let fixture = Fixture::new()?;
    let mut parameters = fixture.parameters;
    // Exercise a long public key while registration stores its compact fingerprint.
    let submitter = Keypair::generate().public_key();
    assert!(submitter.to_text().len() > 512);
    parameters.submitter = Some(submitter.clone());
    let context = ThresholdApprovalProposalCreationContext::new(parameters)?;
    assert_eq!(context.submitter(), Some(&submitter));
    let registration = ThresholdApprovalProposalRegistration::new(
        fixture.registration.proposal().clone(),
        &context,
        &fixture.policy_id,
        &fixture.keys,
        100,
    )?;
    assert_eq!(
        registration.submitter_fingerprint(),
        Some(submitter.id().to_hex().as_str())
    );
    for malformed in ["\u{0000}".to_string(), "x".repeat(262_145)] {
        assert!(ThresholdApprovalProposalRegistration::from_persisted_parts(
            registration.proposal().clone(),
            context.matched_request(),
            registration.requirement(),
            (Some(malformed), true),
            &context,
            &fixture.policy_id,
            &fixture.keys,
        )
        .is_err());
    }
    Ok(())
}

struct Fixture {
    authority: Keypair,
    policy_id: KeyId,
    keys: DisjointRoleKeys,
    context: ThresholdApprovalProposalCreationContext,
    approvers: [Keypair; 3],
    parameters: ThresholdApprovalProposalCreationParameters,
    registration: ThresholdApprovalProposalRegistration,
}

impl Fixture {
    fn new() -> TestResult<Self> {
        let authority = Keypair::generate();
        let policy_id = authority.public_key().id();
        let keys =
            DisjointRoleKeys::from_pins([(AuthorityRole::Capability, authority.public_key())])?;
        let approvers = [
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        ];
        let requirement = ThresholdApprovalRequirement::new(
            sha256_hex(b"policy"),
            2,
            approvers
                .iter()
                .enumerate()
                .map(|(index, approver)| ThresholdApproverIdentity {
                    identifier: format!("approver-{index}"),
                    public_key: approver.public_key(),
                })
                .collect(),
            "directory-v1".into(),
            100,
        )?;
        let parameters = ThresholdApprovalProposalCreationParameters {
            matched_request: ThresholdApprovalRequest::new("request-1", "server", "tool")?,
            requirement: requirement.clone(),
            subject: Keypair::generate().public_key(),
            governed_intent_hash: sha256_hex(b"intent"),
            authorization_capability_hash: sha256_hex(b"capability"),
            authorizing_capability_expires_at: 190,
            governed_operation_expires_at: 180,
            submitter: Some(Keypair::generate().public_key()),
            separation_of_duties: true,
        };
        let context = ThresholdApprovalProposalCreationContext::new(parameters.clone())?;
        let proposal = ThresholdApprovalProposal::sign(
            ThresholdApprovalProposalBody {
                schema: THRESHOLD_APPROVAL_PROPOSAL_SCHEMA.into(),
                proposal_id: "proposal-1".into(),
                request_id: parameters.matched_request.request_id().into(),
                governed_intent_hash: parameters.governed_intent_hash.clone(),
                subject: parameters.subject.id(),
                authorizing_capability_digest: parameters.authorization_capability_hash.clone(),
                policy_hash: requirement.policy_hash.clone(),
                threshold: requirement.threshold,
                eligible_set_digest: requirement.eligible_set_digest.clone(),
                proposal_created_at: 100,
                proposal_deadline: 180,
                policy_authority: policy_id,
            },
            &RoleSigner::new(AuthorityRole::Capability, Arc::new(authority.clone())),
        )?;
        let registration =
            ThresholdApprovalProposalRegistration::new(proposal, &context, &policy_id, &keys, 100)?;
        Ok(Self {
            authority,
            policy_id,
            keys,
            context,
            approvers,
            parameters,
            registration,
        })
    }

    fn token(&self, index: usize, id: &str) -> TestResult<GovernedApprovalToken> {
        Ok(GovernedApprovalToken::sign(
            GovernedApprovalTokenBody {
                id: id.into(),
                approver: self.approvers[index].public_key().id(),
                subject: self.parameters.subject.id(),
                governed_intent_hash: self.parameters.governed_intent_hash.clone(),
                request_id: self.parameters.matched_request.request_id().into(),
                threshold_proposal_hash: Some(self.registration.proposal().proposal_hash()?),
                issued_at: 110,
                expires_at: 180,
                decision: GovernedApprovalDecision::Approved,
            },
            &RoleSigner::new(
                AuthorityRole::Subject,
                Arc::new(self.approvers[index].clone()),
            ),
        )?)
    }

    fn votes(&self) -> TestResult<Vec<ThresholdApprovalVoteRecord>> {
        [0, 1]
            .into_iter()
            .map(|index| {
                Ok(ThresholdApprovalVoteRecord::validate_new(
                    &self.registration,
                    self.token(index, &format!("vote-{index}"))?,
                    110 + index as u64,
                    false,
                )?)
            })
            .collect()
    }
}

// Only the retained registration crosses the test storage boundary. The
// authenticated creation context and policy pin must be supplied separately.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredRegistration {
    proposal: ThresholdApprovalProposal,
    server_id: String,
    tool_name: String,
    requirement: ThresholdApprovalRequirement,
    submitter_fingerprint: Option<String>,
    separation_of_duties: bool,
}

impl StoredRegistration {
    fn read(registration: &ThresholdApprovalProposalRegistration) -> TestResult<Self> {
        Ok(serde_json::from_slice(&serde_json::to_vec(registration)?)?)
    }

    fn restore(
        &self,
        context: &ThresholdApprovalProposalCreationContext,
        policy_id: &KeyId,
        keys: &DisjointRoleKeys,
    ) -> Result<ThresholdApprovalProposalRegistration, ApprovalStoreError> {
        let route = ThresholdApprovalRequest::new(
            context.matched_request().request_id(),
            &self.server_id,
            &self.tool_name,
        )
        .map_err(ApprovalStoreError::Serialization)?;
        ThresholdApprovalProposalRegistration::from_persisted_parts(
            self.proposal.clone(),
            &route,
            &self.requirement,
            (
                self.submitter_fingerprint.clone(),
                self.separation_of_duties,
            ),
            context,
            policy_id,
            keys,
        )
    }
}

#[test]
fn reload_requires_the_original_directory_timeout_and_authenticated_submitter() -> TestResult {
    let fixture = Fixture::new()?;
    let stored = StoredRegistration::read(&fixture.registration)?;
    let restored = stored.restore(&fixture.context, &fixture.policy_id, &fixture.keys)?;
    assert_eq!(restored, fixture.registration);
    assert_eq!(restored.requirement(), fixture.context.requirement());
    assert_eq!(restored.eligible_approvers().len(), 3);
    assert_eq!(restored.requirement().timeout_seconds, 100);
    assert_eq!(restored.proposal().body().proposal_deadline, 180);
    let mut changed = StoredRegistration::read(&fixture.registration)?;
    changed.requirement.eligible_approvers[0].public_key = Keypair::generate().public_key();
    assert_eq!(
        changed.requirement.eligible_set_digest(),
        stored.requirement.eligible_set_digest()
    );
    assert!(matches!(
        changed.restore(&fixture.context, &fixture.policy_id, &fixture.keys),
        Err(ApprovalStoreError::Serialization(_))
    ));
    // The operation already clips this deadline. A longer timeout and a
    // different directory version cannot be detected by the deadline alone.
    for field in ["directory", "timeout", "submitter"] {
        let mut changed = StoredRegistration::read(&fixture.registration)?;
        match field {
            "directory" => changed.requirement.directory_version = "directory-v2".into(),
            "timeout" => changed.requirement.timeout_seconds += 1,
            "submitter" => {
                changed.submitter_fingerprint = Some(Keypair::generate().public_key().id().to_hex())
            }
            _ => unreachable!(),
        }
        changed.requirement.validate()?;
        assert_eq!(
            changed.requirement.eligible_set_digest(),
            stored.requirement.eligible_set_digest()
        );
        assert!(
            matches!(
                changed.restore(&fixture.context, &fixture.policy_id, &fixture.keys),
                Err(ApprovalStoreError::Conflict(_))
            ),
            "{field}"
        );
    }
    Ok(())
}

#[test]
fn reload_reverifies_the_exact_capability_policy_and_signed_proposal() -> TestResult {
    let fixture = Fixture::new()?;
    let mut stored = StoredRegistration::read(&fixture.registration)?;
    let policy_key = fixture.authority.public_key();
    let other = Keypair::generate().public_key();
    let other_id = other.id();
    let both = DisjointRoleKeys::from_pins([
        (AuthorityRole::Capability, policy_key.clone()),
        (AuthorityRole::Capability, other),
    ])?;
    let wrong_role = DisjointRoleKeys::from_pins([(AuthorityRole::Subject, policy_key)])?;
    stored.restore(&fixture.context, &fixture.policy_id, &both)?;
    assert!(stored.restore(&fixture.context, &other_id, &both).is_err());
    assert!(stored
        .restore(&fixture.context, &fixture.policy_id, &wrong_role)
        .is_err());

    // Preserve every signed field and replace only the signature with a
    // genuine signature over a different proposal by the same authority.
    let original_hash = stored.proposal.proposal_hash()?;
    let mut other_body = stored.proposal.body().clone();
    other_body.proposal_id = "different-proposal".into();
    stored.proposal.signature = ThresholdApprovalProposal::sign(
        other_body,
        &RoleSigner::new(
            AuthorityRole::Capability,
            Arc::new(fixture.authority.clone()),
        ),
    )?
    .signature;
    assert_eq!(stored.proposal.proposal_hash()?, original_hash);
    assert!(matches!(
        stored.restore(&fixture.context, &fixture.policy_id, &fixture.keys),
        Err(ApprovalStoreError::Serialization(_))
    ));
    Ok(())
}

#[test]
fn validated_records_preserve_canonical_artifacts_and_reservation_identity() -> TestResult {
    let fixture = Fixture::new()?;
    let record = ThresholdApprovalProposalRecord::from_persisted_parts(
        fixture.registration.clone(),
        ThresholdApprovalCollectorStatus::Delivered,
        fixture.votes()?,
        Some(111),
        Some(112),
    )?;
    record.validate_current_bindings(&fixture.context, &fixture.policy_id, &fixture.keys)?;
    let reservation = record.reservation_input()?;
    let verified = verify_approvals(
        &record.approval_tokens(),
        record.proposal(),
        fixture.context.requirement(),
        &fixture.policy_id,
        &fixture.keys,
    )?;
    let body = ApprovalSetBody::new(&verified, record.proposal())?;
    assert_eq!(reservation.approval_set_hash(), body.approval_set_hash()?);
    assert_eq!(reservation.proposal_deadline(), body.proposal_deadline());
    let mut reversed = record.votes().to_vec();
    reversed.reverse();
    let restored = ThresholdApprovalProposalRecord::from_persisted_parts(
        StoredRegistration::read(&fixture.registration)?.restore(
            &fixture.context,
            &fixture.policy_id,
            &fixture.keys,
        )?,
        ThresholdApprovalCollectorStatus::Delivered,
        reversed,
        Some(111),
        Some(112),
    )?;
    restored.validate_current_bindings(&fixture.context, &fixture.policy_id, &fixture.keys)?;
    assert_eq!(restored.reservation_input()?, reservation);
    assert_eq!(
        record.proposal().proposal_hash()?,
        restored.proposal().proposal_hash()?
    );
    Ok(())
}

#[test]
fn proposal_registration_rejects_changed_route_capability_and_deadline() -> TestResult {
    let fixture = Fixture::new()?;
    for field in ["route", "capability", "deadline", "subject", "submitter"] {
        let mut parameters = fixture.parameters.clone();
        match field {
            "route" => {
                parameters.matched_request =
                    ThresholdApprovalRequest::new("request-1", "different", "tool")?
            }
            "capability" => parameters.authorization_capability_hash = sha256_hex(b"other"),
            "deadline" => parameters.governed_operation_expires_at = 179,
            "subject" => parameters.subject = Keypair::generate().public_key(),
            "submitter" => parameters.submitter = Some(Keypair::generate().public_key()),
            _ => unreachable!(),
        }
        let context = ThresholdApprovalProposalCreationContext::new(parameters)?;
        assert!(
            matches!(
                fixture.registration.validate_current_context(
                    &context,
                    &fixture.policy_id,
                    &fixture.keys
                ),
                Err(ApprovalStoreError::Conflict(_))
            ),
            "{field}"
        );
    }
    let rotated = Keypair::generate().public_key();
    let rotated_id = rotated.id();
    let rotated_keys = DisjointRoleKeys::from_pins([(AuthorityRole::Capability, rotated)])?;
    assert!(fixture
        .registration
        .validate_current_authority(
            &fixture.parameters.requirement.policy_hash,
            &rotated_id,
            &rotated_keys,
        )
        .is_err());
    Ok(())
}

#[test]
fn signed_vote_tampering_and_expired_reception_fail_closed() -> TestResult {
    let fixture = Fixture::new()?;
    let token = fixture.token(0, "vote")?;
    for field in ["request", "proposal", "signature"] {
        let mut changed = token.clone();
        match field {
            "request" => changed.request_id = "different".into(),
            "proposal" => changed.threshold_proposal_hash = Some(sha256_hex(b"different")),
            "signature" => changed.id = "tampered-without-resigning".into(),
            _ => unreachable!(),
        }
        assert!(
            ThresholdApprovalVoteRecord::validate_new(&fixture.registration, changed, 110, false,)
                .is_err(),
            "{field}"
        );
    }
    for received_at in [99, 109, 180, 181] {
        assert!(
            ThresholdApprovalVoteRecord::validate_new(
                &fixture.registration,
                token.clone(),
                received_at,
                false,
            )
            .is_err(),
            "{received_at}"
        );
    }
    Ok(())
}

#[test]
fn persisted_vote_metadata_cannot_substitute_a_digest_or_signer() -> TestResult {
    let fixture = Fixture::new()?;
    let vote = ThresholdApprovalVoteRecord::validate_new(
        &fixture.registration,
        fixture.token(0, "vote")?,
        110,
        false,
    )?;
    for (digest, signer) in [
        (
            sha256_hex(b"wrong"),
            vote.approver_fingerprint().to_string(),
        ),
        (
            vote.token_digest().to_string(),
            fixture.approvers[1].public_key().id().to_hex(),
        ),
    ] {
        assert!(matches!(
            ThresholdApprovalVoteRecord::from_persisted_parts(
                &fixture.registration,
                vote.token().clone(),
                digest,
                signer,
                110,
            ),
            Err(ApprovalStoreError::Serialization(_))
        ));
    }
    Ok(())
}

#[test]
fn duplicate_approvers_and_false_terminal_states_are_rejected() -> TestResult {
    let fixture = Fixture::new()?;
    let first = ThresholdApprovalVoteRecord::validate_new(
        &fixture.registration,
        fixture.token(0, "vote-0")?,
        110,
        false,
    )?;
    let same_approver = ThresholdApprovalVoteRecord::validate_new(
        &fixture.registration,
        fixture.token(0, "vote-1")?,
        111,
        false,
    )?;
    for (status, votes, satisfied, delivered) in [
        (
            ThresholdApprovalCollectorStatus::Satisfied,
            vec![first.clone(), same_approver],
            Some(111),
            None,
        ),
        (
            ThresholdApprovalCollectorStatus::Satisfied,
            vec![first.clone()],
            Some(111),
            None,
        ),
        (
            ThresholdApprovalCollectorStatus::Collecting,
            fixture.votes()?,
            None,
            None,
        ),
        (
            ThresholdApprovalCollectorStatus::Delivered,
            fixture.votes()?,
            Some(111),
            None,
        ),
        (
            ThresholdApprovalCollectorStatus::Delivered,
            fixture.votes()?,
            Some(111),
            Some(110),
        ),
    ] {
        assert!(ThresholdApprovalProposalRecord::from_persisted_parts(
            fixture.registration.clone(),
            status,
            votes,
            satisfied,
            delivered,
        )
        .is_err());
    }
    Ok(())
}

#[test]
fn identical_vote_retry_is_idempotent_but_signer_reuse_is_replay() -> TestResult {
    let fixture = Fixture::new()?;
    let record = ThresholdApprovalProposalRecord::from_persisted_parts(
        fixture.registration.clone(),
        ThresholdApprovalCollectorStatus::Satisfied,
        fixture.votes()?,
        Some(111),
        None,
    )?;
    let original = record.votes()[0].token();
    let mut retry = fixture.token(0, "vote-0")?;
    assert_ne!(retry.signature, original.signature);
    assert_eq!(retry.artifact_digest()?, original.artifact_digest()?);
    assert_eq!(record.existing_vote_for(&retry)?, Some(&record.votes()[0]));
    assert_eq!(
        record.existing_vote_for(original)?,
        Some(&record.votes()[0])
    );
    retry.signature = fixture.token(0, "different")?.signature;
    assert_eq!(retry.artifact_digest()?, original.artifact_digest()?);
    assert!(matches!(
        record.existing_vote_for(&retry),
        Err(ApprovalStoreError::Invalid(_))
    ));
    assert!(matches!(
        record.existing_vote_for(&fixture.token(0, "another-id")?),
        Err(ApprovalStoreError::Replay(_))
    ));
    Ok(())
}

#[test]
fn persisted_satisfaction_requires_a_quorum_received_by_that_time() -> TestResult {
    let fixture = Fixture::new()?;
    assert!(ThresholdApprovalProposalRecord::from_persisted_parts(
        fixture.registration.clone(),
        ThresholdApprovalCollectorStatus::Satisfied,
        fixture.votes()?,
        Some(110),
        None,
    )
    .is_err());
    Ok(())
}

#[test]
fn later_surplus_votes_preserve_the_original_quorum_time() -> TestResult {
    let fixture = Fixture::new()?;
    let mut votes = fixture.votes()?;
    votes.push(ThresholdApprovalVoteRecord::validate_new(
        &fixture.registration,
        fixture.token(2, "surplus-vote")?,
        120,
        false,
    )?);
    let record = ThresholdApprovalProposalRecord::from_persisted_parts(
        fixture.registration,
        ThresholdApprovalCollectorStatus::Satisfied,
        votes,
        Some(111),
        None,
    )?;
    assert_eq!(record.satisfied_at(), Some(111));
    assert_eq!(record.votes().len(), 3);
    Ok(())
}

#[test]
fn a_vote_validly_self_signed_by_an_ineligible_key_is_refused() -> TestResult {
    let fixture = Fixture::new()?;
    let outsider = Keypair::from_seed(&[93; 32]);
    let token = GovernedApprovalToken::sign(
        GovernedApprovalTokenBody {
            id: "outsider-vote".into(),
            approver: outsider.public_key().id(),
            subject: fixture.parameters.subject.id(),
            governed_intent_hash: fixture.parameters.governed_intent_hash.clone(),
            request_id: fixture.parameters.matched_request.request_id().into(),
            threshold_proposal_hash: Some(fixture.registration.proposal().proposal_hash()?),
            issued_at: 110,
            expires_at: 180,
            decision: GovernedApprovalDecision::Approved,
        },
        &RoleSigner::new(AuthorityRole::Subject, Arc::new(outsider.clone())),
    )?;
    let outsider_key = outsider.public_key();
    let outsider_id = outsider_key.id();
    let own_keys = DisjointRoleKeys::from_pins([(AuthorityRole::Subject, outsider_key)])?;
    assert!(token.verify_signature(&outsider_id, &own_keys)?);
    assert!(matches!(
        ThresholdApprovalVoteRecord::validate_new(&fixture.registration, token, 110, false),
        Err(ApprovalStoreError::Invalid(message))
            if message == "approval token signer is not policy-eligible"
    ));
    Ok(())
}
