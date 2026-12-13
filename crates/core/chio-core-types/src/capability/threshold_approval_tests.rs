use crate::crypto::{sha256_hex, AuthorityRole, DisjointRoleKeys, Keypair, RoleSigner};
use crate::error::Error;
use alloc::sync::Arc;

use super::governance::{
    verify_approvals, ApprovalSetBody, ApprovalSetBodyWire, GovernedApprovalDecision,
    GovernedApprovalToken, GovernedApprovalTokenBody, ThresholdApprovalProposal,
    ThresholdApprovalProposalBody, VerifiedApprovals, THRESHOLD_APPROVAL_PROPOSAL_SCHEMA,
};
use super::threshold_approval::{
    ThresholdApprovalRefusal, ThresholdApprovalRequirement, ThresholdApproverIdentity,
    DEFAULT_THRESHOLD_APPROVAL_TIMEOUT_SECONDS,
};

struct Fixture {
    policy: Arc<Keypair>,
    keys: DisjointRoleKeys,
    approvers: Vec<Arc<Keypair>>,
    requirement: ThresholdApprovalRequirement,
    proposal: ThresholdApprovalProposal,
}

fn identity(identifier: &str, keypair: &Keypair) -> ThresholdApproverIdentity {
    ThresholdApproverIdentity {
        identifier: identifier.to_string(),
        public_key: keypair.public_key(),
    }
}

fn requirement(approvers: &[Arc<Keypair>], threshold: u32) -> ThresholdApprovalRequirement {
    ThresholdApprovalRequirement::new(
        sha256_hex(b"policy"),
        threshold,
        approvers
            .iter()
            .enumerate()
            .map(|(index, keypair)| identity(&format!("approver-{index}"), keypair))
            .collect(),
        "directory-v1".to_string(),
        DEFAULT_THRESHOLD_APPROVAL_TIMEOUT_SECONDS,
    )
    .unwrap()
}

fn proposal_for(
    requirement: &ThresholdApprovalRequirement,
    policy_authority: &Arc<Keypair>,
) -> ThresholdApprovalProposal {
    let subject = Keypair::generate();
    let proposal_deadline =
        ThresholdApprovalProposalBody::proposal_deadline(1_000, 900, 1_500, Some(1_800)).unwrap();
    ThresholdApprovalProposal::sign(
        ThresholdApprovalProposalBody {
            schema: THRESHOLD_APPROVAL_PROPOSAL_SCHEMA.to_string(),
            proposal_id: "proposal-1".to_string(),
            request_id: "request-1".to_string(),
            governed_intent_hash: sha256_hex(b"intent"),
            subject: subject.public_key().id(),
            authorizing_capability_digest: sha256_hex(b"capability"),
            policy_hash: requirement.policy_hash().to_string(),
            threshold: requirement.required(),
            eligible_set_digest: requirement.eligible_set_digest().to_string(),
            proposal_created_at: 1_000,
            proposal_deadline,
            policy_authority: policy_authority.public_key().id(),
        },
        &RoleSigner::new(AuthorityRole::Capability, policy_authority.clone()),
    )
    .unwrap()
}

fn fixture(approver_count: usize, threshold: u32) -> Fixture {
    let approvers = (0..approver_count)
        .map(|_| Arc::new(Keypair::generate()))
        .collect::<Vec<_>>();
    let requirement = requirement(&approvers, threshold);
    let policy = Arc::new(Keypair::generate());
    // Only the policy key is in this resolver. The stored requirement
    // independently supplies the full Subject keys for the approvals.
    let keys =
        DisjointRoleKeys::from_pins([(AuthorityRole::Capability, policy.public_key())]).unwrap();
    let proposal = proposal_for(&requirement, &policy);
    Fixture {
        policy,
        keys,
        approvers,
        requirement,
        proposal,
    }
}

fn token_body(fixture: &Fixture, approver: &Keypair, id: &str) -> GovernedApprovalTokenBody {
    let body = &fixture.proposal.body;
    GovernedApprovalTokenBody {
        id: id.to_string(),
        approver: approver.public_key().id(),
        subject: body.subject,
        governed_intent_hash: body.governed_intent_hash.clone(),
        request_id: body.request_id.clone(),
        threshold_proposal_hash: Some(fixture.proposal.artifact_digest().unwrap()),
        issued_at: 1_100,
        expires_at: 1_400,
        decision: GovernedApprovalDecision::Approved,
    }
}

fn subject_signer(approver: &Arc<Keypair>) -> RoleSigner {
    RoleSigner::new(AuthorityRole::Subject, approver.clone())
}

fn sign(fixture: &Fixture, approver: &Arc<Keypair>, id: &str) -> GovernedApprovalToken {
    GovernedApprovalToken::sign(token_body(fixture, approver, id), &subject_signer(approver))
        .unwrap()
}

fn verify(
    fixture: &Fixture,
    tokens: &[GovernedApprovalToken],
) -> crate::error::Result<VerifiedApprovals> {
    verify_with_requirement(fixture, tokens, &fixture.requirement)
}

fn verify_with_requirement(
    fixture: &Fixture,
    tokens: &[GovernedApprovalToken],
    requirement: &ThresholdApprovalRequirement,
) -> crate::error::Result<VerifiedApprovals> {
    verify_approvals(
        tokens,
        &fixture.proposal,
        requirement,
        &fixture.policy.public_key().id(),
        &fixture.keys,
    )
}

fn assert_refused<T: core::fmt::Debug>(
    result: crate::error::Result<T>,
    expected: ThresholdApprovalRefusal,
) {
    match result {
        Err(Error::ThresholdApprovalRefused(refusal)) => assert_eq!(refusal, expected),
        other => panic!("expected refusal {expected:?}, got {other:?}"),
    }
}

#[test]
fn threshold_approval_proposal_binds_its_complete_artifact() {
    let fixture = fixture(2, 2);
    let proposal = &fixture.proposal;

    assert_eq!(proposal.body.proposal_deadline, 1_500);
    assert!(proposal
        .verify_signature(&fixture.policy.public_key().id(), &fixture.keys)
        .unwrap());
    let mut proposal_json = serde_json::to_value(proposal).unwrap();
    proposal_json
        .as_object_mut()
        .unwrap()
        .insert("unexpected".to_string(), serde_json::json!(true));
    assert!(serde_json::from_value::<ThresholdApprovalProposal>(proposal_json).is_err());
    proposal.validate_at(1_499).unwrap();
    assert!(proposal.validate_at(1_500).is_err());

    let mut changed = proposal.clone();
    changed.body.proposal_deadline -= 1;
    assert!(!changed
        .verify_signature(&fixture.policy.public_key().id(), &fixture.keys)
        .unwrap());
    assert_ne!(
        proposal.artifact_digest().unwrap(),
        changed.artifact_digest().unwrap()
    );
}

#[test]
fn same_key_signing_one_body_twice_is_refused() {
    let fixture = fixture(2, 2);
    let alice = &fixture.approvers[0];
    let first = sign(&fixture, alice, "approval-a");
    let second = sign(&fixture, alice, "approval-a");
    assert_ne!(first.signature, second.signature);
    assert_eq!(
        first.artifact_digest().unwrap(),
        second.artifact_digest().unwrap()
    );

    assert_refused(
        verify(&fixture, &[first, second]),
        ThresholdApprovalRefusal::DuplicateApprover,
    );
}

#[test]
fn same_key_signing_two_bodies_is_refused() {
    let fixture = fixture(2, 2);
    let alice = &fixture.approvers[0];
    let first = sign(&fixture, alice, "approval-a");
    let second = sign(&fixture, alice, "approval-b");
    assert_ne!(
        first.artifact_digest().unwrap(),
        second.artifact_digest().unwrap()
    );

    assert_refused(
        verify(&fixture, &[first, second]),
        ThresholdApprovalRefusal::DuplicateApprover,
    );
}

#[test]
fn two_distinct_keys_count_two() {
    let fixture = fixture(2, 2);
    let first = sign(&fixture, &fixture.approvers[0], "approval-a");
    let second = sign(&fixture, &fixture.approvers[1], "approval-b");

    let forward = verify(&fixture, &[first.clone(), second.clone()]).unwrap();
    let reverse = verify(&fixture, &[second, first.clone()]).unwrap();
    assert_eq!(forward.approver_count(), 2);
    assert_ne!(
        forward.approvals()[0].approver(),
        forward.approvals()[1].approver()
    );
    let forward_set = ApprovalSetBody::new(&forward, &fixture.proposal).unwrap();
    let reverse_set = ApprovalSetBody::new(&reverse, &fixture.proposal).unwrap();
    assert_eq!(forward_set.token_digests().len(), 2);
    assert_eq!(forward_set, reverse_set);
    assert_eq!(
        forward_set.approval_set_hash().unwrap(),
        reverse_set.approval_set_hash().unwrap()
    );

    assert_refused(
        verify(&fixture, &[first]),
        ThresholdApprovalRefusal::BelowThreshold,
    );
}

#[test]
fn key_outside_the_approver_set_is_refused() {
    let fixture = fixture(2, 1);
    let outsider = Arc::new(Keypair::generate());
    let token = sign(&fixture, &outsider, "approval-x");
    let outsider_keys =
        DisjointRoleKeys::from_pins([(AuthorityRole::Subject, outsider.public_key())]).unwrap();
    assert!(token
        .verify_signature(&outsider.public_key().id(), &outsider_keys)
        .unwrap());

    assert_refused(
        verify(&fixture, &[token]),
        ThresholdApprovalRefusal::IneligibleApprover,
    );
}

#[test]
fn threshold_minus_one_keys_plus_a_duplicate_is_refused() {
    let fixture = fixture(3, 3);
    let alice = &fixture.approvers[0];
    let bob = &fixture.approvers[1];
    let tokens = [
        sign(&fixture, alice, "approval-a"),
        sign(&fixture, bob, "approval-b"),
        sign(&fixture, bob, "approval-b2"),
    ];

    assert_refused(
        verify(&fixture, &tokens),
        ThresholdApprovalRefusal::DuplicateApprover,
    );
}

#[test]
fn reconstruction_from_a_stored_set_with_a_duplicate_approver_is_refused() {
    let fixture = fixture(3, 2);
    let alice = &fixture.approvers[0];
    let stored_tokens = serde_json::to_string(&[
        sign(&fixture, alice, "approval-a"),
        sign(&fixture, alice, "approval-a2"),
        sign(&fixture, &fixture.approvers[1], "approval-b"),
    ])
    .unwrap();
    let stored_requirement = serde_json::to_string(&fixture.requirement).unwrap();

    let tokens: Vec<GovernedApprovalToken> = serde_json::from_str(&stored_tokens).unwrap();
    let requirement: ThresholdApprovalRequirement =
        serde_json::from_str(&stored_requirement).unwrap();
    assert_refused(
        verify_with_requirement(&fixture, &tokens, &requirement),
        ThresholdApprovalRefusal::DuplicateApprover,
    );
}

#[test]
fn reload_with_a_tampered_stored_requirement_is_refused() {
    let fixture = fixture(2, 1);
    let attacker = Arc::new(Keypair::generate());
    let token = sign(&fixture, &attacker, "approval-x");

    // The stored list gains the attacker's key; the digest it carries still
    // names the signed proposal's set and must not be trusted.
    let mut tampered = fixture.requirement.clone();
    tampered.eligible_approvers[0].public_key = attacker.public_key();
    assert_eq!(
        tampered.eligible_set_digest,
        fixture.proposal.body.eligible_set_digest
    );
    assert_refused(
        verify_with_requirement(&fixture, std::slice::from_ref(&token), &tampered),
        ThresholdApprovalRefusal::RequirementMismatch,
    );

    let mut lowered = fixture.requirement.clone();
    lowered.threshold = 0;
    assert_refused(
        verify_with_requirement(&fixture, &[token], &lowered),
        ThresholdApprovalRefusal::RequirementInvalid,
    );
}

#[test]
fn requirement_with_a_lower_threshold_than_the_signed_proposal_is_refused() {
    let fixture = fixture(2, 2);
    let alice = &fixture.approvers[0];
    let lowered = requirement(&fixture.approvers, 1);
    assert_eq!(
        lowered.eligible_set_digest(),
        fixture.proposal.body.eligible_set_digest
    );

    // One approval would satisfy the lowered requirement; the signed
    // proposal asks for two.
    assert_refused(
        verify_with_requirement(&fixture, &[sign(&fixture, alice, "approval-a")], &lowered),
        ThresholdApprovalRefusal::RequirementMismatch,
    );
}

#[test]
fn reload_after_the_live_policy_rotated_verifies_against_the_stored_requirement() {
    let fixture = fixture(2, 2);
    let tokens = [
        sign(&fixture, &fixture.approvers[0], "approval-a"),
        sign(&fixture, &fixture.approvers[1], "approval-b"),
    ];
    let admitted = verify(&fixture, &tokens).unwrap();
    let stored: ThresholdApprovalRequirement =
        serde_json::from_str(&serde_json::to_string(&fixture.requirement).unwrap()).unwrap();

    let rotated = requirement(
        &[Arc::new(Keypair::generate()), Arc::new(Keypair::generate())],
        2,
    );
    assert_ne!(
        rotated.eligible_set_digest(),
        fixture.requirement.eligible_set_digest()
    );
    assert_refused(
        verify_with_requirement(&fixture, &tokens, &rotated),
        ThresholdApprovalRefusal::RequirementMismatch,
    );

    let reloaded = verify_with_requirement(&fixture, &tokens, &stored).unwrap();
    assert_eq!(reloaded, admitted);
    assert_eq!(
        ApprovalSetBody::new(&reloaded, &fixture.proposal).unwrap(),
        ApprovalSetBody::new(&admitted, &fixture.proposal).unwrap()
    );
}

#[test]
fn a_set_is_bound_to_its_proposal() {
    let fixture = fixture(2, 1);
    let verified = verify(
        &fixture,
        &[sign(&fixture, &fixture.approvers[0], "approval-a")],
    )
    .unwrap();

    let foreign = proposal_for(&fixture.requirement, &fixture.policy);
    assert_refused(
        ApprovalSetBody::new(&verified, &foreign),
        ThresholdApprovalRefusal::ProposalMismatch,
    );
    let token = verified.approvals()[0].token().clone();
    assert_refused(
        verify_approvals(
            &[token],
            &foreign,
            &fixture.requirement,
            &fixture.policy.public_key().id(),
            &fixture.keys,
        ),
        ThresholdApprovalRefusal::ProposalMismatch,
    );
    assert_refused(verify(&fixture, &[]), ThresholdApprovalRefusal::EmptySet);
}

#[test]
fn a_tampered_or_unapproving_token_is_refused() {
    let fixture = fixture(2, 1);
    let alice = &fixture.approvers[0];

    let mut tampered = sign(&fixture, alice, "approval-a");
    tampered.expires_at = 1_300;
    assert_refused(
        verify(&fixture, &[tampered]),
        ThresholdApprovalRefusal::SignatureInvalid,
    );

    let mut denied = token_body(&fixture, alice, "approval-d");
    denied.decision = GovernedApprovalDecision::Denied;
    assert_refused(
        verify(
            &fixture,
            &[GovernedApprovalToken::sign(denied, &subject_signer(alice)).unwrap()],
        ),
        ThresholdApprovalRefusal::NotApproved,
    );

    let mut late = token_body(&fixture, alice, "approval-l");
    late.expires_at = 1_501;
    assert_refused(
        verify(
            &fixture,
            &[GovernedApprovalToken::sign(late, &subject_signer(alice)).unwrap()],
        ),
        ThresholdApprovalRefusal::OutsideProposalWindow,
    );

    assert_refused(
        verify(&fixture, &[sign(&fixture, alice, " approval-p")]),
        ThresholdApprovalRefusal::InvalidTokenId,
    );
}

#[test]
fn one_token_id_from_two_approvers_is_refused() {
    let fixture = fixture(2, 2);
    let tokens = [
        sign(&fixture, &fixture.approvers[0], "approval-a"),
        sign(&fixture, &fixture.approvers[1], "approval-a"),
    ];

    assert_refused(
        verify(&fixture, &tokens),
        ThresholdApprovalRefusal::DuplicateTokenId,
    );
}

#[test]
fn a_stored_set_decodes_only_as_its_wire_form() {
    let fixture = fixture(2, 2);
    let tokens = [
        sign(&fixture, &fixture.approvers[0], "approval-a"),
        sign(&fixture, &fixture.approvers[1], "approval-b"),
    ];
    let set = ApprovalSetBody::new(&verify(&fixture, &tokens).unwrap(), &fixture.proposal).unwrap();
    let stored = serde_json::to_value(&set).unwrap();
    assert_eq!(stored, serde_json::to_value(set.to_wire()).unwrap());

    let decoded: ApprovalSetBodyWire = serde_json::from_value(stored.clone()).unwrap();
    let rebuilt =
        ApprovalSetBody::new(&verify(&fixture, &tokens).unwrap(), &fixture.proposal).unwrap();
    assert_eq!(rebuilt.to_wire(), decoded);
    assert_eq!(
        rebuilt.approval_set_hash().unwrap(),
        set.approval_set_hash().unwrap()
    );
    assert_eq!(rebuilt.threshold(), 2);
    assert_eq!(rebuilt.subject(), &fixture.proposal.body.subject);

    let mut forged = decoded;
    forged.token_digests.pop();
    assert_ne!(rebuilt.to_wire(), forged);

    let mut unknown = stored;
    unknown
        .as_object_mut()
        .unwrap()
        .insert("unexpected".to_string(), serde_json::json!(true));
    assert!(serde_json::from_value::<ApprovalSetBodyWire>(unknown).is_err());
}

#[test]
fn stored_approval_reload_requires_the_original_policy_pin_during_rotation() {
    let fixture = fixture(2, 2);
    let tokens = [
        sign(&fixture, &fixture.approvers[0], "approval-a"),
        sign(&fixture, &fixture.approvers[1], "approval-b"),
    ];
    let stored = serde_json::to_vec(&(&tokens, &fixture.proposal, &fixture.requirement)).unwrap();
    let (tokens, proposal, requirement): (
        Vec<GovernedApprovalToken>,
        ThresholdApprovalProposal,
        ThresholdApprovalRequirement,
    ) = serde_json::from_slice(&stored).unwrap();

    let original = fixture.policy.public_key();
    let replacement = Keypair::generate().public_key();
    let overlap = DisjointRoleKeys::from_pins([
        (AuthorityRole::Capability, original.clone()),
        (AuthorityRole::Capability, replacement.clone()),
    ])
    .unwrap();
    let admitted =
        verify_approvals(&tokens, &proposal, &requirement, &original.id(), &overlap).unwrap();
    assert_eq!(admitted, verify(&fixture, &tokens).unwrap());
    assert_refused(
        verify_approvals(
            &tokens,
            &proposal,
            &requirement,
            &replacement.id(),
            &overlap,
        ),
        ThresholdApprovalRefusal::ProposalMismatch,
    );
    let wrong_role =
        DisjointRoleKeys::from_pins([(AuthorityRole::Subject, original.clone())]).unwrap();
    let retired = DisjointRoleKeys::from_pins([(AuthorityRole::Capability, replacement)]).unwrap();
    for unavailable in [&wrong_role, &retired] {
        assert!(matches!(
            verify_approvals(
                &tokens,
                &proposal,
                &requirement,
                &original.id(),
                unavailable
            ),
            Err(Error::UnresolvedSigner {
                role: AuthorityRole::Capability
            })
        ));
    }
}

#[test]
fn signed_approval_over_the_proposal_envelope_hash_is_refused_on_reload() {
    let fixture = fixture(1, 1);
    let approver = &fixture.approvers[0];
    let mut body = token_body(&fixture, approver, "approval-a");
    let mut envelope = b"chio.threshold-approval-proposal.v1\0".to_vec();
    envelope.extend(crate::canonical::canonical_json_bytes(&fixture.proposal).unwrap());
    let stale_hash = sha256_hex(&envelope);
    assert_ne!(stale_hash, fixture.proposal.proposal_hash().unwrap());
    body.threshold_proposal_hash = Some(stale_hash);
    let token = GovernedApprovalToken::sign(body, &subject_signer(approver)).unwrap();
    let keys =
        DisjointRoleKeys::from_pins([(AuthorityRole::Subject, approver.public_key())]).unwrap();
    assert!(token
        .verify_signature(&approver.public_key().id(), &keys)
        .unwrap());
    let stored = serde_json::to_vec(&[token]).unwrap();
    let tokens: Vec<GovernedApprovalToken> = serde_json::from_slice(&stored).unwrap();
    assert_refused(
        verify(&fixture, &tokens),
        ThresholdApprovalRefusal::ProposalMismatch,
    );
    verify(&fixture, &[sign(&fixture, approver, "approval-a")]).unwrap();
}
