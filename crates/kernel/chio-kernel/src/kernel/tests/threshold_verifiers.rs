//! Both threshold verifier entrypoints agree on every threshold artifact.

use super::*;
use crate::kernel::authorities::KernelAuthoritySnapshot;
use crate::receipt_store::ThresholdApprovalReplayReservationV1;
use crate::threshold_approval::{
    verify_threshold_approval_set, ThresholdApprovalVerificationError,
    ThresholdApprovalVerificationInput,
};
use chio_core_types::crypto::{AuthorityRole, DisjointRoleKeys, KeyId, KeySet, RoleSigner, Signer};
use std::sync::atomic::{AtomicUsize, Ordering};

pub(super) type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[track_caller]
fn assert_tool_denied<T: std::fmt::Debug>(result: Result<T, KernelError>, expected: &str) {
    match result {
        Err(KernelError::GovernedTransactionDenied(message)) => assert_eq!(message, expected),
        other => panic!("expected GovernedTransactionDenied({expected:?}), got {other:?}"),
    }
}

#[track_caller]
fn assert_shared_denied<T: std::fmt::Debug>(result: TestResult<T>, expected: &str) {
    match result {
        Err(error) => match error.downcast_ref::<ThresholdApprovalVerificationError>() {
            Some(ThresholdApprovalVerificationError::Denied(message)) => {
                assert_eq!(message, expected);
            }
            _ => panic!("expected Denied({expected:?}), got {error:?}"),
        },
        Ok(value) => panic!("expected Denied({expected:?}), got Ok({value:?})"),
    }
}

pub(super) struct Fixture {
    pub(super) kernel: ChioKernel,
    pub(super) request: ToolCallRequest,
    requirement: ThresholdApprovalRequirement,
    intent_hash: String,
    now: u64,
    snapshot: StdArc<KernelAuthoritySnapshot>,
    policy_authority: KeyId,
    subject: KeyId,
    issuer: RoleSigner,
    approver: RoleSigner,
}

impl Fixture {
    fn new() -> TestResult<Self> {
        Self::with_grant(make_grant("threshold-server", "transfer"))
    }

    pub(super) fn with_grant(grant: ToolGrant) -> TestResult<Self> {
        let approver = RoleSigner::new(AuthorityRole::Subject, StdArc::new(make_keypair()));
        let issuer = RoleSigner::new(AuthorityRole::Capability, StdArc::new(make_keypair()));
        let issuer_pin = issuer.public_key()?;
        let subject = make_keypair().public_key().id();
        let scope = make_scope(vec![grant]);
        let now = current_unix_timestamp();
        let policy_hash = sha256_hex(b"threshold-verifiers-policy");
        let mut config = make_config();
        config.policy_hash = policy_hash.clone();
        // The external Capability issuer may authorize this grant. Only the
        // separate local Capability slot may sign the threshold proposal.
        let policy_authority = config
            .authorities
            .key_id(AuthorityRole::Capability)
            .ok_or("missing configured policy authority")?;
        assert_ne!(policy_authority, issuer_pin.id());
        config.capability_issuers = KeySet::from_untrusted_keys([issuer_pin.clone()])?;
        assert!(config
            .capability_trust_roots
            .insert(issuer_pin.id(), scope_hash(&scope)?)
            .is_none());
        let mut kernel = make_kernel(config);
        let snapshot = kernel.authority_snapshot();
        let requirement = ThresholdApprovalRequirement::new(
            policy_hash.clone(),
            1,
            vec![ThresholdApproverIdentity {
                identifier: "reviewer".into(),
                public_key: approver.public_key()?,
            }],
            "directory-v1".into(),
            90,
        )?;
        kernel.set_threshold_approval_requirement_resolver(StdArc::new(FixedThresholdRequirement(
            requirement.clone(),
        )));
        let capability = CapabilityToken::sign(
            CapabilityTokenBody {
                id: "threshold-verifier-capability".into(),
                issuer: issuer_pin.id(),
                subject,
                scope,
                issued_at: now - 1,
                expires_at: now + 120,
                delegation_chain: Vec::new(),
                aggregate_invocation_budget: None,
            },
            &issuer,
        )?;
        let verified =
            kernel.verify_capability_full_pre_admit(&snapshot, &capability, None, now)?;
        assert!(verified.matches_verified_token_body(&capability));
        assert_eq!(verified.subject(), subject);
        assert_eq!(verified.issuer(), issuer_pin.id());
        let mut request = make_request(
            "threshold-verifier-request",
            &capability,
            "transfer",
            "threshold-server",
        );
        let mut intent = GovernedTransactionIntent {
            id: "threshold-verifier-intent".into(),
            server_id: "threshold-server".into(),
            tool_name: "transfer".into(),
            purpose: "test threshold signature policy".into(),
            max_amount: None,
            commerce: None,
            metered_billing: None,
            runtime_attestation: None,
            call_chain: None,
            autonomy: None,
            context: None,
            body: Default::default(),
        };
        crate::approval::ToolApprovalContext::bind(
            &mut intent,
            &capability,
            &request.arguments,
            &request.request_id,
            kernel.policy_hash(),
            "threshold-verifiers-test",
        )?;
        let intent_hash = intent.binding_hash()?;
        let proposal = kernel.sign_threshold_proposal(
            &snapshot,
            ThresholdApprovalProposalBody {
                schema: THRESHOLD_APPROVAL_PROPOSAL_SCHEMA.into(),
                proposal_id: "threshold-verifier-proposal".into(),
                request_id: "threshold-verifier-request".into(),
                governed_intent_hash: intent_hash.clone(),
                subject,
                authorizing_capability_digest: sha256_hex(&canonical_json_bytes(&capability)?),
                policy_hash,
                threshold: 1,
                eligible_set_digest: requirement.eligible_set_digest.clone(),
                proposal_created_at: now,
                proposal_deadline: now + 90,
                policy_authority,
            },
        )?;
        let token = GovernedApprovalToken::sign(
            GovernedApprovalTokenBody {
                id: "threshold-verifier-vote".into(),
                approver: approver.public_key()?.id(),
                subject,
                governed_intent_hash: intent_hash.clone(),
                request_id: "threshold-verifier-request".into(),
                threshold_proposal_hash: Some(proposal.artifact_digest()?),
                issued_at: now,
                expires_at: now + 90,
                decision: GovernedApprovalDecision::Approved,
            },
            &approver,
        )?;
        request.governed_intent = Some(intent);
        request.threshold_approval_proposal = Some(proposal);
        request.approval_tokens = vec![token];
        Ok(Self {
            kernel,
            request,
            requirement,
            intent_hash,
            now,
            snapshot,
            policy_authority,
            subject,
            issuer,
            approver,
        })
    }

    fn rebind_vote_to_proposal(&mut self) -> TestResult {
        let proposal = self
            .request
            .threshold_approval_proposal
            .as_ref()
            .ok_or("fixture omitted its proposal")?;
        for token in &mut self.request.approval_tokens {
            let mut body = token.body();
            body.threshold_proposal_hash = Some(proposal.artifact_digest()?);
            *token = GovernedApprovalToken::sign(body, &self.approver)?;
        }
        Ok(())
    }

    fn verify_tool(&self) -> Result<super::super::VerifiedThresholdApprovalSet, KernelError> {
        self.kernel.validate_threshold_approval_set(
            &self.snapshot,
            &self.request,
            &self.request.capability,
            &self.intent_hash,
            self.now,
        )
    }

    fn verify_shared(&self) -> TestResult<crate::threshold_approval::VerifiedThresholdApprovalSet> {
        self.verify_shared_with_resolver(&FixedThresholdRequirement(self.requirement.clone()))
    }

    fn verify_shared_with_resolver(
        &self,
        resolver: &dyn ThresholdApprovalRequirementResolver,
    ) -> TestResult<crate::threshold_approval::VerifiedThresholdApprovalSet> {
        let proposal = self
            .request
            .threshold_approval_proposal
            .as_ref()
            .ok_or("fixture omitted its proposal")?;
        Ok(verify_threshold_approval_set(
            &ThresholdApprovalVerificationInput {
                request_id: &self.request.request_id,
                server_id: &self.request.server_id,
                tool_name: &self.request.tool_name,
                governed_intent_hash: &self.intent_hash,
                subject: &self.subject,
                authorization_capability_hash: &sha256_hex(&canonical_json_bytes(
                    &self.request.capability,
                )?),
                authorizing_capability_expires_at: self.request.capability.expires_at,
                governed_operation_expires_at: u64::MAX,
                policy_hash: &self.requirement.policy_hash,
                proposal,
                approval_tokens: &self.request.approval_tokens,
                expected_policy_authority: &self.policy_authority,
                keys: self.snapshot.as_ref(),
                now: self.now,
            },
            resolver,
        )?)
    }
}

#[test]
fn classical_threshold_verifiers_agree_on_canonical_replay_identity() -> TestResult {
    let fixture = Fixture::new()?;
    let tool = fixture.verify_tool()?;
    let shared = fixture.verify_shared()?;
    assert_eq!(tool.body, *shared.body());
    assert_eq!(
        tool.body.approval_set_hash()?,
        shared.reservation_input()?.approval_set_hash()
    );
    Ok(())
}

fn counting_resolver(
    requirement: ThresholdApprovalRequirement,
    calls: StdArc<AtomicUsize>,
) -> impl ThresholdApprovalRequirementResolver {
    move |policy_hash: &str, server_id: &str, tool_name: &str| {
        assert_eq!(policy_hash, requirement.policy_hash);
        assert_eq!(server_id, "threshold-server");
        assert_eq!(tool_name, "transfer");
        if calls.fetch_add(1, Ordering::SeqCst) != 0 {
            return Err("policy was resolved more than once".to_owned());
        }
        Ok(Some(requirement.clone()))
    }
}

#[test]
fn tool_threshold_resolves_current_route_exactly_once() -> TestResult {
    let mut fixture = Fixture::new()?;
    let calls = StdArc::new(AtomicUsize::new(0));
    fixture
        .kernel
        .set_threshold_approval_requirement_resolver(StdArc::new(counting_resolver(
            fixture.requirement.clone(),
            StdArc::clone(&calls),
        )));
    fixture.verify_tool()?;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn shared_threshold_resolves_current_route_exactly_once() -> TestResult {
    let fixture = Fixture::new()?;
    let calls = StdArc::new(AtomicUsize::new(0));
    fixture.verify_shared_with_resolver(&counting_resolver(
        fixture.requirement.clone(),
        StdArc::clone(&calls),
    ))?;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn tool_threshold_rejects_empty_and_oversized_sets_before_policy_lookup() -> TestResult {
    let mut fixture = Fixture::new()?;
    let calls = StdArc::new(AtomicUsize::new(0));
    fixture
        .kernel
        .set_threshold_approval_requirement_resolver(StdArc::new(counting_resolver(
            fixture.requirement.clone(),
            StdArc::clone(&calls),
        )));
    let token = fixture.request.approval_tokens[0].clone();
    for size in [
        0,
        chio_core::capability::threshold_approval::MAX_THRESHOLD_APPROVAL_TOKENS + 1,
    ] {
        fixture.request.approval_tokens = vec![token.clone(); size];
        assert_tool_denied(
            fixture.verify_tool(),
            &format!(
                "threshold approval set must contain between 1 and {} tokens",
                chio_core::capability::threshold_approval::MAX_THRESHOLD_APPROVAL_TOKENS
            ),
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
    Ok(())
}

#[test]
fn shared_threshold_rejects_oversized_set_before_policy_lookup() -> TestResult {
    let mut fixture = Fixture::new()?;
    let calls = StdArc::new(AtomicUsize::new(0));
    fixture.request.approval_tokens = vec![
        fixture.request.approval_tokens[0].clone();
        chio_core::capability::threshold_approval::MAX_THRESHOLD_APPROVAL_TOKENS
            + 1
    ];
    assert_shared_denied(
        fixture.verify_shared_with_resolver(&counting_resolver(
            fixture.requirement.clone(),
            StdArc::clone(&calls),
        )),
        "approval token set exceeds the protocol ceiling",
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn threshold_verifiers_enforce_replay_member_id_bounds() -> TestResult {
    let mut fixture = Fixture::new()?;
    for (id, permitted) in [
        ("x".repeat(512), true),
        ("x".repeat(513), false),
        ("vote\0id".into(), false),
    ] {
        fixture.request.approval_tokens[0].id = id;
        fixture.rebind_vote_to_proposal()?;
        let eligible = &fixture.requirement.eligible_approvers[0].public_key;
        let pins = DisjointRoleKeys::from_pins([(AuthorityRole::Subject, eligible.clone())])?;
        assert!(fixture.request.approval_tokens[0].verify_signature(&eligible.id(), &pins)?);
        assert_eq!(fixture.verify_tool().is_ok(), permitted);
        assert_eq!(fixture.verify_shared().is_ok(), permitted);
    }
    Ok(())
}

#[test]
fn capable_issuer_cannot_replace_the_policy_selected_proposal_signer() -> TestResult {
    let mut fixture = Fixture::new()?;
    let issuer = fixture.issuer.public_key()?.id();
    let mut body = fixture
        .request
        .threshold_approval_proposal
        .as_ref()
        .ok_or("missing original proposal")?
        .body
        .clone();
    body.policy_authority = issuer;
    let proposal = ThresholdApprovalProposal::sign(body, &fixture.issuer)?;
    assert!(proposal.verify_signature(&issuer, fixture.snapshot.as_ref())?);
    fixture.request.threshold_approval_proposal = Some(proposal);
    fixture.rebind_vote_to_proposal()?;
    assert_shared_denied(
        fixture.verify_shared(),
        "threshold proposal signer is not trusted",
    );
    assert_tool_denied(
        fixture.verify_tool(),
        "threshold approval verification denied: threshold proposal signer is not trusted",
    );
    Ok(())
}

#[test]
fn historical_votes_require_the_original_roster_and_do_not_grant_live_eligibility() -> TestResult {
    let mut fixture = Fixture::new()?;
    let original = fixture.verify_tool()?.replay;
    assert_eq!(original.requirement(), &fixture.requirement);
    assert_eq!(original.verified_set(), fixture.verify_shared()?.body());
    let replacement = ThresholdApprovalRequirement::new(
        fixture.requirement.policy_hash.clone(),
        1,
        vec![ThresholdApproverIdentity {
            identifier: "reviewer".into(),
            public_key: make_keypair().public_key(),
        }],
        "directory-v2".into(),
        90,
    )?;
    fixture
        .kernel
        .set_threshold_approval_requirement_resolver(StdArc::new(FixedThresholdRequirement(
            replacement.clone(),
        )));
    let reason = "threshold proposal does not match the request, capability, or active policy";
    assert_tool_denied(
        fixture.verify_tool(),
        &format!("threshold approval verification denied: {reason}"),
    );
    assert_shared_denied(
        fixture.verify_shared_with_resolver(&FixedThresholdRequirement(replacement.clone())),
        reason,
    );

    let reload = |requirement: &ThresholdApprovalRequirement, policy_id: &KeyId| {
        ThresholdApprovalReplayReservationV1::new(
            original.proposal().clone(),
            original.tokens().to_vec(),
            original.verified_set().clone(),
            requirement,
            policy_id,
            fixture.snapshot.as_ref(),
        )
    };
    assert!(reload(&replacement, &fixture.policy_authority).is_err());
    assert!(reload(original.requirement(), &fixture.issuer.public_key()?.id()).is_err());
    assert_eq!(
        reload(original.requirement(), &fixture.policy_authority)?,
        original
    );

    // Restoring eligibility cannot revive a set at its exclusive deadline.
    fixture
        .kernel
        .set_threshold_approval_requirement_resolver(StdArc::new(FixedThresholdRequirement(
            fixture.requirement.clone(),
        )));
    fixture.now += 89;
    assert!(fixture.verify_tool()?.replay.same_verified_set(&original));
    fixture.now += 1;
    assert_tool_denied(fixture.verify_tool(), "threshold approval verification denied: threshold proposal window is invalid for the active policy");
    assert_shared_denied(
        fixture.verify_shared(),
        "threshold proposal window is invalid for the active policy",
    );
    assert_eq!(
        ThresholdApprovalReplayReservationV1::new(
            original.proposal().clone(),
            original.tokens().to_vec(),
            original.verified_set().clone(),
            original.requirement(),
            &fixture.policy_authority,
            fixture.snapshot.as_ref(),
        )?,
        original
    );
    Ok(())
}

#[test]
fn a_matching_vote_digest_does_not_authenticate_changed_physical_evidence() -> TestResult {
    let mut fixture = Fixture::new()?;
    let original = fixture.verify_tool()?.replay;
    let mut different_body = original.tokens()[0].body();
    different_body.id = "other-vote".into();
    let different = GovernedApprovalToken::sign(different_body, &fixture.approver)?;
    fixture.request.approval_tokens[0].signature = different.signature;
    assert_eq!(
        fixture.request.approval_tokens[0].artifact_digest()?,
        original.tokens()[0].artifact_digest()?
    );
    assert_shared_denied(
        fixture.verify_shared(),
        "approval token signer is not valid",
    );
    assert_tool_denied(
        fixture.verify_tool(),
        "threshold approval verification denied: approval token signer is not valid",
    );
    assert!(ThresholdApprovalReplayReservationV1::new(
        original.proposal().clone(),
        fixture.request.approval_tokens.clone(),
        original.verified_set().clone(),
        original.requirement(),
        &fixture.policy_authority,
        fixture.snapshot.as_ref(),
    )
    .is_err());
    Ok(())
}
