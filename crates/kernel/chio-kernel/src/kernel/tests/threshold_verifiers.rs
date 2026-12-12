//! Both threshold verifier entrypoints agree on every threshold artifact.

use super::*;
use crate::threshold_approval::{
    verify_threshold_approval_set, ThresholdApprovalVerificationError,
    ThresholdApprovalVerificationInput,
};
use chio_core::{Ed25519Backend, SigningBackend};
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
    approver: Box<dyn SigningBackend>,
}

fn backend(seed: u8) -> Box<dyn SigningBackend> {
    Box::new(Ed25519Backend::new(Keypair::from_seed(&[seed; 32])))
}

impl Fixture {
    fn new() -> TestResult<Self> {
        Self::with_grant(make_grant("threshold-server", "transfer"))
    }

    pub(super) fn with_grant(grant: ToolGrant) -> TestResult<Self> {
        let authority = backend(10);
        let approver = backend(20);
        let issuer = backend(30);
        let subject = Keypair::from_seed(&[40; 32]);
        let now = current_unix_timestamp();
        let policy_hash = sha256_hex(b"threshold-verifiers-policy");
        let mut config = make_config();
        config.policy_hash = policy_hash.clone();
        config.ca_public_keys.extend([
            authority.public_key().unwrap(),
            issuer.public_key().unwrap(),
        ]);
        let mut kernel = make_kernel(config);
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
        let capability = CapabilityToken::sign_with_backend(
            CapabilityTokenBody {
                id: "threshold-verifier-capability".into(),
                issuer: issuer.public_key()?,
                subject: subject.public_key(),
                scope: make_scope(vec![grant]),
                issued_at: now - 1,
                expires_at: now + 120,
                delegation_chain: Vec::new(),
                aggregate_invocation_budget: None,
            },
            issuer.as_ref(),
        )?;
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
        let proposal = ThresholdApprovalProposal::sign_with_backend(
            ThresholdApprovalProposalBody {
                schema: THRESHOLD_APPROVAL_PROPOSAL_SCHEMA.into(),
                proposal_id: "threshold-verifier-proposal".into(),
                request_id: "threshold-verifier-request".into(),
                governed_intent_hash: intent_hash.clone(),
                subject: subject.public_key(),
                authorizing_capability_digest: sha256_hex(&canonical_json_bytes(&capability)?),
                policy_hash,
                threshold: 1,
                eligible_set_digest: requirement.eligible_set_digest.clone(),
                proposal_created_at: now,
                proposal_deadline: now + 90,
                policy_authority: authority.public_key()?,
            },
            authority.as_ref(),
        )?;
        let token = GovernedApprovalToken::sign_with_backend(
            GovernedApprovalTokenBody {
                id: "threshold-verifier-vote".into(),
                approver: approver.public_key()?,
                subject: subject.public_key(),
                governed_intent_hash: intent_hash.clone(),
                request_id: "threshold-verifier-request".into(),
                threshold_proposal_hash: Some(proposal.artifact_digest()?),
                issued_at: now,
                expires_at: now + 90,
                decision: GovernedApprovalDecision::Approved,
            },
            approver.as_ref(),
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
            *token = GovernedApprovalToken::sign_with_backend(body, self.approver.as_ref())?;
        }
        Ok(())
    }

    fn verify_tool(&self) -> Result<super::super::VerifiedThresholdApprovalSet, KernelError> {
        self.kernel.validate_threshold_approval_set(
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
                subject: &self.request.capability.subject,
                authorization_capability_hash: &sha256_hex(&canonical_json_bytes(
                    &self.request.capability,
                )?),
                authorizing_capability_expires_at: self.request.capability.expires_at,
                governed_operation_expires_at: u64::MAX,
                policy_hash: &self.requirement.policy_hash,
                proposal,
                approval_tokens: &self.request.approval_tokens,
                trusted_policy_authorities: &self.kernel.config.ca_public_keys,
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
        assert!(fixture.request.approval_tokens[0].verify_integrity_embedded_key()?);
        assert_eq!(fixture.verify_tool().is_ok(), permitted);
        assert_eq!(fixture.verify_shared().is_ok(), permitted);
    }
    Ok(())
}
