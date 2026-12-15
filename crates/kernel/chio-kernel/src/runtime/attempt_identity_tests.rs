use super::{ApprovalArtifactEvidence, ToolCallRequest};
use crate::admission_operation::RetainedToolAdmissionRequestV1;
use crate::dpop::{sign_dpop_proof, DpopProofBody, DPOP_SCHEMA};
use crate::execution_nonce::{mint_execution_nonce, ExecutionNonceConfig, NonceBinding};
use crate::kernel::authorities::{KernelAuthorities, KernelAuthoritySnapshot, LocalRootSeed};
use crate::ThresholdApprovalReplayReservationV1;
use chio_core_types::canonical::canonical_json_bytes;
use chio_core_types::capability::governance::{
    verify_approvals, ApprovalSetBody, GovernedApprovalDecision, GovernedApprovalToken,
    GovernedApprovalTokenBody, GovernedTransactionIntent, GovernedTransactionIntentBody,
    ThresholdApprovalProposal, ThresholdApprovalProposalBody, THRESHOLD_APPROVAL_PROPOSAL_SCHEMA,
};
use chio_core_types::capability::scope::ChioScope;
use chio_core_types::capability::supplemental_authorization::OpaqueSupplementalAuthorization;
use chio_core_types::capability::threshold_approval::{
    ThresholdApprovalRefusal, ThresholdApprovalRequirement, ThresholdApproverIdentity,
    MAX_THRESHOLD_APPROVAL_TOKENS,
};
use chio_core_types::capability::token::{CapabilityToken, CapabilityTokenBody};
use chio_core_types::crypto::{
    AuthorityRole, DisjointRoleKeys, KeyId, KeySet, Keypair, RoleSigner, Signer,
};
use chio_core_types::SignedDeclassificationGrant;
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::Arc;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[track_caller]
fn assert_refused<T: std::fmt::Debug>(
    result: Result<T, chio_core_types::Error>,
    expected: ThresholdApprovalRefusal,
) {
    assert!(
        matches!(&result, Err(chio_core_types::Error::ThresholdApprovalRefused(refusal))
            if *refusal == expected),
        "expected {expected:?}, got {result:?}"
    );
}

#[track_caller]
fn assert_shape<T: std::fmt::Debug>(result: Result<T, chio_core_types::Error>, expected: &str) {
    assert!(
        matches!(&result, Err(chio_core_types::Error::CanonicalJson(detail)) if detail == expected),
        "expected {expected:?}, got {result:?}"
    );
}

/// The evidence kind differs from the submitted approval kind.
#[track_caller]
fn assert_unmatched_evidence<T: std::fmt::Debug>(result: Result<T, chio_core_types::Error>) {
    assert!(
        matches!(&result, Err(chio_core_types::Error::InvalidSignature(detail))
            if detail == "approval verification evidence is missing or mismatched"),
        "{result:?}"
    );
}

const MIXED_APPROVALS: &str = "request supplies both singular and threshold approval tokens";

fn digest(label: &str) -> String {
    chio_core_types::sha256_hex(label.as_bytes())
}

struct ApprovalFixture {
    request: ToolCallRequest,
    snapshot: KernelAuthoritySnapshot,
    policy_id: KeyId,
    requirement: ThresholdApprovalRequirement,
    first: RoleSigner,
    second: RoleSigner,
}

impl ApprovalFixture {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let slots = KernelAuthorities::derive_local(&LocalRootSeed::new([61; 32]))?;
        let snapshot =
            KernelAuthoritySnapshot::new(Arc::new(slots), &BTreeMap::new(), &KeySet::default())?;
        let issuer = snapshot.authorities().capability();
        let policy_id = issuer.public_key()?.id();
        let subject = Keypair::generate();
        let first = RoleSigner::new(AuthorityRole::Subject, Arc::new(Keypair::generate()));
        let second = RoleSigner::new(AuthorityRole::Subject, Arc::new(Keypair::generate()));
        let requirement = ThresholdApprovalRequirement::new(
            digest("policy"),
            2,
            vec![
                ThresholdApproverIdentity {
                    identifier: "first".into(),
                    public_key: first.public_key()?,
                },
                ThresholdApproverIdentity {
                    identifier: "second".into(),
                    public_key: second.public_key()?,
                },
            ],
            "directory-1".into(),
            1,
        )?;
        let capability = CapabilityToken::sign(
            CapabilityTokenBody {
                id: "capability-identity".into(),
                issuer: policy_id,
                subject: subject.public_key().id(),
                scope: ChioScope::default(),
                issued_at: 1,
                expires_at: 2,
                delegation_chain: Vec::new(),
                aggregate_invocation_budget: None,
            },
            issuer,
        )?;
        let arguments = json!({"record": "identity"});
        let intent = GovernedTransactionIntent {
            id: "intent-identity".into(),
            server_id: "server-identity".into(),
            tool_name: "tool-identity".into(),
            purpose: "identity".into(),
            max_amount: None,
            commerce: None,
            metered_billing: None,
            runtime_attestation: None,
            call_chain: None,
            autonomy: None,
            context: None,
            body: GovernedTransactionIntentBody::BoundToolInvocation {
                capability_id: capability.id.clone(),
                parameters_hash: chio_core::sha256(&canonical_json_bytes(&arguments)?),
            },
        };
        let proposal = ThresholdApprovalProposal::sign(
            ThresholdApprovalProposalBody {
                schema: THRESHOLD_APPROVAL_PROPOSAL_SCHEMA.into(),
                proposal_id: "proposal-identity".into(),
                request_id: "request-identity".into(),
                governed_intent_hash: intent.binding_hash()?,
                subject: capability.subject,
                authorizing_capability_digest:
                    crate::threshold_approval::authorization_capability_hash(&capability)?,
                policy_hash: requirement.policy_hash.clone(),
                threshold: requirement.threshold,
                eligible_set_digest: requirement.eligible_set_digest.clone(),
                proposal_created_at: 1,
                proposal_deadline: 2,
                policy_authority: policy_id,
            },
            issuer,
        )?;
        let token = GovernedApprovalToken::sign(
            GovernedApprovalTokenBody {
                id: "approval-identity".into(),
                approver: first.public_key()?.id(),
                subject: capability.subject,
                governed_intent_hash: intent.binding_hash()?,
                request_id: "request-identity".into(),
                threshold_proposal_hash: None,
                issued_at: 1,
                expires_at: 2,
                decision: GovernedApprovalDecision::Approved,
            },
            &first,
        )?;
        let vote = |signer: &RoleSigner, id: &str| {
            GovernedApprovalToken::sign(
                GovernedApprovalTokenBody {
                    id: id.into(),
                    approver: signer.public_key()?.id(),
                    threshold_proposal_hash: Some(proposal.proposal_hash()?),
                    ..token.body()
                },
                signer,
            )
        };
        let votes = vec![vote(&first, "vote-a")?, vote(&second, "vote-b")?];
        let declassification_body = serde_json::from_value(json!({
            "domain_version": 1, "grant_id": "grant-identity",
            "capability_id": "capability-identity", "tenant_id": "tenant-identity",
            "subject_id": "subject-identity", "agent_id": "agent-identity",
            "session_id": "session-identity", "source_label_hash": vec![1; 32],
            "target_label": {"kind": "known", "owners": {}, "compartments": []},
            "destination_id": "server-identity", "tool_name": "tool-identity",
            "purpose": "identity", "request_hash": vec![2; 32],
            "issued_at_unix_seconds": 100, "expires_at_unix_seconds": 200,
            "authority_key_id": "authority-identity"
        }))?;
        // Populate both alternatives deliberately for the exhaustive omission
        // checks. Digest tests select exactly one form before verification.
        let request = ToolCallRequest {
            request_id: "request-identity".into(),
            agent_id: capability.subject.to_hex(),
            tool_name: "tool-identity".into(),
            server_id: "server-identity".into(),
            dpop_proof: Some(sign_dpop_proof(
                DpopProofBody {
                    schema: DPOP_SCHEMA.into(),
                    replay_authority: crate::dpop::test_authority().proof_authority(),
                    capability_id: "capability-identity".into(),
                    tool_server: "server-identity".into(),
                    tool_name: "tool-identity".into(),
                    action_hash: chio_core_types::sha256_hex(&canonical_json_bytes(&arguments)?),
                    nonce: "identity-proof-nonce".into(),
                    issued_at: 1,
                    agent_key_id: capability.subject,
                },
                &RoleSigner::new(AuthorityRole::Subject, Arc::new(subject)),
            )?),
            arguments,
            execution_nonce: Some(mint_execution_nonce(
                &snapshot,
                NonceBinding {
                    subject_id: capability.subject.to_hex(),
                    request_id: "request-identity".into(),
                    capability_id: "capability-identity".into(),
                    tool_server: "server-identity".into(),
                    tool_name: "tool-identity".into(),
                    parameter_hash: digest("arguments"),
                },
                &ExecutionNonceConfig::default(),
                1,
            )?),
            governed_intent: Some(intent),
            approval_token: Some(token),
            approval_tokens: votes,
            threshold_approval_proposal: Some(proposal),
            supplemental_authorization: Some(OpaqueSupplementalAuthorization {
                signed_extension: "b3BhcXVl".into(),
            }),
            model_metadata: None,
            federated_origin_kernel_id: Some("origin-identity".into()),
            declassification_grant: Some(SignedDeclassificationGrant::sign(
                declassification_body,
                &Keypair::generate(),
            )?),
            capability,
        };
        Ok(Self {
            request,
            snapshot,
            policy_id,
            requirement,
            first,
            second,
        })
    }

    fn retained(&self) -> Result<ThresholdApprovalReplayReservationV1, Box<dyn std::error::Error>> {
        let proposal = self
            .request
            .threshold_approval_proposal
            .as_ref()
            .ok_or("missing original proposal")?;
        let verified = verify_approvals(
            &self.request.approval_tokens,
            proposal,
            &self.requirement,
            &self.policy_id,
            &self.snapshot,
        )?;
        Ok(ThresholdApprovalReplayReservationV1::new(
            proposal.clone(),
            self.request.approval_tokens.clone(),
            ApprovalSetBody::new(&verified, proposal)?,
            &self.requirement,
            &self.policy_id,
            &self.snapshot,
        )?)
    }

    fn evidence<'a>(
        &'a self,
        retained: &'a ThresholdApprovalReplayReservationV1,
    ) -> ApprovalArtifactEvidence<'a> {
        ApprovalArtifactEvidence::Threshold {
            retained,
            expected_policy_authority: &self.policy_id,
            keys: &self.snapshot,
        }
    }
}

fn fully_populated_request() -> Result<ToolCallRequest, Box<dyn std::error::Error>> {
    Ok(ApprovalFixture::new()?.request)
}

#[test]
fn attempt_identity_clears_exactly_the_attempt_scoped_credentials() -> TestResult {
    let request = fully_populated_request()?;
    let identity = request.attempt_identity();
    // Exhaustive: a new request field fails to compile until it is classified.
    let ToolCallRequest {
        request_id,
        capability,
        tool_name,
        server_id,
        agent_id,
        arguments,
        dpop_proof,
        execution_nonce,
        governed_intent,
        approval_token,
        approval_tokens,
        threshold_approval_proposal,
        supplemental_authorization,
        model_metadata,
        federated_origin_kernel_id,
        declassification_grant,
    } = identity.clone();
    assert!(dpop_proof.is_none());
    assert!(execution_nonce.is_none());
    assert!(approval_token.is_none());
    assert!(approval_tokens.is_empty());
    assert!(threshold_approval_proposal.is_none());
    assert_eq!(request_id, request.request_id);
    assert_eq!(
        canonical_json_bytes(&capability)?,
        canonical_json_bytes(&request.capability)?
    );
    assert_eq!(tool_name, request.tool_name);
    assert_eq!(server_id, request.server_id);
    assert_eq!(agent_id, request.agent_id);
    assert_eq!(arguments, request.arguments);
    assert_eq!(
        canonical_json_bytes(&governed_intent)?,
        canonical_json_bytes(&request.governed_intent)?
    );
    assert_eq!(
        supplemental_authorization,
        request.supplemental_authorization
    );
    assert!(supplemental_authorization.is_some());
    assert_eq!(
        canonical_json_bytes(&model_metadata)?,
        canonical_json_bytes(&request.model_metadata)?
    );
    assert_eq!(
        federated_origin_kernel_id,
        request.federated_origin_kernel_id
    );
    assert_eq!(declassification_grant, request.declassification_grant);
    assert!(declassification_grant.is_some());

    let mut expected = request.clone();
    expected.dpop_proof = None;
    expected.execution_nonce = None;
    expected.approval_token = None;
    expected.approval_tokens = Vec::new();
    expected.threshold_approval_proposal = None;
    assert_eq!(
        canonical_json_bytes(&identity)?,
        canonical_json_bytes(&expected)?
    );
    Ok(())
}

#[test]
fn retention_omits_the_attempt_identity_and_its_non_retained_grants() -> TestResult {
    let request = fully_populated_request()?;
    let mut expected = request.attempt_identity();
    expected.supplemental_authorization = None;
    expected.declassification_grant = None;
    assert_eq!(
        canonical_json_bytes(
            &RetainedToolAdmissionRequestV1::request_without_transient_credentials(&request)
        )?,
        canonical_json_bytes(&expected)?
    );
    Ok(())
}

#[test]
fn approval_preflight_rejects_ambiguous_incomplete_and_duplicate_sets() -> TestResult {
    let mut request = fully_populated_request()?;
    assert_shape(request.validate_authorization_extensions(), MIXED_APPROVALS);
    let singular = request.approval_token.take();
    request.validate_authorization_extensions()?;
    let mut malformed = request.clone();
    malformed.approval_tokens[0].threshold_proposal_hash = Some("ABC".into());
    assert_refused(
        malformed.validate_authorization_extensions(),
        ThresholdApprovalRefusal::ProposalMismatch,
    );
    malformed = request.clone();
    malformed.approval_tokens[0].id.clear();
    assert_refused(
        malformed.validate_authorization_extensions(),
        ThresholdApprovalRefusal::InvalidTokenId,
    );
    malformed = request.clone();
    malformed.approval_tokens[0].subject = malformed.capability.issuer;
    assert_refused(
        malformed.validate_authorization_extensions(),
        ThresholdApprovalRefusal::ProposalMismatch,
    );
    let mut duplicate = request.clone();
    duplicate.approval_tokens[0].id = request.approval_tokens[1].id.clone();
    assert_refused(
        duplicate.validate_authorization_extensions(),
        ThresholdApprovalRefusal::DuplicateTokenId,
    );
    duplicate = request.clone();
    duplicate.approval_tokens[0].approver = request.approval_tokens[1].approver;
    assert_refused(
        duplicate.validate_authorization_extensions(),
        ThresholdApprovalRefusal::DuplicateApprover,
    );
    let mut oversized = request.clone();
    oversized.approval_tokens =
        vec![request.approval_tokens[0].clone(); MAX_THRESHOLD_APPROVAL_TOKENS + 1];
    assert_shape(
        oversized.validate_authorization_extensions(),
        &format!("threshold approval set exceeds {MAX_THRESHOLD_APPROVAL_TOKENS} tokens"),
    );
    let mut missing = request.clone();
    missing.threshold_approval_proposal = None;
    assert_shape(
        missing.validate_authorization_extensions(),
        "threshold approval tokens have no signed proposal",
    );
    request.approval_tokens.clear();
    assert_shape(
        request.validate_authorization_extensions(),
        "threshold approval proposal has no approval tokens",
    );
    request.approval_token = singular;
    assert_shape(request.validate_authorization_extensions(), MIXED_APPROVALS);
    Ok(())
}

#[test]
fn approval_identity_rechecks_signed_sets_and_accepts_reordered_resignings() -> TestResult {
    let fixture = ApprovalFixture::new()?;
    let retained = fixture.retained()?;
    let proof = fixture.evidence(&retained);
    let mut request = fixture.request.clone();
    request.approval_token = None;
    let expected = Some(retained.verified_set().approval_set_hash()?);
    assert_eq!(request.approval_artifact_digest(Some(&proof))?, expected);
    let proposal = ThresholdApprovalProposal::sign(
        retained.proposal().body().clone(),
        fixture.snapshot.authorities().capability(),
    )?;
    assert_ne!(proposal.signature, retained.proposal().signature);
    request.threshold_approval_proposal = Some(proposal);
    for (vote, signer) in request
        .approval_tokens
        .iter_mut()
        .zip([&fixture.first, &fixture.second])
    {
        let resigned = GovernedApprovalToken::sign(vote.body(), signer)?;
        assert_ne!(resigned.signature, vote.signature);
        *vote = resigned;
    }
    request.approval_tokens.reverse();
    request.validate_authorization_extensions()?;
    assert_eq!(request.approval_artifact_digest(Some(&proof))?, expected);

    // A distinct valid vote for the same proposal is a different set.
    let mut changed = request.approval_tokens[0].body();
    changed.id.push_str("-changed");
    request.approval_tokens[0] = GovernedApprovalToken::sign(changed, &fixture.second)?;
    verify_approvals(
        &request.approval_tokens,
        retained.proposal(),
        retained.requirement(),
        &fixture.policy_id,
        &fixture.snapshot,
    )?;
    assert_refused(
        request.approval_artifact_digest(Some(&proof)),
        ThresholdApprovalRefusal::ProposalMismatch,
    );
    Ok(())
}

#[test]
fn approval_identity_rejects_untrusted_or_invalid_signatures_on_unchanged_bodies() -> TestResult {
    let fixture = ApprovalFixture::new()?;
    let retained = fixture.retained()?;
    let proof = fixture.evidence(&retained);
    let mut request = fixture.request.clone();
    request.approval_token = None;
    assert_unmatched_evidence(request.approval_artifact_digest(None));
    let wrong_pin = fixture.first.public_key()?.id();
    let wrong = ApprovalArtifactEvidence::Threshold {
        retained: &retained,
        expected_policy_authority: &wrong_pin,
        keys: &fixture.snapshot,
    };
    assert_refused(
        request.approval_artifact_digest(Some(&wrong)),
        ThresholdApprovalRefusal::ProposalMismatch,
    );
    let wrong_role = DisjointRoleKeys::from_pins([(
        AuthorityRole::Subject,
        fixture.snapshot.authorities().capability().public_key()?,
    )])?;
    let wrong = ApprovalArtifactEvidence::Threshold {
        retained: &retained,
        expected_policy_authority: &fixture.policy_id,
        keys: &wrong_role,
    };
    let unresolved = request.approval_artifact_digest(Some(&wrong));
    assert!(
        matches!(
            unresolved,
            Err(chio_core_types::Error::UnresolvedSigner {
                role: AuthorityRole::Capability
            })
        ),
        "{unresolved:?}"
    );

    let mut invalid = request.clone();
    invalid
        .threshold_approval_proposal
        .as_mut()
        .ok_or("missing proposal")?
        .signature = request.approval_tokens[0].signature.clone();
    invalid.validate_authorization_extensions()?;
    assert_refused(
        invalid.approval_artifact_digest(Some(&proof)),
        ThresholdApprovalRefusal::SignatureInvalid,
    );
    invalid = request.clone();
    invalid.approval_tokens[0].signature = request.approval_tokens[1].signature.clone();
    invalid.validate_authorization_extensions()?;
    assert_refused(
        invalid.approval_artifact_digest(Some(&proof)),
        ThresholdApprovalRefusal::SignatureInvalid,
    );
    request.arguments = json!({"record": "other"});
    assert_shape(
        request.approval_artifact_digest(Some(&proof)),
        "approval does not bind the tool request",
    );
    Ok(())
}

#[test]
fn singular_approval_identity_requires_the_original_subject_pin_and_valid_signature() -> TestResult
{
    let fixture = ApprovalFixture::new()?;
    let mut request = fixture.request.clone();
    request.approval_tokens.clear();
    request.threshold_approval_proposal = None;
    let first = fixture.first.public_key()?;
    let second = fixture.second.public_key()?;
    let expected = first.id();
    let other = second.id();
    let keys = DisjointRoleKeys::from_pins([
        (AuthorityRole::Subject, first),
        (AuthorityRole::Subject, second),
    ])?;
    let proof = ApprovalArtifactEvidence::Singular {
        expected_approver: &expected,
        keys: &keys,
    };
    let wrong = ApprovalArtifactEvidence::Singular {
        expected_approver: &other,
        keys: &keys,
    };
    request.validate_authorization_extensions()?;
    assert_eq!(
        request.approval_artifact_digest(Some(&proof))?,
        Some(
            request
                .approval_token
                .as_ref()
                .ok_or("missing approval")?
                .artifact_digest()?
        )
    );
    assert_unmatched_evidence(request.approval_artifact_digest(None));
    let mismatched = request.approval_artifact_digest(Some(&wrong));
    assert!(
        matches!(mismatched, Err(chio_core_types::Error::SignerKeyMismatch)),
        "{mismatched:?}"
    );
    request
        .approval_token
        .as_mut()
        .ok_or("missing approval")?
        .signature = fixture.request.approval_tokens[0].signature.clone();
    let forged = request.approval_artifact_digest(Some(&proof));
    assert!(
        matches!(
            forged,
            Err(chio_core_types::Error::SignatureVerificationFailed)
        ),
        "{forged:?}"
    );
    request.approval_token = None;
    assert_unmatched_evidence(request.approval_artifact_digest(Some(&proof)));
    assert_eq!(request.approval_artifact_digest(None)?, None);
    Ok(())
}
