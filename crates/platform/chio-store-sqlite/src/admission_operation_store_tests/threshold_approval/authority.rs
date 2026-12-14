use super::*;
use chio_core::capability::governance::{
    verify_approvals, ApprovalSetBody, GovernedApprovalDecision, GovernedApprovalToken,
    GovernedApprovalTokenBody, ThresholdApprovalProposal, ThresholdApprovalProposalBody,
    THRESHOLD_APPROVAL_PROPOSAL_SCHEMA,
};
use chio_core::capability::threshold_approval::{
    ThresholdApprovalRefusal, ThresholdApprovalRequirement, ThresholdApproverIdentity,
};
use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, KeyId, PublicKey, RoleSigner, Signer};
use chio_kernel::admission_operation::{OriginalThresholdAuthority, OriginalThresholdRoute};

// The store only receives the public selection made before begin. Neither the
// incoming reservation nor a row read during recovery may enroll a new key.
struct Selection {
    route: OriginalThresholdRoute,
    binding: AdmissionOperationBindingV1,
    proposal: ThresholdApprovalProposal,
    requirement: ThresholdApprovalRequirement,
    policy_id: KeyId,
    keys: Arc<DisjointRoleKeys>,
}

impl Selection {
    fn authority(
        &self,
        usage: AdmissionAuthorityUse,
    ) -> Result<OriginalThresholdAuthority, AdmissionOperationStoreError> {
        OriginalThresholdAuthority::new(
            &self.binding,
            usage,
            self.route,
            &self.proposal,
            &self.requirement,
            &self.policy_id,
            self.keys.clone(),
        )
    }
}

#[derive(Default)]
pub(in crate::admission_operation_store::tests) struct ThresholdOriginals(Mutex<Vec<Selection>>);

impl ThresholdOriginals {
    pub(in crate::admission_operation_store::tests) fn resolve(
        &self,
        binding: &AdmissionOperationBindingV1,
        usage: AdmissionAuthorityUse,
    ) -> Result<OriginalThresholdAuthority, AdmissionOperationStoreError> {
        self.0
            .lock()
            .map_err(|_| AdmissionOperationStoreError::Fenced)?
            .iter()
            .find(|selected| &selected.binding == binding)
            .ok_or(AdmissionOperationStoreError::Fenced)?
            .authority(usage)
    }

    fn enroll(&self, selection: Selection) -> AnchoredTestResult {
        selection.authority(AdmissionAuthorityUse::Fresh)?;
        let mut originals = self.0.lock().map_err(|_| "threshold custody unavailable")?;
        if originals
            .iter()
            .any(|entry| entry.binding.operation_id() == selection.binding.operation_id())
        {
            return Err("duplicate original threshold selection".into());
        }
        originals.push(selection);
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(super) struct Window {
    pub(super) created_at: u64,
    pub(super) issued_at: u64,
    pub(super) expires_at: u64,
}

impl Window {
    pub(super) fn live(created_at: u64) -> Self {
        Self {
            created_at,
            issued_at: created_at,
            expires_at: created_at + 300,
        }
    }
}

// Keep signing capability in the test driver only. Each repeat signs the same
// approved body with fresh randomness. Use the original roster on every pass.
pub(super) struct Plan {
    route: OriginalThresholdRoute,
    snapshot: Arc<chio_kernel::KernelAuthoritySnapshot>,
    keys: Arc<DisjointRoleKeys>,
    policy_id: KeyId,
    approvers: [RoleSigner; 2],
    pub(super) proposal: ThresholdApprovalProposalBody,
    pub(super) requirement: ThresholdApprovalRequirement,
    token_ids: [String; 2],
    window: Window,
}

impl Plan {
    pub(super) fn new(
        originals: &AnchoredOriginals,
        operation: &AdmissionOperationV1,
        subject: &PublicKey,
        intent_hash: String,
        proposal_id: &str,
        token_ids: [&str; 2],
        window: Window,
    ) -> AnchoredTestResult<Self> {
        let binding = operation.binding();
        let snapshot = originals.snapshot.clone();
        let policy = snapshot.authorities().capability().public_key()?;
        let policy_id = policy.id();
        let approvers: [RoleSigner; 2] = std::array::from_fn(|_| {
            RoleSigner::new(AuthorityRole::Subject, Arc::new(Keypair::generate()))
        });
        let mut pins = vec![
            (AuthorityRole::Capability, policy),
            (AuthorityRole::Subject, subject.clone()),
        ];
        let mut eligible = Vec::new();
        for (index, signer) in approvers.iter().enumerate() {
            let public_key = signer.public_key()?;
            pins.push((AuthorityRole::Subject, public_key.clone()));
            eligible.push(ThresholdApproverIdentity {
                identifier: format!("threshold-approver-{index}"),
                public_key,
            });
        }
        let keys = Arc::new(DisjointRoleKeys::from_pins(pins)?);
        let requirement = ThresholdApprovalRequirement::new(
            binding.policy_hash().as_str().into(),
            2,
            eligible,
            "threshold-directory-v1".into(),
            300,
        )?;
        let proposal = ThresholdApprovalProposalBody {
            schema: THRESHOLD_APPROVAL_PROPOSAL_SCHEMA.into(),
            proposal_id: proposal_id.into(),
            request_id: binding.request_id().as_str().into(),
            governed_intent_hash: intent_hash,
            subject: subject.id(),
            authorizing_capability_digest: binding.authorization_capability_hash().as_str().into(),
            policy_hash: requirement.policy_hash().into(),
            threshold: requirement.required(),
            eligible_set_digest: requirement.eligible_set_digest().into(),
            proposal_created_at: window.created_at,
            proposal_deadline: window.created_at + requirement.proposal_timeout_seconds(),
            policy_authority: policy_id,
        };
        Ok(Self {
            route: OriginalThresholdRoute::Direct,
            snapshot,
            keys,
            policy_id,
            approvers,
            proposal,
            requirement,
            token_ids: token_ids.map(str::to_owned),
            window,
        })
    }

    pub(super) fn parked_for(mut self, operation: &AdmissionOperationV1) -> Self {
        self.route = OriginalThresholdRoute::CumulativeParked;
        self.proposal.proposal_id = operation.binding().operation_id().as_str().to_owned();
        self
    }

    pub(super) fn enroll(
        &self,
        originals: &AnchoredOriginals,
        prepared: &AdmissionOperationV1,
    ) -> AnchoredTestResult<ThresholdApprovalReplayReservationV1> {
        originals.resolve(prepared.binding(), AdmissionAuthorityUse::Fresh)?;
        let proposal = self.signed_proposal()?;
        let reservation = self.reserve_signed(proposal.clone())?;
        originals.thresholds.enroll(Selection {
            route: self.route,
            binding: prepared.binding().clone(),
            proposal,
            requirement: self.requirement.clone(),
            policy_id: self.policy_id,
            keys: self.keys.clone(),
        })?;
        Ok(reservation)
    }

    fn signed_proposal(&self) -> AnchoredTestResult<ThresholdApprovalProposal> {
        Ok(ThresholdApprovalProposal::sign(
            self.proposal.clone(),
            self.snapshot.authorities().capability(),
        )?)
    }

    pub(super) fn sign(&self) -> AnchoredTestResult<ThresholdApprovalReplayReservationV1> {
        self.reserve_signed(self.signed_proposal()?)
    }

    fn votes(
        &self,
        proposal: &ThresholdApprovalProposal,
    ) -> AnchoredTestResult<Vec<GovernedApprovalToken>> {
        let hash = proposal.proposal_hash()?;
        let mut tokens = Vec::new();
        for (approver, id) in self.approvers.iter().zip(&self.token_ids) {
            tokens.push(GovernedApprovalToken::sign(
                GovernedApprovalTokenBody {
                    id: id.clone(),
                    approver: approver.public_key()?.id(),
                    subject: self.proposal.subject,
                    governed_intent_hash: self.proposal.governed_intent_hash.clone(),
                    request_id: self.proposal.request_id.clone(),
                    threshold_proposal_hash: Some(hash.clone()),
                    issued_at: self.window.issued_at,
                    expires_at: self.window.expires_at,
                    decision: GovernedApprovalDecision::Approved,
                },
                approver,
            )?);
        }
        Ok(tokens)
    }

    fn reserve_signed(
        &self,
        proposal: ThresholdApprovalProposal,
    ) -> AnchoredTestResult<ThresholdApprovalReplayReservationV1> {
        let tokens = self.votes(&proposal)?;
        let verified = verify_approvals(
            &tokens,
            &proposal,
            &self.requirement,
            &self.policy_id,
            self.keys.as_ref(),
        )?;
        let set = ApprovalSetBody::new(&verified, &proposal)?;
        Ok(ThresholdApprovalReplayReservationV1::new(
            proposal,
            tokens,
            set,
            &self.requirement,
            &self.policy_id,
            self.keys.as_ref(),
        )?)
    }
}

#[test]
fn two_signatures_by_one_eligible_key_cannot_reserve_two_votes() -> AnchoredTestResult {
    let (fixture, originals) = anchored_fixture()?;
    let now = now_ms();
    let operation = prepared_operation(
        &fixture.fence,
        AdmissionOperationKind::GovernedActiveResponse,
        "threshold-duplicate-vote",
        "threshold-capability",
    );
    let plan = approval_plan(
        &originals,
        &operation,
        "threshold-duplicate",
        ["first-vote", "second-vote"],
        Window::live(now / 1_000),
    );
    let legitimate = enroll_and_begin(&fixture, &originals, &operation, &plan, now);
    let proposal = legitimate.proposal();
    let votes = plan.votes(proposal)?;
    let first = votes.first().ok_or("missing first vote")?;
    let mut duplicate = first.body();
    duplicate.id = "other-id".into();
    let [signer, _] = &plan.approvers;
    let second = GovernedApprovalToken::sign(duplicate, signer)?;
    assert_ne!(first.signature, second.signature);
    assert_ne!(first.id, second.id);
    assert_eq!(first.approver, second.approver);
    let repeated = vec![first.clone(), second];
    let expected = signer.public_key()?.id();
    for token in &repeated {
        assert!(token.verify_signature_at(&expected, now / 1_000, plan.keys.as_ref())?);
    }
    assert!(matches!(
        verify_approvals(
            &repeated,
            proposal,
            &plan.requirement,
            &plan.policy_id,
            plan.keys.as_ref(),
        ),
        Err(chio_core::Error::ThresholdApprovalRefused(
            ThresholdApprovalRefusal::DuplicateApprover
        ))
    ));
    assert!(ThresholdApprovalReplayReservationV1::new(
        proposal.clone(),
        repeated,
        legitimate.verified_set().clone(),
        &plan.requirement,
        &plan.policy_id,
        plan.keys.as_ref(),
    )
    .is_err());
    let reserved = reserve(&fixture, &operation, &legitimate, now)?;
    assert_eq!(reserved.state(), AdmissionOperationState::ApprovalReserved);
    Ok(())
}

#[test]
fn a_valid_quorum_cannot_select_another_capability_signer() -> AnchoredTestResult {
    let (fixture, originals) = anchored_fixture()?;
    let now = now_ms();
    let operation = prepared_operation(
        &fixture.fence,
        AdmissionOperationKind::GovernedActiveResponse,
        "threshold-policy-request",
        "threshold-policy-capability",
    );
    let subject = Keypair::generate().public_key();
    let plan = Plan::new(
        &originals,
        &operation,
        &subject,
        sha256_hex(b"threshold-intent"),
        "threshold-pinned-proposal",
        ["threshold-vote-a", "threshold-vote-b"],
        Window::live(now / 1_000),
    )?;
    originals.enroll(&operation)?;
    let original = plan.enroll(&originals, &operation)?;
    assert!(plan.enroll(&originals, &operation).is_err());
    fixture.store.begin(&operation, &fixture.fence, now)?;

    // Both packets use the same subject, policy, request, intent and eligible
    // voters. Only the independently selected policy signer differs.
    let other = RoleSigner::new(AuthorityRole::Capability, Arc::new(Keypair::generate()));
    let other_pin = other.public_key()?.id();
    let [left, right] = &plan.approvers;
    let keys = DisjointRoleKeys::from_pins([
        (AuthorityRole::Capability, other.public_key()?),
        (AuthorityRole::Subject, subject),
        (AuthorityRole::Subject, left.public_key()?),
        (AuthorityRole::Subject, right.public_key()?),
    ])?;
    assert_ne!(other_pin, plan.policy_id);
    let mut body = plan.proposal.clone();
    body.policy_authority = other_pin;
    let proposal = ThresholdApprovalProposal::sign(body, &other)?;
    let votes = plan.votes(&proposal)?;
    let alternate = ThresholdApprovalReplayReservationV1::from_evidence(
        proposal,
        votes,
        &plan.requirement,
        &other_pin,
        &keys,
    )?;
    let attempt = reservation_command(&fixture, &operation, &alternate, now);
    assert!(fixture
        .store
        .reserve_threshold_approval_and_commit_admission(&attempt, &alternate, now)
        .is_err());
    assert_eq!(
        fixture
            .store
            .load_by_operation_id(operation.binding().operation_id())?
            .as_ref(),
        Some(&operation)
    );
    let valid = command(
        &operation,
        attempt.recovery_lease().clone(),
        direct_attachments(&original),
        AdmissionOperationState::ApprovalReserved,
        None,
    );
    assert!(matches!(
        fixture
            .store
            .reserve_threshold_approval_and_commit_admission(&valid, &original, now)?,
        AdmissionCommandResult::Applied(_)
    ));
    Ok(())
}
