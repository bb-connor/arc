//! Proposal issuance through the real cumulative-budget admission path.

use super::*;
use crate::kernel::admission_coordinator::{
    CumulativeEnrollment, CumulativeProfile, TestAdmissionEnrollment,
};
use crate::kernel::authorities::KernelAuthoritySnapshot;
use crate::kernel::receipt_identity::ReceiptTenant;
use chio_core_types::crypto::{AuthorityRole, DisjointRoleKeys, KeyId, RoleSigner};

#[path = "threshold_issuance/retained_request.rs"]
mod retained_request;
#[path = "threshold_issuance/session_continuation.rs"]
mod session_continuation;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

enum FixtureOrigin {
    Unenrolled,
    DirectLocal,
}

struct Fixture {
    kernel: ChioKernel,
    request: ToolCallRequest,
    store: StdArc<TestAdmissionOperationStore>,
    invocations: StdArc<AtomicU64>,
    snapshot: StdArc<KernelAuthoritySnapshot>,
    issuer: KeyId,
    subject: KeyId,
    receipt_pin: PublicKey,
    requirement: ThresholdApprovalRequirement,
    approver: RoleSigner,
    vote_keys: DisjointRoleKeys,
}

impl Fixture {
    // Neither a session continuation nor an unsigned capability change has
    // the original direct invocation's authority.
    fn new() -> TestResult<Self> {
        Self::prepare(FixtureOrigin::Unenrolled)
    }

    fn direct() -> TestResult<Self> {
        Self::prepare(FixtureOrigin::DirectLocal)
    }

    fn prepare(origin: FixtureOrigin) -> TestResult<Self> {
        let mut grant = make_grant("durable-server", "mutate");
        grant
            .constraints
            .push(Constraint::RequireCumulativeApprovalAbove {
                threshold: MonetaryAmount {
                    units: 100,
                    currency: "USD".into(),
                },
                approval_budget_id: "threshold-issuance-budget".into(),
                approval_budget_epoch: 1,
                cumulative_approval_root_binding: None,
            });
        let policy = make_scope(vec![grant]);
        let mut config = make_config();
        config.policy_hash = sha256_hex(b"durable-admission-test-policy");
        let issuer = config
            .authorities
            .freeze(AuthorityRole::Capability)?
            .key_id();
        let issuer_pin = config
            .authorities
            .slot_keys()
            .find(|(role, _)| *role == AuthorityRole::Capability)
            .map(|(_, key)| key.clone())
            .ok_or("missing Capability slot")?;
        assert_eq!(issuer_pin.id(), issuer);
        let receipt_pin = config
            .authorities
            .slot_keys()
            .find(|(role, _)| *role == AuthorityRole::Receipt)
            .map(|(_, key)| key.clone())
            .ok_or("missing Receipt slot")?;
        assert!(config
            .capability_trust_roots
            .insert(issuer, scope_hash(&policy)?)
            .is_none());

        let subject = make_keypair().public_key();
        let reviewer = CoreKeypair::from_seed(&[71; 32]);
        let requirement = ThresholdApprovalRequirement::new(
            config.policy_hash.clone(),
            1,
            vec![ThresholdApproverIdentity {
                identifier: "threshold-reviewer".into(),
                public_key: reviewer.public_key(),
            }],
            "threshold-issuance-directory-v1".into(),
            120,
        )?;
        let vote_keys = DisjointRoleKeys::from_pins(
            config
                .authorities
                .slot_keys()
                .map(|(role, key)| (role, key.clone()))
                .chain([
                    (AuthorityRole::Subject, subject.clone()),
                    (AuthorityRole::Subject, reviewer.public_key()),
                ]),
        )?;
        let approver = RoleSigner::new(AuthorityRole::Subject, StdArc::new(reviewer));
        let mut kernel = ChioKernel::new_with_clock(config, chio_test_support::clock::clock())?;
        let snapshot = kernel.authority_snapshot();
        assert_eq!(
            kernel.threshold_proposal_signing_key(&snapshot)?.id(),
            issuer
        );
        kernel.enable_unsafe_ephemeral_financial_dispatch_for_development();
        let enrollment = TestAdmissionEnrollment::empty();
        // Only a direct invocation is pre-enrolled. A session request is
        // admitted for real, so host custody keeps what the kernel retains.
        let (store, invocations) = match origin {
            FixtureOrigin::DirectLocal => install_threshold_store(&mut kernel, &enrollment)?,
            FixtureOrigin::Unenrolled => install_threshold_store(
                &mut kernel,
                &crate::test_support::RetainedTestOrigins::new(),
            )?,
        };
        kernel.set_threshold_approval_requirement_resolver(StdArc::new(FixedThresholdRequirement(
            requirement.clone(),
        )));
        let capability = kernel.issue_capability(&subject, policy.clone(), 300)?;
        let verified = kernel.verify_capability_full_pre_admit(
            &snapshot,
            &capability,
            None,
            kernel.read_authority_time()?.as_secs(),
        )?;
        assert_eq!(verified.issuer(), issuer);
        assert_eq!(verified.subject(), subject.id());
        assert!(verified.matches_verified_token_body(&capability));
        let mut request = make_request_with_arguments(
            "threshold-issuance-request",
            &capability,
            "mutate",
            "durable-server",
            serde_json::json!({"record":"ledger-7","value":"settled"}),
        );
        assert_eq!(request.agent_id, subject.id().to_hex());
        let mut intent = GovernedTransactionIntent {
            id: "threshold-issuance-intent".into(),
            server_id: request.server_id.clone(),
            tool_name: request.tool_name.clone(),
            purpose: "authorize a bounded mutation".into(),
            max_amount: Some(MonetaryAmount {
                units: 100,
                currency: "USD".into(),
            }),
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
            &request.capability,
            &request.arguments,
            &request.request_id,
            kernel.policy_hash(),
            "threshold-issuance-test",
        )?;
        request.governed_intent = Some(intent.clone());
        if matches!(origin, FixtureOrigin::DirectLocal) {
            kernel.install_test_cumulative_observer(enrollment.clone())?;
            enrollment.enroll_cumulative_local(
                &kernel,
                snapshot.clone(),
                &request,
                &verified,
                CumulativeEnrollment {
                    profile: CumulativeProfile::ThresholdIssuance,
                    tenant: ReceiptTenant::LocalSystem,
                    policy: &policy,
                    issuer: &issuer_pin,
                    subject: &subject,
                    intent: Some(&intent),
                    requirement: Some(&requirement),
                },
            )?;
        }
        Ok(Self {
            kernel,
            request,
            store,
            invocations,
            snapshot,
            issuer,
            subject: subject.id(),
            receipt_pin,
            requirement,
            approver,
            vote_keys,
        })
    }

    fn verify_proposal(&self, proposal: &ThresholdApprovalProposal) -> TestResult {
        assert_eq!(proposal.body.subject, self.subject);
        assert_eq!(proposal.body.policy_authority, self.issuer);
        assert!(proposal.verify_signature(&self.issuer, self.snapshot.as_ref())?);
        Ok(())
    }

    fn pending(&mut self) -> TestResult<ThresholdApprovalProposal> {
        let response = self.kernel.evaluate_tool_call_blocking(&self.request)?;
        assert_eq!(
            response.verdict,
            Verdict::PendingApproval,
            "{:?}",
            response.reason
        );
        assert_eq!(self.invocations.load(Ordering::SeqCst), 0);
        assert_eq!(response.request_id, self.request.request_id);
        assert!(response
            .receipt
            .verify_signature_for_subject(&self.receipt_pin, &self.subject)?);
        let Some(ToolCallOutput::Value(value)) = response.output else {
            return Err("pending response omitted its proposal".into());
        };
        assert_eq!(
            response.receipt.content_hash,
            sha256_hex(&canonical_json_bytes(&value)?)
        );
        let proposal: ThresholdApprovalProposal = serde_json::from_value(value)?;
        assert_eq!(
            self.store.operation().state(),
            AdmissionOperationState::ApprovalRequired
        );
        assert_eq!(self.store.operation().threshold_proposal(), Some(&proposal));
        assert_eq!(
            self.store.operation().threshold_approval_requirement(),
            Some(&self.requirement)
        );
        self.verify_proposal(&proposal)?;
        let intent = self
            .request
            .governed_intent
            .as_ref()
            .ok_or("missing original intent")?;
        let body = proposal.body();
        assert_eq!(
            body.proposal_id,
            self.store.operation().binding().operation_id().as_str()
        );
        assert_eq!(body.request_id, self.request.request_id);
        assert_eq!(body.governed_intent_hash, intent.binding_hash()?);
        assert_eq!(
            body.authorizing_capability_digest,
            sha256_hex(&canonical_json_bytes(&self.request.capability)?)
        );
        assert_eq!(body.policy_hash, self.requirement.policy_hash);
        assert_eq!(body.threshold, self.requirement.threshold);
        assert_eq!(
            body.eligible_set_digest,
            self.requirement.eligible_set_digest
        );
        assert_eq!(
            body.proposal_deadline,
            ThresholdApprovalProposalBody::proposal_deadline(
                body.proposal_created_at,
                self.requirement.timeout_seconds,
                self.request.capability.expires_at,
                intent.governed_operation_expires_at(),
            )?
        );
        Ok(proposal)
    }
}

#[test]
fn classical_boot_preserves_canonical_proposal() -> TestResult {
    let mut fixture = Fixture::direct()?;
    let proposal = fixture.pending()?;
    assert_ne!(proposal.body.policy_authority, fixture.receipt_pin.id());
    let resigned = fixture
        .kernel
        .sign_threshold_proposal(&fixture.snapshot, proposal.body.clone())?;
    fixture.verify_proposal(&resigned)?;
    assert_ne!(proposal.signature, resigned.signature);
    assert_eq!(
        canonical_json_bytes(proposal.body())?,
        canonical_json_bytes(resigned.body())?
    );
    assert_eq!(proposal.artifact_digest()?, resigned.artifact_digest()?);
    Ok(())
}

#[test]
fn cumulative_proposal_clock_refreshes_stale_admission_time() -> TestResult {
    let mut fixture = Fixture::direct()?;
    let proposal = fixture.pending()?;
    let operation = fixture.store.operation();
    let requirement = fixture.kernel.revalidated_threshold_requirement(
        &fixture.request,
        &operation,
        current_unix_timestamp(),
    )?;
    assert_eq!(requirement, &fixture.requirement);
    fixture.kernel.validate_cumulative_threshold_proposal(
        &fixture.snapshot,
        &fixture.request,
        &proposal,
        requirement,
        proposal.body.proposal_created_at - 1,
    )?;
    Ok(())
}

#[test]
fn cumulative_proposal_clock_rechecks_expiry_after_policy_lookup() -> TestResult {
    let mut fixture = Fixture::direct()?;
    let proposal = fixture.pending()?;
    let operation = fixture.store.operation();
    let requirement = fixture.kernel.revalidated_threshold_requirement(
        &fixture.request,
        &operation,
        current_unix_timestamp(),
    )?;
    assert_eq!(requirement, &fixture.requirement);
    let _clock = chio_test_support::clock::scope_unix_secs(proposal.body.proposal_deadline);
    assert!(
        fixture
            .kernel
            .validate_cumulative_threshold_proposal(
                &fixture.snapshot,
                &fixture.request,
                &proposal,
                requirement,
                proposal.body.proposal_created_at,
            )
            .is_err(),
        "stale admission time admitted an expired proposal"
    );
    Ok(())
}

#[test]
fn expired_parked_approval_replays_one_canonical_terminal_refusal() -> TestResult {
    let mut fixture = Fixture::direct()?;
    let proposal = fixture.pending()?;
    let parked = fixture.store.operation();
    let pending_receipts = fixture.kernel.receipt_log().receipts();
    assert_eq!(pending_receipts.len(), 1);
    assert!(proposal.body.proposal_deadline < fixture.request.capability.expires_at);
    let _clock = chio_test_support::clock::scope_unix_secs(proposal.body.proposal_deadline);

    let initial = fixture
        .kernel
        .evaluate_tool_call_blocking(&fixture.request)?;
    assert_eq!(initial.verdict, Verdict::Deny);
    assert_eq!(
        initial.reason.as_deref(),
        Some("approval proposal deadline elapsed before dispatch")
    );
    assert!(initial.output.is_none());
    assert!(initial.execution_nonce.is_none());
    assert!(initial
        .receipt
        .verify_signature_for_subject(&fixture.receipt_pin, &fixture.subject)?);
    let terminal = fixture.store.operation();
    assert_eq!(
        terminal.state(),
        AdmissionOperationState::CompensatedBeforeDispatch
    );
    assert_eq!(terminal.binding(), parked.binding());
    assert_eq!(terminal.threshold_proposal(), Some(&proposal));
    assert!(terminal.dispatch_commit().is_none());
    let Some(AdmissionTerminalReplay::Receipt { receipt_id, .. }) = terminal.terminal_replay()
    else {
        return Err("expired approval omitted its terminal receipt binding".into());
    };
    assert_eq!(receipt_id.as_str(), initial.receipt.id);
    assert_ne!(initial.receipt.id, pending_receipts[0].id);
    let stored = fixture
        .kernel
        .load_durable_admission_receipt(receipt_id.as_str())?
        .ok_or("expired approval omitted its canonical terminal receipt")?;
    let canonical = canonical_json_bytes(&stored)?;
    assert_eq!(canonical_json_bytes(&initial.receipt)?, canonical);
    let metadata: crate::admission_operation::AdmissionReceiptMetadataV1 = serde_json::from_value(
        stored
            .metadata
            .as_ref()
            .and_then(|metadata| {
                metadata.get(crate::admission_operation::ADMISSION_RECEIPT_METADATA_KEY)
            })
            .cloned()
            .ok_or("terminal receipt omitted its admission metadata")?,
    )?;
    assert_eq!(&metadata.operation_id, parked.binding().operation_id());
    assert_eq!(
        &metadata.request_binding_hash,
        parked.binding().request_binding_hash()
    );
    assert_eq!(metadata.projected_state, terminal.state());
    assert_eq!(metadata.projected_operation_version, terminal.version());

    for _ in 0..2 {
        let replay = fixture
            .kernel
            .evaluate_tool_call_blocking(&fixture.request)?;
        assert_eq!(replay.request_id, initial.request_id);
        assert_eq!(replay.verdict, initial.verdict);
        assert_eq!(replay.reason, initial.reason);
        assert_eq!(replay.output, initial.output);
        assert_eq!(replay.terminal_state, initial.terminal_state);
        assert!(replay.execution_nonce.is_none());
        assert_eq!(canonical_json_bytes(&replay.receipt)?, canonical);
        let retained = fixture
            .kernel
            .load_durable_admission_receipt(receipt_id.as_str())?
            .ok_or("replay lost the canonical terminal receipt")?;
        assert_eq!(canonical_json_bytes(&retained)?, canonical);
        assert_eq!(fixture.store.operation(), terminal);
    }
    assert_eq!(fixture.invocations.load(Ordering::SeqCst), 0);
    let receipts = fixture.kernel.receipt_log().receipts();
    assert_eq!(receipts.len(), 2);
    assert_eq!(
        canonical_json_bytes(&receipts[0])?,
        canonical_json_bytes(&pending_receipts[0])?
    );
    let terminal_receipts = receipts
        .iter()
        .filter(|receipt| receipt.id != pending_receipts[0].id)
        .collect::<Vec<_>>();
    assert_eq!(terminal_receipts.len(), 1);
    assert_eq!(canonical_json_bytes(terminal_receipts[0])?, canonical);
    Ok(())
}

#[test]
fn cumulative_proposal_clock_does_not_trust_future_artifact_time() -> TestResult {
    let mut fixture = Fixture::direct()?;
    let proposal = fixture.pending()?;
    let operation = fixture.store.operation();
    let requirement = fixture.kernel.revalidated_threshold_requirement(
        &fixture.request,
        &operation,
        current_unix_timestamp(),
    )?;
    assert_eq!(requirement, &fixture.requirement);
    let now = proposal.body.proposal_created_at;
    let _clock = chio_test_support::clock::scope_unix_secs(now);
    let mut body = proposal.body;
    body.proposal_created_at += 60;
    body.proposal_deadline = ThresholdApprovalProposalBody::proposal_deadline(
        body.proposal_created_at,
        requirement.timeout_seconds,
        fixture.request.capability.expires_at,
        None,
    )?;
    let future = fixture
        .kernel
        .sign_threshold_proposal(&fixture.snapshot, body)?;
    fixture.verify_proposal(&future)?;
    assert!(
        fixture
            .kernel
            .validate_cumulative_threshold_proposal(
                &fixture.snapshot,
                &fixture.request,
                &future,
                requirement,
                now,
            )
            .is_err(),
        "artifact time advanced the trusted validation clock"
    );
    Ok(())
}

impl Fixture {
    /// Session tool calls require an authenticated anchor that names a tenant.
    fn open_tenant_session(&self, tenant: &str) -> TestResult<SessionId> {
        let session_id = self.kernel.open_session(
            self.request.agent_id.clone(),
            vec![self.request.capability.clone()],
        )?;
        self.kernel.set_session_auth_context(
            &session_id,
            super::multi_tenant_receipt::oauth_auth_with_enterprise_tenant(tenant),
        )?;
        self.kernel.activate_session(&session_id)?;
        Ok(session_id)
    }

    fn approve(&mut self, proposal: ThresholdApprovalProposal) -> TestResult {
        self.verify_proposal(&proposal)?;
        let reviewer = self
            .requirement
            .eligible_approvers
            .first()
            .ok_or("missing enrolled reviewer")?
            .public_key
            .id();
        let vote = GovernedApprovalToken::sign(
            GovernedApprovalTokenBody {
                id: "threshold-issuance-vote".into(),
                approver: reviewer,
                subject: self.subject,
                governed_intent_hash: proposal.body.governed_intent_hash.clone(),
                request_id: self.request.request_id.clone(),
                threshold_proposal_hash: Some(proposal.artifact_digest()?),
                issued_at: proposal.body.proposal_created_at,
                expires_at: proposal.body.proposal_deadline,
                decision: GovernedApprovalDecision::Approved,
            },
            &self.approver,
        )?;
        assert!(vote.verify_signature(&reviewer, &self.vote_keys)?);
        self.request.approval_tokens = vec![vote];
        self.request.threshold_approval_proposal = Some(proposal);
        Ok(())
    }

    fn dispatch_and_retry_once(&self) -> TestResult {
        let original_operation = self.store.operation();
        for _ in 0..2 {
            let response = self.kernel.evaluate_tool_call_blocking(&self.request)?;
            assert_eq!(response.verdict, Verdict::Allow, "{:?}", response.reason);
            assert_eq!(self.invocations.load(Ordering::SeqCst), 1);
            assert_eq!(
                self.store.operation().binding().operation_id(),
                original_operation.binding().operation_id()
            );
            assert_eq!(
                self.store.operation().budget_hold_id(),
                original_operation.budget_hold_id()
            );
        }
        let operation = self.store.operation();
        let usage = crate::budget_store::BudgetStore::get_cumulative_approval_operation_usage(
            self.store.budget_store().as_ref(),
            operation.binding().operation_id().as_str(),
        )?
        .ok_or("cumulative usage missing")?;
        assert_eq!(
            usage.state,
            crate::budget_store::BudgetCumulativeApprovalState::Captured
        );
        Ok(())
    }

    fn assert_pending_unchanged(&self, proposal: &ThresholdApprovalProposal) -> TestResult {
        let operation = self.store.operation();
        assert_eq!(operation.state(), AdmissionOperationState::ApprovalRequired);
        assert_eq!(operation.threshold_proposal(), Some(proposal));
        assert_eq!(self.invocations.load(Ordering::SeqCst), 0);
        let usage = crate::budget_store::BudgetStore::get_cumulative_approval_operation_usage(
            self.store.budget_store().as_ref(),
            operation.binding().operation_id().as_str(),
        )?
        .ok_or("pending cumulative usage missing")?;
        assert_eq!(
            usage.state,
            crate::budget_store::BudgetCumulativeApprovalState::PendingApproval
        );
        Ok(())
    }
}

#[test]
fn classical_installed_proposal_dispatches_and_replays_once() -> TestResult {
    let mut fixture = Fixture::direct()?;
    let proposal = fixture.pending()?;
    fixture.approve(proposal)?;
    fixture.dispatch_and_retry_once()
}

#[test]
fn pending_retry_rechecks_current_directory() -> TestResult {
    let mut fixture = Fixture::direct()?;
    let proposal = fixture.pending()?;
    fixture
        .kernel
        .set_threshold_approval_requirement_resolver(StdArc::new(FixedThresholdRequirement(
            ThresholdApprovalRequirement::new(
                fixture.kernel.config.policy_hash.clone(),
                1,
                vec![ThresholdApproverIdentity {
                    identifier: "threshold-reviewer".into(),
                    public_key: CoreKeypair::from_seed(&[72; 32]).public_key(),
                }],
                "threshold-issuance-directory-v2".into(),
                120,
            )?,
        )));
    let receipts = fixture.kernel.receipt_log().len();
    let error = fixture
        .kernel
        .evaluate_tool_call_blocking(&fixture.request)
        .expect_err("changed policy cannot terminalize the pending approval");
    assert!(
        matches!(error, KernelError::GovernedTransactionDenied(ref reason)
        if reason == "retained threshold approval requirement no longer matches active policy"),
        "{error:?}"
    );
    assert_eq!(fixture.kernel.receipt_log().len(), receipts);
    assert_eq!(
        fixture.store.operation().threshold_proposal(),
        Some(&proposal)
    );
    assert_eq!(fixture.invocations.load(Ordering::SeqCst), 0);
    fixture.assert_pending_unchanged(&proposal)
}

// A single registry supplies the store and both original-provider slots.
// Installation alone never enrolls a request.
fn install_threshold_store<O>(
    kernel: &mut ChioKernel,
    enrollment: &StdArc<O>,
) -> TestResult<(StdArc<TestAdmissionOperationStore>, StdArc<AtomicU64>)>
where
    O: crate::admission_operation::OriginalAdmissionAuthorities
        + crate::OriginalToolRecoveries
        + 'static,
{
    use super::durable_admission::{admission_test_fence, DurableAdmissionCheckingServer};
    let fence = admission_test_fence();
    let store = StdArc::new(TestAdmissionOperationStore::new(
        fence.clone(),
        enrollment.clone(),
    ));
    kernel.set_durable_admission_store(
        store.clone(),
        store.clone(),
        fence,
        enrollment.clone(),
        enrollment.clone(),
    )?;
    kernel.set_budget_store_handle(store.budget_store());
    let invocations = StdArc::new(AtomicU64::new(0));
    kernel.register_tool_server(Box::new(DurableAdmissionCheckingServer {
        id: "durable-server".into(),
        tools: vec!["mutate".into()],
        invocations: invocations.clone(),
        store: store.clone(),
    }));
    Ok((store, invocations))
}
