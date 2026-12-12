//! Proposal issuance through the real cumulative-budget admission path.

use super::*;
use chio_core::SigningAlgorithm;

#[path = "threshold_issuance/retained_request.rs"]
mod retained_request;
#[path = "threshold_issuance/session_continuation.rs"]
mod session_continuation;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Fixture {
    kernel: ChioKernel,
    request: ToolCallRequest,
    store: StdArc<TestAdmissionOperationStore>,
    invocations: StdArc<AtomicU64>,
    approver: CoreKeypair,
}

impl Fixture {
    fn new() -> TestResult<Self> {
        let (mut kernel, mut request, store, invocations) =
            durable_admission_fixture("threshold-issuance-request");
        let approver = CoreKeypair::from_seed(&[71; 32]);
        kernel.set_threshold_approval_requirement_resolver(StdArc::new(FixedThresholdRequirement(
            ThresholdApprovalRequirement::new(
                kernel.config.policy_hash.clone(),
                1,
                vec![ThresholdApproverIdentity {
                    identifier: "threshold-reviewer".into(),
                    public_key: approver.public_key(),
                }],
                "threshold-issuance-directory-v1".into(),
                120,
            )?,
        )));
        let mut body = request.capability.body();
        body.scope.grants[0]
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
        request.capability = CapabilityToken::sign(body, &kernel.config.keypair)?;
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
        request.governed_intent = Some(intent);
        Ok(Self {
            kernel,
            request,
            store,
            invocations,
            approver,
        })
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
        let Some(ToolCallOutput::Value(value)) = response.output else {
            return Err("pending response omitted its proposal".into());
        };
        let proposal: ThresholdApprovalProposal = serde_json::from_value(value)?;
        assert_eq!(
            self.store.operation().state(),
            AdmissionOperationState::ApprovalRequired
        );
        assert_eq!(self.store.operation().threshold_proposal(), Some(&proposal));
        assert!(proposal.verify_integrity_embedded_key()?);
        Ok(proposal)
    }
}

#[test]
fn classical_boot_preserves_canonical_proposal() -> TestResult {
    let mut fixture = Fixture::new()?;
    let key = fixture.kernel.receipt_signing_public_key()?;
    assert_eq!(key.algorithm(), SigningAlgorithm::Ed25519);
    let proposal = fixture.pending()?;
    assert_eq!(proposal.body.policy_authority, key);
    let legacy =
        ThresholdApprovalProposal::sign(proposal.body.clone(), &fixture.kernel.config.keypair)?;
    assert_eq!(
        canonical_json_bytes(&proposal)?,
        canonical_json_bytes(&legacy)?
    );
    Ok(())
}

#[test]
fn cumulative_proposal_clock_refreshes_stale_admission_time() -> TestResult {
    let mut fixture = Fixture::new()?;
    let proposal = fixture.pending()?;
    let requirement = fixture
        .kernel
        .threshold_approval_requirement(&fixture.request, current_unix_timestamp())?;
    fixture.kernel.validate_cumulative_threshold_proposal(
        &fixture.request,
        &proposal,
        &requirement,
        proposal.body.proposal_created_at - 1,
    )?;
    Ok(())
}

#[test]
fn cumulative_proposal_clock_rechecks_expiry_after_policy_lookup() -> TestResult {
    let mut fixture = Fixture::new()?;
    let proposal = fixture.pending()?;
    let requirement = fixture
        .kernel
        .threshold_approval_requirement(&fixture.request, current_unix_timestamp())?;
    let _clock = chio_test_support::clock::scope_unix_secs(proposal.body.proposal_deadline);
    assert!(
        fixture
            .kernel
            .validate_cumulative_threshold_proposal(
                &fixture.request,
                &proposal,
                &requirement,
                proposal.body.proposal_created_at,
            )
            .is_err(),
        "stale admission time admitted an expired proposal"
    );
    Ok(())
}

#[test]
fn expired_parked_approval_replays_one_canonical_terminal_refusal() -> TestResult {
    let mut fixture = Fixture::new()?;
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
    assert!(initial.receipt.verify_integrity_embedded_key()?);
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
    let mut fixture = Fixture::new()?;
    let proposal = fixture.pending()?;
    let requirement = fixture
        .kernel
        .threshold_approval_requirement(&fixture.request, current_unix_timestamp())?;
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
    let future = ThresholdApprovalProposal::sign(body, &fixture.kernel.config.keypair)?;
    assert!(
        fixture
            .kernel
            .validate_cumulative_threshold_proposal(&fixture.request, &future, &requirement, now,)
            .is_err(),
        "artifact time advanced the trusted validation clock"
    );
    Ok(())
}

impl Fixture {
    fn approve(&mut self, proposal: ThresholdApprovalProposal) -> TestResult {
        self.request.approval_tokens = vec![GovernedApprovalToken::sign(
            GovernedApprovalTokenBody {
                id: "threshold-issuance-vote".into(),
                approver: self.approver.public_key(),
                subject: self.request.capability.subject.clone(),
                governed_intent_hash: proposal.body.governed_intent_hash.clone(),
                request_id: self.request.request_id.clone(),
                threshold_proposal_hash: Some(proposal.artifact_digest()?),
                issued_at: proposal.body.proposal_created_at,
                expires_at: proposal.body.proposal_deadline,
                decision: GovernedApprovalDecision::Approved,
            },
            &self.approver,
        )?];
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
    let mut fixture = Fixture::new()?;
    let proposal = fixture.pending()?;
    fixture.approve(proposal)?;
    fixture.dispatch_and_retry_once()
}

#[test]
fn pending_retry_rechecks_current_directory() -> TestResult {
    let mut fixture = Fixture::new()?;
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
        if reason.contains("threshold proposal does not match")),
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
