use super::*;
use crate::kernel::admission_coordinator::{
    CumulativeEnrollment, CumulativeProfile, TestAdmissionEnrollment,
};
use crate::kernel::authorities::KernelAuthoritySnapshot;
use crate::kernel::evaluation::EvaluationAuthority;
use crate::kernel::receipt_identity::ReceiptTenant;
use chio_core_types::crypto::{AuthorityRole, DisjointRoleKeys, RoleSigner};
use chio_kernel_core::VerifiedCapability;

type CaseResult<T> = Result<T, Box<dyn std::error::Error>>;

struct Reviewers {
    requirement: ThresholdApprovalRequirement,
    signers: [RoleSigner; 2],
    keys: DisjointRoleKeys,
}

struct CumulativeCase {
    kernel: Box<ChioKernel>,
    request: ToolCallRequest,
    snapshot: Arc<KernelAuthoritySnapshot>,
    verified: VerifiedCapability,
    enrollment: Arc<TestAdmissionEnrollment>,
    store: Arc<TestAdmissionOperationStore>,
    invocations: Arc<AtomicU64>,
    reviewers: Option<Reviewers>,
    receipt_pin: PublicKey,
}

struct DenyAll;

impl Guard for DenyAll {
    fn name(&self) -> &str {
        "cumulative-deny-all"
    }

    fn evidence_declaration(&self) -> crate::GuardEvidenceDeclaration {
        crate::GuardEvidenceDeclaration::SAFE
    }

    fn evaluate(&self, _context: &GuardContext<'_>) -> Result<GuardDecision, KernelError> {
        Ok(GuardDecision::deny(Vec::new()))
    }
}

impl CumulativeCase {
    fn new(profile: CumulativeProfile) -> CaseResult<Self> {
        let (id, budget, epoch, intent_id, units) = match &profile {
            CumulativeProfile::Identity => {
                ("cumulative-stable-operation", "budget-identity", 1, None, 0)
            }
            CumulativeProfile::Dispatch => (
                "cumulative-approval-dispatch",
                "budget-dispatch",
                7,
                Some("cumulative-approval-intent"),
                100,
            ),
            CumulativeProfile::BelowThreshold => (
                "cumulative-below-threshold",
                "budget-below-threshold",
                1,
                Some("cumulative-below-threshold-intent"),
                60,
            ),
            CumulativeProfile::GuardDenial => (
                "cumulative-guard-denial",
                "budget-guard-denial",
                1,
                Some("cumulative-guard-denial-intent"),
                60,
            ),
            CumulativeProfile::ThresholdIssuance => {
                return Err("separate threshold issuance fixture".into())
            }
        };
        // These four profiles have an explicitly local host, independent of any intent context.
        let tenant = ReceiptTenant::LocalSystem;
        let arguments = serde_json::json!({"record":"ledger-7","value":"settled"});
        let mut grant = make_grant("durable-server", "mutate");
        grant
            .constraints
            .push(Constraint::RequireCumulativeApprovalAbove {
                threshold: MonetaryAmount {
                    units: 100,
                    currency: "USD".to_owned(),
                },
                approval_budget_id: budget.to_owned(),
                approval_budget_epoch: epoch,
                cumulative_approval_root_binding: None,
            });
        let policy = make_scope(vec![grant]);
        let mut config = make_config();
        config.policy_hash = sha256_hex(b"durable-admission-test-policy");
        let issuer = config
            .authorities
            .slot_keys()
            .find(|(role, _)| *role == AuthorityRole::Capability)
            .map(|(_, key)| key.clone())
            .ok_or("Capability pin")?;
        let receipt_pin = config
            .authorities
            .slot_keys()
            .find(|(role, _)| *role == AuthorityRole::Receipt)
            .map(|(_, key)| key.clone())
            .ok_or("Receipt pin")?;
        assert!(config
            .capability_trust_roots
            .insert(issuer.id(), scope_hash(&policy)?)
            .is_none());
        let subject = make_keypair().public_key();
        assert!(config
            .authorities
            .slot_keys()
            .all(|(_, key)| key.id() != subject.id()));
        let reviewers = if matches!(&profile, CumulativeProfile::Dispatch) {
            let approver_a = CoreKeypair::generate();
            let approver_b = CoreKeypair::generate();
            let requirement = ThresholdApprovalRequirement::new(
                config.policy_hash.clone(),
                2,
                vec![
                    ThresholdApproverIdentity {
                        identifier: "approver-a".to_owned(),
                        public_key: approver_a.public_key(),
                    },
                    ThresholdApproverIdentity {
                        identifier: "approver-b".to_owned(),
                        public_key: approver_b.public_key(),
                    },
                ],
                "cumulative-approval-directory-v1".to_owned(),
                300,
            )?;
            assert_ne!(subject.id(), approver_a.public_key().id());
            assert_ne!(subject.id(), approver_b.public_key().id());
            let keys = DisjointRoleKeys::from_pins(
                config
                    .authorities
                    .slot_keys()
                    .map(|(role, key)| (role, key.clone()))
                    .chain([
                        (AuthorityRole::Subject, subject.clone()),
                        (AuthorityRole::Subject, approver_a.public_key()),
                        (AuthorityRole::Subject, approver_b.public_key()),
                    ]),
            )?;
            Some(Reviewers {
                requirement,
                keys,
                signers: [approver_a, approver_b]
                    .map(|key| RoleSigner::new(AuthorityRole::Subject, Arc::new(key))),
            })
        } else {
            None
        };
        // Keep the enrolled kernel owner stable when returning the fixture.
        let mut kernel = Box::new(ChioKernel::new_with_clock(
            config,
            chio_test_support::clock::clock(),
        )?);
        let snapshot = kernel.authority_snapshot();
        assert_eq!(
            snapshot.current_capability_issuer(&issuer.id()),
            Some(issuer.clone())
        );
        kernel.enable_unsafe_ephemeral_financial_dispatch_for_development();
        let enrollment = TestAdmissionEnrollment::empty();
        let fence = admission_test_fence();
        let store = Arc::new(TestAdmissionOperationStore::new(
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
        kernel.install_test_cumulative_observer(enrollment.clone())?;
        kernel.set_budget_store_handle(store.budget_store());
        let invocations = Arc::new(AtomicU64::new(0));
        recovery::checking_server(&mut kernel, &store, &invocations);
        if let Some(directory) = &reviewers {
            kernel.set_threshold_approval_requirement_resolver(StdArc::new(
                FixedThresholdRequirement(directory.requirement.clone()),
            ));
        }
        if matches!(&profile, CumulativeProfile::GuardDenial) {
            kernel.add_guard(Box::new(DenyAll));
        }
        let capability = kernel.issue_capability(&subject, policy.clone(), 300)?;
        let verified = kernel.verify_capability_full_pre_admit(
            &snapshot,
            &capability,
            None,
            kernel.read_authority_time()?.as_secs(),
        )?;
        assert_eq!(verified.issuer(), issuer.id());
        assert_eq!(verified.subject(), subject.id());
        assert!(verified.matches_verified_token_body(&capability));
        let mut intent = intent_id.map(|name| GovernedTransactionIntent {
            id: name.to_owned(),
            server_id: "durable-server".into(),
            tool_name: "mutate".into(),
            purpose: "authorize a bounded ledger mutation".to_owned(),
            max_amount: Some(MonetaryAmount {
                units,
                currency: "USD".into(),
            }),
            commerce: None,
            metered_billing: None,
            runtime_attestation: None,
            call_chain: None,
            autonomy: None,
            context: None,
            body: Default::default(),
        });
        if matches!(&profile, CumulativeProfile::Dispatch) {
            crate::approval::ToolApprovalContext::bind(
                intent.as_mut().ok_or("dispatch intent")?,
                &capability,
                &arguments,
                id,
                kernel.policy_hash(),
                "cumulative-approval-test",
            )?;
        }
        let mut request =
            make_request_with_arguments(id, &capability, "mutate", "durable-server", arguments);
        assert_eq!(request.agent_id, subject.id().to_hex());
        request.governed_intent = intent.clone();
        enrollment.enroll_cumulative_local(
            &kernel,
            snapshot.clone(),
            &request,
            &verified,
            CumulativeEnrollment {
                profile,
                tenant,
                policy: &policy,
                issuer: &issuer,
                subject: &subject,
                intent: intent.as_ref(),
                requirement: reviewers.as_ref().map(|r| &r.requirement),
            },
        )?;
        Ok(Self {
            kernel,
            request,
            snapshot,
            verified,
            enrollment,
            store,
            invocations,
            reviewers,
            receipt_pin,
        })
    }

    fn evaluate(&self, request: &ToolCallRequest) -> Result<ToolCallResponse, KernelError> {
        // Each presentation receives a new borrow of the same pre-dispatch evidence.
        self.kernel.evaluate_tool_call_blocking(request)
    }

    fn matching<'a>(&'a self, request: &'a ToolCallRequest) -> CaseResult<Vec<MatchingGrant<'a>>> {
        assert!(self
            .verified
            .matches_verified_token_body(&request.capability));
        assert_eq!(
            canonical_json_bytes(&request.capability)?,
            canonical_json_bytes(&self.request.capability)?
        );
        let mut matching = resolve_required_matching_grants(
            &request.capability,
            &request.tool_name,
            &request.server_id,
            &request.arguments,
            request.model_metadata.as_ref(),
        )?;
        let [selected] = matching.as_mut_slice() else {
            return Err("expected one cumulative grant".into());
        };
        assert_eq!(selected.index, 0);
        assert!(std::ptr::eq(
            selected.grant,
            &request.capability.scope.grants[0]
        ));
        selected.grant = &self.verified.scope().grants[0];
        Ok(matching)
    }
}

#[test]
fn cumulative_approval_membership_does_not_change_operation_identity() {
    let case = CumulativeCase::new(CumulativeProfile::Identity).expect("enrolled identity");
    let kernel = &case.kernel;
    let mut request = case.request.clone();
    let first = {
        let matching = case.matching(&request).expect("original grant");
        kernel
            .begin_durable_tool_admission(
                &case.snapshot,
                &case.verified,
                crate::kernel::receipt_identity::ReceiptTenant::LocalSystem,
                &request,
                &matching,
                kernel.trusted_now_millis().expect("owner time").get(),
            )
            .expect("prepare cumulative operation")
            .expect("cumulative admission must be durable")
    };

    let first_operation_id = first.operation_id().to_owned();
    drop(first);
    // This unrelated vote varies membership only. Neither begin attempts a dispatch.
    let approver = CoreKeypair::generate();
    let subject = CoreKeypair::generate();
    request.approval_tokens.push(hitl_sign_token(
        &approver,
        &subject,
        "cumulative-stable-operation",
        &sha256_hex(b"cumulative-stable-intent"),
        GovernedApprovalDecision::Approved,
        kernel.read_authority_time().expect("owner time").as_secs(),
    ));
    let resumed = {
        let matching = case.matching(&request).expect("original grant");
        kernel
            .begin_durable_tool_admission(
                &case.snapshot,
                &case.verified,
                crate::kernel::receipt_identity::ReceiptTenant::LocalSystem,
                &request,
                &matching,
                kernel.trusted_now_millis().expect("owner time").get(),
            )
            .expect("resume cumulative operation")
            .expect("cumulative admission must remain durable")
    };

    assert_eq!(first_operation_id, resumed.operation_id());
}

#[test]
fn cumulative_approval_resumes_the_same_hold_and_dispatches_once(
) -> Result<(), Box<dyn std::error::Error>> {
    exercise_cumulative_approval(false)
}

#[test]
fn cumulative_approval_cleanup_remains_owned_by_original_durable_admission(
) -> Result<(), Box<dyn std::error::Error>> {
    exercise_cumulative_approval(true)
}

fn exercise_cumulative_approval(
    compensate_before_dispatch: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let case = CumulativeCase::new(CumulativeProfile::Dispatch)?;
    let kernel = &case.kernel;
    let request = &case.request;
    let store = &case.store;
    let invocations = &case.invocations;
    let reviewers = case
        .reviewers
        .as_ref()
        .ok_or("missing original threshold directory")?;
    let intent_hash = request
        .governed_intent
        .as_ref()
        .ok_or("missing dispatch intent")?
        .binding_hash()?;
    let pending = case.evaluate(request).expect("pending approval response");
    assert_eq!(
        pending.verdict,
        Verdict::PendingApproval,
        "{:?}",
        pending.reason
    );
    assert_eq!(pending.receipt.signer, case.receipt_pin.id());
    assert!(pending
        .receipt
        .verify_signature_for_subject(&case.receipt_pin, &case.verified.subject())?);
    assert_eq!(
        pending
            .receipt
            .metadata
            .as_ref()
            .and_then(|metadata| metadata.pointer("/chio_runtime/identity_disposition")),
        None,
        "approval-required is not a terminal refusal",
    );
    assert_eq!(invocations.load(Ordering::SeqCst), 0);
    let proposal: ThresholdApprovalProposal = match pending.output {
        Some(ToolCallOutput::Value(value)) => {
            assert_eq!(
                pending.receipt.content_hash,
                sha256_hex(&canonical_json_bytes(&value)?)
            );
            serde_json::from_value(value).expect("stored threshold proposal")
        }
        _ => panic!("pending response must return the stored proposal"),
    };
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::ApprovalRequired
    );
    let parked = store.operation();
    let operation_id = parked.binding().operation_id().as_str().to_owned();
    assert_eq!(
        parked.threshold_approval_requirement(),
        Some(&reviewers.requirement)
    );
    let retained = parked
        .threshold_proposal()
        .ok_or("missing retained proposal")?;
    for challenge in [&proposal, retained] {
        assert_eq!(challenge.body().proposal_id, operation_id);
        assert!(challenge.verify_signature(&case.verified.issuer(), case.snapshot.as_ref())?);
        kernel.validate_cumulative_threshold_proposal(
            &case.snapshot,
            request,
            challenge,
            &reviewers.requirement,
            kernel.read_authority_time()?.as_secs(),
        )?;
    }
    assert_eq!(proposal.body(), retained.body());
    assert_eq!(proposal.artifact_digest()?, retained.artifact_digest()?);
    let proposal_hash = proposal.artifact_digest().expect("proposal digest");
    let sign_token = |id: &str, index: usize| -> CaseResult<GovernedApprovalToken> {
        let approver = &reviewers.signers[index];
        let reviewer = reviewers.requirement.eligible_approvers[index]
            .public_key
            .id();
        let vote = GovernedApprovalToken::sign(
            GovernedApprovalTokenBody {
                id: id.to_owned(),
                approver: reviewer,
                subject: case.verified.subject(),
                governed_intent_hash: intent_hash.clone(),
                request_id: request.request_id.clone(),
                threshold_proposal_hash: Some(proposal_hash.clone()),
                issued_at: proposal.body.proposal_created_at,
                expires_at: proposal.body.proposal_deadline,
                decision: GovernedApprovalDecision::Approved,
            },
            approver,
        )
        .expect("approval token");
        assert!(vote.verify_signature(&reviewer, &reviewers.keys)?);
        Ok(vote)
    };
    let approval_tokens = vec![
        sign_token("cumulative-token-b", 1)?,
        sign_token("cumulative-token-a", 0)?,
    ];
    let mut approved = request.clone();
    approved.threshold_approval_proposal = Some(proposal);
    approved.approval_tokens = approval_tokens;

    // Resolve through the original enrollment, independently of the store.
    // Valid signed attempts alone do not establish committed vote custody.
    use crate::admission_operation::{
        AdmissionAuthorityUse, AdmissionOperationStoreError, OriginalAdmissionAuthorities,
    };
    let retained_votes = || {
        let usage = AdmissionAuthorityUse::Historical;
        let binding = parked.binding();
        let issuer = case.enrollment.resolve_threshold(binding, usage)?;
        issuer.verify_retained_set(binding, usage, retained, &reviewers.requirement)
    };
    assert!(matches!(
        retained_votes(),
        Err(AdmissionOperationStoreError::Unavailable(_))
    ));

    if compensate_before_dispatch {
        let matching = case.matching(&approved)?;
        let snapshot = &case.snapshot;
        let now = kernel.trusted_now_millis()?.get();
        let mut admission = kernel
            .begin_durable_tool_admission(
                snapshot,
                &case.verified,
                crate::kernel::receipt_identity::ReceiptTenant::LocalSystem,
                &approved,
                &matching,
                now,
            )?
            .expect("original cumulative admission");
        let validated = kernel.validate_governed_transaction_pure(
            &approved,
            &approved.capability,
            matching[0].grant,
            GovernedValidationContext {
                snapshot,
                parent_context: None,
                now: kernel.read_authority_time()?.as_secs(),
            },
        )?;
        assert!(validated.as_ref().is_some_and(|v| v
            .approval_reservation
            .as_ref()
            .and_then(|r| r.threshold_replay.as_ref())
            .is_some()));
        let original_attempt = case.enrollment.prepare_cumulative_reservation(
            admission.operation().binding(),
            &approved,
            validated
                .as_ref()
                .expect("independently validated governed attempt"),
        )?;
        let (_, mutation) = kernel
            .check_and_increment_budget(
                crate::kernel::validation::BudgetDecisionContext {
                    snapshot,
                    trusted_now_unix_ms: now,
                },
                &approved,
                &approved.capability,
                &matching,
                false,
                Some(&mut admission),
            )?
            .into_authorized()?;
        let charge = mutation
            .durable_hold_result()
            .expect("approved cumulative hold");
        assert_eq!(
            charge.cleanup_custody,
            crate::budget_store::BudgetHoldCleanupCustody::Unknown
        );
        let refusal = format!(
            "budget hold cleanup requires fresh custody; current call custody is {}",
            charge.cleanup_custody.as_str()
        );
        assert!(matches!(
            kernel.reverse_budget_charge(&approved.capability.id, charge),
            Err(KernelError::BudgetStore(
                crate::budget_store::BudgetStoreError::Invariant(reason)
            )) if reason == refusal
        ));
        assert_eq!(
            admission.operation().state(),
            AdmissionOperationState::BudgetAuthorized
        );
        original_attempt.retain_for_compensation(admission.operation())?;
        assert!(matches!(
            retained_votes(),
            Err(AdmissionOperationStoreError::Unavailable(_))
        ));
        kernel.compensate_durable_admission_before_dispatch(
            admission.operation(),
            serde_json::json!({"authority": "original-cumulative-admission-owner"}),
            now + 1,
            None,
            compensation_response((snapshot, &case.verified), &approved, validated.as_ref()),
        )?;
        assert_eq!(
            store.operation().state(),
            AdmissionOperationState::CompensatedBeforeDispatch
        );
        let budget = store.budget_store();
        assert_eq!(
            budget
                .get_budget_hold(&charge.budget_hold_id)?
                .expect("owned hold")
                .disposition,
            crate::budget_store::BudgetHoldDispositionView::Reversed
        );
        let usage = budget
            .get_cumulative_approval_operation_usage(&operation_id)?
            .expect("released cumulative operation");
        assert_eq!(
            usage.state,
            crate::budget_store::BudgetCumulativeApprovalState::ReversedBeforeDispatch
        );
        assert_eq!(usage.reserved_authorized_after.units, 0);
        assert_eq!(usage.captured_authorized_after.units, 0);
        assert_eq!(invocations.load(Ordering::SeqCst), 0);
        return Ok(());
    }

    let response = case
        .evaluate(&approved)
        .expect("approved cumulative dispatch");
    assert_eq!(response.verdict, Verdict::Allow, "{:?}", response.reason);
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::Completed
    );
    assert_eq!(
        store.operation().binding().operation_id().as_str(),
        operation_id
    );
    assert_eq!(store.operation().budget_hold_id(), parked.budget_hold_id());
    let committed = retained_votes()?;
    assert_eq!(committed.proposal().body(), retained.body());
    assert_eq!(committed.requirement(), &reviewers.requirement);
    assert_eq!(
        committed.verified_set().threshold_proposal_hash(),
        proposal_hash.as_str()
    );
    assert_eq!(
        store
            .operation()
            .approval_set_hash()
            .expect("reserved vote digest")
            .as_str(),
        committed.verified_set().approval_set_hash()?
    );
    assert!(response
        .receipt
        .verify_signature_for_subject(&case.receipt_pin, &case.verified.subject())?);
    let usage = crate::budget_store::BudgetStore::get_cumulative_approval_operation_usage(
        store.budget_store().as_ref(),
        &operation_id,
    )
    .expect("cumulative operation lookup")
    .expect("captured cumulative operation");
    assert_eq!(
        usage.state,
        crate::budget_store::BudgetCumulativeApprovalState::Captured
    );

    let replay = case
        .evaluate(&approved)
        .expect("completed cumulative replay");
    assert_eq!(replay.verdict, Verdict::Allow);
    assert_same_receipt(&response.receipt, &replay.receipt);
    assert_eq!(retained_votes()?, committed);
    assert_eq!(
        store.operation().binding().operation_id().as_str(),
        operation_id
    );
    assert_eq!(store.operation().budget_hold_id(), parked.budget_hold_id());
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn cumulative_approval_below_threshold_dispatches_without_a_proposal() {
    let case = CumulativeCase::new(CumulativeProfile::BelowThreshold)
        .expect("enrolled cumulative fixture");
    let store = &case.store;
    let invocations = &case.invocations;
    let response = case
        .evaluate(&case.request)
        .expect("below-threshold cumulative dispatch");
    assert_eq!(response.verdict, Verdict::Allow, "{:?}", response.reason);
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    assert!(store.operation().threshold_proposal().is_none());
}

#[test]
fn cumulative_approval_guard_denial_creates_no_budget_state() {
    let case =
        CumulativeCase::new(CumulativeProfile::GuardDenial).expect("enrolled cumulative fixture");
    let store = &case.store;
    let invocations = &case.invocations;
    let response = case
        .evaluate(&case.request)
        .expect("guard denial must produce a signed response");
    assert_eq!(response.verdict, Verdict::Deny);
    assert_eq!(invocations.load(Ordering::SeqCst), 0);
    let operation = store.operation();
    assert_eq!(
        operation.state(),
        AdmissionOperationState::CompensatedBeforeDispatch
    );
    assert!(
        crate::budget_store::BudgetStore::get_cumulative_approval_operation_usage(
            store.budget_store().as_ref(),
            operation.binding().operation_id().as_str(),
        )
        .expect("cumulative operation lookup")
        .is_none()
    );
}

#[test]
fn nested_cumulative_approval_resumes_and_dispatches_once() -> Result<(), Box<dyn std::error::Error>>
{
    let (mut kernel, mut request, _store, invocations) =
        durable_admission_fixture("nested-cumulative-approval");
    let approver_key = CoreKeypair::generate();
    let approver_id = approver_key.public_key().id();
    let requirement = ThresholdApprovalRequirement::new(
        kernel.config.policy_hash.clone(),
        1,
        vec![ThresholdApproverIdentity {
            identifier: "nested-approver".to_owned(),
            public_key: approver_key.public_key(),
        }],
        "nested-cumulative-directory-v1".to_owned(),
        300,
    )
    .expect("threshold requirement");
    kernel.set_threshold_approval_requirement_resolver(StdArc::new(FixedThresholdRequirement(
        requirement,
    )));
    let mut body = request.capability.body();
    body.scope.grants[0]
        .constraints
        .push(Constraint::RequireCumulativeApprovalAbove {
            threshold: MonetaryAmount {
                units: 25,
                currency: "USD".to_owned(),
            },
            approval_budget_id: "nested-cumulative-budget".to_owned(),
            approval_budget_epoch: 1,
            cumulative_approval_root_binding: None,
        });
    let snapshot = kernel.authority_snapshot();
    request.capability = CapabilityToken::sign(body, snapshot.authorities().capability())
        .expect("cumulative capability must sign");
    let mut intent = GovernedTransactionIntent {
        id: "nested-cumulative-intent".to_owned(),
        server_id: request.server_id.clone(),
        tool_name: request.tool_name.clone(),
        purpose: "authorize nested ledger mutation".to_owned(),
        max_amount: Some(MonetaryAmount {
            units: 25,
            currency: "USD".to_owned(),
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
        "nested-cumulative-approval-test",
    )?;
    let intent_hash = intent.binding_hash()?;
    request.governed_intent = Some(intent);
    let session_id = kernel
        .open_session("nested-cumulative-parent".to_owned(), Vec::new())
        .expect("parent session");
    kernel
        .activate_session(&session_id)
        .expect("activate parent session");
    let parent_context = make_operation_context(
        &session_id,
        "nested-cumulative-parent-request",
        "nested-cumulative-parent",
    );
    kernel
        .begin_session_request(&parent_context, OperationKind::ToolCall, true)
        .expect("begin parent request");
    let mut client = NoopNestedFlowClient;

    let pending = kernel
        .evaluate_tool_call_with_nested_flow_client(
            EvaluationAuthority::local(&snapshot),
            &parent_context,
            &request,
            &mut client,
            None,
        )
        .expect("nested pending response");
    assert_eq!(
        pending.verdict,
        Verdict::PendingApproval,
        "{:?}",
        pending.reason
    );
    assert_eq!(invocations.load(Ordering::SeqCst), 0);
    let proposal: ThresholdApprovalProposal = match pending.output {
        Some(ToolCallOutput::Value(value)) => {
            serde_json::from_value(value).expect("stored nested proposal")
        }
        _ => panic!("nested pending response must return its proposal"),
    };
    let proposal_hash = proposal.artifact_digest().expect("proposal digest");
    let token = GovernedApprovalToken::sign(
        GovernedApprovalTokenBody {
            id: "nested-cumulative-token".to_owned(),
            approver: approver_id,
            subject: request.capability.subject.clone(),
            governed_intent_hash: intent_hash,
            request_id: request.request_id.clone(),
            threshold_proposal_hash: Some(proposal_hash),
            issued_at: proposal.body.proposal_created_at,
            expires_at: proposal.body.proposal_deadline,
            decision: GovernedApprovalDecision::Approved,
        },
        &RoleSigner::new(AuthorityRole::Subject, Arc::new(approver_key)),
    )
    .expect("nested approval token");
    request.threshold_approval_proposal = Some(proposal);
    request.approval_tokens = vec![token];

    let response = kernel
        .evaluate_tool_call_with_nested_flow_client(
            EvaluationAuthority::local(&snapshot),
            &parent_context,
            &request,
            &mut client,
            None,
        )
        .expect("nested approved response");
    assert_eq!(response.verdict, Verdict::Allow, "{:?}", response.reason);
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    Ok(())
}
