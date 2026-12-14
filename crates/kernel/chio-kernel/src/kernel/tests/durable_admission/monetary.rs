use super::*;

use crate::kernel::admission_coordinator::TestAdmissionEnrollment;
use crate::kernel::authorities::KernelAuthoritySnapshot;
use chio_core_types::crypto::AuthorityRole;
use chio_kernel_core::VerifiedCapability;

struct BudgetedFixture {
    snapshot: Arc<KernelAuthoritySnapshot>,
    enrollment: Arc<TestAdmissionEnrollment>,
    policy: ChioScope,
    expected_payment: bool,
}

impl BudgetedFixture {
    fn install(
        policy_label: &[u8],
        policy: ChioScope,
        expected_payment: bool,
    ) -> (ChioKernel, Arc<TestAdmissionOperationStore>, Self) {
        let mut config = make_config();
        config.policy_hash = sha256_hex(policy_label);
        let issuer = config
            .authorities
            .key_id(AuthorityRole::Capability)
            .expect("Capability slot");
        assert!(config
            .capability_trust_roots
            .insert(issuer, scope_hash(&policy).expect("fixture scope hash"))
            .is_none());
        let mut kernel = make_kernel(config);
        let snapshot = kernel.authority_snapshot();
        let fence = admission_test_fence();
        let enrollment = TestAdmissionEnrollment::empty();
        let store = Arc::new(TestAdmissionOperationStore::new(
            fence.clone(),
            enrollment.clone(),
        ));
        kernel
            .set_durable_admission_store(
                store.clone(),
                store.clone(),
                fence,
                enrollment.clone(),
                enrollment.clone(),
            )
            .expect("qualified admission store");
        (
            kernel,
            store,
            Self {
                snapshot,
                enrollment,
                policy,
                expected_payment,
            },
        )
    }

    fn enroll(
        &self,
        kernel: &ChioKernel,
        request: &ToolCallRequest,
        subject: &PublicKey,
    ) -> VerifiedCapability {
        let verified = kernel
            .verify_capability_full_pre_admit(
                &self.snapshot,
                &request.capability,
                None,
                kernel
                    .read_authority_time()
                    .expect("fixture clock")
                    .as_secs(),
            )
            .expect("verify original budgeted capability");
        assert_eq!(verified.subject(), subject.id());
        assert!(verified.matches_verified_token_body(&request.capability));
        self.enrollment
            .enroll_budgeted_local(
                kernel,
                self.snapshot.clone(),
                &self.policy,
                request,
                &verified,
                subject,
                self.expected_payment,
            )
            .expect("enroll exact budgeted admission");
        verified
    }

    fn original<'a>(
        &'a self,
        kernel: &'a ChioKernel,
        request: &'a ToolCallRequest,
    ) -> crate::OriginalEvaluationAuthority<'a> {
        crate::OriginalEvaluationAuthority::for_test_budgeted_evaluation(
            kernel,
            &self.snapshot,
            request,
            &self.policy,
            &self.enrollment,
        )
        .expect("bind original local evaluation")
    }
}

#[test]
fn budget_backend_error_compensates_durable_admission_before_dispatch() {
    let recovery::RecoveryFixture {
        kernel,
        request,
        store,
        calls: invocations,
        original,
    } = recovery::enrolled(
        "durable-budget-authorization-error",
        make_config(),
        Some(1),
        recovery::checking_server,
    )
    .expect("enroll the one-invocation budget");
    let authority = recovery::evaluation(&kernel, &original.snapshot, &request)
        .expect("original budget evaluation");
    store.fail_next_budget_authorization();

    let response = kernel
        .evaluate_tool_call_blocking(authority, &request)
        .expect("budget backend failure should produce a deny receipt");

    assert_eq!(response.verdict, Verdict::Deny);
    assert!(response
        .reason
        .as_deref()
        .is_some_and(|reason| reason.contains("authorization backend unavailable")));
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::CompensatedBeforeDispatch
    );
    assert_eq!(invocations.load(Ordering::SeqCst), 0);
}

#[test]
fn durable_monetary_guard_denial_closes_unstarted_payment() {
    struct DenyAll;

    impl Guard for DenyAll {
        fn name(&self) -> &str {
            "durable-monetary-deny-all"
        }

        fn evidence_declaration(&self) -> crate::GuardEvidenceDeclaration {
            crate::GuardEvidenceDeclaration::SAFE
        }

        fn evaluate(&self, _context: &GuardContext<'_>) -> Result<GuardDecision, KernelError> {
            Ok(GuardDecision::deny(Vec::new()))
        }
    }

    let mut grant = make_grant("durable-server", "mutate");
    grant.max_cost_per_invocation = Some(MonetaryAmount {
        units: 10,
        currency: "USD".to_owned(),
    });
    grant.max_total_cost = Some(MonetaryAmount {
        units: 100,
        currency: "USD".to_owned(),
    });
    let (mut kernel, store, fixture) = BudgetedFixture::install(
        b"durable-monetary-guard-denial-policy",
        make_scope(vec![grant]),
        true,
    );
    kernel.set_budget_store_handle(store.budget_store());
    let authorization_references = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    kernel.set_payment_adapter(Box::new(QualifiedDurablePaymentAdapter {
        authorization_references: authorization_references.clone(),
        settlement_actions: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
        settlement_references: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
    }));
    let invocations = std::sync::Arc::new(AtomicU64::new(0));
    kernel.register_tool_server(Box::new(DurableAdmissionCheckingServer {
        id: "durable-server".to_owned(),
        tools: vec!["mutate".to_owned()],
        invocations: invocations.clone(),
        store: store.clone(),
    }));
    kernel.add_guard(Box::new(DenyAll));
    let agent = make_keypair();
    let capability = make_capability(&kernel, &agent, fixture.policy.clone(), 300);
    let request = make_request(
        "durable-monetary-guard-denial",
        &capability,
        "mutate",
        "durable-server",
    );
    let _verified = fixture.enroll(&kernel, &request, &agent.public_key());
    let original = fixture.original(&kernel, &request);

    let response = kernel
        .evaluate_tool_call_blocking(original, &request)
        .expect("terminal durable monetary guard denial");

    assert_eq!(response.verdict, Verdict::Deny);
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::CompensatedBeforeDispatch
    );
    assert!(store.payment_journal().is_none());
    assert!(authorization_references
        .lock()
        .expect("authorization references")
        .is_empty());
    assert_eq!(invocations.load(Ordering::SeqCst), 0);
}

#[test]
fn predispatch_payment_release_uses_the_durable_operation_reference() {
    let mut grant = make_grant("durable-server", "mutate");
    grant.max_cost_per_invocation = Some(MonetaryAmount {
        units: 10,
        currency: "USD".to_owned(),
    });
    grant.max_total_cost = Some(MonetaryAmount {
        units: 100,
        currency: "USD".to_owned(),
    });
    let (mut kernel, store, fixture) = BudgetedFixture::install(
        b"durable-admission-test-policy",
        make_scope(vec![grant]),
        true,
    );
    kernel.set_budget_store_handle(store.budget_store());
    let invocations = Arc::new(AtomicU64::new(0));
    recovery::checking_server(&mut kernel, &store, &invocations);
    let settlement_references = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    kernel.set_payment_adapter(Box::new(QualifiedDurablePaymentAdapter {
        authorization_references: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
        settlement_actions: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
        settlement_references: settlement_references.clone(),
    }));
    let subject = make_keypair().public_key();
    let capability = kernel
        .issue_capability(&subject, fixture.policy.clone(), 300)
        .expect("signed original payment capability");
    let request = make_request_with_arguments(
        "durable-predispatch-release-reference",
        &capability,
        "mutate",
        "durable-server",
        serde_json::json!({"record": "ledger-7", "value": "settled"}),
    );
    let verified = fixture.enroll(&kernel, &request, &subject);
    let matching = resolve_required_matching_grants(
        &request.capability,
        &request.tool_name,
        &request.server_id,
        &request.arguments,
        request.model_metadata.as_ref(),
    )
    .expect("matching grants");
    let now = current_unix_timestamp_ms();
    let snapshot = fixture.snapshot.clone();
    let mut admission = kernel
        .begin_durable_tool_admission(
            &snapshot,
            &verified,
            crate::kernel::receipt_identity::ReceiptTenant::LocalSystem,
            &request,
            &matching,
            now,
        )
        .expect("durable monetary admission")
        .expect("covered durable admission");
    let (_, mutation) = kernel
        .check_and_increment_budget(
            crate::kernel::validation::BudgetDecisionContext {
                snapshot: &snapshot,
                trusted_now_unix_ms: now,
            },
            &request,
            &request.capability,
            &matching,
            false,
            Some(&mut admission),
        )
        .expect("combined budget authorization")
        .into_authorized()
        .expect("authorized budget outcome");
    kernel
        .authorize_payment_if_needed(
            &request,
            mutation.charge_result(),
            Some(&admission),
            now + 1,
            None,
        )
        .expect("durable payment authorization")
        .expect("payment authorization");
    let operation = store.operation();
    let expected_reference = operation.binding().operation_id().as_str().to_owned();
    assert_ne!(expected_reference, request.request_id);

    kernel
        .compensate_durable_admission_before_dispatch(
            &operation,
            serde_json::json!({"authority": "predispatch-reference-regression"}),
            now + 2,
            None,
            compensation_response((&snapshot, &verified), &request, None),
        )
        .expect("durable pre-dispatch compensation");

    assert_eq!(
        settlement_references
            .lock()
            .expect("settlement references")
            .as_slice(),
        [expected_reference]
    );
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::CompensatedBeforeDispatch
    );
    assert_eq!(
        store.payment_journal().map(|journal| journal.state),
        Some(PaymentJournalState::Settled)
    );
    assert_eq!(invocations.load(Ordering::SeqCst), 0);
}

#[test]
fn unsupported_durable_participants_fail_before_dispatch() {
    let recovery::RecoveryFixture {
        mut kernel,
        request,
        store,
        calls: invocations,
        original,
    } = recovery::plain("durable-versionless-post-hook")
        .expect("enroll the original plain request");
    kernel.add_post_invocation_hook(Box::new(VersionlessPostInvocationHook));
    let authority = recovery::evaluation(&kernel, &original.snapshot, &request)
        .expect("original hook evaluation");

    let response = kernel
        .evaluate_tool_call_blocking(authority, &request)
        .expect("versionless post hook denial");
    assert_eq!(response.verdict, Verdict::Deny);
    assert!(response
        .reason
        .as_deref()
        .is_some_and(|reason| reason.contains("has no durable implementation identity")));
    assert!(!store.has_operation());
    assert_eq!(invocations.load(Ordering::SeqCst), 0);

    let mut monetary_grant = make_grant("durable-server", "mutate");
    monetary_grant.max_cost_per_invocation = Some(MonetaryAmount {
        units: 10,
        currency: "USD".to_owned(),
    });
    monetary_grant.max_total_cost = Some(MonetaryAmount {
        units: 100,
        currency: "USD".to_owned(),
    });
    let (kernel, request, store, invocations) =
        durable_admission_fixture_with_grants("durable-unqualified-payment", vec![monetary_grant]);

    let response = kernel
        .evaluate_tool_call_blocking(&request)
        .expect("unqualified payment denial");
    assert_eq!(response.verdict, Verdict::Deny);
    assert!(response
        .reason
        .as_deref()
        .is_some_and(|reason| reason.contains("qualified payment adapter")));
    assert!(!store.has_operation());
    assert_eq!(invocations.load(Ordering::SeqCst), 0);
}

#[test]
fn free_matching_grant_does_not_inherit_paid_grant_requirements() {
    let mut paid = make_grant("durable-server", "mutate");
    paid.max_cost_per_invocation = Some(MonetaryAmount {
        units: 10,
        currency: "USD".to_owned(),
    });
    paid.max_total_cost = Some(MonetaryAmount {
        units: 100,
        currency: "USD".to_owned(),
    });
    let free = make_grant("durable-server", "mutate");
    let (kernel, request, store, invocations) =
        durable_admission_fixture_with_grants("durable-free-grant-fallback", vec![paid, free]);

    let response = kernel
        .evaluate_tool_call_blocking(&request)
        .expect("free fallback dispatch");

    assert_eq!(response.verdict, Verdict::Allow, "{:?}", response.reason);
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    assert!(
        !store
            .operation()
            .binding()
            .participant_requirements()
            .payment
    );
    assert!(store
        .operation()
        .budget_hold_id()
        .expect("bound budget hold")
        .as_str()
        .ends_with(":1"));
}

// The pre-execution hold debits the per-invocation ceiling, so a grant declaring
// only a cumulative ceiling can fund no hold at all. Selection must pass over it
// and bind a grant that can, rather than binding the unusable one and failing the
// whole dispatch on a zero-amount payment journal.
#[test]
fn durable_monetary_selection_skips_a_cumulative_only_grant() {
    let mut total_only = make_grant("durable-server", "mutate");
    total_only.max_total_cost = Some(MonetaryAmount {
        units: 100,
        currency: "USD".to_owned(),
    });
    let mut per_call = make_grant("durable-server", "mutate");
    per_call.max_cost_per_invocation = Some(MonetaryAmount {
        units: 10,
        currency: "USD".to_owned(),
    });
    per_call.max_total_cost = Some(MonetaryAmount {
        units: 100,
        currency: "USD".to_owned(),
    });
    let (mut kernel, store, fixture) = BudgetedFixture::install(
        b"durable-cumulative-only-selection-policy",
        make_scope(vec![total_only, per_call]),
        true,
    );
    kernel.set_budget_store_handle(store.budget_store());
    kernel.set_payment_adapter(Box::new(QualifiedDurablePaymentAdapter {
        authorization_references: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
        settlement_actions: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
        settlement_references: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
    }));
    let invocations = std::sync::Arc::new(AtomicU64::new(0));
    kernel.register_tool_server(Box::new(DurableAdmissionCheckingServer {
        id: "durable-server".to_owned(),
        tools: vec!["mutate".to_owned()],
        invocations: invocations.clone(),
        store: store.clone(),
    }));
    let agent = make_keypair();
    let capability = make_capability(&kernel, &agent, fixture.policy.clone(), 300);
    let request = make_request(
        "durable-cumulative-only-selection",
        &capability,
        "mutate",
        "durable-server",
    );
    let _verified = fixture.enroll(&kernel, &request, &agent.public_key());
    let original = fixture.original(&kernel, &request);

    let response = kernel
        .evaluate_tool_call_blocking(original, &request)
        .expect("per-invocation fallback durable dispatch");

    assert_eq!(response.verdict, Verdict::Allow, "{:?}", response.reason);
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    assert!(store
        .operation()
        .budget_hold_id()
        .expect("bound budget hold")
        .as_str()
        .ends_with(":1"));
}

#[test]
fn durable_monetary_lifecycle_uses_the_qualified_projection_store() {
    let mut grant = make_grant("durable-server", "mutate");
    grant.max_cost_per_invocation = Some(MonetaryAmount {
        units: 10,
        currency: "USD".to_owned(),
    });
    grant.max_total_cost = Some(MonetaryAmount {
        units: 100,
        currency: "USD".to_owned(),
    });
    let (mut kernel, store, fixture) = BudgetedFixture::install(
        b"durable-monetary-authorization-policy",
        make_scope(vec![grant]),
        true,
    );
    // Durable monetary state is owned by the qualified projection store. A
    // detached legacy store must never be consulted by this lifecycle.
    kernel.set_budget_store_handle(std::sync::Arc::new(
        crate::budget_store::InMemoryBudgetStore::new(),
    ));
    let authorization_references = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let settlement_actions = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    kernel.set_payment_adapter(Box::new(QualifiedDurablePaymentAdapter {
        authorization_references: authorization_references.clone(),
        settlement_actions,
        settlement_references: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
    }));
    let invocations = std::sync::Arc::new(AtomicU64::new(0));
    kernel.register_tool_server(Box::new(DurableAdmissionCheckingServer {
        id: "durable-server".to_owned(),
        tools: vec!["mutate".to_owned()],
        invocations: invocations.clone(),
        store: store.clone(),
    }));
    let agent = make_keypair();
    let capability = make_capability(&kernel, &agent, fixture.policy.clone(), 300);
    let request = make_request(
        "durable-monetary-authorization",
        &capability,
        "mutate",
        "durable-server",
    );
    let verified = fixture.enroll(&kernel, &request, &agent.public_key());
    let original = fixture.original(&kernel, &request);
    let matching = resolve_required_matching_grants(
        &capability,
        &request.tool_name,
        &request.server_id,
        &request.arguments,
        request.model_metadata.as_ref(),
    )
    .expect("matching grants");
    let now = current_unix_timestamp_ms();
    let snapshot = fixture.snapshot.clone();
    let mut admission = kernel
        .begin_durable_tool_admission(
            &snapshot,
            &verified,
            crate::kernel::receipt_identity::ReceiptTenant::LocalSystem,
            &request,
            &matching,
            now,
        )
        .expect("durable monetary admission")
        .expect("covered durable admission");

    let (_, mutation) = kernel
        .check_and_increment_budget(
            crate::kernel::validation::BudgetDecisionContext {
                snapshot: &snapshot,
                trusted_now_unix_ms: now,
            },
            &request,
            &capability,
            &matching,
            false,
            Some(&mut admission),
        )
        .expect("combined budget authorization")
        .into_authorized()
        .expect("authorized budget outcome");

    assert!(mutation.durable_hold_result().is_some());
    assert_eq!(admission.state(), AdmissionOperationState::BudgetAuthorized);
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::BudgetAuthorized
    );
    let journal = store.payment_journal().expect("durable payment journal");
    assert_eq!(journal.state, PaymentJournalState::HoldPlaced);
    assert_eq!(journal.amount_units, 10);
    assert_eq!(journal.rail, "test-reversible");

    let authorization = kernel
        .authorize_payment_if_needed(
            &request,
            mutation.charge_result(),
            Some(&admission),
            now + 1,
            None,
        )
        .expect("durable payment authorization")
        .expect("payment authorization");
    assert_eq!(authorization.authorization_id, "authorization-durable");
    let authorized_journal = store.payment_journal().expect("authorized payment journal");
    assert_eq!(authorized_journal.state, PaymentJournalState::Authorized);
    assert_eq!(authorized_journal.journal_version, 3);
    assert_eq!(
        authorized_journal.authorization_attempt,
        Some(crate::payment::PaymentAuthorizationAttempt::Started)
    );
    assert_eq!(authorized_journal.authorized_amount_units, Some(10));
    assert_eq!(
        authorization_references
            .lock()
            .expect("authorization references")
            .as_slice(),
        [admission.operation_id()]
    );

    let replayed_authorization = kernel
        .authorize_payment_if_needed(
            &request,
            mutation.charge_result(),
            Some(&admission),
            now + 2,
            None,
        )
        .expect("replay durable payment authorization")
        .expect("replayed payment authorization");
    assert_eq!(
        replayed_authorization.authorization_id,
        authorization.authorization_id
    );
    assert_eq!(store.payment_journal(), Some(authorized_journal.clone()));
    assert_eq!(
        authorization_references
            .lock()
            .expect("authorization references")
            .len(),
        1
    );

    let original_operation = admission.operation().clone();
    drop(admission);
    let mut resumed = kernel
        .begin_durable_tool_admission(
            &snapshot,
            &verified,
            crate::kernel::receipt_identity::ReceiptTenant::LocalSystem,
            &request,
            &matching,
            now + 3,
        )
        .expect("resume durable monetary admission")
        .expect("covered resumed admission");
    let (_, replayed_mutation) = kernel
        .check_and_increment_budget(
            crate::kernel::validation::BudgetDecisionContext {
                snapshot: &snapshot,
                trusted_now_unix_ms: now + 3,
            },
            &request,
            &capability,
            &matching,
            false,
            Some(&mut resumed),
        )
        .expect("replay combined budget authorization")
        .into_authorized()
        .expect("authorized replay outcome");

    assert!(replayed_mutation.durable_hold_result().is_some());
    assert_eq!(resumed.operation(), &original_operation);
    assert_eq!(store.payment_journal(), Some(authorized_journal));
    drop(resumed);

    let response = kernel
        .evaluate_tool_call_blocking(original, &request)
        .expect("complete durable monetary dispatch");
    assert_eq!(response.verdict, Verdict::Allow);
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::Completed
    );
    let settled = store.payment_journal().expect("settled payment journal");
    assert_eq!(settled.state, PaymentJournalState::Settled);
    assert_eq!(settled.settle_action, Some(PaymentSettleAction::Capture));
    assert_eq!(settled.settle_amount_units, Some(10));
    assert_eq!(
        settled.transaction_id.as_deref(),
        Some("authorization-durable")
    );
    assert!(response
        .receipt
        .metadata
        .as_ref()
        .and_then(|metadata| metadata.get("financial"))
        .is_some());
}

#[test]
fn durable_recovery_captures_after_tool_return_and_never_releases_from_authorized() {
    let mut grant = make_grant("durable-server", "mutate");
    grant.max_cost_per_invocation = Some(MonetaryAmount {
        units: 10,
        currency: "USD".to_owned(),
    });
    grant.max_total_cost = Some(MonetaryAmount {
        units: 100,
        currency: "USD".to_owned(),
    });
    let (mut kernel, store, fixture) = BudgetedFixture::install(
        b"durable-payment-crash-window-policy",
        make_scope(vec![grant]),
        true,
    );
    kernel.set_budget_store_handle(store.budget_store());
    let settlement_actions = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    kernel.set_payment_adapter(Box::new(QualifiedDurablePaymentAdapter {
        authorization_references: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
        settlement_actions: settlement_actions.clone(),
        settlement_references: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
    }));
    let invocations = std::sync::Arc::new(AtomicU64::new(0));
    kernel.register_tool_server(Box::new(DurableAdmissionCheckingServer {
        id: "durable-server".to_owned(),
        tools: vec!["mutate".to_owned()],
        invocations: invocations.clone(),
        store: store.clone(),
    }));
    let agent = make_keypair();
    let capability = make_capability(&kernel, &agent, fixture.policy.clone(), 300);
    let request = make_request(
        "durable-payment-crash-window",
        &capability,
        "mutate",
        "durable-server",
    );
    let _verified = fixture.enroll(&kernel, &request, &agent.public_key());
    let original = fixture.original(&kernel, &request);
    let retry = fixture.original(&kernel, &request);
    store.fail_next_payment_settlement_intent();

    let error = kernel
        .evaluate_tool_call_blocking(original, &request)
        .expect_err("settlement intent crash must fail closed");
    assert_eq!(error.report().code, "CHIO-KERNEL-DURABLE-ADMISSION");
    let KernelError::AdmissionRecovery(retained) = &error else {
        panic!("expected the original typed recovery error");
    };
    let source = std::error::Error::source(&error).expect("native recovery error");
    let cause = source
        .downcast_ref::<Box<crate::admission_operation::AdmissionRecoveryError>>()
        .expect("original boxed recovery error type");
    assert!(std::ptr::eq(cause, retained));
    assert!(std::error::Error::source(cause).is_none());
    assert!(matches!(
        cause.as_ref(),
        crate::admission_operation::AdmissionRecoveryError::PaymentJournal(
            crate::receipt_store::AdmissionPaymentJournalError::OutcomeUnknown(reason)
        ) if reason == "injected payment settlement intent failure"
    ));
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::Finalizing
    );
    assert_eq!(
        store.payment_journal().map(|journal| journal.state),
        Some(PaymentJournalState::Authorized)
    );
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    assert!(settlement_actions
        .lock()
        .expect("settlement actions")
        .is_empty());

    let replay = kernel
        .evaluate_tool_call_blocking(retry, &request)
        .expect("recover captured payment from durable outcome");
    assert_eq!(replay.verdict, Verdict::Allow);
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    assert_eq!(
        settlement_actions
            .lock()
            .expect("settlement actions")
            .as_slice(),
        ["capture"]
    );
    let journal = store.payment_journal().expect("settled recovery journal");
    assert_eq!(journal.state, PaymentJournalState::Settled);
    assert_eq!(journal.settle_action, Some(PaymentSettleAction::Capture));
}

#[test]
fn durable_zero_charge_commits_release_evidence_before_releasing_payment() {
    let mut grant = make_grant("durable-zero-server", "compute");
    grant.max_cost_per_invocation = Some(MonetaryAmount {
        units: 10,
        currency: "USD".to_owned(),
    });
    grant.max_total_cost = Some(MonetaryAmount {
        units: 100,
        currency: "USD".to_owned(),
    });
    let (mut kernel, store, fixture) =
        BudgetedFixture::install(b"durable-zero-charge-policy", make_scope(vec![grant]), true);
    kernel.set_budget_store_handle(store.budget_store());
    let authorization_references = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    kernel.set_payment_adapter(Box::new(QualifiedDurablePaymentAdapter {
        authorization_references,
        settlement_actions: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
        settlement_references: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
    }));
    kernel.register_tool_server(Box::new(MonetaryCostServer::new(
        "durable-zero-server",
        0,
        "USD",
    )));
    let agent = make_keypair();
    let capability = make_capability(&kernel, &agent, fixture.policy.clone(), 300);
    let request = make_request(
        "durable-zero-charge",
        &capability,
        "compute",
        "durable-zero-server",
    );
    let _verified = fixture.enroll(&kernel, &request, &agent.public_key());
    let original = fixture.original(&kernel, &request);

    let response = kernel
        .evaluate_tool_call_blocking(original, &request)
        .expect("complete zero-charge durable dispatch");

    assert_eq!(response.verdict, Verdict::Allow);
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::Completed
    );
    let journal = store.payment_journal().expect("released payment journal");
    assert_eq!(journal.state, PaymentJournalState::Settled);
    assert_eq!(journal.settle_action, Some(PaymentSettleAction::Release));
    assert_eq!(journal.settle_amount_units, None);
    assert_eq!(
        journal
            .release_authority
            .as_ref()
            .map(|authority| authority.kind),
        Some(PaymentReleaseAuthorityKind::ContractualZeroCharge)
    );
    let evidence = store
        .payment_release_evidence()
        .expect("canonical payment release evidence");
    assert_eq!(
        evidence.evidence_kind,
        crate::tool_outcome::MonetaryReleaseEvidenceKindV1::ContractualZeroCharge
    );
    assert_eq!(evidence.operation_id.as_str(), journal.operation_id);
    assert_eq!(
        response
            .receipt
            .metadata
            .as_ref()
            .and_then(|metadata| metadata.get("financial"))
            .and_then(|financial| financial.get("cost_charged"))
            .and_then(serde_json::Value::as_u64),
        Some(0)
    );
}

#[test]
fn durable_admission_binds_the_first_budget_eligible_matching_grant() {
    let mut exhausted = make_grant("durable-server", "mutate");
    exhausted.max_invocations = Some(1);
    let fallback = make_grant("durable-server", "mutate");
    let (mut kernel, store, fixture) = BudgetedFixture::install(
        b"durable-admission-grant-test-policy",
        make_scope(vec![exhausted, fallback]),
        false,
    );
    kernel.set_budget_store_handle(store.budget_store());
    let invocations = std::sync::Arc::new(AtomicU64::new(0));
    kernel.register_tool_server(Box::new(DurableAdmissionCheckingServer {
        id: "durable-server".to_string(),
        tools: vec!["mutate".to_string()],
        invocations: invocations.clone(),
        store: store.clone(),
    }));
    let agent = make_keypair();
    let capability = make_capability(&kernel, &agent, fixture.policy.clone(), 300);
    let request = make_request(
        "durable-grant-fallback",
        &capability,
        "mutate",
        "durable-server",
    );
    let _verified = fixture.enroll(&kernel, &request, &agent.public_key());
    let original = fixture.original(&kernel, &request);
    assert!(kernel
        .with_budget_store(|budget| Ok(budget.try_increment(&capability.id, 0, Some(1))?))
        .expect("exhaust first matching grant"));

    let response = kernel
        .evaluate_tool_call_blocking(original, &request)
        .expect("fallback grant dispatch");

    assert_eq!(response.verdict, Verdict::Allow, "{:?}", response.reason);
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    assert!(store
        .operation()
        .budget_hold_id()
        .expect("bound budget hold")
        .as_str()
        .ends_with(":1"));
}

#[test]
fn nested_durable_admission_commits_before_dispatch_and_blocks_replay() {
    let (kernel, request, store, invocations) = durable_admission_fixture("durable-nested");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("nested test runtime");

    let evaluate = |request: &ToolCallRequest| {
        let session_id = kernel
            .open_session(request.agent_id.clone(), vec![request.capability.clone()])
            .expect("nested test session");
        kernel
            .activate_session(&session_id)
            .expect("active session");
        let context = make_operation_context(&session_id, &request.request_id, &request.agent_id);
        kernel
            .begin_session_request(&context, OperationKind::ToolCall, true)
            .expect("active nested request");
        runtime.block_on(async {
            let mut client = NoopNestedFlowClient;
            kernel
                .evaluate_tool_call_with_nested_flow_client_async(
                    &context,
                    request,
                    &mut client,
                    None,
                )
                .await
        })
    };

    let response = evaluate(&request).expect("first nested durable dispatch");
    assert_eq!(response.verdict, Verdict::Allow);
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::Completed
    );
    assert_eq!(invocations.load(Ordering::SeqCst), 1);

    let replay = evaluate(&request).expect("nested replay delivery");
    assert_eq!(replay.verdict, Verdict::Allow);
    assert_eq!(replay.receipt.id, response.receipt.id);
    assert_eq!(replay.output, response.output);
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
}
