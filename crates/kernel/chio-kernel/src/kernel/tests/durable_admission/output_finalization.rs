use super::*;
use crate::kernel::admission_coordinator::TestAdmissionEnrollment;
use crate::kernel::authorities::KernelAuthoritySnapshot;
use crate::kernel::receipt_identity::ReceiptTenant;
use crate::kernel::OriginalEvaluationAuthority;
use crate::post_invocation::PostInvocationHookIdentity;
use chio_core_types::crypto::AuthorityRole;

struct OutputFixture {
    restart: KernelConfig,
    kernel: ChioKernel,
    snapshot: Arc<KernelAuthoritySnapshot>,
    request: ToolCallRequest,
    store: Arc<TestAdmissionOperationStore>,
    invocations: Arc<AtomicU64>,
    enrollment: Arc<TestAdmissionEnrollment>,
}

fn redaction_pin(replacement: &str) -> PostInvocationHookIdentity {
    PostInvocationHookIdentity::from_canonical_config(
        "stable-redacting-post-hook",
        "1",
        "chio-kernel.tests.stable-redacting-post-hook.v1",
        &replacement,
    )
    .expect("expected redaction identity")
}

fn output_fixture(
    request_id: &str,
    expected: PostInvocationHookIdentity,
    setup: impl FnOnce(&mut ChioKernel, &Arc<TestAdmissionOperationStore>, &Arc<AtomicU64>),
) -> OutputFixture {
    let policy = make_scope(vec![make_grant("durable-server", "mutate")]);
    let mut config = make_config();
    config.policy_hash = sha256_hex(b"durable-admission-test-policy");
    let issuer = config
        .authorities
        .key_id(AuthorityRole::Capability)
        .expect("local issuer");
    assert!(config
        .capability_trust_roots
        .insert(issuer, scope_hash(&policy).expect("scope root"))
        .is_none());
    let mut restart = make_config();
    restart.authorities = config.authorities.clone();
    restart.capability_trust_roots = config.capability_trust_roots.clone();
    restart.policy_hash = config.policy_hash.clone();
    let mut kernel = make_kernel(config);
    let snapshot = kernel.authority_snapshot();
    let fence = admission_test_fence();
    let enrollment = TestAdmissionEnrollment::empty_with_hook(expected);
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
    kernel.set_budget_store_handle(store.budget_store());
    let invocations = Arc::new(AtomicU64::new(0));
    kernel.register_tool_server(Box::new(DurableAdmissionCheckingServer {
        id: "durable-server".into(),
        tools: vec!["mutate".into()],
        invocations: invocations.clone(),
        store: store.clone(),
    }));
    setup(&mut kernel, &store, &invocations);
    let subject = make_keypair().public_key();
    let capability = kernel
        .issue_capability(&subject, policy.clone(), 300)
        .expect("issue original grant");
    let request = make_request_with_arguments(
        request_id,
        &capability,
        "mutate",
        "durable-server",
        serde_json::json!({"record":"ledger-7","value":"settled"}),
    );
    let verified = kernel
        .verify_capability_full_pre_admit(
            &snapshot,
            &request.capability,
            None,
            kernel.read_authority_time().expect("clock").as_secs(),
        )
        .expect("verify original");
    enrollment
        .enroll_local(
            &kernel,
            snapshot.clone(),
            &policy,
            &request,
            &verified,
            &subject,
        )
        .expect("enroll immutable output plan");
    OutputFixture {
        restart,
        kernel,
        snapshot,
        request,
        store,
        invocations,
        enrollment,
    }
}

fn original<'a>(
    kernel: &'a ChioKernel,
    snapshot: &'a Arc<KernelAuthoritySnapshot>,
    request: &'a ToolCallRequest,
) -> OriginalEvaluationAuthority<'a> {
    OriginalEvaluationAuthority::for_test_evaluation(
        kernel,
        snapshot,
        request,
        ReceiptTenant::LocalSystem,
    )
    .expect("preselect exact local evaluation")
}

fn assert_terminal_identity(
    response: &ToolCallResponse,
    operation: &AdmissionOperationV1,
    snapshot: &KernelAuthoritySnapshot,
) {
    let (_, receipt_key) = snapshot
        .authorities()
        .slot_keys()
        .find(|(role, _)| *role == AuthorityRole::Receipt)
        .expect("original Receipt pin");
    assert!(response.receipt.verify_signature(receipt_key).unwrap());
    let metadata = response.receipt.metadata.as_ref().unwrap();
    assert_eq!(metadata["chio_runtime"]["identity_disposition"], "terminal");
    assert_eq!(
        metadata["receipt_context"]["request_namespace_digest"],
        operation.binding().request_namespace_digest().as_str()
    );
}

#[test]
fn durable_post_invocation_identity_binds_transformed_output_and_replay() {
    let OutputFixture {
        kernel,
        snapshot,
        request,
        store,
        invocations,
        ..
    } = output_fixture(
        "durable-versioned-post-hook",
        redaction_pin("filtered"),
        |kernel, _, _| {
            kernel.add_post_invocation_hook(Box::new(StableRedactingPostInvocationHook {
                replacement: "filtered",
            }));
        },
    );
    let initial = original(&kernel, &snapshot, &request);
    let retry = original(&kernel, &snapshot, &request);

    let response = kernel
        .evaluate_tool_call_blocking(initial, &request)
        .expect("versioned post hook dispatch");
    assert_eq!(response.verdict, Verdict::Allow);
    assert_eq!(
        response.output,
        Some(ToolCallOutput::Value(
            serde_json::json!({"replacement": "filtered"})
        ))
    );
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::Completed
    );
    assert_eq!(store.outcome_versions(), (Some(4), Some(2)));
    assert_eq!(invocations.load(Ordering::SeqCst), 1);

    let replay = kernel
        .evaluate_tool_call_blocking(retry, &request)
        .expect("versioned post hook replay");
    assert_eq!(replay.output, response.output);
    assert_eq!(replay.receipt.id, response.receipt.id);
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
}

#[test]
fn durable_redaction_cannot_upgrade_incomplete_transport_and_replay_is_exactly_once() {
    let OutputFixture {
        kernel,
        snapshot,
        request,
        store,
        invocations,
        ..
    } = output_fixture(
        "durable-incomplete-redacted-stream",
        redaction_pin("filtered-partial"),
        |kernel, store, invocations| {
            kernel.register_tool_server(Box::new(DurableIncompleteStreamServer {
                invocations: invocations.clone(),
                store: store.clone(),
            }));
            kernel.add_post_invocation_hook(Box::new(StableRedactingPostInvocationHook {
                replacement: "filtered-partial",
            }));
        },
    );
    let initial = original(&kernel, &snapshot, &request);
    let retry = original(&kernel, &snapshot, &request);

    let response = kernel
        .evaluate_tool_call_blocking(initial, &request)
        .expect("durable incomplete stream finalization");
    assert_eq!(response.verdict, Verdict::Deny);
    assert_eq!(
        response.output,
        Some(ToolCallOutput::Value(
            serde_json::json!({"replacement": "filtered-partial"})
        ))
    );
    assert_eq!(
        response.reason.as_deref(),
        Some("transport ended after the side effect")
    );
    assert_eq!(
        response.receipt.decision,
        Some(chio_core::receipt::decision::Decision::Incomplete {
            reason: "transport ended after the side effect".to_owned(),
        })
    );
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::Completed
    );
    assert_eq!(invocations.load(Ordering::SeqCst), 1);

    assert_terminal_identity(&response, &store.operation(), &snapshot);

    let replay = kernel
        .evaluate_tool_call_blocking(retry, &request)
        .expect("durable incomplete stream replay");
    assert_eq!(replay.output, response.output);
    assert_eq!(replay.receipt.id, response.receipt.id);
    assert_eq!(replay.terminal_state, response.terminal_state);
    assert_eq!(
        serde_json::to_value(&replay.receipt).unwrap(),
        serde_json::to_value(&response.receipt).unwrap()
    );
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
}

#[test]
fn durable_redaction_recovery_uses_the_recorded_stream_limits() {
    let expected = PostInvocationHookIdentity::from_canonical_config(
        "stable-stream-redacting-post-hook",
        "1",
        "chio-kernel.tests.stable-stream-redacting-post-hook.v1",
        &(),
    )
    .expect("stream identity");
    let OutputFixture {
        kernel,
        snapshot,
        request,
        store,
        invocations,
        enrollment,
        restart: mut recovered_config,
    } = output_fixture(
        "durable-redaction-stream-limit-snapshot",
        expected,
        |kernel, _, _| {
            kernel.config.memory_budget.max_stream_chunks = 1;
            kernel.add_post_invocation_hook(Box::new(StableStreamRedactingPostInvocationHook));
        },
    );
    recovered_config.memory_budget.max_stream_chunks = 2;
    let mut recovered_kernel = make_kernel(recovered_config);
    recovered_kernel
        .set_durable_admission_store(
            store.clone(),
            store.clone(),
            admission_test_fence(),
            enrollment.clone(),
            enrollment,
        )
        .expect("qualified admission store");
    recovered_kernel.add_post_invocation_hook(Box::new(StableStreamRedactingPostInvocationHook));
    recovered_kernel.register_tool_server(Box::new(DurableAdmissionCheckingServer {
        id: "durable-server".to_owned(),
        tools: vec!["mutate".to_owned()],
        invocations: invocations.clone(),
        store: store.clone(),
    }));

    let recovered_snapshot = recovered_kernel.authority_snapshot();
    let initial = original(&kernel, &snapshot, &request);
    let retry = original(&recovered_kernel, &recovered_snapshot, &request);
    store.fail_next_evaluation_begin();

    kernel
        .evaluate_tool_call_blocking(initial, &request)
        .expect_err("injected finalization crash");
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::Finalizing
    );
    assert_eq!(invocations.load(Ordering::SeqCst), 1);

    let recovered = recovered_kernel
        .evaluate_tool_call_blocking(retry, &request)
        .expect("recover redacted stream with recorded limits");
    assert_eq!(recovered.verdict, Verdict::Deny);
    assert_terminal_identity(&recovered, &store.operation(), &snapshot);
    assert!(recovered
        .reason
        .as_deref()
        .is_some_and(|reason| reason.contains("max chunk count of 1")));
    let Some(ToolCallOutput::Stream(stream)) = recovered.output else {
        panic!("expected retained redacted stream");
    };
    assert_eq!(stream.chunk_count(), 1);
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
}

#[test]
fn durable_post_invocation_identity_change_cannot_replace_recovered_finalization() {
    let OutputFixture {
        kernel,
        snapshot,
        request,
        store,
        invocations,
        enrollment,
        restart: recovered_config,
    } = output_fixture(
        "durable-post-hook-identity-change",
        redaction_pin("first"),
        |kernel, _, _| {
            kernel.add_post_invocation_hook(Box::new(StableRedactingPostInvocationHook {
                replacement: "first",
            }));
        },
    );
    let rotated_fence = StoreMutationFence {
        store_uuid: admission_test_fence().store_uuid,
        lease_id: "test-admission-lease-2".to_owned(),
        owner_epoch: 2,
    };
    let mut recovered_kernel = make_kernel(recovered_config);
    recovered_kernel
        .set_durable_admission_store(
            store.clone(),
            store.clone(),
            rotated_fence.clone(),
            enrollment.clone(),
            enrollment,
        )
        .expect("qualified admission store");
    recovered_kernel.add_post_invocation_hook(Box::new(StableRedactingPostInvocationHook {
        replacement: "second",
    }));
    recovered_kernel.register_tool_server(Box::new(DurableAdmissionCheckingServer {
        id: "durable-server".to_owned(),
        tools: vec!["mutate".to_owned()],
        invocations: invocations.clone(),
        store: store.clone(),
    }));

    let recovered_snapshot = recovered_kernel.authority_snapshot();
    let initial = original(&kernel, &snapshot, &request);
    let retry = original(&recovered_kernel, &recovered_snapshot, &request);
    store.fail_next_evaluation_begin();
    kernel
        .evaluate_tool_call_blocking(initial, &request)
        .expect_err("injected finalization crash");
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::Finalizing
    );
    assert_eq!(invocations.load(Ordering::SeqCst), 1);

    // Recovery runs under a rotated store lease, exactly as a restarted process
    // takes over: the crashed operation's recovery lease belongs to the prior
    // owner, so the sweep sees it as recoverable rather than actively leased.
    store.rotate_fence(rotated_fence);
    let retained = store.operation();
    let error = recovered_kernel
        .evaluate_tool_call_blocking(retry, &request)
        .expect_err("identity substitution must preserve the original finalization");

    // Changing the plan changes the immutable binding. Fresh lookup now
    // fences this candidate before the store can classify replay.
    let KernelError::AdmissionRecovery(failure) = error else {
        panic!("changed plan must fail the original authority check");
    };
    assert!(matches!(
        failure.as_ref(),
        crate::admission_operation::AdmissionRecoveryError::Store(
            AdmissionOperationStoreError::Fenced
        )
    ));
    assert_eq!(store.operation(), retained);
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::Finalizing
    );
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
}

#[test]
fn durable_delivery_denial_binds_terminal_identity_and_replays_one_receipt() {
    let mut grant = make_grant("durable-server", "mutate");
    grant
        .constraints
        .push(crate::Constraint::OutputDigestSha256("a".repeat(64)));
    let (kernel, request, store, invocations) =
        durable_admission_fixture_with_grants("terminal-delivery-denial", vec![grant]);
    let snapshot = kernel.authority_snapshot();
    let response = kernel.evaluate_tool_call_blocking(&request).unwrap();
    assert_eq!(response.verdict, Verdict::Deny);
    assert!(response.output.is_none());
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::DeniedAfterDelivery
    );
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    assert_terminal_identity(&response, &store.operation(), &snapshot);
    let replay = kernel.evaluate_tool_call_blocking(&request).unwrap();
    assert_eq!(replay.verdict, Verdict::Deny);
    assert_eq!(
        serde_json::to_value(&replay.receipt).unwrap(),
        serde_json::to_value(&response.receipt).unwrap()
    );
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
}
