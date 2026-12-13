use super::review_boundaries::ReviewFixture;
use super::*;
use crate::kernel::admission_coordinator::TestAdmissionEnrollment;

struct ToggleExactOutputGuard {
    live: std::sync::Arc<std::sync::atomic::AtomicBool>,
    calls: std::sync::Arc<AtomicU64>,
}

impl Guard for ToggleExactOutputGuard {
    fn name(&self) -> &str {
        "toggle-exact-output"
    }

    fn evidence_declaration(&self) -> crate::GuardEvidenceDeclaration {
        crate::GuardEvidenceDeclaration::SAFE
    }

    fn evaluate(&self, _ctx: &GuardContext<'_>) -> Result<GuardDecision, KernelError> {
        Ok(GuardDecision::allow())
    }

    fn validate_output_before_release(
        &self,
        _ctx: &GuardContext<'_>,
        output: &ToolServerOutput,
    ) -> Result<(), KernelError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if !self.live.load(Ordering::SeqCst) {
            return Err(KernelError::GuardDenied(
                "durable output is no longer live".to_owned(),
            ));
        }
        if output != &ToolServerOutput::Value(serde_json::json!({"replacement": "filtered"})) {
            return Err(KernelError::GuardDenied(
                "durable output validation ran before the frozen transform".to_owned(),
            ));
        }
        Ok(())
    }

    fn requires_exact_released_output(&self, _ctx: &GuardContext<'_>) -> bool {
        true
    }
}

#[test]
fn durable_exact_output_guard_runs_after_transform_and_again_at_replay_release() {
    let (mut kernel, request, _store, invocations) =
        durable_admission_fixture("durable-exact-output-revalidation");
    let live = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let calls = std::sync::Arc::new(AtomicU64::new(0));
    kernel.add_guard(Box::new(ToggleExactOutputGuard {
        live: std::sync::Arc::clone(&live),
        calls: std::sync::Arc::clone(&calls),
    }));
    kernel.add_post_invocation_hook(Box::new(StableRedactingPostInvocationHook {
        replacement: "filtered",
    }));

    let response = kernel
        .evaluate_tool_call_blocking(&request)
        .expect("post-transform output passes at initial release");
    assert_eq!(
        response.output,
        Some(ToolCallOutput::Value(
            serde_json::json!({"replacement": "filtered"})
        ))
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    live.store(false, Ordering::SeqCst);
    let error = kernel
        .evaluate_tool_call_blocking(&request)
        .expect_err("completed replay must revalidate immediately before release");
    assert!(error.to_string().contains("no longer live"));
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
}

struct DurableToolErrorServer {
    store: std::sync::Arc<TestAdmissionOperationStore>,
}

const TOOL_CONTROLLED_ERROR: &str = "tool-controlled text must never be signed";

#[async_trait::async_trait]
impl ToolServerConnection for DurableToolErrorServer {
    fn server_id(&self) -> &str {
        "durable-server"
    }

    fn tool_names(&self) -> Vec<String> {
        vec!["mutate".to_owned()]
    }

    async fn invoke(
        &self,
        _tool_name: &str,
        _arguments: serde_json::Value,
        _nested_flow_bridge: Option<&mut dyn NestedFlowBridge>,
    ) -> Result<serde_json::Value, KernelError> {
        assert_eq!(
            self.store.operation().state(),
            AdmissionOperationState::DispatchCommitted
        );
        Err(KernelError::ToolServerError(
            TOOL_CONTROLLED_ERROR.to_owned(),
        ))
    }
}

#[test]
fn durable_tool_error_after_dispatch_signs_a_kernel_reason() {
    let (mut kernel, request, store, _invocations) =
        durable_admission_fixture("durable-tool-error");
    kernel.register_tool_server(Box::new(DurableToolErrorServer {
        store: store.clone(),
    }));

    let incident =
        super::unknown_incident_assertions::IncidentOrigin::before_dispatch(&kernel, &request);
    let response = kernel
        .evaluate_tool_call_blocking(&request)
        .expect("signed terminal refusal");
    assert_eq!(response.verdict, Verdict::Deny);
    assert_eq!(
        response.reason.as_deref(),
        Some("dispatch outcome is unknown after transport_return: CHIO-KERNEL-TOOL-SERVER")
    );
    let retained = assert_original_unknown_incident(
        &incident,
        &store,
        &request,
        &unknown_after("transport_return", "CHIO-KERNEL-TOOL-SERVER"),
    );
    let receipt = store
        .state
        .lock()
        .expect("admission state")
        .receipt
        .clone()
        .expect("signed terminal refusal");
    assert!(!serde_json::to_string(&receipt)
        .expect("receipt json")
        .contains(TOOL_CONTROLLED_ERROR));
    assert_eq!(
        retained.state(),
        AdmissionOperationState::OutcomeUnknownAfterDispatch
    );
}

struct DurableToolCancellationServer {
    store: std::sync::Arc<TestAdmissionOperationStore>,
    request_id: String,
}

#[async_trait::async_trait]
impl ToolServerConnection for DurableToolCancellationServer {
    fn server_id(&self) -> &str {
        "durable-server"
    }

    fn tool_names(&self) -> Vec<String> {
        vec!["mutate".to_owned()]
    }

    async fn invoke(
        &self,
        _tool_name: &str,
        _arguments: serde_json::Value,
        _nested_flow_bridge: Option<&mut dyn NestedFlowBridge>,
    ) -> Result<serde_json::Value, KernelError> {
        assert_eq!(
            self.store.operation().state(),
            AdmissionOperationState::DispatchCommitted
        );
        Err(KernelError::RequestCancelled {
            request_id: self.request_id.clone().into(),
            reason: TOOL_CONTROLLED_ERROR.to_owned(),
        })
    }
}

#[test]
fn durable_tool_reported_cancellation_signs_a_kernel_reason() {
    let (mut kernel, request, store, _invocations) =
        durable_admission_fixture("durable-tool-cancellation");
    kernel.register_tool_server(Box::new(DurableToolCancellationServer {
        store: store.clone(),
        request_id: request.request_id.clone(),
    }));

    let incident =
        super::unknown_incident_assertions::IncidentOrigin::before_dispatch(&kernel, &request);
    let first = kernel
        .evaluate_tool_call_blocking(&request)
        .expect("a reported cancellation signs a terminal refusal");
    assert_eq!(
        first.denial_code,
        Some(crate::ClientDenialCode::RequestCancelled)
    );
    let retained = assert_original_unknown_incident(
        &incident,
        &store,
        &request,
        &chio_core::receipt::decision::Decision::Cancelled {
            reason: "tool server reported cancellation after dispatch; outcome is unknown".into(),
        },
    );
    assert_eq!(
        first
            .receipt
            .metadata
            .as_ref()
            .and_then(|metadata| metadata.pointer("/chio_kernel/client_denial_code")),
        Some(&serde_json::json!("request_cancelled"))
    );
    let replay = kernel.evaluate_tool_call_blocking(&request);
    assert_eq!(
        replay.as_ref().map(|response| response.denial_code).ok(),
        Some(Some(crate::ClientDenialCode::RequestCancelled))
    );
    assert_unknown_replay(&incident, replay, &retained, &store);
    let receipt = store
        .state
        .lock()
        .expect("admission state")
        .receipt
        .clone()
        .expect("signed terminal cancellation");
    assert!(!serde_json::to_string(&receipt)
        .expect("receipt json")
        .contains(TOOL_CONTROLLED_ERROR));
}

#[test]
fn durable_server_url_elicitation_terminalizes_as_outcome_unknown() {
    let (mut kernel, request, store, _invocations) =
        durable_admission_fixture("durable-url-elicit");
    kernel.register_tool_server(Box::new(DurableUrlElicitationServer {
        store: store.clone(),
    }));

    let incident =
        super::unknown_incident_assertions::IncidentOrigin::before_dispatch(&kernel, &request);
    assert_durable_url_elicitation(kernel.evaluate_tool_call_blocking(&request));
    let retained = assert_original_unknown_incident(
        &incident,
        &store,
        &request,
        &url_elicitation_after_dispatch(),
    );
    assert_eq!(kernel.receipt_log().len(), 1);
    assert_unknown_replay(
        &incident,
        kernel.evaluate_tool_call_blocking(&request),
        &retained,
        &store,
    );
    assert_eq!(kernel.receipt_log().len(), 1);
    let projection = assert_unknown_replay(
        &incident,
        kernel.evaluate_tool_call_blocking(&request),
        &retained,
        &store,
    );
    assert_eq!(kernel.receipt_log().len(), 1);
    let metadata = &serde_json::to_value(projection).expect("retained projection");
    let schema: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../spec/schemas/chio-wire/v1/receipt/admission-metadata.schema.json"
    )))
    .expect("registered schema");
    jsonschema::validator_for(&schema)
        .expect("schema compiles")
        .validate(metadata)
        .expect("retained projection validates against registered schema");
    assert_eq!(
        metadata["projected_state"],
        "outcome_unknown_after_dispatch"
    );
    assert_eq!(metadata["projected_operation_version"], retained.version());
    assert_eq!(
        metadata["operation_id"],
        retained.binding().operation_id().as_str()
    );
    assert_eq!(
        store.operation(),
        retained,
        "a replay refusal must retain uncertainty unchanged"
    );
}

#[test]
fn dpop_profile_removal_distinguishes_selected_authority_from_configuration() {
    use crate::admission_operation::{AdmissionDigest, DurableAdmissionMode};
    struct UnknownRead {
        inner: DurableUrlElicitationServer,
        calls: std::sync::Arc<AtomicU64>,
    }
    #[async_trait::async_trait]
    impl ToolServerConnection for UnknownRead {
        fn server_id(&self) -> &str {
            "durable-server"
        }
        fn tool_names(&self) -> Vec<String> {
            vec!["mutate".into()]
        }
        fn tool_is_read_only(&self, _: &str) -> bool {
            true
        }
        async fn invoke(
            &self,
            tool: &str,
            arguments: serde_json::Value,
            bridge: Option<&mut dyn NestedFlowBridge>,
        ) -> Result<serde_json::Value, KernelError> {
            self.inner.invoke(tool, arguments, bridge).await
        }
        async fn invoke_stream(
            &self,
            tool: &str,
            arguments: serde_json::Value,
            bridge: Option<&mut dyn NestedFlowBridge>,
        ) -> Result<Option<ToolServerStreamResult>, KernelError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.inner.invoke_stream(tool, arguments, bridge).await
        }
    }
    for selected in [false, true] {
        let (mut kernel, mut request, store, calls) = if selected {
            super::dpop_acquisition::selected_profile_fixture()
        } else {
            durable_admission_fixture("unknown-configured-unselected-dpop")
        };
        kernel
            .configure_durable_admission(DurableAdmissionMode::All, false)
            .expect("all operations");
        request.capability.scope.grants[0].max_invocations = None;
        request.capability.signature = kernel
            .config
            .keypair
            .sign_wrapped(
                chio_core::capability::token::CHIO_CAPABILITY_SCHEMA,
                &chio_core::canonical::CanonicalBytes::from_serializable(
                    &request.capability.signing_body(),
                )
                .expect("canonical request"),
            )
            .expect("sign request");
        kernel.register_tool_server(Box::new(UnknownRead {
            inner: DurableUrlElicitationServer {
                store: store.clone(),
            },
            calls: calls.clone(),
        }));
        if !selected {
            kernel.dpop_authority = Some(
                crate::dpop::authority::DpopReplayAuthority::new(
                    crate::dpop::authority::DpopReplayAuthorityInput {
                        destination_store_uuid: AdmissionIdentifier::try_new(
                            "store",
                            "11111111-1111-4111-8111-111111111111",
                        )
                        .expect("store"),
                        dpop_authority_id: AdmissionIdentifier::try_new(
                            "authority",
                            "dpop-original",
                        )
                        .expect("authority"),
                        expectation_id: AdmissionDigest::try_new("generation", "a".repeat(64))
                            .expect("generation"),
                        proof_ttl_secs: 60,
                        max_clock_skew_secs: 5,
                    },
                )
                .expect("profile"),
            );
        }
        assert!(!kernel.can_redispatch_unknown_read(&request));
        let incident =
            super::unknown_incident_assertions::IncidentOrigin::before_dispatch(&kernel, &request);
        assert_durable_url_elicitation(kernel.evaluate_tool_call_blocking(&request));
        let retained = assert_original_unknown_incident(
            &incident,
            &store,
            &request,
            &url_elicitation_after_dispatch(),
        );
        assert_eq!(kernel.receipt_log().len(), 1);
        assert_unknown_replay(
            &incident,
            kernel.evaluate_tool_call_blocking(&request),
            &retained,
            &store,
        );
        assert_eq!(kernel.receipt_log().len(), 1);
        let claim = store.state.lock().expect("state").claim.clone();
        assert_eq!(retained.dpop_replay_ledger_digest().is_some(), selected);
        assert!(store
            .state
            .lock()
            .expect("state")
            .retained_request
            .is_some());
        kernel.dpop_authority = None;
        assert_eq!(kernel.can_redispatch_unknown_read(&request), !selected);
        let result = kernel.evaluate_tool_call_blocking(&request);
        if selected {
            result.expect_err("removed authority cannot advertise a retained identity as reusable");
            assert_eq!(kernel.receipt_log().len(), 1);
        } else {
            assert_unknown_replay(&incident, result, &retained, &store);
            assert_eq!(kernel.receipt_log().len(), 1);
        }
        assert_eq!(store.operation(), retained);
        assert_eq!(store.state.lock().expect("state").claim, claim);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn durable_server_url_elicitation_finalizes_the_pool_claim() {
    use crate::finding_pool::tests::RecordingLedger;
    use crate::finding_pool::FindingPoolLedger;

    let (mut kernel, request, store, _invocations) =
        durable_admission_fixture("durable-url-elicit-pool-release-crash");
    kernel.register_tool_server(Box::new(DurableUrlElicitationServer {
        store: store.clone(),
    }));
    kernel
        .set_receipt_store(Box::new(AdmissionReceiptProjectionStore::default()))
        .expect("pool mutation receipt store");
    kernel
        .set_finding_pool_receipt_authority(Keypair::from_seed(&[93; 32]))
        .expect("pool mutation receipt authority");
    let ledger = std::sync::Arc::new(RecordingLedger::default());
    kernel
        .set_finding_pool_ledger(ledger.clone())
        .expect("qualified finding pool ledger");

    let incident =
        super::unknown_incident_assertions::IncidentOrigin::before_dispatch(&kernel, &request);
    assert_durable_url_elicitation(kernel.evaluate_tool_call_blocking(&request));
    let terminal = assert_original_unknown_incident(
        &incident,
        &store,
        &request,
        &url_elicitation_after_dispatch(),
    );
    assert_unknown_replay(
        &incident,
        kernel.evaluate_tool_call_blocking(&request),
        &terminal,
        &store,
    );
    assert!(ledger
        .list_claimed_admission_operations(None, 10)
        .expect("read finalized pool claims")
        .is_empty());
    assert_eq!(
        ledger.unknown_dispatch_finalizations(),
        vec![terminal.binding().operation_id().as_str().to_owned()]
    );
    let receipts = kernel.receipt_log().len();
    assert_unknown_replay(
        &incident,
        kernel.evaluate_tool_call_blocking(&request),
        &terminal,
        &store,
    );
    assert_eq!(kernel.receipt_log().len(), receipts);
    assert_eq!(
        store.operation(),
        terminal,
        "pool replay retains the exact original incident"
    );
    assert_eq!(
        ledger.unknown_dispatch_finalizations(),
        vec![terminal.binding().operation_id().as_str().to_owned()]
    );
}

#[test]
fn durable_startup_reconciliation_rejects_late_pool_ledger_installation() {
    use crate::finding_pool::tests::RecordingLedger;
    use crate::finding_pool::FindingPoolLedgerError;

    let (mut kernel, _request, _store, _invocations) =
        durable_admission_fixture("late-pool-ledger-installation");
    kernel
        .set_receipt_store(Box::new(AdmissionReceiptProjectionStore::default()))
        .expect("pool mutation receipt store");
    kernel
        .set_finding_pool_receipt_authority(Keypair::from_seed(&[95; 32]))
        .expect("pool mutation receipt authority");
    kernel
        .reconcile_durable_admission_startup()
        .expect("complete startup reconciliation before pool configuration");

    let ledger = std::sync::Arc::new(RecordingLedger::default());
    assert_eq!(
        kernel.set_finding_pool_ledger(ledger.clone()),
        Err(FindingPoolLedgerError::StartupAlreadyReconciled)
    );
    assert_eq!(ledger.receipt_sink_id(), None);
}

#[test]
fn durable_startup_reconciliation_drains_the_pool_receipt_outbox() {
    use crate::finding_pool::tests::{funding, purchase, RecordingLedger};

    let (mut kernel, _request, _store, _invocations) =
        durable_admission_fixture("startup-pool-outbox-drain");
    let projection = AdmissionReceiptProjectionStore::default();
    kernel
        .set_receipt_store(Box::new(projection.clone()))
        .expect("pool mutation receipt store");
    kernel
        .set_finding_pool_receipt_authority(Keypair::from_seed(&[97; 32]))
        .expect("pool mutation receipt authority");
    let ledger = std::sync::Arc::new(RecordingLedger::default());
    kernel
        .set_finding_pool_ledger(ledger.clone())
        .expect("qualified finding pool ledger");
    // This standalone outbox fixture is explicitly local, outside a session.
    funding::install(&mut kernel, funding::Mandate::StartupOutbox);
    kernel
        .claim_finding_pool_delivery(
            &purchase(),
            None,
            12_345,
            Some("operation:startup-outbox"),
            &funding::buyer(),
            funding::renewal(&kernel, funding::Mandate::StartupOutbox),
        )
        .expect("commit a pool mutation with a pending signed receipt");
    ledger.clear_active_claim_operations();
    assert_eq!(
        ledger
            .pending_mutation_receipts()
            .expect("pending pool receipt")
            .len(),
        1
    );
    assert_eq!(projection.successful_appends(), 0);

    assert_eq!(
        kernel
            .reconcile_durable_admission_startup()
            .expect("startup reconciliation drains the pool outbox"),
        1
    );
    assert!(ledger
        .pending_mutation_receipts()
        .expect("drained pool outbox")
        .is_empty());
    assert_eq!(projection.successful_appends(), 1);
}

#[test]
fn configured_pool_ledger_freezes_the_durable_admission_runtime() {
    use crate::admission_operation::AdmissionOperationError;
    use crate::finding_pool::tests::RecordingLedger;

    let ReviewFixture {
        mut kernel,
        store,
        enrollment,
        ..
    } = ReviewFixture::new(
        "pool-freezes-durable-admission-runtime",
        b"durable-admission-test-policy",
        chio_test_support::clock::clock(),
        TestAdmissionEnrollment::empty(),
        |_| {},
    )
    .expect("enrolled durable runtime");
    kernel
        .set_receipt_store(Box::new(AdmissionReceiptProjectionStore::default()))
        .expect("pool mutation receipt store");
    kernel
        .set_finding_pool_receipt_authority(Keypair::from_seed(&[96; 32]))
        .expect("pool mutation receipt authority");
    kernel
        .set_finding_pool_ledger(std::sync::Arc::new(RecordingLedger::default()))
        .expect("qualified finding pool ledger");

    assert_eq!(
        kernel.set_durable_admission_store(
            store.clone(),
            store,
            admission_test_fence(),
            enrollment.clone(),
            enrollment
        ),
        Err(AdmissionOperationError::FindingPoolLedgerAlreadyConfigured)
    );
}

#[test]
fn pool_ledger_allows_the_initial_durable_admission_runtime() {
    use crate::admission_operation::AdmissionOperationError;
    use crate::finding_pool::tests::RecordingLedger;

    let ReviewFixture {
        mut kernel,
        store,
        enrollment,
        ..
    } = ReviewFixture::new(
        "pool-before-durable-runtime",
        b"pool-before-durable-runtime",
        chio_test_support::clock::clock(),
        TestAdmissionEnrollment::empty(),
        |kernel| {
            kernel
                .set_receipt_store(Box::new(AdmissionReceiptProjectionStore::default()))
                .expect("pool mutation receipt store");
            kernel
                .set_finding_pool_receipt_authority(Keypair::from_seed(&[97; 32]))
                .expect("pool mutation receipt authority");
            kernel
                .set_finding_pool_ledger(std::sync::Arc::new(RecordingLedger::default()))
                .expect("qualified finding pool ledger");
        },
    )
    .expect("initial durable runtime after the pool ledger");
    assert_eq!(
        kernel.set_durable_admission_store(
            store.clone(),
            store,
            admission_test_fence(),
            enrollment.clone(),
            enrollment
        ),
        Err(AdmissionOperationError::FindingPoolLedgerAlreadyConfigured)
    );
}

#[test]
fn nested_durable_url_elicitation_terminalizes_as_outcome_unknown() {
    let (mut kernel, request, store, _invocations) =
        durable_admission_fixture("nested-durable-url-elicit");
    kernel.register_tool_server(Box::new(DurableUrlElicitationServer {
        store: store.clone(),
    }));
    let session_id = kernel
        .open_session("nested-url-elicit-parent".to_owned(), Vec::new())
        .expect("parent session");
    kernel
        .activate_session(&session_id)
        .expect("activate parent session");
    let parent_context = make_operation_context(
        &session_id,
        "nested-url-elicit-parent-request",
        "nested-url-elicit-parent",
    );
    kernel
        .begin_session_request(&parent_context, OperationKind::ToolCall, true)
        .expect("begin parent request");
    let mut client = NoopNestedFlowClient;

    let incident =
        super::unknown_incident_assertions::IncidentOrigin::before_dispatch(&kernel, &request);
    assert_durable_url_elicitation(kernel.evaluate_tool_call_with_nested_flow_client(
        &parent_context,
        &request,
        &mut client,
        None,
    ));
    let retained = assert_original_unknown_incident(
        &incident,
        &store,
        &request,
        &url_elicitation_after_dispatch(),
    );
    assert_eq!(kernel.receipt_log().len(), 1);
    assert_unknown_replay(
        &incident,
        kernel.evaluate_tool_call_with_nested_flow_client(
            &parent_context,
            &request,
            &mut client,
            None,
        ),
        &retained,
        &store,
    );
    assert_eq!(kernel.receipt_log().len(), 1);
    assert_unknown_replay(
        &incident,
        kernel.evaluate_tool_call_with_nested_flow_client(
            &parent_context,
            &request,
            &mut client,
            None,
        ),
        &retained,
        &store,
    );
    assert_eq!(kernel.receipt_log().len(), 1);
    assert_eq!(
        store.operation(),
        retained,
        "nested replay preserves the exact incident"
    );
}

#[test]
fn durable_terminal_receipt_uses_the_admitted_tenant() {
    let request_id = "durable-tenant-receipt";
    let (kernel, request, store, invocations) = durable_admission_fixture(request_id);
    let session_id = kernel
        .open_session(
            request.capability.subject.id().to_hex(),
            vec![request.capability.clone()],
        )
        .expect("tenant session");
    kernel
        .set_session_auth_context(
            &session_id,
            oauth_auth_with_enterprise_tenant("tenant-durable"),
        )
        .expect("tenant authentication");
    kernel
        .activate_session(&session_id)
        .expect("active tenant session");
    let context = make_operation_context(
        &session_id,
        request_id,
        &request.capability.subject.id().to_hex(),
    );
    kernel
        .begin_session_request(&context, OperationKind::ToolCall, true)
        .expect("tenant request");

    let response = kernel
        .evaluate_tool_call_sync_with_session_context(&request, Some(&[]), None, Some(&session_id))
        .expect("tenant-scoped durable dispatch");
    assert_eq!(
        response.verdict,
        Verdict::Allow,
        "unexpected durable tenant denial: {:?}",
        response.reason
    );
    assert_eq!(
        response.receipt.tenant_id.as_deref(),
        Some("tenant-durable")
    );
    assert!(response
        .receipt
        .verify_integrity_embedded_key()
        .expect("signed receipt"));
    assert_eq!(
        store
            .operation()
            .binding()
            .to_persisted()
            .authenticated_tenant_id
            .as_str(),
        "tenant-durable"
    );

    let replay = kernel
        .evaluate_tool_call_sync_with_session_context(&request, Some(&[]), None, Some(&session_id))
        .expect("tenant-scoped durable replay");
    assert_eq!(replay.verdict, Verdict::Allow);
    assert_eq!(replay.receipt.id, response.receipt.id);
    assert_eq!(replay.receipt.tenant_id.as_deref(), Some("tenant-durable"));
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    kernel
        .complete_session_request(&session_id, &context.request_id)
        .expect("complete tenant request");
}

#[test]
fn startup_recovery_rejects_a_changed_post_return_plan() {
    let expected = crate::post_invocation::PostInvocationHookIdentity::from_canonical_config(
        "stable-redacting-post-hook",
        "1",
        "chio-kernel.tests.stable-redacting-post-hook.v1",
        &"first",
    )
    .expect("original hook identity");
    let ReviewFixture {
        kernel,
        store,
        enrollment,
        snapshot,
        request,
        invocations,
        authorities,
        ..
    } = ReviewFixture::new(
        "durable-startup-post-hook-change",
        b"durable-admission-test-policy",
        chio_test_support::clock::clock(),
        TestAdmissionEnrollment::empty_with_hook(expected),
        |kernel| {
            kernel.add_post_invocation_hook(Box::new(StableRedactingPostInvocationHook {
                replacement: "first",
            }))
        },
    )
    .expect("enroll original plan");
    let mut recovered_config = make_config();
    recovered_config.authorities = authorities;
    recovered_config.capability_trust_roots = snapshot.capability_trust_roots().clone();
    recovered_config.policy_hash = sha256_hex(b"durable-admission-test-policy");
    let original = crate::kernel::OriginalEvaluationAuthority::for_test_evaluation(
        &kernel,
        &snapshot,
        &request,
        crate::kernel::receipt_identity::ReceiptTenant::LocalSystem,
    )
    .expect("original evaluation");
    store.fail_next_evaluation_begin();
    kernel
        .evaluate_tool_call_blocking(original, &request)
        .expect_err("injected finalization crash");
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::Finalizing
    );

    // Recovery runs under a rotated store lease, exactly as a restarted process
    // takes over: the crashed operation's recovery lease belongs to the prior
    // owner, so the sweep sees it as recoverable rather than actively leased.
    let rotated_fence = StoreMutationFence {
        store_uuid: admission_test_fence().store_uuid,
        lease_id: "test-admission-lease-2".to_owned(),
        owner_epoch: 2,
    };
    store.rotate_fence(rotated_fence.clone());
    let mut recovered_kernel =
        ChioKernel::new_with_clock(recovered_config, chio_test_support::clock::clock())
            .expect("rebuild from original authorities and policy");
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

    assert_eq!(
        recovered_kernel
            .reconcile_recoverable_admissions()
            .expect("changed plan is item-local"),
        0,
    );
    let original = store.operation();
    let status = store
        .load_recovery_status(
            original.binding().operation_id(),
            &rotated_fence,
            current_unix_timestamp_ms(),
        )
        .expect("fenced recovery status")
        .expect("retained original deferral");
    assert!(status.quarantined);
    assert_eq!(
        status.deferral.failure_kind,
        crate::admission_operation::AdmissionRecoveryFailureKind::ContractChanged
    );
    assert_eq!(
        status.deferral.phase,
        crate::admission_operation::AdmissionRecoveryPhase::Returned
    );
    assert_eq!(status.deferral.attempt_count, 1);
    assert_eq!(
        status.deferral.operation_id,
        *original.binding().operation_id()
    );
    assert_eq!(
        status.deferral.retry_not_before_unix_ms,
        status
            .deferral
            .last_failure_unix_ms
            .checked_add(60_000)
            .expect("bounded retry time")
    );
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::Finalizing
    );
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
}

#[test]
fn an_unrelated_cumulative_grant_does_not_withdraw_an_exempt_admission() {
    struct MixedEffectServer;

    #[async_trait::async_trait]
    impl ToolServerConnection for MixedEffectServer {
        fn server_id(&self) -> &str {
            "mixed-effect-server"
        }

        fn tool_names(&self) -> Vec<String> {
            vec![
                "lookup".to_owned(),
                "write".to_owned(),
                "escrow".to_owned(),
                "audit".to_owned(),
            ]
        }

        fn tool_is_read_only(&self, tool_name: &str) -> bool {
            tool_name == "lookup" || tool_name == "audit"
        }

        async fn invoke(
            &self,
            _tool_name: &str,
            _arguments: serde_json::Value,
            _nested_flow_bridge: Option<&mut dyn NestedFlowBridge>,
        ) -> Result<serde_json::Value, KernelError> {
            Ok(serde_json::json!({"ok": true}))
        }
    }

    fn cumulative_grant(tool: &str, budget_id: &str) -> ToolGrant {
        let mut grant = make_grant("mixed-effect-server", tool);
        grant
            .constraints
            .push(Constraint::RequireCumulativeApprovalAbove {
                threshold: MonetaryAmount {
                    units: 100,
                    currency: "USD".to_owned(),
                },
                approval_budget_id: budget_id.to_owned(),
                approval_budget_epoch: 1,
                cumulative_approval_root_binding: None,
            });
        grant
    }

    let mut kernel = make_kernel(make_config());
    kernel.register_tool_server(Box::new(MixedEffectServer));
    let agent = make_keypair();
    let capability = make_capability(
        &kernel,
        &agent,
        make_scope(vec![
            make_grant("mixed-effect-server", "lookup"),
            make_grant("mixed-effect-server", "write"),
            cumulative_grant("escrow", "budget-escrow"),
            cumulative_grant("audit", "budget-audit"),
        ]),
        300,
    );

    let admission_is_exempt = |tool: &str| -> Result<bool, KernelError> {
        let request = make_request(
            &format!("durable-unrelated-cumulative-{tool}"),
            &capability,
            tool,
            "mixed-effect-server",
        );
        let matching = resolve_required_matching_grants(
            &capability,
            &request.tool_name,
            &request.server_id,
            &request.arguments,
            request.model_metadata.as_ref(),
        )
        .expect("matching grant");
        let snapshot = kernel.authority_snapshot();
        kernel
            .begin_durable_tool_admission(
                &snapshot,
                crate::kernel::receipt_identity::ReceiptTenant::LocalSystem,
                &request,
                &matching,
                current_unix_timestamp_ms(),
            )
            .map(|admission| admission.is_none())
            .map_err(|failure| *failure.error)
    };

    // Neither exempt tool matches a cumulative grant, so the cumulative grants
    // elsewhere in the capability leave both admissions alone: the read-only tool
    // stays outside side-effecting coverage, and the side-effecting tool still
    // falls back to the ephemeral receipt log.
    assert!(admission_is_exempt("lookup").expect("read-only admission"));
    assert!(admission_is_exempt("write").expect("side-effecting admission"));

    // The tools whose own matching grant carries the constraint still demand the
    // durable path, on both the coverage and the store gate.
    let uncovered =
        admission_is_exempt("audit").expect_err("cumulative read-only tool must not stay exempt");
    assert!(
        uncovered
            .to_string()
            .contains("requires durable admission coverage"),
        "unexpected coverage denial: {uncovered}"
    );
    let unstored =
        admission_is_exempt("escrow").expect_err("cumulative tool must require a durable store");
    assert!(
        unstored
            .to_string()
            .contains("no qualified admission operation store is configured"),
        "unexpected store denial: {unstored}"
    );
}

#[test]
fn a_missing_nested_session_root_compensates_the_durable_admission() {
    let (kernel, request, store, invocations) =
        durable_admission_fixture("durable-nested-missing-session-root");
    // A parent session that was never opened models one closed or evicted between
    // the durable admission and the roots lookup.
    let parent_context = make_operation_context(
        &SessionId::new("sess-durable-nested-missing-root"),
        "req-parent-durable-missing-root",
        &request.agent_id,
    );
    let mut client = NoopNestedFlowClient;

    let response = kernel
        .evaluate_tool_call_with_nested_flow_client(&parent_context, &request, &mut client, None)
        .expect("missing session roots must fail closed as a deny, not propagate");

    assert_eq!(response.verdict, Verdict::Deny);
    assert!(
        response
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("unknown session")),
        "deny must come from the session roots lookup, got {:?}",
        response.reason
    );
    // The operation must not be left registered against a dispatch that never ran.
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::CompensatedBeforeDispatch
    );
    assert!(response.receipt.verify_integrity_embedded_key().unwrap());
    let metadata = response.receipt.metadata.as_ref().unwrap();
    assert_eq!(
        metadata
            .pointer("/chio_runtime/identity_disposition")
            .and_then(serde_json::Value::as_str),
        Some("terminal"),
    );
    let operation = store.operation();
    assert_eq!(
        metadata
            .pointer("/receipt_context/request_namespace_digest")
            .and_then(serde_json::Value::as_str),
        Some(operation.binding().request_namespace_digest().as_str()),
    );
    assert_eq!(invocations.load(Ordering::SeqCst), 0);
}
