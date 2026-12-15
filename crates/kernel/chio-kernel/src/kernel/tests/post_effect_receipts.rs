use super::*;

struct InvalidOutputHook(serde_json::Value);

impl crate::post_invocation::PostInvocationHook for InvalidOutputHook {
    fn name(&self) -> &str {
        "invalid-output-envelope"
    }

    fn inspect(
        &self,
        _context: &crate::post_invocation::PostInvocationContext<'_>,
        _response: &serde_json::Value,
    ) -> crate::post_invocation::PostInvocationVerdict {
        crate::post_invocation::PostInvocationVerdict::Redact(self.0.clone())
    }
}

fn fixture() -> (ChioKernel, ToolCallRequest, Arc<AtomicU64>) {
    let mut kernel = make_kernel(make_config());
    let invocations = Arc::new(AtomicU64::new(0));
    kernel.register_tool_server(Box::new(SideEffectServer::new(
        "receipt-test",
        vec!["read_file"],
        Arc::clone(&invocations),
    )));
    let agent = make_keypair();
    let scope = make_scope(vec![make_grant("receipt-test", "read_file")]);
    set_capability_trust_root_for_scope(&kernel, &scope);
    let capability = make_capability(
        &kernel,
        &agent,
        scope,
        300,
    );
    let request = make_request(
        "post-effect-receipt",
        &capability,
        "read_file",
        "receipt-test",
    );
    (kernel, request, invocations)
}

fn assert_failed_finalization_is_receipted(envelope: serde_json::Value) {
    let (mut kernel, request, invocations) = fixture();
    kernel.add_post_invocation_hook(Box::new(InvalidOutputHook(envelope)));
    let result = kernel.evaluate_tool_call_blocking(&request);
    assert_eq!(invocations.load(Ordering::SeqCst), 1, "tool must execute");
    let receipts = kernel.receipt_log();
    assert_eq!(
        receipts.len(),
        1,
        "an executed call must retain exactly one terminal receipt: {result:?}"
    );
    let receipt = receipts.get(0).expect("terminal receipt");
    assert!(
        !receipt.is_allowed(),
        "failed finalization cannot allow delivery"
    );
    let response = result.expect("a healthy store must return the signed fault response");
    assert_eq!(response.verdict, Verdict::Deny);
    assert_eq!(response.output, None);
    assert_eq!(response.receipt.id, receipt.id);
    assert_eq!(
        response.receipt.metadata.as_ref().and_then(|value| {
            value
                .pointer("/chio_runtime/identity_disposition")
                .and_then(serde_json::Value::as_str)
        }),
        Some("terminal")
    );
}

#[test]
fn malformed_post_invocation_envelope_has_one_terminal_receipt() {
    assert_failed_finalization_is_receipted(serde_json::Value::Null);
}

#[test]
fn missing_redacted_stream_chunks_has_one_terminal_receipt() {
    assert_failed_finalization_is_receipted(serde_json::json!({
        "kind": "stream", "stream": {"complete": true}
    }));
}

#[test]
fn unsupported_redacted_output_kind_has_one_terminal_receipt() {
    assert_failed_finalization_is_receipted(serde_json::json!({"kind": "unsupported"}));
}

#[test]
fn successful_call_has_one_allow_receipt() {
    let (kernel, request, invocations) = fixture();
    let response = kernel
        .evaluate_tool_call_blocking(&request)
        .expect("valid call");
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    assert_eq!(response.verdict, Verdict::Allow);
    let receipts = kernel.receipt_log();
    assert_eq!(receipts.len(), 1);
    assert_eq!(
        receipts.get(0).expect("allow receipt").id,
        response.receipt.id
    );
}

#[test]
fn equal_request_ids_in_distinct_tenants_keep_separate_terminal_bindings() {
    let (kernel, request, invocations) = fixture();
    let agent = make_keypair();
    let scope = make_scope(vec![make_grant("receipt-test", "read_file")]);
    set_capability_trust_root_for_scope(&kernel, &scope);
    let capability = make_capability(
        &kernel,
        &agent,
        scope,
        300,
    );
    let request = make_request("post-effect-receipt", &cap, "read_file", "receipt-test");
    let now = kernel.read_authority_time()?.as_secs();
    let verified =
        kernel.verify_capability_full_pre_admit(&snapshot, &request.capability, None, now)?;
    assert_eq!(verified.subject(), agent_kp.public_key().id());
    let authority = crate::kernel::responses::ResponseAuthority::authenticated(
        &snapshot,
        crate::kernel::receipt_identity::ReceiptTenant::LocalSystem,
        &verified,
    );
    let prepared = kernel.prepare_allow_response_with_metadata_and_payee_binding(
        authority,
        &request,
        ToolCallOutput::Value(serde_json::json!({"prepared": true})),
        now,
        Some(0),
        None,
        None,
        crate::kernel::responses::AllowResponseNonce::Suppressed,
    )?;
    assert!(kernel.receipt_log().is_empty());
    let response = kernel.publish_prepared_response(authority, &request, prepared)?;
    assert_eq!(kernel.receipt_log().len(), 1);
    assert!(response.receipt.is_allowed());
    assert!(response
        .receipt
        .verify_signature_for_subject(receipt_key, &agent_kp.public_key().id())?);
    Ok(())
}

#[test]
fn a_nonce_delivery_error_keeps_its_stage_and_original_receipt() {
    let (mut kernel, request, invocations) = fixture();
    let config = ExecutionNonceConfig {
        nonce_ttl_secs: 0,
        nonce_store_capacity: 16,
        require_nonce: false,
    };
    kernel.set_execution_nonce_store(
        config.clone(),
        Box::new(InMemoryExecutionNonceStore::from_config(&config)),
    );
    let error = kernel
        .evaluate_tool_call_blocking(&request)
        .expect_err("invalid nonce expiry must withhold post-commit delivery");
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    let receipts = kernel.receipt_log();
    assert_eq!(receipts.len(), 1, "delivery cannot add a second terminal");
    let original = receipts.get(0).unwrap();
    assert!(original.is_allowed());
    assert!(
        matches!(error, KernelError::DeliveryFailedAfterReceipt {
            receipt_id, step: ReceiptDeliveryStep::ExecutionNonce, ..
        } if receipt_id == original.id),
        "nonce failure must retain the acknowledged receipt and exact stage"
    );
}

struct PanicAfterCommitStore {
    receipts: Arc<Mutex<Vec<ChioReceipt>>>,
    receipt_key: PublicKey,
    panic_first: AtomicBool,
    recovery_ready: Arc<AtomicBool>,
}

impl ReceiptStore for PanicAfterCommitStore {
    fn opening_status(
        &self,
        _receipt_id: &str,
    ) -> Result<crate::receipt_store::OpeningStatus, crate::receipt_store::ReceiptStoreError> {
        Ok(crate::receipt_store::OpeningStatus::Unknown)
    }
    fn read_openings(
        &self,
        _receipt_id: &str,
        _scope: &crate::receipt_store::OpeningReadScope,
    ) -> Result<crate::receipt_store::OpeningState, crate::receipt_store::ReceiptStoreError> {
        Ok(crate::receipt_store::OpeningState::Unknown)
    }
    fn erase_openings(
        &self,
        _receipt_id: &str,
        _erased_at: u64,
    ) -> Result<(), crate::receipt_store::ReceiptStoreError> {
        Err(crate::receipt_store::ReceiptStoreError::Unsupported(
            "test double holds no receipt openings".to_string(),
        ))
    }
    fn append_chio_receipt(&self, receipt: &ChioReceipt) -> Result<(), ReceiptStoreError> {
        self.receipts.lock().unwrap().push(receipt.clone());
        if self.panic_first.swap(false, Ordering::SeqCst) {
            panic!("store panicked after its authoritative commit");
        }
        Ok(())
    }

    fn append_child_receipt(&self, _: &ChildRequestReceipt) -> Result<(), ReceiptStoreError> {
        unreachable!("this fixture has no children")
    }

    fn flush_receipt_writes(&self) -> Result<crate::ReceiptFlushReport, ReceiptStoreError> {
        if self.recovery_ready.load(Ordering::SeqCst) {
            Ok(crate::ReceiptFlushReport::default())
        } else {
            Err(ReceiptStoreError::Unsupported(
                "readback is deliberately unavailable".into(),
            ))
        }
    }

    fn load_retained_chio_receipt(
        &self,
        id: &str,
    ) -> Result<Option<ChioReceipt>, ReceiptStoreError> {
        Ok(self
            .receipts
            .lock()
            .unwrap()
            .iter()
            .find(|receipt| receipt.id == id)
            .cloned())
    }

    fn load_retained_chio_receipt_commitment(
        &self,
        id: &str,
    ) -> Result<Option<crate::RetainedReceiptCommitment>, ReceiptStoreError> {
        self.load_retained_chio_receipt(id)?
            .map(|receipt| {
                let canonical = chio_core::canonical::canonical_json_bytes(&receipt)
                    .map_err(|error| ReceiptStoreError::Conflict(error.to_string()))?;
                Ok(crate::RetainedReceiptCommitment {
                    entry_seq: 1,
                    receipt_id: receipt.id,
                    receipt_sha256: chio_core::crypto::sha256_hex(&canonical),
                    kernel_key: self.receipt_key.clone(),
                })
            })
            .transpose()
    }
}

#[test]
fn a_store_panic_after_commit_retains_identity_without_poisoning_publication() {
    let (mut kernel, request, invocations) = fixture();
    let receipts = Arc::new(Mutex::new(Vec::new()));
    let recovery_ready = Arc::new(AtomicBool::new(false));
    kernel
        .set_receipt_store(Box::new(PanicAfterCommitStore {
            receipts: Arc::clone(&receipts),
            receipt_key: kernel_receipt_key(&kernel),
            panic_first: AtomicBool::new(true),
            recovery_ready: Arc::clone(&recovery_ready),
        }))
        .unwrap();
    let first = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        kernel.evaluate_tool_call_blocking(&request)
    }));
    assert!(
        first.is_ok(),
        "an entered append panic must return retained evidence"
    );
    let original_id = receipts.lock().unwrap().first().unwrap().id.clone();
    let first = first
        .unwrap()
        .expect_err("store panic must retain its receipt identity");
    let KernelError::ReceiptAppendOutcomeUnknown { receipt_id, source } = first else {
        panic!("expected an unresolved receipt append: {first:?}");
    };
    assert_eq!(receipt_id, original_id);
    assert!(matches!(
        *source,
        KernelError::Internal(reason) if reason == "receipt append panicked"
    ));
    let mut next = request.clone();
    next.request_id = "after-panicking-append".into();
    assert!(matches!(
        kernel.evaluate_tool_call_blocking(&next),
        Err(KernelError::PostEffectEvidencePending { buffered: 1 })
    ));
    assert_eq!(
        invocations.load(Ordering::SeqCst),
        1,
        "the unresolved original must close new dispatch"
    );
    recovery_ready.store(true, Ordering::SeqCst);
    for _ in 0..200 {
        if kernel
            .receipt_log()
            .iter()
            .any(|receipt| receipt.id == original_id)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        kernel
            .receipt_log()
            .iter()
            .any(|receipt| receipt.id == original_id),
        "authoritative original must recover after readback"
    );
    let count = receipts
        .lock()
        .unwrap()
        .iter()
        .filter(|receipt| {
            receipt
                .metadata
                .as_ref()
                .and_then(|metadata| metadata.pointer("/receipt_context/request_id"))
                .and_then(serde_json::Value::as_str)
                == Some(request.request_id.as_str())
        })
        .count();
    assert_eq!(
        count, 1,
        "a committed original must not acquire a competing fault terminal"
    );
}

struct PanickingRootsClient(Arc<AtomicU64>);

impl NestedFlowClient for PanickingRootsClient {
    fn list_roots(
        &mut self,
        _: &OperationContext,
        _: &OperationContext,
    ) -> Result<Vec<RootDefinition>, KernelError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        panic!("child client panicked after its observable action");
    }
    fn create_message(
        &mut self,
        _: &OperationContext,
        _: &OperationContext,
        _: &CreateMessageOperation,
    ) -> Result<CreateMessageResult, KernelError> {
        unreachable!("this fixture lists roots")
    }
    fn create_elicitation(
        &mut self,
        _: &OperationContext,
        _: &OperationContext,
        _: &CreateElicitationOperation,
    ) -> Result<CreateElicitationResult, KernelError> {
        unreachable!("this fixture lists roots")
    }
    fn notify_elicitation_completed(
        &mut self,
        _: &OperationContext,
        _: &str,
    ) -> Result<(), KernelError> {
        Ok(())
    }
    fn notify_resource_updated(
        &mut self,
        _: &OperationContext,
        _: &str,
    ) -> Result<(), KernelError> {
        Ok(())
    }
    fn notify_resources_list_changed(&mut self, _: &OperationContext) -> Result<(), KernelError> {
        Ok(())
    }
}

#[test]
fn a_panicking_child_client_retains_its_original_attempt() {
    exercise_child_client(None);
}

#[test]
fn a_child_rejects_an_unsigned_only_budget_before_entering_the_client() {
    // Enough for the worst escaped unsigned diagnostic and its bookkeeping,
    // too small once the signature is reserved.
    exercise_child_client(std::num::NonZeroUsize::new(12 * 1024));
}

fn exercise_child_client(limit: Option<std::num::NonZeroUsize>) {
    let mut kernel = make_kernel(make_config());
    if let Some(bytes) = limit {
        kernel
            .set_post_effect_evidence_budget(Arc::new(
                PostEffectEvidenceBudget::with_byte_limit(std::num::NonZeroUsize::MIN, bytes)
                    .unwrap(),
            ))
            .unwrap();
    }
    let agent = make_keypair();
    let session_id = kernel
        .open_session(agent.public_key().id().to_hex(), Vec::new())
        .unwrap();
    kernel.activate_session(&session_id).unwrap();
    kernel
        .set_session_peer_capabilities(
            &session_id,
            PeerCapabilities {
                authorization: None,
                supports_progress: false,
                supports_cancellation: false,
                supports_subscriptions: false,
                supports_chio_tool_streaming: false,
                supports_roots: true,
                roots_list_changed: false,
                supports_sampling: false,
                sampling_context: false,
                sampling_tools: false,
                supports_elicitation: false,
                elicitation_form: false,
                elicitation_url: false,
            },
        )
        .unwrap();
    let parent = make_operation_context(
        &session_id,
        "panicking-child-parent",
        &agent.public_key().id().to_hex(),
    );
    kernel
        .begin_session_request(&parent, OperationKind::ToolCall, true)
        .unwrap();
    kernel
        .mark_session_request_dispatch_started(Some(&session_id), parent.request_id.as_str())
        .unwrap();
    let actions = Arc::new(AtomicU64::new(0));
    let mut client = PanickingRootsClient(Arc::clone(&actions));
    let mut children = Vec::new();
    let mut slot = None;
    let observed = AtomicBool::new(false);
    {
        let snapshot = kernel.authority_snapshot();
        let mut bridge = SessionNestedFlowBridge {
            clock: kernel.authority_clock(),
            sessions: &kernel.sessions,
            child_receipts: &mut children,
            evidence_slot: &mut slot,
            kernel: &kernel,
            started_children: 0,
            max_child_receipts: 1,
            nested_interaction_observed: &observed,
            parent_context: &parent,
            allow_sampling: false,
            allow_sampling_tool_use: false,
            allow_elicitation: false,
            policy_hash: &kernel.config.policy_hash,
            snapshot: &snapshot,
            started_at_ms: kernel.read_authority_time().unwrap().get(),
            client: &mut client,
        };
        if limit.is_some() {
            assert!(matches!(
                bridge.list_roots(),
                Err(KernelError::PostEffectEvidenceCapacity)
            ));
            assert_eq!(bridge.started_children, 0);
            assert!(bridge.child_receipts.is_empty());
            assert!(bridge.evidence_slot.is_none());
            assert!(!observed.load(Ordering::SeqCst));
            assert_eq!(actions.load(Ordering::SeqCst), 0);
            return;
        }
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| bridge.list_roots()))
            .expect_err("child client must panic after its observable action");
        assert_eq!(
            panic.downcast_ref::<&str>().copied(),
            Some("child client panicked after its observable action")
        );
    }
    assert_eq!(actions.load(Ordering::SeqCst), 1);
    assert_eq!(
        children.len(),
        1,
        "an entered child call must retain its attempt across a client panic"
    );
    let crate::kernel::effect_obligation::recovery::PendingChildReceipt::Unsigned(body) =
        children.first().unwrap()
    else {
        panic!("unknown child outcome must await supervised signing");
    };
    let body = body.body();
    assert_eq!(body.parent_request_id, parent.request_id);
    assert_eq!(
        body.terminal_state,
        OperationTerminalState::Incomplete {
            reason: "child interaction ended before its outcome was recorded".into(),
        }
    );
    assert_eq!(
        body.metadata
            .as_ref()
            .and_then(|value| value.get("execution_outcome")),
        Some(&serde_json::json!("unknown"))
    );
}
