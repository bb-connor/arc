use super::*;
use crate::kernel::evaluation::EvaluationAuthority;
#[test]
fn governed_monetary_allow_receipt_contains_approval_metadata() {
    let mut kernel = make_kernel(make_monetary_config());
    let agent_kp = Keypair::generate();
    kernel.register_tool_server(Box::new(MonetaryCostServer::new("cost-srv", 75, "USD")));

    let grant = make_governed_monetary_grant("cost-srv", "compute", 100, 1000, "USD", 50);
    let cap = kernel
        .issue_capability(&agent_kp.public_key(), make_scope(vec![grant]), 3600)
        .unwrap();

    let request_id = "req-governed-allow";
    let mut intent = make_governed_intent(
        "intent-governed-allow",
        "cost-srv",
        "compute",
        "settle approved invoice",
        100,
        "USD",
    );
    let reviewer = bind_test_tool_approval(
        &mut kernel,
        &cap,
        &serde_json::json!({ "invoice_id": "inv-1001" }),
        request_id,
        &mut intent,
    );
    let approval_token =
        make_governed_approval_token(&reviewer, &agent_kp.public_key(), &intent, request_id);

    let response = kernel
        .evaluate_tool_call_blocking(&ToolCallRequest {
            request_id: request_id.to_string(),
            capability: cap,
            tool_name: "compute".to_string(),
            server_id: "cost-srv".to_string(),
            agent_id: agent_kp.public_key().id().to_hex(),
            arguments: serde_json::json!({ "invoice_id": "inv-1001" }),
            dpop_proof: None,
            execution_nonce: None,
            governed_intent: Some(intent.clone()),
            approval_token: Some(approval_token),
            approval_tokens: Vec::new(),
            threshold_approval_proposal: None,
            supplemental_authorization: None,
            model_metadata: None,
            federated_origin_kernel_id: None,
            declassification_grant: None,
        })
        .unwrap();

    assert_eq!(response.verdict, Verdict::Allow);
    let metadata = response
        .receipt
        .metadata
        .as_ref()
        .expect("allow receipt should carry metadata");
    let governed = metadata
        .get("governed_transaction")
        .expect("allow receipt should carry governed transaction metadata");
    assert_eq!(governed["intent_id"], intent.id);
    assert_eq!(governed["intent_hash"], intent.binding_hash().unwrap());
    assert_eq!(governed["purpose"], intent.purpose);
    assert_eq!(governed["approval"]["approved"], true);
    assert_eq!(
        governed["approval"]["approver_key"],
        reviewer.public_key().id().to_hex()
    );

    let financial = metadata
        .get("financial")
        .expect("allow receipt should carry financial metadata");
    assert_eq!(financial["cost_charged"].as_u64(), Some(75));
    assert_eq!(financial["budget_remaining"].as_u64(), Some(925));
}

#[test]
fn governed_monetary_allow_receipt_preserves_metered_billing_quote_context() {
    let mut kernel = make_kernel(make_monetary_config());
    let agent_kp = Keypair::generate();
    kernel.register_tool_server(Box::new(MonetaryCostServer::new("cost-srv", 75, "USD")));

    let grant = make_governed_monetary_grant("cost-srv", "compute", 100, 1000, "USD", 50);
    let cap = kernel
        .issue_capability(&agent_kp.public_key(), make_scope(vec![grant]), 3600)
        .unwrap();

    let request_id = "req-governed-metered-allow";
    let mut intent = make_governed_intent(
        "intent-governed-metered-allow",
        "cost-srv",
        "compute",
        "execute governed metered compute",
        100,
        "USD",
    );
    intent.metered_billing = Some(make_metered_billing_context(
        "quote-governed-1",
        "billing.chio",
        12,
        "USD",
    ));
    let reviewer = bind_test_tool_approval(
        &mut kernel,
        &cap,
        &serde_json::json!({ "invoice_id": "inv-1001" }),
        request_id,
        &mut intent,
    );
    let approval_token =
        make_governed_approval_token(&reviewer, &agent_kp.public_key(), &intent, request_id);

    let response = kernel
        .evaluate_tool_call_blocking(&ToolCallRequest {
            request_id: request_id.to_string(),
            capability: cap,
            tool_name: "compute".to_string(),
            server_id: "cost-srv".to_string(),
            agent_id: agent_kp.public_key().id().to_hex(),
            arguments: serde_json::json!({ "invoice_id": "inv-1001" }),
            dpop_proof: None,
            execution_nonce: None,
            governed_intent: Some(intent.clone()),
            approval_token: Some(approval_token),
            approval_tokens: Vec::new(),
            threshold_approval_proposal: None,
            supplemental_authorization: None,
            model_metadata: None,
            federated_origin_kernel_id: None,
            declassification_grant: None,
        })
        .unwrap();

    let governed = response
        .receipt
        .metadata
        .as_ref()
        .and_then(|metadata| metadata.get("governed_transaction"))
        .expect("allow receipt should carry governed transaction metadata");
    assert_eq!(
        governed["metered_billing"]["quote"]["quoteId"],
        serde_json::Value::String("quote-governed-1".to_string())
    );
    assert_eq!(
        governed["metered_billing"]["quote"]["provider"],
        serde_json::Value::String("billing.chio".to_string())
    );
    assert_eq!(
        governed["metered_billing"]["settlementMode"],
        serde_json::Value::String("allow_then_settle".to_string())
    );
    assert_eq!(
        governed["metered_billing"]["maxBilledUnits"].as_u64(),
        Some(16)
    );
    assert!(governed["metered_billing"]["usageEvidence"].is_null());
}

#[test]
fn governed_request_rejects_empty_metered_billing_provider() {
    let mut kernel = make_kernel(make_monetary_config());
    let agent_kp = Keypair::generate();
    kernel.register_tool_server(Box::new(MonetaryCostServer::new("cost-srv", 75, "USD")));

    let grant = make_governed_monetary_grant("cost-srv", "compute", 100, 1000, "USD", 50);
    let cap = kernel
        .issue_capability(&agent_kp.public_key(), make_scope(vec![grant]), 3600)
        .unwrap();

    let request_id = "req-governed-metered-invalid";
    let mut intent = make_governed_intent(
        "intent-governed-metered-invalid",
        "cost-srv",
        "compute",
        "execute governed metered compute",
        100,
        "USD",
    );
    intent.metered_billing = Some(make_metered_billing_context(
        "quote-governed-2",
        "",
        8,
        "USD",
    ));
    let reviewer = bind_test_tool_approval(
        &mut kernel,
        &cap,
        &serde_json::json!({ "invoice_id": "inv-1001" }),
        request_id,
        &mut intent,
    );
    let approval_token =
        make_governed_approval_token(&reviewer, &agent_kp.public_key(), &intent, request_id);

    let response = kernel
        .evaluate_tool_call_blocking(&ToolCallRequest {
            request_id: request_id.to_string(),
            capability: cap.clone(),
            tool_name: "compute".to_string(),
            server_id: "cost-srv".to_string(),
            agent_id: agent_kp.public_key().id().to_hex(),
            arguments: serde_json::json!({ "invoice_id": "inv-1001" }),
            dpop_proof: None,
            execution_nonce: None,
            governed_intent: Some(intent),
            approval_token: Some(approval_token),
            approval_tokens: Vec::new(),
            threshold_approval_proposal: None,
            supplemental_authorization: None,
            model_metadata: None,
            federated_origin_kernel_id: None,
            declassification_grant: None,
        })
        .unwrap();

    assert_eq!(response.verdict, Verdict::Deny);
    assert!(response
        .reason
        .as_deref()
        .is_some_and(|reason| reason.contains("metered billing provider must not be empty")));

    assert!(kernel.budget_store.get_usage(&cap.id, 0).unwrap().is_none());
}

#[test]
fn governed_monetary_allow_receipt_preserves_call_chain_context() {
    let mut kernel = make_kernel(make_monetary_config());
    let agent_kp = Keypair::generate();
    kernel.register_tool_server(Box::new(MonetaryCostServer::new("cost-srv", 75, "USD")));

    let grant = make_governed_monetary_grant("cost-srv", "compute", 100, 1000, "USD", 50);
    let cap = kernel
        .issue_capability(&agent_kp.public_key(), make_scope(vec![grant]), 3600)
        .unwrap();

    let request_id = "req-governed-call-chain-allow";
    let mut intent = make_governed_intent(
        "intent-governed-call-chain-allow",
        "cost-srv",
        "compute",
        "execute delegated governed compute",
        100,
        "USD",
    );
    intent.call_chain = Some(make_governed_call_chain_context(
        "chain-ops-1",
        "req-parent-1",
    ));
    let reviewer = bind_test_tool_approval(
        &mut kernel,
        &cap,
        &serde_json::json!({ "invoice_id": "inv-1001" }),
        request_id,
        &mut intent,
    );
    let approval_token =
        make_governed_approval_token(&reviewer, &agent_kp.public_key(), &intent, request_id);

    let response = kernel
        .evaluate_tool_call_blocking(&ToolCallRequest {
            request_id: request_id.to_string(),
            capability: cap,
            tool_name: "compute".to_string(),
            server_id: "cost-srv".to_string(),
            agent_id: agent_kp.public_key().id().to_hex(),
            arguments: serde_json::json!({ "invoice_id": "inv-1001" }),
            dpop_proof: None,
            execution_nonce: None,
            governed_intent: Some(intent.clone()),
            approval_token: Some(approval_token),
            approval_tokens: Vec::new(),
            threshold_approval_proposal: None,
            supplemental_authorization: None,
            model_metadata: None,
            federated_origin_kernel_id: None,
            declassification_grant: None,
        })
        .unwrap();

    let governed = response
        .receipt
        .metadata
        .as_ref()
        .and_then(|metadata| metadata.get("governed_transaction"))
        .expect("allow receipt should carry governed transaction metadata");
    assert_eq!(
        governed["call_chain"]["chainId"],
        serde_json::Value::String("chain-ops-1".to_string())
    );
    assert_eq!(
        governed["call_chain"]["parentRequestId"],
        serde_json::Value::String("req-parent-1".to_string())
    );
    assert_eq!(
        governed["intent_hash"],
        serde_json::Value::String(intent.binding_hash().unwrap())
    );
}

#[test]
fn governed_call_chain_receipt_observes_local_parent_receipt_linkage() {
    let mut kernel = make_kernel(make_config());
    let agent_kp = make_keypair();
    kernel.register_tool_server(Box::new(EchoServer::new("srv-echo", vec!["delegate"])));

    let capability = make_capability(
        &kernel,
        &agent_kp,
        make_scope(vec![make_grant("srv-echo", "delegate")]),
        300,
    );
    let prior_response = kernel
        .evaluate_tool_call_blocking(&make_request_with_arguments(
            "req-local-parent-receipt",
            &capability,
            "delegate",
            "srv-echo",
            serde_json::json!({ "stage": "parent" }),
        ))
        .unwrap();

    let request_id = "req-governed-local-parent-receipt";
    let intent = GovernedTransactionIntent {
        id: "intent-local-parent-receipt".to_string(),
        server_id: "srv-echo".to_string(),
        tool_name: "delegate".to_string(),
        purpose: "continue delegated workflow".to_string(),
        max_amount: None,
        commerce: None,
        metered_billing: None,
        runtime_attestation: None,
        call_chain: Some(
            chio_core::capability::governance::GovernedCallChainContext {
                chain_id: "chain-local-parent-receipt".to_string(),
                parent_request_id: "req-upstream-local".to_string(),
                parent_receipt_id: Some(prior_response.receipt.id.clone()),
                origin_subject: "origin-subject".to_string(),
                delegator_subject: "delegator-subject".to_string(),
            },
        ),
        autonomy: None,
        context: None,
        body: Default::default(),
    };

    let response = kernel
        .evaluate_tool_call_blocking(&ToolCallRequest {
            request_id: request_id.to_string(),
            capability,
            tool_name: "delegate".to_string(),
            server_id: "srv-echo".to_string(),
            agent_id: agent_kp.public_key().id().to_hex(),
            arguments: serde_json::json!({ "stage": "child" }),
            dpop_proof: None,
            execution_nonce: None,
            governed_intent: Some(intent),
            approval_token: None,
            approval_tokens: Vec::new(),
            threshold_approval_proposal: None,
            supplemental_authorization: None,
            model_metadata: None,
            federated_origin_kernel_id: None,
            declassification_grant: None,
        })
        .unwrap();

    let governed = response
        .receipt
        .metadata
        .as_ref()
        .and_then(|metadata| metadata.get("governed_transaction"))
        .expect("allow receipt should carry governed transaction metadata");
    assert_eq!(governed["call_chain"]["evidenceClass"], "observed");
    assert_eq!(
        governed["call_chain"]["evidenceSources"],
        serde_json::json!(["local_parent_receipt_linkage"])
    );
}

#[test]
fn governed_call_chain_receipt_observes_capability_lineage_subjects() {
    let path = unique_receipt_db_path("chio-kernel-call-chain-capability-lineage");
    let seed_store = SqliteReceiptStore::open(&path).unwrap();
    let mut kernel = make_kernel(make_config());
    let root_kp = make_keypair();
    let child_kp = make_keypair();
    kernel.register_tool_server(Box::new(EchoServer::new("srv-echo", vec!["delegate"])));

    let mut root_grant = make_grant("srv-echo", "delegate");
    root_grant.operations.push(Operation::Delegate);
    let root_scope = make_scope(vec![root_grant.clone()]);
    let root_capability = make_capability(&kernel, &root_kp, root_scope.clone(), 300);
    seed_store
        .record_capability_snapshot(&root_capability, None)
        .unwrap();
    drop(seed_store);
    let store = SqliteReceiptStore::open(&path).unwrap();
    store.pin_receipt_key(kernel_receipt_key(&kernel)).unwrap();
    kernel.set_receipt_store(Box::new(store)).unwrap();
    set_capability_trust_root_for_scope(&kernel, &root_scope);
    kernel
        .register_budget_parent(root_capability.id.clone(), 10_000)
        .unwrap();

    let child_scope = make_scope(vec![make_grant("srv-echo", "delegate")]);
    let snapshot = kernel.authority_snapshot();
    let delegator = chio_core_types::crypto::RoleSigner::new(
        chio_core_types::crypto::AuthorityRole::Subject,
        Arc::new(root_kp.clone()),
    );
    let delegated_capability = make_chain_bound_capability(
        &snapshot,
        "cap-governed-child",
        &root_capability,
        &delegator,
        &child_kp.public_key(),
        child_scope,
        None,
    )
    .expect("delegate from the signed parent and independently installed scope");

    let request_id = "req-governed-capability-lineage";
    let root_subject = root_kp.public_key().id().to_hex();
    let response = kernel
        .evaluate_tool_call_blocking(&ToolCallRequest {
            request_id: request_id.to_string(),
            capability: delegated_capability,
            tool_name: "delegate".to_string(),
            server_id: "srv-echo".to_string(),
            agent_id: child_kp.public_key().id().to_hex(),
            arguments: serde_json::json!({ "stage": "delegated" }),
            dpop_proof: None,
            execution_nonce: None,
            governed_intent: Some(GovernedTransactionIntent {
                id: "intent-capability-lineage".to_string(),
                server_id: "srv-echo".to_string(),
                tool_name: "delegate".to_string(),
                purpose: "continue delegated workflow".to_string(),
                max_amount: None,
                commerce: None,
                metered_billing: None,
                runtime_attestation: None,
                call_chain: Some(
                    chio_core::capability::governance::GovernedCallChainContext {
                        chain_id: "chain-capability-lineage".to_string(),
                        parent_request_id: "req-upstream-capability".to_string(),
                        parent_receipt_id: None,
                        origin_subject: root_subject.clone(),
                        delegator_subject: root_subject,
                    },
                ),
                autonomy: None,
                context: None,
                body: Default::default(),
            }),
            approval_token: None,
            approval_tokens: Vec::new(),
            threshold_approval_proposal: None,
            supplemental_authorization: None,
            model_metadata: None,
            federated_origin_kernel_id: None,
            declassification_grant: None,
        })
        .unwrap();

    let governed = response
        .receipt
        .metadata
        .as_ref()
        .and_then(|metadata| metadata.get("governed_transaction"))
        .expect("allow receipt should carry governed transaction metadata");
    assert_eq!(governed["call_chain"]["evidenceClass"], "observed");
    assert_eq!(
        governed["call_chain"]["evidenceSources"],
        serde_json::json!(["capability_delegator_subject", "capability_origin_subject"])
    );

    let _ = std::fs::remove_file(path);
}

const RETIRED_REASON: &str = "retired governed call_chain proof is not accepted";

fn assert_retired_at_both_boundaries(
    kernel: &ChioKernel,
    request: &ToolCallRequest,
    parent_context: Option<&chio_core::session::OperationContext>,
) {
    let snapshot = kernel.authority_snapshot();
    let cap = &request.capability;
    let grant = cap.scope.grants.first().expect("matching grant");
    assert!(matches!(
        kernel.validate_governed_transaction_pure(
            request,
            cap,
            grant,
            GovernedValidationContext {
                snapshot: &snapshot,
                parent_context,
                now: current_unix_timestamp(),
            },
        ),
        Err(KernelError::GovernedTransactionDenied(reason)) if reason == RETIRED_REASON
    ));
    assert!(matches!(
        kernel.governed_call_chain_receipt_evidence(request, cap, parent_context),
        Err(KernelError::GovernedTransactionDenied(reason)) if reason == RETIRED_REASON
    ));
}

fn assert_retired_denial(response: &crate::ToolCallResponse) {
    let expected = format!("governed transaction denied: {RETIRED_REASON}");
    assert_eq!(response.verdict, Verdict::Deny);
    assert_eq!(
        response.denial_code,
        Some(crate::ClientDenialCode::GovernedTransactionDenied)
    );
    assert_eq!(response.reason.as_deref(), Some(expected.as_str()));
    assert!(
        matches!(response.receipt.decision.as_ref(), Some(Decision::Deny { reason, .. }) if reason == &expected)
    );
    assert!(response.output.is_none());
    assert!(response.execution_nonce.is_none());
    if let Some(chain) = response
        .receipt
        .metadata
        .as_ref()
        .and_then(|m| m.pointer("/governed_transaction/call_chain"))
    {
        for retired in ["upstreamProof", "continuationTokenId", "sessionAnchorId"] {
            assert!(chain.get(retired).is_none());
        }
        assert_ne!(chain["evidenceClass"], "verified");
    }
}

#[test]
fn retired_upstream_proof_cannot_downgrade_to_observed_delegation() {
    let path = unique_receipt_db_path("chio-kernel-call-chain-upstream-proof");
    let seed_store = SqliteReceiptStore::open(&path).unwrap();
    let mut kernel = make_kernel(make_config());
    let root_kp = make_keypair();
    let child_kp = make_keypair();
    let calls = std::sync::Arc::new(AtomicU64::new(0));
    kernel.register_tool_server(Box::new(SideEffectServer::new(
        "srv-echo",
        vec!["delegate"],
        calls.clone(),
    )));

    let mut root_grant = make_grant("srv-echo", "delegate");
    root_grant.operations.push(Operation::Delegate);
    let root_scope = make_scope(vec![root_grant]);
    let root_capability = make_capability(&kernel, &root_kp, root_scope.clone(), 300);
    seed_store
        .record_capability_snapshot(&root_capability, None)
        .unwrap();
    drop(seed_store);
    let store = SqliteReceiptStore::open(&path).unwrap();
    store.pin_receipt_key(kernel_receipt_key(&kernel)).unwrap();
    kernel.set_receipt_store(Box::new(store)).unwrap();
    set_capability_trust_root_for_scope(&kernel, &root_scope);
    kernel
        .register_budget_parent(root_capability.id.clone(), 10_000)
        .unwrap();

    let child_scope = make_scope(vec![make_grant("srv-echo", "delegate")]);
    let snapshot = kernel.authority_snapshot();
    let delegator = chio_core_types::crypto::RoleSigner::new(
        chio_core_types::crypto::AuthorityRole::Subject,
        Arc::new(root_kp.clone()),
    );
    let delegated_capability = make_chain_bound_capability(
        &snapshot,
        "cap-governed-upstream-proof",
        &root_capability,
        &delegator,
        &child_kp.public_key(),
        child_scope,
        None,
    )
    .expect("delegate from the signed parent and independently installed scope");

    let root_subject = root_kp.public_key().id().to_hex();
    let call_chain = GovernedCallChainContext {
        chain_id: "chain-upstream-proof".to_string(),
        parent_request_id: "req-upstream-proof-parent".to_string(),
        parent_receipt_id: Some("rc-upstream-proof-parent".to_string()),
        origin_subject: root_subject.clone(),
        delegator_subject: root_subject,
    };
    let intent = GovernedTransactionIntent {
        id: "intent-upstream-proof".to_string(),
        server_id: "srv-echo".to_string(),
        tool_name: "delegate".to_string(),
        purpose: "continue delegated workflow with signed upstream provenance".to_string(),
        max_amount: None,
        commerce: None,
        metered_billing: None,
        runtime_attestation: None,
        call_chain: Some(call_chain.clone()),
        autonomy: None,
        context: Some(serde_json::json!({ "workflow": "delegated-proof" })),
        body: Default::default(),
    };

    // Reproduce the old wire shape with an unrelated signature from the issued
    // capability. No retired signing or verification API is needed for refusal.
    let now = current_unix_timestamp();
    let legacy = serde_json::json!({
        "signer": root_kp.public_key(),
        "subject": child_kp.public_key(),
        "chainId": call_chain.chain_id,
        "parentRequestId": call_chain.parent_request_id,
        "parentReceiptId": call_chain.parent_receipt_id,
        "originSubject": call_chain.origin_subject,
        "delegatorSubject": call_chain.delegator_subject,
        "issuedAt": now,
        "expiresAt": now + 300,
        "signature": delegated_capability.signature,
    });
    let mut wrong_subject = legacy.clone();
    wrong_subject["subject"] = serde_json::json!(make_keypair().public_key());
    let mut untrusted = legacy.clone();
    untrusted["signer"] = serde_json::json!(make_keypair().public_key());
    let mut unsigned = legacy.clone();
    unsigned
        .as_object_mut()
        .unwrap()
        .remove("signature")
        .unwrap();
    for (index, presented) in [legacy, wrong_subject, untrusted, unsigned]
        .into_iter()
        .enumerate()
    {
        let mut request = make_request_with_arguments(
            &format!("req-proof-{index}"),
            &delegated_capability,
            "delegate",
            "srv-echo",
            serde_json::json!({"stage":"delegated"}),
        );
        let mut candidate = intent.clone();
        candidate.context.as_mut().unwrap()["callChainUpstreamProof"] = presented;
        request.governed_intent = Some(candidate);
        assert_retired_at_both_boundaries(&kernel, &request, None);
        let response = kernel.evaluate_tool_call_blocking(&request).unwrap();
        assert_retired_denial(&response);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
    let _ = std::fs::remove_file(path);
}

#[test]
fn governed_call_chain_receipt_follows_asserted_observed_execution_order() {
    let mut asserted_kernel = make_kernel(make_config());
    let asserted_agent_kp = make_keypair();
    asserted_kernel.register_tool_server(Box::new(EchoServer::new("srv-echo", vec!["delegate"])));
    let asserted_capability = make_capability(
        &asserted_kernel,
        &asserted_agent_kp,
        make_scope(vec![make_grant("srv-echo", "delegate")]),
        300,
    );
    let asserted_response = asserted_kernel
        .evaluate_tool_call_blocking(&ToolCallRequest {
            request_id: "req-governed-asserted-order".to_string(),
            capability: asserted_capability,
            tool_name: "delegate".to_string(),
            server_id: "srv-echo".to_string(),
            agent_id: asserted_agent_kp.public_key().id().to_hex(),
            arguments: serde_json::json!({ "stage": "asserted" }),
            dpop_proof: None,
            execution_nonce: None,
            governed_intent: Some(GovernedTransactionIntent {
                id: "intent-asserted-order".to_string(),
                server_id: "srv-echo".to_string(),
                tool_name: "delegate".to_string(),
                purpose: "preserve caller-supplied delegated context".to_string(),
                max_amount: None,
                commerce: None,
                metered_billing: None,
                runtime_attestation: None,
                call_chain: Some(make_governed_call_chain_context(
                    "chain-asserted-order",
                    "req-upstream-asserted-order",
                )),
                autonomy: None,
                context: None,
                body: Default::default(),
            }),
            approval_token: None,
            approval_tokens: Vec::new(),
            threshold_approval_proposal: None,
            supplemental_authorization: None,
            model_metadata: None,
            federated_origin_kernel_id: None,
            declassification_grant: None,
        })
        .unwrap();
    assert_eq!(asserted_response.verdict, Verdict::Allow);
    let asserted_governed = asserted_response
        .receipt
        .metadata
        .as_ref()
        .and_then(|metadata| metadata.get("governed_transaction"))
        .expect("asserted receipt should carry governed transaction metadata");
    assert_eq!(asserted_governed["call_chain"]["evidenceClass"], "asserted");
    assert!(asserted_governed["call_chain"]["evidenceSources"].is_null());
    for retired in ["upstreamProof", "continuationTokenId", "sessionAnchorId"] {
        assert!(asserted_governed["call_chain"].get(retired).is_none());
    }

    let mut observed_kernel = make_kernel(make_config());
    let observed_agent_kp = make_keypair();
    observed_kernel.register_tool_server(Box::new(EchoServer::new("srv-echo", vec!["delegate"])));
    let observed_capability = make_capability(
        &observed_kernel,
        &observed_agent_kp,
        make_scope(vec![make_grant("srv-echo", "delegate")]),
        300,
    );
    let parent_response = observed_kernel
        .evaluate_tool_call_blocking(&make_request_with_arguments(
            "req-observed-parent-order",
            &observed_capability,
            "delegate",
            "srv-echo",
            serde_json::json!({ "stage": "parent" }),
        ))
        .unwrap();
    let observed_response = observed_kernel
        .evaluate_tool_call_blocking(&ToolCallRequest {
            request_id: "req-governed-observed-order".to_string(),
            capability: observed_capability,
            tool_name: "delegate".to_string(),
            server_id: "srv-echo".to_string(),
            agent_id: observed_agent_kp.public_key().id().to_hex(),
            arguments: serde_json::json!({ "stage": "observed" }),
            dpop_proof: None,
            execution_nonce: None,
            governed_intent: Some(GovernedTransactionIntent {
                id: "intent-observed-order".to_string(),
                server_id: "srv-echo".to_string(),
                tool_name: "delegate".to_string(),
                purpose: "upgrade local delegated context from receipt linkage".to_string(),
                max_amount: None,
                commerce: None,
                metered_billing: None,
                runtime_attestation: None,
                call_chain: Some(GovernedCallChainContext {
                    chain_id: "chain-observed-order".to_string(),
                    parent_request_id: "req-upstream-observed-order".to_string(),
                    parent_receipt_id: Some(parent_response.receipt.id.clone()),
                    origin_subject: "subject-origin".to_string(),
                    delegator_subject: "subject-delegator".to_string(),
                }),
                autonomy: None,
                context: None,
                body: Default::default(),
            }),
            approval_token: None,
            approval_tokens: Vec::new(),
            threshold_approval_proposal: None,
            supplemental_authorization: None,
            model_metadata: None,
            federated_origin_kernel_id: None,
            declassification_grant: None,
        })
        .unwrap();
    assert_eq!(observed_response.verdict, Verdict::Allow);
    let observed_governed = observed_response
        .receipt
        .metadata
        .as_ref()
        .and_then(|metadata| metadata.get("governed_transaction"))
        .expect("observed receipt should carry governed transaction metadata");
    assert_eq!(observed_governed["call_chain"]["evidenceClass"], "observed");
    assert_eq!(
        observed_governed["call_chain"]["evidenceSources"],
        serde_json::json!(["local_parent_receipt_linkage"])
    );
    for retired in ["upstreamProof", "continuationTokenId", "sessionAnchorId"] {
        assert!(observed_governed["call_chain"].get(retired).is_none());
    }
}

#[test]
fn governed_request_rejects_call_chain_delegator_subject_that_conflicts_with_capability_lineage() {
    let path = unique_receipt_db_path("chio-kernel-call-chain-delegator-mismatch");
    let seed_store = SqliteReceiptStore::open(&path).unwrap();
    let mut kernel = make_kernel(make_config());
    let root_kp = make_keypair();
    let child_kp = make_keypair();
    kernel.register_tool_server(Box::new(EchoServer::new("srv-echo", vec!["delegate"])));

    let mut root_grant = make_grant("srv-echo", "delegate");
    root_grant.operations.push(Operation::Delegate);
    let root_scope = make_scope(vec![root_grant]);
    let root_capability = make_capability(&kernel, &root_kp, root_scope.clone(), 300);
    seed_store
        .record_capability_snapshot(&root_capability, None)
        .unwrap();
    drop(seed_store);
    let store = SqliteReceiptStore::open(&path).unwrap();
    store.pin_receipt_key(kernel_receipt_key(&kernel)).unwrap();
    kernel.set_receipt_store(Box::new(store)).unwrap();

    set_capability_trust_root_for_scope(&kernel, &root_scope);
    kernel
        .register_budget_parent(root_capability.id.clone(), 10_000)
        .unwrap();
    let child_scope = make_scope(vec![make_grant("srv-echo", "delegate")]);
    let snapshot = kernel.authority_snapshot();
    let delegator = chio_core_types::crypto::RoleSigner::new(
        chio_core_types::crypto::AuthorityRole::Subject,
        Arc::new(root_kp.clone()),
    );
    let delegated_capability = make_chain_bound_capability(
        &snapshot,
        "cap-governed-child-mismatch",
        &root_capability,
        &delegator,
        &child_kp.public_key(),
        child_scope,
        None,
    )
    .expect("delegate from the signed parent and independently installed scope");

    let response = kernel
        .evaluate_tool_call_blocking(&ToolCallRequest {
            request_id: "req-governed-capability-lineage-deny".to_string(),
            capability: delegated_capability,
            tool_name: "delegate".to_string(),
            server_id: "srv-echo".to_string(),
            agent_id: child_kp.public_key().id().to_hex(),
            arguments: serde_json::json!({ "stage": "delegated" }),
            dpop_proof: None,
            execution_nonce: None,
            governed_intent: Some(GovernedTransactionIntent {
                id: "intent-capability-lineage-deny".to_string(),
                server_id: "srv-echo".to_string(),
                tool_name: "delegate".to_string(),
                purpose: "continue delegated workflow".to_string(),
                max_amount: None,
                commerce: None,
                metered_billing: None,
                runtime_attestation: None,
                call_chain: Some(
                    chio_core::capability::governance::GovernedCallChainContext {
                        chain_id: "chain-capability-lineage-deny".to_string(),
                        parent_request_id: "req-upstream-capability-deny".to_string(),
                        parent_receipt_id: None,
                        origin_subject: root_kp.public_key().id().to_hex(),
                        delegator_subject: "subject-wrong".to_string(),
                    },
                ),
                autonomy: None,
                context: None,
                body: Default::default(),
            }),
            approval_token: None,
            approval_tokens: Vec::new(),
            threshold_approval_proposal: None,
            supplemental_authorization: None,
            model_metadata: None,
            federated_origin_kernel_id: None,
            declassification_grant: None,
        })
        .unwrap();

    assert_eq!(response.verdict, Verdict::Deny);
    assert!(response.reason.as_deref().is_some_and(|reason| {
        reason.contains("call_chain.delegator_subject")
            && reason.contains("validated capability delegation source")
    }));

    let _ = std::fs::remove_file(path);
}

#[test]
fn governed_call_chain_receipt_observes_session_parent_request_lineage() {
    let mut kernel = make_kernel(make_config());
    let agent_kp = make_keypair();
    kernel.register_tool_server(Box::new(EchoServer::new("srv-echo", vec!["delegate"])));

    let capability = make_capability(
        &kernel,
        &agent_kp,
        make_scope(vec![make_grant("srv-echo", "delegate")]),
        300,
    );
    let session_id = kernel
        .open_session(
            agent_kp.public_key().id().to_hex(),
            vec![capability.clone()],
        )
        .unwrap();
    kernel.activate_session(&session_id).unwrap();

    let parent_context = make_operation_context(
        &session_id,
        "req-parent-session-lineage",
        &agent_kp.public_key().id().to_hex(),
    );
    kernel
        .begin_session_request(&parent_context, OperationKind::ToolCall, true)
        .unwrap();

    let mut client = MockNestedFlowClient {
        roots: Vec::new(),
        sampled_message: CreateMessageResult {
            role: "assistant".to_string(),
            content: serde_json::json!({ "type": "text", "text": "unused" }),
            model: "unused".to_string(),
            stop_reason: None,
        },
        elicited_content: make_elicited_content(),
        cancel_parent_on_create_message: false,
        cancel_child_on_create_message: false,
        completed_elicitation_ids: Vec::new(),
        resource_updates: Vec::new(),
        resources_list_changed_count: 0,
    };
    let response = kernel
        .evaluate_tool_call_with_nested_flow_client(
            EvaluationAuthority::local(&kernel.authority_snapshot()),
            &parent_context,
            &ToolCallRequest {
                request_id: "req-child-session-lineage".to_string(),
                capability,
                tool_name: "delegate".to_string(),
                server_id: "srv-echo".to_string(),
                agent_id: agent_kp.public_key().id().to_hex(),
                arguments: serde_json::json!({ "stage": "child" }),
                dpop_proof: None,
                execution_nonce: None,
                governed_intent: Some(GovernedTransactionIntent {
                    id: "intent-session-lineage".to_string(),
                    server_id: "srv-echo".to_string(),
                    tool_name: "delegate".to_string(),
                    purpose: "continue nested delegated workflow".to_string(),
                    max_amount: None,
                    commerce: None,
                    metered_billing: None,
                    runtime_attestation: None,
                    call_chain: Some(
                        chio_core::capability::governance::GovernedCallChainContext {
                            chain_id: "chain-session-lineage".to_string(),
                            parent_request_id: parent_context.request_id.to_string(),
                            parent_receipt_id: None,
                            origin_subject: "origin-subject".to_string(),
                            delegator_subject: "delegator-subject".to_string(),
                        },
                    ),
                    autonomy: None,
                    context: None,
                    body: Default::default(),
                }),
                approval_token: None,
                approval_tokens: Vec::new(),
                threshold_approval_proposal: None,
                supplemental_authorization: None,
                model_metadata: None,
                federated_origin_kernel_id: None,
                declassification_grant: None,
            },
            &mut client,
            None,
        )
        .unwrap();

    let governed = response
        .receipt
        .metadata
        .as_ref()
        .and_then(|metadata| metadata.get("governed_transaction"))
        .expect("allow receipt should carry governed transaction metadata");
    assert_eq!(governed["call_chain"]["evidenceClass"], "observed");
    assert_eq!(
        governed["call_chain"]["evidenceSources"],
        serde_json::json!(["session_parent_request_lineage"])
    );
}

#[path = "budget_governed_call_chain/continuation_tokens.rs"]
mod continuation_tokens;

#[test]
fn governed_request_rejects_self_referential_call_chain_parent_request() {
    let mut kernel = make_kernel(make_monetary_config());
    let agent_kp = Keypair::generate();
    kernel.register_tool_server(Box::new(MonetaryCostServer::new("cost-srv", 75, "USD")));

    let grant = make_governed_monetary_grant("cost-srv", "compute", 100, 1000, "USD", 50);
    let cap = kernel
        .issue_capability(&agent_kp.public_key(), make_scope(vec![grant]), 3600)
        .unwrap();

    let request_id = "req-governed-call-chain-invalid";
    let mut intent = make_governed_intent(
        "intent-governed-call-chain-invalid",
        "cost-srv",
        "compute",
        "execute delegated governed compute",
        100,
        "USD",
    );
    intent.call_chain = Some(make_governed_call_chain_context("chain-ops-2", request_id));
    let reviewer = bind_test_tool_approval(
        &mut kernel,
        &cap,
        &serde_json::json!({ "invoice_id": "inv-1001" }),
        request_id,
        &mut intent,
    );
    let approval_token =
        make_governed_approval_token(&reviewer, &agent_kp.public_key(), &intent, request_id);

    let response = kernel
        .evaluate_tool_call_blocking(&ToolCallRequest {
            request_id: request_id.to_string(),
            capability: cap,
            tool_name: "compute".to_string(),
            server_id: "cost-srv".to_string(),
            agent_id: agent_kp.public_key().id().to_hex(),
            arguments: serde_json::json!({ "invoice_id": "inv-1001" }),
            dpop_proof: None,
            execution_nonce: None,
            governed_intent: Some(intent),
            approval_token: Some(approval_token),
            approval_tokens: Vec::new(),
            threshold_approval_proposal: None,
            supplemental_authorization: None,
            model_metadata: None,
            federated_origin_kernel_id: None,
            declassification_grant: None,
        })
        .unwrap();

    assert_eq!(response.verdict, Verdict::Deny);
    assert!(response.reason.as_ref().is_some_and(|reason| {
        reason.contains("call_chain.parent_request_id must not equal the current request_id")
    }));
}

#[test]
fn governed_request_rejects_empty_call_chain_chain_id() {
    let mut kernel = make_kernel(make_monetary_config());
    let agent_kp = Keypair::generate();
    kernel.register_tool_server(Box::new(MonetaryCostServer::new("cost-srv", 75, "USD")));

    let grant = make_governed_monetary_grant("cost-srv", "compute", 100, 1000, "USD", 50);
    let cap = kernel
        .issue_capability(&agent_kp.public_key(), make_scope(vec![grant]), 3600)
        .unwrap();

    let request_id = "req-governed-call-chain-empty";
    let mut intent = make_governed_intent(
        "intent-governed-call-chain-empty",
        "cost-srv",
        "compute",
        "execute delegated governed compute",
        100,
        "USD",
    );
    let mut call_chain = make_governed_call_chain_context("chain-ops-3", "req-parent-3");
    call_chain.chain_id.clear();
    intent.call_chain = Some(call_chain);
    let reviewer = bind_test_tool_approval(
        &mut kernel,
        &cap,
        &serde_json::json!({ "invoice_id": "inv-1001" }),
        request_id,
        &mut intent,
    );
    let approval_token =
        make_governed_approval_token(&reviewer, &agent_kp.public_key(), &intent, request_id);

    let response = kernel
        .evaluate_tool_call_blocking(&ToolCallRequest {
            request_id: request_id.to_string(),
            capability: cap,
            tool_name: "compute".to_string(),
            server_id: "cost-srv".to_string(),
            agent_id: agent_kp.public_key().id().to_hex(),
            arguments: serde_json::json!({ "invoice_id": "inv-1001" }),
            dpop_proof: None,
            execution_nonce: None,
            governed_intent: Some(intent),
            approval_token: Some(approval_token),
            approval_tokens: Vec::new(),
            threshold_approval_proposal: None,
            supplemental_authorization: None,
            model_metadata: None,
            federated_origin_kernel_id: None,
            declassification_grant: None,
        })
        .unwrap();

    assert_eq!(response.verdict, Verdict::Deny);
    assert!(response
        .reason
        .as_ref()
        .is_some_and(|reason| reason.contains("call_chain.chain_id must not be empty")));
}

#[test]
fn governed_call_chain_evidence_store_error_consumes_no_budget() {
    // A receipt-store read error while resolving the parent call-chain receipt
    // fails closed before budget authorization and is returned as a signed deny.
    let mut kernel = make_kernel(make_monetary_config());
    // Appends fine (so the request's own receipt persists) but errors on every
    // point load; the governed call-chain evidence lookup is the first (and
    // only) admission-path store read for this request, so it fails closed here.
    kernel
        .set_receipt_store(Box::new(ErroringReceiptStore))
        .unwrap();
    let agent_kp = Keypair::generate();
    kernel.register_tool_server(Box::new(MonetaryCostServer::new("cost-srv", 75, "USD")));

    let grant = make_governed_monetary_grant("cost-srv", "compute", 100, 1000, "USD", 50);
    let cap = kernel
        .issue_capability(&agent_kp.public_key(), make_scope(vec![grant]), 3600)
        .unwrap();

    let request_id = "req-governed-call-chain-store-error";
    let mut intent = make_governed_intent(
        "intent-governed-call-chain-store-error",
        "cost-srv",
        "compute",
        "execute delegated governed compute",
        100,
        "USD",
    );
    // parent_receipt_id = Some(..) forces has_local_receipt_id() inside the
    // evidence lookup, which the erroring store fails.
    intent.call_chain = Some(make_governed_call_chain_context(
        "chain-store-error",
        "req-parent-store-error",
    ));
    let reviewer = bind_test_tool_approval(
        &mut kernel,
        &cap,
        &serde_json::json!({ "invoice_id": "inv-store-error" }),
        request_id,
        &mut intent,
    );
    let approval_token =
        make_governed_approval_token(&reviewer, &agent_kp.public_key(), &intent, request_id);

    let response = kernel
        .evaluate_tool_call_blocking(&ToolCallRequest {
            request_id: request_id.to_string(),
            capability: cap.clone(),
            tool_name: "compute".to_string(),
            server_id: "cost-srv".to_string(),
            agent_id: agent_kp.public_key().id().to_hex(),
            arguments: serde_json::json!({ "invoice_id": "inv-store-error" }),
            dpop_proof: None,
            execution_nonce: None,
            governed_intent: Some(intent),
            approval_token: Some(approval_token),
            approval_tokens: Vec::new(),
            threshold_approval_proposal: None,
            supplemental_authorization: None,
            model_metadata: None,
            federated_origin_kernel_id: None,
            declassification_grant: None,
        })
        // The evidence-lookup store error must fail closed as a clean deny here,
        // not propagate out of evaluate.
        .expect("evidence-lookup store error must fail closed as a deny, not propagate");

    assert_eq!(response.verdict, Verdict::Deny);

    assert!(kernel.budget_store.get_usage(&cap.id, 0).unwrap().is_none());
}

#[test]
fn nested_governed_call_chain_evidence_store_error_consumes_no_budget() {
    // The nested-flow admission path performs the evidence lookup before budget
    // authorization, so a transient store failure never burns invocation quota.
    let mut kernel = make_kernel(make_config());
    kernel
        .set_receipt_store(Box::new(ErroringReceiptStore))
        .unwrap();
    let agent_kp = make_keypair();
    kernel.register_tool_server(Box::new(EchoServer::new("srv-echo", vec!["delegate"])));

    // An invocation-limited grant proves the denial never creates usage state.
    let grant = make_invocation_limited_grant("srv-echo", "delegate", 5);
    let capability = make_capability(&kernel, &agent_kp, make_scope(vec![grant]), 300);
    let cap_id = capability.id.clone();
    let session_id = kernel
        .open_session(
            agent_kp.public_key().id().to_hex(),
            vec![capability.clone()],
        )
        .unwrap();
    kernel.activate_session(&session_id).unwrap();

    let parent_context = make_operation_context(
        &session_id,
        "req-parent-nested-store-error",
        &agent_kp.public_key().id().to_hex(),
    );
    kernel
        .begin_session_request(&parent_context, OperationKind::ToolCall, true)
        .unwrap();

    let mut client = MockNestedFlowClient {
        roots: Vec::new(),
        sampled_message: CreateMessageResult {
            role: "assistant".to_string(),
            content: serde_json::json!({ "type": "text", "text": "unused" }),
            model: "unused".to_string(),
            stop_reason: None,
        },
        elicited_content: make_elicited_content(),
        cancel_parent_on_create_message: false,
        cancel_child_on_create_message: false,
        completed_elicitation_ids: Vec::new(),
        resource_updates: Vec::new(),
        resources_list_changed_count: 0,
    };

    let response = kernel
        .evaluate_tool_call_with_nested_flow_client(
            EvaluationAuthority::local(&kernel.authority_snapshot()),
            &parent_context,
            &ToolCallRequest {
                request_id: "req-child-nested-store-error".to_string(),
                capability,
                tool_name: "delegate".to_string(),
                server_id: "srv-echo".to_string(),
                agent_id: agent_kp.public_key().id().to_hex(),
                arguments: serde_json::json!({ "stage": "child" }),
                dpop_proof: None,
                execution_nonce: None,
                governed_intent: Some(GovernedTransactionIntent {
                    id: "intent-nested-store-error".to_string(),
                    server_id: "srv-echo".to_string(),
                    tool_name: "delegate".to_string(),
                    purpose: "continue nested delegated workflow".to_string(),
                    max_amount: None,
                    commerce: None,
                    metered_billing: None,
                    runtime_attestation: None,
                    // parent_request_id matches the locally authenticated parent
                    // so validate_governed_transaction passes and we reach the
                    // evidence lookup; parent_receipt_id = Some(..) then forces
                    // the erroring store read there.
                    call_chain: Some(
                        chio_core::capability::governance::GovernedCallChainContext {
                            chain_id: "chain-nested-store-error".to_string(),
                            parent_request_id: parent_context.request_id.to_string(),
                            parent_receipt_id: Some("rc-nested-missing".to_string()),
                            origin_subject: "origin-subject".to_string(),
                            delegator_subject: "delegator-subject".to_string(),
                        },
                    ),
                    autonomy: None,
                    context: None,
                    body: Default::default(),
                }),
                approval_token: None,
                approval_tokens: Vec::new(),
                threshold_approval_proposal: None,
                supplemental_authorization: None,
                model_metadata: None,
                federated_origin_kernel_id: None,
                declassification_grant: None,
            },
            &mut client,
            None,
        )
        // The nested evidence-lookup store error must fail closed as a clean deny
        // here, not propagate.
        .expect("nested evidence-lookup store error must fail closed as a deny, not propagate");

    assert_eq!(response.verdict, Verdict::Deny);
    // Pin that the deny comes from the evidence-lookup store read (not some
    // earlier validation), so the test actually exercises that path.
    assert!(
        response
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("simulated receipt store read failure")),
        "nested deny must be the evidence-lookup store error, got reason {:?}",
        response.reason
    );

    assert!(kernel.budget_store.get_usage(&cap_id, 0).unwrap().is_none());
}

#[test]
fn nested_missing_session_roots_lookup_reverses_pre_execution_budget() {
    // On the nested-flow admission path the session filesystem-roots lookup
    // (session_enforceable_filesystem_root_paths_owned) sits AFTER
    // check_and_increment_budget and BEFORE dispatch. A parent session closed or
    // evicted concurrently surfaces as UnknownSession there. That error must
    // reverse the pre-execution budget and fail closed as a deny, never propagate,
    // so a transient session-lookup failure never burns invocation quota for a call
    // that never dispatched.
    let mut kernel = make_kernel(make_config());
    let agent_kp = make_keypair();
    kernel.register_tool_server(Box::new(EchoServer::new("srv-echo", vec!["delegate"])));

    // An invocation-limited grant so the budget store tracks (and can reverse)
    // an invocation count.
    let grant = make_invocation_limited_grant("srv-echo", "delegate", 5);
    let capability = make_capability(&kernel, &agent_kp, make_scope(vec![grant]), 300);
    let cap_id = capability.id.clone();

    // A parent context whose session was never opened (models a session closed
    // or evicted concurrently between admission and the roots lookup). No
    // governed_intent, so validate_governed_transaction and the call-chain
    // evidence lookup short-circuit without touching the session, and the
    // roots lookup is the first (and only) session-dependent step to fail.
    let parent_context = make_operation_context(
        &SessionId::new("sess-nested-missing-roots"),
        "req-parent-missing-roots",
        &agent_kp.public_key().id().to_hex(),
    );

    let mut client = MockNestedFlowClient {
        roots: Vec::new(),
        sampled_message: CreateMessageResult {
            role: "assistant".to_string(),
            content: serde_json::json!({ "type": "text", "text": "unused" }),
            model: "unused".to_string(),
            stop_reason: None,
        },
        elicited_content: make_elicited_content(),
        cancel_parent_on_create_message: false,
        cancel_child_on_create_message: false,
        completed_elicitation_ids: Vec::new(),
        resource_updates: Vec::new(),
        resources_list_changed_count: 0,
    };

    let response = kernel
        .evaluate_tool_call_with_nested_flow_client(
            EvaluationAuthority::local(&kernel.authority_snapshot()),
            &parent_context,
            &ToolCallRequest {
                request_id: "req-child-missing-roots".to_string(),
                capability,
                tool_name: "delegate".to_string(),
                server_id: "srv-echo".to_string(),
                agent_id: agent_kp.public_key().id().to_hex(),
                arguments: serde_json::json!({ "stage": "child" }),
                dpop_proof: None,
                execution_nonce: None,
                governed_intent: None,
                approval_token: None,
                approval_tokens: Vec::new(),
                threshold_approval_proposal: None,
                supplemental_authorization: None,
                model_metadata: None,
                federated_origin_kernel_id: None,
                declassification_grant: None,
            },
            &mut client,
            None,
        )
        // The roots-lookup UnknownSession error must fail closed as a clean deny
        // here, not propagate out of evaluate.
        .expect("missing-session roots lookup must fail closed as a deny, not propagate");

    assert_eq!(response.verdict, Verdict::Deny);
    // Pin that the deny comes from the session-roots lookup (UnknownSession), so
    // the test actually exercises that line.
    assert!(
        response
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("unknown session")),
        "nested deny must be the session-roots lookup UnknownSession error, got {:?}",
        response.reason
    );

    let usage = kernel.budget_store.get_usage(&cap_id, 0).unwrap();
    // The invocation reservation must have been released: no quota burned for a
    // call that never dispatched.
    assert!(
        usage.as_ref().map_or(0, |usage| usage.invocation_count) == 0,
        "missing-session roots lookup must reverse the invocation reservation, got {usage:?}"
    );
}

#[test]
fn missing_approval_replay_store_denies_before_dispatch_and_reverses_monetary_admission(
) -> Result<(), Box<dyn std::error::Error>> {
    let payment = TrackingPaymentAdapter::new();
    let invocations = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut kernel = make_kernel(make_monetary_config());
    kernel.set_payment_adapter(Box::new(payment.clone()));
    kernel.register_tool_server(Box::new(CountingMonetaryServer {
        id: "cost-srv".to_string(),
        invocations: std::sync::Arc::clone(&invocations),
    }));

    let agent_kp = Keypair::generate();
    let grant = make_governed_monetary_grant("cost-srv", "compute", 100, 1_000, "USD", 50);
    let capability =
        kernel.issue_capability(&agent_kp.public_key(), make_scope(vec![grant]), 3_600)?;
    let request_id = "req-governed-missing-replay-store";
    let mut intent = make_governed_intent(
        "intent-governed-missing-replay-store",
        "cost-srv",
        "compute",
        "execute governed compute",
        100,
        "USD",
    );
    let reviewer = bind_test_tool_approval(
        &mut kernel,
        &capability,
        &serde_json::json!({ "work": "governed" }),
        request_id,
        &mut intent,
    );
    let approval_token =
        make_governed_approval_token(&reviewer, &agent_kp.public_key(), &intent, request_id);
    kernel.approval_replay_store = None;

    let response = kernel.evaluate_tool_call_blocking(&ToolCallRequest {
        request_id: request_id.to_string(),
        capability: capability.clone(),
        tool_name: "compute".to_string(),
        server_id: "cost-srv".to_string(),
        agent_id: agent_kp.public_key().id().to_hex(),
        arguments: serde_json::json!({ "work": "governed" }),
        dpop_proof: None,
        execution_nonce: None,
        governed_intent: Some(intent),
        approval_token: Some(approval_token),
        approval_tokens: Vec::new(),
        threshold_approval_proposal: None,
        supplemental_authorization: None,
        model_metadata: None,
        federated_origin_kernel_id: None,
        declassification_grant: None,
    })?;

    assert_eq!(response.verdict, Verdict::Deny);
    assert!(
        response
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("approval replay store not configured")),
        "unexpected denial reason: {:?}",
        response.reason
    );
    assert_eq!(invocations.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(
        payment.authorized.load(std::sync::atomic::Ordering::SeqCst),
        0
    );
    assert_eq!(
        payment.released.load(std::sync::atomic::Ordering::SeqCst),
        0
    );
    assert_eq!(
        payment.refunded.load(std::sync::atomic::Ordering::SeqCst),
        0
    );

    let usage = kernel.budget_store.get_usage(&capability.id, 0)?;
    assert_eq!(usage.as_ref().map_or(0, |usage| usage.invocation_count), 0);
    let committed_cost = match usage.as_ref() {
        Some(usage) => usage.committed_cost_units()?,
        None => 0,
    };
    assert_eq!(committed_cost, 0);

    Ok(())
}
