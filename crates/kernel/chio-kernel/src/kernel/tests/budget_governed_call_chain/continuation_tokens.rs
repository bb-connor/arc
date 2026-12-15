//! Retired proof keys cannot silently become ordinary call-chain assertions.

use super::*;
use crate::kernel::evaluation::EvaluationAuthority;

#[test]
fn retired_continuation_cannot_downgrade_to_live_session_lineage() {
    let mut kernel = make_kernel(make_config());
    let agent_kp = make_keypair();
    let calls = std::sync::Arc::new(AtomicU64::new(0));
    kernel.register_tool_server(Box::new(SideEffectServer::new(
        "srv-echo",
        vec!["delegate"],
        calls.clone(),
    )));
    let capability = make_pinned_capability(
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
    let parent_anchor = kernel
        .with_session(&session_id, |session| {
            Ok(session.session_anchor().reference())
        })
        .unwrap();
    let parent_context = make_operation_context(
        &session_id,
        "req-parent-live-continuation",
        &agent_kp.public_key().id().to_hex(),
    );
    kernel
        .begin_session_request(&parent_context, OperationKind::ToolCall, true)
        .unwrap();

    let call_chain = GovernedCallChainContext {
        chain_id: "chain-live-continuation".to_string(),
        parent_request_id: parent_context.request_id.to_string(),
        parent_receipt_id: None,
        origin_subject: "origin-subject".to_string(),
        delegator_subject: "delegator-subject".to_string(),
    };
    let intent = GovernedTransactionIntent {
        id: "intent-live-continuation".to_string(),
        server_id: "srv-echo".to_string(),
        tool_name: "delegate".to_string(),
        purpose: "continue a live parent with a continuation token".to_string(),
        max_amount: None,
        commerce: None,
        metered_billing: None,
        runtime_attestation: None,
        call_chain: Some(call_chain.clone()),
        autonomy: None,
        context: None,
        body: Default::default(),
    };

    // A live parent and genuine session reference must never rescue a retired
    // token. The capability signature is unrelated to this presented payload.
    let now = current_unix_timestamp();
    let legacy = serde_json::json!({
        "schema": "chio.call_chain_continuation.v1",
        "tokenId": "continuation-token-1",
        "signer": agent_kp.public_key(),
        "subject": agent_kp.public_key(),
        "chainId": call_chain.chain_id,
        "parentRequestId": call_chain.parent_request_id,
        "parentSessionAnchor": parent_anchor,
        "currentSubject": agent_kp.public_key().to_text(),
        "delegatorSubject": call_chain.delegator_subject,
        "originSubject": call_chain.origin_subject,
        "audience": {"serverId": "srv-echo", "toolName": "delegate"},
        "nonce": "nonce-continuation-1",
        "issuedAt": now,
        "expiresAt": now + 300,
        "signature": capability.signature,
    });
    let mut unsigned = legacy.clone();
    unsigned
        .as_object_mut()
        .unwrap()
        .remove("signature")
        .unwrap();
    let mut untrusted = legacy.clone();
    untrusted["signer"] = serde_json::json!(make_keypair().public_key());
    let mut misplaced = legacy.clone();
    let anchor = misplaced
        .as_object_mut()
        .unwrap()
        .remove("parentSessionAnchor")
        .unwrap();
    misplaced["lineageReferences"] = anchor;
    for (index, presented) in [legacy, unsigned, untrusted, misplaced]
        .into_iter()
        .enumerate()
    {
        let mut request = make_request_with_arguments(
            &format!("req-live-continuation-{index}"),
            &capability,
            "delegate",
            "srv-echo",
            serde_json::json!({"stage":"child"}),
        );
        let mut candidate = intent.clone();
        candidate.context = Some(serde_json::json!({"callChainContinuation":presented}));
        request.governed_intent = Some(candidate);
        assert_retired_at_both_boundaries(&kernel, &request, Some(&parent_context));
        let response = kernel
            .evaluate_tool_call_with_nested_flow_client(
                EvaluationAuthority::local(&kernel.authority_snapshot()),
                &parent_context,
                &request,
                &mut NoopNestedFlowClient,
                None,
            )
            .unwrap();
        assert_retired_denial(&response);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn retired_context_keys_reject_null_and_malformed_values_even_without_call_chain() {
    let mut kernel = make_kernel(make_config());
    let calls = std::sync::Arc::new(AtomicU64::new(0));
    kernel.register_tool_server(Box::new(SideEffectServer::new(
        "srv-echo",
        vec!["delegate"],
        calls.clone(),
    )));
    let mut grant = make_grant("srv-echo", "delegate");
    grant.max_invocations = Some(1);
    let capability = make_pinned_capability(&kernel, &make_keypair(), make_scope(vec![grant]), 300);
    let mut intent = GovernedTransactionIntent {
        id: "intent-retired".into(),
        server_id: "srv-echo".into(),
        tool_name: "delegate".into(),
        purpose: "run delegated workflow".into(),
        max_amount: None,
        commerce: None,
        metered_billing: None,
        runtime_attestation: None,
        call_chain: None,
        autonomy: None,
        context: Some(serde_json::json!({"workflow":"ordinary"})),
        body: Default::default(),
    };
    let mut count = 0;
    for chain in [
        None,
        Some(make_governed_call_chain_context("chain-a", "parent-a")),
    ] {
        intent.call_chain = chain;
        for key in ["callChainContinuation", "callChainUpstreamProof"] {
            for value in [
                serde_json::Value::Null,
                serde_json::json!(false),
                serde_json::json!("malformed"),
                serde_json::json!([]),
                serde_json::json!({}),
            ] {
                count += 1;
                let mut request = make_request_with_arguments(
                    &format!("req-retired-{count}"),
                    &capability,
                    "delegate",
                    "srv-echo",
                    serde_json::json!({}),
                );
                let mut candidate = intent.clone();
                candidate.context.as_mut().unwrap()[key] = value;
                request.governed_intent = Some(candidate);
                assert_retired_at_both_boundaries(&kernel, &request, None);
                let response = kernel.evaluate_tool_call_blocking(&request).unwrap();
                assert_retired_denial(&response);
                assert_eq!(calls.load(Ordering::SeqCst), 0);
                assert!(kernel
                    .budget_store
                    .get_usage(&capability.id, 0)
                    .unwrap()
                    .is_none());
            }
        }
    }
    // Only genuine absence permits the ordinary asserted context. The single
    // invocation remains available after every rejected presentation.
    let mut clean = make_request_with_arguments(
        "req-clean",
        &capability,
        "delegate",
        "srv-echo",
        serde_json::json!({}),
    );
    clean.governed_intent = Some(intent);
    let allowed = kernel.evaluate_tool_call_blocking(&clean).unwrap();
    assert_eq!(allowed.verdict, Verdict::Allow);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        allowed
            .receipt
            .metadata
            .as_ref()
            .unwrap()
            .pointer("/governed_transaction/call_chain/evidenceClass"),
        Some(&serde_json::json!("asserted"))
    );
}
