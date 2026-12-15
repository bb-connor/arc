//! A signed receipt binds its own session anchor. Neither retired proof
//! field can turn a genuine persisted parent into a new authorization.

use super::*;
use crate::kernel::evaluation::EvaluationAuthority;
use chio_core::receipt::metadata::ReceiptSessionAnchorV1;

const PARENT_TIMESTAMP: u64 = 1_800_000_000;
const RETIRED_PROOF: &str =
    "governed transaction denied: retired governed call_chain proof is not accepted";

fn anchor_block(reference: &SessionAnchorReference) -> serde_json::Value {
    chio_core::receipt::metadata::ReceiptSessionAnchorV1::commit(reference)
        .unwrap()
        .to_metadata_value()
        .unwrap()
}

fn session_anchor_of(kernel: &ChioKernel, session_id: &SessionId) -> SessionAnchorReference {
    kernel
        .with_session(session_id, |session| {
            Ok(session.session_anchor().reference())
        })
        .unwrap()
}

fn open_anchored_session(kernel: &ChioKernel, agent: &Keypair) -> SessionId {
    let session_id = kernel
        .open_session(agent.public_key().id().to_hex(), Vec::new())
        .unwrap();
    kernel.activate_session(&session_id).unwrap();
    session_id
}

fn parent_body(
    receipt_key: &PublicKey,
    decision: Decision,
    metadata: Option<serde_json::Value>,
) -> ChioReceiptBody {
    ChioReceiptBody {
        id: "rc-parent-session-anchor".to_string(),
        timestamp: PARENT_TIMESTAMP,
        capability_id: "cap-parent-session-anchor".to_string(),
        tool_server: "srv-echo".to_string(),
        tool_name: "delegate".to_string(),
        action: ToolCallAction::from_parameters(serde_json::json!({ "stage": "parent" })).unwrap(),
        decision: Some(decision),
        receipt_kind: chio_core::receipt::kinds::ReceiptKind::MediatedDecision,
        boundary_class: chio_core::receipt::kinds::BoundaryClass::Prevent,
        observation_outcome: None,
        tool_origin: chio_core::receipt::kinds::ToolOrigin::CallerExecuted,
        redaction_mode: chio_core::receipt::kinds::RedactionMode::None,
        actor_chain: Vec::new(),
        content_hash: chio_core::crypto::sha256_hex(br#"{"ok":true}"#),
        policy_hash: "policy-parent-session-anchor".to_string(),
        evidence: Vec::new(),
        metadata,
        trust_level: chio_core::receipt::kinds::TrustLevel::default(),
        tenant_id: None,
        signer: receipt_key.id(),
        subject: None,
    }
}

fn signed_parent(
    signer: &Keypair,
    decision: Decision,
    metadata: Option<serde_json::Value>,
) -> ChioReceipt {
    ChioReceipt::sign(
        parent_body(&signer.public_key(), decision, metadata),
        signer,
    )
    .unwrap()
}

fn echo_kernel() -> (ChioKernel, Keypair) {
    let mut kernel = make_kernel(make_config());
    kernel.register_tool_server(Box::new(EchoServer::new("srv-echo", vec!["delegate"])));
    (kernel, make_keypair())
}

fn delegate_capability(kernel: &ChioKernel, agent: &Keypair) -> CapabilityToken {
    make_pinned_capability(
        kernel,
        agent,
        make_scope(vec![make_grant("srv-echo", "delegate")]),
        300,
    )
}

fn ordinary_governed_request(
    kernel: &ChioKernel,
    agent: &Keypair,
    request_id: &str,
) -> ToolCallRequest {
    let mut request = make_request(
        request_id,
        &delegate_capability(kernel, agent),
        "delegate",
        "srv-echo",
    );
    request.governed_intent = Some(GovernedTransactionIntent {
        id: format!("intent-{request_id}"),
        server_id: request.server_id.clone(),
        tool_name: request.tool_name.clone(),
        purpose: "exercise session anchor isolation".to_string(),
        max_amount: None,
        commerce: None,
        metered_billing: None,
        runtime_attestation: None,
        call_chain: None,
        autonomy: None,
        context: Some(serde_json::json!({ "stage": "child" })),
        body: Default::default(),
    });
    request
}

fn assert_retired(response: &ToolCallResponse) {
    assert_eq!(response.verdict, Verdict::Deny, "{:?}", response.reason);
    assert_eq!(response.reason.as_deref(), Some(RETIRED_PROOF));
    assert_eq!(
        response.denial_code,
        Some(crate::ClientDenialCode::GovernedTransactionDenied)
    );
    assert!(response.output.is_none());
    assert!(response.execution_nonce.is_none());
    assert!(matches!(
        response.receipt.decision,
        Some(Decision::Deny { .. })
    ));
}

#[test]
fn persisted_parent_with_its_own_anchor_cannot_enable_retired_proofs() {
    let invocations = Arc::new(AtomicU64::new(0));
    let mut kernel = make_kernel(make_config());
    kernel.register_tool_server(Box::new(SideEffectServer::new(
        "srv-echo",
        vec!["delegate"],
        Arc::clone(&invocations),
    )));
    let agent = make_keypair();
    let session = open_anchored_session(&kernel, &agent);
    let anchor = session_anchor_of(&kernel, &session);
    let pin = kernel
        .authority_snapshot()
        .authorities()
        .receipt()
        .unwrap()
        .public_key()
        .unwrap();
    let parent = evaluate_in_session(&kernel, &agent, &session, "req-parent-session-anchor");
    assert_eq!(parent.verdict, Verdict::Allow, "{:?}", parent.reason);
    assert!(parent.receipt.verify_signature(&pin).unwrap());
    let block = ReceiptSessionAnchorV1::from_receipt_metadata(parent.receipt.metadata.as_ref())
        .unwrap()
        .unwrap();
    assert!(block.binds(&anchor).unwrap());
    assert_eq!(invocations.load(Ordering::SeqCst), 1);

    let control = ordinary_governed_request(&kernel, &agent, "req-child-control");
    let allowed = kernel.evaluate_tool_call_blocking(&control).unwrap();
    assert_eq!(allowed.verdict, Verdict::Allow, "{:?}", allowed.reason);
    assert_eq!(invocations.load(Ordering::SeqCst), 2);

    // Wire fragments are untrusted input. The field name alone retires the
    // request, including when it references an authentic parent and anchor.
    let parent_hash = chio_core::crypto::sha256_hex(
        &chio_core::canonical::canonical_json_bytes(&parent.receipt).unwrap(),
    );
    for (field, retired) in [
        (
            "callChainContinuation",
            serde_json::json!({
                "schema": "chio.call_chain_continuation.v1",
                "parentRequestId": parent.request_id,
                "parentReceiptId": parent.receipt.id,
                "parentReceiptHash": parent_hash,
                "parentSessionAnchor": anchor,
            }),
        ),
        (
            "callChainUpstreamProof",
            serde_json::json!({
                "chainId": "chain-session-anchor-block",
                "parentRequestId": parent.request_id,
                "parentReceiptId": parent.receipt.id,
                "originSubject": "subject-origin",
                "delegatorSubject": "subject-delegator",
            }),
        ),
    ] {
        let mut child = control.clone();
        child.request_id = format!("req-child-{field}");
        child
            .governed_intent
            .as_mut()
            .unwrap()
            .context
            .as_mut()
            .unwrap()[field] = retired;
        assert_retired(&kernel.evaluate_tool_call_blocking(&child).unwrap());
        assert_eq!(invocations.load(Ordering::SeqCst), 2);
    }
}

#[test]
fn retired_continuation_without_the_persisted_parent_hash_is_refused() {
    let (kernel, agent) = echo_kernel();
    let session = open_anchored_session(&kernel, &agent);
    let anchor = session_anchor_of(&kernel, &session);
    let parent = evaluate_in_session(&kernel, &agent, &session, "req-no-hash-parent");
    assert_eq!(parent.verdict, Verdict::Allow, "{:?}", parent.reason);
    let mut child = ordinary_governed_request(&kernel, &agent, "req-no-hash-child");
    let intent = child.governed_intent.as_mut().unwrap();
    intent.context = Some(serde_json::json!({
        "callChainContinuation": {
            "schema": "chio.call_chain_continuation.v1",
            "parentReceiptId": parent.receipt.id,
            "parentSessionAnchor": anchor
        }
    }));
    assert_retired(&kernel.evaluate_tool_call_blocking(&child).unwrap());
}

#[test]
fn denied_parent_receipt_cannot_start_a_continuation() {
    let (kernel, agent) = echo_kernel();
    let session = open_anchored_session(&kernel, &agent);
    let anchor = session_anchor_of(&kernel, &session);
    let key = make_keypair();
    let parent = signed_parent(
        &key,
        Decision::Deny {
            reason: "denied parent".into(),
            guard: "policy".into(),
        },
        Some(serde_json::json!({ "session_anchor": anchor_block(&anchor) })),
    );
    assert!(parent.verify_signature(&key.public_key()).unwrap());
    let block = ReceiptSessionAnchorV1::from_receipt_metadata(parent.metadata.as_ref())
        .unwrap()
        .unwrap();
    assert!(block.binds(&anchor).unwrap());
    let mut child = ordinary_governed_request(&kernel, &agent, "req-denied-parent");
    let intent = child.governed_intent.as_mut().unwrap();
    intent.context = Some(serde_json::json!({
        "callChainContinuation": {
            "schema": "chio.call_chain_continuation.v1",
            "parentReceiptId": parent.id,
            "parentReceiptHash": chio_core::crypto::sha256_hex(
                &chio_core::canonical::canonical_json_bytes(&parent).unwrap()
            ),
            "parentSessionAnchor": anchor
        }
    }));
    assert_retired(&kernel.evaluate_tool_call_blocking(&child).unwrap());
}

#[test]
fn replacement_receipt_key_cannot_authenticate_the_previous_anchor() {
    let key = make_keypair();
    let replacement = make_keypair();
    let anchor = SessionAnchorReference::new("parent", "aa".repeat(32));
    let metadata = serde_json::json!({ "session_anchor": anchor_block(&anchor) });
    let parent = signed_parent(&key, Decision::Allow, Some(metadata.clone()));
    let next = signed_parent(&replacement, Decision::Allow, Some(metadata));
    assert!(parent.verify_signature(&key.public_key()).unwrap());
    assert!(next.verify_signature(&replacement.public_key()).unwrap());
    assert!(matches!(
        parent.verify_signature(&replacement.public_key()),
        Err(chio_core_types::Error::SignerKeyMismatch)
    ));
    assert!(matches!(
        next.verify_signature(&key.public_key()),
        Err(chio_core_types::Error::SignerKeyMismatch)
    ));
}

#[test]
fn persisted_parent_signed_by_a_capability_authority_key_is_refused() {
    let issuer = make_keypair();
    let mut config = make_config();
    config.capability_issuers =
        chio_core_types::crypto::KeySet::from_untrusted_keys([issuer.public_key()]).unwrap();
    let kernel = make_kernel(config);
    let snapshot = kernel.authority_snapshot();
    assert_eq!(
        snapshot.current_capability_issuer(&issuer.public_key().id()),
        Some(issuer.public_key())
    );
    let pin = snapshot
        .authorities()
        .receipt()
        .unwrap()
        .public_key()
        .unwrap();
    let anchor = SessionAnchorReference::new("parent", "ad".repeat(32));
    let parent = signed_parent(
        &issuer,
        Decision::Allow,
        Some(serde_json::json!({
            "session_anchor": anchor_block(&anchor),
        })),
    );
    assert!(parent.verify_signature(&issuer.public_key()).unwrap());
    assert!(matches!(
        parent.verify_signature(&pin),
        Err(chio_core_types::Error::SignerKeyMismatch)
    ));
}

#[test]
fn persisted_parent_signed_by_an_untrusted_key_is_refused() {
    let (kernel, agent) = echo_kernel();
    let pin = kernel
        .authority_snapshot()
        .authorities()
        .receipt()
        .unwrap()
        .public_key()
        .unwrap();
    let session = open_anchored_session(&kernel, &agent);
    let anchor = session_anchor_of(&kernel, &session);
    let outsider = make_keypair();
    let parent = signed_parent(
        &outsider,
        Decision::Allow,
        Some(serde_json::json!({
            "session_anchor": anchor_block(&anchor),
        })),
    );
    assert!(parent.verify_signature(&outsider.public_key()).unwrap());
    assert!(matches!(
        parent.verify_signature(&pin),
        Err(chio_core_types::Error::SignerKeyMismatch)
    ));
}

#[test]
fn a_missing_session_anchor_is_distinct_from_a_malformed_block() {
    for metadata in [None, Some(serde_json::json!({}))] {
        let key = make_keypair();
        let parent = signed_parent(&key, Decision::Allow, metadata);
        assert!(parent.verify_signature(&key.public_key()).unwrap());
        assert_eq!(
            ReceiptSessionAnchorV1::from_receipt_metadata(parent.metadata.as_ref()).unwrap(),
            None
        );
    }
    let null_block = serde_json::json!({ "session_anchor": null });
    assert!(ReceiptSessionAnchorV1::from_receipt_metadata(Some(&null_block)).is_err());
}

#[test]
fn session_anchor_commitment_requires_both_the_original_id_and_hash() {
    let (kernel, agent) = echo_kernel();
    let session = open_anchored_session(&kernel, &agent);
    let anchor = session_anchor_of(&kernel, &session);
    let block = ReceiptSessionAnchorV1::commit(&anchor).unwrap();
    assert!(block.binds(&anchor).unwrap());
    let other_id = SessionAnchorReference::new(
        format!("{}-other", anchor.session_anchor_id),
        anchor.session_anchor_hash.clone(),
    );
    let other_hash = SessionAnchorReference::new(anchor.session_anchor_id.clone(), "00".repeat(32));
    assert!(!block.binds(&other_id).unwrap());
    assert!(!block.binds(&other_hash).unwrap());
}

#[test]
fn replacing_a_signed_parent_anchor_invalidates_the_receipt() {
    let key = make_keypair();
    let first = SessionAnchorReference::new("first", "ab".repeat(32));
    let second = SessionAnchorReference::new("second", "cd".repeat(32));
    let mut parent = signed_parent(
        &key,
        Decision::Allow,
        Some(serde_json::json!({
            "session_anchor": anchor_block(&first),
        })),
    );
    assert!(parent.verify_signature(&key.public_key()).unwrap());
    parent.metadata.as_mut().unwrap()["session_anchor"] = anchor_block(&second);
    assert!(matches!(
        parent.verify_signature(&key.public_key()),
        Ok(false)
    ));
}

#[test]
fn malformed_parent_session_anchor_block_is_refused() {
    let (kernel, agent) = echo_kernel();
    let session_id = open_anchored_session(&kernel, &agent);
    let anchor = session_anchor_of(&kernel, &session_id);
    let mut extra_member = anchor_block(&anchor);
    extra_member["session_id"] = serde_json::json!(session_id.to_string());
    let mut wrong_schema = anchor_block(&anchor);
    wrong_schema["schema"] = serde_json::json!("chio.receipt-session-anchor.v2");
    let mut short_commitment = anchor_block(&anchor);
    short_commitment["session_anchor_commitment"] = serde_json::json!("abcd");
    let mut uppercase_commitment = anchor_block(&anchor);
    uppercase_commitment["session_anchor_commitment"] = serde_json::json!("AB".repeat(32));
    let mut missing_commitment = anchor_block(&anchor);
    missing_commitment
        .as_object_mut()
        .unwrap()
        .remove("session_anchor_commitment");
    for block in [
        extra_member,
        wrong_schema,
        short_commitment,
        uppercase_commitment,
        missing_commitment,
        serde_json::json!("not-an-object"),
    ] {
        let metadata = serde_json::json!({ "session_anchor": block });
        assert!(ReceiptSessionAnchorV1::from_receipt_metadata(Some(&metadata)).is_err());
    }
}

fn evaluate_in_session(
    kernel: &ChioKernel,
    agent: &Keypair,
    session_id: &SessionId,
    request_id: &str,
) -> ToolCallResponse {
    let context = make_operation_context(session_id, request_id, &agent.public_key().id().to_hex());
    kernel
        .begin_session_request(&context, OperationKind::ToolCall, true)
        .unwrap();
    let mut request = make_request(
        &format!("{request_id}-call"),
        &delegate_capability(kernel, agent),
        "delegate",
        "srv-echo",
    );
    request.agent_id = agent.public_key().id().to_hex();
    kernel
        .evaluate_tool_call_with_nested_flow_client(
            EvaluationAuthority::local(&kernel.authority_snapshot()),
            &context,
            &request,
            &mut NoopNestedFlowClient,
            None,
        )
        .unwrap()
}

#[test]
fn in_session_receipts_carry_exactly_their_current_session_anchor() {
    let (kernel, agent) = echo_kernel();
    let session_id = open_anchored_session(&kernel, &agent);
    let first_anchor = session_anchor_of(&kernel, &session_id);
    let first = evaluate_in_session(&kernel, &agent, &session_id, "req-anchor-first");
    assert_eq!(first.verdict, Verdict::Allow, "{:?}", first.reason);
    assert_eq!(
        first.receipt.metadata.as_ref().unwrap()["session_anchor"],
        anchor_block(&first_anchor)
    );

    kernel
        .with_session_mut(&session_id, |session| {
            assert!(
                session
                    .set_auth_context(SessionAuthContext::streamable_http_static_bearer(
                        "static-bearer:reanchored",
                        "token-reanchored",
                        Some("https://reanchored.example".to_string()),
                    ))
                    .unwrap()
                    .0
            );
            Ok(())
        })
        .unwrap();
    let second_anchor = session_anchor_of(&kernel, &session_id);
    assert_ne!(first_anchor, second_anchor);
    let second = evaluate_in_session(&kernel, &agent, &session_id, "req-anchor-second");
    assert_eq!(second.verdict, Verdict::Allow, "{:?}", second.reason);
    assert_eq!(
        second.receipt.metadata.as_ref().unwrap()["session_anchor"],
        anchor_block(&second_anchor)
    );
}

#[test]
fn receipts_outside_a_session_carry_no_session_anchor() {
    let (kernel, agent) = echo_kernel();
    let request = make_request(
        "req-no-session",
        &delegate_capability(&kernel, &agent),
        "delegate",
        "srv-echo",
    );
    let response = kernel.evaluate_tool_call_blocking(&request).unwrap();
    assert!(response
        .receipt
        .metadata
        .as_ref()
        .is_none_or(|metadata| metadata.get("session_anchor").is_none()));
}

#[test]
fn session_anchor_is_a_reserved_kernel_written_key() {
    assert!(
        chio_core::receipt::metadata::reserved_receipt_metadata_keys()
            .any(|key| key == "session_anchor")
    );
}

/// A `session_anchor` block forwarded into the signing boundary by any layer
/// other than the session scope is refused, so a signed receipt can only ever
/// carry the anchor of the session it was evaluated in.
#[test]
fn forwarded_session_anchor_metadata_is_refused_at_signing() {
    let (kernel, agent) = echo_kernel();
    let session_id = open_anchored_session(&kernel, &agent);
    let anchor = session_anchor_of(&kernel, &session_id);
    let result = kernel.build_and_sign_receipt(
        &kernel.authority_snapshot(),
        None,
        ReceiptParams {
            subject: None,
            request_id: Some("req-forwarded-anchor"),
            capability_id: "cap-forwarded-anchor",
            tool_name: "delegate",
            server_id: "srv-echo",
            decision: Decision::Allow,
            action: ToolCallAction::from_parameters(serde_json::json!({ "stage": "forwarded" }))
                .unwrap(),
            content_hash: chio_core::crypto::sha256_hex(b"forwarded-anchor"),
            canonical_content: b"forwarded-anchor".to_vec(),
            metadata: Some(serde_json::json!({ "session_anchor": anchor_block(&anchor) })),
            timestamp: PARENT_TIMESTAMP,
            trust_level: chio_core::receipt::kinds::TrustLevel::default(),
            tenant_id: None,
        },
    );
    assert!(
        matches!(
            &result,
            Err(KernelError::ReceiptSigningFailed(reason))
                if reason == "receipt metadata already carries a session anchor block"
        ),
        "{result:?}"
    );
    assert!(kernel.receipt_log().is_empty());
}

/// An intact session anchor cannot replace the receipt signing wrapper.
#[test]
fn persisted_parent_signed_without_the_wrapper_is_refused() {
    let (kernel, agent) = echo_kernel();
    let session_id = open_anchored_session(&kernel, &agent);
    let anchor = session_anchor_of(&kernel, &session_id);
    let metadata = Some(serde_json::json!({ "session_anchor": anchor_block(&anchor) }));
    let key = &make_keypair();
    let pinned = key.public_key();
    let mut parent = signed_parent(key, Decision::Allow, metadata);
    assert!(matches!(parent.verify_signature(&pinned), Ok(true)));

    // Use the signed parent's final id and nonce, not the pre-signing input.
    let signing_body = chio_core::receipt::signing::ChioReceiptSigningBody::from(&parent.body());
    let canonical = chio_core::canonical::CanonicalBytes::from_serializable(&signing_body)
        .unwrap_or_else(|_| panic!("canonical receipt signing body"));
    parent.signature = crate::wrapper_refusals::bare_signature_control(
        key,
        chio_core::receipt::body::CHIO_RECEIPT_SCHEMA,
        &canonical,
        &parent.signature,
    );
    assert!(matches!(parent.verify_signature(&pinned), Ok(false)));
}
