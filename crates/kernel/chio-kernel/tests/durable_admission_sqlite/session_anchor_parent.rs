use super::*;
use chio_core::capability::governance::{GovernedCallChainContext, GovernedTransactionIntent};
use chio_core::crypto::PublicKey;
use chio_core::receipt::metadata::{ReceiptSessionAnchorV1, SESSION_ANCHOR_METADATA_KEY};
use chio_core::session::{
    OperationContext, RequestId, SessionAnchorReference, SessionOperation, ToolCallOperation,
};
use chio_kernel::SessionOperationResponse;
use chio_kernel_core::ReceiptSigningError;
use chio_store_sqlite::SqliteReceiptStore;

fn receipt_signing_message(error: ReceiptSigningError) -> String {
    match error {
        ReceiptSigningError::RoleMismatch { role } => {
            format!("receipt signer is bound to role {role}, not receipt")
        }
        ReceiptSigningError::SignerKeyMismatch => {
            "receipt body signer does not match the selected Receipt key".to_string()
        }
        ReceiptSigningError::ContentHashMismatch {
            recomputed,
            claimed,
        } => format!(
            "receipt content_hash mismatch: body claimed {claimed} but signer \
             recomputed {recomputed} over the canonical content (WYSIWYS refused)"
        ),
        ReceiptSigningError::AdmissionMismatch => {
            "receipt body does not match verified admission".to_string()
        }
        ReceiptSigningError::SigningFailed(reason) => reason,
    }
}

fn sqlite_kernel(
    keypair: &Keypair,
    receipts: &std::path::Path,
    invocations: &Arc<AtomicU64>,
) -> Result<(ChioKernel, PublicKey), Box<dyn Error>> {
    let config = kernel_config(keypair.clone())?;
    let pin = config
        .authorities
        .receipt()?
        .public_key()
        .map_err(receipt_signing_message)?;
    let receipt_store = SqliteReceiptStore::open(
        receipts,
        kernel_checkpoint_trust(receipt_trust(pin.clone())?, &config.authorities)?,
    )?;
    let mut kernel = ChioKernel::new_with_clock(config, chio_test_support::clock::clock())?;
    kernel.set_receipt_store(Box::new(receipt_store))?;
    kernel.register_tool_server(Box::new(MutationServer {
        invocations: Arc::clone(invocations),
    }));
    Ok((kernel, pin))
}

fn retired_intent(
    parent_receipt_id: &str,
    context: serde_json::Value,
) -> GovernedTransactionIntent {
    let call_chain = GovernedCallChainContext {
        chain_id: "chain-sqlite-session-anchor".to_owned(),
        parent_request_id: "sqlite-anchor-parent".to_owned(),
        parent_receipt_id: Some(parent_receipt_id.to_owned()),
        origin_subject: "subject-origin".to_owned(),
        delegator_subject: "subject-delegator".to_owned(),
    };
    GovernedTransactionIntent {
        id: "intent-sqlite-session-anchor".to_owned(),
        server_id: "sqlite-durable-server".to_owned(),
        tool_name: "mutate".to_owned(),
        purpose: "continue from a parent persisted in SQLite".to_owned(),
        max_amount: None,
        commerce: None,
        metered_billing: None,
        runtime_attestation: None,
        call_chain: Some(call_chain),
        autonomy: None,
        context: Some(context),
        body: Default::default(),
    }
}

/// SQLite preserves the exact signed parent and its anchor after the
/// original session closes. A retired proof cannot authorize a child.
#[test]
fn sqlite_persisted_parent_retains_its_signed_session_anchor_and_refuses_retired_proofs(
) -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    secure_directory(directory.path())?;
    let receipts = directory.path().join("receipts.db");
    let keypair = Keypair::generate();
    let agent = Keypair::generate();

    let invocations = Arc::new(AtomicU64::new(0));
    let (parent, parent_pin, anchor) = {
        let (kernel, pin) = sqlite_kernel(&keypair, &receipts, &invocations)?;
        let capability = kernel.issue_capability(&agent.public_key(), scope(), 300)?;
        let session_id =
            kernel.open_session(agent.public_key().id().to_hex(), vec![capability.clone()])?;
        kernel.activate_session(&session_id)?;
        let anchor = kernel
            .session(&session_id)
            .ok_or("session vanished")?
            .session_anchor()
            .reference();
        let context = OperationContext::new(
            session_id,
            RequestId::new("sqlite-anchor-parent"),
            agent.public_key().id().to_hex(),
        );
        let operation = SessionOperation::ToolCall(Box::new(ToolCallOperation {
            dpop_proof: None,
            capability,
            server_id: "sqlite-durable-server".to_owned(),
            tool_name: "mutate".to_owned(),
            arguments: serde_json::json!({"record": "ledger-anchor"}),
            governed_intent: None,
            approval_token: None,
            approval_tokens: Vec::new(),
            threshold_approval_proposal: None,
            supplemental_authorization: None,
            execution_nonce: None,
            model_metadata: None,
            extra_metadata: None,
        }));
        let SessionOperationResponse::ToolCall(response) =
            kernel.evaluate_session_operation(&context, &operation)?
        else {
            return Err("expected a tool call response".into());
        };
        assert_eq!(response.verdict, Verdict::Allow, "{:?}", response.reason);
        assert_eq!(
            response
                .receipt
                .metadata
                .as_ref()
                .and_then(|metadata| metadata.get(SESSION_ANCHOR_METADATA_KEY)),
            Some(&ReceiptSessionAnchorV1::commit(&anchor)?.to_metadata_value()?)
        );
        assert!(response.receipt.verify_signature(&pin)?);
        assert_eq!(invocations.load(Ordering::SeqCst), 1);
        (response.receipt, pin, anchor)
    };

    let stored = SqliteReceiptStore::open(&receipts, receipt_trust(parent_pin.clone())?)?
        .load_chio_receipt(&parent.id)?
        .ok_or("persisted session receipt missing")?;
    assert_eq!(
        canonical_json_bytes(&stored)?,
        canonical_json_bytes(&parent)?
    );
    assert!(stored.verify_signature(&parent_pin)?);
    let block = ReceiptSessionAnchorV1::from_receipt_metadata(stored.metadata.as_ref())?
        .ok_or("persisted session anchor missing")?;
    assert!(block.binds(&anchor)?);
    let other = SessionAnchorReference::new(anchor.session_anchor_id.clone(), "ab".repeat(32));
    assert!(!block.binds(&other)?);

    let (kernel, pin) = sqlite_kernel(&keypair, &receipts, &invocations)?;
    let capability = kernel.issue_capability(&agent.public_key(), scope(), 300)?;
    // The legacy field named the full persisted receipt. These raw input
    // fragments carry no authority and require no retired signing helpers.
    let parent_hash = sha256_hex(&canonical_json_bytes(&stored)?);
    for (request_id, context) in [
        (
            "sqlite-anchor-child",
            serde_json::json!({
                "callChainContinuation": {
                    "schema": "chio.call_chain_continuation.v1",
                    "parentReceiptId": stored.id,
                    "parentReceiptHash": parent_hash,
                    "parentSessionAnchor": anchor,
                }
            }),
        ),
        (
            "sqlite-anchor-forged",
            serde_json::json!({
                "callChainContinuation": {
                    "schema": "chio.call_chain_continuation.v1",
                    "parentReceiptId": stored.id,
                    "parentReceiptHash": parent_hash,
                    "parentSessionAnchor": other,
                }
            }),
        ),
        (
            "sqlite-anchor-upstream",
            serde_json::json!({
                "callChainUpstreamProof": {
                    "chainId": "chain-sqlite-session-anchor",
                    "parentRequestId": "sqlite-anchor-parent",
                    "parentReceiptId": stored.id,
                    "originSubject": "subject-origin",
                    "delegatorSubject": "subject-delegator",
                }
            }),
        ),
    ] {
        let mut child = request(&capability);
        child.request_id = request_id.to_owned();
        child.governed_intent = Some(retired_intent(&stored.id, context));
        let response = kernel.evaluate_tool_call_blocking(&child)?;
        assert_eq!(response.verdict, Verdict::Deny, "{:?}", response.reason);
        assert_eq!(
            response.reason.as_deref(),
            Some("governed transaction denied: retired governed call_chain proof is not accepted")
        );
        assert_eq!(
            response.denial_code,
            Some(chio_kernel::ClientDenialCode::GovernedTransactionDenied)
        );
        assert!(response.output.is_none());
        assert!(response.execution_nonce.is_none());
        assert!(response.receipt.verify_signature(&pin)?);
        assert_eq!(invocations.load(Ordering::SeqCst), 1);
    }
    Ok(())
}
