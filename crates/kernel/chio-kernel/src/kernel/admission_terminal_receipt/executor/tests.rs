use super::*;
use chio_core::receipt::{body::ChioReceiptBody, kinds::TrustLevel};
use chio_core_types::crypto::{AuthorityRole, Keypair, RoleSigner};
use std::sync::Arc;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn example() -> Result<(ExecutorEvidence, ChioReceiptBody), Box<dyn std::error::Error>> {
    let executor_id = Keypair::from_seed(&[48; 32]).public_key().id();
    let action = ToolCallAction::from_parameters(serde_json::json!({
        "operation_id": "dispatch",
        "request_binding_hash": sha256_hex(b"admission"),
        "executor_receipt_id": "executor-receipt",
    }))?;
    let preimage = b"statement".to_vec();
    let body_ref = sha256_hex(&preimage);
    let metadata = serde_json::json!({
        "executor_receipt_id": "executor-receipt",
        "executor_receipt_hash": body_ref,
        "executor_receipt_key": executor_id.to_hex(),
    });
    let evidence = ExecutorEvidence {
        action: action.clone(),
        metadata: metadata.clone(),
        body_ref: body_ref.clone(),
        preimage,
        tenant_id: "tenant-a".to_string(),
        executor_id,
    };
    let wrapper = ChioReceiptBody {
        id: String::new(),
        timestamp: 42,
        capability_id: "executor-capability".to_string(),
        tool_server: "chio.kernel".to_string(),
        tool_name: "governed_active_response".to_string(),
        action,
        decision: Some(Decision::Allow),
        receipt_kind: ReceiptKind::MediatedDecision,
        boundary_class: BoundaryClass::Prevent,
        observation_outcome: None,
        tool_origin: ToolOrigin::CallerExecuted,
        redaction_mode: RedactionMode::None,
        actor_chain: Vec::new(),
        content_hash: body_ref,
        policy_hash: sha256_hex(b"policy"),
        evidence: Vec::new(),
        metadata: Some(serde_json::json!({"active_response_terminal_evidence": metadata})),
        trust_level: TrustLevel::Mediated,
        tenant_id: Some(evidence.tenant_id.clone()),
        signer: Keypair::from_seed(&[49; 32]).public_key().id(),
        subject: Some(executor_id),
    };
    Ok((evidence, wrapper))
}

fn sign(body: ChioReceiptBody) -> Result<ChioReceipt, Box<dyn std::error::Error>> {
    let pin = Keypair::from_seed(&[49; 32]).public_key();
    let role = RoleSigner::new(
        AuthorityRole::Receipt,
        Arc::new(Keypair::from_seed(&[49; 32])),
    );
    let receipt = ChioReceipt::sign(body, &role)?;
    assert!(receipt.verify_signature(&pin)?);
    Ok(receipt)
}

#[test]
fn terminal_wrapper_requires_the_admitted_executor_even_under_the_right_signature() -> TestResult {
    let (evidence, body) = example()?;
    evidence.require_wrapper(&sign(body.clone())?)?;
    for subject in [None, Some(Keypair::from_seed(&[50; 32]).public_key().id())] {
        let mut other = body.clone();
        other.subject = subject;
        assert!(evidence.require_wrapper(&sign(other)?).is_err());
    }
    Ok(())
}

#[test]
fn terminal_wrapper_requires_the_same_tenant_action_and_evidence() -> TestResult {
    let (evidence, body) = example()?;
    evidence.require_wrapper(&sign(body.clone())?)?;
    let mut tenant = body.clone();
    tenant.tenant_id = Some("tenant-b".to_string());
    let mut action = body.clone();
    action.action = ToolCallAction::from_parameters(serde_json::json!({"other": true}))?;
    let mut metadata = body.clone();
    metadata.metadata = None;
    let mut digest = body;
    digest.content_hash = sha256_hex(b"another statement");
    for other in [tenant, action, metadata, digest] {
        assert!(evidence.require_wrapper(&sign(other)?).is_err());
    }
    Ok(())
}
