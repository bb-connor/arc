use chio_core_types::{
    receipt::{
        body::ChioReceiptBody,
        decision::{Decision, ToolCallAction},
        kinds::TrustLevel,
    },
    Keypair,
};

pub fn make_receipt_body_with_content_hash(
    keypair: &Keypair,
    content_hash: String,
) -> chio_core_types::Result<ChioReceiptBody> {
    Ok(ChioReceiptBody {
        id: "rcpt-ffi-1".to_string(),
        timestamp: 1_700_000_000,
        capability_id: "cap-ffi".to_string(),
        tool_server: "srv-a".to_string(),
        tool_name: "echo".to_string(),
        action: ToolCallAction::from_parameters(serde_json::json!({"msg": "hi"}))?,
        decision: Some(Decision::Allow),
        receipt_kind: Default::default(),
        boundary_class: Default::default(),
        observation_outcome: None,
        tool_origin: Default::default(),
        redaction_mode: Default::default(),
        actor_chain: Vec::new(),
        content_hash,
        policy_hash: "0".repeat(64),
        evidence: vec![],
        metadata: None,
        trust_level: TrustLevel::Mediated,
        tenant_id: None,
        signer: keypair.public_key().id(),
        subject: None,
    })
}
