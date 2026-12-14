use chio_core_types::{
    crypto::{sha256_hex, KeyId},
    receipt::{
        body::ChioReceiptBody,
        decision::{Decision, ToolCallAction},
        kinds::{BoundaryClass, ReceiptKind, RedactionMode, ToolOrigin, TrustLevel},
    },
};
use serde_json::json;
use std::string::String;

pub const CONTENT: &[u8] = br#"{"shown":true}"#;

pub fn signable_body() -> chio_core_types::Result<ChioReceiptBody> {
    Ok(ChioReceiptBody {
        id: "receipt-nonce".into(),
        timestamp: 1_700_000_000,
        capability_id: "cap-1".into(),
        tool_server: "srv-a".into(),
        tool_name: "echo".into(),
        action: ToolCallAction::from_parameters(json!({"path":"visible"}))?,
        decision: Some(Decision::Allow),
        receipt_kind: ReceiptKind::MediatedDecision,
        boundary_class: BoundaryClass::Prevent,
        observation_outcome: None,
        tool_origin: ToolOrigin::CallerExecuted,
        redaction_mode: RedactionMode::None,
        actor_chain: std::vec::Vec::new(),
        content_hash: sha256_hex(CONTENT),
        policy_hash: String::from("0").repeat(64),
        evidence: std::vec::Vec::new(),
        metadata: Some(json!({"surface":"test"})),
        trust_level: TrustLevel::Mediated,
        tenant_id: None,
        signer: KeyId::from_bytes([0; 32]),
        subject: None,
    })
}
