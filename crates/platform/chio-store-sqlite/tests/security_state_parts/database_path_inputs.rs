use std::sync::Arc;

use chio_core::crypto::{AuthorityRole, RoleSigner};

use super::{
    receipt_trust, require_error, BoundaryClass, ChioReceipt, ChioReceiptBody, Decision, Keypair, PortErrorKind,
    ReceiptKind, RedactionMode, SqliteReceiptStore, SqliteSecurityStateStore, ToolCallAction,
    ToolOrigin, TrustLevel,
};

#[test]
fn security_state_rejects_ephemeral_sqlite_paths() {
    for path in [
        "",
        ":memory:",
        "file:security-state?mode=memory&cache=shared",
        "FILE:security-state?mode=memory",
        "security-state?mode=memory",
        "security-state#fragment",
    ] {
        assert_eq!(
            require_error(SqliteSecurityStateStore::open(path)).kind(),
            PortErrorKind::InvalidData,
            "path must be rejected: {path:?}"
        );
    }
}

#[test]
fn opening_refuses_namespace_extension_and_preserves_sibling_tables() {
    let directory =
        chio_test_support::private_tempdir().unwrap_or_else(|error| panic!("tempdir: {error}"));
    let path = directory.path().join("state.db");
    let keypair = Keypair::from_seed(&[0x53; 32]);
    let trust = receipt_trust::receipt_trust(&keypair)
        .unwrap_or_else(|error| panic!("receipt trust: {error}"));
    let receipt_store = SqliteReceiptStore::open(&path, trust)
        .unwrap_or_else(|error| panic!("open receipt store: {error}"));
    let receipt = ChioReceipt::sign(
        ChioReceiptBody {
            id: "security-cohosted-receipt".to_owned(),
            timestamp: 1,
            capability_id: "security-cohosted-capability".to_owned(),
            tool_server: "cohosted-server".to_owned(),
            tool_name: "cohosted-tool".to_owned(),
            action: ToolCallAction::from_parameters(serde_json::json!({}))
                .unwrap_or_else(|error| panic!("tool action: {error}")),
            decision: Some(Decision::Allow),
            receipt_kind: ReceiptKind::MediatedDecision,
            boundary_class: BoundaryClass::Prevent,
            observation_outcome: None,
            tool_origin: ToolOrigin::CallerExecuted,
            redaction_mode: RedactionMode::None,
            actor_chain: Vec::new(),
            content_hash: "content".to_owned(),
            policy_hash: "policy".to_owned(),
            evidence: Vec::new(),
            metadata: None,
            trust_level: TrustLevel::default(),
            tenant_id: Some("tenant-a".to_owned()),
            signer: keypair.public_key().id(),
            subject: None,
        },
        &RoleSigner::new(AuthorityRole::Receipt, Arc::new(keypair.clone())),
    )
    .unwrap_or_else(|error| panic!("sign receipt: {error}"));
    receipt_store
        .append_chio_receipt_returning_seq(&receipt)
        .unwrap_or_else(|error| panic!("append receipt: {error}"));
    drop(receipt_store);

    for _ in 0..2 {
        assert_eq!(
            require_error(SqliteSecurityStateStore::open(&path)).kind(),
            PortErrorKind::IntegrityFailure
        );
    }

    let connection = rusqlite::Connection::open(&path)
        .unwrap_or_else(|error| panic!("reopen database: {error}"));
    let receipt_id: String = connection
        .query_row(
            "SELECT receipt_id FROM chio_tool_receipts WHERE receipt_id = ?1",
            rusqlite::params![receipt.id.as_str()],
            |row| row.get(0),
        )
        .unwrap_or_else(|error| panic!("load existing receipt: {error}"));
    assert_eq!(receipt_id, receipt.id);
}
