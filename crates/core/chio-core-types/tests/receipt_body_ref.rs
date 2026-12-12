//! A body reference identifies content. Acceptance also requires a pinned signature.

use std::sync::Arc;

use chio_core_types::receipt::{
    body::{ChioReceipt, ChioReceiptBody},
    child_receipt_body_ref,
    decision::{Decision, ToolCallAction},
    kinds::{BoundaryClass, ReceiptKind, RedactionMode, ToolOrigin, TrustLevel},
    lineage::{ChildRequestReceipt, ChildRequestReceiptBody},
    receipt_body_ref,
};
use chio_core_types::session::{OperationKind, OperationTerminalState, RequestId, SessionId};
use chio_core_types::{
    canonical_json_bytes, sha256_hex, AuthorityRole, Error, Hash, Keypair, PublicKey, Result,
    RoleSigner, Signature,
};
use sha2::{Digest, Sha256};

fn receipt_signer() -> (RoleSigner, PublicKey) {
    let key = Keypair::from_seed(&[17; 32]);
    let pin = key.public_key();
    (RoleSigner::new(AuthorityRole::Receipt, Arc::new(key)), pin)
}

fn receipt_body(pin: &PublicKey) -> Result<ChioReceiptBody> {
    Ok(ChioReceiptBody {
        id: "request-1".into(),
        timestamp: 1_710_000_000,
        capability_id: "cap-1".into(),
        tool_server: "files".into(),
        tool_name: "read".into(),
        action: ToolCallAction::from_parameters(serde_json::json!({"path": "example.txt"}))?,
        decision: Some(Decision::Allow),
        receipt_kind: ReceiptKind::MediatedDecision,
        boundary_class: BoundaryClass::Prevent,
        observation_outcome: None,
        tool_origin: ToolOrigin::CallerExecuted,
        redaction_mode: RedactionMode::None,
        actor_chain: Vec::new(),
        content_hash: sha256_hex(br#"{"ok":true}"#),
        policy_hash: sha256_hex(b"policy"),
        evidence: Vec::new(),
        metadata: Some(serde_json::json!({"z": 1, "a": "é"})),
        trust_level: TrustLevel::default(),
        tenant_id: Some("tenant-1".into()),
        kernel_key: pin.clone(),
        bbs_projection_version: None,
    })
}

fn child_body(pin: &PublicKey) -> ChildRequestReceiptBody {
    ChildRequestReceiptBody {
        id: "child-receipt-1".into(),
        timestamp: 1_710_000_001,
        session_id: SessionId::new("session-1"),
        parent_request_id: RequestId::new("request-1"),
        request_id: RequestId::new("child-1"),
        operation_kind: OperationKind::CreateMessage,
        terminal_state: OperationTerminalState::Completed,
        outcome_hash: sha256_hex(b"message"),
        policy_hash: sha256_hex(b"policy"),
        metadata: Some(serde_json::json!({"z": 2, "a": true})),
        kernel_key: pin.clone(),
    }
}

fn corrupt(signature: &Signature) -> Result<Signature> {
    let mut bytes = *signature.as_bytes();
    bytes[0] ^= 1;
    Signature::from_bytes(&bytes)
}

#[test]
fn receipt_body_ref_is_body_only() -> Result<()> {
    let (signer, pin) = receipt_signer();
    // Sign the same input twice. Signing binds the request nonce and computes the id.
    let body = receipt_body(&pin)?;
    let first = ChioReceipt::sign(body.clone(), &signer)?;
    let second = ChioReceipt::sign(body, &signer)?;
    assert!(first.verify_signature(&pin)?);
    assert!(second.verify_signature(&pin)?);
    assert_ne!(first.signature, second.signature);
    assert_eq!(
        canonical_json_bytes(&first.body())?,
        canonical_json_bytes(&second.body())?
    );
    let reference = receipt_body_ref(&first)?;
    assert_eq!(reference, receipt_body_ref(&second)?);
    let other = Keypair::from_seed(&[18; 32]).public_key();
    assert!(matches!(
        first.verify_signature(&other),
        Err(Error::SignerKeyMismatch)
    ));

    let mut bad_signature = first.clone();
    bad_signature.signature = corrupt(&first.signature)?;
    assert_eq!(reference, receipt_body_ref(&bad_signature)?);
    assert!(!bad_signature.verify_signature(&pin)?);

    let mut bad_body = first;
    bad_body.tool_name = "write".into();
    assert_ne!(reference, receipt_body_ref(&bad_body)?);
    assert!(!bad_body.verify_signature(&pin)?);
    Ok(())
}

#[test]
fn child_receipt_body_ref_is_body_only() -> Result<()> {
    let (signer, pin) = receipt_signer();
    let body = child_body(&pin);
    let first = ChildRequestReceipt::sign(body.clone(), &signer)?;
    let second = ChildRequestReceipt::sign(body, &signer)?;
    assert!(first.verify_signature(&pin)?);
    assert!(second.verify_signature(&pin)?);
    assert_ne!(first.signature, second.signature);
    assert_eq!(
        canonical_json_bytes(&first.body())?,
        canonical_json_bytes(&second.body())?
    );
    let reference = child_receipt_body_ref(&first)?;
    assert_eq!(reference, child_receipt_body_ref(&second)?);
    let other = Keypair::from_seed(&[18; 32]).public_key();
    assert!(matches!(
        first.verify_signature(&other),
        Err(Error::SignerKeyMismatch)
    ));

    let mut bad_signature = first.clone();
    bad_signature.signature = corrupt(&first.signature)?;
    assert_eq!(reference, child_receipt_body_ref(&bad_signature)?);
    assert!(!bad_signature.verify_signature(&pin)?);

    let mut bad_body = first;
    bad_body.parent_request_id = RequestId::new("different-parent");
    assert_ne!(reference, child_receipt_body_ref(&bad_body)?);
    assert!(!bad_body.verify_signature(&pin)?);
    Ok(())
}

#[test]
fn receipt_body_ref_domain_differs_from_child_receipt_body_ref() -> Result<()> {
    let (signer, pin) = receipt_signer();
    let receipt = ChioReceipt::sign(receipt_body(&pin)?, &signer)?;
    let child = ChildRequestReceipt::sign(child_body(&pin), &signer)?;
    assert!(receipt.verify_signature(&pin)?);
    assert!(child.verify_signature(&pin)?);

    // Swap domains over identical body bytes so differing body shapes cannot
    // hide a shared or reversed domain. Each expected prefix ends in one NUL.
    let parent_domain: &[u8] = b"chio.kernel.receipt-body-ref.v1\0";
    let child_domain: &[u8] = b"chio.kernel.child-receipt-body-ref.v1\0";
    for (actual, body, expected, wrong) in [
        (
            receipt_body_ref(&receipt)?,
            canonical_json_bytes(&receipt.body())?,
            parent_domain,
            child_domain,
        ),
        (
            child_receipt_body_ref(&child)?,
            canonical_json_bytes(&child.body())?,
            child_domain,
            parent_domain,
        ),
    ] {
        let digest = |prefix: &[u8]| {
            Hash::from_bytes(Sha256::digest([prefix, body.as_slice()].concat()).into())
        };
        assert_eq!(actual, digest(expected));
        assert_ne!(actual, digest(wrong));
        assert_ne!(actual, digest(&expected[..expected.len() - 1]));
        assert_ne!(actual, digest(&[expected, b"\0".as_slice()].concat()));
    }
    Ok(())
}
