use chio_core_types::crypto::{
    sha256_hex, DisjointRoleKeys, KeyId, Keypair, PublicKey, RoleSigner,
};
use chio_core_types::receipt::{
    body::ChioReceiptBody,
    decision::ToolCallAction,
    kinds::{BoundaryClass, ReceiptKind, RedactionMode, ToolOrigin, TrustLevel},
};

use super::*;

fn signed(request: &str, decision: Decision) -> Fallible<Value> {
    signed_by(19, "reader", request, decision)
}

fn signed_by(seed: u8, server: &str, request: &str, decision: Decision) -> Fallible<Value> {
    let key = Keypair::from_seed(&[seed; 32]);
    let body = ChioReceiptBody {
        id: request.into(),
        timestamp: 1_700_000_000,
        capability_id: "cap-1".into(),
        tool_server: server.into(),
        tool_name: "stat".into(),
        action: ToolCallAction::from_parameters(json!({"path": "README.md"}))?,
        decision: Some(decision),
        receipt_kind: ReceiptKind::MediatedDecision,
        boundary_class: BoundaryClass::Prevent,
        observation_outcome: None,
        tool_origin: ToolOrigin::CallerExecuted,
        redaction_mode: RedactionMode::None,
        actor_chain: Vec::new(),
        content_hash: sha256_hex(b"null"),
        policy_hash: sha256_hex(b"policy"),
        evidence: Vec::new(),
        metadata: Some(json!({"receipt_context": {"request_id": request}})),
        trust_level: TrustLevel::Mediated,
        tenant_id: None,
        signer: key.public_key().id(),
        subject: None,
    };
    let receipt = ChioReceipt::sign(
        body,
        &RoleSigner::new(AuthorityRole::Receipt, std::sync::Arc::new(key)),
    )?;
    Ok(serde_json::to_value(receipt)?)
}

fn budget_denial() -> Decision {
    Decision::Deny {
        reason: "invocation budget exhausted for capability cap-1".to_owned(),
        guard: "kernel".to_owned(),
    }
}

#[test]
fn verifies_distinct_signed_allows_and_exact_budget_denials() -> Fallible<()> {
    let receipts = vec![
        signed("allow", Decision::Allow)?,
        signed("deny", budget_denial())?,
    ];
    assert_eq!(
        verify_counts(receipts, "cap-1", "reader", &pins(19)?)?,
        (1, 1)
    );
    Ok(())
}

#[test]
fn rejects_tampering_duplicates_and_foreign_or_unrelated_decisions() -> Fallible<()> {
    let valid = signed("one", budget_denial())?;
    assert!(verify_counts(
        vec![valid.clone(), valid.clone()],
        "cap-1",
        "reader",
        &pins(19)?
    )
    .is_err());
    assert!(verify_counts(vec![valid.clone()], "cap-2", "reader", &pins(19)?).is_err());
    assert!(verify_counts(vec![valid.clone()], "cap-1", "writer", &pins(19)?).is_err());
    let mut altered = valid;
    altered["decision"]["reason"] = json!("forged reason");
    assert!(verify_counts(vec![altered], "cap-1", "reader", &pins(19)?).is_err());
    let other = signed(
        "two",
        Decision::Deny {
            reason: "authority unavailable".to_owned(),
            guard: "kernel".to_owned(),
        },
    )?;
    assert!(verify_counts(vec![other], "cap-1", "reader", &pins(19)?).is_err());
    // Different signatures and receipt IDs cannot double-count one invocation.
    let first = signed("same-request", Decision::Allow)?;
    let second = signed("same-request", budget_denial())?;
    assert!(verify_counts(vec![first, second], "cap-1", "reader", &pins(19)?).is_err());
    Ok(())
}

fn pins(seed: u8) -> Fallible<DisjointRoleKeys> {
    Ok(DisjointRoleKeys::from_pins([(
        AuthorityRole::Receipt,
        Keypair::from_seed(&[seed; 32]).public_key(),
    )])?)
}

#[test]
fn budget_receipt_from_unpinned_key_is_refused() -> Fallible<()> {
    let receipt = signed("allow", Decision::Allow)?;
    assert!(verify_counts(vec![receipt], "cap-1", "reader", &pins(20)?).is_err());
    Ok(())
}

#[test]
fn writer_cannot_sign_a_reader_budget_receipt() -> Fallible<()> {
    let writer = signed_by(20, "writer", "writer-call", Decision::Allow)?;
    assert_eq!(
        verify_counts(vec![writer], "cap-1", "writer", &pins(20)?)?,
        (1, 0)
    );

    let claim = signed_by(20, "reader", "reader-call", Decision::Allow)?;
    let receipt: ChioReceipt = serde_json::from_value(claim.clone())?;
    assert!(receipt.verify_signature(&Keypair::from_seed(&[20; 32]).public_key())?);
    let result = verify_counts(vec![claim], "cap-1", "reader", &pins(19)?);
    assert!(matches!(result, Err(error) if error.to_string() == "unresolved receipt signer"));
    Ok(())
}

#[test]
fn swarm_pin_does_not_authorize_a_receipt() -> Fallible<()> {
    let receipt = signed("allow", Decision::Allow)?;
    let keys = DisjointRoleKeys::from_pins([(
        AuthorityRole::Swarm,
        Keypair::from_seed(&[19; 32]).public_key(),
    )])?;
    let result = verify_counts(vec![receipt], "cap-1", "reader", &keys);
    assert!(matches!(result, Err(error) if error.to_string() == "unresolved receipt signer"));
    Ok(())
}

#[test]
fn resolver_returning_a_different_signer_is_refused() -> Fallible<()> {
    struct WrongKey(PublicKey);
    impl RoleKeyResolver for WrongKey {
        fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey> {
            assert_eq!(role, AuthorityRole::Receipt);
            assert_eq!(*id, Keypair::from_seed(&[19; 32]).public_key().id());
            Some(self.0.clone())
        }
    }
    let receipt = signed("allow", Decision::Allow)?;
    let keys = WrongKey(Keypair::from_seed(&[20; 32]).public_key());
    let result = verify_counts(vec![receipt], "cap-1", "reader", &keys);
    assert!(matches!(
        result,
        Err(error) if matches!(
            error.downcast_ref::<chio_core_types::Error>(),
            Some(chio_core_types::Error::SignerKeyMismatch)
        )
    ));
    Ok(())
}

#[test]
fn budget_receipt_id_must_match_signed_body() -> Fallible<()> {
    let mut receipt = signed("allow", Decision::Allow)?;
    receipt["id"] = json!("forged");
    assert!(verify_counts(vec![receipt], "cap-1", "reader", &pins(19)?).is_err());
    Ok(())
}
