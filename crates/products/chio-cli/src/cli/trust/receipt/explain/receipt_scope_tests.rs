use super::{
    explain_authority_line, explain_receipt_value, verify_receipt_signer, AuthorityRole,
    DisjointRoleKeys, KeyId, PublicKey, RoleKeyResolver, SCOPE_INTEGRITY_ONLY,
    SCOPE_TRUSTED_KERNEL_AUTHORITY, SCOPE_UNTRUSTED_KERNEL_KEY,
};
use chio_core::crypto::{Keypair, RoleSigner};
use chio_core::receipt::body::{ChioReceipt, ChioReceiptBody};
use chio_core::receipt::decision::{Decision, ToolCallAction};
use chio_core::receipt::kinds::{
    BoundaryClass, ReceiptKind, RedactionMode, ToolOrigin, TrustLevel,
};
use serde_json::{json, Value};
use std::cell::Cell;
use std::sync::Arc;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn sign(decision: Decision) -> TestResult<(PublicKey, ChioReceipt)> {
    let pair = Keypair::generate();
    let pin = pair.public_key();
    let signer = RoleSigner::new(AuthorityRole::Receipt, Arc::new(pair));
    let body = ChioReceiptBody {
        id: "explain-scope".into(),
        timestamp: 42,
        capability_id: "test-capability".into(),
        tool_server: "example".into(),
        tool_name: "echo".into(),
        action: ToolCallAction::from_parameters(json!({"message":"one"}))?,
        decision: Some(decision),
        receipt_kind: ReceiptKind::MediatedDecision,
        boundary_class: BoundaryClass::Prevent,
        observation_outcome: None,
        tool_origin: ToolOrigin::CallerExecuted,
        redaction_mode: RedactionMode::None,
        actor_chain: Vec::new(),
        content_hash: chio_core::sha256_hex(b"content"),
        policy_hash: chio_core::sha256_hex(b"policy"),
        evidence: Vec::new(),
        metadata: None,
        trust_level: TrustLevel::Mediated,
        tenant_id: None,
        signer: pin.id(),
        subject: None,
    };
    Ok((pin, ChioReceipt::sign(body, &signer)?))
}

fn report(receipt: &ChioReceipt, pins: &[PublicKey]) -> TestResult<Value> {
    Ok(explain_receipt_value(
        &receipt.id,
        serde_json::to_value(receipt)?,
        1,
        2,
        pins,
    )?)
}

struct CountingResolver {
    keys: DisjointRoleKeys,
    calls: Cell<usize>,
}

impl RoleKeyResolver for CountingResolver {
    fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey> {
        assert_eq!(role, AuthorityRole::Receipt);
        self.calls.set(self.calls.get() + 1);
        self.keys.resolve(role, id)
    }
}

#[test]
fn unknown_and_wrong_role_use_one_lookup_and_no_signature_check() -> TestResult {
    let pin = Keypair::generate().public_key();
    for pins in [vec![], vec![(AuthorityRole::Checkpoint, pin.clone())]] {
        let resolver = CountingResolver {
            keys: DisjointRoleKeys::from_pins(pins)?,
            calls: Cell::new(0),
        };
        let mut verified = false;
        let verdict = verify_receipt_signer(&resolver, &pin.id(), |_| {
            verified = true;
            Ok(true)
        });
        assert!(matches!(
            verdict,
            Err(chio_core::Error::UnresolvedSigner {
                role: AuthorityRole::Receipt
            })
        ));
        assert_eq!(resolver.calls.get(), 1);
        assert!(!verified);
    }
    Ok(())
}

#[test]
fn independent_pin_verifies_the_named_signer_and_rejects_duplicates() -> TestResult {
    let (pin, receipt) = sign(Decision::Allow)?;
    let other = Keypair::generate().public_key();
    let trusted = report(&receipt, &[other, pin.clone()])?;
    assert_eq!(trusted["scope"], SCOPE_TRUSTED_KERNEL_AUTHORITY);
    assert_eq!(trusted["signature_ok"], true);
    assert_eq!(trusted["receipt_id_ok"], true);
    assert_eq!(trusted["parameter_hash_ok"], true);
    assert_eq!(trusted["authorized"], true);
    assert_eq!(trusted["signer_key"], pin.id().to_hex());
    assert!(report(&receipt, &[pin.clone(), pin]).is_err());
    Ok(())
}

#[test]
fn unresolved_allow_does_not_claim_signature_integrity() -> TestResult {
    let (_, receipt) = sign(Decision::Allow)?;
    for (pins, scope) in [
        (vec![], SCOPE_INTEGRITY_ONLY),
        (
            vec![Keypair::generate().public_key()],
            SCOPE_UNTRUSTED_KERNEL_KEY,
        ),
    ] {
        let result = report(&receipt, &pins)?;
        assert_eq!(result["scope"], scope);
        assert_eq!(result["signature_ok"], false);
        assert_eq!(result["authorized"], false);
        assert_eq!(result["result"], "Unverified");
        assert!(explain_authority_line(&result).contains("unverified"));
    }
    Ok(())
}

#[test]
fn enrolled_key_does_not_authorize_a_replaced_signature_or_action() -> TestResult {
    let (pin, receipt) = sign(Decision::Allow)?;
    let (_, different) = sign(Decision::Allow)?;
    let mut altered = receipt.clone();
    altered.signature = different.signature;
    let pins = std::slice::from_ref(&pin);
    let bad_signature = report(&altered, pins)?;
    assert_eq!(bad_signature["receipt_id_ok"], true);
    assert_eq!(bad_signature["signature_ok"], false);
    assert_eq!(bad_signature["authorized"], false);
    assert_ne!(bad_signature["scope"], SCOPE_TRUSTED_KERNEL_AUTHORITY);

    let mut altered = receipt;
    altered.action.parameters = json!({"message":"two"});
    let bad_action = report(&altered, pins)?;
    assert_eq!(bad_action["parameter_hash_ok"], false);
    assert_eq!(bad_action["receipt_id_ok"], false);
    assert_eq!(bad_action["authorized"], false);
    Ok(())
}

#[test]
fn requested_identity_and_decision_are_separate_gates() -> TestResult {
    let (pin, receipt) = sign(Decision::Allow)?;
    let mismatch = explain_receipt_value("other", serde_json::to_value(receipt)?, 1, 2, &[pin])?;
    assert_eq!(mismatch["signature_ok"], true);
    assert_eq!(mismatch["receipt_id_ok"], false);
    assert_eq!(mismatch["authorized"], false);

    let (pin, receipt) = sign(Decision::Deny {
        reason: "refused".to_owned(),
        guard: "example".to_owned(),
    })?;
    let denied = report(&receipt, &[pin])?;
    assert_eq!(denied["scope"], SCOPE_TRUSTED_KERNEL_AUTHORITY);
    assert_eq!(denied["signature_ok"], true);
    assert_eq!(denied["authorized"], false);
    assert_eq!(denied["result"], "Denied");
    Ok(())
}

#[test]
fn a_substituted_resolution_is_refused_before_verification() {
    struct WrongKey(PublicKey);
    impl RoleKeyResolver for WrongKey {
        fn resolve(&self, _: AuthorityRole, _: &KeyId) -> Option<PublicKey> {
            Some(self.0.clone())
        }
    }
    let expected = Keypair::generate().public_key();
    let other = WrongKey(Keypair::generate().public_key());
    let mut verified = false;
    let verdict = verify_receipt_signer(&other, &expected.id(), |_| {
        verified = true;
        Ok(true)
    });
    assert!(matches!(verdict, Err(chio_core::Error::SignerKeyMismatch)));
    assert!(!verified);
}

#[test]
fn attached_public_material_cannot_enroll_an_offline_receipt() -> TestResult {
    let (pin, receipt) = sign(Decision::Allow)?;
    let mut attached = serde_json::to_value(&receipt)?;
    attached["kernel_key"] = json!(pin.to_text());
    assert!(explain_receipt_value(&receipt.id, attached, 1, 2, &[]).is_err());
    Ok(())
}
