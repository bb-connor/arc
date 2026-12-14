use super::{verify_append_input, ChioReceipt, ReceiptStoreError, TrustedKernelKeys};
use chio_core::canonical::canonical_json_bytes;
use chio_core::crypto::{sha256_hex, AuthorityRole, DisjointRoleKeys, Keypair, RoleSigner};
use chio_core::receipt::body::ChioReceiptBody;
use chio_core::receipt::decision::{Decision, ToolCallAction};
use std::sync::Arc;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn trusted_keys() -> TestResult<TrustedKernelKeys> {
    let pin = Keypair::from_seed(&[31; 32]).public_key();
    let enrolled = DisjointRoleKeys::from_pins([(AuthorityRole::Receipt, pin.clone())])?;
    Ok(TrustedKernelKeys::new([pin], &enrolled)?)
}

fn action() -> TestResult<ToolCallAction> {
    Ok(ToolCallAction::from_parameters(serde_json::json!({
        "amount": u64::MAX
    }))?)
}

fn signed(seed: u8, action: ToolCallAction) -> TestResult<ChioReceipt> {
    let key = Keypair::from_seed(&[seed; 32]);
    let body = ChioReceiptBody {
        id: String::new(),
        timestamp: 42,
        capability_id: "approval".into(),
        tool_server: "billing".into(),
        tool_name: "quote".into(),
        action,
        decision: Some(Decision::Allow),
        receipt_kind: Default::default(),
        boundary_class: Default::default(),
        observation_outcome: None,
        tool_origin: Default::default(),
        redaction_mode: Default::default(),
        actor_chain: Vec::new(),
        content_hash: sha256_hex(b"quote"),
        policy_hash: sha256_hex(b"policy"),
        evidence: Vec::new(),
        metadata: None,
        trust_level: Default::default(),
        tenant_id: None,
        signer: key.public_key().id(),
        subject: None,
    };
    let signer = RoleSigner::new(AuthorityRole::Receipt, Arc::new(key));
    Ok(ChioReceipt::sign(body, &signer)?)
}

#[test]
fn append_binds_both_writer_encodings_without_rounding_amounts() -> TestResult {
    let trusted = trusted_keys()?;
    let receipt = signed(31, action()?)?;
    let typed = serde_json::to_string(&receipt)?;
    let canonical = String::from_utf8(canonical_json_bytes(&receipt)?)?;
    assert_ne!(typed, canonical);
    for raw in [typed, canonical] {
        verify_append_input(&receipt, &raw, &trusted)?;
        let changed = raw.replace(&u64::MAX.to_string(), &(u64::MAX - 1).to_string());
        assert_ne!(raw, changed);
        for different in [changed, format!("{raw}\n")] {
            assert!(matches!(
                verify_append_input(&receipt, &different, &trusted),
                Err(ReceiptStoreError::Conflict(_))
            ));
        }
    }
    Ok(())
}

#[test]
fn append_rejects_an_unenrolled_key_and_a_substituted_raw_signature() -> TestResult {
    let trusted = trusted_keys()?;
    let other = signed(32, action()?)?;
    assert!(verify_append_input(&other, &serde_json::to_string(&other)?, &trusted).is_err());

    let receipt = signed(31, action()?)?;
    let mut changed = receipt.clone();
    changed.signature = other.signature;
    let raw = serde_json::to_string(&changed)?;
    assert!(verify_append_input(&receipt, &raw, &trusted).is_err());
    assert!(verify_append_input(&changed, &raw, &trusted).is_err());
    Ok(())
}

#[test]
fn append_checks_the_action_even_under_a_valid_signature() -> TestResult {
    let trusted = trusted_keys()?;
    let mut mismatched = action()?;
    mismatched.parameters = serde_json::json!({"amount": 1});
    let receipt = signed(31, mismatched)?;
    assert!(receipt.verify_signature(&Keypair::from_seed(&[31; 32]).public_key())?);
    assert!(!receipt.action.verify_hash()?);
    assert!(verify_append_input(&receipt, &serde_json::to_string(&receipt)?, &trusted).is_err());
    Ok(())
}
