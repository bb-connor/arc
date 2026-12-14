//! Verify a parent receipt under an independently installed Receipt pin.

use super::*;
use chio_core_types::crypto::{AuthorityRole, KeySet, RoleKeyResolver};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn signed_parent() -> TestResult<(LocalReceiptArtifact, PublicKey)> {
    let foreign = make_kernel(make_config());
    let snapshot = foreign.authority_snapshot();
    let frozen = snapshot.authorities().freeze(AuthorityRole::Receipt)?;
    let key = frozen
        .original_receipt_key(snapshot.authorities())
        .ok_or("missing original Receipt key")?;
    assert!(snapshot.matches_active_key(AuthorityRole::Receipt, key));
    let content = br#"{"result":"parent"}"#;
    let receipt = foreign.build_and_sign_receipt(
        &snapshot,
        None,
        ReceiptParams {
            request_id: Some("parent-receipt-request"),
            capability_id: "parent-receipt-capability",
            subject: None,
            tool_name: "read_file",
            server_id: "srv-a",
            decision: Decision::Allow,
            action: ToolCallAction::from_parameters(serde_json::json!({"path": "/allowed"}))?,
            content_hash: sha256_hex(content),
            canonical_content: content.to_vec(),
            metadata: None,
            timestamp: 1_800_000_000,
            trust_level: chio_core::receipt::kinds::TrustLevel::Mediated,
            tenant_id: None,
        },
    )?;
    assert_eq!(receipt.signer, frozen.key_id());
    let parent = LocalReceiptArtifact::Tool(Box::new(receipt));
    assert!(parent.verify_signature(&snapshot)?);
    Ok((parent, key.clone()))
}

fn assert_untrusted(parent: &LocalReceiptArtifact, local: &ChioKernel) -> TestResult {
    let error = parent
        .verify_signature(&local.authority_snapshot())
        .err()
        .ok_or("a parent receipt from another kernel was accepted")?;
    assert!(
        matches!(&error, KernelError::GovernedTransactionDenied(reason)
            if reason == "governed call_chain parent receipt signer is not trusted"),
        "{error:?}"
    );
    Ok(())
}

#[test]
fn local_parent_receipt_signed_by_another_kernel_is_refused() -> TestResult {
    let (parent, key) = signed_parent()?;
    assert_untrusted(&parent, &make_kernel(make_config()))?;

    let mut config = make_config();
    config.verify_only_keys.insert(
        AuthorityRole::Receipt,
        KeySet::from_untrusted_keys([key.clone()])?,
    );
    let historical = make_kernel(config).authority_snapshot();
    assert!(!historical.matches_active_key(AuthorityRole::Receipt, &key));
    assert!(parent.verify_signature(&historical)?);
    Ok(())
}

#[test]
fn capability_issuer_key_cannot_sign_a_parent_receipt() -> TestResult {
    let (parent, key) = signed_parent()?;
    let mut config = make_config();
    config.capability_issuers = KeySet::from_untrusted_keys([key.clone()])?;
    let local = make_kernel(config);
    let snapshot = local.authority_snapshot();
    let issuer = snapshot
        .current_capability_issuer(&key.id())
        .ok_or("external issuer was not installed")?;
    assert_eq!(issuer.as_bytes(), key.as_bytes());
    assert!(snapshot
        .resolve(AuthorityRole::Receipt, &key.id())
        .is_none());
    assert_untrusted(&parent, &local)
}
