use chio_core::crypto::Keypair;
use chio_core::receipt::body::{ChioReceipt, ChioReceiptBody};
use chio_core::receipt::decision::{Decision, ToolCallAction};

use super::*;

fn receipt_signed_by(id: &str, keypair: &Keypair) -> ChioReceipt {
    ChioReceipt::sign(
        ChioReceiptBody {
            id: id.to_string(),
            timestamp: 1,
            capability_id: "cap-1".to_string(),
            tool_server: "shell".to_string(),
            tool_name: "bash".to_string(),
            action: ToolCallAction::from_parameters(serde_json::json!({})).unwrap(),
            decision: Some(Decision::Allow),
            receipt_kind: Default::default(),
            boundary_class: Default::default(),
            observation_outcome: None,
            tool_origin: Default::default(),
            redaction_mode: Default::default(),
            actor_chain: Vec::new(),
            content_hash: "content-1".to_string(),
            policy_hash: "policy-1".to_string(),
            evidence: Vec::new(),
            metadata: None,
            trust_level: chio_core::receipt::kinds::TrustLevel::default(),
            tenant_id: None,
            kernel_key: keypair.public_key(),
            bbs_projection_version: None,
        },
        keypair,
    )
    .unwrap()
}

#[test]
fn an_empty_kernel_set_is_not_representable() {
    assert_eq!(
        TrustedKernelKeys::new(Vec::new()),
        Err(ReceiptTrustError::TrustedKernelSetEmpty)
    );
}

#[test]
fn receipt_from_an_enrolled_kernel_verifies() {
    let kernel = Keypair::generate();
    let trusted = TrustedKernelKeys::new([kernel.public_key()]).unwrap();
    let receipt = receipt_signed_by("rcpt-enrolled", &kernel);
    assert_eq!(trusted.verify_tool_receipt(&receipt), Ok(()));
}

#[test]
fn receipt_with_a_valid_self_signature_under_an_unenrolled_key_is_refused() {
    let enrolled = Keypair::generate();
    let unenrolled = Keypair::generate();
    let trusted = TrustedKernelKeys::new([enrolled.public_key()]).unwrap();
    let receipt = receipt_signed_by("rcpt-self-signed", &unenrolled);
    assert_eq!(receipt.verify_integrity_embedded_key().ok(), Some(true));
    assert_eq!(
        trusted.verify_tool_receipt(&receipt),
        Err(ReceiptTrustError::UnenrolledKernelKey {
            receipt_id: "rcpt-self-signed".to_string()
        })
    );
}

#[test]
fn receipt_naming_an_enrolled_key_but_signed_by_another_key_is_refused() {
    let enrolled = Keypair::generate();
    let other = Keypair::generate();
    let trusted = TrustedKernelKeys::new([enrolled.public_key()]).unwrap();
    let mut receipt = receipt_signed_by("rcpt-mismatched-key", &other);
    receipt.kernel_key = enrolled.public_key();
    assert_eq!(
        trusted.verify_tool_receipt(&receipt),
        Err(ReceiptTrustError::InvalidSignature {
            receipt_id: "rcpt-mismatched-key".to_string()
        })
    );
}

#[test]
fn refusals_do_not_echo_key_material() {
    let enrolled = Keypair::generate();
    let unenrolled = Keypair::generate();
    let trusted = TrustedKernelKeys::new([enrolled.public_key()]).unwrap();
    let receipt = receipt_signed_by("rcpt-no-echo", &unenrolled);
    let message = trusted
        .verify_tool_receipt(&receipt)
        .unwrap_err()
        .in_signed_artifact()
        .to_string();
    assert!(!message.contains(&unenrolled.public_key().to_hex()));
    assert!(!message.contains(&enrolled.public_key().to_hex()));
    assert!(message.contains("rcpt-no-echo"));
}

#[test]
fn kernel_key_id_is_the_sha256_of_the_wire_key_and_indexes_membership() {
    let kernel = Keypair::generate();
    let key = kernel.public_key();
    let id = KernelKeyId::of(&key);
    assert_eq!(
        id.to_hex(),
        chio_core::hashing::sha256_hex(key.to_hex().as_bytes())
    );
    assert_eq!(id.to_hex().len(), 64);
    let trusted = TrustedKernelKeys::single(key.clone());
    assert_eq!(trusted.ids().copied().collect::<Vec<_>>(), vec![id]);
    assert_eq!(trusted.enrolled(&key), Some(&key));
    assert_eq!(
        trusted.id_json_array(),
        serde_json::json!([id.to_hex()]).to_string()
    );
}
