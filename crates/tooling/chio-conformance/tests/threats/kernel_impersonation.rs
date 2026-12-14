// Threat test for threat ID `kernel_impersonation`.
//
// Threat: kernel_impersonation (Kernel impersonation).
// Surfaces: hosted_mcp, native_chio.
//
// Coverage strategy: import the production body-only signing primitive
// `chio_kernel_core::sign_receipt_relaying_trusted_body` and the
// `chio_core::receipt::body::ChioReceipt::verify_signature` verifier
// directly. (The sibling WYSIWYS recompute gate that closes render-A/sign-B
// lives in `chio_kernel_core::sign_receipt` and is covered by the
// `chio-kernel-core` `tests/portable_build.rs` suite; this threat targets the
// orthogonal signer-key impersonation guard, which both primitives share.)
// Three attacker models are exercised:
//
//   1. Mint-side impersonation. Build a `ChioReceiptBody` whose
//      `signer` field names the legitimate kernel key id. Pass a Receipt
//      role signer whose actual key is the attacker key. The production
//      signing primitive MUST refuse with
//      `ReceiptSigningError::SignerKeyMismatch`.
//
//   2. Verify-side impersonation. Sign a receipt with the attacker key and
//      then rewrite the `signer` field to name the kernel key. Verification
//      under the pinned kernel key MUST fail: the signature covers the
//      attacker key id.
//
//   3. Wrong role. A kernel key bound to another authority role MUST NOT
//      be accepted as a receipt signer.
//
// Production call sites:
//   `crates/kernel/chio-kernel-core/src/receipts.rs`
//     (`ReceiptSigner::new`, `sign_receipt_relaying_trusted_body`).
//   `crates/core/chio-core-types/src/receipt/body.rs`
//     (`ChioReceipt::verify_signature`).

use std::sync::Arc;

use chio_core::crypto::{AuthorityRole, KeyId, Keypair, PublicKey, RoleSigner};
use chio_core::receipt::{body::ChioReceiptBody, decision::Decision, decision::ToolCallAction};
use chio_kernel_core::receipts::{
    sign_receipt_relaying_trusted_body, ReceiptSigner, ReceiptSigningError,
};

fn role_signer(key: &Keypair, role: AuthorityRole) -> RoleSigner {
    RoleSigner::new(role, Arc::new(key.clone()))
}

fn receipt_signer(signer: &RoleSigner) -> ReceiptSigner<'_> {
    match ReceiptSigner::new(signer) {
        Ok(signer) => signer,
        Err(err) => panic!("receipt role signer refused: {err:?}"),
    }
}

fn sample_body(signer: KeyId) -> ChioReceiptBody {
    let action = match ToolCallAction::from_parameters(serde_json::json!({"path": "/tmp/x"})) {
        Ok(action) => action,
        Err(err) => panic!("ToolCallAction::from_parameters: {err}"),
    };
    ChioReceiptBody {
        id: "rcpt-test-001".to_string(),
        timestamp: 1_700_000_000,
        capability_id: "cap-test-001".to_string(),
        tool_server: "fs".to_string(),
        tool_name: "read_file".to_string(),
        action,
        decision: Some(Decision::Allow),
        receipt_kind: Default::default(),
        boundary_class: Default::default(),
        observation_outcome: None,
        tool_origin: Default::default(),
        redaction_mode: Default::default(),
        actor_chain: Vec::new(),
        content_hash: "0".repeat(64),
        policy_hash: "1".repeat(64),
        evidence: Vec::new(),
        metadata: None,
        trust_level: Default::default(),
        tenant_id: None,
        signer,
        subject: None,
    }
}

fn verify(receipt: &chio_core::receipt::body::ChioReceipt, pinned: &PublicKey) -> bool {
    matches!(receipt.verify_signature(pinned), Ok(true))
}

#[test]
fn threat_kernel_impersonation_signing_with_mismatched_key_rejected() {
    // covers: kernel_impersonation
    //
    // Attacker scenario: the attacker controls a Receipt role signer
    // but tries to mint a receipt that names the kernel key. The
    // production sign_receipt guard MUST reject.
    let kernel_kp = Keypair::generate();
    let attacker_kp = Keypair::generate();
    assert_ne!(kernel_kp.public_key(), attacker_kp.public_key());

    let body = sample_body(kernel_kp.public_key().id());
    let attacker = role_signer(&attacker_kp, AuthorityRole::Receipt);

    let err = match sign_receipt_relaying_trusted_body(body, &receipt_signer(&attacker)) {
        Ok(_) => panic!(
            "production signing primitive MUST reject when body.signer \
             does not name the signer's key; got Ok"
        ),
        Err(err) => err,
    };
    assert!(
        matches!(err, ReceiptSigningError::SignerKeyMismatch),
        "expected ReceiptSigningError::SignerKeyMismatch, got {err:?}"
    );
}

#[test]
fn threat_kernel_impersonation_tampered_signer_field_fails_verification() {
    // covers: kernel_impersonation
    //
    // Attacker scenario: the attacker signs a receipt with its own key
    // and then rewrites the on-the-wire `signer` field to name the
    // kernel key. Verification under the pinned kernel key MUST fail.
    let kernel_kp = Keypair::generate();
    let attacker_kp = Keypair::generate();
    assert_ne!(kernel_kp.public_key(), attacker_kp.public_key());

    let attacker = role_signer(&attacker_kp, AuthorityRole::Receipt);
    let attacker_body = sample_body(attacker_kp.public_key().id());
    let mut tampered =
        match sign_receipt_relaying_trusted_body(attacker_body, &receipt_signer(&attacker)) {
            Ok(receipt) => receipt,
            Err(err) => panic!("attacker self-signed receipt failed to sign: {err:?}"),
        };
    assert!(
        verify(&tampered, &attacker_kp.public_key()),
        "self-consistent attacker receipt must verify under its own key before tampering"
    );
    assert!(
        !verify(&tampered, &kernel_kp.public_key()),
        "attacker receipt MUST NOT verify under the pinned kernel key"
    );

    tampered.signer = kernel_kp.public_key().id();
    assert!(
        !verify(&tampered, &kernel_kp.public_key()),
        "production ChioReceipt::verify_signature MUST refuse a receipt whose signer field was swapped to impersonate the kernel"
    );
}

#[test]
fn threat_kernel_impersonation_non_receipt_role_signer_refused() {
    // covers: kernel_impersonation
    //
    // A kernel key bound to the Capability role cannot sign receipts.
    let kernel_kp = Keypair::generate();
    let capability = role_signer(&kernel_kp, AuthorityRole::Capability);
    match ReceiptSigner::new(&capability) {
        Ok(_) => panic!("a Capability role signer MUST NOT be accepted as a receipt signer"),
        Err(err) => assert!(
            matches!(
                err,
                ReceiptSigningError::RoleMismatch {
                    role: AuthorityRole::Capability
                }
            ),
            "expected RoleMismatch, got {err:?}"
        ),
    }
}

#[test]
fn threat_kernel_impersonation_genuine_receipt_round_trips() {
    // covers: kernel_impersonation
    //
    // Sanity arm: a body whose signer matches the Receipt role signer
    // produces a receipt that verifies under that pinned key. This
    // guards against a false-positive deny path.
    let kernel_kp = Keypair::generate();
    let kernel = role_signer(&kernel_kp, AuthorityRole::Receipt);
    let body = sample_body(kernel_kp.public_key().id());

    let receipt = match sign_receipt_relaying_trusted_body(body, &receipt_signer(&kernel)) {
        Ok(r) => r,
        Err(err) => panic!("legitimate sign_receipt_relaying_trusted_body failed: {err:?}"),
    };
    assert!(
        verify(&receipt, &kernel_kp.public_key()),
        "legitimate receipt must verify (otherwise the mismatch guard is over-rejecting)"
    );
}
