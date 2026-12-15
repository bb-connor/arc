use chio_core::crypto::{Keypair, Signature, SIGNATURE_LEN};
use chio_test_support::prelude::*;

#[test]
fn control_plane_reexports_transaction_passport_verifier() {
    let issuer = Keypair::from_seed(&[7u8; 32]);
    let mut passport = chio_control_plane::transaction_passport::TransactionPassport {
        schema: "chio.transaction-passport.v1".to_string(),
        id: "passport-minimal-valid".to_string(),
        issued_at: "2026-06-10T00:00:00Z".to_string(),
        issuer: format!("did:chio:{}", issuer.public_key().id().to_hex()),
        not_before: None,
        expires_at: None,
        evidence_graph_sha256: "0".repeat(64),
        evidence_graph_path: "evidence-graph.json".to_string(),
        claim_set_sha256: "2".repeat(64),
        claim_set_path: "claim-set.json".to_string(),
        verifier_policy_sha256: "1".repeat(64),
        verifier_policy_path: "verifier-policy.json".to_string(),
        omission_policy: Vec::new(),
        signature: Signature::from_bytes(&[0u8; SIGNATURE_LEN])
            .test_expect("placeholder signature has the ML-DSA-87 length"),
    };
    passport.signature =
        chio_control_plane::transaction_passport::sign_transaction_passport(&passport, &issuer)
            .test_expect("passport signs under its issuer");

    chio_control_plane::transaction_passport::verify_minimal_passport_schema(&passport)
        .test_expect("control-plane should re-export transaction passport verifier primitives");
    chio_control_plane::transaction_passport::verify_transaction_passport_signature(
        &passport,
        &[issuer.public_key()],
    )
    .test_expect("control-plane should re-export the passport signature verifier");
}
