//! Negative conformance test: forged checkpoint-chain consistency.
//!
//! Threat: the operator of a log (who holds the kernel signing key)
//! rewrites history and issues a successor checkpoint whose signed
//! `chain_root` has no append-only relation to the predecessor's. Every
//! metadata field of a consistency proof can be made to match the two
//! signed bodies, but the RFC 6962 consistency path cannot connect two
//! unrelated roots, so `verify_checkpoint_consistency_proof` MUST
//! return false.
//!
//! Before the chain commitment existed, the consistency record carried
//! no Merkle node hashes and a verifier recomputed it from the two
//! checkpoints alone, so exactly this rewrite verified.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, RoleSigner};
use chio_core::merkle::leaf_hash;
use chio_core::Keypair;
use chio_kernel::checkpoint::{build_checkpoint, build_checkpoint_with_previous};
use chio_kernel_core::evidence_verify::{
    build_checkpoint_consistency_proof, checkpoint_body_sha256, checkpoint_chain_leaf_hash,
    checkpoint_chain_root, verify_checkpoint_consistency_proof, verify_checkpoint_signature,
    CheckpointSigner,
};

#[test]
fn checkpoint_consistency_proof_with_forged_chain_root_is_rejected() {
    let kp = Keypair::generate();
    let role_signer = RoleSigner::new(AuthorityRole::Checkpoint, Arc::new(kp.clone()));
    let signer = CheckpointSigner::new(&role_signer).unwrap();
    let keys = DisjointRoleKeys::from_pins([(AuthorityRole::Checkpoint, kp.public_key())]).unwrap();
    let batch_one: Vec<Vec<u8>> = vec![b"receipt-1".to_vec(), b"receipt-2".to_vec()];
    let batch_two: Vec<Vec<u8>> = vec![b"receipt-3".to_vec(), b"receipt-4".to_vec()];

    let first = build_checkpoint(1, 1, 2, &batch_one, signer).unwrap();
    let first_leaf = checkpoint_chain_leaf_hash(&first.body).unwrap();
    let second = build_checkpoint_with_previous(
        2,
        3,
        4,
        &batch_two,
        signer,
        Some(&verify_checkpoint_signature(&first, &keys).expect("verified predecessor")),
        &[first_leaf],
    )
    .unwrap();
    let chain = [
        first_leaf,
        checkpoint_chain_leaf_hash(&second.body).unwrap(),
    ];

    let honest = build_checkpoint_consistency_proof(&first, &second, &chain, &keys).unwrap();
    assert!(
        verify_checkpoint_consistency_proof(&first, &second, &honest, &keys).unwrap(),
        "the honest chain extension must verify"
    );

    // Rewrite: the successor re-commits a chain root over fabricated
    // history and re-signs with the real kernel key.
    let fabricated_root = checkpoint_chain_root(&[leaf_hash(b"fabricated-history")]).unwrap();
    let mut rewritten = second.clone();
    rewritten.body.chain_root = Some(fabricated_root);
    rewritten.signature = kp
        .sign_wrapped(
            chio_core::receipt::checkpoint::CHECKPOINT_SCHEMA,
            &chio_core::canonical::CanonicalBytes::from_serializable(&rewritten.body).unwrap(),
        )
        .unwrap();

    let mut forged = honest.clone();
    forged.to_checkpoint_sha256 = checkpoint_body_sha256(&rewritten.body).unwrap();
    forged.to_chain_root = fabricated_root;

    assert!(
        !verify_checkpoint_consistency_proof(&first, &rewritten, &forged, &keys).unwrap(),
        "a chain root with no append-only relation to the predecessor must be rejected"
    );
}
