use std::sync::Arc;

use chio_core::crypto::{AuthorityRole, ExemptFormat, Keypair, RoleSigner};
use chio_core::receipt::authoritative_spend::PresentedNonceView;
use chio_core::receipt::body::ChioReceipt;
use chio_core::{canonical_json_bytes, message::SignedExecutionNonce};

use super::{
    build_evidence_receipts, signed_nonce, VerifiedFixPayload, VERIFIED_FIX_PAYLOAD_SCHEMA,
};

const ISSUED_AT: u64 = 1_800_000_000;

fn payload() -> VerifiedFixPayload {
    VerifiedFixPayload {
        schema: VERIFIED_FIX_PAYLOAD_SCHEMA.to_owned(),
        repository: "local/verified-fix".to_owned(),
        base_revision: "a".repeat(40),
        candidate_revision: "b".repeat(40),
        patch: "diff --git a/lib.rs b/lib.rs\n".to_owned(),
        baseline: Vec::new(),
        candidate: Vec::new(),
    }
}

fn dispatch_signer(dispatch: &Keypair) -> RoleSigner {
    RoleSigner::new(AuthorityRole::Dispatch, Arc::new(dispatch.clone()))
}

fn sign_evidence(
    kernel: &Keypair,
    dispatch: &Keypair,
) -> Result<(Vec<ChioReceipt>, Vec<SignedExecutionNonce>), String> {
    let receipts = build_evidence_receipts(kernel, ISSUED_AT, &payload())?;
    let dispatch = dispatch_signer(dispatch);
    let nonces = receipts
        .iter()
        .map(|receipt| signed_nonce(receipt, &dispatch))
        .collect::<Result<Vec<_>, _>>()?;
    Ok((receipts, nonces))
}

#[test]
fn evidence_receipts_verify_under_the_kernel_key_and_nonces_under_the_dispatch_key(
) -> Result<(), String> {
    let kernel = Keypair::generate();
    let dispatch = Keypair::generate();
    let (receipts, nonces) = sign_evidence(&kernel, &dispatch)?;
    assert_eq!(receipts.len(), 2);
    assert_eq!(nonces.len(), receipts.len());
    for (receipt, nonce) in receipts.iter().zip(&nonces) {
        assert_eq!(receipt.signer, kernel.public_key().id());
        assert!(receipt
            .verify_signature(&kernel.public_key())
            .map_err(|e| e.to_string())?);
        assert!(nonce.verify_signed_by(&dispatch.public_key()));
        assert!(!nonce.verify_signed_by(&kernel.public_key()));
    }
    Ok(())
}

#[test]
fn nonce_signed_over_bare_canonical_bytes_is_refused() -> Result<(), String> {
    let signer = crate::test_keys::keypair(7);
    let (_, nonces) = sign_evidence(&Keypair::generate(), &signer)?;
    let mut bare = nonces[0].clone();
    assert!(bare.verify_signed_by(&signer.public_key()));
    let nonce_bytes = canonical_json_bytes(&bare.nonce).map_err(|e| e.to_string())?;
    bare.signature = signer
        .sign_exempt(ExemptFormat::JwsSigningInput, &nonce_bytes)
        .map_err(|e| e.to_string())?;
    assert!(!bare.verify_signed_by(&signer.public_key()));
    Ok(())
}
