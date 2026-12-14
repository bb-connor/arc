//! Synthetic detached wrapper for Rust binding tests. The array is a JSON
//! payload for wrapper verification, never a typed receipt or an archive proof.

use chio_binding_helpers::{sign_json, Result, WrappedJsonSignature};
use chio_core::crypto::{kat::KatSigner, AuthorityRole, Keypair, PublicKey, RoleSigner};
use std::sync::Arc;

pub(crate) const ROLE: AuthorityRole = AuthorityRole::Receipt;
pub(crate) const SCHEMA: &str = "chio.receipt.v1";
pub(crate) const BODY: &str = "[]";

pub(crate) struct ReceiptWrapper {
    pub(crate) pin: PublicKey,
    pub(crate) unrelated: PublicKey,
    pub(crate) signed: WrappedJsonSignature,
}

/// Build both expected keys independently of the detached evidence.
pub(crate) fn receipt_wrapper() -> Result<ReceiptWrapper> {
    let pin = Keypair::from_seed(&[7; 32]).public_key();
    let unrelated = Keypair::from_seed(&[8; 32]).public_key();
    let signer = RoleSigner::new(ROLE, Arc::new(KatSigner::from_seed(&[7; 32])));
    let signed = sign_json(SCHEMA, BODY, &signer)?;
    Ok(ReceiptWrapper {
        pin,
        unrelated,
        signed,
    })
}
