//! Strict receipt verification for the finding evidence boundary.

use chio_core_types::crypto::{AuthorityRole, RoleKeyResolver};
use chio_core_types::receipt::body::{chio_receipt_id, ChioReceipt};
use chio_finding::FindingAuthorityKeyPolicy;

use crate::verify::policy_covers;

/// Strict receipt verification failures. Every variant is a rejection.
///
/// `SignerNotPinned` and `UnresolvedSigner` are lookup failures: no
/// signature check ran, so neither establishes that the receipt is invalid.
/// Only `SignatureInvalid` records a failed check under a resolved key.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ReceiptStrictError {
    #[error("receipt signer is not the expected policy key at the receipt timestamp")]
    SignerNotPinned,
    #[error("receipt signer is not enrolled for the Receipt role")]
    UnresolvedSigner,
    #[error("receipt id does not match the canonical body")]
    ReceiptIdMismatch,
    #[error("receipt signature failed strict verification")]
    SignatureInvalid,
}

/// Verify one receipt under the expected, caller-selected receipt policy.
///
/// The receipt must name the policy key, signed inside the policy window.
/// The key is resolved for the Receipt role from caller configuration,
/// never taken from the receipt. The content address is recomputed, then
/// the signature is verified over the exact signing body. Signer status
/// (revocation and freshness) is a separate check at the caller.
pub fn verify_receipt_strict(
    receipt: &ChioReceipt,
    expected: &FindingAuthorityKeyPolicy,
    keys: &dyn RoleKeyResolver,
) -> Result<(), ReceiptStrictError> {
    if receipt.signer != expected.key || !policy_covers(expected, receipt.timestamp) {
        return Err(ReceiptStrictError::SignerNotPinned);
    }
    let key = keys
        .resolve(AuthorityRole::Receipt, &receipt.signer)
        .filter(|key| key.id() == receipt.signer)
        .ok_or(ReceiptStrictError::UnresolvedSigner)?;
    match chio_receipt_id(&receipt.body()) {
        Ok(expected_id) if expected_id == receipt.id => {}
        _ => return Err(ReceiptStrictError::ReceiptIdMismatch),
    }
    match receipt.verify_signature(&key) {
        Ok(true) => Ok(()),
        _ => Err(ReceiptStrictError::SignatureInvalid),
    }
}
