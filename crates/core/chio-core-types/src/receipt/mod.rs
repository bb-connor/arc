//! Chio receipts: signed proof that a tool call was evaluated.
//!
//! Every tool invocation -- whether allowed or denied -- produces a receipt.
//! Receipts are the immutable audit trail of the Chio protocol.

#[cfg(feature = "tenant-index")]
pub mod active_defense_projection;
pub mod authoritative_spend;
pub mod body;
pub mod checkpoint;
pub mod commitment;
pub mod decision;
pub mod disclosure;
pub mod economics;
pub mod evidence;
pub mod governance;
pub mod kinds;
pub mod lineage;
pub mod metadata;
pub mod security;
pub mod signing;
pub(crate) mod validation;

pub use authoritative_spend::{
    is_authoritative_spend_receipt, BudgetAuthorityReceiptRef, NotAuthoritativeReason,
    PresentedNonceView, MEDIATED_SPEND_PROFILE,
};

/// SHA-256 reference to the canonical receipt body, independent of its signature.
///
/// Before relying on the reference, verify the receipt signature under an
/// independently resolved key.
pub fn receipt_body_ref(receipt: &body::ChioReceipt) -> crate::Result<crate::Hash> {
    body_ref(b"chio.kernel.receipt-body-ref.v1\0", &receipt.body())
}

/// SHA-256 reference to the canonical child request receipt body in its own domain.
///
/// Before relying on the reference, verify the child receipt signature under an
/// independently resolved key.
pub fn child_receipt_body_ref(
    receipt: &lineage::ChildRequestReceipt,
) -> crate::Result<crate::Hash> {
    body_ref(b"chio.kernel.child-receipt-body-ref.v1\0", &receipt.body())
}

fn body_ref(domain: &[u8], body: &impl serde::Serialize) -> crate::Result<crate::Hash> {
    let mut hash = crate::Sha256State::new();
    hash.update(domain);
    hash.update(&crate::canonical_json_bytes(body)?);
    Ok(hash.finalize())
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "Test and proof fixtures deliberately fail on violated setup invariants."
)]
mod tests;
