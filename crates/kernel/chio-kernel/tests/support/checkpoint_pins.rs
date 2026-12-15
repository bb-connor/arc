//! Checkpoint-role trust pinned from one test kernel's authorities.

use std::sync::Arc;

use chio_core::crypto::{AuthorityRole, DisjointRoleKeys};
use chio_kernel::receipt_store::ReceiptTrustSource;
use chio_kernel::KernelAuthorities;
use chio_store_sqlite::ReceiptStoreTrust;

/// `receipts` with the kernel's Checkpoint key pinned, so a store opened
/// under it accepts the kernel's checkpoints from its first writer seed.
pub(crate) fn kernel_checkpoint_trust(
    receipts: ReceiptTrustSource,
    authorities: &KernelAuthorities,
) -> Result<ReceiptStoreTrust, Box<dyn std::error::Error>> {
    let key = authorities
        .checkpoint()?
        .ok_or("kernel has no Checkpoint slot")?
        .public_key()?;
    let pins = DisjointRoleKeys::from_pins([(AuthorityRole::Checkpoint, key)])?;
    Ok(ReceiptStoreTrust::new(receipts).with_checkpoint_signer_keys(Arc::new(pins)))
}
