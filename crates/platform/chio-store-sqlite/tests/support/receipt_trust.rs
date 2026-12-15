//! Receipt-role trust pinned for one test kernel key.

use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, Keypair};
use chio_kernel::receipt_store::{ReceiptTrustSource, TrustedKernelKeys};

/// A fixed Receipt enrollment holding exactly `keypair`'s public key.
pub(crate) fn receipt_trust(
    keypair: &Keypair,
) -> Result<ReceiptTrustSource, Box<dyn std::error::Error>> {
    let key = keypair.public_key();
    let pins = DisjointRoleKeys::from_pins([(AuthorityRole::Receipt, key.clone())])?;
    Ok(ReceiptTrustSource::fixed(TrustedKernelKeys::new(
        [key],
        &pins,
    )?))
}
