//! Explicit in-process authorities for SIEM receipt tests.

use std::sync::Arc;

use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, Keypair, PublicKey, RoleSigner};
use chio_kernel::receipt_store::{ReceiptTrustSource, TrustedKernelKeys};
use chio_test_support::prelude::*;

pub fn signer(key: &Keypair) -> RoleSigner {
    RoleSigner::new(AuthorityRole::Receipt, Arc::new(key.clone()))
}

pub fn reader<const N: usize>(pins: [PublicKey; N]) -> ReceiptTrustSource {
    let enrolled = DisjointRoleKeys::from_pins(
        pins.iter()
            .cloned()
            .map(|pin| (AuthorityRole::Receipt, pin)),
    )
    .test_expect("distinct SIEM decision pins");
    let keys = TrustedKernelKeys::new(pins, &enrolled).test_expect("nonempty SIEM decision pins");
    ReceiptTrustSource::fixed(keys)
}
