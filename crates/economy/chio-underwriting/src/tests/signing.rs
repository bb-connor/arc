//! Independent test enrollment for the two underwriting export roles.

use crate::crypto::{AuthorityRole, DisjointRoleKeys, Keypair, RoleSigner};
use std::sync::Arc;

pub(super) fn enrollment(
    role: AuthorityRole,
    seed: u8,
) -> Result<(RoleSigner, DisjointRoleKeys, DisjointRoleKeys), chio_core_types::Error> {
    let other = if role == AuthorityRole::Capability {
        AuthorityRole::TrustServiceAttestation
    } else {
        AuthorityRole::Capability
    };
    let pair = Keypair::from_seed(&[seed; 32]);
    let keys = DisjointRoleKeys::from_pins([(role, pair.public_key())])?;
    let wrong = DisjointRoleKeys::from_pins([(other, pair.public_key())])?;
    Ok((RoleSigner::new(role, Arc::new(pair)), keys, wrong))
}
