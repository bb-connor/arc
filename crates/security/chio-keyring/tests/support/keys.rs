//! Deterministic key material shared with the in-memory key-log tests.

use std::sync::Arc;

use chio_core_types::{AuthorityRole, Keypair, RoleSigner, SealPublicKey};
use chio_test_support::prelude::*;

/// The authority role every test key log serves.
#[allow(dead_code)]
pub const LOG_ROLE: AuthorityRole = AuthorityRole::Receipt;

/// An artifact schema id assigned to [`LOG_ROLE`].
#[allow(dead_code)]
pub const LOG_ROLE_SCHEMA: &str = "chio.receipt.v1";

/// The ML-DSA-87 keypair expanded from a seed of 32 copies of `seed`.
#[allow(dead_code)]
pub fn keypair(seed: u8) -> Arc<Keypair> {
    Arc::new(Keypair::from_seed(&[seed; 32]))
}

/// [`keypair`] bound to `role`.
#[allow(dead_code)]
pub fn role_signer(role: AuthorityRole, seed: u8) -> RoleSigner {
    RoleSigner::new(role, keypair(seed))
}

/// A pinned cold root. No test signs with it: every seal is refused until
/// seal delegations exist (w2a B1), so only its bytes matter.
#[allow(dead_code)]
pub fn cold_root() -> SealPublicKey {
    SealPublicKey::from_bytes(&[0x5a; 64]).test_unwrap()
}
