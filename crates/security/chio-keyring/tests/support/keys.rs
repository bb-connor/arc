//! Deterministic key material shared with the in-memory key-log tests.

use std::sync::{Arc, OnceLock};

use chio_core_types::{AuthorityRole, Keypair, RoleSigner, SealPublicKey};
use chio_keyring::test_support::TestSealKey;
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

/// The pinned cold root: a real SLH-DSA-SHA2-256s test key, made once.
#[allow(dead_code)]
pub fn cold_root_key() -> &'static TestSealKey {
    static KEY: OnceLock<TestSealKey> = OnceLock::new();
    KEY.get_or_init(|| TestSealKey::from_seed(0xc0).test_unwrap())
}

/// The pinned cold root's public key.
#[allow(dead_code)]
pub fn cold_root() -> SealPublicKey {
    cold_root_key().public_key().clone()
}
