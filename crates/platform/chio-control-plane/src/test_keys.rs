//! The one test-support module for seeded keys and role signers. Tests build
//! every fixture key, pin and role signer here instead of local helpers.

use std::sync::Arc;

use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, KeyId, PublicKey, RoleSigner};
use chio_core::Keypair;

/// The TrustServiceAttestation fixture seed (see
/// `attestation_import_signers::test_fixture::attestation`).
pub(crate) const TSA_SEED: u8 = 88;

/// A deterministic keypair from a one-byte seed.
pub(crate) fn keypair(seed: u8) -> Keypair {
    Keypair::from_seed(&[seed; 32])
}

/// The public key for `seed`.
pub(crate) fn public_key(seed: u8) -> PublicKey {
    keypair(seed).public_key()
}

/// The key id for `seed`.
pub(crate) fn key_id(seed: u8) -> KeyId {
    public_key(seed).id()
}

/// The canonical pk1 text for `seed`, as config files and pins carry it.
pub(crate) fn pk1(seed: u8) -> String {
    public_key(seed).to_text()
}

/// A role signer over the seeded keypair.
pub(crate) fn role_signer(seed: u8, role: AuthorityRole) -> RoleSigner {
    RoleSigner::new(role, Arc::new(keypair(seed)))
}

/// A shared role signer over the seeded keypair.
pub(crate) fn shared_role_signer(seed: u8, role: AuthorityRole) -> Arc<RoleSigner> {
    Arc::new(role_signer(seed, role))
}

/// The role signer for the role a wrapper schema registers.
pub(crate) fn schema_signer(seed: u8, schema: &str) -> RoleSigner {
    let role = chio_core::crypto::registered_wrapper_schema_role(schema)
        .unwrap_or_else(|| panic!("{schema} has no registered signing role"));
    role_signer(seed, role)
}

/// The Capability authority signer for `seed`.
pub(crate) fn capability_signer(seed: u8) -> RoleSigner {
    role_signer(seed, AuthorityRole::Capability)
}

/// The TrustServiceAttestation signer at the fixed fixture seed.
pub(crate) fn tsa_signer() -> RoleSigner {
    role_signer(TSA_SEED, AuthorityRole::TrustServiceAttestation)
}

/// Disjoint role pins over seeded keys. A repeated seed panics, as a test
/// configuration error.
pub(crate) fn pins(entries: &[(AuthorityRole, u8)]) -> DisjointRoleKeys {
    DisjointRoleKeys::from_pins(
        entries
            .iter()
            .map(|(role, seed)| (*role, public_key(*seed))),
    )
    .unwrap_or_else(|error| panic!("test pins are not disjoint: {error}"))
}

/// Write a pinned key file (`signerPublicKeys`) for the given seeds.
pub(crate) fn write_pinned_key_file(path: &std::path::Path, seeds: &[u8]) {
    let keys: Vec<String> = seeds.iter().map(|seed| pk1(*seed)).collect();
    let body = serde_json::json!({ "signerPublicKeys": keys });
    std::fs::write(path, body.to_string())
        .unwrap_or_else(|error| panic!("write pinned key file: {error}"));
}
