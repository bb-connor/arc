//! The one test-support module for seeded keys and role signers. Tests build
//! every fixture key, pin and role signer here instead of local helpers.

use std::sync::Arc;

use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, KeyId, PublicKey, RoleSigner};
use chio_core::Keypair;

/// The TrustServiceAttestation fixture seed (see
/// `attestation_import_signers::test_fixture::attestation`).
pub const TSA_SEED: u8 = 88;

/// The durable-admission fixture kernel's Receipt seed.
pub const DURABLE_KERNEL_SEED: u8 = 94;

/// The fixture kernel's Receipt keypair: a durable admission store opened in
/// tests is bound to its public key, and the fixture kernel signs with it.
pub fn durable_kernel_keypair() -> Keypair {
    keypair(DURABLE_KERNEL_SEED)
}

/// A deterministic keypair from a one-byte seed.
pub fn keypair(seed: u8) -> Keypair {
    Keypair::from_seed(&[seed; 32])
}

/// The public key for `seed`.
pub fn public_key(seed: u8) -> PublicKey {
    keypair(seed).public_key()
}

/// The key id for `seed`.
pub fn key_id(seed: u8) -> KeyId {
    public_key(seed).id()
}

/// The canonical pk1 text for `seed`, as config files and pins carry it.
pub fn pk1(seed: u8) -> String {
    public_key(seed).to_text()
}

/// A role signer over the seeded keypair.
pub fn role_signer(seed: u8, role: AuthorityRole) -> RoleSigner {
    RoleSigner::new(role, Arc::new(keypair(seed)))
}

/// A shared role signer over the seeded keypair.
pub fn shared_role_signer(seed: u8, role: AuthorityRole) -> Arc<RoleSigner> {
    Arc::new(role_signer(seed, role))
}

/// The role signer for the role a wrapper schema registers.
///
/// # Errors
/// Refuse a schema that registers no signing role.
pub fn schema_signer(seed: u8, schema: &str) -> Result<RoleSigner, TestKeysError> {
    let role = chio_core::crypto::registered_wrapper_schema_role(schema)
        .ok_or_else(|| format!("{schema} has no registered signing role"))?;
    Ok(role_signer(seed, role))
}

/// The Capability authority signer for `seed`.
pub fn capability_signer(seed: u8) -> RoleSigner {
    role_signer(seed, AuthorityRole::Capability)
}

/// The TrustServiceAttestation signer at the fixed fixture seed.
pub fn tsa_signer() -> RoleSigner {
    role_signer(TSA_SEED, AuthorityRole::TrustServiceAttestation)
}

/// Disjoint role pins over seeded keys.
///
/// # Errors
/// Refuse a seed repeated across roles.
pub fn pins(entries: &[(AuthorityRole, u8)]) -> Result<DisjointRoleKeys, TestKeysError> {
    Ok(DisjointRoleKeys::from_pins(
        entries
            .iter()
            .map(|(role, seed)| (*role, public_key(*seed))),
    )?)
}

/// Kernel installation inputs whose Receipt slot signs with `receipt`
/// (Dispatch seed 42, Capability seed 43, Checkpoint seed 44).
pub fn kernel_inputs(
    receipt: Keypair,
) -> Result<crate::KernelAuthorityInputs, chio_kernel::KernelAuthoritiesError> {
    kernel_inputs_with_capability(receipt, keypair(43))
}

/// As [`kernel_inputs`], with `capability` in the Capability slot.
pub fn kernel_inputs_with_capability(
    receipt: Keypair,
    capability: Keypair,
) -> Result<crate::KernelAuthorityInputs, chio_kernel::KernelAuthoritiesError> {
    let role = |role, seed| role_signer(seed, role);
    let slots = chio_kernel::KernelAuthorities::new(
        chio_kernel::KernelAuthoritiesSpec {
            receipt: RoleSigner::new(AuthorityRole::Receipt, Arc::new(receipt)),
            dispatch: role(AuthorityRole::Dispatch, 42),
            capability: RoleSigner::new(AuthorityRole::Capability, Arc::new(capability)),
            checkpoint: Some(role(AuthorityRole::Checkpoint, 44)),
            finding_pool: None,
            exempt_dsse: None,
        },
        chio_kernel::AuthorityProfile::Checkpointing,
    )?;
    Ok(crate::KernelAuthorityInputs {
        authorities: Arc::new(slots),
        verify_only_keys: std::collections::BTreeMap::new(),
        capability_issuers: chio_core::crypto::KeySet::default(),
        capability_trust_roots: std::collections::BTreeMap::new(),
    })
}

/// The error a fallible test-key fixture returns. Callers in tests decide
/// how a broken fixture fails; this module never panics on their behalf.
pub type TestKeysError = Box<dyn std::error::Error + Send + Sync>;
