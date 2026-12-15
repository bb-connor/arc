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
    let role = chio_core::crypto::registered_wrapper_schema_role(schema).ok_or_else(|| {
        TestKeysError::new(
            "schema signer",
            format!("{schema} has no registered signing role"),
        )
    })?;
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
    DisjointRoleKeys::from_pins(
        entries
            .iter()
            .map(|(role, seed)| (*role, public_key(*seed))),
    )
    .map_err(|error| TestKeysError::new("role pins", error))
}

/// Write a pinned key file (`signerPublicKeys`) for the given seeds.
///
/// # Errors
/// Refuse a write that does not complete.
pub fn write_pinned_key_file(path: &std::path::Path, seeds: &[u8]) -> Result<(), TestKeysError> {
    let keys: Vec<String> = seeds.iter().map(|seed| pk1(*seed)).collect();
    let body = serde_json::json!({ "signerPublicKeys": keys });
    std::fs::write(path, body.to_string())
        .map_err(|error| TestKeysError::new("pinned key file", error))
}

/// A test-key fixture that could not be built, naming the fixture. Callers in
/// tests decide how it fails; this module never panics on their behalf. It
/// is a concrete error so `?` reaches any boxed test error type.
#[derive(Debug)]
pub struct TestKeysError(String);

impl TestKeysError {
    fn new(fixture: &str, error: impl std::fmt::Display) -> Self {
        Self(format!("{fixture}: {error}"))
    }
}

impl std::fmt::Display for TestKeysError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for TestKeysError {}

/// A fixed Receipt trust source that trusts exactly `keys` as Receipt keys,
/// for opening a receipt store whose writers sign with them.
///
/// # Errors
/// Refuse a repeated key or an empty set.
pub fn receipt_trust(
    keys: &[PublicKey],
) -> Result<chio_kernel::receipt_store::ReceiptTrustSource, TestKeysError> {
    let pins = DisjointRoleKeys::from_pins(
        keys.iter()
            .cloned()
            .map(|key| (AuthorityRole::Receipt, key)),
    )
    .map_err(|error| TestKeysError::new("receipt pins", error))?;
    let trusted = chio_kernel::receipt_store::TrustedKernelKeys::new(keys.iter().cloned(), &pins)
        .map_err(|error| TestKeysError::new("receipt trust", error))?;
    Ok(chio_kernel::receipt_store::ReceiptTrustSource::fixed(
        trusted,
    ))
}

/// A security receipt authority enrolled for `seed`'s Receipt key.
///
/// # Errors
/// Refuse an enrollment whose signer does not hold the pinned key.
pub fn security_receipt_authority(
    seed: u8,
) -> Result<Arc<crate::security::SecurityReceiptAuthority>, TestKeysError> {
    let authority = crate::security::SecurityReceiptAuthority::new(
        shared_role_signer(seed, AuthorityRole::Receipt),
        public_key(seed),
    )
    .map_err(|error| TestKeysError::new("security receipt authority", error))?;
    Ok(Arc::new(authority))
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

/// Write the authority seed file a seed-file trust service reads, holding
/// `seed`'s key, and return that keypair. The file is written private and
/// atomically, as an operator provisions it; tests never generate a seed.
///
/// # Errors
/// Refuse a write that does not complete.
pub fn write_authority_seed_file(
    path: &std::path::Path,
    seed: u8,
) -> Result<Keypair, TestKeysError> {
    let keypair = keypair(seed);
    crate::durable_admission::write_private_file_atomically(
        path,
        format!("{}\n", keypair.seed_hex()).as_bytes(),
    )
    .map_err(|error| TestKeysError::new("authority seed file", error))?;
    Ok(keypair)
}
