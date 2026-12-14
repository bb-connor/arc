use std::sync::Arc;

use chio_core::crypto::{AuthorityRole, Keypair, RoleSigner};
use chio_kernel::{
    AuthorityProfile, KernelAuthorities, KernelAuthoritiesError, KernelAuthoritiesSpec,
};
use sha2::{Digest, Sha256};

/// Installs `receipt` as the Receipt slot and derives every other slot from
/// its key, so a kernel rebuilt from the same Receipt key reinstalls the
/// same roles.
pub(crate) fn role_authorities(
    receipt: Keypair,
) -> Result<Arc<KernelAuthorities>, KernelAuthoritiesError> {
    let anchor = receipt.public_key().id().to_hex();
    let derived = |role: AuthorityRole| {
        let label = format!("{}:{anchor}", role.as_str());
        let seed: [u8; 32] = Sha256::digest(label.as_bytes()).into();
        RoleSigner::new(role, Arc::new(Keypair::from_seed(&seed)))
    };
    let authorities = KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: RoleSigner::new(AuthorityRole::Receipt, Arc::new(receipt)),
            dispatch: derived(AuthorityRole::Dispatch),
            capability: derived(AuthorityRole::Capability),
            checkpoint: Some(derived(AuthorityRole::Checkpoint)),
            finding_pool: None,
            exempt_dsse: None,
        },
        AuthorityProfile::Checkpointing,
    )?;
    Ok(Arc::new(authorities))
}
