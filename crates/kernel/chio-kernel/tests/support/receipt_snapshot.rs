use std::collections::BTreeMap;
use std::sync::Arc;

use chio_core::crypto::{KeySet, Keypair};
use chio_kernel::{KernelAuthoritiesError, KernelAuthoritySnapshot};

use crate::role_authorities::role_authorities;

/// Installs `receipt` as the Receipt slot and takes the initial authority
/// snapshot with no verify-only keys and no external capability issuers.
/// Requests signed under this snapshot verify against `receipt`'s public key.
pub(crate) fn receipt_snapshot(
    receipt: &Keypair,
) -> Result<Arc<KernelAuthoritySnapshot>, KernelAuthoritiesError> {
    let authorities = role_authorities(receipt.clone())?;
    let snapshot = KernelAuthoritySnapshot::new(authorities, &BTreeMap::new(), &KeySet::default())?;
    Ok(Arc::new(snapshot))
}
