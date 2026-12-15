//! Checkpoint-role trust pinned from one test kernel's authorities.

use std::sync::Arc;

use chio_core::crypto::{AuthorityRole, DisjointRoleKeys};
use chio_kernel::KernelAuthorities;
use chio_store_sqlite::SqliteReceiptStore;

/// Pin the kernel's Checkpoint key so the store accepts its checkpoints.
pub(crate) fn pin_kernel_checkpoints(
    store: SqliteReceiptStore,
    authorities: &KernelAuthorities,
) -> Result<SqliteReceiptStore, Box<dyn std::error::Error>> {
    let key = authorities
        .checkpoint()?
        .ok_or("kernel has no Checkpoint slot")?
        .public_key()?;
    let pins = DisjointRoleKeys::from_pins([(AuthorityRole::Checkpoint, key)])?;
    Ok(store.with_checkpoint_signer_keys(Arc::new(pins)))
}
