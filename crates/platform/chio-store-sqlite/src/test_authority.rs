//! Authority fixture construction with an explicitly injected clock port.

use crate::{SqliteAuthorityStore, SqliteServingOwnerError};
use std::path::Path;

pub(crate) fn open_serving(
    database_path: impl AsRef<Path>,
    lock_root: impl AsRef<Path>,
) -> Result<SqliteAuthorityStore, SqliteServingOwnerError> {
    SqliteAuthorityStore::open_serving_with_clock(
        database_path,
        lock_root,
        chio_test_support::clock::clock(),
    )
}

pub(crate) fn secure_directory(path: &Path) {
    #[cfg(unix)]
    {
        use chio_test_support::ctx::TestUnwrap;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
            .test_unwrap("secure fixture directory");
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Pin `scope` as the operator policy for `kernel`'s local Capability
/// issuer, before any capability for it is evaluated. A later pin for the
/// same issuer replaces it, so pin the exact scope the test issues.
pub(crate) fn pin_capability_scope(
    kernel: &chio_kernel::ChioKernel,
    scope: &chio_core::capability::scope::ChioScope,
) -> Result<(), Box<dyn std::error::Error>> {
    use chio_core::crypto::Signer;
    let issuer = kernel
        .authority_snapshot()
        .authorities()
        .capability()
        .public_key()?;
    kernel.set_capability_trust_root(
        issuer,
        chio_core::capability::attenuation::scope_hash(scope)?,
    )?;
    Ok(())
}
