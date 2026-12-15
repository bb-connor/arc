//! The process-host fixture's key contract. The Python fixtures provision
//! the kernel's role seed files under `<root>/keys` (`<role>.seed`, from
//! `chio key generate --role <role>`), the role-keyed public pins the
//! verifiers take as `kernel-keys.json`, and the host key flags every host
//! command takes as the JSON argv `host-args.json`.
use std::path::{Path, PathBuf};

use chio_control_plane::{load_role_seed, SeedBinding};
use chio_core::crypto::{AuthorityRole, RoleSigner};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// The role-keyed kernel keys file for `--trusted-kernel-keys-file`.
pub(crate) fn kernel_keys_file(root: &Path) -> PathBuf {
    root.join("keys").join("kernel-keys.json")
}

/// The host key argv the fixture passes to every host command.
pub(crate) fn host_args(root: &Path) -> Result<Vec<String>> {
    Ok(serde_json::from_slice(&std::fs::read(
        root.join("keys").join("host-args.json"),
    )?)?)
}

/// The kernel signer the fixture provisioned for `role`.
pub(crate) fn kernel_signer(root: &Path, role: AuthorityRole) -> Result<RoleSigner> {
    let path = root.join("keys").join(format!("{}.seed", role.as_str()));
    Ok(load_role_seed(&path, SeedBinding::Role(role))?.role_signer(role)?)
}
