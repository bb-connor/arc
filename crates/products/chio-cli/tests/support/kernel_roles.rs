//! The edge kernel's role seed files for `mcp serve` and `mcp serve-http`
//! tests: one Receipt, Dispatch and Capability seed per test directory.

use chio_test_support::ctx::TestUnwrap;
use std::fs;
use std::path::{Path, PathBuf};

/// The edge kernel's Receipt, Dispatch and Capability role seed files in
/// `dir`, created once per directory as `chio key generate` would, and the
/// `mcp serve` and `mcp serve-http` flags naming each file with its enrolled key.
pub(crate) fn kernel_role_args(dir: &Path) -> Vec<String> {
    use chio_core::crypto::AuthorityRole;
    let mut args = Vec::new();
    for role in [
        AuthorityRole::Receipt,
        AuthorityRole::Dispatch,
        AuthorityRole::Capability,
    ] {
        let (path, key) = kernel_role_seed(dir, role);
        let name = role.as_str();
        args.push(format!("--kernel-{name}-seed-file"));
        args.push(
            path.to_str()
                .test_unwrap("kernel role seed path")
                .to_string(),
        );
        args.push(format!("--kernel-{name}-key"));
        args.push(key.to_text());
    }
    args
}

/// The edge kernel's enrolled Receipt key in `dir`: the key its receipts carry.
pub(crate) fn kernel_receipt_key(dir: &Path) -> chio_core::crypto::PublicKey {
    kernel_role_seed(dir, chio_core::crypto::AuthorityRole::Receipt).1
}

fn kernel_role_seed(
    dir: &Path,
    role: chio_core::crypto::AuthorityRole,
) -> (PathBuf, chio_core::crypto::PublicKey) {
    use chio_keyring::seed_file::{RoleSeed, SeedBinding};
    let path = dir.join(format!("kernel-{}.seed", role.as_str()));
    let seed = if path.exists() {
        RoleSeed::parse(&fs::read(&path).test_unwrap("read kernel role seed"))
            .test_unwrap("parse kernel role seed")
    } else {
        chio_keyring::write_new_seed_file(&path, SeedBinding::Role(role))
            .test_unwrap("write kernel role seed")
    };
    (path, seed.public_key())
}
