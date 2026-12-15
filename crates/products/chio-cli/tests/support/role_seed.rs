//! Role-bound seed files for CLI flags that take a `chio-seed.v1` file.

use chio_test_support::prelude::TestResultOk;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

/// Write `seed` bound to `role` as a new owner-only `chio-seed.v1` file and
/// return its path as text.
pub(crate) fn write_role_seed_file(
    path: &Path,
    role: chio_core_types::crypto::AuthorityRole,
    seed: &[u8; 32],
) -> String {
    use chio_keyring::seed_file::{RoleSeed, SeedBinding};
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .test_expect("create seed file");
    file.write_all(&RoleSeed::encode(SeedBinding::Role(role), seed))
        .test_expect("write seed file");
    path.to_str().test_expect("seed path is utf8").to_owned()
}
