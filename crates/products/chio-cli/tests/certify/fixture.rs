//! Filesystem fixtures for the certify tests.
use std::path::PathBuf;

use chio_test_support::prelude::*;

pub(super) fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .test_expect("workspace root")
        .to_path_buf()
}
