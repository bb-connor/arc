//! Only the explicit signed-fixture regeneration command writes the corpus.
use chio_test_support::prelude::*;
use std::path::PathBuf;

#[path = "support/watermark_fixture.rs"]
mod watermark_fixture;
use watermark_fixture::generated_positive_vectors;

#[test]
#[ignore = "regenerator: rewrites the shared watermark vector from the issuer types"]
fn regenerate_watermark_vectors() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tooling/chio-conformance/vectors/security/watermark/v1.json");
    std::fs::write(path, generated_positive_vectors()).test_expect("write watermark vectors");
}
