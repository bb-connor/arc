//! Regenerator for the receipt cases of the shared protocol primitives corpus.
//! It lives in its own target so the `protocol_primitives_generated` check
//! target holds no ignored test and runs as an exact inventory.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::fs;

#[allow(dead_code)]
#[path = "protocol_primitives_generated/receipt_fixture.rs"]
mod receipt_fixture;

#[test]
#[ignore = "regenerator: rewrite the receipt cases of tests/bindings/fixtures/protocol-primitives-v1.json from the receipt builder; run with --ignored"]
fn regenerate_protocol_primitives_receipt_cases() {
    let path = receipt_fixture::corpus_path();
    let committed = fs::read_to_string(&path).unwrap();
    fs::write(&path, receipt_fixture::render(&committed)).unwrap();
}
