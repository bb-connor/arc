#![allow(clippy::unwrap_used, clippy::expect_used)]

use chio_runtime_core::SignedRuntimeVerifierTrustBundle;

const FIXTURE: &str = include_str!(
    "../../../../examples/chio-3vendor/fixtures/runtime-spine/runtime-trust-schema-only.json"
);

#[test]
fn committed_placeholder_verifier_trust_bundle_is_refused() {
    // The committed placeholder carries a full signer key. The envelope names
    // its signer by key id only, so the old shape is refused before any key
    // could be taken from it.
    assert!(serde_json::from_str::<SignedRuntimeVerifierTrustBundle>(FIXTURE).is_err());
}
