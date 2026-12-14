use super::*;

use crate::test_fixture::sign_receipt;
use crate::{
    prepare_functions_batch_verification, ChainlinkFunctionsTarget, FunctionsVerificationPolicy,
    FunctionsVerificationPurpose,
};

const REFERENCE_ARTIFACTS_DIR: &str =
    concat!(env!("CARGO_MANIFEST_DIR"), "/../../../docs/standards");

fn reference_discovery() -> crate::AnchorDiscoveryArtifact {
    build_anchor_discovery_artifact(
        &sample_discovery_config(true),
        &sample_binding(),
        &operator_pins().subject,
        &fixture_keys(),
    )
    .test_unwrap()
}

fn reference_functions_request() -> crate::PreparedFunctionsVerificationRequest {
    let receipt_key = crate::test_fixture::receipt_keypair();
    let receipts = vec![
        sign_receipt(receipt_key.clone(), "rcpt-001"),
        sign_receipt(receipt_key.clone(), "rcpt-002"),
    ];
    prepare_functions_batch_verification(
        ChainlinkFunctionsTarget {
            chain_id: "eip155:8453".to_string(),
            router_address: "0x1000000000000000000000000000000000000001".to_string(),
            consumer_address: "0x1000000000000000000000000000000000000002".to_string(),
            don_id: "fun-base-mainnet".to_string(),
            subscription_id: 42,
            callback_gas_limit: 250_000,
        },
        FunctionsVerificationPurpose::AnchorAuditBatch,
        &receipts,
        &receipt_key.public_key(),
        50_000,
        FunctionsVerificationPolicy::default(),
        Some("batch anchor audit".to_string()),
    )
    .test_unwrap()
}

fn reference_artifact_bytes<T: serde::Serialize>(artifact: &T) -> Vec<u8> {
    let mut bytes = serde_json::to_vec_pretty(artifact).test_unwrap();
    bytes.push(b'\n');
    bytes
}

/// The proof bundle wraps the fixture operator's proof from `test_fixture`.
fn generated_reference_artifacts() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        (
            "CHIO_ANCHOR_DISCOVERY_EXAMPLE.json",
            reference_artifact_bytes(&reference_discovery()),
        ),
        (
            "CHIO_ANCHOR_PROOF_BUNDLE_EXAMPLE.json",
            reference_artifact_bytes(&sample_bitcoin_bundle()),
        ),
        (
            "CHIO_FUNCTIONS_REQUEST_EXAMPLE.json",
            reference_artifact_bytes(&reference_functions_request()),
        ),
    ]
}

/// Set `CHIO_WRITE_WEB3_REFERENCE_ARTIFACTS=1` to rewrite the committed
/// reference artifacts from this generator.
#[test]
fn reference_artifacts_are_the_generator_output() {
    let write = std::env::var_os("CHIO_WRITE_WEB3_REFERENCE_ARTIFACTS").is_some();
    for (name, bytes) in generated_reference_artifacts() {
        let path = std::path::Path::new(REFERENCE_ARTIFACTS_DIR).join(name);
        if write {
            std::fs::write(&path, &bytes).test_unwrap();
        }
        assert_eq!(std::fs::read(&path).test_unwrap(), bytes, "{name}");
    }
}
