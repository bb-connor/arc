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

fn remove_field(value: &mut serde_json::Value, pointer: &str, field: &str) {
    let removed = value
        .pointer_mut(pointer)
        .and_then(serde_json::Value::as_object_mut)
        .and_then(|object| object.remove(field));
    assert!(removed.is_some(), "{pointer}/{field} is missing");
}

// ML-DSA signing is hedged, so signatures, and every root over a signed
// leaf, differ on each run. Each check verifies the complete stored artifact
// under the fixture pins first, then compares only run-independent fields.
fn verified_reference_fields(name: &str, bytes: &[u8]) -> serde_json::Value {
    match name {
        "CHIO_ANCHOR_DISCOVERY_EXAMPLE.json" => {
            let artifact: crate::AnchorDiscoveryArtifact =
                serde_json::from_slice(bytes).test_unwrap();
            chio_core::web3::identity::verify_web3_identity_binding(
                &artifact.operator_binding,
                &operator_pins().subject,
                &fixture_keys(),
            )
            .test_unwrap();
            let mut fields = serde_json::to_value(&artifact).test_unwrap();
            remove_field(&mut fields, "/operator_binding", "signature");
            fields
        }
        "CHIO_ANCHOR_PROOF_BUNDLE_EXAMPLE.json" => {
            let bundle: AnchorProofBundle = serde_json::from_slice(bytes).test_unwrap();
            verify_proof_bundle(&bundle, &operator_pins(), &fixture_keys()).test_unwrap();
            // Replay the generator over the verified receipt so every root and
            // proof byte is checked against it.
            let rebuilt = bitcoin_bundle_for(crate::test_fixture::primary_proof_for_receipt(
                bundle.primary_proof.receipt.clone(),
            ));
            let signed_fields = |bundle: &AnchorProofBundle| {
                let mut value = serde_json::to_value(bundle).test_unwrap();
                remove_field(
                    &mut value,
                    "/primary_proof/key_binding_certificate",
                    "signature",
                );
                remove_field(
                    &mut value,
                    "/primary_proof/checkpoint_statement",
                    "signature",
                );
                value
            };
            assert_eq!(signed_fields(&bundle), signed_fields(&rebuilt));
            serde_json::json!({
                "schema": bundle.schema,
                "secondary_lanes": bundle.secondary_lanes,
                "note": bundle.note,
                "receipt": bundle.primary_proof.receipt.body(),
            })
        }
        "CHIO_FUNCTIONS_REQUEST_EXAMPLE.json" => {
            let request: crate::PreparedFunctionsVerificationRequest =
                serde_json::from_slice(bytes).test_unwrap();
            let receipt_key = crate::test_fixture::receipt_keypair().public_key();
            for item in &request.batch_items {
                assert_eq!(item.signer, receipt_key.id());
                let canonical = chio_core::canonical::CanonicalBytes::from_serializable(
                    &serde_json::from_slice::<serde_json::Value>(
                        &hex::decode(&item.signing_body_hex).test_unwrap(),
                    )
                    .test_unwrap(),
                )
                .test_unwrap();
                chio_core::crypto::verify_wrapped_bytes(
                    &receipt_key,
                    "chio.receipt.v1",
                    &canonical,
                    &item.signature,
                )
                .test_unwrap();
            }
            let mut fields = serde_json::to_value(&request).test_unwrap();
            let object = fields.as_object_mut().test_unwrap();
            for field in ["request_id", "receipt_batch_root", "request_payload_sha256"] {
                assert!(object.remove(field).is_some(), "{field} is missing");
            }
            let count = request.batch_items.len();
            for index in 0..count {
                let pointer = format!("/batch_items/{index}");
                remove_field(&mut fields, &pointer, "signature");
                remove_field(&mut fields, &pointer, "receipt_leaf_hash");
            }
            fields
        }
        _ => panic!("unknown anchor reference artifact {name}"),
    }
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
        let stored = std::fs::read(&path).test_unwrap();
        assert_eq!(
            verified_reference_fields(name, &stored),
            verified_reference_fields(name, &bytes),
            "{name}"
        );
    }
}
