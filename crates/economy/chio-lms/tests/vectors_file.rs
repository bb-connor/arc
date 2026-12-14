//! The committed vector file for the contract tests
//! (`vectors/lmots_sha256_n32_w4.json`) is exactly what
//! `examples/write_vectors.rs` writes, and every case verifies here and in
//! the second implementation.
#![allow(clippy::unwrap_used, clippy::expect_used)]

// The generator itself, so this test and the example cannot drift apart.
#[allow(dead_code)]
#[path = "../examples/write_vectors.rs"]
mod write_vectors;

use chio_lms::{verify, LmotsIdentifier, LmotsPublicKey, SIGNATURE_LEN};
use lms_signature::ots::{LmsOtsSha256N32W4, Signature, VerifyingKey};
use signature::Verifier;
use write_vectors::{VectorFile, SCHEMA};

const COMMITTED: &str = include_str!("../vectors/lmots_sha256_n32_w4.json");

#[test]
fn committed_vector_file_is_the_generator_output() {
    let generated = write_vectors::vector_document().unwrap();
    assert!(
        generated == COMMITTED,
        "vectors/lmots_sha256_n32_w4.json is stale: run `cargo run -p chio-lms --example \
         write_vectors -- crates/economy/chio-lms/vectors/lmots_sha256_n32_w4.json`"
    );
}

#[test]
fn every_case_verifies_here_and_in_the_second_implementation() {
    let file: VectorFile = serde_json::from_str(COMMITTED).unwrap();
    assert_eq!(file.schema, SCHEMA);
    assert_eq!(file.cases.len(), 9);
    assert_eq!(file.cases[0].source, "rfc8554");
    assert_eq!(file.cases[0].q, 3);
    assert!(file.cases[0].context_info.is_none());

    for (index, case) in file.cases.iter().enumerate() {
        if index > 0 {
            assert_eq!(case.source, "chio-lms");
            assert_eq!(case.q, 0, "Chio's own keys use q = 0");
            assert_eq!(
                hex::decode(case.context_info.as_ref().unwrap())
                    .unwrap()
                    .len(),
                137
            );
            assert_eq!(hex::decode(&case.message).unwrap().len(), 32);
        }
        let identifier = LmotsIdentifier::from_bytes(
            <[u8; 16]>::try_from(hex::decode(&case.identifier).unwrap()).unwrap(),
        );
        let k = <[u8; 32]>::try_from(hex::decode(&case.k).unwrap()).unwrap();
        let message = hex::decode(&case.message).unwrap();
        let signature = hex::decode(&case.signature).unwrap();
        assert_eq!(signature.len(), SIGNATURE_LEN);

        let public_key = LmotsPublicKey::new(identifier, case.q, k);
        verify(&public_key, &message, &signature).unwrap();

        let their_key =
            VerifyingKey::<LmsOtsSha256N32W4>::try_from(&public_key.to_bytes()[..]).unwrap();
        let their_signature = Signature::<LmsOtsSha256N32W4>::try_from(&signature[..]).unwrap();
        their_key.verify(&message, &their_signature).unwrap();

        // The file binds each message: a changed one is rejected by both.
        let mut changed = message.clone();
        changed[0] ^= 1;
        assert!(verify(&public_key, &changed, &signature).is_err());
        assert!(their_key.verify(&changed, &their_signature).is_err());
    }
}
