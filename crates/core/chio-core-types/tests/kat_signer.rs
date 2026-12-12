//! Known-answer checks for the deterministic `KatSigner` (feature `kat`).
//!
//! The reference digests below were produced on the A0 build host with
//! RustCrypto `ml-dsa` 0.1.3 deterministic signing. The canonical copies
//! live in the A6 cross-check card; if the two ever differ, the A6 card wins
//! and this file is wrong.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use chio_core_types::crypto::kat::KatSigner;
use chio_core_types::crypto::{verify_wrapper, SigningWrapper};
use chio_core_types::{sha256_hex, Signer, SIGNING_WRAPPER_LEN, SIGNING_WRAPPER_PREFIX};
use chio_test_support::stack::on_big_stack;

const REFERENCE_SIGNATURE_SHA256: &str =
    "aecdf4549bc0e7e1fe9940d84092c9706074bb564f0513f9c42dd3c012b5bfdd";
const REFERENCE_PUBLIC_KEY_SHA256: &str =
    "91dc389cfaa01470b7f66eee45a4ae9026d154817c754dfe22298b3fa241ffcd";

/// Seed `00 01 02 .. 1f`.
fn reference_seed() -> [u8; 32] {
    let mut seed = [0u8; 32];
    for (index, byte) in seed.iter_mut().enumerate() {
        *byte = u8::try_from(index).unwrap();
    }
    seed
}

/// `"chio.signing-wrapper.v2\0"` followed by 128 bytes of `0x42`: a
/// well-formed 152-byte wrapper with fixed digests.
fn reference_message() -> Vec<u8> {
    let mut message = SIGNING_WRAPPER_PREFIX.to_vec();
    message.extend_from_slice(&[0x42; 128]);
    assert_eq!(message.len(), SIGNING_WRAPPER_LEN);
    message
}

#[test]
fn kat_signer_matches_the_crosscheck_reference() {
    on_big_stack(|| {
        let signer = KatSigner::from_seed(&reference_seed());
        let public_key = signer.public_key().unwrap();
        assert_eq!(
            sha256_hex(public_key.as_bytes()),
            REFERENCE_PUBLIC_KEY_SHA256
        );
        let signature = signer.sign_message(&reference_message()).unwrap();
        assert_eq!(sha256_hex(signature.as_bytes()), REFERENCE_SIGNATURE_SHA256);
    });
}

#[test]
fn kat_signer_is_deterministic() {
    on_big_stack(|| {
        let message = reference_message();
        let first = KatSigner::from_seed(&reference_seed())
            .sign_message(&message)
            .unwrap();
        let second = KatSigner::from_seed(&reference_seed())
            .sign_message(&message)
            .unwrap();
        assert_eq!(first, second);
    });
}

#[test]
fn kat_signature_verifies_with_the_production_verifier() {
    on_big_stack(|| {
        let signer = KatSigner::from_seed(&reference_seed());
        let message = reference_message();
        let wrapper = SigningWrapper::from_bytes(&message).unwrap();
        let signature = signer.sign_message(&message).unwrap();
        verify_wrapper(&signer.public_key().unwrap(), &wrapper, &signature).unwrap();

        // The production keypair derives the same public key from the seed.
        let production = chio_core_types::Keypair::from_seed(&reference_seed());
        assert_eq!(production.public_key(), signer.public_key().unwrap());
    });
}
