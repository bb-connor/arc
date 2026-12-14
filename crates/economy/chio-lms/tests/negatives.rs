//! Every way a signature or public key can be wrong is rejected, and
//! verification never panics.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use chio_lms::{
    public_key_candidate, verify, LmotsIdentifier, LmotsPublicKey, LmotsSecret, LmotsSignature,
    LmsError, MasterSecret, MemoryStateStore, OneTimeSigner, ReleaseKeyContext, ReleasePurpose, N,
    P, PUBLIC_KEY_LEN, SIGNATURE_LEN,
};
use proptest::prelude::*;
use serde::Deserialize;

const RFC_CASE_JSON: &str = include_str!("../vectors/rfc8554_test_case_2_sig0.json");

#[derive(Deserialize)]
struct RfcInput {
    identifier: String,
    q: u32,
    message: String,
    signature: String,
    seed: String,
}

/// A valid `(public key, message, signature)` from RFC 8554 Appendix F,
/// Test Case 2, `sig[0]`.
fn rfc_case() -> (LmotsPublicKey, Vec<u8>, Vec<u8>) {
    let case: RfcInput = serde_json::from_str(RFC_CASE_JSON).unwrap();
    let identifier = LmotsIdentifier::from_bytes(
        <[u8; 16]>::try_from(hex::decode(&case.identifier).unwrap()).unwrap(),
    );
    let seed = <[u8; 32]>::try_from(hex::decode(&case.seed).unwrap()).unwrap();
    let public_key = LmotsSecret::from_seed(identifier, case.q, seed).public_key();
    let message = hex::decode(&case.message).unwrap();
    let signature = hex::decode(&case.signature).unwrap();
    verify(&public_key, &message, &signature).unwrap();
    (public_key, message, signature)
}

fn context(nonce: u8) -> ReleaseKeyContext {
    ReleaseKeyContext {
        purpose: ReleasePurpose::Escrow,
        chain_id: [0x01; 32],
        contract: [0x02; 20],
        subject: [0x03; 32],
        party: [0x04; 20],
        nonce: [nonce; 32],
    }
}

fn assert_invalid(result: Result<(), LmsError>) {
    assert!(
        matches!(result, Err(LmsError::InvalidSignature)),
        "expected InvalidSignature, got {result:?}"
    );
}

fn flip(bytes: &[u8], byte: usize, bit: u8) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out[byte] ^= 1 << bit;
    out
}

#[test]
fn wrong_message_is_rejected() {
    let (public_key, message, signature) = rfc_case();
    for index in 0..message.len() {
        assert_invalid(verify(&public_key, &flip(&message, index, 0), &signature));
    }
    assert_invalid(verify(&public_key, &[], &signature));
    let mut longer = message.clone();
    longer.push(0);
    assert_invalid(verify(&public_key, &longer, &signature));
    assert_invalid(verify(&public_key, &message[..55], &signature));
}

#[test]
fn flipped_bit_in_typecode_is_rejected() {
    let (public_key, message, signature) = rfc_case();
    for byte in 0..4 {
        for bit in 0..8 {
            let result = verify(&public_key, &message, &flip(&signature, byte, bit));
            assert!(
                matches!(result, Err(LmsError::UnsupportedTypecode { .. })),
                "byte {byte} bit {bit}: {result:?}"
            );
            assert!(LmotsSignature::from_bytes(&flip(&signature, byte, bit)).is_err());
        }
    }
}

#[test]
fn flipped_bit_in_randomizer_is_rejected() {
    let (public_key, message, signature) = rfc_case();
    for byte in 4..4 + N {
        for bit in 0..8 {
            assert_invalid(verify(&public_key, &message, &flip(&signature, byte, bit)));
        }
    }
}

#[test]
fn flipped_bit_in_each_chain_element_is_rejected() {
    let (public_key, message, signature) = rfc_case();
    for element in 0..P {
        let start = 4 + N + element * N;
        // A different byte and bit in each element.
        let byte = start + element % N;
        let bit = u8::try_from(element % 8).unwrap();
        assert_invalid(verify(&public_key, &message, &flip(&signature, byte, bit)));
        // First and last byte of the element too.
        assert_invalid(verify(&public_key, &message, &flip(&signature, start, 7)));
        assert_invalid(verify(
            &public_key,
            &message,
            &flip(&signature, start + N - 1, 0),
        ));
    }
}

#[test]
fn other_typecodes_are_rejected() {
    let (public_key, message, signature) = rfc_case();
    for typecode in [0_u32, 1, 2, 4, 0xffff_ffff] {
        let mut changed = signature.clone();
        changed[..4].copy_from_slice(&typecode.to_be_bytes());
        let result = verify(&public_key, &message, &changed);
        assert!(
            matches!(result, Err(LmsError::UnsupportedTypecode { found }) if found == typecode),
            "typecode {typecode}: {result:?}"
        );
        assert!(matches!(
            LmotsSignature::from_bytes(&changed),
            Err(LmsError::UnsupportedTypecode { .. })
        ));

        let mut key = public_key.to_bytes();
        key[..4].copy_from_slice(&typecode.to_be_bytes());
        assert!(matches!(
            LmotsPublicKey::from_bytes(&key),
            Err(LmsError::UnsupportedTypecode { found }) if found == typecode
        ));
    }
}

#[test]
fn short_long_and_empty_signatures_are_rejected() {
    let (public_key, message, signature) = rfc_case();
    let mut long = signature.clone();
    long.push(0);
    for candidate in [
        &signature[..SIGNATURE_LEN - 1],
        long.as_slice(),
        &[][..],
        &signature[..3],
        &signature[..4],
        &signature[..4 + N],
    ] {
        let result = verify(&public_key, &message, candidate);
        assert!(
            matches!(result, Err(LmsError::Length { expected: SIGNATURE_LEN, actual, .. }) if actual == candidate.len()),
            "length {}: {result:?}",
            candidate.len()
        );
        assert!(LmotsSignature::from_bytes(candidate).is_err());
    }

    let key = public_key.to_bytes();
    let mut long_key = key.to_vec();
    long_key.push(0);
    for candidate in [
        &key[..PUBLIC_KEY_LEN - 1],
        long_key.as_slice(),
        &[][..],
        &key[..3],
    ] {
        assert!(matches!(
            LmotsPublicKey::from_bytes(candidate),
            Err(LmsError::Length {
                expected: PUBLIC_KEY_LEN,
                ..
            })
        ));
    }
}

#[test]
fn wrong_identifier_wrong_q_and_wrong_k_are_rejected() {
    let (public_key, message, signature) = rfc_case();
    let mut identifier = *public_key.identifier().as_bytes();
    identifier[0] ^= 1;
    let wrong_identifier = LmotsPublicKey::new(
        LmotsIdentifier::from_bytes(identifier),
        public_key.q(),
        *public_key.k(),
    );
    assert_invalid(verify(&wrong_identifier, &message, &signature));

    for q in [0, 2, 4, u32::MAX] {
        let wrong_q = LmotsPublicKey::new(*public_key.identifier(), q, *public_key.k());
        assert_invalid(verify(&wrong_q, &message, &signature));
    }

    for byte in [0, 15, 31] {
        let mut k = *public_key.k();
        k[byte] ^= 0x80;
        let wrong_k = LmotsPublicKey::new(*public_key.identifier(), public_key.q(), k);
        assert_invalid(verify(&wrong_k, &message, &signature));
    }
}

#[test]
fn signature_under_another_key_is_rejected() {
    let master = MasterSecret::from_bytes([0x5a; 32]).unwrap();
    let store = MemoryStateStore::new(&master);
    let signer = OneTimeSigner::new(&master, &store).unwrap();
    let message = b"settle escrow";
    let first = signer.issue(&context(1)).unwrap();
    let second = signer.issue(&context(2)).unwrap();
    let signature = signer.sign(&context(1), message).unwrap();

    verify(&first, message, signature.as_bytes()).unwrap();
    assert_invalid(verify(&second, message, signature.as_bytes()));

    // And the RFC key does not accept it either.
    let (rfc_key, _, _) = rfc_case();
    assert_invalid(verify(&rfc_key, message, signature.as_bytes()));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn verify_never_panics_on_arbitrary_bytes(
        signature in proptest::collection::vec(any::<u8>(), 0..=4096),
        message in proptest::collection::vec(any::<u8>(), 0..=256),
        q in any::<u32>(),
        identifier in any::<[u8; 16]>(),
    ) {
        let (public_key, _, _) = rfc_case();
        prop_assert!(verify(&public_key, &message, &signature).is_err());
        let identifier = LmotsIdentifier::from_bytes(identifier);
        let _ = public_key_candidate(&identifier, q, &message, &signature);
        let _ = LmotsSignature::from_bytes(&signature);
        let _ = LmotsPublicKey::from_bytes(&signature);
    }

    #[test]
    fn verify_never_panics_on_well_formed_random_signatures(
        body in proptest::collection::vec(any::<u8>(), SIGNATURE_LEN - 4),
        message in proptest::collection::vec(any::<u8>(), 0..=64),
    ) {
        let (public_key, _, _) = rfc_case();
        let mut signature = 3_u32.to_be_bytes().to_vec();
        signature.extend_from_slice(&body);
        prop_assert!(LmotsSignature::from_bytes(&signature).is_ok());
        prop_assert!(matches!(
            verify(&public_key, &message, &signature),
            Err(LmsError::InvalidSignature)
        ));
    }
}
