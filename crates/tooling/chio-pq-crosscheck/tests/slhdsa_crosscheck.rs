//! SLH-DSA-SHA2-256s cross-check: `fips205` signs hedged, and both `fips205`
//! and RustCrypto `slh-dsa` verify and refuse the same seals.

mod support;

use support::backends::{fips205_backend, slh_dsa_backend};
use support::on_big_stack;

const MESSAGE: &[u8] = b"chio.pq-crosscheck.v1 SLH-DSA-SHA2-256s seal message";

const PUBLIC_KEY_LEN: usize = 64;
const PRIVATE_KEY_LEN: usize = 128;
const SIGNATURE_LEN: usize = 29_792;
/// FIPS 205 SLH-DSA-SHA2-256s signature layout: the randomizer R (n = 32
/// bytes), then the FORS signature (k = 22 trees of a + 1 = 15 nodes of n
/// bytes), then the hypertree signature.
const R_END: usize = 32;
const FORS_END: usize = R_END + 22 * 15 * 32;

fn key_pair() -> (Vec<u8>, Vec<u8>) {
    fips205_backend::keygen_from_seeds(&[0x01u8; 32], &[0x02u8; 32], &[0x03u8; 32])
}

fn verify_both(public_key: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> [bool; 2] {
    [
        fips205_backend::verify(public_key, message, context, signature),
        slh_dsa_backend::verify(public_key, message, context, signature),
    ]
}

#[test]
fn fips205_signature_verifies_under_slh_dsa() {
    on_big_stack(|| {
        let (public_key, private_key) = key_pair();
        let first = fips205_backend::sign_hedged(&private_key, MESSAGE);
        let second = fips205_backend::sign_hedged(&private_key, MESSAGE);
        assert_ne!(
            first, second,
            "fips205 signed twice with the same randomness"
        );
        for signature in [&first, &second] {
            assert_eq!(
                verify_both(&public_key, MESSAGE, &[], signature),
                [true, true]
            );
        }
    });
}

#[test]
fn mutated_seal_is_rejected_by_both() {
    on_big_stack(|| {
        let (public_key, private_key) = key_pair();
        let signature = fips205_backend::sign_hedged(&private_key, MESSAGE);
        assert_eq!(
            verify_both(&public_key, MESSAGE, &[], &signature),
            [true, true]
        );

        for index in [
            0,
            R_END - 1,
            R_END,
            5_000,
            FORS_END - 1,
            FORS_END,
            20_000,
            SIGNATURE_LEN - 1,
        ] {
            let mut mutated = signature.clone();
            mutated[index] ^= 0x01;
            assert_eq!(
                verify_both(&public_key, MESSAGE, &[], &mutated),
                [false, false],
                "signature byte {index} flipped"
            );
        }

        let mut altered = MESSAGE.to_vec();
        altered[0] ^= 0x01;
        assert_eq!(
            verify_both(&public_key, &altered, &[], &signature),
            [false, false],
            "another message"
        );
        assert_eq!(
            verify_both(&public_key, MESSAGE, b"chio", &signature),
            [false, false],
            "a non-empty context"
        );

        let mut other_key = public_key.clone();
        other_key[PUBLIC_KEY_LEN - 1] ^= 0x01;
        assert_eq!(
            verify_both(&other_key, MESSAGE, &[], &signature),
            [false, false],
            "another public key"
        );
    });
}

#[test]
fn seal_sizes_are_fixed() {
    on_big_stack(|| {
        let (public_key, private_key) = key_pair();
        assert_eq!(public_key.len(), PUBLIC_KEY_LEN);
        assert_eq!(private_key.len(), PRIVATE_KEY_LEN);
        let signature = fips205_backend::sign_hedged(&private_key, MESSAGE);
        assert_eq!(signature.len(), SIGNATURE_LEN);

        let short = &signature[..SIGNATURE_LEN - 1];
        let mut long = signature.clone();
        long.push(0);
        assert_eq!(
            verify_both(&public_key, MESSAGE, &[], short),
            [false, false]
        );
        assert_eq!(
            verify_both(&public_key, MESSAGE, &[], &long),
            [false, false]
        );
        assert_eq!(
            verify_both(&public_key[..PUBLIC_KEY_LEN - 1], MESSAGE, &[], &signature),
            [false, false]
        );
    });
}
