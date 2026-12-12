//! The deterministic ML-DSA-87 KAT signer against fixed reference digests and
//! against every pure verifier.
//!
//! The reference digests come from `a0-results.md` row 17 (the interop
//! write-up): `fips204`, RustCrypto `ml-dsa`, Go `crypto/mldsa`
//! `SignDeterministic` and OpenSSL 3.5 `deterministic:1` all gave these bytes.

mod support;

use ml_dsa::{MlDsa87, SigningKey, B32};
use support::kat::{kat_public_key, kat_sign, KAT_PUBLIC_KEY_LEN, KAT_SIGNATURE_LEN};
use support::{ok, on_big_stack, sha256_hex, Backend};

/// sha256 of the ML-DSA-87 public key for seed `00 01 .. 1f`.
const REFERENCE_PUBLIC_KEY_SHA256: &str =
    "91dc389cfaa01470b7f66eee45a4ae9026d154817c754dfe22298b3fa241ffcd";
/// sha256 of the KAT signature over [`wrapper_message`].
const REFERENCE_SIGNATURE_SHA256: &str =
    "aecdf4549bc0e7e1fe9940d84092c9706074bb564f0513f9c42dd3c012b5bfdd";
/// sha256 of the KAT signature over [`counting_message`].
const SECOND_REFERENCE_SIGNATURE_SHA256: &str =
    "c1d0438da85b129fbfbf8ad77b32f1d255696a863ffc126aa7503715255797a7";
/// sha256 of the signature the removed `pq-kat` signer shape gives over
/// [`wrapper_message`]: the internal interface over the bare message, with
/// `rnd` zero. Go, OpenSSL and `fips204` refused it in the same experiment.
const INTERNAL_INTERFACE_SIGNATURE_SHA256: &str =
    "96982b9b20ebf3955c4fc2df4811da592fa24f8318a491122fd7f31659bb6787";

fn reference_seed() -> [u8; 32] {
    core::array::from_fn(|index| index as u8)
}

/// `"chio.signing-wrapper.v2\0"` followed by 128 bytes of 0x42: 152 bytes.
fn wrapper_message() -> Vec<u8> {
    let mut message = b"chio.signing-wrapper.v2\0".to_vec();
    message.extend_from_slice(&[0x42u8; 128]);
    message
}

/// Bytes 0x00 to 0x97: 152 bytes.
fn counting_message() -> Vec<u8> {
    (0u8..=0x97).collect()
}

#[test]
fn kat_signer_matches_reference_digests() {
    on_big_stack(|| {
        let seed = reference_seed();
        let message = wrapper_message();
        assert_eq!(message.len(), 152);
        let public_key = kat_public_key(&seed);
        let signature = kat_sign(&seed, &message);
        assert_eq!(public_key.len(), KAT_PUBLIC_KEY_LEN);
        assert_eq!(signature.len(), KAT_SIGNATURE_LEN);
        assert_eq!(sha256_hex(&public_key), REFERENCE_PUBLIC_KEY_SHA256);
        assert_eq!(sha256_hex(&signature), REFERENCE_SIGNATURE_SHA256);
    });
}

#[test]
fn kat_signer_matches_second_reference_message() {
    on_big_stack(|| {
        let seed = reference_seed();
        let message = counting_message();
        assert_eq!(message.len(), 152);
        assert_eq!(
            sha256_hex(&kat_public_key(&seed)),
            REFERENCE_PUBLIC_KEY_SHA256
        );
        assert_eq!(
            sha256_hex(&kat_sign(&seed, &message)),
            SECOND_REFERENCE_SIGNATURE_SHA256
        );
    });
}

#[test]
fn kat_signer_is_deterministic() {
    on_big_stack(|| {
        let seed = reference_seed();
        let message = wrapper_message();
        assert_eq!(kat_sign(&seed, &message), kat_sign(&seed, &message));
        assert_eq!(kat_public_key(&seed), kat_public_key(&seed));
        let other_seed = [0x5au8; 32];
        assert_ne!(kat_sign(&seed, &message), kat_sign(&other_seed, &message));
    });
}

#[test]
fn kat_signature_verifies_under_every_pure_verifier() {
    on_big_stack(|| {
        let seed = reference_seed();
        for message in [wrapper_message(), counting_message()] {
            let public_key = kat_public_key(&seed);
            let signature = kat_sign(&seed, &message);
            for backend in Backend::ALL {
                assert_eq!(
                    backend.public_key_from_seed(&seed),
                    public_key.to_vec(),
                    "{} public key",
                    backend.name()
                );
                assert!(
                    backend.verify(&public_key, &message, &[], &signature),
                    "{} refused the KAT signature",
                    backend.name()
                );
            }
        }
    });
}

#[test]
fn kat_signer_equals_ml_dsa_deterministic_output() {
    on_big_stack(|| {
        let seed = reference_seed();
        let signing_key = SigningKey::<MlDsa87>::from_seed(&B32::from(seed));
        for message in [wrapper_message(), counting_message()] {
            let deterministic = ok(
                signing_key.expanded_key().sign_deterministic(&message, &[]),
                "ml-dsa deterministic signing",
            );
            assert_eq!(&kat_sign(&seed, &message)[..], &deterministic.encode()[..]);
        }
    });
}

#[test]
fn sign_internal_output_is_rejected_by_pure_verifiers() {
    on_big_stack(|| {
        let seed = reference_seed();
        let message = wrapper_message();
        let public_key = kat_public_key(&seed);
        let signing_key = SigningKey::<MlDsa87>::from_seed(&B32::from(seed));
        // ML-DSA.Sign_internal over the bare message: no 0x00 || len(ctx) || ctx
        // prefix. This is what the removed `pq-kat` signer produced.
        let internal = signing_key
            .expanded_key()
            .sign_internal(&[message.as_slice()], &B32::default())
            .encode()
            .to_vec();
        assert_eq!(sha256_hex(&internal), INTERNAL_INTERFACE_SIGNATURE_SHA256);
        assert_ne!(&internal[..], &kat_sign(&seed, &message)[..]);
        for backend in Backend::ALL {
            assert!(
                !backend.verify(&public_key, &message, &[], &internal),
                "{} accepted an internal-interface signature as pure ML-DSA",
                backend.name()
            );
        }
    });
}
