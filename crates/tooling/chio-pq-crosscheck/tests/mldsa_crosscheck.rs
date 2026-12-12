//! ML-DSA-87 cross-check: every pinned backend derives the same keys, accepts
//! every other backend's hedged signatures, and refuses the same malformed
//! inputs.

mod support;

use fips204::ml_dsa_87;
use fips204::traits::{KeyGen as _, Signer as _};
use ml_dsa::{MlDsa87, SigningKey, B32};
use support::backends::SystemRng;
use support::kat::{kat_public_key, kat_sign};
use support::{ok, on_big_stack, Backend};

const MESSAGE: &[u8] = b"chio.pq-crosscheck.v1 ML-DSA-87 cross-verification message";

/// ML-DSA-87 signature layout (FIPS 204 sigEncode): the challenge `c~`
/// (lambda / 4 = 64 bytes), then `z` (l = 7 polynomials of 256 20-bit
/// coefficients), then the hint (omega = 75 index bytes and k = 8 count bytes).
const CHALLENGE_END: usize = 64;
const Z_END: usize = 4544;
const SIGNATURE_LEN: usize = 4627;
const OMEGA: usize = 75;
const K: usize = 8;
/// gamma1 - beta for ML-DSA-87: 2^19 - tau * eta = 524288 - 60 * 2.
const BETA: u32 = 120;

fn seeds() -> Vec<[u8; 32]> {
    vec![
        [0u8; 32],
        [0xffu8; 32],
        core::array::from_fn(|index| index as u8),
        core::array::from_fn(|index| (index as u8).wrapping_mul(37).wrapping_add(11)),
    ]
}

#[test]
fn public_key_from_seed_agrees_across_backends() {
    on_big_stack(|| {
        for seed in seeds() {
            let reference = kat_public_key(&seed).to_vec();
            assert_eq!(reference.len(), 2592);
            for backend in Backend::ALL {
                assert_eq!(
                    backend.public_key_from_seed(&seed),
                    reference,
                    "{} public key for seed {}",
                    backend.name(),
                    hex::encode(seed)
                );
            }
        }
    });
}

#[test]
fn hedged_signatures_differ_and_cross_verify() {
    on_big_stack(|| {
        let seed = [0x42u8; 32];
        let public_key = kat_public_key(&seed);
        let mut altered = MESSAGE.to_vec();
        altered[0] ^= 0x01;
        for signer in Backend::ALL {
            let first = signer.sign_hedged(&seed, MESSAGE);
            let second = signer.sign_hedged(&seed, MESSAGE);
            assert_eq!(
                first.len(),
                SIGNATURE_LEN,
                "{} signature length",
                signer.name()
            );
            assert_ne!(
                first,
                second,
                "{} signed twice with the same rnd",
                signer.name()
            );
            assert_ne!(
                &first[..],
                &kat_sign(&seed, MESSAGE)[..],
                "{} hedged signature equals the deterministic one",
                signer.name()
            );
            for verifier in Backend::ALL {
                for signature in [&first, &second] {
                    assert!(
                        verifier.verify(&public_key, MESSAGE, &[], signature),
                        "{} refused a hedged {} signature",
                        verifier.name(),
                        signer.name()
                    );
                    assert!(
                        !verifier.verify(&public_key, &altered, &[], signature),
                        "{} accepted a {} signature over another message",
                        verifier.name(),
                        signer.name()
                    );
                }
            }
        }
    });
}

/// Structured mutations of a valid signature, one per region and per hint
/// encoding rule. Each one must be refused.
fn mutations(signature: &[u8; SIGNATURE_LEN]) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let flip = |index: usize| {
        let mut mutated = signature.to_vec();
        mutated[index] ^= 0x01;
        mutated
    };

    for index in [0, 31, CHALLENGE_END - 1] {
        out.push((format!("challenge byte {index} flipped"), flip(index)));
    }
    for index in [CHALLENGE_END, 2304, Z_END - 1] {
        out.push((format!("z byte {index} flipped"), flip(index)));
    }

    // z[0][0] = gamma1 - beta, exactly at the bound. sigEncode packs
    // gamma1 - z as 20 bits, little-endian, so the packed value is beta.
    let mut at_bound = signature.to_vec();
    at_bound[CHALLENGE_END] = BETA as u8;
    at_bound[CHALLENGE_END + 1] = 0;
    at_bound[CHALLENGE_END + 2] &= 0xf0;
    out.push(("z coefficient at gamma1 - beta".to_string(), at_bound));

    let hint = &signature[Z_END..];
    let counts = &hint[OMEGA..OMEGA + K];
    let total = usize::from(counts[K - 1]);

    // Two hint indices of one polynomial swapped, so they are out of order.
    let mut start = 0usize;
    let mut swapped = None;
    for &count in counts {
        let end = usize::from(count);
        if end >= start + 2 {
            let mut mutated = signature.to_vec();
            mutated.swap(Z_END + start, Z_END + start + 1);
            swapped = Some(mutated);
            break;
        }
        start = end;
    }
    let swapped = match swapped {
        Some(mutated) => mutated,
        None => panic!("the base signature has no polynomial with two hints"),
    };
    out.push(("hint indices out of order".to_string(), swapped));

    // A hint count above omega.
    let mut too_many = signature.to_vec();
    too_many[Z_END + OMEGA + K - 1] = (OMEGA + 1) as u8;
    out.push(("hint count above omega".to_string(), too_many));

    // A non-zero byte in the unused index slots after the last hint.
    assert!(total < OMEGA, "the base signature uses every hint slot");
    let mut padding = signature.to_vec();
    padding[Z_END + total] = 0x01;
    out.push(("non-zero hint padding".to_string(), padding));

    out
}

#[test]
fn mutated_signatures_are_rejected_by_every_backend() {
    on_big_stack(|| {
        let seed: [u8; 32] = core::array::from_fn(|index| index as u8);
        let public_key = kat_public_key(&seed);
        let signature = kat_sign(&seed, MESSAGE);
        for backend in Backend::ALL {
            assert!(
                backend.verify(&public_key, MESSAGE, &[], &signature),
                "{} refused the unmutated signature",
                backend.name()
            );
        }
        for (label, mutated) in mutations(&signature) {
            assert_eq!(mutated.len(), SIGNATURE_LEN);
            assert_ne!(
                &mutated[..],
                &signature[..],
                "{label}: mutation changed nothing"
            );
            for backend in Backend::ALL {
                assert!(
                    !backend.verify(&public_key, MESSAGE, &[], &mutated),
                    "{} accepted a signature with {label}",
                    backend.name()
                );
            }
        }
    });
}

#[test]
fn nonempty_context_signature_is_rejected_with_empty_context() {
    on_big_stack(|| {
        let seed = [0x07u8; 32];
        let context = b"chio";
        let public_key = kat_public_key(&seed);

        let (_fips_public, fips_private) = ml_dsa_87::KG::keygen_from_seed(&seed);
        let fips_signature = ok(
            fips_private.try_sign_with_rng(&mut rand_core::OsRng, MESSAGE, context),
            "fips204 hedged signing with a context",
        )
        .to_vec();
        let signing_key = SigningKey::<MlDsa87>::from_seed(&B32::from(seed));
        let ml_dsa_signature = ok(
            signing_key
                .expanded_key()
                .sign_randomized(MESSAGE, context, &mut SystemRng),
            "ml-dsa hedged signing with a context",
        )
        .encode()
        .to_vec();

        for signature in [&fips_signature, &ml_dsa_signature] {
            for backend in Backend::ALL {
                assert!(
                    !backend.verify(&public_key, MESSAGE, &[], signature),
                    "{} accepted a context signature under the empty context",
                    backend.name()
                );
                assert_eq!(
                    backend.verify(&public_key, MESSAGE, context, signature),
                    backend.takes_context(),
                    "{} under the signing context",
                    backend.name()
                );
            }
        }
    });
}

#[test]
fn wrong_length_key_and_signature_are_rejected() {
    on_big_stack(|| {
        let seed = [0x23u8; 32];
        let public_key = kat_public_key(&seed).to_vec();
        let signature = kat_sign(&seed, MESSAGE).to_vec();

        let mut long_key = public_key.clone();
        long_key.push(0);
        let short_key = public_key[..public_key.len() - 1].to_vec();
        let mut long_signature = signature.clone();
        long_signature.push(0);
        let short_signature = signature[..signature.len() - 1].to_vec();
        assert_eq!(short_key.len(), 2591);
        assert_eq!(long_key.len(), 2593);
        assert_eq!(short_signature.len(), 4626);
        assert_eq!(long_signature.len(), 4628);

        for backend in Backend::ALL {
            assert!(backend.verify(&public_key, MESSAGE, &[], &signature));
            for key in [&short_key, &long_key] {
                assert!(
                    !backend.verify(key, MESSAGE, &[], &signature),
                    "{} accepted a {}-byte public key",
                    backend.name(),
                    key.len()
                );
            }
            for bad in [&short_signature, &long_signature] {
                assert!(
                    !backend.verify(&public_key, MESSAGE, &[], bad),
                    "{} accepted a {}-byte signature",
                    backend.name(),
                    bad.len()
                );
            }
        }
    });
}
