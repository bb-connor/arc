//! C2SP Wycheproof ML-DSA-87 vectors against every pinned backend.
//!
//! A case marked `acceptable` must be listed in [`ACCEPTABLE`] by `tcId`, with
//! the verdict this suite gives it and the reason. The vendored files hold no
//! such case today, so the list is empty and any new one fails the test until
//! it is reviewed.

mod support;

use std::io::Write as _;

use chio_pq_crosscheck::wycheproof::{
    self, MlDsaSignSeedGroup, MlDsaVerifyGroup, Verdict, WycheproofCase, WycheproofFile,
};
use fips204::ml_dsa_87;
use fips204::traits::{KeyGen as _, Signer as _};
use ml_dsa::{MlDsa87, SigningKey, B32};
use support::{array, on_big_stack, Backend};

const SIGN_SEED: &str = include_str!("../vectors/wycheproof/mldsa_87_sign_seed_test.json");
const VERIFY: &str = include_str!("../vectors/wycheproof/mldsa_87_verify_test.json");

/// `(file, tcId, treated as valid, reason)` for every `acceptable` case.
const ACCEPTABLE: &[(&str, u64, bool, &str)] = &[];

fn expected_valid(file: &str, case: &WycheproofCase) -> bool {
    match case.result {
        Verdict::Valid => true,
        Verdict::Invalid => false,
        Verdict::Acceptable => {
            match ACCEPTABLE
                .iter()
                .find(|(name, tc_id, _, _)| *name == file && *tc_id == case.tc_id)
            {
                Some((_, _, valid, _)) => *valid,
                None => panic!(
                    "{file} tcId {} is `acceptable` but not listed in ACCEPTABLE",
                    case.tc_id
                ),
            }
        }
    }
}

fn load<G: serde::de::DeserializeOwned>(text: &str, schema: &str) -> WycheproofFile<G> {
    let file = match wycheproof::parse::<G>(text) {
        Ok(file) => file,
        Err(error) => panic!("{schema}: {error}"),
    };
    assert_eq!(file.algorithm, "ML-DSA-87");
    assert_eq!(file.schema, schema);
    file
}

fn report(line: &str) {
    let mut stderr = std::io::stderr().lock();
    let _ = writeln!(stderr, "{line}");
}

#[test]
fn wycheproof_mldsa87_verify() {
    on_big_stack(|| {
        let file: WycheproofFile<MlDsaVerifyGroup> = load(VERIFY, "mldsa_verify_schema.json");
        let mut cases = 0u64;
        for group in &file.test_groups {
            assert_eq!(group.kind, "MlDsaVerify");
            for case in &group.tests {
                cases += 1;
                let valid = expected_valid("verify", case);
                let message = match &case.msg {
                    Some(message) => message,
                    None => panic!("verify tcId {} has no msg", case.tc_id),
                };
                let context = case.ctx.as_deref().unwrap_or_default();
                let runners: Vec<Backend> = Backend::ALL
                    .iter()
                    .copied()
                    .filter(|backend| backend.takes_context() || context.is_empty())
                    .collect();
                assert!(
                    !runners.is_empty(),
                    "verify tcId {}: no backend can run it",
                    case.tc_id
                );
                for backend in runners {
                    assert_eq!(
                        backend.verify(&group.public_key, message, context, &case.sig),
                        valid,
                        "verify tcId {} ({}): {}",
                        case.tc_id,
                        case.comment,
                        backend.name()
                    );
                }
            }
        }
        assert_eq!(cases, file.number_of_tests);
        report(&format!("mldsa87 wycheproof verify: {cases} cases"));
    });
}

/// Pure deterministic or supplied-`rnd` signing with `fips204`.
fn fips204_sign(
    seed: &[u8; 32],
    message: &[u8],
    context: &[u8],
    rnd: &[u8; 32],
) -> Option<Vec<u8>> {
    let (_public_key, private_key) = ml_dsa_87::KG::keygen_from_seed(seed);
    private_key
        .try_sign_with_seed(rnd, message, context)
        .ok()
        .map(|signature| signature.to_vec())
}

/// Pure signing with RustCrypto `ml-dsa`: deterministic, supplied `rnd`, or
/// from a precomputed message representative `mu`.
fn ml_dsa_sign(seed: &[u8; 32], case: &WycheproofCase) -> Option<Vec<u8>> {
    let signing_key = SigningKey::<MlDsa87>::from_seed(&B32::from(*seed));
    let key = signing_key.expanded_key();
    let context = case.ctx.as_deref().unwrap_or_default();
    match (&case.msg, &case.mu, &case.rnd) {
        (Some(message), _, None) => key
            .sign_deterministic(message, context)
            .ok()
            .map(|signature| signature.encode().to_vec()),
        (Some(message), _, Some(rnd)) => {
            let rnd: [u8; 32] = array(rnd, "rnd");
            let context_len = u8::try_from(context.len()).ok()?;
            Some(
                key.sign_internal(
                    &[&[0u8, context_len], context, message.as_slice()],
                    &B32::from(rnd),
                )
                .encode()
                .to_vec(),
            )
        }
        (None, Some(mu), None) => {
            let mu: [u8; 64] = array(mu, "mu");
            Some(key.sign_mu_deterministic(&mu.into()).encode().to_vec())
        }
        _ => panic!(
            "sign tcId {}: unhandled combination of msg, mu and rnd",
            case.tc_id
        ),
    }
}

#[test]
fn wycheproof_mldsa87_sign_from_seed() {
    on_big_stack(|| {
        let file: WycheproofFile<MlDsaSignSeedGroup> =
            load(SIGN_SEED, "mldsa_sign_seed_schema.json");
        let mut cases = 0u64;
        for group in &file.test_groups {
            assert_eq!(group.kind, "MlDsaSign");
            let Ok(seed) = <[u8; 32]>::try_from(group.private_seed.as_slice()) else {
                // A malformed seed: every case must be invalid and every
                // backend must refuse the key.
                for case in &group.tests {
                    cases += 1;
                    assert!(
                        !expected_valid("sign_seed", case),
                        "sign tcId {}: a {}-byte seed is marked valid",
                        case.tc_id,
                        group.private_seed.len()
                    );
                }
                #[cfg(not(target_arch = "wasm32"))]
                assert!(aws_lc_rs::signature::PqdsaKeyPair::from_seed(
                    &aws_lc_rs::signature::ML_DSA_87_SIGNING,
                    &group.private_seed
                )
                .is_err());
                continue;
            };

            if let Some(public_key) = &group.public_key {
                for backend in Backend::ALL {
                    assert!(
                        backend.public_key_from_seed(&seed) == *public_key,
                        "seed {}: {} public key differs",
                        hex::encode(seed),
                        backend.name()
                    );
                }
            }

            for case in &group.tests {
                cases += 1;
                let valid = expected_valid("sign_seed", case);
                let context = case.ctx.as_deref().unwrap_or_default();
                let mut ran = 0usize;

                // fips204 signs from the message only (no mu entry point is
                // enabled), deterministically or with the supplied rnd.
                if let Some(message) = &case.msg {
                    let rnd: [u8; 32] = match &case.rnd {
                        Some(rnd) => array(rnd, "rnd"),
                        None => [0u8; 32],
                    };
                    let signature = fips204_sign(&seed, message, context, &rnd);
                    if valid {
                        assert!(
                            signature.as_deref() == Some(case.sig.as_slice()),
                            "sign tcId {} ({}): fips204 signature differs",
                            case.tc_id,
                            case.comment
                        );
                    } else {
                        assert!(
                            signature.is_none(),
                            "sign tcId {}: fips204 signed",
                            case.tc_id
                        );
                    }
                    ran += 1;
                }

                let signature = ml_dsa_sign(&seed, case);
                if valid {
                    assert!(
                        signature.as_deref() == Some(case.sig.as_slice()),
                        "sign tcId {} ({}): ml-dsa signature differs",
                        case.tc_id,
                        case.comment
                    );
                } else {
                    assert!(
                        signature.is_none(),
                        "sign tcId {}: ml-dsa signed",
                        case.tc_id
                    );
                }
                ran += 1;

                // A valid signature over a message must verify everywhere.
                if let (true, Some(message), Some(public_key)) =
                    (valid, &case.msg, &group.public_key)
                {
                    for backend in Backend::ALL {
                        if backend.takes_context() || context.is_empty() {
                            assert!(
                                backend.verify(public_key, message, context, &case.sig),
                                "sign tcId {}: {} refused the expected signature",
                                case.tc_id,
                                backend.name()
                            );
                        }
                    }
                }
                assert!(ran > 0, "sign tcId {}: no backend ran it", case.tc_id);
            }
        }
        assert_eq!(cases, file.number_of_tests);
        report(&format!("mldsa87 wycheproof sign_seed: {cases} cases"));
    });
}
