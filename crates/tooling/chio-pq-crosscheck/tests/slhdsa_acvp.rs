//! NIST ACVP SLH-DSA-SHA2-256s vectors (external interface, pure signing)
//! against `fips205` and RustCrypto `slh-dsa`. `vectors/SOURCES.md` records
//! where each file comes from and how it was trimmed.

mod support;

use std::io::Write as _;

use chio_pq_crosscheck::acvp::{
    self, AcvpFile, SlhDsaKeyGenCase, SlhDsaKeyGenGroup, SlhDsaSigGenCase, SlhDsaSigGenGroup,
    SlhDsaSigVerGroup,
};
use fips205::slh_dsa_sha2_256s as slh;
use fips205::traits::{SerDes as _, Signer as _};
use support::backends::{fips205_backend, slh_dsa_backend};
use support::{array, ok, on_big_stack};

const KEYGEN: &str = include_str!("../vectors/acvp/SLH-DSA-keyGen-FIPS205.json");
const SIGGEN: &str = include_str!("../vectors/acvp/SLH-DSA-sigGen-FIPS205.json");
const SIGVER: &str = include_str!("../vectors/acvp/SLH-DSA-sigVer-FIPS205.json");

const PARAMETER_SET: &str = "SLH-DSA-SHA2-256s";

const FIPS205: &str = "fips205";
const SLH_DSA: &str = "slh-dsa";

fn check_header<G>(file: &AcvpFile<G>, mode: &str) {
    assert_eq!(file.algorithm, "SLH-DSA");
    assert_eq!(file.mode, mode);
    assert_eq!(file.revision, "FIPS205");
    assert!(!file.test_groups.is_empty(), "{mode}: no test groups");
}

fn keygen_file() -> AcvpFile<SlhDsaKeyGenGroup> {
    let file = ok(
        acvp::parse::<SlhDsaKeyGenGroup>(KEYGEN),
        "SLH-DSA keyGen vectors",
    );
    check_header(&file, "keyGen");
    for group in &file.test_groups {
        assert_eq!(group.parameter_set, PARAMETER_SET);
    }
    file
}

fn siggen_file() -> AcvpFile<SlhDsaSigGenGroup> {
    let file = ok(
        acvp::parse::<SlhDsaSigGenGroup>(SIGGEN),
        "SLH-DSA sigGen vectors",
    );
    check_header(&file, "sigGen");
    for group in &file.test_groups {
        assert_eq!(group.parameter_set, PARAMETER_SET);
        assert_eq!(group.signature_interface, "external");
        assert_eq!(group.pre_hash, "pure");
    }
    file
}

fn sigver_file() -> AcvpFile<SlhDsaSigVerGroup> {
    let file = ok(
        acvp::parse::<SlhDsaSigVerGroup>(SIGVER),
        "SLH-DSA sigVer vectors",
    );
    check_header(&file, "sigVer");
    for group in &file.test_groups {
        assert_eq!(group.parameter_set, PARAMETER_SET);
        assert_eq!(group.signature_interface, "external");
        assert_eq!(group.pre_hash, "pure");
    }
    file
}

// ----- Which backends run which case -----

fn keygen_runners(case: &SlhDsaKeyGenCase) -> Vec<&'static str> {
    if [&case.sk_seed, &case.sk_prf, &case.pk_seed]
        .iter()
        .all(|seed| seed.len() == 32)
    {
        vec![FIPS205]
    } else {
        Vec::new()
    }
}

/// `fips205` takes the supplied randomness; RustCrypto `slh-dsa` is the
/// verifier in this suite.
fn siggen_runners(group: &SlhDsaSigGenGroup, case: &SlhDsaSigGenCase) -> Vec<&'static str> {
    let randomness_matches = match (&case.additional_randomness, group.deterministic) {
        (None, true) => true,
        (Some(randomness), false) => randomness.len() == 32,
        _ => false,
    };
    if randomness_matches && case.context.len() <= 255 {
        vec![FIPS205]
    } else {
        Vec::new()
    }
}

fn sigver_runners() -> Vec<&'static str> {
    vec![FIPS205, SLH_DSA]
}

/// A `rand_core` 0.6 source that hands out exactly the bytes it was given,
/// once. An empty source refuses every draw, so a deterministic signing call
/// that reaches for randomness fails instead of silently hedging.
struct SuppliedRandomness {
    bytes: Option<Vec<u8>>,
}

impl fips205::RngCore for SuppliedRandomness {
    fn next_u32(&mut self) -> u32 {
        panic!("SLH-DSA signing drew a u32 from the supplied randomness")
    }

    fn next_u64(&mut self) -> u64 {
        panic!("SLH-DSA signing drew a u64 from the supplied randomness")
    }

    fn fill_bytes(&mut self, _dest: &mut [u8]) {
        panic!("SLH-DSA signing used the infallible draw")
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), fips205::RngError> {
        match self.bytes.take() {
            Some(bytes) if bytes.len() == dest.len() => {
                dest.copy_from_slice(&bytes);
                Ok(())
            }
            _ => Err(fips205::RngError::from(core::num::NonZeroU32::MIN)),
        }
    }
}

impl fips205::CryptoRng for SuppliedRandomness {}

fn fips205_sign(case: &SlhDsaSigGenCase) -> Vec<u8> {
    let private_key = ok(
        slh::PrivateKey::try_from_bytes(array(&case.sk, "SLH-DSA private key")),
        "fips205 private key",
    );
    let hedged = case.additional_randomness.is_some();
    let mut randomness = SuppliedRandomness {
        bytes: case.additional_randomness.clone(),
    };
    ok(
        private_key.try_sign_with_rng(&mut randomness, &case.message, &case.context, hedged),
        "fips205 signing",
    )
    .to_vec()
}

fn run_siggen(deterministic: bool) -> usize {
    let file = siggen_file();
    let mut ran = 0usize;
    for group in file
        .test_groups
        .iter()
        .filter(|group| group.deterministic == deterministic)
    {
        for case in &group.tests {
            let runners = siggen_runners(group, case);
            assert!(
                !runners.is_empty(),
                "tcId {}: no backend can run it",
                case.tc_id
            );
            for runner in runners {
                assert_eq!(runner, FIPS205);
                assert!(
                    fips205_sign(case) == case.signature,
                    "tcId {}: fips205 signature differs from the vector",
                    case.tc_id
                );
                assert!(
                    slh_dsa_backend::verify(
                        &case.pk,
                        &case.message,
                        &case.context,
                        &case.signature
                    ),
                    "tcId {}: slh-dsa refused the vector signature",
                    case.tc_id
                );
                ran += 1;
            }
        }
    }
    ran
}

#[test]
fn acvp_keygen_slhdsa_sha2_256s() {
    on_big_stack(|| {
        let file = keygen_file();
        for group in &file.test_groups {
            for case in &group.tests {
                assert!(
                    !keygen_runners(case).is_empty(),
                    "tcId {}: no backend can run it",
                    case.tc_id
                );
                let (public_key, private_key) = fips205_backend::keygen_from_seeds(
                    &array(&case.sk_seed, "SK.seed"),
                    &array(&case.sk_prf, "SK.prf"),
                    &array(&case.pk_seed, "PK.seed"),
                );
                assert!(
                    public_key == case.pk,
                    "tcId {}: public key differs",
                    case.tc_id
                );
                assert!(
                    private_key == case.sk,
                    "tcId {}: private key differs",
                    case.tc_id
                );
            }
        }
    });
}

#[test]
fn acvp_siggen_slhdsa_sha2_256s_deterministic() {
    let ran = on_big_stack(|| run_siggen(true));
    assert!(ran > 0, "no deterministic sigGen case ran");
}

#[test]
fn acvp_siggen_slhdsa_sha2_256s_supplied_randomness() {
    let ran = on_big_stack(|| run_siggen(false));
    assert!(ran > 0, "no sigGen case with supplied randomness ran");
}

#[test]
fn acvp_sigver_slhdsa_sha2_256s() {
    on_big_stack(|| {
        let file = sigver_file();
        for group in &file.test_groups {
            for case in &group.tests {
                for runner in sigver_runners() {
                    let accepted = match runner {
                        FIPS205 => fips205_backend::verify(
                            &case.pk,
                            &case.message,
                            &case.context,
                            &case.signature,
                        ),
                        SLH_DSA => slh_dsa_backend::verify(
                            &case.pk,
                            &case.message,
                            &case.context,
                            &case.signature,
                        ),
                        other => panic!("unknown SLH-DSA backend {other}"),
                    };
                    assert_eq!(
                        accepted, case.test_passed,
                        "tcId {} ({}): {runner}",
                        case.tc_id, case.reason
                    );
                }
            }
        }
    });
}

#[test]
fn acvp_slhdsa_no_case_is_skipped() {
    let keygen = keygen_file();
    let siggen = siggen_file();
    let sigver = sigver_file();

    let mut cases = 0usize;
    let mut skipped = Vec::new();
    for group in &keygen.test_groups {
        for case in &group.tests {
            cases += 1;
            if keygen_runners(case).is_empty() {
                skipped.push(format!("keyGen {}", case.tc_id));
            }
        }
    }
    for group in &siggen.test_groups {
        for case in &group.tests {
            cases += 1;
            if siggen_runners(group, case).is_empty() {
                skipped.push(format!("sigGen {}", case.tc_id));
            }
        }
    }
    for group in &sigver.test_groups {
        for case in &group.tests {
            cases += 1;
            if sigver_runners().is_empty() {
                skipped.push(format!("sigVer {}", case.tc_id));
            }
        }
    }

    // Printed straight to stderr so it shows without `--nocapture`.
    let mut stderr = std::io::stderr().lock();
    let _ = writeln!(
        stderr,
        "slhdsa-sha2-256s acvp: {cases} cases, {} skipped",
        skipped.len()
    );
    assert!(
        cases > 0,
        "the vendored SLH-DSA-SHA2-256s vectors hold no case"
    );
    assert!(skipped.is_empty(), "cases no backend runs: {skipped:?}");
}
