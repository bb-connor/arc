//! NIST ACVP ML-DSA-87 vectors (external interface, pure signing) against
//! every pinned backend. `vectors/SOURCES.md` records where each file comes
//! from and how it was trimmed.

mod support;

use std::io::Write as _;

use chio_pq_crosscheck::acvp::{
    self, AcvpFile, MlDsaKeyGenCase, MlDsaKeyGenGroup, MlDsaSigGenCase, MlDsaSigGenGroup,
    MlDsaSigVerCase, MlDsaSigVerGroup,
};
use fips204::ml_dsa_87;
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _};
use ml_dsa::{ExpandedSigningKey, ExpandedSigningKeyBytes, MlDsa87, SigningKey, B32};
use support::{array, ok, on_big_stack, Backend};

const KEYGEN: &str = include_str!("../vectors/acvp/ML-DSA-keyGen-FIPS204.json");
const SIGGEN: &str = include_str!("../vectors/acvp/ML-DSA-sigGen-FIPS204.json");
const SIGVER: &str = include_str!("../vectors/acvp/ML-DSA-sigVer-FIPS204.json");

const PARAMETER_SET: &str = "ML-DSA-87";

fn check_header<G>(file: &AcvpFile<G>, mode: &str) {
    assert_eq!(file.algorithm, "ML-DSA");
    assert_eq!(file.mode, mode);
    assert_eq!(file.revision, "FIPS204");
    assert!(!file.test_groups.is_empty(), "{mode}: no test groups");
}

fn keygen_file() -> AcvpFile<MlDsaKeyGenGroup> {
    let file = ok(
        acvp::parse::<MlDsaKeyGenGroup>(KEYGEN),
        "ML-DSA keyGen vectors",
    );
    check_header(&file, "keyGen");
    for group in &file.test_groups {
        assert_eq!(group.parameter_set, PARAMETER_SET);
    }
    file
}

fn siggen_file() -> AcvpFile<MlDsaSigGenGroup> {
    let file = ok(
        acvp::parse::<MlDsaSigGenGroup>(SIGGEN),
        "ML-DSA sigGen vectors",
    );
    check_header(&file, "sigGen");
    for group in &file.test_groups {
        assert_eq!(group.parameter_set, PARAMETER_SET);
        assert_eq!(group.signature_interface, "external");
        assert_eq!(group.pre_hash, "pure");
        assert!(!group.external_mu);
    }
    file
}

fn sigver_file() -> AcvpFile<MlDsaSigVerGroup> {
    let file = ok(
        acvp::parse::<MlDsaSigVerGroup>(SIGVER),
        "ML-DSA sigVer vectors",
    );
    check_header(&file, "sigVer");
    for group in &file.test_groups {
        assert_eq!(group.parameter_set, PARAMETER_SET);
        assert_eq!(group.signature_interface, "external");
        assert_eq!(group.pre_hash, "pure");
        assert!(!group.external_mu);
    }
    file
}

// ----- Which backends run which case -----
//
// The run tests and `acvp_mldsa87_no_case_is_skipped` share these functions,
// so a case no backend can run fails the coverage test.

fn keygen_runners(case: &MlDsaKeyGenCase) -> Vec<Backend> {
    if case.seed.len() == 32 {
        Backend::ALL.to_vec()
    } else {
        Vec::new()
    }
}

/// `fips204` and `ml-dsa` both take a supplied `rnd`. aws-lc-rs takes none, so
/// it is covered by sigVer and cross-verification instead.
fn siggen_runners(group: &MlDsaSigGenGroup, case: &MlDsaSigGenCase) -> Vec<Backend> {
    let rnd_matches = match (&case.rnd, group.deterministic) {
        (None, true) => true,
        (Some(rnd), false) => rnd.len() == 32,
        _ => false,
    };
    if rnd_matches && case.context.len() <= 255 {
        vec![Backend::Fips204, Backend::MlDsa]
    } else {
        Vec::new()
    }
}

/// aws-lc-rs verifies under the empty context only.
fn sigver_runners(case: &MlDsaSigVerCase) -> Vec<Backend> {
    Backend::ALL
        .iter()
        .copied()
        .filter(|backend| backend.takes_context() || case.context.is_empty())
        .collect()
}

// ----- Signing with a supplied rnd -----

/// FIPS 204 deterministic variant: `rnd` is 32 zero bytes.
const DETERMINISTIC_RND: [u8; 32] = [0u8; 32];

fn fips204_sign(sk: &[u8], message: &[u8], context: &[u8], rnd: Option<&[u8; 32]>) -> Vec<u8> {
    let private_key = ok(
        ml_dsa_87::PrivateKey::try_from_bytes(array(sk, "ML-DSA-87 private key")),
        "fips204 private key",
    );
    let signature = match rnd {
        Some(rnd) => private_key.try_sign_with_seed(rnd, message, context),
        None => private_key.try_sign_with_seed(&DETERMINISTIC_RND, message, context),
    };
    ok(signature, "fips204 signing").to_vec()
}

#[allow(deprecated)]
fn ml_dsa_expanded_key(sk: &[u8]) -> ExpandedSigningKey<MlDsa87> {
    // The ACVP sigGen files carry the expanded private key, not the seed.
    let encoded = ok(
        ExpandedSigningKeyBytes::<MlDsa87>::try_from(sk),
        "ML-DSA-87 expanded private key length",
    );
    ExpandedSigningKey::<MlDsa87>::from_expanded(&encoded)
}

fn ml_dsa_sign(sk: &[u8], message: &[u8], context: &[u8], rnd: Option<&[u8; 32]>) -> Vec<u8> {
    let key = ml_dsa_expanded_key(sk);
    match rnd {
        None => ok(
            key.sign_deterministic(message, context),
            "ml-dsa deterministic signing",
        )
        .encode()
        .to_vec(),
        Some(rnd) => {
            // External pure interface with a caller-supplied rnd:
            // M' = 0x00 || len(ctx) || ctx || M.
            let context_len = ok(u8::try_from(context.len()), "context length");
            key.sign_internal(&[&[0u8, context_len], context, message], &B32::from(*rnd))
                .encode()
                .to_vec()
        }
    }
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
            let rnd: Option<[u8; 32]> = case.rnd.as_deref().map(|rnd| array(rnd, "rnd"));
            for backend in runners {
                let signature = match backend {
                    Backend::Fips204 => {
                        fips204_sign(&case.sk, &case.message, &case.context, rnd.as_ref())
                    }
                    Backend::MlDsa => {
                        ml_dsa_sign(&case.sk, &case.message, &case.context, rnd.as_ref())
                    }
                    #[cfg(not(target_arch = "wasm32"))]
                    Backend::AwsLc => panic!("aws-lc-rs cannot take a supplied rnd"),
                };
                assert!(
                    signature == case.signature,
                    "tcId {}: {} signature differs from the vector",
                    case.tc_id,
                    backend.name()
                );
                ran += 1;
            }
        }
    }
    ran
}

#[cfg(not(target_arch = "wasm32"))]
fn aws_lc_expanded_private_key(seed: &[u8; 32]) -> Vec<u8> {
    use aws_lc_rs::encoding::AsRawBytes as _;
    use aws_lc_rs::signature::{PqdsaKeyPair, ML_DSA_87_SIGNING};

    let key_pair = ok(
        PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, seed),
        "aws-lc-rs key from seed",
    );
    let raw = ok(
        key_pair.private_key().as_raw_bytes(),
        "aws-lc-rs expanded private key",
    );
    let bytes: &[u8] = (*raw).as_ref();
    bytes.to_vec()
}

#[allow(deprecated)]
fn expanded_private_key(backend: Backend, seed: &[u8; 32]) -> Vec<u8> {
    match backend {
        Backend::Fips204 => {
            let (_public_key, private_key) = ml_dsa_87::KG::keygen_from_seed(seed);
            private_key.into_bytes().to_vec()
        }
        Backend::MlDsa => SigningKey::<MlDsa87>::from_seed(&B32::from(*seed))
            .expanded_key()
            .to_expanded()
            .to_vec(),
        #[cfg(not(target_arch = "wasm32"))]
        Backend::AwsLc => aws_lc_expanded_private_key(seed),
    }
}

#[test]
fn acvp_keygen_mldsa87() {
    on_big_stack(|| {
        let file = keygen_file();
        for group in &file.test_groups {
            for case in &group.tests {
                let seed: [u8; 32] = array(&case.seed, "keyGen seed");
                let runners = keygen_runners(case);
                assert!(
                    !runners.is_empty(),
                    "tcId {}: no backend can run it",
                    case.tc_id
                );
                for backend in runners {
                    assert!(
                        backend.public_key_from_seed(&seed) == case.pk,
                        "tcId {}: {} public key differs",
                        case.tc_id,
                        backend.name()
                    );
                    assert!(
                        expanded_private_key(backend, &seed) == case.sk,
                        "tcId {}: {} expanded private key differs",
                        case.tc_id,
                        backend.name()
                    );
                }
            }
        }
    });
}

#[test]
fn acvp_siggen_mldsa87_deterministic() {
    let ran = on_big_stack(|| run_siggen(true));
    assert!(ran > 0, "no deterministic sigGen case ran");
}

#[test]
fn acvp_siggen_mldsa87_supplied_rnd() {
    let ran = on_big_stack(|| run_siggen(false));
    assert!(ran > 0, "no sigGen case with a supplied rnd ran");
}

#[test]
fn acvp_sigver_mldsa87() {
    on_big_stack(|| {
        let file = sigver_file();
        let mut empty_context_cases = 0usize;
        for group in &file.test_groups {
            for case in &group.tests {
                if case.context.is_empty() {
                    empty_context_cases += 1;
                }
                let runners = sigver_runners(case);
                assert!(
                    !runners.is_empty(),
                    "tcId {}: no backend can run it",
                    case.tc_id
                );
                for backend in runners {
                    assert_eq!(
                        backend.verify(&case.pk, &case.message, &case.context, &case.signature),
                        case.test_passed,
                        "tcId {} ({}): {}",
                        case.tc_id,
                        case.reason,
                        backend.name()
                    );
                }
            }
        }
        // aws-lc-rs runs the empty-context cases only. Say how many there are.
        let mut stderr = std::io::stderr().lock();
        let _ = writeln!(
            stderr,
            "mldsa87 acvp sigVer: {empty_context_cases} empty-context cases also run on aws-lc-rs"
        );
    });
}

#[test]
fn acvp_mldsa87_no_case_is_skipped() {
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
            if sigver_runners(case).is_empty() {
                skipped.push(format!("sigVer {}", case.tc_id));
            }
        }
    }

    // Printed straight to stderr so it shows without `--nocapture`.
    let mut stderr = std::io::stderr().lock();
    let _ = writeln!(
        stderr,
        "mldsa87 acvp: {cases} cases, {} skipped",
        skipped.len()
    );
    assert!(cases > 0, "the vendored ML-DSA-87 vectors hold no case");
    assert!(skipped.is_empty(), "cases no backend runs: {skipped:?}");
}
