//! Exhaustive runtime coverage of the existing bounded Kani input domain.
//! This complements the proof; it does not stand in for a Kani verdict.

use chio_attest_verify::{expect_report_data, QuoteVerificationContext};
use chio_core_types::crypto::KeyId;
use sha2::{Digest, Sha256};

const DOMAIN: &[u8] = b"chio.tee.report-data.v1\0";

#[test]
fn all_symbolic_seed_and_root_positions_preserve_report_binding() {
    for seed in u8::MIN..=u8::MAX {
        let key = KeyId::from_bytes([seed; 32]);
        for index in 0..32 {
            let mut root = [0; 32];
            root[index] = 1;
            let first = expect_report_data(&key, &root);
            let mut transcript = DOMAIN.to_vec();
            transcript.extend_from_slice(key.as_bytes());
            transcript.extend_from_slice(&root);
            let expected: [u8; 32] = Sha256::digest(&transcript).into();
            assert_eq!(&first[..32], &expected);
            assert_eq!(first, expect_report_data(&key, &root));
            assert_eq!(&first[32..], &[0; 32]);
            assert_eq!(
                first,
                QuoteVerificationContext::new(&key, &root).expected_report_data()
            );
            root[index] ^= 1;
            assert_ne!(first[..32], expect_report_data(&key, &root)[..32]);
        }
    }
}

#[test]
fn report_data_without_the_domain_string_does_not_match() {
    let key = KeyId::from_bytes([7; 32]);
    let root = [9; 32];
    let mut transcript = key.as_bytes().to_vec();
    transcript.extend_from_slice(&root);
    let undomained: [u8; 32] = Sha256::digest(&transcript).into();
    assert_ne!(&expect_report_data(&key, &root)[..32], &undomained);
}
