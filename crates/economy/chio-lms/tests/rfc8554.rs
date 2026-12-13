//! Known answers from RFC 8554 itself.
//!
//! Source: RFC 8554 (<https://www.rfc-editor.org/rfc/rfc8554.txt>),
//! Appendix F, Test Case 2. Its top-level tree is `LMS_SHA256_M32_H10` with
//! `LMOTS_SHA256_N32_W4`, so `sig[0]` holds one standalone W4 LM-OTS
//! signature: `q = 3`, under the top-level `I`, over the 56-byte
//! second-level LMS public key. The test case prints the top-level root
//! `T[1]`, the ten-node authentication path and the top-level `SEED`
//! (generated with Appendix A), but not the LM-OTS public key `K` of leaf 3.
//! `K` is established two independent ways: folding the candidate from the
//! signature up to the published root, and regenerating it from the seed.
//! The transcription is `vectors/rfc8554_test_case_2_sig0.json`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use chio_lms::{
    public_key_candidate, verify, LmotsIdentifier, LmotsPublicKey, LmotsSecret, LmsError,
    SIGNATURE_LEN,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};

const RFC_CASE_JSON: &str = include_str!("../vectors/rfc8554_test_case_2_sig0.json");

/// `D_LEAF` and `D_INTR` (RFC 8554 section 5.3).
const D_LEAF: u16 = 0x8282;
const D_INTR: u16 = 0x8383;

/// Tree height of `LMS_SHA256_M32_H10`.
const HEIGHT: u32 = 10;

/// `Kc` for `sig[0]`, computed by an independent Python implementation of
/// RFC 8554 Algorithm 4b while the file was transcribed, and confirmed there
/// both to fold to `T[1]` and to equal the Appendix A key from `SEED`.
const EXPECTED_KC: &str = "a81150e45a64456bc42a11c4598b4e59f4a0c9f8f2b46a0c3984385a6d99029e";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RfcCase {
    source: String,
    identifier: String,
    q: u32,
    message: String,
    signature: String,
    auth_path: Vec<String>,
    root: String,
    seed: String,
}

struct Decoded {
    identifier: LmotsIdentifier,
    q: u32,
    message: Vec<u8>,
    signature: Vec<u8>,
    auth_path: Vec<[u8; 32]>,
    root: [u8; 32],
    seed: [u8; 32],
}

fn raw() -> RfcCase {
    serde_json::from_str(RFC_CASE_JSON).unwrap()
}

fn bytes32(text: &str) -> [u8; 32] {
    <[u8; 32]>::try_from(hex::decode(text).unwrap()).unwrap()
}

fn decoded() -> Decoded {
    let case = raw();
    Decoded {
        identifier: LmotsIdentifier::from_bytes(
            <[u8; 16]>::try_from(hex::decode(&case.identifier).unwrap()).unwrap(),
        ),
        q: case.q,
        message: hex::decode(&case.message).unwrap(),
        signature: hex::decode(&case.signature).unwrap(),
        auth_path: case.auth_path.iter().map(|node| bytes32(node)).collect(),
        root: bytes32(&case.root),
        seed: bytes32(&case.seed),
    }
}

fn h(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// RFC 8554 Algorithm 6a, step 4: the leaf of `Kc`, folded up the path.
fn fold_to_root(
    identifier: &LmotsIdentifier,
    q: u32,
    kc: &[u8; 32],
    path: &[[u8; 32]],
) -> [u8; 32] {
    let mut node = (1_u32 << HEIGHT) + q;
    let mut tmp = h(&[
        identifier.as_bytes(),
        &node.to_be_bytes(),
        &D_LEAF.to_be_bytes(),
        kc,
    ]);
    for sibling in path {
        let parent = (node / 2).to_be_bytes();
        tmp = if node % 2 == 1 {
            h(&[
                identifier.as_bytes(),
                &parent,
                &D_INTR.to_be_bytes(),
                sibling,
                &tmp,
            ])
        } else {
            h(&[
                identifier.as_bytes(),
                &parent,
                &D_INTR.to_be_bytes(),
                &tmp,
                sibling,
            ])
        };
        node /= 2;
    }
    assert_eq!(node, 1, "the path must reach the root");
    tmp
}

#[test]
fn test_case_2_sig0_candidate_folds_to_the_published_root() {
    let case = decoded();
    let kc =
        public_key_candidate(&case.identifier, case.q, &case.message, &case.signature).unwrap();
    assert_eq!(hex::encode(kc), EXPECTED_KC);
    assert_eq!(
        fold_to_root(&case.identifier, case.q, &kc, &case.auth_path),
        case.root
    );

    // The fold is sensitive: a candidate from a changed message misses.
    let mut other = case.message.clone();
    other[55] ^= 1;
    let wrong = public_key_candidate(&case.identifier, case.q, &other, &case.signature).unwrap();
    assert_ne!(
        fold_to_root(&case.identifier, case.q, &wrong, &case.auth_path),
        case.root
    );
}

#[test]
fn test_case_2_seed_regenerates_the_same_public_key() {
    let case = decoded();
    let kc =
        public_key_candidate(&case.identifier, case.q, &case.message, &case.signature).unwrap();
    let secret = LmotsSecret::from_seed(case.identifier, case.q, case.seed);
    let public_key = secret.public_key();
    assert_eq!(public_key.k(), &kc);
    assert_eq!(public_key.identifier(), &case.identifier);
    assert_eq!(public_key.q(), 3);
}

#[test]
fn test_case_2_sig0_verifies_under_the_derived_key() {
    let case = decoded();
    let public_key = LmotsSecret::from_seed(case.identifier, case.q, case.seed).public_key();
    verify(&public_key, &case.message, &case.signature).unwrap();

    // Through the 56-byte encoding as well.
    let reparsed = LmotsPublicKey::from_bytes(&public_key.to_bytes()).unwrap();
    assert_eq!(reparsed, public_key);
    verify(&reparsed, &case.message, &case.signature).unwrap();

    // The same signature under q = 0 (Chio's leaf) does not verify.
    let q0 = LmotsPublicKey::new(case.identifier, 0, *public_key.k());
    assert!(matches!(
        verify(&q0, &case.message, &case.signature),
        Err(LmsError::InvalidSignature)
    ));
}

#[test]
fn test_case_2_file_matches_its_declared_lengths() {
    let case = raw();
    assert_eq!(case.source, "RFC 8554 Appendix F, Test Case 2");
    assert_eq!(case.q, 3);
    let decoded = decoded();
    assert_eq!(hex::decode(&case.identifier).unwrap().len(), 16);
    assert_eq!(decoded.message.len(), 56);
    // The message is the second-level public key: LMS type 5, LM-OTS type 4.
    assert_eq!(&decoded.message[..8], &[0, 0, 0, 5, 0, 0, 0, 4]);
    assert_eq!(decoded.signature.len(), SIGNATURE_LEN);
    assert_eq!(decoded.signature.len(), 2180);
    assert_eq!(&decoded.signature[..4], &[0, 0, 0, 3]);
    assert_eq!(case.auth_path.len(), 10);
    for node in &case.auth_path {
        assert_eq!(hex::decode(node).unwrap().len(), 32);
    }
    assert_eq!(hex::decode(&case.root).unwrap().len(), 32);
    assert_eq!(hex::decode(&case.seed).unwrap().len(), 32);
    // Lower-case hex throughout.
    for text in [
        &case.identifier,
        &case.message,
        &case.signature,
        &case.root,
        &case.seed,
    ]
    .into_iter()
    .chain(case.auth_path.iter())
    {
        assert!(text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')));
    }
}
