//! Agreement with a second, independent LM-OTS implementation: RustCrypto
//! `lms-signature` (dev-dependency only), mode `LmsOtsSha256N32W4`.
//!
//! 64 cases from a fixed-seed generator (SHA-256 of a label and the case
//! number); no system randomness. Both directions are checked, and both
//! implementations must derive the same public key from the same
//! `(I, q, SEED)` with RFC 8554 Appendix A.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::convert::Infallible;

use chio_lms::{
    verify, LmotsIdentifier, LmotsPublicKey, LmotsSecret, LmsError, MasterSecret, MemoryStateStore,
    OneTimeSigner, ReleaseKeyContext, ReleasePurpose,
};
use lms_signature::ots::{LmsOtsSha256N32W4, Signature, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use signature::{RandomizedSignerMut, SignatureEncoding, Verifier};

const CASES: usize = 64;

fn h(label: &str, case: usize, part: u32) -> [u8; 32] {
    Sha256::new()
        .chain_update(label.as_bytes())
        .chain_update((case as u64).to_be_bytes())
        .chain_update(part.to_be_bytes())
        .finalize()
        .into()
}

/// A deterministic RNG for `lms-signature`'s randomizer: SHA-256 in counter
/// mode over a fixed seed. Test-only; never a source of key material.
struct CounterRng {
    seed: [u8; 32],
    counter: u64,
}

impl CounterRng {
    fn new(seed: [u8; 32]) -> Self {
        Self { seed, counter: 0 }
    }
}

impl rand_core::TryRng for CounterRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut bytes = [0_u8; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_be_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut bytes = [0_u8; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_be_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        for chunk in dst.chunks_mut(32) {
            let block: [u8; 32] = Sha256::new()
                .chain_update(self.seed)
                .chain_update(self.counter.to_be_bytes())
                .finalize()
                .into();
            self.counter += 1;
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        Ok(())
    }
}

impl rand_core::TryCryptoRng for CounterRng {}

/// One generated case: a raw key `(I, q, SEED)` and a message.
struct Case {
    identifier: [u8; 16],
    q: u32,
    seed: [u8; 32],
    message: Vec<u8>,
}

fn case(index: usize) -> Case {
    let mut identifier = [0_u8; 16];
    identifier.copy_from_slice(&h("chio-lms differential identifier", index, 0)[..16]);
    let q_bytes = h("chio-lms differential q", index, 0);
    // Chio's own leaf, the RFC's leaf, and arbitrary leaves.
    let q = match index % 4 {
        0 => 0,
        1 => 3,
        _ => u32::from_be_bytes([q_bytes[0], q_bytes[1], q_bytes[2], q_bytes[3]]),
    };
    let length = usize::from(h("chio-lms differential length", index, 0)[0]);
    let message = (0..length.div_ceil(32))
        .flat_map(|part| {
            h(
                "chio-lms differential message",
                index,
                u32::try_from(part).unwrap(),
            )
        })
        .take(length)
        .collect();
    Case {
        identifier,
        q,
        seed: h("chio-lms differential seed", index, 0),
        message,
    }
}

fn their_key(case: &Case) -> SigningKey<LmsOtsSha256N32W4> {
    SigningKey::<LmsOtsSha256N32W4>::new_from_seed(case.q, case.identifier, case.seed)
}

fn our_key(case: &Case) -> LmotsSecret {
    LmotsSecret::from_seed(
        LmotsIdentifier::from_bytes(case.identifier),
        case.q,
        case.seed,
    )
}

#[test]
fn second_implementation_signatures_verify_here() {
    for index in 0..CASES {
        let case = case(index);
        let mut signing_key = their_key(&case);
        let mut rng = CounterRng::new(h("chio-lms differential rng", index, 0));
        let signature = signing_key
            .try_sign_with_rng(&mut rng, &case.message)
            .unwrap();
        let bytes = signature.to_vec();

        let public_key = our_key(&case).public_key();
        verify(&public_key, &case.message, &bytes).unwrap();

        let mut other = case.message.clone();
        other.push(0x01);
        assert!(matches!(
            verify(&public_key, &other, &bytes),
            Err(LmsError::InvalidSignature)
        ));
    }
}

#[test]
fn signatures_from_here_verify_in_the_second_implementation() {
    // This crate signs only through OneTimeSigner, so its cases are release
    // keys derived from a fixed master and per-case contexts.
    let master = MasterSecret::from_bytes(h("chio-lms differential master", 0, 0)).unwrap();
    let store = MemoryStateStore::new(&master);
    let signer = OneTimeSigner::new(&master, &store).unwrap();
    for index in 0..CASES {
        let context = ReleaseKeyContext {
            purpose: if index % 2 == 0 {
                ReleasePurpose::Escrow
            } else {
                ReleasePurpose::Bond
            },
            chain_id: h("chio-lms differential chain_id", index, 0),
            contract: h("chio-lms differential contract", index, 0)[..20]
                .try_into()
                .unwrap(),
            subject: h("chio-lms differential subject", index, 0),
            party: h("chio-lms differential party", index, 0)[..20]
                .try_into()
                .unwrap(),
            nonce: h("chio-lms differential nonce", index, 0),
        };
        let message = case(index).message;
        let public_key = signer.issue(&context).unwrap();
        let signature = signer.sign(&context, &message).unwrap();

        let their_public =
            VerifyingKey::<LmsOtsSha256N32W4>::try_from(&public_key.to_bytes()[..]).unwrap();
        let their_signature =
            Signature::<LmsOtsSha256N32W4>::try_from(&signature.as_bytes()[..]).unwrap();
        their_public.verify(&message, &their_signature).unwrap();

        let mut other = message.clone();
        other.push(0x01);
        assert!(their_public.verify(&other, &their_signature).is_err());
    }
}

#[test]
fn both_implementations_derive_the_same_public_key() {
    for index in 0..CASES {
        let case = case(index);
        let ours = our_key(&case).public_key();
        let theirs = their_key(&case).public();
        let ours_parsed_there =
            VerifyingKey::<LmsOtsSha256N32W4>::try_from(&ours.to_bytes()[..]).unwrap();
        assert_eq!(ours_parsed_there, theirs, "case {index}");
        assert_eq!(ours.q(), case.q);
        assert_eq!(ours.identifier().as_bytes(), &case.identifier);
        // And the 56-byte encoding round-trips here.
        assert_eq!(LmotsPublicKey::from_bytes(&ours.to_bytes()).unwrap(), ours);
    }
}

/// Guard: the oracle stays a dev-dependency of chio-lms and of nothing
/// else. `cargo metadata` lists every workspace package's direct
/// dependencies with their kind (`null` for normal, `"build"`, `"dev"`); the
/// only edge to `lms-signature` must be chio-lms's dev edge, so the oracle
/// can reach no normal or build graph. This runs in `cargo test -p chio-lms`,
/// which is one of the crate's frontier commands.
#[test]
fn oracle_is_a_dev_dependency_only() {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = std::process::Command::new(cargo)
        .args([
            "metadata",
            "--format-version",
            "1",
            "--no-deps",
            "--offline",
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let metadata: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let mut edges = Vec::new();
    for package in metadata["packages"].as_array().unwrap() {
        for dependency in package["dependencies"].as_array().unwrap() {
            if dependency["name"] == "lms-signature" {
                edges.push((
                    package["name"].as_str().unwrap().to_owned(),
                    dependency["kind"].as_str().map(str::to_owned),
                ));
            }
        }
    }
    assert_eq!(
        edges,
        vec![("chio-lms".to_owned(), Some("dev".to_owned()))],
        "lms-signature must be a dev-dependency of chio-lms only"
    );
}
