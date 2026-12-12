//! Verify-only SLH-DSA-SHA2-256s seals.
//!
//! Seals are made by OpenSSL on the sealing host. These tests make their own
//! with `slh-dsa`'s hedged entry point (`try_sign_with_context` with fresh
//! randomness), which is test code only. Signing is slow in unoptimised
//! builds, so the tests share two seals made once.

use std::sync::OnceLock;

use chio_core_types::crypto::{
    sign_wrapped, verify_seal, verify_sealed, Keypair, SealPublicKey, SealSignature,
    SigningWrapper, SEAL_PUBLIC_KEY_LEN, SEAL_PUBLIC_KEY_TEXT_LEN, SEAL_SIGNATURE_LEN,
    SEAL_SIGNATURE_TEXT_LEN,
};
use chio_core_types::{CanonicalBytes, Error};
use chio_test_support::prelude::*;
use chio_test_support::stack::on_big_stack;
use rand_core::RngCore as _;
use sha2::{Digest, Sha256};
use slh_dsa::{Sha2_256s, SigningKey, VerifyingKey};

// SLH-DSA signing is hedged, so seal bytes must never order, hash or key
// anything, the same as an ML-DSA `Signature`. Identity is the sealed
// content.
static_assertions::assert_not_impl_any!(SealSignature: core::hash::Hash, Ord, PartialOrd);

const SCHEMA: &str = "chio.release-manifest.v1";
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn body() -> serde_json::Value {
    serde_json::json!({"release": "1.0.0", "artifacts": ["chio"]})
}

fn wrapper_over(schema_id: &str, value: &serde_json::Value) -> SigningWrapper {
    let canonical = CanonicalBytes::from_serializable(value).test_unwrap();
    SigningWrapper::new(schema_id, &canonical).test_unwrap()
}

fn random32() -> [u8; 32] {
    let mut bytes = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut bytes);
    bytes
}

/// A test-only sealing key.
struct Sealer {
    key: SigningKey<Sha2_256s>,
    public: SealPublicKey,
}

impl Sealer {
    fn generate() -> Self {
        let key =
            SigningKey::<Sha2_256s>::slh_keygen_internal(&random32(), &random32(), &random32());
        let verifying: &VerifyingKey<Sha2_256s> = key.as_ref();
        let public = SealPublicKey::from_bytes(&verifying.to_bytes()[..]).test_unwrap();
        Self { key, public }
    }

    /// Hedged SLH-DSA-SHA2-256s over `message` with `context`.
    fn seal(&self, message: &[u8], context: &[u8]) -> SealSignature {
        let rnd = random32();
        let signature = self
            .key
            .try_sign_with_context(message, context, Some(&rnd[..]))
            .test_unwrap();
        SealSignature::from_bytes(&signature.to_bytes()[..]).test_unwrap()
    }
}

struct Fixture {
    sealer: Sealer,
    other: Sealer,
    wrapper: SigningWrapper,
    seal: SealSignature,
    context_seal: SealSignature,
}

/// Call on a big stack only.
fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let sealer = Sealer::generate();
        let other = Sealer::generate();
        let wrapper = wrapper_over(SCHEMA, &body());
        let seal = sealer.seal(wrapper.as_bytes(), &[]);
        let context_seal = sealer.seal(wrapper.as_bytes(), b"chio");
        Fixture {
            sealer,
            other,
            wrapper,
            seal,
            context_seal,
        }
    })
}

fn rejected(result: Result<(), Error>) -> bool {
    matches!(result, Err(Error::SignatureRejected))
}

/// `text` with its last character replaced by one whose unused low bits
/// (`mask`) are set.
fn with_nonzero_trailing_bits(text: &str, mask: u8) -> String {
    let last = *text.as_bytes().last().test_unwrap();
    let index = ALPHABET
        .iter()
        .position(|character| *character == last)
        .test_unwrap();
    let index = u8::try_from(index).test_unwrap();
    let replacement = ALPHABET[usize::from((index & !mask) | (mask & 0x01))];
    let mut out = text[..text.len() - 1].to_string();
    out.push(char::from(replacement));
    out
}

#[test]
fn seal_over_a_wrapper_verifies() {
    on_big_stack(|| {
        let fixture = fixture();
        verify_seal(&fixture.sealer.public, &fixture.wrapper, &fixture.seal).test_unwrap();
        verify_sealed(&fixture.sealer.public, SCHEMA, &body(), &fixture.seal).test_unwrap();
    });
}

#[test]
fn seal_over_another_wrapper_fails() {
    on_big_stack(|| {
        let fixture = fixture();
        let other_body = wrapper_over(SCHEMA, &serde_json::json!({"release": "1.0.1"}));
        assert!(rejected(verify_seal(
            &fixture.sealer.public,
            &other_body,
            &fixture.seal
        )));
        let other_schema = wrapper_over("chio.manifest.v1", &body());
        assert!(rejected(verify_seal(
            &fixture.sealer.public,
            &other_schema,
            &fixture.seal
        )));
        assert!(rejected(verify_sealed(
            &fixture.sealer.public,
            "chio.manifest.v1",
            &body(),
            &fixture.seal
        )));
        assert!(matches!(
            verify_sealed(
                &fixture.sealer.public,
                "chio.not-registered.v1",
                &body(),
                &fixture.seal
            ),
            Err(Error::UnregisteredSchemaId(_))
        ));
    });
}

#[test]
fn seal_under_another_key_fails() {
    on_big_stack(|| {
        let fixture = fixture();
        assert_ne!(fixture.other.public, fixture.sealer.public);
        assert!(rejected(verify_seal(
            &fixture.other.public,
            &fixture.wrapper,
            &fixture.seal
        )));
    });
}

#[test]
fn seal_with_a_nonempty_context_fails() {
    on_big_stack(|| {
        let fixture = fixture();
        assert!(rejected(verify_seal(
            &fixture.sealer.public,
            &fixture.wrapper,
            &fixture.context_seal
        )));
    });
}

#[test]
fn mutated_seal_fails() {
    on_big_stack(|| {
        let fixture = fixture();
        for position in [0, 31, 32, SEAL_SIGNATURE_LEN / 2, SEAL_SIGNATURE_LEN - 1] {
            let mut bytes = fixture.seal.as_bytes().to_vec();
            bytes[position] ^= 0x01;
            let mutated = SealSignature::from_bytes(&bytes).test_unwrap();
            assert_ne!(mutated, fixture.seal);
            assert!(
                rejected(verify_seal(
                    &fixture.sealer.public,
                    &fixture.wrapper,
                    &mutated
                )),
                "byte {position}"
            );
        }
        let mut key = *fixture.sealer.public.as_bytes();
        key[SEAL_PUBLIC_KEY_LEN - 1] ^= 0x01;
        let mutated_key = SealPublicKey::from_bytes(&key).test_unwrap();
        assert!(rejected(verify_seal(
            &mutated_key,
            &fixture.wrapper,
            &fixture.seal
        )));
    });
}

#[test]
fn truncated_and_extended_seals_are_refused_by_length() {
    on_big_stack(|| {
        let fixture = fixture();
        let bytes = fixture.seal.as_bytes();
        assert_eq!(bytes.len(), SEAL_SIGNATURE_LEN);
        assert!(matches!(
            SealSignature::from_bytes(&bytes[..SEAL_SIGNATURE_LEN - 1]),
            Err(Error::InvalidSignature(_))
        ));
        let mut extended = bytes.to_vec();
        extended.push(0);
        assert!(matches!(
            SealSignature::from_bytes(&extended),
            Err(Error::InvalidSignature(_))
        ));
        assert!(matches!(
            SealSignature::from_bytes(&[]),
            Err(Error::InvalidSignature(_))
        ));

        let text = fixture.seal.to_text();
        assert!(matches!(
            SealSignature::from_text(&text[..text.len() - 1]),
            Err(Error::InvalidSignature(_))
        ));
        assert!(matches!(
            SealSignature::from_text(&format!("{text}A")),
            Err(Error::InvalidSignature(_))
        ));

        let key = fixture.sealer.public.as_bytes();
        assert!(matches!(
            SealPublicKey::from_bytes(&key[..SEAL_PUBLIC_KEY_LEN - 1]),
            Err(Error::InvalidPublicKey(_))
        ));
        let mut longer = key.to_vec();
        longer.push(0);
        assert!(matches!(
            SealPublicKey::from_bytes(&longer),
            Err(Error::InvalidPublicKey(_))
        ));
    });
}

#[test]
fn seal_text_round_trips_and_strict_decoding_holds() {
    on_big_stack(|| {
        let fixture = fixture();

        let text = fixture.seal.to_text();
        assert_eq!(text.len(), SEAL_SIGNATURE_TEXT_LEN);
        assert!(text.starts_with("rsig1."));
        assert_eq!(SealSignature::from_text(&text).test_unwrap(), fixture.seal);
        let json = serde_json::to_string(&fixture.seal).test_unwrap();
        assert_eq!(json, format!("\"{text}\""));
        assert_eq!(
            serde_json::from_str::<SealSignature>(&json).test_unwrap(),
            fixture.seal
        );

        let key_text = fixture.sealer.public.to_text();
        assert_eq!(key_text.len(), SEAL_PUBLIC_KEY_TEXT_LEN);
        assert!(key_text.starts_with("rpk1."));
        let restored = SealPublicKey::from_text(&key_text).test_unwrap();
        assert_eq!(restored, fixture.sealer.public);
        assert_eq!(restored.id(), fixture.sealer.public.id());
        let key_json = serde_json::to_string(&fixture.sealer.public).test_unwrap();
        assert_eq!(
            serde_json::from_str::<SealPublicKey>(&key_json).test_unwrap(),
            fixture.sealer.public
        );

        // The label, at the same total length.
        for bad in [
            text.replacen("rsig1.", "rsig2.", 1),
            text.replacen("rsig1.", "RSIG1.", 1),
            text.replacen("rsig1.", " sig1.", 1),
        ] {
            assert!(SealSignature::from_text(&bad).is_err(), "{}", &bad[..8]);
        }
        for bad in [
            key_text.replacen("rpk1.", "rpk2.", 1),
            key_text.replacen("rpk1.", "pk1..", 1),
        ] {
            assert!(SealPublicKey::from_text(&bad).is_err(), "{}", &bad[..8]);
        }

        // The alphabet: standard base64, padding and whitespace are refused.
        for replacement in ["+", "/", "=", " "] {
            let at = text.len() / 2;
            let bad = format!("{}{replacement}{}", &text[..at], &text[at + 1..]);
            assert!(SealSignature::from_text(&bad).is_err(), "{replacement:?}");
            let at = key_text.len() / 2;
            let bad = format!("{}{replacement}{}", &key_text[..at], &key_text[at + 1..]);
            assert!(SealPublicKey::from_text(&bad).is_err(), "{replacement:?}");
        }

        // Zero trailing bits: 29,792 bytes leave 2 unused bits, 64 bytes 4.
        assert!(SealSignature::from_text(&with_nonzero_trailing_bits(&text, 0x03)).is_err());
        assert!(SealPublicKey::from_text(&with_nonzero_trailing_bits(&key_text, 0x0f)).is_err());

        // The signing-key forms are not seal forms.
        assert!(SealPublicKey::from_text(&key_text.replacen("rpk1.", "pk1.", 1)).is_err());
        assert!(SealSignature::from_text(&text.replacen("rsig1.", "sig1.", 1)).is_err());
    });
}

#[test]
fn seal_key_id_differs_from_a_signing_key_id_over_the_same_bytes_prefix() {
    let signing = Keypair::from_seed(&[9; 32]).public_key();
    let prefix = &signing.as_bytes()[..SEAL_PUBLIC_KEY_LEN];
    let seal_key = SealPublicKey::from_bytes(prefix).test_unwrap();

    let id_under = |kind: &[u8]| -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"chio.key-id.v1\0");
        hasher.update(kind);
        hasher.update(prefix);
        hasher.finalize().into()
    };
    assert_eq!(seal_key.id().as_bytes(), &id_under(b"rpk1\0"));
    assert_ne!(seal_key.id().as_bytes(), &id_under(b"pk1\0"));
    assert_ne!(seal_key.id(), signing.id());
}

/// A wrong-type call does not compile: see the `compile_fail` example on
/// `verify_seal`. At run time an ML-DSA signature or key is refused by length.
#[test]
fn ml_dsa_signature_is_not_a_seal() {
    let keypair = Keypair::from_seed(&[10; 32]);
    let (outcome, _) = sign_wrapped(&keypair, SCHEMA, &body()).test_unwrap();
    assert!(matches!(
        SealSignature::from_bytes(outcome.signature.as_bytes()),
        Err(Error::InvalidSignature(_))
    ));
    assert!(SealSignature::from_text(&outcome.signature.to_text()).is_err());
    assert!(matches!(
        SealPublicKey::from_bytes(keypair.public_key().as_bytes()),
        Err(Error::InvalidPublicKey(_))
    ));
    assert!(SealPublicKey::from_text(&keypair.public_key().to_text()).is_err());
}
