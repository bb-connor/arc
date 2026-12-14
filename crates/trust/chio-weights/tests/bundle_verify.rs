//! Model-card trust, signed identity, and binding to the loaded weights.
//!
//! The registration control checks both phases of the cutover. Qualification
//! requires the real schema and stays enabled while registration is pending.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use chio_core_types::canonical::UntrustedJsonError;
use chio_core_types::receipt::lineage::{SignedExportEnvelope, SignedExportPayload};
use chio_core_types::{
    canonical_json_bytes, registered_wrapper_schema_role, AuthorityRole, Error, Keypair, PublicKey,
    RoleSigner,
};
use chio_weights::{
    verify_signed_model_card_at, ModelCard, StringSet, TrustedModelCardKeys, VerifiedModelCard,
    WeightsError,
};
use chrono::{DateTime, Duration, TimeZone, Utc};
use sha2::{Digest, Sha256};

const SCHEMA: &str = "chio.weights.model-card.v1";
const WEIGHTS: &[u8] = b"model weights v1";

fn fixed_now() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 4, 30, 12, 0, 0).unwrap()
}

fn good_card() -> ModelCard {
    let now = fixed_now();
    ModelCard::new(
        hex::encode(Sha256::digest(WEIGHTS)),
        StringSet::new(["tool:read", "tool:write"]),
        StringSet::new(["tool:exec"]),
        "public-internet",
        "https://example.com/issuer",
        now,
        now + Duration::days(30),
    )
    .unwrap()
}

fn publisher() -> (PublicKey, RoleSigner) {
    let key = Keypair::generate();
    let pin = key.public_key();
    (
        pin,
        RoleSigner::new(AuthorityRole::OperatorConfig, Arc::new(key)),
    )
}

fn signed_bytes(card: &ModelCard, signer: &RoleSigner) -> Vec<u8> {
    let envelope = SignedExportEnvelope::sign(card.clone(), signer)
        .expect("qualification requires chio.weights.model-card.v1 registered for OperatorConfig");
    canonical_json_bytes(&envelope).unwrap()
}

// The library takes bytes. Keep the caller's only file read behind pin construction.
fn load_card(
    pins: impl IntoIterator<Item = PublicKey>,
    read_card: impl FnOnce() -> Vec<u8>,
) -> Result<VerifiedModelCard, WeightsError> {
    let trusted = TrustedModelCardKeys::new(pins)?;
    verify_signed_model_card_at(&read_card(), &trusted, fixed_now())
}

fn refusal(result: Result<VerifiedModelCard, WeightsError>) -> WeightsError {
    match result {
        Ok(_) => panic!("unexpected model-card acceptance"),
        Err(error) => error,
    }
}

#[test]
fn model_card_schema_registration_controls_signing_and_verification() {
    assert_eq!(ModelCard::SCHEMA_ID, SCHEMA);
    let (pin, signer) = publisher();
    let trusted = TrustedModelCardKeys::new([pin.clone()]).unwrap();
    let malformed = verify_signed_model_card_at(b"not json", &trusted, fixed_now());
    match registered_wrapper_schema_role(SCHEMA) {
        None => {
            assert!(matches!(
                SignedExportEnvelope::sign(good_card(), &signer),
                Err(Error::UnregisteredSchemaId(id)) if id == SCHEMA
            ));
            // Role lookup must precede parsing, even for completely malformed input.
            assert!(matches!(malformed, Err(WeightsError::SchemaUnavailable)));
        }
        Some(role) => {
            assert_eq!(role, AuthorityRole::OperatorConfig);
            assert!(matches!(malformed, Err(WeightsError::Input(_))));
            let bytes = signed_bytes(&good_card(), &signer);
            let verified = verify_signed_model_card_at(&bytes, &trusted, fixed_now()).unwrap();
            assert_eq!(verified.signer(), &pin.id());
        }
    }
}

#[test]
fn model_card_with_no_trusted_key_refuses_before_the_file_is_read() {
    let mut reads = 0;
    let err = refusal(load_card([], || {
        reads += 1;
        Vec::new()
    }));
    assert_eq!(reads, 0);
    assert!(matches!(err, WeightsError::TrustedSignersUnconfigured));
    assert_eq!(
        err.to_string().split_whitespace().next(),
        Some("model_card_trusted_signers_unconfigured")
    );
}

#[test]
fn model_card_body_digest_pins_exact_canonical_body_bytes() {
    let card = good_card();
    let canonical = card.to_canonical_json().unwrap();
    assert_eq!(canonical, canonical_json_bytes(&card).unwrap());
    let mut digest = Sha256::new();
    digest.update(b"chio.weights.model-card.body-digest.v1\0");
    digest.update(&canonical);
    assert_eq!(card.body_digest().unwrap(), hex::encode(digest.finalize()));
    let mut padded = canonical;
    padded.push(b' ');
    assert!(matches!(
        ModelCard::from_canonical_json(&padded),
        Err(WeightsError::Input(UntrustedJsonError::NonCanonical))
    ));
}

#[test]
fn configured_publishers_are_distinct_and_rechecked_by_key_id() {
    let (pin, _) = publisher();
    let (other, _) = publisher();
    let pins = TrustedModelCardKeys::new([pin.clone()]).unwrap();
    pins.require_signer(&pin.id()).unwrap();
    let untrusted = pins.require_signer(&other.id()).unwrap_err();
    assert!(matches!(untrusted, WeightsError::SignerUntrusted));
    assert_eq!(
        untrusted.to_string().split_whitespace().next(),
        Some("model_card_signer_untrusted")
    );
    assert!(matches!(
        TrustedModelCardKeys::new([pin.clone(), pin]),
        Err(WeightsError::InvalidTrustedSigners)
    ));
}

#[test]
fn explicit_time_cannot_precede_the_unix_epoch() {
    let (pin, _) = publisher();
    let pins = TrustedModelCardKeys::new([pin]).unwrap();
    let before_epoch = DateTime::from_timestamp_millis(-1).unwrap();
    assert!(matches!(
        verify_signed_model_card_at(b"{}", &pins, before_epoch),
        Err(WeightsError::Clock(
            chio_security_types::clock::ClockError::BeforeEpoch
        ))
    ));
}

// Mandatory qualification after registration. An absent role row cannot satisfy
// these tests, even for an input expected to fail later in the verifier.
#[test]
fn retained_card_requires_its_original_publisher_and_valid_time() {
    let (pin, signer) = publisher();
    let card = good_card();
    let bytes = signed_bytes(&card, &signer);
    let verified = load_card([pin.clone()], || bytes).unwrap();
    assert_eq!(verified.card(), &card);
    assert_eq!(verified.signer(), &pin.id());
    assert_eq!(verified.body_digest(), card.body_digest().unwrap());
    let (other, _) = publisher();
    let rotated = TrustedModelCardKeys::new([other.clone()]).unwrap();
    assert!(matches!(
        rotated.require_signer(verified.signer()),
        Err(WeightsError::SignerUntrusted)
    ));
    let retained = TrustedModelCardKeys::new([other, pin]).unwrap();
    retained.require_signer(verified.signer()).unwrap();
    verified.require_live(card.issued_at).unwrap();
    assert!(matches!(
        verified.require_live(card.issued_at - Duration::milliseconds(1)),
        Err(WeightsError::NotYetValid)
    ));
    assert!(matches!(
        verified.require_live(card.expires_at),
        Err(WeightsError::Expired { .. })
    ));
    verified.verify_weights(WEIGHTS).unwrap();
}

#[test]
fn model_card_signed_outside_the_trusted_set_is_refused() {
    let (trusted, _) = publisher();
    let (other, signer) = publisher();
    assert_ne!(trusted.id(), other.id());
    // Both policies see the same signed issuer text and the same signature.
    let bytes = signed_bytes(&good_card(), &signer);
    load_card([other], || bytes.clone()).unwrap();
    let err = refusal(load_card([trusted], || bytes));
    assert!(matches!(err, WeightsError::SignerUntrusted));
    assert_eq!(
        err.to_string().split_whitespace().next(),
        Some("model_card_signer_untrusted")
    );
}

#[test]
fn model_card_with_one_changed_body_byte_is_refused() {
    let (pin, signer) = publisher();
    let trusted = TrustedModelCardKeys::new([pin]).unwrap();
    let card = good_card();
    let mut bytes = signed_bytes(&card, &signer);
    verify_signed_model_card_at(&bytes, &trusted, fixed_now()).unwrap();
    let issuer = card.issuer.as_bytes();
    let index = bytes
        .windows(issuer.len())
        .position(|part| part == issuer)
        .unwrap();
    bytes[index + issuer.len() - 1] = b's';
    let changed: SignedExportEnvelope<ModelCard> =
        chio_core_types::canonical::UntrustedJsonText::from_wire(&bytes, 1024 * 1024)
            .unwrap()
            .decode_canonical()
            .unwrap();
    assert_eq!(changed.body.issuer, "https://example.com/issues");
    assert_eq!(canonical_json_bytes(&changed).unwrap(), bytes);
    assert!(matches!(
        verify_signed_model_card_at(&bytes, &trusted, fixed_now()),
        Err(WeightsError::SignatureRejected)
    ));
}

#[test]
fn model_card_signed_under_another_role_is_refused() {
    let card = good_card();
    let (pin, signer) = publisher();
    load_card([pin], || signed_bytes(&card, &signer)).unwrap();
    // The real signing boundary refuses the wrong role before an envelope exists.
    let receipt = RoleSigner::new(AuthorityRole::Receipt, Arc::new(Keypair::generate()));
    assert!(matches!(
        SignedExportEnvelope::sign(card, &receipt),
        Err(Error::RoleRefusedSchema {
            role: AuthorityRole::Receipt
        })
    ));
}

#[test]
fn verified_weights_report_the_exact_declared_and_observed_sha256() {
    let (pin, signer) = publisher();
    let card = good_card();
    let verified = load_card([pin], || signed_bytes(&card, &signer)).unwrap();
    verified.verify_weights(WEIGHTS).unwrap();
    let other = b"model weights v2";
    let err = verified.verify_weights(other).unwrap_err();
    assert_eq!(err.urn(), "urn:chio:error:weights:card-mismatch");
    assert!(matches!(
        err, WeightsError::CardMismatch { expected, found }
            if expected == card.weights_hash && found == hex::encode(Sha256::digest(other))
    ));
}

#[test]
fn leftover_cosign_bundle_never_makes_an_unsigned_model_card_acceptable() {
    let (pin, _) = publisher();
    let dir = std::env::temp_dir().join(format!("chio-weights-{}", pin.id().to_hex()));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("card.json");
    let sidecar = dir.join("cosign.bundle");
    std::fs::write(&path, good_card().to_canonical_json().unwrap()).unwrap();
    // A leftover file is present, with no fabricated certificate or attestation.
    std::fs::File::create_new(&sidecar).unwrap();
    let result = load_card([pin], || std::fs::read(&path).unwrap());
    std::fs::remove_file(sidecar).unwrap();
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(dir).unwrap();
    assert!(matches!(result, Err(WeightsError::Input(_))));
}

#[test]
fn signed_card_lifetime_is_half_open() {
    let (pin, signer) = publisher();
    let trusted = TrustedModelCardKeys::new([pin]).unwrap();
    let card = good_card();
    let bytes = signed_bytes(&card, &signer);
    let verify = |now| verify_signed_model_card_at(&bytes, &trusted, now);
    assert!(matches!(
        verify(card.issued_at - Duration::seconds(1)),
        Err(WeightsError::NotYetValid)
    ));
    verify(card.issued_at).unwrap();
    verify(card.expires_at - Duration::seconds(1)).unwrap();
    for instant in [card.expires_at, fixed_now() + Duration::days(365)] {
        let err = refusal(verify(instant));
        assert_eq!(err.urn(), "urn:chio:error:weights:card-expired");
        assert!(matches!(err, WeightsError::Expired { expires_at, now }
            if expires_at == card.expires_at && now == instant));
    }
}

#[test]
fn verify_rejects_malformed_card_bytes() {
    let (pin, signer) = publisher();
    let trusted = TrustedModelCardKeys::new([pin]).unwrap();
    let mut padded = signed_bytes(&good_card(), &signer);
    verify_signed_model_card_at(&padded, &trusted, fixed_now()).unwrap();
    padded.push(b' ');
    assert!(matches!(
        verify_signed_model_card_at(
            b"this is definitely not a model card",
            &trusted,
            fixed_now()
        ),
        Err(WeightsError::Input(_))
    ));
    assert!(matches!(
        verify_signed_model_card_at(&padded, &trusted, fixed_now()),
        Err(WeightsError::Input(UntrustedJsonError::NonCanonical))
    ));
}
