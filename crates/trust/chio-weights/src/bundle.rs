//! A single signed model card, verified against independently supplied publisher keys.
//!
//! The host must configure its publisher keys before opening any card file.
//! The issuer text in the body is a publisher statement. It cannot select a key.

use chio_core_types::canonical::UntrustedJsonText;
use chio_core_types::receipt::lineage::{SignedExportEnvelope, SignedExportPayload};
use chio_core_types::{
    registered_wrapper_schema_role, AuthorityRole, KeyId, KeySet, PublicKey, RoleKeyResolver,
};
use chio_security_types::clock::{Clock, ClockError, SystemClock};
use chrono::{DateTime, Utc};

use crate::card::{weights_hash_of, ModelCard};
use crate::error::WeightsError;

/// Wrapper registration belongs to the coordinated body freeze.
pub const MODEL_CARD_SCHEMA: &str = "chio.weights.model-card.v1";
const MAX_ENVELOPE_BYTES: usize = 1024 * 1024;

impl SignedExportPayload for ModelCard {
    const SCHEMA_ID: &'static str = MODEL_CARD_SCHEMA;
}

/// Publisher key material supplied by operator configuration.
///
/// Construct this set before reading the envelope. There is no default key,
/// public insertion method or way to deserialize a trusted set from a card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedModelCardKeys(KeySet);

impl TrustedModelCardKeys {
    /// Reject empty and duplicate configurations. Each key determines its own ID.
    pub fn new(keys: impl IntoIterator<Item = PublicKey>) -> Result<Self, WeightsError> {
        let keys =
            KeySet::from_untrusted_keys(keys).map_err(|_| WeightsError::InvalidTrustedSigners)?;
        if keys.is_empty() {
            return Err(WeightsError::TrustedSignersUnconfigured);
        }
        Ok(Self(keys))
    }

    /// Parse the operator pin file text, the strict JSON form
    /// `{"signerPublicKeys": ["pk1...."]}` read by the one core parser.
    /// Unknown fields, hex keys, empty lists and repeats refuse the file.
    pub fn from_pinned_key_file(text: &str) -> Result<Self, WeightsError> {
        let keys = chio_core_types::crypto::parse_pinned_key_file(text)
            .map_err(|_| WeightsError::InvalidTrustedSigners)?;
        Self::new(keys)
    }

    /// Recheck a previously verified publisher against the current operator pins.
    /// Membership alone cannot authenticate an envelope.
    pub fn require_signer(&self, signer: &KeyId) -> Result<(), WeightsError> {
        self.0
            .get(signer)
            .map(|_| ())
            .ok_or(WeightsError::SignerUntrusted)
    }
}

/// Publisher pins resolve only under the role the schema table registers
/// for [`MODEL_CARD_SCHEMA`]; every other role resolves to nothing.
impl RoleKeyResolver for TrustedModelCardKeys {
    fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey> {
        if registered_wrapper_schema_role(MODEL_CARD_SCHEMA) != Some(role) {
            return None;
        }
        self.0.get(id).cloned()
    }
}

/// A live, authenticated publisher statement at the supplied verification time.
///
/// Only successful envelope verification creates this value. A host that
/// retains it for a later bind must check liveness again against its clock.
#[derive(Debug, Clone)]
pub struct VerifiedModelCard {
    card: ModelCard,
    signer: KeyId,
    body_digest: String,
}

impl VerifiedModelCard {
    /// The exact validated statement covered by the publisher signature.
    #[must_use]
    pub fn card(&self) -> &ModelCard {
        &self.card
    }

    /// ID of the publisher key that verified the envelope.
    #[must_use]
    pub fn signer(&self) -> &KeyId {
        &self.signer
    }

    /// Lowercase, domain-separated hash of the canonical card body.
    #[must_use]
    pub fn body_digest(&self) -> &str {
        &self.body_digest
    }

    /// Recheck issuance and exclusive expiry at the supplied authority time.
    pub fn require_live(&self, now: DateTime<Utc>) -> Result<(), WeightsError> {
        validate_time(now)?;
        self.card.require_live(now)
    }

    /// Compare the actual loaded bytes with the verified weights commitment.
    pub fn verify_weights(&self, weights: &[u8]) -> Result<(), WeightsError> {
        let found = weights_hash_of(weights);
        if self.card.weights_hash != found {
            return Err(WeightsError::CardMismatch {
                expected: self.card.weights_hash.clone(),
                found,
            });
        }
        Ok(())
    }
}

/// Verify using the native nonregressing clock. An embedding with an
/// authority clock should pass its own reading to [`verify_signed_model_card_at`].
pub fn verify_signed_model_card(
    envelope_bytes: &[u8],
    trusted: &TrustedModelCardKeys,
) -> Result<VerifiedModelCard, WeightsError> {
    verify_signed_model_card_at(envelope_bytes, trusted, clock_time(&SystemClock)?)
}

fn clock_time(clock: &dyn Clock) -> Result<DateTime<Utc>, WeightsError> {
    let millis = i64::try_from(clock.unix_millis()?.get()).map_err(|_| ClockError::Overflow)?;
    DateTime::<Utc>::from_timestamp_millis(millis).ok_or_else(|| ClockError::Overflow.into())
}

fn validate_time(now: DateTime<Utc>) -> Result<(), WeightsError> {
    if now.timestamp() < 0 {
        return Err(ClockError::BeforeEpoch.into());
    }
    if now.timestamp_subsec_nanos() >= 1_000_000_000 {
        return Err(ClockError::InvalidWindow.into());
    }
    Ok(())
}

/// Authenticate a canonical envelope at the host's trusted time.
///
/// The publisher key resolves under the role the schema table registers for
/// [`MODEL_CARD_SCHEMA`]. An unregistered schema keeps the gate closed. The
/// signed body binds neither a certificate identity nor an external
/// attestation file.
pub fn verify_signed_model_card_at(
    envelope_bytes: &[u8],
    trusted: &TrustedModelCardKeys,
    now: DateTime<Utc>,
) -> Result<VerifiedModelCard, WeightsError> {
    validate_time(now)?;
    if registered_wrapper_schema_role(MODEL_CARD_SCHEMA).is_none() {
        return Err(WeightsError::SchemaUnavailable);
    }
    let envelope: SignedExportEnvelope<ModelCard> =
        UntrustedJsonText::from_wire(envelope_bytes, MAX_ENVELOPE_BYTES)?.decode_canonical()?;
    // An unpinned signer is refused by name before any signature check.
    trusted.require_signer(&envelope.signer)?;
    let verified = envelope
        .verify(trusted)
        .map_err(|_| WeightsError::SignatureRejected)?;
    let signer = *verified.signer();
    let card = verified.into_body();
    card.validate()?;
    card.require_live(now)?;
    let body_digest = card.body_digest()?;
    Ok(VerifiedModelCard {
        card,
        signer,
        body_digest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chio_security_types::clock::{ClockReading, FixedClock};

    struct Unavailable;

    impl Clock for Unavailable {
        fn read(&self) -> Result<ClockReading, ClockError> {
            Err(ClockError::Unavailable)
        }
    }

    #[test]
    fn trusted_clock_failures_cannot_produce_a_verification_time() {
        assert!(matches!(
            clock_time(&Unavailable),
            Err(WeightsError::Clock(ClockError::Unavailable))
        ));
        assert!(matches!(
            clock_time(&FixedClock::from_millis(u64::MAX)),
            Err(WeightsError::Clock(ClockError::Overflow))
        ));
        assert!(matches!(
            clock_time(&FixedClock::from_millis(i64::MAX as u64)),
            Err(WeightsError::Clock(ClockError::Overflow))
        ));
    }

    fn pin(seed: u8) -> PublicKey {
        chio_core_types::Keypair::from_seed(&[seed; 32]).public_key()
    }

    fn pin_file(keys: &[&PublicKey]) -> String {
        let texts: Vec<String> = keys.iter().map(|key| key.to_text()).collect();
        serde_json::json!({ "signerPublicKeys": texts }).to_string()
    }

    #[test]
    fn pin_file_pins_exactly_its_keys() -> Result<(), WeightsError> {
        let (first, second) = (pin(7), pin(8));
        let trusted = TrustedModelCardKeys::from_pinned_key_file(&pin_file(&[&first, &second]))?;
        trusted.require_signer(&first.id())?;
        trusted.require_signer(&second.id())?;
        assert!(matches!(
            trusted.require_signer(&pin(9).id()),
            Err(WeightsError::SignerUntrusted)
        ));
        Ok(())
    }

    #[test]
    fn pin_file_refusals_surface_as_invalid_trusted_signers() {
        let key = pin(7);
        for text in [
            pin_file(&[]),
            pin_file(&[&key, &key]),
            serde_json::json!({ "signerPublicKeys": [hex::encode(key.as_bytes())] }).to_string(),
            serde_json::json!({ "signerPublicKeys": [key.to_text()], "x": 1 }).to_string(),
        ] {
            assert!(matches!(
                TrustedModelCardKeys::from_pinned_key_file(&text),
                Err(WeightsError::InvalidTrustedSigners)
            ));
        }
    }

    #[test]
    fn pins_resolve_only_under_the_registered_model_card_role() -> Result<(), WeightsError> {
        let key = pin(7);
        let trusted = TrustedModelCardKeys::new([key.clone()])?;
        let registered = registered_wrapper_schema_role(MODEL_CARD_SCHEMA)
            .ok_or(WeightsError::SchemaUnavailable)?;
        assert_eq!(trusted.resolve(registered, &key.id()), Some(key.clone()));
        for role in [
            AuthorityRole::Receipt,
            AuthorityRole::Capability,
            AuthorityRole::TrustServiceAttestation,
        ] {
            assert_eq!(trusted.resolve(role, &key.id()), None);
        }
        Ok(())
    }

    #[test]
    fn clock_reading_retains_subsecond_precision() -> Result<(), WeightsError> {
        let now = clock_time(&FixedClock::from_millis(1_700_000_000_999))?;
        assert_eq!(now.timestamp_millis(), 1_700_000_000_999);
        Ok(())
    }
}
