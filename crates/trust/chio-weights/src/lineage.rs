//! Storage compatibility for the unauthenticated v1 model-card lineage record.
//!
//! A publisher's model-card signature covers a separate schema. It cannot
//! authorize a lineage anchor or establish certificate or log provenance.
//! The historical SHA-256 projection below is only a consistency check on
//! stored bytes. It is never the identity of a newly signed model card.

use chio_core_types::crypto::sha256_hex;
use chio_lineage::anchor::{CanonicalSource, FrontierDigest};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::bundle::VerifiedModelCard;
use crate::card::ModelCard;
use crate::error::WeightsError;

/// Historical storage tag. No signing role is registered for this record.
pub const MODEL_CARD_ANCHOR_SCHEMA: &str = "chio.weights.lineage-anchor/v1";

// Only the old weights record needs these wire tags. Keep them private so
// no consumer can use an asserted payload as a lineage verification result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum HistoricalClaim {
    #[serde(rename = "unsigned_soft_dep_absent")]
    Absent,
    #[serde(rename = "unsigned_signer_stubbed")]
    Hint { algorithm: String },
    #[serde(rename = "signed")]
    Unverified {
        algorithm: String,
        signature_hex: String,
    },
}

/// Unauthenticated historical fields, including the original signing claims.
/// Deserialization does not verify any field or establish publisher trust.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelCardLineageAnchor {
    /// Historical record format.
    pub schema_version: String,
    /// Reported lineage graph schema.
    pub graph_schema: String,
    /// Reported projection source.
    pub canonical_source: CanonicalSource,
    /// SHA-256 of the historical projection.
    pub digest: FrontierDigest,
    /// Unverified signing claim retained for storage only.
    #[serde(rename = "signing")]
    historical_claim: HistoricalClaim,
    /// Historical unprefixed hash of the canonical card.
    pub card_canonical_sha256: String,
    /// Reported subject digest.
    pub attestation_subject_sha256: String,
    /// Reported certificate identity.
    pub certificate_identity: String,
    /// Reported certificate issuer.
    pub certificate_oidc_issuer: String,
    /// Reported log index.
    pub rekor_log_index: u64,
    /// Historical inclusion claim, never a verification result here.
    pub rekor_inclusion_verified: bool,
    /// Reported weights hash.
    pub weights_hash: String,
    /// Reported issuer text.
    pub card_issuer: String,
    /// Reported expiry.
    pub card_expires_at: DateTime<Utc>,
}

impl ModelCardLineageAnchor {
    /// Even a stored signed state cannot establish a verified signature.
    #[must_use]
    pub fn is_signed(&self) -> bool {
        false
    }
}

/// Refuse v1 issuance even for a verified publisher and a supplied signer hint.
pub fn anchor_model_card(
    verified: &VerifiedModelCard,
    card_bytes: &[u8],
    _graph_schema: &str,
    _signer_hint: Option<&str>,
) -> Result<ModelCardLineageAnchor, WeightsError> {
    refuse_legacy_issuance(verified.card(), card_bytes)
}

fn refuse_legacy_issuance(
    card: &ModelCard,
    card_bytes: &[u8],
) -> Result<ModelCardLineageAnchor, WeightsError> {
    if &ModelCard::from_canonical_json(card_bytes)? != card {
        return Err(WeightsError::Encoding(
            "card_bytes do not match verified.card; refusing to anchor stale bytes".into(),
        ));
    }
    Err(WeightsError::LegacyAnchorUnsupported)
}

fn historical_projection(anchor: &ModelCardLineageAnchor) -> Result<Vec<u8>, WeightsError> {
    let payload = serde_json::json!({
        "card_canonical_sha256": anchor.card_canonical_sha256,
        "certificate_identity": anchor.certificate_identity,
        "certificate_oidc_issuer": anchor.certificate_oidc_issuer,
        "rekor_inclusion_verified": anchor.rekor_inclusion_verified,
        "rekor_log_index": anchor.rekor_log_index,
        "schema_version": MODEL_CARD_ANCHOR_SCHEMA,
        "subject_digest_sha256": anchor.attestation_subject_sha256,
    });
    chio_core_types::canonical::canonical_json_bytes(&payload)
        .map_err(|err| WeightsError::Encoding(format!("anchor projection encode: {err}")))
}

/// Report malformed historical records separately from unsupported authority.
/// Even a self-consistent record always fails authorization.
pub fn verify_model_card_anchor(
    anchor: &ModelCardLineageAnchor,
    card_bytes: &[u8],
) -> Result<(), WeightsError> {
    check_historical_fields(anchor, card_bytes)?;
    Err(WeightsError::LegacyAnchorUnsupported)
}

// Internal consistency only. The record supplies its own certificate and log
// claims. Recomputing their hash cannot authenticate them.
fn check_historical_fields(
    anchor: &ModelCardLineageAnchor,
    card_bytes: &[u8],
) -> Result<(), WeightsError> {
    if anchor.schema_version != MODEL_CARD_ANCHOR_SCHEMA {
        return Err(WeightsError::SchemaRejected(
            "invalid model card anchor schema_version".into(),
        ));
    }
    if anchor.digest.algo != "sha256" {
        return Err(WeightsError::SchemaRejected(
            "invalid model card anchor digest algorithm".into(),
        ));
    }
    if let HistoricalClaim::Unverified { signature_hex, .. } = &anchor.historical_claim {
        // Preserve the v1 syntax check. No signature algorithm is invoked.
        if signature_hex.is_empty()
            || !signature_hex.len().is_multiple_of(2)
            || !signature_hex
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(WeightsError::SchemaRejected(
                "invalid model card anchor signature_hex".into(),
            ));
        }
    }
    let card_sha = sha256_hex(card_bytes);
    if anchor.card_canonical_sha256 != card_sha || anchor.attestation_subject_sha256 != card_sha {
        return Err(WeightsError::SchemaRejected(
            "model card anchor card or subject digest mismatch".into(),
        ));
    }
    if sha256_hex(&historical_projection(anchor)?) != anchor.digest.hex {
        return Err(WeightsError::SchemaRejected(
            "model card anchor projection digest mismatch".into(),
        ));
    }
    let card = ModelCard::from_canonical_json(card_bytes)?;
    if card.weights_hash != anchor.weights_hash
        || card.issuer != anchor.card_issuer
        || card.expires_at != anchor.card_expires_at
    {
        return Err(WeightsError::SchemaRejected(
            "model card anchor card metadata mismatch".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::card::StringSet;
    use chrono::TimeZone;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    fn fixed_now() -> DateTime<Utc> {
        match Utc.with_ymd_and_hms(2026, 4, 30, 12, 0, 0) {
            chrono::LocalResult::Single(t) => t,
            _ => panic!("fixed_now fixture must construct"),
        }
    }

    fn good_card() -> ModelCard {
        let now = fixed_now();
        match ModelCard::new(
            "0000000000000000000000000000000000000000000000000000000000000001",
            StringSet::new(["tool:read"]),
            StringSet::default(),
            "public-internet",
            "https://example.com/issuer",
            now,
            now + chrono::Duration::days(30),
        ) {
            Ok(c) => c,
            Err(e) => panic!("good_card must construct: {e}"),
        }
    }

    // The old fixture's claims are untrusted wire data. No certificate,
    // log verification result or verified model card is constructed here.
    fn history() -> TestResult<(ModelCardLineageAnchor, Vec<u8>)> {
        let card = good_card();
        let bytes = card.to_canonical_json()?;
        let hash = sha256_hex(&bytes);
        let mut row: ModelCardLineageAnchor = serde_json::from_value(serde_json::json!({
            "schema_version": "chio.weights.lineage-anchor/v1",
            "graph_schema": "chio.lineage.graph/v1",
            "canonical_source": "equivalence_shim",
            "digest": {"algo":"sha256", "hex":""},
            "signing": "unsigned_soft_dep_absent",
            "card_canonical_sha256": hash,
            "attestation_subject_sha256": hash,
            "certificate_identity": "https://example.com/issuer",
            "certificate_oidc_issuer": "https://token.example.com",
            "rekor_log_index": 42,
            "rekor_inclusion_verified": true,
            "weights_hash": card.weights_hash,
            "card_issuer": card.issuer,
            "card_expires_at": card.expires_at,
        }))?;
        row.digest.hex = sha256_hex(&historical_projection(&row)?);
        Ok((row, bytes))
    }

    #[test]
    fn anchor_round_trips_unsigned() -> TestResult {
        let (row, bytes) = history()?;
        let anchor: ModelCardLineageAnchor = serde_json::from_slice(&serde_json::to_vec(&row)?)?;
        assert_eq!(anchor, row);
        assert_eq!(anchor.schema_version, MODEL_CARD_ANCHOR_SCHEMA);
        assert!(matches!(anchor.historical_claim, HistoricalClaim::Absent));
        check_historical_fields(&anchor, &bytes)?;
        assert!(matches!(
            verify_model_card_anchor(&anchor, &bytes),
            Err(WeightsError::LegacyAnchorUnsupported)
        ));
        Ok(())
    }

    #[test]
    fn historical_signer_hint_remains_unsigned() -> TestResult {
        let (mut anchor, bytes) = history()?;
        anchor.historical_claim = serde_json::from_value(serde_json::json!({
            "unsigned_signer_stubbed": {"algorithm": "hybrid:ed25519+ml-dsa-65"}
        }))?;
        assert!(
            matches!(&anchor.historical_claim, HistoricalClaim::Hint { algorithm } if algorithm == "hybrid:ed25519+ml-dsa-65")
        );
        assert!(!anchor.is_signed());
        assert!(matches!(
            verify_model_card_anchor(&anchor, &bytes),
            Err(WeightsError::LegacyAnchorUnsupported)
        ));
        Ok(())
    }

    #[test]
    fn anchor_signed_state_with_malformed_payload_is_unsigned() -> TestResult {
        let (mut anchor, bytes) = history()?;
        for signature_hex in ["DEADBEEF", "dead beef", " deadbeef", "zz", "f"] {
            anchor.historical_claim = HistoricalClaim::Unverified {
                algorithm: "hybrid:ed25519+ml-dsa-65".into(),
                signature_hex: signature_hex.into(),
            };
            assert!(!anchor.is_signed());
            assert!(matches!(
                verify_model_card_anchor(&anchor, &bytes),
                Err(WeightsError::SchemaRejected(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn anchor_rejects_stale_bytes() -> TestResult {
        let card = good_card();
        let now = fixed_now();
        let other = ModelCard::new(
            "0000000000000000000000000000000000000000000000000000000000000002",
            StringSet::default(),
            StringSet::default(),
            "public-internet",
            "https://example.com/issuer",
            now,
            now + chrono::Duration::days(1),
        )?;
        assert!(matches!(
            refuse_legacy_issuance(&card, &other.to_canonical_json()?),
            Err(WeightsError::Encoding(_))
        ));
        Ok(())
    }

    #[test]
    fn identical_body_still_cannot_issue_a_legacy_anchor() -> TestResult {
        let card = good_card();
        assert!(matches!(
            refuse_legacy_issuance(&card, &card.to_canonical_json()?),
            Err(WeightsError::LegacyAnchorUnsupported)
        ));
        Ok(())
    }

    #[test]
    fn verify_rejects_tampered_digest() -> TestResult {
        let (mut anchor, bytes) = history()?;
        anchor.digest.hex = "0".repeat(64);
        assert!(matches!(
            verify_model_card_anchor(&anchor, &bytes),
            Err(WeightsError::SchemaRejected(_))
        ));
        Ok(())
    }

    #[test]
    fn verify_rejects_wrong_digest_algorithm() -> TestResult {
        let (mut anchor, bytes) = history()?;
        anchor.digest.algo = "sha512".into();
        assert!(matches!(
            verify_model_card_anchor(&anchor, &bytes),
            Err(WeightsError::SchemaRejected(reason)) if reason.contains("algorithm")
        ));
        Ok(())
    }

    #[test]
    fn verify_rejects_tampered_attestation_metadata() -> TestResult {
        let (row, bytes) = history()?;
        let mutations: [fn(&mut ModelCardLineageAnchor); 5] = [
            |a| a.certificate_identity = "https://example.com/forged".into(),
            |a| a.certificate_oidc_issuer.push('x'),
            |a| a.rekor_log_index += 1,
            |a| a.rekor_inclusion_verified = !a.rekor_inclusion_verified,
            |a| a.attestation_subject_sha256 = "0".repeat(64),
        ];
        for mutate in mutations {
            let mut changed = row.clone();
            mutate(&mut changed);
            assert!(matches!(
                verify_model_card_anchor(&changed, &bytes),
                Err(WeightsError::SchemaRejected(_))
            ));
            changed.digest.hex = sha256_hex(&historical_projection(&changed)?);
            assert!(verify_model_card_anchor(&changed, &bytes).is_err());
        }
        Ok(())
    }

    #[test]
    fn verify_rejects_tampered_card_metadata() -> TestResult {
        let (row, bytes) = history()?;
        let mutations: [fn(&mut ModelCardLineageAnchor); 3] = [
            |a| a.card_issuer = "https://example.com/forged".into(),
            |a| a.weights_hash = "0".repeat(64),
            |a| a.card_expires_at = fixed_now(),
        ];
        for mutate in mutations {
            let mut changed = row.clone();
            mutate(&mut changed);
            assert!(matches!(
                verify_model_card_anchor(&changed, &bytes),
                Err(WeightsError::SchemaRejected(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn verify_rejects_wrong_schema_version() -> TestResult {
        let (mut anchor, bytes) = history()?;
        anchor.schema_version = "chio.weights.lineage-anchor/v999".into();
        assert!(matches!(
            verify_model_card_anchor(&anchor, &bytes),
            Err(WeightsError::SchemaRejected(_))
        ));
        Ok(())
    }

    #[test]
    fn anchor_digest_is_deterministic_across_runs() -> TestResult {
        let (anchor, _) = history()?;
        let a = sha256_hex(&historical_projection(&anchor)?);
        let b = sha256_hex(&historical_projection(&anchor)?);
        assert_eq!(a, b);
        assert_eq!(a, anchor.digest.hex);
        Ok(())
    }
}
