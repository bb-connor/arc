//! The historical wire format survives for unauthenticated storage only.

use chio_core_types::crypto::sha256_hex;
use chio_lineage::anchor::CanonicalSource;
use chio_weights::{
    verify_model_card_anchor, ModelCard, ModelCardLineageAnchor, StringSet, WeightsError,
    MODEL_CARD_ANCHOR_SCHEMA,
};
use chrono::{DateTime, TimeZone, Utc};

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
        StringSet::new(["tool:read", "tool:write"]),
        StringSet::new(["tool:exec"]),
        "public-internet",
        "https://example.com/issuer",
        now,
        now + chrono::Duration::days(30),
    ) {
        Ok(c) => c,
        Err(e) => panic!("good_card: {e}"),
    }
}

// Retain the original test row's untrusted claims. The projection here is
// independent of the library helper, with the original sorted key spellings.
fn history() -> TestResult<(ModelCardLineageAnchor, Vec<u8>)> {
    let card = good_card();
    let bytes = card.to_canonical_json()?;
    let sha = sha256_hex(&bytes);
    let projection = serde_json::to_vec(&serde_json::json!({
        "card_canonical_sha256": sha,
        "certificate_identity": "https://example.com/issuer",
        "certificate_oidc_issuer": "https://token.example.com",
        "rekor_inclusion_verified": true,
        "rekor_log_index": 7,
        "schema_version": "chio.weights.lineage-anchor/v1",
        "subject_digest_sha256": sha,
    }))?;
    let row = serde_json::json!({
        "schema_version": "chio.weights.lineage-anchor/v1",
        "graph_schema": "chio.lineage.graph/v1",
        "canonical_source": "equivalence_shim",
        "digest": {"algo": "sha256", "hex": sha256_hex(&projection)},
        "signing": "unsigned_soft_dep_absent",
        "card_canonical_sha256": sha,
        "attestation_subject_sha256": sha,
        "certificate_identity": "https://example.com/issuer",
        "certificate_oidc_issuer": "https://token.example.com",
        "rekor_log_index": 7,
        "rekor_inclusion_verified": true,
        "weights_hash": card.weights_hash,
        "card_issuer": card.issuer,
        "card_expires_at": card.expires_at,
    });
    let anchor: ModelCardLineageAnchor = serde_json::from_value(row.clone())?;
    assert_eq!(serde_json::to_value(&anchor)?, row);
    Ok((anchor, bytes))
}

#[test]
fn published_card_history_round_trips_without_authority() -> TestResult {
    let card = good_card();
    let (anchor, bytes) = history()?;
    assert_eq!(anchor.schema_version, MODEL_CARD_ANCHOR_SCHEMA);
    assert_eq!(anchor.graph_schema, "chio.lineage.graph/v1");
    assert!(matches!(
        anchor.canonical_source,
        CanonicalSource::EquivalenceShim
    ));
    assert_eq!(anchor.weights_hash, card.weights_hash);
    assert_eq!(anchor.card_issuer, card.issuer);
    assert_eq!(anchor.card_expires_at, card.expires_at);
    assert_eq!(
        serde_json::to_value(&anchor)?["signing"],
        "unsigned_soft_dep_absent"
    );
    assert!(!anchor.is_signed());
    assert!(matches!(
        verify_model_card_anchor(&anchor, &bytes),
        Err(WeightsError::LegacyAnchorUnsupported)
    ));
    Ok(())
}

#[test]
fn historical_signer_hint_never_confers_authority() -> TestResult {
    let (anchor, bytes) = history()?;
    let mut row = serde_json::to_value(anchor)?;
    row["signing"] = serde_json::json!({
        "unsigned_signer_stubbed": {"algorithm": "hybrid:ed25519+ml-dsa-65"}
    });
    let stored: ModelCardLineageAnchor = serde_json::from_slice(&serde_json::to_vec(&row)?)?;
    assert_eq!(serde_json::to_value(&stored)?, row);
    assert!(!stored.is_signed());
    assert!(matches!(
        verify_model_card_anchor(&stored, &bytes),
        Err(WeightsError::LegacyAnchorUnsupported)
    ));
    Ok(())
}

fn signed_claim(signature_hex: &str) -> TestResult<(ModelCardLineageAnchor, Vec<u8>)> {
    let (anchor, bytes) = history()?;
    let mut row = serde_json::to_value(anchor)?;
    row["signing"] = serde_json::json!({
        "signed": {"algorithm": "hybrid:ed25519+ml-dsa-65", "signature_hex": signature_hex}
    });
    let stored: ModelCardLineageAnchor = serde_json::from_slice(&serde_json::to_vec(&row)?)?;
    assert_eq!(serde_json::to_value(&stored)?, row);
    assert!(!stored.is_signed());
    Ok((stored, bytes))
}

#[test]
fn verify_rejects_signed_state_with_empty_signature_payload() -> TestResult {
    let (anchor, bytes) = signed_claim("")?;
    assert!(
        matches!(verify_model_card_anchor(&anchor, &bytes), Err(WeightsError::SchemaRejected(reason)) if reason.contains("signature_hex"))
    );
    Ok(())
}

#[test]
fn verify_rejects_signed_state_with_malformed_signature_payloads() -> TestResult {
    for signature_hex in ["DEADBEEF", "dead beef", " deadbeef", "zz", "f"] {
        let (anchor, bytes) = signed_claim(signature_hex)?;
        assert!(
            matches!(verify_model_card_anchor(&anchor, &bytes), Err(WeightsError::SchemaRejected(reason)) if reason.contains("signature_hex")),
            "verifier must reject malformed signature payload {signature_hex:?}"
        );
    }
    Ok(())
}

#[test]
fn verify_rejects_signed_state_with_unverified_hex_payload() -> TestResult {
    let (anchor, bytes) = signed_claim("deadbeef")?;
    assert!(matches!(
        verify_model_card_anchor(&anchor, &bytes),
        Err(WeightsError::LegacyAnchorUnsupported)
    ));
    Ok(())
}

#[test]
fn anchor_artifact_serialises_through_serde_json_round_trip() -> TestResult {
    let (anchor, bytes) = history()?;
    let decoded: ModelCardLineageAnchor = serde_json::from_slice(&serde_json::to_vec(&anchor)?)?;
    assert_eq!(decoded, anchor);
    assert!(!decoded.is_signed());
    assert!(matches!(
        verify_model_card_anchor(&decoded, &bytes),
        Err(WeightsError::LegacyAnchorUnsupported)
    ));
    Ok(())
}

#[test]
fn anchor_verifier_rejects_byte_tampered_card() -> TestResult {
    let (anchor, mut bytes) = history()?;
    *bytes.last_mut().ok_or("empty encoded card")? ^= 0x01;
    assert!(
        matches!(verify_model_card_anchor(&anchor, &bytes), Err(WeightsError::SchemaRejected(reason)) if reason.contains("digest mismatch"))
    );
    Ok(())
}

#[test]
fn historical_claim_cannot_import_an_authority_flag() -> TestResult {
    let (anchor, _) = history()?;
    let mut row = serde_json::to_value(anchor)?;
    row["signing"] = serde_json::json!({
        "signed": {"algorithm": "hybrid:ed25519+ml-dsa-65", "signature_hex": "deadbeef", "verified": true}
    });
    assert!(serde_json::from_value::<ModelCardLineageAnchor>(row).is_err());
    Ok(())
}
