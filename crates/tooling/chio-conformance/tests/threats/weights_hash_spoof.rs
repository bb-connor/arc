// Threat test for threat ID `weights_hash_spoof` (Weights hash spoof).
//
// Surfaces: kernel_to_tool, native_chio.
//
// The test exercises the loaded-weight recomputation
// contract: a matching recomputed digest can bind,
// a spoofed digest rejects, and an unavailable loaded-weight surface
// rejects fail-closed.
//
// Coverage strategy: import production
// `chio_kernel::weights_binding::evaluate_weights_binding_with_loaded_hash`
// directly. Build a `ModelCard` whose declared weights hash matches the
// recomputed `loaded_weights_hash_of` digest, then drive the production
// function with three inputs: matching digest (Ok), spoofed digest
// (`WeightsError::CardMismatch`), and `LoadedWeightsUnavailable`
// (`WeightsError::SchemaRejected`). The two failure-path arms are the
// production deny branches that catch a spoofed weights hash.

use chio_core::crypto::{AuthorityRole, Keypair};
use chio_core::receipt::lineage::SignedExportEnvelope;
use chio_core::{
    canonical_json_bytes, loaded_weights_hash_of, LoadedWeights, LoadedWeightsUnavailable,
};
use chio_kernel::weights_binding::evaluate_weights_binding_with_loaded_hash;
use chio_weights::card::{ModelCard, StringSet};
use chio_weights::error::WeightsError;
use chio_weights::{verify_signed_model_card_at, TrustedModelCardKeys, VerifiedModelCard};

use crate::common::role_signer;
use chrono::{TimeZone, Utc};

fn issued_at() -> chrono::DateTime<Utc> {
    match Utc.with_ymd_and_hms(2026, 5, 2, 9, 30, 0) {
        chrono::LocalResult::Single(value) => value,
        _ => panic!("fixed timestamp fixture must construct"),
    }
}

/// The card signed by a pinned publisher and verified at `issued_at()`.
fn model_card(weights_hash: &str) -> (VerifiedModelCard, TrustedModelCardKeys) {
    let issued = issued_at();
    let body = match ModelCard::new(
        weights_hash,
        StringSet::new(["tool:read"]),
        StringSet::new(["tool:exec"]),
        "local-fixture",
        "https://issuer.example",
        issued,
        issued + chrono::Duration::days(30),
    ) {
        Ok(card) => card,
        Err(error) => panic!("model card fixture must construct: {error}"),
    };
    let publisher = Keypair::from_seed(&[42; 32]);
    let trusted = match TrustedModelCardKeys::new([publisher.public_key()]) {
        Ok(trusted) => trusted,
        Err(error) => panic!("publisher pin must configure: {error}"),
    };
    let signer = role_signer(&publisher, AuthorityRole::OperatorConfig);
    let envelope = match SignedExportEnvelope::sign(body, &signer) {
        Ok(envelope) => envelope,
        Err(error) => panic!("model card must sign: {error}"),
    };
    let bytes = match canonical_json_bytes(&envelope) {
        Ok(bytes) => bytes,
        Err(error) => panic!("model card envelope must encode: {error}"),
    };
    match verify_signed_model_card_at(&bytes, &trusted, issued) {
        Ok(verified) => (verified, trusted),
        Err(error) => panic!("model card must verify: {error}"),
    }
}

fn binding_sets() -> (StringSet, StringSet) {
    (StringSet::new(["tool:read"]), StringSet::new(["tool:read"]))
}

#[test]
fn threat_weights_hash_spoof_is_covered() {
    // covers: weights_hash_spoof
    let loaded_weights = b"local-model-weights-v1".as_slice();
    let recomputed_hash = match loaded_weights.loaded_weights_hash() {
        Ok(hash) => hash,
        Err(error) => panic!("loaded-weight fixture must hash: {error}"),
    };
    assert_eq!(
        recomputed_hash,
        loaded_weights_hash_of(b"local-model-weights-v1")
    );

    let (card, trusted) = model_card(&recomputed_hash);
    let (scopes, tools) = binding_sets();
    let allow = evaluate_weights_binding_with_loaded_hash(
        &card,
        Ok::<_, LoadedWeightsUnavailable>(recomputed_hash.clone()),
        &scopes,
        &tools,
        &trusted,
        issued_at(),
    );
    assert!(allow.is_ok());

    let spoofed = match evaluate_weights_binding_with_loaded_hash(
        &card,
        Ok::<_, LoadedWeightsUnavailable>(
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        ),
        &scopes,
        &tools,
        &trusted,
        issued_at(),
    ) {
        Ok(()) => panic!("spoofed loaded-weight digest must reject"),
        Err(error) => error,
    };
    assert!(matches!(spoofed, WeightsError::CardMismatch { .. }));

    let unavailable = LoadedWeightsUnavailable::new(
        "anthropic",
        "hosted API does not expose runtime loaded model bytes",
    );
    let unavailable_err = match evaluate_weights_binding_with_loaded_hash(
        &card,
        Err::<String, _>(unavailable),
        &scopes,
        &tools,
        &trusted,
        issued_at(),
    ) {
        Ok(()) => panic!("unavailable loaded weights must reject"),
        Err(error) => error,
    };
    assert!(matches!(unavailable_err, WeightsError::SchemaRejected(_)));
}
