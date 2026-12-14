//! Exercise the provider digest adapter with authenticated publisher envelopes.

use std::sync::Arc;

use chio_core_types::{
    canonical_json_bytes, receipt::lineage::SignedExportEnvelope, sha256_hex, AuthorityRole,
    Keypair, RoleSigner,
};
use chio_kernel::weights_binding::{
    evaluate_weights_binding_with_loaded_hash, WeightsBindingError,
};
use chio_weights::{
    verify_signed_model_card_at, weights_hash_of, ModelCard, StringSet, TrustedModelCardKeys,
    VerifiedModelCard, WeightsError,
};
use chrono::{Duration, TimeZone, Utc};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const FIXTURE_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000001";

fn issued_at() -> chrono::DateTime<Utc> {
    match Utc.with_ymd_and_hms(2026, 5, 2, 9, 0, 0) {
        chrono::LocalResult::Single(value) => value,
        _ => panic!("fixed timestamp fixture must construct"),
    }
}

fn model_card(weights_hash: &str) -> TestResult<(VerifiedModelCard, TrustedModelCardKeys)> {
    let issued = issued_at();
    let body = ModelCard::new(
        weights_hash,
        StringSet::new(["tool:read"]),
        StringSet::new(["tool:exec"]),
        "local-fixture",
        "https://issuer.example",
        issued,
        issued + Duration::days(30),
    )?;
    let publisher = Keypair::from_seed(&[42; 32]);
    let pin = publisher.public_key();
    let trusted = TrustedModelCardKeys::new([pin.clone()])?;
    let signer = RoleSigner::new(AuthorityRole::OperatorConfig, Arc::new(publisher));
    let envelope: SignedExportEnvelope<ModelCard> = SignedExportEnvelope::sign(body, &signer)?;
    let verified =
        verify_signed_model_card_at(&canonical_json_bytes(&envelope)?, &trusted, issued)?;
    assert_eq!(verified.signer(), &pin.id());
    Ok((verified, trusted))
}

fn binding_sets() -> (StringSet, StringSet) {
    (StringSet::new(["tool:read"]), StringSet::new(["tool:read"]))
}

#[test]
fn recomputed_loaded_hash_allows_matching_card() -> TestResult {
    let (card, trusted) = model_card(FIXTURE_HASH)?;
    let (scopes, tools) = binding_sets();
    evaluate_weights_binding_with_loaded_hash(
        &card,
        Ok::<_, WeightsBindingError>(FIXTURE_HASH),
        &scopes,
        &tools,
        &trusted,
        issued_at(),
    )?;
    Ok(())
}

#[test]
fn recomputed_loaded_hash_rejects_spoofed_digest() -> TestResult {
    let (card, trusted) = model_card(FIXTURE_HASH)?;
    let (scopes, tools) = binding_sets();
    let err = match evaluate_weights_binding_with_loaded_hash(
        &card,
        Ok::<_, WeightsBindingError>(
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        ),
        &scopes,
        &tools,
        &trusted,
        issued_at(),
    ) {
        Ok(()) => panic!("spoofed digest must reject"),
        Err(err) => err,
    };
    assert!(matches!(err, WeightsError::CardMismatch { .. }));
    Ok(())
}

#[test]
fn unavailable_loaded_weights_reject_fail_closed() -> TestResult {
    let (card, trusted) = model_card(FIXTURE_HASH)?;
    let (scopes, tools) = binding_sets();
    let err = match evaluate_weights_binding_with_loaded_hash(
        &card,
        Err::<String, _>("hosted provider did not expose loaded weights"),
        &scopes,
        &tools,
        &trusted,
        issued_at(),
    ) {
        Ok(()) => panic!("unavailable loaded weights must reject"),
        Err(err) => err,
    };
    match err {
        WeightsError::SchemaRejected(message) => {
            assert!(message.contains("loaded weights unavailable"));
        }
        other => panic!("unexpected error: {other:?}"),
    }
    Ok(())
}

#[test]
fn model_card_signed_by_a_trusted_key_is_accepted_and_binds() -> TestResult {
    let weights = b"signed model weights";
    let (card, trusted) = model_card(&weights_hash_of(weights))?;
    let mut identity = b"chio.weights.model-card.body-digest.v1\0".to_vec();
    identity.extend_from_slice(&canonical_json_bytes(card.card())?);
    assert_eq!(card.body_digest(), sha256_hex(&identity));

    let (scopes, tools) = binding_sets();
    evaluate_weights_binding_with_loaded_hash(
        &card,
        Ok::<_, WeightsBindingError>(weights_hash_of(weights)),
        &scopes,
        &tools,
        &trusted,
        issued_at() + Duration::days(1),
    )?;
    Ok(())
}

#[test]
fn model_card_whose_weights_hash_differs_from_the_presented_weights_is_refused() -> TestResult {
    let expected = weights_hash_of(b"signed model weights");
    let found = weights_hash_of(b"signed model weightS");
    let (card, trusted) = model_card(&expected)?;
    let (scopes, tools) = binding_sets();
    let result = evaluate_weights_binding_with_loaded_hash(
        &card,
        Ok::<_, WeightsBindingError>(&found),
        &scopes,
        &tools,
        &trusted,
        issued_at(),
    );
    assert!(matches!(
        result,
        Err(WeightsError::CardMismatch { expected: signed, found: loaded })
            if signed == expected && loaded == found
    ));
    Ok(())
}

#[test]
fn recomputed_loaded_hash_requires_the_verified_signer_in_the_binding_policy() -> TestResult {
    let (card, _) = model_card(FIXTURE_HASH)?;
    let foreign = TrustedModelCardKeys::new([Keypair::from_seed(&[43; 32]).public_key()])?;
    let (scopes, tools) = binding_sets();
    let result = evaluate_weights_binding_with_loaded_hash(
        &card,
        Ok::<_, WeightsBindingError>(FIXTURE_HASH),
        &scopes,
        &tools,
        &foreign,
        issued_at(),
    );
    assert!(matches!(result, Err(WeightsError::SignerUntrusted)));
    Ok(())
}

#[test]
fn recomputed_loaded_hash_rechecks_expiry_at_bind() -> TestResult {
    let (card, trusted) = model_card(FIXTURE_HASH)?;
    let (scopes, tools) = binding_sets();
    let expiry = issued_at() + Duration::days(30);
    let result = evaluate_weights_binding_with_loaded_hash(
        &card,
        Ok::<_, WeightsBindingError>(FIXTURE_HASH),
        &scopes,
        &tools,
        &trusted,
        expiry,
    );
    assert!(matches!(
        result,
        Err(WeightsError::Expired { expires_at, now }) if expires_at == expiry && now == expiry
    ));
    Ok(())
}
