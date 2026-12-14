//! Direct binding of signed cards under the host's trusted publisher keys
//! and clock, including the order of digest, scope and tool refusals.

use std::sync::Arc;

use chio_core_types::{
    canonical_json_bytes, receipt::lineage::SignedExportEnvelope, AuthorityRole, Keypair,
    RoleSigner,
};
use chio_kernel::weights_binding::{evaluate_weights_binding, WeightsBindingRequest};
use chio_weights::{
    verify_signed_model_card_at, ModelCard, StringSet, TrustedModelCardKeys, VerifiedModelCard,
    WeightsError,
};
use chrono::{DateTime, Duration, TimeZone, Utc};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const WEIGHTS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000001";

fn issued_at() -> DateTime<Utc> {
    match Utc.with_ymd_and_hms(2026, 4, 30, 12, 0, 0) {
        chrono::LocalResult::Single(value) => value,
        _ => panic!("fixed timestamp fixture must construct"),
    }
}

fn good_card() -> TestResult<(VerifiedModelCard, TrustedModelCardKeys)> {
    let issued = issued_at();
    let body = ModelCard::new(
        WEIGHTS_HASH,
        StringSet::new(["tool:read", "tool:write", "tool:list"]),
        StringSet::new(["tool:exec", "tool:shell"]),
        "public-internet",
        "https://example.com/issuer",
        issued,
        issued + Duration::days(30),
    )?;
    let publisher = Keypair::from_seed(&[44; 32]);
    let other = Keypair::from_seed(&[45; 32]);
    let trusted = TrustedModelCardKeys::new([other.public_key(), publisher.public_key()])?;
    let signer = RoleSigner::new(AuthorityRole::OperatorConfig, Arc::new(publisher));
    let envelope = SignedExportEnvelope::sign(body, &signer)?;
    let card = verify_signed_model_card_at(&canonical_json_bytes(&envelope)?, &trusted, issued)?;
    Ok((card, trusted))
}

#[test]
fn bind_succeeds_when_weights_scope_and_tools_all_admissible() -> TestResult {
    let (card, trusted) = good_card()?;
    let scopes = StringSet::new(["tool:read", "tool:write"]);
    let tools = StringSet::new(["tool:read"]);
    let req = WeightsBindingRequest {
        loaded_weights_hash: WEIGHTS_HASH,
        requested_scopes: &scopes,
        requested_tools: &tools,
    };
    evaluate_weights_binding(&card, &req, &trusted, issued_at())?;
    Ok(())
}

#[test]
fn bind_rejects_weights_hash_mismatch() -> TestResult {
    let (card, trusted) = good_card()?;
    let scopes = StringSet::new(["tool:read"]);
    let tools = StringSet::new(["tool:read"]);
    let req = WeightsBindingRequest {
        loaded_weights_hash: "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
        requested_scopes: &scopes,
        requested_tools: &tools,
    };
    let Err(err) = evaluate_weights_binding(&card, &req, &trusted, issued_at()) else {
        panic!("must reject");
    };
    assert_eq!(err.urn(), "urn:chio:error:weights:card-mismatch");
    match err {
        WeightsError::CardMismatch { expected, found } => {
            assert_eq!(expected, WEIGHTS_HASH);
            assert_eq!(
                found,
                "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
            );
        }
        other => panic!("unexpected error: {other:?}"),
    }
    Ok(())
}

#[test]
fn bind_rejects_scope_outside_allowed_set() -> TestResult {
    let (card, trusted) = good_card()?;
    let scopes = StringSet::new(["tool:read", "tool:admin"]);
    let tools = StringSet::default();
    let req = WeightsBindingRequest {
        loaded_weights_hash: WEIGHTS_HASH,
        requested_scopes: &scopes,
        requested_tools: &tools,
    };
    let Err(err) = evaluate_weights_binding(&card, &req, &trusted, issued_at()) else {
        panic!("must reject");
    };
    assert_eq!(err.urn(), "urn:chio:error:weights:scope-not-subset");
    match err {
        WeightsError::ScopeNotSubset { scope } => assert_eq!(scope, "tool:admin"),
        other => panic!("unexpected error: {other:?}"),
    }
    Ok(())
}

#[test]
fn bind_rejects_banned_tool_intersection() -> TestResult {
    let (card, trusted) = good_card()?;
    let scopes = StringSet::new(["tool:read"]);
    let tools = StringSet::new(["tool:read", "tool:exec"]);
    let req = WeightsBindingRequest {
        loaded_weights_hash: WEIGHTS_HASH,
        requested_scopes: &scopes,
        requested_tools: &tools,
    };
    let Err(err) = evaluate_weights_binding(&card, &req, &trusted, issued_at()) else {
        panic!("must reject");
    };
    assert_eq!(err.urn(), "urn:chio:error:weights:tool-banned");
    match err {
        WeightsError::ToolBanned { tool } => assert_eq!(tool, "tool:exec"),
        other => panic!("unexpected error: {other:?}"),
    }
    Ok(())
}

#[test]
fn banned_tool_first_overlap_is_returned_lexicographically() -> TestResult {
    // Card banned_tools = {tool:exec, tool:shell}. Iteration is
    // lexicographic per BTreeSet, so requesting both surfaces tool:exec
    // first.
    let (card, trusted) = good_card()?;
    let scopes = StringSet::default();
    let tools = StringSet::new(["tool:exec", "tool:shell"]);
    let req = WeightsBindingRequest {
        loaded_weights_hash: WEIGHTS_HASH,
        requested_scopes: &scopes,
        requested_tools: &tools,
    };
    let Err(err) = evaluate_weights_binding(&card, &req, &trusted, issued_at()) else {
        panic!("must reject");
    };
    match err {
        WeightsError::ToolBanned { tool } => assert_eq!(tool, "tool:exec"),
        other => panic!("unexpected error: {other:?}"),
    }
    Ok(())
}

#[test]
fn weights_mismatch_short_circuits_before_scope_check() -> TestResult {
    // For a trusted and live card, the digest is checked before the scopes.
    let (card, trusted) = good_card()?;
    let scopes = StringSet::new(["tool:admin"]);
    let tools = StringSet::default();
    let req = WeightsBindingRequest {
        loaded_weights_hash: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        requested_scopes: &scopes,
        requested_tools: &tools,
    };
    let Err(err) = evaluate_weights_binding(&card, &req, &trusted, issued_at()) else {
        panic!("must reject");
    };
    assert!(matches!(err, WeightsError::CardMismatch { .. }));
    Ok(())
}

#[test]
fn empty_request_accepts_when_card_matches_weights() -> TestResult {
    let (card, trusted) = good_card()?;
    let scopes = StringSet::default();
    let tools = StringSet::default();
    let req = WeightsBindingRequest {
        loaded_weights_hash: WEIGHTS_HASH,
        requested_scopes: &scopes,
        requested_tools: &tools,
    };
    evaluate_weights_binding(&card, &req, &trusted, issued_at())?;
    Ok(())
}

#[test]
fn bind_refuses_a_verified_card_after_its_publisher_pin_is_removed() -> TestResult {
    let (card, both_publishers) = good_card()?;
    let other_only = TrustedModelCardKeys::new([Keypair::from_seed(&[45; 32]).public_key()])?;
    let allowed = StringSet::new(["tool:read"]);
    let request = WeightsBindingRequest {
        loaded_weights_hash: WEIGHTS_HASH,
        requested_scopes: &allowed,
        requested_tools: &allowed,
    };
    evaluate_weights_binding(&card, &request, &both_publishers, issued_at())?;
    let Err(error) = evaluate_weights_binding(&card, &request, &other_only, issued_at()) else {
        panic!("another trusted publisher cannot stand in for the signer");
    };
    assert_eq!(
        error.to_string().split_whitespace().next(),
        Some("model_card_signer_untrusted")
    );
    assert!(matches!(error, WeightsError::SignerUntrusted));

    // Check policy first even when the card is stale and the weights differ.
    let expiry = issued_at() + Duration::days(30);
    let wrong_weights = WeightsBindingRequest {
        loaded_weights_hash: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        ..request
    };
    assert!(matches!(
        evaluate_weights_binding(&card, &wrong_weights, &other_only, expiry),
        Err(WeightsError::SignerUntrusted)
    ));
    assert!(matches!(
        evaluate_weights_binding(&card, &wrong_weights, &both_publishers, expiry),
        Err(WeightsError::Expired { .. })
    ));
    Ok(())
}

#[test]
fn bind_rechecks_the_signed_window_at_full_clock_precision() -> TestResult {
    let (card, trusted) = good_card()?;
    let allowed = StringSet::new(["tool:read"]);
    let request = WeightsBindingRequest {
        loaded_weights_hash: WEIGHTS_HASH,
        requested_scopes: &allowed,
        requested_tools: &allowed,
    };
    let bind_at = |now| evaluate_weights_binding(&card, &request, &trusted, now);
    let issue = issued_at();
    let expiry = issue + Duration::days(30);
    let tick = Duration::nanoseconds(1);
    assert!(matches!(
        bind_at(issue - tick),
        Err(WeightsError::NotYetValid)
    ));
    bind_at(issue)?;
    bind_at(expiry - tick)?;
    assert!(matches!(
        bind_at(expiry),
        Err(WeightsError::Expired { expires_at, now }) if expires_at == expiry && now == expiry
    ));
    Ok(())
}
