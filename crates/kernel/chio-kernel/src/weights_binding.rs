//! Bind a provider to a verified model card.
//!
//! The host supplies its configured publisher keys and a trusted time at
//! each bind. A card verified under a different policy or at an earlier
//! instant must still be trusted and live here. Only then may the provider
//! use the signed weights hash, allowed scopes and banned tools.

use std::{convert::Infallible, fmt};

use chio_weights::{StringSet, TrustedModelCardKeys, VerifiedModelCard, WeightsError};
use chrono::{DateTime, Utc};

/// Binding failures retain the verifier's typed errors and stable URNs.
pub type WeightsBindingError = WeightsError;

/// The provider's loaded weights and the access requested by the operator.
#[derive(Debug, Clone)]
pub struct WeightsBindingRequest<'a> {
    /// Lowercase SHA-256 hex recomputed from the provider's loaded weights.
    /// This must match the signed `weights_hash` byte for byte.
    pub loaded_weights_hash: &'a str,
    /// Requested scopes must be a subset of the signed `allowed_capability_set`.
    pub requested_scopes: &'a StringSet,
    /// Requested tools must be disjoint from the signed `banned_tools`.
    pub requested_tools: &'a StringSet,
}

/// Check the authenticated publisher against the host's independent pins
/// and the card's lifetime at `now`. Then check the loaded digest, requested
/// scopes and requested tools in order, returning the first refusal.
///
/// An unsigned body cannot be passed to the kernel.
///
/// ```compile_fail,E0308
/// use chio_kernel::weights_binding::{evaluate_weights_binding, WeightsBindingRequest};
/// use chio_weights::{ModelCard, TrustedModelCardKeys};
/// use chrono::{DateTime, Utc};
///
/// fn bind_unsigned(card: &ModelCard, request: &WeightsBindingRequest<'_>,
///                  trusted: &TrustedModelCardKeys, now: DateTime<Utc>) {
///     let _ = evaluate_weights_binding(card, request, trusted, now);
/// }
/// ```
pub fn evaluate_weights_binding(
    card: &VerifiedModelCard,
    request: &WeightsBindingRequest<'_>,
    trusted: &TrustedModelCardKeys,
    now: DateTime<Utc>,
) -> Result<(), WeightsBindingError> {
    evaluate_weights_binding_with_loaded_hash(
        card,
        Ok::<_, Infallible>(request.loaded_weights_hash),
        request.requested_scopes,
        request.requested_tools,
        trusted,
        now,
    )
}

/// Check the provider's recomputed digest. If the provider cannot expose its
/// loaded bytes, refuse binding without substituting a caller-supplied hash.
pub fn evaluate_weights_binding_with_loaded_hash<H, E>(
    verified: &VerifiedModelCard,
    loaded_weights_hash: Result<H, E>,
    requested_scopes: &StringSet,
    requested_tools: &StringSet,
    trusted: &TrustedModelCardKeys,
    now: DateTime<Utc>,
) -> Result<(), WeightsBindingError>
where
    H: AsRef<str>,
    E: fmt::Display,
{
    trusted.require_signer(verified.signer())?;
    verified.require_live(now)?;
    let card = verified.card();
    let digest = loaded_weights_hash.map_err(|error| {
        WeightsError::SchemaRejected(format!("loaded weights unavailable: {error}"))
    })?;
    let found = digest.as_ref();
    if card.weights_hash != found {
        return Err(WeightsError::CardMismatch {
            expected: card.weights_hash.clone(),
            found: found.to_string(),
        });
    }

    for scope in requested_scopes.iter() {
        if !card.allowed_capability_set.contains(scope) {
            return Err(WeightsError::ScopeNotSubset {
                scope: scope.to_string(),
            });
        }
    }

    for tool in requested_tools.iter() {
        if card.banned_tools.contains(tool) {
            return Err(WeightsError::ToolBanned {
                tool: tool.to_string(),
            });
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chio_core_types::{
        canonical_json_bytes, receipt::lineage::SignedExportEnvelope, AuthorityRole, Keypair,
        RoleSigner,
    };
    use chio_weights::{verify_signed_model_card_at, ModelCard};
    use chrono::TimeZone;
    use std::sync::Arc;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    const WEIGHTS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000001";

    fn fixed_issued_at() -> DateTime<Utc> {
        match Utc.with_ymd_and_hms(2026, 4, 30, 12, 0, 0) {
            chrono::LocalResult::Single(t) => t,
            _ => panic!("fixed_issued_at fixture must construct"),
        }
    }

    fn good_card() -> TestResult<(VerifiedModelCard, TrustedModelCardKeys)> {
        let issued = fixed_issued_at();
        let body = ModelCard::new(
            WEIGHTS_HASH,
            StringSet::new(["tool:read", "tool:write"]),
            StringSet::new(["tool:exec"]),
            "public-internet",
            "https://example.com/issuer",
            issued,
            issued + chrono::Duration::days(30),
        )?;
        let publisher = Keypair::from_seed(&[41; 32]);
        let trusted = TrustedModelCardKeys::new([publisher.public_key()])?;
        let signer = RoleSigner::new(AuthorityRole::OperatorConfig, Arc::new(publisher));
        let envelope = SignedExportEnvelope::sign(body, &signer)?;
        let card =
            verify_signed_model_card_at(&canonical_json_bytes(&envelope)?, &trusted, issued)?;
        Ok((card, trusted))
    }

    #[test]
    fn binding_succeeds_when_all_gates_pass() -> TestResult {
        let (card, trusted) = good_card()?;
        let scopes = StringSet::new(["tool:read"]);
        let tools = StringSet::new(["tool:read"]);
        let req = WeightsBindingRequest {
            loaded_weights_hash: WEIGHTS_HASH,
            requested_scopes: &scopes,
            requested_tools: &tools,
        };
        evaluate_weights_binding(&card, &req, &trusted, fixed_issued_at())?;
        Ok(())
    }

    #[test]
    fn rejects_card_mismatch() -> TestResult {
        let (card, trusted) = good_card()?;
        let scopes = StringSet::new(["tool:read"]);
        let tools = StringSet::new(["tool:read"]);
        let req = WeightsBindingRequest {
            loaded_weights_hash: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            requested_scopes: &scopes,
            requested_tools: &tools,
        };
        let err = match evaluate_weights_binding(&card, &req, &trusted, fixed_issued_at()) {
            Err(e) => e,
            Ok(()) => panic!("must reject"),
        };
        assert_eq!(err.urn(), "urn:chio:error:weights:card-mismatch");
        assert!(matches!(err, WeightsError::CardMismatch { .. }));
        Ok(())
    }

    #[test]
    fn rejects_scope_not_subset() -> TestResult {
        let (card, trusted) = good_card()?;
        let scopes = StringSet::new(["tool:read", "tool:admin"]);
        let tools = StringSet::default();
        let req = WeightsBindingRequest {
            loaded_weights_hash: WEIGHTS_HASH,
            requested_scopes: &scopes,
            requested_tools: &tools,
        };
        let err = match evaluate_weights_binding(&card, &req, &trusted, fixed_issued_at()) {
            Err(e) => e,
            Ok(()) => panic!("must reject"),
        };
        assert_eq!(err.urn(), "urn:chio:error:weights:scope-not-subset");
        match err {
            WeightsError::ScopeNotSubset { scope } => {
                assert_eq!(scope, "tool:admin");
            }
            other => panic!("unexpected error: {other:?}"),
        }
        Ok(())
    }

    #[test]
    fn rejects_banned_tool() -> TestResult {
        let (card, trusted) = good_card()?;
        let scopes = StringSet::new(["tool:read"]);
        let tools = StringSet::new(["tool:read", "tool:exec"]);
        let req = WeightsBindingRequest {
            loaded_weights_hash: WEIGHTS_HASH,
            requested_scopes: &scopes,
            requested_tools: &tools,
        };
        let err = match evaluate_weights_binding(&card, &req, &trusted, fixed_issued_at()) {
            Err(e) => e,
            Ok(()) => panic!("must reject"),
        };
        assert_eq!(err.urn(), "urn:chio:error:weights:tool-banned");
        match err {
            WeightsError::ToolBanned { tool } => assert_eq!(tool, "tool:exec"),
            other => panic!("unexpected error: {other:?}"),
        }
        Ok(())
    }

    #[test]
    fn gate_order_is_card_mismatch_first() -> TestResult {
        // A live, trusted card reports a weights mismatch before a scope or tool refusal.
        let (card, trusted) = good_card()?;
        let scopes = StringSet::new(["tool:admin"]);
        let tools = StringSet::new(["tool:exec"]);
        let req = WeightsBindingRequest {
            loaded_weights_hash: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            requested_scopes: &scopes,
            requested_tools: &tools,
        };
        let err = match evaluate_weights_binding(&card, &req, &trusted, fixed_issued_at()) {
            Err(e) => e,
            Ok(()) => panic!("must reject"),
        };
        assert!(matches!(err, WeightsError::CardMismatch { .. }));
        Ok(())
    }

    #[test]
    fn empty_scopes_and_tools_pass_when_hash_matches() -> TestResult {
        let (card, trusted) = good_card()?;
        let scopes = StringSet::default();
        let tools = StringSet::default();
        let req = WeightsBindingRequest {
            loaded_weights_hash: WEIGHTS_HASH,
            requested_scopes: &scopes,
            requested_tools: &tools,
        };
        evaluate_weights_binding(&card, &req, &trusted, fixed_issued_at())?;
        Ok(())
    }
}
