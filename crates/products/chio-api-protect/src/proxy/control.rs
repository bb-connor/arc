//! Sidecar credential gates. Peer location is not authority.
//!
//! Two credential classes exist. The control token belongs to the operator and
//! the trusted tool server; the evaluate credential may be held by SDK
//! middleware. Every sidecar route accepts exactly one class, and a route whose
//! credential is not configured refuses every request.

use super::*;
use subtle::ConstantTimeEq;

const MAX_CONTROL_TOKEN_BYTES: usize = 512;
const MAX_CONTROL_HEADER_SCAN_BYTES: usize = 64 * 1024;

/// Borrowed configuration, validated before it can drive credential comparison.
/// No Debug implementation: the inner bytes are a live credential.
struct ControlCredential<'a>(&'a str);

/// A configured value outside the bearer-token alphabet or size bound.
struct MalformedCredential;

/// Startup refusal for sidecar credential configuration. Messages never carry
/// a configured value.
#[derive(Debug, thiserror::Error)]
pub(crate) enum InvalidSidecarCredentials {
    #[error("sidecar control token must be a bearer token of at most 512 bytes")]
    Control,
    #[error("sidecar evaluate token must be a bearer token of at most 512 bytes")]
    Evaluate,
    #[error("sidecar control token and sidecar evaluate token must be different values")]
    Equal,
}

impl<'a> ControlCredential<'a> {
    fn from_config(configured: Option<&'a str>) -> Result<Option<Self>, MalformedCredential> {
        let Some(token) = configured.map(str::trim).filter(|token| !token.is_empty()) else {
            return Ok(None);
        };
        // RFC 6750 section 2.1 b64token: nonempty alphabet, optional trailing '='.
        // The size limit is a local work bound, not a claim about token entropy.
        let unpadded = token.trim_end_matches('=');
        if token.len() > MAX_CONTROL_TOKEN_BYTES
            || unpadded.is_empty()
            || !unpadded.bytes().all(|byte| {
                byte.is_ascii_alphanumeric()
                    || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
            })
        {
            return Err(MalformedCredential);
        }
        Ok(Some(Self(token)))
    }
}

/// Validates both credentials and refuses equal values.
pub(crate) fn validate_sidecar_credentials(
    control: Option<&str>,
    evaluate: Option<&str>,
) -> Result<(), InvalidSidecarCredentials> {
    let control =
        ControlCredential::from_config(control).map_err(|_| InvalidSidecarCredentials::Control)?;
    let evaluate = ControlCredential::from_config(evaluate)
        .map_err(|_| InvalidSidecarCredentials::Evaluate)?;
    if let (Some(control), Some(evaluate)) = (control, evaluate) {
        // A shared value would let either holder pass both gates.
        if bool::from(control.0.as_bytes().ct_eq(evaluate.0.as_bytes())) {
            return Err(InvalidSidecarCredentials::Equal);
        }
    }
    Ok(())
}

#[derive(Debug)]
pub(crate) enum ProxyControlCredentialError {
    InvalidConfiguration,
    HeaderBudgetExceeded,
    ReservedCredential,
}

impl IntoResponse for ProxyControlCredentialError {
    fn into_response(self) -> Response {
        let (status, code, message) = match self {
            Self::InvalidConfiguration => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "chio_control_configuration_invalid",
                "sidecar control credential configuration is invalid",
            ),
            Self::HeaderBudgetExceeded => (
                StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                "chio_proxy_headers_too_large",
                "proxy header fields exceed the control credential scan budget",
            ),
            Self::ReservedCredential => (
                StatusCode::FORBIDDEN,
                "chio_control_credential_wrong_route",
                "sidecar control credentials cannot be sent to upstream proxy routes",
            ),
        };
        (
            status,
            axum::Json(serde_json::json!({ "error": code, "message": message })),
        )
            .into_response()
    }
}

/// Reject the bytes of either sidecar credential before caller projection, body
/// reads, admission or egress. Scan original values, not a lossy single-value or
/// UTF-8 map.
pub(crate) fn check_proxy_reserved_credentials(
    headers: &axum::http::HeaderMap,
    control: Option<&str>,
    evaluate: Option<&str>,
) -> Result<(), ProxyControlCredentialError> {
    let control = ControlCredential::from_config(control)
        .map_err(|_| ProxyControlCredentialError::InvalidConfiguration)?;
    let evaluate = ControlCredential::from_config(evaluate)
        .map_err(|_| ProxyControlCredentialError::InvalidConfiguration)?;
    if control.is_none() && evaluate.is_none() {
        return Ok(());
    }
    // Check the complete budget before comparing secret bytes. Duplicate field
    // names count once per value, so both iteration count and comparison work
    // are bounded. There is no request-sized allocation in this check.
    let mut header_bytes = 0_usize;
    for (name, value) in headers {
        header_bytes = header_bytes
            .saturating_add(name.as_str().len())
            .saturating_add(value.len());
        if header_bytes > MAX_CONTROL_HEADER_SCAN_BYTES {
            return Err(ProxyControlCredentialError::HeaderBudgetExceeded);
        }
    }
    let mut contained = subtle::Choice::from(0);
    for credential in [control, evaluate].into_iter().flatten() {
        let secret = credential.0.as_bytes();
        for value in headers.values() {
            for candidate in value.as_bytes().windows(secret.len()) {
                // Constant-time complete comparisons, without a prefix-dependent
                // search or early return at the first match. Work depends on
                // public field lengths and configured token lengths, not
                // matching prefixes.
                contained |= candidate.ct_eq(secret);
            }
        }
    }
    if bool::from(contained) {
        Err(ProxyControlCredentialError::ReservedCredential)
    } else {
        Ok(())
    }
}

pub(crate) async fn require_sidecar_control_middleware(
    State(state): State<Arc<ProxyState>>,
    request: Request<Body>,
    next: Next,
) -> Response {
    if let Err(response) =
        require_sidecar_control_request(&request, state.sidecar_control_token.as_deref())
    {
        return response;
    }
    next.run(request).await
}

/// Require a configured credential even for local callers. Untrusted agents may
/// share the listener's loopback interface or network namespace.
#[allow(clippy::result_large_err)]
pub(crate) fn require_sidecar_control_request(
    request: &Request<Body>,
    expected_bearer_token: Option<&str>,
) -> Result<(), Response> {
    let authorized = expected_bearer_token
        .is_some_and(|token| sidecar_control_bearer_token_matches(request, token));
    if authorized {
        Ok(())
    } else {
        // Never log presented credentials or disclose the configured value.
        warn!("rejecting sidecar control request without valid control credentials");
        Err(sidecar_control_forbidden_response())
    }
}

pub(crate) async fn require_sidecar_evaluate_middleware(
    State(state): State<Arc<ProxyState>>,
    request: Request<Body>,
    next: Next,
) -> Response {
    if let Err(response) =
        require_sidecar_evaluate_request(&request, state.sidecar_evaluate_token.as_deref())
    {
        return response;
    }
    next.run(request).await
}

/// Require the configured evaluate credential, even for local callers. The
/// control token never matches here because startup refuses equal values.
#[allow(clippy::result_large_err)]
pub(crate) fn require_sidecar_evaluate_request(
    request: &Request<Body>,
    expected_bearer_token: Option<&str>,
) -> Result<(), Response> {
    let authorized = expected_bearer_token
        .is_some_and(|token| sidecar_control_bearer_token_matches(request, token));
    if authorized {
        Ok(())
    } else {
        // Never log presented credentials or disclose the configured value.
        warn!("rejecting sidecar evaluate request without valid evaluate credentials");
        Err(sidecar_evaluate_forbidden_response())
    }
}

pub(crate) fn sidecar_control_bearer_token_matches(
    request: &Request<Body>,
    expected_bearer_token: &str,
) -> bool {
    let Ok(Some(expected)) = ControlCredential::from_config(Some(expected_bearer_token)) else {
        return false;
    };
    let mut authorization = request.headers().get_all(AUTHORIZATION).iter();
    let Some(header) = authorization.next() else {
        return false;
    };
    // Different HTTP components can select different values. Do not choose an
    // authority from an ambiguous header set, even if both values are identical.
    if authorization.next().is_some() {
        return false;
    }
    header
        .to_str()
        .ok()
        .and_then(|value| {
            let (scheme, token) = value.split_once(' ')?;
            scheme.eq_ignore_ascii_case("bearer").then_some(token)
        })
        // Compare the complete credential, never prefixes or trimmed input.
        .is_some_and(|token| token.as_bytes().ct_eq(expected.0.as_bytes()).into())
}

fn sidecar_control_forbidden_response() -> Response {
    (
        StatusCode::FORBIDDEN,
        axum::Json(serde_json::json!({
            "error": "chio_control_forbidden",
            "message": "sidecar control endpoints require a configured control token and valid bearer credentials",
        })),
    )
        .into_response()
}

fn sidecar_evaluate_forbidden_response() -> Response {
    (
        StatusCode::FORBIDDEN,
        axum::Json(serde_json::json!({
            "error": "chio_sidecar_evaluate_forbidden",
            "message": "evaluate credential required",
        })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONTROL: &str = "control-credential-value";
    const EVALUATE: &str = "evaluate-credential-value";

    #[test]
    fn credentials_with_equal_values_are_refused() {
        assert!(matches!(
            validate_sidecar_credentials(Some(CONTROL), Some(CONTROL)),
            Err(InvalidSidecarCredentials::Equal),
        ));
        assert!(validate_sidecar_credentials(Some(CONTROL), Some(EVALUATE)).is_ok());
    }

    #[test]
    fn credentials_equal_after_trimming_are_refused() {
        assert!(matches!(
            validate_sidecar_credentials(Some("  shared-value"), Some("shared-value\t")),
            Err(InvalidSidecarCredentials::Equal),
        ));
    }

    #[test]
    fn malformed_evaluate_token_is_refused() {
        for token in ["has space", "bad\"quote", "=", &"e".repeat(513)] {
            assert!(
                matches!(
                    validate_sidecar_credentials(Some(CONTROL), Some(token)),
                    Err(InvalidSidecarCredentials::Evaluate),
                ),
                "evaluate token of {} bytes must be refused",
                token.len(),
            );
        }
        assert!(matches!(
            validate_sidecar_credentials(Some("bad control"), Some(EVALUATE)),
            Err(InvalidSidecarCredentials::Control),
        ));
    }

    #[test]
    fn only_one_credential_configured_is_valid() {
        assert!(validate_sidecar_credentials(Some(CONTROL), None).is_ok());
        assert!(validate_sidecar_credentials(None, Some(EVALUATE)).is_ok());
        assert!(validate_sidecar_credentials(Some(CONTROL), Some("   ")).is_ok());
        assert!(validate_sidecar_credentials(None, None).is_ok());
    }

    #[test]
    fn invalid_credentials_error_text_contains_no_token() {
        let cases = [
            validate_sidecar_credentials(Some(CONTROL), Some(CONTROL)),
            validate_sidecar_credentials(Some("bad control"), Some(EVALUATE)),
            validate_sidecar_credentials(Some(CONTROL), Some("bad evaluate")),
        ];
        for result in cases {
            let Err(error) = result else {
                panic!("configuration must be refused");
            };
            let text = format!("{error} {error:?}");
            for secret in [CONTROL, EVALUATE, "bad control", "bad evaluate"] {
                assert!(!text.contains(secret), "error text leaked a token: {text}");
            }
        }
    }
}
