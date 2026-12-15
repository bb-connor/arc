#[cfg(test)]
use chio_test_support::ctx::TestUnwrap;

use super::*;

pub(super) fn pkce_s256(verifier: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(hasher.finalize())
}

/// 32 bytes from the operating-system CSPRNG. A failed draw is an error;
/// nothing substitutes other bytes.
pub(super) fn random_32() -> Result<[u8; 32], chio_core::rng::RngError> {
    use chio_core::rng::Rng as _;
    let mut bytes = [0u8; 32];
    chio_kernel::rng::OsEntropyRng.fill_bytes(&mut bytes)?;
    Ok(bytes)
}

/// The OAuth error a handler returns when it cannot draw fresh entropy.
pub(super) fn entropy_unavailable(error: chio_core::rng::RngError) -> Response {
    crate::input::with_source(
        oauth_token_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            OAuthError::ServerError,
            "authorization entropy unavailable",
        ),
        error,
    )
}

pub(super) fn generate_authorization_code() -> Result<String, Response> {
    let entropy = random_32().map_err(entropy_unavailable)?;
    Ok(format!("code-{}", sha256_hex(&entropy)))
}

pub(super) fn sign_jwt(
    signer: &dyn chio_core::crypto::Signer,
    claims: &serde_json::Value,
) -> Result<String, Response> {
    let signing_failed = |error: chio_core::error::Error| {
        crate::input::with_source(
            oauth_token_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                OAuthError::ServerError,
                "token signing failed",
            ),
            error,
        )
    };
    let public_key = signer.public_key().map_err(signing_failed)?;
    let encode = |value: &Value| {
        canonical_json_bytes(value)
            .map(|bytes| URL_SAFE_NO_PAD.encode(bytes))
            .map_err(|error| {
                crate::input::with_source(
                    oauth_token_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        OAuthError::ServerError,
                        "token canonicalization failed",
                    ),
                    error,
                )
            })
    };
    let header = encode(&json!({
        "alg": JwsAlgorithm::MlDsa87.as_str(),
        "typ": "JWT",
        "kid": jwk_key_id(&public_key),
    }))?;
    let payload = encode(claims)?;
    let signing_input = format!("{header}.{payload}");
    let message = chio_core::crypto::SigningMessage::exempt(
        chio_core::crypto::ExemptFormat::JwsSigningInput,
        signing_input.as_bytes(),
    )
    .map_err(signing_failed)?;
    let outcome = signer.sign(message).map_err(signing_failed)?;
    if outcome.public_key != public_key {
        return Err(signing_failed(chio_core::error::Error::SignerKeyMismatch));
    }
    let signature = outcome.signature;
    let signature = URL_SAFE_NO_PAD.encode(signature.as_bytes());
    Ok(format!("{signing_input}.{signature}"))
}

pub(super) fn jwk_key_id(public_key: &PublicKey) -> String {
    let hex = public_key.id().to_hex();
    format!("chio-{}", hex.get(..16).unwrap_or(hex.as_str()))
}

pub(super) fn redirect_oauth_error(
    redirect_uri: &str,
    error: OAuthError,
    description: &str,
    state: Option<&str>,
    issuer: &str,
) -> Response {
    let mut redirect = match Url::parse(redirect_uri) {
        Ok(url) => url,
        Err(_) => return oauth_token_error(StatusCode::BAD_REQUEST, error, description),
    };
    {
        let mut pairs = redirect.query_pairs_mut();
        pairs.append_pair("error", error.wire_name());
        pairs.append_pair("error_description", error.code());
        if let Some(state) = state {
            pairs.append_pair("state", state);
        }
        pairs.append_pair("iss", issuer);
    }
    crate::input::with_source(
        Redirect::to(redirect.as_str()).into_response(),
        OAuthRejection::new(error, description),
    )
}

pub(super) fn oauth_token_error(
    status: StatusCode,
    error: OAuthError,
    description: &str,
) -> Response {
    let mut response = (
        status,
        Json(json!({
            "error": error.wire_name(),
            "error_description": error.code(),
        })),
    )
        .into_response();
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    crate::input::with_source(response, OAuthRejection::new(error, description))
}

pub(super) fn html_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

#[cfg(test)]
pub(super) fn unix_now() -> u64 {
    RemoteClock::default().seconds().test_unwrap("test clock")
}
#[cfg(test)]
pub(super) fn session_now_millis() -> u64 {
    RemoteClock::default().millis().test_unwrap("test clock")
}

pub(super) fn terminal_session_response(state: RemoteSessionState) -> Response {
    match state {
        RemoteSessionState::Initializing => {
            plain_http_error(StatusCode::CONFLICT, "MCP session is still initializing")
        }
        RemoteSessionState::Ready => plain_http_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "active session was resolved as terminal",
        ),
        RemoteSessionState::Draining => plain_http_error(
            StatusCode::CONFLICT,
            "MCP session is draining and must not be resumed",
        ),
        RemoteSessionState::Deleted => plain_http_error(
            StatusCode::GONE,
            "MCP session was deleted and must be re-initialized",
        ),
        RemoteSessionState::Expired => plain_http_error(
            StatusCode::GONE,
            "MCP session expired and must be re-initialized",
        ),
        RemoteSessionState::Closed => plain_http_error(
            StatusCode::GONE,
            "MCP session was shut down and must be re-initialized",
        ),
    }
}

pub(super) fn plain_http_error(status: StatusCode, message: &str) -> Response {
    (status, message.to_string()).into_response()
}

pub(super) fn jsonrpc_http_error(status: StatusCode, code: i64, message: &str) -> Response {
    let mut response = (
        status,
        Json(json!({
            "jsonrpc": "2.0",
            "error": {
                "code": code,
                "message": message,
            }
        })),
    )
        .into_response();
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorization_code_has_stable_shape() {
        let (Ok(first), Ok(second)) =
            (generate_authorization_code(), generate_authorization_code())
        else {
            panic!("authorization code entropy unavailable");
        };
        for code in [&first, &second] {
            let Some(digest) = code.strip_prefix("code-") else {
                panic!("{code} lacks the code- prefix");
            };
            assert_eq!(digest.len(), 64);
            assert!(digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)));
        }
        assert_ne!(first, second);
    }
}
