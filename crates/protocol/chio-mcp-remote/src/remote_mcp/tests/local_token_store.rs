//! Local access tokens are opaque 32-byte handles held in process memory,
//! resolved by lookup and checked against the grant's sender constraint on
//! every lookup.

use super::clock_custody::{reading, TestClock};
use super::*;

const THUMBPRINT: &str = "cert-thumbprint";

fn claims_object(value: Value) -> serde_json::Map<String, Value> {
    match value {
        Value::Object(claims) => claims,
        other => panic!("claims must be an object: {other}"),
    }
}

fn test_claims() -> serde_json::Map<String, Value> {
    claims_object(json!({
        "iss": "https://auth.example",
        "sub": "operator",
        "aud": "https://edge.example/mcp",
        "scope": "mcp:invoke",
        "client_id": "client-abc",
        "resource": "https://edge.example/mcp",
        "iat": 1_000,
        "exp": 1_600,
        "jti": "jti-1",
    }))
}

fn mtls_constraint(thumbprint: &str) -> ChioSenderConstraintClaims {
    serde_json::from_value(json!({ "x5t#S256": thumbprint })).expect("mTLS constraint")
}

fn grant(sender_constraint: Option<ChioSenderConstraintClaims>) -> AccessTokenGrant {
    AccessTokenGrant {
        lifetime_ms: 600_000,
        expires_at: u64::MAX,
        claims: test_claims(),
        sender_constraint,
    }
}

fn no_sender(headers: &HeaderMap) -> SenderRequest<'_> {
    SenderRequest::from(headers)
}

fn code_request(thumbprint: Option<&str>) -> AuthorizationRequest {
    let mut request = test_authorization_request();
    request.code_challenge = Some(pkce_s256("verifier"));
    request.chio_sender_mtls_thumbprint_sha256 = thumbprint.map(str::to_owned);
    request
}

fn code_form(code: &str) -> TokenRequestForm {
    serde_json::from_value(json!({
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": "https://client.example/callback",
        "client_id": "client-abc",
        "code_verifier": "verifier",
    }))
    .expect("token form")
}

fn exchange_form(subject_token: &str) -> TokenRequestForm {
    serde_json::from_value(json!({
        "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
        "subject_token": subject_token,
        "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
    }))
    .expect("token exchange form")
}

/// Runs the code flow on `server` for `sender` and returns the access token.
fn issued_token(
    server: &LocalAuthorizationServer,
    thumbprint: Option<&str>,
    sender: SenderRequest<'_>,
) -> String {
    let request = code_request(thumbprint);
    let form = test_authorization_approval_form(server, &request, "approve");
    let code =
        authorization_code_from_redirect(server.approve_authorization(form).expect("approval"));
    let response = server
        .exchange_authorization_code(sender, code_form(&code))
        .expect("token response");
    response["access_token"]
        .as_str()
        .expect("access token")
        .to_owned()
}

fn oauth_cause(response: &Response) -> (OAuthError, String) {
    let cause = response
        .extensions()
        .get::<Arc<OAuthRejection>>()
        .expect("local OAuth cause");
    (cause.kind, cause.local_detail().to_string())
}

#[test]
fn handle_is_43_base64url_characters_and_not_a_jwt() {
    let server = test_local_authorization_server();
    let headers = HeaderMap::new();
    let token = issued_token(&server, None, no_sender(&headers));
    assert_eq!(token.len(), 43);
    assert!(!token.contains('.'));
    let bytes = URL_SAFE_NO_PAD.decode(&token).expect("base64url handle");
    assert_eq!(bytes.len(), 32);
}

#[test]
fn two_tokens_for_the_same_grant_inputs_differ() {
    let store = LocalTokenStore::default();
    let clock = RemoteClock::default();
    let first = store.issue(&clock, grant(None)).expect("first issue");
    let second = store.issue(&clock, grant(None)).expect("second issue");
    assert_ne!(first, second);
    assert_eq!(store.len(), 2);
}

#[test]
fn lookup_returns_the_stored_claims() {
    let store = LocalTokenStore::default();
    let clock = RemoteClock::default();
    let token = store.issue(&clock, grant(None)).expect("issue");
    let headers = HeaderMap::new();
    let stored = store
        .lookup(&clock, &token, no_sender(&headers))
        .expect("live token");
    let given = test_claims();
    for name in [
        "iss",
        "sub",
        "aud",
        "scope",
        "client_id",
        "resource",
        "iat",
        "exp",
        "jti",
    ] {
        assert_eq!(stored.claims.get(name), given.get(name), "{name}");
    }
    assert_eq!(stored.claims, given);
    assert_eq!(stored.sender_constraint, None);
}

#[test]
fn unknown_handle_is_refused() {
    let store = LocalTokenStore::default();
    let clock = RemoteClock::default();
    store.issue(&clock, grant(None)).expect("issue");
    let other = URL_SAFE_NO_PAD.encode(chio_core::sha256(b"never issued").as_bytes());
    let headers = HeaderMap::new();
    let error = store
        .lookup(&clock, &other, no_sender(&headers))
        .unwrap_err();
    assert!(matches!(error, TokenLookupError::Unknown), "{error:?}");
}

#[test]
fn a_jwt_is_refused_as_malformed() {
    let store = LocalTokenStore::default();
    let clock = RemoteClock::default();
    let token = store.issue(&clock, grant(None)).expect("issue");
    let headers = HeaderMap::new();
    let jwt = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJvcGVyYXRvciJ9.c2lnbmF0dXJl";
    for presented in [jwt.to_owned(), token[..42].to_owned(), format!("{token}A")] {
        let error = store
            .lookup(&clock, &presented, no_sender(&headers))
            .unwrap_err();
        assert!(
            matches!(error, TokenLookupError::Malformed),
            "{presented}: {error:?}"
        );
    }
}

#[test]
fn expired_handle_is_refused_and_removed() {
    let source = Arc::new(TestClock(StdMutex::new(reading(1_000_000, 0))));
    let clock = RemoteClock::new(source.clone());
    let store = LocalTokenStore::default();
    let token = store
        .issue(
            &clock,
            AccessTokenGrant {
                lifetime_ms: 600_000,
                expires_at: 1_600,
                claims: test_claims(),
                sender_constraint: None,
            },
        )
        .expect("issue");
    *source.0.lock().unwrap() = reading(1_000_000, 600 * 1_000_000_000);
    let headers = HeaderMap::new();
    let error = store
        .lookup(&clock, &token, no_sender(&headers))
        .unwrap_err();
    assert!(matches!(error, TokenLookupError::Expired), "{error:?}");
    assert_eq!(store.len(), 0);
}

#[test]
fn sender_bound_handle_is_checked_on_every_lookup() {
    let store = LocalTokenStore::default();
    let clock = RemoteClock::default();
    let token = store
        .issue(&clock, grant(Some(mtls_constraint(THUMBPRINT))))
        .expect("issue");
    let headers = HeaderMap::new();
    let bound = TransportIdentity::for_tests(Some(THUMBPRINT), None);
    for _ in 0..2 {
        let stored = store
            .lookup(
                &clock,
                &token,
                SenderRequest::from_extension(&headers, Some(&bound)),
            )
            .expect("bound sender resolves");
        assert_eq!(stored.sender_constraint, Some(mtls_constraint(THUMBPRINT)));
    }
    let other = TransportIdentity::for_tests(Some("other-thumbprint"), None);
    for sender in [
        SenderRequest::from(&headers),
        SenderRequest::from_extension(&headers, Some(&other)),
    ] {
        for _ in 0..2 {
            let error = store.lookup(&clock, &token, sender).unwrap_err();
            assert!(
                matches!(
                    error,
                    TokenLookupError::Sender(SenderConstraintError::MtlsBinding)
                ),
                "{error:?}"
            );
        }
    }
    assert_eq!(store.len(), 1);
}

#[test]
fn presented_dpop_header_refuses_lookup() {
    let store = LocalTokenStore::default();
    let clock = RemoteClock::default();
    let unbound = store.issue(&clock, grant(None)).expect("issue unbound");
    let bound = store
        .issue(&clock, grant(Some(mtls_constraint(THUMBPRINT))))
        .expect("issue bound");
    let mut headers = HeaderMap::new();
    headers.insert(DPOP_HEADER, HeaderValue::from_static("proof"));
    let transport = TransportIdentity::for_tests(Some(THUMBPRINT), None);
    for token in [&unbound, &bound] {
        let error = store
            .lookup(
                &clock,
                token,
                SenderRequest::from_extension(&headers, Some(&transport)),
            )
            .unwrap_err();
        assert!(
            matches!(
                error,
                TokenLookupError::Sender(SenderConstraintError::DpopUnavailable)
            ),
            "{error:?}"
        );
    }
}

#[test]
fn capacity_is_bounded() {
    let store = LocalTokenStore::default();
    let clock = RemoteClock::default();
    let reading = clock.read().expect("clock reading");
    let deadline = AuthorityDeadline::for_timeout_ms(reading, 600_000).expect("deadline");
    for index in 0..MAX_LIVE_ACCESS_TOKENS {
        store.insert_for_tests(
            *chio_core::sha256(&index.to_be_bytes()).as_bytes(),
            StoredAccessToken {
                deadline,
                expires_at: u64::MAX,
                claims: serde_json::Map::new(),
                sender_constraint: None,
            },
        );
    }
    let refused = store.issue(&clock, grant(None)).unwrap_err();
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        oauth_cause(&refused),
        (
            OAuthError::TemporarilyUnavailable,
            "access token capacity exhausted".to_string()
        )
    );
    assert_eq!(store.len(), MAX_LIVE_ACCESS_TOKENS);
}

#[test]
fn token_exchange_resolves_the_subject_handle_and_issues_a_new_one() {
    let server = test_local_authorization_server();
    let headers = HeaderMap::new();
    let transport = TransportIdentity::for_tests(Some(THUMBPRINT), None);
    let sender = SenderRequest::from_extension(&headers, Some(&transport));
    let subject = issued_token(&server, Some(THUMBPRINT), sender);
    let response = server
        .exchange_subject_token(sender, exchange_form(&subject))
        .expect("token exchange");
    let exchanged = response["access_token"].as_str().expect("access token");
    assert_ne!(exchanged, subject);
    let subject = server
        .tokens
        .lookup(&server.clock, &subject, sender)
        .expect("subject handle");
    let exchanged = server
        .tokens
        .lookup(&server.clock, exchanged, sender)
        .expect("exchanged handle");
    for name in ["sub", "client_id", "cnf"] {
        assert_eq!(
            exchanged.claims.get(name),
            subject.claims.get(name),
            "{name}"
        );
    }
    assert_eq!(subject.claims["cnf"], json!({ "x5t#S256": THUMBPRINT }));
    assert_eq!(exchanged.sender_constraint, subject.sender_constraint);
    assert_eq!(server.tokens.len(), 2);
}

#[test]
fn token_exchange_refuses_a_handle_from_another_server() {
    let issuing = test_local_authorization_server();
    let other = test_local_authorization_server();
    let headers = HeaderMap::new();
    let subject = issued_token(&issuing, None, no_sender(&headers));
    let refused = other
        .exchange_subject_token(no_sender(&headers), exchange_form(&subject))
        .expect_err("a foreign handle must be refused");
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        oauth_cause(&refused),
        (
            OAuthError::InvalidGrant,
            "subject token is not a live local access token".to_string()
        )
    );
    assert_eq!(other.tokens.len(), 0);
}

#[test]
fn token_exchange_refuses_the_wrong_sender() {
    let server = test_local_authorization_server();
    let headers = HeaderMap::new();
    let transport = TransportIdentity::for_tests(Some(THUMBPRINT), None);
    let subject = issued_token(
        &server,
        Some(THUMBPRINT),
        SenderRequest::from_extension(&headers, Some(&transport)),
    );
    let refused = server
        .exchange_subject_token(no_sender(&headers), exchange_form(&subject))
        .expect_err("the wrong sender must be refused");
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    assert_eq!(oauth_cause(&refused).0, OAuthError::InvalidGrant);
    let cause = refused
        .extensions()
        .get::<Arc<SenderConstraintError>>()
        .expect("sender constraint cause");
    assert!(matches!(cause.as_ref(), SenderConstraintError::MtlsBinding));
    assert_eq!(server.tokens.len(), 1);
}
