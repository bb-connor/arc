#![allow(clippy::expect_used, clippy::unwrap_used)]

use super::support;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chio_core::crypto::Keypair;
use reqwest::header::LOCATION;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use url::Url;

use support::{
    base_remote_config, create_private_test_directory, local_oauth_test_client,
    reserve_listen_addr, sign_jwt, start_http_server, start_jwt_http_server,
    start_local_oauth_http_server, unique_test_dir, unix_now, TestServer,
};

fn initialize_request(id: i64) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": {
                "name": "integration-test",
                "version": "0.1.0"
            }
        }
    })
}

fn pkce_challenge(verifier: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(hasher.finalize())
}

fn consent_page(
    server: &TestServer,
    redirect_uri: &str,
    resource: &str,
    challenge: &str,
) -> String {
    let page = server
        .client
        .get(format!("{}/oauth/authorize", server.base_url))
        .query(&[
            ("response_type", "code"),
            ("client_id", "https://client.example/app"),
            ("redirect_uri", redirect_uri),
            ("state", "state-123"),
            ("resource", resource),
            ("scope", "mcp:invoke"),
            ("code_challenge", challenge),
            ("code_challenge_method", "S256"),
        ])
        .send()
        .expect("send authorize request")
        .error_for_status()
        .expect("authorize page ok")
        .text()
        .expect("authorize page text");
    assert!(page.contains("Approve"));
    page
}

/// The hidden fields a browser submits from the rendered consent form.
fn hidden_inputs(page: &str) -> Vec<(String, String)> {
    let unescape = |value: &str| {
        value
            .replace("&quot;", "\"")
            .replace("&#39;", "'")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&amp;", "&")
    };
    page.split("<input type=\"hidden\" ")
        .skip(1)
        .map(|input| {
            let name = input
                .strip_prefix("name=\"")
                .and_then(|rest| rest.split_once('"'))
                .expect("hidden input name")
                .0;
            let value = input
                .split_once("value=\"")
                .and_then(|(_, rest)| rest.split_once('"'))
                .expect("hidden input value")
                .0;
            (name.to_string(), unescape(value))
        })
        .collect()
}

fn submit_consent(
    server: &TestServer,
    fields: &[(String, String)],
    decision: &str,
) -> reqwest::blocking::Response {
    let mut form = fields.to_vec();
    form.push(("decision".to_string(), decision.to_string()));
    server
        .client
        .post(format!("{}/oauth/authorize", server.base_url))
        .form(&form)
        .send()
        .expect("submit consent")
}

fn redirect_query(response: &reqwest::blocking::Response) -> Vec<(String, String)> {
    let location = response
        .headers()
        .get(LOCATION)
        .expect("consent redirect")
        .to_str()
        .expect("location string");
    Url::parse(location)
        .expect("parse redirect URL")
        .query_pairs()
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect()
}

fn authorize_code(
    server: &TestServer,
    redirect_uri: &str,
    resource: &str,
    code_verifier: &str,
) -> String {
    let page = consent_page(
        server,
        redirect_uri,
        resource,
        &pkce_challenge(code_verifier),
    );
    let approval = submit_consent(server, &hidden_inputs(&page), "approve");
    assert!(approval.status().is_redirection());
    redirect_query(&approval)
        .into_iter()
        .find(|(name, _)| name == "code")
        .map(|(_, value)| value)
        .expect("authorization code")
}

fn exchange_code(
    server: &TestServer,
    code: &str,
    redirect_uri: &str,
    code_verifier: &str,
    resource: &str,
) -> reqwest::blocking::Response {
    server
        .client
        .post(format!("{}/oauth/token", server.base_url))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("client_id", "https://client.example/app"),
            ("code_verifier", code_verifier),
            ("resource", resource),
        ])
        .send()
        .expect("exchange authorization code")
}

/// A local access token is an opaque handle: 32 bytes as 43 characters of
/// base64url, never a JWT.
fn assert_opaque_handle(token: &str) {
    assert_eq!(token.len(), 43, "{token}");
    assert!(!token.contains('.'), "{token}");
    assert_eq!(
        URL_SAFE_NO_PAD
            .decode(token)
            .expect("base64url handle")
            .len(),
        32
    );
}

/// Runs the local code flow against `server` and returns the access token.
fn local_access_token(server: &TestServer) -> String {
    let metadata: Value = server
        .get_protected_resource_metadata()
        .json()
        .expect("protected resource metadata");
    let resource = metadata["resource"].as_str().expect("resource").to_string();
    let redirect_uri = "http://localhost:7777/callback";
    let code = authorize_code(server, redirect_uri, &resource, "chio-auth-verifier");
    let token_response: Value =
        exchange_code(server, &code, redirect_uri, "chio-auth-verifier", &resource)
            .json()
            .expect("token response");
    token_response["access_token"]
        .as_str()
        .expect("access token")
        .to_string()
}

#[test]
fn hosted_mcp_accepts_static_bearer_and_rejects_invalid_token() {
    let server = start_http_server("test-token");

    let session = server.initialize_session();
    assert!(!session.id.is_empty());

    assert_ne!(server.token, server.admin_token);
    assert_eq!(
        server.get_admin_session_trust(&session.id).status(),
        reqwest::StatusCode::OK,
    );
    assert_eq!(
        server
            .get_admin_session_trust_with_token(&server.token, &session.id)
            .status(),
        reqwest::StatusCode::UNAUTHORIZED,
    );
    let admin_as_session = server.post_raw(
        Some(&server.admin_token),
        None,
        "application/json, text/event-stream",
        "application/json",
        &initialize_request(8),
    );
    assert_eq!(admin_as_session.status(), reqwest::StatusCode::UNAUTHORIZED);

    let invalid = server.post_raw(
        Some("wrong-token"),
        None,
        "application/json, text/event-stream",
        "application/json",
        &initialize_request(9),
    );
    assert_eq!(invalid.status(), reqwest::StatusCode::UNAUTHORIZED);
    assert_eq!(
        invalid
            .headers()
            .get("WWW-Authenticate")
            .expect("www-authenticate header")
            .to_str()
            .expect("challenge string"),
        "Bearer"
    );
}

#[test]
fn hosted_mcp_accepts_jwt_and_rejects_wrong_audience() {
    let issuer = "https://issuer.example";
    let audience = "chio-mcp";
    let admin_token = "admin-secret";
    let signing_key = Keypair::generate();
    let server = start_jwt_http_server(
        &signing_key.public_key().to_hex(),
        issuer,
        audience,
        admin_token,
    );

    let valid_token = sign_jwt(
        &signing_key,
        &json!({
            "iss": issuer,
            "sub": "user-123",
            "aud": audience,
            "scope": "mcp:invoke tools.read",
            "client_id": "client-abc",
            "exp": unix_now() + 300,
        }),
    );
    let session = server.initialize_session_with_token(&valid_token);
    let trust: Value = server
        .get_admin_session_trust(&session.id)
        .json()
        .expect("session trust json");
    assert_eq!(
        trust["authContext"]["method"]["principal"].as_str(),
        Some("oidc:https://issuer.example#sub:user-123")
    );

    let wrong_audience_token = sign_jwt(
        &signing_key,
        &json!({
            "iss": issuer,
            "sub": "user-123",
            "aud": "wrong-audience",
            "scope": "mcp:invoke tools.read",
            "client_id": "client-abc",
            "exp": unix_now() + 300,
        }),
    );
    let response = server.post_raw(
        Some(&wrong_audience_token),
        None,
        "application/json, text/event-stream",
        "application/json",
        &initialize_request(10),
    );
    assert_eq!(response.status(), reqwest::StatusCode::UNAUTHORIZED);
    assert!(response
        .headers()
        .get("WWW-Authenticate")
        .expect("www-authenticate header")
        .to_str()
        .expect("challenge string")
        .contains("Bearer"));
}

#[test]
fn hosted_mcp_accepts_local_oauth_pkce_and_rejects_invalid_verifier() {
    let server = start_local_oauth_http_server("admin-token");
    let metadata: Value = server
        .get_protected_resource_metadata()
        .json()
        .expect("protected resource metadata");
    let resource = metadata["resource"].as_str().expect("resource").to_string();
    let redirect_uri = "http://localhost:7777/callback";

    let invalid_code = authorize_code(&server, redirect_uri, &resource, "chio-auth-verifier");
    let invalid_exchange = exchange_code(
        &server,
        &invalid_code,
        redirect_uri,
        "wrong-verifier",
        &resource,
    );
    assert_eq!(invalid_exchange.status(), reqwest::StatusCode::BAD_REQUEST);
    let invalid_exchange: Value = invalid_exchange.json().expect("invalid exchange json");
    assert_eq!(invalid_exchange["error"].as_str(), Some("invalid_grant"));
    assert_eq!(
        invalid_exchange["error_description"].as_str(),
        Some("urn:chio:error:policy:decision-denied")
    );

    let code = authorize_code(&server, redirect_uri, &resource, "chio-auth-verifier");
    let token_response = exchange_code(
        &server,
        &code,
        redirect_uri,
        "chio-auth-verifier",
        &resource,
    );
    assert_eq!(token_response.status(), reqwest::StatusCode::OK);
    let token_response: Value = token_response.json().expect("token response json");
    let access_token = token_response["access_token"]
        .as_str()
        .expect("access token")
        .to_string();

    assert_opaque_handle(&access_token);
    assert_eq!(token_response["token_type"].as_str(), Some("Bearer"));
    assert_eq!(token_response["scope"].as_str(), Some("mcp:invoke"));

    let session = server.initialize_session_with_token(&access_token);
    assert!(!session.id.is_empty());
    let trust: Value = server
        .get_admin_session_trust(&session.id)
        .json()
        .expect("session trust json");
    let method = &trust["authContext"]["method"];
    assert_eq!(method["audience"].as_str(), Some(resource.as_str()));
    assert_eq!(method["subject"].as_str(), Some("operator"));
    assert_eq!(
        method["issuer"].as_str(),
        Some(format!("{}/oauth", server.base_url).as_str())
    );
}

#[test]
fn local_authorization_server_rejects_approval_without_consent_nonce() {
    let server = start_local_oauth_http_server("admin-token");
    let metadata: Value = server
        .get_protected_resource_metadata()
        .json()
        .expect("protected resource metadata");
    let resource = metadata["resource"].as_str().expect("resource").to_string();
    let redirect_uri = "http://localhost:7777/callback";
    let challenge = pkce_challenge("chio-auth-verifier");
    let forged = [
        ("response_type", "code"),
        ("client_id", "https://client.example/app"),
        ("redirect_uri", redirect_uri),
        ("state", "state-123"),
        ("resource", resource.as_str()),
        ("scope", "mcp:invoke"),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
    ]
    .map(|(name, value)| (name.to_string(), value.to_string()));
    let mut unknown_nonce = forged.to_vec();
    unknown_nonce.push(("consent_nonce".to_string(), "consent-forged".to_string()));

    let page = consent_page(&server, redirect_uri, &resource, &challenge);
    let rendered = hidden_inputs(&page);
    let approved = submit_consent(&server, &rendered, "approve");
    assert!(approved.status().is_redirection());

    for fields in [forged.to_vec(), unknown_nonce, rendered] {
        let refused = submit_consent(&server, &fields, "approve");
        assert_eq!(refused.status(), reqwest::StatusCode::BAD_REQUEST);
        assert!(refused.headers().get(LOCATION).is_none());
        let body: Value = refused.json().expect("refusal json");
        assert_eq!(
            body,
            json!({
                "error": "invalid_request",
                "error_description": "urn:chio:error:transport:invalid-request-shape",
            })
        );
    }
}

#[test]
fn local_authorization_server_rejects_unregistered_redirect_uri() {
    let server = start_local_oauth_http_server("admin-token");
    let metadata: Value = server
        .get_protected_resource_metadata()
        .json()
        .expect("protected resource metadata");
    let resource = metadata["resource"].as_str().expect("resource").to_string();
    let challenge = pkce_challenge("chio-auth-verifier");
    for (client_id, redirect_uri) in [
        (
            "https://unknown.example/app",
            "http://localhost:7777/callback",
        ),
        ("https://client.example/app", "http://localhost:7777/other"),
        (
            "https://client.example/app",
            "http://localhost:7777/callback/",
        ),
        (
            "https://client.example/app",
            "http://127.0.0.1:7777/callback",
        ),
    ] {
        let refused = server
            .client
            .get(format!("{}/oauth/authorize", server.base_url))
            .query(&[
                ("response_type", "code"),
                ("client_id", client_id),
                ("redirect_uri", redirect_uri),
                ("state", "state-123"),
                ("resource", resource.as_str()),
                ("scope", "mcp:invoke"),
                ("code_challenge", challenge.as_str()),
                ("code_challenge_method", "S256"),
            ])
            .send()
            .expect("send authorize request");
        assert_eq!(
            refused.status(),
            reqwest::StatusCode::BAD_REQUEST,
            "{client_id} {redirect_uri}"
        );
        assert!(refused.headers().get(LOCATION).is_none());
        let body: Value = refused.json().expect("refusal json");
        assert_eq!(
            body,
            json!({
                "error": "invalid_request",
                "error_description": "urn:chio:error:transport:invalid-request-shape",
            })
        );
    }
}

#[test]
fn hosted_mcp_serves_protected_resource_metadata_at_root_well_known_uri() {
    let server = start_local_oauth_http_server("admin-token");
    let path_suffixed: Value = server
        .get_protected_resource_metadata()
        .json()
        .expect("path-suffixed metadata");
    let root = server
        .client
        .get(format!(
            "{}/.well-known/oauth-protected-resource",
            server.base_url
        ))
        .send()
        .expect("fetch root metadata");
    assert_eq!(root.status(), reqwest::StatusCode::OK);
    let root: Value = root.json().expect("root metadata");
    assert_eq!(root, path_suffixed);
    assert_eq!(
        root["authorization_servers"],
        json!([format!("{}/oauth", server.base_url)])
    );
}

#[test]
fn hosted_mcp_oauth_edge_challenges_missing_token_with_resource_metadata() {
    let server = start_local_oauth_http_server("admin-token");
    let response = server.post_raw(
        None,
        None,
        "application/json, text/event-stream",
        "application/json",
        &initialize_request(1),
    );
    assert_eq!(response.status(), reqwest::StatusCode::UNAUTHORIZED);
    assert_eq!(
        response
            .headers()
            .get("WWW-Authenticate")
            .expect("www-authenticate header")
            .to_str()
            .expect("challenge string"),
        format!(
            "Bearer resource_metadata=\"{}/.well-known/oauth-protected-resource/mcp\", scope=\"mcp:invoke\"",
            server.base_url
        )
    );
}

#[test]
fn hosted_mcp_rejects_access_token_in_query_string() {
    let server = start_local_oauth_http_server("admin-token");
    let metadata: Value = server
        .get_protected_resource_metadata()
        .json()
        .expect("protected resource metadata");
    assert_eq!(metadata["bearer_methods_supported"], json!(["header"]));
    let resource = metadata["resource"].as_str().expect("resource").to_string();
    let redirect_uri = "http://localhost:7777/callback";
    let code = authorize_code(&server, redirect_uri, &resource, "chio-auth-verifier");
    let token_response: Value = exchange_code(
        &server,
        &code,
        redirect_uri,
        "chio-auth-verifier",
        &resource,
    )
    .json()
    .expect("token response");
    let access_token = token_response["access_token"]
        .as_str()
        .expect("access token");
    let response = server
        .client
        .post(format!("{}/mcp", server.base_url))
        .query(&[("access_token", access_token)])
        .header("Accept", "application/json, text/event-stream")
        .header("Content-Type", "application/json")
        .body(serde_json::to_vec(&initialize_request(2)).expect("serialize request"))
        .send()
        .expect("send query-token request");
    assert_eq!(response.status(), reqwest::StatusCode::UNAUTHORIZED);
    assert_eq!(
        response
            .headers()
            .get("WWW-Authenticate")
            .expect("www-authenticate header")
            .to_str()
            .expect("challenge string"),
        format!(
            "Bearer resource_metadata=\"{}/.well-known/oauth-protected-resource/mcp\", scope=\"mcp:invoke\"",
            server.base_url
        )
    );
    assert!(!server
        .initialize_session_with_token(access_token)
        .id
        .is_empty());
}

#[test]
fn local_handle_authenticates_an_mcp_session() {
    let server = start_local_oauth_http_server("admin-token");
    let access_token = local_access_token(&server);
    assert_opaque_handle(&access_token);
    let session = server.initialize_session_with_token(&access_token);
    assert!(!session.id.is_empty());
    let health: Value = server
        .client
        .get(format!("{}/admin/health", server.base_url))
        .header("Authorization", format!("Bearer {}", server.admin_token))
        .send()
        .expect("send admin health request")
        .error_for_status()
        .expect("admin health ok")
        .json()
        .expect("admin health json");
    assert_eq!(health["auth"]["mode"].as_str(), Some("local_handle"));
    assert_eq!(
        health["oauth"]["localAuthorizationServer"].as_bool(),
        Some(true)
    );
}

#[test]
fn eddsa_jwt_with_the_old_local_key_shape_is_refused() {
    let server = start_local_oauth_http_server("admin-token");
    let metadata: Value = server
        .get_protected_resource_metadata()
        .json()
        .expect("protected resource metadata");
    let resource = metadata["resource"].as_str().expect("resource").to_string();
    let forged = sign_jwt(
        &Keypair::generate(),
        &json!({
            "iss": format!("{}/oauth", server.base_url),
            "sub": "operator",
            "aud": resource,
            "resource": resource,
            "scope": "mcp:invoke",
            "client_id": "https://client.example/app",
            "iat": unix_now(),
            "exp": unix_now() + 300,
            "jti": "forged-1",
        }),
    );
    let response = server.post_raw(
        Some(&forged),
        None,
        "application/json, text/event-stream",
        "application/json",
        &initialize_request(3),
    );
    assert_eq!(response.status(), reqwest::StatusCode::UNAUTHORIZED);
    assert_eq!(
        response.text().expect("refusal body"),
        "missing or invalid bearer token"
    );
}

#[test]
fn local_jwks_route_is_gone() {
    let server = start_local_oauth_http_server("admin-token");
    let jwks = server
        .client
        .get(format!("{}/oauth/jwks.json", server.base_url))
        .send()
        .expect("send JWKS request");
    assert_eq!(jwks.status(), reqwest::StatusCode::NOT_FOUND);
    let metadata = server
        .client
        .get(format!(
            "{}/.well-known/oauth-authorization-server/oauth",
            server.base_url
        ))
        .send()
        .expect("send authorization server metadata request");
    assert_eq!(metadata.status(), reqwest::StatusCode::OK);
    let metadata: Value = metadata.json().expect("authorization server metadata");
    assert_eq!(
        metadata["issuer"].as_str(),
        Some(format!("{}/oauth", server.base_url).as_str())
    );
    let document = metadata.as_object().expect("metadata object");
    assert!(!document.contains_key("jwks_uri"), "{metadata}");
    assert!(
        !document.contains_key("introspection_endpoint"),
        "{metadata}"
    );
}

/// The configuration the hosted local OAuth edge runs with, for `listen`.
fn local_oauth_config(listen: std::net::SocketAddr) -> crate::RemoteServeHttpConfig {
    let dir = unique_test_dir();
    create_private_test_directory(&dir);
    let mut config = base_remote_config(&dir, listen);
    let public_base_url = "http://127.0.0.1:8443".to_string();
    config.auth_local_server = true;
    config.auth_jwt_audience = Some(format!("{public_base_url}/mcp"));
    config.admin_token = Some("admin-token".to_string());
    config.public_base_url = Some(public_base_url);
    config.auth_scopes = vec!["mcp:invoke".to_string()];
    config.auth_clients = vec![local_oauth_test_client()];
    config
}

fn built_local_server(
    config: &crate::RemoteServeHttpConfig,
    local_addr: std::net::SocketAddr,
) -> crate::LocalAuthorizationServer {
    crate::build_local_auth_server(config, local_addr, Some(crate::LocalTokenStore::default()))
        .expect("local authorization server")
        .expect("local authorization server is configured")
}

/// An authorization request from the registered hosted client.
fn hosted_client_request(
    server: &crate::LocalAuthorizationServer,
    thumbprint: Option<&str>,
) -> crate::AuthorizationRequest {
    let mut request = crate::tests::test_authorization_request();
    request.client_id = "https://client.example/app".to_string();
    request.redirect_uri = "http://localhost:7777/callback".to_string();
    request.resource = Some(server.default_audience.clone());
    request.code_challenge = Some(pkce_challenge("chio-auth-verifier"));
    request.chio_sender_mtls_thumbprint_sha256 = thumbprint.map(str::to_owned);
    request
}

fn hosted_code_form(code: &str) -> crate::TokenRequestForm {
    serde_json::from_value(json!({
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": "http://localhost:7777/callback",
        "client_id": "https://client.example/app",
        "code_verifier": "chio-auth-verifier",
    }))
    .expect("token form")
}

fn approval(
    server: &crate::LocalAuthorizationServer,
    request: &crate::AuthorizationRequest,
) -> Result<axum::response::Redirect, axum::response::Response> {
    server.approve_authorization(crate::tests::test_authorization_approval_form(
        server, request, "approve",
    ))
}

fn assert_sender_constraint_required(
    server: &crate::LocalAuthorizationServer,
    request: &crate::AuthorizationRequest,
) {
    let refused = approval(server, request).expect_err("an unbound grant must be refused");
    assert_eq!(refused.status(), axum::http::StatusCode::BAD_REQUEST);
    let cause = refused
        .extensions()
        .get::<std::sync::Arc<crate::OAuthRejection>>()
        .expect("local OAuth cause");
    assert_eq!(cause.kind, crate::OAuthError::InvalidRequest);
    assert_eq!(cause.local_detail(), "a sender constraint is required");
    assert_eq!(server.codes.lock().unwrap().len(), 0);
}

#[test]
fn unbound_grant_is_refused_by_default() {
    let mut server = crate::tests::test_local_authorization_server();
    server.allow_unbound_tokens = false;
    let mut request = crate::tests::test_authorization_request();
    request.code_challenge = Some(pkce_challenge("chio-auth-verifier"));
    assert_sender_constraint_required(&server, &request);

    let mut claims = serde_json::Map::new();
    claims.insert("iss".to_string(), json!(server.issuer));
    claims.insert("sub".to_string(), json!("operator"));
    claims.insert("aud".to_string(), json!(server.default_audience));
    claims.insert("resource".to_string(), json!(server.default_audience));
    claims.insert("scope".to_string(), json!("mcp:invoke"));
    claims.insert("client_id".to_string(), json!("client-abc"));
    let subject = server
        .tokens
        .issue(
            &server.clock,
            crate::AccessTokenGrant {
                lifetime_ms: 600_000,
                expires_at: u64::MAX,
                claims,
                sender_constraint: None,
            },
        )
        .expect("unbound subject handle");
    let form: crate::TokenRequestForm = serde_json::from_value(json!({
        "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
        "subject_token": subject,
        "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
    }))
    .expect("token exchange form");
    let headers = axum::http::HeaderMap::new();
    let refused = server
        .exchange_subject_token((&headers).into(), form)
        .expect_err("an unbound exchange must be refused");
    assert_eq!(refused.status(), axum::http::StatusCode::BAD_REQUEST);
    let cause = refused
        .extensions()
        .get::<std::sync::Arc<crate::OAuthRejection>>()
        .expect("local OAuth cause");
    assert_eq!(cause.kind, crate::OAuthError::InvalidRequest);
    assert_eq!(cause.local_detail(), "a sender constraint is required");
    assert_eq!(server.tokens.len(), 1);
}

#[test]
fn unbound_grant_is_accepted_with_the_flag_on_loopback() {
    let local_addr: std::net::SocketAddr = "127.0.0.1:0".parse().expect("loopback address");
    let mut config = local_oauth_config(local_addr);
    config.auth_allow_unbound_local_tokens = true;
    let server = built_local_server(&config, local_addr);
    assert!(server.allow_unbound_tokens);
    let request = hosted_client_request(&server, None);
    let code = crate::tests::authorization_code_from_redirect(
        approval(&server, &request).expect("unbound approval"),
    );
    let headers = axum::http::HeaderMap::new();
    let response = server
        .exchange_authorization_code((&headers).into(), hosted_code_form(&code))
        .expect("token response");
    let token = response["access_token"].as_str().expect("access token");
    assert_opaque_handle(token);
    let stored = server
        .tokens
        .lookup(&server.clock, token, (&headers).into())
        .expect("unbound handle resolves with no transport identity");
    assert_eq!(stored.sender_constraint, None);
}

#[test]
fn unbound_grant_is_refused_with_the_flag_on_a_non_loopback_listener() {
    let local_addr: std::net::SocketAddr = "192.0.2.1:8443".parse().expect("documentation address");
    let mut config = local_oauth_config(local_addr);
    config.auth_allow_unbound_local_tokens = true;
    let server = built_local_server(&config, local_addr);
    assert!(!server.allow_unbound_tokens);
    let request = hosted_client_request(&server, None);
    assert_sender_constraint_required(&server, &request);
}

#[test]
fn sender_bound_grant_needs_no_flag() {
    let local_addr: std::net::SocketAddr = "127.0.0.1:0".parse().expect("loopback address");
    let config = local_oauth_config(local_addr);
    let server = built_local_server(&config, local_addr);
    assert!(!server.allow_unbound_tokens);
    let request = hosted_client_request(&server, Some("cert-thumbprint"));
    let code = crate::tests::authorization_code_from_redirect(
        approval(&server, &request).expect("sender-bound approval"),
    );
    let headers = axum::http::HeaderMap::new();
    let transport = crate::TransportIdentity::for_tests(Some("cert-thumbprint"), None);
    let sender = crate::SenderRequest::from_extension(&headers, Some(&transport));
    let response = server
        .exchange_authorization_code(sender, hosted_code_form(&code))
        .expect("token response");
    let token = response["access_token"].as_str().expect("access token");
    assert_opaque_handle(token);
    let stored = server
        .tokens
        .lookup(&server.clock, token, sender)
        .expect("bound handle resolves for its sender");
    assert_eq!(
        stored.claims["cnf"],
        json!({ "x5t#S256": "cert-thumbprint" })
    );
}

/// Records the formatted message of every `WARN` event.
struct WarnCollector(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

struct MessageVisitor<'a>(&'a mut String);

impl tracing::field::Visit for MessageVisitor<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.0.push_str(&format!("{value:?}"));
        }
    }
}

impl tracing::Subscriber for WarnCollector {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        if *event.metadata().level() != tracing::Level::WARN {
            return;
        }
        let mut message = String::new();
        event.record(&mut MessageVisitor(&mut message));
        self.0.lock().unwrap().push(message);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

#[test]
fn unbound_token_warning_is_emitted() {
    let loopback: std::net::SocketAddr = "127.0.0.1:8443".parse().expect("loopback address");
    let remote: std::net::SocketAddr = "192.0.2.1:8443".parse().expect("documentation address");
    let mut config = local_oauth_config(loopback);
    assert_eq!(crate::unbound_local_token_warning(&config, loopback), None);
    assert_eq!(crate::unbound_local_token_warning(&config, remote), None);
    config.auth_allow_unbound_local_tokens = true;
    assert_eq!(
        crate::unbound_local_token_warning(&config, loopback).as_deref(),
        Some("--auth-allow-unbound-local-tokens is on: local access tokens without a sender constraint are plain bearer secrets")
    );
    assert_eq!(
        crate::unbound_local_token_warning(&config, remote).as_deref(),
        Some("--auth-allow-unbound-local-tokens is ignored on a non-loopback listener: unbound local tokens are refused")
    );

    let listen = reserve_listen_addr();
    let mut config = local_oauth_config(listen);
    config.public_base_url = Some(format!("http://{listen}"));
    config.auth_jwt_audience = Some(format!("http://{listen}/mcp"));
    config.auth_allow_unbound_local_tokens = true;
    let warnings = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let collector = WarnCollector(warnings.clone());
    tracing::subscriber::with_default(collector, || {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("HTTP test runtime");
        let served = runtime.block_on(async {
            tokio::time::timeout(
                std::time::Duration::from_secs(3),
                crate::serve_http_async(config),
            )
            .await
        });
        // The edge serves until the timeout drops it; a startup refusal
        // would return before.
        if let Ok(result) = served {
            panic!("the edge must start and serve: {result:?}");
        }
        runtime.shutdown_timeout(std::time::Duration::from_secs(5));
    });
    let warnings = warnings.lock().unwrap();
    let expected = "--auth-allow-unbound-local-tokens is on: local access tokens without a sender constraint are plain bearer secrets";
    assert_eq!(
        warnings
            .iter()
            .filter(|message| message.contains(expected))
            .count(),
        1,
        "{warnings:?}"
    );
}
