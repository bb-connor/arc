//! Every sidecar route accepts exactly one credential class. The evaluate
//! credential opens the evaluate-class routes only, the control token opens the
//! control-class routes only, and a class whose credential is not configured
//! refuses every request.

use super::*;
use axum::http::HeaderValue;

const EVALUATE_GATE: &str = "chio_sidecar_evaluate_forbidden";
const CONTROL_GATE: &str = "chio_control_forbidden";
const RESERVED_GATE: &str = "chio_control_credential_wrong_route";

fn credential_state(control: Option<&str>, evaluate: Option<&str>) -> Arc<ProxyState> {
    let mut state = test_state(Vec::new(), "http://127.0.0.1:1".to_owned());
    let inner = Arc::get_mut(&mut state).test_unwrap();
    inner.sidecar_control_token = control.map(str::to_owned);
    inner.sidecar_evaluate_token = evaluate.map(str::to_owned);
    state
}

fn configured_state() -> Arc<ProxyState> {
    credential_state(Some(TEST_CONTROL_TOKEN), Some(TEST_EVALUATE_TOKEN))
}

async fn send(
    state: Arc<ProxyState>,
    method: &str,
    uri: &str,
    bearer: &[&str],
    body: Body,
) -> (StatusCode, Vec<u8>, serde_json::Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .body(body)
        .test_unwrap();
    for token in bearer {
        request.headers_mut().append(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {token}")).test_unwrap(),
        );
    }
    let response = build_app(state)
        .oneshot(with_loopback_peer(request))
        .await
        .test_unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .test_unwrap()
        .to_vec();
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, bytes, json)
}

/// The request passed the credential gate: whatever the handler answered, it
/// was not the gate's refusal.
fn assert_passed_gate(
    route: &str,
    gate: &str,
    status: StatusCode,
    bytes: &[u8],
    json: &serde_json::Value,
) {
    assert_ne!(
        json["error"],
        gate,
        "{route} refused at the credential gate ({status}): {}",
        String::from_utf8_lossy(bytes)
    );
}

fn assert_refused_by_gate(
    route: &str,
    gate: &str,
    status: StatusCode,
    bytes: &[u8],
    json: &serde_json::Value,
) {
    assert_eq!(status, StatusCode::FORBIDDEN, "{route}");
    assert_eq!(json["error"], gate, "{route}");
    let text = String::from_utf8_lossy(bytes);
    assert!(
        !text.contains(TEST_EVALUATE_TOKEN),
        "{route} leaked a credential"
    );
    assert!(
        !text.contains(TEST_CONTROL_TOKEN),
        "{route} leaked a credential"
    );
}

macro_rules! evaluate_route_tests {
    (
        $method:literal,
        $uri:literal,
        $accepts:ident,
        $refuses_control:ident,
        $refuses_none:ident,
        $refuses_unconfigured:ident $(,)?
    ) => {
        #[tokio::test]
        async fn $accepts() {
            let (status, bytes, json) = send(
                configured_state(),
                $method,
                $uri,
                &[TEST_EVALUATE_TOKEN],
                Body::from("{}"),
            )
            .await;
            assert_passed_gate($uri, EVALUATE_GATE, status, &bytes, &json);
        }

        #[tokio::test]
        async fn $refuses_control() {
            let (status, bytes, json) = send(
                configured_state(),
                $method,
                $uri,
                &[TEST_CONTROL_TOKEN],
                Body::from("{}"),
            )
            .await;
            assert_refused_by_gate($uri, EVALUATE_GATE, status, &bytes, &json);
        }

        #[tokio::test]
        async fn $refuses_none() {
            let (status, bytes, json) =
                send(configured_state(), $method, $uri, &[], Body::from("{}")).await;
            assert_refused_by_gate($uri, EVALUATE_GATE, status, &bytes, &json);
        }

        #[tokio::test]
        async fn $refuses_unconfigured() {
            for configured in [None, Some(""), Some("   ")] {
                let (status, bytes, json) = send(
                    credential_state(Some(TEST_CONTROL_TOKEN), configured),
                    $method,
                    $uri,
                    &[TEST_EVALUATE_TOKEN],
                    Body::from("{}"),
                )
                .await;
                assert_refused_by_gate($uri, EVALUATE_GATE, status, &bytes, &json);
            }
        }
    };
}

macro_rules! control_route_tests {
    (
        $method:literal,
        $uri:literal,
        $accepts:ident,
        $refuses_evaluate:ident,
        $refuses_none:ident,
        $refuses_unconfigured:ident $(,)?
    ) => {
        #[tokio::test]
        async fn $accepts() {
            let (status, bytes, json) = send(
                configured_state(),
                $method,
                $uri,
                &[TEST_CONTROL_TOKEN],
                Body::from("{}"),
            )
            .await;
            assert_passed_gate($uri, CONTROL_GATE, status, &bytes, &json);
        }

        #[tokio::test]
        async fn $refuses_evaluate() {
            let (status, bytes, json) = send(
                configured_state(),
                $method,
                $uri,
                &[TEST_EVALUATE_TOKEN],
                Body::from("{}"),
            )
            .await;
            assert_refused_by_gate($uri, CONTROL_GATE, status, &bytes, &json);
        }

        #[tokio::test]
        async fn $refuses_none() {
            let (status, bytes, json) =
                send(configured_state(), $method, $uri, &[], Body::from("{}")).await;
            assert_refused_by_gate($uri, CONTROL_GATE, status, &bytes, &json);
        }

        #[tokio::test]
        async fn $refuses_unconfigured() {
            for configured in [None, Some(""), Some("   ")] {
                let (status, bytes, json) = send(
                    credential_state(configured, Some(TEST_EVALUATE_TOKEN)),
                    $method,
                    $uri,
                    &[TEST_CONTROL_TOKEN],
                    Body::from("{}"),
                )
                .await;
                assert_refused_by_gate($uri, CONTROL_GATE, status, &bytes, &json);
            }
        }
    };
}

evaluate_route_tests!(
    "POST",
    "/chio/evaluate",
    chio_evaluate_accepts_evaluate_credential,
    chio_evaluate_refuses_control_token,
    chio_evaluate_refuses_no_credential,
    chio_evaluate_refuses_when_evaluate_token_is_not_configured,
);

evaluate_route_tests!(
    "POST",
    "/chio/verify",
    chio_verify_accepts_evaluate_credential,
    chio_verify_refuses_control_token,
    chio_verify_refuses_no_credential,
    chio_verify_refuses_when_evaluate_token_is_not_configured,
);

evaluate_route_tests!(
    "POST",
    "/v1/evaluate/advisory",
    evaluate_advisory_accepts_evaluate_credential,
    evaluate_advisory_refuses_control_token,
    evaluate_advisory_refuses_no_credential,
    evaluate_advisory_refuses_when_evaluate_token_is_not_configured,
);

evaluate_route_tests!(
    "POST",
    "/v1/evaluate",
    evaluate_mediated_accepts_evaluate_credential,
    evaluate_mediated_refuses_control_token,
    evaluate_mediated_refuses_no_credential,
    evaluate_mediated_refuses_when_evaluate_token_is_not_configured,
);

evaluate_route_tests!(
    "POST",
    "/v1/receipts/verify",
    receipts_verify_accepts_evaluate_credential,
    receipts_verify_refuses_control_token,
    receipts_verify_refuses_no_credential,
    receipts_verify_refuses_when_evaluate_token_is_not_configured,
);

evaluate_route_tests!(
    "POST",
    "/approvals/submit",
    approvals_submit_accepts_evaluate_credential,
    approvals_submit_refuses_control_token,
    approvals_submit_refuses_no_credential,
    approvals_submit_refuses_when_evaluate_token_is_not_configured,
);

control_route_tests!(
    "POST",
    "/v1/capabilities/mint",
    capabilities_mint_accepts_control_token,
    capabilities_mint_refuses_evaluate_credential,
    capabilities_mint_refuses_no_credential,
    capabilities_mint_refuses_when_control_token_is_not_configured,
);

control_route_tests!(
    "POST",
    "/v1/capabilities/release",
    capabilities_release_accepts_control_token,
    capabilities_release_refuses_evaluate_credential,
    capabilities_release_refuses_no_credential,
    capabilities_release_refuses_when_control_token_is_not_configured,
);

control_route_tests!(
    "POST",
    "/v1/reconcile",
    reconcile_accepts_control_token,
    reconcile_refuses_evaluate_credential,
    reconcile_refuses_no_credential,
    reconcile_refuses_when_control_token_is_not_configured,
);

control_route_tests!(
    "GET",
    "/approvals/pending",
    approvals_pending_accepts_control_token,
    approvals_pending_refuses_evaluate_credential,
    approvals_pending_refuses_no_credential,
    approvals_pending_refuses_when_control_token_is_not_configured,
);

control_route_tests!(
    "GET",
    "/approvals/ap-credential-class",
    approvals_get_accepts_control_token,
    approvals_get_refuses_evaluate_credential,
    approvals_get_refuses_no_credential,
    approvals_get_refuses_when_control_token_is_not_configured,
);

control_route_tests!(
    "POST",
    "/approvals/ap-credential-class/respond",
    approvals_respond_accepts_control_token,
    approvals_respond_refuses_evaluate_credential,
    approvals_respond_refuses_no_credential,
    approvals_respond_refuses_when_control_token_is_not_configured,
);

const EVALUATE_ROUTES: &[&str] = &[
    "/chio/evaluate",
    "/chio/verify",
    "/v1/evaluate/advisory",
    "/v1/evaluate",
    "/v1/receipts/verify",
    "/approvals/submit",
];

#[tokio::test]
async fn evaluate_route_refuses_two_authorization_headers() {
    for uri in EVALUATE_ROUTES {
        for headers in [
            [TEST_EVALUATE_TOKEN, TEST_EVALUATE_TOKEN],
            [TEST_EVALUATE_TOKEN, "wrong-token"],
            ["wrong-token", TEST_EVALUATE_TOKEN],
            [TEST_CONTROL_TOKEN, TEST_EVALUATE_TOKEN],
        ] {
            let (status, bytes, json) =
                send(configured_state(), "POST", uri, &headers, Body::from("{}")).await;
            assert_refused_by_gate(uri, EVALUATE_GATE, status, &bytes, &json);
        }
    }
}

#[tokio::test]
async fn evaluate_route_refuses_before_reading_the_body() {
    // A body no handler can parse: a gate that ran after the body read would
    // answer with a decode error instead of the credential refusal.
    for uri in EVALUATE_ROUTES {
        for bearer in [&[][..], &[TEST_CONTROL_TOKEN][..]] {
            let (status, bytes, json) = send(
                configured_state(),
                "POST",
                uri,
                bearer,
                Body::from("not JSON"),
            )
            .await;
            assert_refused_by_gate(uri, EVALUATE_GATE, status, &bytes, &json);
        }
    }
}

#[tokio::test]
async fn evaluate_credential_is_not_copied_into_evaluated_headers() {
    let state = configured_state();
    let mut evaluated = ChioHttpRequest::new(
        "req-credential-class".to_string(),
        HttpMethod::Get,
        "/pets".to_string(),
        "/pets".to_string(),
        chio_http_core::CallerIdentity::anonymous(),
    );
    evaluated
        .headers
        .insert("x-request-marker".to_string(), "marker".to_string());
    let (status, bytes, json) = send(
        Arc::clone(&state),
        "POST",
        "/chio/evaluate",
        &[TEST_EVALUATE_TOKEN],
        Body::from(serde_json::to_vec(&evaluated).test_unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert!(!String::from_utf8_lossy(&bytes).contains(TEST_EVALUATE_TOKEN));
    let receipts = state.receipt_log.lock().await.receipts.clone();
    assert_eq!(receipts.len(), 1);
    let stored = serde_json::to_string(&receipts).test_unwrap();
    assert!(!stored.contains(TEST_EVALUATE_TOKEN));
}

#[tokio::test]
async fn health_and_live_need_no_credential() {
    for uri in ["/chio/live", "/chio/health"] {
        let response = build_app(configured_state())
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(uri)
                    .body(Body::empty())
                    .test_unwrap(),
            )
            .await
            .test_unwrap();
        assert_ne!(response.status(), StatusCode::FORBIDDEN, "{uri}");
        let bytes = to_bytes(response.into_body(), 1024 * 1024)
            .await
            .test_unwrap();
        let json: serde_json::Value =
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        assert_ne!(json["error"], EVALUATE_GATE, "{uri}");
        assert_ne!(json["error"], CONTROL_GATE, "{uri}");
    }
}

async fn assert_proxy_rejects_credential(token: &str) {
    for header in [
        ("authorization", format!("Bearer {token}")),
        ("x-forwarded-token", format!("prefix-{token}-suffix")),
    ] {
        let state = configured_state();
        let request = Request::builder()
            .method("GET")
            .uri("/pets")
            .header(header.0, header.1.as_str())
            .body(Body::empty())
            .test_unwrap();
        let response = build_app(Arc::clone(&state))
            .oneshot(request)
            .await
            .test_unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let bytes = to_bytes(response.into_body(), 4096).await.test_unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).test_unwrap();
        assert_eq!(json["error"], RESERVED_GATE);
        assert!(!String::from_utf8_lossy(&bytes).contains(token));
        assert!(state.receipt_log.lock().await.receipts.is_empty());
    }
}

#[tokio::test]
async fn proxy_route_rejects_request_carrying_the_evaluate_credential() {
    assert_proxy_rejects_credential(TEST_EVALUATE_TOKEN).await;
}

#[tokio::test]
async fn proxy_route_rejects_request_carrying_the_control_token() {
    assert_proxy_rejects_credential(TEST_CONTROL_TOKEN).await;
}
