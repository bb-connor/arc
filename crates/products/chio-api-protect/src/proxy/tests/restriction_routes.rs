//! Restriction admission at the sidecar's HTTP entry points, driven by the
//! shared `capability/restrictions-v1.json` vectors. The proxy state signs
//! with the vector issuer, so every vector token is from a trusted issuer.

use super::*;
use chio_http_core::{
    DELEGATED_CAPABILITY_NOT_SUPPORTED_ON_THIS_ROUTE, RESTRICTION_NOT_ENFORCED_ON_THIS_ROUTE,
};
use chio_test_support::prelude::*;

const RESTRICTION_VECTORS: &str =
    include_str!("../../../../../../tests/bindings/vectors/capability/restrictions-v1.json");

fn vectors() -> serde_json::Value {
    serde_json::from_str(RESTRICTION_VECTORS).test_unwrap()
}

fn vector_case(id: &str) -> serde_json::Value {
    vectors()["cases"]
        .as_array()
        .test_unwrap()
        .iter()
        .find(|case| case["id"] == id)
        .cloned()
        .test_unwrap()
}

fn vector_capability(id: &str) -> serde_json::Value {
    vector_case(id)["capability"].clone()
}

/// The baseline token with the forged link from the shared vector appended
/// after issuance. The issuer signature does not cover the appended chain.
fn appended_forged_capability() -> serde_json::Value {
    let mut token = vector_capability("baseline");
    token["delegation_chain"] =
        vector_capability("delegation-chain-forged-link")["delegation_chain"].clone();
    token
}

/// The forged link signed into the token by the trusted issuer.
fn resigned_forged_capability() -> serde_json::Value {
    vector_capability("delegation-chain-forged-link")
}

fn vector_issuer_state() -> Arc<ProxyState> {
    let seed = vectors()["issuer_seed_hex"]
        .as_str()
        .test_unwrap()
        .to_string();
    test_state_with_signer(
        vec![RouteEntry {
            pattern: "/pets".to_string(),
            method: HttpMethod::Post,
            operation_id: Some("createPet".to_string()),
            policy: PolicyDecision::DenyByDefault,
        }],
        "http://127.0.0.1:1".to_string(),
        None,
        Keypair::from_seed_hex(&seed).test_unwrap(),
    )
}

async fn validate(state: &Arc<ProxyState>, token: serde_json::Value) -> serde_json::Value {
    let response = build_app(Arc::clone(state))
        .oneshot(loopback_post("/v1/capabilities/validate", token))
        .await
        .test_unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .test_unwrap();
    serde_json::from_slice(&bytes).test_unwrap()
}

fn assert_report_shape(report: &serde_json::Value) {
    assert_eq!(report["authorizes"], "not-evaluated");
    assert!(report.get("valid").is_none(), "no bare valid boolean");
    assert!(report.get("authorized").is_none());
    let outcome = report["outcome"].as_str().test_unwrap();
    assert!(outcome == "checks_passed" || outcome == "rejected");
    assert_eq!(report.get("reason").is_some(), outcome == "rejected");
    assert!(report["checked"].is_array());
    assert!(report["not_evaluated"].is_array());
}

fn evidence_details(receipt: &chio_http_core::HttpReceipt) -> String {
    receipt
        .evidence
        .iter()
        .filter_map(|evidence| evidence.details.clone())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Present `token` to `/chio/evaluate` for the deny-by-default `/pets` route.
async fn sidecar_evaluate(state: &Arc<ProxyState>, token: &serde_json::Value) -> EvaluateResponse {
    let body = ChioHttpRequest::new(
        "req-restriction-sidecar".to_string(),
        HttpMethod::Post,
        "/pets".to_string(),
        "/pets".to_string(),
        chio_http_core::CallerIdentity::anonymous(),
    );
    let request = Request::builder()
        .method("POST")
        .uri("/chio/evaluate")
        .header("content-type", "application/json")
        .header(
            "x-chio-capability",
            serde_json::to_string(token).test_unwrap(),
        )
        .body(Body::from(serde_json::to_vec(&body).test_unwrap()))
        .test_unwrap();
    let response = sidecar_evaluate_handler(State(Arc::clone(state)), request).await;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .test_unwrap();
    serde_json::from_slice(&bytes).test_unwrap()
}

/// Present `token` on the proxy catch-all for the deny-by-default `/pets`
/// route. Returns the status with the denial message and the recorded
/// receipt's evidence.
async fn proxy(state: &Arc<ProxyState>, token: &serde_json::Value) -> (StatusCode, String) {
    let request = Request::builder()
        .method("POST")
        .uri("/pets")
        .header("content-type", "application/json")
        .header(
            "x-chio-capability",
            serde_json::to_string(token).test_unwrap(),
        )
        .body(Body::from(r#"{"name":"fido"}"#))
        .test_unwrap();
    let response = proxy_handler(State(Arc::clone(state)), request).await;
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .test_unwrap();
    let message = serde_json::from_slice::<serde_json::Value>(&bytes)
        .ok()
        .and_then(|body| body["message"].as_str().map(str::to_string))
        .unwrap_or_default();
    let log = state.receipt_log.lock().await;
    let receipt = log.receipts.last().test_unwrap();
    (status, format!("{message}\n{}", evidence_details(receipt)))
}

#[tokio::test]
async fn validate_never_reports_authorization() {
    let state = vector_issuer_state();
    let vectors = vectors();
    for case in vectors["cases"].as_array().test_unwrap() {
        let report = validate(&state, case["capability"].clone()).await;
        assert_report_shape(&report);
    }
    // A token from an untrusted issuer is rejected with the same shape.
    let untrusted = test_state(Vec::new(), "http://127.0.0.1:1".to_string());
    let report = validate(&untrusted, vector_capability("baseline")).await;
    assert_report_shape(&report);
    assert_eq!(report["outcome"], "rejected");
}

#[tokio::test]
async fn validate_never_returns_a_bare_valid_boolean() {
    let state = vector_issuer_state();
    for token in [
        vector_capability("baseline"),
        vector_capability("max-invocations"),
        appended_forged_capability(),
    ] {
        let report = validate(&state, token).await;
        assert!(report.get("valid").is_none());
        assert_eq!(report["authorizes"], "not-evaluated");
    }
}

#[tokio::test]
async fn restriction_vectors_match_the_validate_route() {
    let state = vector_issuer_state();
    let vectors = vectors();
    for case in vectors["cases"].as_array().test_unwrap() {
        let id = case["id"].as_str().test_unwrap();
        let expect = &case["expect"]["validate_route"];
        let report = validate(&state, case["capability"].clone()).await;
        assert_report_shape(&report);
        assert_eq!(report["outcome"], expect["outcome"], "vector {id}");
        assert_eq!(
            report["not_evaluated"], expect["not_evaluated"],
            "vector {id}"
        );
        if let Some(needle) = expect["reason_contains"].as_str() {
            let reason = report["reason"].as_str().test_unwrap();
            assert!(reason.contains(needle), "vector {id}: {reason}");
        }
    }
}

#[tokio::test]
async fn validate_lists_every_restriction_not_evaluated() {
    let state = vector_issuer_state();
    let report = validate(&state, vector_capability("budget-share-bps")).await;
    assert_eq!(report["outcome"], "checks_passed");
    assert_eq!(
        report["not_evaluated"],
        serde_json::json!(["attenuation_proof", "budget_share_bps"])
    );
    let report = validate(&state, vector_capability("max-total-cost")).await;
    assert_eq!(
        report["not_evaluated"],
        serde_json::json!(["max_total_cost"])
    );
}

#[tokio::test]
async fn forged_link_signed_by_a_non_delegator_and_appended_to_a_genuine_token_is_refused_at_validate(
) {
    let state = vector_issuer_state();

    let report = validate(&state, appended_forged_capability()).await;
    assert_eq!(report["outcome"], "rejected");
    assert!(!report["checked"]
        .as_array()
        .test_unwrap()
        .contains(&serde_json::json!("signature")));

    let report = validate(&state, resigned_forged_capability()).await;
    assert_eq!(report["outcome"], "rejected");
    let reason = report["reason"].as_str().test_unwrap();
    assert!(reason.starts_with("delegation chain rejected"), "{reason}");
    let checked = report["checked"].as_array().test_unwrap();
    assert!(checked.contains(&serde_json::json!("signature")));
    assert!(!checked.contains(&serde_json::json!("delegation_links")));
}

#[tokio::test]
async fn delegated_token_whose_final_delegatee_is_not_the_subject_is_refused_at_validate() {
    let state = vector_issuer_state();
    let report = validate(
        &state,
        vector_capability("delegation-chain-wrong-final-delegatee"),
    )
    .await;
    assert_eq!(report["outcome"], "rejected");
    let reason = report["reason"].as_str().test_unwrap();
    assert!(
        reason.contains("final delegatee does not match capability subject"),
        "{reason}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forged_link_signed_by_a_non_delegator_and_appended_to_a_genuine_token_is_refused_at_chio_evaluate(
) {
    let state = vector_issuer_state();

    let baseline = sidecar_evaluate(&state, &vector_capability("baseline")).await;
    assert!(
        baseline.verdict.is_allowed(),
        "control: the baseline allows"
    );

    let appended = sidecar_evaluate(&state, &appended_forged_capability()).await;
    assert!(appended.verdict.is_denied());
    assert!(appended.receipt.capability_id.is_none());

    let resigned = sidecar_evaluate(&state, &resigned_forged_capability()).await;
    assert!(resigned.verdict.is_denied());
    assert!(resigned.receipt.capability_id.is_none());
    assert!(evidence_details(&resigned.receipt).contains(&format!(
        "{DELEGATED_CAPABILITY_NOT_SUPPORTED_ON_THIS_ROUTE}: "
    )));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forged_link_signed_by_a_non_delegator_and_appended_to_a_genuine_token_is_refused_at_the_proxy(
) {
    let state = vector_issuer_state();

    let (status, _) = proxy(&state, &appended_forged_capability()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, details) = proxy(&state, &resigned_forged_capability()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        details.contains(&format!(
            "{DELEGATED_CAPABILITY_NOT_SUPPORTED_ON_THIS_ROUTE}: "
        )),
        "{details}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deferred_restriction_on_the_proxy_route_is_refused() {
    let state = vector_issuer_state();
    for id in [
        "constraint-governed-intent-required",
        "constraint-require-approval-above",
        "constraint-output-digest-sha256",
        "max-invocations",
        "aggregate-invocation-budget",
    ] {
        let (status, details) = proxy(&state, &vector_capability(id)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "vector {id}");
        assert!(
            details.contains(&format!("{RESTRICTION_NOT_ENFORCED_ON_THIS_ROUTE}: ")),
            "vector {id}: {details}"
        );
    }
}
