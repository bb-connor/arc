use super::*;
use axum::body::to_bytes;
use chio_test_support::prelude::*;

#[tokio::test]
async fn portable_reputation_evaluation_is_refused_with_the_named_error() {
    let response = portable_reputation_refusal();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .test_expect("read refusal body");
    let body: serde_json::Value = serde_json::from_slice(&body).test_expect("refusal json");
    assert_eq!(body["error"], PORTABLE_REPUTATION_REQUIRES_PARTNER_ISSUERS);
    assert!(PORTABLE_REPUTATION_REQUIRES_PARTNER_ISSUERS
        .starts_with("PORTABLE_REPUTATION_REQUIRES_PARTNER_ISSUERS"));
}
