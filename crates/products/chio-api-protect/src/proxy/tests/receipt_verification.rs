//! The sidecar verify routes answer a typed verification result or a typed
//! refusal, never a verification boolean.
use super::*;
use chio_core_types::crypto::{AuthorityRole, RoleSigner};

pub(super) fn http_receipt(signer: &RoleSigner, id: &str) -> HttpReceipt {
    HttpReceipt::sign(
        chio_http_core::HttpReceiptBody {
            id: id.to_string(),
            request_id: format!("req-{id}"),
            route_pattern: "/pets".to_string(),
            method: HttpMethod::Get,
            caller_identity_hash: "caller-hash".to_string(),
            session_id: None,
            verdict: chio_http_core::Verdict::Allow,
            receipt_kind: ReceiptKind::MediatedDecision,
            boundary_class: BoundaryClass::Prevent,
            observation_outcome: None,
            tool_origin: ToolOrigin::CallerExecuted,
            redaction_mode: RedactionMode::None,
            actor_chain: Vec::new(),
            evidence: Vec::new(),
            response_status: 200,
            timestamp: 1_700_000_000,
            content_hash: chio_core_types::sha256_hex(b"test-content"),
            policy_hash: chio_core_types::sha256_hex(b"policy"),
            trust_level: TrustLevel::Mediated,
            capability_id: None,
            metadata: None,
            kernel_key: signer.public_key().test_unwrap(),
        },
        signer,
    )
    .test_unwrap()
}

fn chio_receipt_body(signer: &RoleSigner) -> ChioReceiptBody {
    ChioReceiptBody {
        id: uuid::Uuid::now_v7().to_string(),
        timestamp: chrono::Utc::now().timestamp() as u64,
        capability_id: "cap-sidecar".to_string(),
        tool_server: "fs".to_string(),
        tool_name: "read".to_string(),
        action: ToolCallAction::from_parameters(serde_json::json!({"path": "/etc/hostname"}))
            .test_unwrap(),
        decision: Some(Decision::Allow),
        receipt_kind: ReceiptKind::MediatedDecision,
        boundary_class: BoundaryClass::Prevent,
        observation_outcome: None,
        tool_origin: ToolOrigin::CallerExecuted,
        redaction_mode: RedactionMode::None,
        actor_chain: Vec::new(),
        content_hash: chio_core_types::sha256_hex(b"request-body"),
        policy_hash: manual_receipt_policy_hash("receipt_verification_test"),
        evidence: Vec::new(),
        metadata: None,
        trust_level: TrustLevel::Mediated,
        tenant_id: None,
        signer: signer.public_key().test_unwrap().id(),
        subject: None,
    }
}

fn chio_receipt(signer: &RoleSigner) -> ChioReceipt {
    ChioReceipt::sign(chio_receipt_body(signer), signer).test_unwrap()
}

/// A self-consistent Receipt-role signer whose key is not enrolled.
pub(super) fn unenrolled_receipt_signer() -> RoleSigner {
    test_custody::role_signer(AuthorityRole::Receipt, 0x5f)
}

/// The sidecar's own Capability key, signing as if it held the Receipt role.
fn capability_key_as_receipt_signer() -> RoleSigner {
    test_custody::role_signer(AuthorityRole::Receipt, test_custody::CAPABILITY)
}

async fn post(
    state: &Arc<ProxyState>,
    uri: &str,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let response = build_app(Arc::clone(state))
        .oneshot(loopback_post(uri, body))
        .await
        .test_unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .test_unwrap();
    (status, serde_json::from_slice(&bytes).test_unwrap())
}

fn chio_verify_body(receipt: &HttpReceipt) -> serde_json::Value {
    serde_json::to_value(receipt).test_unwrap()
}

fn receipts_verify_body(receipt: &ChioReceipt) -> serde_json::Value {
    serde_json::json!({ "receipt": receipt })
}

fn assert_refused(status: StatusCode, body: &serde_json::Value, reason: &str) {
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["error"], "chio_receipt_refused", "{body}");
    assert_eq!(body["reason"], reason, "{body}");
}

fn has_boolean(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Bool(_) => true,
        serde_json::Value::Array(items) => items.iter().any(has_boolean),
        serde_json::Value::Object(members) => members.values().any(has_boolean),
        _ => false,
    }
}

/// Every input the sweep tests post: a valid, an untrusted, a tampered and an
/// expectation-mismatched receipt on each route, and a valid receipt that
/// names a checkpoint in its metadata.
fn verify_sweep(state: &ProxyState) -> Vec<(&'static str, serde_json::Value)> {
    let receipt_signer = state.signers.receipt();
    let mut tampered_http = http_receipt(receipt_signer, "tampered");
    tampered_http.response_status = 500;
    let mut tampered_chio = chio_receipt(receipt_signer);
    tampered_chio.capability_id = "cap-other".to_string();
    let mut mismatched = receipts_verify_body(&chio_receipt(receipt_signer));
    mismatched["expected_decision"] = serde_json::json!("deny");
    let mut checkpointed = chio_receipt_body(receipt_signer);
    checkpointed.metadata = Some(serde_json::json!({
        "checkpoint": { "checkpoint_seq": 1, "level": "archive-verified" }
    }));
    let checkpointed = ChioReceipt::sign(checkpointed, receipt_signer).test_unwrap();
    vec![
        (
            "/chio/verify",
            chio_verify_body(&http_receipt(receipt_signer, "valid")),
        ),
        (
            "/chio/verify",
            chio_verify_body(&http_receipt(&unenrolled_receipt_signer(), "untrusted")),
        ),
        ("/chio/verify", chio_verify_body(&tampered_http)),
        (
            "/v1/receipts/verify",
            receipts_verify_body(&chio_receipt(receipt_signer)),
        ),
        (
            "/v1/receipts/verify",
            receipts_verify_body(&chio_receipt(&unenrolled_receipt_signer())),
        ),
        ("/v1/receipts/verify", receipts_verify_body(&tampered_chio)),
        ("/v1/receipts/verify", mismatched),
        ("/v1/receipts/verify", receipts_verify_body(&checkpointed)),
    ]
}

#[tokio::test]
async fn sidecar_verify_routes_return_a_verification_result_never_a_bare_valid_boolean() {
    let state = test_state(Vec::new(), "http://127.0.0.1:1".to_string());
    let mut verified = 0;
    for (uri, body) in verify_sweep(&state) {
        let (status, answer) = post(&state, uri, body).await;
        assert!(!has_boolean(&answer), "{uri} answered a boolean: {answer}");
        if status == StatusCode::OK {
            verified += 1;
            assert_eq!(answer["level"], "signature-verified", "{answer}");
        } else {
            assert!(
                status == StatusCode::UNPROCESSABLE_ENTITY || status == StatusCode::BAD_REQUEST,
                "{uri} answered {status}: {answer}"
            );
        }
    }
    assert_eq!(verified, 3, "the valid receipts on each route must verify");
}

#[tokio::test]
async fn sidecar_verify_routes_never_report_archive_verified() {
    let state = test_state(Vec::new(), "http://127.0.0.1:1".to_string());
    for (uri, body) in verify_sweep(&state) {
        let (_status, answer) = post(&state, uri, body).await;
        if let Some(level) = answer.get("level") {
            assert_eq!(level, "signature-verified", "{uri}: {answer}");
        }
        assert_ne!(answer["level"], "archive-verified", "{uri}: {answer}");
    }
}

#[tokio::test]
async fn sidecar_verify_reports_signature_validity() {
    let state = test_state(Vec::new(), "http://127.0.0.1:1".to_string());
    let receipt = http_receipt(state.signers.receipt(), "receipt-verify");
    let (status, answer) = post(&state, "/chio/verify", chio_verify_body(&receipt)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["level"], "signature-verified");
    assert_eq!(
        answer["artifact_schema"],
        chio_http_core::CHIO_HTTP_RECEIPT_SCHEMA
    );
    assert_eq!(
        answer["artifact_digest"],
        serde_json::to_value(chio_http_core::http_receipt_body_ref(&receipt).test_unwrap())
            .test_unwrap()
    );
    assert_eq!(
        answer["signer"],
        serde_json::to_value(state.signers.receipt_key().id()).test_unwrap()
    );
    assert_eq!(answer["authorization"], "authorizes");
}

#[tokio::test]
async fn chio_verify_refuses_a_receipt_signed_by_an_untrusted_key() {
    let state = test_state(Vec::new(), "http://127.0.0.1:1".to_string());
    let receipt = http_receipt(&unenrolled_receipt_signer(), "receipt-self-signed");
    let (status, answer) = post(&state, "/chio/verify", chio_verify_body(&receipt)).await;
    assert_refused(status, &answer, "signer_untrusted");
    assert_eq!(
        answer["artifact_digest"],
        serde_json::to_value(chio_http_core::http_receipt_body_ref(&receipt).test_unwrap())
            .test_unwrap()
    );
}

#[tokio::test]
async fn chio_verify_refuses_a_tampered_receipt() {
    let state = test_state(Vec::new(), "http://127.0.0.1:1".to_string());
    let mut receipt = http_receipt(state.signers.receipt(), "receipt-tampered");
    receipt.response_status = 500;
    let (status, answer) = post(&state, "/chio/verify", chio_verify_body(&receipt)).await;
    assert_refused(status, &answer, "signature_invalid");
}

#[tokio::test]
async fn receipts_verify_refuses_a_self_signed_receipt_under_an_unenrolled_key() {
    let state = test_state(Vec::new(), "http://127.0.0.1:1".to_string());
    let receipt = chio_receipt(&unenrolled_receipt_signer());
    let (status, answer) = post(
        &state,
        "/v1/receipts/verify",
        receipts_verify_body(&receipt),
    )
    .await;
    assert_refused(status, &answer, "signer_untrusted");
}

#[tokio::test]
async fn sidecar_verify_receipt_rejects_capability_issuer_as_receipt_signer() {
    let state = test_state(Vec::new(), "http://127.0.0.1:1".to_string());
    let receipt = chio_receipt(&capability_key_as_receipt_signer());
    let (status, answer) = post(
        &state,
        "/v1/receipts/verify",
        receipts_verify_body(&receipt),
    )
    .await;
    assert_refused(status, &answer, "signer_untrusted");

    let receipt = chio_receipt(&test_custody::role_signer(
        AuthorityRole::Receipt,
        test_custody::ISSUER,
    ));
    let (status, answer) = post(
        &state,
        "/v1/receipts/verify",
        receipts_verify_body(&receipt),
    )
    .await;
    assert_refused(status, &answer, "signer_untrusted");
}

#[tokio::test]
async fn sidecar_verify_receipt_rejects_action_parameter_hash_mismatch() {
    let state = test_state(Vec::new(), "http://127.0.0.1:1".to_string());
    let signer = state.signers.receipt();
    let mut body = chio_receipt_body(signer);
    body.action.parameter_hash = "0".repeat(64);
    let receipt = ChioReceipt::sign(body, signer).test_unwrap();
    let (status, answer) = post(
        &state,
        "/v1/receipts/verify",
        receipts_verify_body(&receipt),
    )
    .await;
    assert_refused(status, &answer, "parameter_hash_mismatch");
}

#[tokio::test]
async fn sidecar_verify_receipt_rejects_expected_decision_mismatch() {
    let state = test_state(Vec::new(), "http://127.0.0.1:1".to_string());
    let receipt = chio_receipt(state.signers.receipt());
    let mut body = receipts_verify_body(&receipt);
    body["expected_decision"] = serde_json::json!("deny");
    let (status, answer) = post(&state, "/v1/receipts/verify", body).await;
    assert_refused(status, &answer, "expected_decision_mismatch");
    assert_eq!(
        answer["artifact_digest"],
        serde_json::to_value(chio_core_types::receipt::receipt_body_ref(&receipt).test_unwrap())
            .test_unwrap()
    );

    let mut body = receipts_verify_body(&receipt);
    body["expected_capability_id"] = serde_json::json!("cap-other");
    let (status, answer) = post(&state, "/v1/receipts/verify", body).await;
    assert_refused(status, &answer, "expected_capability_mismatch");
}

#[tokio::test]
async fn receipts_verify_refuses_an_advisory_receipt_as_not_authoritative() {
    let state = test_state(Vec::new(), "http://127.0.0.1:1".to_string());
    let signer = state.signers.receipt();
    let mut body = chio_receipt_body(signer);
    body.decision = None;
    body.receipt_kind = ReceiptKind::AdvisoryEvaluation;
    body.boundary_class = BoundaryClass::AdvisoryOnly;
    body.observation_outcome = Some(ObservationOutcome::Evaluated);
    body.tool_origin = ToolOrigin::HostExecutedUnmediated;
    body.trust_level = TrustLevel::Advisory;
    let receipt = ChioReceipt::sign(body, signer).test_unwrap();
    let (status, answer) = post(
        &state,
        "/v1/receipts/verify",
        receipts_verify_body(&receipt),
    )
    .await;
    assert_refused(status, &answer, "not_authoritative");
}

#[tokio::test]
async fn sidecar_verify_receipt_round_trips_a_signed_chio_receipt() {
    let state = test_state(Vec::new(), "http://127.0.0.1:1".to_string());
    let receipt = chio_receipt(state.signers.receipt());
    let mut body = receipts_verify_body(&receipt);
    body["expected_decision"] = serde_json::json!("allow");
    body["expected_capability_id"] = serde_json::json!("cap-sidecar");
    let (status, answer) = post(&state, "/v1/receipts/verify", body).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["level"], "signature-verified");
    assert_eq!(answer["receipt_id"], receipt.id);
    assert_eq!(answer["decision"], "allow");
    assert_eq!(answer["authorization"], "authorizes");
    assert_eq!(
        answer["artifact_digest"],
        serde_json::to_value(chio_core_types::receipt::receipt_body_ref(&receipt).test_unwrap())
            .test_unwrap()
    );
}

#[tokio::test]
async fn receipts_verify_refuses_a_flattened_receipt_body() {
    let state = test_state(Vec::new(), "http://127.0.0.1:1".to_string());
    let receipt = chio_receipt(state.signers.receipt());
    let (status, _answer) = post(
        &state,
        "/v1/receipts/verify",
        serde_json::to_value(&receipt).test_unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}
