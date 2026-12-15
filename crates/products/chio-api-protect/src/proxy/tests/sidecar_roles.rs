//! The sidecar signs capabilities only with its Capability key and receipts
//! only with its Receipt key, and refuses foreign material before it persists.
use super::receipt_verification::{http_receipt, unenrolled_receipt_signer};
use super::*;
use chio_core_types::crypto::AuthorityRole;

fn mint_request(path: &str, subject: &str) -> Request<Body> {
    let body = if path.ends_with("/mint") {
        serde_json::json!({
            "subject": subject, "scopes": ["tools:search"], "job_uid": "role-job",
        })
    } else {
        serde_json::json!({
            "subject": subject,
            "scope": {"grants": [{
                "server_id": "fs", "tool_name": "read",
                "operations": ["invoke"], "constraints": []
            }], "resource_grants": [], "prompt_grants": []},
            "ttl_seconds": 600
        })
    };
    with_authenticated_control_peer(
        Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&body).test_unwrap()))
            .test_unwrap(),
    )
}

async fn json_body(response: axum::response::Response) -> serde_json::Value {
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .test_unwrap();
    serde_json::from_slice(&bytes).test_unwrap()
}

fn submitted_job() -> serde_json::Value {
    serde_json::json!({
        "job_name": "roles", "namespace": "default", "job_uid": "role-job",
        "capability_id": "cap-roles", "outcome": "succeeded",
        "started_at": "2026-04-17T10:00:00Z", "completed_at": "2026-04-17T10:05:00Z",
        "steps": [{
            "pod_name": "roles-pod", "phase": "Succeeded",
            "payload": "{\"ok\":true}", "observed_at": "2026-04-17T10:05:00Z"
        }]
    })
}

#[tokio::test]
async fn both_mint_routes_use_capability_and_both_receipt_formats_use_receipt() {
    let state = test_state(Vec::new(), "http://127.0.0.1:1".to_string());
    let capability_key = state.signers.capability_key().clone();
    let receipt_key = state.signers.receipt_key().clone();
    assert_ne!(capability_key, receipt_key);
    let subject = Keypair::from_seed(&[7; 32]).public_key();

    for path in ["/v1/capabilities/mint", "/v1/capabilities"] {
        let response = build_app(Arc::clone(&state))
            .oneshot(mint_request(path, &subject.to_text()))
            .await
            .test_unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        let mut json = json_body(response).await;
        if path.ends_with("/mint") {
            json = json["capability"].take();
        }
        let token: CapabilityToken = serde_json::from_value(json).test_unwrap();
        assert_eq!(token.issuer, capability_key.id(), "{path}");
        assert_eq!(token.subject, subject.id(), "{path}");
        assert!(
            token.verify_signature(&capability_key).test_unwrap(),
            "{path}"
        );
        assert!(
            !matches!(token.verify_signature(&receipt_key), Ok(true)),
            "{path}: the Receipt key must not verify a capability"
        );
    }

    // chio.http-receipt.v1: the submitted job receipt.
    let response = build_app(Arc::clone(&state))
        .oneshot(with_authenticated_control_peer(
            Request::builder()
                .method("POST")
                .uri("/v1/receipts")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&submitted_job()).test_unwrap(),
                ))
                .test_unwrap(),
        ))
        .await
        .test_unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let submitted: SidecarSubmitReceiptResponse =
        serde_json::from_value(json_body(response).await).test_unwrap();
    {
        let log = state.receipt_log.lock().await;
        let stored = log
            .receipts
            .iter()
            .find(|receipt| receipt.id == submitted.receipt_id)
            .test_unwrap();
        assert_eq!(stored.kernel_key, receipt_key);
        let verified =
            chio_http_core::verify_http_receipt(stored, &*state.receipt_signers).test_unwrap();
        assert_eq!(verified.signer(), receipt_key.id());
    }

    // chio.receipt.v1: the advisory evaluation receipt.
    let response = build_app(Arc::clone(&state))
        .oneshot(loopback_post(
            "/v1/evaluate/advisory",
            serde_json::json!({
                "capability_id": "cap-roles", "tool_server": "fs", "tool_name": "read",
                "parameters": {"path": "/etc/hostname"},
            }),
        ))
        .await
        .test_unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .test_unwrap();
    let (_body, advisory) = parse_advisory_evaluation_body(&bytes);
    assert_eq!(advisory.signer, receipt_key.id());
    let verified =
        chio_http_core::verify_chio_receipt(&advisory, &*state.receipt_signers).test_unwrap();
    assert_eq!(verified.signer(), receipt_key.id());
}

#[tokio::test]
async fn wrong_subject_or_unpinned_issuer_refuses_before_persist() {
    let (_receipt_dir, receipt_db) = temp_receipt_db_path();
    let state = test_state_with_receipt_db(
        Vec::new(),
        "http://127.0.0.1:1".to_string(),
        Some(&receipt_db),
    );
    let assert_nothing_persisted = |label: &str| {
        let state = Arc::clone(&state);
        let label = label.to_owned();
        async move {
            assert!(
                state.receipt_log.lock().await.receipts.is_empty(),
                "{label}"
            );
            assert!(
                state.tool_receipt_log.lock().await.receipts.is_empty(),
                "{label}"
            );
            let store = state.receipt_store.as_ref().test_unwrap().lock().await;
            assert!(store.load_receipts().test_unwrap().is_empty(), "{label}");
            assert!(
                store.load_tool_receipts().test_unwrap().is_empty(),
                "{label}"
            );
        }
    };

    // A subject that is not an ML-DSA-87 public key never mints.
    let classical_hex = "00".repeat(32);
    for path in ["/v1/capabilities/mint", "/v1/capabilities"] {
        for subject in ["job/default/demo", classical_hex.as_str()] {
            let response = build_app(Arc::clone(&state))
                .oneshot(mint_request(path, subject))
                .await
                .test_unwrap();
            assert_eq!(
                response.status(),
                StatusCode::BAD_REQUEST,
                "{path} {subject}"
            );
        }
    }
    assert_nothing_persisted("invalid subject").await;

    // A capability from an issuer that is not pinned validates as untrusted.
    let unpinned = test_custody::role_signer(AuthorityRole::Capability, 0x60);
    let token: serde_json::Value =
        serde_json::from_str(&signed_capability_token_json(&unpinned, "cap-unpinned"))
            .test_unwrap();
    let response = build_app(Arc::clone(&state))
        .oneshot(loopback_post("/v1/capabilities/validate", token))
        .await
        .test_unwrap();
    let json = json_body(response).await;
    assert_eq!(json["valid"], false, "{json}");
    assert!(
        json["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("issuer is not trusted")),
        "{json}"
    );
    assert_nothing_persisted("unpinned issuer").await;

    // A receipt signed under an unenrolled Receipt key never reaches the store.
    let foreign = unenrolled_receipt_signer();
    let receipt = http_receipt(&foreign, "foreign-receipt");
    {
        let store = state.receipt_store.as_ref().test_unwrap().lock().await;
        assert!(store
            .append(&receipt, &foreign, &*state.receipt_signers)
            .is_err());
    }
    assert_nothing_persisted("unenrolled receipt signer").await;
}
