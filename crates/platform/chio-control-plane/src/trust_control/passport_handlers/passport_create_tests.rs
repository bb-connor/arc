use super::super::oid4vp_issuer_fetch_tests::{config_with, state_with};
use super::*;
use chio_test_support::prelude::*;

const NOW: u64 = 1_775_000_000;

fn state() -> (tempfile::TempDir, TrustServiceState) {
    let dir = chio_test_support::private_tempdir().test_unwrap();
    let config = config_with(
        "https://passport.example",
        &dir.path().join("unused.seed"),
        &dir.path().join("verifier.sqlite3"),
    );
    let state = state_with(
        config,
        Arc::new(chio_security_types::clock::FixedClock::new(NOW)),
    );
    (dir, state)
}

fn request(subject: String, validity_days: u32) -> CreateAgentPassportRequest {
    CreateAgentPassportRequest {
        subject_public_key: subject,
        validity_days,
        since: None,
        until: None,
        receipt_log_urls: Vec::new(),
        require_checkpoints: false,
    }
}

fn refused_with(result: Result<AgentPassport, Refusal>, status: StatusCode, text: &str) -> bool {
    match result {
        Ok(_) => false,
        Err(refusal) => {
            let response = refusal.response();
            response.status() == status && match_body(response, text)
        }
    }
}

fn match_body(response: Response, text: &str) -> bool {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .test_unwrap();
    runtime.block_on(async move {
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .test_unwrap();
        String::from_utf8_lossy(&body).contains(text)
    })
}

#[test]
fn a_hex_or_malformed_subject_key_is_refused() {
    let (_dir, state) = state();
    for subject in [
        crate::test_keys::key_id(44).to_hex(),
        "pk1.not-a-key".to_string(),
        String::new(),
    ] {
        assert!(refused_with(
            create_agent_passport(&state, request(subject, 30)),
            StatusCode::BAD_REQUEST,
            "subjectPublicKey must be canonical pk1 public key text",
        ));
    }
}

#[test]
fn a_validity_outside_the_service_bound_is_refused() {
    let (_dir, state) = state();
    for days in [0, MAX_PASSPORT_VALIDITY_DAYS + 1] {
        assert!(refused_with(
            create_agent_passport(&state, request(crate::test_keys::pk1(44), days)),
            StatusCode::BAD_REQUEST,
            "validityDays must be between 1 and 365",
        ));
    }
}

#[test]
fn too_many_receipt_log_urls_are_refused() {
    let (_dir, state) = state();
    let mut oversized = request(crate::test_keys::pk1(44), 30);
    oversized.receipt_log_urls = (0..=MAX_RECEIPT_LOG_URLS)
        .map(|index| format!("https://log.example/{index}"))
        .collect();
    assert!(refused_with(
        create_agent_passport(&state, oversized),
        StatusCode::BAD_REQUEST,
        "receiptLogUrls may name at most 16 logs",
    ));
}

#[test]
fn a_service_without_a_capability_issuance_source_refuses_with_the_named_503() {
    let (_dir, state) = state();
    assert!(state.config.capability_issuance.is_none());
    assert!(refused_with(
        create_agent_passport(&state, request(crate::test_keys::pk1(44), 30)),
        StatusCode::SERVICE_UNAVAILABLE,
        CAPABILITY_AUTHORITY_UNAVAILABLE,
    ));
}

#[test]
fn a_service_without_a_receipt_store_refuses_with_the_named_503() {
    let (dir, mut state) = state();
    let _kernel = crate::issuance::test_authority_head::install_single_key_authority(
        &mut state.config,
        &dir.path().join("authority.sqlite3"),
        crate::test_keys::keypair(43),
        Arc::clone(&state.finding_challenge_clock),
        NOW,
    )
    .test_unwrap();
    assert!(state.receipt_store.is_none());
    assert!(refused_with(
        create_agent_passport(&state, request(crate::test_keys::pk1(44), 30)),
        StatusCode::SERVICE_UNAVAILABLE,
        PASSPORT_RECEIPT_STORE_UNAVAILABLE,
    ));
}

#[tokio::test]
async fn an_unauthenticated_caller_is_refused_before_any_work() {
    let (_dir, state) = state();
    let response = handle_create_agent_passport(
        State(state),
        HeaderMap::new(),
        Json(request(crate::test_keys::pk1(44), 30)),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}
