//! Receipt routes use the service's one store. The configured path cannot be
//! opened, so a handler that still opened its own store (starting a writer
//! and its full seed per request) would fail these requests.
use super::*;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::Request;
use chio_core::crypto::Keypair;
use chio_core::receipt::body::{ChioReceipt, ChioReceiptBody};
use chio_core::receipt::decision::{Decision, ToolCallAction};
use tower::ServiceExt;

pub(super) fn signed_receipt(keypair: &Keypair) -> Result<ChioReceipt, Box<dyn std::error::Error>> {
    Ok(ChioReceipt::sign(
        ChioReceiptBody {
            id: "shared-store-receipt".to_string(),
            timestamp: 100,
            capability_id: "shared-store-capability".to_string(),
            tool_server: "shared-store-server".to_string(),
            tool_name: "shared-store-tool".to_string(),
            action: ToolCallAction::from_parameters(serde_json::json!({ "probe": true }))?,
            decision: Some(Decision::Allow),
            receipt_kind: Default::default(),
            boundary_class: Default::default(),
            observation_outcome: None,
            tool_origin: Default::default(),
            redaction_mode: Default::default(),
            actor_chain: Vec::new(),
            content_hash: "shared-store-content".to_string(),
            policy_hash: "shared-store-policy".to_string(),
            evidence: Vec::new(),
            metadata: None,
            trust_level: chio_core::receipt::kinds::TrustLevel::default(),
            tenant_id: None,
            kernel_key: keypair.public_key(),
            bbs_projection_version: None,
        },
        keypair,
    )?)
}

async fn body_text(
    response: axum::response::Response,
) -> Result<String, Box<dyn std::error::Error>> {
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024).await?;
    Ok(String::from_utf8(bytes.to_vec())?)
}

#[tokio::test]
async fn receipt_routes_share_the_service_store_and_never_open_the_configured_path(
) -> Result<(), Box<dyn std::error::Error>> {
    let directory = chio_test_support::private_tempdir()?;
    let store = Arc::new(SqliteReceiptStore::open(
        directory.path().join("receipts.sqlite3"),
    )?);
    let unopenable = directory.path().join("absent").join("receipts.sqlite3");
    let mut state = metrics_state("service-secret");
    state.config.receipt_db_path = Some(unopenable.clone());
    state.receipt_store = Some(Arc::clone(&store));
    let snapshots = Arc::new(
        chio_store_sqlite::receipt_query_snapshot::ReceiptQuerySnapshots::start(
            Arc::clone(&store),
            Default::default(),
        )?,
    );
    tokio::time::timeout(Duration::from_secs(10), async {
        while snapshots.status().state
            != chio_store_sqlite::receipt_query_snapshot::ReceiptQuerySnapshotState::Ready
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await?;
    state.receipt_query_snapshots = Some(snapshots);
    let router = super::super::build_router(state);

    let receipt =
        signed_receipt(&crate::trust_control::receipt_admission::tests::test_kernel_keypair())?;
    let append = Request::builder()
        .method("POST")
        .uri(TOOL_RECEIPTS_PATH)
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, "Bearer service-secret")
        .body(Body::from(serde_json::to_vec(&receipt)?))?;
    let response = router.clone().oneshot(append).await?;
    let status = response.status();
    assert_eq!(status, StatusCode::OK, "{}", body_text(response).await?);
    assert_eq!(
        store
            .load_chio_receipt(&receipt.id)?
            .map(|stored| stored.id),
        Some(receipt.id.clone())
    );

    let reads = [
        format!("{TOOL_RECEIPTS_PATH}?receiptId={}", receipt.id),
        TOOL_RECEIPTS_PATH.to_string(),
        RECEIPT_QUERY_PATH.to_string(),
        CHILD_RECEIPTS_PATH.to_string(),
        RECEIPT_ANALYTICS_PATH.to_string(),
    ];
    for uri in reads {
        let request = Request::builder()
            .uri(&uri)
            .header(AUTHORIZATION, "Bearer service-secret")
            .body(Body::empty())?;
        let response = router.clone().oneshot(request).await?;
        let status = response.status();
        let body = body_text(response).await?;
        assert_eq!(status, StatusCode::OK, "{uri}: {body}");
        if uri.starts_with(TOOL_RECEIPTS_PATH) || uri == RECEIPT_QUERY_PATH {
            assert!(body.contains(&receipt.id), "{uri}: {body}");
        }
    }
    assert!(!unopenable.exists());
    assert!(!directory.path().join("absent").exists());
    Ok(())
}

fn post_tool_receipt(receipt: &ChioReceipt) -> Result<Request<Body>, Box<dyn std::error::Error>> {
    Ok(Request::builder()
        .method("POST")
        .uri(TOOL_RECEIPTS_PATH)
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, "Bearer service-secret")
        .body(Body::from(serde_json::to_vec(receipt)?))?)
}

fn state_with_store(
    directory: &std::path::Path,
) -> Result<(TrustServiceState, Arc<SqliteReceiptStore>), Box<dyn std::error::Error>> {
    let path = directory.join("receipts.sqlite3");
    let store = Arc::new(SqliteReceiptStore::open(&path)?);
    let mut state = metrics_state("service-secret");
    state.config.receipt_db_path = Some(path);
    state.receipt_store = Some(Arc::clone(&store));
    Ok((state, store))
}

#[tokio::test]
async fn receipt_signed_by_an_unenrolled_key_is_refused_at_append(
) -> Result<(), Box<dyn std::error::Error>> {
    let directory = chio_test_support::private_tempdir()?;
    let (state, store) = state_with_store(directory.path())?;
    let router = super::super::build_router(state);

    // Self-consistent: it verifies under its own embedded key, which is not
    // enrolled.
    let unenrolled = Keypair::from_seed(&[0x4d; 32]);
    let receipt = signed_receipt(&unenrolled)?;
    let response = router.clone().oneshot(post_tool_receipt(&receipt)?).await?;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body = body_text(response).await?;
    assert!(
        body.contains(crate::trust_control::UNENROLLED_KERNEL_RECEIPT),
        "{body}"
    );
    assert!(!body.contains(&unenrolled.public_key().to_hex()), "{body}");
    assert!(store.load_chio_receipt(&receipt.id)?.is_none());

    // Naming the enrolled key does not help a receipt it did not sign.
    let enrolled = crate::trust_control::receipt_admission::tests::test_kernel_keypair();
    let mut forged = signed_receipt(&unenrolled)?;
    forged.kernel_key = enrolled.public_key();
    let response = router.clone().oneshot(post_tool_receipt(&forged)?).await?;
    assert_ne!(response.status(), StatusCode::OK);
    assert!(store.load_chio_receipt(&forged.id)?.is_none());

    let admitted = signed_receipt(&enrolled)?;
    let response = router.oneshot(post_tool_receipt(&admitted)?).await?;
    let status = response.status();
    assert_eq!(status, StatusCode::OK, "{}", body_text(response).await?);
    assert!(store.load_chio_receipt(&admitted.id)?.is_some());
    Ok(())
}

#[tokio::test]
async fn empty_trusted_set_gives_an_explicit_error_not_an_empty_report(
) -> Result<(), Box<dyn std::error::Error>> {
    let directory = chio_test_support::private_tempdir()?;
    let (mut state, store) = state_with_store(directory.path())?;
    store.append_chio_receipt(&signed_receipt(
        &crate::trust_control::receipt_admission::tests::test_kernel_keypair(),
    )?)?;
    // Startup refuses this configuration; the state is built directly so each
    // consumer's own refusal is exercised.
    state.config.trusted_kernel_keys = None;
    let router = super::super::build_router(state);

    for uri in [
        RECEIPT_ANALYTICS_PATH,
        COST_ATTRIBUTION_PATH,
        FEDERATION_EVIDENCE_SHARES_PATH,
        METERED_BILLING_REPORT_PATH,
        UNDERWRITING_INPUT_PATH,
        EXPOSURE_LEDGER_PATH,
    ] {
        let request = Request::builder()
            .uri(uri)
            .header(AUTHORIZATION, "Bearer service-secret")
            .body(Body::empty())?;
        let response = router.clone().oneshot(request).await?;
        let status = response.status();
        let body = body_text(response).await?;
        assert_eq!(status, StatusCode::CONFLICT, "{uri}: {body}");
        assert!(
            body.contains(crate::trust_control::TRUSTED_KERNEL_KEYS_REQUIRED),
            "{uri}: {body}"
        );
    }
    Ok(())
}
