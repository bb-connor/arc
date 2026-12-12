//! Exercise the shipped router, including method selection and retained stores.
use super::*;
use axum::body::Body;
use axum::http::Request;
use tower::ServiceExt;

#[path = "ingress_tests/authentication.rs"]
mod authentication;

#[path = "ingress_tests/media_types.rs"]
mod media_types;

#[path = "ingress_tests/signed_json.rs"]
mod signed_json;

#[path = "ingress_tests/wallet_credentials.rs"]
mod wallet_credentials;

const CERTIFIER_SEED: [u8; 32] = [74; 32];

/// The service set that pins the key `certification` is signed by.
fn certification_keys() -> crate::certify::TrustedCertificationKeys {
    crate::certify::TrustedCertificationKeys::new(vec![
        Keypair::from_seed(&CERTIFIER_SEED).public_key()
    ])
}

fn certification() -> Result<SignedCertificationCheck, Box<dyn std::error::Error>> {
    let body: crate::certify::CertificationCheckBody = serde_json::from_value(serde_json::json!({
        "schema": "chio.certify.check.v1",
        "criteriaProfile": "conformance-all-pass-v1",
        "checkedAt": 1,
        "target": { "toolServerId": "ingress-tool" },
        "verdict": "pass",
        "summary": {
            "scenarioCount": 1, "resultCount": 1, "evaluatedPeerCount": 1,
            "passCount": 1, "failCount": 0, "unsupportedCount": 0,
            "skippedCount": 0, "xfailCount": 0, "missingScenariosCount": 0,
            "unknownResultsCount": 0
        },
        "criteria": [], "findings": [],
        "evidence": {
            "evidenceProfile": "conformance-report-bundle-v1",
            "scenariosDir": "scenarios", "resultsDir": "results",
            "normalizedScenariosSha256": "a".repeat(64),
            "normalizedResultsSha256": "b".repeat(64),
            "generatedReportSha256": "c".repeat(64), "generatedReportBytes": 1,
            "generatedReportMediaType": "text/markdown", "provenanceMode": "artifact-signer-key"
        }
    }))?;
    let signer = Keypair::from_seed(&CERTIFIER_SEED);
    let signature = signer.sign_wrapped(
        crate::certify::CERTIFICATION_SCHEMA,
        &chio_core::CanonicalBytes::from_serializable(&body)?,
    )?;
    Ok(SignedCertificationCheck {
        body,
        signer_public_key: signer.public_key(),
        signature,
    })
}

fn policy() -> Result<SignedPassportVerifierPolicy, Box<dyn std::error::Error>> {
    Ok(chio_credentials::create_signed_passport_verifier_policy(
        &Keypair::from_seed(&[75; 32]),
        "ingress-policy",
        "https://verifier.example",
        1,
        u64::MAX,
        PassportVerifierPolicy {
            min_composite_score: Some(0.1),
            ..Default::default()
        },
    )?)
}

async fn send(
    router: &Router,
    method: &str,
    path: &str,
    content_type: &str,
    token: &str,
    body: String,
) -> Result<Response, Box<dyn std::error::Error>> {
    Ok(router
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header(CONTENT_TYPE, content_type)
                .header(AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::from(body))?,
        )
        .await?)
}

#[tokio::test]
async fn ingress_certification_rejects_duplicate_original_keys_without_store_changes(
) -> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("certifications.json");
    let mut state = metrics_state("service-secret");
    state.config.certification_registry_file = Some(path.clone());
    state.config.trusted_certification_keys = certification_keys();
    let router = super::super::build_router(state);
    let honest = serde_json::to_string(&certification()?)?;
    let response = send(
        &router,
        "POST",
        CERTIFICATIONS_PATH,
        "application/json",
        "service-secret",
        honest.clone(),
    )
    .await?;
    assert_eq!(response.status(), StatusCode::OK);
    let before = std::fs::read(&path)?;
    let duplicates = [
        honest.replacen('{', "{\"ignored\":1,\"ignored\":2,", 1),
        honest.replace("\"target\":{", "\"target\":{\"ignored\":1,\"ignored\":2,"),
    ];
    for body in duplicates {
        let response = send(
            &router,
            "POST",
            CERTIFICATIONS_PATH,
            "application/json",
            "service-secret",
            body,
        )
        .await?;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(std::fs::read(&path)?, before);
    }
    Ok(())
}

#[tokio::test]
async fn ingress_nested_routers_preserve_original_input_validation(
) -> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("nested-certifications.json");
    let mut state = metrics_state("service-secret");
    state.config.certification_registry_file = Some(path.clone());
    state.config.trusted_certification_keys = certification_keys();
    let inner = Router::new().nest("/{tenant}", super::super::build_router(state));
    let router = Router::new().nest("/mounted", inner);
    let uri = format!("/mounted/team{CERTIFICATIONS_PATH}");
    let honest = serde_json::to_string(&certification()?)?;
    let response = send(
        &router,
        "POST",
        &uri,
        "application/json",
        "service-secret",
        honest.clone(),
    )
    .await?;
    assert_eq!(response.status(), StatusCode::OK);
    let before = std::fs::read(&path)?;
    let duplicate = honest.replacen('{', "{\"ignored\":1,\"ignored\":2,", 1);
    let response = send(
        &router,
        "POST",
        &uri,
        "application/json",
        "service-secret",
        duplicate,
    )
    .await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(std::fs::read(&path)?, before);
    Ok(())
}

#[tokio::test]
async fn publish_route_refuses_untrusted_certifier_with_valid_caller_credential(
) -> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("certifications.json");
    let honest = serde_json::to_string(&certification()?)?;
    let unpinned =
        crate::certify::TrustedCertificationKeys::new(vec![
            Keypair::from_seed(&[75; 32]).public_key()
        ]);
    for (set, identifier) in [
        (unpinned, crate::certify::CERTIFICATION_SIGNER_UNTRUSTED),
        (
            crate::certify::TrustedCertificationKeys::default(),
            crate::certify::CERTIFICATION_TRUSTED_SIGNERS_UNCONFIGURED,
        ),
    ] {
        let mut state = metrics_state("service-secret");
        state.config.certification_registry_file = Some(path.clone());
        state.config.trusted_certification_keys = set;
        let router = super::super::build_router(state);
        let response = send(
            &router,
            "POST",
            CERTIFICATIONS_PATH,
            "application/json",
            "service-secret",
            honest.clone(),
        )
        .await?;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024).await?;
        let body = String::from_utf8_lossy(&body);
        assert!(body.contains(&format!("{identifier}: ")), "{body}");
        assert!(!path.exists(), "a refused publish created a registry");
    }
    Ok(())
}

#[tokio::test]
async fn ingress_verifier_policy_rejects_lossy_numbers_and_invalid_signatures_without_writes(
) -> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("policies.json");
    let mut state = metrics_state("service-secret");
    state.config.verifier_policies_file = Some(path.clone());
    let router = super::super::build_router(state);
    let uri = PASSPORT_VERIFIER_POLICY_PATH.replace("{policy_id}", "ingress-policy");
    let honest = serde_json::to_string(&policy()?)?;
    assert!(honest.contains("\"minCompositeScore\":0.1"));
    let response = send(
        &router,
        "PUT",
        &uri,
        "application/json",
        "service-secret",
        honest.clone(),
    )
    .await?;
    assert_eq!(response.status(), StatusCode::OK);
    let before = std::fs::read(&path)?;
    for body in [
        honest.replace(
            "\"minCompositeScore\":0.1",
            "\"minCompositeScore\":0.10000000000000001",
        ),
        honest.replace("\"minCompositeScore\":0.1", "\"minCompositeScore\":0.10"),
        honest.replace("https://verifier.example", "https://attacker.example"),
    ] {
        let response = send(
            &router,
            "PUT",
            &uri,
            "application/json",
            "service-secret",
            body,
        )
        .await?;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(std::fs::read(&path)?, before);
    }
    Ok(())
}

#[tokio::test]
async fn ingress_router_preserves_media_auth_method_and_enforces_body_bound(
) -> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("certifications.json");
    let mut state = metrics_state("service-secret");
    state.config.certification_registry_file = Some(path.clone());
    state.config.trusted_certification_keys = certification_keys();
    let router = super::super::build_router(state);
    let honest = serde_json::to_string(&certification()?)?;
    for (method, media, token, body, expected) in [
        (
            "POST",
            "application/json",
            "wrong-token",
            honest.clone(),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "PUT",
            "application/json",
            "service-secret",
            honest.clone(),
            StatusCode::METHOD_NOT_ALLOWED,
        ),
        (
            "POST",
            "text/plain",
            "service-secret",
            honest.clone(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
        ),
        (
            "POST",
            "application/json",
            "service-secret",
            "{".to_owned(),
            StatusCode::BAD_REQUEST,
        ),
        (
            "POST",
            "application/json",
            "service-secret",
            format!("{}{honest}", " ".repeat(1024 * 1024)),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
    ] {
        let response = send(&router, method, CERTIFICATIONS_PATH, media, token, body).await?;
        assert_eq!(response.status(), expected);
        assert!(!path.exists(), "refused request created a registry");
    }
    let response = send(
        &router,
        "POST",
        CERTIFICATIONS_PATH,
        "application/vnd.chio+json",
        "service-secret",
        honest,
    )
    .await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(CertificationRegistry::load(&path)?.artifacts.len(), 1);
    Ok(())
}

#[tokio::test]
async fn ingress_nested_signed_certification_is_checked_before_network_dispatch(
) -> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("network.json");
    crate::enterprise_federation::CertificationDiscoveryNetwork::default().save(&path)?;
    let before = std::fs::read(&path)?;
    let mut state = metrics_state("service-secret");
    state.config.certification_discovery_file = Some(path.clone());
    state.config.trusted_certification_keys = certification_keys();
    let router = super::super::build_router(state);
    let honest = serde_json::to_string(&CertificationNetworkPublishRequest {
        artifact: certification()?,
        operator_ids: Vec::new(),
    })?;
    let response = send(
        &router,
        "POST",
        CERTIFICATION_DISCOVERY_PATH,
        "application/json",
        "service-secret",
        honest.clone(),
    )
    .await?;
    assert_eq!(response.status(), StatusCode::OK);
    for body in [
        honest.replace("\"target\":{", "\"target\":{\"ignored\":1,\"ignored\":2,"),
        honest.replace(
            "\"target\":{",
            "\"target\":{\"ignored\":0.10000000000000001,",
        ),
        honest.replace("ingress-tool", "tampered-tool"),
    ] {
        let response = send(
            &router,
            "POST",
            CERTIFICATION_DISCOVERY_PATH,
            "application/json",
            "service-secret",
            body,
        )
        .await?;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(std::fs::read(&path)?, before);
    }
    Ok(())
}

#[tokio::test]
async fn ingress_unsigned_simulation_accepts_ordinary_decimals_and_rejects_duplicates(
) -> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("receipts.sqlite3");
    let store = Arc::new(SqliteReceiptStore::open(&path)?);
    let mut state = metrics_state("service-secret");
    state.config.receipt_db_path = Some(path);
    state.receipt_store = Some(store);
    let router = super::super::build_router(state);
    let request = UnderwritingSimulationRequest {
        query: UnderwritingPolicyInputQuery {
            agent_subject: Some("ingress-agent".into()),
            ..Default::default()
        },
        policy: UnderwritingDecisionPolicy::default(),
    };
    let ordinary = serde_json::to_string(&request)?.replace(
        "\"reduceCeilingFactor\":0.5",
        "\"reduceCeilingFactor\":0.50",
    );
    assert!(ordinary.contains("0.50"));
    let response = send(
        &router,
        "POST",
        UNDERWRITING_SIMULATION_PATH,
        "application/json",
        "service-secret",
        ordinary.clone(),
    )
    .await?;
    let status = response.status();
    let response_body = axum::body::to_bytes(response.into_body(), 1024 * 1024).await?;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&response_body)
    );
    let report: UnderwritingSimulationReport = serde_json::from_slice(&response_body)?;
    assert_eq!(
        report.input.filters.agent_subject.as_deref(),
        Some("ingress-agent")
    );
    let body = ordinary.replace(
        "\"policy\":{",
        "\"policy\":{\"ignored\":0.10,\"ignored\":1.0,",
    );
    let response = send(
        &router,
        "POST",
        UNDERWRITING_SIMULATION_PATH,
        "application/json",
        "service-secret",
        body,
    )
    .await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    Ok(())
}

#[tokio::test]
async fn ingress_body_limits_preserve_route_exceptions_and_stop_streams(
) -> Result<(), Box<dyn std::error::Error>> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let router = super::super::build_router(metrics_state("service-secret"));
    // The special receipt/import caps still reach typed validation above 1 MiB.
    // The body is deliberately an invalid DTO, so no receipt or import is written.
    for path in [
        TOOL_RECEIPTS_PATH,
        CHILD_RECEIPTS_PATH,
        EVIDENCE_IMPORT_PATH,
    ] {
        let response = send(
            &router,
            "POST",
            path,
            "application/json",
            "service-secret",
            format!("{}{{}}", " ".repeat(1024 * 1024)),
        )
        .await?;
        assert_eq!(
            response.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{path}"
        );
    }
    let response = send(
        &router,
        "POST",
        AUTHORITY_KEY_LOG_SYNC_PATH,
        "application/json",
        "service-secret",
        format!("{}{{}}", " ".repeat(4096)),
    )
    .await?;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let polls = Arc::new(AtomicUsize::new(0));
    let observed = polls.clone();
    let stream = futures_util::stream::repeat_with(move || {
        observed.fetch_add(1, Ordering::SeqCst);
        Ok::<_, std::io::Error>(axum::body::Bytes::from(vec![b' '; 256 * 1024]))
    });
    let request = Request::builder()
        .method("POST")
        .uri(CERTIFICATIONS_PATH)
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, "Bearer service-secret")
        .body(Body::from_stream(stream))?;
    let response = router.clone().oneshot(request).await?;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(polls.load(Ordering::SeqCst), 5);
    let failed_stream = futures_util::stream::once(async {
        Err::<axum::body::Bytes, _>(std::io::Error::other("untrusted transport details"))
    });
    let request = Request::builder()
        .method("POST")
        .uri(CERTIFICATIONS_PATH)
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, "Bearer service-secret")
        .body(Body::from_stream(failed_stream))?;
    let response = router.oneshot(request).await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let error = axum::body::to_bytes(response.into_body(), 4096).await?;
    assert!(!String::from_utf8_lossy(&error).contains("untrusted transport details"));
    Ok(())
}

/// A registry holding one entry from the fixture certifier, which
/// `test_fixtures::trusted` pins, and one from a certifier no set pins.
/// Returns the pinned and the unpinned artifact ids.
fn pinned_and_unpinned_registry(
    path: &std::path::Path,
) -> Result<(String, String), Box<dyn std::error::Error>> {
    use crate::certify::test_fixtures::{
        artifact, artifact_signed_by, published_entry, untrusted_signer, CHECKED_AT,
    };
    let pinned = published_entry(artifact("pinned-tool", 0)?, CHECKED_AT + 1)?;
    let unpinned = published_entry(
        artifact_signed_by("unpinned-tool", 0, &untrusted_signer())?,
        CHECKED_AT + 2,
    )?;
    let ids = (pinned.artifact_id.clone(), unpinned.artifact_id.clone());
    let mut registry = crate::certify::CertificationRegistry::default();
    for entry in [pinned, unpinned] {
        registry.artifacts.insert(entry.artifact_id.clone(), entry);
    }
    registry.save(path)?;
    Ok(ids)
}

fn read_route_state(
    path: &std::path::Path,
    trusted: crate::certify::TrustedCertificationKeys,
) -> TrustServiceState {
    let mut state = metrics_state("service-secret");
    state.config.certification_registry_file = Some(path.to_path_buf());
    state.config.advertise_url = Some("https://registry.example".to_string());
    state.config.trusted_certification_keys = trusted;
    state
}

/// GETs `uri`, with the service token when `token` is set, and returns the
/// JSON body of a 200 response.
async fn read_json(
    router: &Router,
    uri: &str,
    token: Option<&str>,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let mut request = Request::builder().method("GET").uri(uri);
    if let Some(token) = token {
        request = request.header(AUTHORIZATION, format!("Bearer {token}"));
    }
    let response = router.clone().oneshot(request.body(Body::empty())?).await?;
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024).await?;
    let body: serde_json::Value = serde_json::from_slice(&body)?;
    assert_eq!(status, StatusCode::OK, "{uri}: {body}");
    Ok(body)
}

/// Every certification entry and event each read route returns, as
/// (artifact id, entry or event JSON).
async fn read_route_entries(
    router: &Router,
    ids: &(String, String),
) -> Result<Vec<(String, serde_json::Value)>, Box<dyn std::error::Error>> {
    let token = Some("service-secret");
    let mut seen = Vec::new();
    let list = read_json(router, CERTIFICATIONS_PATH, token).await?;
    for entry in list["artifacts"].as_array().ok_or("list artifacts")? {
        seen.push(("list".to_string(), entry.clone()));
    }
    for id in [&ids.0, &ids.1] {
        let entry = read_json(router, &format!("/v1/certifications/{id}"), token).await?;
        seen.push(("get".to_string(), entry));
    }
    for tool in ["pinned-tool", "unpinned-tool"] {
        for (route, prefix, token) in [
            ("resolve", "/v1/certifications/resolve", token),
            ("public-resolve", "/v1/public/certifications/resolve", None),
        ] {
            let resolution = read_json(router, &format!("{prefix}/{tool}"), token).await?;
            assert_eq!(resolution["state"], "active", "{resolution}");
            seen.push((route.to_string(), resolution["current"].clone()));
        }
    }
    let search = read_json(router, PUBLIC_CERTIFICATION_SEARCH_PATH, None).await?;
    for result in search["results"].as_array().ok_or("search results")? {
        seen.push(("search".to_string(), result["entry"].clone()));
    }
    let transparency = read_json(router, PUBLIC_CERTIFICATION_TRANSPARENCY_PATH, None).await?;
    for event in transparency["events"]
        .as_array()
        .ok_or("transparency events")?
    {
        seen.push(("transparency".to_string(), event.clone()));
    }
    Ok(seen)
}

const ADMIN_READ_ROUTES: [&str; 4] = ["list", "get", "resolve", "public-resolve"];
const PUBLIC_LISTING_ROUTES: [&str; 2] = ["search", "transparency"];

/// Each of `routes` returns both entries, stored `verdict` and `status`
/// unchanged, and `signerPinned` as `expected` gives it for the artifact id.
fn assert_read_routes(
    seen: &[(String, serde_json::Value)],
    routes: &[&str],
    ids: &(String, String),
    expected: impl Fn(&str) -> bool,
) {
    for route in routes {
        let returned = seen
            .iter()
            .filter(|(seen_route, _)| seen_route == route)
            .map(|(_, entry)| entry)
            .collect::<Vec<_>>();
        for id in [&ids.0, &ids.1] {
            let Some(entry) = returned
                .iter()
                .find(|entry| entry["artifactId"] == id.as_str())
            else {
                panic!("{route} omitted {id}");
            };
            assert_eq!(entry["verdict"], "pass", "{route}: {entry}");
            assert_eq!(entry["status"], "active", "{route}: {entry}");
            assert_eq!(
                entry["signerPinned"],
                serde_json::Value::Bool(expected(id.as_str())),
                "{route}: {entry}"
            );
        }
    }
}

#[tokio::test]
async fn list_get_resolve_report_signer_pinned() -> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("certifications.json");
    let ids = pinned_and_unpinned_registry(&path)?;
    let router = super::super::build_router(read_route_state(
        &path,
        crate::certify::test_fixtures::trusted(),
    ));
    let seen = read_route_entries(&router, &ids).await?;
    assert_read_routes(&seen, &ADMIN_READ_ROUTES, &ids, |id| id == ids.0);
    Ok(())
}

#[tokio::test]
async fn public_search_and_transparency_report_signer_pinned(
) -> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("certifications.json");
    let ids = pinned_and_unpinned_registry(&path)?;
    let router = super::super::build_router(read_route_state(
        &path,
        crate::certify::test_fixtures::trusted(),
    ));
    let seen = read_route_entries(&router, &ids).await?;
    assert_read_routes(&seen, &PUBLIC_LISTING_ROUTES, &ids, |id| id == ids.0);
    Ok(())
}

#[tokio::test]
async fn read_routes_report_unpinned_for_every_entry_when_no_key_is_configured(
) -> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("certifications.json");
    let ids = pinned_and_unpinned_registry(&path)?;
    let router = super::super::build_router(read_route_state(
        &path,
        crate::certify::TrustedCertificationKeys::default(),
    ));
    let seen = read_route_entries(&router, &ids).await?;
    assert_read_routes(&seen, &ADMIN_READ_ROUTES, &ids, |_| false);
    assert_read_routes(&seen, &PUBLIC_LISTING_ROUTES, &ids, |_| false);
    Ok(())
}
