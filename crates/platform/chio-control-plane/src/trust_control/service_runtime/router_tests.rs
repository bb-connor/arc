#[path = "router_tests/compacted_replay_tests.rs"]
mod compacted_replay_tests;

#[path = "router_tests/emergency_stop_tests.rs"]
mod emergency_stop_tests;
#[cfg(target_os = "linux")]
#[path = "router_tests/recovery_rpc_tests.rs"]
mod recovery_rpc_tests;

#[cfg(target_os = "linux")]
#[path = "router_tests/public_authority_reads.rs"]
mod public_authority_reads;

use super::super::super::*;
use super::super::budget::build_remote_budget_store;
use super::handle_trust_control_metrics;
use chio_test_support::prelude::*;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[path = "ingress_tests.rs"]
mod ingress_tests;

#[path = "router_tests/queued_wallet_expiry.rs"]
mod queued_wallet_expiry;

#[path = "router_tests/receipt_store_ownership_tests.rs"]
mod receipt_store_ownership_tests;

#[path = "attestation_authentication_tests.rs"]
mod attestation_authentication_tests;

#[cfg(target_os = "linux")]
#[path = "router_tests/behavioral_signing_custody.rs"]
mod behavioral_signing_custody;

#[path = "router_tests/federation_reputation_trust.rs"]
mod federation_reputation_trust;

#[cfg(unix)]
#[path = "router_tests/passport_revocation_feed.rs"]
mod passport_revocation_feed;

fn metrics_state(service_token: &str) -> TrustServiceState {
    let config = TrustServiceConfig {
        transport: Default::default(),
        listen: "127.0.0.1:0".parse().test_unwrap(),
        access: crate::trust_control::caller_credentials::tests::test_access(service_token),
        receipt_trust: TrustServiceConfig::test_receipt_trust(),
        capability_issuance: None,
        sqlite_authority: None,
        receipt_db_path: None,
        receipt_query_snapshot_quota_bytes: 2_147_483_648,
        revocation_db_path: None,
        authority_seed_path: None,
        authority_db_path: None,
        authority_keyring_config_path: None,
        authority_keyring_receipt_anchor_root: None,
        budget_db_path: None,
        cluster_peer_replay_db_path: None,
        joint_authority_db_path: None,
        fiscal_runtime: None,
        enterprise_providers_file: None,
        federation_policies_file: None,
        federation_identity: None,
        runtime_attestation_import_signers_file: None,
        trust_service_attestation_seed_path: None,
        scim_lifecycle_file: None,
        verifier_policies_file: None,
        verifier_challenge_db_path: None,
        passport_statuses_file: None,
        revocation_partners_file: None,
        trusted_partner_issuers_file: None,
        trusted_passport_verifier_policy_keys_file: None,
        trusted_certifier_keys_file: None,
        passport_issuance_offers_file: None,
        certification_registry_file: None,
        certification_discovery_file: None,
        issuance_policy: None,
        runtime_assurance_policy: None,
        advertise_url: None,
        allow_local_peer_urls: true,
        certification_public_metadata_ttl_seconds: 300,
        cluster_sync_interval: Duration::from_millis(25),
        authority_replication_max_future_skew_seconds: 0,
        roster_policy: None,
        capital_authority: None,
        memory_budget: chio_kernel::MemoryBudgetConfig::defaults(),
        finding_market: None,
    };
    TrustServiceState {
        finding_challenge_clock: Arc::new(chio_security_types::clock::SystemClock),
        config,
        authority_keyring: None,
        authority_keyring_seed_path: None,
        stop: TrustStop::process_local(),
        joint_authority_store: None,
        fiscal_runtime: None,
        budget_store: None,
        revocation_store: None,
        passport_revocation_oracle: None,
        partner_revocation_door: Arc::new(crate::trust_control::PartnerRevocationDoor::strict()),
        trusted_partner_issuer_keys: Default::default(),
        runtime_attestation_import_keys: None,
        trust_service_attestation: None,
        trusted_passport_verifier_policy_keys: None,
        trusted_certifier_keys: None,
        receipt_store: None,
        receipt_query_snapshots: None,
        receipt_query_lane: Arc::new(tokio::sync::Semaphore::new(4)),
        evidence_export_lane: Arc::new(tokio::sync::Semaphore::new(1)),
        federation_admission_rate_limiter: Arc::new(Mutex::new(
            FederationAdmissionRateLimiter::default(),
        )),
        cluster: None,
        peer_nonces: None,
        cluster_progress: None,
        leader_forward_lane: Arc::new(tokio::sync::Semaphore::new(1)),
        authority_health_lane: Arc::new(tokio::sync::Semaphore::new(1)),
        authority_inspection_lane: Arc::new(tokio::sync::Semaphore::new(8)),
        operator_registry_write_lane: BlockingLane::new("operator_registry_write", 2),
        public_passport_issuance_lane: BlockingLane::new("public_passport_issuance", 2),
        wallet_entitlement_lane: crate::trust_control::ingress_lanes::wallet_entitlement_lane(),
        public_passport_challenge_lane: Arc::new(tokio::sync::Semaphore::new(
            crate::trust_control::report_rendering::PUBLIC_PASSPORT_CHALLENGE_PERMITS,
        )),
        finding_rail: None,
        finding_purchase_executor: None,
        finding_purchase_execution_lane: Arc::new(tokio::sync::Semaphore::new(1)),
        finding_proof_egress_lane: Arc::new(tokio::sync::Semaphore::new(1)),
        finding_seller_submission_executor: None,
        finding_seller_submission_lane: Arc::new(tokio::sync::Semaphore::new(1)),
        finding_challenge_submission_lane: Arc::new(tokio::sync::Semaphore::new(1)),
        finding_authority_status_resolver: None,
        finding_challenge_executor: None,
    }
}

/// The passport issuer authority every router suite that offers, redeems or
/// publishes passports runs under: a real Capability issuance lineage over a
/// test kernel (verify only; its signer selection refuses) and the fixture
/// passport issuers pinned as one trusted partner, loaded as at startup, and
/// the shared TrustServiceAttestation fixture signer for discovery.
/// Hold it for the test: dropping it withdraws the lineage.
pub(super) struct PinnedPassportIssuers {
    _kernel: chio_kernel::ChioKernel,
    _directory: tempfile::TempDir,
}

/// Installs [`PinnedPassportIssuers`] on `state`. The lineage reads the
/// state's current challenge clock.
pub(super) fn pin_passport_fixture_issuers(
    state: &mut TrustServiceState,
) -> Result<PinnedPassportIssuers, Box<dyn std::error::Error>> {
    let directory = chio_test_support::private_tempdir()?;
    let kernel = crate::build_kernel_with_clock(
        crate::kernel_builder::tests::policy_fixture(),
        crate::kernel_builder::tests::inputs(Keypair::from_seed(&[41; 32]))?,
        Arc::clone(&state.finding_challenge_clock),
    )?;
    state.config.capability_issuance = Some(Arc::new(
        crate::issuance::CapabilityIssuanceSource::new(&kernel, || {
            Err(chio_kernel::KernelError::UntrustedIssuer)
        }),
    ));
    let issuers = crate::passport_verifier::test_fixtures::FIXTURE_ISSUER_SEEDS
        .iter()
        .map(|seed| Keypair::from_seed(&[*seed; 32]).public_key().to_text())
        .collect::<Vec<_>>();
    let pins = directory.path().join("trusted-partner-issuers.json");
    std::fs::write(
        &pins,
        serde_json::to_vec(&serde_json::json!({
            "partners": [{
                "partnerId": "passport-fixture-issuers",
                "issuerPublicKeys": issuers,
            }],
        }))?,
    )?;
    state.config.trusted_partner_issuers_file = Some(pins);
    state.trusted_partner_issuer_keys =
        crate::trust_control::load_trusted_partner_issuers(&state.config)?;
    state.trust_service_attestation =
        Some(crate::trust_control::attestation_import_signers::test_fixture::attestation());
    Ok(PinnedPassportIssuers {
        _kernel: kernel,
        _directory: directory,
    })
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn admission_authority_authenticates_before_reading_the_body(
) -> Result<(), Box<dyn std::error::Error>> {
    use tower::ServiceExt;
    let request = axum::http::Request::builder()
        .method("POST")
        .uri(INTERNAL_ADMISSION_AUTHORITY_PATH)
        .header("content-type", "application/json")
        .body(axum::body::Body::from_stream(
            futures_util::stream::pending::<Result<axum::body::Bytes, std::convert::Infallible>>(),
        ))?;
    let response = tokio::time::timeout(
        Duration::from_secs(1),
        super::build_internal_router(metrics_state("service-secret")).oneshot(request),
    )
    .await??;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn retained_hold_route_requires_service_auth_and_the_current_owner(
) -> Result<(), Box<dyn std::error::Error>> {
    use super::super::admission_authority::handle_admission_authority;
    use chio_store_sqlite::SqliteAuthorityStore;

    let temp = crate::durable_admission::private_tempdir()?;
    let database = temp.path().join("authority.sqlite3");
    let locks = temp.path().join("locks");
    std::fs::create_dir(&locks)?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&locks, std::fs::Permissions::from_mode(0o700))?;
    SqliteAuthorityStore::provision(&database, &locks)?;
    let authority = Arc::new(SqliteAuthorityStore::open_serving_with_clock(
        &database,
        &locks,
        chio_test_support::clock::clock(),
    )?);
    let fence = authority.mutation_fence();
    let mut state = metrics_state("service-secret");
    state.joint_authority_store = Some(authority);
    let request = AdmissionAuthorityRequest::new(
        Some(fence.clone()),
        AdmissionAuthorityAction::LoadBudgetHold,
        &RetainedBudgetHoldRequest {
            hold_id: "absent-hold".to_owned(),
        },
    )?;
    let unauthorized = handle_admission_authority(
        State(state.clone()),
        axum::http::Request::builder()
            .body(axum::body::Body::from("invalid JSON must not be parsed"))?,
    )
    .await;
    assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);
    for current in [false, true] {
        let mut request = request.clone();
        if !current {
            request
                .expected_fence
                .as_mut()
                .ok_or("missing fence")?
                .owner_epoch += 1;
        }
        let response = handle_admission_authority(
            State(state.clone()),
            axum::http::Request::builder()
                .header(AUTHORIZATION, "Bearer service-secret")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(serde_json::to_vec(&request)?))?,
        )
        .await;
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024).await?;
        let response: AdmissionAuthorityResponse = serde_json::from_slice(&body)?;
        if current {
            assert!(response.error.is_none());
            assert_eq!(
                response.result.ok_or("missing authoritative result")?.value,
                serde_json::Value::Null
            );
        } else {
            assert!(response.result.is_none());
            assert_eq!(
                response.error.ok_or("missing fence rejection")?.code,
                AdmissionAuthorityErrorCode::Fenced
            );
        }
    }
    Ok(())
}

/// No pinned verifier policy signer set refuses every registry verifier
/// policy with the named unconfigured error.
#[test]
fn verifier_policy_signers_unconfigured_refuse_with_the_named_error() {
    let state = metrics_state("service-secret");
    let error = state.passport_verifier_policy_keys().test_unwrap_err();
    assert!(
        error
            .to_string()
            .contains(crate::passport_verifier::PASSPORT_VERIFIER_POLICY_SIGNERS_UNCONFIGURED),
        "{error}"
    );
}

/// Missing pinned policy signers are server configuration: the verifier
/// policy upsert answers the named 503 and leaves the registry file absent.
#[tokio::test]
async fn verifier_policy_upsert_without_pinned_signers_is_the_named_503(
) -> Result<(), Box<dyn std::error::Error>> {
    let directory = chio_test_support::private_tempdir()?;
    let path = directory.path().join("verifier-policies.json");
    let mut state = metrics_state("service-secret");
    state.config.verifier_policies_file = Some(path.clone());
    let document = chio_credentials::create_signed_passport_verifier_policy(
        &chio_core::crypto::RoleSigner::new(
            chio_core::crypto::AuthorityRole::Subject,
            Arc::new(chio_core::Keypair::from_seed(&[73; 32])),
        ),
        "policy-unconfigured",
        "verifier",
        1_730_000_000,
        1_730_003_600,
        chio_credentials::PassportVerifierPolicy::default(),
    )?;
    let mut headers = HeaderMap::new();
    headers.insert(AUTHORIZATION, "Bearer service-secret".parse()?);
    let response = crate::trust_control::handle_upsert_verifier_policy(
        State(state),
        axum::extract::Path("policy-unconfigured".to_string()),
        headers,
        axum::Json(document),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = axum::body::to_bytes(response.into_body(), 64 * 1024).await?;
    assert!(
        String::from_utf8_lossy(&body)
            .contains(crate::passport_verifier::PASSPORT_VERIFIER_POLICY_SIGNERS_UNCONFIGURED),
        "{}",
        String::from_utf8_lossy(&body)
    );
    assert!(!path.exists());
    Ok(())
}

/// The /metrics route shares the trust-control listener and must fail closed.
/// An unauthenticated scrape is rejected with 401 rather than exposing
/// operational counters and guard labels.
#[tokio::test]
async fn trust_control_metrics_rejects_unauthenticated_request() {
    let state = metrics_state("service-secret");
    let response = handle_trust_control_metrics(State(state), HeaderMap::new()).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn authority_key_log_sync_requires_service_auth_and_a_keyring() {
    let state = metrics_state("service-secret");
    let request = AuthorityKeyLogSyncRequest { base: None };
    let unauthorized = super::handle_authority_key_log_sync(
        State(state.clone()),
        HeaderMap::new(),
        Json(request.clone()),
    )
    .await;
    assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);

    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_static("Bearer service-secret"),
    );
    let unavailable =
        super::handle_authority_key_log_sync(State(state), headers, Json(request)).await;
    assert_eq!(unavailable.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn fiscal_runtime_status_is_authenticated_and_disabled_by_default() {
    let state = metrics_state("service-secret");
    let unauthorized = handle_fiscal_runtime_status(State(state.clone()), HeaderMap::new()).await;
    assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);

    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_static("Bearer service-secret"),
    );
    let disabled = handle_fiscal_runtime_status(State(state), headers).await;
    assert_eq!(disabled.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn fiscal_marketplace_consumers_require_auth_and_a_runtime() {
    let state = metrics_state("service-secret");
    let price = FiscalMarketplacePriceRequest {
        base: chio_appraisal::MarketplaceBasePrice::new(1_000, "USD"),
        context: chio_appraisal::MarketplacePricingContext::new(
            "tenant-a",
            chio_appraisal::MarketplaceReputationTier::Tier1,
        ),
    };
    let unauthorized =
        handle_fiscal_marketplace_price(State(state.clone()), HeaderMap::new(), Json(price)).await;
    assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);

    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_static("Bearer service-secret"),
    );
    let disabled = handle_fiscal_marketplace_credit_limit(
        State(state),
        headers,
        Json(FiscalMarketplaceCreditLimitRequest {
            tenant_id: "tenant-a".to_owned(),
            currency: "USD".to_owned(),
        }),
    )
    .await;
    assert_eq!(disabled.status(), StatusCode::CONFLICT);
}

#[test]
fn fiscal_marketplace_credit_limit_rejects_client_trust_claims() {
    let request = serde_json::json!({
        "tenant_id": "tenant-a",
        "currency": "USD",
        "reputation_tier": "tier3",
        "publisher_revoked": false,
    });
    assert!(serde_json::from_value::<FiscalMarketplaceCreditLimitRequest>(request).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn standalone_holds_use_exact_versioned_rich_lifecycle(
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use chio_security_types::clock::{
        Clock, ClockError, ClockReading, MonotonicInstant, UnixMillis,
    };
    use std::sync::atomic::{AtomicU64, Ordering};

    struct StandaloneBudgetClock(AtomicU64);
    impl Clock for StandaloneBudgetClock {
        fn read(&self) -> Result<ClockReading, ClockError> {
            let seconds = self.0.load(Ordering::SeqCst);
            Ok(ClockReading::new(
                UnixMillis::from_secs(seconds)?,
                MonotonicInstant::from_nanos(
                    seconds
                        .checked_mul(1_000_000_000)
                        .ok_or(ClockError::Overflow)?,
                ),
            ))
        }
    }

    let temp = crate::durable_admission::private_tempdir()?;
    let clock = Arc::new(StandaloneBudgetClock(AtomicU64::new(1_000)));
    let sqlite = Arc::new(SqliteBudgetStore::open_with_clock(
        temp.path().join("standalone-budget.sqlite3"),
        clock.clone(),
    )?);
    let mut state = metrics_state("service-secret");
    state.budget_store = Some(sqlite.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    let server =
        tokio::spawn(async move { axum::serve(listener, super::build_router(state)).await });

    let lifecycle = tokio::task::spawn_blocking(move || {
        let store = build_remote_budget_store(&url, "service-secret")?;
        let authorize = |hold_id: &str| {
            store.authorize_budget_hold(BudgetAuthorizeHoldRequest {
                capability_id: "standalone-rich".to_string(),
                grant_index: 0,
                max_invocations: None,
                invocation_quotas: Vec::new(),
                cumulative_approval: None,
                admission_binding: None,
                requested_exposure_units: 100,
                max_cost_per_invocation: Some(100),
                max_total_cost_units: Some(500),
                hold_id: Some(hold_id.to_string()),
                event_id: Some(format!("{hold_id}:authorize")),
                authority: None,
            })
        };

        let capture_hold = "standalone-capture";
        let BudgetAuthorizeHoldDecision::Authorized(authorized) = authorize(capture_hold)? else {
            return Err(std::io::Error::other("standalone capture hold was not authorized").into());
        };
        assert!(authorized.admission_binding.is_none());
        let authorization_usage = store
            .get_usage("standalone-rich", 0)?
            .ok_or_else(|| std::io::Error::other("authorization usage was not cached"))?;
        let authorization_projection = sqlite
            .usage_projection_for_event_id("standalone-capture:authorize")?
            .ok_or_else(|| std::io::Error::other("authorization projection was not durable"))?;
        assert_eq!(authorization_projection.updated_at, 1_000);
        clock.0.store(1_002, Ordering::SeqCst);
        let capture = store.capture_invocation_reservations(BudgetCaptureInvocationRequest {
            capability_id: "standalone-rich".to_string(),
            grant_index: 0,
            hold_id: capture_hold.to_string(),
            event_id: format!("{capture_hold}:capture-invocation"),
            trusted_time: None,
            authority: None,
        }).inspect_err(|error| {
            eprintln!("capture failed: {error}; cached authorization={authorization_usage:?}; durable authorization={authorization_projection:?}");
        })?;
        let capture = match capture {
            BudgetInvocationCaptureDecision::Captured(mutation) => mutation,
            BudgetInvocationCaptureDecision::AlreadyCaptured(_) => {
                return Err(std::io::Error::other("fresh capture replayed").into())
            }
        };
        assert!(capture.admission_binding.is_none());
        assert_eq!(capture.invocation_state, BudgetInvocationState::Captured);
        assert_eq!(
            capture.metadata.event_id.as_deref(),
            Some("standalone-capture:capture-invocation")
        );
        let capture_commit = capture
            .metadata
            .budget_commit_index
            .ok_or_else(|| std::io::Error::other("capture omitted commit"))?;
        let capture_usage = store
            .get_usage("standalone-rich", 0)?
            .ok_or_else(|| std::io::Error::other("capture usage was not cached"))?;
        assert_eq!(capture_usage.seq, authorization_usage.seq);
        assert_eq!(capture_usage.updated_at, authorization_usage.updated_at);
        assert!(capture_usage.seq < capture_commit);
        assert_eq!(authorization_usage, authorization_projection);
        assert_eq!(capture_usage, authorization_projection);
        let capture_event = sqlite
            .mutation_event_for_event_id("standalone-capture:capture-invocation")?
            .ok_or_else(|| std::io::Error::other("capture event was not durable"))?;
        assert_eq!(capture_event.recorded_at, 1_002);
        assert_eq!(capture_event.event_seq, capture_commit);
        assert_eq!(capture_event.usage_seq, Some(authorization_projection.seq));

        let release_hold = "standalone-release";
        assert!(matches!(
            authorize(release_hold)?,
            BudgetAuthorizeHoldDecision::Authorized(_)
        ));
        let release = store.release_budget_hold(BudgetReleaseHoldRequest {
            capability_id: "standalone-rich".to_string(),
            grant_index: 0,
            released_exposure_units: 25,
            hold_id: Some(release_hold.to_string()),
            event_id: Some(format!("{release_hold}:release")),
            authority: None,
        })?;
        assert!(release.admission_binding.is_none());
        assert_eq!(release.exposure_units, 25);

        let reverse_hold = "standalone-reverse";
        assert!(matches!(
            authorize(reverse_hold)?,
            BudgetAuthorizeHoldDecision::Authorized(_)
        ));
        let reverse = store.reverse_budget_hold(BudgetReverseHoldRequest {
            capability_id: "standalone-rich".to_string(),
            grant_index: 0,
            reversed_exposure_units: 100,
            hold_id: Some(reverse_hold.to_string()),
            event_id: Some(format!("{reverse_hold}:reverse")),
            expected_cumulative_approval_state: None,
            authority: None,
        })?;
        assert!(reverse.admission_binding.is_none());
        assert_eq!(reverse.invocation_state, BudgetInvocationState::Reversed);

        let reconcile_hold = "standalone-reconcile";
        assert!(matches!(
            authorize(reconcile_hold)?,
            BudgetAuthorizeHoldDecision::Authorized(_)
        ));
        store.capture_invocation_reservations(BudgetCaptureInvocationRequest {
            capability_id: "standalone-rich".to_string(),
            grant_index: 0,
            hold_id: reconcile_hold.to_string(),
            event_id: format!("{reconcile_hold}:capture-invocation"),
            trusted_time: None,
            authority: None,
        })?;
        let reconcile = store.reconcile_budget_hold(BudgetReconcileHoldRequest {
            capability_id: "standalone-rich".to_string(),
            grant_index: 0,
            exposed_cost_units: 100,
            realized_spend_units: 75,
            hold_id: Some(reconcile_hold.to_string()),
            event_id: Some(format!("{reconcile_hold}:reconcile")),
            authority: None,
        })?;
        assert!(reconcile.admission_binding.is_none());
        assert_eq!(reconcile.monetary_state, BudgetMonetaryState::Reconciled);
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    })
    .await?;
    lifecycle?;
    server.abort();
    Ok(())
}

#[tokio::test]
async fn versioned_rich_lifecycle_does_not_mutate_peer_cluster_follower(
) -> Result<(), Box<dyn std::error::Error>> {
    let temp = crate::durable_admission::private_tempdir()?;
    let sqlite = Arc::new(SqliteBudgetStore::open(
        temp.path().join("cluster-budget.sqlite3"),
    )?);
    assert!(matches!(
        sqlite.authorize_budget_hold(BudgetAuthorizeHoldRequest {
            capability_id: "cluster-rich".to_string(),
            grant_index: 0,
            max_invocations: None,
            invocation_quotas: Vec::new(),
            cumulative_approval: None,
            admission_binding: None,
            requested_exposure_units: 10,
            max_cost_per_invocation: Some(10),
            max_total_cost_units: Some(10),
            hold_id: Some("cluster-hold".to_string()),
            event_id: Some("cluster-hold:authorize".to_string()),
            authority: None,
        })?,
        BudgetAuthorizeHoldDecision::Authorized(_)
    ));
    let mut state = metrics_state("service-secret");
    state.budget_store = Some(sqlite.clone());
    crate::trust_control::caller_credentials::tests::set_test_peers_with_secret(
        &mut state.config,
        "service-secret",
        "http://127.0.0.1:3200",
        &["http://127.0.0.1:3300"],
    );
    state.cluster = crate::trust_control::cluster::build_cluster_state(
        &state.config,
        state.config.listen,
        state.finding_challenge_clock.clone(),
    )?;
    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_static("Bearer service-secret"),
    );
    let response = super::handle_structured_budget_capture_invocation(
        State(state),
        headers,
        Json(StructuredBudgetCaptureInvocationRequest {
            schema: STRUCTURED_BUDGET_REQUEST_SCHEMA.to_string(),
            capability_id: "cluster-rich".to_string(),
            grant_index: 0,
            hold_id: "cluster-hold".to_string(),
            event_id: "cluster-hold:capture-invocation".to_string(),
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = axum::body::to_bytes(response.into_body(), 64 * 1024).await?;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body)?,
        serde_json::json!({
            "error": "cluster quorum is unavailable for trust-control writes"
        })
    );
    assert!(sqlite
        .mutation_event_for_event_id("cluster-hold:capture-invocation")?
        .is_none());
    Ok(())
}

#[tokio::test]
async fn joint_authority_refuses_peer_cluster_replication() -> Result<(), Box<dyn std::error::Error>>
{
    use super::super::admission_authority::handle_admission_authority;

    let temp = crate::durable_admission::private_tempdir()?;
    let database = temp.path().join("authority.sqlite3");
    let locks = temp.path().join("locks");
    crate::create_private_directory(&locks)?;
    SqliteAuthorityStore::provision(&database, &locks)?;
    let authority = Arc::new(SqliteAuthorityStore::open_serving_with_clock(
        &database,
        &locks,
        chio_test_support::clock::clock(),
    )?);
    let fence = authority.mutation_fence();
    let mut state = metrics_state("service-secret");
    state.joint_authority_store = Some(authority);
    crate::trust_control::caller_credentials::tests::set_test_peers_with_secret(
        &mut state.config,
        "service-secret",
        "http://127.0.0.1:3200",
        &["http://127.0.0.1:3300"],
    );
    state.cluster = crate::trust_control::cluster::build_cluster_state(
        &state.config,
        state.config.listen,
        state.finding_challenge_clock.clone(),
    )?;
    let refusal = "joint budget and revocation authority cannot run with peer cluster replication";
    assert_eq!(state.optional_budget_store().err(), Some(refusal));
    assert_eq!(state.optional_revocation_store().err(), Some(refusal));

    let request = AdmissionAuthorityRequest::new(
        Some(fence),
        AdmissionAuthorityAction::LoadBudgetHold,
        &RetainedBudgetHoldRequest {
            hold_id: "cluster-hold".to_owned(),
        },
    )?;
    let response = handle_admission_authority(
        State(state),
        axum::http::Request::builder()
            .header(AUTHORIZATION, "Bearer service-secret")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(serde_json::to_vec(&request)?))?,
    )
    .await;
    let body = axum::body::to_bytes(response.into_body(), 64 * 1024).await?;
    let response: AdmissionAuthorityResponse = serde_json::from_slice(&body)?;
    assert!(response.result.is_none());
    assert_eq!(
        response.error,
        Some(AdmissionAuthorityWireError {
            code: AdmissionAuthorityErrorCode::Unavailable,
            message: "joint admission authority cannot run with peer cluster replication"
                .to_owned(),
            compacted_raw: None,
        })
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_structured_denial_has_no_invented_usage_sequence_or_cache_mutation(
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let temp = tempfile::tempdir()?;
    crate::create_private_directory(temp.path())?;
    let database = temp.path().join("denied-authority.sqlite3");
    let lock_root = temp.path().join("locks");
    crate::create_private_directory(&lock_root)?;
    SqliteAuthorityStore::provision(&database, &lock_root)?;
    let joint = Arc::new(SqliteAuthorityStore::open_serving_with_clock(
        &database,
        &lock_root,
        chio_test_support::clock::clock(),
    )?);
    let mut state = metrics_state("service-secret");
    state.joint_authority_store = Some(joint.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    let server =
        tokio::spawn(async move { axum::serve(listener, super::build_router(state)).await });

    tokio::task::spawn_blocking(move || {
        let store = build_remote_budget_store(&url, "service-secret")?;
        let revocation_set =
            CanonicalRevocationSet::canonicalize(vec!["denied-composite".to_string()])?;
        let request = |hold_id: &str, operation_id: &str| BudgetAuthorizeHoldRequest {
            capability_id: "denied-composite".to_string(),
            grant_index: 0,
            max_invocations: Some(1),
            invocation_quotas: vec![BudgetInvocationQuota {
                key: BudgetQuotaKey::grant("denied-composite", 0),
                max_invocations: 1,
            }],
            cumulative_approval: None,
            admission_binding: Some(BudgetAdmissionBinding {
                operation_id: operation_id.to_string(),
                revocation_set: revocation_set.clone(),
                authorization_artifact_digests: vec!["a".repeat(64)],
                last_observed_revocation: None,
                supplemental_verifier_id: None,
                supplemental_verifier_config_digest: None,
                supplemental_authorization_artifact_digest: None,
                supplemental_authorization_expires_at: None,
            }),
            requested_exposure_units: 10,
            max_cost_per_invocation: Some(10),
            max_total_cost_units: Some(20),
            hold_id: Some(hold_id.to_string()),
            event_id: Some(format!("{hold_id}:authorize")),
            authority: None,
        };
        assert!(matches!(
            store.authorize_budget_hold(request("denied-prefill", "prefill-operation"))?,
            BudgetAuthorizeHoldDecision::Authorized(_)
        ));
        let cached_before = store
            .get_usage("denied-composite", 0)?
            .ok_or_else(|| std::io::Error::other("authorized usage was not cached"))?;
        let denied_request = request("denied-hold", "denied-operation");
        for decision in [
            store.authorize_budget_hold(denied_request.clone())?,
            store.authorize_budget_hold(denied_request)?,
        ] {
            let BudgetAuthorizeHoldDecision::Denied(denied) = decision else {
                return Err(std::io::Error::other("exhausted quota was not denied").into());
            };
            assert_eq!(denied.invocation_count_after, 1);
            assert_eq!(denied.committed_cost_units_after, 10);
        }
        let cached_after = store
            .get_usage("denied-composite", 0)?
            .ok_or_else(|| std::io::Error::other("authorized cache disappeared"))?;
        assert_eq!(cached_after.seq, cached_before.seq);
        assert_eq!(
            cached_after.invocation_count,
            cached_before.invocation_count
        );
        assert_eq!(
            cached_after.total_cost_exposed,
            cached_before.total_cost_exposed
        );
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    })
    .await??;

    let event = joint
        .budget_store()
        .mutation_event_for_event_id("denied-hold:authorize")?
        .ok_or_else(|| std::io::Error::other("denial event was not durable"))?;
    assert!(event.usage_seq.is_none());
    assert_eq!(event.invocation_count_after, 1);
    assert_eq!(event.total_cost_exposed_after, 10);
    assert_eq!(
        joint
            .budget_store()
            .list_mutation_events(10, Some("denied-composite"), Some(0))?
            .into_iter()
            .filter(|event| event.event_id == "denied-hold:authorize")
            .count(),
        1
    );
    server.abort();
    Ok(())
}

/// A scrape presenting the configured service token is served (200).
#[tokio::test]
async fn trust_control_metrics_accepts_valid_service_token() {
    let state = metrics_state("service-secret");
    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_static("Bearer service-secret"),
    );
    let response = handle_trust_control_metrics(State(state), headers).await;
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn v1_lifecycle_uses_joint_store_when_standalone_handle_is_mismatched(
) -> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::tempdir()?;
    crate::create_private_directory(temp.path())?;
    let database = temp.path().join("joint.sqlite3");
    let lock_root = temp.path().join("locks");
    crate::create_private_directory(&lock_root)?;
    SqliteAuthorityStore::provision(&database, &lock_root)?;
    let joint = Arc::new(SqliteAuthorityStore::open_serving_with_clock(
        &database,
        &lock_root,
        chio_test_support::clock::clock(),
    )?);
    let standalone = Arc::new(SqliteBudgetStore::open(
        temp.path().join("standalone-budget.sqlite3"),
    )?);
    let standalone_revocations = Arc::new(SqliteRevocationStore::open(
        temp.path().join("standalone-revocations.sqlite3"),
    )?);
    let fence = joint.mutation_fence();
    let authority = BudgetEventAuthority {
        authority_id: fence.store_uuid,
        lease_id: fence.lease_id,
        lease_epoch: fence.owner_epoch,
    };
    let capability_id = "joint-capability";
    let hold_id = "joint-hold";
    let quota = BudgetInvocationQuota {
        key: BudgetQuotaKey::grant(capability_id, 0),
        max_invocations: 1,
    };
    let joint_budget = joint.budget_store();
    let decision = joint_budget.authorize_budget_hold(BudgetAuthorizeHoldRequest {
        capability_id: capability_id.to_string(),
        grant_index: 0,
        max_invocations: Some(1),
        invocation_quotas: vec![quota],
        cumulative_approval: None,
        admission_binding: Some(BudgetAdmissionBinding {
            operation_id: "joint-operation".to_string(),
            revocation_set: CanonicalRevocationSet::canonicalize(vec![capability_id.to_string()])?,
            authorization_artifact_digests: vec!["a".repeat(64)],
            last_observed_revocation: None,
            supplemental_verifier_id: None,
            supplemental_verifier_config_digest: None,
            supplemental_authorization_artifact_digest: None,
            supplemental_authorization_expires_at: None,
        }),
        requested_exposure_units: 10,
        max_cost_per_invocation: Some(10),
        max_total_cost_units: Some(10),
        hold_id: Some(hold_id.to_string()),
        event_id: Some("joint-hold:authorize".to_string()),
        authority: Some(authority),
    })?;
    assert!(matches!(
        decision,
        BudgetAuthorizeHoldDecision::Authorized(_)
    ));

    let mut state = metrics_state("service-secret");
    state.joint_authority_store = Some(joint.clone());
    state.budget_store = Some(standalone.clone());
    state.revocation_store = Some(standalone_revocations.clone());
    state
        .revocation_store()
        .map_err(|_| std::io::Error::other("joint revocation store was unavailable"))?
        .revoke("joint-revocation")?;
    assert!(
        joint
            .revocation_store()
            .observe_revocation("joint-revocation")?
            .revoked
    );
    assert!(
        !standalone_revocations
            .observe_revocation("joint-revocation")?
            .revoked
    );
    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_static("Bearer service-secret"),
    );
    let response = handle_capture_invocation(
        State(state),
        headers,
        Json(CaptureInvocationRequest {
            capability_id: capability_id.to_string(),
            grant_index: 0,
            hold_id: hold_id.to_string(),
            event_id: "joint-hold:capture".to_string(),
        }),
    )
    .await;
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await?;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let response: CaptureInvocationResponse = serde_json::from_slice(&body)?;
    let projection = response
        .structured_projection
        .as_ref()
        .ok_or_else(|| std::io::Error::other("missing structured projection"))?;
    let event_commit = projection
        .projection
        .metadata
        .budget_commit_index
        .ok_or_else(|| std::io::Error::other("missing capture event commit"))?;
    assert_ne!(response.usage_seq, Some(event_commit));
    assert_eq!(
        response
            .budget_authority
            .as_ref()
            .and_then(|authority| authority.budget_commit_index),
        Some(event_commit)
    );
    assert!(standalone.get_usage(capability_id, 0)?.is_none());
    assert_eq!(
        joint_budget
            .get_usage(capability_id, 0)?
            .map(|usage| usage.invocation_count),
        Some(1)
    );
    Ok(())
}

#[tokio::test]
async fn v1_lifecycle_uses_current_joint_epoch_after_restart(
) -> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::tempdir()?;
    crate::create_private_directory(temp.path())?;
    let database = temp.path().join("joint-restart.sqlite3");
    let lock_root = temp.path().join("locks");
    crate::create_private_directory(&lock_root)?;
    SqliteAuthorityStore::provision(&database, &lock_root)?;
    let first = SqliteAuthorityStore::open_serving_with_clock(
        &database,
        &lock_root,
        chio_test_support::clock::clock(),
    )?;
    let first_fence = first.mutation_fence();
    let capability_id = "restart-capability";
    let hold_id = "restart-hold";
    let first_budget = first.budget_store();
    assert!(matches!(
        first_budget.authorize_budget_hold(BudgetAuthorizeHoldRequest {
            capability_id: capability_id.to_string(),
            grant_index: 0,
            max_invocations: Some(1),
            invocation_quotas: vec![BudgetInvocationQuota {
                key: BudgetQuotaKey::grant(capability_id, 0),
                max_invocations: 1,
            }],
            cumulative_approval: None,
            admission_binding: Some(BudgetAdmissionBinding {
                operation_id: "restart-operation".to_string(),
                revocation_set: CanonicalRevocationSet::canonicalize(vec![
                    capability_id.to_string(),
                ])?,
                authorization_artifact_digests: vec!["b".repeat(64)],
                last_observed_revocation: None,
                supplemental_verifier_id: None,
                supplemental_verifier_config_digest: None,
                supplemental_authorization_artifact_digest: None,
                supplemental_authorization_expires_at: None,
            }),
            requested_exposure_units: 10,
            max_cost_per_invocation: Some(10),
            max_total_cost_units: Some(10),
            hold_id: Some(hold_id.to_string()),
            event_id: Some("restart-hold:authorize".to_string()),
            authority: Some(BudgetEventAuthority {
                authority_id: first_fence.store_uuid.clone(),
                lease_id: first_fence.lease_id,
                lease_epoch: first_fence.owner_epoch,
            }),
        })?,
        BudgetAuthorizeHoldDecision::Authorized(_)
    ));
    drop(first_budget);
    drop(first);

    let restarted = Arc::new(SqliteAuthorityStore::open_serving_with_clock(
        &database,
        &lock_root,
        chio_test_support::clock::clock(),
    )?);
    let restarted_fence = restarted.mutation_fence();
    assert_eq!(restarted_fence.store_uuid, first_fence.store_uuid);
    assert!(restarted_fence.owner_epoch > first_fence.owner_epoch);
    let mut state = metrics_state("service-secret");
    state.joint_authority_store = Some(restarted);
    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_static("Bearer service-secret"),
    );
    let response = handle_capture_invocation(
        State(state),
        headers,
        Json(CaptureInvocationRequest {
            capability_id: capability_id.to_string(),
            grant_index: 0,
            hold_id: hold_id.to_string(),
            event_id: "restart-hold:capture".to_string(),
        }),
    )
    .await;
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await?;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let response: CaptureInvocationResponse = serde_json::from_slice(&body)?;
    let projection = response
        .structured_projection
        .ok_or_else(|| std::io::Error::other("missing structured projection"))?;
    assert_eq!(
        projection
            .projection
            .metadata
            .authority
            .map(|authority| authority.lease_epoch),
        Some(restarted_fence.owner_epoch)
    );
    Ok(())
}

/// Building the trust-control serve router must seed the fixed alert-pack
/// label sets, so a fresh, healthy-but-quiet control plane renders the
/// fail-open / dispatch-failure / capability-revocation families at zero and
/// the shipped absent_over_time backstops fire only on a true scrape gap, not
/// on a control plane that simply has not had an event yet.
#[tokio::test]
async fn build_router_seeds_alert_pack_series_for_absent_over_time_backstops() {
    let state = metrics_state("service-secret");
    let _router = super::build_router(state);

    let mut body = String::new();
    chio_metrics_spec::runtime::render_alert_pack_families(&mut body);
    assert!(
            body.contains("chio_dispatch_failure_total{surface=\"http_authority\",outcome=\"error\"}"),
            "the dispatch-failure family must be present at zero after building the serve router: {body}"
        );
    assert!(
        body.contains("chio_fail_open_suspected_total{surface=\"tower\"}"),
        "the fail-open family must be present at zero after building the serve router: {body}"
    );
    assert!(
            body.contains("chio_capability_revocation_lag_seconds"),
            "the capability-revocation-lag family must be present after building the serve router: {body}"
        );
}

#[tokio::test]
async fn captured_before_dispatch_cancellation_route_is_not_served(
) -> Result<(), Box<dyn std::error::Error>> {
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    let request = Request::builder()
            .method("POST")
            .uri("/v1/budgets/cancel-captured-before-dispatch")
            .header(AUTHORIZATION, "Bearer service-secret")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"capabilityId":"cap-budget","grantIndex":0,"holdId":"hold-budget","eventId":"hold-budget:cancel"}"#,
            ))?;
    let response = super::build_router(metrics_state("service-secret"))
        .oneshot(request)
        .await?;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    Ok(())
}

/// A stream receipt embeds one digest per retained chunk, so a valid receipt
/// append routinely exceeds the service-wide 1 MiB request cap. The two
/// receipt-append routes carry their own larger body limit so replicating or
/// importing such a receipt reaches the handler instead of being rejected with
/// 413, while a route without the override stays capped: the relaxation is
/// route-specific, not a global loosening.
#[tokio::test]
async fn receipt_append_routes_accept_bodies_above_the_service_body_cap() {
    use axum::body::Body;
    use axum::http::Request;
    use chio_http_serve::{apply_server_hygiene, ServeHygieneConfig};
    use tower::ServiceExt;

    // Mirror the service-wide 1 MiB body cap the trust-control serve site
    // applies around the router.
    let hygiene = ServeHygieneConfig {
        max_body_bytes: Some(1024 * 1024),
        request_timeout: None,
        ..ServeHygieneConfig::default()
    };
    let state = || {
        let mut state = metrics_state("secret");
        state.config.access =
            crate::trust_control::caller_credentials::tests::test_access_with_roles(
                "secret",
                Some("workload-secret"),
                &[],
            );
        state
    };
    let build = || apply_server_hygiene(super::build_router(state()), &hygiene);

    // Over the 1 MiB service cap but well under the receipt cap. The bytes are
    // not a valid receipt, so the handler's own decode still rejects them, but
    // NOT with 413: the point is the larger route limit lets the request reach
    // the handler at all. Each request carries its route's credential, because
    // authentication runs before any body byte is read.
    let oversized = vec![b'x'; 2 * 1024 * 1024];

    for path in [TOOL_RECEIPTS_PATH, CHILD_RECEIPTS_PATH] {
        let request = Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/json")
            .header(AUTHORIZATION, "Bearer secret")
            .body(Body::from(oversized.clone()))
            .test_unwrap();
        let response = build().oneshot(request).await.test_unwrap();
        assert_ne!(
            response.status(),
            StatusCode::PAYLOAD_TOO_LARGE,
            "{path} must accept a receipt body above the 1 MiB service cap"
        );
        assert_ne!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "{path} must reach its handler with the service credential"
        );
    }

    let request = Request::builder()
        .method("POST")
        .uri(ISSUE_CAPABILITY_PATH)
        .header("content-type", "application/json")
        .header(AUTHORIZATION, "Bearer workload-secret")
        .body(Body::from(oversized))
        .test_unwrap();
    let response = build().oneshot(request).await.test_unwrap();
    assert_eq!(
        response.status(),
        StatusCode::PAYLOAD_TOO_LARGE,
        "a route without the receipt-append override must still cap at 1 MiB"
    );
}

#[path = "router_tests/receipt_query_snapshot_tests.rs"]
mod receipt_query_snapshot_tests;

#[path = "router_tests/evidence_snapshot_export_tests.rs"]
mod evidence_snapshot_export_tests;
#[path = "router_tests/listener_split_tests.rs"]
mod listener_split_tests;
#[path = "router_tests/tenant_scoped_routes_tests.rs"]
mod tenant_scoped_routes_tests;

#[path = "router_tests/registry_revocation_capacity.rs"]
mod registry_revocation_capacity;

fn clustered_state_with_peer_nonces() -> TrustServiceState {
    let mut state = metrics_state("service-secret");
    crate::trust_control::caller_credentials::tests::set_test_peers_with_secret(
        &mut state.config,
        "service-secret",
        "http://127.0.0.1:3200",
        &["http://127.0.0.1:3300"],
    );
    state.peer_nonces = crate::trust_control::route_authorization::open_peer_nonce_cache(
        &state.config,
        &chio_security_types::clock::FixedClock::new(0),
    )
    .test_unwrap();
    state
}

fn status_request(issued_at: i64) -> crate::trust_control::caller_credentials::tests::SealedPeer {
    use crate::trust_control::caller_credentials::tests::{
        sealed_peer_request_for, test_node_keypair,
    };
    use crate::trust_control::caller_credentials::PeerRequestTarget;
    sealed_peer_request_for(
        &test_node_keypair("http://127.0.0.1:3300"),
        "http://127.0.0.1:3300",
        "http://127.0.0.1:3200",
        &PeerRequestTarget {
            method: "POST",
            path: INTERNAL_CLUSTER_STATUS_PATH,
            query: "",
            body: b"",
        },
        issued_at,
        None,
    )
}

fn authorize_status(
    authorizer: &crate::trust_control::route_authorization::RouteAuthorizer,
    sealed: &crate::trust_control::caller_credentials::tests::SealedPeer,
) -> Result<(), StatusCode> {
    let mut headers = HeaderMap::new();
    headers.insert(
        CLUSTER_NODE_ID_HEADER,
        axum::http::HeaderValue::from_str(&sealed.node_id).test_unwrap(),
    );
    authorizer
        .authorize(
            &axum::http::Method::POST,
            Some(INTERNAL_CLUSTER_STATUS_PATH),
            INTERNAL_CLUSTER_STATUS_PATH,
            "",
            &headers,
            Some((&sealed.envelope, &sealed.inner)),
        )
        .map(|_| ())
        .map_err(|response| response.status())
}

#[test]
fn every_listener_authorizer_shares_the_peer_nonce_cache() {
    use crate::trust_control::route_authorization::Listener;
    let state = clustered_state_with_peer_nonces();
    let now = state
        .finding_challenge_clock
        .unix_millis()
        .test_unwrap()
        .as_secs();
    let headers = status_request(i64::try_from(now).test_unwrap());
    let public = super::route_authorizer(&state, Listener::Public);
    let internal = super::route_authorizer(&state, Listener::Internal);
    assert_eq!(
        authorize_status(&public, &headers),
        Err(StatusCode::NOT_FOUND)
    );
    authorize_status(&internal, &headers).test_unwrap();
    let rebuilt = super::route_authorizer(&state, Listener::Internal);
    assert_eq!(
        authorize_status(&rebuilt, &headers),
        Err(StatusCode::UNAUTHORIZED)
    );
}

#[test]
fn clustered_startup_refuses_without_a_readable_peer_replay_database() {
    let clock = chio_security_types::clock::FixedClock::new(0);
    let mut state = metrics_state("service-secret");
    crate::trust_control::caller_credentials::tests::set_test_peers_with_secret(
        &mut state.config,
        "service-secret",
        "http://127.0.0.1:3200",
        &["http://127.0.0.1:3300"],
    );
    let path = state
        .config
        .cluster_peer_replay_db_path
        .clone()
        .test_unwrap();
    state.config.cluster_peer_replay_db_path = None;
    let missing =
        crate::trust_control::route_authorization::open_peer_nonce_cache(&state.config, &clock)
            .test_unwrap_err();
    assert_eq!(
        missing.to_string(),
        CliError::cli_other_error("clustered trust control requires --cluster-peer-replay-db")
            .to_string()
    );
    std::fs::write(&path, b"not a sqlite database").test_unwrap();
    state.config.cluster_peer_replay_db_path = Some(path);
    let corrupt =
        crate::trust_control::route_authorization::open_peer_nonce_cache(&state.config, &clock)
            .test_unwrap_err();
    assert!(
        corrupt
            .to_string()
            .contains("failed to open trust-control cluster peer replay store"),
        "{corrupt}"
    );
    assert!(metrics_state("service-secret").peer_nonces.is_none());
    assert!(
        crate::trust_control::route_authorization::open_peer_nonce_cache(
            &metrics_state("service-secret").config,
            &clock,
        )
        .test_unwrap()
        .is_none()
    );
}
