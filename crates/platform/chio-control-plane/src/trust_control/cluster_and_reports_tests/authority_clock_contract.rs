use super::*;
use chio_core::crypto::RoleSigner;

const UNRESOLVED_AUTHORITY_TRUST: &str =
    "authority replication from the elected leader is unresolved";

async fn assert_authority_status_refused(
    result: Result<TrustAuthorityStatus, Response>,
    reason: &str,
) {
    let response = result.test_unwrap_err();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let bytes = to_bytes(response.into_body(), 64 * 1024)
        .await
        .test_unwrap();
    let refusal: Value = serde_json::from_slice(&bytes).test_unwrap();
    assert_eq!(refusal.get("error").and_then(Value::as_str), Some(reason));
}

fn freshness_refusal_reason() -> String {
    CliError::from(AuthorityStoreError::Fence(OUTSIDE_FRESHNESS.to_string())).to_string()
}

#[test]
fn final_f11_control_config_requires_explicit_bounded_authority_skew() {
    let mut config = base_config();
    assert_eq!(config.authority_replication_max_future_skew_seconds, 0);
    config.authority_replication_max_future_skew_seconds = 60;
    config.validate().test_unwrap();
    for skew in [61, u64::MAX] {
        config.authority_replication_max_future_skew_seconds = skew;
        assert!(
            matches!(config.validate(), Err(CliError::AuthorityStore(AuthorityStoreError::Fence(message))) if message == "authority envelope future skew exceeds 60 seconds"),
            "unbounded skew {skew} was accepted"
        );
    }
}

#[tokio::test]
async fn final_f11_configured_one_second_skew_recovers_regular_and_snapshot_imports() {
    for force_snapshot in [false, true] {
        let mut pair = replication_pair(AuthorityFault::LaggingImporterClock);
        let authority = pair.authority.as_ref().test_unwrap();
        let custodian = &pair.exporter.state;
        let compromised = authority_store(custodian).status().test_unwrap().public_key;
        authority.rotate(
            custodian,
            pair.kernel.as_ref().test_unwrap(),
            SUCCESSOR_SEED,
            None,
        );
        authority.retire(custodian, &compromised.id());
        pair.importer_clock.set(pair.provisioned_at + 59);
        assert_authority_freshness_refused(sync_peer(&pair.importer, &pair.exporter.url));
        assert!(importer_revoked(&pair));
        assert_eq!(peer_view(&pair, |peer| peer.health.label()), "degraded");

        authority.set_future_skew(&mut pair.importer, 1);
        update_peer_state(&pair.importer, &pair.exporter.url, |peer| {
            peer.force_snapshot = force_snapshot
        });
        sync_peer(&pair.importer, &pair.exporter.url).test_unwrap();
        sync_peer(&pair.importer, &pair.exporter.url).test_unwrap();
        assert_eq!(peer_view(&pair, |peer| peer.health.label()), "healthy");
        assert_eq!(peer_view(&pair, |peer| peer.authority_error.clone()), None);
        let status = load_authority_status_for_state(&pair.importer).test_unwrap();
        assert_eq!(status.generation, Some(3));
        assert!(
            status.trusted_public_keys.is_empty(),
            "skew must not activate the successor before its signed activation instant"
        );
        pair.importer_clock.set(pair.provisioned_at + 60);
        let status = load_authority_status_for_state(&pair.importer).test_unwrap();
        assert_eq!(
            status.trusted_public_keys,
            vec![authority_store(custodian)
                .status()
                .test_unwrap()
                .public_key
                .to_text()]
        );

        // A configured future-issue tolerance never extends the signed expiry.
        pair.importer_clock.set(pair.provisioned_at + 360);
        assert_authority_status_refused(
            load_authority_status_for_state(&pair.importer),
            &freshness_refusal_reason(),
        )
        .await;
        assert!(matches!(public_authority_status(
            &pair.importer.config,
            &pair.importer.finding_challenge_clock
        ), Err(CliError::AuthorityStore(AuthorityStoreError::Fence(message))) if message == OUTSIDE_FRESHNESS));
    }
}

#[tokio::test]
async fn final_f11_follower_confirmation_is_bound_to_process_leader_and_term() {
    let pair = replication_pair(AuthorityFault::LaggingImporterClock);
    pair.importer_clock.set(pair.provisioned_at + 60);
    sync_peer(&pair.importer, &pair.exporter.url).test_unwrap();
    load_authority_status_for_state(&pair.importer).test_unwrap();

    // A new election term invalidates the previous successful import even
    // when it elects the same URL. Stream/transport success cannot repair it.
    pair.importer
        .cluster
        .as_ref()
        .test_unwrap()
        .lock()
        .test_unwrap()
        .election_term += 1;
    update_peer_success(&pair.importer, &pair.exporter.url);
    update_peer_reachable(&pair.importer, &pair.exporter.url);
    assert_authority_status_refused(
        load_authority_status_for_state(&pair.importer),
        UNRESOLVED_AUTHORITY_TRUST,
    )
    .await;
    sync_peer(&pair.importer, &pair.exporter.url).test_unwrap();
    load_authority_status_for_state(&pair.importer).test_unwrap();

    let new_leader = "http://127.0.0.0:1";
    {
        let mut cluster = pair
            .importer
            .cluster
            .as_ref()
            .test_unwrap()
            .lock()
            .test_unwrap();
        cluster.peers.insert(
            new_leader.into(),
            PeerSyncState {
                signing_custody: true,
                ..PeerSyncState::default()
            },
        );
    }
    update_peer_reachable(&pair.importer, new_leader);
    assert_eq!(
        current_leader_url(&pair.importer).as_deref(),
        Some(new_leader)
    );
    assert_authority_status_refused(
        load_authority_status_for_state(&pair.importer),
        UNRESOLVED_AUTHORITY_TRUST,
    )
    .await;
    pair.importer
        .cluster
        .as_ref()
        .test_unwrap()
        .lock()
        .test_unwrap()
        .peers
        .remove(new_leader);
    assert_authority_status_refused(
        load_authority_status_for_state(&pair.importer),
        UNRESOLVED_AUTHORITY_TRUST,
    )
    .await;
    sync_peer(&pair.importer, &pair.exporter.url).test_unwrap();
    load_authority_status_for_state(&pair.importer).test_unwrap();

    // A restarted process holds the same fresh durable envelope but no peer
    // confirmation. Reachability alone must not resurrect verification trust.
    let mut restarted = state_with_cluster(
        &cluster_self_url(&pair.importer).test_unwrap(),
        &[&pair.exporter.url],
        None,
        pair.importer.config.revocation_db_path.clone(),
        None,
    );
    restarted.config = pair.importer.config.clone();
    restarted.finding_challenge_clock = pair.importer.finding_challenge_clock.clone();
    update_peer_reachable(&restarted, &pair.exporter.url);
    assert_authority_status_refused(
        load_authority_status_for_state(&restarted),
        UNRESOLVED_AUTHORITY_TRUST,
    )
    .await;
    sync_peer(&restarted, &pair.exporter.url).test_unwrap();
    load_authority_status_for_state(&restarted).test_unwrap();
}

#[tokio::test]
async fn final_f11_failed_snapshot_fetch_invalidates_authority_confirmation() {
    let pair = replication_pair(AuthorityFault::LaggingImporterClock);
    pair.importer_clock.set(pair.provisioned_at + 60);
    sync_peer(&pair.importer, &pair.exporter.url).test_unwrap();
    load_authority_status_for_state(&pair.importer).test_unwrap();

    pair.exporter
        .snapshot_unavailable
        .store(true, Ordering::SeqCst);
    update_peer_state(&pair.importer, &pair.exporter.url, |peer| {
        peer.force_snapshot = true;
    });
    let snapshot_refusal = sync_peer(&pair.importer, &pair.exporter.url).test_unwrap_err();
    assert!(matches!(&snapshot_refusal, CliError::Chio(_)));
    assert_eq!(
        snapshot_refusal.to_string(),
        CliError::cli_other_error(json!({"error": "snapshot unavailable"}).to_string()).to_string()
    );
    assert_authority_status_refused(
        load_authority_status_for_state(&pair.importer),
        UNRESOLVED_AUTHORITY_TRUST,
    )
    .await;
    assert!(peer_view(&pair, |peer| peer
        .authority_import_confirmation
        .is_none()));
    assert!(peer_view(&pair, |peer| peer.health.is_reachable()));

    pair.exporter
        .snapshot_unavailable
        .store(false, Ordering::SeqCst);
    sync_peer(&pair.importer, &pair.exporter.url).test_unwrap();
    load_authority_status_for_state(&pair.importer).test_unwrap();
}

fn register_public_request(state: &mut TrustServiceState, signer: &RoleSigner, now: u64) -> String {
    state.config.advertise_url = Some("https://trust.example.com".into());
    state.config.verifier_challenge_db_path = Some(
        state
            .config
            .authority_db_path
            .as_ref()
            .test_unwrap()
            .with_file_name("oid4vp.sqlite3"),
    );
    let request = build_oid4vp_request_for_service(
        &state.config,
        &CreateOid4vpRequest {
            disclosure_claims: Vec::new(),
            issuer_allowlist: Vec::new(),
            ttl_seconds: Some(600),
            identity_assertion: None,
        },
        now,
    )
    .test_unwrap();
    let transport =
        chio_credentials::build_oid4vp_request_transport(&request, signer).test_unwrap();
    Oid4vpVerifierTransactionStore::open(
        configured_verifier_challenge_db_path(&state.config).test_unwrap(),
    )
    .test_unwrap()
    .register(&request, &transport.request_jwt)
    .test_unwrap();
    request.jti
}

#[tokio::test]
async fn final_f11_public_issuer_trust_reads_require_current_leader_confirmation() {
    let mut pair = replication_pair(AuthorityFault::LaggingImporterClock);
    pair.importer_clock.set(pair.provisioned_at + 60);
    sync_peer(&pair.importer, &pair.exporter.url).test_unwrap();
    let signer = crate::test_keys::capability_signer(CUSTODY_SEED);
    let request_id = register_public_request(&mut pair.importer, &signer, pair.provisioned_at);

    for after_restart in [false, true] {
        if after_restart {
            update_peer_state(&pair.importer, &pair.exporter.url, |peer| {
                peer.authority_import_confirmation = None;
            });
            update_peer_reachable(&pair.importer, &pair.exporter.url);
        } else {
            pair.importer_clock.set(pair.provisioned_at + 59);
            assert!(matches!(
                sync_peer(&pair.importer, &pair.exporter.url),
                Err(CliError::AuthorityStore(AuthorityStoreError::Clock(
                    chio_security_types::clock::ClockError::WallClockRegression
                )))
            ));
            pair.importer_clock.set(pair.provisioned_at + 60);
        }
        let mut stale_paths = Vec::new();
        for (path, response) in [
            (
                OID4VCI_JWKS_PATH,
                handle_passport_issuer_jwks(State(pair.importer.clone())).await,
            ),
            (
                OID4VP_VERIFIER_METADATA_PATH,
                handle_oid4vp_verifier_metadata(State(pair.importer.clone())).await,
            ),
            (
                PUBLIC_PASSPORT_VERIFIER_DISCOVERY_PATH,
                handle_public_passport_verifier_discovery(State(pair.importer.clone())).await,
            ),
            (
                PUBLIC_PASSPORT_DISCOVERY_TRANSPARENCY_PATH,
                handle_public_passport_discovery_transparency(State(pair.importer.clone())).await,
            ),
            (
                PUBLIC_PASSPORT_OID4VP_REQUEST_PATH,
                handle_public_get_oid4vp_request(
                    State(pair.importer.clone()),
                    AxumPath(request_id.clone()),
                )
                .await,
            ),
        ] {
            if response.status() != StatusCode::SERVICE_UNAVAILABLE {
                stale_paths.push((path, response.status()));
            }
        }
        assert!(
            stale_paths.is_empty(),
            "public paths served stale trust; after_restart={after_restart}: {stale_paths:?}"
        );
        sync_peer(&pair.importer, &pair.exporter.url).test_unwrap();
        let response = handle_passport_issuer_jwks(State(pair.importer.clone())).await;
        assert_eq!(response.status(), StatusCode::OK);
    }
}

#[tokio::test]
async fn final_f11_public_verification_does_not_activate_future_successor() {
    let mut pair = replication_pair(AuthorityFault::LaggingImporterClock);
    let authority = pair.authority.as_ref().test_unwrap();
    let source = &pair.exporter.state;
    let retired = authority_store(source).status().test_unwrap().public_key;
    authority.rotate(source, pair.kernel.as_ref().test_unwrap(), SUCCESSOR_SEED, None);
    authority.retire(source, &retired.id());
    let successor = crate::test_keys::capability_signer(SUCCESSOR_SEED);
    pair.importer_clock.set(pair.provisioned_at + 59);
    authority.set_future_skew(&mut pair.importer, 1);
    sync_peer(&pair.importer, &pair.exporter.url).test_unwrap();
    let request_id = register_public_request(&mut pair.importer, &successor, pair.provisioned_at);
    let jwks = handle_passport_issuer_jwks(State(pair.importer.clone())).await;
    let request = handle_public_get_oid4vp_request(
        State(pair.importer.clone()),
        AxumPath(request_id.clone()),
    )
    .await;
    assert_ne!(
        request.status(),
        StatusCode::OK,
        "public OID4VP request verification trusted a future successor"
    );
    assert_ne!(
        jwks.status(),
        StatusCode::OK,
        "JWKS activated a future successor"
    );
    pair.importer_clock.set(pair.provisioned_at + 60);
    let request =
        handle_public_get_oid4vp_request(State(pair.importer.clone()), AxumPath(request_id)).await;
    assert_eq!(request.status(), StatusCode::OK);
}

#[tokio::test(flavor = "current_thread")]
async fn final_f11_public_issuer_reads_refuse_saturated_public_admission() {
    let mut pair = replication_pair(AuthorityFault::LaggingImporterClock);
    pair.importer_clock.set(pair.provisioned_at + 60);
    pair.importer.config.advertise_url = Some("https://trust.example.com".into());
    sync_peer(&pair.importer, &pair.exporter.url).test_unwrap();
    let held = pair
        .importer
        .public_passport_challenge_lane
        .clone()
        .acquire_many_owned(16)
        .await
        .test_unwrap();
    let response = tokio::time::timeout(
        Duration::from_millis(500),
        handle_passport_issuer_jwks(State(pair.importer.clone())),
    )
    .await
    .test_unwrap();
    assert_eq!(
        response.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "public issuer read bypassed bounded admission"
    );
    assert_eq!(pair.importer.leader_forward_lane.available_permits(), 64);
    assert_eq!(pair.importer.receipt_query_lane.available_permits(), 4);
    drop(held);
    let response = handle_passport_issuer_jwks(State(pair.importer)).await;
    assert_eq!(response.status(), StatusCode::OK);
}

struct HeldHealthClock {
    at: u64,
    held: std::sync::atomic::AtomicBool,
    entered: tokio::sync::mpsc::UnboundedSender<()>,
    release: Mutex<std::sync::mpsc::Receiver<()>>,
}

impl Clock for HeldHealthClock {
    fn read(
        &self,
    ) -> Result<chio_security_types::clock::ClockReading, chio_security_types::clock::ClockError>
    {
        use chio_security_types::clock::ClockError;
        if !self.held.swap(true, Ordering::SeqCst) {
            self.entered.send(()).map_err(|_| ClockError::Unavailable)?;
            self.release
                .lock()
                .map_err(|_| ClockError::Unavailable)?
                .recv_timeout(Duration::from_secs(10))
                .map_err(|_| ClockError::Unavailable)?;
        }
        FixedClock::new(self.at).read()
    }
}

fn health_request() -> axum::http::Request<axum::body::Body> {
    axum::http::Request::builder()
        .uri(HEALTH_PATH)
        .body(axum::body::Body::empty())
        .test_unwrap()
}

#[tokio::test(flavor = "current_thread")]
async fn final_f11_cancelled_health_keeps_independent_admission_until_inspection_ends() {
    use tower::ServiceExt;
    let mut pair = replication_pair(AuthorityFault::LaggingImporterClock);
    pair.importer_clock.set(pair.provisioned_at + 60);
    sync_peer(&pair.importer, &pair.exporter.url).test_unwrap();
    let (entered_tx, mut entered) = tokio::sync::mpsc::unbounded_channel();
    let (release, release_rx) = std::sync::mpsc::channel();
    let held_clock: Arc<dyn Clock> = Arc::new(HeldHealthClock {
        at: pair.provisioned_at + 60,
        held: std::sync::atomic::AtomicBool::new(false),
        entered: entered_tx,
        release: Mutex::new(release_rx),
    });
    let path = pair.importer.config.authority_db_path.clone().test_unwrap();
    pair.authority.as_ref().test_unwrap().install_observer_port(
        &mut pair.importer,
        &path,
        held_clock,
        false,
    );
    let lane = pair.importer.authority_health_lane.clone();
    let router = crate::trust_control::trust_control_health::install_health_routes(Router::new())
        .with_state(pair.importer.clone());
    let health = tokio::spawn(router.clone().oneshot(health_request()));
    tokio::time::timeout(Duration::from_secs(30), entered.recv())
        .await
        .test_unwrap()
        .test_unwrap();
    assert!(
        !health.is_finished(),
        "authority inspection occupied the async worker"
    );
    assert_eq!(lane.available_permits(), 0);
    health.abort();
    assert!(health.await.test_unwrap_err().is_cancelled());
    assert_eq!(
        lane.available_permits(),
        0,
        "cancellation released live blocking work's permit"
    );
    let refused = router.clone().oneshot(health_request()).await.test_unwrap();
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(pair.importer.leader_forward_lane.available_permits(), 64);
    assert_eq!(pair.importer.receipt_query_lane.available_permits(), 4);

    release.send(()).test_unwrap();
    let returned = tokio::time::timeout(Duration::from_secs(30), lane.clone().acquire_owned())
        .await
        .test_unwrap()
        .test_unwrap();
    drop(returned);
    assert_eq!(lane.available_permits(), 1);
    let healthy = router.oneshot(health_request()).await.test_unwrap();
    assert_eq!(healthy.status(), StatusCode::OK);
}

/// An off-host history signed by enrolled keys at `at`: the head rotates from
/// [`CUSTODY_SEED`] to [`SUCCESSOR_SEED`], then the successor revokes the
/// former issuer. It extends `base`, the former custodian's own envelope.
pub(super) fn revoking_extension(
    authority: &ClusterAuthority,
    base: &chio_kernel::authority::replication::SignedAuthoritySnapshot,
    at: u64,
) -> chio_kernel::authority::replication::SignedAuthoritySnapshot {
    use chio_kernel::authority::lifecycle::AuthorityLifecycleChange;
    use chio_kernel::authority::replication::{
        SignedAuthoritySnapshot, SignedAuthorityTransition,
    };
    let enrollment = authority.chain.enrollment();
    let anchor = enrollment.anchor();
    let keys = enrollment.keys();
    let former = crate::test_keys::capability_signer(CUSTODY_SEED);
    let successor = crate::test_keys::capability_signer(SUCCESSOR_SEED);
    let successor_key = crate::test_keys::public_key(SUCCESSOR_SEED);
    let proof = base.proof.as_ref().test_unwrap();
    let mut transitions = proof.transitions.clone();
    transitions.push(
        SignedAuthorityTransition::sign(
            anchor,
            &base.snapshot,
            &proof.chain_commitment,
            &successor_key,
            at,
            &former,
            keys,
        )
        .test_unwrap(),
    );
    let rotated =
        SignedAuthoritySnapshot::sign(anchor, transitions.clone(), at, &successor, keys)
            .test_unwrap();
    let rotated_commitment = rotated
        .proof
        .as_ref()
        .test_unwrap()
        .chain_commitment
        .clone();
    transitions.push(
        SignedAuthorityTransition::sign_change(
            anchor,
            &rotated.snapshot,
            &rotated_commitment,
            AuthorityLifecycleChange::Revoke {
                key_id: crate::test_keys::key_id(CUSTODY_SEED),
            },
            &successor_key,
            at,
            &successor,
            keys,
        )
        .test_unwrap(),
    );
    SignedAuthoritySnapshot::sign(anchor, transitions, at, &successor, keys).test_unwrap()
}

#[tokio::test]
async fn final_f11_former_signing_custodian_refuses_missed_root_recovery() {
    let directory = chio_test_support::private_tempdir().test_unwrap();
    let now = unix_timestamp_now().test_unwrap();
    let custodian_path = directory.path().join("old-custodian.sqlite3");
    let recovered_path = directory.path().join("recovered-leader.sqlite3");
    let (listener, recovered_url) = ServedPeer::reserve();
    let (former_listener, former_url) = ServedPeer::reserve_on("127.0.0.2:0");
    let authority = ClusterAuthority::new("custodian-leader-recovery", now, Some(&former_url));
    let former_clock = NodeClock::at(now);
    let old_witness = "http://127.0.0.3:3300";
    let mut state =
        state_with_cluster(&former_url, &[&recovered_url, old_witness], None, None, None);
    let _kernel = authority.install_custodian(&mut state, &custodian_path, &former_clock);
    let old_issuer = authority_store(&state).status().test_unwrap().public_key;
    // Recovery has no authorized signing path. The elected leader instead
    // holds an enrolled off-host history that revokes the former issuer.
    let recovered = revoking_extension(&authority, &signed_envelope(&state), now + 1);
    let mut exporter_state = state_with_cluster(&recovered_url, &[&former_url], None, None, None);
    authority.install_observer(
        &mut exporter_state,
        &recovered_path,
        &NodeClock::at(now + 1),
        true,
    );
    authority_store(&exporter_state)
        .apply_signed_snapshot(&recovered)
        .test_unwrap();
    assert!(!authority_store(&exporter_state)
        .status()
        .test_unwrap()
        .trusted_public_keys
        .contains(&old_issuer));

    let exporter = ServedPeer::serve(listener, recovered_url, exporter_state, None);
    update_peer_reachable(&state, old_witness);
    assert_eq!(
        current_leader_url(&state).as_deref(),
        Some(former_url.as_str())
    );
    assert_authority_status_refused(
        load_authority_status_for_state(&state),
        UNRESOLVED_AUTHORITY_TRUST,
    )
    .await;

    let import_error = sync_peer(&state, &exporter.url).test_unwrap_err();
    assert!(
        matches!(import_error, CliError::AuthorityStore(AuthorityStoreError::Fence(message)) if message == OUTSIDE_FRESHNESS)
    );
    assert_eq!(
        current_leader_url(&state).as_deref(),
        Some(exporter.url.as_str())
    );
    assert_eq!(
        authority_store(&state).status().test_unwrap().public_key,
        old_issuer
    );
    let refused = handle_authority_status(State(state.clone()), workload_headers()).await;
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE, "former custodian served an issuer revoked by the new elected leader's authenticated root recovery");

    state.config.authority_replication_max_future_skew_seconds = 1;
    authority_evidence_contract::assert_source_unadmitted_sync(sync_peer(&state, &exporter.url));
    former_clock.set(now + 1);
    let former = ServedPeer::serve(former_listener, former_url, state.clone(), None);
    sync_peer(&exporter.state, &former.url).test_unwrap();
    sync_peer(&state, &exporter.url).test_unwrap();
    let status = load_authority_status_for_state(&state).test_unwrap();
    assert_eq!(status.generation, Some(2));
    assert!(!status.trusted_public_keys.contains(&old_issuer.to_text()));
    assert_eq!(
        status.trusted_public_keys,
        vec![authority_store(&exporter.state)
            .status()
            .test_unwrap()
            .public_key
            .to_text()]
    );
}

/// Keeps both custodian kernels alive with the tempdir, and holds the former
/// custodian's clock.
pub(super) struct CustodyHold {
    _directory: tempfile::TempDir,
    _kernels: [crate::issuance::test_authority_head::TestKernelInstallation; 2],
    pub(super) clock: NodeClock,
}

pub(super) fn custodian_and_relay() -> (
    CustodyHold,
    ServedPeer,
    ServedPeer,
    TrustServiceState,
    u64,
) {
    let directory = chio_test_support::private_tempdir().test_unwrap();
    let now = unix_timestamp_now().test_unwrap();
    let path = directory.path().join("custodian.sqlite3");
    let relay_path = directory.path().join("relay.sqlite3");
    let (listener, relay_url) = ServedPeer::reserve();
    let (former_listener, former_url) = ServedPeer::reserve_on("127.0.0.2:0");
    // One operator enrollment gives the elected relay and the former
    // custodian custody of the same enrolled head. Only current role and
    // authenticated import confirmation may authorize either to serve it.
    let authority = ClusterAuthority::new("custodian-role-freshness", now, Some(&relay_url));
    let mut relay_state = state_with_cluster(&relay_url, &[&former_url], None, None, None);
    let relay_kernel = authority.install_custodian(&mut relay_state, &relay_path, &NodeClock::at(now));
    let relay = ServedPeer::serve(listener, relay_url, relay_state, None);
    let clock = NodeClock::at(now);
    let mut state = state_with_cluster(&former_url, &[&relay.url], None, None, None);
    let former_kernel = authority.install_custodian(&mut state, &path, &clock);
    let former = ServedPeer::serve(former_listener, former_url, state.clone(), None);
    sync_peer(&relay.state, &former.url).test_unwrap();
    load_authority_status_for_state(&relay.state).test_unwrap();
    let hold = CustodyHold {
        _directory: directory,
        _kernels: [relay_kernel, former_kernel],
        clock,
    };
    (hold, relay, former, state, now)
}

#[tokio::test]
async fn final_f11_clustered_signing_custodian_requires_quorum_and_leader_confirmation() {
    let (_directory, relay, _former, state, _) = custodian_and_relay();
    assert_authority_status_refused(
        load_authority_status_for_state(&state),
        UNRESOLVED_AUTHORITY_TRUST,
    )
    .await;
    update_peer_reachable(&state, &relay.url);
    assert_authority_status_refused(
        load_authority_status_for_state(&state),
        UNRESOLVED_AUTHORITY_TRUST,
    )
    .await;
    sync_peer(&state, &relay.url).test_unwrap();
    load_authority_status_for_state(&state).test_unwrap();
}

#[tokio::test]
async fn final_f11_former_custodian_requires_an_unexpired_imported_envelope() {
    let (hold, relay, _former, state, now) = custodian_and_relay();
    sync_peer(&state, &relay.url).test_unwrap();
    load_authority_status_for_state(&state).test_unwrap();
    hold.clock.set(now + 300);
    assert_authority_status_refused(
        load_authority_status_for_state(&state),
        &freshness_refusal_reason(),
    )
    .await;
    let mut standalone = state;
    standalone.cluster = None;
    standalone.config.access =
        crate::trust_control::caller_credentials::tests::test_access("token");
    load_authority_status_for_state(&standalone).test_unwrap();
}

#[tokio::test]
async fn final_f11_former_custodian_cannot_refresh_leader_confirmation_by_resigning_locally() {
    let (hold, relay, _former, state, now) = custodian_and_relay();
    sync_peer(&state, &relay.url).test_unwrap();
    load_authority_status_for_state(&state).test_unwrap();
    hold.clock.set(now + 300);
    authority_store(&state).signed_snapshot().test_unwrap();
    assert_authority_status_refused(
        load_authority_status_for_state(&state),
        UNRESOLVED_AUTHORITY_TRUST,
    )
    .await;
}

#[tokio::test]
async fn final_f11_new_import_waits_for_matching_leader_envelope_confirmation() {
    let pair = replication_pair(AuthorityFault::LaggingImporterClock);
    pair.importer_clock.set(pair.provisioned_at + 60);
    sync_peer(&pair.importer, &pair.exporter.url).test_unwrap();
    load_authority_status_for_state(&pair.importer).test_unwrap();
    let authority = pair.authority.as_ref().test_unwrap();
    authority.rotate(
        &pair.exporter.state,
        pair.kernel.as_ref().test_unwrap(),
        SUCCESSOR_SEED,
        None,
    );
    let next = signed_envelope(&pair.exporter.state);
    // Force the concurrent import/read window: the verified durable update
    // committed, but this leader's ephemeral confirmation still names the
    // previous envelope. A reader must not combine those different views.
    authority_store(&pair.importer)
        .apply_signed_snapshot(&next)
        .test_unwrap();
    assert_authority_status_refused(
        load_authority_status_for_state(&pair.importer),
        UNRESOLVED_AUTHORITY_TRUST,
    )
    .await;
    sync_peer(&pair.importer, &pair.exporter.url).test_unwrap();
    let status = load_authority_status_for_state(&pair.importer).test_unwrap();
    assert_eq!(status.generation, Some(2));
}

struct HeldAuthorityViewClock {
    at: u64,
    reads: std::sync::atomic::AtomicUsize,
    entered: tokio::sync::mpsc::UnboundedSender<()>,
    release: Mutex<std::sync::mpsc::Receiver<()>>,
}

impl Clock for HeldAuthorityViewClock {
    fn read(
        &self,
    ) -> Result<chio_security_types::clock::ClockReading, chio_security_types::clock::ClockError>
    {
        use chio_security_types::clock::ClockError;
        if self.reads.fetch_add(1, Ordering::SeqCst) + 1 == 2 {
            self.entered.send(()).map_err(|_| ClockError::Unavailable)?;
            self.release
                .lock()
                .map_err(|_| ClockError::Unavailable)?
                .recv_timeout(Duration::from_secs(10))
                .map_err(|_| ClockError::Unavailable)?;
        }
        FixedClock::new(self.at).read()
    }
}

#[tokio::test(flavor = "current_thread")]
async fn final_f11_public_jwks_refuses_unconfirmed_view_change_then_recovers() {
    let mut pair = replication_pair(AuthorityFault::LaggingImporterClock);
    pair.importer_clock.set(pair.provisioned_at + 60);
    pair.importer.config.advertise_url = Some("https://trust.example.com".into());
    sync_peer(&pair.importer, &pair.exporter.url).test_unwrap();
    let previous = load_authority_status_for_state(&pair.importer).test_unwrap();
    let authority = pair.authority.as_ref().test_unwrap();
    authority.rotate(
        &pair.exporter.state,
        pair.kernel.as_ref().test_unwrap(),
        SUCCESSOR_SEED,
        None,
    );
    let next = signed_envelope(&pair.exporter.state);
    let (entered_tx, mut entered) = tokio::sync::mpsc::unbounded_channel();
    let (release, release_rx) = std::sync::mpsc::channel();
    let held_clock: Arc<dyn Clock> = Arc::new(HeldAuthorityViewClock {
        at: pair.provisioned_at + 60,
        reads: std::sync::atomic::AtomicUsize::new(0),
        entered: entered_tx,
        release: Mutex::new(release_rx),
    });
    let path = pair.importer.config.authority_db_path.clone().test_unwrap();
    authority.install_observer_port(&mut pair.importer, &path, held_clock, false);
    let response = tokio::spawn(handle_passport_issuer_jwks(State(pair.importer.clone())));
    tokio::time::timeout(Duration::from_secs(30), entered.recv())
        .await
        .test_unwrap()
        .test_unwrap();
    authority
        .observer_store(&path, fixed_clock(pair.provisioned_at + 60))
        .apply_signed_snapshot(&next)
        .test_unwrap();
    release.send(()).test_unwrap();
    let response = response.await.test_unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let bytes = to_bytes(response.into_body(), 64 * 1024)
        .await
        .test_unwrap();
    let refusal: Value = serde_json::from_slice(&bytes).test_unwrap();
    assert_eq!(
        refusal.get("error").and_then(Value::as_str),
        Some(UNRESOLVED_AUTHORITY_TRUST)
    );
    assert!(
        refusal.get("keys").is_none(),
        "refused response published keys"
    );

    sync_peer(&pair.importer, &pair.exporter.url).test_unwrap();
    let admitted = load_authority_status_for_state(&pair.importer).test_unwrap();
    assert_ne!(admitted.public_key, previous.public_key);
    let response = handle_passport_issuer_jwks(State(pair.importer.clone())).await;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 64 * 1024)
        .await
        .test_unwrap();
    let jwks: chio_credentials::PortableJwkSet = serde_json::from_slice(&bytes).test_unwrap();
    let keys: BTreeSet<_> = jwks
        .keys
        .iter()
        .map(|entry| entry.jwk.to_public_key().test_unwrap().to_text())
        .collect();
    assert_eq!(
        keys,
        admitted.trusted_public_keys.into_iter().collect(),
        "public JWKS did not recover the exact newly admitted authority view"
    );
}

#[test]
fn final_f11_cluster_startup_does_not_substitute_a_native_clock_for_its_owner() {
    let directory = chio_test_support::private_tempdir().test_unwrap();
    let path = directory.path().join("owned-clock-authority.sqlite3");
    let owner_clock = NodeClock::at(100);
    let enrolled = ClusterAuthority::new("cluster-clock-owner", 100, None);
    let mut config = base_config();
    crate::trust_control::caller_credentials::tests::set_test_peers_with_secret(
        &mut config,
        "token",
        "https://node-a",
        &["https://node-b"],
    );
    enrolled.configure_observer(&mut config, &path, owner_clock.port(), true);
    let authority = enrolled.observer_store(&path, owner_clock.port());
    build_cluster_state(&config, config.listen, owner_clock.port()).test_unwrap();
    assert!(
        authority.status().is_ok(),
        "cluster startup replaced its owner clock and advanced the persisted local floor"
    );
}
