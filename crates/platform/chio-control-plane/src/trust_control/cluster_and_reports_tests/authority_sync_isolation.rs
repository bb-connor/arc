//! Signed authority replicates on its own lane. A refused authority envelope is
//! recorded on the peer, but it never withholds revocations, snapshot recovery
//! or round finalization from that peer.
use super::*;
use chio_kernel::AuthorityStoreError;
use chio_security_types::clock::{Clock, FixedClock};
use crate::issuance::test_authority_head::TestKernelInstallation;
use std::sync::atomic::{AtomicUsize, Ordering};

// Sort after every loopback exporter so the importing follower consistently
// recognizes the exporter as its elected leader.
const IMPORTER_URL: &str = "http://127.0.0.2:3300";
const REVOKED: &str = "cap-revoked-before-authority-sync";
const REVOKED_LATER: &str = "cap-revoked-while-authority-is-held";
const UNPINNED: &str = "authority replication requires an out-of-band pinned anchor";
const OUTSIDE_FRESHNESS: &str = "authority envelope outside freshness window";
const NO_LIVE_ENVELOPE: &str = "no live authority envelope to relay";
const RELAY_REGRESSES: &str = "authority envelope replay regresses issuance time";
const UNPINNED_STARTUP: &str = "clustered trust control requires an out-of-band pinned authority replication anchor in --authority-db; initialize it on the signing custodian with `chio federation authority replication-init` and pin it on every follower with `chio federation authority replication-pin` before starting";

#[path = "authority_evidence_contract.rs"]
mod authority_evidence_contract;

#[path = "authority_clock_contract.rs"]
mod authority_clock_contract;
#[path = "custody_election.rs"]
mod custody_election;

/// Holds one numbered authority-snapshot request inside the exporter until
/// the test releases it, so the importer is observable mid-round.
struct AuthorityGate {
    hold_request: usize,
    seen: AtomicUsize,
    entered: std::sync::mpsc::Sender<()>,
    release: tokio::sync::Notify,
}

impl AuthorityGate {
    fn holding(hold_request: usize) -> (Arc<Self>, std::sync::mpsc::Receiver<()>) {
        let (entered, held) = std::sync::mpsc::channel();
        let gate = Self {
            hold_request,
            seen: AtomicUsize::new(0),
            entered,
            release: tokio::sync::Notify::new(),
        };
        (Arc::new(gate), held)
    }

    async fn pass(&self) {
        if self.seen.fetch_add(1, Ordering::SeqCst) + 1 == self.hold_request {
            let _ = self.entered.send(());
            self.release.notified().await;
        }
    }
}

/// One peer's internal cluster surface, served over loopback HTTP.
struct ServedPeer {
    state: TrustServiceState,
    url: String,
    gate: Option<Arc<AuthorityGate>>,
    snapshot_unavailable: Arc<std::sync::atomic::AtomicBool>,
    authority_snapshot_unavailable: Arc<std::sync::atomic::AtomicBool>,
    authority_snapshot_override: Arc<std::sync::Mutex<Option<AuthoritySnapshotView>>>,
    cluster_status_override: Arc<std::sync::Mutex<Option<Value>>>,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    server: Option<std::thread::JoinHandle<()>>,
}

impl ServedPeer {
    fn reserve() -> (std::net::TcpListener, String) {
        Self::reserve_on("127.0.0.1:0")
    }

    fn reserve_on(address: &str) -> (std::net::TcpListener, String) {
        let listener = std::net::TcpListener::bind(address).test_unwrap();
        let url = format!("http://{}", listener.local_addr().test_unwrap());
        (listener, url)
    }

    fn serve(
        listener: std::net::TcpListener,
        url: String,
        state: TrustServiceState,
        gate: Option<Arc<AuthorityGate>>,
    ) -> Self {
        use axum::routing::{get, post};
        let held_gate = gate.clone();
        let snapshot_unavailable = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let served_snapshot_unavailable = snapshot_unavailable.clone();
        let authority_snapshot_unavailable = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let served_authority_snapshot_unavailable = authority_snapshot_unavailable.clone();
        let authority_snapshot_override =
            Arc::new(std::sync::Mutex::new(None::<AuthoritySnapshotView>));
        let served_authority_snapshot_override = authority_snapshot_override.clone();
        let cluster_status_override = Arc::new(std::sync::Mutex::new(None::<Value>));
        let served_cluster_status_override = cluster_status_override.clone();
        let cluster_status =
            move |state: State<TrustServiceState>, grant: Option<axum::Extension<RouteGrant>>| {
                let status_override = served_cluster_status_override.clone();
                async move {
                    let status = status_override.lock().test_unwrap().clone();
                    match status {
                        Some(status) => Json(status).into_response(),
                        None => handle_internal_cluster_status(state, grant).await,
                    }
                }
            };
        let cluster_snapshot =
            move |state: State<TrustServiceState>, grant: Option<axum::Extension<RouteGrant>>| {
                let unavailable = served_snapshot_unavailable.clone();
                async move {
                    if unavailable.load(Ordering::SeqCst) {
                        plain_http_error(StatusCode::SERVICE_UNAVAILABLE, "snapshot unavailable")
                    } else {
                        handle_internal_cluster_snapshot(state, grant).await
                    }
                }
            };
        let gated_authority_snapshot =
            move |state: State<TrustServiceState>, grant: Option<axum::Extension<RouteGrant>>| {
                let gate = gate.clone();
                let unavailable = served_authority_snapshot_unavailable.clone();
                let snapshot_override = served_authority_snapshot_override.clone();
                async move {
                    if let Err(response) =
                        require_peer_grant(grant.as_ref(), Scope::ClusterReplicate)
                    {
                        return response;
                    }
                    if unavailable.load(Ordering::SeqCst) {
                        return plain_http_error(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "authority snapshot unavailable",
                        );
                    }
                    if let Some(gate) = gate {
                        gate.pass().await;
                    }
                    let snapshot = snapshot_override.lock().test_unwrap().clone();
                    if let Some(snapshot) = snapshot {
                        return Json(snapshot).into_response();
                    }
                    handle_internal_authority_snapshot(state, grant).await
                }
            };
        let public = axum::Router::new().route(AUTHORITY_PATH, get(handle_authority_status));
        let internal = axum::Router::new()
            .route(INTERNAL_CLUSTER_STATUS_PATH, post(cluster_status))
            .route(
                INTERNAL_AUTHORITY_STATUS_PATH,
                post(handle_internal_authority_status),
            )
            .route(INTERNAL_CLUSTER_SNAPSHOT_PATH, post(cluster_snapshot))
            .route(
                INTERNAL_AUTHORITY_SNAPSHOT_PATH,
                post(gated_authority_snapshot),
            )
            .route(
                INTERNAL_REVOCATIONS_DELTA_PATH,
                post(handle_internal_revocations_delta),
            );
        let router = with_route_table(&state, public, internal);
        listener.set_nonblocking(true).test_unwrap();
        let (shutdown, stopped) = tokio::sync::oneshot::channel::<()>();
        let server = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .test_unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).test_unwrap();
                axum::serve(listener, router)
                    .with_graceful_shutdown(async move {
                        let _ = stopped.await;
                    })
                    .await
                    .test_unwrap();
            });
        });
        Self {
            state,
            url,
            gate: held_gate,
            snapshot_unavailable,
            authority_snapshot_unavailable,
            authority_snapshot_override,
            cluster_status_override,
            shutdown: Some(shutdown),
            server: Some(server),
        }
    }
}

impl Drop for ServedPeer {
    fn drop(&mut self) {
        // A held request would otherwise keep graceful shutdown waiting.
        if let Some(gate) = self.gate.as_ref() {
            gate.release.notify_one();
        }
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(server) = self.server.take() {
            let _ = server.join();
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum AuthorityFault {
    /// The importing node never had its replication anchor provisioned.
    UnpinnedImporter,
    /// The importing node's clock trails the signing custodian's.
    LaggingImporterClock,
    /// The exporting follower holds a pinned anchor but no live envelope.
    ExporterWithoutEnvelope,
    /// The elected signing custodian serves an earlier signed envelope than
    /// the one the importing follower has already authenticated.
    RelayedEnvelopeRegresses,
}

struct ReplicationPair {
    _directory: tempfile::TempDir,
    exporter: ServedPeer,
    _importer_peer: Option<ServedPeer>,
    importer: TrustServiceState,
    exporter_revocations: SqliteRevocationStore,
    provisioned_at: u64,
    importer_clock: NodeClock,
    authority: Option<ClusterAuthority>,
    kernel: Option<TestKernelInstallation>,
}

fn fixed_clock(unix_seconds: u64) -> Arc<dyn Clock> {
    Arc::new(FixedClock::new(unix_seconds))
}

/// An exporter whose revocation store already holds `REVOKED`, and an importer
/// whose signed-authority import from it is refused by `fault`.
fn replication_pair(fault: AuthorityFault) -> ReplicationPair {
    gated_replication_pair(fault, None)
}

fn gated_replication_pair(
    fault: AuthorityFault,
    gate: Option<Arc<AuthorityGate>>,
) -> ReplicationPair {
    let provisioned_at =
        unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}"));
    let directory = chio_test_support::private_tempdir().test_unwrap();
    let exporter_authority = directory.path().join("exporter-authority.sqlite3");
    let importer_authority = directory.path().join("importer-authority.sqlite3");
    let (listener, exporter_url) = ServedPeer::reserve();
    let (importer_listener, importer_url) = ServedPeer::reserve_on("127.0.0.2:0");

    let mut exporter = state_with_cluster(
        &exporter_url,
        &[&importer_url],
        None,
        Some(directory.path().join("exporter-revocations.sqlite3")),
        None,
    );
    exporter.config.authority_db_path = Some(exporter_authority.clone());
    let mut importer = state_with_cluster(
        &importer_url,
        &[exporter_url.as_str()],
        None,
        Some(directory.path().join("importer-revocations.sqlite3")),
        None,
    );
    importer.config.authority_db_path = Some(importer_authority.clone());
    let mut authority_snapshot_override = None;
    let exporter_clock = NodeClock::at(provisioned_at);
    let importer_clock = NodeClock::at(provisioned_at);
    let mut authority = None;
    let mut kernel = None;

    match fault {
        AuthorityFault::UnpinnedImporter => {
            let enrolled =
                ClusterAuthority::new("unpinned-importer", provisioned_at, Some(&exporter_url));
            kernel = Some(enrolled.install_custodian(
                &mut exporter,
                &exporter_authority,
                &exporter_clock,
            ));
            authority = Some(enrolled);
        }
        AuthorityFault::LaggingImporterClock => {
            let enrolled =
                ClusterAuthority::new("lagging-importer", provisioned_at, Some(&exporter_url));
            kernel = Some(enrolled.install_custodian(
                &mut exporter,
                &exporter_authority,
                &exporter_clock,
            ));
            let envelope = signed_envelope(&exporter);
            enrolled.install_observer(&mut importer, &importer_authority, &importer_clock, true);
            authority_store(&importer)
                .apply_signed_snapshot(&envelope)
                .test_unwrap();
            // The custodian now signs a full minute ahead of the importer's clock.
            exporter_clock.set(provisioned_at + 60);
            importer_clock.set(provisioned_at + 1);
            authority = Some(enrolled);
        }
        AuthorityFault::ExporterWithoutEnvelope => {
            // The importer holds custody. The exporter holds only the enrolled
            // anchor and never authenticated a live envelope.
            let enrolled = ClusterAuthority::new(
                "exporter-without-envelope",
                provisioned_at,
                Some(&importer_url),
            );
            kernel = Some(enrolled.install_custodian(
                &mut importer,
                &importer_authority,
                &importer_clock,
            ));
            enrolled.install_observer(&mut exporter, &exporter_authority, &exporter_clock, true);
            authority = Some(enrolled);
        }
        AuthorityFault::RelayedEnvelopeRegresses => {
            let issued_at = provisioned_at;
            let enrolled = ClusterAuthority::new(
                "relayed-envelope-regresses",
                issued_at,
                Some(&exporter_url),
            );
            kernel = Some(enrolled.install_custodian(
                &mut exporter,
                &exporter_authority,
                &exporter_clock,
            ));
            let relayed = signed_envelope(&exporter);
            enrolled.install_observer(&mut importer, &importer_authority, &importer_clock, true);
            exporter_clock.set(issued_at + 5);
            importer_clock.set(issued_at + 5);
            let current = signed_envelope(&exporter);
            authority_store(&importer)
                .apply_signed_snapshot(&current)
                .test_unwrap();
            // Custody-aware election keeps the exporter eligible to lead.
            // Return its genuine older envelope so import, rather than safe
            // prefix agreement with a nonleader, exercises replay refusal.
            authority_snapshot_override = Some(relayed);
            exporter_clock.set(issued_at + 10);
            importer_clock.set(issued_at + 10);
            authority = Some(enrolled);
        }
    }

    let exporter_revocations = exporter.revocation_store().test_unwrap();
    exporter_revocations
        .upsert_revocation(&RevocationRecord {
            capability_id: REVOKED.to_string(),
            revoked_at: 10,
        })
        .test_unwrap();
    let exporter = ServedPeer::serve(listener, exporter_url, exporter, gate);
    *exporter.authority_snapshot_override.lock().test_unwrap() = authority_snapshot_override;
    let importer_peer = if matches!(fault, AuthorityFault::LaggingImporterClock) {
        // The cached signed prefix gives the custodian actual current-term
        // quorum evidence without depending on follower public admission.
        // No authority import or reachability flag is fabricated by the fixture.
        let peer = ServedPeer::serve(importer_listener, importer_url, importer.clone(), None);
        sync_peer(&exporter.state, &peer.url).test_unwrap();
        load_authority_status_for_state(&exporter.state).test_unwrap();
        Some(peer)
    } else {
        None
    };
    ReplicationPair {
        _directory: directory,
        exporter,
        _importer_peer: importer_peer,
        importer,
        exporter_revocations,
        provisioned_at,
        importer_clock,
        authority,
        kernel,
    }
}

fn importer_revoked(pair: &ReplicationPair) -> bool {
    importer_holds(pair, REVOKED)
}

fn importer_holds(pair: &ReplicationPair, capability_id: &str) -> bool {
    pair.importer
        .revocation_store()
        .test_unwrap()
        .is_revoked(capability_id)
        .test_unwrap()
}

fn peer_view<T>(pair: &ReplicationPair, view: impl FnOnce(&PeerSyncState) -> T) -> T {
    with_peer_state(&pair.importer, &pair.exporter.url, view).test_unwrap()
}

/// The round reports the authority refusal and records it on the peer.
fn assert_recorded_refusal(
    pair: &ReplicationPair,
    fault: AuthorityFault,
    result: Result<(), CliError>,
) {
    let recorded = peer_view(pair, |peer| peer.last_error.clone());
    let expected = match fault {
        AuthorityFault::UnpinnedImporter => UNPINNED,
        AuthorityFault::LaggingImporterClock => OUTSIDE_FRESHNESS,
        AuthorityFault::RelayedEnvelopeRegresses => RELAY_REGRESSES,
        AuthorityFault::ExporterWithoutEnvelope => {
            // The exporter refuses to serve an envelope it cannot authenticate,
            // and the importer receives exactly that refusal over HTTP.
            let refusal = AuthorityStoreError::Fence(NO_LIVE_ENVELOPE.to_string()).to_string();
            let expected = CliError::cli_other_error(json!({ "error": refusal }).to_string());
            let error = result.test_unwrap_err();
            assert!(
                matches!(error, CliError::Chio(_)),
                "unexpected exporter refusal: {error:?}"
            );
            assert_eq!(error.to_string(), expected.to_string());
            assert_eq!(recorded, Some(expected.to_string()));
            return;
        }
    };
    assert!(
        matches!(
            &result,
            Err(CliError::AuthorityStore(AuthorityStoreError::Fence(message)))
                if message == expected
        ),
        "{fault:?}: expected authority refusal `{expected}`, got {result:?}"
    );
    assert_eq!(
        recorded,
        Some(CliError::from(AuthorityStoreError::Fence(expected.to_string())).to_string()),
        "{fault:?}: authority refusal not recorded"
    );
}

/// A normal round still pulls the revocation through its own lane and
/// finalizes before reporting the authority refusal.
fn assert_round_survives_refused_authority(fault: AuthorityFault) {
    let pair = replication_pair(fault);
    let progress = pair
        .importer
        .cluster_progress
        .as_ref()
        .test_unwrap()
        .subscribe();

    let result = sync_peer(&pair.importer, &pair.exporter.url);

    assert!(
        importer_revoked(&pair),
        "{fault:?}: revocation lane starved"
    );
    assert_eq!(*progress.borrow(), 1, "{fault:?}: round never finalized");
    assert_eq!(
        peer_view(&pair, |peer| peer.delta_records_since_snapshot),
        1,
        "{fault:?}: finalization dropped the pulled revocation"
    );
    assert!(peer_view(&pair, |peer| peer.health.is_reachable()));
    assert_recorded_refusal(&pair, fault, result);
}

/// A forced snapshot still recovers the revocation, clears the snapshot
/// demand and finalizes before reporting the authority refusal.
fn assert_snapshot_survives_refused_authority(fault: AuthorityFault) {
    let pair = replication_pair(fault);
    update_peer_state(&pair.importer, &pair.exporter.url, |peer| {
        peer.force_snapshot = true;
    });
    let progress = pair
        .importer
        .cluster_progress
        .as_ref()
        .test_unwrap()
        .subscribe();

    let result = sync_peer(&pair.importer, &pair.exporter.url);

    assert!(
        importer_revoked(&pair),
        "{fault:?}: snapshot recovery dropped the revocation"
    );
    assert_eq!(
        peer_view(&pair, |peer| peer.snapshot_applied_count),
        1,
        "{fault:?}: snapshot recovery never completed"
    );
    assert!(!peer_view(&pair, |peer| peer.force_snapshot));
    assert_eq!(*progress.borrow(), 1, "{fault:?}: round never finalized");
    assert_recorded_refusal(&pair, fault, result);
}

#[test]
fn unpinned_importer_round_still_replicates_revocations() {
    assert_round_survives_refused_authority(AuthorityFault::UnpinnedImporter);
}

#[test]
fn lagging_importer_clock_round_still_replicates_revocations() {
    assert_round_survives_refused_authority(AuthorityFault::LaggingImporterClock);
}

#[test]
fn exporter_without_envelope_round_still_replicates_revocations() {
    assert_round_survives_refused_authority(AuthorityFault::ExporterWithoutEnvelope);
}

#[test]
fn relayed_envelope_regression_round_still_replicates_revocations() {
    assert_round_survives_refused_authority(AuthorityFault::RelayedEnvelopeRegresses);
}

#[test]
fn unpinned_importer_snapshot_still_recovers_revocations() {
    assert_snapshot_survives_refused_authority(AuthorityFault::UnpinnedImporter);
}

#[test]
fn lagging_importer_clock_snapshot_still_recovers_revocations() {
    assert_snapshot_survives_refused_authority(AuthorityFault::LaggingImporterClock);
}

#[test]
fn exporter_without_envelope_snapshot_still_recovers_revocations() {
    assert_snapshot_survives_refused_authority(AuthorityFault::ExporterWithoutEnvelope);
}

#[test]
fn relayed_envelope_regression_snapshot_still_recovers_revocations() {
    assert_snapshot_survives_refused_authority(AuthorityFault::RelayedEnvelopeRegresses);
}

#[test]
fn authority_refusal_stays_reported_until_an_authority_import_succeeds() {
    let (gate, held) = AuthorityGate::holding(2);
    let pair = gated_replication_pair(AuthorityFault::LaggingImporterClock, Some(gate.clone()));
    let refusal =
        CliError::from(AuthorityStoreError::Fence(OUTSIDE_FRESHNESS.to_string())).to_string();
    let progress = pair
        .importer
        .cluster_progress
        .as_ref()
        .test_unwrap()
        .subscribe();

    let first = sync_peer(&pair.importer, &pair.exporter.url);
    assert!(matches!(
        &first,
        Err(CliError::AuthorityStore(AuthorityStoreError::Fence(message)))
            if message == OUTSIDE_FRESHNESS
    ));
    assert_eq!(
        peer_view(&pair, |peer| peer.last_error.clone()),
        Some(refusal.clone())
    );

    // The next round finalizes its streams, then blocks inside the second
    // authority request. A stream success is not an authority success.
    pair.exporter_revocations
        .upsert_revocation(&RevocationRecord {
            capability_id: REVOKED_LATER.to_string(),
            revoked_at: 11,
        })
        .test_unwrap();
    let round = {
        let importer = pair.importer.clone();
        let exporter_url = pair.exporter.url.clone();
        std::thread::spawn(move || sync_peer(&importer, &exporter_url))
    };
    held.recv_timeout(Duration::from_secs(30)).test_unwrap();
    assert!(
        importer_holds(&pair, REVOKED_LATER),
        "revocation lane starved"
    );
    assert_eq!(*progress.borrow(), 2, "stream round never finalized");
    assert_eq!(
        peer_view(&pair, |peer| peer.delta_records_since_snapshot),
        2
    );
    assert_eq!(
        peer_view(&pair, |peer| peer.last_error.clone()),
        Some(refusal.clone()),
        "stream finalization cleared an unresolved authority refusal"
    );

    gate.release.notify_one();
    let second = round.join().test_unwrap();
    assert!(matches!(
        &second,
        Err(CliError::AuthorityStore(AuthorityStoreError::Fence(message)))
            if message == OUTSIDE_FRESHNESS
    ));
    assert_eq!(
        peer_view(&pair, |peer| peer.last_error.clone()),
        Some(refusal)
    );

    // Once the importer's clock reaches the signer's, an authority import
    // succeeds and only then is the refusal resolved.
    pair.importer_clock.set(pair.provisioned_at + 120);
    sync_peer(&pair.importer, &pair.exporter.url).test_unwrap();
    assert_eq!(peer_view(&pair, |peer| peer.last_error.clone()), None);
    assert_eq!(*progress.borrow(), 3);
}

#[test]
fn clustered_startup_refuses_an_unpinned_authority_database() {
    let directory = chio_test_support::private_tempdir().test_unwrap();
    let authority_db_path = directory.path().join("authority.sqlite3");
    let enrolled = ClusterAuthority::new(
        "startup-pin",
        chio_test_support::clock::unix_seconds(),
        None,
    );
    let mut config = base_config();
    crate::trust_control::caller_credentials::tests::set_test_peers_with_secret(
        &mut config,
        "token",
        "https://node-a",
        &["https://node-b"],
    );
    config.authority_db_path = Some(authority_db_path.clone());

    let error = build_cluster_state(&config, config.listen, chio_test_support::clock::clock())
        .test_unwrap_err();
    assert_eq!(
        error.to_string(),
        CliError::cli_other_error(UNPINNED_STARTUP).to_string()
    );

    // A single node replicates no signed authority, so it needs no anchor.
    let mut standalone = config.clone();
    standalone.access = crate::trust_control::caller_credentials::tests::test_access("token");
    assert!(build_cluster_state(
        &standalone,
        standalone.listen,
        chio_test_support::clock::clock()
    )
    .test_unwrap()
    .is_none());

    enrolled.configure_observer(
        &mut config,
        &authority_db_path,
        chio_test_support::clock::clock(),
        true,
    );
    assert!(
        build_cluster_state(&config, config.listen, config.authority_clock())
            .test_unwrap()
            .is_some()
    );
}

#[test]
fn final_f11_refused_authority_is_degraded_until_a_signed_import_recovers() {
    let pair = replication_pair(AuthorityFault::LaggingImporterClock);
    assert_authority_freshness_refused(sync_peer(&pair.importer, &pair.exporter.url));
    assert!(importer_revoked(&pair), "revocations must keep progressing");
    assert!(peer_view(&pair, |peer| peer.health.is_reachable()));
    assert_eq!(peer_view(&pair, |peer| peer.health.label()), "degraded");
    update_peer_success(&pair.importer, &pair.exporter.url);
    update_peer_reachable(&pair.importer, &pair.exporter.url);
    assert_eq!(peer_view(&pair, |peer| peer.health.label()), "degraded");

    pair.importer_clock.set(pair.provisioned_at + 120);
    sync_peer(&pair.importer, &pair.exporter.url).test_unwrap();
    assert_eq!(peer_view(&pair, |peer| peer.health.label()), "healthy");
    assert_eq!(peer_view(&pair, |peer| peer.authority_error.clone()), None);
}

fn workload_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(AUTHORIZATION, "Bearer token".parse().test_unwrap());
    headers
}

fn assert_authority_freshness_refused(result: Result<(), CliError>) {
    assert!(
        matches!(result, Err(CliError::AuthorityStore(AuthorityStoreError::Fence(message))) if message == OUTSIDE_FRESHNESS)
    );
}

#[tokio::test]
async fn final_f11_follower_does_not_serve_issuer_trust_after_envelope_expiry() {
    let pair = replication_pair(AuthorityFault::LaggingImporterClock);
    pair.importer_clock.set(pair.provisioned_at + 300);
    let response = handle_authority_status(State(pair.importer), workload_headers()).await;
    assert_eq!(
        response.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "follower served trusted issuer keys at its signed envelope's exclusive expiry"
    );
}

#[tokio::test]
async fn final_f11_known_stale_follower_refuses_authority_reads_and_reports_health() {
    use tower::ServiceExt;

    let pair = replication_pair(AuthorityFault::LaggingImporterClock);
    let authority = pair.authority.as_ref().test_unwrap();
    let custodian = &pair.exporter.state;
    let compromised = authority_store(custodian).status().test_unwrap().public_key;
    authority.rotate(
        custodian,
        pair.kernel.as_ref().test_unwrap(),
        SUCCESSOR_SEED,
        None,
    );
    authority.revoke(custodian, &compromised.id());
    assert_authority_freshness_refused(sync_peer(&pair.importer, &pair.exporter.url));
    assert!(importer_revoked(&pair));
    let response = handle_authority_status(State(pair.importer.clone()), workload_headers()).await;
    let health = crate::trust_control::trust_control_health::install_health_routes(Router::new())
        .with_state(pair.importer.clone())
        .oneshot(
            axum::http::Request::builder()
                .uri(HEALTH_PATH)
                .body(axum::body::Body::empty())
                .test_unwrap(),
        )
        .await
        .test_unwrap();
    let health: Value =
        serde_json::from_slice(&to_bytes(health.into_body(), 64 * 1024).await.test_unwrap())
            .test_unwrap();
    assert_eq!(
        response.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "a follower whose elected leader's authority import was refused served the old issuer"
    );
    assert_eq!(health["authority"]["available"], false);
    assert_eq!(health["cluster"]["degradedPeers"], 1);
    assert_eq!(health["cluster"]["healthyPeers"], 0);
}

async fn assert_inspection_refused<T>(result: Result<T, Response>, reason: &str) {
    let response = match result {
        Err(response) => response,
        Ok(_) => panic!("authority inspection unexpectedly succeeded"),
    };
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body: Value = serde_json::from_slice(
        &to_bytes(response.into_body(), 64 * 1024)
            .await
            .test_unwrap(),
    )
    .test_unwrap();
    assert_eq!(body.get("error").and_then(Value::as_str), Some(reason));
}

#[tokio::test(flavor = "current_thread")]
async fn final_f11_inspection_capacity_is_nonqueued_and_independent() {
    let state = state_with_cluster(IMPORTER_URL, &[], None, None, None);
    let held = state
        .authority_inspection_lane
        .clone()
        .acquire_many_owned(8)
        .await
        .test_unwrap();
    assert_inspection_refused(
        inspect_authority_state(&state, |_| -> Result<(), Response> {
            panic!("capacity refusal must precede work")
        })
        .await,
        "authority inspection is at capacity",
    )
    .await;
    assert_eq!(state.authority_health_lane.available_permits(), 1);
    assert_eq!(state.public_passport_challenge_lane.available_permits(), 16);
    assert_eq!(state.leader_forward_lane.available_permits(), 64);
    assert_eq!(state.receipt_query_lane.available_permits(), 4);
    drop(held);
    assert_eq!(
        inspect_authority_state(&state, |_| Ok(7))
            .await
            .test_unwrap(),
        7
    );
}

#[tokio::test(flavor = "current_thread")]
async fn final_f11_inspection_cancellation_keeps_blocking_work_admitted() {
    let state = state_with_cluster(IMPORTER_URL, &[], None, None, None);
    let (entered_tx, mut entered) = tokio::sync::mpsc::unbounded_channel();
    let (release, released) = std::sync::mpsc::channel();
    let worker_state = state.clone();
    let worker = tokio::spawn(async move {
        inspect_authority_state(&worker_state, move |_| {
            entered_tx.send(()).test_unwrap();
            released.recv_timeout(Duration::from_secs(30)).test_unwrap();
            Ok(())
        })
        .await
    });
    tokio::time::timeout(Duration::from_secs(30), entered.recv())
        .await
        .test_unwrap()
        .test_unwrap();
    assert!(
        !worker.is_finished(),
        "blocking inspection occupied the async worker"
    );
    assert_eq!(state.authority_inspection_lane.available_permits(), 7);
    worker.abort();
    assert!(worker.await.test_unwrap_err().is_cancelled());
    assert_eq!(state.authority_inspection_lane.available_permits(), 7);
    release.send(()).test_unwrap();
    let returned = tokio::time::timeout(
        Duration::from_secs(30),
        state
            .authority_inspection_lane
            .clone()
            .acquire_many_owned(8),
    )
    .await
    .test_unwrap()
    .test_unwrap();
    drop(returned);
    assert_eq!(state.authority_inspection_lane.available_permits(), 8);
}

#[tokio::test]
async fn final_f11_inspection_rechecks_election_term_after_work() {
    let peer_url = "http://127.0.0.2:3301";
    let state = state_with_cluster(IMPORTER_URL, &[peer_url], None, None, None);
    update_peer_reachable(&state, peer_url);
    assert_inspection_refused(
        inspect_authority_state(&state, |state| {
            state
                .cluster
                .as_ref()
                .test_unwrap()
                .lock()
                .test_unwrap()
                .election_term += 1;
            Ok(())
        })
        .await,
        "cluster authority context changed during inspection",
    )
    .await;
}

#[tokio::test]
async fn final_f11_inspection_rechecks_authority_head_after_work() {
    let directory = chio_test_support::private_tempdir().test_unwrap();
    let mut state = state_with_cluster(IMPORTER_URL, &[], None, None, None);
    let path = directory.path().join("authority.sqlite3");
    let now = unix_timestamp_now().test_unwrap();
    let authority = Arc::new(ClusterAuthority::new("inspection-head", now, None));
    let _kernel = authority.install_custodian(&mut state, &path, &NodeClock::at(now));
    let rotating = Arc::clone(&authority);
    assert_inspection_refused(
        inspect_authority_state(&state, move |state| {
            rotating
                .chain
                .rotate(&authority_store(state), SUCCESSOR_SEED, None)
                .test_unwrap();
            Ok(())
        })
        .await,
        "authority state changed during inspection",
    )
    .await;
    assert_eq!(
        load_authority_status_for_state(&state)
            .test_unwrap()
            .generation,
        Some(2)
    );
}

#[tokio::test]
async fn final_f11_inspection_sync_guard_rechecks_authority_head() {
    let directory = chio_test_support::private_tempdir().test_unwrap();
    let mut state = state_with_cluster(IMPORTER_URL, &[], None, None, None);
    let path = directory.path().join("sync-authority.sqlite3");
    let now = unix_timestamp_now().test_unwrap();
    let authority = ClusterAuthority::new("inspection-sync-head", now, None);
    let _kernel = authority.install_custodian(&mut state, &path, &NodeClock::at(now));
    let result = tokio::task::spawn_blocking(move || {
        let _permit = state
            .authority_inspection_lane
            .clone()
            .try_acquire_owned()
            .test_unwrap();
        inspect_authority_state_blocking(&state, |state| {
            authority
                .chain
                .rotate(&authority_store(state), SUCCESSOR_SEED, None)
                .test_unwrap();
            Ok(())
        })
    })
    .await
    .test_unwrap();
    assert_inspection_refused(result, "authority state changed during inspection").await;
}

#[tokio::test]
async fn final_f11_inspection_sync_guard_rechecks_election_term() {
    let peer_url = "http://127.0.0.2:3301";
    let state = state_with_cluster(IMPORTER_URL, &[peer_url], None, None, None);
    update_peer_reachable(&state, peer_url);
    let result = tokio::task::spawn_blocking(move || {
        let _permit = state
            .authority_inspection_lane
            .clone()
            .try_acquire_owned()
            .test_unwrap();
        inspect_authority_state_blocking(&state, |state| {
            state
                .cluster
                .as_ref()
                .test_unwrap()
                .lock()
                .test_unwrap()
                .election_term += 1;
            Ok(())
        })
    })
    .await
    .test_unwrap();
    assert_inspection_refused(
        result,
        "cluster authority context changed during inspection",
    )
    .await;
}

#[tokio::test]
async fn final_f11_inspection_commit_checks_initial_context_without_late_refusal() {
    let peer_url = "http://127.0.0.2:3301";
    let state = state_with_cluster(IMPORTER_URL, &[peer_url], None, None, None);
    assert_inspection_refused(
        run_authority_commit(&state, |_| -> Result<(), Response> {
            panic!("commit work entered without initial quorum")
        })
        .await,
        "cluster authority context changed during inspection",
    )
    .await;
    update_peer_reachable(&state, peer_url);
    let result = run_authority_commit(&state, |state| {
        // This models a completed, already-guarded transaction. The outer
        // worker must not turn its committed success into a late refusal.
        state
            .cluster
            .as_ref()
            .test_unwrap()
            .lock()
            .test_unwrap()
            .election_term += 1;
        Ok("committed")
    })
    .await
    .test_unwrap();
    assert_eq!(result, "committed");
    assert_eq!(state.authority_inspection_lane.available_permits(), 8);
}
