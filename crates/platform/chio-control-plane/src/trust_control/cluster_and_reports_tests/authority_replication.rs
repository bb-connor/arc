use super::*;
use crate::issuance::test_authority_head::TestKernelInstallation;
use std::time::Instant;

/// An actual authenticated peer surface with a private runtime and dynamic URL.
pub(super) struct LoopbackPeer {
    pub(super) state: TrustServiceState,
    pub(super) url: String,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    worker: Option<std::thread::JoinHandle<()>>,
    finished: std::sync::mpsc::Receiver<Result<(), String>>,
}

impl LoopbackPeer {
    pub(super) fn reserve(address: &str) -> (std::net::TcpListener, String) {
        let listener = std::net::TcpListener::bind(address).test_unwrap();
        let url = format!("http://{}", listener.local_addr().test_unwrap());
        (listener, url)
    }

    pub(super) fn serve(
        listener: std::net::TcpListener,
        url: String,
        state: TrustServiceState,
    ) -> Self {
        use axum::routing::{get, post};
        let public = axum::Router::new().route(AUTHORITY_PATH, get(handle_authority_status));
        let internal = axum::Router::new()
            .route(
                INTERNAL_CLUSTER_STATUS_PATH,
                post(handle_internal_cluster_status),
            )
            .route(
                INTERNAL_AUTHORITY_STATUS_PATH,
                post(handle_internal_authority_status),
            )
            .route(
                INTERNAL_CLUSTER_SNAPSHOT_PATH,
                post(handle_internal_cluster_snapshot),
            )
            .route(
                INTERNAL_AUTHORITY_SNAPSHOT_PATH,
                post(handle_internal_authority_snapshot),
            )
            .route(
                INTERNAL_REVOCATIONS_DELTA_PATH,
                post(handle_internal_revocations_delta),
            );
        let router = with_route_table(&state, public, internal);
        listener.set_nonblocking(true).test_unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let (finished_tx, finished) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            use std::future::IntoFuture;
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .test_unwrap();
            let outcome = runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).test_unwrap();
                let (stopping, stopping_rx) = tokio::sync::oneshot::channel();
                let serving = axum::serve(listener, router)
                    .with_graceful_shutdown(async move {
                        let _ = stopped.await;
                        let _ = stopping.send(());
                    })
                    .into_future();
                tokio::pin!(serving);
                tokio::select! {
                    result = &mut serving => result.map_err(|error| error.to_string()),
                    _ = stopping_rx => tokio::time::timeout(Duration::from_secs(30), serving)
                        .await
                        .map_err(|_| "loopback peer shutdown timed out".to_string())?
                        .map_err(|error| error.to_string()),
                }
            });
            runtime.shutdown_timeout(Duration::from_secs(5));
            let _ = finished_tx.send(outcome);
        });
        Self {
            state,
            url,
            stop: Some(stop),
            worker: Some(worker),
            finished,
        }
    }
}

impl Drop for LoopbackPeer {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        let Some(worker) = self.worker.take() else {
            return;
        };
        match self.finished.recv_timeout(Duration::from_secs(40)) {
            Ok(outcome) => {
                let joined = worker.join();
                if !std::thread::panicking() {
                    joined.test_unwrap();
                    outcome.test_unwrap();
                }
            }
            Err(error) => {
                // The deadline prevents a broken fixture from hanging the suite.
                // A disconnected channel still propagates the worker's panic.
                if matches!(error, std::sync::mpsc::RecvTimeoutError::Disconnected) {
                    let joined = worker.join();
                    if !std::thread::panicking() {
                        joined.test_unwrap();
                    }
                }
                if !std::thread::panicking() {
                    panic!("loopback peer did not complete shutdown: {error}");
                }
            }
        }
    }
}

/// Bootstrap convergence first, then authenticate real signed peer agreement.
pub(super) struct AdmittedReplicationPair {
    pub(super) source: LoopbackPeer,
    pub(super) follower: LoopbackPeer,
    pub(super) authority: ClusterAuthority,
    pub(super) kernel: TestKernelInstallation,
}

impl AdmittedReplicationPair {
    /// The source holds custody of `stream` at `directory/source.db`; the
    /// follower holds only the enrolled anchor at `directory/follower.db`.
    pub(super) fn new(directory: &std::path::Path, stream: &str) -> Self {
        Self::new_with(directory, stream, |_, _, _| {})
    }

    /// As [`Self::new`]; `prepare` runs on the installed source before any
    /// peer is served or synchronized.
    pub(super) fn new_with(
        directory: &std::path::Path,
        stream: &str,
        prepare: impl FnOnce(&ClusterAuthority, &TrustServiceState, &TestKernelInstallation),
    ) -> Self {
        let (source_listener, source_url) = LoopbackPeer::reserve("127.0.0.1:0");
        let (follower_listener, follower_url) = LoopbackPeer::reserve("127.0.0.2:0");
        let at = chio_test_support::clock::unix_seconds();
        let authority = ClusterAuthority::new(stream, at, Some(&source_url));
        let mut source = state_with_cluster(&source_url, &[&follower_url], None, None, None);
        let kernel = authority.install_custodian_port(
            &mut source,
            &directory.join("source.db"),
            chio_test_support::clock::clock(),
        );
        let mut follower = state_with_cluster(&follower_url, &[&source_url], None, None, None);
        authority.install_observer_port(
            &mut follower,
            &directory.join("follower.db"),
            chio_test_support::clock::clock(),
            true,
        );
        prepare(&authority, &source, &kernel);
        let source = LoopbackPeer::serve(source_listener, source_url, source);
        let follower = LoopbackPeer::serve(follower_listener, follower_url, follower);
        // The first import can converge before the elected source admits trust.
        let initial = sync_peer(&follower.state, &source.url).test_unwrap_err();
        assert!(
            matches!(initial, CliError::Chio(_)),
            "unexpected refusal: {initial}"
        );
        assert_eq!(
            initial.to_string(),
            CliError::cli_other_error(
                json!({"error": "cluster authority context changed during inspection"}).to_string()
            )
            .to_string(),
            "first convergence import must not imply serving admission"
        );
        sync_peer(&source.state, &follower.url).test_unwrap();
        let source_view = load_authority_status_for_state(&source.state).test_unwrap();
        sync_peer(&follower.state, &source.url).test_unwrap();
        let follower_view = load_authority_status_for_state(&follower.state).test_unwrap();
        assert_eq!(source_view.issuer_state, follower_view.issuer_state);
        assert_eq!(current_leader_url(&source.state), Some(source.url.clone()));
        assert_eq!(
            current_leader_url(&follower.state),
            Some(source.url.clone())
        );
        Self {
            source,
            follower,
            authority,
            kernel,
        }
    }

    /// Refresh only authenticated transport contact, without importing authority.
    pub(super) fn refresh_transport_context(&self) -> Result<(), CliError> {
        for (local, remote) in [
            (&self.source, &self.follower),
            (&self.follower, &self.source),
        ] {
            let client = service_runtime::client::build_cluster_peer_client(
                &local.state.config.access,
                &remote.url,
            )?;
            let status = client.cluster_status()?;
            assert_eq!(status.self_url, remote.url);
            update_peer_reachable(&local.state, &remote.url);
        }
        for local in [&self.source, &self.follower] {
            let view = cluster_consensus_view(&local.state).test_unwrap();
            assert!(view.has_quorum, "fresh authenticated contact: {view:?}");
            assert_eq!(view.leader_url.as_deref(), Some(self.source.url.as_str()));
        }
        Ok(())
    }
}

#[test]
fn unsigned_authority_full_snapshot_cannot_insert_issuer() {
    let root = chio_test_support::private_tempdir().test_unwrap();
    let path = root.path().join("authority.db");
    let enrolled = ClusterAuthority::new(
        "deny-unsigned",
        chio_test_support::clock::unix_seconds(),
        None,
    );
    let authority = enrolled.provision_observer(
        &path,
        &NodeClock::at(chio_test_support::clock::unix_seconds()),
    );
    let before = authority.snapshot().test_unwrap();
    let mut forged = before.clone();
    forged
        .trusted_keys
        .push(chio_kernel::AuthorityTrustedKeySnapshot {
            key_id: crate::test_keys::key_id(UNPINNED_SEED),
            generation: 1,
            activated_at: before.rotated_at,
            lifecycle: chio_kernel::authority::lifecycle::AuthorityKeyLifecycle::Active,
        });
    let mut state = state_with_cluster(
        "http://127.0.0.1:3300",
        &["http://127.0.0.1:3301"],
        None,
        None,
        None,
    );
    let mut snapshot = build_cluster_state_snapshot(&state).test_unwrap();
    snapshot.authority = Some(authority_snapshot_view(forged));
    let port = Arc::clone(&state.finding_challenge_clock);
    enrolled.install_observer_port(&mut state, &path, port, false);
    assert!(matches!(
        apply_cluster_snapshot(&state, "http://127.0.0.1:3301", snapshot),
        Err(CliError::AuthorityStore(chio_kernel::AuthorityStoreError::Fence(message)))
            if message == "unsigned authority snapshot"
    ));
    assert_eq!(authority.snapshot().test_unwrap(), before);
}

#[test]
fn unsigned_authority_plaintext_off_loopback_is_refused_even_with_local_override() {
    for url in [
        "http://192.0.2.8:4000",
        "http://10.0.0.5",
        "http://node-a",
        "http://[2001:db8::1]",
    ] {
        assert!(
            matches!(normalize_cluster_config_url(url, true), Err(error)
            if error.to_string().contains("plaintext cluster URLs require a literal loopback address")),
            "plaintext accepted: {url}"
        );
    }
    for url in [
        "https://node-a",
        "http://127.0.0.1:4000",
        "http://[::1]:4000",
    ] {
        assert!(
            normalize_cluster_config_url(url, true).is_ok(),
            "valid transport refused: {url}"
        );
    }
}

pub(super) fn pull_snapshot(
    state: &TrustServiceState,
    wire: &AuthoritySnapshotView,
) -> Result<(), CliError> {
    with_snapshot_peer(serde_json::to_vec(wire).test_unwrap(), |endpoint| {
        let access = crate::trust_control::caller_credentials::tests::test_access_with_cluster(
            "token",
            &[],
            Some("http://127.0.0.1:3300"),
            &[endpoint],
        );
        let client = crate::trust_control::service_runtime::client::build_cluster_peer_client(
            &access, endpoint,
        )?;
        sync_peer_authority(state, &client)
    })
}

fn with_snapshot_peer(
    response: Vec<u8>,
    pull: impl FnOnce(&str) -> Result<Option<String>, CliError>,
) -> Result<(), CliError> {
    use crate::trust_control::caller_credentials::PeerEnvelope;
    use crate::trust_control::route_authorization::PEER_ENVELOPE_MAX_BYTES;
    use axum::body::Bytes;
    use axum::extract::DefaultBodyLimit;
    use axum::http::{StatusCode, Uri};
    use std::future::IntoFuture;

    let listener = std::net::TcpListener::bind("127.0.0.1:0").test_unwrap();
    listener.set_nonblocking(true).test_unwrap();
    let endpoint = format!("http://{}", listener.local_addr().test_unwrap());
    let (seen, request) = std::sync::mpsc::sync_channel(1);
    let response = Bytes::from(response);
    let router = axum::Router::new()
        .route(
            INTERNAL_AUTHORITY_SNAPSHOT_PATH,
            axum::routing::post(move |uri: Uri, bytes: Bytes| async move {
                if uri.query().is_some()
                    || !matches!(PeerEnvelope::decode(&bytes), Ok((_, body)) if body.is_empty())
                    || seen.try_send(()).is_err()
                {
                    return Err(StatusCode::BAD_REQUEST);
                }
                Ok(([("content-type", "application/json")], response))
            }),
        )
        .layer(DefaultBodyLimit::max(PEER_ENVELOPE_MAX_BYTES));

    std::thread::scope(|scope| {
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let peer = scope.spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .test_unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).test_unwrap();
                let serving = axum::serve(listener, router).into_future();
                tokio::select! {
                    _ = stopped => (),
                    _ = tokio::time::timeout(CONTROL_HTTP_TIMEOUT, serving) => (),
                }
            });
            // Cancel any connection still reading the envelope or writing the response.
            runtime.shutdown_timeout(Duration::from_secs(1));
        });
        let result = pull(&endpoint);
        let _ = stop.send(());
        let joined = peer.join();
        // A refused host, role or clock can fail before a socket is opened.
        let digest = result?;
        joined.test_unwrap();
        if digest.is_none() || request.try_recv().is_err() {
            return Err(CliError::cli_other_error(
                "authority pull completed without a snapshot request",
            ));
        }
        Ok(())
    })
}

#[test]
fn snapshot_peer_cancels_before_connect_and_preserves_the_pull_error() {
    let start = Instant::now();
    let result = with_snapshot_peer(Vec::new(), |_| {
        Err(CliError::AuthorityStore(
            chio_kernel::AuthorityStoreError::Fence("synthetic pre-fetch rejection".into()),
        ))
    });
    assert!(matches!(
        result,
        Err(CliError::AuthorityStore(chio_kernel::AuthorityStoreError::Fence(message)))
            if message == "synthetic pre-fetch rejection"
    ));
    for digest in [None, Some("00".repeat(32))] {
        assert!(with_snapshot_peer(Vec::new(), |_| Ok(digest)).is_err());
    }
    assert!(
        start.elapsed() < CONTROL_HTTP_TIMEOUT,
        "peer waited for its HTTP deadline"
    );
}

#[test]
fn authority_replication_both_import_paths_reject_injected_issuer_and_kernel_denies_it() {
    let root = chio_test_support::private_tempdir().test_unwrap();
    let early_time = chio_test_support::clock::unix_seconds()
        .checked_sub(1)
        .test_expect("fixture clock permits an earlier envelope");
    // Provision, rotate and sign one second early, then bootstrap at the
    // current time.
    let early_clock = chio_test_support::clock::scope_unix_secs(early_time);
    let mut early = None;
    let pair = AdmittedReplicationPair::new_with(
        root.path(),
        "network-test",
        |authority, source, kernel| {
            authority.rotate(source, kernel, SUCCESSOR_SEED, None);
            early = Some(signed_envelope(source));
            drop(early_clock);
        },
    );
    let signed = early.test_unwrap();
    let follower = authority_store(&pair.follower.state);
    let imported = follower.signed_snapshot().test_unwrap();
    assert!(
        imported
            .proof
            .as_ref()
            .test_expect("bootstrap proof")
            .issued_at
            > signed.proof.as_ref().test_expect("early proof").issued_at,
        "bootstrap must import a strictly later signed envelope"
    );
    let state = pair.follower.state.clone();
    let template = build_cluster_state_snapshot(&state).test_unwrap();
    let template = serde_json::to_value(template).test_unwrap();
    let attacker = UNPINNED_SEED;
    let mut injected = signed.clone();
    injected
        .snapshot
        .trusted_keys
        .push(chio_kernel::AuthorityTrustedKeySnapshot {
            key_id: crate::test_keys::key_id(attacker),
            generation: 2,
            activated_at: signed.snapshot.rotated_at,
            lifecycle: chio_kernel::authority::lifecycle::AuthorityKeyLifecycle::Active,
        });
    for mut forged in [injected, signed.clone()] {
        if forged.snapshot == signed.snapshot {
            forged.proof = None;
        }
        let before = follower.snapshot().test_unwrap();
        let expected = if forged.proof.is_none() {
            "unsigned authority snapshot"
        } else {
            "authority snapshot differs from authenticated chain"
        };
        assert!(matches!(pull_snapshot(&state, &forged),
            Err(CliError::AuthorityStore(chio_kernel::AuthorityStoreError::Fence(message)))
                if message == expected));
        let mut full: ClusterStateSnapshotResponse =
            serde_json::from_value(template.clone()).test_unwrap();
        full.authority = Some(forged);
        assert!(
            matches!(apply_cluster_snapshot(&state, &pair.source.url, full),
            Err(CliError::AuthorityStore(chio_kernel::AuthorityStoreError::Fence(message)))
                if message == expected)
        );
        assert_eq!(follower.snapshot().test_unwrap(), before);
        assert_kernel_rejects_issuer(attacker, root.path());
    }
    let source = &pair.source.state;
    let fresh = signed_envelope(source);
    pull_snapshot(&state, &fresh).test_unwrap();
    assert_eq!(
        follower.snapshot().test_unwrap(),
        authority_store(source).snapshot().test_unwrap()
    );
    pair.authority
        .rotate(source, &pair.kernel, LATER_SUCCESSOR_SEED, None);
    let mut full: ClusterStateSnapshotResponse = serde_json::from_value(template).test_unwrap();
    full.authority = Some(signed_envelope(source));
    apply_cluster_snapshot(&state, &pair.source.url, full).test_unwrap();
    assert_eq!(
        follower.snapshot().test_unwrap(),
        authority_store(source).snapshot().test_unwrap()
    );
    assert_kernel_rejects_issuer(attacker, root.path());
}

#[test]
fn authority_replication_rejects_older_signed_envelope_after_bootstrap_without_mutation() {
    let root = chio_test_support::private_tempdir().test_unwrap();
    let early_time = chio_test_support::clock::unix_seconds()
        .checked_sub(1)
        .test_expect("fixture clock permits an earlier envelope");
    let early_clock = chio_test_support::clock::scope_unix_secs(early_time);
    let mut early = None;
    let pair = AdmittedReplicationPair::new_with(
        root.path(),
        "old-envelope-control",
        |authority, source, kernel| {
            authority.rotate(source, kernel, SUCCESSOR_SEED, None);
            early = Some(signed_envelope(source));
            drop(early_clock);
        },
    );
    let old = early.test_unwrap();
    let follower = authority_store(&pair.follower.state);
    let state = &pair.follower.state;
    let imported = follower.signed_snapshot().test_unwrap();
    assert!(
        imported
            .proof
            .as_ref()
            .test_expect("bootstrap proof")
            .issued_at
            > old.proof.as_ref().test_expect("early proof").issued_at
    );
    let before = follower.snapshot().test_unwrap();
    for full_import in [false, true] {
        let outcome = if full_import {
            let mut full = build_cluster_state_snapshot(state).test_unwrap();
            full.authority = Some(old.clone());
            apply_cluster_snapshot(state, &pair.source.url, full)
        } else {
            pull_snapshot(state, &old)
        };
        assert!(matches!(outcome,
            Err(CliError::AuthorityStore(chio_kernel::AuthorityStoreError::Fence(message)))
                if message == "authority envelope replay regresses issuance time"));
        assert_eq!(follower.snapshot().test_unwrap(), before);
    }
}

/// A kernel whose Capability slot is the enrolled generation-1 head
/// ([`CUSTODY_SEED`]) and whose Receipt key is the pinned seed 41.
pub(super) fn pinned_head_kernel(root: &std::path::Path) -> chio_kernel::ChioKernel {
    let policy_path = root.join("kernel.yaml");
    std::fs::write(
        &policy_path,
        "kernel:\n  allow_ephemeral_receipt_log: true\n  allow_ephemeral_revocation_store: true\n",
    )
    .test_unwrap();
    let policy = crate::policy::load_policy(&policy_path).test_unwrap();
    let inputs = crate::kernel_builder::tests::inputs_with_capability(
        crate::test_keys::keypair(41),
        crate::test_keys::keypair(CUSTODY_SEED),
    )
    .test_unwrap();
    crate::build_kernel_with_clock(policy, inputs, chio_test_support::clock::clock()).test_unwrap()
}

/// A `read` call on `test-server` under `capability`.
pub(super) fn kernel_request(
    capability: CapabilityToken,
    request_id: &str,
) -> chio_kernel::ToolCallRequest {
    let agent_id = capability.subject.to_hex();
    chio_kernel::ToolCallRequest {
        request_id: request_id.into(),
        capability,
        tool_name: "read".into(),
        server_id: "test-server".into(),
        agent_id,
        arguments: json!({}),
        dpop_proof: None,
        execution_nonce: None,
        governed_intent: None,
        approval_token: None,
        approval_tokens: Vec::new(),
        threshold_approval_proposal: None,
        supplemental_authorization: None,
        model_metadata: None,
        federated_origin_kernel_id: None,
        declassification_grant: None,
    }
}

/// The kernel denies a capability whose issuer it does not pin, and signs
/// that denial with its pinned Receipt key.
pub(super) fn assert_kernel_denies_untrusted_issuer(
    kernel: &chio_kernel::ChioKernel,
    capability: CapabilityToken,
    request_id: &str,
) {
    let response = kernel
        .evaluate_tool_call_blocking(&kernel_request(capability, request_id))
        .test_unwrap();
    assert_eq!(response.verdict, chio_kernel::Verdict::Deny);
    let reason = response.reason.as_deref().test_unwrap();
    assert!(
        reason.contains("not found among trusted") || reason.contains("not a trusted CA"),
        "unexpected rejection: {reason}"
    );
    assert!(response
        .receipt
        .verify_signature(&crate::test_keys::public_key(41))
        .test_unwrap());
}

/// A kernel whose Capability trust is the enrolled head refuses a capability
/// that the unpinned `attacker` seed issued.
fn assert_kernel_rejects_issuer(attacker: u8, root: &std::path::Path) {
    let kernel = pinned_head_kernel(root);
    let subject = crate::test_keys::key_id(ISSUED_SUBJECT_SEED);
    let scope: ChioScope = serde_json::from_value(json!({"grants": [{
        "server_id": "test-server", "tool_name": "read", "operations": ["invoke"], "constraints": []
    }], "resource_grants": [], "prompt_grants": []}))
    .test_unwrap();
    let now = chio_test_support::clock::unix_seconds();
    let capability = CapabilityToken::sign(
        chio_core::capability::token::CapabilityTokenBody {
            id: "refused-issuer-capability".to_string(),
            issuer: crate::test_keys::key_id(attacker),
            subject,
            scope,
            issued_at: now,
            expires_at: now + 60,
            delegation_chain: vec![],
            aggregate_invocation_budget: None,
        },
        &crate::test_keys::capability_signer(attacker),
    )
    .test_unwrap();
    assert_kernel_denies_untrusted_issuer(&kernel, capability, "refused-issuer");
}

#[test]
fn authority_replication_peer_client_rejects_plaintext_and_redirects() {
    use std::io::{Read, Write};
    let plaintext_peer = crate::trust_control::caller_credentials::tests::config(&format!(
        "{}{}",
        crate::trust_control::caller_credentials::tests::credential(
            "client",
            "caller",
            "secret",
            &["receipts:read"],
            None
        ),
        crate::trust_control::caller_credentials::tests::peer(
            "http://192.0.2.1:4000",
            &crate::test_keys::keypair(UNPINNED_SEED),
            crate::trust_control::caller_credentials::tests::REPLICA_SCOPES,
        )
    ));
    assert!(matches!(
        crate::trust_control::caller_credentials::TrustAccessConfig::from_toml_str(&plaintext_peer),
        Err(crate::trust_control::caller_credentials::TrustAccessError::InvalidPeerUrl { reason, .. })
            if reason.contains("plaintext cluster URLs require a literal loopback address")
    ));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").test_unwrap();
    let endpoint = format!("http://{}", listener.local_addr().test_unwrap());
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().test_unwrap();
        let mut request = [0; 4096];
        stream.read(&mut request).test_unwrap();
        stream.write_all(b"HTTP/1.1 302 Found\r\nLocation: http://192.0.2.1/authority\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").test_unwrap();
    });
    let access = crate::trust_control::caller_credentials::tests::test_access_with_cluster(
        "token",
        &[],
        Some("http://127.0.0.1:3300"),
        &[&endpoint],
    );
    let client = crate::trust_control::service_runtime::client::build_cluster_peer_client(
        &access, &endpoint,
    )
    .test_unwrap();
    // A disabled redirect reaches the bounded decoder with this empty body.
    // Following Location would instead attempt off-loopback network I/O.
    assert!(matches!(
        client.authority_snapshot(),
        Err(CliError::SignedJson(_))
    ));
    server.join().test_unwrap();
}
