use super::*;

#[path = "forwarded_authority_term.rs"]
mod forwarded_authority_term;
use chio_core::crypto::{DisjointRoleKeys, RoleSigner, Signer};
use chio_kernel::authority::lifecycle::AuthorityLifecycleChange;
use chio_kernel::authority::replication::{
    AuthorityReplicationAnchor, SignedAuthoritySnapshot, SignedAuthorityTransition,
};

struct MajorityCluster {
    _directory: tempfile::TempDir,
    leader: ServedPeer,
    majority: ServedPeer,
    minority: Option<ServedPeer>,
    minority_url: String,
    at: u64,
    leader_clock: NodeClock,
    minority_clock: NodeClock,
    authority: ClusterAuthority,
    _kernel: crate::issuance::test_authority_head::TestKernelInstallation,
}

fn majority_cluster() -> MajorityCluster {
    let directory = chio_test_support::private_tempdir().test_unwrap();
    let at = unix_timestamp_now().test_unwrap();
    let leader_clock = NodeClock::at(at);
    let minority_clock = NodeClock::at(at);
    let majority_clock = NodeClock::at(at);
    let (leader_listener, leader_url) = ServedPeer::reserve();
    let (majority_listener, majority_url) = ServedPeer::reserve_on("127.0.0.2:0");
    let (minority_listener, minority_url) = ServedPeer::reserve_on("127.0.0.3:0");
    let leader_path = directory.path().join("leader.sqlite3");
    let authority = ClusterAuthority::new("authority-majority-contract", at, Some(&leader_url));
    let mut leader = state_with_cluster(
        &leader_url,
        &[&majority_url, &minority_url],
        None,
        None,
        None,
    );
    let kernel = authority.install_custodian(&mut leader, &leader_path, &leader_clock);
    let envelope = signed_envelope(&leader);
    let mut peers = Vec::new();
    for (name, url, other, clock) in [
        ("majority", &majority_url, &minority_url, &majority_clock),
        ("minority", &minority_url, &majority_url, &minority_clock),
    ] {
        let path = directory.path().join(format!("{name}.sqlite3"));
        let mut state = state_with_cluster(url, &[&leader_url, other], None, None, None);
        authority.install_observer(&mut state, &path, clock, true);
        authority_store(&state)
            .apply_signed_snapshot(&envelope)
            .test_unwrap();
        peers.push(state);
    }
    let leader = ServedPeer::serve(leader_listener, leader_url, leader, None);
    let majority = ServedPeer::serve(majority_listener, majority_url, peers.remove(0), None);
    let minority = ServedPeer::serve(
        minority_listener,
        minority_url.clone(),
        peers.remove(0),
        None,
    );
    sync_peer(&leader.state, &majority.url).test_unwrap();
    sync_peer(&leader.state, &minority.url).test_unwrap();
    load_authority_status_for_state(&leader.state).test_unwrap();
    MajorityCluster {
        _directory: directory,
        leader,
        majority,
        minority: Some(minority),
        minority_url,
        at,
        leader_clock,
        minority_clock,
        authority,
        _kernel: kernel,
    }
}

async fn assert_admitted_read_and_issue(state: &TrustServiceState) {
    let head = EnrolledIssueHead::select(state);
    let read = handle_authority_status(State(state.clone()), workload_headers()).await;
    let read_status = read.status();
    let read_body: Value =
        serde_json::from_slice(&to_bytes(read.into_body(), 64 * 1024).await.test_unwrap())
            .test_unwrap();
    let issued = handle_issue_capability(
        State(state.clone()),
        workload_headers(),
        Json(IssueCapabilityRequest {
            subject_public_key: crate::test_keys::pk1(ISSUED_SUBJECT_SEED),
            scope: ChioScope::default(),
            ttl_seconds: 60,
            runtime_attestation: None,
        }),
    )
    .await;
    let issue_status = issued.status();
    let issue_bytes = to_bytes(issued.into_body(), 64 * 1024).await.test_unwrap();
    eprintln!("fresh majority with failed minority: read={read_status} {read_body}, issue={issue_status} {}", String::from_utf8_lossy(&issue_bytes));
    assert_eq!(
        read_status,
        StatusCode::OK,
        "minority transport failure vetoed fresh signed majority"
    );
    assert_eq!(issue_status, StatusCode::OK);
    let issued: IssueCapabilityResponse = serde_json::from_slice(&issue_bytes).test_unwrap();
    let published: TrustAuthorityStatus = serde_json::from_value(read_body).test_unwrap();
    head.assert_published(&published);
    head.assert_issued(state, &issued.capability);
}

fn retire_old_issuer(
    anchor: &AuthorityReplicationAnchor,
    current: &SignedAuthoritySnapshot,
    signer: &RoleSigner,
    retired_key: &PublicKey,
    at: u64,
    policy: &DisjointRoleKeys,
) -> SignedAuthoritySnapshot {
    let proof = current.proof.as_ref().test_unwrap();
    let mut transitions = proof.transitions.clone();
    transitions.push(
        SignedAuthorityTransition::sign_change(
            anchor,
            &current.snapshot,
            &proof.chain_commitment,
            AuthorityLifecycleChange::Retire {
                key_id: retired_key.id(),
            },
            &signer.public_key().test_unwrap(),
            at,
            signer,
            policy,
        )
        .test_unwrap(),
    );
    SignedAuthoritySnapshot::sign(anchor, transitions, at, signer, policy).test_unwrap()
}

fn known_head(state: &TrustServiceState, peer_url: &str) -> Option<String> {
    with_peer_state(state, peer_url, |peer| {
        peer.authority_refused_history
            .as_ref()
            .map(|witness| witness.head().to_string())
    })
    .test_unwrap()
}

#[tokio::test]
async fn final_f11_majority_transport_refusal_does_not_veto_fresh_signed_quorum() {
    let mut cluster = majority_cluster();
    cluster
        .minority
        .as_ref()
        .test_unwrap()
        .authority_snapshot_unavailable
        .store(true, Ordering::SeqCst);
    let refused = sync_peer(&cluster.leader.state, &cluster.minority_url).test_unwrap_err();
    assert!(
        matches!(refused, CliError::Chio(_)),
        "unexpected authority refusal: {refused}"
    );
    assert_eq!(
        refused.to_string(),
        CliError::cli_other_error(json!({"error":"authority snapshot unavailable"}).to_string())
            .to_string()
    );
    drop(cluster.minority.take());
    let unavailable = sync_peer(&cluster.leader.state, &cluster.minority_url).test_unwrap_err();
    assert!(
        matches!(&unavailable, CliError::Chio(error) if error.to_string().contains("trust control service transport failed:")),
        "unexpected closed-peer transport refusal: {unavailable}"
    );
    sync_peer(&cluster.leader.state, &cluster.majority.url).test_unwrap();
    assert!(
        with_peer_state(&cluster.leader.state, &cluster.minority_url, |peer| peer
            .authority_error
            .is_some()
            && !peer.health.is_reachable()
            && peer.authority_refused_history.is_none())
        .test_unwrap()
    );
    assert!(
        crate::trust_control::cluster::cluster_consensus_view(&cluster.leader.state)
            .test_unwrap()
            .has_quorum
    );
    assert_admitted_read_and_issue(&cluster.leader.state).await;
}

#[tokio::test]
async fn final_f11_majority_known_signed_fork_survives_minority_transport_loss() {
    let mut cluster = majority_cluster();
    let source_path = cluster
        .leader
        .state
        .config
        .authority_db_path
        .as_ref()
        .test_unwrap();
    let source = authority_store(&cluster.leader.state);
    // The minority still holds the generation-1 envelope. An enrolled fork
    // from that base, signed off-host by the same head, rotates to a key the
    // leader never selects.
    let base = signed_envelope(&cluster.leader.state);
    let local = cluster.authority.rotate(
        &cluster.leader.state,
        &cluster._kernel,
        SUCCESSOR_SEED,
        None,
    );
    let minority = cluster.minority.as_ref().test_unwrap();
    let enrollment = cluster.authority.chain.enrollment();
    let anchor = enrollment.anchor();
    let base_proof = base.proof.as_ref().test_unwrap();
    let fork_transition = SignedAuthorityTransition::sign(
        anchor,
        &base.snapshot,
        &base_proof.chain_commitment,
        &crate::test_keys::public_key(LATER_SUCCESSOR_SEED),
        cluster.at,
        &crate::test_keys::capability_signer(CUSTODY_SEED),
        enrollment.keys(),
    )
    .test_unwrap();
    let mut fork_transitions = base_proof.transitions.clone();
    fork_transitions.push(fork_transition);
    let fork = SignedAuthoritySnapshot::sign(
        anchor,
        fork_transitions,
        cluster.at,
        &crate::test_keys::capability_signer(LATER_SUCCESSOR_SEED),
        enrollment.keys(),
    )
    .test_unwrap();
    authority_store(&minority.state)
        .apply_signed_snapshot(&fork)
        .test_unwrap();
    assert_ne!(fork.snapshot.key_id, local.public_key.id());
    let rejected = sync_peer(&cluster.leader.state, &cluster.minority_url).test_unwrap_err();
    assert!(
        matches!(rejected, CliError::AuthorityStore(AuthorityStoreError::Fence(reason))
        if reason == "peer authority history conflicts with local authenticated history")
    );
    let known = known_head(&cluster.leader.state, &cluster.minority_url).test_unwrap();
    let view = public_authority_verification_status(
        source_path,
        &cluster.leader.state.config,
        &cluster.leader.state.finding_challenge_clock,
    )
    .test_unwrap();
    assert!(
        !view.contains_authenticated_history(&known),
        "fork became part of local history"
    );
    // A later matching prefix must not erase the previously authenticated fork.
    let matching = source.signed_snapshot().test_unwrap();
    *minority.authority_snapshot_override.lock().test_unwrap() = Some(matching.clone());
    sync_peer(&cluster.leader.state, &cluster.minority_url).test_unwrap();
    assert_eq!(
        known_head(&cluster.leader.state, &cluster.minority_url),
        Some(known.clone())
    );
    assert_unresolved(
        handle_authority_status(State(cluster.leader.state.clone()), workload_headers()).await,
    )
    .await;
    // The custodian extends its own canonical history by retiring the old
    // issuer and keeps signing custody, but that history cannot supersede
    // the known fork.
    cluster.authority.retire(
        &cluster.leader.state,
        &crate::test_keys::key_id(CUSTODY_SEED),
    );
    let extension = signed_envelope(&cluster.leader.state);
    *minority.authority_snapshot_override.lock().test_unwrap() = Some(extension.clone());
    sync_peer(&cluster.leader.state, &cluster.minority_url).test_unwrap();
    assert_eq!(source.status().test_unwrap().generation, 3);
    assert_eq!(source.status().test_unwrap().public_key, local.public_key);
    assert_eq!(
        known_head(&cluster.leader.state, &cluster.minority_url),
        Some(known.clone())
    );
    assert!(
        with_peer_state(&cluster.leader.state, &cluster.minority_url, |peer| peer
            .authority_refused_history
            .as_ref()
            .test_unwrap()
            .has_conflict())
        .test_unwrap()
    );
    drop(cluster.minority.take());
    let unavailable = sync_peer(&cluster.leader.state, &cluster.minority_url).test_unwrap_err();
    assert!(
        matches!(&unavailable, CliError::Chio(error) if error.to_string().contains("trust control service transport failed:"))
    );
    sync_peer(&cluster.leader.state, &cluster.majority.url).test_unwrap();
    assert!(
        crate::trust_control::cluster::cluster_consensus_view(&cluster.leader.state)
            .test_unwrap()
            .has_quorum
    );
    assert_eq!(
        known_head(&cluster.leader.state, &cluster.minority_url),
        Some(known)
    );
    assert_unresolved(
        handle_authority_status(State(cluster.leader.state.clone()), workload_headers()).await,
    )
    .await;
    assert_unresolved(
        handle_issue_capability(
            State(cluster.leader.state.clone()),
            workload_headers(),
            Json(IssueCapabilityRequest {
                subject_public_key: crate::test_keys::pk1(ISSUED_SUBJECT_SEED),
                scope: ChioScope::default(),
                ttl_seconds: 60,
                runtime_attestation: None,
            }),
        )
        .await,
    )
    .await;
}

#[tokio::test]
async fn final_f11_majority_known_newer_survives_replay_refusal_and_transport_loss() {
    let mut cluster = majority_cluster();
    let source_path = cluster
        .leader
        .state
        .config
        .authority_db_path
        .clone()
        .test_unwrap();
    let old = authority_store(&cluster.leader.state)
        .status()
        .test_unwrap();
    // A genuine enrolled successor extends the leader's history off-host. The
    // minority authenticates and serves it; the leader never signed it.
    let enrollment = cluster.authority.chain.enrollment();
    let anchor = enrollment.anchor();
    let current = signed_envelope(&cluster.leader.state);
    let proof = current.proof.as_ref().test_unwrap();
    let transition = SignedAuthorityTransition::sign(
        anchor,
        &current.snapshot,
        &proof.chain_commitment,
        &crate::test_keys::public_key(SUCCESSOR_SEED),
        cluster.at + 1,
        &crate::test_keys::capability_signer(CUSTODY_SEED),
        enrollment.keys(),
    )
    .test_unwrap();
    let mut transitions = proof.transitions.clone();
    transitions.push(transition);
    let extension = SignedAuthoritySnapshot::sign(
        anchor,
        transitions,
        cluster.at + 1,
        &crate::test_keys::capability_signer(SUCCESSOR_SEED),
        enrollment.keys(),
    )
    .test_unwrap();
    assert_ne!(old.public_key, crate::test_keys::public_key(SUCCESSOR_SEED));
    cluster.minority_clock.set(cluster.at + 1);
    let minority = cluster.minority.as_ref().test_unwrap();
    authority_store(&minority.state)
        .apply_signed_snapshot(&extension)
        .test_unwrap();
    cluster.leader_clock.set(cluster.at + 2);
    // The owner exports a later envelope of its own older head. A newer signed
    // envelope is authenticated, but an issuer never imports a peer envelope.
    signed_envelope(&cluster.leader.state);
    let inspection =
        chio_store_sqlite::authority::SqliteAuthorityInspection::open_existing_with_clock(
            &source_path,
            fixed_clock(cluster.at + 2),
            cluster.authority.chain.enrollment(),
        )
        .test_unwrap();
    assert_eq!(
        inspection
            .peer_chain_evidence(&extension)
            .test_unwrap()
            .history,
        chio_store_sqlite::authority::AuthorityPeerHistory::Newer
    );
    let rejected = sync_peer(&cluster.leader.state, &cluster.minority_url).test_unwrap_err();
    assert!(
        matches!(rejected, CliError::AuthorityStore(AuthorityStoreError::Fence(reason))
        if reason == "an authority issuer cannot import a peer envelope")
    );
    let known = known_head(&cluster.leader.state, &cluster.minority_url).test_unwrap();
    assert_eq!(
        known,
        extension.proof.as_ref().test_unwrap().chain_commitment
    );
    assert_eq!(
        public_authority_status(
            &cluster.leader.state.config,
            &cluster.leader.state.finding_challenge_clock
        )
        .test_unwrap()
        .public_key,
        Some(old.public_key.to_text())
    );
    drop(cluster.minority.take());
    let unavailable = sync_peer(&cluster.leader.state, &cluster.minority_url).test_unwrap_err();
    assert!(
        matches!(&unavailable, CliError::Chio(error) if error.to_string().contains("trust control service transport failed:"))
    );
    sync_peer(&cluster.leader.state, &cluster.majority.url).test_unwrap();
    assert!(
        crate::trust_control::cluster::cluster_consensus_view(&cluster.leader.state)
            .test_unwrap()
            .has_quorum
    );
    assert_eq!(
        known_head(&cluster.leader.state, &cluster.minority_url),
        Some(known)
    );
    assert_unresolved(
        handle_authority_status(State(cluster.leader.state.clone()), workload_headers()).await,
    )
    .await;
}

#[tokio::test]
async fn final_f11_delayed_peer_history_keeps_maximal_witness_and_recovers_after_shorter_relay() {
    let cluster = majority_cluster();
    let source_path = cluster
        .leader
        .state
        .config
        .authority_db_path
        .as_ref()
        .test_unwrap();
    let source = authority_store(&cluster.leader.state);
    let enrollment = cluster.authority.chain.enrollment();
    let policy = enrollment.keys();
    let anchor = source.replication_anchor().test_unwrap();
    let current = source.signed_snapshot().test_unwrap();
    let old_key = crate::test_keys::public_key(CUSTODY_SEED);
    let new_signer = crate::test_keys::capability_signer(SUCCESSOR_SEED);
    let next = SignedAuthorityTransition::sign(
        &anchor,
        &current.snapshot,
        &current.proof.as_ref().test_unwrap().chain_commitment,
        &crate::test_keys::public_key(SUCCESSOR_SEED),
        cluster.at,
        &crate::test_keys::capability_signer(CUSTODY_SEED),
        policy,
    )
    .test_unwrap();
    let first = SignedAuthoritySnapshot::sign(&anchor, vec![next], cluster.at, &new_signer, policy)
        .test_unwrap();
    let second = retire_old_issuer(&anchor, &first, &new_signer, &old_key, cluster.at, policy);
    let inspection =
        chio_store_sqlite::authority::SqliteAuthorityInspection::open_existing_with_clock(
            source_path,
            fixed_clock(cluster.at),
            cluster.authority.chain.enrollment(),
        )
        .test_unwrap();
    let first_evidence = inspection.peer_chain_evidence(&first).test_unwrap();
    let delayed_evidence = inspection.peer_chain_evidence(&second).test_unwrap();
    assert_eq!(
        first_evidence.history,
        chio_store_sqlite::authority::AuthorityPeerHistory::Newer
    );
    assert_eq!(
        delayed_evidence.history,
        chio_store_sqlite::authority::AuthorityPeerHistory::Newer
    );
    update_peer_state(&cluster.leader.state, &cluster.minority_url, |peer| {
        peer.authority_refused_history = Some(AuthorityHistoryWitness::new(&first_evidence));
    });

    // Reproduce the read/record interleaving: another import resolves C1 after
    // C2 was authenticated against the older local transaction but before the
    // peer mutex records C2. A local containment check would incorrectly keep
    // only resolved C1. The custodian commits the same C1 rotation itself:
    // an issuer never imports a peer envelope.
    cluster.authority.rotate(
        &cluster.leader.state,
        &cluster._kernel,
        SUCCESSOR_SEED,
        None,
    );
    update_peer_state(&cluster.leader.state, &cluster.minority_url, |peer| {
        peer.authority_refused_history
            .as_mut()
            .test_unwrap()
            .observe(&delayed_evidence);
    });
    // An out-of-order older reply was also authenticated before the local
    // import. Its retained membership must preserve the longer C2 witness.
    update_peer_state(&cluster.leader.state, &cluster.minority_url, |peer| {
        peer.authority_refused_history
            .as_mut()
            .test_unwrap()
            .observe(&first_evidence);
    });
    assert_eq!(
        known_head(&cluster.leader.state, &cluster.minority_url),
        Some(delayed_evidence.chain_commitment.clone())
    );
    let view = public_authority_verification_status(
        source_path,
        &cluster.leader.state.config,
        &cluster.leader.state.finding_challenge_clock,
    )
    .test_unwrap();
    assert!(view.holds_current_signing_custody);
    assert!(view.contains_authenticated_history(&first_evidence.chain_commitment));
    assert!(!view.contains_authenticated_history(&delayed_evidence.chain_commitment));

    // Actual HTTP observation of the shorter valid relay neither replaces C2
    // nor creates a conflict. C2 remains unresolved until genuine convergence.
    let minority = cluster.minority.as_ref().test_unwrap();
    *minority.authority_snapshot_override.lock().test_unwrap() = Some(first);
    sync_peer(&cluster.leader.state, &cluster.minority_url).test_unwrap();
    assert_eq!(
        known_head(&cluster.leader.state, &cluster.minority_url),
        Some(delayed_evidence.chain_commitment.clone())
    );
    assert!(
        !with_peer_state(&cluster.leader.state, &cluster.minority_url, |peer| peer
            .authority_refused_history
            .as_ref()
            .test_unwrap()
            .has_conflict())
        .test_unwrap()
    );
    assert_unresolved(
        handle_authority_status(State(cluster.leader.state.clone()), workload_headers()).await,
    )
    .await;
    // The custodian commits the C2 retirement itself; the relay then
    // serves the same history.
    cluster
        .authority
        .retire(&cluster.leader.state, &old_key.id());
    *minority.authority_snapshot_override.lock().test_unwrap() = Some(second);
    sync_peer(&cluster.leader.state, &cluster.minority_url).test_unwrap();
    sync_peer(&cluster.leader.state, &cluster.majority.url).test_unwrap();
    assert_eq!(source.status().test_unwrap().generation, 3);
    assert_admitted_read_and_issue(&cluster.leader.state).await;

    // Truly incomparable authenticated knowledge remains a conflict even when
    // the retained maximal head is now encompassed by local history.
    let fork_transition = SignedAuthorityTransition::sign(
        &anchor,
        &anchor.snapshot,
        &anchor.commitment().test_unwrap(),
        &crate::test_keys::public_key(LATER_SUCCESSOR_SEED),
        cluster.at,
        &crate::test_keys::capability_signer(CUSTODY_SEED),
        policy,
    )
    .test_unwrap();
    let fork = SignedAuthoritySnapshot::sign(
        &anchor,
        vec![fork_transition],
        cluster.at,
        &crate::test_keys::capability_signer(LATER_SUCCESSOR_SEED),
        policy,
    )
    .test_unwrap();
    *minority.authority_snapshot_override.lock().test_unwrap() = Some(fork);
    let refusal = sync_peer(&cluster.leader.state, &cluster.minority_url).test_unwrap_err();
    assert!(
        matches!(refusal, CliError::AuthorityStore(AuthorityStoreError::Fence(reason))
        if reason == "peer authority history conflicts with local authenticated history")
    );
    assert!(
        with_peer_state(&cluster.leader.state, &cluster.minority_url, |peer| peer
            .authority_refused_history
            .as_ref()
            .test_unwrap()
            .has_conflict())
        .test_unwrap()
    );
    let view = public_authority_verification_status(
        source_path,
        &cluster.leader.state.config,
        &cluster.leader.state.finding_challenge_clock,
    )
    .test_unwrap();
    assert!(view.contains_authenticated_history(&delayed_evidence.chain_commitment));
    assert_unresolved(
        handle_authority_status(State(cluster.leader.state.clone()), workload_headers()).await,
    )
    .await;
}
