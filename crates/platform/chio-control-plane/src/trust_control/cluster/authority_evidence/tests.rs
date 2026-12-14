use super::*;
use chio_security_types::clock::FixedClock;

#[test]
fn same_clock_reading_does_not_bind_a_different_clock() {
    let runtime: Arc<dyn Clock> = Arc::new(FixedClock::new(41));
    let replacement: Arc<dyn Clock> = Arc::new(FixedClock::new(41));
    assert!(require_runtime_clock(&runtime, &Arc::clone(&runtime)).is_ok());
    assert!(require_runtime_clock(&runtime, &replacement).is_err());
}

#[test]
fn peer_status_must_match_the_entire_live_projection_in_order() {
    // Exercise only canonical-text comparison, without key or database setup.
    let mut status = TrustAuthorityStatus {
        configured: true,
        backend: Some("sqlite".into()),
        public_key: Some("current".into()),
        generation: Some(2),
        rotated_at: Some(41),
        issuer_state: None,
        applies_to_future_sessions_only: false,
        trusted_public_keys: vec!["prior".into(), "current".into()],
    };
    let matches = |status: &TrustAuthorityStatus| {
        matches_enrolled_keys(
            status,
            "current",
            ["prior", "current"].into_iter().map(String::from),
        )
    };
    assert!(matches(&status));
    status.public_key = Some("current ".into());
    assert!(!matches(&status));
    status.public_key = Some("current".into());
    for advertised in [
        &["current"][..],
        &["prior", "current", "extra"],
        &["current", "prior"],
        &["prior ", "current"],
        &["current", "current"],
    ] {
        status.trusted_public_keys = advertised.iter().copied().map(String::from).collect();
        assert!(!matches(&status));
    }
    status.trusted_public_keys = vec!["prior".into()];
    assert!(!matches_enrolled_keys(
        &status,
        "current",
        std::iter::once("prior".into())
    ));
}

#[test]
fn elected_source_requires_stable_identity_quorum_role_and_term() {
    let leader = || ClusterStatusResponse {
        self_url: "leader-a".into(),
        leader_url: Some("leader-a".into()),
        role: "leader".into(),
        has_quorum: true,
        quorum_size: 2,
        reachable_nodes: 2,
        election_term: 17,
        signing_custody: true,
        authority_lease: None,
        replication: Default::default(),
        peers: Vec::new(),
        budget_ack_heads: Vec::new(),
    };
    let before = leader();
    let mut after = leader();
    assert!(source_is_stable_leader(&before, &after, "leader-a"));
    let refused = |other: &ClusterStatusResponse| {
        assert!(!source_is_stable_leader(&before, other, "leader-a"));
        assert!(!source_is_stable_leader(other, &before, "leader-a"));
    };
    after.election_term += 1;
    refused(&after);
    after = leader();
    after.self_url = "alias".into();
    refused(&after);
    after = leader();
    after.leader_url = Some("leader-b".into());
    refused(&after);
    after = leader();
    after.role = "follower".into();
    refused(&after);
    after = leader();
    after.has_quorum = false;
    refused(&after);
}
