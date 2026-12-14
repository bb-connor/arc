use super::*;
type Test = Result<(), Box<dyn std::error::Error>>;

fn election() -> (ClusterConsensusView, ClusterAuthorityLeaseView) {
    let node = "https://leader".to_owned();
    (
        ClusterConsensusView {
            self_url: node.clone(),
            leader_url: Some(node.clone()),
            role: "leader",
            has_quorum: true,
            quorum_size: 2,
            reachable_nodes: 2,
            election_term: 7,
        },
        ClusterAuthorityLeaseView {
            authority_id: node.clone(),
            leader_url: node,
            term: 7,
            lease_id: "https://leader#term-7".into(),
            lease_epoch: 7,
            term_started_at: Some(8),
            lease_expires_at: 13,
            lease_ttl_ms: 5_000,
            lease_valid: true,
        },
    )
}

#[test]
fn a_peer_can_be_current_without_becoming_the_local_signer() -> Test {
    let (mut view, lease) = election();
    assert!(Election::select(&view, &lease, 10)?.is_local());
    view.self_url = "https://observer".into();
    assert!(Election::select(&view, &lease, 10).is_err());
    view.role = "follower";
    assert!(!Election::select(&view, &lease, 10)?.is_local());
    view.has_quorum = false;
    assert!(Election::select(&view, &lease, 10).is_err());
    Ok(())
}

#[test]
fn a_later_lease_cannot_extend_an_inflight_selection() -> Test {
    let (view, mut lease) = election();
    let observed = Election::select(&view, &lease, 10)?;
    assert!(Election::select(&view, &lease, 7).is_err());
    assert!(Election::select(&view, &lease, 14).is_err());
    lease.lease_expires_at = 18;
    let renewed = Election::select(&view, &lease, 13)?;
    observed.check(&renewed, 13)?;
    assert!(observed.check(&renewed, 14).is_err());
    assert!(observed.check(&renewed, 12).is_err());
    assert!(observed
        .check(&Election::select(&view, &lease, 9)?, 10)
        .is_err());
    lease.term_started_at = Some(9);
    assert!(observed
        .check(&Election::select(&view, &lease, 11)?, 11)
        .is_err());
    for stale in [
        Election {
            leader: "https://other".into(),
            ..renewed.clone()
        },
        Election {
            local: "https://other".into(),
            ..renewed.clone()
        },
        Election {
            term: 8,
            ..renewed.clone()
        },
    ] {
        assert!(observed.check(&stale, 13).is_err());
    }
    Ok(())
}

#[test]
fn every_election_field_is_checked_before_selection() {
    let (view, lease) = election();
    for changed in [
        ClusterAuthorityLeaseView {
            authority_id: "https://other".into(),
            ..lease.clone()
        },
        ClusterAuthorityLeaseView {
            leader_url: "https://other".into(),
            ..lease.clone()
        },
        ClusterAuthorityLeaseView {
            lease_epoch: 6,
            ..lease.clone()
        },
        ClusterAuthorityLeaseView {
            term: 6,
            ..lease.clone()
        },
        ClusterAuthorityLeaseView {
            lease_id: "https://leader#term-6".into(),
            ..lease.clone()
        },
        ClusterAuthorityLeaseView {
            lease_ttl_ms: 0,
            ..lease.clone()
        },
        ClusterAuthorityLeaseView {
            lease_valid: false,
            ..lease.clone()
        },
    ] {
        assert!(Election::select(&view, &changed, 10).is_err());
    }
    for changed in [
        ClusterConsensusView {
            self_url: String::new(),
            ..view.clone()
        },
        ClusterConsensusView {
            has_quorum: false,
            ..view.clone()
        },
        ClusterConsensusView {
            reachable_nodes: 1,
            ..view.clone()
        },
        ClusterConsensusView {
            quorum_size: 0,
            ..view.clone()
        },
        ClusterConsensusView {
            election_term: 0,
            ..view.clone()
        },
        ClusterConsensusView {
            leader_url: None,
            ..view.clone()
        },
    ] {
        assert!(Election::select(&changed, &lease, 10).is_err());
    }
}
