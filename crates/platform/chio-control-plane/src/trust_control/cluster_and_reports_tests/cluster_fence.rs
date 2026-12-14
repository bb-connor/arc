use super::*;
use crate::issuance::SqliteAuthorityHost;
use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, Keypair, RoleSigner, Signer};
use chio_kernel::authority::lifecycle::AuthorityKeyLifecycle;
use chio_kernel::authority::replication::{
    AuthorityReplicationAnchor, SignedAuthoritySnapshot, SignedAuthorityTransition,
};
use chio_kernel::{AuthoritySnapshot, AuthorityTrustedKeySnapshot};
use chio_security_types::clock::{Clock, FixedClock};
use chio_store_sqlite::authority::AuthorityEnrollment;
use std::path::Path;
use std::sync::Arc;

const ROTATED_AT: u64 = 99;
const NOW: u64 = ROTATED_AT + 1;
const PEER_KEYS: [u8; 3] = [0xa1, 0xa2, 0xa3];

fn enrolled_config(path: &Path) -> TrustServiceConfig {
    let mut config = base_config();
    crate::trust_control::caller_credentials::tests::set_test_peers_with_secret(
        &mut config,
        "token",
        "https://node-a",
        &["https://node-b"],
    );

    // Select the complete peer policy and starting generation before either
    // signed transition is produced. The service receives only public pins.
    let [root, current, successor] =
        PEER_KEYS.map(|seed| Keypair::from_seed(&[seed; 32]).public_key());
    let anchor = AuthorityReplicationAnchor::new(
        "cluster-fence".into(),
        AuthoritySnapshot {
            key_id: root.id(),
            generation: 1,
            rotated_at: 10,
            trusted_keys: vec![AuthorityTrustedKeySnapshot {
                key_id: root.id(),
                generation: 1,
                activated_at: 10,
                lifecycle: AuthorityKeyLifecycle::Active,
            }],
        },
    )
    .test_unwrap();
    let pins = DisjointRoleKeys::from_pins(
        [root, current, successor].map(|key| (AuthorityRole::Capability, key)),
    )
    .test_unwrap();
    let enrollment = AuthorityEnrollment::new(anchor, pins).test_unwrap();
    let host = SqliteAuthorityHost::observer(
        path.to_path_buf(),
        Arc::new(FixedClock::new(NOW)),
        config.authority_replication_clock_policy().test_unwrap(),
        Arc::new(enrollment),
    )
    .test_unwrap();
    config.authority_db_path = Some(path.to_path_buf());
    config.sqlite_authority = Some(host);
    config.validate().test_unwrap();
    let selected = config.sqlite_authority_for(path).test_unwrap();
    assert!(!selected.is_issuer());
    assert!(config.capability_issuance.is_none());
    assert!(Arc::ptr_eq(&config.authority_clock(), &selected.clock()));
    config
}

// Produce the signed history outside the observer, using a fresh backend for
// each independently enrolled Capability identity.
fn peer_history(host: &SqliteAuthorityHost) -> (SignedAuthoritySnapshot, SignedAuthoritySnapshot) {
    let enrollment = host.enrollment();
    let anchor = enrollment.anchor();
    let initial = anchor.commitment().test_unwrap();
    let now = host.clock().unix_millis().test_unwrap().as_secs();
    let [root, current, successor] = PEER_KEYS.map(|seed| {
        RoleSigner::new(
            AuthorityRole::Capability,
            Arc::new(Keypair::from_seed(&[seed; 32])),
        )
    });
    let next_key = current.public_key().test_unwrap();
    let last_key = successor.public_key().test_unwrap();
    let first = SignedAuthorityTransition::sign(
        anchor,
        &anchor.snapshot,
        &initial,
        &next_key,
        ROTATED_AT,
        &root,
        enrollment.keys(),
    )
    .test_unwrap();
    let commitment = first.commitment().test_unwrap();
    let active = SignedAuthoritySnapshot::sign(
        anchor,
        vec![first.clone()],
        ROTATED_AT,
        &current,
        enrollment.keys(),
    )
    .test_unwrap();
    active
        .verify(anchor, &anchor.snapshot, &initial, now, enrollment.keys())
        .test_unwrap();
    assert_eq!(active.snapshot.generation, 2);
    assert_eq!(active.snapshot.key_id, next_key.id());

    // A second transition in the same second makes the generation check
    // decisive when the node recovers its previously persisted term.
    let second = SignedAuthorityTransition::sign(
        anchor,
        &active.snapshot,
        &commitment,
        &last_key,
        ROTATED_AT,
        &current,
        enrollment.keys(),
    )
    .test_unwrap();
    let rotated = SignedAuthoritySnapshot::sign(
        anchor,
        vec![first, second],
        now,
        &successor,
        enrollment.keys(),
    )
    .test_unwrap();
    rotated
        .verify(
            anchor,
            &active.snapshot,
            &commitment,
            now,
            enrollment.keys(),
        )
        .test_unwrap();
    assert_eq!(rotated.snapshot.generation, 3);
    assert_eq!(rotated.snapshot.key_id, last_key.id());
    assert_eq!(rotated.snapshot.rotated_at, active.snapshot.rotated_at);
    (active, rotated)
}

#[cfg(target_os = "linux")]
fn persisted_config(path: &Path, leader: &str, rotate: bool) -> TrustServiceConfig {
    let config = enrolled_config(path);
    let host = config.sqlite_authority_for(path).test_unwrap();
    let (active, rotated) = peer_history(host);
    let authority = SqliteCapabilityAuthority::provision(
        path,
        host.clock(),
        host.policy(),
        host.enrollment(),
        None,
    )
    .test_unwrap();
    assert!(authority.apply_signed_snapshot(&active).test_unwrap());
    assert!(authority.seed_cluster_fence(Some(leader), 7).test_unwrap());
    let (before, fence) = authority.status_and_cluster_fence().test_unwrap();
    assert_eq!(before.issuer_state, active.snapshot);
    assert_eq!(fence.authority_generation, before.generation);
    assert_eq!(fence.authority_rotated_at, before.rotated_at);
    assert_eq!(fence.election_term, 7);
    assert_eq!(fence.leader_url.as_deref(), Some(leader));
    if rotate {
        assert!(authority.apply_signed_snapshot(&rotated).test_unwrap());
        let (after, retained) = authority.status_and_cluster_fence().test_unwrap();
        assert_eq!(after.issuer_state, rotated.snapshot);
        assert_eq!(retained, fence);
        assert_eq!(fence.authority_rotated_at, after.rotated_at);
        assert_ne!(fence.authority_generation, after.generation);
    }
    drop(authority);
    config
}

#[cfg(target_os = "linux")]
#[test]
fn build_cluster_state_seeds_persisted_authority_fence_term() {
    let directory = chio_test_support::private_tempdir().test_unwrap();
    let config = persisted_config(
        &directory.path().join("authority.sqlite3"),
        "https://node-b",
        false,
    );
    let cluster = build_cluster_state(&config, config.listen, config.authority_clock())
        .test_unwrap()
        .test_unwrap();
    let guard = cluster.lock().test_unwrap();
    assert_eq!(guard.election_term, 7);
    assert_eq!(guard.last_leader_url.as_deref(), Some("https://node-b"));
    assert!(!guard.signing_custody);
}

#[cfg(target_os = "linux")]
#[test]
fn build_cluster_state_discards_persisted_authority_fence_for_unknown_leader() {
    let directory = chio_test_support::private_tempdir().test_unwrap();
    let config = persisted_config(
        &directory.path().join("authority.sqlite3"),
        "https://node-z",
        false,
    );
    let cluster = build_cluster_state(&config, config.listen, config.authority_clock())
        .test_unwrap()
        .test_unwrap();
    let guard = cluster.lock().test_unwrap();
    assert_eq!(guard.election_term, 7);
    assert!(
        guard.last_leader_url.is_none(),
        "unknown persisted leader should be cleared"
    );
    assert!(!guard.signing_custody);
}

#[cfg(target_os = "linux")]
#[test]
fn build_cluster_state_discards_persisted_authority_fence_after_rotation() {
    let directory = chio_test_support::private_tempdir().test_unwrap();
    let config = persisted_config(
        &directory.path().join("authority.sqlite3"),
        "https://node-b",
        true,
    );
    let cluster = build_cluster_state(&config, config.listen, config.authority_clock())
        .test_unwrap()
        .test_unwrap();
    let guard = cluster.lock().test_unwrap();
    assert_eq!(guard.election_term, 0);
    assert!(guard.last_leader_url.is_none());
    assert!(!guard.signing_custody);
}

#[test]
fn build_cluster_state_rejects_an_equal_reading_from_another_clock() {
    let directory = chio_test_support::private_tempdir().test_unwrap();
    let path = directory.path().join("absent.sqlite3");
    let config = enrolled_config(&path);
    let other: Arc<dyn Clock> = Arc::new(FixedClock::new(NOW));
    let expected = config.authority_clock();
    assert_eq!(
        expected.unix_millis().test_unwrap(),
        other.unix_millis().test_unwrap()
    );
    assert!(!Arc::ptr_eq(&expected, &other));
    let error = build_cluster_state(&config, config.listen, other).test_unwrap_err();
    assert_eq!(
        error.to_string(),
        CliError::cli_other_error("cluster recovery requires the enrolled SQLite authority clock")
            .to_string()
    );
    assert!(!path.try_exists().test_unwrap());
}

#[test]
fn build_cluster_state_rejects_a_database_without_an_enrolled_host() {
    let directory = chio_test_support::private_tempdir().test_unwrap();
    let path = directory.path().join("absent.sqlite3");
    let mut config = enrolled_config(&path);
    let clock = config.authority_clock();
    config.sqlite_authority = None;
    let error = build_cluster_state(&config, config.listen, clock).test_unwrap_err();
    assert_eq!(
        error.to_string(),
        CliError::cli_other_error("SQLite authority requires an independently enrolled host")
            .to_string()
    );
    assert!(!path.try_exists().test_unwrap());
}

#[cfg(not(target_os = "linux"))]
#[test]
fn build_cluster_state_refuses_unqualified_custody_even_with_valid_peer_history() {
    let directory = chio_test_support::private_tempdir().test_unwrap();
    let path = directory.path().join("absent.sqlite3");
    let config = enrolled_config(&path);
    let host = config.sqlite_authority_for(&path).test_unwrap();
    let _verified = peer_history(host);
    let error = build_cluster_state(&config, config.listen, host.clock()).test_unwrap_err();
    assert!(matches!(
        error,
        CliError::AuthorityStore(chio_kernel::AuthorityStoreError::Fence(reason))
            if reason == "authority file custody: requires qualified Linux file custody"
    ));
    assert!(!path.try_exists().test_unwrap());
}
