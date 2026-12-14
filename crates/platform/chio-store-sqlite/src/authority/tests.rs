use std::fs;

use super::test_support::TestAuthorityHost;
use super::*;
use chio_core::capability::scope::{Operation, ToolGrant};
use chio_core::crypto::AuthorityRole;
use chio_kernel::GovernedCapabilityAuthority;
use chio_security_types::clock::FixedClock;

fn clock() -> Arc<FixedClock> {
    Arc::new(FixedClock::from_millis(101_000))
}

fn provision(host: &TestAuthorityHost, path: &Path) -> SqliteCapabilityAuthority {
    SqliteCapabilityAuthority::provision(
        path,
        clock(),
        AuthorityEnvelopeClockPolicy::default(),
        host.enrollment(),
        Some(host.signers()),
    )
    .unwrap()
}

fn rotate(host: &TestAuthorityHost, authority: &SqliteCapabilityAuthority) -> AuthorityStatus {
    let status = authority.rotate(host.successor().unwrap()).unwrap();
    // The database can advance before the independent host publication.
    assert!(authority.authority_key_id().is_err());
    host.activate_successor(&status).unwrap();
    status
}

fn authority_db_path(prefix: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    let (directory, _) = chio_test_support::temp_sqlite_path(prefix);
    let path = directory.path().join("authority").join("authority.sqlite3");
    (directory, path)
}

#[test]
fn local_capability_authority_signs_capabilities() {
    let key = Keypair::from_seed(&[13; 32]);
    let expected = key.public_key();
    let authority = GovernedCapabilityAuthority::new(
        RoleSigner::new(AuthorityRole::Capability, Arc::new(key)),
        clock(),
    );
    let subject = Keypair::from_seed(&[55; 32]).public_key();
    let capability = authority
        .issue_capability(
            &subject,
            ChioScope {
                grants: vec![ToolGrant {
                    server_id: "srv-a".to_string(),
                    tool_name: "read_file".to_string(),
                    operations: vec![Operation::Invoke],
                    constraints: vec![],
                    max_invocations: None,
                    max_cost_per_invocation: None,
                    max_total_cost: None,
                    dpop_required: None,
                }],
                resource_grants: vec![],
                prompt_grants: vec![],
            },
            300,
        )
        .unwrap();

    assert_eq!(capability.subject, subject.id());
    assert_eq!(capability.issuer, authority.authority_key_id().unwrap());
    assert!(capability.id.starts_with("cap-"));
    assert_eq!(capability.issuer, expected.id());
    assert!(capability.verify_signature(&expected).unwrap());
}

#[test]
fn sqlite_capability_authority_persists_and_rotates_across_handles() {
    let (_path_dir, path) = authority_db_path("chio-authority");
    let host = TestAuthorityHost::new(13, 100).unwrap();
    let authority_a = provision(&host, &path);
    let authority_b = SqliteCapabilityAuthority::open_issuer(
        &path,
        clock(),
        AuthorityEnvelopeClockPolicy::default(),
        host.enrollment(),
        host.signers(),
    )
    .unwrap();

    let before = authority_a.status().unwrap();
    assert_eq!(before.generation, 1);
    assert_eq!(authority_b.status().unwrap().public_key, before.public_key);

    let rotated = rotate(&host, &authority_a);
    assert_eq!(rotated.generation, 2);
    assert_ne!(rotated.public_key, before.public_key);

    let observed = authority_b.status().unwrap();
    assert_eq!(observed.public_key, rotated.public_key);
    assert_eq!(observed.generation, rotated.generation);

    let _ = fs::remove_file(path);
}

#[test]
fn sqlite_capability_authority_issues_with_current_rotated_key() {
    let (_path_dir, path) = authority_db_path("chio-authority-issue");
    let host = TestAuthorityHost::new(13, 100).unwrap();
    let authority = provision(&host, &path);
    let subject = Keypair::from_seed(&[55; 32]).public_key();
    let first = authority
        .issue_capability(
            &subject,
            ChioScope {
                grants: vec![ToolGrant {
                    server_id: "srv-a".to_string(),
                    tool_name: "read_file".to_string(),
                    operations: vec![Operation::Invoke],
                    constraints: vec![],
                    max_invocations: None,
                    max_cost_per_invocation: None,
                    max_total_cost: None,
                    dpop_required: None,
                }],
                resource_grants: vec![],
                prompt_grants: vec![],
            },
            300,
        )
        .unwrap();
    let rotated = rotate(&host, &authority);
    let second = authority
        .issue_capability(
            &subject,
            ChioScope {
                grants: vec![ToolGrant {
                    server_id: "srv-a".to_string(),
                    tool_name: "read_file".to_string(),
                    operations: vec![Operation::Invoke],
                    constraints: vec![],
                    max_invocations: None,
                    max_cost_per_invocation: None,
                    max_total_cost: None,
                    dpop_required: None,
                }],
                resource_grants: vec![],
                prompt_grants: vec![],
            },
            300,
        )
        .unwrap();

    assert_ne!(first.issuer, second.issuer);
    let first_pin = host.enrollment().issuer(&first.issuer).unwrap();
    let second_pin = host.enrollment().issuer(&second.issuer).unwrap();
    assert_eq!(second.issuer, rotated.public_key.id());
    assert_eq!(second_pin.as_bytes(), rotated.public_key.as_bytes());
    assert!(first.verify_signature(&first_pin).unwrap());
    assert!(second.verify_signature(&second_pin).unwrap());
    assert!(!matches!(second.verify_signature(&first_pin), Ok(true)));

    let _ = fs::remove_file(path);
}

#[test]
fn sqlite_capability_authority_snapshot_updates_public_view_without_copying_seed() {
    let (_source_path_dir, source_path) = authority_db_path("chio-authority-source");
    let (_follower_path_dir, follower_path) = authority_db_path("chio-authority-follower");
    let host = TestAuthorityHost::new(13, 100).unwrap();
    let source = provision(&host, &source_path);
    let follower = SqliteCapabilityAuthority::provision(
        &follower_path,
        clock(),
        AuthorityEnvelopeClockPolicy::default(),
        host.observer(),
        None,
    )
    .unwrap();
    assert!(follower.select_signer().is_err());
    let anchor = source.initialize_replication("test-authority-13").unwrap();
    assert!(!follower.pin_replication_anchor(&anchor).unwrap());
    let rotated = rotate(&host, &source);
    let snapshot = source.signed_snapshot().unwrap();

    assert!(follower.apply_signed_snapshot(&snapshot).unwrap());

    let follower_status = follower.status().unwrap();
    assert_eq!(follower_status.public_key, rotated.public_key);
    assert_eq!(follower_status.generation, rotated.generation);
    let pinned = host
        .observer()
        .issuer(&follower_status.issuer_state.key_id)
        .unwrap();
    assert_eq!(pinned.as_bytes(), rotated.public_key.as_bytes());
    assert!(
        matches!(follower.select_signer(), Err(AuthorityStoreError::Fence(msg)) if msg == "authority is verification only")
    );
    assert!(follower.authority_key_id().is_err());
    let db = SqliteCapabilityAuthority::open_connection(&follower.custody).unwrap();
    let seeds: i64 = db.query_row(
        "SELECT count(*) FROM pragma_table_info('authority_state') WHERE lower(name) LIKE '%seed%' OR lower(name) LIKE '%secret%'",
        [], |row| row.get(0),
    ).unwrap();
    assert_eq!(seeds, 0);
    drop(db);

    let _ = fs::remove_file(source_path);
    let _ = fs::remove_file(follower_path);
}

#[test]
fn sqlite_capability_authority_same_term_snapshot_does_not_clear_fenced_leader() {
    let (_path_dir, path) = authority_db_path("chio-authority-fence");
    let host = TestAuthorityHost::new(13, 100).unwrap();
    let authority = provision(&host, &path);

    assert!(authority
        .seed_cluster_fence(Some("http://leader-a"), 7)
        .unwrap());
    assert!(!authority.seed_cluster_fence(None, 7).unwrap());

    let fence = authority.cluster_fence().unwrap();
    let status = authority.status().unwrap();
    assert_eq!(fence.election_term, 7);
    assert_eq!(fence.leader_url.as_deref(), Some("http://leader-a"));
    assert_eq!(fence.authority_generation, status.generation);
    assert_eq!(fence.authority_rotated_at, status.rotated_at);

    let _ = fs::remove_file(path);
}

#[test]
fn sqlite_capability_authority_enforce_cluster_fence_rejects_stale_rotation() {
    let (_path_dir, path) = authority_db_path("chio-authority-fence-stale-rotation");
    let host = TestAuthorityHost::new(13, 100).unwrap();
    let authority = provision(&host, &path);

    assert!(authority
        .seed_cluster_fence(Some("http://leader-a"), 7)
        .unwrap());
    let fence = authority.cluster_fence().unwrap();
    rotate(&host, &authority);

    let error = authority
        .enforce_cluster_fence("http://leader-a", 7)
        .expect_err("stale persisted fence should fail closed")
        .to_string();
    assert!(error.contains("persisted authority fence generation"));
    assert!(error.contains(&fence.authority_generation.to_string()));

    let _ = fs::remove_file(path);
}

#[test]
fn sqlite_capability_authority_seed_cluster_fence_refreshes_same_term_authority_state() {
    let (_path_dir, path) = authority_db_path("chio-authority-fence-same-term-refresh");
    let host = TestAuthorityHost::new(13, 100).unwrap();
    let authority = provision(&host, &path);

    assert!(authority
        .seed_cluster_fence(Some("http://leader-a"), 7)
        .unwrap());
    rotate(&host, &authority);

    assert!(authority
        .seed_cluster_fence(Some("http://leader-a"), 7)
        .unwrap());
    authority
        .enforce_cluster_fence("http://leader-a", 7)
        .expect("same-term reseed should refresh authority generation");

    let fence = authority.cluster_fence().unwrap();
    let status = authority.status().unwrap();
    assert_eq!(fence.election_term, 7);
    assert_eq!(fence.leader_url.as_deref(), Some("http://leader-a"));
    assert_eq!(fence.authority_generation, status.generation);
    assert_eq!(fence.authority_rotated_at, status.rotated_at);

    let _ = fs::remove_file(path);
}

#[test]
fn sqlite_capability_authority_rejects_fence_readback_mismatch() {
    let (_dir, path) = authority_db_path("chio-authority-fence-readback");
    let host = TestAuthorityHost::new(13, 100).unwrap();
    let authority = provision(&host, &path);
    let before = authority.cluster_fence().unwrap();
    let inject = "CREATE TEMP TRIGGER redirect_fence AFTER UPDATE OF election_term ON main.authority_cluster_fence
                  BEGIN UPDATE authority_cluster_fence SET leader_url = 'other' WHERE singleton_id = 1; END;";
    let seed = test_fault::during(inject, || authority.seed_cluster_fence(Some("leader"), 3));
    let enforce = test_fault::during(inject, || authority.enforce_cluster_fence("leader", 3));
    assert!(matches!(seed, Err(AuthorityStoreError::Fence(msg)) if msg.contains("fence readback")));
    assert!(
        matches!(enforce, Err(AuthorityStoreError::Fence(msg)) if msg.contains("fence readback"))
    );
    assert_eq!(authority.cluster_fence().unwrap(), before);
}

#[test]
fn sqlite_capability_authority_will_not_fence_an_unverified_head() {
    let (_dir, path) = authority_db_path("chio-authority-fence-unverified");
    let host = TestAuthorityHost::new(13, 100).unwrap();
    let authority = provision(&host, &path);
    let before = authority.cluster_fence().unwrap();
    let connection = SqliteCapabilityAuthority::open_connection(&authority.custody).unwrap();
    connection
        .execute("UPDATE authority_state SET generation = generation + 1", [])
        .unwrap();
    assert!(authority.seed_cluster_fence(Some("leader"), 3).is_err());
    assert!(authority.enforce_cluster_fence("leader", 3).is_err());
    assert!(authority.cluster_fence().is_err());
    assert_eq!(
        SqliteCapabilityAuthority::read_cluster_fence_from_connection(&connection).unwrap(),
        before
    );
}
