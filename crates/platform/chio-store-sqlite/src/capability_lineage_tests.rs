use std::fs;

use chio_core::capability::{
    aggregate_invocation::{AggregateInvocationBudget, AggregateInvocationScope},
    attenuation::{DelegationLink, DelegationLinkBody},
    scope::{ChioScope, Operation, ToolGrant},
    token::{CapabilityToken, CapabilityTokenBody},
};
use std::path::Path;
use std::sync::Arc;

use chio_core::capability::attenuation::scope_hash;
use chio_core::crypto::{
    AuthorityRole, DisjointRoleKeys, KeySet, Keypair, PublicKey, RoleSigner,
};
use chio_kernel::receipt_store::{ReceiptTrustSource, TrustedKernelKeys};
use chio_test_support::ctx::TestUnwrap;
use rusqlite::{params, Connection};

use crate::receipt_store::SqliteReceiptStore;

use chio_test_support::temp_sqlite_path;

type TestError = Box<dyn std::error::Error>;

const ISSUER_SEED: [u8; 32] = [0x71; 32];
const KERNEL_SEED: [u8; 32] = [0x72; 32];

/// The one pinned `Capability` issuer every test token is signed by.
fn issuer() -> Keypair {
    Keypair::from_seed(&ISSUER_SEED)
}

fn issuer_signer() -> RoleSigner {
    RoleSigner::new(AuthorityRole::Capability, Arc::new(issuer()))
}

fn receipt_trust() -> Result<ReceiptTrustSource, TestError> {
    let kernel = Keypair::from_seed(&KERNEL_SEED).public_key();
    let pins = DisjointRoleKeys::from_pins([(AuthorityRole::Receipt, kernel.clone())])?;
    Ok(ReceiptTrustSource::fixed(TrustedKernelKeys::new(
        [kernel],
        &pins,
    )?))
}

fn issuer_keys() -> Result<Arc<DisjointRoleKeys>, TestError> {
    Ok(Arc::new(DisjointRoleKeys::from_pins([(
        AuthorityRole::Capability,
        issuer().public_key(),
    )])?))
}

/// A receipt store that trusts the test kernel and pins the test issuer.
fn open_store(path: impl AsRef<Path>) -> Result<SqliteReceiptStore, TestError> {
    Ok(SqliteReceiptStore::open(path, receipt_trust()?)?.with_export_signer_keys(issuer_keys()?))
}

/// Build a test CapabilityToken for `subject_kp`, signed by the pinned issuer.
fn make_token(id: &str, subject_kp: &Keypair, issued_at: u64, expires_at: u64) -> CapabilityToken {
    CapabilityToken::sign(
        token_body(id, subject_kp, issued_at, expires_at),
        &issuer_signer(),
    )
    .expect("sign failed")
}

fn token_body(
    id: &str,
    subject_kp: &Keypair,
    issued_at: u64,
    expires_at: u64,
) -> CapabilityTokenBody {
    CapabilityTokenBody {
        id: id.to_string(),
        issuer: issuer().public_key().id(),
        subject: subject_kp.public_key().id(),
        scope: ChioScope {
            grants: vec![ToolGrant {
                server_id: "shell".to_string(),
                tool_name: "bash".to_string(),
                // Every fixture token may be a delegation parent.
                operations: vec![Operation::Invoke, Operation::Delegate],
                constraints: vec![],
                max_invocations: None,
                max_cost_per_invocation: None,
                max_total_cost: None,
                dpop_required: None,
            }],
            resource_grants: vec![],
            prompt_grants: vec![],
        },
        issued_at,
        expires_at,
        delegation_chain: vec![],
        aggregate_invocation_budget: None,
    }
}

fn make_delegated_token(
    id: &str,
    subject_kp: &Keypair,
    delegator_kp: &Keypair,
    parent: &CapabilityToken,
    issued_at: u64,
    expires_at: u64,
) -> CapabilityToken {
    let mut body = token_body(id, subject_kp, issued_at, expires_at);
    body.delegation_chain = parent.delegation_chain.clone();
    body.delegation_chain.push(
        DelegationLink::sign(
            DelegationLinkBody {
                capability_id: parent.id.clone(),
                delegator: delegator_kp.public_key().id(),
                delegatee: subject_kp.public_key().id(),
                attenuations: Vec::new(),
                timestamp: issued_at,
                scope_hash: scope_hash(&body.scope).test_unwrap("scope hash"),
                aggregate_budget: None,
                cumulative_approval: None,
            },
            &RoleSigner::new(AuthorityRole::Subject, Arc::new(delegator_kp.clone())),
        )
        .expect("sign delegation link"),
    );
    // The carried table holds exactly the chain's distinct delegators.
    let delegators: Vec<PublicKey> = parent
        .keys
        .iter()
        .flat_map(|keys| keys.iter().map(|(_, key)| key.clone()))
        .chain(std::iter::once(delegator_kp.public_key()))
        .map(|key| (key.id(), key))
        .collect::<std::collections::BTreeMap<_, _>>()
        .into_values()
        .collect();
    CapabilityToken::sign_with_keys(
        body,
        KeySet::from_untrusted_keys(delegators).expect("delegator keys"),
        &issuer_signer(),
    )
    .expect("sign delegated capability")
}

#[test]
fn record_and_get_lineage_returns_matching_fields() {
    let (_path_dir, path) = temp_sqlite_path("cl-persist");
    let store = open_store(&path).unwrap();

    let subject_kp = Keypair::generate();
    let token = make_token("cap-001", &subject_kp, 1000, 2000);

    store.record_capability_snapshot(&token, None).unwrap();

    let snap = store.get_lineage("cap-001").unwrap().unwrap();
    assert_eq!(snap.capability_id, "cap-001");
    assert_eq!(snap.subject_key, subject_kp.public_key().id().to_hex());
    assert_eq!(snap.issuer_key, issuer().public_key().id().to_hex());
    assert_eq!(snap.issued_at, 1000);
    assert_eq!(snap.expires_at, 2000);
    assert_eq!(snap.delegation_depth, 0);
    assert!(snap.parent_capability_id.is_none());

    let _ = fs::remove_file(path);
}

#[test]
fn delegated_bounded_snapshot_reads_parent_depth_inside_the_writer_job() {
    // The parent-depth lookup for a delegated capability must run on the
    // writer connection inside the bounded job, not on a reader-pool
    // connection ahead of it. With every reader-pool connection checked
    // out, a delegated bounded snapshot must still resolve the parent depth
    // and persist quickly, proving the read no longer sits unbounded on the
    // pre-dispatch hot path where an exhausted pool would stall it.
    let (_path_dir, path) = temp_sqlite_path("cl-bounded-parent-read");
    let store = open_store(&path).unwrap();

    let kp_root = Keypair::generate();
    let kp_child = Keypair::generate();
    let root = make_token("cap-root-bounded", &kp_root, 1000, 9000);
    let child = make_delegated_token("cap-child-bounded", &kp_child, &kp_root, &root, 1100, 8000);

    store.record_capability_snapshot(&root, None).unwrap();

    // Exhaust the reader pool: hold every reader connection so any
    // reader-pool checkout on the hot path would block.
    let mut held = Vec::new();
    for _ in 0..crate::DEFAULT_READER_POOL_MAX_SIZE {
        held.push(store.connection().unwrap());
    }

    let start = std::time::Instant::now();
    store
        .record_capability_snapshot_with_timeout(
            &child,
            Some("cap-root-bounded"),
            std::time::Duration::from_millis(500),
        )
        .unwrap();
    assert!(
        start.elapsed() < std::time::Duration::from_secs(2),
        "delegated bounded snapshot must not wait on the exhausted reader pool"
    );

    // Release the reader pool so the read-back can observe the persisted row.
    drop(held);

    let snap = store.get_lineage("cap-child-bounded").unwrap().unwrap();
    assert_eq!(
        snap.delegation_depth, 1,
        "child depth must be resolved from the parent inside the bounded job"
    );

    let _ = fs::remove_file(path);
}

#[cfg(unix)]
#[test]
fn qualified_capability_snapshots_advance_the_external_rollback_generation(
) -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt as _;

    let database_directory = tempfile::tempdir()?;
    let anchor_directory = tempfile::Builder::new()
        .prefix("capability-lineage-anchor")
        .tempdir_in("/dev/shm")?;
    for root in [database_directory.path(), anchor_directory.path()] {
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700))?;
    }
    let path = database_directory.path().join("qualified.sqlite3");
    let store = SqliteReceiptStore::open_for_finding_pool(
        &path,
        anchor_directory.path(),
        receipt_trust()?,
    )?
    .with_export_signer_keys(issuer_keys()?);
    let generation = || -> Result<u64, Box<dyn std::error::Error>> {
        let value: String = store.connection()?.query_row(
            "SELECT store_generation FROM chio_receipt_sink_generation WHERE singleton = 1",
            [],
            |row| row.get(0),
        )?;
        Ok(value.parse()?)
    };
    let before = generation()?;
    let first = make_token(
        "cap-anchored-unbounded",
        &Keypair::generate(),
        1_000,
        2_000,
    );
    let second = make_token(
        "cap-anchored-bounded",
        &Keypair::generate(),
        1_000,
        2_000,
    );

    store.record_capability_snapshot(&first, None)?;
    assert_eq!(generation()?, before + 1);
    store.record_capability_snapshot_with_timeout(
        &second,
        None,
        std::time::Duration::from_secs(2),
    )?;
    assert_eq!(generation()?, before + 2);
    Ok(())
}

#[test]
fn record_capability_snapshot_is_idempotent() {
    let (_path_dir, path) = temp_sqlite_path("cl-idempotent");
    let store = open_store(&path).unwrap();

    let subject_kp = Keypair::generate();
    let token = make_token("cap-idem-001", &subject_kp, 1000, 2000);

    // Insert twice -- must not panic or error.
    store.record_capability_snapshot(&token, None).unwrap();
    store.record_capability_snapshot(&token, None).unwrap();

    // Only one row should exist.
    let connection = store.connection().unwrap();
    let count: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM capability_lineage WHERE capability_id = ?1",
            params!["cap-idem-001"],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 1);

    let _ = fs::remove_file(path);
}

#[test]
fn grants_json_round_trips_without_field_loss() {
    let (_path_dir, path) = temp_sqlite_path("cl-json-rt");
    let store = open_store(&path).unwrap();

    let subject_kp = Keypair::generate();
    let token = make_token("cap-json-001", &subject_kp, 1000, 2000);

    store.record_capability_snapshot(&token, None).unwrap();

    let snap = store.get_lineage("cap-json-001").unwrap().unwrap();
    let round_tripped: ChioScope = serde_json::from_str(&snap.grants_json).unwrap();

    assert_eq!(round_tripped.grants.len(), token.scope.grants.len());
    assert_eq!(round_tripped.grants[0].server_id, "shell");
    assert_eq!(round_tripped.grants[0].tool_name, "bash");

    let _ = fs::remove_file(path);
}

#[test]
fn signed_capability_round_trips_through_replication() -> Result<(), Box<dyn std::error::Error>> {
    let (_source_path_dir, source_path) = temp_sqlite_path("cl-signed-source");
    let (_destination_path_dir, destination_path) = temp_sqlite_path("cl-signed-destination");
    let source = open_store(&source_path)?;
    let destination = open_store(&destination_path)?;
    let subject = Keypair::generate();
    let token = make_token("cap-signed", &subject, 1000, 2000);

    source.record_capability_snapshot(&token, None)?;
    let stored = source
        .list_capability_snapshots_after_seq(0, 1)?
        .into_iter()
        .next()
        .ok_or_else(|| std::io::Error::other("signed snapshot missing"))?;
    let persisted = stored
        .snapshot
        .signed_capability
        .as_ref()
        .ok_or_else(|| std::io::Error::other("signed token missing"))?;
    assert_eq!(persisted.id, token.id);
    assert_eq!(persisted.signature.to_text(), token.signature.to_text());

    destination.upsert_capability_snapshot(&stored.snapshot)?;
    let replicated = destination
        .get_lineage(&token.id)?
        .ok_or_else(|| std::io::Error::other("replicated snapshot missing"))?;
    assert_eq!(
        replicated
            .signed_capability
            .as_ref()
            .map(|capability| capability.signature.to_text()),
        Some(token.signature.to_text())
    );

    let _ = fs::remove_file(source_path);
    let _ = fs::remove_file(destination_path);
    Ok(())
}

#[test]
fn lineage_delta_rejects_cursor_and_limit_overflow() -> Result<(), Box<dyn std::error::Error>> {
    let (_path_dir, path) = temp_sqlite_path("cl-delta-overflow");
    let store = open_store(&path)?;

    assert!(store
        .list_capability_snapshots_after_seq(u64::MAX, 1)
        .is_err());
    if usize::BITS > 63 {
        assert!(store
            .list_capability_snapshots_after_seq(0, usize::MAX)
            .is_err());
    }

    drop(store);
    let _ = fs::remove_file(path);
    Ok(())
}

#[test]
fn reopen_does_not_normalize_synthetic_anchor_with_signed_token(
) -> Result<(), Box<dyn std::error::Error>> {
    let (_path_dir, path) = temp_sqlite_path("cl-corrupt-synthetic-signed");
    let store = open_store(&path)?;
    let token = make_token(
        "cap-corrupt-synthetic",
        &Keypair::generate(),
        1_000,
        2_000,
    );
    store.record_capability_snapshot(&token, None)?;
    drop(store);

    let connection = Connection::open(&path)?;
    connection.execute(
        "UPDATE capability_lineage SET provenance = 'synthetic_anchor' WHERE capability_id = ?1",
        params![token.id],
    )?;
    drop(connection);

    let reopened = open_store(&path)?;
    assert!(reopened.get_lineage(&token.id).is_err());
    let provenance: String = reopened.connection()?.query_row(
        "SELECT provenance FROM capability_lineage WHERE capability_id = ?1",
        params![token.id],
        |row| row.get(0),
    )?;
    assert_eq!(provenance, "synthetic_anchor");

    drop(reopened);
    let _ = fs::remove_file(path);
    Ok(())
}

#[test]
fn record_rechecks_conflicts_after_waiting_for_an_external_writer(
) -> Result<(), Box<dyn std::error::Error>> {
    let (_path_dir, path) = temp_sqlite_path("cl-cross-process-conflict");
    let waiting_store = open_store(&path)?;
    let observer = open_store(&path)?;
    let incoming_subject = Keypair::generate();
    let persisted_subject = Keypair::generate();
    let incoming = make_token("cap-race", &incoming_subject, 1000, 2000);
    let persisted = make_token("cap-race", &persisted_subject, 1000, 2000);

    let mut external = Connection::open(&path)?;
    let transaction =
        external.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let started = std::sync::Arc::new(std::sync::Barrier::new(2));
    let writer_started = std::sync::Arc::clone(&started);
    let write = std::thread::spawn(move || {
        writer_started.wait();
        waiting_store.record_capability_snapshot(&incoming, None)
    });
    started.wait();
    std::thread::sleep(std::time::Duration::from_millis(100));

    transaction.execute(
        r#"
            INSERT INTO capability_lineage (
                capability_id,
                subject_key,
                issuer_key,
                issued_at,
                expires_at,
                grants_json,
                delegation_depth,
                parent_capability_id,
                provenance,
                signed_capability_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, NULL, 'signed_token', ?7)
            "#,
        params![
            persisted.id,
            persisted.subject.to_hex(),
            persisted.issuer.to_hex(),
            persisted.issued_at as i64,
            persisted.expires_at as i64,
            serde_json::to_string(&persisted.scope)?,
            serde_json::to_string(&persisted)?,
        ],
    )?;
    transaction.commit()?;

    let result = write
        .join()
        .map_err(|_| std::io::Error::other("lineage writer panicked"))?;
    assert!(result.is_err());
    let snapshot = observer
        .get_lineage("cap-race")?
        .ok_or_else(|| std::io::Error::other("persisted winner missing"))?;
    assert_eq!(
        snapshot.subject_key,
        persisted_subject.public_key().id().to_hex()
    );

    let _ = fs::remove_file(path);
    Ok(())
}

#[test]
fn replication_rejects_signed_capability_downgrade_conflict_and_mismatch(
) -> Result<(), Box<dyn std::error::Error>> {
    let (_path_dir, path) = temp_sqlite_path("cl-signed-conflicts");
    let store = open_store(&path)?;
    let subject = Keypair::generate();
    let token = make_token("cap-conflict", &subject, 1000, 2000);
    store.record_capability_snapshot(&token, None)?;
    let persisted = store
        .get_lineage(&token.id)?
        .ok_or_else(|| std::io::Error::other("persisted snapshot missing"))?;

    let mut downgrade = persisted.clone();
    downgrade.signed_capability = None;
    assert!(store.upsert_capability_snapshot(&downgrade).is_err());

    let mut conflicting_body = token.body();
    // A capability-scoped aggregate budget cannot sit on a delegable scope.
    for grant in &mut conflicting_body.scope.grants {
        grant.operations.retain(|operation| *operation != Operation::Delegate);
    }
    conflicting_body.aggregate_invocation_budget = Some(AggregateInvocationBudget {
        scope: AggregateInvocationScope::Capability,
        max_invocations: 2,
        root_binding: None,
    });
    let conflicting_token = CapabilityToken::sign(conflicting_body, &issuer_signer())?;
    let mut conflicting = persisted.clone();
    conflicting.signed_capability = Some(conflicting_token);
    assert!(store.upsert_capability_snapshot(&conflicting).is_err());

    let mut mismatched = persisted;
    mismatched.expires_at = mismatched.expires_at.saturating_add(1);
    assert!(store.upsert_capability_snapshot(&mismatched).is_err());
    let unchanged = store
        .get_lineage(&token.id)?
        .ok_or_else(|| std::io::Error::other("snapshot removed after conflict"))?;
    assert_eq!(unchanged.expires_at, token.expires_at);
    assert!(unchanged.signed_capability.is_some());

    let _ = fs::remove_file(path);
    Ok(())
}

#[test]
fn record_rejects_parent_that_disagrees_with_signed_token() -> Result<(), Box<dyn std::error::Error>>
{
    let (_path_dir, path) = temp_sqlite_path("cl-signed-parent-mismatch");
    let store = open_store(&path)?;
    let subject = Keypair::generate();
    let token = make_token("cap-direct", &subject, 1000, 2000);

    assert!(store
        .record_capability_snapshot(&token, Some("unexpected-parent"))
        .is_err());
    assert!(store.get_lineage(&token.id)?.is_none());

    let _ = fs::remove_file(path);
    Ok(())
}

#[test]
fn get_lineage_returns_none_for_missing_capability() {
    let (_path_dir, path) = temp_sqlite_path("cl-missing");
    let store = open_store(&path).unwrap();

    let result = store.get_lineage("nonexistent-cap").unwrap();
    assert!(result.is_none());

    let _ = fs::remove_file(path);
}

#[test]
fn get_lineage_rejects_negative_persisted_unsigned_fields() {
    let (_path_dir, path) = temp_sqlite_path("cl-corrupt-read");
    let store = open_store(&path).unwrap();
    let connection = store.connection().unwrap();
    connection
        .execute(
            r#"
                INSERT INTO capability_lineage (
                    capability_id,
                    subject_key,
                    issuer_key,
                    issued_at,
                    expires_at,
                    grants_json,
                    delegation_depth,
                    parent_capability_id,
                    provenance
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, 'signed_token')
                "#,
            params![
                "cap-corrupt-read",
                "subject",
                "issuer",
                -1_i64,
                2_000_i64,
                "{}",
                0_i64
            ],
        )
        .unwrap();
    drop(connection);

    let error = store.get_lineage("cap-corrupt-read").unwrap_err();
    assert!(error.to_string().contains("issued_at"));

    let _ = fs::remove_file(path);
}

#[test]
fn record_child_snapshot_rejects_negative_parent_depth() {
    let (_path_dir, path) = temp_sqlite_path("cl-corrupt-parent");
    let store = open_store(&path).unwrap();
    let connection = store.connection().unwrap();
    connection
        .execute(
            r#"
                INSERT INTO capability_lineage (
                    capability_id,
                    subject_key,
                    issuer_key,
                    issued_at,
                    expires_at,
                    grants_json,
                    delegation_depth,
                    parent_capability_id,
                    provenance
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, 'signed_token')
                "#,
            params![
                "cap-corrupt-parent",
                "subject",
                "issuer",
                1_000_i64,
                2_000_i64,
                "{}",
                -1_i64
            ],
        )
        .unwrap();
    drop(connection);

    let subject_kp = Keypair::generate();
    let issuer_kp = Keypair::generate();
    let corrupt_parent = make_token("cap-corrupt-parent", &issuer_kp, 1_000, 2_000);
    let child = make_delegated_token(
        "cap-child-from-corrupt",
        &subject_kp,
        &issuer_kp,
        &corrupt_parent,
        1_100,
        1_900,
    );
    let error = store
        .record_capability_snapshot(&child, Some("cap-corrupt-parent"))
        .unwrap_err();
    assert!(error.to_string().contains("delegation_depth"));

    let _ = fs::remove_file(path);
}

#[test]
fn lineage_replication_rejects_negative_snapshot_fields() {
    let (_path_dir, path) = temp_sqlite_path("cl-corrupt-repl");
    let store = open_store(&path).unwrap();
    let connection = store.connection().unwrap();
    connection
        .execute(
            r#"
                INSERT INTO capability_lineage (
                    capability_id,
                    subject_key,
                    issuer_key,
                    issued_at,
                    expires_at,
                    grants_json,
                    delegation_depth,
                    parent_capability_id,
                    provenance
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, 'signed_token')
                "#,
            params![
                "cap-corrupt-repl",
                "subject",
                "issuer",
                1_000_i64,
                -2_000_i64,
                "{}",
                0_i64
            ],
        )
        .unwrap();
    drop(connection);

    let error = store
        .list_capability_snapshots_after_seq(0, 10)
        .unwrap_err();
    assert!(error.to_string().contains("expires_at"));

    let _ = fs::remove_file(path);
}

#[test]
fn get_delegation_chain_returns_root_first_for_three_level_chain() {
    let (_path_dir, path) = temp_sqlite_path("cl-chain-3");
    let store = open_store(&path).unwrap();

    let kp_root = Keypair::generate();
    let kp_mid = Keypair::generate();
    let kp_leaf = Keypair::generate();

    // root -> parent -> child
    let root = make_token("cap-root", &kp_root, 1000, 9000);
    let parent = make_delegated_token("cap-parent", &kp_mid, &kp_root, &root, 1100, 8000);
    let child = make_delegated_token("cap-child", &kp_leaf, &kp_mid, &parent, 1200, 7000);

    store.record_capability_snapshot(&root, None).unwrap();
    store
        .record_capability_snapshot(&parent, Some("cap-root"))
        .unwrap();
    store
        .record_capability_snapshot(&child, Some("cap-parent"))
        .unwrap();

    // Walking the chain from child should return root, parent, child (root-first).
    let chain = store.get_delegation_chain("cap-child").unwrap();
    assert_eq!(chain.len(), 3, "should have 3 entries in chain");
    assert_eq!(chain[0].capability_id, "cap-root", "root should be first");
    assert_eq!(
        chain[1].capability_id, "cap-parent",
        "parent should be second"
    );
    assert_eq!(chain[2].capability_id, "cap-child", "child should be last");

    let _ = fs::remove_file(path);
}

#[test]
fn get_delegation_chain_returns_single_entry_for_root_capability() {
    let (_path_dir, path) = temp_sqlite_path("cl-chain-root");
    let store = open_store(&path).unwrap();

    let kp = Keypair::generate();
    let root = make_token("cap-solo", &kp, 1000, 9000);

    store.record_capability_snapshot(&root, None).unwrap();

    let chain = store.get_delegation_chain("cap-solo").unwrap();
    assert_eq!(chain.len(), 1, "root has no parent -- only itself in chain");
    assert_eq!(chain[0].capability_id, "cap-solo");

    let _ = fs::remove_file(path);
}

#[test]
fn receipt_store_authority_chain_rejects_missing_signed_ancestor() {
    let (_path_dir, path) = temp_sqlite_path("cl-missing-signed-ancestor");
    let store = open_store(&path).unwrap();
    let delegator = Keypair::generate();
    let subject = Keypair::generate();
    let missing_parent = make_token("cap-missing-parent", &delegator, 1_000, 9_000);
    let child = make_delegated_token(
        "cap-orphan-child",
        &subject,
        &delegator,
        &missing_parent,
        1_100,
        8_000,
    );
    store
        .record_capability_snapshot(&missing_parent, None)
        .unwrap();
    store
        .record_capability_snapshot(&child, Some(&missing_parent.id))
        .unwrap();
    let external = Connection::open(&path).unwrap();
    external.pragma_update(None, "foreign_keys", "OFF").unwrap();
    external
        .execute(
            "DELETE FROM capability_lineage WHERE capability_id = ?1",
            params![missing_parent.id],
        )
        .unwrap();

    assert_eq!(store.get_delegation_chain(&child.id).unwrap().len(), 1);
    assert!(
        chio_kernel::ReceiptStore::get_capability_delegation_chain(&store, &child.id)
            .unwrap()
            .is_empty()
    );

    let _ = fs::remove_file(path);
}

#[test]
fn get_delegation_chain_enforces_max_depth_guard() {
    let (_path_dir, path) = temp_sqlite_path("cl-depth-guard");
    let store = open_store(&path).unwrap();

    // Build a chain of 25 entries (exceeds the level < 20 guard).
    let kp = Keypair::generate();
    let mut prev_id: Option<String> = None;
    let mut prev_token: Option<CapabilityToken> = None;
    for i in 0..25usize {
        let id = format!("cap-depth-{i:03}");
        let token = match prev_token.as_ref() {
            Some(parent) => make_delegated_token(&id, &kp, &kp, parent, 1000 + i as u64, 9000),
            None => make_token(&id, &kp, 1000 + i as u64, 9000),
        };
        store
            .record_capability_snapshot(&token, prev_id.as_deref())
            .unwrap();
        prev_id = Some(id);
        prev_token = Some(token);
    }

    // Walking the chain from the deepest node should be capped at 21 entries (depth guard).
    let chain = store.get_delegation_chain("cap-depth-024").unwrap();
    // With level < 20, the recursion visits at most 21 distinct rows.
    assert!(
        chain.len() <= 21,
        "chain length {} exceeds max depth guard of 21",
        chain.len()
    );

    let _ = fs::remove_file(path);
}

#[test]
fn capability_lineage_table_created_by_open() {
    let (_path_dir, path) = temp_sqlite_path("cl-table-exists");
    let store = open_store(&path).unwrap();

    // Query the table to verify it exists; COUNT(*) fails if the table is absent.
    let connection = store.connection().unwrap();
    let count: i64 = connection
        .query_row("SELECT COUNT(*) FROM capability_lineage", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(count, 0, "table should exist and be empty");

    let _ = fs::remove_file(path);
}

#[test]
fn subject_key_index_exists() {
    let (_path_dir, path) = temp_sqlite_path("cl-index-check");
    let store = open_store(&path).unwrap();

    // PRAGMA index_list returns rows for each index on the table.
    let connection = store.connection().unwrap();
    let mut stmt = connection
        .prepare("PRAGMA index_list(capability_lineage)")
        .unwrap();
    let index_names: Vec<String> = stmt
        .query_map([], |row: &rusqlite::Row<'_>| row.get::<_, String>(1))
        .unwrap()
        .filter_map(|r: Result<String, _>| r.ok())
        .collect();

    assert!(
        index_names
            .iter()
            .any(|n| n == "idx_capability_lineage_subject"),
        "subject_key index not found; found: {index_names:?}"
    );

    let _ = fs::remove_file(path);
}
