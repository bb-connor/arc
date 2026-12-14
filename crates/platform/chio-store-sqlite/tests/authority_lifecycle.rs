#![cfg(target_os = "linux")]

//! Issuer lifecycle through the enrolled authority host. The store keeps no
//! signing material: every rotation, retirement and revocation leases the
//! host's prepared successor, and a replica holds no signer at all.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use chio_core::crypto::{sign_wrapped, AuthorityRole, KeyId, PublicKey, RoleSigner};
use chio_kernel::authority::replication::AuthorityEnvelopeClockPolicy;
use chio_kernel::{AuthorityStatus, AuthorityStoreError, CapabilityAuthority, KernelError};
use chio_security_types::clock::{Clock, ClockError, ClockReading, FixedClock};
use chio_store_sqlite::authority::AuthoritySignerSource;
use chio_store_sqlite::{SqliteCapabilityAuthority, TestAuthorityHost};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[path = "authority_lifecycle/portable.rs"]
mod portable;

fn private_root() -> Result<tempfile::TempDir, std::io::Error> {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir()?;
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700))?;
    Ok(root)
}

struct AuthorityClock(AtomicU64);

impl Clock for AuthorityClock {
    fn read(&self) -> Result<ClockReading, ClockError> {
        let seconds = self.0.load(Ordering::SeqCst);
        if seconds == u64::MAX {
            return Err(ClockError::Unavailable);
        }
        FixedClock::new(seconds).read()
    }
}

fn clock() -> Arc<AuthorityClock> {
    Arc::new(AuthorityClock(AtomicU64::new(100)))
}

fn issuer(
    host: &TestAuthorityHost,
    path: &std::path::Path,
    clock: Arc<AuthorityClock>,
) -> Result<SqliteCapabilityAuthority, AuthorityStoreError> {
    SqliteCapabilityAuthority::provision(
        path,
        clock,
        AuthorityEnvelopeClockPolicy::default(),
        host.enrollment(),
        Some(host.signers()),
    )
}

fn reopen_issuer(
    host: &TestAuthorityHost,
    path: &std::path::Path,
    clock: Arc<AuthorityClock>,
) -> Result<SqliteCapabilityAuthority, AuthorityStoreError> {
    SqliteCapabilityAuthority::open_issuer(
        path,
        clock,
        AuthorityEnvelopeClockPolicy::default(),
        host.enrollment(),
        host.signers(),
    )
}

fn replica(
    host: &TestAuthorityHost,
    path: &std::path::Path,
    clock: Arc<AuthorityClock>,
) -> Result<SqliteCapabilityAuthority, AuthorityStoreError> {
    SqliteCapabilityAuthority::provision(
        path,
        clock,
        AuthorityEnvelopeClockPolicy::default(),
        host.observer(),
        None,
    )
}

/// Issuers live at the authority clock, never the whole history.
fn live(authority: &SqliteCapabilityAuthority) -> Vec<KeyId> {
    authority.trusted_key_ids()
}

fn rotate(
    host: &TestAuthorityHost,
    authority: &SqliteCapabilityAuthority,
) -> Result<AuthorityStatus, AuthorityStoreError> {
    let status = authority.rotate(host.successor()?)?;
    host.activate_successor(&status)?;
    Ok(status)
}

fn retire(
    host: &TestAuthorityHost,
    authority: &SqliteCapabilityAuthority,
    issuer: &PublicKey,
) -> Result<AuthorityStatus, AuthorityStoreError> {
    let status = authority.retire_issuer(&issuer.id(), host.retirement_successor(&issuer.id())?)?;
    host.activate_successor(&status)?;
    Ok(status)
}

fn revoke(
    host: &TestAuthorityHost,
    authority: &SqliteCapabilityAuthority,
    issuer: &PublicKey,
) -> Result<AuthorityStatus, AuthorityStoreError> {
    let status = authority.revoke_issuer(&issuer.id(), host.revocation_successor(&issuer.id())?)?;
    host.activate_successor(&status)?;
    Ok(status)
}

/// The host's current Capability signer, for building transitions by hand.
fn head_signer(host: &TestAuthorityHost) -> Result<RoleSigner, AuthorityStoreError> {
    let head = host
        .enrollment()
        .observe_head()?
        .ok_or_else(|| AuthorityStoreError::Fence("host has no head".into()))?;
    host.signers().acquire(&head)
}

fn fence(message: &str) -> impl Fn(&Result<AuthorityStatus, AuthorityStoreError>) -> bool + '_ {
    move |result| matches!(result, Err(AuthorityStoreError::Fence(actual)) if actual == message)
}

#[test]
fn kg2_rotated_issuer_does_not_remain_trusted_indefinitely() -> TestResult {
    let root = private_root()?;
    let clock = clock();
    let host = TestAuthorityHost::new(41, 100)?;
    let authority = issuer(&host, &root.path().join("authority.db"), clock.clone())?;
    let old = authority.status()?.public_key;
    clock.0.store(101, Ordering::SeqCst);
    let current = rotate(&host, &authority)?.public_key;
    clock.0.store(100_000, Ordering::SeqCst);
    assert_eq!(live(&authority), vec![current.id()]);
    assert_eq!(authority.authority_key_id()?, current.id());
    assert_ne!(current.id(), old.id());
    Ok(())
}

#[test]
fn kg2_authority_clock_failure_cannot_reuse_cached_issuer_trust() -> TestResult {
    let root = private_root()?;
    let clock = clock();
    let host = TestAuthorityHost::new(42, 100)?;
    let authority = issuer(&host, &root.path().join("authority.db"), clock.clone())?;
    assert_eq!(live(&authority).len(), 1);
    clock.0.store(u64::MAX, Ordering::SeqCst);
    assert_eq!(live(&authority), Vec::<KeyId>::new());
    Ok(())
}

#[test]
fn kg2_lifecycle_deadlines_retirement_and_replay_survive_restart() -> TestResult {
    let root = private_root()?;
    let clock = clock();
    let host = TestAuthorityHost::new(43, 100)?;
    let source_path = root.path().join("source.db");
    let follower_path = root.path().join("follower.db");
    let source = issuer(&host, &source_path, clock.clone())?;
    let follower = replica(&host, &follower_path, clock.clone())?;
    let anchor = source.initialize_replication(&host.enrollment().anchor().stream_id)?;
    assert_eq!(anchor.schema, "chio.authority-replication-anchor.v1");
    follower.pin_replication_anchor(&anchor)?;
    let old = source.status()?.public_key;
    clock.0.store(101, Ordering::SeqCst);
    let rotated =
        source.rotate_with_verification_deadline(110, host.successor_with_deadline(110)?)?;
    host.activate_successor(&rotated)?;
    let new = rotated.public_key;
    let rotation = source.signed_snapshot()?;
    let proof = rotation.proof.as_ref().ok_or("rotation proof missing")?;
    assert_eq!(proof.schema, "chio.authority-snapshot.v1");
    assert_eq!(
        proof
            .transitions
            .first()
            .ok_or("rotation transition missing")?
            .body
            .schema,
        "chio.authority-lifecycle.v1"
    );
    follower.apply_signed_snapshot(&rotation)?;
    clock.0.store(109, Ordering::SeqCst);
    assert_eq!(live(&follower), vec![old.id(), new.id()]);
    follower.check_issuer_lifecycle(&old, 101, 109)?;
    assert!(matches!(
        follower.check_issuer_lifecycle(&old, 102, 109),
        Err(KernelError::UntrustedIssuer)
    ));
    clock.0.store(110, Ordering::SeqCst);
    assert_eq!(live(&follower), vec![new.id()]);
    drop(follower);
    let follower =
        SqliteCapabilityAuthority::open_with_clock(&follower_path, clock.clone(), host.observer())?;
    assert_eq!(live(&follower), vec![new.id()]);
    retire(&host, &source, &old)?;
    let retired = source.signed_snapshot()?;
    follower.apply_signed_snapshot(&retired)?;
    assert!(
        matches!(follower.apply_signed_snapshot(&rotation), Err(AuthorityStoreError::Fence(message)) if message == "authority replay regression")
    );
    assert_eq!(follower.snapshot()?, retired.snapshot);
    revoke(&host, &source, &old)?;
    follower.apply_signed_snapshot(&source.signed_snapshot()?)?;
    assert_eq!(live(&follower), vec![new.id()]);
    let terminal = source.snapshot()?;
    assert!(source.retire_issuer(&old.id(), host.successor()?).is_err());
    assert_eq!(source.snapshot()?, terminal);
    drop(source);
    clock.0.store(109, Ordering::SeqCst);
    assert!(matches!(
        reopen_issuer(&host, &source_path, clock),
        Err(AuthorityStoreError::Clock(ClockError::WallClockRegression))
    ));
    Ok(())
}

#[test]
fn kg2_recovery_is_refused_and_a_replica_cannot_sign() -> TestResult {
    use chio_core::crypto::Keypair;
    let root = private_root()?;
    let clock = clock();
    let host = TestAuthorityHost::new(44, 100)?;
    let source = issuer(&host, &root.path().join("source.db"), clock.clone())?;
    let follower = replica(&host, &root.path().join("follower.db"), clock.clone())?;
    let stream = host.enrollment().anchor().stream_id.clone();
    // A recovery root the operator never enrolled cannot be named later.
    let unenrolled = Keypair::from_seed(&[0x77; 32]).public_key();
    assert!(
        matches!(source.initialize_replication_with_recovery(&stream, Some(&unenrolled)), Err(AuthorityStoreError::Fence(message)) if message == "authority stream or recovery enrollment differs")
    );
    let anchor = source.initialize_replication(&stream)?;
    follower.pin_replication_anchor(&anchor)?;
    let before = source.snapshot()?;
    clock.0.store(101, Ordering::SeqCst);
    for authority in [&source, &follower] {
        assert!(fence("authority recovery is disabled")(
            &authority.recover_authority()
        ));
    }
    assert!(follower.rotate(host.successor()?).is_err());
    assert_eq!(source.snapshot()?, before);
    assert_eq!(follower.snapshot()?, before);
    assert!(follower.authority_key_id().is_err());
    Ok(())
}

#[test]
fn kg2_tampered_catalog_refuses_retirement_without_changing_history() -> TestResult {
    let root = private_root()?;
    let path = root.path().join("source.db");
    let clock = clock();
    let host = TestAuthorityHost::new(45, 100)?;
    let source = issuer(&host, &path, clock.clone())?;
    source.initialize_replication(&host.enrollment().anchor().stream_id)?;
    let old = source.status()?.public_key;
    clock.0.store(101, Ordering::SeqCst);
    rotate(&host, &source)?;
    let before = source.signed_snapshot()?;
    let commitment = |snapshot: &chio_kernel::authority::replication::SignedAuthoritySnapshot| {
        snapshot
            .proof
            .as_ref()
            .map(|proof| (proof.chain_commitment.clone(), proof.transitions.len()))
    };
    let connection = rusqlite::Connection::open(&path)?;
    connection.execute_batch("CREATE TRIGGER fail_lifecycle BEFORE UPDATE ON authority_trusted_keys BEGIN SELECT RAISE(ABORT, 'lifecycle fault'); END;")?;
    assert!(retire(&host, &source, &old).is_err());
    connection.execute_batch("DROP TRIGGER fail_lifecycle")?;
    let after = source.signed_snapshot()?;
    assert_eq!(after.snapshot, before.snapshot);
    assert_eq!(commitment(&after), commitment(&before));
    retire(&host, &source, &old)?;
    assert_eq!(live(&source).len(), 1);
    Ok(())
}

#[test]
fn kg2_competing_lifecycle_imports_commit_one_complete_history() -> TestResult {
    use chio_kernel::authority::{
        lifecycle::AuthorityLifecycleChange,
        replication::{SignedAuthoritySnapshot, SignedAuthorityTransition},
    };
    let root = private_root()?;
    let clock = clock();
    let host = TestAuthorityHost::new(46, 100)?;
    let source = issuer(&host, &root.path().join("source.db"), clock.clone())?;
    let follower = Arc::new(replica(&host, &root.path().join("follower.db"), clock.clone())?);
    let anchor = source.initialize_replication(&host.enrollment().anchor().stream_id)?;
    follower.pin_replication_anchor(&anchor)?;
    let old = source.status()?.public_key;
    clock.0.store(101, Ordering::SeqCst);
    let head = rotate(&host, &source)?.public_key;
    let base = source.signed_snapshot()?;
    follower.apply_signed_snapshot(&base)?;
    let proof = base.proof.as_ref().ok_or("missing proof")?;
    let signer = head_signer(&host)?;
    let enrollment = host.enrollment();
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let mut workers = Vec::new();
    for change in [
        AuthorityLifecycleChange::Retire { key_id: old.id() },
        AuthorityLifecycleChange::Revoke { key_id: old.id() },
    ] {
        let transition = SignedAuthorityTransition::sign_change(
            &anchor,
            &base.snapshot,
            &proof.chain_commitment,
            change,
            &head,
            101,
            &signer,
            enrollment.keys(),
        )?;
        let mut chain = proof.transitions.clone();
        chain.push(transition);
        let signed =
            SignedAuthoritySnapshot::sign(&anchor, chain, 101, &signer, enrollment.keys())?;
        let authority = follower.clone();
        let barrier = barrier.clone();
        workers.push(std::thread::spawn(move || {
            barrier.wait();
            authority.apply_signed_snapshot(&signed)
        }));
    }
    let mut committed = 0;
    let mut conflicted = 0;
    for worker in workers {
        match worker.join().map_err(|_| "lifecycle worker panicked")? {
            Ok(true) => committed += 1,
            Err(AuthorityStoreError::Fence(message)) if message == "authority history conflict" => {
                conflicted += 1
            }
            other => return Err(format!("unexpected competing import result: {other:?}").into()),
        }
    }
    assert_eq!((committed, conflicted), (1, 1));
    assert_eq!(follower.status()?.generation, 3);
    assert_eq!(live(&follower), vec![head.id()]);
    Ok(())
}

#[test]
fn kg2_authority_wire_without_explicit_lifecycle_is_refused() -> TestResult {
    use chio_core::crypto::sha256_hex;
    use chio_kernel::authority::{
        lifecycle::{apply_lifecycle_change, AuthorityLifecycleChange},
        replication::{verify_authority_chain, AuthorityTransitionBody, SignedAuthorityTransition},
    };
    let root = private_root()?;
    let host = TestAuthorityHost::new(47, 100)?;
    let source = issuer(&host, &root.path().join("source.db"), clock())?;
    let anchor = source.initialize_replication(&host.enrollment().anchor().stream_id)?;
    let next = host.successor()?.key_id();
    let signer = head_signer(&host)?;
    let change = AuthorityLifecycleChange::Rotate { verify_until: 200 };
    let derived = apply_lifecycle_change(&anchor.snapshot, &change, next, 100)?;
    let body = AuthorityTransitionBody {
        schema: "chio.authority-rotation.v1".into(),
        stream_id: anchor.stream_id.clone(),
        anchor_digest: anchor.commitment()?,
        previous_commitment: anchor.commitment()?,
        generation: derived.generation,
        key_id: derived.key_id,
        signer: anchor.snapshot.key_id,
        rotated_at: 100,
        issuer_set_digest: sha256_hex(&chio_core::canonical_json_bytes(&derived.trusted_keys)?),
        change,
    };
    let signature = sign_wrapped(&signer, "chio.authority-lifecycle.v1", &body)?
        .0
        .signature;
    let result = verify_authority_chain(
        &anchor,
        &[SignedAuthorityTransition {
            body: body.clone(),
            signature,
        }],
        host.enrollment().keys(),
    );
    assert!(
        matches!(result, Err(AuthorityStoreError::Fence(message))
        if message == "authority transition predecessor or domain mismatch")
    );
    let mut wire = serde_json::to_value(&body)?;
    wire.as_object_mut()
        .ok_or("transition body is not an object")?
        .remove("change");
    let error = serde_json::from_value::<AuthorityTransitionBody>(wire)
        .err()
        .ok_or("transition without a lifecycle operation decoded")?;
    assert_eq!(error.to_string(), "missing field `change`");
    let mut key = serde_json::to_value(anchor.snapshot.trusted_keys.first().ok_or("no issuer")?)?;
    key.as_object_mut()
        .ok_or("trusted key is not an object")?
        .remove("lifecycle");
    let error = serde_json::from_value::<chio_kernel::AuthorityTrustedKeySnapshot>(key)
        .err()
        .ok_or("trusted key without a lifecycle decoded")?;
    assert_eq!(error.to_string(), "missing field `lifecycle`");
    let mut foreign = anchor.clone();
    foreign.schema = "chio.authority-replication-anchor.v2".into();
    assert!(
        matches!(foreign.validate(), Err(AuthorityStoreError::Fence(message))
        if message == "invalid replication anchor domain")
    );
    Ok(())
}

#[test]
fn kg2_invalid_deadlines_and_head_removal_preserve_all_authority_state() -> TestResult {
    let root = private_root()?;
    let host = TestAuthorityHost::new(49, 100)?;
    let source = issuer(&host, &root.path().join("source.db"), clock())?;
    source.initialize_replication(&host.enrollment().anchor().stream_id)?;
    let current = source.status()?.public_key;
    let before = source.snapshot()?;
    for deadline in [99, 3701, u64::MAX] {
        assert!(fence("issuer verification deadline outside grace bound")(
            &source.rotate_with_verification_deadline(deadline, host.successor()?)
        ));
    }
    for result in [
        source.retire_issuer(&current.id(), host.successor()?),
        source.revoke_issuer(&current.id(), host.successor()?),
    ] {
        assert!(matches!(result, Err(AuthorityStoreError::Fence(_))));
    }
    assert_eq!(source.snapshot()?, before);
    assert_eq!(source.status()?.public_key, current);
    Ok(())
}

/// The recovery root and its anchor, enrolled independently of any store.
struct RecoveryPlan {
    anchor: chio_kernel::authority::replication::AuthorityReplicationAnchor,
    keys: chio_core::crypto::DisjointRoleKeys,
    capability: RoleSigner,
    recovery: PublicKey,
}

fn recovery_plan() -> Result<RecoveryPlan, Box<dyn std::error::Error>> {
    use chio_core::crypto::{DisjointRoleKeys, Keypair};
    use chio_kernel::authority::lifecycle::AuthorityKeyLifecycle;
    use chio_kernel::authority::replication::AuthorityReplicationAnchor;
    use chio_kernel::{AuthoritySnapshot, AuthorityTrustedKeySnapshot};
    let capability = Keypair::from_seed(&[0x61; 32]);
    let recovery = Keypair::from_seed(&[0x62; 32]).public_key();
    let issuer = capability.public_key();
    let keys = DisjointRoleKeys::from_pins([
        (AuthorityRole::Capability, issuer.clone()),
        (AuthorityRole::AuthorityRecovery, recovery.clone()),
    ])?;
    let mut anchor = AuthorityReplicationAnchor::new(
        "independent-recovery".into(),
        AuthoritySnapshot {
            key_id: issuer.id(),
            generation: 1,
            rotated_at: 100,
            trusted_keys: vec![AuthorityTrustedKeySnapshot {
                key_id: issuer.id(),
                generation: 1,
                activated_at: 100,
                lifecycle: AuthorityKeyLifecycle::Active,
            }],
        },
    )?;
    anchor.recovery_key_id = Some(recovery.id());
    anchor.validate()?;
    Ok(RecoveryPlan {
        anchor,
        keys,
        capability: RoleSigner::new(AuthorityRole::Capability, Arc::new(capability)),
        recovery,
    })
}

#[test]
fn kg2_recovery_root_cannot_become_regular_issuer() -> TestResult {
    use chio_kernel::authority::{
        lifecycle::AuthorityLifecycleChange, replication::SignedAuthorityTransition,
    };
    let plan = recovery_plan()?;
    let result = SignedAuthorityTransition::sign_change(
        &plan.anchor,
        &plan.anchor.snapshot,
        &plan.anchor.commitment()?,
        AuthorityLifecycleChange::Rotate { verify_until: 200 },
        &plan.recovery,
        100,
        &plan.capability,
        &plan.keys,
    );
    assert!(
        matches!(result, Err(AuthorityStoreError::Fence(message)) if message == "recovery root cannot be a capability issuer")
    );
    Ok(())
}

#[test]
fn kg2_signed_history_cannot_promote_recovery_root_to_issuer() -> TestResult {
    use chio_core::crypto::sha256_hex;
    use chio_kernel::authority::{
        lifecycle::{apply_lifecycle_change, AuthorityLifecycleChange},
        replication::{verify_authority_chain, AuthorityTransitionBody, SignedAuthorityTransition},
    };
    let plan = recovery_plan()?;
    let anchor = &plan.anchor;
    let change = AuthorityLifecycleChange::Rotate { verify_until: 200 };
    let derived = apply_lifecycle_change(&anchor.snapshot, &change, plan.recovery.id(), 100)?;
    let body = AuthorityTransitionBody {
        schema: "chio.authority-lifecycle.v1".into(),
        stream_id: anchor.stream_id.clone(),
        anchor_digest: anchor.commitment()?,
        previous_commitment: anchor.commitment()?,
        generation: derived.generation,
        key_id: derived.key_id,
        signer: anchor.snapshot.key_id,
        rotated_at: 100,
        issuer_set_digest: sha256_hex(&chio_core::canonical_json_bytes(&derived.trusted_keys)?),
        change,
    };
    let signature = sign_wrapped(&plan.capability, "chio.authority-lifecycle.v1", &body)?
        .0
        .signature;
    let result = verify_authority_chain(
        anchor,
        &[SignedAuthorityTransition { body, signature }],
        &plan.keys,
    );
    assert!(
        matches!(result, Err(AuthorityStoreError::Fence(message))
        if message == "recovery root cannot be a capability issuer")
    );
    Ok(())
}

#[test]
fn schema_reopen_refuses_deleted_identity_without_repair() -> TestResult {
    let root = private_root()?;
    let path = root.path().join("authority.db");
    let host = TestAuthorityHost::new(48, 100)?;
    drop(issuer(&host, &path, clock())?);
    let connection = rusqlite::Connection::open(&path)?;
    connection.execute("DELETE FROM authority_state", [])?;
    let result = reopen_issuer(&host, &path, clock());
    let count: i64 =
        connection.query_row("SELECT COUNT(*) FROM authority_state", [], |row| row.get(0))?;
    assert_eq!(count, 0);
    assert!(matches!(
        result,
        Err(chio_kernel::AuthorityStoreError::MissingIdentity)
    ));
    Ok(())
}

#[test]
fn schema_reopen_refuses_deleted_fence_without_repair() -> TestResult {
    let root = private_root()?;
    let path = root.path().join("authority.db");
    let host = TestAuthorityHost::new(48, 100)?;
    drop(issuer(&host, &path, clock())?);
    let connection = rusqlite::Connection::open(&path)?;
    connection.execute("DELETE FROM authority_cluster_fence", [])?;
    let result = reopen_issuer(&host, &path, clock());
    let count: i64 =
        connection.query_row("SELECT COUNT(*) FROM authority_cluster_fence", [], |row| {
            row.get(0)
        })?;
    assert_eq!(count, 0);
    assert!(matches!(
        result,
        Err(chio_kernel::AuthorityStoreError::MissingClusterFence)
    ));
    Ok(())
}

#[test]
fn schema_reopen_refuses_deleted_stamp_without_repair() -> TestResult {
    let root = private_root()?;
    let path = root.path().join("authority.db");
    let host = TestAuthorityHost::new(48, 100)?;
    drop(issuer(&host, &path, clock())?);
    let connection = rusqlite::Connection::open(&path)?;
    connection.execute("DELETE FROM chio_store_schema_versions", [])?;
    let result = reopen_issuer(&host, &path, clock());
    let count: i64 = connection.query_row(
        "SELECT COUNT(*) FROM chio_store_schema_versions",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(count, 0);
    assert!(
        matches!(result, Err(chio_kernel::AuthorityStoreError::Schema(chio_security_types::schema::SchemaRefusal::MissingSchema { store_key }))
        if store_key == "authority")
    );
    Ok(())
}
