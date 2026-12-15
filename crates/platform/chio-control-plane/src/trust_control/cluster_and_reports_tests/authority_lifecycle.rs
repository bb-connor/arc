//! Lifecycle transitions must change the replicated issuer lifecycle that
//! admission consults, through both peer import paths.
use super::*;
use chio_kernel::CapabilityAuthority;
use chio_security_types::clock::{Clock, ClockError, ClockReading};
use std::sync::atomic::{AtomicBool, Ordering};

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct FaultClock {
    failed: AtomicBool,
    inner: Arc<dyn Clock>,
}
impl Clock for FaultClock {
    fn read(&self) -> Result<ClockReading, ClockError> {
        if self.failed.load(Ordering::SeqCst) {
            Err(ClockError::Unavailable)
        } else {
            self.inner.read()
        }
    }
}

fn full_import(
    phase: &str,
    pair: &super::authority_replication::AdmittedReplicationPair,
    follower: &SqliteCapabilityAuthority,
    template: &Value,
    signed: AuthoritySnapshotView,
) -> Result<(), CliError> {
    let prior_authority = follower.snapshot()?;
    pair.refresh_transport_context()?;
    assert_eq!(
        follower.snapshot()?,
        prior_authority,
        "transport contact must not pre-import the {phase} authority state"
    );
    let state = &pair.follower.state;
    let mut full: ClusterStateSnapshotResponse = serde_json::from_value(template.clone())?;
    full.authority = Some(signed);
    let before = cluster_consensus_and_authority_lease_view(state);
    let outcome = apply_cluster_snapshot(state, &pair.source.url, full);
    if let Err(error) = &outcome {
        let after = cluster_consensus_and_authority_lease_view(state);
        eprintln!("full import phase={phase}; before={before:?}; after={after:?}; error={error:?}");
    }
    outcome
}

#[test]
fn kg2_build_kernel_follows_both_import_paths_and_retains_receipt_evidence() -> TestResult {
    let root = chio_test_support::private_tempdir()?;
    let pair = super::authority_replication::AdmittedReplicationPair::new(
        root.path(),
        "live-admission",
    );
    let follower_path = root.path().join("follower.db");
    let fault = Arc::new(FaultClock {
        failed: AtomicBool::new(false),
        inner: chio_test_support::clock::clock(),
    });
    // The follower's lifecycle hook, read on its own clock.
    let follower = SqliteCapabilityAuthority::open_with_clock(
        &follower_path,
        fault.clone(),
        pair.authority.chain.observer(),
    )?;
    let state = pair.follower.state.clone();
    let template = serde_json::to_value(build_cluster_state_snapshot(&state)?)?;
    let custodian = &pair.source.state;
    let scope: ChioScope = serde_json::from_value(json!({"grants":[{
        "server_id":"test-server", "tool_name":"echo", "operations":["invoke"], "constraints":[]
    }], "resource_grants":[], "prompt_grants":[]}))?;
    let subject = crate::test_keys::public_key(ISSUED_SUBJECT_SEED);
    let old_issuer = crate::test_keys::public_key(CUSTODY_SEED);
    let new_issuer = crate::test_keys::public_key(SUCCESSOR_SEED);
    let now = chio_test_support::clock::unix_seconds;
    let a = authority_store(custodian).issue_capability(&subject, scope.clone(), 300)?;
    assert_eq!(a.issuer, old_issuer.id());
    follower.check_issuer_lifecycle(&old_issuer, a.issued_at, now())?;
    pair.authority
        .rotate(custodian, &pair.kernel, SUCCESSOR_SEED, None);
    let rotation = signed_envelope(custodian);
    super::authority_replication::pull_snapshot(&state, &rotation)?;
    follower.check_issuer_lifecycle(&old_issuer, a.issued_at, now())?;
    let b = authority_store(custodian).issue_capability(&subject, scope.clone(), 300)?;
    assert_eq!(b.issuer, new_issuer.id());
    pair.authority.retire(custodian, &a.issuer);
    full_import(
        "retired-issuer",
        &pair,
        &follower,
        &template,
        signed_envelope(custodian),
    )?;
    assert!(follower
        .check_issuer_lifecycle(&old_issuer, a.issued_at, now())
        .is_err());
    follower.check_issuer_lifecycle(&new_issuer, b.issued_at, now())?;
    pair.authority.revoke(custodian, &a.issuer);
    super::authority_replication::pull_snapshot(&state, &signed_envelope(custodian))?;
    for full in [false, true] {
        let result = if full {
            full_import(
                "replayed-rotation",
                &pair,
                &follower,
                &template,
                rotation.clone(),
            )
        } else {
            super::authority_replication::pull_snapshot(&state, &rotation)
        };
        assert!(
            matches!(result, Err(CliError::AuthorityStore(chio_kernel::AuthorityStoreError::Fence(message))) if message == "authority replay regression")
        );
    }
    // Offline recovery has no authorized signing path.
    assert!(matches!(
        authority_store(custodian).recover_authority(),
        Err(chio_kernel::AuthorityStoreError::Fence(message))
            if message == "authority recovery is disabled"
    ));
    let c = authority_store(custodian).issue_capability(&subject, scope, 300)?;
    follower.check_issuer_lifecycle(&new_issuer, c.issued_at, now())?;
    fault.failed.store(true, Ordering::SeqCst);
    assert!(follower
        .check_issuer_lifecycle(&new_issuer, c.issued_at, now())
        .is_err());
    Ok(())
}
