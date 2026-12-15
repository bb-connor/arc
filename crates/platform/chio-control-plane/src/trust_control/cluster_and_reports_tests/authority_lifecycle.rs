//! Lifecycle transitions must change the replicated issuer lifecycle that
//! admission consults, through both peer import paths. A kernel pinned to the
//! enrolled head never gains trust from replication, and its signed receipt
//! evidence stays verifiable under its pinned Receipt key.
use super::*;
use super::authority_replication::{
    assert_kernel_denies_untrusted_issuer, kernel_request, pinned_head_kernel,
};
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
    // The kernel's Capability slot is the enrolled head; its Receipt key is 41.
    let kernel = pinned_head_kernel(root.path());
    let receipt_key = crate::test_keys::public_key(41);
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
        "server_id":"test-server", "tool_name":"read", "operations":["invoke"], "constraints":[]
    }], "resource_grants":[], "prompt_grants":[]}))?;
    let subject = crate::test_keys::public_key(ISSUED_SUBJECT_SEED);
    let old_issuer = crate::test_keys::public_key(CUSTODY_SEED);
    let new_issuer = crate::test_keys::public_key(SUCCESSOR_SEED);
    let now = chio_test_support::clock::unix_seconds;
    let a = authority_store(custodian).issue_capability(&subject, scope.clone(), 300)?;
    assert_eq!(a.issuer, old_issuer.id());
    assert!(kernel.capability_issuer_is_trusted(&old_issuer.id()));
    let evidence = kernel.evaluate_tool_call_blocking(&kernel_request(a.clone(), "enrolled-head"))?;
    assert!(
        evidence.reason.as_deref().is_none_or(|reason| {
            !reason.contains("not found among trusted") && !reason.contains("not a trusted CA")
        }),
        "the pinned kernel refused its enrolled head: {:?}",
        evidence.reason
    );
    assert!(evidence.receipt.verify_signature(&receipt_key)?);
    follower.check_issuer_lifecycle(&old_issuer, a.issued_at, now())?;
    pair.authority
        .rotate(custodian, &pair.kernel, SUCCESSOR_SEED, None);
    let rotation = signed_envelope(custodian);
    super::authority_replication::pull_snapshot(&state, &rotation)?;
    follower.check_issuer_lifecycle(&old_issuer, a.issued_at, now())?;
    let b = authority_store(custodian).issue_capability(&subject, scope.clone(), 300)?;
    assert_eq!(b.issuer, new_issuer.id());
    // The pull import changed the follower's lifecycle, never the kernel's pins.
    assert!(!kernel.capability_issuer_is_trusted(&new_issuer.id()));
    assert_kernel_denies_untrusted_issuer(&kernel, b.clone(), "pulled-successor");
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
    // Nor did the full snapshot import.
    assert!(!kernel.capability_issuer_is_trusted(&new_issuer.id()));
    assert_kernel_denies_untrusted_issuer(&kernel, b.clone(), "snapshot-successor");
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
    // The receipt signed before every import still verifies under the pin.
    assert!(evidence.receipt.verify_signature(&receipt_key)?);
    Ok(())
}
