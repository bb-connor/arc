//! Exercise the checks used after the dispatch gate. No admission or
//! execution permit is created by these clock and authority tests.
use super::{require_fresh_execution_window, ChioKernel, KernelError};
use crate::kernel::authorities::{KernelAuthorities, LocalRootSeed};
use crate::kernel::{
    KernelConfig, DEFAULT_MAX_STREAM_DURATION_SECS, DEFAULT_MAX_STREAM_TOTAL_BYTES,
};
use chio_core_types::crypto::{AuthorityRole, KeySet, RoleKeyResolver};
use chio_security_types::clock::ClockError;
use chio_test_support::clock::{clock, scope_unix_secs};
use std::collections::BTreeMap;
use std::sync::{mpsc::sync_channel, Arc};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const AUTHORIZED: u64 = 1_700_000_000_000;
const EXPIRY: u64 = AUTHORIZED + 1_000;

fn assert_outside_window<T>(result: Result<T, KernelError>) {
    assert!(matches!(
        result,
        Err(KernelError::GovernedTransactionDenied(reason))
            if reason == "active-response admission denied: fresh active-response authorization is outside its execution window"
    ));
}

#[test]
fn fresh_execution_window_includes_authorization_and_excludes_expiry() -> TestResult {
    require_fresh_execution_window(AUTHORIZED, EXPIRY, AUTHORIZED)?;
    require_fresh_execution_window(AUTHORIZED, EXPIRY, EXPIRY - 1)?;
    for now in [AUTHORIZED - 1, EXPIRY, EXPIRY + 1] {
        assert_outside_window(require_fresh_execution_window(AUTHORIZED, EXPIRY, now));
    }
    assert_outside_window(require_fresh_execution_window(EXPIRY, EXPIRY, EXPIRY));
    assert_outside_window(require_fresh_execution_window(
        EXPIRY, AUTHORIZED, AUTHORIZED,
    ));
    Ok(())
}

fn clock_kernel() -> TestResult<ChioKernel> {
    let authorities = KernelAuthorities::derive_local(&LocalRootSeed::new([0x45; 32]))?;
    Ok(ChioKernel::new_with_clock(
        KernelConfig {
            authorities: Arc::new(authorities),
            verify_only_keys: Default::default(),
            capability_issuers: Default::default(),
            capability_trust_roots: Default::default(),
            max_delegation_depth: 5,
            policy_hash: chio_core::Hash::from_bytes([32; 32]).to_hex(),
            allow_sampling: false,
            allow_sampling_tool_use: false,
            allow_elicitation: false,
            max_stream_duration_secs: DEFAULT_MAX_STREAM_DURATION_SECS,
            max_stream_total_bytes: DEFAULT_MAX_STREAM_TOTAL_BYTES,
            require_web3_evidence: false,
            allow_ephemeral_receipt_log: false,
            allow_ephemeral_revocation_store: false,
            checkpoint_batch_size: 0,
            retention_config: None,
            memory_budget: crate::MemoryBudgetConfig::defaults(),
            deadlines: crate::HotPathDeadlineConfig::default(),
        },
        clock(),
    )?)
}

#[test]
fn fresh_execution_authority_resamples_after_wait_and_separates_retired_issuers() -> TestResult {
    let _start = scope_unix_secs(AUTHORIZED / 1_000);
    let kernel = clock_kernel()?;
    let original = kernel.authority_snapshot();
    let (before, sampled) = kernel.fresh_execution_authority(AUTHORIZED, EXPIRY)?;
    assert_eq!(sampled, AUTHORIZED);
    assert!(Arc::ptr_eq(&before, &original));

    let role = AuthorityRole::Capability;
    let old_id = original
        .authorities()
        .key_id(role)
        .ok_or("missing original issuer")?;
    let retired = original
        .current_capability_issuer(&old_id)
        .ok_or("inactive original issuer")?;
    let replacement = KernelAuthorities::derive_local(&LocalRootSeed::new([0x46; 32]))?;
    let new_id = replacement
        .key_id(role)
        .ok_or("missing replacement issuer")?;
    assert_ne!(old_id, new_id);
    let history = BTreeMap::from([(role, KeySet::from_untrusted_keys([retired.clone()])?)]);

    std::thread::scope(|threads| -> TestResult {
        // Rendezvous order, independent of thread scheduling. The worker cannot
        // sample the injected clock or select a snapshot until both have changed.
        let (ready, waiting) = sync_channel(0);
        let (release, queued) = sync_channel(0);
        let worker_kernel = &kernel;
        let worker = threads.spawn(move || {
            ready.send(()).map_err(|_| "queue observer disconnected")?;
            queued.recv().map_err(|_| "queue release disconnected")?;
            let expired = worker_kernel.fresh_execution_authority(AUTHORIZED, EXPIRY);
            let open = worker_kernel.fresh_execution_authority(AUTHORIZED, EXPIRY + 1);
            Ok::<_, &'static str>((expired, open))
        });
        waiting.recv()?;
        let published = kernel.reload_authorities(
            &original,
            Arc::new(replacement),
            &history,
            &KeySet::default(),
            &BTreeMap::new(),
        )?;
        let _deadline = scope_unix_secs(EXPIRY / 1_000);
        release.send(())?;
        let (expired, open) = worker.join().map_err(|_| "queued worker panicked")??;
        assert_outside_window(expired);
        let (live, now) = open?;
        assert_eq!(now, EXPIRY);
        assert!(Arc::ptr_eq(&live, &published));
        assert!(!Arc::ptr_eq(&live, &original));
        assert_ne!(live.dispatch_id(), original.dispatch_id());

        // The old issuer can still verify history but cannot authorize new work.
        assert_eq!(live.resolve(role, &old_id), Some(retired.clone()));
        assert!(live.current_capability_issuer(&old_id).is_none());
        assert_eq!(
            live.current_capability_issuer(&new_id).map(|key| key.id()),
            Some(new_id)
        );
        assert_eq!(original.current_capability_issuer(&old_id), Some(retired));
        assert!(original.current_capability_issuer(&new_id).is_none());
        Ok(())
    })
}

#[test]
fn fresh_execution_authority_preserves_clock_regression_within_valid_window() -> TestResult {
    let _start = scope_unix_secs(AUTHORIZED / 1_000);
    let kernel = clock_kernel()?;
    let earlier = AUTHORIZED - 1_000;
    let (_, now) = kernel.fresh_execution_authority(earlier, EXPIRY)?;
    assert_eq!(now, AUTHORIZED);
    let _regression = scope_unix_secs(earlier / 1_000);
    assert!(matches!(
        kernel.fresh_execution_authority(earlier, EXPIRY),
        Err(KernelError::Clock(ClockError::WallClockRegression))
    ));
    Ok(())
}
