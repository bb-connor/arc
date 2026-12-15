//! Real qualified-store recovery through the kernel's trait-object port. Source
//! sealing uses the existing destination fixture, not a live runtime verifier.

use super::*;
use chio_core::crypto::{AuthorityRole, RoleSigner};
use chio_kernel::admission_operation::runtime_participant::{
    RuntimeParticipantClaimHistoryV1, RuntimeParticipantClaimReferenceV1,
    RuntimeParticipantDisposition,
};
use chio_kernel::admission_operation::{AdmissionOperationStoreError, AdmissionRecoveryError};
use chio_kernel::test_support::RetainedTestOrigins;
use chio_kernel::{ChioKernel, KernelConfig};

/// `origins` is the test's one host custody. The claims here are written
/// through the store port, so custody holds no original for them.
fn kernel(fixture: &Fixture, origins: &Arc<RetainedTestOrigins>) -> TestResult<ChioKernel> {
    let authorities = chio_kernel::KernelAuthorities::new(
        chio_kernel::KernelAuthoritiesSpec {
            receipt: RoleSigner::new(
                AuthorityRole::Receipt,
                Arc::new(super::super::super::retained_request::original_signer()?),
            ),
            dispatch: RoleSigner::new(AuthorityRole::Dispatch, Arc::new(Keypair::generate())),
            capability: RoleSigner::new(AuthorityRole::Capability, Arc::new(Keypair::generate())),
            checkpoint: Some(RoleSigner::new(
                AuthorityRole::Checkpoint,
                Arc::new(Keypair::generate()),
            )),
            finding_pool: None,
            exempt_dsse: None,
        },
        chio_kernel::AuthorityProfile::Local,
    )?;
    let mut kernel = ChioKernel::new_with_clock(
        KernelConfig {
            authorities: Arc::new(authorities),
            verify_only_keys: Default::default(),
            capability_issuers: Default::default(),
            capability_trust_roots: Default::default(),
            max_delegation_depth: 5,
            policy_hash: super::super::super::retained_request::original_policy_hash(),
            allow_sampling: false,
            allow_sampling_tool_use: false,
            allow_elicitation: false,
            max_stream_duration_secs: chio_kernel::DEFAULT_MAX_STREAM_DURATION_SECS,
            max_stream_total_bytes: chio_kernel::DEFAULT_MAX_STREAM_TOTAL_BYTES,
            require_web3_evidence: false,
            allow_ephemeral_receipt_log: true,
            allow_ephemeral_revocation_store: true,
            checkpoint_batch_size: chio_kernel::DEFAULT_CHECKPOINT_BATCH_SIZE,
            retention_config: None,
            memory_budget: chio_kernel::MemoryBudgetConfig::defaults(),
            deadlines: chio_kernel::HotPathDeadlineConfig::default(),
        },
        chio_test_support::clock::clock(),
    )?;
    kernel.set_durable_admission_store(
        Arc::new(fixture.store.clone()),
        Arc::new(fixture.authority.tool_outcome_store()),
        fixture.fence.clone(),
        origins.clone(),
        origins.clone(),
    )?;
    kernel.set_budget_store_handle(Arc::new(fixture.authority.budget_store()));
    // Deliberately no hook, artifact lookup, tool server or legacy replay store.
    // Cleanup must work from the original retained ownership alone.
    Ok(kernel)
}

fn reopen(fixture: Fixture) -> TestResult<Fixture> {
    let Fixture {
        _temp,
        database,
        lock_root,
        authority,
        store,
        _clock,
        ..
    } = fixture;
    drop(store);
    drop(authority);
    let authority = crate::test_authority::open_serving(&database, &lock_root)?;
    let store = authority.admission_operation_store();
    let fence = authority.mutation_fence();
    Ok(Fixture {
        _temp,
        database,
        lock_root,
        authority,
        store,
        fence,
        _clock,
    })
}

fn prepared_nonce(fixture: &Fixture) -> TestResult<(AdmissionOperationV1, AdmissionRecoveryLease)> {
    let (operation, retained) = super::super::super::retained_request::original_with_requirements(
        &fixture.fence,
        "kernel-preflight-recovery",
        AdmissionParticipantRequirements {
            broker_attempt: true,
            budget_capture: true,
            execution_nonce: true,
            ..AdmissionParticipantRequirements::NONE
        },
    )?;
    let (operation, retained) =
        super::super::super::retained_request::authority_profile::prepare_with_profile(
            operation,
            retained,
            selected_profile(fixture)?,
        )?;
    fixture.store.begin_with_retained_tool_request(
        &operation,
        &retained,
        &fixture.fence,
        now_ms(),
    )?;
    let lease = claim(fixture, &operation, "preflight-owner", now_ms());
    Ok((operation, lease))
}

fn reserve(
    fixture: &Fixture,
    source: &RuntimeSourceRecordV1,
    operation: &AdmissionOperationV1,
    lease: &AdmissionRecoveryLease,
    episode: &str,
) -> TestResult<(AdmissionOperationV1, RuntimeParticipantClaimReferenceV1)> {
    let candidate = intent(
        operation,
        source,
        episode,
        &[
            (Kind::DestructiveLease, "destructive-resource"),
            (Kind::TreatyContinuation, "treaty-resource"),
            (Kind::SwarmContinuation, "swarm-resource"),
        ],
    )?;
    let candidate = if operation.state() == AdmissionOperationState::Prepared {
        let mut encoded = serde_json::to_value(candidate)?;
        encoded["phase"] = serde_json::json!("nonce_preflight");
        serde_json::from_value(encoded)?
    } else {
        candidate
    };
    let port: &dyn AdmissionOperationStore = &fixture.store;
    Ok(port.claim_runtime_participants(operation, lease, &candidate, now_ms())?)
}

fn history(
    fixture: &Fixture,
    operation: &AdmissionOperationV1,
) -> TestResult<Vec<RuntimeParticipantClaimHistoryV1>> {
    let port: &dyn AdmissionOperationStore = &fixture.store;
    Ok(port
        .load_runtime_participant_history(
            operation.binding().operation_id(),
            &fixture.fence,
            now_ms(),
        )?
        .ok_or("runtime history missing")?
        .1)
}

/// Claims here are written through the store port, so host custody holds no
/// retained original. Startup recovery must refuse them as fenced.
fn assert_recovery_refused(kernel: &ChioKernel) {
    let refusal = kernel.reconcile_durable_admission_startup();
    assert!(
        matches!(&refusal, Err(chio_kernel::KernelError::AdmissionRecovery(failure))
            if matches!(**failure, AdmissionRecoveryError::Store(AdmissionOperationStoreError::Fenced))),
        "{refusal:?}"
    );
}

#[test]
fn kernel_restart_refuses_preflight_and_dispatch_claims_without_a_retained_original() -> TestResult
{
    for preflight in [false, true] {
        let origins = RetainedTestOrigins::new();
        let fixture = fixture();
        let source = installed(&fixture)?;
        let (operation, lease) = if preflight {
            prepared_nonce(&fixture)?
        } else {
            setup(&fixture, "kernel-dispatch-recovery")?
        };
        let (operation, first) = reserve(&fixture, &source, &operation, &lease, "first")?;
        let lease = renew(&fixture, &operation, &lease)?;
        let port: &dyn AdmissionOperationStore = &fixture.store;
        port.release_runtime_participants(&operation, &lease, &first, now_ms())?;
        let (operation, successor) = reserve(&fixture, &source, &operation, &lease, "successor")?;
        let before = history(&fixture, &operation)?;
        assert_eq!(before[0].reference, first);
        assert_eq!(before[1].reference, successor);

        let fixture = reopen(fixture)?;
        let kernel = kernel(&fixture, &origins)?;
        assert_recovery_refused(&kernel);
        assert_eq!(
            fixture
                .store
                .load_by_operation_id(operation.binding().operation_id())?,
            Some(operation.clone())
        );
        assert_eq!(history(&fixture, &operation)?, before);
    }
    Ok(())
}

#[test]
fn kernel_restart_refuses_committed_runtime_claims_without_a_retained_original() -> TestResult {
    let origins = RetainedTestOrigins::new();
    let fixture = fixture();
    let source = installed(&fixture)?;
    let (operation, lease) = setup(&fixture, "kernel-committed-recovery")?;
    let (operation, _) = reserve(&fixture, &source, &operation, &lease, "committed")?;
    // The state fixture does not qualify executable budget settlement. This
    // regression proves that kernel unknown-outcome recovery never frees replay custody.
    let (operation, lease) = capture_pending(&fixture, operation, &lease)?;
    let operation = fixture
        .store
        .compare_and_swap(
            &command(
                &operation,
                lease,
                vec![],
                AdmissionOperationState::DispatchCommitted,
                None,
            ),
            now_ms(),
        )?
        .into_operation();
    let before = history(&fixture, &operation)?;
    let fixture = reopen(fixture)?;
    let kernel = kernel(&fixture, &origins)?;
    assert_recovery_refused(&kernel);
    assert_eq!(
        fixture
            .store
            .load_by_operation_id(operation.binding().operation_id())?,
        Some(operation.clone())
    );
    assert_eq!(history(&fixture, &operation)?, before);
    assert_eq!(
        before[0].disposition,
        RuntimeParticipantDisposition::RetainedAfterDispatchCommit
    );
    let (next, lease) = setup(&fixture, "after-unknown-recovery")?;
    assert!(reserve(&fixture, &source, &next, &lease, "must-conflict").is_err());
    Ok(())
}
