use super::*;
use chio_core::crypto::{AuthorityRole, RoleSigner};
use chio_kernel::admission_operation::{AdmissionOperationStoreError, AdmissionRecoveryError};
use chio_kernel::test_support::RetainedTestOrigins;
use chio_kernel::{ChioKernel, KernelConfig};

/// The claim in this file is written through the store port, not kernel
/// admission, so fresh host custody holds no original for it.
fn kernel(fixture: &Fixture) -> AnchoredTestResult<ChioKernel> {
    kernel_with_signer(
        fixture,
        super::super::super::retained_request::original_signer()?,
        &RetainedTestOrigins::new(),
    )
}

/// `origins` is the host custody of retained tool originals. Pass the same
/// instance to every kernel that reopens one serving store.
pub(super) fn kernel_with_signer(
    fixture: &Fixture,
    signer: Keypair,
    origins: &Arc<RetainedTestOrigins>,
) -> AnchoredTestResult<ChioKernel> {
    let authorities = chio_kernel::KernelAuthorities::new(
        chio_kernel::KernelAuthoritiesSpec {
            receipt: RoleSigner::new(AuthorityRole::Receipt, Arc::new(signer)),
            dispatch: RoleSigner::new(AuthorityRole::Dispatch, Arc::new(Keypair::generate())),
            // A fixed issuer, so a reopened kernel verifies the same capabilities.
            capability: RoleSigner::new(
                AuthorityRole::Capability,
                Arc::new(Keypair::from_seed(&[0x67; 32])),
            ),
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
    Ok(kernel)
}

#[test]
/// A claim written through the store port has no retained original. Startup
/// recovery refuses it and leaves its custody untouched.
fn kernel_restart_refuses_expired_approval_custody_without_a_retained_original(
) -> AnchoredTestResult {
    for phase in [
        GovernedApprovalClaimPhase::NoncePreflight,
        GovernedApprovalClaimPhase::Dispatch,
    ] {
        let fixture = fixture();
        let binding = install(&fixture)?;
        let expires = now_ms() / 1000 + 60;
        let (operation, lease, credential) =
            setup_with_expiry(&fixture, "kernel-recovery", phase, expires)?;
        let mut intent =
            serde_json::to_value(candidate(&operation, &binding, "owned", credential)?)?;
        intent["phase"] = serde_json::to_value(phase)?;
        let intent = serde_json::from_value(intent)?;
        let port: &dyn AdmissionOperationStore = &fixture.store;
        let (operation, _) = port.claim_governed_approval(&operation, &lease, &intent, now_ms())?;
        let claimed = port.load_governed_approval_claim_history(
            operation.binding().operation_id(),
            &fixture.fence,
            now_ms(),
        )?;
        let Fixture {
            _temp,
            database,
            lock_root,
            authority,
            store,
            ..
        } = fixture;
        drop(store);
        drop(authority);
        let _clock = chio_test_support::clock::scope_unix_secs(expires + 1);
        let now = (expires + 1) * 1000;
        let authority = crate::test_authority::open_serving(&database, &lock_root)?;
        let fixture = Fixture {
            store: authority.admission_operation_store(),
            fence: authority.mutation_fence(),
            authority,
            _temp,
            database,
            lock_root,
            _clock: Some(_clock),
        };
        let kernel = kernel(&fixture)?;
        let refusal = kernel.reconcile_durable_admission_startup();
        assert!(
            matches!(&refusal, Err(chio_kernel::KernelError::AdmissionRecovery(failure))
                if matches!(**failure, AdmissionRecoveryError::Store(AdmissionOperationStoreError::Fenced))),
            "{refusal:?}"
        );
        let retained = fixture.store.load_governed_approval_claim_history(
            operation.binding().operation_id(),
            &fixture.fence,
            now,
        )?;
        assert_eq!(retained, claimed);
    }
    Ok(())
}
