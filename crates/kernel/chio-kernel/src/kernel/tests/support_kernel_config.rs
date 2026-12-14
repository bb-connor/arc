use super::*;
use crate::kernel::authorities::{AuthorityProfile, KernelAuthorities, KernelAuthoritiesSpec};
use chio_core_types::crypto::{AuthorityRole, RoleSigner};
use std::sync::Arc;

pub(in crate::kernel::tests) fn make_config() -> KernelConfig {
    // The default batch size enables checkpoints. Give them a dedicated
    // signer and keep every key local to this one fixture.
    let fresh = |role| RoleSigner::new(role, Arc::new(make_keypair()));
    let authorities = KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: fresh(AuthorityRole::Receipt),
            dispatch: fresh(AuthorityRole::Dispatch),
            capability: fresh(AuthorityRole::Capability),
            checkpoint: Some(fresh(AuthorityRole::Checkpoint)),
            finding_pool: None,
            exempt_dsse: None,
        },
        AuthorityProfile::Checkpointing,
    )
    .expect("install independent test signing roles");

    KernelConfig {
        authorities: Arc::new(authorities),
        verify_only_keys: Default::default(),
        capability_issuers: Default::default(),
        capability_trust_roots: Default::default(),
        max_delegation_depth: 5,
        policy_hash: "test-policy-hash".to_string(),
        allow_sampling: false,
        allow_sampling_tool_use: false,
        allow_elicitation: false,
        max_stream_duration_secs: DEFAULT_MAX_STREAM_DURATION_SECS,
        max_stream_total_bytes: DEFAULT_MAX_STREAM_TOTAL_BYTES,
        require_web3_evidence: false,
        allow_ephemeral_receipt_log: true,
        allow_ephemeral_revocation_store: true,
        checkpoint_batch_size: DEFAULT_CHECKPOINT_BATCH_SIZE,
        retention_config: None,
        memory_budget: crate::MemoryBudgetConfig::defaults(),
        deadlines: crate::HotPathDeadlineConfig::default(),
    }
}

pub(in crate::kernel::tests) fn make_kernel(config: KernelConfig) -> ChioKernel {
    let mut kernel = ChioKernel::new_with_clock(config, chio_test_support::clock::clock())
        .expect("construct test kernel from explicit authorities and test clock");
    kernel.enable_unsafe_ephemeral_financial_dispatch_for_development();
    kernel
}

#[test]
fn test_configs_have_fresh_disjoint_slots_and_empty_trust_policy() {
    let mut ids = std::collections::BTreeSet::new();
    for _ in 0..2 {
        let config = make_config();
        assert!(config.verify_only_keys.is_empty());
        assert!(config.capability_issuers.is_empty());
        assert!(config.capability_trust_roots.is_empty());
        assert_eq!(config.checkpoint_batch_size, DEFAULT_CHECKPOINT_BATCH_SIZE);
        assert_eq!(config.authorities.slot_keys().count(), 4);
        for role in [
            AuthorityRole::Receipt,
            AuthorityRole::Dispatch,
            AuthorityRole::Capability,
            AuthorityRole::Checkpoint,
        ] {
            let id = config.authorities.key_id(role).expect("required test slot");
            assert!(ids.insert(id), "reused test key for {role:?}");
        }
    }
}
