use super::*;
use chio_core::crypto::{Keypair, RoleSigner};
use chio_kernel::admission_operation::DurableAdmissionMode;
use chio_kernel::{AuthorityProfile, KernelAuthoritiesError, KernelAuthoritiesSpec};

pub(crate) fn inputs(receipt: Keypair) -> Result<KernelAuthorityInputs, KernelAuthoritiesError> {
    let role = |r, n| RoleSigner::new(r, Arc::new(Keypair::from_seed(&[n; 32])));
    let slots = KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: RoleSigner::new(AuthorityRole::Receipt, Arc::new(receipt)),
            dispatch: role(AuthorityRole::Dispatch, 42),
            capability: role(AuthorityRole::Capability, 43),
            checkpoint: Some(role(AuthorityRole::Checkpoint, 44)),
            finding_pool: None,
            exempt_dsse: None,
        },
        AuthorityProfile::Checkpointing,
    )?;
    Ok(KernelAuthorityInputs {
        authorities: Arc::new(slots),
        verify_only_keys: BTreeMap::new(),
        capability_issuers: KeySet::default(),
        capability_trust_roots: BTreeMap::new(),
    })
}

fn policy_fixture() -> policy::LoadedPolicy {
    policy::LoadedPolicy {
        format: policy::PolicyFormat::ChioYaml,
        identity: policy::PolicyIdentity {
            source_hash: "source".to_string(),
            runtime_hash: "runtime".to_string(),
        },
        kernel: policy::KernelPolicyConfig::default(),
        default_capabilities: Vec::new(),
        guard_pipeline: chio_guards::GuardPipeline::new(),
        post_invocation_pipeline: chio_kernel::PostInvocationPipeline::new(),
        issuance_policy: None,
        runtime_assurance_policy: None,
        threshold_approval: None,
    }
}

#[test]
fn boot_uses_exact_slots_and_host_clock() -> Result<(), Box<dyn std::error::Error>> {
    let source = inputs(Keypair::from_seed(&[41; 32]))?;
    let expected = Arc::clone(&source.authorities);
    let clock: Arc<dyn chio_security_types::clock::Clock> =
        Arc::new(chio_security_types::clock::SystemClock);
    let kernel = build_kernel_with_clock(policy_fixture(), source, Arc::clone(&clock))?;
    assert!(kernel.has_installed_authorities(&expected));
    assert!(Arc::ptr_eq(&kernel.authority_clock(), &clock));
    Ok(())
}

#[test]
fn boot_refuses_own_key_in_issuer_trust() -> Result<(), Box<dyn std::error::Error>> {
    let key = Keypair::from_seed(&[41; 32]);
    let own = key.public_key();
    let mut source = inputs(key)?;
    source.capability_issuers = KeySet::from_untrusted_keys([own])?;
    assert!(matches!(
        build_kernel(policy_fixture(), source),
        Err(KernelStartupError::Build(KernelBuildError::Authority(
            KernelAuthoritiesError::OwnKeyInTrustSet {
                role: AuthorityRole::Receipt
            }
        )))
    ));
    Ok(())
}

#[test]
fn boot_refuses_unsafe_admission_in_memory() -> Result<(), Box<dyn std::error::Error>> {
    for (development, ephemeral) in [(false, false), (true, false), (false, true)] {
        let mut loaded = policy_fixture();
        loaded.kernel.durable_admission_mode = DurableAdmissionMode::Off;
        loaded.kernel.allow_unsafe_durable_admission_off = development;
        loaded.kernel.allow_ephemeral_receipt_log = ephemeral;
        let source = inputs(Keypair::from_seed(&[41; 32]))?;
        assert!(matches!(
            build_kernel(loaded, source),
            Err(KernelStartupError::Admission(
                AdmissionOperationError::UnsafeDurableAdmissionOff
            ))
        ));
    }
    Ok(())
}

#[test]
fn verification_history_and_scope_roots_do_not_grant_authority(
) -> Result<(), Box<dyn std::error::Error>> {
    let history = Keypair::from_seed(&[45; 32]).public_key();
    let id = history.id();
    let mut source = inputs(Keypair::from_seed(&[41; 32]))?;
    source.verify_only_keys.insert(
        AuthorityRole::Capability,
        KeySet::from_untrusted_keys([history])?,
    );
    source.capability_trust_roots.insert(id, "a".repeat(64));
    assert!(matches!(
        build_kernel(policy_fixture(), source),
        Err(KernelStartupError::Build(KernelBuildError::Authority(
            KernelAuthoritiesError::InvalidIssuerRoot
        )))
    ));
    Ok(())
}

#[test]
fn boot_rejects_a_retired_key_assigned_to_a_different_slot(
) -> Result<(), Box<dyn std::error::Error>> {
    let receipt = Keypair::from_seed(&[41; 32]);
    let key = receipt.public_key();
    let mut source = inputs(receipt)?;
    source
        .verify_only_keys
        .insert(AuthorityRole::Dispatch, KeySet::from_untrusted_keys([key])?);
    assert!(matches!(
        build_kernel(policy_fixture(), source),
        Err(KernelStartupError::Build(KernelBuildError::Authority(_)))
    ));
    Ok(())
}
