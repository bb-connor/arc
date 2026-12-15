use super::*;
use chio_core::crypto::{Keypair, RoleSigner};
use chio_kernel::admission_operation::DurableAdmissionMode;
use chio_kernel::{AuthorityProfile, KernelAuthoritiesError, KernelAuthoritiesSpec};

pub(crate) fn inputs(receipt: Keypair) -> Result<KernelAuthorityInputs, KernelAuthoritiesError> {
    inputs_with_capability(receipt, Keypair::from_seed(&[43; 32]))
}

/// As [`inputs`], with `capability` installed in the Capability slot.
pub(crate) fn inputs_with_capability(
    receipt: Keypair,
    capability: Keypair,
) -> Result<KernelAuthorityInputs, KernelAuthoritiesError> {
    let role = |r, n| RoleSigner::new(r, Arc::new(Keypair::from_seed(&[n; 32])));
    let slots = KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: RoleSigner::new(AuthorityRole::Receipt, Arc::new(receipt)),
            dispatch: role(AuthorityRole::Dispatch, 42),
            capability: RoleSigner::new(AuthorityRole::Capability, Arc::new(capability)),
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

pub(crate) fn policy_fixture() -> policy::LoadedPolicy {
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
    use chio_security_types::clock::{Clock, ClockError, ClockReading, FixedClock};
    use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

    struct HostTime(AtomicU64);
    impl Clock for HostTime {
        fn read(&self) -> Result<ClockReading, ClockError> {
            FixedClock::from_millis(self.0.load(SeqCst)).read()
        }
    }
    let clock = Arc::new(HostTime(AtomicU64::new(100_001)));
    let kernel = build_kernel_with_clock(policy_fixture(), source, clock.clone())?;
    assert!(kernel.has_installed_authorities(&expected));
    let service = kernel.authority_clock();
    assert_eq!(service.unix_millis()?.get(), 100_001);
    clock.0.store(101_002, SeqCst);
    assert_eq!(
        kernel.authority_clock_reading()?.unix_millis().get(),
        101_002
    );
    clock.0.store(100_500, SeqCst);
    assert_eq!(service.read(), Err(ClockError::WallClockRegression));
    clock.0.store(102_000, SeqCst);
    assert_eq!(service.unix_millis()?.get(), 102_000);
    clock.0.store(101_500, SeqCst);
    assert_eq!(
        kernel.authority_clock_reading(),
        Err(ClockError::WallClockRegression)
    );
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
