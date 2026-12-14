//! Issuance and validation must observe the same authority clock.
use super::*;
use crate::admission_operation::DurableAdmissionMode;
use crate::kernel::admission_coordinator::TestAdmissionEnrollment;
use chio_core_types::crypto::AuthorityRole;
use chio_security_types::clock::FixedClock;

struct IssuanceOnly {
    kernel: ChioKernel,
    issuer: PublicKey,
    store: Arc<TestAdmissionOperationStore>,
}

fn issuance_only(
    clock: Arc<dyn chio_security_types::clock::Clock>,
    policy: &ChioScope,
) -> Result<IssuanceOnly, Box<dyn std::error::Error>> {
    let mut config = make_config();
    config.allow_ephemeral_receipt_log = false;
    let issuer = config
        .authorities
        .slot_keys()
        .find_map(|(role, key)| (role == AuthorityRole::Capability).then(|| key.clone()))
        .ok_or("missing Capability slot")?;
    assert!(config
        .capability_trust_roots
        .insert(issuer.id(), scope_hash(policy)?)
        .is_none());
    let mut kernel = ChioKernel::new_with_clock(config, clock)?;
    kernel.configure_durable_admission(DurableAdmissionMode::All, false)?;
    let fence = admission_test_fence();
    // Issuance requires the configured store. Neither provider may admit a tool.
    let refusing = TestAdmissionEnrollment::empty();
    let store = Arc::new(TestAdmissionOperationStore::new(
        fence.clone(),
        refusing.clone(),
    ));
    kernel.set_durable_admission_store(
        store.clone(),
        store.clone(),
        fence,
        refusing.clone(),
        refusing,
    )?;
    Ok(IssuanceOnly {
        kernel,
        issuer,
        store,
    })
}

#[test]
fn aggregate_family_issuance_uses_kernel_time_at_both_epoch_extremes(
) -> Result<(), Box<dyn std::error::Error>> {
    for now in [3_600_000, 4_000_000_000_000] {
        let scope = make_scope(vec![make_grant("tools", "read")]);
        let IssuanceOnly {
            kernel,
            issuer,
            store,
        } = issuance_only(Arc::new(FixedClock::from_millis(now)), &scope)?;
        let subject = Keypair::generate().public_key();
        let root = kernel.issue_aggregate_family_root(&subject, scope, 60, 2)?;
        assert_eq!(root.issued_at, now / 1_000);
        assert_eq!(root.expires_at, now / 1_000 + 60);
        assert!(root.verify_signature(&issuer)?);
        assert!(!store.has_operation());
    }
    Ok(())
}

#[test]
fn aggregate_family_issuance_refuses_owner_clock_faults() -> Result<(), Box<dyn std::error::Error>>
{
    use crate::replay_retention::tests::TestClock;
    use chio_security_types::clock::ClockError;
    for (wall, monotonic, expected) in [
        (None, 1, ClockError::Unavailable),
        (Some(99), 1, ClockError::WallClockRegression),
        (Some(100), 0, ClockError::MonotonicRegression),
    ] {
        let clock = Arc::new(TestClock::new(100));
        clock.set(100, 1);
        let scope = make_scope(vec![make_grant("tools", "read")]);
        let IssuanceOnly {
            kernel,
            issuer,
            store,
        } = issuance_only(clock.clone(), &scope)?;
        let subject = Keypair::generate().public_key();
        let root = kernel.issue_aggregate_family_root(&subject, scope.clone(), 60, 2)?;
        assert!(root.verify_signature(&issuer)?);
        if let Some(wall) = wall {
            clock.set(wall, monotonic);
        } else {
            clock.fail();
        }
        assert!(matches!(
            kernel.issue_aggregate_family_root(&subject, scope, 60, 2),
            Err(KernelError::Clock(cause)) if cause == expected
        ));
        assert!(!store.has_operation());
    }
    Ok(())
}
