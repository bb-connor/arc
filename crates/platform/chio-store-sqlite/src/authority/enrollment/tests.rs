use super::*;
use chio_core::crypto::Keypair;
use chio_kernel::authority::lifecycle::AuthorityKeyLifecycle;
use chio_kernel::AuthorityTrustedKeySnapshot;
use std::sync::atomic::AtomicBool;

type Check = Result<(), Box<dyn std::error::Error>>;

fn pin(n: u8) -> PublicKey {
    Keypair::from_seed(&[n; 32]).public_key()
}

fn enrolled() -> Result<AuthorityEnrollment, AuthorityStoreError> {
    let id = pin(41).id();
    let initial = AuthoritySnapshot {
        key_id: id,
        generation: 1,
        rotated_at: 100,
        trusted_keys: vec![AuthorityTrustedKeySnapshot {
            key_id: id,
            generation: 1,
            activated_at: 100,
            lifecycle: AuthorityKeyLifecycle::Active,
        }],
    };
    let anchor = AuthorityReplicationAnchor::new("issuer-fixture".into(), initial)?;
    let pins = DisjointRoleKeys::from_pins([
        (AuthorityRole::Capability, pin(41)),
        (AuthorityRole::Capability, pin(42)),
        (AuthorityRole::Receipt, pin(43)),
        (AuthorityRole::AuthorityRecovery, pin(44)),
    ])?;
    AuthorityEnrollment::new(anchor, pins)
}

fn installation(e: &AuthorityEnrollment) -> Result<Arc<AuthorityPublication>, AuthorityStoreError> {
    Ok(Arc::new(AuthorityPublication::new(
        e,
        pin(41).id(),
        NonZeroU64::MIN,
    )?))
}

struct Live {
    id: u64,
    active: Arc<AtomicBool>,
}

impl AuthorityRotationGuard for Live {
    fn require_current(&self, p: &AuthorityPublication) -> Result<(), AuthorityStoreError> {
        if p.publication_id() != self.id || !self.active.load(Ordering::SeqCst) {
            return Err(refused("test guard unavailable"));
        }
        Ok(())
    }
}

struct Controller {
    publication: Arc<AuthorityPublication>,
    active: Arc<AtomicBool>,
}

impl AuthorityHeadSource for Controller {
    fn observe_head(&self) -> Result<AuthorityHeadLease, AuthorityStoreError> {
        self.publication.acquire(Box::new(Live {
            id: self.publication.publication_id(),
            active: Arc::clone(&self.active),
        }))
    }
}

struct Backend(AuthorityRole, u8);
impl AuthoritySignerSource for Backend {
    fn acquire(&self, _: &AuthorityHeadLease) -> Result<RoleSigner, AuthorityStoreError> {
        Ok(RoleSigner::new(
            self.0,
            Arc::new(Keypair::from_seed(&[self.1; 32])),
        ))
    }
}

#[test]
fn observer_pins_and_local_publication_are_distinct() -> Check {
    let e = enrolled()?;
    assert!(e.observe_head()?.is_none());
    let a = installation(&e)?;
    let b = installation(&e)?;
    assert_ne!(a.publication_id(), b.publication_id());
    let active = Arc::new(AtomicBool::new(true));
    assert!(a
        .acquire(Box::new(Live {
            id: b.publication_id(),
            active: Arc::clone(&active),
        }))
        .is_err());
    let host = e.with_local_head(Arc::new(Controller {
        publication: a,
        active: Arc::clone(&active),
    }));
    let lease = host.observe_head()?.ok_or("local head missing")?;
    assert!(host.observer().observe_head()?.is_none());
    lease.require_enrolled(&host)?;
    assert!(lease.require_enrolled(&enrolled()?).is_err());
    active.store(false, Ordering::SeqCst);
    assert!(host.observe_head().is_err());
    assert!(lease.require_current(&host.anchor().snapshot).is_err());
    Ok(())
}

#[test]
fn require_exact_anchor_and_disjoint_role_assignments() -> Check {
    let e = enrolled()?;
    e.require_anchor(e.anchor())?;
    let mut foreign = e.anchor().clone();
    foreign.stream_id.push_str("-other");
    assert!(e.require_anchor(&foreign).is_err());
    let mut changed = e.anchor().clone();
    changed.recovery_key_id = Some(pin(42).id());
    assert!(AuthorityEnrollment::new(
        changed,
        DisjointRoleKeys::from_pins([
            (AuthorityRole::Capability, pin(41)),
            (AuthorityRole::Capability, pin(42))
        ])?
    )
    .is_err());
    for n in [43, 44, 45] {
        assert!(AuthorityPublication::new(&e, pin(n).id(), NonZeroU64::MIN).is_err());
    }
    assert!(AuthorityPublication::new(&e, pin(41).id(), NonZeroU64::MAX).is_err());
    Ok(())
}

#[test]
fn signing_lease_rejects_valid_substitutes_and_generation_changes() -> Check {
    let e = enrolled()?;
    let active = Arc::new(AtomicBool::new(true));
    let provider = Controller {
        publication: installation(&e)?,
        active: Arc::clone(&active),
    };
    for source in [
        Backend(AuthorityRole::Receipt, 41),
        Backend(AuthorityRole::Capability, 42),
    ] {
        assert!(AuthoritySigningLease::acquire(provider.observe_head()?, &source).is_err());
    }
    let selected = AuthoritySigningLease::acquire(
        provider.observe_head()?,
        &Backend(AuthorityRole::Capability, 41),
    )?;
    assert_eq!(selected.signer().role(), AuthorityRole::Capability);
    let mut state = e.anchor().snapshot.clone();
    selected.require_current(&state)?;
    state.generation = 2;
    assert!(selected.require_current(&state).is_err());
    state.generation = 1;
    state.key_id = pin(42).id();
    assert!(selected.require_current(&state).is_err());
    active.store(false, Ordering::SeqCst);
    assert!(selected.require_current(&e.anchor().snapshot).is_err());
    Ok(())
}

#[test]
fn provider_failure_is_redacted_and_withdrawal_during_acquisition_refuses() -> Check {
    struct Failed;
    impl AuthoritySignerSource for Failed {
        fn acquire(&self, _: &AuthorityHeadLease) -> Result<RoleSigner, AuthorityStoreError> {
            Err(refused("private custody diagnostic"))
        }
    }
    struct Withdrawing(Arc<AtomicBool>);
    impl AuthoritySignerSource for Withdrawing {
        fn acquire(&self, head: &AuthorityHeadLease) -> Result<RoleSigner, AuthorityStoreError> {
            self.0.store(false, Ordering::SeqCst);
            Backend(AuthorityRole::Capability, 41).acquire(head)
        }
    }
    let e = enrolled()?;
    let active = Arc::new(AtomicBool::new(true));
    let provider = Controller {
        publication: installation(&e)?,
        active: Arc::clone(&active),
    };
    let Err(error) = AuthoritySigningLease::acquire(provider.observe_head()?, &Failed) else {
        return Err("failed backend accepted".into());
    };
    assert!(!error.to_string().contains("private custody diagnostic"));
    assert!(
        AuthoritySigningLease::acquire(provider.observe_head()?, &Withdrawing(active)).is_err()
    );
    Ok(())
}
