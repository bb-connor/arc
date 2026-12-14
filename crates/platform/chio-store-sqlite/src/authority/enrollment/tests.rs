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

struct SingleAcquisition {
    source: Controller,
    calls: AtomicU64,
}

impl AuthorityHeadSource for SingleAcquisition {
    fn observe_head(&self) -> Result<AuthorityHeadLease, AuthorityStoreError> {
        if self.calls.fetch_add(1, Ordering::SeqCst) != 0 {
            return Err(refused("test host cannot be re-entered"));
        }
        self.source.observe_head()
    }
}

#[test]
fn nested_operations_share_one_acquisition_and_recheck_its_guard() -> Check {
    let e = enrolled()?;
    let publication = Arc::new(
        AuthorityPublication::new(&e, e.anchor().snapshot.key_id, NonZeroU64::MIN)?
            .elected("https://leader.test".into(), NonZeroU64::MIN)?,
    );
    let provider = Arc::new(SingleAcquisition {
        source: Controller {
            publication: Arc::clone(&publication),
            active: Arc::new(AtomicBool::new(true)),
        },
        calls: AtomicU64::new(0),
    });
    let source = Arc::clone(&provider);
    let host = e.with_local_head(source);
    assert!(host.has_local_head());
    assert!(!host.is_bound());
    assert_eq!(provider.calls.load(Ordering::SeqCst), 0);
    let bound = host.bind_current_head()?;
    assert!(bound.has_local_head());
    assert!(bound.is_bound());
    let first = bound.observe_head()?.ok_or("missing held head")?;
    let nested = bound.bind_current_head()?.bind_current_head()?;
    let second = nested.observe_head()?.ok_or("missing nested head")?;
    assert!(Arc::ptr_eq(&first.held, &second.held));
    assert!(Arc::ptr_eq(&publication, &second.held.publication));
    assert_eq!(second.election(), publication.election());
    bound.require_held_head(&second)?;
    nested.require_held_head(&first)?;
    assert!(host.require_held_head(&first).is_err());
    assert_eq!(provider.calls.load(Ordering::SeqCst), 1);

    // A second host acquisition refuses even while the first is current.
    assert!(host.bind_current_head().is_err());
    assert_eq!(provider.calls.load(Ordering::SeqCst), 2);
    bound.require_held_head(&nested.observe_head()?.ok_or("missing nested head")?)?;
    provider.source.active.store(false, Ordering::SeqCst);
    assert!(bound.has_local_head());
    assert!(bound.is_bound());
    assert!(bound.observe_head().is_err());
    assert!(nested.observe_head().is_err());
    assert!(nested.bind_current_head().is_err());
    assert!(bound.require_held_head(&second).is_err());
    assert!(nested.require_held_head(&first).is_err());
    assert_eq!(provider.calls.load(Ordering::SeqCst), 2);
    Ok(())
}

#[test]
fn independent_guards_and_identical_key_reinstallations_do_not_match() -> Check {
    let e = enrolled()?;
    let original = installation(&e)?;
    let replacement = installation(&e)?;
    let host = e.with_local_head(Arc::new(Controller {
        publication: original,
        active: Arc::new(AtomicBool::new(true)),
    }));
    let bound = host.bind_current_head()?;
    let head = bound.observe_head()?.ok_or("missing held head")?;
    let other = host.bind_current_head()?;
    let separate = other.observe_head()?.ok_or("missing independent head")?;
    assert_eq!(separate.publication_id(), head.publication_id());
    other.require_held_head(&separate)?;
    assert!(other.require_held_head(&head).is_err());
    assert!(bound.require_held_head(&separate).is_err());

    let replacement_host = host.observer().with_local_head(Arc::new(Controller {
        publication: replacement,
        active: Arc::new(AtomicBool::new(true)),
    }));
    let next = replacement_host.bind_current_head()?;
    let installed = next.observe_head()?.ok_or("missing replacement")?;
    assert_eq!(installed.issuer().as_bytes(), head.issuer().as_bytes());
    assert_eq!(installed.generation(), head.generation());
    assert_ne!(installed.publication_id(), head.publication_id());
    installed.require_enrolled(&bound)?;
    installed.require_current(&bound.anchor().snapshot)?;
    next.require_held_head(&installed)?;
    assert!(bound.require_held_head(&installed).is_err());
    assert!(next.require_held_head(&head).is_err());
    Ok(())
}

#[test]
fn observer_and_reconfigured_source_clear_the_held_acquisition() -> Check {
    let e = enrolled()?;
    let original = installation(&e)?;
    let replacement = installation(&e)?;
    let host = e.with_local_head(Arc::new(Controller {
        publication: original,
        active: Arc::new(AtomicBool::new(true)),
    }));
    let bound = host.bind_current_head()?;
    let head = bound.observe_head()?.ok_or("missing held head")?;
    let observer = bound.observer();
    assert!(!observer.has_local_head());
    assert!(!observer.is_bound());
    assert!(observer.observe_head()?.is_none());
    assert!(observer.bind_current_head().is_err());
    assert!(observer.require_held_head(&head).is_err());
    head.require_enrolled(&observer)?;

    let source = Arc::try_unwrap(bound)
        .map_err(|_| "unexpected enrollment reference")?
        .with_local_head(Arc::new(Controller {
            publication: Arc::clone(&replacement),
            active: Arc::new(AtomicBool::new(true)),
        }));
    assert!(source.has_local_head());
    assert!(!source.is_bound());
    let current = source.observe_head()?.ok_or("missing replacement")?;
    assert_eq!(current.publication_id(), replacement.publication_id());
    assert!(source.require_held_head(&head).is_err());
    assert!(source.require_held_head(&current).is_err());
    Ok(())
}

#[test]
fn binding_rejects_foreign_policy_and_withdrawal_before_provider_return() -> Check {
    struct WithdrawOnReturn(Controller);
    impl AuthorityHeadSource for WithdrawOnReturn {
        fn observe_head(&self) -> Result<AuthorityHeadLease, AuthorityStoreError> {
            let head = self.0.observe_head()?;
            self.0.active.store(false, Ordering::SeqCst);
            Ok(head)
        }
    }

    let e = enrolled()?;
    let publication = installation(&e)?;
    let foreign = enrolled()?.with_local_head(Arc::new(Controller {
        publication: Arc::clone(&publication),
        active: Arc::new(AtomicBool::new(true)),
    }));
    assert!(foreign.bind_current_head().is_err());
    let withdrawn = e.with_local_head(Arc::new(WithdrawOnReturn(Controller {
        publication,
        active: Arc::new(AtomicBool::new(true)),
    })));
    assert!(withdrawn.bind_current_head().is_err());
    Ok(())
}

#[test]
fn rotation_guard_survives_until_last_derived_lease_drops() -> Check {
    let e = enrolled()?;
    let active = Arc::new(AtomicBool::new(true));
    let guard_lifetime = Arc::downgrade(&active);
    let provider = Arc::new(Controller {
        publication: installation(&e)?,
        active,
    });
    let provider_lifetime = Arc::downgrade(&provider);
    let host = e.with_local_head(provider);
    let bound = host.bind_current_head()?;
    drop(host);
    assert!(provider_lifetime.upgrade().is_none());
    let first = bound.observe_head()?.ok_or("missing held head")?;
    let last = bound
        .bind_current_head()?
        .observe_head()?
        .ok_or("missing nested head")?;
    let observer = bound.observer();
    drop(bound);
    drop(first);
    assert!(guard_lifetime.upgrade().is_some());
    last.require_current(&observer.anchor().snapshot)?;
    drop(last);
    assert!(guard_lifetime.upgrade().is_none());
    Ok(())
}
