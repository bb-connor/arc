use super::*;
use crate::kernel::authorities::publication::{
    publish_next, publish_roots, select_request, AuthorityPublicationError,
};
use crate::kernel::authorities::LocalRootSeed;
use chio_core_types::crypto::{KeySet, Keypair};
use std::collections::BTreeMap;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn slots(seed: u8) -> TestResult<Arc<KernelAuthorities>> {
    Ok(Arc::new(KernelAuthorities::derive_local(
        &LocalRootSeed::new([seed; 32]),
    )?))
}
fn install(slots: Arc<KernelAuthorities>) -> TestResult<Arc<ArcSwap<KernelAuthoritySnapshot>>> {
    Ok(Arc::new(ArcSwap::from_pointee(
        KernelAuthoritySnapshot::new(slots, &BTreeMap::new(), &KeySet::default())?,
    )))
}

#[test]
fn only_exact_installation_can_authorize_an_issuance() -> TestResult {
    let original = slots(41)?;
    let live = install(Arc::clone(&original))?;
    let view = CapabilityIssuerView::new(&live);
    let same_keys = slots(41)?;
    assert!(matches!(
        view.acquire(&same_keys),
        Err(KernelBuildError::Stale)
    ));
    let lease = view.acquire(&original)?;
    let expected = original
        .key_id(AuthorityRole::Capability)
        .ok_or("no slot")?;
    assert_eq!(lease.issuer().id(), expected);
    assert_eq!(
        lease.current_capability_issuer(&expected).as_ref(),
        Some(lease.issuer())
    );
    view.require_current(&lease)?;
    let other = install(Arc::clone(&original))?;
    let foreign = CapabilityIssuerView::new(&other);
    assert!(foreign.require_current(&lease).is_err());
    // A second publisher can start at the same snapshot. It cannot borrow
    // a lease from this publisher even before either side changes policy.
    let same_snapshot = Arc::new(ArcSwap::from(select_request(&live)));
    let copied = CapabilityIssuerView::new(&same_snapshot);
    assert!(copied.require_current(&lease).is_err());
    let verification = view.acquire_for_verification()?;
    verification.require_current()?;
    assert!(copied.require_current(&verification).is_err());
    drop(live);
    assert!(view.require_current(&lease).is_err());
    assert!(view.acquire(&original).is_err());
    assert!(matches!(
        view.acquire_for_verification(),
        Err(KernelBuildError::Stale)
    ));
    for held in [&lease, &verification] {
        assert!(matches!(
            held.require_current(),
            Err(KernelBuildError::Stale)
        ));
        assert!(held.current_capability_issuer(&expected).is_none());
        assert!(held.resolve(AuthorityRole::Capability, &expected).is_none());
    }
    Ok(())
}

#[test]
fn issuance_pins_slots_and_roots_until_last_publication() -> TestResult {
    let first = slots(51)?;
    let live = install(Arc::clone(&first))?;
    let view = CapabilityIssuerView::new(&live);
    let held = select_request(&live);
    let next = slots(52)?;
    let replace = || {
        publish_next(
            &live,
            &held,
            Arc::clone(&next),
            &BTreeMap::new(),
            &KeySet::default(),
            &BTreeMap::new(),
        )
    };
    let a = view.acquire(&first)?;
    let b = view.acquire(&first)?;
    assert!(matches!(replace(), Err(AuthorityPublicationError::Stale)));
    drop(a);
    assert!(matches!(
        publish_roots(&live, &held, &BTreeMap::new()),
        Err(AuthorityPublicationError::Stale)
    ));
    view.require_current(&b)?;
    drop(b);
    replace()?;
    assert!(view.acquire(&first).is_err());
    let current = view.acquire(&next)?;
    assert_eq!(
        current.issuer().id(),
        next.key_id(AuthorityRole::Capability)
            .ok_or("missing capability")?
    );
    Ok(())
}

#[test]
fn verification_history_cannot_supply_a_batch_issuer() -> TestResult {
    let first = slots(61)?;
    let old = Keypair::from_seed(&[62; 32]).public_key();
    let extra = Keypair::from_seed(&[63; 32]).public_key();
    let history = BTreeMap::from([(
        AuthorityRole::Capability,
        KeySet::from_untrusted_keys([old.clone()])?,
    )]);
    let current = KeySet::from_untrusted_keys([extra.clone()])?;
    let live = Arc::new(ArcSwap::from_pointee(KernelAuthoritySnapshot::new(
        Arc::clone(&first),
        &history,
        &current,
    )?));
    let view = CapabilityIssuerView::new(&live);
    let lease = view.acquire(&first)?;
    assert!(lease.current_capability_issuer(&old.id()).is_none());
    assert_eq!(
        lease.current_capability_issuer(&extra.id()),
        Some(extra.clone())
    );
    assert_ne!(lease.issuer().id(), extra.id());
    let verification = view.acquire_for_verification()?;
    for held in [&lease, &verification] {
        for pin in [lease.issuer(), &extra, &old] {
            let resolved = held
                .resolve(AuthorityRole::Capability, &pin.id())
                .ok_or("missing Capability pin")?;
            assert_eq!(resolved.id(), pin.id());
            assert_eq!(resolved.as_bytes(), pin.as_bytes());
            assert!(held.resolve(AuthorityRole::Receipt, &pin.id()).is_none());
        }
        assert!(held.current_capability_issuer(&old.id()).is_none());
        assert_ne!(held.issuer().id(), old.id());
        for role in [AuthorityRole::Receipt, AuthorityRole::Dispatch] {
            let id = first.key_id(role).ok_or("missing non-issuer slot")?;
            assert!(held.resolve(role, &id).is_none());
            assert!(held.resolve(AuthorityRole::Capability, &id).is_none());
        }
        assert!(held
            .resolve(AuthorityRole::Capability, &KeyId::from_bytes([0; 32]))
            .is_none());
    }
    Ok(())
}

#[test]
fn verification_pins_history_and_roots_until_release() -> TestResult {
    let installed = slots(51)?;
    let old = Keypair::from_seed(&[62; 32]).public_key();
    let history = BTreeMap::from([(
        AuthorityRole::Capability,
        KeySet::from_untrusted_keys([old.clone()])?,
    )]);
    let live = Arc::new(ArcSwap::from_pointee(KernelAuthoritySnapshot::new(
        Arc::clone(&installed),
        &history,
        &KeySet::default(),
    )?));
    let original = select_request(&live);
    let view = CapabilityIssuerView::new(&live);
    let remove_history = || {
        publish_next(
            &live,
            &original,
            Arc::clone(&installed),
            &BTreeMap::new(),
            &KeySet::default(),
            &BTreeMap::new(),
        )
    };
    let verification = view.acquire_for_verification()?;
    assert!(matches!(
        remove_history(),
        Err(AuthorityPublicationError::Stale)
    ));
    assert!(matches!(
        publish_roots(&live, &original, &BTreeMap::new()),
        Err(AuthorityPublicationError::Stale)
    ));
    verification.require_current()?;
    assert_eq!(
        verification
            .resolve(AuthorityRole::Capability, &old.id())
            .as_ref(),
        Some(&old)
    );
    drop(verification);
    remove_history()?;
    let replacement = view.acquire_for_verification()?;
    replacement.require_current()?;
    assert!(replacement
        .resolve(AuthorityRole::Capability, &old.id())
        .is_none());
    assert!(view.acquire(&installed).is_ok());
    Ok(())
}

#[test]
fn verification_refuses_a_replaced_snapshot_even_with_the_same_slots() -> TestResult {
    let installed = slots(51)?;
    let live = install(Arc::clone(&installed))?;
    let view = CapabilityIssuerView::new(&live);
    let held = view.acquire_for_verification()?;
    let id = held.issuer().id();
    // Fault injection bypasses the normal publication fence to exercise
    // the independent identity check on an equal-generation replacement.
    let replacement = install(installed)?;
    live.store(select_request(&replacement));
    assert!(matches!(
        held.require_current(),
        Err(KernelBuildError::Stale)
    ));
    assert!(view.require_current(&held).is_err());
    assert!(held.resolve(AuthorityRole::Capability, &id).is_none());
    assert!(held.current_capability_issuer(&id).is_none());
    let fresh = view.acquire_for_verification()?;
    assert!(fresh.resolve(AuthorityRole::Capability, &id).is_some());
    Ok(())
}

#[test]
fn issuance_and_replacement_cannot_both_win_the_same_slot() -> TestResult {
    use std::sync::Barrier;
    let first = slots(71)?;
    let next = slots(72)?;
    for _ in 0..16 {
        let live = install(Arc::clone(&first))?;
        let view = CapabilityIssuerView::new(&live);
        let initial = select_request(&live);
        let start = Barrier::new(2);
        let (lease, published) = std::thread::scope(|threads| {
            let writer = threads.spawn(|| {
                start.wait();
                publish_next(
                    &live,
                    &initial,
                    Arc::clone(&next),
                    &BTreeMap::new(),
                    &KeySet::default(),
                    &BTreeMap::new(),
                )
            });
            start.wait();
            let lease = view.acquire(&first);
            (lease, writer.join())
        });
        match (lease, published.map_err(|_| "publisher panicked")?) {
            (Ok(guard), Err(AuthorityPublicationError::Stale)) => view.require_current(&guard)?,
            (Err(KernelBuildError::Stale), Ok(installed)) => {
                assert!(std::ptr::eq(installed.authorities(), next.as_ref()))
            }
            _ => return Err("publication and issuance must have exactly one winner".into()),
        }
    }
    Ok(())
}
