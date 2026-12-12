//! Publication at the ArcSwap seam. No kernel, store or reload service is involved.
use super::{
    slots, KernelAuthorities, KernelAuthoritiesError, KernelAuthoritySnapshot, TestResult,
};
use crate::kernel::authorities::publication::{
    publish_next, publish_roots, select_request, AuthorityPublicationError,
};
use arc_swap::ArcSwap;
use chio_core_types::crypto::{AuthorityRole, KeySet, Keypair, PublicKey, RoleKeyResolver};
use std::collections::BTreeMap;
use std::sync::{mpsc, Arc};
use std::thread;

struct Policy {
    authorities: Arc<KernelAuthorities>,
    receipt: PublicKey,
    dispatch: PublicKey,
    issuer: PublicKey,
    issuers: KeySet,
}

impl Policy {
    fn new(seeds: [u8; 3]) -> Result<Self, Box<dyn std::error::Error>> {
        let [receipt, dispatch, issuer] =
            seeds.map(|seed| Arc::new(Keypair::from_seed(&[seed; 32])));
        let issuer = issuer.public_key();
        Ok(Self {
            authorities: slots(&receipt, &dispatch)?,
            receipt: receipt.public_key(),
            dispatch: dispatch.public_key(),
            issuers: KeySet::from_untrusted_keys([issuer.clone()])?,
            issuer,
        })
    }

    fn initial(&self) -> Result<KernelAuthoritySnapshot, KernelAuthoritiesError> {
        KernelAuthoritySnapshot::new(self.authorities.clone(), &BTreeMap::new(), &self.issuers)
    }

    fn assert_selected(&self, selected: &KernelAuthoritySnapshot, generation: u64) {
        assert_eq!(selected.generation(), generation);
        assert!(std::ptr::eq(
            selected.authorities(),
            self.authorities.as_ref()
        ));
        assert_eq!(selected.dispatch_id(), self.dispatch.id());
        assert_eq!(selected.dispatch_key(), &self.dispatch);
        assert_eq!(
            selected.authorities().key_id(AuthorityRole::Receipt),
            Some(self.receipt.id())
        );
        for (role, pin) in [
            (AuthorityRole::Receipt, &self.receipt),
            (AuthorityRole::Dispatch, &self.dispatch),
            (AuthorityRole::Capability, &self.issuer),
        ] {
            assert_eq!(selected.resolve(role, &pin.id()).as_ref(), Some(pin));
        }
    }
}

#[test]
fn failed_and_stale_publications_leave_the_live_snapshot_unchanged() -> TestResult {
    let old = Policy::new([10, 11, 12])?;
    let new = Policy::new([20, 21, 22])?;
    let live = ArcSwap::from_pointee(old.initial()?);
    let held = select_request(&live);
    let conflict = BTreeMap::from([(
        AuthorityRole::Receipt,
        KeySet::from_untrusted_keys([new.dispatch.clone()])?,
    )]);
    assert!(matches!(
        publish_next(
            &live,
            &held,
            new.authorities.clone(),
            &conflict,
            &new.issuers,
            &BTreeMap::new(),
        ),
        Err(AuthorityPublicationError::Build(
            KernelAuthoritiesError::KeyInTwoRoles {
                first: AuthorityRole::Dispatch,
                second: AuthorityRole::Receipt,
            }
        ))
    ));
    assert!(Arc::ptr_eq(&held, &select_request(&live)));
    old.assert_selected(&held, 0);

    // Matching generation and even identical installed authorities do not
    // entitle a separately constructed snapshot to replace the live one.
    let foreign = Arc::new(old.initial()?);
    assert!(matches!(
        publish_next(
            &live,
            &foreign,
            new.authorities.clone(),
            &BTreeMap::new(),
            &new.issuers,
            &BTreeMap::new(),
        ),
        Err(AuthorityPublicationError::Stale)
    ));
    assert!(Arc::ptr_eq(&held, &select_request(&live)));
    let published = publish_next(
        &live,
        &held,
        new.authorities.clone(),
        &BTreeMap::new(),
        &new.issuers,
        &BTreeMap::new(),
    )?;
    assert!(matches!(
        publish_next(
            &live,
            &held,
            old.authorities.clone(),
            &BTreeMap::new(),
            &old.issuers,
            &BTreeMap::new(),
        ),
        Err(AuthorityPublicationError::Stale)
    ));
    assert!(Arc::ptr_eq(&published, &select_request(&live)));
    new.assert_selected(&published, 1);
    old.assert_selected(&held, 0);
    Ok(())
}

#[test]
fn competing_publishers_install_exactly_one_complete_snapshot() -> TestResult {
    let old = Policy::new([10, 11, 12])?;
    let left = Policy::new([20, 21, 22])?;
    let right = Policy::new([30, 31, 32])?;
    let live = ArcSwap::from_pointee(old.initial()?);
    let held = select_request(&live);

    // Each worker captures the live request selection before announcing
    // readiness. Dropping the release senders opens both gates. A disconnected
    // channel also releases a worker if setup unwinds.
    let attempt = |policy: &Policy, ready: mpsc::Sender<mpsc::Sender<()>>| {
        let original = select_request(&live);
        let (release, gate) = mpsc::channel();
        let _ = ready.send(release);
        drop(ready);
        let _ = gate.recv();
        let result = publish_next(
            &live,
            &original,
            policy.authorities.clone(),
            &BTreeMap::new(),
            &policy.issuers,
            &BTreeMap::new(),
        );
        (original, result)
    };
    let (count, a, b) = thread::scope(|scope| {
        let (ready, readers) = mpsc::channel();
        let other = ready.clone();
        let worker = &attempt;
        let left_policy = &left;
        let right_policy = &right;
        let a = scope.spawn(move || worker(left_policy, ready));
        let b = scope.spawn(move || worker(right_policy, other));
        let gates: Vec<_> = readers.into_iter().collect();
        let count = gates.len();
        drop(gates);
        (count, a.join(), b.join())
    });

    // Do not propagate either worker's failure until both have joined.
    assert_eq!(count, 2);
    let (left_base, left_result) =
        a.map_err(|_| std::io::Error::other("left publisher panicked"))?;
    let (right_base, right_result) =
        b.map_err(|_| std::io::Error::other("right publisher panicked"))?;
    assert!(Arc::ptr_eq(&held, &left_base));
    assert!(Arc::ptr_eq(&held, &right_base));
    let (winner, loser, published) = match (left_result, right_result) {
        (Ok(snapshot), Err(AuthorityPublicationError::Stale)) => (&left, &right, snapshot),
        (Err(AuthorityPublicationError::Stale), Ok(snapshot)) => (&right, &left, snapshot),
        _ => {
            return Err(
                std::io::Error::other("expected one successful and one stale publication").into(),
            )
        }
    };
    let current = select_request(&live);
    assert!(Arc::ptr_eq(&published, &current));
    winner.assert_selected(&current, 1);
    old.assert_selected(&held, 0);
    for policy in [&old, loser] {
        assert_eq!(
            current.resolve(AuthorityRole::Capability, &policy.issuer.id()),
            None
        );
        assert_eq!(
            current.resolve(AuthorityRole::Receipt, &policy.receipt.id()),
            None
        );
        assert_eq!(
            current.resolve(AuthorityRole::Dispatch, &policy.dispatch.id()),
            None
        );
    }
    assert_eq!(
        held.resolve(AuthorityRole::Capability, &winner.issuer.id()),
        None
    );

    // Only a new publication against the winning selection can install the
    // other valid policy. Both earlier request handles stay self-consistent.
    let latest = publish_next(
        &live,
        &current,
        loser.authorities.clone(),
        &BTreeMap::new(),
        &loser.issuers,
        &BTreeMap::new(),
    )?;
    assert!(Arc::ptr_eq(&latest, &select_request(&live)));
    loser.assert_selected(&latest, 2);
    winner.assert_selected(&current, 1);
    old.assert_selected(&held, 0);
    Ok(())
}

#[test]
fn root_publication_refuses_invalid_and_stale_changes() -> TestResult {
    let old = Policy::new([10, 11, 12])?;
    let new = Policy::new([20, 21, 22])?;
    let live = ArcSwap::from_pointee(old.initial()?);
    let held = select_request(&live);
    let roots = BTreeMap::from([(old.issuer.id(), chio_core_types::sha256_hex(b"original"))]);
    let rooted = publish_roots(&live, &held, &roots)?;
    old.assert_selected(&rooted, 1);
    assert!(held.capability_trust_roots().is_empty());
    assert_eq!(rooted.capability_trust_roots(), &roots);

    // Validate against the candidate issuer set in both directions.
    let future = BTreeMap::from([(new.issuer.id(), chio_core_types::sha256_hex(b"rotated"))]);
    // A valid signer rotation prepared before the root update cannot erase it.
    assert!(matches!(
        publish_next(
            &live,
            &held,
            new.authorities.clone(),
            &BTreeMap::new(),
            &new.issuers,
            &future
        ),
        Err(AuthorityPublicationError::Stale)
    ));
    assert!(Arc::ptr_eq(&rooted, &select_request(&live)));
    assert!(matches!(
        publish_roots(&live, &rooted, &future),
        Err(AuthorityPublicationError::Build(
            KernelAuthoritiesError::InvalidIssuerRoot
        ))
    ));
    assert!(Arc::ptr_eq(&rooted, &select_request(&live)));
    assert!(matches!(
        publish_next(
            &live,
            &rooted,
            new.authorities.clone(),
            &BTreeMap::new(),
            &new.issuers,
            &roots
        ),
        Err(AuthorityPublicationError::Build(
            KernelAuthoritiesError::InvalidIssuerRoot
        ))
    ));
    assert!(Arc::ptr_eq(&rooted, &select_request(&live)));

    let rotated = publish_next(
        &live,
        &rooted,
        new.authorities.clone(),
        &BTreeMap::new(),
        &new.issuers,
        &future,
    )?;
    assert!(matches!(
        publish_roots(&live, &rooted, &BTreeMap::new()),
        Err(AuthorityPublicationError::Stale)
    ));
    assert!(Arc::ptr_eq(&rotated, &select_request(&live)));
    new.assert_selected(&rotated, 2);
    assert_eq!(rotated.capability_trust_roots(), &future);
    assert_eq!(rooted.capability_trust_roots(), &roots);
    old.assert_selected(&held, 0);
    Ok(())
}

#[test]
fn root_update_and_rotation_compete_for_one_generation() -> TestResult {
    let old = Policy::new([10, 11, 12])?;
    let new = Policy::new([20, 21, 22])?;
    let live = ArcSwap::from_pointee(old.initial()?);
    // Both writers already hold the same Arc before either can publish.
    // The outcome is independent of which thread starts first.
    let held = select_request(&live);
    let old_roots = BTreeMap::from([(old.issuer.id(), chio_core_types::sha256_hex(b"old"))]);
    let new_roots = BTreeMap::from([(new.issuer.id(), chio_core_types::sha256_hex(b"new"))]);
    let (root_change, rotation) = thread::scope(|scope| {
        let worker = scope.spawn(|| publish_roots(&live, &held, &old_roots));
        let rotation = publish_next(
            &live,
            &held,
            new.authorities.clone(),
            &BTreeMap::new(),
            &new.issuers,
            &new_roots,
        );
        (worker.join(), rotation)
    });
    let root_change = root_change.map_err(|_| std::io::Error::other("root publisher panicked"))?;
    let (winner, loser, roots, published) = match (root_change, rotation) {
        (Ok(snapshot), Err(AuthorityPublicationError::Stale)) => (&old, &new, &old_roots, snapshot),
        (Err(AuthorityPublicationError::Stale), Ok(snapshot)) => (&new, &old, &new_roots, snapshot),
        _ => {
            return Err(std::io::Error::other(
                "expected exactly one publication and one stale writer",
            )
            .into())
        }
    };
    let current = select_request(&live);
    assert!(Arc::ptr_eq(&current, &published));
    winner.assert_selected(&current, 1);
    assert_eq!(current.capability_trust_roots(), roots);
    assert_eq!(
        current.resolve(AuthorityRole::Capability, &loser.issuer.id()),
        None
    );
    assert_eq!(current.trusted_scope_hash(&loser.issuer.id()), None);
    assert_eq!(
        current.trusted_scope_hash(&winner.issuer.id()),
        roots.get(&winner.issuer.id()).cloned()
    );
    old.assert_selected(&held, 0);
    assert!(held.capability_trust_roots().is_empty());
    Ok(())
}
