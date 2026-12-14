use super::super::tests::kernel;
use super::*;
type Test = Result<(), Box<dyn std::error::Error>>;

use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, Keypair, RoleSigner};
use chio_kernel::authority::{
    lifecycle::AuthorityKeyLifecycle,
    replication::{AuthorityEnvelopeClockPolicy, AuthorityReplicationAnchor},
};
use chio_kernel::{AuthoritySnapshot, AuthorityStoreError, AuthorityTrustedKeySnapshot};
use chio_store_sqlite::authority::{
    AuthorityEnrollment, AuthorityHeadSource, AuthorityPublication, AuthorityRotationGuard,
    AuthoritySignerSource,
};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

struct Host {
    publication: Arc<AuthorityPublication>,
    live: Arc<AtomicBool>,
    held: Arc<AtomicBool>,
    acquisitions: AtomicUsize,
    signer_calls: AtomicUsize,
}
struct Held(Arc<AuthorityPublication>, Arc<AtomicBool>, Arc<AtomicBool>);

impl Drop for Held {
    fn drop(&mut self) {
        self.2.store(false, SeqCst);
    }
}

impl AuthorityRotationGuard for Held {
    fn require_current(&self, p: &AuthorityPublication) -> Result<(), AuthorityStoreError> {
        if !self.1.load(SeqCst) || !std::ptr::eq(p, self.0.as_ref()) {
            return Err(AuthorityStoreError::Fence(
                "test guard no longer current".into(),
            ));
        }
        Ok(())
    }
}

impl AuthorityHeadSource for Host {
    fn observe_head(&self) -> Result<AuthorityHeadLease, AuthorityStoreError> {
        self.acquisitions.fetch_add(1, SeqCst);
        if self.held.swap(true, SeqCst) {
            return Err(AuthorityStoreError::Fence("recursive acquisition".into()));
        }
        self.publication.acquire(Box::new(Held(
            Arc::clone(&self.publication),
            Arc::clone(&self.live),
            Arc::clone(&self.held),
        )))
    }
}

impl AuthoritySignerSource for Host {
    fn acquire(&self, _: &AuthorityHeadLease) -> Result<RoleSigner, AuthorityStoreError> {
        self.signer_calls.fetch_add(1, SeqCst);
        Err(AuthorityStoreError::Fence(
            "no backend in this fixture".into(),
        ))
    }
}

struct Fixture {
    host: Arc<Host>,
    enrollment: Arc<AuthorityEnrollment>,
}

fn issuer(seed: u8) -> Result<Fixture, AuthorityStoreError> {
    issuer_with_election(seed, None)
}

fn issuer_with_election(
    seed: u8,
    election: Option<(&str, NonZeroU64)>,
) -> Result<Fixture, AuthorityStoreError> {
    let key = Keypair::from_seed(&[seed; 32]).public_key();
    let key_id = key.id();
    let pins = DisjointRoleKeys::from_pins([(AuthorityRole::Capability, key)])?;
    let state = AuthoritySnapshot {
        key_id,
        generation: 1,
        rotated_at: 5,
        trusted_keys: vec![AuthorityTrustedKeySnapshot {
            key_id,
            generation: 1,
            activated_at: 5,
            lifecycle: AuthorityKeyLifecycle::Active,
        }],
    };
    let anchor = AuthorityReplicationAnchor::new("sqlite-service".into(), state)?;
    let enrollment = AuthorityEnrollment::new(anchor, pins)?;
    let mut publication = AuthorityPublication::new(&enrollment, key_id, NonZeroU64::MIN)?;
    if let Some((leader, term)) = election {
        publication = publication.elected(leader.into(), term)?;
    }
    let host = Arc::new(Host {
        publication: Arc::new(publication),
        live: Arc::new(AtomicBool::new(true)),
        held: Arc::new(AtomicBool::new(false)),
        acquisitions: AtomicUsize::new(0),
        signer_calls: AtomicUsize::new(0),
    });
    Ok(Fixture {
        enrollment: Arc::new(enrollment.with_local_head(host.clone())),
        host,
    })
}

impl Fixture {
    fn build(
        &self,
        clock: Arc<dyn Clock>,
    ) -> Result<Arc<SqliteAuthorityHost>, AuthorityStoreError> {
        SqliteAuthorityHost::issuer(
            "authority.sqlite3".into(),
            clock,
            AuthorityEnvelopeClockPolicy::default(),
            Arc::clone(&self.enrollment),
            self.host.clone(),
        )
    }
}

#[test]
fn nested_admission_keeps_the_same_publication_until_the_last_read() -> Test {
    let (kernel, slots) = kernel()?;
    let fixture = issuer(43)?;
    let counter = &fixture.host;
    let source = CapabilityIssuanceSource::new_sqlite(
        &kernel,
        |clock| fixture.build(clock),
        move || Ok(Arc::clone(&slots)),
        None,
    )?;
    let sqlite = source.sqlite.as_ref().ok_or("missing SQLite origin")?;
    let (installation, snapshot) = sqlite.bind(&source.view)?;
    let host = source.sqlite_host().ok_or("missing configured host")?;
    assert!(Arc::ptr_eq(&host.clock(), &source.clock()));
    assert!(host.same_host(&installation.bound));
    let nested = installation
        .bound
        .enrollment()
        .observe_head()?
        .ok_or("missing head")?;
    installation.bound.enrollment().require_held_head(&nested)?;
    assert_eq!(counter.acquisitions.load(SeqCst), 1);
    assert_eq!(counter.signer_calls.load(SeqCst), 0);
    installation.check(&source.view, &snapshot)?;
    counter.live.store(false, SeqCst);
    assert!(installation.check(&source.view, &snapshot).is_err());
    drop(installation);
    assert!(counter.held.load(SeqCst));
    drop(nested);
    assert!(!counter.held.load(SeqCst));
    Ok(())
}

#[test]
fn wrong_clock_or_installed_issuer_never_reaches_the_backend() -> Test {
    let (kernel, slots) = kernel()?;
    let fixture = issuer(46)?;
    let counter = &fixture.host;
    let other = issuer(43)?;
    let other_counter = &other.host;
    let spare = slots.clone();
    assert!(CapabilityIssuanceSource::new_sqlite(
        &kernel,
        |_| other.build(Arc::new(chio_security_types::clock::FixedClock::new(10))),
        move || Ok(spare.clone()),
        None
    )
    .is_err());
    assert_eq!(other_counter.acquisitions.load(SeqCst), 0);
    let source = CapabilityIssuanceSource::new_sqlite(
        &kernel,
        |clock| fixture.build(clock),
        move || Ok(slots.clone()),
        None,
    )?;
    assert!(source.rotate_sqlite().is_err());
    assert_eq!(counter.acquisitions.load(SeqCst), 0);
    assert!(source.select().is_err());
    assert!(source.observe_sqlite_startup().is_err());
    assert_eq!(counter.acquisitions.load(SeqCst), 2);
    assert_eq!(counter.signer_calls.load(SeqCst), 0);
    assert!(!counter.held.load(SeqCst));
    Ok(())
}

#[test]
fn an_unrelated_kernel_cannot_select_this_publication() -> Test {
    let (first, slots) = kernel()?;
    let (other, unrelated) = kernel()?;
    let view = first.capability_issuer_view();
    let lease = view.acquire(&slots)?;
    assert!(view.acquire(&unrelated).is_err());
    assert!(other
        .capability_issuer_view()
        .require_current(&lease)
        .is_err());
    Ok(())
}

const LEADER: &str = "https://leader.test";

fn assert_refused(
    source: &CapabilityIssuanceSource,
    host: &SqliteAuthorityHost,
    leader: &str,
    term: u64,
) {
    let mut called = false;
    let result = source.with_sqlite_issuer(host, leader, term, |_| {
        called = true;
        Ok(())
    });
    assert!(matches!(
        result,
        Err(crate::CliError::Kernel(KernelError::UntrustedIssuer))
    ));
    assert!(!called);
}

#[test]
fn cluster_source_requires_the_original_unbound_host_and_clock_before_selection() -> Test {
    let (kernel, slots) = kernel()?;
    let fixture = issuer_with_election(43, Some((LEADER, NonZeroU64::MIN)))?;
    let mut source = CapabilityIssuanceSource::new_sqlite(
        &kernel,
        |clock| fixture.build(clock),
        move || Ok(Arc::clone(&slots)),
        None,
    )?;
    let host = Arc::clone(source.sqlite_host().ok_or("missing configured host")?);
    let duplicate = fixture.build(source.clock())?;
    let observer = SqliteAuthorityHost::observer(
        host.path().to_owned(),
        source.clock(),
        host.policy(),
        Arc::new(fixture.enrollment.observer()),
    )?;
    let other = CapabilityIssuanceSource::new(&kernel, || Err(KernelError::UntrustedIssuer));
    assert_refused(&other, &host, LEADER, 1);
    assert_refused(&source, &duplicate, LEADER, 1);
    assert_refused(&source, &observer, LEADER, 1);
    for (leader, term) in [("", 1), ("  ", 1), (LEADER, 0)] {
        assert_refused(&source, &host, leader, term);
    }
    assert_eq!(fixture.host.acquisitions.load(SeqCst), 0);

    let (bound, head) = host.bind_for_operation()?;
    assert!(bound.same_host(&host));
    assert_refused(&source, &bound, LEADER, 1);
    assert_eq!(fixture.host.acquisitions.load(SeqCst), 1);
    bound.enrollment().require_held_head(&head)?;
    drop((bound, head));
    assert!(!fixture.host.held.load(SeqCst));

    // Keep the host exact and change only the source's clock allocation.
    source.clock = Arc::new(chio_security_types::clock::FixedClock::new(10));
    assert_refused(&source, &host, LEADER, 1);
    assert_eq!(fixture.host.acquisitions.load(SeqCst), 1);
    assert_eq!(fixture.host.signer_calls.load(SeqCst), 0);
    Ok(())
}

#[test]
fn cluster_election_mismatch_or_missing_publication_never_opens_an_issuer() -> Test {
    let (kernel, slots) = kernel()?;
    for election in [None, Some((LEADER, NonZeroU64::MIN))] {
        let fixture = issuer_with_election(43, election)?;
        let active = Arc::clone(&slots);
        let source = CapabilityIssuanceSource::new_sqlite(
            &kernel,
            |clock| fixture.build(clock),
            move || Ok(Arc::clone(&active)),
            None,
        )?;
        let host = source.sqlite_host().ok_or("missing configured host")?;
        if election.is_none() {
            assert_refused(&source, host, LEADER, 1);
            assert_eq!(fixture.host.acquisitions.load(SeqCst), 1);
        } else {
            assert_refused(&source, host, "https://other.test", 1);
            assert_refused(&source, host, "https://leader.test ", 1);
            assert_refused(&source, host, LEADER, 2);
            assert_eq!(fixture.host.acquisitions.load(SeqCst), 3);
        }
        assert!(!fixture.host.held.load(SeqCst));
        fixture.host.live.store(false, SeqCst);
        assert_refused(&source, host, LEADER, 1);
        assert!(!fixture.host.held.load(SeqCst));
        assert_eq!(fixture.host.signer_calls.load(SeqCst), 0);
    }
    Ok(())
}

#[test]
fn cluster_selection_retains_one_elected_head_and_detects_lost_kernel() -> Test {
    let (kernel, slots) = kernel()?;
    let fixture = issuer_with_election(43, Some((LEADER, NonZeroU64::MIN)))?;
    let source = CapabilityIssuanceSource::new_sqlite(
        &kernel,
        |clock| fixture.build(clock),
        move || Ok(Arc::clone(&slots)),
        None,
    )?;
    let host = source.sqlite_host().ok_or("missing configured host")?;
    let (selected, snapshot) = source.bind_elected_sqlite(host, LEADER, 1)?;
    assert_eq!(selected.head.election(), Some((LEADER, NonZeroU64::MIN)));
    let nested = selected
        .bound
        .enrollment()
        .observe_head()?
        .ok_or("missing nested head")?;
    selected.bound.enrollment().require_held_head(&nested)?;
    selected.check(&source.view, &snapshot)?;
    drop(kernel);
    assert!(selected.check(&source.view, &snapshot).is_err());
    assert_eq!(fixture.host.acquisitions.load(SeqCst), 1);
    assert_eq!(fixture.host.signer_calls.load(SeqCst), 0);
    drop((selected, snapshot));
    assert!(fixture.host.held.load(SeqCst));
    drop(nested);
    assert!(!fixture.host.held.load(SeqCst));
    Ok(())
}
