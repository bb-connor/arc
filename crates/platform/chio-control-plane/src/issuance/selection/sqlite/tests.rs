use super::super::tests::kernel;
use super::*;
type Test = Result<(), Box<dyn std::error::Error>>;

use crate::issuance::test_authority_head::{single_key_enrollment, TestAuthorityHead};
use chio_core::crypto::Keypair;
use chio_kernel::authority::replication::AuthorityEnvelopeClockPolicy;
use chio_kernel::AuthorityStoreError;
use chio_store_sqlite::authority::AuthorityEnrollment;
use std::sync::atomic::Ordering::SeqCst;

struct Fixture {
    host: Arc<TestAuthorityHead>,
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
    let (enrollment, mut publication) = single_key_enrollment("sqlite-service", &key, 5)?;
    if let Some((leader, term)) = election {
        publication = publication.elected(leader.into(), term)?;
    }
    // Refuses signing and reentrant head observation.
    let host = TestAuthorityHead::new(publication, None, true);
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
    assert_eq!(counter.counts.observations.load(SeqCst), 1);
    assert_eq!(counter.counts.signer_requests.load(SeqCst), 0);
    installation.check(&source.view, &snapshot)?;
    counter.counts.retired.store(true, SeqCst);
    assert!(matches!(
        installation.check(&source.view, &snapshot),
        Err(KernelError::UntrustedIssuer)
    ));
    drop(installation);
    assert!(counter.counts.held.load(SeqCst));
    drop(nested);
    assert!(!counter.counts.held.load(SeqCst));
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
    assert!(matches!(
        CapabilityIssuanceSource::new_sqlite(
            &kernel,
            |_| other.build(Arc::new(chio_security_types::clock::FixedClock::new(10))),
            move || Ok(spare.clone()),
            None
        ),
        Err(KernelError::UntrustedIssuer)
    ));
    assert_eq!(other_counter.counts.observations.load(SeqCst), 0);
    let source = CapabilityIssuanceSource::new_sqlite(
        &kernel,
        |clock| fixture.build(clock),
        move || Ok(slots.clone()),
        None,
    )?;
    assert!(matches!(
        source.rotate_sqlite(),
        Err(KernelError::UntrustedIssuer)
    ));
    assert_eq!(counter.counts.observations.load(SeqCst), 0);
    assert!(matches!(source.select(), Err(KernelError::UntrustedIssuer)));
    assert!(matches!(
        source.observe_sqlite_startup(),
        Err(KernelError::UntrustedIssuer)
    ));
    assert_eq!(counter.counts.observations.load(SeqCst), 2);
    assert_eq!(counter.counts.signer_requests.load(SeqCst), 0);
    assert!(!counter.counts.held.load(SeqCst));
    Ok(())
}

#[test]
fn an_unrelated_kernel_cannot_select_this_publication() -> Test {
    let (first, slots) = kernel()?;
    let (other, unrelated) = kernel()?;
    let view = first.capability_issuer_view();
    let lease = view.acquire(&slots)?;
    assert!(matches!(
        view.acquire(&unrelated),
        Err(chio_kernel::KernelBuildError::Stale)
    ));
    assert!(matches!(
        other.capability_issuer_view().require_current(&lease),
        Err(chio_kernel::KernelBuildError::Stale)
    ));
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
    assert_eq!(fixture.host.counts.observations.load(SeqCst), 0);

    let (bound, head) = host.bind_for_operation()?;
    assert!(bound.same_host(&host));
    assert_refused(&source, &bound, LEADER, 1);
    assert_eq!(fixture.host.counts.observations.load(SeqCst), 1);
    bound.enrollment().require_held_head(&head)?;
    drop((bound, head));
    assert!(!fixture.host.counts.held.load(SeqCst));

    // Keep the host exact and change only the source's clock allocation.
    source.clock = Arc::new(chio_security_types::clock::FixedClock::new(10));
    assert_refused(&source, &host, LEADER, 1);
    assert_eq!(fixture.host.counts.observations.load(SeqCst), 1);
    assert_eq!(fixture.host.counts.signer_requests.load(SeqCst), 0);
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
            assert_eq!(fixture.host.counts.observations.load(SeqCst), 1);
        } else {
            assert_refused(&source, host, "https://other.test", 1);
            assert_refused(&source, host, "https://leader.test ", 1);
            assert_refused(&source, host, LEADER, 2);
            assert_eq!(fixture.host.counts.observations.load(SeqCst), 3);
        }
        assert!(!fixture.host.counts.held.load(SeqCst));
        fixture.host.counts.retired.store(true, SeqCst);
        assert_refused(&source, host, LEADER, 1);
        assert!(!fixture.host.counts.held.load(SeqCst));
        assert_eq!(fixture.host.counts.signer_requests.load(SeqCst), 0);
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
    assert!(matches!(
        selected.check(&source.view, &snapshot),
        Err(KernelError::UntrustedIssuer)
    ));
    assert_eq!(fixture.host.counts.observations.load(SeqCst), 1);
    assert_eq!(fixture.host.counts.signer_requests.load(SeqCst), 0);
    drop((selected, snapshot));
    assert!(fixture.host.counts.held.load(SeqCst));
    drop(nested);
    assert!(!fixture.host.counts.held.load(SeqCst));
    Ok(())
}
