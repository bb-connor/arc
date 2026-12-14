use super::*;
use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, Keypair, RoleSigner};
use chio_kernel::authority::{
    lifecycle::AuthorityKeyLifecycle, replication::AuthorityReplicationAnchor,
};
use chio_kernel::{AuthoritySnapshot, AuthorityTrustedKeySnapshot};
use chio_security_types::clock::FixedClock;
use chio_store_sqlite::authority::{
    AuthorityHeadSource, AuthorityPublication, AuthorityRotationGuard,
};
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const PATH: &str = "operator/./authority.sqlite3";

#[derive(Default)]
struct Counts {
    observations: AtomicUsize,
    released: AtomicUsize,
    signer_requests: AtomicUsize,
    retired: AtomicBool,
}

struct Installation {
    publication: Arc<AuthorityPublication>,
    counts: Arc<Counts>,
}

struct Guard {
    publication: Arc<AuthorityPublication>,
    counts: Arc<Counts>,
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.counts.released.fetch_add(1, SeqCst);
    }
}

impl AuthorityRotationGuard for Guard {
    fn require_current(
        &self,
        publication: &AuthorityPublication,
    ) -> Result<(), AuthorityStoreError> {
        if self.counts.retired.load(SeqCst) || !std::ptr::eq(publication, self.publication.as_ref())
        {
            return Err(AuthorityStoreError::Fence("stale test publication".into()));
        }
        Ok(())
    }
}

impl AuthorityHeadSource for Installation {
    fn observe_head(&self) -> Result<AuthorityHeadLease, AuthorityStoreError> {
        self.counts.observations.fetch_add(1, SeqCst);
        self.publication.acquire(Box::new(Guard {
            publication: Arc::clone(&self.publication),
            counts: Arc::clone(&self.counts),
        }))
    }
}

impl AuthoritySignerSource for Installation {
    fn acquire(&self, _: &AuthorityHeadLease) -> Result<RoleSigner, AuthorityStoreError> {
        self.counts.signer_requests.fetch_add(1, SeqCst);
        Err(AuthorityStoreError::Fence("signing is unavailable".into()))
    }
}

struct Inputs {
    local: Arc<AuthorityEnrollment>,
    backend: Arc<Installation>,
    clock: Arc<dyn Clock>,
    policy: AuthorityEnvelopeClockPolicy,
}

impl Inputs {
    fn new() -> TestResult<Self> {
        let issuer = Keypair::from_seed(&[38; 32]).public_key();
        let key_id = issuer.id();
        let keys = DisjointRoleKeys::from_pins([(AuthorityRole::Capability, issuer)])?;
        let anchor = AuthorityReplicationAnchor::new(
            "host-test".into(),
            AuthoritySnapshot {
                key_id,
                generation: 1,
                rotated_at: 10,
                trusted_keys: vec![AuthorityTrustedKeySnapshot {
                    key_id,
                    generation: 1,
                    activated_at: 10,
                    lifecycle: AuthorityKeyLifecycle::Active,
                }],
            },
        )?;
        let enrollment = AuthorityEnrollment::new(anchor, keys)?;
        let publication = AuthorityPublication::new(&enrollment, key_id, NonZeroU64::MIN)?;
        let backend = Arc::new(Installation {
            publication: Arc::new(publication),
            counts: Arc::new(Counts::default()),
        });
        Ok(Self {
            local: Arc::new(enrollment.with_local_head(backend.clone())),
            backend,
            clock: Arc::new(FixedClock::from_millis(10_000)),
            policy: AuthorityEnvelopeClockPolicy::new(17)?,
        })
    }

    fn issuer(
        &self,
        path: &str,
        enrollment: Arc<AuthorityEnrollment>,
    ) -> Result<Arc<SqliteAuthorityHost>, AuthorityStoreError> {
        SqliteAuthorityHost::issuer(
            path.into(),
            Arc::clone(&self.clock),
            self.policy,
            enrollment,
            self.backend.clone(),
        )
    }

    fn observer(
        &self,
        path: &str,
        enrollment: Arc<AuthorityEnrollment>,
    ) -> Result<Arc<SqliteAuthorityHost>, AuthorityStoreError> {
        SqliteAuthorityHost::observer(
            path.into(),
            Arc::clone(&self.clock),
            self.policy,
            enrollment,
        )
    }
}

#[test]
fn construction_preserves_exact_inputs_without_observing_or_signing() -> TestResult {
    let input = Inputs::new()?;
    let owner = input.issuer(PATH, Arc::clone(&input.local))?;
    let another = input.issuer(PATH, Arc::clone(&input.local))?;
    let remote = Arc::new(input.local.observer());
    let observer = input.observer(PATH, Arc::clone(&remote))?;
    assert!(owner.is_issuer());
    assert!(!owner.is_bound());
    assert!(!observer.is_issuer());
    assert!(!observer.is_bound());
    assert!(owner.same_host(&Arc::clone(&owner)));
    assert!(!owner.same_host(&another));
    assert!(!owner.same_host(&observer));
    assert!(Arc::ptr_eq(&owner.enrollment(), &input.local));
    assert!(Arc::ptr_eq(&observer.enrollment(), &remote));
    for host in [&owner, &observer] {
        assert_eq!(host.path().as_os_str(), Path::new(PATH).as_os_str());
        assert!(Arc::ptr_eq(&host.clock(), &input.clock));
        assert_eq!(host.policy(), input.policy);
    }
    assert_eq!(input.backend.counts.observations.load(SeqCst), 0);
    assert_eq!(input.backend.counts.signer_requests.load(SeqCst), 0);
    Ok(())
}

#[test]
fn blank_paths_and_crossed_modes_are_refused_before_callbacks() -> TestResult {
    let input = Inputs::new()?;
    let remote = Arc::new(input.local.observer());
    for path in ["", " \t\n"] {
        assert!(input.issuer(path, Arc::clone(&input.local)).is_err());
        assert!(input.observer(path, Arc::clone(&remote)).is_err());
    }
    assert!(input.issuer(PATH, Arc::clone(&remote)).is_err());
    assert!(input.observer(PATH, Arc::clone(&input.local)).is_err());
    let observer = input.observer(PATH, remote)?;
    assert!(observer.bind_for_operation().is_err());
    assert_eq!(input.backend.counts.observations.load(SeqCst), 0);
    assert_eq!(input.backend.counts.signer_requests.load(SeqCst), 0);
    Ok(())
}

#[test]
fn operation_retains_one_guard_and_cannot_supply_another_operation() -> TestResult {
    let input = Inputs::new()?;
    let counts = &input.backend.counts;
    let owner = input.issuer(PATH, Arc::clone(&input.local))?;
    let (operation, head) = owner.bind_for_operation()?;
    assert!(operation.is_issuer());
    assert!(operation.is_bound());
    assert!(operation.same_host(&owner));
    assert!(owner.same_host(&operation));
    assert!(!owner.is_bound());
    assert_eq!(operation.path().as_os_str(), owner.path().as_os_str());
    assert!(Arc::ptr_eq(&operation.clock(), &input.clock));
    assert_eq!(operation.policy(), input.policy);
    assert!(!Arc::ptr_eq(&operation.enrollment(), &input.local));
    operation.enrollment().require_held_head(&head)?;
    assert_eq!(
        head.publication_id(),
        input.backend.publication.publication_id()
    );
    assert!(operation.bind_for_operation().is_err());
    assert!(input.issuer(PATH, operation.enrollment()).is_err());
    assert!(input.observer(PATH, operation.enrollment()).is_err());
    assert_eq!(counts.observations.load(SeqCst), 1);
    assert_eq!(counts.signer_requests.load(SeqCst), 0);
    drop(operation);
    assert_eq!(counts.released.load(SeqCst), 0);
    head.require_current(&input.local.anchor().snapshot)?;
    drop(head);
    assert_eq!(counts.released.load(SeqCst), 1);
    Ok(())
}

#[test]
fn retired_heads_never_fall_back_to_an_observer_or_a_fresh_selection() -> TestResult {
    let input = Inputs::new()?;
    let counts = &input.backend.counts;
    let owner = input.issuer(PATH, Arc::clone(&input.local))?;
    let (operation, head) = owner.bind_for_operation()?;
    counts.retired.store(true, SeqCst);
    assert!(operation.enrollment().require_held_head(&head).is_err());
    assert!(operation.enrollment().observe_head().is_err());
    assert_eq!(counts.observations.load(SeqCst), 1);
    assert!(owner.bind_for_operation().is_err());
    assert_eq!(counts.observations.load(SeqCst), 2);
    assert_eq!(counts.signer_requests.load(SeqCst), 0);
    Ok(())
}

#[test]
fn two_operations_on_the_same_publication_require_their_own_guards() -> TestResult {
    let input = Inputs::new()?;
    let owner = input.issuer(PATH, Arc::clone(&input.local))?;
    let (first, first_head) = owner.bind_for_operation()?;
    let (second, second_head) = owner.bind_for_operation()?;
    assert!(first.same_host(&second));
    assert_eq!(first_head.publication_id(), second_head.publication_id());
    first.enrollment().require_held_head(&first_head)?;
    second.enrollment().require_held_head(&second_head)?;
    assert!(first.enrollment().require_held_head(&second_head).is_err());
    assert!(second.enrollment().require_held_head(&first_head).is_err());
    assert_eq!(input.backend.counts.observations.load(SeqCst), 2);
    assert_eq!(input.backend.counts.signer_requests.load(SeqCst), 0);
    Ok(())
}

#[test]
fn unavailable_signer_refuses_issuer_open_before_catalog_access() -> TestResult {
    let input = Inputs::new()?;
    let owner = input.issuer(PATH, Arc::clone(&input.local))?;
    let (operation, head) = owner.bind_for_operation()?;
    assert!(matches!(operation.open_existing(),
        Err(AuthorityStoreError::Fence(message)) if message == "authority signing backend unavailable"
    ));
    operation.enrollment().require_held_head(&head)?;
    assert_eq!(input.backend.counts.observations.load(SeqCst), 1);
    assert_eq!(input.backend.counts.signer_requests.load(SeqCst), 1);
    Ok(())
}
