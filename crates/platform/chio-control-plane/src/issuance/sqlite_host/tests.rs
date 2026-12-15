use super::*;
use crate::issuance::test_authority_head::{single_key_enrollment, TestAuthorityHead};
use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, Keypair, RoleSigner};
use chio_kernel::AuthoritySnapshot;
use chio_security_types::clock::FixedClock;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const PATH: &str = "operator/./authority.sqlite3";

struct Inputs {
    local: Arc<AuthorityEnrollment>,
    backend: Arc<TestAuthorityHead>,
    clock: Arc<dyn Clock>,
    policy: AuthorityEnvelopeClockPolicy,
}

impl Inputs {
    fn new() -> TestResult<Self> {
        let issuer = Keypair::from_seed(&[38; 32]).public_key();
        let (enrollment, publication) = single_key_enrollment("host-test", &issuer, 10)?;
        // Refuses signing; concurrent guards on one publication are allowed.
        let backend = TestAuthorityHead::new(publication, None, false);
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
        assert!(
            matches!(input.issuer(path, Arc::clone(&input.local)), Err(AuthorityStoreError::Fence(message)) if message == "authority path is blank")
        );
        assert!(
            matches!(input.observer(path, Arc::clone(&remote)), Err(AuthorityStoreError::Fence(message)) if message == "authority path is blank")
        );
    }
    assert!(
        matches!(input.issuer(PATH, Arc::clone(&remote)), Err(AuthorityStoreError::Fence(message)) if message == "authority host mode differs from its enrollment")
    );
    assert!(
        matches!(input.observer(PATH, Arc::clone(&input.local)), Err(AuthorityStoreError::Fence(message)) if message == "authority host mode differs from its enrollment")
    );
    let observer = input.observer(PATH, remote)?;
    assert!(
        matches!(observer.bind_for_operation(), Err(AuthorityStoreError::Fence(message)) if message == "operation requires an unbound authority issuer")
    );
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
    assert!(
        matches!(operation.bind_for_operation(), Err(AuthorityStoreError::Fence(message)) if message == "operation requires an unbound authority issuer")
    );
    assert!(
        matches!(input.issuer(PATH, operation.enrollment()), Err(AuthorityStoreError::Fence(message)) if message == "authority host mode differs from its enrollment")
    );
    assert!(
        matches!(input.observer(PATH, operation.enrollment()), Err(AuthorityStoreError::Fence(message)) if message == "authority host mode differs from its enrollment")
    );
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
    assert!(
        matches!(operation.enrollment().require_held_head(&head), Err(AuthorityStoreError::Fence(message)) if message == "local authority installation is stale")
    );
    assert!(
        matches!(operation.enrollment().observe_head(), Err(AuthorityStoreError::Fence(message)) if message == "local authority installation is stale")
    );
    assert_eq!(counts.observations.load(SeqCst), 1);
    assert!(
        matches!(owner.bind_for_operation(), Err(AuthorityStoreError::Fence(message)) if message == "local authority head is unavailable")
    );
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
    assert!(
        matches!(first.enrollment().require_held_head(&second_head), Err(AuthorityStoreError::Fence(message)) if message == "authority lease differs from the held acquisition")
    );
    assert!(
        matches!(second.enrollment().require_held_head(&first_head), Err(AuthorityStoreError::Fence(message)) if message == "authority lease differs from the held acquisition")
    );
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

mod budget_tests {
    use super::*;
    use chio_core::crypto::{PublicKey, Signer, SigningMessage, SigningOutcome};
    use chio_kernel::BudgetStoreError;
    use chio_store_sqlite::budget_store::{
        BudgetAnchorAuthorization, BudgetSnapshotAnchorCommitment,
    };

    // Host admission inspects the role and lease freshness only. No signing
    // backend, elected key, database or peer message is needed in these tests.
    struct NoBackend;

    impl Signer for NoBackend {
        fn public_key(&self) -> Result<PublicKey, chio_core::Error> {
            panic!("host selection contacted the signing backend")
        }

        fn sign(&self, _: SigningMessage<'_>) -> Result<SigningOutcome, chio_core::Error> {
            panic!("host selection requested a signature")
        }
    }

    #[derive(Clone, Default)]
    struct Probe {
        selections: Arc<AtomicUsize>,
        checks: Arc<AtomicUsize>,
        retired: Arc<AtomicBool>,
        unavailable: Arc<AtomicBool>,
        role: Option<AuthorityRole>,
    }

    impl BudgetAnchorSource for Probe {
        fn select(&self) -> Result<SelectedBudgetAnchor, AuthorityStoreError> {
            self.selections.fetch_add(1, SeqCst);
            if self.unavailable.load(SeqCst) {
                return Err(AuthorityStoreError::Fence("private provider detail".into()));
            }
            Ok(SelectedBudgetAnchor::new(
                Box::new(self.clone()),
                self.role
                    .map(|role| RoleSigner::new(role, Arc::new(NoBackend))),
            ))
        }
    }

    impl BudgetAnchorAuthorization for Probe {
        fn policy(&self) -> &DisjointRoleKeys {
            panic!("host selection requested a policy")
        }

        fn authority(&self) -> &AuthoritySnapshot {
            panic!("host selection requested authority history")
        }

        fn commitments(&self) -> &[(BudgetSnapshotAnchorCommitment, PublicKey)] {
            panic!("host selection requested commitments")
        }

        fn elected_leader(&self) -> (&str, u64, &PublicKey) {
            panic!("host selection requested the leader")
        }

        fn require_current(&self) -> Result<u64, BudgetStoreError> {
            self.checks.fetch_add(1, SeqCst);
            if self.retired.load(SeqCst) {
                return Err(BudgetStoreError::Invariant("private lease detail".into()));
            }
            Ok(10)
        }
    }

    #[test]
    fn installation_is_exclusive_and_never_acquires_a_lease() -> TestResult {
        let input = Inputs::new()?;
        let host = input.issuer(PATH, input.local.clone())?;
        let probe = Arc::new(Probe::default());
        assert!(
            matches!(host.select_budget_anchor(), Err(AuthorityStoreError::Fence(message)) if message == "budget anchor source is not configured")
        );
        assert!(
            matches!(host.clone().with_budget_anchors(probe.clone()), Err(AuthorityStoreError::Fence(message)) if message == "budget anchors require an exclusive host")
        );
        let weak = Arc::downgrade(&host);
        assert!(
            matches!(host.with_budget_anchors(probe.clone()), Err(AuthorityStoreError::Fence(message)) if message == "budget anchors require an exclusive host")
        );
        assert!(weak.upgrade().is_none());

        let installed = input
            .issuer(PATH, input.local.clone())?
            .with_budget_anchors(probe.clone())?;
        assert!(
            matches!(installed.with_budget_anchors(probe.clone()), Err(AuthorityStoreError::Fence(message)) if message == "budget anchor source is already installed")
        );
        assert_eq!(probe.selections.load(SeqCst), 0);
        assert_eq!(input.backend.counts.observations.load(SeqCst), 0);
        assert_eq!(input.backend.counts.signer_requests.load(SeqCst), 0);
        Ok(())
    }

    #[test]
    fn neither_side_of_a_held_origin_can_install_a_source() -> TestResult {
        let input = Inputs::new()?;
        let host = input.issuer(PATH, input.local.clone())?;
        let (bound, _head) = host.bind_for_operation()?;
        let probe = Arc::new(Probe::default());
        // Each outer Arc is unique. The first call still shares the origin.
        assert!(
            matches!(host.with_budget_anchors(probe.clone()), Err(AuthorityStoreError::Fence(message)) if message == "budget anchors require an exclusive host")
        );
        // The original host has now dropped, leaving only the bound operation.
        assert!(
            matches!(bound.with_budget_anchors(probe.clone()), Err(AuthorityStoreError::Fence(message)) if message == "cannot install budget anchors on a bound host")
        );
        assert_eq!(probe.selections.load(SeqCst), 0);
        Ok(())
    }

    #[test]
    fn verification_reselects_and_refuses_stale_or_unavailable_custody() -> TestResult {
        let input = Inputs::new()?;
        for host in [
            input.issuer(PATH, input.local.clone())?,
            input.observer(PATH, Arc::new(input.local.observer()))?,
        ] {
            let probe = Arc::new(Probe::default());
            let host = host.with_budget_anchors(probe.clone())?;
            assert_eq!(probe.selections.load(SeqCst), 0);
            let selected = host.select_budget_anchor()?;
            assert!(selected.signer().is_none());
            assert_eq!(probe.checks.load(SeqCst), 1);

            probe.retired.store(true, SeqCst);
            assert!(
                matches!(selected.authorization().require_current(), Err(BudgetStoreError::Invariant(message)) if message == "private lease detail")
            );
            assert!(matches!(host.select_budget_anchor(),
                Err(AuthorityStoreError::Fence(message)) if message == "budget anchor authorization is stale"
            ));
            probe.unavailable.store(true, SeqCst);
            assert!(matches!(host.select_budget_anchor(),
                Err(AuthorityStoreError::Fence(message)) if message == "budget anchor source is unavailable"
            ));
            assert_eq!(probe.selections.load(SeqCst), 3);
            assert_eq!(probe.checks.load(SeqCst), 3);
        }
        assert_eq!(input.backend.counts.observations.load(SeqCst), 0);
        assert_eq!(input.backend.counts.signer_requests.load(SeqCst), 0);
        Ok(())
    }

    #[test]
    fn only_issuing_hosts_accept_capability_signers_including_bound_operations() -> TestResult {
        let input = Inputs::new()?;
        let capability = Arc::new(Probe {
            role: Some(AuthorityRole::Capability),
            ..Default::default()
        });
        let observer = input
            .observer(PATH, Arc::new(input.local.observer()))?
            .with_budget_anchors(capability.clone())?;
        assert!(
            matches!(observer.select_budget_anchor(), Err(AuthorityStoreError::Fence(message)) if message == "budget signing requires a Capability signer on an issuing host")
        );
        let wrong = input
            .issuer(PATH, input.local.clone())?
            .with_budget_anchors(Arc::new(Probe {
                role: Some(AuthorityRole::Receipt),
                ..Default::default()
            }))?;
        assert!(
            matches!(wrong.select_budget_anchor(), Err(AuthorityStoreError::Fence(message)) if message == "budget signing requires a Capability signer on an issuing host")
        );

        let issuer = input
            .issuer(PATH, input.local.clone())?
            .with_budget_anchors(capability)?;
        let (operation, _head) = issuer.bind_for_operation()?;
        for host in [issuer, operation] {
            let selected = host.select_budget_anchor()?;
            assert_eq!(
                selected.signer().map(RoleSigner::role),
                Some(AuthorityRole::Capability)
            );
        }
        assert_eq!(input.backend.counts.observations.load(SeqCst), 1);
        assert_eq!(input.backend.counts.signer_requests.load(SeqCst), 0);
        Ok(())
    }
}
