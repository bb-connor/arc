//! One test head and signer source for an enrolled Capability publication.
//! It owns no policy: tests read its counters and flip its retirement flag.
//! A head with a backend signs as that key after checking the held lease;
//! a head without one refuses every signer request. With `exclusive`, a
//! second observation while a guard is live is refused as reentrant.

use std::num::NonZeroU64;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::Arc;

use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, KeyId, Keypair, PublicKey, RoleSigner};
use chio_kernel::authority::{
    lifecycle::AuthorityKeyLifecycle, replication::AuthorityReplicationAnchor,
};
use chio_kernel::{
    AuthoritySnapshot, AuthorityStatus, AuthorityStoreError, AuthorityTrustedKeySnapshot,
};
use chio_store_sqlite::authority::{
    AuthorityEnrollment, AuthorityHeadLease, AuthorityHeadSource, AuthorityPublication,
    AuthorityRotationGuard, AuthoritySignerSource, AuthoritySigningLease,
    SqliteCapabilityAuthority,
};

/// Observable state shared by a head and every guard it hands out.
#[derive(Default)]
pub(crate) struct HeadCounts {
    pub(crate) observations: AtomicUsize,
    pub(crate) released: AtomicUsize,
    pub(crate) signer_requests: AtomicUsize,
    /// Every guard stops being current once set.
    pub(crate) retired: AtomicBool,
    /// True while a guard from this head is live.
    pub(crate) held: AtomicBool,
}

/// The enrolled head and, optionally, its signing backend.
pub(crate) struct TestAuthorityHead {
    pub(crate) publication: Arc<AuthorityPublication>,
    pub(crate) counts: Arc<HeadCounts>,
    backend: Option<Arc<Keypair>>,
    exclusive: bool,
}

struct HeldGuard {
    publication: Arc<AuthorityPublication>,
    counts: Arc<HeadCounts>,
}

impl Drop for HeldGuard {
    fn drop(&mut self) {
        self.counts.released.fetch_add(1, SeqCst);
        self.counts.held.store(false, SeqCst);
    }
}

impl AuthorityRotationGuard for HeldGuard {
    fn require_current(
        &self,
        publication: &AuthorityPublication,
    ) -> Result<(), AuthorityStoreError> {
        if self.counts.retired.load(SeqCst) || !std::ptr::eq(publication, self.publication.as_ref())
        {
            return Err(AuthorityStoreError::Fence(
                "test authority head is no longer current".into(),
            ));
        }
        Ok(())
    }
}

impl TestAuthorityHead {
    /// A head over `publication`. `backend` signs; `None` refuses signing.
    pub(crate) fn new(
        publication: AuthorityPublication,
        backend: Option<Arc<Keypair>>,
        exclusive: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            publication: Arc::new(publication),
            counts: Arc::new(HeadCounts::default()),
            backend,
            exclusive,
        })
    }
}

impl AuthorityHeadSource for TestAuthorityHead {
    fn observe_head(&self) -> Result<AuthorityHeadLease, AuthorityStoreError> {
        self.counts.observations.fetch_add(1, SeqCst);
        if self.counts.held.swap(true, SeqCst) && self.exclusive {
            return Err(AuthorityStoreError::Fence(
                "reentrant test head acquisition".into(),
            ));
        }
        self.publication.acquire(Box::new(HeldGuard {
            publication: Arc::clone(&self.publication),
            counts: Arc::clone(&self.counts),
        }))
    }
}

impl AuthoritySignerSource for TestAuthorityHead {
    fn acquire(&self, head: &AuthorityHeadLease) -> Result<RoleSigner, AuthorityStoreError> {
        self.counts.signer_requests.fetch_add(1, SeqCst);
        let Some(backend) = self.backend.as_ref() else {
            return Err(AuthorityStoreError::Fence(
                "test authority head has no signer".into(),
            ));
        };
        if head.publication_id() != self.publication.publication_id()
            || head.generation() != self.publication.generation()
            || head.election() != self.publication.election()
            || head.issuer().as_bytes() != backend.public_key().as_bytes()
        {
            return Err(AuthorityStoreError::Fence("different test issuer".into()));
        }
        let signer: Arc<dyn chio_core::crypto::Signer> = backend.clone();
        Ok(RoleSigner::new(AuthorityRole::Capability, signer))
    }
}

/// A one-key Capability enrollment for `issuer` at generation 1, activated
/// at `at` under `anchor_id`, and its first publication.
pub(crate) fn single_key_enrollment(
    anchor_id: &str,
    issuer: &PublicKey,
    at: u64,
) -> Result<(AuthorityEnrollment, AuthorityPublication), AuthorityStoreError> {
    let key_id = issuer.id();
    let anchor = AuthorityReplicationAnchor::new(
        anchor_id.into(),
        AuthoritySnapshot {
            key_id,
            generation: 1,
            rotated_at: at,
            trusted_keys: vec![AuthorityTrustedKeySnapshot {
                key_id,
                generation: 1,
                activated_at: at,
                lifecycle: AuthorityKeyLifecycle::Active,
            }],
        },
    )?;
    let pins = DisjointRoleKeys::from_pins([(AuthorityRole::Capability, issuer.clone())])?;
    let enrollment = AuthorityEnrollment::new(anchor, pins)?;
    let publication = AuthorityPublication::new(&enrollment, key_id, NonZeroU64::MIN)?;
    Ok((enrollment, publication))
}

/// Provisions a one-key SQLite Capability authority at `path` whose enrolled
/// head is `capability` (activated at `at`, signing through a
/// [`TestAuthorityHead`]), over a test kernel built on `clock` whose
/// Capability slot is that key. Installs the authority path, the host and
/// the issuance source in `config`. The source holds only a weak view of
/// the returned kernel: keep it alive for the test.
pub(crate) fn install_single_key_authority(
    config: &mut crate::trust_control::TrustServiceConfig,
    path: &std::path::Path,
    capability: Keypair,
    clock: Arc<dyn chio_security_types::clock::Clock>,
    at: u64,
) -> Result<chio_kernel::ChioKernel, Box<dyn std::error::Error>> {
    use crate::issuance::{CapabilityIssuanceSource, SqliteAuthorityHost};
    let issuer = capability.public_key();
    let inputs = crate::kernel_builder::tests::inputs_with_capability(
        crate::test_keys::keypair(41),
        capability.clone(),
    )?;
    let slots = Arc::clone(&inputs.authorities);
    let kernel = crate::build_kernel_with_clock(
        crate::kernel_builder::tests::policy_fixture(),
        inputs,
        clock,
    )?;
    config.authority_db_path = Some(path.to_path_buf());
    let policy = config.authority_replication_clock_policy()?;
    let (enrollment, publication) = single_key_enrollment("test-authority", &issuer, at)?;
    let owner = TestAuthorityHead::new(publication, Some(Arc::new(capability)), false);
    let enrollment = Arc::new(enrollment.with_local_head(owner.clone()));
    let host_path = path.to_path_buf();
    let issuance = Arc::new(CapabilityIssuanceSource::new_sqlite(
        &kernel,
        |clock| SqliteAuthorityHost::issuer(host_path, clock, policy, enrollment, owner.clone()),
        move || Ok(Arc::clone(&slots)),
        None,
    )?);
    let host = issuance
        .sqlite_host()
        .ok_or("issuance source has no SQLite host")?;
    chio_store_sqlite::authority::SqliteCapabilityAuthority::provision(
        host.path(),
        host.clock(),
        host.policy(),
        host.enrollment(),
        Some(owner),
    )?;
    config.sqlite_authority = Some(Arc::clone(host));
    config.capability_issuance = Some(issuance);
    Ok(kernel)
}

fn chain_refused(reason: &'static str) -> AuthorityStoreError {
    AuthorityStoreError::Fence(reason.into())
}

/// A Capability enrollment that pins the key of every seed in `seeds`, all
/// through `crate::test_keys`. `seeds[0]` is the generation-1 head, activated
/// at `at` under the replication stream `anchor_id`.
pub(crate) fn seeded_enrollment(
    anchor_id: &str,
    seeds: &[u8],
    at: u64,
) -> Result<AuthorityEnrollment, AuthorityStoreError> {
    let first = *seeds
        .first()
        .ok_or_else(|| chain_refused("seeded enrollment has no head seed"))?;
    let key_id = crate::test_keys::key_id(first);
    let anchor = AuthorityReplicationAnchor::new(
        anchor_id.into(),
        AuthoritySnapshot {
            key_id,
            generation: 1,
            rotated_at: at,
            trusted_keys: vec![AuthorityTrustedKeySnapshot {
                key_id,
                generation: 1,
                activated_at: at,
                lifecycle: AuthorityKeyLifecycle::Active,
            }],
        },
    )?;
    let pins = DisjointRoleKeys::from_pins(seeds.iter().map(|seed| {
        (
            AuthorityRole::Capability,
            crate::test_keys::public_key(*seed),
        )
    }))?;
    AuthorityEnrollment::new(anchor, pins)
}

fn chain_publication(
    enrollment: &AuthorityEnrollment,
    seed: u8,
    generation: NonZeroU64,
    election: Option<(&str, NonZeroU64)>,
) -> Result<AuthorityPublication, AuthorityStoreError> {
    let publication =
        AuthorityPublication::new(enrollment, crate::test_keys::key_id(seed), generation)?;
    match election {
        Some((leader, term)) => publication.elected(leader.to_owned(), term),
        None => Ok(publication),
    }
}

fn chain_head(publication: AuthorityPublication, seed: u8) -> Arc<TestAuthorityHead> {
    TestAuthorityHead::new(
        publication,
        Some(Arc::new(crate::test_keys::keypair(seed))),
        false,
    )
}

struct ChainState {
    seed: u8,
    head: Arc<TestAuthorityHead>,
}

/// The host's current installation. Observations and signer requests go to
/// the active head. Activation retires every guard of the previous head.
pub(crate) struct ChainHead(std::sync::Mutex<ChainState>);

impl ChainHead {
    fn current(&self) -> Result<(u8, Arc<TestAuthorityHead>), AuthorityStoreError> {
        let state = self
            .0
            .lock()
            .map_err(|_| chain_refused("test authority chain poisoned"))?;
        Ok((state.seed, Arc::clone(&state.head)))
    }

    fn activate(&self, seed: u8, next: Arc<TestAuthorityHead>) -> Result<(), AuthorityStoreError> {
        let mut state = self
            .0
            .lock()
            .map_err(|_| chain_refused("test authority chain poisoned"))?;
        state.head.counts.retired.store(true, SeqCst);
        *state = ChainState { seed, head: next };
        Ok(())
    }
}

impl AuthorityHeadSource for ChainHead {
    fn observe_head(&self) -> Result<AuthorityHeadLease, AuthorityStoreError> {
        self.current()?.1.observe_head()
    }
}

impl AuthoritySignerSource for ChainHead {
    fn acquire(&self, head: &AuthorityHeadLease) -> Result<RoleSigner, AuthorityStoreError> {
        self.current()?.1.acquire(head)
    }
}

/// An enrolled Capability custodian over several pinned seeds. The first seed
/// is the active head; each successor lease names a pinned seed for the next
/// generation under the same election. A store mutation consumes the lease,
/// then the chain activates the successor, as an external host would.
#[derive(Clone)]
pub(crate) struct TestAuthorityChain {
    enrollment: Arc<AuthorityEnrollment>,
    head: Arc<ChainHead>,
    seeds: Vec<u8>,
}

impl TestAuthorityChain {
    /// `election` binds the generation-1 head to `(leader_url, term)`.
    pub(crate) fn new(
        anchor_id: &str,
        seeds: &[u8],
        at: u64,
        election: Option<(&str, u64)>,
    ) -> Result<Self, AuthorityStoreError> {
        let enrollment = seeded_enrollment(anchor_id, seeds, at)?;
        let first = seeds[0];
        let election = match election {
            Some((leader, term)) => Some((
                leader,
                NonZeroU64::new(term).ok_or_else(|| chain_refused("election term is zero"))?,
            )),
            None => None,
        };
        let publication = chain_publication(&enrollment, first, NonZeroU64::MIN, election)?;
        let head = Arc::new(ChainHead(std::sync::Mutex::new(ChainState {
            seed: first,
            head: chain_head(publication, first),
        })));
        let enrollment = Arc::new(enrollment.with_local_head(head.clone()));
        Ok(Self {
            enrollment,
            head,
            seeds: seeds.to_vec(),
        })
    }

    /// The enrolled seed after the active one, for an ordinary rotation.
    pub(crate) fn next_seed(&self) -> Result<u8, AuthorityStoreError> {
        let current = self.current_seed()?;
        self.seeds
            .iter()
            .position(|seed| *seed == current)
            .and_then(|index| self.seeds.get(index + 1))
            .copied()
            .ok_or_else(|| chain_refused("no enrolled successor seed"))
    }

    /// The issuing enrollment, with this chain as its local head.
    pub(crate) fn enrollment(&self) -> Arc<AuthorityEnrollment> {
        Arc::clone(&self.enrollment)
    }

    /// The same pins and anchor without a local head.
    pub(crate) fn observer(&self) -> Arc<AuthorityEnrollment> {
        Arc::new(self.enrollment.observer())
    }

    pub(crate) fn signers(&self) -> Arc<dyn AuthoritySignerSource> {
        self.head.clone()
    }

    /// The seed of the active head.
    pub(crate) fn current_seed(&self) -> Result<u8, AuthorityStoreError> {
        Ok(self.head.current()?.0)
    }

    /// A signing lease for `seed` at the next generation, under the active
    /// head's election. Pass the active seed for a retirement or revocation.
    pub(crate) fn successor(
        &self,
        seed: u8,
    ) -> Result<(Arc<TestAuthorityHead>, AuthoritySigningLease), AuthorityStoreError> {
        let (_, current) = self.head.current()?;
        let generation = current
            .publication
            .generation()
            .checked_add(1)
            .ok_or_else(|| chain_refused("test authority generation exhausted"))?;
        let publication = chain_publication(
            &self.enrollment,
            seed,
            generation,
            current.publication.election(),
        )?;
        let next = chain_head(publication, seed);
        let lease = AuthoritySigningLease::acquire(next.observe_head()?, next.as_ref())?;
        Ok((next, lease))
    }

    /// Make `next` the active head for `seed` after a committed mutation.
    pub(crate) fn activate(
        &self,
        seed: u8,
        next: Arc<TestAuthorityHead>,
    ) -> Result<(), AuthorityStoreError> {
        self.head.activate(seed, next)
    }

    /// Provision an empty catalog at `path` as this chain's issuer.
    pub(crate) fn provision_issuer(
        &self,
        path: &std::path::Path,
        clock: Arc<dyn chio_security_types::clock::Clock>,
        policy: chio_kernel::authority::replication::AuthorityEnvelopeClockPolicy,
    ) -> Result<SqliteCapabilityAuthority, AuthorityStoreError> {
        SqliteCapabilityAuthority::provision(
            path,
            clock,
            policy,
            self.enrollment(),
            Some(self.signers()),
        )
    }

    /// Provision an empty observer catalog at `path` under the same pins.
    pub(crate) fn provision_observer(
        &self,
        path: &std::path::Path,
        clock: Arc<dyn chio_security_types::clock::Clock>,
        policy: chio_kernel::authority::replication::AuthorityEnvelopeClockPolicy,
    ) -> Result<SqliteCapabilityAuthority, AuthorityStoreError> {
        SqliteCapabilityAuthority::provision(path, clock, policy, self.observer(), None)
    }

    /// Reopen an existing observer catalog at `path`.
    pub(crate) fn open_observer(
        &self,
        path: &std::path::Path,
        clock: Arc<dyn chio_security_types::clock::Clock>,
        policy: chio_kernel::authority::replication::AuthorityEnvelopeClockPolicy,
    ) -> Result<SqliteCapabilityAuthority, AuthorityStoreError> {
        SqliteCapabilityAuthority::open_with_clock_and_replication_policy(
            path,
            clock,
            policy,
            self.observer(),
        )
    }

    /// Rotate `authority` to `seed`, with the default grace or until
    /// `verify_until`, then activate the successor head.
    pub(crate) fn rotate(
        &self,
        authority: &SqliteCapabilityAuthority,
        seed: u8,
        verify_until: Option<u64>,
    ) -> Result<AuthorityStatus, AuthorityStoreError> {
        let (next, lease) = self.successor(seed)?;
        let status = match verify_until {
            Some(verify_until) => {
                authority.rotate_with_verification_deadline(verify_until, lease)?
            }
            None => authority.rotate(lease)?,
        };
        self.activate(seed, next)?;
        Ok(status)
    }

    /// Retire `issuer` under a fresh lease for the unchanged active key.
    pub(crate) fn retire(
        &self,
        authority: &SqliteCapabilityAuthority,
        issuer: &KeyId,
    ) -> Result<AuthorityStatus, AuthorityStoreError> {
        let seed = self.current_seed()?;
        let (next, lease) = self.successor(seed)?;
        let status = authority.retire_issuer(issuer, lease)?;
        self.activate(seed, next)?;
        Ok(status)
    }

    /// Revoke `issuer` under a fresh lease for the unchanged active key.
    pub(crate) fn revoke(
        &self,
        authority: &SqliteCapabilityAuthority,
        issuer: &KeyId,
    ) -> Result<AuthorityStatus, AuthorityStoreError> {
        let seed = self.current_seed()?;
        let (next, lease) = self.successor(seed)?;
        let status = authority.revoke_issuer(issuer, lease)?;
        self.activate(seed, next)?;
        Ok(status)
    }
}

/// The test kernel behind a chain's issuance source, and the published slots
/// the source reads. The source holds only a weak kernel view: keep this alive.
pub(crate) struct TestKernelInstallation {
    pub(crate) kernel: Arc<chio_kernel::ChioKernel>,
    slots: KernelSlots,
}

type KernelSlots = Arc<std::sync::Mutex<Arc<chio_kernel::KernelAuthorities>>>;

/// Reload `kernel` with `seed` as its Capability slot and publish the same
/// slots to the issuance source.
fn publish_capability(
    kernel: &chio_kernel::ChioKernel,
    slots: &KernelSlots,
    seed: u8,
) -> Result<(), Box<dyn std::error::Error>> {
    let inputs = crate::kernel_builder::tests::inputs_with_capability(
        crate::test_keys::keypair(41),
        crate::test_keys::keypair(seed),
    )?;
    let original = kernel.authority_snapshot();
    kernel.reload_authorities(
        &original,
        Arc::clone(&inputs.authorities),
        &inputs.verify_only_keys,
        &inputs.capability_issuers,
        &inputs.capability_trust_roots,
    )?;
    *slots.lock().map_err(|_| "kernel slot holder poisoned")? = inputs.authorities;
    Ok(())
}

/// The host rotation operator for a chain: it prepares the next enrolled
/// seed and, after the commit, activates it in the chain and the kernel.
struct ChainRotation {
    chain: TestAuthorityChain,
    kernel: std::sync::Weak<chio_kernel::ChioKernel>,
    slots: KernelSlots,
}

impl crate::issuance::SqliteAuthorityRotation for ChainRotation {
    fn prepare(
        &self,
        _current: &AuthorityHeadLease,
    ) -> Result<crate::issuance::PreparedSqliteRotation, chio_kernel::KernelError> {
        let untrusted = |_| chio_kernel::KernelError::UntrustedIssuer;
        let seed = self.chain.next_seed().map_err(untrusted)?;
        let (next, lease) = self.chain.successor(seed).map_err(untrusted)?;
        let chain = self.chain.clone();
        let kernel = self.kernel.clone();
        let slots = Arc::clone(&self.slots);
        Ok(crate::issuance::PreparedSqliteRotation::new(
            lease,
            move |_committed: &AuthorityStatus| {
                chain
                    .activate(seed, next)
                    .map_err(|_| chio_kernel::KernelError::UntrustedIssuer)?;
                let kernel = kernel
                    .upgrade()
                    .ok_or(chio_kernel::KernelError::UntrustedIssuer)?;
                publish_capability(&kernel, &slots, seed)
                    .map_err(|_| chio_kernel::KernelError::UntrustedIssuer)
            },
        ))
    }
}

impl TestKernelInstallation {
    /// Publish `seed` as the kernel's Capability slot, after the chain
    /// activated the same key.
    pub(crate) fn activate_capability(&self, seed: u8) -> Result<(), Box<dyn std::error::Error>> {
        publish_capability(&self.kernel, &self.slots, seed)
    }

    /// Rotate the catalog to `seed` and publish the same key to the kernel.
    pub(crate) fn rotate(
        &self,
        chain: &TestAuthorityChain,
        authority: &SqliteCapabilityAuthority,
        seed: u8,
        verify_until: Option<u64>,
    ) -> Result<AuthorityStatus, Box<dyn std::error::Error>> {
        let status = chain.rotate(authority, seed, verify_until)?;
        self.activate_capability(seed)?;
        Ok(status)
    }
}

/// Provision `chain` as the issuing SQLite authority at `path` over a test
/// kernel on `clock`, and install the path, host and issuance source in
/// `config`. Set the service clock to `config.authority_clock()` afterwards.
pub(crate) fn install_chain_authority(
    config: &mut crate::trust_control::TrustServiceConfig,
    path: &std::path::Path,
    chain: &TestAuthorityChain,
    clock: Arc<dyn chio_security_types::clock::Clock>,
) -> Result<TestKernelInstallation, Box<dyn std::error::Error>> {
    use crate::issuance::{CapabilityIssuanceSource, SqliteAuthorityHost};
    let inputs = crate::kernel_builder::tests::inputs_with_capability(
        crate::test_keys::keypair(41),
        crate::test_keys::keypair(chain.current_seed()?),
    )?;
    let slots: KernelSlots = Arc::new(std::sync::Mutex::new(Arc::clone(&inputs.authorities)));
    let kernel = Arc::new(crate::build_kernel_with_clock(
        crate::kernel_builder::tests::policy_fixture(),
        inputs,
        clock,
    )?);
    let rotation: Arc<dyn crate::issuance::SqliteAuthorityRotation> = Arc::new(ChainRotation {
        chain: chain.clone(),
        kernel: Arc::downgrade(&kernel),
        slots: Arc::clone(&slots),
    });
    config.authority_db_path = Some(path.to_path_buf());
    let policy = config.authority_replication_clock_policy()?;
    let enrollment = chain.enrollment();
    let signers = chain.signers();
    let host_path = path.to_path_buf();
    let published = Arc::clone(&slots);
    let issuance = Arc::new(CapabilityIssuanceSource::new_sqlite(
        &kernel,
        |clock| SqliteAuthorityHost::issuer(host_path, clock, policy, enrollment, signers),
        move || {
            published
                .lock()
                .map(|slots| Arc::clone(&*slots))
                .map_err(|_| chio_kernel::KernelError::UntrustedIssuer)
        },
        Some(rotation),
    )?);
    let host = issuance
        .sqlite_host()
        .ok_or("issuance source has no SQLite host")?;
    chain.provision_issuer(host.path(), host.clock(), host.policy())?;
    config.sqlite_authority = Some(Arc::clone(host));
    config.capability_issuance = Some(issuance);
    Ok(TestKernelInstallation { kernel, slots })
}
