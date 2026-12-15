//! One test head and signer source for an enrolled Capability publication.
//! It owns no policy: tests read its counters and flip its retirement flag.
//! A head with a backend signs as that key after checking the held lease;
//! a head without one refuses every signer request. With `exclusive`, a
//! second observation while a guard is live is refused as reentrant.

use std::num::NonZeroU64;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::Arc;

use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, Keypair, PublicKey, RoleSigner};
use chio_kernel::authority::{
    lifecycle::AuthorityKeyLifecycle, replication::AuthorityReplicationAnchor,
};
use chio_kernel::{AuthoritySnapshot, AuthorityStoreError, AuthorityTrustedKeySnapshot};
use chio_store_sqlite::authority::{
    AuthorityEnrollment, AuthorityHeadLease, AuthorityHeadSource, AuthorityPublication,
    AuthorityRotationGuard, AuthoritySignerSource,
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
        let signer: Arc<dyn chio_core::crypto::Signer> = Arc::clone(backend);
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
