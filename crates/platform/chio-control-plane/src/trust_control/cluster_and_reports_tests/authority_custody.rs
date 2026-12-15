//! Enrolled SQLite authority custody for clustered trust-service tests. One
//! operator enrollment (a `TestAuthorityChain`) serves the elected custodian
//! and every observer. No catalog manufactures a key or an anchor.
use super::*;
use crate::issuance::test_authority_head::{
    install_chain_authority, TestAuthorityChain, TestKernelInstallation,
};
use crate::issuance::SqliteAuthorityHost;
use chio_core::crypto::KeyId;
use chio_kernel::authority::replication::AuthorityEnvelopeClockPolicy;
use chio_kernel::AuthorityStatus;
use chio_security_types::clock::{
    Clock, ClockError, ClockReading, MonotonicInstant, UnixMillis,
};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

/// The generation-1 Capability head of the cluster authority chain.
pub(super) const CUSTODY_SEED: u8 = 0xb1;
/// The first enrolled successor.
pub(super) const SUCCESSOR_SEED: u8 = 0xb2;
/// A second enrolled successor.
pub(super) const LATER_SUCCESSOR_SEED: u8 = 0xb3;
/// A Capability key that no enrollment pins.
pub(super) const UNPINNED_SEED: u8 = 0xbf;
/// Every seed the cluster chain enrolls, head first.
pub(super) const CHAIN_SEEDS: [u8; 3] = [CUSTODY_SEED, SUCCESSOR_SEED, LATER_SUCCESSOR_SEED];
/// The subject of capabilities the tests issue.
pub(super) const ISSUED_SUBJECT_SEED: u8 = 0xc1;
/// The first term a fresh cluster runtime elects.
pub(super) const FIRST_TERM: u64 = 1;

struct SettableClock(AtomicU64);

impl Clock for SettableClock {
    fn read(&self) -> Result<ClockReading, ClockError> {
        Ok(ClockReading::new(
            UnixMillis::from_secs(self.0.load(Ordering::SeqCst))?,
            MonotonicInstant::from_nanos(0),
        ))
    }
}

/// One node's wall clock. Every clone shares the same time and the same
/// clock port, so the service and its authority host stay pointer-equal.
#[derive(Clone)]
pub(super) struct NodeClock {
    seconds: Arc<SettableClock>,
    port: Arc<dyn Clock>,
}

impl NodeClock {
    pub(super) fn at(unix_seconds: u64) -> Self {
        let seconds = Arc::new(SettableClock(AtomicU64::new(unix_seconds)));
        let port: Arc<dyn Clock> = seconds.clone();
        Self { seconds, port }
    }

    pub(super) fn set(&self, unix_seconds: u64) {
        self.seconds.0.store(unix_seconds, Ordering::SeqCst);
    }

    pub(super) fn port(&self) -> Arc<dyn Clock> {
        Arc::clone(&self.port)
    }
}

/// The operator's enrollment for one replication stream.
pub(super) struct ClusterAuthority {
    pub(super) chain: TestAuthorityChain,
    election: Option<(String, u64)>,
}

impl ClusterAuthority {
    /// Enroll [`CHAIN_SEEDS`] under `stream`, activated at `at`. A custodian
    /// URL binds the head to that leader for [`FIRST_TERM`].
    pub(super) fn new(stream: &str, at: u64, custodian_url: Option<&str>) -> Self {
        let election = custodian_url.map(|url| (url.to_owned(), FIRST_TERM));
        let chain = TestAuthorityChain::new(
            stream,
            &CHAIN_SEEDS,
            at,
            election
                .as_ref()
                .map(|(url, term)| (url.as_str(), *term)),
        )
        .test_unwrap();
        Self { chain, election }
    }

    /// Provision `path` as the elected custodian's catalog and install the
    /// issuing host, issuance source and service clock on `state`.
    pub(super) fn install_custodian(
        &self,
        state: &mut TrustServiceState,
        path: &Path,
        clock: &NodeClock,
    ) -> TestKernelInstallation {
        self.install_custodian_port(state, path, clock.port())
    }

    /// As [`Self::install_custodian`], over any clock port.
    pub(super) fn install_custodian_port(
        &self,
        state: &mut TrustServiceState,
        path: &Path,
        port: Arc<dyn Clock>,
    ) -> TestKernelInstallation {
        let installed =
            install_chain_authority(&mut state.config, path, &self.chain, port).test_unwrap();
        state.finding_challenge_clock = state.config.authority_clock();
        if let Some((leader, term)) = &self.election {
            assert!(authority_store(state)
                .seed_cluster_fence(Some(leader.as_str()), *term)
                .test_unwrap());
        }
        state.config.validate_sqlite_authority().test_unwrap();
        installed
    }

    /// Install an observer host for `path` on `state`. With `provision`, an
    /// empty catalog is first created from the enrolled anchor.
    pub(super) fn install_observer(
        &self,
        state: &mut TrustServiceState,
        path: &Path,
        clock: &NodeClock,
        provision: bool,
    ) {
        self.install_observer_port(state, path, clock.port(), provision);
    }

    /// As [`Self::install_observer`], over any clock port. Use it again to
    /// replace the service clock or the replication skew of an observer.
    pub(super) fn install_observer_port(
        &self,
        state: &mut TrustServiceState,
        path: &Path,
        port: Arc<dyn Clock>,
        provision: bool,
    ) {
        self.configure_observer(&mut state.config, path, Arc::clone(&port), provision);
        state.finding_challenge_clock = port;
    }

    /// Install an observer host for `path` in `config` alone.
    pub(super) fn configure_observer(
        &self,
        config: &mut TrustServiceConfig,
        path: &Path,
        port: Arc<dyn Clock>,
        provision: bool,
    ) {
        let policy = config.authority_replication_clock_policy().test_unwrap();
        if provision {
            drop(
                self.chain
                    .provision_observer(path, Arc::clone(&port), policy)
                    .test_unwrap(),
            );
        }
        let host =
            SqliteAuthorityHost::observer(path.to_path_buf(), port, policy, self.chain.observer())
                .test_unwrap();
        config.authority_db_path = Some(path.to_path_buf());
        config.sqlite_authority = Some(host);
        config.validate_sqlite_authority().test_unwrap();
    }

    /// Reinstall the observer host on `state` with a new replication skew,
    /// keeping its clock and catalog.
    pub(super) fn set_future_skew(&self, state: &mut TrustServiceState, seconds: u64) {
        state.config.authority_replication_max_future_skew_seconds = seconds;
        let path = state.config.authority_db_path.clone().test_unwrap();
        let port = Arc::clone(&state.finding_challenge_clock);
        self.install_observer_port(state, &path, port, false);
    }

    /// Open an observer catalog at `path` on its own clock.
    pub(super) fn observer_store(
        &self,
        path: &Path,
        clock: Arc<dyn Clock>,
    ) -> SqliteCapabilityAuthority {
        self.chain
            .open_observer(path, clock, AuthorityEnvelopeClockPolicy::default())
            .test_unwrap()
    }

    /// Provision an observer catalog at `path` outside any service.
    pub(super) fn provision_observer(
        &self,
        path: &Path,
        clock: &NodeClock,
    ) -> SqliteCapabilityAuthority {
        self.chain
            .provision_observer(path, clock.port(), AuthorityEnvelopeClockPolicy::default())
            .test_unwrap()
    }

    /// Rotate the custodian's catalog to `seed` and publish the same key to
    /// its kernel slots.
    pub(super) fn rotate(
        &self,
        custodian: &TrustServiceState,
        kernel: &TestKernelInstallation,
        seed: u8,
        verify_until: Option<u64>,
    ) -> AuthorityStatus {
        let status = kernel
            .rotate(&self.chain, &authority_store(custodian), seed, verify_until)
            .test_unwrap();
        reseed_fence(custodian);
        status
    }

    /// Retire `issuer` on the custodian's catalog.
    pub(super) fn retire(&self, custodian: &TrustServiceState, issuer: &KeyId) -> AuthorityStatus {
        let status = self
            .chain
            .retire(&authority_store(custodian), issuer)
            .test_unwrap();
        reseed_fence(custodian);
        status
    }

    /// Revoke `issuer` on the custodian's catalog.
    pub(super) fn revoke(&self, custodian: &TrustServiceState, issuer: &KeyId) -> AuthorityStatus {
        let status = self
            .chain
            .revoke(&authority_store(custodian), issuer)
            .test_unwrap();
        reseed_fence(custodian);
        status
    }
}

/// Bind the persisted election fence to the new head after a lifecycle
/// change, for the same leader and term. A single node has no election.
fn reseed_fence(custodian: &TrustServiceState) {
    let authority = authority_store(custodian);
    let fence = authority.cluster_fence().test_unwrap();
    if let Some(leader) = fence.leader_url.as_deref() {
        authority
            .seed_cluster_fence(Some(leader), fence.election_term)
            .test_unwrap();
    }
}

/// Open the configured catalog in the service's own mode.
pub(super) fn authority_store(state: &TrustServiceState) -> SqliteCapabilityAuthority {
    state
        .config
        .sqlite_authority
        .as_ref()
        .test_unwrap()
        .open_existing()
        .test_unwrap()
}

/// The custodian's current signed envelope, or an observer's retained relay.
pub(super) fn signed_envelope(state: &TrustServiceState) -> AuthoritySnapshotView {
    authority_store(state).signed_snapshot().test_unwrap()
}
