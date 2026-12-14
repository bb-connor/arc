//! Operator-supplied SQLite authority inputs. Opening a catalog is separate
//! from constructing a host or binding an operation to its current head.

use chio_kernel::authority::replication::AuthorityEnvelopeClockPolicy;
use chio_kernel::AuthorityStoreError;
use chio_security_types::clock::Clock;
use chio_store_sqlite::authority::{
    AuthorityEnrollment, AuthorityHeadLease, AuthoritySignerSource, SqliteCapabilityAuthority,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;

mod budget;
pub use self::budget::{BudgetAnchorSource, SelectedBudgetAnchor};

/// An immutable host for an existing authority catalog. An issuer retains a
/// source of fresh authority signing leases for the store. Budget anchor
/// custody is configured separately before the host is shared.
pub struct SqliteAuthorityHost {
    origin: Arc<HostInputs>,
    enrollment: Arc<AuthorityEnrollment>,
}

// Share one allocation across all operations. Keep the unbound enrollment
// outside it so an operation cannot recover the original head provider.
struct HostInputs {
    path: PathBuf,
    clock: Arc<dyn Clock>,
    policy: AuthorityEnvelopeClockPolicy,
    signers: Option<Arc<dyn AuthoritySignerSource>>,
    budget_anchors: Option<Arc<dyn BudgetAnchorSource>>,
}

impl SqliteAuthorityHost {
    /// Select verification-only access using explicit operator enrollment.
    ///
    /// # Errors
    /// Refuse a blank path or enrollment with a local head.
    pub fn observer(
        path: PathBuf,
        clock: Arc<dyn Clock>,
        policy: AuthorityEnvelopeClockPolicy,
        enrollment: Arc<AuthorityEnrollment>,
    ) -> Result<Arc<Self>, AuthorityStoreError> {
        Self::new(path, clock, policy, enrollment, None)
    }

    /// Retain independently supplied head and signing sources without
    /// contacting either provider or accessing the catalog.
    ///
    /// # Errors
    /// Refuse a blank path, an observer or an operation's held enrollment.
    pub fn issuer(
        path: PathBuf,
        clock: Arc<dyn Clock>,
        policy: AuthorityEnvelopeClockPolicy,
        enrollment: Arc<AuthorityEnrollment>,
        signers: Arc<dyn AuthoritySignerSource>,
    ) -> Result<Arc<Self>, AuthorityStoreError> {
        Self::new(path, clock, policy, enrollment, Some(signers))
    }

    fn new(
        path: PathBuf,
        clock: Arc<dyn Clock>,
        policy: AuthorityEnvelopeClockPolicy,
        enrollment: Arc<AuthorityEnrollment>,
        signers: Option<Arc<dyn AuthoritySignerSource>>,
    ) -> Result<Arc<Self>, AuthorityStoreError> {
        if path.to_str().is_some_and(|text| text.trim().is_empty()) {
            return Err(AuthorityStoreError::Fence("authority path is blank".into()));
        }
        if enrollment.is_bound() || enrollment.has_local_head() != signers.is_some() {
            return Err(AuthorityStoreError::Fence(
                "authority host mode differs from its enrollment".into(),
            ));
        }
        Ok(Arc::new(Self {
            origin: Arc::new(HostInputs {
                path,
                clock,
                policy,
                signers,
                budget_anchors: None,
            }),
            enrollment,
        }))
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.origin.path
    }

    #[must_use]
    pub fn clock(&self) -> Arc<dyn Clock> {
        Arc::clone(&self.origin.clock)
    }

    #[must_use]
    pub fn policy(&self) -> AuthorityEnvelopeClockPolicy {
        self.origin.policy
    }

    /// This describes configured access, never the availability of custody.
    #[must_use]
    pub fn is_issuer(&self) -> bool {
        self.origin.signers.is_some()
    }

    /// Equal inputs on separately constructed hosts do not share identity.
    /// Operation leases still require their own exact acquisition check.
    #[must_use]
    pub fn same_host(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.origin, &other.origin)
    }

    #[must_use]
    pub fn enrollment(&self) -> Arc<AuthorityEnrollment> {
        Arc::clone(&self.enrollment)
    }

    /// Open an existing catalog in the configured mode only.
    ///
    /// # Errors
    /// Propagate storage, enrollment and custody errors without retrying in
    /// another mode or provisioning a replacement authority.
    pub fn open_existing(&self) -> Result<SqliteCapabilityAuthority, AuthorityStoreError> {
        match &self.origin.signers {
            Some(source) => SqliteCapabilityAuthority::open_issuer(
                self.path(),
                self.clock(),
                self.policy(),
                self.enrollment(),
                Arc::clone(source),
            ),
            None => SqliteCapabilityAuthority::open_with_clock_and_replication_policy(
                self.path(),
                self.clock(),
                self.policy(),
                self.enrollment(),
            ),
        }
    }

    pub(super) fn is_bound(&self) -> bool {
        self.enrollment.is_bound()
    }

    /// Acquire the provider once before any database work. The bound
    /// enrollment only observes the retained guard, including on failure.
    pub(super) fn bind_for_operation(
        &self,
    ) -> Result<(Arc<Self>, AuthorityHeadLease), AuthorityStoreError> {
        if !self.is_issuer() || self.is_bound() {
            return Err(AuthorityStoreError::Fence(
                "operation requires an unbound authority issuer".into(),
            ));
        }
        let enrollment = self.enrollment.bind_current_head()?;
        let head = enrollment
            .observe_head()?
            .ok_or_else(|| AuthorityStoreError::Fence("bound issuer has no local head".into()))?;
        enrollment.require_held_head(&head)?;
        let operation = Arc::new(Self {
            origin: Arc::clone(&self.origin),
            enrollment,
        });
        Ok((operation, head))
    }
}

#[cfg(test)]
mod tests;
