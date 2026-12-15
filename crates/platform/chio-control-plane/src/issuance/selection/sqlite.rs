//! One acquisition spans the entire request, including nested admission
//! reads. No provider lock is acquired from an existing publication guard.
use super::*;
use chio_kernel::AuthorityStatus;
use chio_store_sqlite::authority::{
    AuthorityHeadLease, AuthoritySigningLease, SqliteCapabilityAuthority,
};

type Activate = Box<dyn FnOnce(&AuthorityStatus) -> Result<(), KernelError> + Send>;

/// The external publisher prepares an independently authorized successor.
/// It may refuse any request. SQLite cannot provision or activate a key.
pub trait SqliteAuthorityRotation: Send + Sync {
    /// # Errors
    /// Refuse any stale or unauthorized request before exposing a successor.
    fn prepare(&self, current: &AuthorityHeadLease) -> Result<PreparedSqliteRotation, KernelError>;
}

/// Activation belongs to this one preparation. The host must authenticate
/// the committed history and activate both the external and kernel heads.
/// A failed or interrupted activation requires explicit reconciliation.
#[must_use]
pub struct PreparedSqliteRotation {
    successor: AuthoritySigningLease,
    activate: Activate,
}

impl PreparedSqliteRotation {
    pub fn new(
        successor: AuthoritySigningLease,
        activate: impl FnOnce(&AuthorityStatus) -> Result<(), KernelError> + Send + 'static,
    ) -> Self {
        Self {
            successor,
            activate: Box::new(activate),
        }
    }
}

pub(super) struct SqliteSource {
    pub(super) host: Arc<SqliteAuthorityHost>,
    slots: Box<dyn Fn() -> Result<Arc<KernelAuthorities>, KernelError> + Send + Sync>,
    rotation: Option<Arc<dyn SqliteAuthorityRotation>>,
}

struct Installation {
    bound: Arc<SqliteAuthorityHost>,
    slots: Arc<KernelAuthorities>,
    head: AuthorityHeadLease,
}

impl CapabilityRotationGuard for Installation {
    fn require_current(
        &self,
        slots: &KernelAuthorities,
        generation: NonZeroU64,
        issuer: &PublicKey,
    ) -> Result<(), KernelError> {
        if !std::ptr::eq(self.slots.as_ref(), slots)
            || self.head.generation() != generation
            || self.head.issuer().id() != issuer.id()
            || self.head.issuer().as_bytes() != issuer.as_bytes()
        {
            return Err(KernelError::UntrustedIssuer);
        }
        self.bound
            .enrollment()
            .require_held_head(&self.head)
            .map_err(|_| KernelError::UntrustedIssuer)
    }
}

impl Installation {
    fn check(
        &self,
        view: &CapabilityIssuerView,
        selection: &CapabilityIssuerLease,
    ) -> Result<(), KernelError> {
        view.require_current(selection)
            .map_err(|_| KernelError::UntrustedIssuer)?;
        self.require_current(&self.slots, self.head.generation(), selection.issuer())
    }
}

impl SqliteSource {
    fn bind(
        &self,
        view: &CapabilityIssuerView,
    ) -> Result<(Installation, CapabilityIssuerLease), KernelError> {
        let (bound, head) = self
            .host
            .bind_for_operation()
            .map_err(|_| KernelError::UntrustedIssuer)?;
        if !bound.is_bound() || !self.host.same_host(&bound) {
            return Err(KernelError::UntrustedIssuer);
        }
        let slots = (self.slots)()?;
        let snapshot = view
            .acquire(&slots)
            .map_err(|_| KernelError::UntrustedIssuer)?;
        let selected = Installation { bound, slots, head };
        selected.check(view, &snapshot)?;
        Ok((selected, snapshot))
    }

    fn acquire(&self, view: &CapabilityIssuerView) -> Result<IssuanceBatch, KernelError> {
        let (selected, snapshot) = self.bind(view)?;
        let authority = selected
            .bound
            .open_existing()
            .map_err(|_| KernelError::UntrustedIssuer)?;
        selected.check(view, &snapshot)?;
        Ok(IssuanceBatch {
            authority: Box::new(authority),
            issuer: snapshot.issuer().clone(),
            snapshot,
            slots: Arc::clone(&selected.slots),
            generation: selected.head.generation(),
            sqlite: Some(Arc::clone(&selected.bound)),
            rotation: Box::new(selected),
        })
    }
}

impl CapabilityIssuanceSource {
    /// Construct the host with this service's one fenced kernel clock. Repeated
    /// kernel clock requests may create distinct views of the same time floor.
    /// The slot selector reads the operator's already published kernel slots.
    /// It must not acquire the host rotation lock, open a store, or sign.
    ///
    /// # Errors
    /// A follower, operation-bound issuer or different clock is ineligible.
    pub fn new_sqlite(
        kernel: &ChioKernel,
        build: impl FnOnce(
            Arc<dyn Clock>,
        )
            -> Result<Arc<SqliteAuthorityHost>, chio_kernel::AuthorityStoreError>,
        slots: impl Fn() -> Result<Arc<KernelAuthorities>, KernelError> + Send + Sync + 'static,
        rotation: Option<Arc<dyn SqliteAuthorityRotation>>,
    ) -> Result<Self, KernelError> {
        let clock = kernel.authority_clock();
        let host = build(Arc::clone(&clock)).map_err(|_| KernelError::UntrustedIssuer)?;
        if !host.is_issuer() || host.is_bound() || !Arc::ptr_eq(&clock, &host.clock()) {
            return Err(KernelError::UntrustedIssuer);
        }
        let view = kernel.capability_issuer_view();
        let source = Arc::new(SqliteSource {
            host,
            slots: Box::new(slots),
            rotation,
        });
        Ok(Self {
            view: view.clone(),
            clock,
            sqlite: Some(Arc::clone(&source)),
            policy: None,
            acquire: Box::new(move || source.acquire(&view)),
        })
    }

    /// Install this same host in the service configuration alongside the source.
    #[must_use]
    pub fn sqlite_host(&self) -> Option<&Arc<SqliteAuthorityHost>> {
        self.sqlite.as_ref().map(|source| &source.host)
    }

    fn bind_elected_sqlite(
        &self,
        host: &SqliteAuthorityHost,
        leader: &str,
        term: u64,
    ) -> Result<(Installation, CapabilityIssuerLease), KernelError> {
        let source = self.sqlite.as_ref().ok_or(KernelError::UntrustedIssuer)?;
        let term = NonZeroU64::new(term).ok_or(KernelError::UntrustedIssuer)?;
        if leader.trim().is_empty()
            || !host.is_issuer()
            || host.is_bound()
            || !source.host.same_host(host)
            || !Arc::ptr_eq(&self.clock, &host.clock())
        {
            return Err(KernelError::UntrustedIssuer);
        }
        let (selected, snapshot) = source.bind(&self.view)?;
        if selected.head.election() != Some((leader, term)) {
            return Err(KernelError::UntrustedIssuer);
        }
        Ok((selected, snapshot))
    }

    /// Hold one elected publication and kernel view through the operation.
    /// Only the bound host may open the catalog or supply nested leases.
    ///
    /// # Errors
    /// Refuse a different owner, election or issuer. Withhold a successful
    /// result if custody or the kernel publication changed during the call.
    pub(crate) fn with_sqlite_issuer<T>(
        &self,
        host: &SqliteAuthorityHost,
        leader: &str,
        term: u64,
        operation: impl FnOnce(&SqliteCapabilityAuthority) -> Result<T, crate::CliError>,
    ) -> Result<T, crate::CliError> {
        let (selected, snapshot) = self.bind_elected_sqlite(host, leader, term)?;
        let authority = selected.bound.open_existing()?;
        let require_current = || {
            selected.check(&self.view, &snapshot)?;
            if authority.authority_key_id()? != snapshot.issuer().id() {
                return Err(KernelError::UntrustedIssuer);
            }
            selected.check(&self.view, &snapshot)
        };
        require_current()?;
        let result = operation(&authority)?;
        require_current()?;
        Ok(result)
    }

    /// Check custody and the authenticated clock floor before the listener
    /// starts. Startup cannot assume an election has already taken place.
    pub(crate) fn observe_sqlite_startup(&self) -> Result<(), KernelError> {
        let source = self.sqlite.as_ref().ok_or(KernelError::UntrustedIssuer)?;
        let (selected, snapshot) = source.bind(&self.view)?;
        let host = &selected.bound;
        // Opening as issuer requires the backend to match the same held head.
        drop(
            host.open_existing()
                .map_err(|_| KernelError::UntrustedIssuer)?,
        );
        selected.check(&self.view, &snapshot)?;
        SqliteCapabilityAuthority::observe_existing_startup(
            host.path(),
            host.clock(),
            host.policy(),
            Some((selected.head.generation(), snapshot.issuer().id())),
            host.enrollment(),
        )
        .map_err(|_| KernelError::UntrustedIssuer)?;
        selected.check(&self.view, &snapshot)
    }

    pub(crate) fn rotate_sqlite(&self) -> Result<AuthorityStatus, KernelError> {
        let source = self.sqlite.as_ref().ok_or(KernelError::UntrustedIssuer)?;
        let operator = source
            .rotation
            .as_ref()
            .ok_or(KernelError::UntrustedIssuer)?;
        let (committed, activate) = {
            let (current, snapshot) = source.bind(&self.view)?;
            let owner = current
                .bound
                .open_existing()
                .map_err(|_| KernelError::UntrustedIssuer)?;
            if owner.authority_key_id()? != snapshot.issuer().id() {
                return Err(KernelError::UntrustedIssuer);
            }
            current.check(&self.view, &snapshot)?;
            let PreparedSqliteRotation {
                successor,
                activate,
            } = operator.prepare(&current.head)?;
            current.check(&self.view, &snapshot)?;
            let committed = owner
                .rotate(successor)
                .map_err(|_| KernelError::UntrustedIssuer)?;
            current.check(&self.view, &snapshot)?;
            (committed, activate)
        };
        // Never try to activate a new head while retaining the old leases.
        activate(&committed)?;
        let (live, snapshot) = source.bind(&self.view)?;
        if live.head.generation().get() != committed.generation
            || snapshot.issuer().id() != committed.public_key.id()
            || snapshot.issuer().as_bytes() != committed.public_key.as_bytes()
        {
            return Err(KernelError::UntrustedIssuer);
        }
        let owner = live
            .bound
            .open_existing()
            .map_err(|_| KernelError::UntrustedIssuer)?;
        let observed = owner.status().map_err(|_| KernelError::UntrustedIssuer)?;
        if observed.issuer_state != committed.issuer_state
            || observed.public_key.as_bytes() != committed.public_key.as_bytes()
        {
            return Err(KernelError::UntrustedIssuer);
        }
        live.check(&self.view, &snapshot)?;
        Ok(observed)
    }
}

#[cfg(test)]
mod tests;
