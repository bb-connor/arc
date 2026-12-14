//! External enrollment for an authority database. The database stores only
//! key references. It supplies neither verification policy nor signing custody.

use super::{
    Arc, AuthoritySnapshot, AuthorityStoreError, DisjointRoleKeys, KeyId, PublicKey, RoleSigner,
};
use chio_core::crypto::{AuthorityRole, RoleKeyResolver, Signer};
use chio_kernel::authority::replication::{validate_enrolled_state, AuthorityReplicationAnchor};
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicU64, Ordering};

fn refused(reason: &'static str) -> AuthorityStoreError {
    AuthorityStoreError::Fence(reason.into())
}

struct PinnedAuthority {
    keys: DisjointRoleKeys,
    anchor: AuthorityReplicationAnchor,
}

/// A read-only, operator-provisioned policy. The optional head source supplies
/// evidence of current local custody, never a signer. Remote readers omit it.
pub struct AuthorityEnrollment {
    pinned: Arc<PinnedAuthority>,
    local: Option<LocalHead>,
}

// A bound operation retains only the acquisition. There is no provider to
// re-enter while reading SQLite, even if the guard later fails.
enum LocalHead {
    Source(Arc<dyn AuthorityHeadSource>),
    Held(Arc<HeldHead>),
}

impl AuthorityEnrollment {
    /// The caller authenticates both inputs out of band before provisioning.
    /// Neither may come from the database, an envelope or a status response.
    ///
    /// # Errors
    /// Refuse an invalid stream, unpinned history or untrusted recovery root.
    pub fn new(
        anchor: AuthorityReplicationAnchor,
        keys: DisjointRoleKeys,
    ) -> Result<Self, AuthorityStoreError> {
        let enrolled = Self {
            pinned: Arc::new(PinnedAuthority { keys, anchor }),
            local: None,
        };
        enrolled.require_anchor(enrolled.anchor())?;
        Ok(enrolled)
    }

    /// Bind only a host able to hold a specific installation through commit.
    /// Use the same pinned policy to prepare active and successor publications.
    #[must_use]
    pub fn with_local_head(mut self, source: Arc<dyn AuthorityHeadSource>) -> Self {
        self.local = Some(LocalHead::Source(source));
        self
    }

    /// Report the configured mode without checking the availability of custody.
    #[must_use]
    pub fn has_local_head(&self) -> bool {
        self.local.is_some()
    }

    /// Identify operation-scoped enrollment without consulting the host.
    /// A long-lived authority host must retain its original unbound source.
    #[must_use]
    pub fn is_bound(&self) -> bool {
        matches!(self.local, Some(LocalHead::Held(_)))
    }

    /// Acquire before taking database locks. Nested operations share the
    /// original publication and its rotation guard through the last lease.
    ///
    /// # Errors
    /// Refuse an observer or a stale, unavailable or foreign installation.
    pub fn bind_current_head(&self) -> Result<Arc<AuthorityEnrollment>, AuthorityStoreError> {
        let head = self
            .observe_head()?
            .ok_or_else(|| refused("authority observer has no local head"))?;
        Ok(Arc::new(Self {
            pinned: Arc::clone(&self.pinned),
            local: Some(LocalHead::Held(head.held)),
        }))
    }

    /// # Errors
    /// Require this operation's exact acquisition, including its guard. Even
    /// another acquisition of the same publication belongs to a different scope.
    pub fn require_held_head(&self, head: &AuthorityHeadLease) -> Result<(), AuthorityStoreError> {
        let Some(LocalHead::Held(held)) = &self.local else {
            return Err(refused("authority enrollment has no held head"));
        };
        if !Arc::ptr_eq(held, &head.held) {
            return Err(refused("authority lease differs from the held acquisition"));
        }
        head.require_enrolled(self)
    }

    /// Preserve just the authenticated anchor and verification roots.
    #[must_use]
    pub fn observer(&self) -> Self {
        Self {
            pinned: Arc::clone(&self.pinned),
            local: None,
        }
    }

    #[must_use]
    pub fn anchor(&self) -> &AuthorityReplicationAnchor {
        &self.pinned.anchor
    }

    #[must_use]
    pub fn keys(&self) -> &DisjointRoleKeys {
        &self.pinned.keys
    }

    /// # Errors
    /// Refuse a different stream, snapshot, recovery role or pin.
    pub fn require_anchor(
        &self,
        stored: &AuthorityReplicationAnchor,
    ) -> Result<(), AuthorityStoreError> {
        if stored != self.anchor() {
            return Err(refused("authority anchor differs from operator enrollment"));
        }
        stored.validate()?;
        validate_enrolled_state(&stored.snapshot, self.keys())?;
        if let Some(id) = stored.recovery_key_id {
            self.resolve(AuthorityRole::AuthorityRecovery, &id)?;
        }
        Ok(())
    }

    fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Result<PublicKey, AuthorityStoreError> {
        self.keys()
            .resolve(role, id)
            .filter(|key| key.id() == *id)
            .ok_or_else(|| refused("authority key is not enrolled for the requested role"))
    }

    /// # Errors
    /// Only the operator's Capability policy can resolve an issuer.
    pub fn issuer(&self, id: &KeyId) -> Result<PublicKey, AuthorityStoreError> {
        self.resolve(AuthorityRole::Capability, id)
    }

    /// # Errors
    /// A configured provider that has lost its head fails closed. Observer
    /// mode is explicit and cannot be inferred from a provider error.
    pub fn observe_head(&self) -> Result<Option<AuthorityHeadLease>, AuthorityStoreError> {
        let head = match &self.local {
            None => return Ok(None),
            Some(LocalHead::Source(provider)) => provider
                .observe_head()
                .map_err(|_| refused("local authority head is unavailable"))?,
            Some(LocalHead::Held(held)) => AuthorityHeadLease {
                held: Arc::clone(held),
            },
        };
        head.require_enrolled(self)?;
        Ok(Some(head))
    }
}

/// Trusted host port. Authenticate the current hardware or service
/// installation independently of SQLite before returning a lease.
pub trait AuthorityHeadSource: Send + Sync {
    /// # Errors
    /// Refuse stale, unavailable or unverified local installations.
    fn observe_head(&self) -> Result<AuthorityHeadLease, AuthorityStoreError>;
}

/// The host must serialize activation, retirement, replacement and unpublish
/// against these leases. A poll without a retained rotation guard is unsafe.
pub trait AuthorityRotationGuard: Send + Sync {
    /// Check the exact protected installation without any database, signing
    /// backend or lock reentry. Rotation has to remain excluded until drop.
    ///
    /// # Errors
    /// Refuse a different publication, lost authorization or retired signer.
    fn require_current(
        &self,
        publication: &AuthorityPublication,
    ) -> Result<(), AuthorityStoreError>;
}

/// A trusted host creates one object per activation, including reinstallations
/// of identical key material. A process-local token distinguishes earlier
/// observations. No token is persisted or accepted as signing authority.
pub struct AuthorityPublication {
    pinned: Arc<PinnedAuthority>,
    issuer: PublicKey,
    generation: NonZeroU64,
    installation: u64,
    election: Option<(String, NonZeroU64)>,
}

impl AuthorityPublication {
    /// # Errors
    /// Refuse unknown issuers, invalid generation or exhausted installation IDs.
    pub fn new(
        enrolled: &AuthorityEnrollment,
        id: KeyId,
        generation: NonZeroU64,
    ) -> Result<Self, AuthorityStoreError> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        super::authority_generation(generation.get())?;
        let issuer = enrolled.issuer(&id)?;
        let installation = NEXT
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| v.checked_add(1))
            .map_err(|_| refused("authority publication counter exhausted"))?;
        Ok(Self {
            pinned: Arc::clone(&enrolled.pinned),
            issuer,
            generation,
            installation,
            election: None,
        })
    }

    #[must_use]
    pub fn publication_id(&self) -> u64 {
        self.installation
    }

    #[must_use]
    pub fn issuer(&self) -> &PublicKey {
        &self.issuer
    }

    #[must_use]
    pub fn generation(&self) -> NonZeroU64 {
        self.generation
    }

    /// Bind this activation to an independently authenticated cluster term.
    /// The host guard must retain the election together with the publication.
    ///
    /// # Errors
    /// Reject an empty leader, an ambiguous rebind or a term outside SQLite.
    pub fn elected(
        mut self,
        leader_url: String,
        term: NonZeroU64,
    ) -> Result<Self, AuthorityStoreError> {
        if leader_url.is_empty() || self.election.is_some() || i64::try_from(term.get()).is_err() {
            return Err(refused("authority election binding is invalid"));
        }
        self.election = Some((leader_url, term));
        Ok(self)
    }

    #[must_use]
    pub fn election(&self) -> Option<(&str, NonZeroU64)> {
        self.election
            .as_ref()
            .map(|(url, term)| (url.as_str(), *term))
    }

    /// # Errors
    /// Refuse a guard protecting a different activation.
    pub fn acquire(
        self: &Arc<Self>,
        guard: Box<dyn AuthorityRotationGuard>,
    ) -> Result<AuthorityHeadLease, AuthorityStoreError> {
        let head = AuthorityHeadLease {
            held: Arc::new(HeldHead {
                publication: Arc::clone(self),
                guard,
            }),
        };
        head.check_guard()?;
        Ok(head)
    }
}

#[must_use]
pub struct AuthorityHeadLease {
    held: Arc<HeldHead>,
}

struct HeldHead {
    publication: Arc<AuthorityPublication>,
    guard: Box<dyn AuthorityRotationGuard>,
}

impl AuthorityHeadLease {
    #[must_use]
    pub fn publication_id(&self) -> u64 {
        self.held.publication.publication_id()
    }

    #[must_use]
    pub fn issuer(&self) -> &PublicKey {
        self.held.publication.issuer()
    }

    #[must_use]
    pub fn generation(&self) -> NonZeroU64 {
        self.held.publication.generation()
    }

    #[must_use]
    pub fn election(&self) -> Option<(&str, NonZeroU64)> {
        self.held.publication.election()
    }

    fn check_guard(&self) -> Result<(), AuthorityStoreError> {
        self.held
            .guard
            .require_current(&self.held.publication)
            .map_err(|_| refused("local authority installation is stale"))
    }

    /// # Errors
    /// Equal keys do not make two different operator policies interchangeable.
    pub fn require_enrolled(
        &self,
        enrolled: &AuthorityEnrollment,
    ) -> Result<(), AuthorityStoreError> {
        if !Arc::ptr_eq(&self.held.publication.pinned, &enrolled.pinned)
            || enrolled.issuer(&self.issuer().id())?.as_bytes() != self.issuer().as_bytes()
        {
            return Err(refused("authority publication belongs to another policy"));
        }
        self.check_guard()
    }

    /// # Errors
    /// Compare the authenticated external origin against the database head.
    /// The caller also verifies the pinned history, local clock and lifecycle.
    pub fn require_current(&self, state: &AuthoritySnapshot) -> Result<(), AuthorityStoreError> {
        if state.generation != self.generation().get() || state.key_id != self.issuer().id() {
            return Err(refused(
                "authority signing head differs from verified state",
            ));
        }
        self.check_guard()
    }
}

/// Supply a fresh, generation-bound Capability backend for the exact held
/// publication. No signing handle survives across authority operations.
pub trait AuthoritySignerSource: Send + Sync {
    /// # Errors
    /// Refuse unavailable, mismatched, inactive or unprovisioned custody.
    fn acquire(&self, head: &AuthorityHeadLease) -> Result<RoleSigner, AuthorityStoreError>;
}

/// The signing handle drops before its rotation guard, including on failure.
#[must_use]
pub struct AuthoritySigningLease {
    signer: RoleSigner,
    head: AuthorityHeadLease,
}

impl AuthoritySigningLease {
    /// Select before acquiring a database lock. A successor uses a dedicated
    /// host lease for the new generation, separate from the current head.
    ///
    /// # Errors
    /// Refuse a wrong purpose, changed public identity or invalidated guard.
    pub fn acquire(
        head: AuthorityHeadLease,
        source: &dyn AuthoritySignerSource,
    ) -> Result<Self, AuthorityStoreError> {
        head.check_guard()?;
        let signer = source
            .acquire(&head)
            .map_err(|_| refused("authority signing backend unavailable"))?;
        let selected = Self { signer, head };
        selected.check_backend()?;
        Ok(selected)
    }

    pub(super) fn check_backend(&self) -> Result<(), AuthorityStoreError> {
        self.head.check_guard()?;
        if self.signer.role() != AuthorityRole::Capability {
            return Err(refused("authority signing backend has a different purpose"));
        }
        let key = self
            .signer
            .public_key()
            .map_err(|_| refused("authority signing identity unavailable"))?;
        if key.id() != self.key_id() || key.as_bytes() != self.head.issuer().as_bytes() {
            return Err(refused(
                "authority signing identity differs from enrollment",
            ));
        }
        self.head.check_guard()
    }

    pub(super) fn signer(&self) -> &RoleSigner {
        &self.signer
    }

    pub fn head(&self) -> &AuthorityHeadLease {
        &self.head
    }

    #[must_use]
    pub fn key_id(&self) -> KeyId {
        self.head.issuer().id()
    }

    #[must_use]
    pub fn generation(&self) -> NonZeroU64 {
        self.head.generation()
    }

    /// # Errors
    /// Refuse an invalidated installation or stale generation.
    pub fn require_current(&self, state: &AuthoritySnapshot) -> Result<(), AuthorityStoreError> {
        self.head.require_current(state)
    }
}

#[cfg(test)]
mod tests;
