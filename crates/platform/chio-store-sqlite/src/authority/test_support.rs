//! A deterministic external host for authority store tests. The test supplies
//! the enrollment before opening a store and confirms successful rotation
//! explicitly. Neither an observed head nor a returned status supplies a pin.

use super::enrollment::{
    AuthorityEnrollment, AuthorityHeadLease, AuthorityHeadSource, AuthorityPublication,
    AuthorityRotationGuard, AuthoritySignerSource, AuthoritySigningLease,
};
use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, KeyId, Keypair, PublicKey, RoleSigner};
use chio_kernel::authority::lifecycle::{
    apply_lifecycle_change, issuer_is_live, AuthorityKeyLifecycle, AuthorityLifecycleChange,
    DEFAULT_ISSUER_VERIFICATION_GRACE_SECONDS,
};
use chio_kernel::authority::replication::AuthorityReplicationAnchor;
use chio_kernel::{
    AuthoritySnapshot, AuthorityStatus, AuthorityStoreError, AuthorityTrustedKeySnapshot,
};
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex, MutexGuard};

fn refused(reason: &'static str) -> AuthorityStoreError {
    AuthorityStoreError::Fence(reason.into())
}

// Eight ordinary successors and a separate key for a competing branch.
const ALTERNATE: u8 = 9;

// Distinct even when seed = 255. Index zero is the original fixture key.
fn fixture_key(seed: u8, index: u8) -> Keypair {
    let mut bytes = [seed; 32];
    bytes[31] ^= index;
    Keypair::from_seed(&bytes)
}

struct Held(Arc<AuthorityPublication>);

impl AuthorityRotationGuard for Held {
    fn require_current(
        &self,
        publication: &AuthorityPublication,
    ) -> Result<(), AuthorityStoreError> {
        if !std::ptr::eq(self.0.as_ref(), publication) {
            return Err(refused("fixture lease belongs to another publication"));
        }
        Ok(())
    }
}

struct Installation {
    publication: Arc<AuthorityPublication>,
    backend: Arc<Keypair>,
    index: u8,
}

impl Installation {
    fn new(
        enrollment: &AuthorityEnrollment,
        id: KeyId,
        seed: u8,
        index: u8,
        generation: NonZeroU64,
        election: Option<(&str, NonZeroU64)>,
    ) -> Result<Self, AuthorityStoreError> {
        let mut publication = AuthorityPublication::new(enrollment, id, generation)?;
        if let Some((leader, term)) = election {
            publication = publication.elected(leader.to_owned(), term)?;
        }
        let backend = Arc::new(fixture_key(seed, index));
        if *publication.issuer() != backend.public_key() {
            return Err(refused("fixture backend does not match enrolled issuer"));
        }
        Ok(Self {
            publication: Arc::new(publication),
            backend,
            index,
        })
    }

    fn lease(&self) -> Result<AuthorityHeadLease, AuthorityStoreError> {
        self.publication
            .acquire(Box::new(Held(Arc::clone(&self.publication))))
    }

    // The publisher mutex excludes fresh acquisitions. A live observation or
    // even a separately retained signing backend prevents the swap. Checking
    // a held guard never takes the mutex, including inside a store transaction.
    fn require_idle(&mut self) -> Result<(), AuthorityStoreError> {
        if Arc::get_mut(&mut self.publication).is_none()
            || Arc::get_mut(&mut self.backend).is_none()
        {
            return Err(refused("fixture publication still has live leases"));
        }
        Ok(())
    }
}

impl AuthoritySignerSource for Installation {
    fn acquire(&self, head: &AuthorityHeadLease) -> Result<RoleSigner, AuthorityStoreError> {
        if head.publication_id() != self.publication.publication_id()
            || head.generation() != self.publication.generation()
            || head.election() != self.publication.election()
            || head.issuer() != self.publication.issuer()
        {
            return Err(refused("fixture signing head does not match installation"));
        }
        Ok(RoleSigner::new(
            AuthorityRole::Capability,
            self.backend.clone(),
        ))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Intent {
    Rotate,
    RotateUntil(u64),
    Alternate,
    Retire(KeyId),
    Revoke(KeyId),
}

impl Intent {
    fn change(self, at: u64) -> Result<AuthorityLifecycleChange, AuthorityStoreError> {
        match self {
            Self::Rotate | Self::Alternate => {
                let verify_until = at
                    .checked_add(DEFAULT_ISSUER_VERIFICATION_GRACE_SECONDS)
                    .ok_or_else(|| refused("fixture rotation deadline overflow"))?;
                Ok(AuthorityLifecycleChange::Rotate { verify_until })
            }
            Self::RotateUntil(verify_until) => {
                Ok(AuthorityLifecycleChange::Rotate { verify_until })
            }
            Self::Retire(key_id) => Ok(AuthorityLifecycleChange::Retire { key_id }),
            Self::Revoke(key_id) => Ok(AuthorityLifecycleChange::Revoke { key_id }),
        }
    }
}

struct Preparation {
    intent: Intent,
    installation: Installation,
}

struct State {
    active: Installation,
    prepared: Option<Preparation>,
    snapshot: AuthoritySnapshot,
}

struct Publisher(Mutex<State>);

impl Publisher {
    fn lock(&self) -> Result<MutexGuard<'_, State>, AuthorityStoreError> {
        self.0
            .lock()
            .map_err(|_| refused("fixture publisher poisoned"))
    }
}

impl AuthorityHeadSource for Publisher {
    fn observe_head(&self) -> Result<AuthorityHeadLease, AuthorityStoreError> {
        self.lock()?.active.lease()
    }
}

impl AuthoritySignerSource for Publisher {
    fn acquire(&self, head: &AuthorityHeadLease) -> Result<RoleSigner, AuthorityStoreError> {
        self.lock()?.active.acquire(head)
    }
}

pub struct TestAuthorityHost {
    seed: u8,
    pins: Vec<KeyId>,
    successor_election: Option<(String, NonZeroU64)>,
    enrollment: Arc<AuthorityEnrollment>,
    publisher: Arc<Publisher>,
}

impl TestAuthorityHost {
    pub fn new(seed: u8, activated_at: u64) -> Result<Self, AuthorityStoreError> {
        Self::with_elections(seed, activated_at, None, None)
    }

    /// Select both publications' elections before any store is provisioned.
    /// Different selections exercise the store's refusal path.
    pub fn with_elections(
        seed: u8,
        activated_at: u64,
        active_election: Option<(&str, NonZeroU64)>,
        successor_election: Option<(&str, NonZeroU64)>,
    ) -> Result<Self, AuthorityStoreError> {
        let issuers: Vec<_> = (0..=ALTERNATE)
            .map(|index| fixture_key(seed, index).public_key())
            .collect();
        let pins: Vec<_> = issuers.iter().map(PublicKey::id).collect();
        let active_key = *pins
            .first()
            .ok_or_else(|| refused("fixture has no issuer keys"))?;
        let keys = DisjointRoleKeys::from_pins(
            issuers
                .into_iter()
                .map(|key| (AuthorityRole::Capability, key)),
        )?;
        let snapshot = AuthoritySnapshot {
            key_id: active_key,
            generation: 1,
            rotated_at: activated_at,
            trusted_keys: vec![AuthorityTrustedKeySnapshot {
                key_id: active_key,
                generation: 1,
                activated_at,
                lifecycle: AuthorityKeyLifecycle::Active,
            }],
        };
        let anchor =
            AuthorityReplicationAnchor::new(format!("test-authority-{seed}"), snapshot.clone())?;
        let enrollment = AuthorityEnrollment::new(anchor, keys)?;
        let active = Installation::new(
            &enrollment,
            active_key,
            seed,
            0,
            NonZeroU64::MIN,
            active_election,
        )?;
        let publisher = Arc::new(Publisher(Mutex::new(State {
            active,
            prepared: None,
            snapshot,
        })));
        Ok(Self {
            seed,
            pins,
            successor_election: successor_election.map(|(leader, term)| (leader.to_owned(), term)),
            enrollment: Arc::new(enrollment.with_local_head(publisher.clone())),
            publisher,
        })
    }

    pub fn enrollment(&self) -> Arc<AuthorityEnrollment> {
        Arc::clone(&self.enrollment)
    }

    pub fn observer(&self) -> Arc<AuthorityEnrollment> {
        Arc::new(self.enrollment.observer())
    }

    pub fn signers(&self) -> Arc<dyn AuthoritySignerSource> {
        self.publisher.clone()
    }

    /// Retrying a failed rotation leases the same preparation. Only one
    /// successor lease may be outstanding and the published head stays live.
    pub fn successor(&self) -> Result<AuthoritySigningLease, AuthorityStoreError> {
        self.prepare(Intent::Rotate)
    }

    /// Use on a second host enrolled with the same plan to exercise a fork.
    pub fn alternate_successor(&self) -> Result<AuthoritySigningLease, AuthorityStoreError> {
        self.prepare(Intent::Alternate)
    }

    /// A rotation whose previous issuer verifies only until `verify_until`.
    pub fn successor_with_deadline(
        &self,
        verify_until: u64,
    ) -> Result<AuthoritySigningLease, AuthorityStoreError> {
        self.prepare(Intent::RotateUntil(verify_until))
    }

    /// A lease for the unchanged active key that retires `issuer`.
    pub fn retirement_successor(
        &self,
        issuer: &KeyId,
    ) -> Result<AuthoritySigningLease, AuthorityStoreError> {
        self.prepare(Intent::Retire(*issuer))
    }

    pub fn revocation_successor(
        &self,
        issuer: &KeyId,
    ) -> Result<AuthoritySigningLease, AuthorityStoreError> {
        self.prepare(Intent::Revoke(*issuer))
    }

    fn prepare(&self, intent: Intent) -> Result<AuthoritySigningLease, AuthorityStoreError> {
        let mut state = self.publisher.lock()?;
        if state.prepared.is_none() {
            let generation = state
                .active
                .publication
                .generation()
                .checked_add(1)
                .ok_or_else(|| refused("fixture generation exhausted"))?;
            let index = match intent {
                Intent::Rotate | Intent::RotateUntil(_) => u8::try_from(state.snapshot.generation)
                    .ok()
                    .filter(|&index| index < ALTERNATE)
                    .ok_or_else(|| refused("no more fixture successors"))?,
                Intent::Alternate => ALTERNATE,
                Intent::Retire(_) | Intent::Revoke(_) => state.active.index,
            };
            let id = self
                .pins
                .get(usize::from(index))
                .ok_or_else(|| refused("no more fixture successors"))?;
            // Reject impossible changes before preparing custody. The actual
            // commit time is checked again against the original state below.
            let at = state.snapshot.rotated_at;
            apply_lifecycle_change(&state.snapshot, &intent.change(at)?, *id, at)?;
            let election = self
                .successor_election
                .as_ref()
                .map(|(leader, term)| (leader.as_str(), *term));
            let installation = Installation::new(
                &self.enrollment,
                *id,
                self.seed,
                index,
                generation,
                election,
            )?;
            state.prepared = Some(Preparation {
                intent,
                installation,
            });
        }
        let prepared = state
            .prepared
            .as_mut()
            .ok_or_else(|| refused("missing fixture preparation"))?;
        if prepared.intent != intent {
            return Err(refused("another fixture change is already prepared"));
        }
        let installation = &mut prepared.installation;
        installation.require_idle()?;
        AuthoritySigningLease::acquire(installation.lease()?, installation)
    }

    /// Call only after a successful prepared rotation, retirement or revocation. Commit
    /// time is the only input from outside the original host plan.
    pub fn activate_successor(
        &self,
        status: &AuthorityStatus,
    ) -> Result<(), AuthorityStoreError> {
        let mut state = self.publisher.lock()?;
        let State {
            active,
            prepared,
            snapshot,
        } = &mut *state;
        active.require_idle()?;
        let pending = prepared
            .as_mut()
            .ok_or_else(|| refused("no prepared fixture successor"))?;
        pending.installation.require_idle()?;
        if pending.installation.publication.election() != active.publication.election() {
            return Err(refused("fixture activation cannot change the election"));
        }
        let next = self.expected_status(snapshot, pending, status.rotated_at)?;
        if next.issuer_state != status.issuer_state
            || next.generation != status.generation
            || next.public_key != status.public_key
            || next.trusted_public_keys.len() != status.trusted_public_keys.len()
            || !next
                .trusted_public_keys
                .iter()
                .zip(&status.trusted_public_keys)
                .all(|(expected, actual)| expected == actual)
        {
            return Err(refused("status differs from the prepared fixture change"));
        }
        *active = prepared
            .take()
            .ok_or_else(|| refused("missing fixture preparation"))?
            .installation;
        *snapshot = next.issuer_state;
        Ok(())
    }

    fn expected_status(
        &self,
        previous: &AuthoritySnapshot,
        pending: &Preparation,
        at: u64,
    ) -> Result<AuthorityStatus, AuthorityStoreError> {
        let prepared = &pending.installation.publication;
        let next = apply_lifecycle_change(
            previous,
            &pending.intent.change(at)?,
            prepared.issuer().id(),
            at,
        )?;
        if next.generation != prepared.generation().get() {
            return Err(refused("fixture successor generation mismatch"));
        }
        let mut trusted_public_keys = Vec::new();
        for (index, key) in next.trusted_keys.iter().enumerate() {
            if issuer_is_live(&next, index, None, at)? {
                trusted_public_keys.push(self.enrollment.issuer(&key.key_id)?);
            }
        }
        Ok(AuthorityStatus {
            public_key: prepared.issuer().clone(),
            generation: next.generation,
            rotated_at: at,
            issuer_state: next,
            trusted_public_keys,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(host: &TestAuthorityHost) -> Result<AuthorityHeadLease, AuthorityStoreError> {
        host.enrollment()
            .observe_head()?
            .ok_or_else(|| refused("fixture head missing"))
    }

    // Exercise the host handoff independently of persistence. Build the exact
    // first rotation from the enrollment and lease, never from a host readback.
    fn rotated(
        host: &TestAuthorityHost,
        lease: &AuthoritySigningLease,
    ) -> Result<AuthorityStatus, AuthorityStoreError> {
        let enrollment = host.enrollment();
        let first = &enrollment.anchor().snapshot;
        let second = enrollment.issuer(&lease.key_id())?;
        let change = AuthorityLifecycleChange::Rotate {
            verify_until: 101 + DEFAULT_ISSUER_VERIFICATION_GRACE_SECONDS,
        };
        Ok(AuthorityStatus {
            issuer_state: apply_lifecycle_change(first, &change, second.id(), 101)?,
            public_key: second.clone(),
            generation: 2,
            rotated_at: 101,
            trusted_public_keys: vec![enrollment.issuer(&first.key_id)?, second],
        })
    }

    #[test]
    fn equal_policy_does_not_share_custody_or_allow_fork_substitution(
    ) -> Result<(), AuthorityStoreError> {
        let host = TestAuthorityHost::new(255, 100)?;
        let fork = TestAuthorityHost::new(255, 100)?;
        assert_eq!(host.enrollment().anchor(), fork.enrollment().anchor());
        assert!(host.observer().observe_head()?.is_none());
        let original = head(&host)?;
        assert_eq!(original.publication_id(), head(&host)?.publication_id());
        assert!(original.require_enrolled(&fork.enrollment()).is_err());
        assert!(fork.signers().acquire(&original).is_err());
        drop(original);
        let ordinary = host.successor()?;
        let alternative = fork.alternate_successor()?;
        assert_ne!(ordinary.key_id(), alternative.key_id());
        assert_eq!(ordinary.generation(), alternative.generation());
        assert!(host.signers().acquire(ordinary.head()).is_err());
        let left = rotated(&host, &ordinary)?;
        let right = rotated(&fork, &alternative)?;
        drop((ordinary, alternative));
        assert!(host.activate_successor(&right).is_err());
        assert!(fork.activate_successor(&left).is_err());
        host.activate_successor(&left)?;
        fork.activate_successor(&right)?;
        assert_ne!(head(&host)?.issuer(), head(&fork)?.issuer());
        Ok(())
    }

    #[test]
    fn retry_reuses_preparation_and_live_observers_and_backends_exclude_activation(
    ) -> Result<(), AuthorityStoreError> {
        let host = TestAuthorityHost::new(41, 100)?;
        let original = head(&host)?.publication_id();
        let pending = host.successor()?;
        let prepared_id = pending.head().publication_id();
        let status = rotated(&host, &pending)?;
        assert!(host.successor().is_err());
        assert!(host.activate_successor(&status).is_err());
        drop(pending);
        assert_eq!(head(&host)?.publication_id(), original);
        assert!(host.alternate_successor().is_err());
        let retry = host.successor()?;
        assert_eq!(retry.head().publication_id(), prepared_id);
        drop(retry);
        let observed = head(&host)?;
        assert!(host.activate_successor(&status).is_err());
        let retained = host.signers().acquire(&observed)?;
        drop(observed);
        assert!(host.activate_successor(&status).is_err());
        drop(retained);
        host.activate_successor(&status)?;
        assert_eq!(head(&host)?.publication_id(), prepared_id);
        assert!(host.activate_successor(&status).is_err());
        Ok(())
    }

    #[test]
    fn activation_requires_exact_history_and_revocation_keeps_only_the_active_key(
    ) -> Result<(), AuthorityStoreError> {
        let host = TestAuthorityHost::new(42, 100)?;
        let first_id = head(&host)?.issuer().id();
        assert!(host.revocation_successor(&first_id).is_err());
        let status = rotated(&host, &host.successor()?)?;
        let mut wrong = status.clone();
        wrong.issuer_state.trusted_keys[0].lifecycle = AuthorityKeyLifecycle::Revoked { at: 101 };
        assert!(host.activate_successor(&wrong).is_err());
        let mut wrong = status.clone();
        wrong.generation = 3;
        assert!(host.activate_successor(&wrong).is_err());
        let mut wrong = status.clone();
        wrong.trusted_public_keys.reverse();
        assert!(host.activate_successor(&wrong).is_err());
        assert_eq!(head(&host)?.issuer().id(), first_id);
        host.activate_successor(&status)?;
        let next = host.revocation_successor(&first_id)?;
        assert_eq!(next.generation().get(), 3);
        assert_eq!(next.key_id(), status.public_key.id());
        assert_ne!(next.head().publication_id(), head(&host)?.publication_id());
        let change = AuthorityLifecycleChange::Revoke { key_id: first_id };
        let revoked = AuthorityStatus {
            issuer_state: apply_lifecycle_change(
                &status.issuer_state,
                &change,
                next.key_id(),
                102,
            )?,
            public_key: status.public_key.clone(),
            generation: 3,
            rotated_at: 102,
            trusted_public_keys: vec![status.public_key],
        };
        drop(next);
        host.activate_successor(&revoked)?;
        head(&host)?.require_current(&revoked.issuer_state)?;
        assert!(host.revocation_successor(&first_id).is_err());
        Ok(())
    }
}
