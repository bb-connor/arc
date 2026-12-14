//! Owner startup observes time on existing state without acquiring a signer.

use std::num::NonZeroU64;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use chio_core::crypto::KeyId;
use chio_kernel::authority::lifecycle::issuer_is_live;
use chio_kernel::authority::replication::{validate_state, AuthorityEnvelopeClockPolicy};
use chio_kernel::{AuthoritySnapshot, AuthorityStoreError};
use chio_security_types::clock::{Clock, ClockError, UnixMillis};
use rusqlite::TransactionBehavior;

use super::custody::AuthorityCustody;
use super::read_only::HeadPublication;
use super::{
    lifecycle, read_only, replication, AuthorityEnrollment, AuthorityInspectionError,
    SqliteCapabilityAuthority,
};
use crate::store_clock::StoreClock;

impl SqliteCapabilityAuthority {
    /// Observe the service owner's clock on a provisioned authority database.
    /// Issuing owners supply their independently enrolled generation and key ID.
    /// An observer without a signing head records only its own clock observation.
    /// Success grants no authority to sign or to accept an issuer.
    ///
    /// # Errors
    /// Refuse missing state, invalid history, a stale local binding, clock
    /// regression or an unauthenticated future transition without advancing time.
    pub fn observe_existing_startup(
        path: &Path,
        clock: Arc<dyn Clock>,
        policy: AuthorityEnvelopeClockPolicy,
        expected_head: Option<(NonZeroU64, KeyId)>,
        enrollment: Arc<AuthorityEnrollment>,
    ) -> Result<(), AuthorityStoreError> {
        let custody = AuthorityCustody::inspect_existing(path)?
            .ok_or(AuthorityStoreError::MissingIdentity)?;
        let local = enrollment.observe_head()?;
        require_startup_mode(expected_head, local.is_some())?;
        let mut connection = custody.open_connection()?;
        connection.busy_timeout(Duration::from_secs(5))?;
        connection.pragma_update(None, "synchronous", "FULL")?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        read_only::validate_existing_schema(&transaction).map_err(|error| match error {
            AuthorityInspectionError::Uninitialized => AuthorityStoreError::MissingIdentity,
            AuthorityInspectionError::Store(error) => error,
        })?;
        let snapshot = replication::read_snapshot(&transaction)?;
        let head = startup_head(&snapshot, expected_head)?;
        let publication = HeadPublication::capture(local.as_ref(), &snapshot)?;
        let floor = lifecycle::persisted_time_floor(&transaction)?;
        let now = StoreClock::new(clock).unix_millis()?;
        // Authenticate the complete pinned history even when the head is not
        // in the future. This also checks the replication clock floor.
        let proof = replication::authenticated_read(
            &transaction,
            &snapshot,
            now,
            policy,
            &enrollment,
            local.as_ref(),
            false,
        )?;
        head.check_time(&snapshot, now, floor, || {
            if proof.envelope.is_none() {
                return Err(AuthorityStoreError::Fence(
                    "future authority head requires a live envelope".into(),
                ));
            }
            Ok(())
        })?;

        custody.validate(&transaction)?;
        publication.require_current(local.as_ref(), &snapshot)?;
        lifecycle::persist_observed_time(&transaction, now)?;
        if lifecycle::persisted_time_floor(&transaction)? != (now.get(), snapshot.rotated_at) {
            return Err(AuthorityStoreError::Fence(
                "authority startup clock observation did not persist".into(),
            ));
        }
        custody.validate(&transaction)?;
        publication.require_current(local.as_ref(), &snapshot)?;
        transaction.commit()?;
        publication.require_current(local.as_ref(), &snapshot)?;
        Ok(())
    }
}

fn require_startup_mode(
    expected: Option<(NonZeroU64, KeyId)>,
    has_lease: bool,
) -> Result<(), AuthorityStoreError> {
    if expected.is_some() != has_lease {
        return Err(AuthorityStoreError::Fence(
            "authority startup mode differs from enrollment".into(),
        ));
    }
    Ok(())
}

enum StartupHead {
    Observer,
    Issuer(usize),
}

fn startup_head(
    snapshot: &AuthoritySnapshot,
    expected: Option<(NonZeroU64, KeyId)>,
) -> Result<StartupHead, AuthorityStoreError> {
    let (head, history) = snapshot
        .trusted_keys
        .split_last()
        .filter(|(key, _)| key.key_id == snapshot.key_id)
        .ok_or(AuthorityStoreError::MissingIssuerHistory)?;
    validate_state(snapshot)?;
    let Some((generation, id)) = expected else {
        return Ok(StartupHead::Observer);
    };
    if generation.get() != snapshot.generation || id != head.key_id {
        return Err(AuthorityStoreError::Fence(
            "authority head differs from the enrolled issuer".into(),
        ));
    }
    Ok(StartupHead::Issuer(history.len()))
}

impl StartupHead {
    fn check_time(
        self,
        snapshot: &AuthoritySnapshot,
        now: UnixMillis,
        (observed_ms, changed_at): (u64, u64),
        authenticate_future: impl FnOnce() -> Result<(), AuthorityStoreError>,
    ) -> Result<(), AuthorityStoreError> {
        if now.get() < observed_ms {
            return Err(ClockError::WallClockRegression.into());
        }
        if changed_at != snapshot.rotated_at {
            return Err(AuthorityStoreError::Fence(
                "authority clock floor does not match the startup head".into(),
            ));
        }
        // Skew tolerance applies only to a remote transition authenticated
        // under the receiver's policy. It never applies to our own clock.
        if now.as_secs() < changed_at {
            return match self {
                Self::Observer => authenticate_future(),
                Self::Issuer(_) => Err(ClockError::WallClockRegression.into()),
            };
        }
        if let Self::Issuer(index) = self {
            if !issuer_is_live(snapshot, index, None, now.as_secs())? {
                return Err(AuthorityStoreError::Fence(
                    "authority issuer is not live at startup".into(),
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chio_core::crypto::{PublicKey, PUBLIC_KEY_LEN};
    use chio_kernel::authority::lifecycle::AuthorityKeyLifecycle;
    use chio_kernel::AuthorityTrustedKeySnapshot;

    fn head() -> Result<(AuthoritySnapshot, KeyId), AuthorityStoreError> {
        let public = PublicKey::from_bytes(&[1; PUBLIC_KEY_LEN])?;
        let snapshot = AuthoritySnapshot {
            key_id: public.id(),
            generation: 1,
            rotated_at: 10,
            trusted_keys: vec![AuthorityTrustedKeySnapshot {
                key_id: public.id(),
                generation: 1,
                activated_at: 10,
                lifecycle: AuthorityKeyLifecycle::Active,
            }],
        };
        Ok((snapshot, public.id()))
    }

    #[test]
    fn startup_rejects_an_implicit_change_of_authority_mode() -> Result<(), AuthorityStoreError> {
        let (_, id) = head()?;
        let expected = Some((NonZeroU64::MIN, id));
        require_startup_mode(None, false)?;
        require_startup_mode(expected, true)?;
        assert!(matches!(
            require_startup_mode(None, true),
            Err(AuthorityStoreError::Fence(_))
        ));
        assert!(matches!(
            require_startup_mode(expected, false),
            Err(AuthorityStoreError::Fence(_))
        ));
        Ok(())
    }

    #[test]
    fn issuer_requires_exact_id_and_current_generation() -> Result<(), AuthorityStoreError> {
        let (mut snapshot, id) = head()?;
        let expected = Some((NonZeroU64::MIN, id));
        startup_head(&snapshot, expected)?.check_time(
            &snapshot,
            UnixMillis::new(10_000),
            (10_000, 10),
            || Err(AuthorityStoreError::MissingIdentity),
        )?;
        let other = PublicKey::from_bytes(&[2; PUBLIC_KEY_LEN])?;
        assert!(startup_head(&snapshot, Some((NonZeroU64::MIN, other.id()))).is_err());
        snapshot.generation = 2;
        assert!(startup_head(&snapshot, expected).is_err());
        Ok(())
    }

    #[test]
    fn missing_or_revoked_head_refuses_both_modes() -> Result<(), AuthorityStoreError> {
        let (mut snapshot, id) = head()?;
        let key = snapshot
            .trusted_keys
            .first_mut()
            .ok_or(AuthorityStoreError::MissingIssuerHistory)?;
        key.lifecycle = AuthorityKeyLifecycle::Revoked { at: 10 };
        for expected in [None, Some((NonZeroU64::MIN, id))] {
            assert!(startup_head(&snapshot, expected).is_err());
        }
        snapshot.trusted_keys.clear();
        for expected in [None, Some((NonZeroU64::MIN, id))] {
            assert!(matches!(
                startup_head(&snapshot, expected),
                Err(AuthorityStoreError::MissingIssuerHistory)
            ));
        }
        Ok(())
    }

    #[test]
    fn observer_cannot_borrow_skew_for_its_own_persisted_time() -> Result<(), AuthorityStoreError> {
        let (snapshot, _) = head()?;
        for millis in [9_999, 10_000] {
            let result = startup_head(&snapshot, None)?.check_time(
                &snapshot,
                UnixMillis::new(millis),
                (millis + 1, 10),
                || Ok(()),
            );
            assert!(matches!(
                result,
                Err(AuthorityStoreError::Clock(ClockError::WallClockRegression))
            ));
        }
        Ok(())
    }

    #[test]
    fn older_transition_cannot_bypass_the_future_head_check() -> Result<(), AuthorityStoreError> {
        let (snapshot, _) = head()?;
        let result = startup_head(&snapshot, None)?.check_time(
            &snapshot,
            UnixMillis::new(9_999),
            (9_999, 9),
            || Ok(()),
        );
        assert!(matches!(result, Err(AuthorityStoreError::Fence(_))));
        Ok(())
    }

    #[test]
    fn only_an_authenticated_observer_can_accept_a_future_head() -> Result<(), AuthorityStoreError>
    {
        let (snapshot, id) = head()?;
        let now = UnixMillis::new(9_999);
        let floor = (9_999, 10);
        let issuer = startup_head(&snapshot, Some((NonZeroU64::MIN, id)))?;
        assert!(matches!(
            issuer.check_time(&snapshot, now, floor, || Ok(())),
            Err(AuthorityStoreError::Clock(ClockError::WallClockRegression))
        ));
        let observer = startup_head(&snapshot, None)?;
        assert!(matches!(
            observer.check_time(&snapshot, now, floor, || Err(
                AuthorityStoreError::MissingIdentity
            )),
            Err(AuthorityStoreError::MissingIdentity)
        ));
        startup_head(&snapshot, None)?.check_time(&snapshot, now, floor, || Ok(()))
    }
}
