//! Current issuer projections and transactional lifecycle mutations.
use super::*;
use chio_kernel::authority::lifecycle::{
    apply_lifecycle_change, issuer_is_live, AuthorityLifecycleChange,
    DEFAULT_ISSUER_VERIFICATION_GRACE_SECONDS,
};
use chio_kernel::authority::replication::{validate_enrolled_state, validate_state};
use chio_security_types::clock::{ClockError, UnixMillis};

pub(super) fn observe_time(
    connection: &Connection,
    now: UnixMillis,
) -> Result<(), AuthorityStoreError> {
    validate_time_floor(connection, now)?;
    persist_observed_time(connection, now)
}

pub(super) fn persist_observed_time(
    connection: &Connection,
    now: UnixMillis,
) -> Result<(), AuthorityStoreError> {
    write_authority_row(
        connection,
        "UPDATE authority_state SET observed_ms = ?1 WHERE singleton_id = 1",
        [authority_sqlite_integer(
            now.get(),
            "authority clock floor",
        )?],
    )
}

/// Refuse a reading below the persisted clock floor or the latest authority
/// transition. This check never advances the floor.
pub(super) fn validate_time_floor(
    connection: &Connection,
    now: UnixMillis,
) -> Result<(), AuthorityStoreError> {
    let (observed, changed) = persisted_time_floor(connection)?;
    if now.get() < observed || now.as_secs() < changed {
        return Err(ClockError::WallClockRegression.into());
    }
    Ok(())
}

pub(super) fn persisted_time_floor(
    connection: &Connection,
) -> Result<(u64, u64), AuthorityStoreError> {
    let (observed, changed): (i64, i64) = connection.query_row(
        "SELECT observed_ms, rotated_at FROM authority_state WHERE singleton_id = 1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    Ok((
        authority_unsigned(observed, "authority clock floor")?,
        authority_unsigned(changed, "authority transition time")?,
    ))
}

pub(super) fn live_public_keys(
    snapshot: &AuthoritySnapshot,
    now: u64,
    enrollment: &AuthorityEnrollment,
) -> Result<Vec<PublicKey>, AuthorityStoreError> {
    validate_enrolled_state(snapshot, enrollment.keys())?;
    let mut keys = Vec::new();
    for (index, key) in snapshot.trusted_keys.iter().enumerate() {
        if issuer_is_live(snapshot, index, None, now)? {
            keys.push(enrollment.issuer(&key.key_id)?);
        }
    }
    Ok(keys)
}

fn recovery_disabled() -> AuthorityStoreError {
    AuthorityStoreError::Fence("authority recovery is disabled".into())
}

fn required_successor(
    change: Option<&AuthorityLifecycleChange>,
    successor: Option<AuthoritySigningLease>,
) -> Result<AuthoritySigningLease, AuthorityStoreError> {
    if matches!(change, Some(AuthorityLifecycleChange::Recover)) {
        return Err(recovery_disabled());
    }
    successor.ok_or_else(|| {
        AuthorityStoreError::Fence("a separately enrolled successor is required".into())
    })
}

fn derive_successor(
    current: &AuthoritySnapshot,
    change: &AuthorityLifecycleChange,
    next_key: KeyId,
    generation: u64,
    at: u64,
) -> Result<AuthoritySnapshot, AuthorityStoreError> {
    if matches!(change, AuthorityLifecycleChange::Recover) {
        return Err(recovery_disabled());
    }
    let expected = current
        .generation
        .checked_add(1)
        .ok_or_else(|| AuthorityStoreError::Fence("authority generation exhausted".into()))?;
    if expected != generation {
        return Err(AuthorityStoreError::Fence(
            "stale successor generation".into(),
        ));
    }
    authority_generation(generation)?;
    // The kernel derives the entire next history. A retirement or revocation
    // advances the generation while keeping the exact same active issuer.
    apply_lifecycle_change(current, change, next_key, at)
}

/// Apply the lifetime veto only after authenticating the entire issuer history.
/// A key outside this authority still needs independent kernel authorization.
fn issuer_permitted_at(
    snapshot: &AuthoritySnapshot,
    issuer: &KeyId,
    issued_at: u64,
    now: u64,
    envelope_expiry: Option<u64>,
) -> Result<bool, AuthorityStoreError> {
    validate_state(snapshot)?;
    if envelope_expiry.is_some_and(|expiry| now >= expiry) {
        return Err(AuthorityStoreError::Fence(
            "authority envelope expired during issuer check".into(),
        ));
    }
    match snapshot
        .trusted_keys
        .iter()
        .position(|key| &key.key_id == issuer)
    {
        Some(index) => issuer_is_live(snapshot, index, Some(issued_at), now),
        None => Ok(true),
    }
}

impl SqliteCapabilityAuthority {
    /// Rotate to a separately enrolled issuer for the next generation.
    pub fn rotate_with_verification_deadline(
        &self,
        verify_until: u64,
        successor: AuthoritySigningLease,
    ) -> Result<AuthorityStatus, AuthorityStoreError> {
        self.mutate_lifecycle(
            Some(AuthorityLifecycleChange::Rotate { verify_until }),
            Some(successor),
        )
    }

    /// Retire a historical issuer under a new lease for the unchanged active key.
    pub fn retire_issuer(
        &self,
        issuer: &KeyId,
        successor: AuthoritySigningLease,
    ) -> Result<AuthorityStatus, AuthorityStoreError> {
        self.mutate_lifecycle(
            Some(AuthorityLifecycleChange::Retire { key_id: *issuer }),
            Some(successor),
        )
    }

    /// Revoke a historical issuer under a new lease for the unchanged active key.
    pub fn revoke_issuer(
        &self,
        issuer: &KeyId,
        successor: AuthoritySigningLease,
    ) -> Result<AuthorityStatus, AuthorityStoreError> {
        self.mutate_lifecycle(
            Some(AuthorityLifecycleChange::Revoke { key_id: *issuer }),
            Some(successor),
        )
    }

    /// Offline AuthorityRecovery evidence has no authorized signing path here.
    pub fn recover_authority(&self) -> Result<AuthorityStatus, AuthorityStoreError> {
        Err(recovery_disabled())
    }

    pub(super) fn mutate_lifecycle(
        &self,
        requested: Option<AuthorityLifecycleChange>,
        successor: Option<AuthoritySigningLease>,
    ) -> Result<AuthorityStatus, AuthorityStoreError> {
        let successor = required_successor(requested.as_ref(), successor)?;
        let selected = self.select_signer()?;
        for lease in [&selected, &successor] {
            lease.head().require_enrolled(&self.enrollment)?;
            lease.check_backend()?;
        }

        let mut connection = Self::open_connection(&self.custody)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        self.custody.validate(&transaction)?;
        let now = self.clock.unix_millis()?;
        replication::validate_replication_time_floor(
            &transaction,
            now,
            self.replication_clock_policy,
            &self.enrollment,
            Some(selected.head()),
        )?;
        let current = replication::read_snapshot(&transaction)?;
        let change = match requested {
            Some(change) => change,
            None => AuthorityLifecycleChange::Rotate {
                verify_until: now
                    .as_secs()
                    .checked_add(DEFAULT_ISSUER_VERIFICATION_GRACE_SECONDS)
                    .ok_or_else(|| AuthorityStoreError::Fence("issuer deadline overflow".into()))?,
            },
        };
        let next = derive_successor(
            &current,
            &change,
            successor.key_id(),
            successor.generation().get(),
            now.as_secs(),
        )?;
        validate_enrolled_state(&next, self.enrollment.keys())?;
        let issuer = successor.head().issuer();
        // A rotation advances the issuer generation, never the election.
        // Keep the predecessor fence intact until the host explicitly reseeds
        // it against the new head. Neither lease may change the leader or term.
        let fence = Self::read_cluster_fence_from_connection(&transaction)?;
        if selected.head().election() != successor.head().election() {
            return Err(AuthorityStoreError::Fence(
                "authority successor election differs from the current head".into(),
            ));
        }
        let require_both = || {
            issuance::check_election(&fence, &current, selected.head())?;
            successor.require_current(&next)
        };
        // An IMMEDIATE transaction excludes other writers, but a write in
        // this transaction can still alter the persisted fence via a trigger.
        let require_unchanged = |connection: &Connection| {
            if Self::read_cluster_fence_from_connection(connection)? != fence {
                return Err(AuthorityStoreError::Fence(
                    "authority election changed during lifecycle mutation".into(),
                ));
            }
            require_both()
        };
        require_both()?;
        replication::record_lifecycle_change(
            &transaction,
            selected.signer(),
            issuer,
            change,
            now,
            &self.enrollment,
        )?;
        require_unchanged(&transaction)?;
        replication::persist_snapshot(&transaction, &next)?;
        let observed = self.clock.unix_millis()?;
        observe_time(&transaction, observed)?;
        let mut status = Self::read_status_from_connection(&transaction, &self.enrollment)?;
        if persisted_time_floor(&transaction)? != (observed.get(), next.rotated_at)
            || status.issuer_state != next
            || status.generation != next.generation
            || status.rotated_at != next.rotated_at
            || status.public_key.id() != next.key_id
            || status.public_key.as_bytes() != issuer.as_bytes()
        {
            return Err(AuthorityStoreError::Fence(
                "authority transition readback mismatch".into(),
            ));
        }
        replication::validate_replication_time_floor(
            &transaction,
            observed,
            self.replication_clock_policy,
            &self.enrollment,
            Some(successor.head()),
        )?;
        self.custody.validate(&transaction)?;
        require_unchanged(&transaction)?;
        transaction.commit()?;

        // A post-commit refusal suppresses publication. It cannot roll back a
        // durable change. The caller must reopen and authenticate the new head.
        let publish = || -> Result<AuthorityStatus, AuthorityStoreError> {
            self.custody.validate(&connection)?;
            let at = self.clock.unix_millis()?.as_secs();
            status.trusted_public_keys = live_public_keys(&next, at, &self.enrollment)?;
            require_both()?;
            Ok(status)
        };
        publish().map_err(|_| {
            AuthorityStoreError::Fence(
                "authority transition committed but status unavailable, reopen the authority"
                    .into(),
            )
        })
    }

    pub(super) fn check_managed_issuer(
        &self,
        issuer: &KeyId,
        issued_at: u64,
        now: u64,
    ) -> Result<(), KernelError> {
        let check = || -> Result<bool, AuthorityStoreError> {
            let local = self.enrollment.observe_head()?;
            if self.signers.is_some() && local.is_none() {
                return Err(AuthorityStoreError::Fence(
                    "authority signing owner has no live head lease".into(),
                ));
            }
            let mut connection = Self::open_connection(&self.custody)?;
            let transaction =
                connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            self.custody.validate(&transaction)?;
            let observed = self.clock.unix_millis()?;
            let snapshot = replication::read_snapshot(&transaction)?;
            let proof = replication::authenticated_read(
                &transaction,
                &snapshot,
                observed,
                self.replication_clock_policy,
                &self.enrollment,
                local.as_ref(),
                local.is_none(),
            )?;
            let expiry = match &local {
                Some(lease) => {
                    lease.require_enrolled(&self.enrollment)?;
                    lease.require_current(&snapshot)?;
                    None
                }
                None => Some(
                    proof
                        .envelope
                        .ok_or_else(|| {
                            AuthorityStoreError::Fence(
                                "issuer verification requires a live envelope".into(),
                            )
                        })?
                        .1,
                ),
            };
            let permits = |at: UnixMillis| {
                issuer_permitted_at(&snapshot, issuer, issued_at, now.max(at.as_secs()), expiry)
            };
            let permitted = permits(observed)?;
            persist_observed_time(&transaction, observed)?;
            if persisted_time_floor(&transaction)? != (observed.get(), snapshot.rotated_at) {
                return Err(AuthorityStoreError::Fence(
                    "issuer clock readback mismatch".into(),
                ));
            }
            self.custody.validate(&transaction)?;
            if let Some(lease) = &local {
                lease.require_current(&snapshot)?;
            }
            transaction.commit()?;
            self.custody.validate(&connection)?;
            let still_permitted = permits(self.clock.unix_millis()?)?;
            if let Some(lease) = &local {
                lease.require_current(&snapshot)?;
            }
            Ok(permitted && still_permitted)
        };
        if check().map_err(|error| KernelError::CapabilityIssuanceFailed(error.to_string()))? {
            Ok(())
        } else {
            Err(KernelError::UntrustedIssuer)
        }
    }
}

#[cfg(test)]
mod issuer_tests;
