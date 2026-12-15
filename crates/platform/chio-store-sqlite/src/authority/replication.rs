//! Existing streams are always checked against independent local enrollment.
//! Only the fresh schema transaction can insert an anchor.
use super::*;
use chio_core::crypto::{AuthorityRole, RoleKeyResolver, Signer};
use chio_kernel::authority::lifecycle::{
    apply_lifecycle_change, issuer_is_live, AuthorityLifecycleChange,
};
use chio_kernel::authority::replication::{
    verify_authority_chain, AuthorityReplicationAnchor, AuthoritySnapshotProof,
    SignedAuthoritySnapshot, SignedAuthorityTransition, MAX_AUTHORITY_WIRE_BYTES,
};
use chio_security_types::clock::{ClockError, UnixMillis};

mod persistence;
use persistence::*;
pub(super) use persistence::{persist_snapshot, read_snapshot};
#[cfg(test)]
mod tests;

/// Called after the fresh owner inserted the enrolled state and history in
/// the same transaction. Reopening storage can never provision a missing pin.
pub(super) fn bootstrap_anchor(
    connection: &Connection,
    enrollment: &AuthorityEnrollment,
    now: UnixMillis,
) -> Result<(), AuthorityStoreError> {
    if connection.is_autocommit() || read_replication(connection)?.is_some() {
        return Err(refused(
            "authority anchor requires fresh transactional state",
        ));
    }
    let anchor = enrollment.anchor();
    enrollment.require_anchor(anchor)?;
    let (initial, commitment) = verify_authority_chain(anchor, &[], enrollment.keys())?;
    if read_snapshot(connection)? != initial {
        return Err(refused(
            "initial authority differs from the enrolled anchor",
        ));
    }
    super::lifecycle::validate_time_floor(connection, now)?;
    require_live_head(&initial, now)?;
    insert_anchor(connection, anchor, now)?;
    let stored = require_replication(connection)?;
    enrollment.require_anchor(&stored.anchor)?;
    if stored.commitment != commitment
        || !stored.chain.is_empty()
        || stored.latest.is_some()
        || stored.observed_ms != now.get()
    {
        return Err(refused("initial authority anchor did not persist"));
    }
    Ok(())
}

impl SqliteCapabilityAuthority {
    /// Confirm the already provisioned stream. Never create a local trust root.
    pub fn initialize_replication(
        &self,
        stream_id: &str,
    ) -> Result<AuthorityReplicationAnchor, AuthorityStoreError> {
        self.initialize_replication_with_recovery(stream_id, None)
    }

    pub fn initialize_replication_with_recovery(
        &self,
        stream_id: &str,
        recovery: Option<&PublicKey>,
    ) -> Result<AuthorityReplicationAnchor, AuthorityStoreError> {
        let anchor = self.replication_anchor()?;
        if anchor.stream_id != stream_id
            || anchor.recovery_key_id != recovery.map(PublicKey::id)
            || recovery.is_some_and(|key| {
                self.enrollment
                    .keys()
                    .resolve(AuthorityRole::AuthorityRecovery, &key.id())
                    .is_none_or(|pin| pin.id() != key.id() || pin.as_bytes() != key.as_bytes())
            })
        {
            return Err(refused("authority stream or recovery enrollment differs"));
        }
        Ok(anchor)
    }

    /// Confirm the external pin and persisted stream. No call changes a pin.
    pub fn pin_replication_anchor(
        &self,
        anchor: &AuthorityReplicationAnchor,
    ) -> Result<bool, AuthorityStoreError> {
        self.enrollment.require_anchor(anchor)?;
        self.replication_anchor()?;
        Ok(false)
    }

    pub fn replication_anchor(&self) -> Result<AuthorityReplicationAnchor, AuthorityStoreError> {
        let local = self.replication_owner()?;
        let mut connection = Self::open_connection(&self.custody)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Deferred)?;
        let history = AuthenticatedHistory::load(&transaction, &self.enrollment)?;
        let _ = history.validate_time(
            &transaction,
            self.clock.unix_millis()?,
            self.replication_clock_policy,
            local.as_ref(),
            false,
        )?;
        self.custody.validate(&transaction)?;
        if let Some(lease) = &local {
            lease.require_current(&history.current)?;
        }
        transaction.commit()?;
        Ok(history.state.anchor)
    }

    fn replication_owner(&self) -> Result<Option<AuthorityHeadLease>, AuthorityStoreError> {
        let local = self.enrollment.observe_head()?;
        if self.signers.is_some() && local.is_none() {
            return Err(refused("authority signing owner has no live head lease"));
        }
        Ok(local)
    }

    /// A signing owner must obtain fresh custody. Only an observer without
    /// a local head may relay an existing authenticated envelope.
    pub fn signed_snapshot(&self) -> Result<SignedAuthoritySnapshot, AuthorityStoreError> {
        let selected = if self.signers.is_some() {
            Some(self.select_signer()?)
        } else {
            if self.replication_owner()?.is_some() {
                return Err(refused("local authority head requires a signing lease"));
            }
            None
        };
        let mut connection = Self::open_connection(&self.custody)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        self.custody.validate(&transaction)?;
        let mut history = AuthenticatedHistory::load(&transaction, &self.enrollment)?;
        let now = self.clock.unix_millis()?;
        let local = selected.as_ref().map(AuthoritySigningLease::head);
        let policy = replication_policy(self.replication_clock_policy, local);
        let (envelope, expires_at, election) = if let Some(lease) = &selected {
            let _ = history.validate_time(&transaction, now, policy, local, false)?;
            history.check_replay(now.as_secs(), now, policy)?;
            let election = SnapshotElection::capture(&transaction, &history.current, lease.head())?;
            let signed = SignedAuthoritySnapshot::sign(
                self.enrollment.anchor(),
                history.state.chain.clone(),
                now.as_secs(),
                lease.signer(),
                self.enrollment.keys(),
            )?;
            election.require_unchanged(&transaction, &history.current)?;
            let expires_at = history.verify_current(&signed, now, policy)?.expires_at;
            (signed, expires_at, Some(election))
        } else {
            history.check_time_floor(&transaction, now, local)?;
            let (existing, expires_at) = history.verify_live_envelope(now, policy)?;
            (existing.clone(), expires_at, None)
        };
        let verified_at = self.clock.unix_millis()?;
        require_fresh(now, verified_at, expires_at)?;
        history.state.latest = Some(envelope.clone());
        history.persist(&transaction, verified_at, election.as_ref())?;
        self.custody.validate(&transaction)?;
        let commit_at = self.clock.unix_millis()?;
        require_fresh(verified_at, commit_at, expires_at)?;
        if let Some(election) = &election {
            election.require_unchanged(&transaction, &history.current)?;
        }
        transaction.commit()?;
        let committed_at = self.clock.unix_millis()?;
        require_fresh(commit_at, committed_at, expires_at)?;
        if let Some(election) = &election {
            // A writer can advance between commit and publication. Authenticate
            // the durable head afresh. A refusal here cannot undo the commit.
            let readback = connection.transaction()?;
            let durable = AuthenticatedHistory::load(&readback, &self.enrollment)?;
            durable.require_snapshot(&history.current)?;
            if durable.state.commitment != history.state.commitment {
                return Err(refused("authority history changed after snapshot commit"));
            }
            let _ = durable.validate_time(&readback, committed_at, policy, local, false)?;
            self.custody.validate(&readback)?;
            election.require_unchanged(&readback, &durable.current)?;
            readback.commit()?;
            require_fresh(committed_at, self.clock.unix_millis()?, expires_at)?;
            // Refresh after the clock callback, outside the prior read snapshot.
            election.require_unchanged(&connection, &durable.current)?;
        }
        Ok(envelope)
    }

    pub fn apply_signed_snapshot(
        &self,
        snapshot: &SignedAuthoritySnapshot,
    ) -> Result<bool, AuthorityStoreError> {
        let local = self.replication_owner()?;
        let mut connection = Self::open_connection(&self.custody)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        self.custody.validate(&transaction)?;
        let mut history = AuthenticatedHistory::load(&transaction, &self.enrollment)?;
        let now = self.clock.unix_millis()?;
        let policy = replication_policy(self.replication_clock_policy, local.as_ref());
        let _ = history.validate_time(&transaction, now, policy, local.as_ref(), false)?;
        let proof = snapshot.verify_with_clock_policy(
            self.enrollment.anchor(),
            &history.current,
            &history.state.commitment,
            now.as_secs(),
            policy,
            self.enrollment.keys(),
        )?;
        history.check_replay(proof.issued_at, now, policy)?;
        let changed = history.current != snapshot.snapshot;
        if changed && local.is_some() {
            return Err(refused("replication cannot replace a locally leased head"));
        }
        if changed {
            persist_snapshot(&transaction, &snapshot.snapshot)?;
            history.current.clone_from(&snapshot.snapshot);
        }
        history.state.commitment.clone_from(&proof.chain_commitment);
        history.state.chain.clone_from(&proof.transitions);
        history.state.latest = Some(snapshot.clone());
        let verified_at = self.clock.unix_millis()?;
        require_fresh(now, verified_at, proof.expires_at)?;
        history.persist(&transaction, verified_at, None)?;
        Self::read_status_from_connection(&transaction, &self.enrollment)?;
        self.custody.validate(&transaction)?;
        require_fresh(verified_at, self.clock.unix_millis()?, proof.expires_at)?;
        if let Some(lease) = &local {
            lease.require_current(&history.current)?;
        }
        transaction.commit()?;
        Ok(changed)
    }
}

/// Retain the exact row validated against the independent publication. An
/// IMMEDIATE transaction excludes external writers, but the transaction's
/// own writes may still change the fence. Never adopt a replacement row.
struct SnapshotElection<'a> {
    head: &'a AuthorityHeadLease,
    fence: AuthorityClusterFence,
}

impl<'a> SnapshotElection<'a> {
    fn capture(
        connection: &Connection,
        current: &AuthoritySnapshot,
        head: &'a AuthorityHeadLease,
    ) -> Result<Self, AuthorityStoreError> {
        let fence = SqliteCapabilityAuthority::read_cluster_fence_from_connection(connection)?;
        issuance::check_election(&fence, current, head)?;
        Ok(Self { head, fence })
    }

    fn require_unchanged(
        &self,
        connection: &Connection,
        current: &AuthoritySnapshot,
    ) -> Result<(), AuthorityStoreError> {
        if SqliteCapabilityAuthority::read_cluster_fence_from_connection(connection)? != self.fence
        {
            return Err(refused(
                "authority election changed during snapshot signing",
            ));
        }
        issuance::check_election(&self.fence, current, self.head)
    }
}

/// A verified chain bound to both the external policy and this transaction's
/// stored head. No verification result is reused across transactions.
struct AuthenticatedHistory<'a> {
    enrollment: &'a AuthorityEnrollment,
    current: AuthoritySnapshot,
    state: ReplicationState,
}

impl<'a> AuthenticatedHistory<'a> {
    fn load(
        connection: &Connection,
        enrollment: &'a AuthorityEnrollment,
    ) -> Result<Self, AuthorityStoreError> {
        if connection.is_autocommit() {
            return Err(refused("authority history requires a transaction"));
        }
        let state = require_replication(connection)?;
        enrollment.require_anchor(&state.anchor)?;
        let (current, commitment) =
            verify_authority_chain(enrollment.anchor(), &state.chain, enrollment.keys())?;
        if current != read_snapshot(connection)? || commitment != state.commitment {
            return Err(refused(
                "local authority differs from authenticated history",
            ));
        }
        Ok(Self {
            enrollment,
            current,
            state,
        })
    }

    fn require_snapshot(&self, current: &AuthoritySnapshot) -> Result<(), AuthorityStoreError> {
        if self.current != *current {
            return Err(refused("authority changed during inspection"));
        }
        Ok(())
    }

    fn validate_time(
        &self,
        connection: &Connection,
        now: UnixMillis,
        policy: AuthorityEnvelopeClockPolicy,
        local: Option<&AuthorityHeadLease>,
        require_live: bool,
    ) -> Result<Option<(&SignedAuthoritySnapshot, u64)>, AuthorityStoreError> {
        let changed = self.check_time_floor(connection, now, local)?;
        if require_live || now.as_secs() < changed {
            return self
                .verify_live_envelope(now, replication_policy(policy, local))
                .map(Some);
        }
        Ok(None)
    }

    /// Returns the persisted rotation time the clock floor was checked against.
    fn check_time_floor(
        &self,
        connection: &Connection,
        now: UnixMillis,
        local: Option<&AuthorityHeadLease>,
    ) -> Result<u64, AuthorityStoreError> {
        let (observed, changed) = super::lifecycle::persisted_time_floor(connection)?;
        if changed != self.current.rotated_at {
            return Err(refused(
                "authority clock floor differs from the authenticated head",
            ));
        }
        if now.get() < observed || now.get() < self.state.observed_ms {
            return Err(ClockError::WallClockRegression.into());
        }
        if let Some(owner) = local {
            owner.require_current(&self.current)?;
            require_live_head(&self.current, now)?;
        }
        Ok(changed)
    }

    fn verify_current<'s>(
        &self,
        envelope: &'s SignedAuthoritySnapshot,
        now: UnixMillis,
        policy: AuthorityEnvelopeClockPolicy,
    ) -> Result<&'s AuthoritySnapshotProof, AuthorityStoreError> {
        self.require_snapshot(&envelope.snapshot)?;
        envelope.verify_with_clock_policy(
            self.enrollment.anchor(),
            &self.current,
            &self.state.commitment,
            now.as_secs(),
            policy,
            self.enrollment.keys(),
        )
    }

    fn verify_live_envelope(
        &self,
        now: UnixMillis,
        policy: AuthorityEnvelopeClockPolicy,
    ) -> Result<(&SignedAuthoritySnapshot, u64), AuthorityStoreError> {
        let envelope = self.state.latest.as_ref().ok_or_else(|| {
            refused("follower has no authenticated live envelope for authority verification")
        })?;
        let proof = self.verify_current(envelope, now, policy)?;
        Ok((envelope, proof.expires_at))
    }

    /// An expired proof can still establish a replay floor. Authenticate it
    /// at its last valid second only for that comparison, never for admission.
    fn check_replay(
        &self,
        issued_at: u64,
        now: UnixMillis,
        policy: AuthorityEnvelopeClockPolicy,
    ) -> Result<(), AuthorityStoreError> {
        let Some(old) = self.state.latest.as_ref() else {
            return Ok(());
        };
        let expires = old
            .proof
            .as_ref()
            .ok_or_else(|| refused("unsigned stored envelope"))?
            .expires_at;
        let historical = if expires <= now.as_secs() {
            let last = expires
                .checked_sub(1)
                .ok_or_else(|| refused("invalid stored expiry"))?;
            UnixMillis::from_secs(last)?
        } else {
            now
        };
        let prior = self.verify_current(old, historical, policy)?;
        if issued_at < prior.issued_at {
            return Err(refused("authority envelope replay regresses issuance time"));
        }
        Ok(())
    }

    fn persist(
        &mut self,
        connection: &Connection,
        now: UnixMillis,
        election: Option<&SnapshotElection<'_>>,
    ) -> Result<(), AuthorityStoreError> {
        self.state.observed_ms = now.get();
        if let Some(election) = election {
            election.require_unchanged(connection, &self.current)?;
        }
        super::lifecycle::persist_observed_time(connection, now)?;
        if let Some(election) = election {
            self.require_snapshot(&read_snapshot(connection)?)?;
            election.require_unchanged(connection, &self.current)?;
        }
        write_replication(connection, &self.state)?;
        self.require_snapshot(&read_snapshot(connection)?)?;
        if super::lifecycle::persisted_time_floor(connection)?
            != (now.get(), self.current.rotated_at)
        {
            return Err(refused("authority clock observation did not persist"));
        }
        Ok(())
    }
}

/// Check historical and live reads against the same transaction and pin.
/// Only the separately verified envelope grants follower liveness.
pub(super) struct AuthenticatedRead {
    pub(super) authenticated_history_commitments: Vec<String>,
    pub(super) envelope: Option<(String, u64)>,
}

pub(super) fn authenticated_read(
    connection: &Connection,
    current: &AuthoritySnapshot,
    now: UnixMillis,
    policy: AuthorityEnvelopeClockPolicy,
    enrollment: &AuthorityEnrollment,
    local: Option<&AuthorityHeadLease>,
    require_live: bool,
) -> Result<AuthenticatedRead, AuthorityStoreError> {
    let history = AuthenticatedHistory::load(connection, enrollment)?;
    history.require_snapshot(current)?;
    let envelope = match history.validate_time(connection, now, policy, local, require_live)? {
        Some((envelope, expiry)) => Some((envelope.envelope_digest()?, expiry)),
        None => None,
    };
    Ok(AuthenticatedRead {
        authenticated_history_commitments: commitments(enrollment.anchor(), &history.state.chain)?,
        envelope,
    })
}

pub(super) fn validate_replication_time_floor(
    connection: &Connection,
    now: UnixMillis,
    clock_policy: AuthorityEnvelopeClockPolicy,
    enrollment: &AuthorityEnrollment,
    local: Option<&AuthorityHeadLease>,
) -> Result<(), AuthorityStoreError> {
    let _ = AuthenticatedHistory::load(connection, enrollment)?.validate_time(
        connection,
        now,
        clock_policy,
        local,
        false,
    )?;
    Ok(())
}

/// Receiver skew only covers an observer's remote evidence. It does not
/// apply when a live local installation claims the same signing head.
fn replication_policy(
    policy: AuthorityEnvelopeClockPolicy,
    local: Option<&AuthorityHeadLease>,
) -> AuthorityEnvelopeClockPolicy {
    if local.is_some() {
        AuthorityEnvelopeClockPolicy::default()
    } else {
        policy
    }
}

fn require_live_head(
    snapshot: &AuthoritySnapshot,
    now: UnixMillis,
) -> Result<(), AuthorityStoreError> {
    if now.as_secs() < snapshot.rotated_at {
        return Err(ClockError::WallClockRegression.into());
    }
    let index = snapshot
        .trusted_keys
        .len()
        .checked_sub(1)
        .ok_or(AuthorityStoreError::MissingIssuerHistory)?;
    if !issuer_is_live(snapshot, index, None, now.as_secs())? {
        return Err(refused("authority head is not live"));
    }
    Ok(())
}

fn require_fresh(
    previous: UnixMillis,
    now: UnixMillis,
    expires_at: u64,
) -> Result<(), AuthorityStoreError> {
    if now < previous {
        return Err(ClockError::WallClockRegression.into());
    }
    if now.as_secs() >= expires_at {
        return Err(refused("authority envelope expired during replication"));
    }
    Ok(())
}

/// The lifecycle caller holds the selected signing lease and carries the
/// separately selected successor through the atomic state change.
pub(super) fn record_lifecycle_change(
    connection: &Connection,
    signer: &RoleSigner,
    next_key: &PublicKey,
    change: AuthorityLifecycleChange,
    now: UnixMillis,
    enrollment: &AuthorityEnrollment,
) -> Result<(), AuthorityStoreError> {
    if connection.is_autocommit() {
        return Err(refused("authority lifecycle change requires a transaction"));
    }
    if matches!(change, AuthorityLifecycleChange::Recover) {
        return Err(refused("authority recovery signing is disabled"));
    }
    let mut history = AuthenticatedHistory::load(connection, enrollment)?;
    super::lifecycle::validate_time_floor(connection, now)?;
    if now.get() < history.state.observed_ms {
        return Err(ClockError::WallClockRegression.into());
    }
    require_live_head(&history.current, now)?;
    history.check_replay(now.as_secs(), now, AuthorityEnvelopeClockPolicy::default())?;
    if signer.role() != AuthorityRole::Capability {
        return Err(refused(
            "authority lifecycle change requires a Capability signer",
        ));
    }
    let current = signer
        .public_key()
        .map_err(|_| refused("authority signer is unavailable"))?;
    if current.id() != history.current.key_id
        || current.as_bytes() != enrollment.issuer(&history.current.key_id)?.as_bytes()
        || next_key.as_bytes() != enrollment.issuer(&next_key.id())?.as_bytes()
    {
        return Err(refused(
            "lifecycle signing requires the enrolled head and successor",
        ));
    }
    let expected = apply_lifecycle_change(&history.current, &change, next_key.id(), now.as_secs())?;
    let transition = SignedAuthorityTransition::sign_change(
        enrollment.anchor(),
        &history.current,
        &history.state.commitment,
        change,
        next_key,
        now.as_secs(),
        signer,
        enrollment.keys(),
    )?;
    history.state.commitment = transition.commitment()?;
    history.state.chain.push(transition);
    let (derived, commitment) =
        verify_authority_chain(enrollment.anchor(), &history.state.chain, enrollment.keys())?;
    if expected != derived || commitment != history.state.commitment {
        return Err(refused(
            "signed lifecycle change differs from proposed state",
        ));
    }
    // The former envelope cannot establish liveness for the new state.
    history.state.latest = None;
    history.state.observed_ms = now.get();
    write_replication(connection, &history.state)
}

fn refused(message: &str) -> AuthorityStoreError {
    AuthorityStoreError::Fence(message.into())
}

pub(super) fn encode_lifecycle(
    lifecycle: &chio_kernel::authority::lifecycle::AuthorityKeyLifecycle,
) -> Result<String, AuthorityStoreError> {
    persistence::encode(lifecycle)
}

pub(super) fn decode_lifecycle(
    text: &str,
) -> Result<chio_kernel::authority::lifecycle::AuthorityKeyLifecycle, AuthorityStoreError> {
    persistence::decode(text)
}

pub(super) fn inspect_peer_chain(
    connection: &Connection,
    envelope: &SignedAuthoritySnapshot,
    now: UnixMillis,
    policy: AuthorityEnvelopeClockPolicy,
    enrollment: &AuthorityEnrollment,
) -> Result<super::read_only::AuthorityPeerChainEvidence, AuthorityStoreError> {
    use super::read_only::{AuthorityPeerChainEvidence, AuthorityPeerHistory};
    let history = AuthenticatedHistory::load(connection, enrollment)?;
    let _ = history.validate_time(connection, now, policy, None, false)?;
    let anchor = enrollment.anchor();
    let proof = envelope.verify_with_clock_policy(
        anchor,
        &anchor.snapshot,
        &anchor.commitment()?,
        now.as_secs(),
        policy,
        enrollment.keys(),
    )?;
    // Hedged signatures may differ over identical authenticated bodies.
    let local = commitments(anchor, &history.state.chain)?;
    let peer = commitments(anchor, &proof.transitions)?;
    let history = if local.starts_with(&peer) {
        AuthorityPeerHistory::ConsistentPrefix
    } else if peer.starts_with(&local) {
        AuthorityPeerHistory::Newer
    } else {
        AuthorityPeerHistory::Conflicting
    };
    Ok(AuthorityPeerChainEvidence {
        history,
        chain_commitment: proof.chain_commitment.clone(),
        expires_at: proof.expires_at,
        authenticated_history_commitments: peer,
    })
}

pub(super) fn authenticated_chain_commitments(
    connection: &Connection,
    current: &AuthoritySnapshot,
    enrollment: &AuthorityEnrollment,
) -> Result<Vec<String>, AuthorityStoreError> {
    let history = AuthenticatedHistory::load(connection, enrollment)?;
    history.require_snapshot(current)?;
    commitments(enrollment.anchor(), &history.state.chain)
}

/// Only called after verifying every transition under the enrolled policy.
fn commitments(
    anchor: &AuthorityReplicationAnchor,
    chain: &[SignedAuthorityTransition],
) -> Result<Vec<String>, AuthorityStoreError> {
    let mut values = Vec::with_capacity(chain.len() + 1);
    values.push(anchor.commitment()?);
    for transition in chain {
        values.push(transition.commitment()?);
    }
    Ok(values)
}
