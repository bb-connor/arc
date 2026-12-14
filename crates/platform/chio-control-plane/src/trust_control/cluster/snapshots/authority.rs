//! Snapshot transport may relay a retained envelope. Only the current
//! issuer, under both live election fences, may create a new one.
use super::*;
use crate::issuance::SqliteAuthorityHost;

fn refused() -> CliError {
    CliError::cli_other_error("cluster snapshot has no current elected authority")
}

pub(super) fn host(state: &TrustServiceState) -> Result<&SqliteAuthorityHost, CliError> {
    let path = state
        .config
        .authority_db_path
        .as_deref()
        .ok_or_else(refused)?;
    let enrolled = state.config.sqlite_authority_for(path)?;
    if !Arc::ptr_eq(&state.finding_challenge_clock, &enrolled.clock()) {
        return Err(refused());
    }
    Ok(enrolled.as_ref())
}

/// The first lease bounds the operation even if later samples extend it.
/// No cluster lock crosses a signer, clock provider or database transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Election {
    pub(super) leader: String,
    pub(super) term: u64,
    local: String,
    expires_at: u64,
    sampled_at: u64,
    started_at: Option<u64>,
}

impl Election {
    pub(super) fn select(
        consensus: &ClusterConsensusView,
        lease: &ClusterAuthorityLeaseView,
        now: u64,
    ) -> Result<Self, CliError> {
        let leader = consensus.leader_url.as_deref().ok_or_else(refused)?;
        let term = consensus.election_term;
        let role = if consensus.self_url == leader {
            "leader"
        } else {
            "follower"
        };
        if !consensus.has_quorum
            || consensus.quorum_size == 0
            || consensus.reachable_nodes < consensus.quorum_size
            || consensus.role != role
            || consensus.self_url.trim().is_empty()
            || leader.trim().is_empty()
            || term == 0
            || i64::try_from(term).is_err()
            || !lease.lease_valid
            || lease.leader_url != leader
            || lease.authority_id != leader
            || lease.term != term
            || lease.lease_epoch != term
            || lease.lease_id != format!("{leader}#term-{term}")
            || lease.lease_ttl_ms == 0
            || lease.term_started_at.is_some_and(|start| start > now)
            || lease.lease_expires_at < now
        {
            return Err(refused());
        }
        Ok(Self {
            leader: leader.to_owned(),
            term,
            local: consensus.self_url.clone(),
            expires_at: lease.lease_expires_at,
            sampled_at: now,
            started_at: lease.term_started_at,
        })
    }

    pub(super) fn current(state: &TrustServiceState) -> Result<Self, CliError> {
        let (consensus, lease) =
            cluster_consensus_and_authority_lease_view(state).ok_or_else(refused)?;
        Self::select(
            &consensus,
            &lease.ok_or_else(refused)?,
            unix_timestamp_now()?,
        )
    }

    fn check(&self, fresh: &Self, now: u64) -> Result<(), CliError> {
        if fresh.leader != self.leader
            || fresh.term != self.term
            || fresh.local != self.local
            || fresh.started_at != self.started_at
            || fresh.sampled_at < self.sampled_at
            || now < fresh.sampled_at
            || now > self.expires_at
            || now > fresh.expires_at
        {
            return Err(refused());
        }
        Ok(())
    }

    pub(super) fn require_current(&self, state: &TrustServiceState) -> Result<(), CliError> {
        self.check(&Self::current(state)?, unix_timestamp_now()?)
    }

    pub(super) fn is_local(&self) -> bool {
        self.leader == self.local
    }

    pub(super) fn issue<T>(
        &self,
        state: &TrustServiceState,
        operation: impl FnOnce(&SqliteCapabilityAuthority) -> Result<T, CliError>,
    ) -> Result<T, CliError> {
        if !self.is_local() {
            return Err(refused());
        }
        let source = state
            .config
            .capability_issuance
            .as_ref()
            .ok_or_else(refused)?;
        self.require_current(state)?;
        let result =
            source.with_sqlite_issuer(host(state)?, &self.leader, self.term, |authority| {
                self.require_current(state)?;
                let result = operation(authority)?;
                self.require_current(state)?;
                Ok(result)
            })?;
        self.require_current(state)?;
        Ok(result)
    }
}

pub(super) fn signed(
    state: &TrustServiceState,
    election: Option<&Election>,
) -> Result<AuthoritySnapshotView, CliError> {
    let enrolled = host(state)?;
    if !enrolled.is_issuer() {
        // The observer store can only relay its authenticated, unexpired envelope.
        return Ok(enrolled.open_existing()?.signed_snapshot()?);
    }
    election
        .ok_or_else(refused)?
        .issue(state, |authority| Ok(authority.signed_snapshot()?))
}

pub(super) fn direct(state: &TrustServiceState) -> Result<AuthoritySnapshotView, CliError> {
    let election = host(state)?
        .is_issuer()
        .then(|| Election::current(state))
        .transpose()?;
    signed(state, election.as_ref())
}

/// A remote snapshot is not an election source for the SQLite catalog.
/// An issuer retains its operator-provided election and never follows a peer.
/// Only an observer with the same local, live quorum may persist a peer term.
pub(super) fn seed_observer(
    state: &TrustServiceState,
    peer: &str,
    term: u64,
    lease: Option<&ClusterAuthorityLeaseView>,
) -> Result<(), CliError> {
    let host = host(state)?;
    if host.is_issuer() || lease.is_none() {
        return Ok(());
    }
    let elected = Election::current(state)?;
    if elected.is_local() || elected.leader != peer {
        return Ok(());
    }
    let peer_lease = lease.ok_or_else(refused)?;
    if term != elected.term
        || peer_lease.term != term
        || peer_lease.leader_url != elected.leader
        || peer_lease.authority_id != elected.leader
        || peer_lease.lease_epoch != term
        || peer_lease.lease_id != format!("{peer}#term-{term}")
        || !peer_lease.lease_valid
        || peer_lease.lease_expires_at < unix_timestamp_now()?
    {
        return Err(refused());
    }
    let authority = host.open_existing()?;
    elected.require_current(state)?;
    authority.seed_cluster_fence(Some(&elected.leader), elected.term)?;
    let (status, fence) = authority.status_and_cluster_fence()?;
    if fence.election_term != elected.term
        || fence.leader_url.as_deref() != Some(elected.leader.as_str())
        || fence.authority_generation != status.generation
        || fence.authority_rotated_at != status.rotated_at
    {
        return Err(refused());
    }
    elected.require_current(state)
}

#[cfg(test)]
#[path = "authority/tests.rs"]
mod tests;
