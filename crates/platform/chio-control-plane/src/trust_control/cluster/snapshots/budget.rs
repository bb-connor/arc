//! The operator, independently of the peer and of either SQLite catalog,
//! selects one approved chain and a separate elected Capability key.
use super::authority::{self, Election};
use super::*;
use chio_core::{AuthorityRole, DisjointRoleKeys, RoleKeyResolver, Signer};
use chio_kernel::{AuthoritySnapshot, BudgetStoreError};
use chio_store_sqlite::budget_store::{BudgetAnchorAuthorization, BudgetSnapshotAnchorCommitment};
use std::cell::Cell;

fn refused() -> CliError {
    CliError::cli_other_error("budget anchor differs from independent authorization")
}

type Approval = (BudgetSnapshotAnchorCommitment, PublicKey);

/// Pin the exact references across the two separate store calls. Each store
/// also checks its own lease through commit. This callback runs under a write
/// lock and cannot inspect consensus, call a signer or reenter either store.
struct Held<'a> {
    owner: &'a dyn BudgetAnchorAuthorization,
    policy: &'a DisjointRoleKeys,
    history: &'a AuthoritySnapshot,
    approved: &'a [Approval],
    leader: (&'a str, u64, &'a PublicKey),
    observed: Cell<u64>,
}

impl BudgetAnchorAuthorization for Held<'_> {
    fn policy(&self) -> &DisjointRoleKeys {
        self.policy
    }
    fn authority(&self) -> &AuthoritySnapshot {
        self.history
    }
    fn commitments(&self) -> &[Approval] {
        self.approved
    }
    fn elected_leader(&self) -> (&str, u64, &PublicKey) {
        self.leader
    }

    fn require_current(&self) -> Result<u64, BudgetStoreError> {
        let now = self.owner.require_current()?;
        let (url, term, key) = self.owner.elected_leader();
        if now < self.observed.get()
            || url != self.leader.0
            || term != self.leader.1
            || !std::ptr::eq(key, self.leader.2)
            || !std::ptr::eq(self.policy, self.owner.policy())
            || !std::ptr::eq(self.history, self.owner.authority())
            || !std::ptr::eq(self.approved, self.owner.commitments())
        {
            return Err(BudgetStoreError::Invariant(
                "budget authorization changed".into(),
            ));
        }
        self.observed.set(now);
        Ok(now)
    }
}

impl<'a> Held<'a> {
    fn new(owner: &'a dyn BudgetAnchorAuthorization) -> Result<Self, CliError> {
        let observed = Cell::new(owner.require_current()?);
        let held = Self {
            owner,
            policy: owner.policy(),
            history: owner.authority(),
            approved: owner.commitments(),
            leader: owner.elected_leader(),
            observed,
        };
        held.require_current()?;
        Ok(held)
    }

    fn approved_time(&self, election: &Election, digest: &str) -> Result<u64, CliError> {
        let now = self.require_current()?;
        let (head, issuer) = self.approved.last().ok_or_else(refused)?;
        let (leader, term, cluster_key) = self.leader;
        if leader != election.leader
            || term != election.term
            || head.leader_url != leader
            || head.election_term != term
            || head.anchor_set_digest != digest
            || head.committed_at > now
            || head.signer != issuer.id()
            || head.signer != self.history.key_id
            || self
                .history
                .trusted_keys
                .iter()
                .any(|entry| entry.key_id == cluster_key.id())
        {
            return Err(refused());
        }
        Ok(head.committed_at)
    }

    fn check_enrollment(&self, state: &TrustServiceState) -> Result<(), CliError> {
        let enrollment = authority::host(state)?.enrollment();
        let anchor = &enrollment.anchor().snapshot;
        if self.history.generation < anchor.generation
            || self.history.rotated_at < anchor.rotated_at
            || self.history.trusted_keys.len() < anchor.trusted_keys.len()
            || (self.history.generation == anchor.generation && self.history != anchor)
            || anchor
                .trusted_keys
                .iter()
                .zip(&self.history.trusted_keys)
                .any(|(old, entry)| {
                    old.key_id != entry.key_id
                        || old.generation != entry.generation
                        || old.activated_at != entry.activated_at
                })
        {
            return Err(refused());
        }
        // Transport credentials never authorize either Capability operation.
        let access = &state.config.access;
        let local = access.node_keypair().map(|pair| pair.public_key().id());
        let is_transport = |key: &PublicKey| {
            local == Some(key.id())
                || access
                    .peers()
                    .iter()
                    .any(|peer| peer.public_key.id() == key.id())
        };
        let cluster_key = self.leader.2;
        if is_transport(cluster_key)
            || enrollment.anchor().recovery_key_id == Some(cluster_key.id())
            || self
                .policy
                .resolve(AuthorityRole::Capability, &cluster_key.id())
                .is_none_or(|pin| pin.as_bytes() != cluster_key.as_bytes())
        {
            return Err(refused());
        }
        for entry in &self.history.trusted_keys {
            let expected = enrollment.issuer(&entry.key_id)?;
            let approved = self
                .policy
                .resolve(AuthorityRole::Capability, &entry.key_id)
                .ok_or_else(refused)?;
            if expected.as_bytes() != approved.as_bytes() || is_transport(&expected) {
                return Err(refused());
            }
        }
        self.require_current()?;
        Ok(())
    }
}

pub(super) fn export(
    state: &TrustServiceState,
    digest: &str,
    election: &Election,
) -> Result<
    (
        Option<AuthoritySnapshotView>,
        BudgetSnapshotAnchorProvenance,
    ),
    CliError,
> {
    if !election.is_local() {
        return Err(refused());
    }
    let host = authority::host(state)?;
    if !host.is_issuer() {
        return Err(refused());
    }
    let selected = host.select_budget_anchor()?;
    let approval = Held::new(selected.authorization())?;
    let committed_at = approval.approved_time(election, digest)?;
    approval.check_enrollment(state)?;
    let signer = selected.signer().ok_or_else(refused)?;
    if signer.role() != AuthorityRole::Capability
        || signer.public_key()?.as_bytes() != approval.leader.2.as_bytes()
    {
        return Err(refused());
    }
    let provenance = election.issue(state, |authority| {
        approval.require_current()?;
        let chain = authority.commit_budget_snapshot_anchor_set(
            digest,
            &election.leader,
            election.term,
            committed_at,
            &approval,
        )?;
        election.require_current(state)?;
        approval.require_current()?;
        let cluster_authenticator =
            budget_snapshot_anchor_authenticator(signer, &chain, &approval)?;
        election.require_current(state)?;
        approval.require_current()?;
        // A failed envelope export is independent of the verified budget
        // chain. The receiver still checks that chain against its own pins.
        let envelope = match authority.signed_snapshot() {
            Ok(signed) if &signed.snapshot == approval.history => Some(signed),
            Ok(_) => return Err(refused()),
            Err(_) => {
                warn!("cluster snapshot carries no signed authority envelope");
                None
            }
        };
        Ok((
            envelope,
            BudgetSnapshotAnchorProvenance {
                schema: "chio.budget-snapshot-anchor-provenance.v1".to_string(),
                chain,
                cluster_authenticator,
            },
        ))
    })?;
    approval.require_current()?;
    Ok(provenance)
}

pub(super) fn import(
    state: &TrustServiceState,
    peer: &str,
    reported_term: u64,
    store: &SqliteBudgetStore,
    snapshot: &BudgetStoreSnapshot,
    provenance: &BudgetSnapshotAnchorProvenance,
) -> Result<(), CliError> {
    let election = Election::current(state)?;
    if election.is_local()
        || peer != election.leader
        || reported_term != election.term
        || state.config.access.peers().get(peer).is_none()
    {
        return Err(refused());
    }
    let selected = authority::host(state)?.select_budget_anchor()?;
    let approval = Held::new(selected.authorization())?;
    let digest = budget_snapshot_anchor_set_digest(&snapshot.usage_history_anchors)?;
    approval.approved_time(&election, &digest)?;
    approval.check_enrollment(state)?;
    election.require_current(state)?;
    store.import_budget_snapshot_with_anchor_provenance(snapshot, provenance, &approval)?;
    approval.require_current()?;
    election.require_current(state)
}

#[cfg(test)]
#[path = "budget/tests.rs"]
mod tests;
