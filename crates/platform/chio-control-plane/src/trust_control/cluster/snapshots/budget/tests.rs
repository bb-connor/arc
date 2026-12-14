use super::*;
use chio_core::Keypair;
use chio_kernel::{authority::lifecycle::AuthorityKeyLifecycle, AuthorityTrustedKeySnapshot};
use chio_store_sqlite::budget_store::budget_snapshot_anchor_chain_digest;

type Test = Result<(), Box<dyn std::error::Error>>;

struct Operator {
    keys: DisjointRoleKeys,
    history: AuthoritySnapshot,
    approvals: Vec<Approval>,
    replacement: Vec<Approval>,
    cluster_key: PublicKey,
    now: Cell<Option<u64>>,
    replaced: Cell<bool>,
}

impl BudgetAnchorAuthorization for Operator {
    fn policy(&self) -> &DisjointRoleKeys {
        &self.keys
    }
    fn authority(&self) -> &AuthoritySnapshot {
        &self.history
    }
    fn commitments(&self) -> &[Approval] {
        if self.replaced.get() {
            &self.replacement
        } else {
            &self.approvals
        }
    }
    fn elected_leader(&self) -> (&str, u64, &PublicKey) {
        ("https://leader", 7, &self.cluster_key)
    }
    fn require_current(&self) -> Result<u64, BudgetStoreError> {
        self.now
            .get()
            .ok_or_else(|| BudgetStoreError::Invariant("withdrawn".into()))
    }
}

fn operator() -> Result<Operator, Box<dyn std::error::Error>> {
    let issuer = Keypair::from_seed(&[81; 32]).public_key();
    let cluster_key = Keypair::from_seed(&[82; 32]).public_key();
    let keys = DisjointRoleKeys::from_pins([
        (AuthorityRole::Capability, issuer.clone()),
        (AuthorityRole::Capability, cluster_key.clone()),
    ])?;
    let history = AuthoritySnapshot {
        key_id: issuer.id(),
        generation: 1,
        rotated_at: 8,
        trusted_keys: vec![AuthorityTrustedKeySnapshot {
            key_id: issuer.id(),
            generation: 1,
            activated_at: 8,
            lifecycle: AuthorityKeyLifecycle::Active,
        }],
    };
    let mut body = BudgetSnapshotAnchorCommitment {
        schema: "chio.budget-snapshot-anchor-commitment.v1".into(),
        commit_sequence: 1,
        previous_chain_digest: "0".repeat(64),
        chain_digest: String::new(),
        anchor_set_digest: "ca".repeat(32),
        leader_url: "https://leader".into(),
        election_term: 7,
        committed_at: 10,
        signer: issuer.id(),
    };
    body.chain_digest = budget_snapshot_anchor_chain_digest(&body)?;
    let approvals = vec![(body, issuer)];
    Ok(Operator {
        keys,
        history,
        replacement: approvals.clone(),
        approvals,
        cluster_key,
        now: Cell::new(Some(12)),
        replaced: Cell::new(false),
    })
}

fn elected() -> Result<Election, CliError> {
    let leader = "https://leader".to_owned();
    Election::select(
        &ClusterConsensusView {
            self_url: leader.clone(),
            leader_url: Some(leader.clone()),
            role: "leader",
            has_quorum: true,
            quorum_size: 2,
            reachable_nodes: 2,
            election_term: 7,
        },
        &ClusterAuthorityLeaseView {
            authority_id: leader.clone(),
            leader_url: leader,
            term: 7,
            lease_id: "https://leader#term-7".into(),
            lease_epoch: 7,
            term_started_at: Some(8),
            lease_expires_at: 14,
            lease_ttl_ms: 5000,
            lease_valid: true,
        },
        12,
    )
}

#[test]
fn commitment_time_comes_from_independent_approval() -> Test {
    let selected = operator()?;
    let held = Held::new(&selected)?;
    let mut election = elected()?;
    assert_eq!(held.approved_time(&election, &"ca".repeat(32))?, 10);
    assert!(held.approved_time(&election, &"ab".repeat(32)).is_err());
    election.term = 8;
    assert!(held.approved_time(&election, &"ca".repeat(32)).is_err());
    election.term = 7;
    election.leader = "https://other".into();
    assert!(held.approved_time(&election, &"ca".repeat(32)).is_err());
    Ok(())
}

#[test]
fn identical_approval_replacement_and_clock_regression_are_refused() -> Test {
    let selected = operator()?;
    let held = Held::new(&selected)?;
    selected.replaced.set(true);
    assert!(held.require_current().is_err());
    let held = Held::new(&selected)?;
    selected.now.set(Some(15));
    assert_eq!(held.require_current()?, 15);
    selected.now.set(Some(14));
    assert!(held.require_current().is_err());
    selected.now.set(None);
    assert!(held.require_current().is_err());
    assert!(Held::new(&selected).is_err());
    Ok(())
}

#[test]
fn future_empty_or_reused_key_approval_cannot_reach_a_signer() -> Test {
    let mut selected = operator()?;
    let election = elected()?;
    let digest = "ca".repeat(32);
    selected.now.set(Some(9));
    assert!(Held::new(&selected)?
        .approved_time(&election, &digest)
        .is_err());
    selected.now.set(Some(12));
    selected.cluster_key = selected
        .approvals
        .first()
        .ok_or("missing approval")?
        .1
        .clone();
    assert!(Held::new(&selected)?
        .approved_time(&election, &digest)
        .is_err());
    selected.approvals.clear();
    assert!(Held::new(&selected)?
        .approved_time(&election, &digest)
        .is_err());
    Ok(())
}
