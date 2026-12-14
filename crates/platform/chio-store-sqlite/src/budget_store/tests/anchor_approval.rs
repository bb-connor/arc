//! An independently pinned, single-commitment budget anchor approval for
//! import tests. The issuer and the elected leader hold distinct Capability
//! keys, as the import path requires.

use super::*;
use chio_core::crypto::{
    sign_wrapped_for_identity, AuthorityRole, DisjointRoleKeys, Keypair, PublicKey, RoleSigner,
};
use chio_kernel::authority::lifecycle::AuthorityKeyLifecycle;
use chio_kernel::{AuthoritySnapshot, AuthorityTrustedKeySnapshot};

type AnchorResult<T> = Result<T, Box<dyn std::error::Error>>;

const COMMITMENT_SCHEMA: &str = "chio.budget-snapshot-anchor-commitment.v1";
const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub(crate) struct AnchorApproval {
    keys: DisjointRoleKeys,
    snapshot: AuthoritySnapshot,
    permitted: Vec<(BudgetSnapshotAnchorCommitment, PublicKey)>,
    leader_url: String,
    term: u64,
    issuer: Arc<Keypair>,
    leader: Arc<Keypair>,
    leader_key: PublicKey,
    at: u64,
}

impl BudgetAnchorAuthorization for AnchorApproval {
    fn policy(&self) -> &DisjointRoleKeys {
        &self.keys
    }
    fn authority(&self) -> &AuthoritySnapshot {
        &self.snapshot
    }
    fn commitments(&self) -> &[(BudgetSnapshotAnchorCommitment, PublicKey)] {
        &self.permitted
    }
    fn elected_leader(&self) -> (&str, u64, &PublicKey) {
        (&self.leader_url, self.term, &self.leader_key)
    }
    fn require_current(&self) -> Result<u64, BudgetStoreError> {
        Ok(self.at)
    }
}

impl AnchorApproval {
    /// Approve one commitment over `anchor_set_digest` at `committed_at`.
    pub(crate) fn new(
        anchor_set_digest: &str,
        leader_url: &str,
        term: u64,
        committed_at: u64,
    ) -> AnchorResult<Self> {
        let issuer = Arc::new(Keypair::generate());
        let leader = Arc::new(Keypair::generate());
        let issuer_key = issuer.public_key();
        let leader_key = leader.public_key();
        let activated_at = committed_at.checked_sub(1).ok_or("commit time too early")?;
        let snapshot = AuthoritySnapshot {
            key_id: issuer_key.id(),
            generation: 1,
            rotated_at: activated_at,
            trusted_keys: vec![AuthorityTrustedKeySnapshot {
                key_id: issuer_key.id(),
                generation: 1,
                activated_at,
                lifecycle: AuthorityKeyLifecycle::Active,
            }],
        };
        let keys = DisjointRoleKeys::from_pins([
            (AuthorityRole::Capability, issuer_key.clone()),
            (AuthorityRole::Capability, leader_key.clone()),
        ])?;
        let mut body = BudgetSnapshotAnchorCommitment {
            schema: COMMITMENT_SCHEMA.into(),
            commit_sequence: 1,
            previous_chain_digest: GENESIS.into(),
            chain_digest: String::new(),
            anchor_set_digest: anchor_set_digest.into(),
            leader_url: leader_url.into(),
            election_term: term,
            committed_at,
            signer: issuer_key.id(),
        };
        body.chain_digest = budget_snapshot_anchor_chain_digest(&body)?;
        Ok(Self {
            keys,
            snapshot,
            permitted: vec![(body, issuer_key)],
            leader_url: leader_url.into(),
            term,
            issuer,
            leader,
            leader_key,
            at: committed_at.checked_add(1).ok_or("commit time overflow")?,
        })
    }

    /// The approved chain, signed by the pinned issuer.
    pub(crate) fn chain(&self) -> AnchorResult<Vec<SignedBudgetSnapshotAnchorCommitment>> {
        let signer = RoleSigner::new(AuthorityRole::Capability, self.issuer.clone());
        self.permitted
            .iter()
            .map(|(body, issuer)| {
                let (outcome, _) =
                    sign_wrapped_for_identity(&signer, issuer, COMMITMENT_SCHEMA, body)?;
                Ok(SignedBudgetSnapshotAnchorCommitment {
                    body: body.clone(),
                    signature: outcome.signature,
                })
            })
            .collect()
    }

    /// The elected leader's Capability signer.
    pub(crate) fn leader_signer(&self) -> RoleSigner {
        RoleSigner::new(AuthorityRole::Capability, self.leader.clone())
    }

    /// The elected leader's raw key, for hand-built authenticators.
    pub(crate) fn leader(&self) -> &Keypair {
        &self.leader
    }
}
