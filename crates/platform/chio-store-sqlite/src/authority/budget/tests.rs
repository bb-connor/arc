use super::*;
use crate::budget_store::budget_snapshot_anchor_authenticator;
use chio_kernel::authority::lifecycle::AuthorityKeyLifecycle;
use std::cell::Cell;

type Check = Result<(), Box<dyn std::error::Error>>;

struct Approval {
    keys: DisjointRoleKeys,
    snapshot: AuthoritySnapshot,
    permitted: Vec<(BudgetSnapshotAnchorCommitment, PublicKey)>,
    leader: PublicKey,
    at: Cell<Option<u64>>,
}
impl BudgetAnchorAuthorization for Approval {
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
        ("leader", 7, &self.leader)
    }
    fn require_current(&self) -> Result<u64, BudgetStoreError> {
        self.at
            .get()
            .ok_or_else(|| BudgetStoreError::Invariant("approval withdrawn".into()))
    }
}
fn signer(n: u8) -> RoleSigner {
    RoleSigner::new(
        AuthorityRole::Capability,
        Arc::new(Keypair::from_seed(&[n; 32])),
    )
}
fn pin(n: u8) -> PublicKey {
    Keypair::from_seed(&[n; 32]).public_key()
}
fn approved() -> Result<Approval, Box<dyn std::error::Error>> {
    let issuer = pin(2);
    let leader = pin(3);
    let snapshot = AuthoritySnapshot {
        key_id: issuer.id(),
        generation: 1,
        rotated_at: 10,
        trusted_keys: vec![AuthorityTrustedKeySnapshot {
            key_id: issuer.id(),
            generation: 1,
            activated_at: 10,
            lifecycle: AuthorityKeyLifecycle::Active,
        }],
    };
    let keys = DisjointRoleKeys::from_pins([
        (AuthorityRole::Capability, issuer.clone()),
        (AuthorityRole::Capability, leader.clone()),
    ])?;
    let first = ApprovedHead {
        digest: &"ab".repeat(32),
        leader: "leader",
        term: 7,
        signer: issuer.id(),
    }
    .next(None, 11)?;
    let second = ApprovedHead {
        digest: &"cd".repeat(32),
        leader: "leader",
        term: 7,
        signer: issuer.id(),
    }
    .next(Some(&first), 12)?;
    Ok(Approval {
        keys,
        snapshot,
        permitted: vec![(first, issuer.clone()), (second, issuer)],
        leader,
        at: Cell::new(Some(13)),
    })
}
fn signed(
    body: &BudgetSnapshotAnchorCommitment,
    seed: u8,
) -> Result<SignedBudgetSnapshotAnchorCommitment, Box<dyn std::error::Error>> {
    let (signature, _) = sign_wrapped_for_identity(&signer(seed), &pin(seed), SCHEMA, body)?;
    Ok(SignedBudgetSnapshotAnchorCommitment {
        body: body.clone(),
        signature: signature.signature,
    })
}

#[test]
fn budget_authorization_covers_every_signature_and_the_exact_next_body() -> Check {
    let lease = approved()?;
    let first = &lease.permitted[0].0;
    let second = &lease.permitted[1].0;
    let prior = [signed(first, 2)?];
    let mut check = AnchorSelection::new(&lease)?;
    assert_eq!(check.authority(), &lease.snapshot);
    assert_eq!(
        check
            .policy()
            .resolve(AuthorityRole::Capability, &first.signer),
        Some(pin(2))
    );
    check.verify_proposed(&prior, second)?;
    assert!(check.verify_proposed(&[], second).is_err());
    assert!(check.verify_proposed(&[signed(first, 3)?], second).is_err());
    let another = ApprovedHead {
        digest: &second.anchor_set_digest,
        leader: "leader",
        term: 8,
        signer: second.signer,
    };
    assert!(!another.matches(second));
    assert!(check
        .verify_proposed(&prior, &another.next(Some(first), 12)?)
        .is_err());
    let chain = [signed(first, 2)?, signed(second, 2)?];
    assert_eq!(check.verify_commitments(&chain)?, second);
    let mut altered = chain.clone();
    altered[1] = signed(second, 3)?;
    assert!(check.verify_commitments(&altered).is_err());
    assert!(budget_snapshot_anchor_authenticator(&signer(2), &chain, &lease).is_err());
    let signature = budget_snapshot_anchor_authenticator(&signer(3), &chain, &lease)?;
    assert_eq!(Signature::from_text(&signature)?.to_text(), signature);
    lease.at.set(Some(12));
    assert!(check.require_current().is_err());
    lease.at.set(None);
    assert!(check.verify_commitments(&chain).is_err());
    assert!(check.verify_proposed(&prior, second).is_err());
    assert!(budget_snapshot_anchor_authenticator(&signer(3), &chain, &lease).is_err());
    Ok(())
}

#[test]
fn budget_retries_match_only_the_same_leader_term_issuer_and_digest() -> Check {
    let approval = approved()?;
    let (first, issuer) = &approval.permitted[0];
    let request = ApprovedHead {
        digest: &first.anchor_set_digest,
        leader: "leader",
        term: 7,
        signer: issuer.id(),
    };
    assert!(request.matches(first));
    for differing in [
        BudgetSnapshotAnchorCommitment {
            leader_url: "different".into(),
            ..first.clone()
        },
        BudgetSnapshotAnchorCommitment {
            election_term: 8,
            ..first.clone()
        },
        BudgetSnapshotAnchorCommitment {
            signer: pin(3).id(),
            ..first.clone()
        },
        BudgetSnapshotAnchorCommitment {
            anchor_set_digest: "ef".repeat(32),
            ..first.clone()
        },
    ] {
        assert!(!request.matches(&differing));
    }
    let overflow = BudgetSnapshotAnchorCommitment {
        commit_sequence: u64::MAX,
        ..first.clone()
    };
    assert!(request.next(Some(&overflow), 13).is_err());
    Ok(())
}
