use super::*;
use chio_kernel::AuthorityTrustedKeySnapshot;

fn first_commitment() -> Result<BudgetSnapshotAnchorCommitment, BudgetStoreError> {
    let mut body = BudgetSnapshotAnchorCommitment {
        schema: BUDGET_ANCHOR_SCHEMA.into(),
        commit_sequence: 1,
        previous_chain_digest: BUDGET_ANCHOR_GENESIS_DIGEST.into(),
        chain_digest: String::new(),
        anchor_set_digest: "a".repeat(64),
        leader_url: "https://leader.example".into(),
        election_term: 3,
        committed_at: 12,
        signer: KeyId::from_bytes([1; 32]),
    };
    body.chain_digest = budget_snapshot_anchor_chain_digest(&body)?;
    Ok(body)
}

#[test]
fn a_consistent_chain_digest_does_not_replace_the_approved_body() -> Result<(), BudgetStoreError> {
    let approved = first_commitment()?;
    let mut received = first_commitment()?;
    verify_anchor_link(&received, &approved, None)?;
    received.signer = KeyId::from_bytes([2; 32]);
    received.chain_digest = budget_snapshot_anchor_chain_digest(&received)?;
    assert_ne!(received.chain_digest, approved.chain_digest);
    assert!(verify_anchor_link(&received, &approved, None).is_err());

    let mut backdated = first_commitment()?;
    backdated.committed_at = 11;
    backdated.chain_digest = budget_snapshot_anchor_chain_digest(&backdated)?;
    assert!(verify_anchor_link(&backdated, &approved, None).is_err());
    Ok(())
}

#[test]
fn approved_links_still_require_a_continuous_chain_and_election() -> Result<(), BudgetStoreError> {
    let first = first_commitment()?;
    let mut second = first_commitment()?;
    second.commit_sequence = 2;
    second.committed_at = 14;
    second.previous_chain_digest.clone_from(&first.chain_digest);
    second.leader_url = "https://other.example".into();
    second.chain_digest = budget_snapshot_anchor_chain_digest(&second)?;
    assert!(verify_anchor_link(&second, &second, Some(&first)).is_err());
    second.election_term = 4;
    second.chain_digest = budget_snapshot_anchor_chain_digest(&second)?;
    verify_anchor_link(&second, &second, Some(&first))?;
    second.previous_chain_digest = BUDGET_ANCHOR_GENESIS_DIGEST.into();
    second.chain_digest = budget_snapshot_anchor_chain_digest(&second)?;
    assert!(verify_anchor_link(&second, &second, Some(&first)).is_err());
    Ok(())
}

#[test]
fn each_historical_issuer_must_still_be_live() -> Result<(), BudgetStoreError> {
    let current = KeyId::from_bytes([2; 32]);
    let mut authority = AuthoritySnapshot {
        key_id: current,
        generation: 2,
        rotated_at: 20,
        trusted_keys: vec![
            AuthorityTrustedKeySnapshot {
                key_id: KeyId::from_bytes([1; 32]),
                generation: 1,
                activated_at: 10,
                lifecycle: AuthorityKeyLifecycle::VerificationOnly {
                    issue_until: 20,
                    verify_until: 30,
                },
            },
            AuthorityTrustedKeySnapshot {
                key_id: current,
                generation: 2,
                activated_at: 20,
                lifecycle: AuthorityKeyLifecycle::Active,
            },
        ],
    };
    assert_eq!(issuer_deadline(&authority, 0, 20, 29)?, Some(30));
    assert_eq!(issuer_deadline(&authority, 1, 20, 30)?, None);
    for (index, committed, now) in [
        (0, 9, 29),
        (0, 21, 29),
        (0, 20, 30),
        (1, 31, 30),
        (2, 20, 30),
    ] {
        assert!(issuer_deadline(&authority, index, committed, now).is_err());
    }
    for lifecycle in [
        AuthorityKeyLifecycle::Retired { at: 20 },
        AuthorityKeyLifecycle::Revoked { at: 20 },
    ] {
        authority.trusted_keys[0].lifecycle = lifecycle;
        assert!(issuer_deadline(&authority, 0, 12, 29).is_err());
    }
    Ok(())
}
