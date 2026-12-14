use super::*;
use crate::authority::test_support::TestAuthorityHost;
use chio_core::capability::scope::{Operation, ToolGrant};
use std::num::NonZeroU64;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn scope() -> ChioScope {
    ChioScope {
        grants: vec![ToolGrant {
            server_id: "sample".into(),
            tool_name: "read".into(),
            operations: vec![Operation::Invoke],
            constraints: vec![],
            max_invocations: None,
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }],
        resource_grants: vec![],
        prompt_grants: vec![],
    }
}

#[test]
fn issued_token_verifies_only_under_independent_active_pin() -> TestResult {
    let host = TestAuthorityHost::new(13, 100)?;
    let subject = Keypair::from_seed(&[55; 32]).public_key();
    let expected = Keypair::from_seed(&[13; 32]).public_key();
    let enrollment = host.enrollment();
    let lease = AuthoritySigningLease::acquire(
        enrollment.observe_head()?.ok_or("no local publication")?,
        host.signers().as_ref(),
    )?;
    let now = UnixMillis::from_secs(101)?;
    let result = issue_bound(&lease, &subject, scope(), 60, now)?;
    assert_eq!(result.issuer, expected.id());
    assert_eq!(result.subject, subject.id());
    assert_eq!((result.issued_at, result.expires_at), (101, 161));
    assert!(result.verify_signature(&expected)?);
    assert!(!matches!(result.verify_signature(&subject), Ok(true)));
    assert!(issue_bound(&lease, &subject, scope(), 0, now).is_err());
    assert!(issue_bound(&lease, &subject, scope(), u64::MAX, now).is_err());
    Ok(())
}

struct Term(u64);

impl AuthorityRotationGuard for Term {
    fn require_current(&self, p: &AuthorityPublication) -> Result<(), AuthorityStoreError> {
        if self.0 != p.publication_id() {
            return Err(AuthorityStoreError::Fence("other test publication".into()));
        }
        Ok(())
    }
}

#[test]
fn signing_requires_exact_election_and_rotation_fence() -> TestResult {
    let host = TestAuthorityHost::new(14, 10)?;
    let enrollment = host.enrollment();
    let snapshot = &enrollment.anchor().snapshot;
    let head = enrollment.observe_head()?.ok_or("no local publication")?;
    let fresh = AuthorityClusterFence {
        leader_url: None,
        election_term: 0,
        updated_at: 0,
        authority_generation: 0,
        authority_rotated_at: 0,
    };
    check_election(&fresh, snapshot, &head)?;
    let elected = Arc::new(
        AuthorityPublication::new(&enrollment, snapshot.key_id, NonZeroU64::MIN)?
            .elected("leader-a".into(), NonZeroU64::new(7).ok_or("term")?)?,
    );
    let leader = elected.acquire(Box::new(Term(elected.publication_id())))?;
    let exact = AuthorityClusterFence {
        leader_url: Some("leader-a".into()),
        election_term: 7,
        updated_at: 11,
        authority_generation: snapshot.generation,
        authority_rotated_at: snapshot.rotated_at,
    };
    check_election(&exact, snapshot, &leader)?;
    assert!(check_election(&fresh, snapshot, &leader).is_err());
    assert!(check_election(&exact, snapshot, &head).is_err());
    for wrong in [
        AuthorityClusterFence {
            leader_url: Some("leader-b".into()),
            ..exact.clone()
        },
        AuthorityClusterFence {
            election_term: 8,
            ..exact.clone()
        },
        AuthorityClusterFence {
            authority_generation: 2,
            ..exact.clone()
        },
        AuthorityClusterFence {
            authority_rotated_at: 12,
            ..exact.clone()
        },
    ] {
        assert!(check_election(&wrong, snapshot, &leader).is_err());
    }
    Ok(())
}

#[test]
fn a_term_cannot_move_sideways_or_past_a_stale_generation() -> TestResult {
    let host = TestAuthorityHost::new(16, 100)?;
    let enrollment = host.enrollment();
    let snapshot = &enrollment.anchor().snapshot;
    let current = AuthorityClusterFence {
        leader_url: Some("leader".into()),
        election_term: 5,
        updated_at: 100,
        authority_generation: snapshot.generation,
        authority_rotated_at: snapshot.rotated_at,
    };
    current.require_transition(snapshot, "leader", 5)?;
    current.require_transition(snapshot, "other", 6)?;
    assert!(current.require_transition(snapshot, "other", 5).is_err());
    assert!(current.require_transition(snapshot, "leader", 4).is_err());
    assert!(!current.may_seed(snapshot, Some("leader"), 5));
    assert!(!current.may_seed(snapshot, None, 5));
    assert!(!current.may_seed(snapshot, Some("other"), 5));
    assert!(current.may_seed(snapshot, Some("other"), 6));
    for stale in [
        AuthorityClusterFence {
            authority_generation: 0,
            ..current.clone()
        },
        AuthorityClusterFence {
            authority_rotated_at: 99,
            ..current.clone()
        },
    ] {
        assert!(stale.require_transition(snapshot, "leader", 5).is_err());
        assert!(stale.require_transition(snapshot, "other", 6).is_err());
        assert!(stale.may_seed(snapshot, Some("leader"), 5));
        assert!(!stale.may_seed(snapshot, None, 5));
        assert!(!stale.may_seed(snapshot, Some("other"), 5));
    }
    Ok(())
}
