use super::*;
use crate::authority::test_support::TestAuthorityHost;
use chio_core::capability::scope::{Operation, ToolGrant};
use chio_security_types::clock::FixedClock;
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

pub(in crate::authority) fn elected_authority(
    path: &Path,
) -> Result<SqliteCapabilityAuthority, AuthorityStoreError> {
    let election = Some(("leader", NonZeroU64::new(7).ok_or_else(|| refused("term"))?));
    let host = TestAuthorityHost::with_elections(2, 10, election, election)?;
    let authority = SqliteCapabilityAuthority::provision(
        path,
        Arc::new(FixedClock::from_millis(13_000)),
        AuthorityEnvelopeClockPolicy::default(),
        host.enrollment(),
        Some(host.signers()),
    )?;
    assert!(authority.seed_cluster_fence(Some("leader"), 7)?);
    Ok(authority)
}

// Apply the same final-write faults to issuance, append and replay. The
// first two pass ordinary election and monotonic clock validation.
pub(in crate::authority) const AFTER_CLOCK_WRITE: [(&str, &str); 5] = [
    (
        "CREATE TEMP TRIGGER touch_fence AFTER UPDATE OF observed_ms ON main.authority_state
         BEGIN UPDATE authority_cluster_fence SET updated_at = updated_at + 1; END;",
        "authority signing state readback mismatch",
    ),
    (
        "CREATE TEMP TRIGGER lower_floor AFTER UPDATE OF observed_ms ON main.authority_state
         WHEN NEW.observed_ms = 13000
         BEGIN UPDATE authority_state SET observed_ms = observed_ms - 1; END;",
        "authority signing clock readback mismatch",
    ),
    (
        "CREATE TEMP TRIGGER change_term AFTER UPDATE OF observed_ms ON main.authority_state
         BEGIN UPDATE authority_cluster_fence SET election_term = election_term + 1; END;",
        "authority election differs from the enrolled signing head",
    ),
    (
        "CREATE TEMP TRIGGER move_head AFTER UPDATE OF observed_ms ON main.authority_state
         BEGIN UPDATE authority_state SET generation = generation + 1; END;",
        "local authority differs from authenticated history",
    ),
    (
        "CREATE TEMP TRIGGER replace_history AFTER UPDATE OF observed_ms ON main.authority_state
         BEGIN UPDATE authority_replication SET head_commitment = lower(hex(zeroblob(32))); END;",
        "authority head commitment differs from history",
    ),
];

#[test]
fn issuance_rolls_back_changes_at_the_clock_write_before_returning_a_token() -> TestResult {
    let (_dir, path) = chio_test_support::temp_sqlite_path("chio-authority-issuance");
    let authority = elected_authority(&path)?;
    let connection = SqliteCapabilityAuthority::open_connection(&authority.custody)?;
    let subject = Keypair::from_seed(&[55; 32]).public_key();
    let issuer = Keypair::from_seed(&[2; 32]).public_key();
    let original = replication::read_snapshot(&connection)?;
    let fence = authority.cluster_fence()?;
    let floor = lifecycle::persisted_time_floor(&connection)?;
    for (trigger, expected) in AFTER_CLOCK_WRITE {
        let result = test_fault::during(trigger, || {
            authority.issue_with_lease(&subject, scope(), 60)
        });
        assert!(matches!(result, Err(AuthorityStoreError::Fence(message)) if message == expected));
        assert_eq!(lifecycle::persisted_time_floor(&connection)?, floor);
        assert_eq!(replication::read_snapshot(&connection)?, original);
        assert_eq!(authority.cluster_fence()?, fence);
    }
    let token = authority.issue_with_lease(&subject, scope(), 60)?;
    assert_eq!(token.issuer, issuer.id());
    assert!(token.verify_signature(&issuer)?);
    Ok(())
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

fn export_body() -> Result<CanonicalBytes<CanonicalJsonWitness>, Box<dyn std::error::Error>> {
    Ok(CanonicalBytes::from_serializable(&serde_json::json!({
        "decision": "approve"
    }))?)
}

#[test]
fn a_capability_export_signs_under_the_enrolled_head_with_issuance_fencing() -> TestResult {
    let (_dir, path) = chio_test_support::temp_sqlite_path("chio-authority-export");
    let authority = elected_authority(&path)?;
    let connection = SqliteCapabilityAuthority::open_connection(&authority.custody)?;
    let issuer = Keypair::from_seed(&[2; 32]).public_key();
    let schema = "chio.underwriting.decision.v1";
    let canonical = export_body()?;
    let original = replication::read_snapshot(&connection)?;
    let floor = lifecycle::persisted_time_floor(&connection)?;
    for (trigger, expected) in AFTER_CLOCK_WRITE {
        let result = test_fault::during(trigger, || {
            authority.sign_export_with_lease(schema, &canonical)
        });
        assert!(matches!(result, Err(AuthorityStoreError::Fence(message)) if message == expected));
        assert_eq!(lifecycle::persisted_time_floor(&connection)?, floor);
        assert_eq!(replication::read_snapshot(&connection)?, original);
    }
    let outcome = authority.sign_capability_export(schema, &canonical)?;
    assert_eq!(outcome.public_key, issuer);
    chio_core::crypto::verify_wrapped_bytes(&issuer, schema, &canonical, &outcome.signature)?;
    Ok(())
}

#[test]
fn a_non_capability_export_schema_is_refused_before_any_lease() -> TestResult {
    let (_dir, path) = chio_test_support::temp_sqlite_path("chio-authority-export-refused");
    let authority = elected_authority(&path)?;
    let connection = SqliteCapabilityAuthority::open_connection(&authority.custody)?;
    let floor = lifecycle::persisted_time_floor(&connection)?;
    for schema in [
        "chio.credit.facility.v1",
        chio_core::capability::token::CHIO_CAPABILITY_SCHEMA,
    ] {
        let refused = authority.sign_capability_export(schema, &export_body()?);
        assert!(
            matches!(refused, Err(KernelError::CapabilityIssuanceDenied(_))),
            "{schema}"
        );
    }
    assert_eq!(lifecycle::persisted_time_floor(&connection)?, floor);
    Ok(())
}
