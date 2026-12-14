//! Pure lifecycle checks. No signing custody, files or database are required.
use super::*;

const FIRST: KeyId = KeyId::from_bytes([1; 32]);
const SECOND: KeyId = KeyId::from_bytes([2; 32]);
const OTHER: KeyId = KeyId::from_bytes([3; 32]);

fn initial() -> AuthoritySnapshot {
    AuthoritySnapshot {
        key_id: FIRST,
        generation: 1,
        rotated_at: 100,
        trusted_keys: vec![AuthorityTrustedKeySnapshot {
            key_id: FIRST,
            generation: 1,
            activated_at: 100,
            lifecycle: AuthorityKeyLifecycle::Active,
        }],
    }
}

fn rotate() -> AuthorityLifecycleChange {
    AuthorityLifecycleChange::Rotate { verify_until: 110 }
}

#[test]
fn successor_must_advance_exactly_one_persistable_generation() -> Result<(), AuthorityStoreError> {
    let current = initial();
    let next = derive_successor(&current, &rotate(), SECOND, 2, 101)?;
    assert_eq!(next.key_id, SECOND);
    assert_eq!(next.generation, 2);
    for generation in [0, 1, 3, u64::MAX] {
        assert!(matches!(
            derive_successor(&current, &rotate(), SECOND, generation, 101),
            Err(AuthorityStoreError::Fence(message)) if message == "stale successor generation"
        ));
    }
    let mut exhausted = current;
    exhausted.generation = i64::MAX.unsigned_abs();
    assert!(matches!(
        derive_successor(&exhausted, &rotate(), SECOND, exhausted.generation + 1, 101),
        Err(AuthorityStoreError::Fence(message)) if message.contains("SQLite INTEGER range")
    ));
    exhausted.generation = u64::MAX;
    assert!(matches!(
        derive_successor(&exhausted, &rotate(), SECOND, 0, 101),
        Err(AuthorityStoreError::Fence(message)) if message == "authority generation exhausted"
    ));
    Ok(())
}

#[test]
fn missing_successor_cannot_fall_back_to_a_default_signer() {
    for change in [
        None,
        Some(rotate()),
        Some(AuthorityLifecycleChange::Retire { key_id: FIRST }),
        Some(AuthorityLifecycleChange::Revoke { key_id: FIRST }),
    ] {
        assert!(matches!(
            required_successor(change.as_ref(), None),
            Err(AuthorityStoreError::Fence(message)) if message == "a separately enrolled successor is required"
        ));
    }
}

#[test]
fn recovery_cannot_be_requested_as_an_ordinary_transition() {
    assert!(matches!(
        required_successor(Some(&AuthorityLifecycleChange::Recover), None),
        Err(AuthorityStoreError::Fence(message)) if message == "authority recovery is disabled"
    ));
    assert!(matches!(
        derive_successor(&initial(), &AuthorityLifecycleChange::Recover, SECOND, 2, 101),
        Err(AuthorityStoreError::Fence(message)) if message == "authority recovery is disabled"
    ));
}

#[test]
fn same_key_successor_is_only_valid_for_a_lifecycle_update() -> Result<(), AuthorityStoreError> {
    let current = initial();
    assert!(matches!(
        derive_successor(&current, &rotate(), FIRST, 2, 101),
        Err(AuthorityStoreError::Fence(message)) if message == "authority rotation reuses a key"
    ));
    let next = derive_successor(&current, &rotate(), SECOND, 2, 101)?;
    let retire = AuthorityLifecycleChange::Retire { key_id: FIRST };
    let revoke = AuthorityLifecycleChange::Revoke { key_id: FIRST };
    for change in [&retire, &revoke] {
        assert!(matches!(
            derive_successor(&next, change, OTHER, 3, 102),
            Err(AuthorityStoreError::Fence(message)) if message == "head removal requires an atomic successor"
        ));
    }
    let retired = derive_successor(&next, &retire, SECOND, 3, 102)?;
    let revoked = derive_successor(&retired, &revoke, SECOND, 4, 103)?;
    assert_eq!(revoked.key_id, SECOND);
    assert_eq!(revoked.generation, 4);
    for snapshot in [retired, revoked] {
        assert!(!issuer_permitted_at(&snapshot, &FIRST, 100, 104, None)?);
        assert!(issuer_permitted_at(&snapshot, &SECOND, 101, 104, None)?);
    }
    Ok(())
}

#[test]
fn stale_transition_and_out_of_range_deadlines_cannot_change_the_head() {
    let current = initial();
    assert!(matches!(
        derive_successor(&current, &rotate(), SECOND, 2, 99),
        Err(AuthorityStoreError::Fence(message)) if message == "authority lifecycle regresses time"
    ));
    for verify_until in [100, 102 + DEFAULT_ISSUER_VERIFICATION_GRACE_SECONDS] {
        let change = AuthorityLifecycleChange::Rotate { verify_until };
        assert!(matches!(
            derive_successor(&current, &change, SECOND, 2, 101),
            Err(AuthorityStoreError::Fence(message)) if message == "issuer verification deadline outside grace bound"
        ));
    }
    assert_eq!(current, initial());
}

#[test]
fn verification_deadlines_and_observer_expiry_are_exclusive() -> Result<(), AuthorityStoreError> {
    let rotated = derive_successor(&initial(), &rotate(), SECOND, 2, 101)?;
    assert!(issuer_permitted_at(&rotated, &FIRST, 101, 109, Some(110))?);
    assert!(!issuer_permitted_at(&rotated, &FIRST, 99, 109, None)?);
    assert!(!issuer_permitted_at(&rotated, &FIRST, 102, 109, None)?);
    assert!(!issuer_permitted_at(&rotated, &FIRST, 101, 110, None)?);
    assert!(!issuer_permitted_at(&rotated, &SECOND, 110, 109, None)?);
    for issuer in [SECOND, OTHER] {
        assert!(matches!(
            issuer_permitted_at(&rotated, &issuer, 101, 110, Some(110)),
            Err(AuthorityStoreError::Fence(message)) if message == "authority envelope expired during issuer check"
        ));
    }
    Ok(())
}

#[test]
fn broken_history_never_looks_like_an_unmanaged_issuer() -> Result<(), AuthorityStoreError> {
    let mut snapshot = initial();
    // Only the kernel's independently verified issuer set can grant membership.
    assert!(issuer_permitted_at(&snapshot, &OTHER, 100, 102, None)?);
    snapshot.trusted_keys.clear();
    assert!(matches!(
        issuer_permitted_at(&snapshot, &OTHER, 100, 102, None),
        Err(AuthorityStoreError::Fence(message)) if message == "invalid authority state bounds"
    ));
    Ok(())
}
