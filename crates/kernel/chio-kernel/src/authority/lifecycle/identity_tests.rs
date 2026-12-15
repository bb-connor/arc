use super::{
    apply_lifecycle_change, issuer_is_live, AuthorityKeyLifecycle as Lifecycle,
    AuthorityLifecycleChange as Change, AuthoritySnapshot, AuthorityStoreError,
    AuthorityTrustedKeySnapshot, KeyId, DEFAULT_ISSUER_VERIFICATION_GRACE_SECONDS,
};
use serde_json::json;

// Deliberately out of lexical order. History follows activation, not key order.
const FIRST: KeyId = KeyId::from_bytes([0xda; 32]);
const SECOND: KeyId = KeyId::from_bytes([0x13; 32]);
const THIRD: KeyId = KeyId::from_bytes([0xbc; 32]);
const DEADLINE: u64 = 110 + DEFAULT_ISSUER_VERIFICATION_GRACE_SECONDS;
const ROTATE: Change = Change::Rotate {
    verify_until: DEADLINE,
};

// Assert the exact lifecycle fence that refused, not just that one did.
#[track_caller]
fn assert_refused<T: std::fmt::Debug>(result: Result<T, AuthorityStoreError>, expected: &str) {
    assert!(
        matches!(&result, Err(AuthorityStoreError::Fence(message)) if message == expected),
        "expected fence {expected:?}, got {result:?}"
    );
}

// Serde reports its rule only as text; assert that text names the rule.
#[track_caller]
fn assert_wire_rejects<T: std::fmt::Debug>(result: Result<T, serde_json::Error>, expected: &str) {
    match result {
        Err(error) => assert!(
            error.to_string().contains(expected),
            "expected {expected:?}, got {error}"
        ),
        Ok(value) => panic!("accepted {value:?}, expected {expected:?}"),
    }
}

fn initial() -> AuthoritySnapshot {
    AuthoritySnapshot {
        key_id: FIRST,
        generation: 1,
        rotated_at: 100,
        trusted_keys: vec![AuthorityTrustedKeySnapshot {
            key_id: FIRST,
            generation: 1,
            activated_at: 100,
            lifecycle: Lifecycle::Active,
        }],
    }
}

#[test]
fn snapshot_requires_canonical_ids_at_head_and_in_history() -> Result<(), serde_json::Error> {
    let wire = json!({
        "keyId": "da".repeat(32), "generation": 1, "rotatedAt": 100,
        "trustedKeys": [{
            "keyId": "da".repeat(32), "generation": 1, "activatedAt": 100,
            "lifecycle": { "state": "active" }
        }]
    });
    assert_eq!(serde_json::to_value(initial())?, wire);
    assert_eq!(
        serde_json::from_value::<AuthoritySnapshot>(wire.clone())?,
        initial()
    );
    for history in [false, true] {
        for (field, invalid, rule) in [
            (
                "publicKeyHex",
                "da".repeat(32),
                "unknown field `publicKeyHex`",
            ),
            ("keyId", "DA".repeat(32), "key id must be lowercase hex"),
            (
                "keyId",
                "da".repeat(31),
                "expected 64 lowercase hex characters, got 62",
            ),
        ] {
            let mut changed = wire.clone();
            let entry = if history {
                &mut changed["trustedKeys"][0]
            } else {
                &mut changed
            };
            entry[field] = json!(invalid);
            assert_wire_rejects(serde_json::from_value::<AuthoritySnapshot>(changed), rule);
        }
    }
    Ok(())
}

#[test]
fn removal_targets_accept_only_key_id() -> Result<(), serde_json::Error> {
    for (operation, change) in [
        ("retire", Change::Retire { key_id: FIRST }),
        ("revoke", Change::Revoke { key_id: FIRST }),
    ] {
        let mut wire = json!({"operation": operation, "keyId": "da".repeat(32)});
        assert_eq!(serde_json::to_value(&change)?, wire);
        assert_eq!(serde_json::from_value::<Change>(wire.clone())?, change);
        wire["publicKeyHex"] = json!("13".repeat(32));
        assert_wire_rejects(
            serde_json::from_value::<Change>(wire),
            "unknown field `publicKeyHex`",
        );
        let legacy = json!({"operation": operation, "publicKeyHex": "da".repeat(32)});
        assert_wire_rejects(
            serde_json::from_value::<Change>(legacy),
            "unknown field `publicKeyHex`",
        );
    }
    Ok(())
}

#[test]
fn rotation_preserves_history_and_exact_grace_bounds() -> Result<(), AuthorityStoreError> {
    let previous = initial();
    let next = apply_lifecycle_change(&previous, &ROTATE, SECOND, 110)?;
    assert_eq!(
        (next.key_id, next.generation, next.rotated_at),
        (SECOND, 2, 110)
    );
    assert_eq!(next.trusted_keys.len(), 2);
    assert_eq!(next.trusted_keys[0].key_id, FIRST);
    assert_eq!(next.trusted_keys[1].key_id, SECOND);
    assert!(issuer_is_live(&next, 0, Some(110), DEADLINE - 1)?);
    assert!(!issuer_is_live(&next, 0, Some(111), DEADLINE - 1)?);
    assert!(!issuer_is_live(&next, 0, Some(110), DEADLINE)?);
    assert!(issuer_is_live(&next, 1, Some(110), DEADLINE)?);
    for verify_until in [109, DEADLINE + 1] {
        let invalid = Change::Rotate { verify_until };
        assert_refused(
            apply_lifecycle_change(&previous, &invalid, SECOND, 110),
            "issuer verification deadline outside grace bound",
        );
    }
    Ok(())
}

#[test]
fn only_historical_ids_can_be_retired_or_revoked() -> Result<(), AuthorityStoreError> {
    let rotated = apply_lifecycle_change(&initial(), &ROTATE, SECOND, 110)?;
    for (key_id, rule) in [
        (SECOND, "head removal requires an atomic successor"),
        (THIRD, "unknown issuer"),
    ] {
        for change in [Change::Retire { key_id }, Change::Revoke { key_id }] {
            assert_refused(apply_lifecycle_change(&rotated, &change, SECOND, 111), rule);
        }
    }
    let retire = Change::Retire { key_id: FIRST };
    let revoke = Change::Revoke { key_id: FIRST };
    assert_refused(
        apply_lifecycle_change(&rotated, &retire, THIRD, 111),
        "head removal requires an atomic successor",
    );
    let retired = apply_lifecycle_change(&rotated, &retire, SECOND, 111)?;
    assert_eq!(
        retired.trusted_keys[0].lifecycle,
        Lifecycle::Retired { at: 111 }
    );
    assert_refused(
        apply_lifecycle_change(&retired, &retire, SECOND, 112),
        "issuer lifecycle is already terminal",
    );
    let revoked = apply_lifecycle_change(&retired, &revoke, SECOND, 112)?;
    assert_eq!(
        revoked.trusted_keys[0].lifecycle,
        Lifecycle::Revoked { at: 112 }
    );
    assert_eq!(revoked.trusted_keys[1], rotated.trusted_keys[1]);
    assert_eq!((revoked.key_id, revoked.generation), (SECOND, 4));
    for change in [retire, revoke] {
        assert_refused(
            apply_lifecycle_change(&revoked, &change, SECOND, 113),
            "issuer lifecycle is already terminal",
        );
    }
    Ok(())
}

#[test]
fn recovery_requires_fresh_identity_and_revokes_all_prior_ids() -> Result<(), AuthorityStoreError> {
    let rotated = apply_lifecycle_change(&initial(), &ROTATE, SECOND, 110)?;
    for key in [FIRST, SECOND] {
        for change in [Change::Recover, ROTATE] {
            assert_refused(
                apply_lifecycle_change(&rotated, &change, key, 110),
                "authority rotation reuses a key",
            );
        }
    }
    assert_refused(
        apply_lifecycle_change(&rotated, &Change::Recover, THIRD, 109),
        "authority lifecycle regresses time",
    );
    let recovered = apply_lifecycle_change(&rotated, &Change::Recover, THIRD, 111)?;
    assert_eq!((recovered.key_id, recovered.generation), (THIRD, 3));
    assert_eq!(recovered.trusted_keys.len(), 3);
    for (index, id) in [FIRST, SECOND].into_iter().enumerate() {
        assert_eq!(recovered.trusted_keys[index].key_id, id);
        assert_eq!(
            recovered.trusted_keys[index].lifecycle,
            Lifecycle::Revoked { at: 111 }
        );
        assert!(!issuer_is_live(&recovered, index, None, 111)?);
    }
    assert!(issuer_is_live(&recovered, 2, None, 111)?);
    Ok(())
}

#[test]
fn recovery_checks_previous_history_and_successor_generation_bounds(
) -> Result<(), AuthorityStoreError> {
    let rotated = apply_lifecycle_change(&initial(), &ROTATE, SECOND, 110)?;
    // A recovery overwrites every lifecycle. It must still reject a bad predecessor.
    let mut conflicting = rotated.clone();
    conflicting.trusted_keys[0].lifecycle = Lifecycle::Active;
    assert_refused(
        apply_lifecycle_change(&conflicting, &Change::Recover, THIRD, 111),
        "invalid issuer lifecycle",
    );

    let mut exhausted = rotated;
    exhausted.generation = i64::MAX.unsigned_abs() - 1;
    let last = apply_lifecycle_change(&exhausted, &Change::Recover, THIRD, 111)?;
    assert_eq!(last.generation, i64::MAX.unsigned_abs());
    let fresh = KeyId::from_bytes([0xdd; 32]);
    assert_refused(
        apply_lifecycle_change(&last, &Change::Recover, fresh, 112),
        "invalid authority state bounds",
    );
    Ok(())
}
