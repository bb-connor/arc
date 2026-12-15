//! Key-log position arithmetic and key-status intervals only. These checks
//! establish no seal delegation or artifact inclusion.

use chio_core_types::{sha256, PublicKey, PUBLIC_KEY_LEN};
use chio_keyring::{
    ArtifactTimeAnchorKind, KeyRecord, KeyStatus, KeyringError, LogPosition, Result,
};

fn anchor(checkpoint_sequence: u64) -> ArtifactTimeAnchorKind {
    ArtifactTimeAnchorKind::KeyLogCheckpoint {
        checkpoint_sequence,
        checkpoint_hash: sha256(b"position boundary"),
    }
}

/// A key-log anchor refuses a receipt batch `tree_size` member by name.
fn assert_unknown_tree_size(decoded: serde_json::Result<ArtifactTimeAnchorKind>) {
    let refusal = decoded.err().map(|error| error.to_string());
    assert!(
        refusal
            .as_deref()
            .is_some_and(|message| message.starts_with("unknown field `tree_size`")),
        "{refusal:?}"
    );
}

#[test]
fn event_and_anchor_first_appear_one_leaf_after_the_zero_based_index() -> Result<()> {
    for (sequence, size) in [(0, 1), (1, 2), (u64::MAX - 1, u64::MAX)] {
        let position = LogPosition::including_sequence(sequence)?;
        assert_eq!(position.tree_size(), size);
        assert_eq!(
            anchor(sequence).position()?,
            LogPosition::from_tree_size(size)
        );
    }
    Ok(())
}

#[test]
fn unrepresentable_tree_size_is_neither_wrapped_nor_saturated() {
    assert!(matches!(
        LogPosition::including_sequence(u64::MAX),
        Err(KeyringError::NumericRange)
    ));
    assert!(matches!(
        anchor(u64::MAX).position(),
        Err(KeyringError::NumericRange)
    ));
}

fn record(status: KeyStatus) -> Result<KeyRecord> {
    // The public bytes fill the record only. No signer or trust policy is installed.
    let public_key = PublicKey::from_bytes(&[0; PUBLIC_KEY_LEN])?;
    let deactivated_position = match status {
        KeyStatus::Revoked | KeyStatus::Retired | KeyStatus::Suspended => {
            Some(LogPosition::including_sequence(u64::MAX - 1)?)
        }
        KeyStatus::Active | KeyStatus::VerificationOnly | KeyStatus::Pending => None,
    };
    Ok(KeyRecord {
        key_id: public_key.id(),
        public_key,
        status,
        activated_at: 10,
        activated_position: Some(LogPosition::including_sequence(u64::MAX - 3)?),
        deactivated_at: (status == KeyStatus::VerificationOnly).then_some(20),
        deactivated_position,
        verify_until: (status == KeyStatus::VerificationOnly).then_some(30),
    })
}

#[test]
fn activation_can_begin_at_the_last_representable_position() -> Result<()> {
    let mut key = record(KeyStatus::Active)?;
    key.activated_position = Some(LogPosition::including_sequence(u64::MAX - 1)?);
    assert!(!key.verifies_at(LogPosition::from_tree_size(u64::MAX - 1), 10));
    assert!(key.verifies_at(LogPosition::from_tree_size(u64::MAX), 10));
    Ok(())
}

#[test]
fn last_tree_size_excludes_revoked_retired_and_suspended_keys() -> Result<()> {
    for status in [KeyStatus::Revoked, KeyStatus::Retired, KeyStatus::Suspended] {
        let key = record(status)?;
        for (size, allowed) in [
            (u64::MAX - 3, false),
            (u64::MAX - 2, true),
            (u64::MAX - 1, true),
            (u64::MAX, false),
        ] {
            assert_eq!(
                key.verifies_at(LogPosition::from_tree_size(size), 10),
                allowed,
                "{status} at size {size}"
            );
        }
    }
    Ok(())
}

#[test]
fn verification_only_requires_both_exclusive_rotation_bounds() -> Result<()> {
    let position = LogPosition::including_sequence(u64::MAX - 3)?;
    let mut key = record(KeyStatus::VerificationOnly)?;
    for (stop, until) in [(20, 30), (30, 20), (20, 20)] {
        key.deactivated_at = Some(stop);
        key.verify_until = Some(until);
        assert!(!key.verifies_at(position, 9));
        assert!(key.verifies_at(position, 10));
        assert!(key.verifies_at(position, 19));
        assert!(!key.verifies_at(position, 20));
        assert!(!key.verifies_at(position, 30));
    }
    Ok(())
}

#[test]
fn omitted_rotation_bounds_never_restore_verification_authority() -> Result<()> {
    let position = LogPosition::including_sequence(u64::MAX - 3)?;
    for (stop, until) in [(None, Some(30)), (Some(20), None), (None, None)] {
        let mut record = record(KeyStatus::VerificationOnly)?;
        record.deactivated_at = stop;
        record.verify_until = until;
        let decoded: KeyRecord = serde_json::from_value(serde_json::to_value(&record)?)?;
        for time in [30, 31, 10, 19, 20] {
            assert!(
                !decoded.verifies_at(position, time),
                "{stop:?} {until:?} at {time}"
            );
        }
    }
    Ok(())
}

#[test]
fn missing_activation_never_opens_an_interval() -> Result<()> {
    let first = anchor(0).position()?;
    for status in [
        KeyStatus::Active,
        KeyStatus::VerificationOnly,
        KeyStatus::Revoked,
        KeyStatus::Retired,
        KeyStatus::Suspended,
        KeyStatus::Pending,
    ] {
        let mut key = record(status)?;
        key.activated_position = None;
        assert!(!key.verifies_at(first, 10), "{status}");
        key.activated_position = Some(first);
        assert!(
            !key.verifies_at(LogPosition::from_tree_size(0), 10),
            "{status}"
        );
        assert_eq!(
            key.verifies_at(first, 10),
            status != KeyStatus::Pending,
            "{status}"
        );
    }
    Ok(())
}

#[test]
fn receipt_batch_size_cannot_replace_or_override_the_key_log_sequence() -> Result<()> {
    // The outer receipt checkpoint's tree_size counts receipts in a batch.
    // The only position input on a key-log anchor is checkpoint_sequence.
    let checkpoint = anchor(7);
    let wire = serde_json::to_value(&checkpoint)?;
    let decoded: ArtifactTimeAnchorKind = serde_json::from_value(wire.clone())?;
    assert_eq!(decoded.position()?.tree_size(), 8);

    for count in [8, 13] {
        let mut mixed = wire.clone();
        mixed["tree_size"] = serde_json::json!(count);
        assert_unknown_tree_size(serde_json::from_value::<ArtifactTimeAnchorKind>(mixed));
        let replacement = serde_json::json!({
            "type": "key_log_checkpoint",
            "checkpoint_hash": sha256(b"position boundary"),
            "tree_size": count,
        });
        assert_unknown_tree_size(serde_json::from_value::<ArtifactTimeAnchorKind>(
            replacement,
        ));
    }
    Ok(())
}
