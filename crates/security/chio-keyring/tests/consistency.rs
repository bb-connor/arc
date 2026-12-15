//! Prefix proofs over real locally appended, operator-signed, witnessed heads.

use chio_keyring::{KeyringError, SignedKeyLogCheckpoint, SqliteKeyLogStore};
use chio_test_support::prelude::*;
use std::sync::Arc;

#[path = "support/log.rs"]
mod log_fixture;
mod support;

use log_fixture::LogFixture;
use support::{private_tempdir, trusted_temp_path};

fn two_heads(
    fixture: &LogFixture,
    path: &std::path::Path,
) -> (
    Arc<SqliteKeyLogStore>,
    SignedKeyLogCheckpoint,
    SignedKeyLogCheckpoint,
) {
    let store = fixture.store_with_genesis(path, 3_000);
    let genesis = store.load_events().test_unwrap().remove(0);
    fixture.append_witnessed(&store, &fixture.rotation(&genesis, 2_000));
    let mut rows = store.load_checkpoints().test_unwrap();
    let newer = rows.pop().test_unwrap().checkpoint;
    let older = rows.pop().test_unwrap().checkpoint;
    (store, older, newer)
}

/// An activated rotation head and a later suspend head over it. The derived log id
/// fixes the genesis, so a rewritten history differs from the rotation on.
fn rotated_heads(
    fixture: &LogFixture,
    path: &std::path::Path,
) -> (
    Arc<SqliteKeyLogStore>,
    SignedKeyLogCheckpoint,
    SignedKeyLogCheckpoint,
) {
    let store = fixture.store_with_genesis(path, 3_000);
    let genesis = store.load_events().test_unwrap().remove(0);
    let rotation = fixture.rotation(&genesis, 2_000);
    let rotated = fixture.append_witnessed(&store, &rotation);
    store
        .activate_rotation(
            &rotation.body.event_id,
            &rotated.checkpoint_hash().test_unwrap(),
            &fixture.operator,
        )
        .test_unwrap();
    let suspend = fixture.suspend(&rotation, &fixture.new.public_key(), 3_000);
    fixture.append_witnessed(&store, &suspend);
    // The stored rows carry the witness signatures the endpoints need.
    let mut rows = store.load_checkpoints().test_unwrap();
    let newer = rows.pop().test_unwrap().checkpoint;
    let retained = rows.pop().test_unwrap().checkpoint;
    (store, retained, newer)
}

#[test]
fn newer_key_log_head_that_rewrites_history_fails_verify_extends() {
    let directory = private_tempdir().test_unwrap();
    let original = LogFixture::new();
    let mut rewritten = LogFixture::new();
    // Same log, genesis, operator, bootstrap and witnesses. Only the rotated
    // subject changes, so each branch holds a legitimate rotation.
    rewritten.new = support::keypair(47);
    let (first, retained, next) =
        rotated_heads(&original, &trusted_temp_path(&directory, "first.sqlite"));
    let (second, fork, candidate) =
        rotated_heads(&rewritten, &trusted_temp_path(&directory, "second.sqlite"));
    assert_eq!(
        first.configuration_binding().test_unwrap(),
        second.configuration_binding().test_unwrap()
    );
    assert_ne!(retained.body.root_hash, fork.body.root_hash);
    first.verify_extends(&retained, &next).test_unwrap();
    second.verify_extends(&fork, &candidate).test_unwrap();
    assert!(matches!(
        second.verify_extends(&retained, &candidate),
        Err(KeyringError::InvalidCheckpoint(
            "key-log consistency proof failed"
        ))
    ));
}

#[test]
fn proof_requires_strict_growth_and_two_witnessed_local_bodies() {
    let directory = private_tempdir().test_unwrap();
    let fixture = LogFixture::new();
    let (store, older, newer) = two_heads(&fixture, &trusted_temp_path(&directory, "local.sqlite"));
    for (older, newer) in [(&newer, &older), (&older, &older)] {
        assert!(matches!(
            store.verify_extends(older, newer),
            Err(KeyringError::InvalidCheckpoint(
                "expected strict tree growth"
            ))
        ));
    }
    let mut pending = newer.clone();
    pending.witness_signatures.clear();
    assert!(matches!(
        store.verify_extends(&older, &pending),
        Err(KeyringError::InvalidWitnessActivation)
    ));
    let mut foreign = older.clone();
    foreign.body.log_id = chio_keyring::LogId::new("other.log").test_unwrap();
    assert!(matches!(
        store.verify_extends(&foreign, &newer),
        Err(KeyringError::IdentityMismatch)
    ));
    let mut invalid = newer.clone();
    invalid.body.checkpoint_sequence = u64::MAX;
    assert!(matches!(
        store.verify_extends(&older, &invalid),
        Err(KeyringError::NumericRange)
    ));

    // A valid proof over matching roots cannot establish local body identity.
    let other = fixture.store_with_genesis(&trusted_temp_path(&directory, "other.sqlite"), 3_050);
    let different = other.load_checkpoints().test_unwrap().remove(0).checkpoint;
    assert_eq!(different.body.root_hash, older.body.root_hash);
    assert_ne!(different.body.issued_at, older.body.issued_at);
    assert!(matches!(
        store.verify_extends(&different, &newer),
        Err(KeyringError::InvalidCheckpoint(
            "expected a witnessed local body"
        ))
    ));
}

#[test]
fn witnessed_growth_across_a_three_leaf_prefix() {
    let directory = private_tempdir().test_unwrap();
    let fixture = LogFixture::new();
    let store = fixture.store_with_genesis(&trusted_temp_path(&directory, "growth.sqlite"), 5_000);
    let genesis = store.load_events().test_unwrap().remove(0);
    let rotation = fixture.rotation(&genesis, 2_000);
    let checkpoint = fixture.append_witnessed(&store, &rotation);
    store
        .activate_rotation(
            &rotation.body.event_id,
            &checkpoint.checkpoint_hash().test_unwrap(),
            &fixture.operator,
        )
        .test_unwrap();
    let revoke = fixture.deactivation(
        &rotation,
        "event.revoke",
        &fixture.old.public_key(),
        chio_keyring::KeyLogOperation::Revoke,
        &fixture.new,
        5_000,
    );
    fixture.append_witnessed(&store, &revoke);
    let suspend = fixture.suspend(&revoke, &fixture.new.public_key(), 5_000);
    fixture.append_witnessed(&store, &suspend);

    // Verify a historical endpoint even with another event already stored.
    // With three as the old size the proof must reconstruct the old root.
    let rows = store.load_checkpoints().test_unwrap();
    let [_, two, three, four]: [chio_keyring::StoredCheckpoint; 4] = rows.try_into().test_unwrap();
    assert_eq!(two.checkpoint.body.tree_size, 2);
    assert_eq!(three.checkpoint.body.tree_size, 3);
    assert_eq!(four.checkpoint.body.tree_size, 4);
    store
        .verify_extends(&two.checkpoint, &three.checkpoint)
        .test_unwrap();
    store
        .verify_extends(&three.checkpoint, &four.checkpoint)
        .test_unwrap();
}

#[test]
fn pending_local_stage_refuses_either_endpoint_with_valid_witnesses() {
    let directory = private_tempdir().test_unwrap();
    let path = trusted_temp_path(&directory, "stage.sqlite");
    let (store, older, newer) = two_heads(&LogFixture::new(), &path);
    let writer = rusqlite::Connection::open(&path).test_unwrap();
    store.verify_extends(&older, &newer).test_unwrap();
    for endpoint in [&older, &newer] {
        let hash = endpoint.checkpoint_hash().test_unwrap().to_string();
        let change = |from: &str, to: &str| {
            let updated = writer.execute(
                "UPDATE key_checkpoints SET stage = ?1 WHERE stage = ?2 AND checkpoint_hash = ?3",
                [to, from, hash.as_str()],
            ).test_unwrap();
            assert_eq!(updated, 1);
        };
        change("witnessed", "pending");
        let rows = store.load_checkpoints().test_unwrap();
        let row = rows
            .iter()
            .find(|row| &row.checkpoint == endpoint)
            .test_unwrap();
        assert_eq!(row.stage, chio_keyring::CheckpointStage::Pending);
        assert!(matches!(
            store.verify_extends(&older, &newer),
            Err(KeyringError::InvalidCheckpoint(
                "expected a witnessed local body"
            ))
        ));
        change("pending", "witnessed");
        store.verify_extends(&older, &newer).test_unwrap();
    }
}
