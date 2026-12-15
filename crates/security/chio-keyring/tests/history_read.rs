//! Historical reads expose local observations only, never seal admission.

use chio_core_types::{sign_wrapped, verify_wrapped};
use chio_keyring::{
    KeyringError, LogId, SqliteKeyLogStore, KEY_LOG_CHECKPOINT_SCHEMA,
    KEY_LOG_WITNESS_STATEMENT_SCHEMA,
};
use chio_test_support::prelude::*;
use rusqlite::Connection;
use std::sync::Arc;

#[path = "support/log.rs"]
mod log_fixture;
mod support;

use log_fixture::LogFixture;
use support::{private_tempdir, trusted_temp_path};

fn two_rows(fixture: &LogFixture, path: &std::path::Path) -> Arc<SqliteKeyLogStore> {
    let store = fixture.store_with_genesis(path, 3_000);
    let genesis = store.load_events().test_unwrap().remove(0);
    fixture.append_witnessed(&store, &fixture.rotation(&genesis, 2_000));
    store
}

#[test]
fn historical_read_selects_only_requested_sequence_and_predecessor() {
    let directory = private_tempdir().test_unwrap();
    let path = trusted_temp_path(&directory, "history.sqlite");
    let fixture = LogFixture::new();
    let store = two_rows(&fixture, &path);
    let policy = fixture.policy();
    let log = policy.log_id();
    let mut rows = store.load_checkpoints().test_unwrap();
    let newer = rows.pop().test_unwrap();
    let genesis = rows.pop().test_unwrap();
    assert_eq!(
        store.historical_checkpoint(log, 1).test_unwrap(),
        (newer, Some(genesis.clone()))
    );
    assert!(matches!(
        store.historical_checkpoint(log, 2),
        Err(KeyringError::InvalidCheckpoint(
            "historical checkpoint absent"
        ))
    ));
    assert!(matches!(
        store.historical_checkpoint(&LogId::new("foreign").test_unwrap(), 0),
        Err(KeyringError::IdentityMismatch)
    ));
    for sequence in [u64::MAX >> 1, u64::MAX] {
        assert!(matches!(
            store.historical_checkpoint(log, sequence),
            Err(KeyringError::NumericRange)
        ));
    }

    // An unrelated corrupt tail must not be decoded to answer an older query.
    let db = Connection::open(&path).test_unwrap();
    db.execute(
        "UPDATE key_checkpoints SET canonical_body=x'00' WHERE checkpoint_sequence=1",
        [],
    )
    .test_unwrap();
    assert!(matches!(
        store.historical_checkpoint(log, 1),
        Err(KeyringError::UntrustedInput(
            chio_core_types::canonical::UntrustedJsonError::Decode(_)
        ))
    ));
    assert_eq!(
        store.historical_checkpoint(log, 0).test_unwrap(),
        (genesis, None)
    );
}

#[test]
fn historical_read_requires_both_stages_and_witness_quorums() {
    let directory = private_tempdir().test_unwrap();
    let path = trusted_temp_path(&directory, "quorum.sqlite");
    let fixture = LogFixture::new();
    let store = two_rows(&fixture, &path);
    let policy = fixture.policy();
    let log = policy.log_id();
    let db = Connection::open(&path).test_unwrap();
    for sequence in [0, 1] {
        db.execute(
            "UPDATE key_checkpoints SET stage='pending' WHERE checkpoint_sequence=?1",
            [sequence],
        )
        .test_unwrap();
        assert!(matches!(
            store.historical_checkpoint(log, 1),
            Err(KeyringError::InvalidCheckpoint(
                "historical checkpoint pending"
            ))
        ));
        db.execute(
            "UPDATE key_checkpoints SET stage='witnessed' WHERE checkpoint_sequence=?1",
            [sequence],
        )
        .test_unwrap();
        store.historical_checkpoint(log, 1).test_unwrap();
    }
    db.execute(
        "DELETE FROM key_checkpoint_witnesses WHERE checkpoint_hash=(
            SELECT checkpoint_hash FROM key_checkpoints WHERE checkpoint_sequence=0
         )",
        [],
    )
    .test_unwrap();
    assert!(matches!(
        store.historical_checkpoint(log, 1),
        Err(KeyringError::InvalidWitnessActivation)
    ));
    db.execute(
        "DELETE FROM key_checkpoints WHERE checkpoint_sequence=0",
        [],
    )
    .test_unwrap();
    assert!(matches!(
        store.historical_checkpoint(log, 1),
        Err(KeyringError::InvalidCheckpoint(
            "historical checkpoint absent"
        ))
    ));
}

#[test]
fn historical_read_rejects_a_valid_but_substituted_predecessor() {
    let directory = private_tempdir().test_unwrap();
    let path = trusted_temp_path(&directory, "local.sqlite");
    let alternate = trusted_temp_path(&directory, "alternate.sqlite");
    let fixture = LogFixture::new();
    let store = two_rows(&fixture, &path);
    let policy = fixture.policy();
    let log = policy.log_id();
    // Same role, log and keys. An independently witnessed genesis at another
    // time is valid in isolation but is not the predecessor of this rotation.
    let other = fixture.store_with_genesis(&alternate, 2_900);
    let expected = other.historical_checkpoint(log, 0).test_unwrap();
    drop(other);
    let db = Connection::open(&path).test_unwrap();
    db.execute(
        "ATTACH DATABASE ?1 AS alternate",
        [alternate.to_str().test_unwrap()],
    )
    .test_unwrap();
    db.execute_batch("BEGIN;
        DELETE FROM key_checkpoint_witnesses WHERE checkpoint_hash=(SELECT checkpoint_hash FROM key_checkpoints WHERE checkpoint_sequence=0);
        DELETE FROM key_checkpoints WHERE checkpoint_sequence=0;
        INSERT INTO key_checkpoints SELECT * FROM alternate.key_checkpoints;
        INSERT INTO key_checkpoint_witnesses SELECT * FROM alternate.key_checkpoint_witnesses;
        COMMIT;").test_unwrap();
    assert_eq!(store.historical_checkpoint(log, 0).test_unwrap(), expected);
    assert!(matches!(
        store.historical_checkpoint(log, 1),
        Err(KeyringError::InvalidCheckpoint(
            "checkpoint predecessor mismatch"
        ))
    ));
}

/// Replace the second row with a fresh, fully authenticated envelope. Update
/// all redundant columns and witnesses so a metadata error cannot satisfy a
/// position or time assertion.
fn replace_successor(
    db: &mut Connection,
    fixture: &LogFixture,
    body: chio_keyring::KeyLogCheckpointBody,
) -> chio_keyring::Result<()> {
    // The production constructor refuses a missing predecessor. Build the
    // signed input directly to exercise the historical reader independently.
    let (outcome, _) = sign_wrapped(&fixture.operator, KEY_LOG_CHECKPOINT_SCHEMA, &body)?;
    let checkpoint = chio_keyring::SignedKeyLogCheckpoint {
        body,
        operator_key_id: outcome.public_key.id(),
        operator_signature: outcome.signature,
        witness_signatures: Vec::new(),
    };
    let hash = checkpoint.checkpoint_hash()?.to_string();
    let statement = serde_json::json!({
        "schema": KEY_LOG_WITNESS_STATEMENT_SCHEMA,
        "checkpoint_hash": checkpoint.checkpoint_hash()?,
    });
    let tx = db.transaction()?;
    assert_eq!(
        tx.execute(
            "DELETE FROM key_checkpoint_witnesses WHERE checkpoint_hash=(
                SELECT checkpoint_hash FROM key_checkpoints WHERE checkpoint_sequence=1
            )",
            [],
        )?,
        2
    );
    assert_eq!(
        tx.execute(
            "UPDATE key_checkpoints SET checkpoint_hash=?1, tree_size=?2, root_hash=?3,
                canonical_body=?4, operator_key_id=?5, operator_signature=?6
             WHERE checkpoint_sequence=1",
            rusqlite::params![
                hash,
                i64::try_from(checkpoint.body.tree_size).map_err(|_| KeyringError::NumericRange)?,
                checkpoint.body.root_hash.to_string(),
                checkpoint.canonical_body_bytes()?,
                checkpoint.operator_key_id.to_string(),
                checkpoint.operator_signature.to_text(),
            ],
        )?,
        1
    );
    for (id, signer) in log_fixture::WITNESS_IDS
        .iter()
        .zip(&fixture.witnesses)
        .take(2)
    {
        let (witness, _) = sign_wrapped(signer, KEY_LOG_WITNESS_STATEMENT_SCHEMA, &statement)?;
        tx.execute(
            "INSERT INTO key_checkpoint_witnesses (checkpoint_hash, witness_id, signature)
             VALUES (?1, ?2, ?3)",
            rusqlite::params![hash, *id, witness.signature.to_text()],
        )?;
    }
    tx.commit()?;
    Ok(())
}

#[test]
fn historical_read_refuses_signed_position_log_and_time_substitutions() -> chio_keyring::Result<()>
{
    let directory = private_tempdir()?;
    let path = trusted_temp_path(&directory, "signed.sqlite");
    let fixture = LogFixture::new();
    let store = two_rows(&fixture, &path);
    let policy = fixture.policy();
    let log = policy.log_id();
    let original = store.historical_checkpoint(log, 1)?.0.checkpoint.body;
    let mut db = Connection::open(&path)?;
    let mut install = |body| -> chio_keyring::Result<()> {
        replace_successor(&mut db, &fixture, body)?;
        // Verify the persisted envelope separately, even for cases the
        // indexed reader rejects before it reaches signature verification.
        let rows = store.load_checkpoints()?;
        let stored = &rows.last().test_unwrap().checkpoint;
        if stored.body.previous_checkpoint_hash.is_none() {
            let key = policy.operator_public_key();
            assert_eq!(stored.operator_key_id, key.id());
            verify_wrapped(
                key,
                KEY_LOG_CHECKPOINT_SCHEMA,
                &stored.body,
                &stored.operator_signature,
            )?;
            let statement = serde_json::json!({
                "schema": KEY_LOG_WITNESS_STATEMENT_SCHEMA,
                "checkpoint_hash": stored.checkpoint_hash()?,
            });
            assert_eq!(stored.witness_signatures.len(), 2);
            for (slot, witness) in stored.witness_signatures.iter().enumerate() {
                assert_eq!(witness.witness_id.as_str(), log_fixture::WITNESS_IDS[slot]);
                verify_wrapped(
                    &policy.witness_public_keys()[&witness.witness_id],
                    KEY_LOG_WITNESS_STATEMENT_SCHEMA,
                    &statement,
                    &witness.signature,
                )?;
            }
            assert!(matches!(
                stored.verify_operator(key),
                Err(KeyringError::InvalidCheckpoint(_))
            ));
        } else {
            stored.verify_operator(policy.operator_public_key())?;
            stored.verify_witnesses(policy.witness_public_keys())?;
        }
        Ok(())
    };

    let mut wrong_size = original.clone();
    wrong_size.tree_size = 3;
    let mut missing_link = original.clone();
    missing_link.previous_checkpoint_hash = None;
    for invalid in [wrong_size, missing_link] {
        install(invalid)?;
        assert!(matches!(
            store.historical_checkpoint(log, 1),
            Err(KeyringError::InvalidCheckpoint(
                "invalid historical checkpoint position"
            ))
        ));
    }

    let mut wrong_log = original.clone();
    wrong_log.log_id = LogId::new("log.other")?;
    install(wrong_log)?;
    assert!(matches!(
        store.historical_checkpoint(log, 1),
        Err(KeyringError::IdentityMismatch)
    ));

    // Fixed local time and predecessor are 3,000, allowed skew is 100.
    for time in [2_999, 3_101] {
        let mut invalid = original.clone();
        invalid.issued_at = time;
        install(invalid)?;
        assert!(matches!(
            store.historical_checkpoint(log, 1),
            Err(KeyringError::InvalidTimeOrdering)
        ));
    }
    for time in [3_100, 3_000] {
        let mut valid = original.clone();
        valid.issued_at = time;
        install(valid.clone())?;
        assert_eq!(
            store.historical_checkpoint(log, 1)?.0.checkpoint.body,
            valid
        );
    }
    Ok(())
}

#[test]
fn historical_read_authenticates_each_witness_against_its_exact_checkpoint(
) -> chio_keyring::Result<()> {
    let directory = private_tempdir()?;
    let path = trusted_temp_path(&directory, "witness.sqlite");
    let fixture = LogFixture::new();
    let store = two_rows(&fixture, &path);
    let policy = fixture.policy();
    let log = policy.log_id();
    let expected = store.historical_checkpoint(log, 1)?;
    let current = &expected.0.checkpoint;
    let previous = &expected.1.as_ref().test_unwrap().checkpoint;
    let db = Connection::open(&path)?;
    for (target, donor) in [(previous, current), (current, previous)] {
        let original = target.witness_signatures.first().test_unwrap();
        let foreign = donor.witness_signatures.first().test_unwrap();
        assert_eq!(original.witness_id, foreign.witness_id);
        let set_signature = |text: &str| -> chio_keyring::Result<()> {
            let changed = db.execute(
                "UPDATE key_checkpoint_witnesses SET signature=?1
                 WHERE checkpoint_hash=?2 AND witness_id=?3",
                rusqlite::params![
                    text,
                    target.checkpoint_hash()?.to_string(),
                    original.witness_id.as_str()
                ],
            )?;
            assert_eq!(changed, 1);
            Ok(())
        };
        set_signature(&foreign.signature.to_text())?;
        assert!(matches!(
            store.historical_checkpoint(log, 1),
            Err(KeyringError::InvalidSignature)
        ));
        // SQLite text length stops at NUL. The byte bound must still reject
        // before copying the oversized signature into Rust.
        set_signature(&format!("{}\0x", original.signature.to_text()))?;
        // KeyringError::Storage retains only Display. Obtain the exact column
        // diagnostic from SQLite itself and require a NULL at signature index 1.
        let bound_error = db
            .query_row(
                "SELECT witness_id, CASE WHEN length(CAST(signature AS BLOB)) <= ?3 THEN signature END
                 FROM key_checkpoint_witnesses WHERE checkpoint_hash = ?1 AND witness_id = ?2",
                rusqlite::params![
                    target.checkpoint_hash()?.to_string(),
                    original.witness_id.as_str(),
                    i64::try_from(chio_core_types::crypto::SIGNATURE_TEXT_LEN).map_err(|_| KeyringError::NumericRange)?
                ],
                |row| row.get::<_, String>(1),
            )
            .test_unwrap_err();
        assert!(matches!(
            &bound_error,
            rusqlite::Error::InvalidColumnType(1, _, rusqlite::types::Type::Null)
        ));
        assert!(matches!(
            store.historical_checkpoint(log, 1),
            Err(KeyringError::Storage(message)) if message == bound_error.to_string()
        ));
        set_signature(&original.signature.to_text())?;
        assert_eq!(store.historical_checkpoint(log, 1)?, expected);
    }
    Ok(())
}

#[test]
fn historical_read_refuses_noncanonical_predecessor_bytes() -> chio_keyring::Result<()> {
    let directory = private_tempdir()?;
    let path = trusted_temp_path(&directory, "encoding.sqlite");
    let fixture = LogFixture::new();
    let store = two_rows(&fixture, &path);
    let policy = fixture.policy();
    let log = policy.log_id();
    let expected = store.historical_checkpoint(log, 1)?;
    let canonical = expected
        .1
        .as_ref()
        .test_unwrap()
        .checkpoint
        .canonical_body_bytes()?;
    let mut padded = canonical.clone();
    padded.push(b' ');
    let db = Connection::open(&path)?;
    let update = "UPDATE key_checkpoints SET canonical_body=?1 WHERE checkpoint_sequence=0";
    assert_eq!(db.execute(update, [padded])?, 1);
    assert!(matches!(
        store.historical_checkpoint(log, 1),
        Err(KeyringError::UntrustedInput(
            chio_core_types::canonical::UntrustedJsonError::NonCanonical
        ))
    ));
    assert_eq!(db.execute(update, [canonical])?, 1);
    assert_eq!(store.historical_checkpoint(log, 1)?, expected);
    Ok(())
}
