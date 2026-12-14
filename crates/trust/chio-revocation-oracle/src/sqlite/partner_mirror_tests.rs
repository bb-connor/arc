use chio_test_support::prelude::*;

use super::*;
use crate::{
    EpochRootAuthority, InMemoryRevocationOracle, PassportRevocationLeafKind, RevocationFeedPin,
    RevocationOracle, MAX_REVOCATION_SUBJECT_BYTES,
};

type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

fn leaf(seq: u64, subject: &str) -> PassportRevocationLeaf {
    PassportRevocationLeaf {
        seq,
        kind: PassportRevocationLeafKind::Passport,
        subject: subject.to_owned(),
    }
}

fn pin() -> RevocationFeedPin {
    RevocationFeedPin::new(chio_core_types::Keypair::from_seed(&[1; 32]).public_key())
}

fn signed(root: EpochRoot) -> VerifiedEpochRoot {
    let signed = EpochRootAuthority::from_seed_text(&"01".repeat(32))
        .test_unwrap()
        .sign(&root)
        .test_unwrap();
    verify_epoch_root(&signed, &pin()).test_unwrap()
}

fn partner_root(leaves: &[PassportRevocationLeaf], issued_at_unix_ms: u64) -> VerifiedEpochRoot {
    let mut tree = InMemoryRevocationOracle::new();
    for leaf in leaves {
        tree.insert(leaf.to_revocation_key(), 1_000).test_unwrap();
    }
    let mut root = tree.current_root();
    root.issued_at_unix_ms = issued_at_unix_ms;
    signed(root)
}

#[test]
fn a_mirror_stamped_for_another_partner_is_refused() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("mirror.sqlite3");
    SqlitePartnerMirror::open(&path, "alpha")?;
    assert!(matches!(
        SqlitePartnerMirror::open(&path, "bravo"),
        Err(PartnerMirrorError::PartnerMismatch { expected, found })
            if expected == "bravo" && found == "alpha"
    ));
    Ok(())
}

#[test]
fn a_refused_apply_leaves_the_tree_and_the_accepted_root_unchanged() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut mirror = SqlitePartnerMirror::open(&dir.path().join("mirror.sqlite3"), "alpha")?;
    let first = [leaf(1, "passport-a")];
    let accepted = partner_root(&first, 2_000);
    mirror.apply(&accepted, &first, 2_000)?;

    let next = [
        leaf(1, "passport-a"),
        leaf(2, "passport-b"),
        leaf(3, "passport-c"),
    ];
    let offered = partner_root(&next, 3_000);
    assert_eq!(
        mirror.apply(&offered, &[leaf(3, "passport-c")], 3_000),
        Err(PartnerMirrorRefusal::OutOfSequence { seq: 3, have: 1 }.into())
    );
    assert_eq!(
        mirror.apply(&offered, &next[1..2], 3_000),
        Err(PartnerMirrorRefusal::RootMismatch {
            epoch: offered.root().epoch
        }
        .into())
    );
    let view = mirror.view(&[leaf(2, "passport-b").to_revocation_key()], &pin())?;
    assert_eq!(view.accepted.as_ref(), Some(&accepted));
    assert!(view.tree.same_tree(accepted.root()));
    assert_eq!(view.revoked, None);

    mirror.apply(&offered, &next[1..], 3_000)?;
    assert_eq!(mirror.read_accepted(&pin())?, Some(offered));
    Ok(())
}

#[test]
fn a_conflicting_root_is_recorded_once_with_the_accepted_root() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut mirror = SqlitePartnerMirror::open(&dir.path().join("mirror.sqlite3"), "alpha")?;
    let first = [leaf(1, "passport-a")];
    let accepted = partner_root(&first, 2_000);
    mirror.apply(&accepted, &first, 2_000)?;

    let mut rolled_back = accepted.root().clone();
    rolled_back.issued_at_unix_ms = 1_500;
    let offered = signed(rolled_back);
    let refusal = PartnerMirrorRefusal::AttestationRollback {
        accepted: 2_000,
        offered: 1_500,
    };
    assert_eq!(
        mirror.apply(&offered, &[], 3_000),
        Err(refusal.clone().into())
    );
    let reason = refusal.to_string();
    assert_eq!(
        mirror.record_conflict(&reason, &offered, 3_000)?,
        ConflictRecord::Recorded
    );
    assert_eq!(
        mirror.record_conflict(&reason, &offered, 4_000)?,
        ConflictRecord::AlreadyRecorded
    );
    assert_eq!(
        mirror.conflicts()?,
        vec![PartnerMirrorConflict {
            observed_at_unix_ms: 3_000,
            reason,
            accepted_root: Some(accepted.signed().clone()),
            body_ref: offered.body_ref(),
            signer: offered.signer(),
            offered_root: offered.signed().clone(),
        }]
    );
    Ok(())
}

#[test]
fn a_reopened_mirror_keeps_its_accepted_root_tree_and_conflicts() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("mirror.sqlite3");
    let first = [leaf(1, "passport-a")];
    let accepted = partner_root(&first, 2_000);
    let mut stale = accepted.root().clone();
    stale.issued_at_unix_ms = 1_500;
    let offered = signed(stale);
    {
        let mut mirror = SqlitePartnerMirror::open(&path, "alpha")?;
        mirror.apply(&accepted, &first, 2_000)?;
        mirror.record_conflict("rollback", &offered, 3_000)?;
    }

    let reopened = SqlitePartnerMirror::open(&path, "alpha")?;
    let view = reopened.view(&[leaf(1, "passport-a").to_revocation_key()], &pin())?;
    assert_eq!(view.accepted.as_ref(), Some(&accepted));
    assert!(view.tree.same_tree(accepted.root()));
    assert_eq!(
        view.revoked,
        Some(leaf(1, "passport-a").to_revocation_key())
    );
    assert_eq!(
        reopened.conflicts()?,
        vec![PartnerMirrorConflict {
            observed_at_unix_ms: 3_000,
            reason: "rollback".to_owned(),
            accepted_root: Some(accepted.signed().clone()),
            body_ref: offered.body_ref(),
            signer: offered.signer(),
            offered_root: offered.signed().clone(),
        }]
    );
    Ok(())
}

#[test]
fn a_tree_written_outside_the_mirror_refuses_every_apply() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("mirror.sqlite3");
    let mut mirror = SqlitePartnerMirror::open(&path, "alpha")?;
    let first = [leaf(1, "passport-a")];
    let accepted = partner_root(&first, 2_000);
    mirror.apply(&accepted, &first, 2_000)?;
    SqliteRevocationOracle::open(&path)?
        .revoke(leaf(2, "passport-b").to_revocation_key(), 2_500)?;

    let next = [leaf(1, "passport-a"), leaf(2, "passport-b")];
    assert_eq!(
        mirror.apply(&partner_root(&next, 3_000), &next[1..], 3_000),
        Err(PartnerMirrorRefusal::Diverged.into())
    );
    assert_eq!(mirror.read_accepted(&pin())?, Some(accepted));
    Ok(())
}

#[test]
fn a_tampered_stored_root_is_refused_as_corrupt() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("mirror.sqlite3");
    let mut mirror = SqlitePartnerMirror::open(&path, "alpha")?;
    let first = [leaf(1, "passport-a")];
    let accepted = partner_root(&first, 2_000);
    mirror.apply(&accepted, &first, 2_000)?;
    let mut stale = accepted.root().clone();
    stale.issued_at_unix_ms = 1_500;
    mirror.record_conflict("rollback", &signed(stale), 3_000)?;

    let raw = rusqlite::Connection::open(&path)?;
    raw.execute(
        "UPDATE chio_partner_revocation_conflicts SET offered_root = '{}'",
        [],
    )?;
    assert!(matches!(
        mirror.conflicts(),
        Err(SqliteRevocationOracleError::CorruptRecord(_))
    ));
    raw.execute(
        "UPDATE chio_partner_revocation_mirror SET signed_root = '{\"root\":null}'",
        [],
    )?;
    assert!(matches!(
        mirror.read_accepted(&pin()),
        Err(PartnerMirrorError::Store(
            SqliteRevocationOracleError::CorruptRecord(_)
        ))
    ));
    assert!(matches!(
        mirror.apply(&accepted, &[], 4_000),
        Err(PartnerMirrorError::Store(
            SqliteRevocationOracleError::CorruptRecord(_)
        ))
    ));
    Ok(())
}

#[test]
fn an_apply_against_a_held_write_lock_fails_and_commits_nothing() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("mirror.sqlite3");
    let mut mirror = SqlitePartnerMirror::open(&path, "alpha")?;
    let first = [leaf(1, "passport-a")];
    let offered = partner_root(&first, 2_000);

    mirror.oracle.set_busy_timeout(std::time::Duration::ZERO)?;
    let blocker = rusqlite::Connection::open(&path)?;
    blocker.execute_batch("BEGIN IMMEDIATE")?;
    assert!(matches!(
        mirror.apply(&offered, &first, 2_000),
        Err(PartnerMirrorError::Store(
            SqliteRevocationOracleError::Storage(_)
        ))
    ));
    blocker.execute_batch("ROLLBACK")?;

    assert_eq!(mirror.read_accepted(&pin())?, None);
    assert_eq!(mirror.view(&[], &pin())?.tree.leaf_count, 0);
    mirror.apply(&offered, &first, 2_000)?;
    assert_eq!(mirror.read_accepted(&pin())?, Some(offered));
    Ok(())
}

#[test]
fn an_oversized_leaf_subject_is_refused_and_commits_nothing() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut mirror = SqlitePartnerMirror::open(&dir.path().join("mirror.sqlite3"), "alpha")?;
    let oversized = [leaf(1, &"x".repeat(MAX_REVOCATION_SUBJECT_BYTES + 1))];
    let offered = partner_root(&[leaf(1, "passport-a")], 2_000);
    assert_eq!(
        mirror.apply(&offered, &oversized, 2_000),
        Err(PartnerMirrorRefusal::SubjectTooLong { seq: 1 }.into())
    );
    assert_eq!(mirror.read_accepted(&pin())?, None);
    assert_eq!(mirror.view(&[], &pin())?.tree.leaf_count, 0);
    Ok(())
}

#[test]
fn revocation_page_whose_leaves_do_not_rebuild_the_signed_root_is_refused() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut mirror = SqlitePartnerMirror::open(&dir.path().join("mirror"), "alpha")?;
    let root = partner_root(&[leaf(1, "a")], 10);
    assert_eq!(
        mirror.apply(&root, &[leaf(1, "b")], 10),
        Err(PartnerMirrorRefusal::RootMismatch { epoch: 1 }.into())
    );
    assert!(mirror.read_accepted(&pin())?.is_none());
    Ok(())
}

#[test]
fn conflict_log_keys_by_root_body_not_signature() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut mirror = SqlitePartnerMirror::open(&dir.path().join("mirror"), "alpha")?;
    let leaves = [leaf(1, "a")];
    mirror.apply(&partner_root(&leaves, 10), &leaves, 10)?;
    let mut retained = Vec::new();
    for observed in 11..=13 {
        let conflict = partner_root(&[leaf(1, "b")], 10);
        assert_eq!(
            mirror.apply(&conflict, &[], observed),
            Err(PartnerMirrorRefusal::Equivocation { epoch: 1 }.into())
        );
        let outcome = mirror.record_conflict("equivocation", &conflict, observed)?;
        if observed == 11 {
            assert_eq!(outcome, ConflictRecord::Recorded);
            retained = mirror.conflicts()?;
            assert_eq!(retained.len(), 1);
            assert_eq!(&retained[0].offered_root, conflict.signed());
        } else {
            assert_eq!(outcome, ConflictRecord::AlreadyRecorded);
            assert_eq!(mirror.conflicts()?, retained);
        }
    }
    assert_eq!(mirror.conflicts()?.len(), 1);
    Ok(())
}

#[test]
fn inconsistent_conflict_identity_is_refused_on_listing_and_matching_replay() -> TestResult {
    use rusqlite::types::Value;

    let offered = partner_root(&[leaf(1, "b")], 10);
    let other_body = partner_root(&[leaf(1, "c")], 10);
    let other_pin =
        RevocationFeedPin::new(chio_core_types::Keypair::from_seed(&[2; 32]).public_key());
    let other_authority = EpochRootAuthority::from_seed_text(&"02".repeat(32))?;
    let other_signer = verify_epoch_root(&other_authority.sign(offered.root())?, &other_pin)?;
    assert_ne!(other_body.body_ref(), offered.body_ref());
    assert_eq!(other_body.signer(), offered.signer());
    assert_eq!(other_signer.body_ref(), offered.body_ref());
    assert_ne!(other_signer.signer(), offered.signer());

    // Each replay targets the exact indexed pair present after the update.
    for (update, replacement, replay) in [
        (
            "UPDATE chio_partner_revocation_conflicts SET offered_root_body_ref = ?1",
            Value::Blob(other_body.body_ref().to_vec()),
            &other_body,
        ),
        (
            "UPDATE chio_partner_revocation_conflicts SET signer_key_id = ?1",
            Value::Blob(other_signer.signer().as_bytes().to_vec()),
            &other_signer,
        ),
        (
            "UPDATE chio_partner_revocation_conflicts SET offered_root = ?1",
            Value::Text(encode_root(other_body.signed())?),
            &offered,
        ),
    ] {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("mirror");
        let mut mirror = SqlitePartnerMirror::open(&path, "alpha")?;
        let leaves = [leaf(1, "a")];
        let accepted = partner_root(&leaves, 10);
        mirror.apply(&accepted, &leaves, 10)?;
        assert_eq!(
            mirror.record_conflict("equivocation", &offered, 11)?,
            ConflictRecord::Recorded
        );

        let raw = Connection::open(&path)?;
        assert_eq!(raw.execute(update, params![replacement])?, 1);
        let matching: i64 = raw.query_row(
            "SELECT count(*) FROM chio_partner_revocation_conflicts
             WHERE offered_root_body_ref = ?1 AND signer_key_id = ?2",
            params![
                replay.body_ref().as_slice(),
                replay.signer().as_bytes().as_slice()
            ],
            |row| row.get(0),
        )?;
        assert_eq!(matching, 1, "{update}");
        let evidence = || -> rusqlite::Result<Vec<Vec<Value>>> {
            let mut statement = raw.prepare(
                "SELECT id, observed_at_unix_ms, reason, accepted_root, offered_root,
                 offered_root_body_ref, signer_key_id FROM chio_partner_revocation_conflicts ORDER BY id",
            )?;
            let columns = statement.column_count();
            let rows = statement.query_map([], |row| {
                (0..columns)
                    .map(|col| row.get(col))
                    .collect::<rusqlite::Result<Vec<Value>>>()
            })?;
            rows.collect()
        };
        let retained = evidence()?;
        assert_eq!(retained.len(), 1);
        assert!(
            matches!(
                mirror.conflicts(),
                Err(SqliteRevocationOracleError::CorruptRecord(_))
            ),
            "{update}"
        );
        assert_eq!(evidence()?, retained);
        assert!(
            matches!(
                mirror.record_conflict("retry", replay, 12),
                Err(PartnerMirrorError::Store(
                    SqliteRevocationOracleError::CorruptRecord(_)
                ))
            ),
            "{update}"
        );
        assert_eq!(evidence()?, retained);
        assert_eq!(mirror.read_accepted(&pin())?.as_ref(), Some(&accepted));
    }
    Ok(())
}

#[test]
fn accepted_root_is_refused_after_its_signer_is_unpinned() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut mirror = SqlitePartnerMirror::open(&dir.path().join("mirror"), "alpha")?;
    let leaves = [leaf(1, "a")];
    mirror.apply(&partner_root(&leaves, 10), &leaves, 10)?;
    let other = RevocationFeedPin::new(chio_core_types::Keypair::from_seed(&[2; 32]).public_key());
    assert_eq!(
        mirror.read_accepted(&other),
        Err(PartnerMirrorError::SignerNoLongerTrusted)
    );
    assert_eq!(
        mirror.view(&[], &other),
        Err(PartnerMirrorError::SignerNoLongerTrusted)
    );
    Ok(())
}

#[test]
fn mirror_database_without_the_signer_column_refuses_to_open() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("mirror");
    SqliteRevocationOracle::open(&path)?;
    Connection::open(&path)?.execute_batch("CREATE TABLE chio_partner_revocation_mirror (singleton INTEGER PRIMARY KEY, partner_id TEXT, signed_root TEXT) STRICT;")?;
    assert!(matches!(
        SqlitePartnerMirror::open(&path, "alpha"),
        Err(PartnerMirrorError::Store(
            SqliteRevocationOracleError::CatalogMismatch
        ))
    ));
    Ok(())
}

#[test]
fn largest_valid_signed_root_fits_the_stored_root_cap() -> TestResult {
    let root = signed(EpochRoot {
        epoch: (1_u64 << 53) - 1,
        leaf_count: (1_u64 << 53) - 1,
        issued_at_unix_ms: (1_u64 << 53) - 1,
        root_hash: [255; 32],
    });
    let wire = encode_root(root.signed())?;
    assert!(wire.len() <= MAX_STORED_ROOT_BYTES);
    assert_eq!(&decode_root(&wire)?, root.signed());
    Ok(())
}

#[test]
fn accepted_root_rechecks_both_signature_and_stored_signer() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("mirror");
    let mut mirror = SqlitePartnerMirror::open(&path, "alpha")?;
    let leaves = [leaf(1, "a")];
    let accepted = partner_root(&leaves, 10);
    mirror.apply(&accepted, &leaves, 10)?;
    let raw = Connection::open(&path)?;
    let mut changed = accepted.signed().clone();
    changed.root.issued_at_unix_ms += 1;
    raw.execute(
        "UPDATE chio_partner_revocation_mirror SET signed_root = ?1",
        params![encode_root(&changed)?],
    )?;
    assert_eq!(
        mirror.read_accepted(&pin()),
        Err(PartnerMirrorError::InvalidStoredSignature)
    );
    raw.execute(
        UPDATE_ACCEPTED,
        params![encode_root(accepted.signed())?, [0_u8; 32].as_slice()],
    )?;
    assert!(matches!(
        mirror.read_accepted(&pin()),
        Err(PartnerMirrorError::Store(
            SqliteRevocationOracleError::CorruptRecord(_)
        ))
    ));
    Ok(())
}
