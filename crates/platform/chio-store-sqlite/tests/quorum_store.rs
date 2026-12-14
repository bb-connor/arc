//! Durable quorum state that needs no anchor: the member sign-once ledger
//! and the rotation drain. Collection flows are exercised by the federation
//! crate's verified fixtures, since only it can build a sealed log view.
use std::fs;
use std::path::{Path, PathBuf};

use chio_federation::quorum_cert::{Digest32, MemberId, SignOnceLedger};
use chio_store_sqlite::{
    QuorumRotationState, QuorumStoreError, SqliteAuthorityStore, SqliteQuorumStore,
};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SCOPE: &str = "treaty-1";

struct StoreFixture {
    _temp: TempDir,
    database: PathBuf,
    lock_root: PathBuf,
}

fn create_private_directory(path: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

impl StoreFixture {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700))?;
        }
        let database = temp.path().join("authority.db");
        let lock_root = temp.path().join("locks");
        create_private_directory(&lock_root)?;
        SqliteAuthorityStore::provision(&database, &lock_root)?;
        Ok(Self {
            _temp: temp,
            database,
            lock_root,
        })
    }

    fn open(&self) -> Result<(SqliteAuthorityStore, SqliteQuorumStore), Box<dyn std::error::Error>> {
        let authority = SqliteAuthorityStore::open_serving_with_clock(
            &self.database,
            &self.lock_root,
            chio_test_support::clock::clock(),
        )?;
        let quorum = authority.quorum_store();
        Ok((authority, quorum))
    }
}

fn digest(byte: u8) -> Digest32 {
    Digest32::new([byte; 32])
}

fn member(index: usize) -> Result<MemberId, Box<dyn std::error::Error>> {
    Ok(MemberId::try_from(format!("member-{index:03}"))?)
}

#[test]
fn sign_once_binds_one_authorization_per_slot_and_member_across_reopen() -> TestResult {
    let fixture = StoreFixture::new()?;
    let first = member(1)?;
    let second = member(2)?;
    {
        let (authority, quorum) = fixture.open()?;
        let fence = authority.mutation_fence();
        let ledger = quorum.sign_once_ledger(&fence, 1_000);
        ledger.record(digest(1), &first, digest(10))?;
        ledger.record(digest(1), &first, digest(10))?;
        assert!(ledger.record(digest(1), &first, digest(11)).is_err());
        ledger.record(digest(1), &second, digest(10))?;
        ledger.record(digest(2), &first, digest(11))?;
    }
    let (authority, quorum) = fixture.open()?;
    let fence = authority.mutation_fence();
    let ledger = quorum.sign_once_ledger(&fence, 2_000);
    assert!(ledger.record(digest(1), &first, digest(12)).is_err());
    ledger.record(digest(1), &first, digest(10))?;
    Ok(())
}

#[test]
fn rotation_stage_drains_the_epoch_and_reopens_only_after_discard() -> TestResult {
    let fixture = StoreFixture::new()?;
    let (authority, quorum) = fixture.open()?;
    let fence = authority.mutation_fence();

    let (staged, summary) = quorum.stage_rotation(SCOPE, 1, &fence, 1_000)?;
    assert_eq!(staged.state, QuorumRotationState::Staged);
    assert_eq!(staged.key_epoch, 1);
    assert!(summary.burned_session_ids.is_empty());
    assert_eq!(summary.burn_root.to_hex(), staged.burn_root);

    let (again, same) = quorum.stage_rotation(SCOPE, 1, &fence, 1_500)?;
    assert_eq!(again, staged);
    assert_eq!(same, summary);
    assert!(matches!(
        quorum.stage_rotation(SCOPE, 2, &fence, 1_600),
        Err(QuorumStoreError::Conflict(_))
    ));

    let discarded = quorum.discard_rotation(&staged.rotation_id, &fence, 2_000)?;
    assert_eq!(discarded.state, QuorumRotationState::Discarded);
    assert!(matches!(
        quorum.discard_rotation(&staged.rotation_id, &fence, 2_100),
        Err(QuorumStoreError::Conflict(_))
    ));
    let (restaged, _) = quorum.stage_rotation(SCOPE, 1, &fence, 3_000)?;
    assert_ne!(restaged.rotation_id, staged.rotation_id);
    drop(quorum);
    drop(authority);

    let (_authority, quorum) = fixture.open()?;
    assert_eq!(
        quorum.load_rotation(&staged.rotation_id)?,
        Some(discarded)
    );
    Ok(())
}
