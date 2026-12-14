//! Durable quorum state: the member sign-once ledger, the rotation drain,
//! and roster links taken from a genuine sealed quorum history.
use std::fs;
use std::path::{Path, PathBuf};

use chio_federation::quorum_cert::{
    verify_roster_chain, Digest32, MemberId, QuorumActionPreimageV1, QuorumAuthorizationDomain,
    QuorumClearingRoundFinalizeActionV1, SignOnceLedger, VerifiedRosterCache,
    CHIO_QUORUM_CLEARING_ROUND_FINALIZE_ACTION_SCHEMA,
};
use chio_federation::test_support::QuorumFixture;
use chio_test_support::stack::on_big_stack;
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

fn clearing() -> QuorumActionPreimageV1 {
    QuorumActionPreimageV1::ClearingRoundFinalize(QuorumClearingRoundFinalizeActionV1 {
        schema: CHIO_QUORUM_CLEARING_ROUND_FINALIZE_ACTION_SCHEMA.into(),
        round_finalization_body_digest: "11".repeat(32),
        output_manifest_root: "22".repeat(32),
        acceptance_root: "33".repeat(32),
        round_id: "round-1".into(),
        resource_version: 1,
        resource_fence: 1,
    })
}

fn sealed_genesis_link_survives_reopen() -> TestResult {
    let quorum_fixture = QuorumFixture::new(QuorumAuthorizationDomain::ClearingRoundFinalize)?;
    let evidence = quorum_fixture.completed_evidence(&clearing(), SCOPE)?;
    let roster_digest = evidence.authorization.body.roster_digest;
    let resolved = quorum_fixture.roster_resolver()?.resolve_link(&roster_digest)?;
    // The link verifies through the sealed log before the store keeps it.
    let history = quorum_fixture.history()?;
    verify_roster_chain(
        &roster_digest,
        history.resolver,
        history.log,
        history.trust,
        &mut VerifiedRosterCache::new(),
    )?;

    let fixture = StoreFixture::new()?;
    {
        let (authority, quorum) = fixture.open()?;
        let fence = authority.mutation_fence();
        quorum.record_roster_link(&resolved.link, None, &fence, 1_000)?;
        quorum.record_roster_link(&resolved.link, None, &fence, 2_000)?;
    }
    let (authority, quorum) = fixture.open()?;
    let stored = quorum
        .load_roster_link(&roster_digest.to_hex())?
        .ok_or("stored roster link is missing")?;
    assert_eq!(stored.link, resolved.link);
    assert_eq!(stored.rotation_action, None);
    assert_eq!(quorum.load_roster_link(&"00".repeat(32))?, None);

    let mut drifted = resolved.link.clone();
    drifted.roster.key_epoch += 1;
    let fence = authority.mutation_fence();
    assert!(quorum.record_roster_link(&drifted, None, &fence, 3_000).is_err());
    Ok(())
}

#[test]
fn roster_link_from_a_sealed_history_is_retained_once_across_reopen() -> TestResult {
    on_big_stack(|| sealed_genesis_link_survives_reopen().map_err(|error| error.to_string()))?;
    Ok(())
}
