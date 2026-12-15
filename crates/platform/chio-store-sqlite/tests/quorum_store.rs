//! Durable quorum state: the member sign-once ledger, the rotation drain,
//! roster links taken from a genuine sealed quorum history, and coordinator
//! collection sessions driven against an anchored epoch.
use std::fs;
use std::path::{Path, PathBuf};

use chio_federation::quorum_cert::{
    verify_for_execution, verify_roster_chain, Digest32, MemberId, QuorumActionPreimageV1,
    QuorumAuthorizationDomain, QuorumClearingRoundFinalizeActionV1, SignOnceLedger,
    VerifiedRosterCache, CHIO_QUORUM_CLEARING_ROUND_FINALIZE_ACTION_SCHEMA,
};
use chio_federation::test_support::{QuorumFixture, QuorumSlotFixture, QUORUM_FIXTURE_NOW};
use chio_store_sqlite::{
    QuorumCollectionRequest, QuorumCollectionState, QuorumRotationState, QuorumStoreError,
    SqliteAuthorityStore, SqliteQuorumStore,
};
use chio_test_support::stack::on_big_stack;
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

    fn open(
        &self,
    ) -> Result<(SqliteAuthorityStore, SqliteQuorumStore), Box<dyn std::error::Error>> {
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
    assert_eq!(quorum.load_rotation(&staged.rotation_id)?, Some(discarded));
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
    let resolved = quorum_fixture
        .roster_resolver()?
        .resolve_link(&roster_digest)?;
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
    assert!(quorum
        .record_roster_link(&drifted, None, &fence, 3_000)
        .is_err());
    Ok(())
}

#[test]
fn roster_link_from_a_sealed_history_is_retained_once_across_reopen() -> TestResult {
    on_big_stack(|| sealed_genesis_link_survives_reopen().map_err(|error| error.to_string()))?;
    Ok(())
}

/// Store time for the fixture's quorum clock, which counts whole seconds.
const NOW_MS: u64 = QUORUM_FIXTURE_NOW * 1_000;
const LEASE_TTL_MS: u64 = 60_000;

/// One fresh slot through the store: claim binds it, a repeated claim
/// rebinds idempotently, every member signs, and completion seals the slot
/// and returns a certificate that verifies for execution. A second
/// completion and a reopen return the same terminal session.
fn collection_binds_collects_and_completes() -> TestResult {
    let action = clearing();
    let slots = QuorumSlotFixture::new(QuorumAuthorizationDomain::ClearingRoundFinalize, SCOPE)?;
    let body = slots.authorization_body(&action)?;
    let context = slots.execution(QUORUM_FIXTURE_NOW);
    let request = QuorumCollectionRequest {
        body: &body,
        context: &context,
        slot_anchor: slots.slot_anchor(),
        coordinator_id: "coordinator-1",
    };
    let fixture = StoreFixture::new()?;
    let (authority, quorum) = fixture.open()?;
    let fence = authority.mutation_fence();

    let lease = quorum.claim_collection_session(
        &request,
        "worker-1",
        "lease-1",
        LEASE_TTL_MS,
        &fence,
        NOW_MS,
    )?;
    let rebound = quorum.claim_collection_session(
        &request,
        "worker-1",
        "lease-1",
        LEASE_TTL_MS,
        &fence,
        NOW_MS + 1,
    )?;
    assert_eq!(rebound, lease);
    assert!(matches!(
        quorum.claim_collection_session(
            &request,
            "worker-2",
            "lease-2",
            LEASE_TTL_MS,
            &fence,
            NOW_MS + 2
        ),
        Err(QuorumStoreError::Conflict(_))
    ));

    let signatures = slots.member_signatures(&body)?;
    let mut accepted = None;
    for signature in &signatures {
        accepted = Some(quorum.submit_member_signature(
            &request,
            &lease,
            signature,
            &fence,
            NOW_MS + 3,
        )?);
    }
    let accepted = accepted.ok_or("the roster has no members")?;
    assert_eq!(accepted.signature_count, signatures.len());
    let first = signatures.first().ok_or("the roster has no members")?;
    let resubmitted =
        quorum.submit_member_signature(&request, &lease, first, &fence, NOW_MS + 4)?;
    assert_eq!(resubmitted, accepted);

    let completed =
        quorum.complete_collection_session(&request, &lease, "archive", &fence, NOW_MS + 5)?;
    assert_eq!(completed.body.authorization_id, body.authorization_id);
    let verified = verify_for_execution(
        &completed,
        &slots.expected(&action)?,
        &context,
        QUORUM_FIXTURE_NOW,
    )?;
    assert!(verified.verify_action_preimage(&action).is_ok());
    let again =
        quorum.complete_collection_session(&request, &lease, "archive", &fence, NOW_MS + 6)?;
    assert_eq!(again.canonical_bytes()?, completed.canonical_bytes()?);
    let session = quorum
        .load_collection_session(&lease.session_id)?
        .ok_or("completed collection session is missing")?;
    assert_eq!(session.state, QuorumCollectionState::Completed);
    drop(quorum);
    drop(authority);

    let (_authority, quorum) = fixture.open()?;
    let reopened = quorum
        .load_collection_session(&lease.session_id)?
        .ok_or("completed collection session is missing after reopen")?;
    assert_eq!(reopened, session);
    Ok(())
}

#[test]
fn collection_session_binds_once_and_completes_a_verified_certificate() -> TestResult {
    on_big_stack(|| collection_binds_collects_and_completes().map_err(|error| error.to_string()))?;
    Ok(())
}
