//! Key status at the anchored log position, and provisional revocation
//! (master plan 5.1 rules 1 and 3).

use chio_test_support::prelude::*;

use std::sync::Arc;

use chio_core_types::{sha256, KeyId, SealSignature, SEAL_SIGNATURE_LEN};
use chio_keyring::{
    KeyLogOperation, KeyLogState, KeyStatus, KeyStatusVerification, KeyringError, LogPosition,
    SealedKeyLogHead, SignedKeyLogCheckpoint, SignedKeyLogEvent, SqliteKeyLogStore,
    SqlitePinnedKeyLogVerifier, StatusSeal,
};

#[path = "support/log.rs"]
mod log_fixture;
mod support;

use log_fixture::{FixedClock, LogFixture};
use support::{private_tempdir, trusted_temp_path};

/// A seal over `checkpoint` from a key the cold root has not delegated.
/// B1 replaces it with a seal made under a delegated key.
fn undelegated_seal(checkpoint: &SignedKeyLogCheckpoint) -> SealedKeyLogHead {
    SealedKeyLogHead {
        checkpoint_sequence: checkpoint.body.checkpoint_sequence,
        checkpoint_hash: checkpoint.checkpoint_hash().test_unwrap(),
        seal_key_id: KeyId::from_bytes([0x33; 32]),
        seal: SealSignature::from_bytes(&[0u8; SEAL_SIGNATURE_LEN]).test_unwrap(),
    }
}

/// Genesis of `old`, a rotation to `new` activated at index 1, and a
/// `Retire` or `Revoke` of `old` by `new` at sequence 2 (position 3).
struct Deactivated {
    fixture: LogFixture,
    genesis: SignedKeyLogEvent,
    rotation: SignedKeyLogEvent,
    deactivation: SignedKeyLogEvent,
}

impl Deactivated {
    fn new(operation: KeyLogOperation) -> Self {
        let fixture = LogFixture::new();
        let genesis = fixture.genesis();
        let rotation = fixture.rotation(&genesis, 2_000);
        let deactivation = fixture.deactivation(
            &rotation,
            "event.deactivate",
            &fixture.old.public_key(),
            operation,
            &fixture.new,
            4_000,
        );
        Self {
            fixture,
            genesis,
            rotation,
            deactivation,
        }
    }

    fn events(&self) -> [&SignedKeyLogEvent; 3] {
        [&self.genesis, &self.rotation, &self.deactivation]
    }

    fn state(&self) -> KeyLogState {
        self.fixture.replay(&self.events(), Some(1)).test_unwrap()
    }

    fn checkpoints(&self) -> Vec<SignedKeyLogCheckpoint> {
        self.fixture.materials(&self.events(), Some(1)).0
    }

    /// The old key judged for an artifact anchored at `anchored_at` to the
    /// checkpoint at `index`. The time is before the rotation's activation
    /// commit, so only the position decides.
    fn old_key_at(&self, index: usize) -> chio_keyring::Result<KeyStatusVerification> {
        let artifact_hash = sha256(b"revocation artifact");
        let evidence = self
            .fixture
            .evidence_at(artifact_hash, 2_500, &self.checkpoints()[index]);
        self.state().verification_key_for_artifact(
            &self.fixture.old.public_key().id(),
            &artifact_hash,
            &evidence,
        )
    }
}

#[test]
fn revoked_key_verifies_artifacts_anchored_before_the_revocation() {
    let log = Deactivated::new(KeyLogOperation::Revoke);
    let state = log.state();
    let old = state.key(&log.fixture.old.public_key().id()).test_unwrap();
    assert_eq!(old.status, KeyStatus::Revoked);
    assert_eq!(
        old.deactivated_position,
        Some(LogPosition::from_tree_size(3))
    );

    let verification = log.old_key_at(1).test_unwrap();
    assert_eq!(
        verification.key().anchor_position(),
        LogPosition::from_tree_size(2)
    );
    assert_eq!(
        verification.key().record().public_key,
        log.fixture.old.public_key()
    );
}

#[test]
fn revoked_and_rotated_keys_follow_their_own_anchor_intervals() {
    let log = Deactivated::new(KeyLogOperation::Revoke);
    let fixture = &log.fixture;
    // Extend the log past revocation so the final anchor is within the
    // replayed tree. The same event suspends the successor at size four.
    let suspend = fixture.suspend(&log.deactivation, &fixture.new.public_key(), 5_000);
    let events = [&log.genesis, &log.rotation, &log.deactivation, &suspend];
    let state = fixture.replay(&events, Some(1)).test_unwrap();
    let checkpoints = fixture.checkpoints(&events, Some(1));
    assert_eq!(checkpoints.len(), 4);
    assert_eq!(state.tree_size(), LogPosition::from_tree_size(4));
    let old = state.key(&fixture.old.public_key().id()).test_unwrap();
    let successor = state.key(&fixture.new.public_key().id()).test_unwrap();
    assert_eq!(old.status, KeyStatus::Revoked);
    assert_eq!(successor.status, KeyStatus::Suspended);

    // Hold each key's time inside its own signing window. Only the
    // checkpoint position changes across each row.
    let artifact = sha256(b"lifecycle boundary");
    for (record, time, expected) in [
        (old, 2_500, [true, true, false, false]),
        (successor, 3_500, [false, true, true, false]),
    ] {
        for ((checkpoint, allowed), size) in checkpoints.iter().zip(expected).zip(1_u64..=4) {
            let evidence = fixture.evidence_at(artifact, time, checkpoint);
            let position = LogPosition::from_tree_size(size);
            assert_eq!(evidence.position(), position);
            let result = state.verification_key_for_artifact(&record.key_id, &artifact, &evidence);
            if allowed {
                let verified = result.test_unwrap();
                assert_eq!(verified.key().anchor_position(), position);
                assert_eq!(verified.key().record().key_id, record.key_id);
            } else {
                assert!(matches!(
                    result,
                    Err(KeyringError::InvalidArtifactTimeEvidence)
                ));
            }
        }
    }
}

#[test]
fn revoked_key_refuses_artifacts_anchored_after_the_revocation() {
    let log = Deactivated::new(KeyLogOperation::Revoke);
    assert!(matches!(
        log.old_key_at(2),
        Err(KeyringError::InvalidArtifactTimeEvidence)
    ));
}

/// `Revoke` sets no `deactivated_at`, so time alone never bounds a revoked
/// key. Validity reads the lifecycle state. At the revoke position the key
/// is refused even though the anchor time is inside the rotation window. A
/// revoked record that has lost its deactivation position verifies nothing.
#[test]
fn signature_after_the_revoke_position_is_refused() {
    let log = Deactivated::new(KeyLogOperation::Revoke);
    let state = log.state();
    let old = state.key(&log.fixture.old.public_key().id()).test_unwrap();
    let revoke_position = LogPosition::from_tree_size(3);
    let inside_rotation_window = 2_500;
    assert_eq!(old.status, KeyStatus::Revoked);
    assert_eq!(old.deactivated_position, Some(revoke_position));
    assert!(old
        .deactivated_at
        .is_some_and(|at| inside_rotation_window < at));
    assert!(old
        .verify_until
        .is_some_and(|until| inside_rotation_window < until));

    assert!(old.verifies_at(LogPosition::from_tree_size(2), inside_rotation_window));
    assert!(!old.verifies_at(revoke_position, inside_rotation_window));
    assert!(!old.verifies_at(LogPosition::from_tree_size(4), inside_rotation_window));
    assert!(matches!(
        log.old_key_at(2),
        Err(KeyringError::InvalidArtifactTimeEvidence)
    ));

    for status in [KeyStatus::Revoked, KeyStatus::Retired, KeyStatus::Suspended] {
        let mut unbounded = old.clone();
        unbounded.status = status;
        unbounded.deactivated_at = None;
        unbounded.deactivated_position = None;
        unbounded.verify_until = None;
        assert!(!unbounded.verifies_at(LogPosition::from_tree_size(2), inside_rotation_window));
    }
}

#[test]
fn provisional_revocation_refuses_artifacts_anchored_after_it_before_any_sealed_head() {
    let log = Deactivated::new(KeyLogOperation::Revoke);
    let state = log.state();
    assert_eq!(state.sealed_through(), None);
    let report = state
        .status_report(&log.fixture.old.public_key().id())
        .test_unwrap();
    assert_eq!(
        report.seal,
        StatusSeal::PendingSeal(LogPosition::from_tree_size(3))
    );
    assert!(matches!(
        log.old_key_at(2),
        Err(KeyringError::InvalidArtifactTimeEvidence)
    ));
}

#[test]
fn unsealed_revocation_is_reported_provisional_and_sealed_revocation_is_not() {
    let log = Deactivated::new(KeyLogOperation::Revoke);
    let state = log.state();
    let old_id = log.fixture.old.public_key().id();
    let report = state.status_report(&old_id).test_unwrap();
    assert_eq!(report.status, KeyStatus::Revoked);
    assert_eq!(report.to_string(), "revoked, pending seal");
    let new_report = state
        .status_report(&log.fixture.new.public_key().id())
        .test_unwrap();
    assert_eq!(new_report.seal, StatusSeal::Unchanged);
    assert_eq!(new_report.to_string(), "active");

    // The artifact anchored before the revocation verifies, but only as
    // signature-verified: everything after position zero is provisional.
    let verification = log.old_key_at(1).test_unwrap();
    assert!(!verification.is_key_status_archive_verified());
    assert_eq!(
        verification.key().provisional_after(),
        Some(LogPosition::from_tree_size(0))
    );

    // No seal can make it "revoked, sealed" until delegations exist.
    let directory = private_tempdir().test_unwrap();
    let store = log
        .fixture
        .store_with_genesis(&trusted_temp_path(&directory, "keylog.sqlite"), 3_000);
    let genesis_checkpoint = store.load_checkpoints().test_unwrap()[0].checkpoint.clone();
    assert!(matches!(
        store.attach_seal(undelegated_seal(&genesis_checkpoint)),
        Err(KeyringError::SealDelegationUnavailable)
    ));
}

#[test]
fn retired_key_follows_the_same_position_rule() {
    let log = Deactivated::new(KeyLogOperation::Retire);
    let state = log.state();
    let old = state.key(&log.fixture.old.public_key().id()).test_unwrap();
    assert_eq!(old.status, KeyStatus::Retired);
    assert_eq!(
        old.deactivated_position,
        Some(LogPosition::from_tree_size(3))
    );
    assert!(log.old_key_at(1).is_ok());
    assert!(matches!(
        log.old_key_at(2),
        Err(KeyringError::InvalidArtifactTimeEvidence)
    ));
    assert_eq!(
        state
            .status_report(&log.fixture.old.public_key().id())
            .test_unwrap()
            .to_string(),
        "retired, pending seal"
    );
}

#[test]
fn active_key_still_cannot_be_revoked_or_retired() {
    let fixture = LogFixture::new();
    let genesis = fixture.genesis();
    for operation in [KeyLogOperation::Revoke, KeyLogOperation::Retire] {
        let event = fixture.deactivation(
            &genesis,
            "event.deactivate.active",
            &fixture.old.public_key(),
            operation,
            &fixture.old,
            2_000,
        );
        assert!(matches!(
            fixture.replay(&[&genesis, &event], None),
            Err(KeyringError::StateInvariant(
                "active key cannot be retired or revoked without recovery"
            ))
        ));
    }
}

#[test]
fn retire_and_revoke_follow_the_lifecycle_and_never_reinstate() {
    let log = Deactivated::new(KeyLogOperation::Revoke);
    // A revoked key cannot be retired afterwards, nor revoked twice.
    for operation in [KeyLogOperation::Retire, KeyLogOperation::Revoke] {
        let again = log.fixture.deactivation(
            &log.deactivation,
            "event.deactivate.again",
            &log.fixture.old.public_key(),
            operation,
            &log.fixture.new,
            5_000,
        );
        assert!(matches!(
            log.fixture.replay(
                &[&log.genesis, &log.rotation, &log.deactivation, &again],
                Some(1)
            ),
            Err(KeyringError::StateInvariant(
                "retire or revoke does not follow the key's lifecycle"
            ))
        ));
    }

    // A retired key may still be revoked; the earlier position stays.
    let retired = Deactivated::new(KeyLogOperation::Retire);
    let revoke = retired.fixture.deactivation(
        &retired.deactivation,
        "event.revoke.after.retire",
        &retired.fixture.old.public_key(),
        KeyLogOperation::Revoke,
        &retired.fixture.new,
        5_000,
    );
    let state = retired
        .fixture
        .replay(
            &[
                &retired.genesis,
                &retired.rotation,
                &retired.deactivation,
                &revoke,
            ],
            Some(1),
        )
        .test_unwrap();
    let old = state
        .key(&retired.fixture.old.public_key().id())
        .test_unwrap();
    assert_eq!(old.status, KeyStatus::Revoked);
    assert_eq!(
        old.deactivated_position,
        Some(LogPosition::from_tree_size(3))
    );
}

#[test]
fn key_id_cannot_be_reintroduced_after_revocation() {
    let log = Deactivated::new(KeyLogOperation::Revoke);
    let fixture = &log.fixture;
    // Rotate from the active key back to the revoked key.
    let mut body = fixture.body_after(
        &log.deactivation,
        "event.rotation.back",
        &fixture.old.public_key(),
        KeyLogOperation::Rotate {
            previous_key_id: fixture.new.public_key().id(),
            witness_roster_id: chio_keyring::WitnessRosterId::new(log_fixture::ROSTER_ID)
                .test_unwrap(),
            witness_roster_binding: fixture.policy().witness_roster_binding().test_unwrap(),
        },
        5_000,
    );
    body.verify_until = Some(9_000);
    let rotation_back = SignedKeyLogEvent {
        authorizations: chio_keyring::KeyLogAuthorizations::rotation(
            chio_keyring::OldKeyAuthorization::sign(&body, &*fixture.new).test_unwrap(),
            chio_keyring::NewKeyProofOfPossession::sign(&body, &*fixture.old).test_unwrap(),
        ),
        body,
    };
    assert!(matches!(
        fixture.replay(
            &[
                &log.genesis,
                &log.rotation,
                &log.deactivation,
                &rotation_back
            ],
            Some(1)
        ),
        Err(KeyringError::DuplicateIdentifier)
    ));
}

#[test]
fn two_conflicting_unsealed_checkpoints_still_halt_with_equivocation() {
    let fixture = LogFixture::new();
    let directory = private_tempdir().test_unwrap();
    let first: Arc<SqliteKeyLogStore> =
        fixture.store_with_genesis(&trusted_temp_path(&directory, "first.sqlite"), 3_000);
    // The same event under a checkpoint issued at another time: a second,
    // conflicting head for sequence 0.
    let second = fixture.store_with_genesis(&trusted_temp_path(&directory, "second.sqlite"), 3_050);
    let verifier_path = trusted_temp_path(&directory, "verifier.sqlite");
    let verifier = SqlitePinnedKeyLogVerifier::provision(
        &verifier_path,
        fixture.policy(),
        Arc::new(FixedClock(3_060)),
    )
    .test_unwrap();
    let initial_pin = verifier
        .apply_sync(&first.synchronization_response(None).test_unwrap())
        .test_unwrap();
    let key_id = fixture.old.public_key().id();
    let artifact_hash = sha256(b"before equivocation");
    let evidence = fixture.evidence_at(artifact_hash, 3_010, &head(&first, 0));
    let verified = verifier
        .verify_key_for_artifact(&key_id, &artifact_hash, &evidence)
        .test_unwrap();
    assert!(!verified.is_key_status_archive_verified());
    assert!(matches!(
        verifier.apply_sync(&second.synchronization_response(None).test_unwrap()),
        Err(KeyringError::EquivocationDetected)
    ));
    assert_eq!(verifier.conflicts().test_unwrap().len(), 1);
    // The conflict is retained: every later sync halts as well.
    assert!(matches!(
        verifier.apply_sync(&first.synchronization_response(None).test_unwrap()),
        Err(KeyringError::EquivocationDetected)
    ));
    assert!(matches!(
        verifier.witnessed_state(),
        Err(KeyringError::EquivocationDetected)
    ));
    assert!(matches!(
        verifier.verify_key_for_artifact(&key_id, &artifact_hash, &evidence),
        Err(KeyringError::EquivocationDetected)
    ));
    // Audit reads remain available, with no duplicate evidence or pin advance.
    assert_eq!(verifier.conflicts().test_unwrap().len(), 1);
    assert_eq!(verifier.pin().test_unwrap(), Some(initial_pin));
    drop(verifier);
    assert!(matches!(
        SqlitePinnedKeyLogVerifier::open(
            &verifier_path,
            fixture.policy(),
            Arc::new(FixedClock(3_060)),
        ),
        Err(KeyringError::EquivocationDetected)
    ));
}

/// A durable log holding [`Deactivated`]'s events with `operation` at
/// sequence 2, the rotation activated, every checkpoint witnessed.
fn durable(log: &Deactivated, path: &std::path::Path) -> Arc<SqliteKeyLogStore> {
    let store = log.fixture.store_with_genesis(path, 4_000);
    let rotation_checkpoint = log.fixture.append_witnessed(&store, &log.rotation);
    store
        .activate_rotation(
            &log.rotation.body.event_id,
            &rotation_checkpoint.checkpoint_hash().test_unwrap(),
            &log.fixture.operator,
        )
        .test_unwrap();
    log.fixture.append_witnessed(&store, &log.deactivation);
    store
}

fn head(store: &SqliteKeyLogStore, sequence: usize) -> SignedKeyLogCheckpoint {
    store.load_checkpoints().test_unwrap()[sequence]
        .checkpoint
        .clone()
}

fn synced_verifier(
    directory: &tempfile::TempDir,
    log: &Deactivated,
    store: &SqliteKeyLogStore,
) -> SqlitePinnedKeyLogVerifier {
    let verifier = SqlitePinnedKeyLogVerifier::provision(
        trusted_temp_path(directory, "verifier.sqlite"),
        log.fixture.policy(),
        Arc::new(FixedClock(5_050)),
    )
    .test_unwrap();
    verifier
        .apply_sync(&store.synchronization_response(None).test_unwrap())
        .test_unwrap();
    verifier
}

#[test]
fn durable_revocation_refuses_after_and_accepts_before_at_the_verifier() {
    let log = Deactivated::new(KeyLogOperation::Revoke);
    let directory = private_tempdir().test_unwrap();
    let store = durable(&log, &trusted_temp_path(&directory, "keylog.sqlite"));
    let verifier = synced_verifier(&directory, &log, &store);
    let artifact_hash = sha256(b"durable revocation artifact");
    let old_id = log.fixture.old.public_key().id();
    let before = log
        .fixture
        .evidence_at(artifact_hash, 2_500, &head(&store, 1));
    let verification = verifier
        .verify_key_for_artifact(&old_id, &artifact_hash, &before)
        .test_unwrap();
    assert!(!verification.is_key_status_archive_verified());
    let after = log
        .fixture
        .evidence_at(artifact_hash, 2_500, &head(&store, 2));
    assert!(matches!(
        verifier.verify_key_for_artifact(&old_id, &artifact_hash, &after),
        Err(KeyringError::InvalidArtifactTimeEvidence)
    ));
}

#[test]
#[ignore = "pq-cutover-freeze: seal delegation id (held on w2a B1)"]
fn forged_unsealed_revoke_does_not_change_the_verdict_under_an_earlier_sealed_head() {
    // B1: the head at sequence 1 (position 2) is sealed under a delegated
    // key. The unsealed `Revoke` at position 3 cannot change the verdict
    // for an artifact anchored at position 2, which is archive verified.
    let log = Deactivated::new(KeyLogOperation::Revoke);
    let directory = private_tempdir().test_unwrap();
    let store = durable(&log, &trusted_temp_path(&directory, "keylog.sqlite"));
    let verifier = synced_verifier(&directory, &log, &store);
    verifier
        .import_seal(&undelegated_seal(&head(&store, 1)))
        .test_unwrap();
    let artifact_hash = sha256(b"sealed position artifact");
    let evidence = log
        .fixture
        .evidence_at(artifact_hash, 2_500, &head(&store, 1));
    let verification = verifier
        .verify_key_for_artifact(
            &log.fixture.old.public_key().id(),
            &artifact_hash,
            &evidence,
        )
        .test_unwrap();
    assert!(verification.is_key_status_archive_verified());
}

/// The branch a sealed head chooses at sequence 2: `Retire` of the old key
/// where the verifier holds an unsealed `Revoke`.
fn sealed_branch(directory: &tempfile::TempDir) -> (Deactivated, Arc<SqliteKeyLogStore>) {
    let retired = Deactivated::new(KeyLogOperation::Retire);
    let store = durable(
        &retired,
        &trusted_temp_path(directory, "sealed-branch.sqlite"),
    );
    (retired, store)
}

#[test]
#[ignore = "pq-cutover-freeze: seal delegation id (held on w2a B1)"]
fn provisional_revocation_omitted_from_the_next_sealed_root_lapses() {
    // B1: a sealed head at sequence 2 whose root omits the `Revoke` wins.
    // The verifier drops its unsealed branch and re-syncs the sealed one.
    let log = Deactivated::new(KeyLogOperation::Revoke);
    let directory = private_tempdir().test_unwrap();
    let store = durable(&log, &trusted_temp_path(&directory, "keylog.sqlite"));
    let verifier = synced_verifier(&directory, &log, &store);
    let (_, sealed) = sealed_branch(&directory);
    verifier
        .import_seal(&undelegated_seal(&head(&sealed, 2)))
        .test_unwrap();
    verifier
        .apply_sync(&sealed.synchronization_response(None).test_unwrap())
        .test_unwrap();
    let state = verifier.witnessed_state().test_unwrap().test_unwrap();
    assert_eq!(
        state
            .key(&log.fixture.old.public_key().id())
            .test_unwrap()
            .status,
        KeyStatus::Retired
    );
}

#[test]
#[ignore = "pq-cutover-freeze: seal delegation id (held on w2a B1)"]
fn sealed_head_dropping_a_provisional_revoke_reports_the_dropped_range() {
    // B1: dropping the unsealed branch persists the equivocation evidence
    // and moves the pin back to the last common head, sequence 1.
    let log = Deactivated::new(KeyLogOperation::Revoke);
    let directory = private_tempdir().test_unwrap();
    let store = durable(&log, &trusted_temp_path(&directory, "keylog.sqlite"));
    let verifier = synced_verifier(&directory, &log, &store);
    let (_, sealed) = sealed_branch(&directory);
    verifier
        .import_seal(&undelegated_seal(&head(&sealed, 2)))
        .test_unwrap();
    assert_eq!(verifier.conflicts().test_unwrap().len(), 1);
    assert_eq!(
        verifier
            .pin()
            .test_unwrap()
            .test_unwrap()
            .checkpoint_sequence,
        1
    );
}

#[test]
#[ignore = "pq-cutover-freeze: seal delegation id (held on w2a B1)"]
fn sealed_head_conflicting_with_an_earlier_sealed_head_halts() {
    // B1: two sealed heads for one sequence halt with equivocation; a
    // sealed head is never discarded.
    let log = Deactivated::new(KeyLogOperation::Revoke);
    let directory = private_tempdir().test_unwrap();
    let store = durable(&log, &trusted_temp_path(&directory, "keylog.sqlite"));
    let verifier = synced_verifier(&directory, &log, &store);
    verifier
        .import_seal(&undelegated_seal(&head(&store, 2)))
        .test_unwrap();
    let (_, sealed) = sealed_branch(&directory);
    assert!(matches!(
        verifier.import_seal(&undelegated_seal(&head(&sealed, 2))),
        Err(KeyringError::EquivocationDetected)
    ));
}
