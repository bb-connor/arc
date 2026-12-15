//! Key status at the anchored log position, and provisional revocation
//! (master plan 5.1 rules 1 and 3).

use chio_test_support::prelude::*;

use std::sync::Arc;

use chio_core_types::sha256;
use chio_keyring::{
    DroppedCheckpoints, KeyLogOperation, KeyLogState, KeyStatus, KeyStatusVerification,
    KeyringError, LogPosition,
    SignedKeyLogCheckpoint, SignedKeyLogEvent, SqliteKeyLogStore,
    SqlitePinnedKeyLogVerifier, StatusSeal,
};

#[path = "support/log.rs"]
mod log_fixture;
mod support;

use log_fixture::{seal_evidence, FixedClock, LogFixture};
use support::{private_tempdir, trusted_temp_path};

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
    // The sealed side of the report is covered in `tests/seal.rs`, where a
    // retained store holds a verified seal.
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

/// Two operator-signed genesis checkpoints in the same log, with the first
/// already accepted and the second still only a sync candidate.
struct PendingFork {
    fixture: LogFixture,
    path: std::path::PathBuf,
    pin: chio_keyring::KeyLogPin,
    accepted: SignedKeyLogCheckpoint,
    candidate: chio_keyring::KeyLogSyncResponse,
}

impl PendingFork {
    fn new(directory: &tempfile::TempDir) -> (Self, SqlitePinnedKeyLogVerifier) {
        let fixture = LogFixture::new();
        let first =
            fixture.store_with_genesis(&trusted_temp_path(directory, "first.sqlite"), 3_000);
        let second =
            fixture.store_with_genesis(&trusted_temp_path(directory, "second.sqlite"), 3_050);
        let path = trusted_temp_path(directory, "verifier.sqlite");
        let verifier = SqlitePinnedKeyLogVerifier::provision(
            &path,
            fixture.policy(),
            Arc::new(FixedClock(3_060)),
        )
        .test_unwrap();
        let pin = verifier
            .apply_sync(&first.synchronization_response(None).test_unwrap())
            .test_unwrap();
        let candidate = second.synchronization_response(None).test_unwrap();
        assert_eq!(candidate.checkpoints.len(), 1);
        let other = &candidate.checkpoints[0];
        assert_eq!(other.body.checkpoint_sequence, pin.checkpoint_sequence);
        assert_ne!(other.checkpoint_hash().test_unwrap(), pin.checkpoint_hash);
        (
            Self {
                fixture,
                path,
                pin,
                accepted: head(&first, 0),
                candidate,
            },
            verifier,
        )
    }

    fn reopen(&self) -> chio_keyring::Result<SqlitePinnedKeyLogVerifier> {
        SqlitePinnedKeyLogVerifier::open(
            &self.path,
            self.fixture.policy(),
            Arc::new(FixedClock(3_060)),
        )
    }

    fn assert_healthy(&self, verifier: &SqlitePinnedKeyLogVerifier) {
        assert_eq!(verifier.pin().test_unwrap().as_ref(), Some(&self.pin));
        assert!(verifier.conflicts().test_unwrap().is_empty());
        assert!(verifier.witnessed_state().test_unwrap().is_some());
    }

    fn retain_fork(
        &self,
        verifier: SqlitePinnedKeyLogVerifier,
    ) -> chio_keyring::CheckpointEquivocationEvidence {
        assert!(matches!(
            verifier.apply_sync(&self.candidate),
            Err(KeyringError::EquivocationDetected)
        ));
        assert_eq!(verifier.pin().test_unwrap().as_ref(), Some(&self.pin));
        let mut conflicts = verifier.conflicts().test_unwrap();
        assert_eq!(conflicts.len(), 1);
        let pair = conflicts.remove(0);
        assert_eq!(
            pair.first.checkpoint_hash().test_unwrap(),
            self.pin.checkpoint_hash
        );
        assert_eq!(pair.conflicting, self.candidate.checkpoints[0]);
        drop(verifier);
        assert!(matches!(
            self.reopen(),
            Err(KeyringError::EquivocationDetected)
        ));
        pair
    }
}

fn resign_raw_checkpoint(candidate: &mut SignedKeyLogCheckpoint, fixture: &LogFixture) {
    use chio_core_types::{sign_wrapped, verify_wrapped};
    use chio_keyring::{KEY_LOG_CHECKPOINT_SCHEMA, KEY_LOG_WITNESS_STATEMENT_SCHEMA};

    let operator = &fixture.operator;
    // Model a nonconforming producer. The wrapper uses the correct schema
    // and every signature covers the changed bytes, including the witnesses.
    let (outcome, _) =
        sign_wrapped(operator, KEY_LOG_CHECKPOINT_SCHEMA, &candidate.body).test_unwrap();
    candidate.operator_signature = outcome.signature;
    let key = log_fixture::role_key(operator);
    assert_eq!(candidate.operator_key_id, key.id());
    verify_wrapped(
        &key,
        KEY_LOG_CHECKPOINT_SCHEMA,
        &candidate.body,
        &candidate.operator_signature,
    )
    .test_unwrap();
    let statement = serde_json::json!({
        "schema": KEY_LOG_WITNESS_STATEMENT_SCHEMA,
        "checkpoint_hash": candidate.checkpoint_hash().test_unwrap(),
    });
    assert_eq!(candidate.witness_signatures.len(), 2);
    for (slot, signature) in candidate.witness_signatures.iter_mut().enumerate() {
        assert_eq!(
            signature.witness_id.as_str(),
            log_fixture::WITNESS_IDS[slot]
        );
        let witness = &fixture.witnesses[slot];
        signature.signature = sign_wrapped(witness, KEY_LOG_WITNESS_STATEMENT_SCHEMA, &statement)
            .test_unwrap()
            .0
            .signature;
        verify_wrapped(
            &log_fixture::role_key(witness),
            KEY_LOG_WITNESS_STATEMENT_SCHEMA,
            &statement,
            &signature.signature,
        )
        .test_unwrap();
    }
}

#[test]
fn malformed_predecessors_cannot_latch_a_fork_on_sync() {
    let directory = private_tempdir().test_unwrap();
    let fixture = LogFixture::new();
    let store = fixture.store_with_genesis(&trusted_temp_path(&directory, "log.sqlite"), 3_000);
    let genesis = store.load_events().test_unwrap().remove(0);
    let rotation = fixture.rotation(&genesis, 2_000);
    let next = fixture.append_witnessed(&store, &rotation);
    let next_hash = next.checkpoint_hash().test_unwrap();
    store
        .activate_rotation(&rotation.body.event_id, &next_hash, &fixture.operator)
        .test_unwrap();
    let good = store.synchronization_response(None).test_unwrap();
    assert_eq!(good.checkpoints.len(), 2);
    let path = trusted_temp_path(&directory, "predecessor.sqlite");
    let verifier =
        SqlitePinnedKeyLogVerifier::provision(&path, fixture.policy(), Arc::new(FixedClock(3_060)))
            .test_unwrap();
    let pin = verifier.apply_sync(&good).test_unwrap();
    assert_eq!(pin.checkpoint_hash, next_hash);
    let assert_unchanged = |verifier: &SqlitePinnedKeyLogVerifier| {
        assert_eq!(verifier.pin().test_unwrap().as_ref(), Some(&pin));
        assert!(verifier.conflicts().test_unwrap().is_empty());
        assert!(verifier.gossip_observations().test_unwrap().is_empty());
        assert!(verifier.witnessed_state().test_unwrap().is_some());
    };
    assert_unchanged(&verifier);
    let fresh_path = trusted_temp_path(&directory, "predecessor-fresh.sqlite");
    let fresh = SqlitePinnedKeyLogVerifier::provision(
        &fresh_path,
        fixture.policy(),
        Arc::new(FixedClock(3_060)),
    )
    .test_unwrap();
    let assert_empty = |verifier: &SqlitePinnedKeyLogVerifier| {
        assert_eq!(verifier.pin().test_unwrap(), None);
        assert!(verifier.conflicts().test_unwrap().is_empty());
        assert!(verifier.witnessed_state().test_unwrap().is_none());
    };
    for (index, link) in [(0, Some(next_hash)), (1, None)] {
        let mut broken = good.clone();
        let candidate = &mut broken.checkpoints[index];
        assert_ne!(candidate.body.previous_checkpoint_hash, link);
        candidate.body.previous_checkpoint_hash = link;
        resign_raw_checkpoint(candidate, &fixture);
        assert_ne!(
            candidate.checkpoint_hash().test_unwrap(),
            good.checkpoints[index].checkpoint_hash().test_unwrap()
        );
        assert!(matches!(
            candidate.verify_operator(&log_fixture::role_key(&fixture.operator)),
            Err(KeyringError::InvalidCheckpoint(_))
        ));
        assert!(matches!(
            verifier.apply_sync(&broken),
            Err(KeyringError::InvalidCheckpoint(_))
        ));
        assert_unchanged(&verifier);
        assert!(matches!(
            fresh.apply_sync(&broken),
            Err(KeyringError::InvalidCheckpoint(_))
        ));
        assert_empty(&fresh);
    }
    drop(fresh);
    let fresh = SqlitePinnedKeyLogVerifier::open(
        &fresh_path,
        fixture.policy(),
        Arc::new(FixedClock(3_060)),
    )
    .test_unwrap();
    assert_empty(&fresh);
    assert_eq!(fresh.apply_sync(&good).test_unwrap(), pin);
    drop(verifier);
    let reopened =
        SqlitePinnedKeyLogVerifier::open(&path, fixture.policy(), Arc::new(FixedClock(3_060)))
            .test_unwrap();
    assert_unchanged(&reopened);
}

#[test]
fn operator_signed_wrong_inner_schema_cannot_poison_a_pin() {
    const WRONG: &str = "chio.key-log.checkpoint.v999";
    let directory = private_tempdir().test_unwrap();
    let (fork, verifier) = PendingFork::new(&directory);
    let mut response = fork.candidate.clone();
    let candidate = &mut response.checkpoints[0];
    candidate.body = fork.accepted.body.clone();
    candidate.body.schema = WRONG.into();
    assert_ne!(
        candidate.checkpoint_hash().test_unwrap(),
        fork.pin.checkpoint_hash
    );
    let operator = &fork.fixture.operator;
    assert!(matches!(
        SignedKeyLogCheckpoint::sign(candidate.body.clone(), operator),
        Err(KeyringError::UnsupportedSchema(schema)) if schema == WRONG
    ));

    resign_raw_checkpoint(candidate, &fork.fixture);
    let key = log_fixture::role_key(operator);
    assert!(matches!(
        candidate.verify_operator(&key),
        Err(KeyringError::UnsupportedSchema(schema)) if schema == WRONG
    ));
    assert!(matches!(
        verifier.apply_sync(&response),
        Err(KeyringError::UnsupportedSchema(schema)) if schema == WRONG
    ));
    fork.assert_healthy(&verifier);
    drop(verifier);
    fork.assert_healthy(&fork.reopen().test_unwrap());
}

#[test]
fn fresh_operator_signature_on_same_head_survives_witness_gossip_and_reopen() {
    let directory = private_tempdir().test_unwrap();
    let (fork, verifier) = PendingFork::new(&directory);
    let checkpoint =
        SignedKeyLogCheckpoint::sign(fork.accepted.body.clone(), &fork.fixture.operator)
            .test_unwrap();
    assert_ne!(
        checkpoint.operator_signature,
        fork.accepted.operator_signature
    );
    assert_eq!(
        checkpoint.checkpoint_hash().test_unwrap(),
        fork.pin.checkpoint_hash
    );
    let witness_id = chio_keyring::WitnessId::new(log_fixture::WITNESS_IDS[2]).test_unwrap();
    assert!(fork
        .accepted
        .witness_signatures
        .iter()
        .all(|slot| slot.witness_id != witness_id));
    let gossip = chio_keyring::CheckpointGossip {
        witness_signature: chio_keyring::WitnessSignature::sign(
            &checkpoint,
            witness_id,
            &fork.fixture.witnesses[2],
        )
        .test_unwrap(),
        checkpoint,
    };
    verifier.import_gossip(&gossip).test_unwrap();
    fork.assert_healthy(&verifier);
    drop(verifier);
    let reopened = fork.reopen().test_unwrap();
    fork.assert_healthy(&reopened);
    assert_eq!(reopened.gossip_observations().test_unwrap(), vec![gossip]);
    let db = rusqlite::Connection::open_with_flags(
        &fork.path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .test_unwrap();
    let stored: Vec<u8> = db
        .query_row(
            "SELECT canonical_checkpoint FROM verifier_checkpoints WHERE checkpoint_sequence = 0",
            [],
            |row| row.get(0),
        )
        .test_unwrap();
    assert_eq!(
        stored,
        chio_core_types::canonical_json_bytes(&fork.accepted).test_unwrap()
    );
}

#[test]
fn duplicate_witness_slots_cannot_poison_retained_conflict_evidence() {
    let directory = private_tempdir().test_unwrap();
    let (fork, verifier) = PendingFork::new(&directory);
    let mut malformed = fork.candidate.clone();
    let checkpoint = &mut malformed.checkpoints[0];
    let slots = &mut checkpoint.witness_signatures;
    assert_eq!(slots.len(), 2);
    slots[1] = slots[0].clone();
    // Witness slots are outside the operator commitment. This typed input is
    // authentic at that layer, but cannot be decoded from the archive.
    checkpoint
        .verify_operator(&log_fixture::role_key(&fork.fixture.operator))
        .test_unwrap();
    let encoded = chio_core_types::canonical_json_bytes(&malformed).test_unwrap();
    assert!(matches!(
        chio_keyring::KeyLogSyncResponse::from_canonical_bytes(&encoded),
        Err(KeyringError::UntrustedInput(
            chio_core_types::canonical::UntrustedJsonError::Decode(_)
        ))
    ));
    assert!(matches!(
        verifier.apply_sync(&malformed),
        Err(KeyringError::DuplicateIdentifier)
    ));
    fork.assert_healthy(&verifier);
    drop(verifier);
    fork.assert_healthy(&fork.reopen().test_unwrap());
}

#[test]
fn ignored_conflict_insert_must_not_report_durable_equivocation() {
    let directory = private_tempdir().test_unwrap();
    let (fork, verifier) = PendingFork::new(&directory);
    // The verifier writes through a different connection, so this trigger
    // belongs to the private test database, not the connection's TEMP schema.
    let db = rusqlite::Connection::open(&fork.path).test_unwrap();
    db.execute_batch(
        "CREATE TRIGGER ignore_conflict BEFORE INSERT ON verifier_conflicts
         BEGIN SELECT RAISE(IGNORE); END;",
    )
    .test_unwrap();
    let result = verifier.apply_sync(&fork.candidate);
    db.execute_batch("DROP TRIGGER ignore_conflict;")
        .test_unwrap();
    drop(db);
    assert!(matches!(
        result,
        Err(KeyringError::StateInvariant(
            "conflict evidence was not retained"
        ))
    ));
    fork.assert_healthy(&verifier);
    drop(verifier);
    let reopened = fork.reopen().test_unwrap();
    fork.assert_healthy(&reopened);
    fork.retain_fork(reopened);
}

#[test]
fn wrong_conflict_hash_is_corruption_not_equivocation() {
    let directory = private_tempdir().test_unwrap();
    let (fork, verifier) = PendingFork::new(&directory);
    let pair = fork.retain_fork(verifier);
    let incorrect = sha256(b"wrong conflict digest");
    assert_ne!(incorrect, pair.evidence_hash().test_unwrap());
    let db = rusqlite::Connection::open(&fork.path).test_unwrap();
    assert_eq!(
        db.execute(
            "UPDATE verifier_conflicts SET conflict_hash = ?1 WHERE conflict_hash = ?2",
            rusqlite::params![
                incorrect.to_string(),
                pair.evidence_hash().test_unwrap().to_string()
            ],
        )
        .test_unwrap(),
        1
    );
    drop(db);
    assert!(matches!(
        fork.reopen(),
        Err(KeyringError::StateInvariant(
            "conflict evidence hash mismatch"
        ))
    ));
}

#[test]
fn correctly_hashed_same_head_pair_is_corruption_not_equivocation() {
    let directory = private_tempdir().test_unwrap();
    let (fork, verifier) = PendingFork::new(&directory);
    let mut pair = fork.retain_fork(verifier);
    let original = pair.evidence_hash().test_unwrap();
    // A legacy envelope digest distinguished fresh signatures of one head.
    // Both signatures authenticate, but the body identities are identical.
    pair.conflicting =
        SignedKeyLogCheckpoint::sign(pair.first.body.clone(), &fork.fixture.operator).test_unwrap();
    pair.conflicting.witness_signatures = pair.first.witness_signatures.clone();
    let policy = fork.fixture.policy();
    for head in [&pair.first, &pair.conflicting] {
        head.verify_operator(policy.operator_public_key())
            .test_unwrap();
        head.verify_witnesses(policy.witness_public_keys())
            .test_unwrap();
    }
    assert_ne!(
        pair.first.operator_signature,
        pair.conflicting.operator_signature
    );
    assert_eq!(pair.first.body, pair.conflicting.body);
    assert_eq!(
        pair.first.checkpoint_hash().test_unwrap(),
        pair.conflicting.checkpoint_hash().test_unwrap()
    );
    assert_corrupt_pair(&fork, original, &pair);
}

#[test]
fn correctly_hashed_distinct_positions_are_not_a_conflict() {
    use chio_keyring::CheckpointConflictKind;
    let directory = private_tempdir().test_unwrap();
    let (fork, verifier) = PendingFork::new(&directory);
    let mut pair = fork.retain_fork(verifier);
    let branch = fork
        .fixture
        .store_with_genesis(&trusted_temp_path(&directory, "branch.sqlite"), 3_000);
    let rotation = fork.fixture.rotation(&fork.fixture.genesis(), 2_000);
    fork.fixture.append_witnessed(&branch, &rotation);
    let next = head(&branch, 1);
    assert_eq!(
        next.body.previous_checkpoint_hash.as_ref(),
        Some(&fork.pin.checkpoint_hash)
    );
    assert_ne!(
        pair.first.body.checkpoint_sequence,
        next.body.checkpoint_sequence
    );
    assert_ne!(pair.first.body.tree_size, next.body.tree_size);
    assert_ne!(
        pair.first.checkpoint_hash().test_unwrap(),
        next.checkpoint_hash().test_unwrap()
    );
    let mut original = pair.evidence_hash().test_unwrap();
    pair.conflicting = next;
    for kind in [
        CheckpointConflictKind::CheckpointSequence,
        CheckpointConflictKind::TreeSize,
    ] {
        pair.kind = kind;
        assert_corrupt_pair(&fork, original, &pair);
        original = pair.evidence_hash().test_unwrap();
    }
}

fn assert_corrupt_pair(
    fork: &PendingFork,
    original: chio_core_types::Hash,
    pair: &chio_keyring::CheckpointEquivocationEvidence,
) {
    let encoded = chio_core_types::canonical_json_bytes(pair).test_unwrap();
    let digest = sha256(&encoded);
    assert_ne!(original, digest);
    let db = rusqlite::Connection::open(&fork.path).test_unwrap();
    assert_eq!(db.execute(
        "UPDATE verifier_conflicts SET conflict_hash = ?1, canonical_evidence = ?2 WHERE conflict_hash = ?3",
        rusqlite::params![digest.to_string(), encoded, original.to_string()],
    ).test_unwrap(), 1);
    drop(db);
    assert!(matches!(
        fork.reopen(),
        Err(KeyringError::StateInvariant(
            "invalid checkpoint conflict pair"
        ))
    ));
}

#[test]
fn conflicting_gossip_halts_eventless_verifier_before_first_sync() {
    let directory = private_tempdir().test_unwrap();
    let fixture = LogFixture::new();
    let path = trusted_temp_path(&directory, "eventless.sqlite");
    let verifier =
        SqlitePinnedKeyLogVerifier::provision(&path, fixture.policy(), Arc::new(FixedClock(3_060)))
            .test_unwrap();
    let gossip = |name: &str, at: u64, slot: usize| {
        let store = fixture.store_with_genesis(&trusted_temp_path(&directory, name), at);
        let checkpoint = head(&store, 0);
        chio_keyring::CheckpointGossip {
            witness_signature: checkpoint.witness_signatures[slot].clone(),
            checkpoint,
        }
    };
    let first = gossip("first.sqlite", 3_000, 0);
    let second = gossip("second.sqlite", 3_050, 1);
    assert_eq!(
        first.checkpoint.body.checkpoint_sequence,
        second.checkpoint.body.checkpoint_sequence
    );
    assert_ne!(
        first.checkpoint.checkpoint_hash().test_unwrap(),
        second.checkpoint.checkpoint_hash().test_unwrap()
    );

    let assert_empty_history = || {
        assert_eq!(verifier.pin().test_unwrap(), None);
        let db = rusqlite::Connection::open_with_flags(
            &path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .test_unwrap();
        let events: i64 = db
            .query_row("SELECT COUNT(*) FROM verifier_events", [], |row| row.get(0))
            .test_unwrap();
        assert_eq!(events, 0);
    };
    assert_empty_history();
    verifier.import_gossip(&first).test_unwrap();
    assert_empty_history();
    assert!(verifier.witnessed_state().test_unwrap().is_none());
    assert!(matches!(
        verifier.import_gossip(&second),
        Err(KeyringError::EquivocationDetected)
    ));
    assert_empty_history();
    assert_eq!(verifier.conflicts().test_unwrap().len(), 1);
    assert!(matches!(
        verifier.witnessed_state(),
        Err(KeyringError::EquivocationDetected)
    ));
    drop(verifier);
    assert!(matches!(
        SqlitePinnedKeyLogVerifier::open(&path, fixture.policy(), Arc::new(FixedClock(3_060))),
        Err(KeyringError::EquivocationDetected)
    ));
}

#[test]
fn retained_fork_blocks_an_otherwise_valid_witnessed_increment() {
    let directory = private_tempdir().test_unwrap();
    let fixture = LogFixture::new();
    let first = fixture.store_with_genesis(&trusted_temp_path(&directory, "first.sqlite"), 3_000);
    let second = fixture.store_with_genesis(&trusted_temp_path(&directory, "second.sqlite"), 3_050);
    let provision = |name: &str| {
        SqlitePinnedKeyLogVerifier::provision(
            trusted_temp_path(&directory, name),
            fixture.policy(),
            Arc::new(FixedClock(3_060)),
        )
        .test_unwrap()
    };
    let control = provision("control.sqlite");
    let verifier = provision("verifier.sqlite");
    let base = first.synchronization_response(None).test_unwrap();
    let pin = verifier.apply_sync(&base).test_unwrap();
    assert_eq!(control.apply_sync(&base).test_unwrap(), pin);

    // Grow the accepted branch, including a witnessed rotation and consistency proof.
    let rotation = fixture.rotation(&base.event_envelopes[0], 2_000);
    let next = fixture.append_witnessed(&first, &rotation);
    let next_hash = next.checkpoint_hash().test_unwrap();
    first
        .activate_rotation(&rotation.body.event_id, &next_hash, &fixture.operator)
        .test_unwrap();
    let increment = first.synchronization_response(Some(&pin)).test_unwrap();
    assert_eq!(
        increment.base_checkpoint_hash.as_ref(),
        Some(&pin.checkpoint_hash)
    );
    assert!(increment.consistency_proof.is_some());
    assert_eq!(increment.checkpoints.len(), 1);
    assert_eq!(increment.checkpoints[0].witness_signatures.len(), 2);
    let advanced = control.apply_sync(&increment).test_unwrap();
    assert_eq!(advanced.checkpoint_hash, next_hash);
    assert_eq!(advanced.checkpoint_sequence, pin.checkpoint_sequence + 1);

    let conflicting = second.synchronization_response(None).test_unwrap();
    assert!(matches!(
        verifier.apply_sync(&conflicting),
        Err(KeyringError::EquivocationDetected)
    ));
    let retained = verifier.conflicts().test_unwrap();
    assert_eq!(retained.len(), 1);
    assert_eq!(verifier.pin().test_unwrap().as_ref(), Some(&pin));
    assert!(matches!(
        verifier.apply_sync(&increment),
        Err(KeyringError::EquivocationDetected)
    ));
    assert_eq!(verifier.pin().test_unwrap(), Some(pin));
    assert_eq!(verifier.conflicts().test_unwrap(), retained);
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
fn forged_unsealed_revoke_does_not_change_the_verdict_under_an_earlier_sealed_head() {
    // The head at sequence 1 (position 2) is sealed under a delegated
    // key. The unsealed `Revoke` at position 3 cannot change the verdict
    // for an artifact anchored at position 2, which is archive verified.
    let log = Deactivated::new(KeyLogOperation::Revoke);
    let directory = private_tempdir().test_unwrap();
    let store = durable(&log, &trusted_temp_path(&directory, "keylog.sqlite"));
    let verifier = synced_verifier(&directory, &log, &store);
    verifier
        .import_seal(&seal_evidence(&head(&store, 1)))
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
fn provisional_revocation_omitted_from_the_next_sealed_root_lapses() {
    // B1: a sealed head at sequence 2 whose root omits the `Revoke` wins.
    // The verifier drops its unsealed branch and re-syncs the sealed one.
    let log = Deactivated::new(KeyLogOperation::Revoke);
    let directory = private_tempdir().test_unwrap();
    let store = durable(&log, &trusted_temp_path(&directory, "keylog.sqlite"));
    let verifier = synced_verifier(&directory, &log, &store);
    let (_, sealed) = sealed_branch(&directory);
    verifier
        .import_seal(&seal_evidence(&head(&sealed, 2)))
        .test_unwrap();
    let base = verifier.pin().test_unwrap();
    verifier
        .apply_sync(&sealed.synchronization_response(base.as_ref()).test_unwrap())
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
fn sealed_head_dropping_a_provisional_revoke_reports_the_dropped_range() {
    // B1: dropping the unsealed branch persists the equivocation evidence,
    // returns the dropped range and moves the pin back to the last common
    // head, sequence 1. The resolved conflict does not halt the verifier.
    let log = Deactivated::new(KeyLogOperation::Revoke);
    let directory = private_tempdir().test_unwrap();
    let store = durable(&log, &trusted_temp_path(&directory, "keylog.sqlite"));
    let verifier = synced_verifier(&directory, &log, &store);
    let (_, sealed) = sealed_branch(&directory);
    let dropped = verifier
        .import_seal(&seal_evidence(&head(&sealed, 2)))
        .test_unwrap();
    assert_eq!(
        dropped,
        Some(DroppedCheckpoints {
            first_sequence: 2,
            last_sequence: 2,
        })
    );
    assert_eq!(verifier.dropped_branches().test_unwrap().len(), 1);
    assert!(verifier.conflicts().test_unwrap().is_empty());
    assert_eq!(
        verifier
            .pin()
            .test_unwrap()
            .test_unwrap()
            .checkpoint_sequence,
        1
    );
    assert!(verifier.witnessed_state().test_unwrap().is_some());

    // The dropped-branch record is durable: a restart reads it back.
    let recorded = verifier.dropped_branches().test_unwrap();
    drop(verifier);
    let reopened = SqlitePinnedKeyLogVerifier::open(
        trusted_temp_path(&directory, "verifier.sqlite"),
        log.fixture.policy(),
        Arc::new(FixedClock(5_050)),
    )
    .test_unwrap();
    assert_eq!(reopened.dropped_branches().test_unwrap(), recorded);
    assert!(reopened.conflicts().test_unwrap().is_empty());
    assert_eq!(
        reopened
            .pin()
            .test_unwrap()
            .test_unwrap()
            .checkpoint_sequence,
        1
    );
}

#[test]
fn sealed_head_diverging_before_its_sequence_halts_and_drops_nothing() {
    // The sealed branch at sequence 2 holds another rotation at sequence 1,
    // so it leaves the retained log before the sealed sequence. Dropping
    // only sequence 2 would keep the other branch's rotation: the verifier
    // halts with the named error, records the conflict and drops nothing.
    let log = Deactivated::new(KeyLogOperation::Revoke);
    let directory = private_tempdir().test_unwrap();
    let store = durable(&log, &trusted_temp_path(&directory, "keylog.sqlite"));
    let verifier = synced_verifier(&directory, &log, &store);
    let pin = verifier.pin().test_unwrap();
    let fixture = LogFixture::new();
    let genesis = fixture.genesis();
    let rotation = fixture.rotation(&genesis, 2_100);
    let deactivation = fixture.deactivation(
        &rotation,
        "event.deactivate",
        &fixture.old.public_key(),
        KeyLogOperation::Revoke,
        &fixture.new,
        4_000,
    );
    let other = Deactivated {
        fixture,
        genesis,
        rotation,
        deactivation,
    };
    let diverged = durable(&other, &trusted_temp_path(&directory, "diverged.sqlite"));
    // Signatures are randomized, so compare the signed bodies.
    assert_eq!(head(&diverged, 0).body, head(&store, 0).body);
    assert_ne!(head(&diverged, 1).body, head(&store, 1).body);
    assert!(matches!(
        verifier.import_seal(&seal_evidence(&head(&diverged, 2))),
        Err(KeyringError::SealedBranchDivergesEarlier)
    ));
    assert_eq!(verifier.pin().test_unwrap(), pin);
    assert!(verifier.dropped_branches().test_unwrap().is_empty());
    assert_eq!(verifier.conflicts().test_unwrap().len(), 1);
    // The persisted conflict halts the next sync.
    assert!(matches!(
        verifier.apply_sync(&diverged.synchronization_response(None).test_unwrap()),
        Err(KeyringError::EquivocationDetected)
    ));
}

#[test]
fn seal_over_a_checkpoint_the_verifier_cannot_verify_drops_nothing() {
    // The sealed branch's head arrives without its checkpoint, then with a
    // checkpoint stripped of its witness quorum: both are refused, and the
    // retained unsealed branch, pin and conflict records are unchanged.
    let log = Deactivated::new(KeyLogOperation::Revoke);
    let directory = private_tempdir().test_unwrap();
    let store = durable(&log, &trusted_temp_path(&directory, "keylog.sqlite"));
    let verifier = synced_verifier(&directory, &log, &store);
    let pin = verifier.pin().test_unwrap();
    let (_, sealed) = sealed_branch(&directory);
    let sealed_head = head(&sealed, 2);
    let mut bare = seal_evidence(&sealed_head);
    bare.checkpoint = None;
    let mut unwitnessed = seal_evidence(&sealed_head);
    if let Some(checkpoint) = unwitnessed.checkpoint.as_mut() {
        checkpoint.witness_signatures.clear();
    }
    for evidence in [bare, unwitnessed] {
        assert!(verifier.import_seal(&evidence).is_err());
        assert_eq!(verifier.pin().test_unwrap(), pin);
        assert!(verifier.dropped_branches().test_unwrap().is_empty());
        assert!(verifier.conflicts().test_unwrap().is_empty());
    }
}

#[test]
fn sealed_head_conflicting_with_an_earlier_sealed_head_halts() {
    // B1: two sealed heads for one sequence halt with equivocation; a
    // sealed head is never discarded.
    let log = Deactivated::new(KeyLogOperation::Revoke);
    let directory = private_tempdir().test_unwrap();
    let store = durable(&log, &trusted_temp_path(&directory, "keylog.sqlite"));
    let verifier = synced_verifier(&directory, &log, &store);
    verifier
        .import_seal(&seal_evidence(&head(&store, 2)))
        .test_unwrap();
    let (_, sealed) = sealed_branch(&directory);
    assert!(matches!(
        verifier.import_seal(&seal_evidence(&head(&sealed, 2))),
        Err(KeyringError::EquivocationDetected)
    ));
}
