//! Sealed key-log heads and the sealer hook (master plan 5.1, key structure
//! and sealer rule).
//!
//! No seal delegation can be verified until its schema id is registered
//! (w2a B1), so every seal is refused: the refusal tests run now, and the
//! tests of an accepted seal are held. A held test seals with bytes from a
//! key the cold root has not delegated; B1 replaces them with a seal made
//! under the delegation the test names, with `slh-dsa` on
//! `chio_test_support::stack::on_big_stack`.

use chio_test_support::prelude::*;

use std::sync::Arc;

use chio_core_types::{sha256, KeyId, SealSignature, SEAL_SIGNATURE_LEN};
use chio_keyring::{
    KeyringError, SealedKeyLogHead, SignedKeyLogCheckpoint, SqliteKeyLogStore,
    SqlitePinnedKeyLogVerifier,
};

#[path = "support/log.rs"]
mod log_fixture;
mod support;

use log_fixture::{FixedClock, LogFixture};
use support::{cold_root, private_tempdir, trusted_temp_path};

/// A seal key the cold root has not delegated.
const UNDELEGATED_SEAL_KEY: KeyId = KeyId::from_bytes([0x33; 32]);

fn seal(checkpoint: &SignedKeyLogCheckpoint, seal_key_id: KeyId) -> SealedKeyLogHead {
    SealedKeyLogHead {
        checkpoint_sequence: checkpoint.body.checkpoint_sequence,
        checkpoint_hash: checkpoint.checkpoint_hash().test_unwrap(),
        seal_key_id,
        seal: SealSignature::from_bytes(&[0u8; SEAL_SIGNATURE_LEN]).test_unwrap(),
    }
}

struct SealedLog {
    store: Arc<SqliteKeyLogStore>,
    verifier: SqlitePinnedKeyLogVerifier,
    genesis_head: SignedKeyLogCheckpoint,
    // Dropped last, after the databases inside it are closed.
    _directory: tempfile::TempDir,
}

/// A store holding a witnessed genesis, and a verifier synced to it.
fn sealed_log() -> SealedLog {
    let fixture = LogFixture::new();
    let directory = private_tempdir().test_unwrap();
    let store = fixture.store_with_genesis(&trusted_temp_path(&directory, "keylog.sqlite"), 3_000);
    let verifier = SqlitePinnedKeyLogVerifier::provision(
        trusted_temp_path(&directory, "verifier.sqlite"),
        fixture.policy(),
        Arc::new(FixedClock(3_050)),
    )
    .test_unwrap();
    verifier
        .apply_sync(&store.synchronization_response(None).test_unwrap())
        .test_unwrap();
    let genesis_head = store.load_checkpoints().test_unwrap()[0].checkpoint.clone();
    SealedLog {
        store,
        verifier,
        genesis_head,
        _directory: directory,
    }
}

#[test]
fn seal_without_a_delegation_is_refused() {
    let log = sealed_log();
    let head = seal(&log.genesis_head, UNDELEGATED_SEAL_KEY);
    assert!(matches!(
        log.store.attach_seal(head.clone()),
        Err(KeyringError::SealDelegationUnavailable)
    ));
    assert!(matches!(
        log.verifier.import_seal(&head),
        Err(KeyringError::SealDelegationUnavailable)
    ));
    // Refused seals change nothing.
    assert_eq!(
        log.store
            .load_state()
            .test_unwrap()
            .test_unwrap()
            .sealed_through(),
        None
    );
}

#[test]
fn every_import_seal_is_refused_until_delegations_exist() {
    let log = sealed_log();
    for seal_key in [UNDELEGATED_SEAL_KEY, KeyId::from_bytes([0x44; 32])] {
        assert!(matches!(
            log.verifier.import_seal(&seal(&log.genesis_head, seal_key)),
            Err(KeyringError::SealDelegationUnavailable)
        ));
    }
    let mut unknown = seal(&log.genesis_head, UNDELEGATED_SEAL_KEY);
    unknown.checkpoint_sequence = 7;
    assert!(matches!(
        log.verifier.import_seal(&unknown),
        Err(KeyringError::SealRejected(_))
    ));
}

#[test]
fn seal_over_another_checkpoint_is_refused() {
    let log = sealed_log();
    let mut other = seal(&log.genesis_head, UNDELEGATED_SEAL_KEY);
    other.checkpoint_hash = sha256(b"another checkpoint");
    assert!(matches!(
        log.verifier.import_seal(&other),
        Err(KeyringError::SealRejected("seal names another checkpoint"))
    ));
    assert!(matches!(
        log.store.attach_seal(other),
        Err(KeyringError::SealRejected("seal names another checkpoint"))
    ));
}

#[test]
fn seal_under_the_cold_root_directly_is_refused_for_heads() {
    let log = sealed_log();
    let head = seal(&log.genesis_head, cold_root().id());
    assert!(matches!(
        log.verifier.import_seal(&head),
        Err(KeyringError::SealRejected(
            "the cold root seals delegations, not key-log heads"
        ))
    ));
    assert!(matches!(
        log.store.attach_seal(head),
        Err(KeyringError::SealRejected(
            "the cold root seals delegations, not key-log heads"
        ))
    ));
}

#[test]
fn key_log_sealer_refuses_a_head_not_in_the_local_store() {
    let log = sealed_log();
    assert!(matches!(
        log.store.checkpoint_wrapper_for_sealing(1),
        Err(KeyringError::InvalidCheckpoint(
            "head to seal is not in the local key-log store"
        ))
    ));
    // A head another party offers is never sealed: the hook takes only a
    // sequence and reads the head from this store.
    assert!(matches!(
        log.store
            .attach_seal(seal(&log.genesis_head, UNDELEGATED_SEAL_KEY)),
        Err(KeyringError::SealDelegationUnavailable)
    ));
}

#[test]
fn sealer_hook_reads_the_wrapper_from_the_local_store() {
    let log = sealed_log();
    let wrapper = log.store.checkpoint_wrapper_for_sealing(0).test_unwrap();
    assert_eq!(
        wrapper.as_bytes(),
        log.genesis_head.seal_wrapper().test_unwrap().as_bytes()
    );
    assert_eq!(
        wrapper.as_bytes().len(),
        chio_core_types::SIGNING_WRAPPER_LEN
    );
}

#[test]
fn sealer_hook_refuses_an_unwitnessed_head() {
    let fixture = LogFixture::new();
    let directory = private_tempdir().test_unwrap();
    let store = fixture.store_with_genesis(&trusted_temp_path(&directory, "keylog.sqlite"), 3_000);
    let suspend = fixture.suspend(&fixture.genesis(), &fixture.old.public_key(), 2_000);
    store
        .append_event(&suspend, &fixture.operator)
        .test_unwrap();
    assert!(matches!(
        store.checkpoint_wrapper_for_sealing(1),
        Err(KeyringError::InvalidWitnessActivation)
    ));
}

#[test]
#[ignore = "pq-cutover-freeze: seal delegation id (held on w2a B1)"]
fn seal_under_a_delegated_key_in_scope_marks_the_head_sealed() {
    // B1: the cold root delegates a seal key for the checkpoint scope set.
    let log = sealed_log();
    log.store
        .attach_seal(seal(&log.genesis_head, UNDELEGATED_SEAL_KEY))
        .test_unwrap();
    assert!(log
        .store
        .load_state()
        .test_unwrap()
        .test_unwrap()
        .sealed_through()
        .is_some());
}

#[test]
#[ignore = "pq-cutover-freeze: seal delegation id (held on w2a B1)"]
fn seal_under_a_key_delegated_for_another_scope_is_refused() {
    // B1: the seal key is delegated for a scope set without
    // `chio.key-log.checkpoint.v1`.
    let log = sealed_log();
    assert!(matches!(
        log.verifier
            .import_seal(&seal(&log.genesis_head, UNDELEGATED_SEAL_KEY)),
        Err(KeyringError::SealRejected(_))
    ));
}

#[test]
#[ignore = "pq-cutover-freeze: seal delegation id (held on w2a B1)"]
fn seal_delegation_scope_set_is_exactly_the_two_checkpoint_kinds() {
    // B1: the delegation's scope set is exactly
    // {chio.checkpoint_statement.v1, chio.key-log.checkpoint.v1}.
    let log = sealed_log();
    log.verifier
        .import_seal(&seal(&log.genesis_head, UNDELEGATED_SEAL_KEY))
        .test_unwrap();
}

#[test]
#[ignore = "pq-cutover-freeze: seal delegation id (held on w2a B1)"]
fn seal_delegation_with_any_other_scope_is_refused() {
    // B1: a delegation naming a third scope, or an empty set, is refused.
    let log = sealed_log();
    assert!(matches!(
        log.verifier
            .import_seal(&seal(&log.genesis_head, KeyId::from_bytes([0x55; 32]))),
        Err(KeyringError::SealRejected(_))
    ));
}

#[test]
#[ignore = "pq-cutover-freeze: seal delegation id (held on w2a B1)"]
fn attach_seal_verifies_before_storing() {
    // B1: a refused seal leaves no row; an accepted one is stored once.
    let log = sealed_log();
    assert!(log
        .store
        .attach_seal(seal(&log.genesis_head, KeyId::from_bytes([0x55; 32])))
        .is_err());
    log.store
        .attach_seal(seal(&log.genesis_head, UNDELEGATED_SEAL_KEY))
        .test_unwrap();
}

#[test]
#[ignore = "pq-cutover-freeze: seal delegation id (held on w2a B1)"]
fn cold_root_signature_over_a_statement_other_than_delegation_enrolment_or_succession_is_refused() {
    // B1, B2: a real cold-root signature verifies over a delegation, an
    // enrolment or a succession, and over nothing else.
    let log = sealed_log();
    assert!(matches!(
        log.verifier
            .import_seal(&seal(&log.genesis_head, cold_root().id())),
        Err(KeyringError::SealRejected(_))
    ));
    log.verifier
        .import_seal(&seal(&log.genesis_head, UNDELEGATED_SEAL_KEY))
        .test_unwrap();
}

#[test]
#[ignore = "pq-cutover-freeze: seal delegation id (held on w2a B1)"]
fn seal_delegation_not_signed_by_the_pinned_cold_root_is_refused() {
    // B1: the delegation is signed by another SLH-DSA key.
    let log = sealed_log();
    assert!(matches!(
        log.verifier
            .import_seal(&seal(&log.genesis_head, KeyId::from_bytes([0x66; 32]))),
        Err(KeyringError::SealRejected(_))
    ));
}

#[test]
#[ignore = "pq-cutover-freeze: seal delegation id (held on w2a B2)"]
fn operator_enrolment_not_signed_by_the_pinned_cold_root_is_refused() {
    // B2: the operator key's enrolment is signed by another SLH-DSA key.
    let log = sealed_log();
    assert!(matches!(
        log.verifier
            .import_seal(&seal(&log.genesis_head, KeyId::from_bytes([0x77; 32]))),
        Err(KeyringError::SealRejected(_))
    ));
}

#[test]
#[ignore = "pq-cutover-freeze: seal delegation id (held on w2a B1)"]
fn suite_succession_not_signed_by_the_pinned_cold_root_is_refused() {
    // B1: the succession id the freeze assigns; signed by another key.
    let log = sealed_log();
    assert!(matches!(
        log.verifier
            .import_seal(&seal(&log.genesis_head, KeyId::from_bytes([0x88; 32]))),
        Err(KeyringError::SealRejected(_))
    ));
}

#[test]
#[ignore = "pq-cutover-freeze: seal delegation id (held on w2a B1)"]
fn seal_by_a_key_revoked_before_the_subjects_position_is_refused() {
    // B1: the seal key's revocation sits at a position before the head.
    let log = sealed_log();
    assert!(matches!(
        log.verifier
            .import_seal(&seal(&log.genesis_head, KeyId::from_bytes([0x99; 32]))),
        Err(KeyringError::SealRejected(_))
    ));
}

#[test]
#[ignore = "pq-cutover-freeze: seal delegation id (held on w2a B1)"]
fn seal_by_a_key_delegated_after_the_subjects_position_is_refused() {
    // B1: the delegation lands at a position after the head it seals.
    let log = sealed_log();
    assert!(matches!(
        log.verifier
            .import_seal(&seal(&log.genesis_head, KeyId::from_bytes([0xaa; 32]))),
        Err(KeyringError::SealRejected(_))
    ));
}
