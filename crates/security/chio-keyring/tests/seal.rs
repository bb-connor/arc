//! Sealed key-log heads and the sealer hook (master plan 5.1, key structure
//! and sealer rule; cards f1-seal and w2a B1).
//!
//! Every seal here is a real SLH-DSA-SHA2-256s seal under a key the pinned
//! test cold root delegated for the fixture's log.

use chio_test_support::prelude::*;

use std::sync::Arc;

use chio_core_types::crypto::{SealKeyClass, SignedSealDelegation};
use chio_core_types::{sha256, SealSignature, SEAL_SIGNATURE_LEN};
use chio_keyring::test_support::{
    delegate_seal_key, revoke_seal_key, seal_key_log_head, seal_statement, TestSealKey,
};
use chio_keyring::{
    KeyStatus, KeyringError, LogId, LogPosition, SealEvidence, SignedKeyLogCheckpoint,
    SqliteKeyLogStore, SqlitePinnedKeyLogVerifier, StatusSeal,
};

#[path = "support/log.rs"]
mod log_fixture;
mod support;

use log_fixture::{seal_evidence, seal_grant, seal_key, FixedClock, LogFixture};
use support::{cold_root_key, private_tempdir, trusted_temp_path};

struct SealedLog {
    fixture: LogFixture,
    store: Arc<SqliteKeyLogStore>,
    verifier: SqlitePinnedKeyLogVerifier,
    genesis_head: SignedKeyLogCheckpoint,
    store_path: std::path::PathBuf,
    // Dropped last, after the databases inside it are closed.
    _directory: tempfile::TempDir,
}

/// A store holding a witnessed genesis, and a verifier synced to it.
fn sealed_log() -> SealedLog {
    let fixture = LogFixture::new();
    let directory = private_tempdir().test_unwrap();
    let store_path = trusted_temp_path(&directory, "keylog.sqlite");
    let store = fixture.store_with_genesis(&store_path, 3_000);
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
        fixture,
        store,
        verifier,
        genesis_head,
        store_path,
        _directory: directory,
    }
}

impl SealedLog {
    fn store_sealed_through(&self) -> Option<LogPosition> {
        self.store
            .load_state()
            .test_unwrap()
            .test_unwrap()
            .sealed_through()
    }

    fn verifier_sealed_through(&self) -> Option<LogPosition> {
        self.verifier
            .witnessed_state()
            .test_unwrap()
            .test_unwrap()
            .sealed_through()
    }

    /// Both retained readers refuse `seal` with `reason` and store nothing.
    fn assert_refused(&self, seal: &SealEvidence, reason: &str) {
        for result in [
            self.store.attach_seal(seal.clone()),
            self.verifier.import_seal(seal).map(|_| ()),
        ] {
            match result {
                Err(KeyringError::SealRejected(got)) => assert_eq!(got, reason),
                other => panic!("expected SealRejected({reason}), got {other:?}"),
            }
        }
        assert_eq!(self.store_sealed_through(), None);
        assert_eq!(self.verifier_sealed_through(), None);
    }
}

fn log_id() -> LogId {
    log_fixture::log_id()
}

/// [`seal_evidence`] with `delegation` in place of the fixture's grant.
fn with_delegation(
    checkpoint: &SignedKeyLogCheckpoint,
    delegation: SignedSealDelegation,
) -> SealEvidence {
    SealEvidence {
        delegation,
        ..seal_evidence(checkpoint)
    }
}

#[test]
fn seal_under_a_delegated_key_marks_the_head_sealed() {
    let log = sealed_log();
    assert_eq!(log.store_sealed_through(), None);
    assert_eq!(log.verifier_sealed_through(), None);
    let seal = seal_evidence(&log.genesis_head);
    log.store.attach_seal(seal.clone()).test_unwrap();
    log.verifier.import_seal(&seal).test_unwrap();
    let genesis = Some(LogPosition::from_tree_size(1));
    assert_eq!(log.store_sealed_through(), genesis);
    assert_eq!(log.verifier_sealed_through(), genesis);
    // The same evidence again changes nothing.
    log.store.attach_seal(seal.clone()).test_unwrap();
    log.verifier.import_seal(&seal).test_unwrap();
    assert_eq!(log.store_sealed_through(), genesis);
    assert_eq!(log.verifier_sealed_through(), genesis);
}

#[test]
fn stored_seal_is_verified_again_after_reopen() {
    let log = sealed_log();
    log.store
        .attach_seal(seal_evidence(&log.genesis_head))
        .test_unwrap();
    let path = log.store_path.clone();
    let mut forged = seal_evidence(&log.genesis_head);
    forged.head.seal = SealSignature::from_bytes(&[0u8; SEAL_SIGNATURE_LEN]).test_unwrap();
    let SealedLog {
        fixture,
        store,
        verifier,
        _directory,
        ..
    } = log;
    drop(store);
    drop(verifier);
    let reopened = SqliteKeyLogStore::open(&path, fixture.policy()).test_unwrap();
    assert_eq!(
        reopened
            .load_state()
            .test_unwrap()
            .test_unwrap()
            .sealed_through(),
        Some(LogPosition::from_tree_size(1))
    );
    drop(reopened);

    // A stored seal that no longer verifies refuses the store: it is never
    // skipped.
    let updated = rusqlite::Connection::open(&path)
        .test_unwrap()
        .execute(
            "UPDATE key_seals SET canonical_seal = ?1 WHERE checkpoint_sequence = 0",
            [chio_core_types::canonical_json_bytes(&forged).test_unwrap()],
        )
        .test_unwrap();
    assert_eq!(updated, 1);
    // Opening replays the retained history under its seals, so the store
    // refuses to open.
    assert!(matches!(
        SqliteKeyLogStore::open(&path, fixture.policy()),
        Err(KeyringError::SealRejected(
            "seal does not verify under the delegated key"
        ))
    ));
}

#[test]
fn sealed_status_change_is_reported_sealed() {
    let log = sealed_log();
    let suspend = log
        .fixture
        .suspend(&log.fixture.genesis(), &log.fixture.old.public_key(), 2_000);
    let suspended_head = log.fixture.append_witnessed(&log.store, &suspend);
    let old = log.fixture.old.public_key().id();
    let report = log
        .store
        .load_state()
        .test_unwrap()
        .test_unwrap()
        .status_report(&old)
        .test_unwrap();
    assert_eq!(report.status, KeyStatus::Suspended);
    assert_eq!(
        report.seal,
        StatusSeal::PendingSeal(LogPosition::from_tree_size(2))
    );

    // A seal over the genesis head does not cover the suspension.
    log.store
        .attach_seal(seal_evidence(&log.genesis_head))
        .test_unwrap();
    let state = log.store.load_state().test_unwrap().test_unwrap();
    assert_eq!(
        state.status_report(&old).test_unwrap().seal,
        StatusSeal::PendingSeal(LogPosition::from_tree_size(2))
    );

    log.store
        .attach_seal(seal_evidence(&suspended_head))
        .test_unwrap();
    let state = log.store.load_state().test_unwrap().test_unwrap();
    assert_eq!(state.sealed_through(), Some(LogPosition::from_tree_size(2)));
    assert_eq!(
        state.status_report(&old).test_unwrap().seal,
        StatusSeal::Sealed(LogPosition::from_tree_size(2))
    );
}

#[test]
fn seal_by_a_key_other_than_the_delegated_one_is_refused() {
    let log = sealed_log();
    let other = TestSealKey::from_seed(0xc3).test_unwrap();
    let seal = SealEvidence {
        head: seal_key_log_head(&other, &log.genesis_head).test_unwrap(),
        ..seal_evidence(&log.genesis_head)
    };
    log.assert_refused(&seal, "seal key is not the delegated key");
}

#[test]
fn forged_seal_under_the_delegated_key_is_refused() {
    let log = sealed_log();
    let mut seal = seal_evidence(&log.genesis_head);
    seal.head.seal = SealSignature::from_bytes(&[0u8; SEAL_SIGNATURE_LEN]).test_unwrap();
    log.assert_refused(&seal, "seal does not verify under the delegated key");
}

#[test]
fn seal_over_another_checkpoint_is_refused() {
    let log = sealed_log();
    let mut seal = seal_evidence(&log.genesis_head);
    seal.head.checkpoint_hash = sha256(b"another checkpoint");
    log.assert_refused(&seal, "seal names another checkpoint");
    let mut unknown = seal_evidence(&log.genesis_head);
    unknown.head.checkpoint_sequence = 7;
    log.assert_refused(&unknown, "seal names a checkpoint outside this history");
}

#[test]
fn seal_under_the_cold_root_directly_is_refused_for_heads() {
    let log = sealed_log();
    let seal = SealEvidence {
        head: seal_key_log_head(cold_root_key(), &log.genesis_head).test_unwrap(),
        ..seal_evidence(&log.genesis_head)
    };
    log.assert_refused(&seal, "the cold root seals delegations, not key-log heads");
}

#[test]
fn seal_delegation_not_signed_by_the_pinned_cold_root_is_refused() {
    let log = sealed_log();
    let impostor = TestSealKey::from_seed(0xc4).test_unwrap();
    let grant = delegate_seal_key(
        &impostor,
        seal_key().public_key(),
        &log_id(),
        LogPosition::from_tree_size(1),
    )
    .test_unwrap();
    log.assert_refused(
        &with_delegation(&log.genesis_head, grant),
        "delegation is not sealed by the cold root",
    );
}

#[test]
fn seal_delegation_scope_set_is_exactly_the_checkpoint_seal_set() {
    let log = sealed_log();
    for scopes in [
        Vec::new(),
        vec!["chio.key-log.checkpoint.v1".to_string()],
        seal_grant()
            .body
            .scopes
            .iter()
            .cloned()
            .chain(["chio.receipt.v1".to_string()])
            .collect(),
    ] {
        let mut body = seal_grant().body.clone();
        body.scopes = scopes;
        let grant = seal_statement(cold_root_key(), body).test_unwrap();
        log.assert_refused(
            &with_delegation(&log.genesis_head, grant),
            "delegation is not sealed by the cold root",
        );
    }
}

#[test]
fn release_seal_delegation_does_not_seal_key_log_heads() {
    let log = sealed_log();
    let mut body = seal_grant().body.clone();
    body.key_class = SealKeyClass::ReleaseSeal;
    body.scopes = SealKeyClass::ReleaseSeal
        .scopes()
        .iter()
        .map(|scope| (*scope).to_string())
        .collect();
    body.log_id = None;
    body.effective_position = None;
    let grant = seal_statement(cold_root_key(), body).test_unwrap();
    log.assert_refused(
        &with_delegation(&log.genesis_head, grant),
        "statement is not a checkpoint-seal delegation",
    );
}

#[test]
fn seal_under_a_key_delegated_for_another_log_is_refused() {
    let log = sealed_log();
    let grant = delegate_seal_key(
        cold_root_key(),
        seal_key().public_key(),
        &LogId::new("0x00000000000000000000000000000000000000000000000000000000000000aa")
            .test_unwrap(),
        LogPosition::from_tree_size(1),
    )
    .test_unwrap();
    log.assert_refused(
        &with_delegation(&log.genesis_head, grant),
        "delegation binds another key log",
    );
}

#[test]
fn seal_by_a_key_delegated_after_the_subjects_position_is_refused() {
    let log = sealed_log();
    let grant = delegate_seal_key(
        cold_root_key(),
        seal_key().public_key(),
        &log_id(),
        LogPosition::from_tree_size(2),
    )
    .test_unwrap();
    log.assert_refused(
        &with_delegation(&log.genesis_head, grant),
        "delegation takes effect after the sealed head",
    );
}

#[test]
fn seal_by_a_key_revoked_at_or_before_the_subjects_position_is_refused() {
    let log = sealed_log();
    let revoked = SealEvidence {
        revocations: vec![revoke_seal_key(
            cold_root_key(),
            seal_grant(),
            LogPosition::from_tree_size(1),
        )
        .test_unwrap()],
        ..seal_evidence(&log.genesis_head)
    };
    assert!(matches!(
        log.store.attach_seal(revoked.clone()),
        Err(KeyringError::SealRejected(_))
    ));
    assert!(matches!(
        log.verifier.import_seal(&revoked),
        Err(KeyringError::SealRejected(_))
    ));
    assert_eq!(log.store_sealed_through(), None);

    // A revocation after the head leaves the seal valid at the head.
    let later = SealEvidence {
        revocations: vec![revoke_seal_key(
            cold_root_key(),
            seal_grant(),
            LogPosition::from_tree_size(2),
        )
        .test_unwrap()],
        ..seal_evidence(&log.genesis_head)
    };
    log.store.attach_seal(later.clone()).test_unwrap();
    log.verifier.import_seal(&later).test_unwrap();
    assert_eq!(
        log.store_sealed_through(),
        Some(LogPosition::from_tree_size(1))
    );
}

#[test]
fn other_evidence_for_a_sealed_checkpoint_is_refused() {
    let log = sealed_log();
    let first = seal_evidence(&log.genesis_head);
    log.store.attach_seal(first.clone()).test_unwrap();
    log.verifier.import_seal(&first).test_unwrap();
    let second = SealEvidence {
        revocations: vec![revoke_seal_key(
            cold_root_key(),
            seal_grant(),
            LogPosition::from_tree_size(5),
        )
        .test_unwrap()],
        ..first
    };
    for result in [
        log.store.attach_seal(second.clone()),
        log.verifier.import_seal(&second).map(|_| ()),
    ] {
        assert!(matches!(
            result,
            Err(KeyringError::SealRejected(
                "another seal is stored for this checkpoint"
            ))
        ));
    }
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
