use chio_test_support::prelude::*;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};

use chio_core_types::crypto::SigningMessage;
use chio_core_types::{
    AuthorityRole, Keypair, PublicKey, Result as CoreResult, RoleSigner, Signer, SigningOutcome,
};
use chio_keyring::{
    durable_storage_identity, AnchorId, AuthorityId, BootstrapAuthorization, CheckpointStage,
    EventId, EventReason, KeyLogAuthorizations, KeyLogEventBody, KeyLogOperation, KeyLogPolicy,
    KeyLogPolicyConfig, KeyringError, LogId, NewKeyProofOfPossession, OldKeyAuthorization,
    RecoveryPolicyId, SignedKeyLogEvent, SigningTopology, SqliteKeyLogStore, WitnessId,
    WitnessRosterId, WitnessSignature, KEY_LOG_EVENT_SCHEMA,
};

mod support;

use support::{private_tempdir, trusted_temp_path};

fn key(seed: u8) -> Arc<Keypair> {
    support::keypair(seed)
}

fn public_key(seed: u8) -> PublicKey {
    key(seed).public_key()
}

fn witness(seed: u8) -> RoleSigner {
    support::role_signer(AuthorityRole::KeyLogWitness, seed)
}

struct Fixture {
    bootstrap: Arc<Keypair>,
    operator: Arc<RoleSigner>,
    old: Arc<Keypair>,
    witness_a: RoleSigner,
    witness_b: RoleSigner,
    witness_c: RoleSigner,
}

struct FixedClock(u64);

impl chio_security_types::clock::Clock for FixedClock {
    fn read(
        &self,
    ) -> core::result::Result<
        chio_security_types::clock::ClockReading,
        chio_security_types::clock::ClockError,
    > {
        let value = self.0;
        chio_security_types::clock::Clock::read(
            &chio_security_types::clock::FixedClock::from_millis(value),
        )
    }
}

struct MutableClock(AtomicU64);

impl MutableClock {
    fn set(&self, now: u64) {
        self.0.store(now, Ordering::SeqCst);
    }
}

impl chio_security_types::clock::Clock for MutableClock {
    fn read(
        &self,
    ) -> core::result::Result<
        chio_security_types::clock::ClockReading,
        chio_security_types::clock::ClockError,
    > {
        let value = self.0.load(Ordering::SeqCst);
        chio_security_types::clock::Clock::read(
            &chio_security_types::clock::FixedClock::from_millis(value),
        )
    }
}

impl Fixture {
    fn new() -> Self {
        Self {
            bootstrap: key(1),
            operator: Arc::new(support::role_signer(AuthorityRole::KeyLogOperator, 10)),
            old: key(2),
            witness_a: witness(20),
            witness_b: witness(21),
            witness_c: witness(22),
        }
    }

    fn policy_without_auditors(&self) -> KeyLogPolicy {
        chio_keyring::test_support::enrolled_genesis_policy(KeyLogPolicyConfig {
            role: support::LOG_ROLE,
            cold_root: support::cold_root(),
            log_id: LogId::new("log.enterprise.test").test_unwrap(),
            authority_id: AuthorityId::new("authority.enterprise.test").test_unwrap(),
            bootstrap_key: self.bootstrap.public_key(),
            operator_key: self.operator.public_key().test_unwrap(),
            witness_roster_id: WitnessRosterId::new("roster.enterprise.v1").test_unwrap(),
            witness_keys: BTreeMap::from([
                (
                    WitnessId::new("witness.a").test_unwrap(),
                    self.witness_a.public_key().test_unwrap(),
                ),
                (
                    WitnessId::new("witness.b").test_unwrap(),
                    self.witness_b.public_key().test_unwrap(),
                ),
                (
                    WitnessId::new("witness.c").test_unwrap(),
                    self.witness_c.public_key().test_unwrap(),
                ),
            ]),
            recovery_policy_id: RecoveryPolicyId::new("recovery.enterprise.v1").test_unwrap(),
            recovery_keys: BTreeMap::new(),
            recovery_threshold: 0,
            max_checkpoint_future_skew: 100,
        }, &mut self.genesis_body())
        .test_unwrap()
    }

    fn policy(&self) -> KeyLogPolicy {
        self.policy_without_auditors()
            .with_auditor_roots(BTreeMap::from([
                ("audit.a".to_string(), public_key(80)),
                ("audit.b".to_string(), public_key(81)),
            ]))
            .test_unwrap()
    }

    /// The unsigned Genesis, before its log id is derived.
    fn genesis_body(&self) -> KeyLogEventBody {
        KeyLogEventBody {
            schema: KEY_LOG_EVENT_SCHEMA.to_string(),
            log_id: LogId::new("log.enterprise.test").test_unwrap(),
            sequence: 0,
            event_id: EventId::new("event.genesis").test_unwrap(),
            previous_event_hash: None,
            authority_id: AuthorityId::new("authority.enterprise.test").test_unwrap(),
            key_id: self.old.public_key().id(),
            public_key: self.old.public_key(),
            operation: KeyLogOperation::Genesis { role: support::LOG_ROLE },
            effective_at: 1_000,
            verify_until: None,
            reason: Some(EventReason::new("initial authority key").test_unwrap()),
            issued_at: 1_000,
        }
    }

    fn genesis(&self) -> SignedKeyLogEvent {
        let mut body = self.genesis_body();
        body.log_id = chio_keyring::genesis_derived_log_id(&body).test_unwrap();
        SignedKeyLogEvent {
            authorizations: KeyLogAuthorizations::bootstrap(
                BootstrapAuthorization::sign(&body, self.bootstrap.as_ref()).test_unwrap(),
            ),
            body,
        }
    }

    fn rotation(
        &self,
        genesis: &SignedKeyLogEvent,
        new: &Keypair,
        event_id: &str,
    ) -> SignedKeyLogEvent {
        let body = KeyLogEventBody {
            schema: KEY_LOG_EVENT_SCHEMA.to_string(),
            log_id: genesis.body.log_id.clone(),
            sequence: 1,
            event_id: EventId::new(event_id).test_unwrap(),
            previous_event_hash: Some(genesis.event_hash().test_unwrap()),
            authority_id: genesis.body.authority_id.clone(),
            key_id: new.public_key().id(),
            public_key: new.public_key(),
            operation: KeyLogOperation::Rotate {
                previous_key_id: genesis.body.key_id,
                witness_roster_id: WitnessRosterId::new("roster.enterprise.v1").test_unwrap(),
                witness_roster_binding: self.policy().witness_roster_binding().test_unwrap(),
            },
            effective_at: 2_000,
            verify_until: Some(9_000),
            reason: Some(EventReason::new("scheduled rotation").test_unwrap()),
            issued_at: 2_000,
        };
        SignedKeyLogEvent {
            authorizations: KeyLogAuthorizations::rotation(
                OldKeyAuthorization::sign(&body, self.old.as_ref()).test_unwrap(),
                NewKeyProofOfPossession::sign(&body, new).test_unwrap(),
            ),
            body,
        }
    }
}

#[test]
fn durable_store_rejects_changed_security_configuration() {
    let directory = private_tempdir().test_unwrap();
    let path = trusted_temp_path(&directory, "policy-bound.sqlite");
    let fixture = Fixture::new();
    let policy = fixture.policy();
    drop(SqliteKeyLogStore::open(&path, policy.clone()).test_unwrap());
    drop(SqliteKeyLogStore::open(&path, policy).test_unwrap());

    let changed_policy = KeyLogPolicy::new(KeyLogPolicyConfig {
        role: support::LOG_ROLE,
        cold_root: support::cold_root(),
        log_id: fixture.policy().log_id().clone(),
        authority_id: AuthorityId::new("authority.enterprise.test").test_unwrap(),
        bootstrap_key: fixture.bootstrap.public_key(),
        operator_key: fixture.operator.public_key().test_unwrap(),
        witness_roster_id: WitnessRosterId::new("roster.enterprise.v1").test_unwrap(),
        witness_keys: BTreeMap::from([
            (WitnessId::new("witness.a").test_unwrap(), public_key(90)),
            (
                WitnessId::new("witness.b").test_unwrap(),
                fixture.witness_b.public_key().test_unwrap(),
            ),
            (
                WitnessId::new("witness.c").test_unwrap(),
                fixture.witness_c.public_key().test_unwrap(),
            ),
        ]),
        recovery_policy_id: RecoveryPolicyId::new("recovery.enterprise.v1").test_unwrap(),
        recovery_keys: BTreeMap::new(),
        recovery_threshold: 0,
        max_checkpoint_future_skew: 100,
    })
    .test_unwrap();
    assert!(SqliteKeyLogStore::open(&path, changed_policy).is_err());

    let changed_artifact_time_policy = fixture
        .policy()
        .with_artifact_time_roots(BTreeMap::from([(
            AnchorId::new("timestamp.enterprise.v1").test_unwrap(),
            public_key(91),
        )]))
        .test_unwrap();
    assert!(SqliteKeyLogStore::open(&path, changed_artifact_time_policy).is_err());

    let changed_auditor_policy = fixture
        .policy_without_auditors()
        .with_auditor_roots(BTreeMap::from([
            ("audit.a".to_string(), public_key(80)),
            ("audit.b".to_string(), public_key(82)),
        ]))
        .test_unwrap();
    assert!(SqliteKeyLogStore::open(&path, changed_auditor_policy).is_err());

    let changed_skew_policy = KeyLogPolicy::new(KeyLogPolicyConfig {
        role: support::LOG_ROLE,
        cold_root: support::cold_root(),
        log_id: fixture.policy().log_id().clone(),
        authority_id: AuthorityId::new("authority.enterprise.test").test_unwrap(),
        bootstrap_key: fixture.bootstrap.public_key(),
        operator_key: fixture.operator.public_key().test_unwrap(),
        witness_roster_id: WitnessRosterId::new("roster.enterprise.v1").test_unwrap(),
        witness_keys: BTreeMap::from([
            (
                WitnessId::new("witness.a").test_unwrap(),
                fixture.witness_a.public_key().test_unwrap(),
            ),
            (
                WitnessId::new("witness.b").test_unwrap(),
                fixture.witness_b.public_key().test_unwrap(),
            ),
            (
                WitnessId::new("witness.c").test_unwrap(),
                fixture.witness_c.public_key().test_unwrap(),
            ),
        ]),
        recovery_policy_id: RecoveryPolicyId::new("recovery.enterprise.v1").test_unwrap(),
        recovery_keys: BTreeMap::new(),
        recovery_threshold: 0,
        max_checkpoint_future_skew: 101,
    })
    .test_unwrap();
    assert!(SqliteKeyLogStore::open(&path, changed_skew_policy).is_err());
}

#[test]
fn append_checkpoint_witness_activation_and_reopen_are_transactional() {
    let directory = private_tempdir().test_unwrap();
    let path = trusted_temp_path(&directory, "keylog.sqlite");
    let fixture = Fixture::new();
    let policy = fixture.policy();
    let genesis = fixture.genesis();
    let new = key(3);
    let rotation = fixture.rotation(&genesis, &new, "event.rotation.1");

    {
        let store = SqliteKeyLogStore::open_with_clock(
            &path,
            policy.clone(),
            SigningTopology::LocalSingleWriter,
            Arc::new(FixedClock(3_010)),
        )
        .test_unwrap();
        let genesis_checkpoint = store
            .append_event(&genesis, &fixture.operator)
            .test_unwrap();
        assert_eq!(genesis_checkpoint.body.tree_size, 1);
        let rotation_checkpoint = store
            .append_event(&rotation, &fixture.operator)
            .test_unwrap();
        assert_eq!(
            store
                .load_state()
                .test_unwrap()
                .test_unwrap()
                .active_signing_key()
                .test_unwrap()
                .key_id,
            genesis.body.key_id
        );
        assert_eq!(
            store.load_events().test_unwrap(),
            vec![genesis.clone(), rotation.clone()]
        );

        let checkpoint_hash = rotation_checkpoint.checkpoint_hash().test_unwrap();
        let first = WitnessSignature::sign(
            &rotation_checkpoint,
            WitnessId::new("witness.a").test_unwrap(),
            &fixture.witness_a,
        )
        .test_unwrap();
        let second = WitnessSignature::sign(
            &rotation_checkpoint,
            WitnessId::new("witness.b").test_unwrap(),
            &fixture.witness_b,
        )
        .test_unwrap();
        assert_eq!(
            store
                .store_witness_signature(&checkpoint_hash, &first)
                .test_unwrap()
                .stage,
            CheckpointStage::Pending
        );
        let updated = rusqlite::Connection::open(&path)
            .test_unwrap()
            .execute(
                "UPDATE key_checkpoints SET stage = 'witnessed' WHERE checkpoint_hash = ?1",
                [checkpoint_hash.to_string()],
            )
            .test_unwrap();
        assert_eq!(updated, 1);
        assert!(store
            .activate_rotation(&rotation.body.event_id, &checkpoint_hash, &fixture.operator)
            .is_err());
        let pending = store.load_state().test_unwrap().test_unwrap();
        assert_eq!(
            pending.active_signing_key().test_unwrap().key_id,
            genesis.body.key_id
        );
        assert_eq!(
            pending.pending_rotation_key().test_unwrap().key_id,
            rotation.body.key_id
        );
        assert_eq!(
            store
                .store_witness_signature(&checkpoint_hash, &second)
                .test_unwrap()
                .stage,
            CheckpointStage::Witnessed
        );

        let activated = store
            .activate_rotation(&rotation.body.event_id, &checkpoint_hash, &fixture.operator)
            .test_unwrap();
        assert_eq!(
            activated.active_signing_key().test_unwrap().key_id,
            rotation.body.key_id
        );
        assert_eq!(activated.signing_epoch(), 1);
        assert_eq!(
            activated.active_signing_key().test_unwrap().activated_at,
            3_010
        );
        assert_eq!(
            store
                .activate_rotation(&rotation.body.event_id, &checkpoint_hash, &fixture.operator,)
                .test_unwrap(),
            activated,
        );
        assert_eq!(store.head().test_unwrap().test_unwrap().tree_size, 2);
        assert_eq!(store.load_checkpoints().test_unwrap().len(), 2);
    }

    let reopened = SqliteKeyLogStore::open(&path, policy).test_unwrap();
    assert_eq!(reopened.load_events().test_unwrap().len(), 2);
    assert_eq!(
        reopened
            .load_state()
            .test_unwrap()
            .test_unwrap()
            .active_signing_key()
            .test_unwrap()
            .key_id,
        rotation.body.key_id
    );
    assert_eq!(reopened.head().test_unwrap().test_unwrap().signing_epoch, 1);
}

#[test]
fn hedged_witness_retry_counts_once_and_preserves_the_first_signature() {
    let directory = private_tempdir().test_unwrap();
    let path = trusted_temp_path(&directory, "witness-retry.sqlite");
    let fixture = Fixture::new();
    let store = SqliteKeyLogStore::open(&path, fixture.policy()).test_unwrap();
    let head = store
        .append_event(&fixture.genesis(), &fixture.operator)
        .test_unwrap();
    let hash = head.checkpoint_hash().test_unwrap();
    let sign = |witness: &RoleSigner| {
        WitnessSignature::sign(&head, WitnessId::new("witness.a").test_unwrap(), witness)
            .test_unwrap()
    };
    let first = sign(&fixture.witness_a);
    let retry = sign(&fixture.witness_a);
    assert_ne!(first.signature, retry.signature);
    let stored = store.store_witness_signature(&hash, &first).test_unwrap();
    assert_eq!(stored.stage, CheckpointStage::Pending);
    assert_eq!(stored.checkpoint.witness_signatures, vec![first]);
    assert_eq!(
        store.store_witness_signature(&hash, &retry).test_unwrap(),
        stored
    );
    assert!(matches!(
        store.store_witness_signature(&hash, &sign(&fixture.witness_b)),
        Err(KeyringError::InvalidSignature)
    ));
    assert_eq!(store.latest_accepted_pin().test_unwrap(), None);
    drop(store);
    let reopened = SqliteKeyLogStore::open(&path, fixture.policy()).test_unwrap();
    assert_eq!(reopened.load_checkpoints().test_unwrap(), vec![stored]);
    let second = WitnessSignature::sign(
        &head,
        WitnessId::new("witness.b").test_unwrap(),
        &fixture.witness_b,
    )
    .test_unwrap();
    let witnessed = reopened
        .store_witness_signature(&hash, &second)
        .test_unwrap();
    assert_eq!(witnessed.stage, CheckpointStage::Witnessed);
    assert_eq!(
        reopened
            .store_witness_signature(&hash, &retry)
            .test_unwrap(),
        witnessed
    );
}

#[test]
fn witness_retry_refuses_drift_below_a_previously_observed_quorum() {
    let directory = private_tempdir().test_unwrap();
    let path = trusted_temp_path(&directory, "witness-drift.sqlite");
    let fixture = Fixture::new();
    let store = SqliteKeyLogStore::open(&path, fixture.policy()).test_unwrap();
    let head = store
        .append_event(&fixture.genesis(), &fixture.operator)
        .test_unwrap();
    let hash = head.checkpoint_hash().test_unwrap();
    let sign = |id: &str, signer: &RoleSigner| {
        WitnessSignature::sign(&head, WitnessId::new(id).test_unwrap(), signer).test_unwrap()
    };
    let a = sign("witness.a", &fixture.witness_a);
    let b = sign("witness.b", &fixture.witness_b);
    store.store_witness_signature(&hash, &a).test_unwrap();
    let witnessed = store.store_witness_signature(&hash, &b).test_unwrap();
    assert_eq!(witnessed.stage, CheckpointStage::Witnessed);
    let db = rusqlite::Connection::open(&path).test_unwrap();
    assert_eq!(
        db.execute(
            "DELETE FROM key_checkpoint_witnesses WHERE checkpoint_hash = ?1 AND witness_id = 'witness.b'",
            [hash.to_string()],
        ).test_unwrap(),
        1
    );

    let retry = sign("witness.a", &fixture.witness_a);
    assert_ne!(a.signature, retry.signature);
    assert!(matches!(
        store.store_witness_signature(&hash, &retry),
        Err(KeyringError::StateInvariant(
            "checkpoint stage does not match witness quorum"
        ))
    ));
    let refused = store.verified_checkpoint_stage(&hash).test_unwrap_err();
    assert!(
        matches!(
            refused,
            KeyringError::StateInvariant("checkpoint stage does not match witness quorum")
        ),
        "{refused:?}"
    );
    let drifted = store.load_checkpoints().test_unwrap().pop().test_unwrap();
    assert_eq!(drifted.stage, CheckpointStage::Witnessed);
    assert_eq!(drifted.checkpoint.witness_signatures, vec![a]);

    // Only the missing slot can restore the quorum.
    assert_eq!(
        store.store_witness_signature(&hash, &b).test_unwrap(),
        witnessed
    );
    drop(store);
    let reopened = SqliteKeyLogStore::open(&path, fixture.policy()).test_unwrap();
    assert_eq!(reopened.load_checkpoints().test_unwrap(), vec![witnessed]);
}

#[test]
fn operator_witness_updates_confirm_the_exact_slot_and_promotion() {
    let directory = private_tempdir().test_unwrap();
    let path = trusted_temp_path(&directory, "witness-update.sqlite");
    let fixture = Fixture::new();
    let store = SqliteKeyLogStore::open(&path, fixture.policy()).test_unwrap();
    let head = store
        .append_event(&fixture.genesis(), &fixture.operator)
        .test_unwrap();
    let hash = head.checkpoint_hash().test_unwrap();
    let sign = |id: &str, signer: &RoleSigner| {
        WitnessSignature::sign(&head, WitnessId::new(id).test_unwrap(), signer).test_unwrap()
    };
    let a = sign("witness.a", &fixture.witness_a);
    let b = sign("witness.b", &fixture.witness_b);
    let pending = store.store_witness_signature(&hash, &b).test_unwrap();
    let db = rusqlite::Connection::open(&path).test_unwrap();
    // Substituting fresh, valid bytes under the same ID is still a failed
    // insert. A retry must be able to recover the exact first signature.
    let other_a = sign("witness.a", &fixture.witness_a);
    assert_ne!(other_a.signature, a.signature);
    db.execute_batch("CREATE TABLE substitute (signature TEXT NOT NULL)")
        .test_unwrap();
    db.execute(
        "INSERT INTO substitute VALUES (?1)",
        [other_a.signature.to_text()],
    )
    .test_unwrap();
    // Each write reports one affected row even if undone or substituted.
    for trigger in [
        "CREATE TRIGGER suppress_write AFTER INSERT ON key_checkpoint_witnesses BEGIN
            UPDATE key_checkpoint_witnesses SET signature = (SELECT signature FROM substitute)
            WHERE checkpoint_hash = NEW.checkpoint_hash AND witness_id = NEW.witness_id;
        END;",
        "CREATE TRIGGER suppress_write AFTER INSERT ON key_checkpoint_witnesses BEGIN
            DELETE FROM key_checkpoint_witnesses
            WHERE checkpoint_hash = NEW.checkpoint_hash AND witness_id = NEW.witness_id;
        END;",
        "CREATE TRIGGER suppress_write AFTER UPDATE OF stage ON key_checkpoints
        WHEN NEW.stage = 'witnessed' BEGIN
            UPDATE key_checkpoints SET stage = 'pending' WHERE checkpoint_hash = NEW.checkpoint_hash;
        END;",
    ] {
        db.execute_batch(trigger).test_unwrap();
        assert!(matches!(
            store.store_witness_signature(&hash, &a),
            Err(KeyringError::StateInvariant("stored checkpoint differs from witnessed update"))
        ));
        assert_eq!(store.load_checkpoints().test_unwrap(), vec![pending.clone()]);
        db.execute_batch("DROP TRIGGER suppress_write").test_unwrap();
    }
    let witnessed = store.store_witness_signature(&hash, &a).test_unwrap();
    assert_eq!(witnessed.stage, CheckpointStage::Witnessed);
    assert_eq!(witnessed.checkpoint.witness_signatures, vec![a, b]);
    assert_eq!(store.load_checkpoints().test_unwrap(), vec![witnessed]);
}

#[test]
fn activated_operator_rows_require_committed_ids_but_accept_fresh_signatures() {
    let directory = private_tempdir().test_unwrap();
    let path = trusted_temp_path(&directory, "activated-slots.sqlite");
    let fixture = Fixture::new();
    let open = || {
        SqliteKeyLogStore::open_with_clock(
            &path,
            fixture.policy(),
            SigningTopology::LocalSingleWriter,
            Arc::new(FixedClock(3_010)),
        )
    };
    let store = open().test_unwrap();
    let genesis = fixture.genesis();
    let rotation = fixture.rotation(&genesis, &key(3), "event.rotation.1");
    store
        .append_event(&genesis, &fixture.operator)
        .test_unwrap();
    let head = store
        .append_event(&rotation, &fixture.operator)
        .test_unwrap();
    let hash = head.checkpoint_hash().test_unwrap();
    let sign = |id: &str, signer: &RoleSigner| {
        WitnessSignature::sign(&head, WitnessId::new(id).test_unwrap(), signer).test_unwrap()
    };
    let a = sign("witness.a", &fixture.witness_a);
    let b = sign("witness.b", &fixture.witness_b);
    let c = sign("witness.c", &fixture.witness_c);
    store.store_witness_signature(&hash, &a).test_unwrap();
    store.store_witness_signature(&hash, &b).test_unwrap();
    let db = rusqlite::Connection::open(&path).test_unwrap();
    db.execute_batch(
        "CREATE TRIGGER suppress_activation AFTER UPDATE OF stage ON key_checkpoints
        WHEN NEW.stage = 'activated' BEGIN
            UPDATE key_checkpoints SET stage = 'witnessed' WHERE checkpoint_hash = NEW.checkpoint_hash;
        END;",
    ).test_unwrap();
    let activate = || store.activate_rotation(&rotation.body.event_id, &hash, &fixture.operator);
    assert!(matches!(
        activate(),
        Err(KeyringError::StateInvariant(
            "activation did not retain its checkpoint and journal"
        ))
    ));
    assert_eq!(
        store.verified_checkpoint_stage(&hash).test_unwrap(),
        CheckpointStage::Witnessed
    );
    db.execute_batch("DROP TRIGGER suppress_activation")
        .test_unwrap();
    let activated = activate().test_unwrap();
    let pin = store.head_pin().test_unwrap().test_unwrap();
    let receipts = store.load_enterprise_receipts().test_unwrap();
    let replace = |before: &str, slot: &WitnessSignature| {
        assert_eq!(
            db.execute(
                "UPDATE key_checkpoint_witnesses SET witness_id = ?1, signature = ?2
                 WHERE checkpoint_hash = ?3 AND witness_id = ?4",
                rusqlite::params![
                    slot.witness_id.as_str(),
                    slot.signature.to_text(),
                    hash.to_string(),
                    before
                ],
            )
            .test_unwrap(),
            1
        );
    };

    // A/C is a genuine quorum on this checkpoint, but activation committed A/B.
    replace("witness.b", &c);
    let changed = store.load_checkpoints().test_unwrap().pop().test_unwrap();
    assert_eq!(
        changed
            .checkpoint
            .verify_witnesses(fixture.policy().witness_public_keys())
            .test_unwrap()
            .len(),
        2
    );
    assert!(matches!(
        store.verified_checkpoint_stage(&hash),
        Err(KeyringError::InvalidWitnessActivation)
    ));
    assert!(matches!(
        store.store_witness_signature(&hash, &a),
        Err(KeyringError::InvalidWitnessActivation)
    ));
    assert!(matches!(
        store.head_pin(),
        Err(KeyringError::InvalidWitnessActivation)
    ));
    assert!(matches!(
        store.latest_accepted_pin(),
        Err(KeyringError::InvalidWitnessActivation)
    ));
    let refused = store.load_enterprise_receipts().test_unwrap_err();
    assert!(
        matches!(refused, KeyringError::InvalidWitnessActivation),
        "{refused:?}"
    );
    let refused = activate().test_unwrap_err();
    assert!(
        matches!(refused, KeyringError::InvalidWitnessActivation),
        "{refused:?}"
    );

    let fresh = sign("witness.b", &fixture.witness_b);
    assert_ne!(fresh.signature, b.signature);
    replace("witness.c", &fresh);
    assert_eq!(
        store.verified_checkpoint_stage(&hash).test_unwrap(),
        CheckpointStage::Activated
    );
    assert_eq!(
        store
            .store_witness_signature(&hash, &b)
            .test_unwrap()
            .checkpoint
            .witness_signatures,
        vec![a, fresh]
    );
    assert_eq!(store.head_pin().test_unwrap().as_ref(), Some(&pin));
    assert_eq!(
        store.latest_accepted_pin().test_unwrap().as_ref(),
        Some(&pin)
    );
    assert_eq!(store.load_enterprise_receipts().test_unwrap(), receipts);
    assert_eq!(activate().test_unwrap(), activated);
    drop(store);
    assert_eq!(open().test_unwrap().head_pin().test_unwrap(), Some(pin));
}

#[test]
fn pin_and_receipt_reads_reauthenticate_history_after_open() {
    let directory = private_tempdir().test_unwrap();
    let path = trusted_temp_path(&directory, "read-drift.sqlite");
    let fixture = Fixture::new();
    let store = SqliteKeyLogStore::open_with_clock(
        &path,
        fixture.policy(),
        SigningTopology::LocalSingleWriter,
        Arc::new(FixedClock(3_010)),
    )
    .test_unwrap();
    assert_eq!(store.head_pin().test_unwrap(), None);
    assert_eq!(store.latest_accepted_pin().test_unwrap(), None);
    let genesis = fixture.genesis();
    let head = store
        .append_event(&genesis, &fixture.operator)
        .test_unwrap();
    let hash = head.checkpoint_hash().test_unwrap();
    let pin = store.head_pin().test_unwrap().test_unwrap();
    assert_eq!(pin.checkpoint_hash, hash);
    assert_eq!(store.latest_accepted_pin().test_unwrap(), None);
    for (id, signer) in [
        ("witness.a", &fixture.witness_a),
        ("witness.b", &fixture.witness_b),
    ] {
        let slot =
            WitnessSignature::sign(&head, WitnessId::new(id).test_unwrap(), signer).test_unwrap();
        store.store_witness_signature(&hash, &slot).test_unwrap();
    }
    let receipts = store.load_enterprise_receipts().test_unwrap();
    assert_eq!(receipts.len(), 1);
    let id = &receipts[0].body.receipt_id;
    let healthy = || {
        assert_eq!(store.head_pin().test_unwrap().as_ref(), Some(&pin));
        assert_eq!(
            store.latest_accepted_pin().test_unwrap().as_ref(),
            Some(&pin)
        );
        assert_eq!(store.load_enterprise_receipts().test_unwrap(), receipts);
        assert_eq!(
            store.load_enterprise_receipt(id).test_unwrap().as_ref(),
            Some(&receipts[0])
        );
    };
    let refused = || {
        assert!(matches!(
            store.head_pin(),
            Err(KeyringError::InvalidSignature)
        ));
        assert!(matches!(
            store.latest_accepted_pin(),
            Err(KeyringError::InvalidSignature)
        ));
        assert!(matches!(
            store.load_enterprise_receipts(),
            Err(KeyringError::InvalidSignature)
        ));
        assert!(matches!(
            store.load_enterprise_receipt(id),
            Err(KeyringError::InvalidSignature)
        ));
    };
    healthy();
    assert_eq!(
        store.load_enterprise_receipt("not-present").test_unwrap(),
        None
    );
    let db = rusqlite::Connection::open(&path).test_unwrap();

    // Tampering with stage must not turn an accepted checkpoint into an
    // invisible pending tail or cause a fallback to an older pin.
    let set_stage = |stage: &str| {
        assert_eq!(
            db.execute(
                "UPDATE key_checkpoints SET stage = ?1 WHERE checkpoint_sequence = 0",
                [stage]
            )
            .test_unwrap(),
            1
        );
    };
    set_stage("pending");
    for result in [store.head_pin(), store.latest_accepted_pin()] {
        assert!(matches!(
            result,
            Err(KeyringError::StateInvariant(
                "checkpoint stage does not match witness quorum"
            ))
        ));
    }
    set_stage("witnessed");

    // Same pinned operator, different statement. The stored body and its ID
    // still agree, so a comparison of redundant columns cannot detect this.
    let mut other = head.body.clone();
    other.issued_at -= 1;
    let wrong = chio_keyring::SignedKeyLogCheckpoint::sign(other, &fixture.operator).test_unwrap();
    let set_operator = |signature: &chio_core_types::Signature| {
        assert_eq!(
            db.execute(
                "UPDATE key_checkpoints SET operator_signature = ?1 WHERE checkpoint_sequence = 0",
                [signature.to_text()]
            )
            .test_unwrap(),
            1
        );
    };
    set_operator(&wrong.operator_signature);
    refused();
    set_operator(&head.operator_signature);
    healthy();

    // Change only the bootstrap authorization signature. Event body, signer
    // ID, checkpoint and enterprise receipt signatures remain unchanged.
    let mut wrong_body = genesis.body.clone();
    wrong_body.reason = Some(EventReason::new("different bootstrap statement").test_unwrap());
    let mut changed = genesis.clone();
    changed.authorizations = KeyLogAuthorizations::bootstrap(
        BootstrapAuthorization::sign(&wrong_body, fixture.bootstrap.as_ref()).test_unwrap(),
    );
    assert_eq!(
        changed.event_hash().test_unwrap(),
        genesis.event_hash().test_unwrap()
    );
    assert!(matches!(
        changed.verify_genesis(&fixture.bootstrap.public_key()),
        Err(KeyringError::InvalidSignature)
    ));
    let set_event = |event: &SignedKeyLogEvent| {
        assert_eq!(
            db.execute(
                "UPDATE key_events SET canonical_envelope = ?1 WHERE sequence = 0",
                [event.canonical_envelope_bytes().test_unwrap()]
            )
            .test_unwrap(),
            1
        );
    };
    set_event(&changed);
    refused();
    set_event(&genesis);
    healthy();

    let rotation = fixture.rotation(&genesis, &key(3), "event.rotation.pending");
    store
        .append_event(&rotation, &fixture.operator)
        .test_unwrap();
    assert_eq!(store.head_pin().test_unwrap().test_unwrap().tree_size, 2);
    assert_eq!(store.latest_accepted_pin().test_unwrap(), Some(pin));
}

fn open_operator_store(path: &std::path::Path, fixture: &Fixture) -> SqliteKeyLogStore {
    SqliteKeyLogStore::open_with_clock(
        path,
        fixture.policy(),
        SigningTopology::LocalSingleWriter,
        Arc::new(FixedClock(3_010)),
    )
    .test_unwrap()
}

#[test]
fn pending_checkpoint_rejects_equivalent_hash_spellings_before_retry_or_signing() {
    struct CountedOperator {
        key: Arc<Keypair>,
        calls: AtomicU64,
    }

    impl Signer for CountedOperator {
        fn public_key(&self) -> CoreResult<PublicKey> {
            Ok(self.key.public_key())
        }

        fn sign(&self, message: SigningMessage<'_>) -> CoreResult<SigningOutcome> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Signer::sign(self.key.as_ref(), message)
        }
    }

    fn refused<T>(result: core::result::Result<T, KeyringError>) {
        assert!(matches!(
            result,
            Err(KeyringError::StateInvariant(
                "stored checkpoint hash is not canonical"
            ))
        ));
    }

    let directory = private_tempdir().test_unwrap();
    let path = trusted_temp_path(&directory, "checkpoint-hash-spelling.sqlite");
    let fixture = Fixture::new();
    let store = open_operator_store(&path, &fixture);
    let genesis = fixture.genesis();
    let rotation = fixture.rotation(&genesis, &key(3), "event.rotation.1");
    let first = store
        .append_event(&genesis, &fixture.operator)
        .test_unwrap();
    let hash = first.checkpoint_hash().test_unwrap();
    let canonical = hash.to_string();
    let checkpoints = store.load_checkpoints().test_unwrap();
    assert_eq!(checkpoints.len(), 1);
    assert_eq!(checkpoints[0].stage, CheckpointStage::Pending);
    assert!(checkpoints[0].checkpoint.witness_signatures.is_empty());
    let receipts = store.load_enterprise_receipts().test_unwrap();
    let head = store.head().test_unwrap();

    let counter = Arc::new(CountedOperator {
        key: key(10),
        calls: AtomicU64::new(0),
    });
    let operator = RoleSigner::new(AuthorityRole::KeyLogOperator, counter.clone());
    let db = rusqlite::Connection::open(&path).test_unwrap();
    let replace = |before: &str, after: &str| {
        assert_eq!(
            db.execute(
                "UPDATE key_checkpoints SET checkpoint_hash = ?1
                 WHERE checkpoint_sequence = 0 AND checkpoint_hash = ?2",
                [after, before],
            )
            .test_unwrap(),
            1
        );
    };

    // The hash parser accepts both spellings. SQLite witness lookups require
    // the canonical key even before the first witness has signed.
    let bare = hash.to_hex();
    let uppercase = format!("0x{}", bare.to_ascii_uppercase());
    for spelling in [bare, uppercase] {
        assert_ne!(spelling, canonical);
        assert_eq!(
            chio_core_types::Hash::from_hex(&spelling).test_unwrap(),
            hash
        );
        replace(&canonical, &spelling);
        refused(store.load_checkpoints());
        refused(store.head_pin());
        refused(store.append_event(&genesis, &operator));
        refused(store.append_event(&rotation, &operator));
        assert_eq!(counter.calls.load(Ordering::SeqCst), 0);
        assert_eq!(store.head().test_unwrap(), head);
        assert_eq!(store.load_events().test_unwrap(), vec![genesis.clone()]);

        replace(&spelling, &canonical);
        assert_eq!(store.load_checkpoints().test_unwrap(), checkpoints);
        assert_eq!(store.load_enterprise_receipts().test_unwrap(), receipts);
        assert_eq!(store.append_event(&genesis, &operator).test_unwrap(), first);
        assert_eq!(counter.calls.load(Ordering::SeqCst), 0);
    }
    let next = store.append_event(&rotation, &operator).test_unwrap();
    // Only the new checkpoint and its pending receipt require signatures.
    assert_eq!(counter.calls.load(Ordering::SeqCst), 2);
    drop(db);
    drop(store);
    let reopened = open_operator_store(&path, &fixture);
    assert_eq!(
        reopened.append_event(&rotation, &operator).test_unwrap(),
        next
    );
    assert_eq!(counter.calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        reopened.load_events().test_unwrap(),
        vec![genesis, rotation]
    );
}

#[test]
fn append_refuses_ignored_writes_and_retries_from_an_empty_journal() {
    let directory = private_tempdir().test_unwrap();
    let path = trusted_temp_path(&directory, "ignored-append.sqlite");
    let fixture = Fixture::new();
    let genesis = fixture.genesis();
    for (table, expected) in [
        ("key_events", "key event was not inserted"),
        ("key_checkpoints", "key checkpoint was not inserted"),
        (
            "key_enterprise_receipts",
            "key enterprise receipt was not inserted",
        ),
        ("key_state", "key state was not persisted"),
    ] {
        let store = open_operator_store(&path, &fixture);
        let db = rusqlite::Connection::open(&path).test_unwrap();
        db.execute_batch(&format!(
            "CREATE TRIGGER skip_append BEFORE INSERT ON {table}
             BEGIN SELECT RAISE(IGNORE); END;"
        ))
        .test_unwrap();
        let result = store.append_event(&genesis, &fixture.operator);
        assert!(
            matches!(&result, Err(KeyringError::StateInvariant(reason)) if *reason == expected),
            "{table}: {result:?}"
        );
        assert!(store.load_events().test_unwrap().is_empty());
        assert!(store.load_checkpoints().test_unwrap().is_empty());
        assert!(store.load_enterprise_receipts().test_unwrap().is_empty());
        assert_eq!(store.head().test_unwrap(), None);
        db.execute_batch("DROP TRIGGER skip_append;").test_unwrap();
    }

    let store = open_operator_store(&path, &fixture);
    let checkpoint = store
        .append_event(&genesis, &fixture.operator)
        .test_unwrap();
    let receipts = store.load_enterprise_receipts().test_unwrap();
    assert_eq!(receipts.len(), 1);
    assert_eq!(
        receipts[0].body.stage,
        chio_keyring::KeyEnterpriseReceiptStage::Pending
    );
    drop(store);
    let reopened = open_operator_store(&path, &fixture);
    assert_eq!(
        reopened
            .append_event(&genesis, &fixture.operator)
            .test_unwrap(),
        checkpoint
    );
    assert_eq!(reopened.load_events().test_unwrap(), vec![genesis]);
    assert_eq!(reopened.load_enterprise_receipts().test_unwrap(), receipts);
    assert_eq!(reopened.head().test_unwrap().test_unwrap().tree_size, 1);
}

#[test]
fn append_rechecks_stored_records_after_the_durable_head_update() {
    let directory = private_tempdir().test_unwrap();
    let path = trusted_temp_path(&directory, "altered-append.sqlite");
    let fixture = Fixture::new();
    let genesis = fixture.genesis();
    let next = key(3);
    let rotation = fixture.rotation(&genesis, &next, "event.rotation.1");
    let store = open_operator_store(&path, &fixture);
    store
        .append_event(&genesis, &fixture.operator)
        .test_unwrap();
    let head = store.head().test_unwrap().test_unwrap();
    let checkpoints = store.load_checkpoints().test_unwrap();
    let receipts = store.load_enterprise_receipts().test_unwrap();
    let db = rusqlite::Connection::open(&path).test_unwrap();

    // A fresh authorization for the same body leaves both hashes intact.
    let other = fixture.rotation(&genesis, &next, "event.rotation.1");
    assert_ne!(rotation, other);
    assert_eq!(rotation.body, other.body);
    db.execute_batch("CREATE TABLE substitute (envelope BLOB NOT NULL)")
        .test_unwrap();
    db.execute(
        "INSERT INTO substitute VALUES (?1)",
        [other.canonical_envelope_bytes().test_unwrap()],
    )
    .test_unwrap();

    // All four writes report success. Only a final reread sees the drift.
    for change in [
        "UPDATE key_events SET canonical_envelope = (SELECT envelope FROM substitute)
         WHERE sequence = NEW.last_sequence",
        "UPDATE key_checkpoints SET stage = 'witnessed'
         WHERE checkpoint_sequence = NEW.last_sequence",
        "UPDATE key_state SET signing_epoch = NEW.signing_epoch + 1
         WHERE singleton = NEW.singleton",
    ] {
        db.execute_batch(&format!(
            "CREATE TRIGGER alter_append AFTER UPDATE OF last_sequence ON key_state
             BEGIN {change}; END;"
        ))
        .test_unwrap();
        let result = store.append_event(&rotation, &fixture.operator);
        assert!(
            matches!(
                &result,
                Err(KeyringError::StateInvariant(
                    "stored key append differs from verified records"
                ))
            ),
            "{change}: {result:?}"
        );
        assert_eq!(store.head().test_unwrap().as_ref(), Some(&head));
        assert_eq!(store.load_events().test_unwrap(), vec![genesis.clone()]);
        assert_eq!(store.load_checkpoints().test_unwrap(), checkpoints);
        assert_eq!(store.load_enterprise_receipts().test_unwrap(), receipts);
        db.execute_batch("DROP TRIGGER alter_append;").test_unwrap();
    }
    db.execute_batch("DROP TABLE substitute;").test_unwrap();
    drop(db);
    drop(store);
    let store = open_operator_store(&path, &fixture);
    assert_eq!(store.head().test_unwrap(), Some(head));
    let checkpoint = store
        .append_event(&rotation, &fixture.operator)
        .test_unwrap();
    drop(store);
    let reopened = open_operator_store(&path, &fixture);
    assert_eq!(
        reopened
            .append_event(&rotation, &fixture.operator)
            .test_unwrap(),
        checkpoint
    );
    assert_eq!(
        reopened.load_events().test_unwrap(),
        vec![genesis, rotation]
    );
    assert_eq!(reopened.load_enterprise_receipts().test_unwrap().len(), 2);
}

#[test]
fn fresh_append_and_activation_cannot_overwrite_a_drifted_head() {
    let directory = private_tempdir().test_unwrap();
    let path = trusted_temp_path(&directory, "operator-before-mutation.sqlite");
    let fixture = Fixture::new();
    let store = open_operator_store(&path, &fixture);
    let genesis = fixture.genesis();
    let rotation = fixture.rotation(&genesis, &key(3), "event.rotation.1");
    store
        .append_event(&genesis, &fixture.operator)
        .test_unwrap();
    let db = rusqlite::Connection::open(&path).test_unwrap();
    let set_epoch = |epoch: u64| {
        assert_eq!(
            db.execute(
                "UPDATE key_state SET signing_epoch = ?1 WHERE singleton = 1",
                [i64::try_from(epoch).test_unwrap()]
            )
            .test_unwrap(),
            1
        );
    };
    set_epoch(7);
    assert!(matches!(
        store.append_event(&rotation, &fixture.operator),
        Err(KeyringError::StateInvariant(
            "persisted key state does not match replay"
        ))
    ));
    assert_eq!(store.load_events().test_unwrap(), vec![genesis]);
    assert_eq!(store.head().test_unwrap().test_unwrap().signing_epoch, 7);
    set_epoch(0);
    let checkpoint = store
        .append_event(&rotation, &fixture.operator)
        .test_unwrap();
    let hash = checkpoint.checkpoint_hash().test_unwrap();
    for (id, key) in [
        ("witness.a", &fixture.witness_a),
        ("witness.b", &fixture.witness_b),
    ] {
        let slot = WitnessSignature::sign(&checkpoint, WitnessId::new(id).test_unwrap(), key)
            .test_unwrap();
        store.store_witness_signature(&hash, &slot).test_unwrap();
    }
    let activate = || store.activate_rotation(&rotation.body.event_id, &hash, &fixture.operator);
    set_epoch(9);
    assert!(matches!(
        activate(),
        Err(KeyringError::StateInvariant(
            "persisted key state does not match replay"
        ))
    ));
    assert_eq!(store.head().test_unwrap().test_unwrap().signing_epoch, 9);
    set_epoch(0);
    assert_eq!(
        store.verified_checkpoint_stage(&hash).test_unwrap(),
        CheckpointStage::Witnessed
    );
    assert_eq!(store.load_enterprise_receipts().test_unwrap().len(), 2);
    assert_eq!(activate().test_unwrap().signing_epoch(), 1);
    drop(db);
    drop(store);
    let reopened = open_operator_store(&path, &fixture);
    assert_eq!(reopened.head().test_unwrap().test_unwrap().signing_epoch, 1);
}

#[test]
fn existing_append_and_activation_require_the_replayed_head_and_committed_witness_ids() {
    let directory = private_tempdir().test_unwrap();
    let path = trusted_temp_path(&directory, "operator-retries.sqlite");
    let fixture = Fixture::new();
    let store = open_operator_store(&path, &fixture);
    let genesis = fixture.genesis();
    let rotation = fixture.rotation(&genesis, &key(3), "event.rotation.1");
    store
        .append_event(&genesis, &fixture.operator)
        .test_unwrap();
    let append = || store.append_event(&rotation, &fixture.operator);
    let checkpoint = append().test_unwrap();
    let hash = checkpoint.checkpoint_hash().test_unwrap();
    let sign = |id: &str, signer: &RoleSigner| {
        WitnessSignature::sign(&checkpoint, WitnessId::new(id).test_unwrap(), signer).test_unwrap()
    };
    let a = sign("witness.a", &fixture.witness_a);
    let b = sign("witness.b", &fixture.witness_b);
    store.store_witness_signature(&hash, &a).test_unwrap();
    store.store_witness_signature(&hash, &b).test_unwrap();
    let activate = || store.activate_rotation(&rotation.body.event_id, &hash, &fixture.operator);
    let activated = activate().test_unwrap();
    let receipts = store.load_enterprise_receipts().test_unwrap();
    let head = store.head().test_unwrap().test_unwrap();
    let db = rusqlite::Connection::open(&path).test_unwrap();
    let set_epoch = |epoch: u64| {
        assert_eq!(
            db.execute(
                "UPDATE key_state SET signing_epoch = ?1 WHERE singleton = 1",
                [i64::try_from(epoch).test_unwrap()]
            )
            .test_unwrap(),
            1
        );
    };
    set_epoch(head.signing_epoch + 1);
    assert!(matches!(
        activate(),
        Err(KeyringError::StateInvariant(
            "persisted key state does not match replay"
        ))
    ));
    assert!(matches!(
        append(),
        Err(KeyringError::StateInvariant(
            "persisted key state does not match replay"
        ))
    ));
    assert_eq!(
        store.head().test_unwrap().test_unwrap().signing_epoch,
        head.signing_epoch + 1
    );
    set_epoch(head.signing_epoch);
    assert_eq!(activate().test_unwrap(), activated);
    assert_eq!(
        append().test_unwrap().witness_signatures,
        vec![a.clone(), b.clone()]
    );

    let replace = |before: &str, slot: &WitnessSignature| {
        assert_eq!(
            db.execute(
                "UPDATE key_checkpoint_witnesses SET witness_id = ?1, signature = ?2
                 WHERE checkpoint_hash = ?3 AND witness_id = ?4",
                rusqlite::params![
                    slot.witness_id.as_str(),
                    slot.signature.to_text(),
                    hash.to_string(),
                    before
                ],
            )
            .test_unwrap(),
            1
        );
    };
    // A/C still reaches quorum, but the activation committed A/B.
    let c = sign("witness.c", &fixture.witness_c);
    replace("witness.b", &c);
    let changed = store.load_checkpoints().test_unwrap().pop().test_unwrap();
    let ids = changed
        .checkpoint
        .verify_witnesses(fixture.policy().witness_public_keys())
        .test_unwrap();
    assert_eq!(
        ids,
        std::collections::BTreeSet::from([a.witness_id.clone(), c.witness_id])
    );
    assert!(matches!(
        append(),
        Err(KeyringError::InvalidWitnessActivation)
    ));
    assert!(matches!(
        activate(),
        Err(KeyringError::InvalidWitnessActivation)
    ));
    let fresh = sign("witness.b", &fixture.witness_b);
    assert_ne!(fresh.signature, b.signature);
    replace("witness.c", &fresh);
    let mut expected = checkpoint;
    expected.witness_signatures = vec![a, fresh];
    assert_eq!(append().test_unwrap(), expected);
    assert_eq!(activate().test_unwrap(), activated);
    drop(db);
    drop(store);
    let reopened = open_operator_store(&path, &fixture);
    assert_eq!(reopened.head().test_unwrap(), Some(head));
    assert_eq!(reopened.load_enterprise_receipts().test_unwrap(), receipts);
    assert_eq!(
        reopened
            .append_event(&rotation, &fixture.operator)
            .test_unwrap(),
        expected
    );
}

fn witness_rotation_checkpoint(
    store: &SqliteKeyLogStore,
    fixture: &Fixture,
    checkpoint: &chio_keyring::SignedKeyLogCheckpoint,
) -> chio_core_types::Hash {
    let hash = checkpoint.checkpoint_hash().test_unwrap();
    for (id, signer) in [
        ("witness.a", &fixture.witness_a),
        ("witness.b", &fixture.witness_b),
    ] {
        let slot = WitnessSignature::sign(checkpoint, WitnessId::new(id).test_unwrap(), signer)
            .test_unwrap();
        store.store_witness_signature(&hash, &slot).test_unwrap();
    }
    hash
}

#[test]
fn append_cannot_derive_lineage_from_an_extra_active_genesis_row() {
    let directory = private_tempdir().test_unwrap();
    let path = trusted_temp_path(&directory, "extra-genesis-receipt.sqlite");
    let fixture = Fixture::new();
    let genesis = fixture.genesis();
    let rotation = fixture.rotation(&genesis, &key(3), "event.rotation.1");
    let store = open_operator_store(&path, &fixture);
    store
        .append_event(&genesis, &fixture.operator)
        .test_unwrap();
    let receipts = store.load_enterprise_receipts().test_unwrap();
    let head = store.head().test_unwrap();
    let db = rusqlite::Connection::open(&path).test_unwrap();

    // Both append-only triggers are in force. A lookup of just the latest
    // receipt ID would select this unauthenticated active row over genesis.
    assert_eq!(
        db.execute(
            "INSERT INTO key_enterprise_receipts
             (receipt_id, transaction_id, event_id, event_sequence, stage, canonical_envelope)
             SELECT 'extra.receipt', 'extra.transaction', event_id, event_sequence,
                    'active', canonical_envelope
             FROM key_enterprise_receipts WHERE event_sequence = 0 AND stage = 'pending'",
            [],
        )
        .test_unwrap(),
        1
    );
    assert!(matches!(
        store.append_event(&rotation, &fixture.operator),
        Err(KeyringError::StateInvariant(
            "stored key enterprise receipt metadata is inconsistent"
        ))
    ));
    assert_eq!(store.head().test_unwrap(), head);
    assert_eq!(store.load_events().test_unwrap(), vec![genesis]);
    assert_eq!(store.load_checkpoints().test_unwrap().len(), 1);

    // Repair only the injected row. Reopening reinstalls the delete guard.
    drop(store);
    db.execute_batch("DROP TRIGGER key_enterprise_receipts_no_delete")
        .test_unwrap();
    assert_eq!(
        db.execute(
            "DELETE FROM key_enterprise_receipts WHERE receipt_id = 'extra.receipt'",
            []
        )
        .test_unwrap(),
        1
    );
    drop(db);
    let store = open_operator_store(&path, &fixture);
    store
        .append_event(&rotation, &fixture.operator)
        .test_unwrap();
    drop(store);
    let reopened = open_operator_store(&path, &fixture);
    let journal = reopened.load_enterprise_receipts().test_unwrap();
    assert_eq!(journal.len(), 2);
    assert_eq!(journal[0], receipts[0]);
    assert_eq!(
        journal[1].body.source_receipt_ids,
        vec![receipts[0].body.receipt_id.clone()]
    );
}

#[test]
fn operator_writes_and_retries_reject_a_damaged_earlier_receipt_with_its_original_id() {
    let directory = private_tempdir().test_unwrap();
    let path = trusted_temp_path(&directory, "prior-receipt-signature.sqlite");
    let fixture = Fixture::new();
    let genesis = fixture.genesis();
    let rotation = fixture.rotation(&genesis, &key(3), "event.rotation.1");
    let store = open_operator_store(&path, &fixture);
    let first = store
        .append_event(&genesis, &fixture.operator)
        .test_unwrap();
    let original = store
        .load_enterprise_receipts()
        .test_unwrap()
        .pop()
        .test_unwrap();
    let mut damaged = original.clone();
    // A signature by the correct operator, but over its checkpoint.
    damaged.operator_signature = first.operator_signature;
    let db = rusqlite::Connection::open(&path).test_unwrap();
    db.execute_batch("DROP TRIGGER key_enterprise_receipts_no_update")
        .test_unwrap();
    let write_genesis = |receipt: &chio_keyring::SignedKeyEnterpriseReceipt| {
        assert_eq!(
            db.execute(
                "UPDATE key_enterprise_receipts SET canonical_envelope = ?1
                 WHERE event_sequence = 0 AND stage = 'pending'",
                [receipt.canonical_bytes().test_unwrap()],
            )
            .test_unwrap(),
            1
        );
    };
    // A premature signing call would give a signing failure instead.
    let failing = RoleSigner::new(
        AuthorityRole::KeyLogOperator,
        Arc::new(FailingSigner {
            public: fixture.operator.public_key().test_unwrap(),
        }),
    );
    let append = |operator: &RoleSigner| store.append_event(&rotation, operator);
    let head = store.head().test_unwrap();
    write_genesis(&damaged);
    assert!(matches!(
        append(&failing),
        Err(KeyringError::InvalidSignature)
    ));
    assert!(matches!(
        append(&fixture.operator),
        Err(KeyringError::InvalidSignature)
    ));
    assert_eq!(store.load_events().test_unwrap(), vec![genesis]);
    assert_eq!(store.head().test_unwrap(), head);
    write_genesis(&original);

    let checkpoint = append(&fixture.operator).test_unwrap();
    let hash = witness_rotation_checkpoint(&store, &fixture, &checkpoint);
    let activate =
        |operator: &RoleSigner| store.activate_rotation(&rotation.body.event_id, &hash, operator);
    let pending = store.load_enterprise_receipts().test_unwrap();
    let head = store.head().test_unwrap();
    write_genesis(&damaged);
    assert!(matches!(
        activate(&failing),
        Err(KeyringError::InvalidSignature)
    ));
    assert!(matches!(
        activate(&fixture.operator),
        Err(KeyringError::InvalidSignature)
    ));
    assert_eq!(store.head().test_unwrap(), head);
    write_genesis(&original);
    assert_eq!(
        store.head_stage().test_unwrap(),
        Some(CheckpointStage::Witnessed)
    );
    assert_eq!(store.load_enterprise_receipts().test_unwrap(), pending);
    let activated = activate(&fixture.operator).test_unwrap();
    let committed = store.load_enterprise_receipts().test_unwrap();
    write_genesis(&damaged);
    assert!(matches!(
        append(&fixture.operator),
        Err(KeyringError::InvalidSignature)
    ));
    assert!(matches!(
        activate(&fixture.operator),
        Err(KeyringError::InvalidSignature)
    ));
    write_genesis(&original);
    drop(db);
    drop(store);
    let reopened = open_operator_store(&path, &fixture);
    assert_eq!(
        reopened
            .append_event(&rotation, &fixture.operator)
            .test_unwrap()
            .checkpoint_hash()
            .test_unwrap(),
        hash
    );
    assert_eq!(
        reopened
            .activate_rotation(&rotation.body.event_id, &hash, &fixture.operator)
            .test_unwrap(),
        activated
    );
    assert_eq!(reopened.load_enterprise_receipts().test_unwrap(), committed);
}

fn assert_final_journal_rollback(
    store: &SqliteKeyLogStore,
    db: &rusqlite::Connection,
    write: impl Fn() -> chio_keyring::Result<()>,
    expected: &str,
) {
    let head = store.head().test_unwrap();
    let events = store.load_events().test_unwrap();
    let checkpoints = store.load_checkpoints().test_unwrap();
    let receipts = store.load_enterprise_receipts().test_unwrap();
    for change in [
        // Sort after every key-receipt: ID so all expected rows still match.
        "INSERT INTO key_enterprise_receipts
         (receipt_id, transaction_id, event_id, event_sequence, stage, canonical_envelope)
         SELECT 'z.extra.receipt', 'extra.transaction', event_id, event_sequence,
                stage, canonical_envelope
         FROM key_enterprise_receipts WHERE event_sequence = NEW.last_sequence AND stage = 'pending'",
        // Same count, same IDs and a valid operator signature, different bytes.
        "UPDATE key_enterprise_receipts SET canonical_envelope = (SELECT envelope FROM substitute)
         WHERE event_sequence = 0 AND stage = 'pending'",
    ] {
        db.execute_batch(&format!(
            "CREATE TRIGGER alter_journal AFTER UPDATE OF signing_epoch ON key_state
             BEGIN {change}; END;"
        )).test_unwrap();
        let result = write();
        assert!(
            matches!(&result, Err(KeyringError::StateInvariant(reason)) if *reason == expected),
            "{change}: {result:?}"
        );
        db.execute_batch("DROP TRIGGER alter_journal").test_unwrap();
        assert_eq!(store.head().test_unwrap(), head);
        assert_eq!(store.load_events().test_unwrap(), events);
        assert_eq!(store.load_checkpoints().test_unwrap(), checkpoints);
        assert_eq!(store.load_enterprise_receipts().test_unwrap(), receipts);
    }
}

#[test]
fn append_and_activation_roll_back_extra_and_resigned_prior_journal_rows() {
    let directory = private_tempdir().test_unwrap();
    let path = trusted_temp_path(&directory, "final-journal.sqlite");
    let fixture = Fixture::new();
    let genesis = fixture.genesis();
    let rotation = fixture.rotation(&genesis, &key(3), "event.rotation.1");
    let store = open_operator_store(&path, &fixture);
    let first = store
        .append_event(&genesis, &fixture.operator)
        .test_unwrap();
    let original = store
        .load_enterprise_receipts()
        .test_unwrap()
        .pop()
        .test_unwrap();
    let mut fresh = original.clone();
    fresh.operator_signature = chio_core_types::sign_wrapped(
        fixture.operator.as_ref(),
        chio_keyring::KEY_ENTERPRISE_RECEIPT_SCHEMA,
        &fresh.body,
    )
    .test_unwrap()
    .0
    .signature;
    assert_ne!(fresh.operator_signature, original.operator_signature);
    fresh
        .verify_against(&genesis, &first, &fixture.policy(), None)
        .test_unwrap();

    let db = rusqlite::Connection::open(&path).test_unwrap();
    db.execute_batch(
        "DROP TRIGGER key_enterprise_receipts_no_update;
         CREATE TABLE substitute (envelope BLOB NOT NULL);",
    )
    .test_unwrap();
    db.execute(
        "INSERT INTO substitute VALUES (?1)",
        [fresh.canonical_bytes().test_unwrap()],
    )
    .test_unwrap();
    let append = || store.append_event(&rotation, &fixture.operator);
    assert_final_journal_rollback(
        &store,
        &db,
        || append().map(|_| ()),
        "stored key append differs from verified records",
    );
    let checkpoint = append().test_unwrap();
    let hash = witness_rotation_checkpoint(&store, &fixture, &checkpoint);
    let activate = || store.activate_rotation(&rotation.body.event_id, &hash, &fixture.operator);
    assert_final_journal_rollback(
        &store,
        &db,
        || activate().map(|_| ()),
        "activation did not retain its checkpoint and journal",
    );
    db.execute_batch("DROP TABLE substitute").test_unwrap();
    drop(db);
    let activated = activate().test_unwrap();
    let committed = store.load_enterprise_receipts().test_unwrap();
    assert_eq!(committed.len(), 3);
    assert_eq!(committed[0], original);
    drop(store);
    let reopened = open_operator_store(&path, &fixture);
    assert_eq!(reopened.load_state().test_unwrap(), Some(activated));
    assert_eq!(reopened.load_enterprise_receipts().test_unwrap(), committed);
}

#[test]
fn append_retry_returns_existing_checkpoint_and_conflict_does_not_mutate_log() {
    let directory = private_tempdir().test_unwrap();
    let path = trusted_temp_path(&directory, "append-retry.sqlite");
    let fixture = Fixture::new();
    let policy = fixture.policy();
    let genesis = fixture.genesis();
    let store = SqliteKeyLogStore::open(&path, policy).test_unwrap();

    let first = store
        .append_event(&genesis, &fixture.operator)
        .test_unwrap();
    let retry = store
        .append_event(&genesis, &fixture.operator)
        .test_unwrap();
    assert_eq!(retry, first);
    assert_eq!(store.load_events().test_unwrap().len(), 1);
    assert_eq!(store.load_checkpoints().test_unwrap().len(), 1);

    let mut conflict = genesis;
    conflict.body.event_id = EventId::new("event.conflict").test_unwrap();
    assert!(store.append_event(&conflict, &fixture.operator).is_err());
    assert_eq!(store.load_events().test_unwrap().len(), 1);
    assert_eq!(store.load_checkpoints().test_unwrap().len(), 1);
}

#[test]
fn write_and_signing_failures_leave_no_partial_event_checkpoint_or_state() {
    let directory = private_tempdir().test_unwrap();
    let valid_path = trusted_temp_path(&directory, "valid-keylog.sqlite");
    let path = trusted_temp_path(&directory, "keylog.sqlite");
    let fixture = Fixture::new();
    let policy = fixture.policy();
    let genesis = fixture.genesis();
    let valid_store = SqliteKeyLogStore::open(&valid_path, policy.clone()).test_unwrap();
    valid_store
        .append_event(&genesis, &fixture.operator)
        .test_unwrap();
    assert_eq!(valid_store.load_events().test_unwrap().len(), 1);
    assert_eq!(valid_store.load_checkpoints().test_unwrap().len(), 1);
    assert!(valid_store.head().test_unwrap().is_some());
    drop(valid_store);

    let store = SqliteKeyLogStore::open(&path, policy.clone()).test_unwrap();

    rusqlite::Connection::open(&path)
        .test_unwrap()
        .execute_batch(
            "CREATE TRIGGER fail_key_state BEFORE INSERT ON key_state BEGIN SELECT RAISE(ABORT, 'injected'); END;",
        )
        .test_unwrap();
    assert!(store.append_event(&genesis, &fixture.operator).is_err());
    assert!(store.load_events().test_unwrap().is_empty());
    assert!(store.load_checkpoints().test_unwrap().is_empty());
    assert!(store.head().test_unwrap().is_none());
    drop(store);

    rusqlite::Connection::open(&path)
        .test_unwrap()
        .execute_batch("DROP TRIGGER fail_key_state;")
        .test_unwrap();
    let store = SqliteKeyLogStore::open(&path, policy).test_unwrap();
    let failing = RoleSigner::new(
        AuthorityRole::KeyLogOperator,
        Arc::new(FailingSigner {
            public: fixture.operator.public_key().test_unwrap(),
        }),
    );
    assert!(store.append_event(&genesis, &failing).is_err());
    assert!(store.load_events().test_unwrap().is_empty());
    assert!(store.load_checkpoints().test_unwrap().is_empty());
}

#[test]
fn concurrent_rotation_proposals_commit_exactly_one_head() {
    let directory = private_tempdir().test_unwrap();
    let path = trusted_temp_path(&directory, "keylog.sqlite");
    let fixture = Fixture::new();
    let policy = fixture.policy();
    let genesis = fixture.genesis();
    let store = Arc::new(SqliteKeyLogStore::open(&path, policy.clone()).test_unwrap());
    store
        .append_event(&genesis, &fixture.operator)
        .test_unwrap();
    let first = fixture.rotation(&genesis, &key(3), "event.rotation.a");
    let second = fixture.rotation(&genesis, &key(4), "event.rotation.b");
    let barrier = Arc::new(Barrier::new(2));
    let mut threads = Vec::new();
    for event in [first, second] {
        let store = Arc::clone(&store);
        let operator = Arc::clone(&fixture.operator);
        let barrier = Arc::clone(&barrier);
        threads.push(std::thread::spawn(move || {
            barrier.wait();
            store.append_event(&event, &operator).is_ok()
        }));
    }
    let successes = threads
        .into_iter()
        .map(|thread| usize::from(thread.join().test_unwrap()))
        .sum::<usize>();
    assert_eq!(successes, 1);
    let observer = SqliteKeyLogStore::open_observer(&path, policy).test_unwrap();
    assert_eq!(observer.load_events().test_unwrap().len(), 2);
}

#[test]
fn startup_rebuild_rejects_root_corruption_and_multi_worker_topology() {
    let directory = private_tempdir().test_unwrap();
    let path = trusted_temp_path(&directory, "keylog.sqlite");
    let fixture = Fixture::new();
    let policy = fixture.policy();
    let genesis = fixture.genesis();
    {
        let store = SqliteKeyLogStore::open(&path, policy.clone()).test_unwrap();
        store
            .append_event(&genesis, &fixture.operator)
            .test_unwrap();
    }
    rusqlite::Connection::open(&path)
        .test_unwrap()
        .execute("UPDATE key_state SET root_hash = '00'", [])
        .test_unwrap();
    assert!(SqliteKeyLogStore::open(&path, policy.clone()).is_err());

    let other = trusted_temp_path(&directory, "multi.sqlite");
    assert!(
        SqliteKeyLogStore::open_with_topology(other, policy, SigningTopology::MultiWorker,)
            .is_err()
    );
}

#[test]
fn local_single_writer_is_fenced_across_store_handles_while_observers_remain_available() {
    let directory = private_tempdir().test_unwrap();
    let path = trusted_temp_path(&directory, "single-writer.sqlite");
    let fixture = Fixture::new();
    let policy = fixture.policy();
    let writer = SqliteKeyLogStore::open(&path, policy.clone()).test_unwrap();
    assert!(SqliteKeyLogStore::open_existing(&path, policy.clone()).is_err());
    let observer = SqliteKeyLogStore::open_observer(&path, policy.clone()).test_unwrap();
    assert!(observer.load_state().test_unwrap().is_none());
    drop(observer);
    drop(writer);
    SqliteKeyLogStore::open_existing(&path, policy).test_unwrap();
}

#[test]
fn activation_rejects_clock_rollback_and_preserves_pending_selector() {
    let directory = private_tempdir().test_unwrap();
    let path = trusted_temp_path(&directory, "clock-rollback.sqlite");
    let fixture = Fixture::new();
    let policy = fixture.policy();
    let clock = Arc::new(MutableClock(AtomicU64::new(3_000)));
    let store = SqliteKeyLogStore::open_with_clock(
        &path,
        policy,
        SigningTopology::LocalSingleWriter,
        clock.clone(),
    )
    .test_unwrap();
    let genesis = fixture.genesis();
    let rotation = fixture.rotation(&genesis, &key(3), "event.rotation.rollback");
    store
        .append_event(&genesis, &fixture.operator)
        .test_unwrap();
    let checkpoint = store
        .append_event(&rotation, &fixture.operator)
        .test_unwrap();
    let checkpoint_hash = checkpoint.checkpoint_hash().test_unwrap();
    for (id, witness) in [
        ("witness.a", &fixture.witness_a),
        ("witness.b", &fixture.witness_b),
    ] {
        store
            .store_witness_signature(
                &checkpoint_hash,
                &WitnessSignature::sign(&checkpoint, WitnessId::new(id).test_unwrap(), witness)
                    .test_unwrap(),
            )
            .test_unwrap();
    }
    clock.set(2_999);
    assert!(store
        .activate_rotation(&rotation.body.event_id, &checkpoint_hash, &fixture.operator,)
        .is_err());
    let state = store.load_state().test_unwrap().test_unwrap();
    assert_eq!(
        state.active_signing_key().test_unwrap().key_id,
        genesis.body.key_id
    );
    assert_eq!(
        state.pending_rotation_key().test_unwrap().key_id,
        rotation.body.key_id
    );
}

#[test]
fn oversized_sqlite_blob_is_refused_before_blob_materialization() {
    let directory = private_tempdir().test_unwrap();
    let path = trusted_temp_path(&directory, "oversized.sqlite");
    let fixture = Fixture::new();
    let store = SqliteKeyLogStore::open(&path, fixture.policy()).test_unwrap();
    store
        .append_event(&fixture.genesis(), &fixture.operator)
        .test_unwrap();
    rusqlite::Connection::open(&path)
        .test_unwrap()
        .execute_batch(
            "PRAGMA ignore_check_constraints = ON; UPDATE key_events SET canonical_envelope = zeroblob(1048577) WHERE sequence = 0;",
        )
        .test_unwrap();
    assert!(store.load_events().is_err());
}

#[test]
fn key_log_rejects_ephemeral_sqlite_paths() {
    let fixture = Fixture::new();
    assert!(SqliteKeyLogStore::open(":memory:", fixture.policy()).is_err());
    assert!(SqliteKeyLogStore::open("file::memory:?cache=shared", fixture.policy()).is_err());
    assert!(
        SqliteKeyLogStore::open("file:keylog?mode=memory&cache=shared", fixture.policy()).is_err()
    );
}

#[cfg(unix)]
#[test]
fn key_log_storage_identity_is_retained_across_path_replacement() {
    use std::os::unix::fs::OpenOptionsExt;

    let directory = private_tempdir().test_unwrap();
    let path = trusted_temp_path(&directory, "operator.sqlite");
    let displaced = trusted_temp_path(&directory, "operator-original.sqlite");
    let store = SqliteKeyLogStore::open(&path, Fixture::new().policy()).test_unwrap();
    let opened_identity = store.storage_identity();

    std::fs::rename(&path, &displaced).test_unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .test_unwrap();

    assert_eq!(store.storage_identity(), opened_identity);
    assert_ne!(
        durable_storage_identity(&path).test_unwrap(),
        opened_identity
    );
}

#[cfg(unix)]
#[test]
fn key_log_store_rejects_hard_link_database_aliases() {
    let directory = private_tempdir().test_unwrap();
    let path = trusted_temp_path(&directory, "operator.sqlite");
    let alias = trusted_temp_path(&directory, "operator-alias.sqlite");
    let store = SqliteKeyLogStore::open(&path, Fixture::new().policy()).test_unwrap();
    let opened_identity = store.storage_identity();
    std::fs::hard_link(&path, &alias).test_unwrap();

    assert!(durable_storage_identity(&path).is_err());
    assert!(durable_storage_identity(&alias).is_err());
    assert_eq!(store.storage_identity(), opened_identity);
}

#[cfg(unix)]
#[test]
fn key_log_store_rejects_untrusted_parent_directory_swap_boundary() {
    use std::os::unix::fs::PermissionsExt;

    let directory = private_tempdir().test_unwrap();
    let untrusted_parent = trusted_temp_path(&directory, "untrusted-parent");
    std::fs::create_dir(&untrusted_parent).test_unwrap();
    std::fs::set_permissions(&untrusted_parent, std::fs::Permissions::from_mode(0o777))
        .test_unwrap();
    let path = untrusted_parent.join("operator.sqlite");

    let error = match SqliteKeyLogStore::open(&path, Fixture::new().policy()) {
        Ok(_) => panic!("untrusted parent directory must fail closed"),
        Err(error) => error,
    };
    assert!(error
        .to_string()
        .contains("owned by the service or root and grant no untrusted write access"));
    assert!(!path.exists());
}

struct FailingSigner {
    public: PublicKey,
}

impl Signer for FailingSigner {
    fn public_key(&self) -> CoreResult<PublicKey> {
        Ok(self.public.clone())
    }

    fn sign(&self, _message: SigningMessage<'_>) -> CoreResult<SigningOutcome> {
        Err(chio_core_types::Error::SigningFailed(
            "injected signing failure".to_string(),
        ))
    }
}
