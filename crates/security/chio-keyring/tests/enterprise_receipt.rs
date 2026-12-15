use chio_test_support::prelude::*;

use std::collections::BTreeMap;
use std::sync::Arc;

use chio_core_types::{
    canonical_json_bytes, sha256, sign_wrapped, AuthorityRole, Hash, Keypair, RoleSigner, Signer,
};
use chio_keyring::{
    AuthorityId, BootstrapAuthorization, EventId, EventReason, KeyEnterpriseReceiptOutcome,
    KeyEnterpriseReceiptStage, KeyLogAuthorizations, KeyLogEventBody, KeyLogOperation,
    KeyLogPolicy, KeyLogPolicyConfig, KeyringError, LogId, NewKeyProofOfPossession,
    OldKeyAuthorization, RecoveryPolicyId, SignedKeyActivationCommit, SignedKeyEnterpriseReceipt,
    SignedKeyLogCheckpoint, SignedKeyLogEvent, SigningTopology, SqliteKeyLogStore, WitnessId,
    WitnessRosterId, WitnessSignature, KEY_ENTERPRISE_RECEIPT_SCHEMA, KEY_LOG_EVENT_SCHEMA,
};
use serde_json::Value;

mod support;

use support::{private_tempdir, trusted_temp_path};

fn witness(seed: u8) -> RoleSigner {
    support::role_signer(AuthorityRole::KeyLogWitness, seed)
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

struct Fixture {
    bootstrap: Arc<Keypair>,
    operator: RoleSigner,
    old: Arc<Keypair>,
    witness_a: RoleSigner,
    witness_b: RoleSigner,
    witness_c: RoleSigner,
}

impl Fixture {
    fn new() -> Self {
        Self {
            bootstrap: support::keypair(1),
            operator: support::role_signer(AuthorityRole::KeyLogOperator, 10),
            old: support::keypair(2),
            witness_a: witness(20),
            witness_b: witness(21),
            witness_c: witness(22),
        }
    }

    fn policy(&self) -> KeyLogPolicy {
        chio_keyring::test_support::enrolled_genesis_policy(
            KeyLogPolicyConfig {
                role: support::LOG_ROLE,
                cold_root: support::cold_root(),
                log_id: LogId::new("log.enterprise.receipt").test_unwrap(),
                authority_id: AuthorityId::new("authority.enterprise.receipt").test_unwrap(),
                bootstrap_key: self.bootstrap.public_key(),
                operator_key: self.operator.public_key().test_unwrap(),
                witness_roster_id: WitnessRosterId::new("roster.enterprise.receipt.v1")
                    .test_unwrap(),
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
                recovery_policy_id: RecoveryPolicyId::new("recovery.enterprise.receipt.v1")
                    .test_unwrap(),
                recovery_keys: BTreeMap::new(),
                recovery_threshold: 0,
                max_checkpoint_future_skew: 100,
            },
            &mut self.genesis_body(),
        )
        .test_unwrap()
    }

    /// The unsigned Genesis, before its log id is derived.
    fn genesis_body(&self) -> KeyLogEventBody {
        KeyLogEventBody {
            schema: KEY_LOG_EVENT_SCHEMA.to_string(),
            log_id: LogId::new("log.enterprise.receipt").test_unwrap(),
            sequence: 0,
            event_id: EventId::new("event.receipt.genesis").test_unwrap(),
            previous_event_hash: None,
            authority_id: AuthorityId::new("authority.enterprise.receipt").test_unwrap(),
            key_id: self.old.public_key().id(),
            public_key: self.old.public_key(),
            operation: KeyLogOperation::Genesis {
                role: support::LOG_ROLE,
            },
            effective_at: 1_000,
            verify_until: None,
            reason: Some(EventReason::new("receipt-secret-canary-7a9e").test_unwrap()),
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

    fn rotation(&self, genesis: &SignedKeyLogEvent, new: &Keypair) -> SignedKeyLogEvent {
        let body = KeyLogEventBody {
            schema: KEY_LOG_EVENT_SCHEMA.to_string(),
            log_id: genesis.body.log_id.clone(),
            sequence: 1,
            event_id: EventId::new("event.receipt.rotation").test_unwrap(),
            previous_event_hash: Some(genesis.event_hash().test_unwrap()),
            authority_id: genesis.body.authority_id.clone(),
            key_id: new.public_key().id(),
            public_key: new.public_key(),
            operation: KeyLogOperation::Rotate {
                previous_key_id: genesis.body.key_id,
                witness_roster_id: WitnessRosterId::new("roster.enterprise.receipt.v1")
                    .test_unwrap(),
                witness_roster_binding: self.policy().witness_roster_binding().test_unwrap(),
            },
            effective_at: 2_000,
            verify_until: Some(9_000),
            reason: Some(EventReason::new("witnessed receipt rotation").test_unwrap()),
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
fn production_store_emits_pending_and_active_enterprise_receipts_atomically() {
    let directory = private_tempdir().test_unwrap();
    let path = trusted_temp_path(&directory, "enterprise-receipts.sqlite");
    let fixture = Fixture::new();
    let policy = fixture.policy();
    let store = SqliteKeyLogStore::open_with_clock(
        &path,
        policy.clone(),
        SigningTopology::LocalSingleWriter,
        Arc::new(FixedClock(3_000)),
    )
    .test_unwrap();
    let genesis = fixture.genesis();
    let new = support::keypair(3);
    let rotation = fixture.rotation(&genesis, &new);

    let genesis_checkpoint = store
        .append_event(&genesis, &fixture.operator)
        .test_unwrap();
    let receipts = store.load_enterprise_receipts().test_unwrap();
    assert_eq!(receipts.len(), 1);
    let genesis_pending = &receipts[0];
    assert_eq!(
        genesis_pending.body.stage,
        KeyEnterpriseReceiptStage::Pending
    );
    assert_eq!(
        genesis_pending.body.outcome,
        KeyEnterpriseReceiptOutcome::PendingCommitted
    );
    assert!(genesis_pending.body.source_receipt_ids.is_empty());
    genesis_pending
        .verify_against(&genesis, &genesis_checkpoint, &policy, None)
        .test_unwrap();

    let rotation_checkpoint = store
        .append_event(&rotation, &fixture.operator)
        .test_unwrap();
    let receipts = store.load_enterprise_receipts().test_unwrap();
    assert_eq!(receipts.len(), 2);
    let rotation_pending = &receipts[1];
    assert_eq!(
        rotation_pending.body.source_receipt_ids,
        vec![genesis_pending.body.receipt_id.clone()]
    );
    assert_eq!(
        rotation_pending.body.event_body_hash,
        rotation.event_hash().test_unwrap()
    );
    assert_eq!(
        rotation_pending.body.checkpoint_hash,
        rotation_checkpoint.checkpoint_hash().test_unwrap()
    );
    rotation_pending
        .verify_against(&rotation, &rotation_checkpoint, &policy, None)
        .test_unwrap();

    let checkpoint_hash = rotation_checkpoint.checkpoint_hash().test_unwrap();
    for (witness_id, witness) in [
        ("witness.a", &fixture.witness_a),
        ("witness.b", &fixture.witness_b),
    ] {
        store
            .store_witness_signature(
                &checkpoint_hash,
                &WitnessSignature::sign(
                    &rotation_checkpoint,
                    WitnessId::new(witness_id).test_unwrap(),
                    witness,
                )
                .test_unwrap(),
            )
            .test_unwrap();
    }
    store
        .activate_rotation(&rotation.body.event_id, &checkpoint_hash, &fixture.operator)
        .test_unwrap();

    let receipts = store.load_enterprise_receipts().test_unwrap();
    assert_eq!(receipts.len(), 3);
    let active = &receipts[2];
    let synchronization = store.synchronization_response(None).test_unwrap();
    let activation = synchronization.activation_commits.last().test_unwrap();
    let witnessed_checkpoint = store
        .load_checkpoints()
        .test_unwrap()
        .pop()
        .test_unwrap()
        .checkpoint;
    assert_eq!(active.body.stage, KeyEnterpriseReceiptStage::Active);
    assert_eq!(active.body.outcome, KeyEnterpriseReceiptOutcome::Activated);
    assert_eq!(
        active.body.transaction_id,
        rotation_pending.body.transaction_id
    );
    assert_eq!(
        active.body.source_receipt_ids,
        vec![rotation_pending.body.receipt_id.clone()]
    );
    assert_eq!(active.body.witness_signatures.len(), 2);
    assert_eq!(active.body.signing_epoch, Some(1));
    active
        .verify_against(&rotation, &witnessed_checkpoint, &policy, Some(activation))
        .test_unwrap();

    check_body_domains(active, &rotation, &witnessed_checkpoint, activation);
    let resigned = fixture.rotation(&genesis, &new);
    assert_eq!(rotation.body, resigned.body);
    assert_ne!(rotation.authorizations, resigned.authorizations);
    resigned
        .verify_rotation(&fixture.old.public_key())
        .test_unwrap();
    check_resigned_evidence(
        &fixture,
        active,
        &resigned,
        &witnessed_checkpoint,
        activation,
    );

    let retry = store
        .activate_rotation(&rotation.body.event_id, &checkpoint_hash, &fixture.operator)
        .test_unwrap();
    assert_eq!(retry.signing_epoch(), 1);
    assert_eq!(store.load_enterprise_receipts().test_unwrap(), receipts);

    drop(store);
    let reopened = SqliteKeyLogStore::open(&path, policy).test_unwrap();
    assert_eq!(reopened.load_enterprise_receipts().test_unwrap(), receipts);
}

// Derive the identities from literal wire domains and unsigned bodies,
// independently of the key-log hashing and receipt construction helpers.
fn check_body_domains(
    receipt: &SignedKeyEnterpriseReceipt,
    event: &SignedKeyLogEvent,
    checkpoint: &SignedKeyLogCheckpoint,
    activation: &SignedKeyActivationCommit,
) {
    fn digest(domain: &[u8], value: &impl serde::Serialize) -> Hash {
        let mut bytes = domain.to_vec();
        bytes.push(0);
        bytes.extend(canonical_json_bytes(value).test_unwrap());
        sha256(&bytes)
    }
    let body = &receipt.body;
    let tx = digest(b"chio.key-log.enterprise-transaction-id.v2", &event.body);
    assert_eq!(body.transaction_id, format!("key-tx:{}", tx.to_hex()));
    assert_eq!(
        body.event_body_hash,
        digest(b"chio.key-log.event-body-digest.v1", &event.body)
    );
    assert_eq!(
        body.checkpoint_hash,
        digest(b"chio.key-log.checkpoint-body.v1", &checkpoint.body)
    );
    assert_eq!(
        body.activation_commit_hash,
        Some(digest(
            b"chio.key-log.activation-commit-body.v1",
            &activation.body
        ))
    );
    let reference = serde_json::json!({
        "transaction_id": body.transaction_id,
        "stage": "active",
        "checkpoint_hash": body.checkpoint_hash,
    });
    let id = digest(b"chio.key-log.enterprise-receipt-id.v1", &reference);
    assert_eq!(body.receipt_id, format!("key-receipt:{}", id.to_hex()));
    let wire = serde_json::to_value(body).test_unwrap();
    assert_eq!(
        wire["event_body_hash"],
        serde_json::json!(body.event_body_hash)
    );
    assert!(wire.get("event_hash").is_none());
    assert!(wire.get("event_envelope_hash").is_none());
}

fn check_resigned_evidence(
    fixture: &Fixture,
    receipt: &SignedKeyEnterpriseReceipt,
    event: &SignedKeyLogEvent,
    checkpoint: &SignedKeyLogCheckpoint,
    activation: &SignedKeyActivationCommit,
) {
    let policy = fixture.policy();
    let mut head =
        SignedKeyLogCheckpoint::sign(checkpoint.body.clone(), &fixture.operator).test_unwrap();
    assert_ne!(head.operator_signature, checkpoint.operator_signature);
    let sign = |id, witness: &RoleSigner| {
        WitnessSignature::sign(&head, WitnessId::new(id).test_unwrap(), witness).test_unwrap()
    };
    let signatures = vec![
        sign("witness.a", &fixture.witness_a),
        sign("witness.b", &fixture.witness_b),
    ];
    let substitute = sign("witness.c", &fixture.witness_c);
    let wrong_key = sign("witness.a", &fixture.witness_c);
    assert_ne!(signatures, activation.witness_signatures);
    let mut commit =
        SignedKeyActivationCommit::sign(activation.body.clone(), signatures, &fixture.operator)
            .test_unwrap();
    assert_ne!(commit.operator_signature, activation.operator_signature);
    head.witness_signatures = checkpoint.witness_signatures.clone();
    receipt
        .verify_against(event, &head, &policy, Some(&commit))
        .test_unwrap();

    // A legitimate re-signing of the receipt's witnesses also needs a fresh
    // operator signature over the receipt itself, while its ID stays fixed.
    let mut updated = receipt.clone();
    updated.body.witness_signatures = commit.witness_signatures.clone();
    let resign = |record: &mut SignedKeyEnterpriseReceipt| {
        record.operator_signature = sign_wrapped(
            &fixture.operator,
            KEY_ENTERPRISE_RECEIPT_SCHEMA,
            &record.body,
        )
        .test_unwrap()
        .0
        .signature;
    };
    assert!(matches!(
        updated.verify_operator(&fixture.operator.public_key().test_unwrap()),
        Err(KeyringError::InvalidSignature)
    ));
    resign(&mut updated);
    updated
        .verify_against(event, &head, &policy, Some(&commit))
        .test_unwrap();

    // A valid majority with a different member cannot replace the ordered set.
    updated.body.witness_signatures[1] = substitute;
    resign(&mut updated);
    assert!(matches!(
        updated.verify_against(event, &head, &policy, Some(&commit)),
        Err(KeyringError::InvalidWitnessActivation)
    ));

    // An operator signature alone cannot make a wrong witness key valid.
    updated.body.witness_signatures = receipt.body.witness_signatures.clone();
    updated.body.witness_signatures[0] = wrong_key.clone();
    resign(&mut updated);
    assert!(matches!(
        updated.verify_against(event, &head, &policy, Some(&commit)),
        Err(KeyringError::InvalidSignature)
    ));
    commit.witness_signatures[0] = wrong_key;
    assert!(matches!(
        receipt.verify_against(event, &head, &policy, Some(&commit)),
        Err(KeyringError::InvalidSignature)
    ));
}

#[test]
fn review_activated_checkpoint_preserves_committed_witness_set_after_late_signature() {
    let directory = private_tempdir().test_unwrap();
    let path = trusted_temp_path(&directory, "late-enterprise-witness.sqlite");
    let fixture = Fixture::new();
    let policy = fixture.policy();
    let store = SqliteKeyLogStore::open_with_clock(
        &path,
        policy.clone(),
        SigningTopology::LocalSingleWriter,
        Arc::new(FixedClock(3_000)),
    )
    .test_unwrap();
    let genesis = fixture.genesis();
    let genesis_checkpoint = store
        .append_event(&genesis, &fixture.operator)
        .test_unwrap();
    let rotation = fixture.rotation(&genesis, &support::keypair(3));
    let checkpoint = store
        .append_event(&rotation, &fixture.operator)
        .test_unwrap();
    let hash = checkpoint.checkpoint_hash().test_unwrap();
    for (id, witness) in [
        ("witness.a", &fixture.witness_a),
        ("witness.b", &fixture.witness_b),
    ] {
        let signature =
            WitnessSignature::sign(&checkpoint, WitnessId::new(id).test_unwrap(), witness)
                .test_unwrap();
        store
            .store_witness_signature(&hash, &signature)
            .test_unwrap();
    }
    store
        .activate_rotation(&rotation.body.event_id, &hash, &fixture.operator)
        .test_unwrap();
    let committed = store
        .synchronization_response(None)
        .test_unwrap()
        .activation_commits;
    let receipts = store.load_enterprise_receipts().test_unwrap();
    let late = WitnessSignature::sign(
        &checkpoint,
        WitnessId::new("witness.c").test_unwrap(),
        &fixture.witness_c,
    )
    .test_unwrap();
    let stored = store.store_witness_signature(&hash, &late).test_unwrap();
    assert_eq!(
        stored.checkpoint.witness_signatures,
        committed[0].witness_signatures
    );

    // A genuine witness signature, but over another checkpoint's statement.
    let mut forged = late;
    forged.signature = WitnessSignature::sign(
        &genesis_checkpoint,
        WitnessId::new("witness.c").test_unwrap(),
        &fixture.witness_c,
    )
    .test_unwrap()
    .signature;
    assert!(matches!(
        store.store_witness_signature(&hash, &forged),
        Err(chio_keyring::KeyringError::InvalidSignature)
    ));
    assert_eq!(store.load_enterprise_receipts().test_unwrap(), receipts);
    assert_eq!(
        store
            .synchronization_response(None)
            .test_unwrap()
            .activation_commits,
        committed
    );
    assert_eq!(
        store
            .activate_rotation(&rotation.body.event_id, &hash, &fixture.operator)
            .test_unwrap()
            .signing_epoch(),
        1
    );
    drop(store);

    let reopened = SqliteKeyLogStore::open_with_clock(
        &path,
        policy,
        SigningTopology::LocalSingleWriter,
        Arc::new(FixedClock(3_000)),
    )
    .test_unwrap();
    assert_eq!(reopened.load_enterprise_receipts().test_unwrap(), receipts);
    assert_eq!(
        reopened
            .synchronization_response(None)
            .test_unwrap()
            .activation_commits,
        committed
    );
}

#[test]
fn enterprise_receipt_is_canonical_secret_free_and_rejects_every_leaf_tamper() {
    let directory = private_tempdir().test_unwrap();
    let path = trusted_temp_path(&directory, "enterprise-receipt-tamper.sqlite");
    let fixture = Fixture::new();
    let policy = fixture.policy();
    let store = SqliteKeyLogStore::open_with_clock(
        &path,
        policy.clone(),
        SigningTopology::LocalSingleWriter,
        Arc::new(FixedClock(3_000)),
    )
    .test_unwrap();
    let event = fixture.genesis();
    let checkpoint = store.append_event(&event, &fixture.operator).test_unwrap();
    let receipt = store.load_enterprise_receipts().test_unwrap().remove(0);

    let canonical = receipt.canonical_bytes().test_unwrap();
    assert_eq!(canonical, canonical_json_bytes(&receipt).test_unwrap());
    assert_eq!(
        SignedKeyEnterpriseReceipt::from_canonical_bytes(&canonical).test_unwrap(),
        receipt
    );
    let pretty = serde_json::to_vec_pretty(&receipt).test_unwrap();
    assert!(SignedKeyEnterpriseReceipt::from_canonical_bytes(&pretty).is_err());
    assert!(!String::from_utf8(canonical.clone())
        .test_unwrap()
        .contains("receipt-secret-canary-7a9e"));

    let document = serde_json::to_value(&receipt).test_unwrap();
    let mutations = mutate_every_leaf(&document);
    assert_eq!(mutations.len(), terminal_leaf_count(&document));
    assert!(!mutations.is_empty());
    for mutation in mutations {
        let encoded = canonical_json_bytes(&mutation).test_unwrap();
        if let Ok(candidate) = SignedKeyEnterpriseReceipt::from_canonical_bytes(&encoded) {
            assert!(
                candidate
                    .verify_against(&event, &checkpoint, &policy, None)
                    .is_err(),
                "mutated receipt was accepted: {}",
                serde_json::to_string(&mutation).test_unwrap()
            );
        }
    }
}

fn mutate_every_leaf(value: &Value) -> Vec<Value> {
    let mut mutations = Vec::new();
    collect_leaf_mutations(value, &mut Vec::new(), &mut mutations);
    mutations
}

fn terminal_leaf_count(value: &Value) -> usize {
    match value {
        Value::Object(fields) if !fields.is_empty() => {
            fields.values().map(terminal_leaf_count).sum()
        }
        Value::Array(items) if !items.is_empty() => items.iter().map(terminal_leaf_count).sum(),
        _ => 1,
    }
}

#[derive(Clone, Copy)]
enum Segment<'a> {
    Key(&'a str),
    Index(usize),
}

fn collect_leaf_mutations<'a>(
    root: &'a Value,
    path: &mut Vec<Segment<'a>>,
    output: &mut Vec<Value>,
) {
    let current = value_at(root, path);
    match current {
        Value::Object(fields) if !fields.is_empty() => {
            for key in fields.keys() {
                path.push(Segment::Key(key));
                collect_leaf_mutations(root, path, output);
                path.pop();
            }
        }
        Value::Array(items) if !items.is_empty() => {
            for index in 0..items.len() {
                path.push(Segment::Index(index));
                collect_leaf_mutations(root, path, output);
                path.pop();
            }
        }
        _ => {
            let mut mutation = root.clone();
            *value_at_mut(&mut mutation, path) = mutate_scalar(current);
            output.push(mutation);
        }
    }
}

fn value_at<'a>(root: &'a Value, path: &[Segment<'_>]) -> &'a Value {
    let mut current = root;
    for segment in path {
        current = match segment {
            Segment::Key(key) => &current[*key],
            Segment::Index(index) => &current[*index],
        };
    }
    current
}

fn value_at_mut<'a>(root: &'a mut Value, path: &[Segment<'_>]) -> &'a mut Value {
    let mut current = root;
    for segment in path {
        current = match segment {
            Segment::Key(key) => current.get_mut(*key).test_unwrap(),
            Segment::Index(index) => current.get_mut(*index).test_unwrap(),
        };
    }
    current
}

fn mutate_scalar(value: &Value) -> Value {
    match value {
        Value::String(text) => {
            let mut bytes = text.as_bytes().to_vec();
            if let Some(last) = bytes.last_mut() {
                *last = if *last == b'a' { b'b' } else { b'a' };
            } else {
                bytes.push(b'a');
            }
            Value::String(String::from_utf8(bytes).test_unwrap())
        }
        Value::Number(number) => Value::from(number.as_u64().test_unwrap().saturating_add(1)),
        Value::Bool(value) => Value::Bool(!value),
        Value::Null => Value::String("unexpected".to_string()),
        Value::Array(_) => Value::Array(vec![Value::Null]),
        Value::Object(_) => Value::Object(serde_json::Map::from_iter([(
            "unexpected".to_string(),
            Value::Bool(true),
        )])),
    }
}

#[test]
fn late_witness_signature_on_an_activated_checkpoint_keeps_the_store_openable() {
    let directory = private_tempdir().test_unwrap();
    let path = trusted_temp_path(&directory, "late-witness.sqlite");
    let fixture = Fixture::new();
    let policy = fixture.policy();
    let store = SqliteKeyLogStore::open_with_clock(
        &path,
        policy.clone(),
        SigningTopology::LocalSingleWriter,
        Arc::new(FixedClock(3_000)),
    )
    .test_unwrap();
    let genesis = fixture.genesis();
    let rotation = fixture.rotation(&genesis, &support::keypair(3));
    store
        .append_event(&genesis, &fixture.operator)
        .test_unwrap();
    let rotation_checkpoint = store
        .append_event(&rotation, &fixture.operator)
        .test_unwrap();
    let checkpoint_hash = rotation_checkpoint.checkpoint_hash().test_unwrap();
    let sign = |witness_id: &str, witness: &RoleSigner| {
        WitnessSignature::sign(
            &rotation_checkpoint,
            WitnessId::new(witness_id).test_unwrap(),
            witness,
        )
        .test_unwrap()
    };
    for (witness_id, witness) in [
        ("witness.a", &fixture.witness_a),
        ("witness.b", &fixture.witness_b),
    ] {
        store
            .store_witness_signature(&checkpoint_hash, &sign(witness_id, witness))
            .test_unwrap();
    }
    store
        .activate_rotation(&rotation.body.event_id, &checkpoint_hash, &fixture.operator)
        .test_unwrap();
    let receipts = store.load_enterprise_receipts().test_unwrap();

    let late = store
        .store_witness_signature(&checkpoint_hash, &sign("witness.c", &fixture.witness_c))
        .test_unwrap();
    assert_eq!(late.checkpoint.witness_signatures.len(), 2);
    assert_eq!(store.load_enterprise_receipts().test_unwrap(), receipts);

    drop(store);
    let reopened = SqliteKeyLogStore::open(&path, policy).test_unwrap();
    assert_eq!(reopened.load_enterprise_receipts().test_unwrap(), receipts);
}
