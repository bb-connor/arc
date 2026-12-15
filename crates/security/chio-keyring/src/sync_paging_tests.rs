//! A long ML-DSA-87 key log synchronizes over pages bounded by bytes, with
//! the page's last checkpoint as the cursor.

use std::collections::BTreeMap;
use std::sync::Arc;

use chio_core_types::{
    canonical_json_bytes, AuthorityRole, Hash, Keypair, MerkleTree, PublicKey, RoleSigner,
    Signer as _,
};
use chio_test_support::prelude::*;

use crate::test_support::{enrolled_genesis_policy, test_cold_root, UNDERIVED_LOG_ID};

use super::{synchronization_page, verify_retained_history, KeyLogPin, KeyLogSyncResponse};
use crate::{
    AuthorityId, BootstrapAuthorization, EventId, KeyLogAuthorizations, KeyLogCheckpointBody,
    KeyLogEventBody, KeyLogOperation, KeyLogPolicy, KeyLogPolicyConfig, LogId,
    NewKeyProofOfPossession, OldKeyAuthorization, RecoveryPolicyId, SignedKeyLogCheckpoint,
    SignedKeyLogEvent, WitnessId, WitnessRosterId, KEY_LOG_CHECKPOINT_SCHEMA, KEY_LOG_EVENT_SCHEMA,
    MAX_CANONICAL_RECORD_BYTES,
};

const LOG_EVENTS: usize = 4_096;
const START: u64 = 1_000;
const NOW: u64 = START + 10_000;
/// At most 24 audit-path hashes of 69 canonical bytes each, and the
/// page's field names.
const PROOF_AND_FRAMING_SLACK: usize = 24 * 69 + 256;

/// The lifecycle key at `index`. Its seed starts `0xa5` so it never meets
/// the bootstrap, operator or witness seeds below.
fn lifecycle_key(index: usize) -> Keypair {
    let mut seed = [0xa5; 32];
    seed[1..9].copy_from_slice(&u64::try_from(index).test_unwrap().to_be_bytes());
    Keypair::from_seed(&seed)
}

struct Log {
    policy: KeyLogPolicy,
    events: Vec<SignedKeyLogEvent>,
    checkpoints: Vec<SignedKeyLogCheckpoint>,
}

/// `Genesis` of key 0, then `Rotate` to key `i` and `AbortRotation` of it
/// for each `i`, ending on a pending `Rotate`. Every event is signed by two
/// ML-DSA-87 keys and every checkpoint by the operator.
fn long_log() -> Log {
    let bootstrap = Keypair::from_seed(&[0x11; 32]);
    let operator = RoleSigner::new(
        AuthorityRole::KeyLogOperator,
        Arc::new(Keypair::from_seed(&[0x12; 32])),
    );
    let witness = Keypair::from_seed(&[0x13; 32]);
    let active = lifecycle_key(0);
    let mut genesis = KeyLogEventBody {
        schema: KEY_LOG_EVENT_SCHEMA.to_string(),
        log_id: LogId::new(UNDERIVED_LOG_ID).test_unwrap(),
        sequence: 0,
        event_id: EventId::new("event.0").test_unwrap(),
        previous_event_hash: None,
        authority_id: AuthorityId::new("authority.paging").test_unwrap(),
        key_id: active.public_key().id(),
        public_key: active.public_key(),
        operation: KeyLogOperation::Genesis {
            role: AuthorityRole::Receipt,
        },
        effective_at: START,
        verify_until: None,
        reason: None,
        issued_at: START,
    };
    let config = KeyLogPolicyConfig {
        role: AuthorityRole::Receipt,
        cold_root: test_cold_root().test_unwrap().public_key().clone(),
        log_id: LogId::new(UNDERIVED_LOG_ID).test_unwrap(),
        authority_id: AuthorityId::new("authority.paging").test_unwrap(),
        bootstrap_key: bootstrap.public_key(),
        operator_key: operator.public_key().test_unwrap(),
        witness_roster_id: WitnessRosterId::new("roster.paging").test_unwrap(),
        witness_keys: BTreeMap::from([(
            WitnessId::new("witness.paging").test_unwrap(),
            witness.public_key(),
        )]),
        recovery_policy_id: RecoveryPolicyId::new("recovery.paging").test_unwrap(),
        recovery_keys: BTreeMap::new(),
        recovery_threshold: 0,
        max_checkpoint_future_skew: 0,
    };
    let policy = enrolled_genesis_policy(config, &mut genesis).test_unwrap();
    let roster_binding = policy.witness_roster_binding().test_unwrap();

    let body = |sequence: usize,
                previous: Option<Hash>,
                key: &PublicKey,
                operation: KeyLogOperation| KeyLogEventBody {
        schema: KEY_LOG_EVENT_SCHEMA.to_string(),
        log_id: policy.log_id().clone(),
        sequence: u64::try_from(sequence).test_unwrap(),
        event_id: EventId::new(format!("event.{sequence}")).test_unwrap(),
        previous_event_hash: previous,
        authority_id: policy.authority_id().clone(),
        key_id: key.id(),
        public_key: key.clone(),
        operation,
        effective_at: START,
        verify_until: None,
        reason: None,
        issued_at: START,
    };

    let mut events = Vec::with_capacity(LOG_EVENTS);
    events.push(SignedKeyLogEvent {
        authorizations: KeyLogAuthorizations::bootstrap(
            BootstrapAuthorization::sign(&genesis, &bootstrap).test_unwrap(),
        ),
        body: genesis,
    });
    let mut pending: Option<Keypair> = None;
    for sequence in 1..LOG_EVENTS {
        let previous = Some(events[sequence - 1].event_hash().test_unwrap());
        let (body, new_key) = if sequence % 2 == 1 {
            let new_key = lifecycle_key(sequence.div_ceil(2));
            let operation = KeyLogOperation::Rotate {
                previous_key_id: active.public_key().id(),
                witness_roster_id: policy.witness_roster_id().clone(),
                witness_roster_binding: roster_binding,
            };
            (
                body(sequence, previous, &new_key.public_key(), operation),
                new_key,
            )
        } else {
            let new_key = pending.take().test_unwrap();
            let operation = KeyLogOperation::AbortRotation {
                previous_key_id: active.public_key().id(),
                recovery_policy_id: None,
                recovery_policy_binding: None,
            };
            (
                body(sequence, previous, &new_key.public_key(), operation),
                new_key,
            )
        };
        events.push(SignedKeyLogEvent {
            authorizations: KeyLogAuthorizations::rotation(
                OldKeyAuthorization::sign(&body, &active).test_unwrap(),
                NewKeyProofOfPossession::sign(&body, &new_key).test_unwrap(),
            ),
            body,
        });
        if sequence % 2 == 1 {
            pending = Some(new_key);
        }
    }

    let tree = MerkleTree::from_hashes(
        events
            .iter()
            .map(|event| event.merkle_leaf_hash().test_unwrap())
            .collect(),
    )
    .test_unwrap();
    let mut checkpoints: Vec<SignedKeyLogCheckpoint> = Vec::with_capacity(LOG_EVENTS);
    for index in 0..LOG_EVENTS {
        let previous_checkpoint_hash = checkpoints
            .last()
            .map(|checkpoint| checkpoint.checkpoint_hash().test_unwrap());
        checkpoints.push(
            SignedKeyLogCheckpoint::sign(
                KeyLogCheckpointBody {
                    schema: KEY_LOG_CHECKPOINT_SCHEMA.to_string(),
                    log_id: policy.log_id().clone(),
                    checkpoint_sequence: u64::try_from(index).test_unwrap(),
                    tree_size: u64::try_from(index + 1).test_unwrap(),
                    root_hash: tree.prefix_root(index + 1).test_unwrap(),
                    previous_checkpoint_hash,
                    issued_at: START,
                },
                &operator,
            )
            .test_unwrap(),
        );
    }
    Log {
        policy,
        events,
        checkpoints,
    }
}

fn pin_after(page: &KeyLogSyncResponse) -> KeyLogPin {
    let head = page.checkpoints.last().test_unwrap();
    KeyLogPin {
        checkpoint_sequence: head.body.checkpoint_sequence,
        tree_size: head.body.tree_size,
        checkpoint_hash: head.checkpoint_hash().test_unwrap(),
        root_hash: head.body.root_hash,
        signing_epoch: 0,
    }
}

#[test]
fn log_of_4096_mldsa_events_syncs_completely_over_pages() {
    let log = long_log();
    let mut base: Option<KeyLogPin> = None;
    let mut events = Vec::new();
    let mut checkpoints = Vec::new();
    let mut pages = 0_usize;
    while events.len() < LOG_EVENTS {
        let page =
            synchronization_page(base.as_ref(), &log.events, &log.checkpoints, &[], &[])
                .test_unwrap();
        let bytes = canonical_json_bytes(&page).test_unwrap();
        assert!(bytes.len() <= MAX_CANONICAL_RECORD_BYTES);
        assert_eq!(
            KeyLogSyncResponse::from_canonical_bytes(&bytes).test_unwrap(),
            page
        );
        assert!(!page.event_envelopes.is_empty());
        assert_eq!(page.event_envelopes.len(), page.checkpoints.len());

        // The page is full: one more whole event and its checkpoint would
        // take it past the byte limit, give or take the framing and the
        // consistency proof, which changes length with the page end.
        let end = events.len() + page.event_envelopes.len();
        if end < LOG_EVENTS {
            let next_bytes = canonical_json_bytes(&log.events[end]).test_unwrap().len()
                + canonical_json_bytes(&log.checkpoints[end])
                    .test_unwrap()
                    .len();
            assert!(
                bytes.len() + next_bytes + PROOF_AND_FRAMING_SLACK > MAX_CANONICAL_RECORD_BYTES
            );
        }

        match &base {
            None => {
                assert_eq!(page.base_checkpoint_hash, None);
                assert_eq!(page.consistency_proof, None);
            }
            Some(pin) => {
                assert_eq!(page.base_checkpoint_hash, Some(pin.checkpoint_hash));
                let head = page.checkpoints.last().test_unwrap();
                let proof = page.consistency_proof.as_ref().test_unwrap();
                assert_eq!(proof.old_size, pin.tree_size);
                assert_eq!(proof.new_size, head.body.tree_size);
                proof
                    .verify(&pin.root_hash, &head.body.root_hash)
                    .test_unwrap();
            }
        }
        base = Some(pin_after(&page));
        events.extend(page.event_envelopes);
        checkpoints.extend(page.checkpoints);
        pages += 1;
    }
    assert!(pages > 1, "a 4096-event ML-DSA-87 log needs several pages");
    assert!(pages < LOG_EVENTS);
    assert_eq!(events, log.events);
    assert_eq!(checkpoints, log.checkpoints);

    let tail =
        synchronization_page(base.as_ref(), &log.events, &log.checkpoints, &[], &[])
            .test_unwrap();
    assert!(tail.event_envelopes.is_empty() && tail.checkpoints.is_empty());

    let verified =
        verify_retained_history(&events, &checkpoints, &[], &log.policy, NOW, false, None)
            .test_unwrap();
    assert_eq!(
        verified.state.tree_size().tree_size(),
        u64::try_from(LOG_EVENTS).test_unwrap()
    );
    assert_eq!(Some(verified.pin), base);
}
