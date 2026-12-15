use chio_test_support::prelude::*;

use std::collections::BTreeMap;

use chio_core_types::{AuthorityRole, MerkleTree, RoleSigner, Signer};
use chio_keyring::{
    AuthorityId, BootstrapAuthorization, EventId, EventReason, KeyActivationCommitBody,
    KeyLogAuthorizations, KeyLogCheckpointBody, KeyLogEventBody, KeyLogOperation, KeyLogPolicy,
    KeyLogPolicyConfig, LogId, NewKeyProofOfPossession, OldKeyAuthorization, RecoveryPolicyId,
    SignedKeyActivationCommit, SignedKeyLogCheckpoint, SignedKeyLogEvent, WitnessId,
    WitnessRosterId, WitnessSignature, WitnessedActivationSet, KEY_ACTIVATION_COMMIT_SCHEMA,
    KEY_LOG_CHECKPOINT_SCHEMA, KEY_LOG_EVENT_SCHEMA,
};

#[path = "support/keys.rs"]
mod support;

fn operator(seed: u8) -> RoleSigner {
    support::role_signer(AuthorityRole::KeyLogOperator, seed)
}

fn witness(seed: u8) -> RoleSigner {
    support::role_signer(AuthorityRole::KeyLogWitness, seed)
}

struct HistoryFixture {
    operator: RoleSigner,
    events: Vec<SignedKeyLogEvent>,
    checkpoints: Vec<SignedKeyLogCheckpoint>,
    policy: KeyLogPolicy,
}

impl HistoryFixture {
    fn new() -> Self {
        let bootstrap = support::keypair(1);
        let operator = operator(10);
        let old = support::keypair(2);
        let new = support::keypair(3);
        let witnesses = [witness(20), witness(21), witness(22)];
        let log_id = LogId::new("log.enterprise.test").test_unwrap();
        let authority_id = AuthorityId::new("authority.enterprise.test").test_unwrap();
        let roster_id = WitnessRosterId::new("roster.enterprise.v1").test_unwrap();
        let mut genesis_body = KeyLogEventBody {
            schema: KEY_LOG_EVENT_SCHEMA.to_string(),
            log_id: log_id.clone(),
            sequence: 0,
            event_id: EventId::new("event.genesis").test_unwrap(),
            previous_event_hash: None,
            authority_id: authority_id.clone(),
            key_id: old.public_key().id(),
            public_key: old.public_key(),
            operation: KeyLogOperation::Genesis { role: support::LOG_ROLE },
            effective_at: 1_000,
            verify_until: None,
            reason: Some(EventReason::new("initial key").test_unwrap()),
            issued_at: 1_000,
        };
        let policy = chio_keyring::test_support::enrolled_genesis_policy(KeyLogPolicyConfig {
            role: support::LOG_ROLE,
            cold_root: support::cold_root(),
            log_id: log_id.clone(),
            authority_id: authority_id.clone(),
            bootstrap_key: bootstrap.public_key(),
            operator_key: operator.public_key().test_unwrap(),
            witness_roster_id: roster_id.clone(),
            witness_keys: BTreeMap::from([
                (
                    WitnessId::new("witness.a").test_unwrap(),
                    witnesses[0].public_key().test_unwrap(),
                ),
                (
                    WitnessId::new("witness.b").test_unwrap(),
                    witnesses[1].public_key().test_unwrap(),
                ),
                (
                    WitnessId::new("witness.c").test_unwrap(),
                    witnesses[2].public_key().test_unwrap(),
                ),
            ]),
            recovery_policy_id: RecoveryPolicyId::new("recovery.enterprise.v1").test_unwrap(),
            recovery_keys: BTreeMap::new(),
            recovery_threshold: 0,
            max_checkpoint_future_skew: 100,
        }, &mut genesis_body)
        .test_unwrap();
        let log_id = policy.log_id().clone();
        let genesis = SignedKeyLogEvent {
            authorizations: KeyLogAuthorizations::bootstrap(
                BootstrapAuthorization::sign(&genesis_body, bootstrap.as_ref()).test_unwrap(),
            ),
            body: genesis_body,
        };
        let rotation_body = KeyLogEventBody {
            schema: KEY_LOG_EVENT_SCHEMA.to_string(),
            log_id: log_id.clone(),
            sequence: 1,
            event_id: EventId::new("event.rotation.1").test_unwrap(),
            previous_event_hash: Some(genesis.event_hash().test_unwrap()),
            authority_id,
            key_id: new.public_key().id(),
            public_key: new.public_key(),
            operation: KeyLogOperation::Rotate {
                previous_key_id: genesis.body.key_id,
                witness_roster_id: roster_id,
                witness_roster_binding: policy.witness_roster_binding().test_unwrap(),
            },
            effective_at: 8_000,
            verify_until: Some(9_000),
            reason: Some(EventReason::new("rotation").test_unwrap()),
            issued_at: 2_000,
        };
        let rotation = SignedKeyLogEvent {
            authorizations: KeyLogAuthorizations::rotation(
                OldKeyAuthorization::sign(&rotation_body, old.as_ref()).test_unwrap(),
                NewKeyProofOfPossession::sign(&rotation_body, new.as_ref()).test_unwrap(),
            ),
            body: rotation_body,
        };
        let events = vec![genesis, rotation];
        let leaves = events
            .iter()
            .map(|event| event.merkle_leaf_input().test_unwrap())
            .collect::<Vec<_>>();
        let first = SignedKeyLogCheckpoint::sign(
            KeyLogCheckpointBody {
                schema: KEY_LOG_CHECKPOINT_SCHEMA.to_string(),
                log_id: log_id.clone(),
                checkpoint_sequence: 0,
                tree_size: 1,
                root_hash: MerkleTree::from_leaves(&leaves[..1]).test_unwrap().root(),
                previous_checkpoint_hash: None,
                issued_at: 1_100,
            },
            &operator,
        )
        .test_unwrap();
        let mut second = SignedKeyLogCheckpoint::sign(
            KeyLogCheckpointBody {
                schema: KEY_LOG_CHECKPOINT_SCHEMA.to_string(),
                log_id,
                checkpoint_sequence: 1,
                tree_size: 2,
                root_hash: MerkleTree::from_leaves(&leaves).test_unwrap().root(),
                previous_checkpoint_hash: Some(first.checkpoint_hash().test_unwrap()),
                issued_at: 3_000,
            },
            &operator,
        )
        .test_unwrap();
        second.witness_signatures = vec![
            WitnessSignature::sign(
                &second,
                WitnessId::new("witness.a").test_unwrap(),
                &witnesses[0],
            )
            .test_unwrap(),
            WitnessSignature::sign(
                &second,
                WitnessId::new("witness.b").test_unwrap(),
                &witnesses[1],
            )
            .test_unwrap(),
        ];
        Self {
            operator,
            events,
            checkpoints: vec![first, second],
            policy,
        }
    }

    fn commit(&self) -> SignedKeyActivationCommit {
        self.commit_for(&self.events[1], &self.checkpoints[1])
    }

    fn commit_for(
        &self,
        event: &SignedKeyLogEvent,
        checkpoint: &SignedKeyLogCheckpoint,
    ) -> SignedKeyActivationCommit {
        SignedKeyActivationCommit::sign(
            KeyActivationCommitBody {
                schema: KEY_ACTIVATION_COMMIT_SCHEMA.to_string(),
                log_id: self.policy.log_id().clone(),
                event_id: event.body.event_id.clone(),
                checkpoint_hash: checkpoint.checkpoint_hash().test_unwrap(),
                checkpoint_sequence: checkpoint.body.checkpoint_sequence,
                tree_size: checkpoint.body.tree_size,
                root_hash: checkpoint.body.root_hash,
                event_leaf_hash: event.merkle_leaf_hash().test_unwrap(),
                witness_ids: checkpoint
                    .witness_signatures
                    .iter()
                    .map(|slot| slot.witness_id.clone())
                    .collect(),
                committed_at: checkpoint.body.issued_at + 100,
                signing_epoch: 1,
            },
            checkpoint.witness_signatures.clone(),
            &self.operator,
        )
        .test_unwrap()
    }
}

#[test]
fn verified_history_accepts_complete_checkpoint_prefix_and_activation_quorum() {
    let fixture = HistoryFixture::new();
    let history = WitnessedActivationSet::verify_complete(
        &fixture.events,
        &fixture.checkpoints,
        &[fixture.commit()],
        &fixture.policy,
    )
    .test_unwrap();

    assert_eq!(history.tree_size(), 2);
    assert_eq!(history.activation_count(), 1);
}

#[test]
fn history_rejects_omission_fork_chain_break_and_insufficient_witnesses() {
    let fixture = HistoryFixture::new();
    assert!(WitnessedActivationSet::verify_complete(
        &fixture.events,
        &fixture.checkpoints[..1],
        &[],
        &fixture.policy,
    )
    .is_err());

    assert!(WitnessedActivationSet::verify_complete(
        &fixture.events,
        &fixture.checkpoints,
        &[fixture.commit()],
        &fixture.policy,
    )
    .is_ok());

    let mut broken = fixture.checkpoints.clone();
    broken[1].body.previous_checkpoint_hash = None;
    assert!(WitnessedActivationSet::verify_complete(
        &fixture.events,
        &broken,
        &[fixture.commit()],
        &fixture.policy,
    )
    .is_err());

    let mut forked = fixture.checkpoints.clone();
    forked[1].body.root_hash = chio_core_types::sha256(b"fork");
    assert!(WitnessedActivationSet::verify_complete(
        &fixture.events,
        &forked,
        &[fixture.commit()],
        &fixture.policy,
    )
    .is_err());

    let mut insufficient = fixture.checkpoints.clone();
    insufficient[1].witness_signatures.pop();
    let commit = SignedKeyActivationCommit::sign(
        KeyActivationCommitBody {
            checkpoint_hash: insufficient[1].checkpoint_hash().test_unwrap(),
            witness_ids: insufficient[1]
                .witness_signatures
                .iter()
                .map(|slot| slot.witness_id.clone())
                .collect(),
            ..fixture.commit().body
        },
        insufficient[1].witness_signatures.clone(),
        &fixture.operator,
    )
    .test_unwrap();
    commit
        .verify_operator(&fixture.operator.public_key().test_unwrap())
        .test_unwrap();
    assert!(WitnessedActivationSet::verify_complete(
        &fixture.events,
        &insufficient,
        &[commit],
        &fixture.policy,
    )
    .is_err());
}

#[test]
fn activation_commit_signature_epoch_and_time_are_verified() {
    let fixture = HistoryFixture::new();
    let original = fixture.commit();
    let wrong_signer =
        SignedKeyActivationCommit::sign(original.body, original.witness_signatures, &operator(99))
            .test_unwrap();
    assert!(WitnessedActivationSet::verify_complete(
        &fixture.events,
        &fixture.checkpoints,
        &[wrong_signer],
        &fixture.policy,
    )
    .is_err());

    let bad_time = SignedKeyActivationCommit::sign(
        KeyActivationCommitBody {
            committed_at: 2_999,
            ..fixture.commit().body
        },
        fixture.checkpoints[1].witness_signatures.clone(),
        &fixture.operator,
    )
    .test_unwrap();
    assert!(WitnessedActivationSet::verify_complete(
        &fixture.events,
        &fixture.checkpoints,
        &[bad_time],
        &fixture.policy,
    )
    .is_err());

    let bad_epoch = SignedKeyActivationCommit::sign(
        KeyActivationCommitBody {
            signing_epoch: 2,
            ..fixture.commit().body
        },
        fixture.checkpoints[1].witness_signatures.clone(),
        &fixture.operator,
    )
    .test_unwrap();
    assert!(WitnessedActivationSet::verify_complete(
        &fixture.events,
        &fixture.checkpoints,
        &[bad_epoch],
        &fixture.policy,
    )
    .is_err());
}

#[test]
fn activation_operator_rejects_substituted_or_truncated_witness_envelope() {
    let fixture = HistoryFixture::new();
    let pin = fixture.operator.public_key().test_unwrap();
    let mut commit = fixture.commit();
    commit.verify_operator(&pin).test_unwrap();

    // C is an authorized witness for this same checkpoint. [A, C] remains
    // sorted and quorate, but the operator signed exactly [A, B].
    let third = witness(22);
    let checkpoint = &fixture.checkpoints[1];
    let replacement = WitnessSignature::sign(
        checkpoint,
        WitnessId::new("witness.c").test_unwrap(),
        &third,
    )
    .test_unwrap();
    replacement
        .verify(checkpoint, &third.public_key().test_unwrap())
        .test_unwrap();
    commit.witness_signatures[1] = replacement;
    assert!(matches!(
        commit.verify_operator(&pin),
        Err(chio_keyring::KeyringError::InvalidWitnessActivation)
    ));

    commit.witness_signatures.truncate(1);
    assert!(matches!(
        commit.verify_operator(&pin),
        Err(chio_keyring::KeyringError::InvalidWitnessActivation)
    ));
}

mod mixed {
    use super::{
        support, witness, EventId, HistoryFixture, KeyLogAuthorizations, KeyLogCheckpointBody,
        KeyLogEventBody, KeyLogOperation, NewKeyProofOfPossession, OldKeyAuthorization,
        SignedKeyActivationCommit, SignedKeyLogCheckpoint, SignedKeyLogEvent, WitnessId,
        WitnessSignature, KEY_LOG_CHECKPOINT_SCHEMA,
    };
    use chio_core_types::{sha256, CanonicalBytes, Hash, MerkleTree};
    use chio_keyring::{
        ActiveKeyAuthorization, KeyLogHistoryLeaf, KeyLogLeafKind, KeyLogState, KeyringError,
        LogPosition, WitnessedActivationSet,
    };
    use chio_test_support::prelude::*;
    use std::collections::BTreeMap;

    use KeyLogHistoryLeaf::{
        KeyEvent, QuorumCompletedSlot, QuorumEpochCheckpoint, QuorumRosterLink,
    };

    // The key log authenticates kind, order and bytes. Federation validates quorum semantics.
    fn quorum_body(sequence: u64) -> CanonicalBytes {
        CanonicalBytes::from_serializable(&BTreeMap::from([("sequence", sequence)])).test_unwrap()
    }

    fn rotation(fixture: &HistoryFixture, sequence: u64, previous: Hash) -> SignedKeyLogEvent {
        let body = KeyLogEventBody {
            sequence,
            previous_event_hash: Some(previous),
            ..fixture.events[1].body.clone()
        };
        let event = SignedKeyLogEvent {
            authorizations: KeyLogAuthorizations::rotation(
                OldKeyAuthorization::sign(&body, support::keypair(2).as_ref()).test_unwrap(),
                NewKeyProofOfPossession::sign(&body, support::keypair(3).as_ref()).test_unwrap(),
            ),
            body,
        };
        event
            .verify_rotation(&fixture.events[0].body.public_key)
            .test_unwrap();
        event
    }

    fn checkpoints(
        fixture: &HistoryFixture,
        leaves: &[KeyLogHistoryLeaf<'_>],
    ) -> Vec<SignedKeyLogCheckpoint> {
        let mut inputs = Vec::new();
        let mut previous_checkpoint_hash = None;
        let mut signed = Vec::new();
        for (index, leaf) in leaves.iter().enumerate() {
            let input = match leaf {
                KeyEvent(event) => event.merkle_leaf_input(),
                QuorumRosterLink(body) => {
                    KeyLogLeafKind::QuorumRosterLink.leaf_input(body.as_bytes())
                }
                QuorumEpochCheckpoint(body) => {
                    KeyLogLeafKind::QuorumEpochCheckpoint.leaf_input(body.as_bytes())
                }
                QuorumCompletedSlot(body) => {
                    KeyLogLeafKind::QuorumCompletedSlot.leaf_input(body.as_bytes())
                }
            }
            .test_unwrap();
            inputs.push(input);
            let sequence = u64::try_from(index).test_unwrap();
            let checkpoint = SignedKeyLogCheckpoint::sign(
                KeyLogCheckpointBody {
                    schema: KEY_LOG_CHECKPOINT_SCHEMA.to_string(),
                    log_id: fixture.policy.log_id().clone(),
                    checkpoint_sequence: sequence,
                    tree_size: sequence + 1,
                    root_hash: MerkleTree::from_leaves(&inputs).test_unwrap().root(),
                    previous_checkpoint_hash,
                    issued_at: 3_000 + sequence * 1_000,
                },
                &fixture.operator,
            )
            .test_unwrap();
            previous_checkpoint_hash = Some(checkpoint.checkpoint_hash().test_unwrap());
            signed.push(checkpoint);
        }
        signed
    }

    fn activation(
        fixture: &HistoryFixture,
        event: &SignedKeyLogEvent,
        checkpoint: &mut SignedKeyLogCheckpoint,
    ) -> SignedKeyActivationCommit {
        checkpoint.witness_signatures = [("witness.a", 20), ("witness.b", 21)]
            .into_iter()
            .map(|(id, seed)| {
                WitnessSignature::sign(checkpoint, WitnessId::new(id).test_unwrap(), &witness(seed))
                    .test_unwrap()
            })
            .collect();
        fixture.commit_for(event, checkpoint)
    }

    #[test]
    fn complete_key_only_replay_retains_the_existing_state_and_witness_rules() {
        let fixture = HistoryFixture::new();
        let leaves = fixture.events.iter().map(KeyEvent).collect::<Vec<_>>();
        let commits = [fixture.commit()];
        let complete =
            KeyLogState::replay_complete(&leaves, &fixture.checkpoints, &commits, &fixture.policy)
                .test_unwrap();
        let verified = WitnessedActivationSet::verify_complete(
            &fixture.events,
            &fixture.checkpoints,
            &commits,
            &fixture.policy,
        )
        .test_unwrap();
        let original =
            KeyLogState::replay(&fixture.events, &verified, &fixture.policy).test_unwrap();
        assert_eq!(complete, original);

        let mut insufficient = commits;
        insufficient[0].witness_signatures.truncate(1);
        assert!(matches!(
            KeyLogState::replay_complete(
                &leaves,
                &fixture.checkpoints,
                &insufficient,
                &fixture.policy,
            ),
            Err(KeyringError::InvalidWitnessActivation)
        ));
    }

    #[test]
    fn mixed_log_links_only_key_event_bodies() {
        let fixture = HistoryFixture::new();
        let genesis = &fixture.events[0];
        let roster = quorum_body(1);
        let next = rotation(&fixture, 2, genesis.event_hash().test_unwrap());
        let leaves = [
            KeyEvent(genesis),
            QuorumRosterLink(&roster),
            KeyEvent(&next),
        ];
        let mut heads = checkpoints(&fixture, &leaves);
        let commit = activation(&fixture, &next, &mut heads[2]);
        let state =
            KeyLogState::replay_complete(&leaves, &heads, &[commit], &fixture.policy).test_unwrap();
        assert_eq!(state.tree_size(), LogPosition::from_tree_size(3));
        assert_eq!(state.signing_epoch(), 1);
        let active = state.active_signing_key().test_unwrap();
        assert_eq!(active.key_id, next.body.key_id);
        assert_eq!(
            active.activated_position,
            Some(LogPosition::from_tree_size(3))
        );

        // The event and operator signatures are valid for each alternate
        // history. Neither the intermediate quorum body nor its leaf is a key.
        for wrong_tip in [
            sha256(roster.as_bytes()),
            KeyLogLeafKind::QuorumRosterLink
                .leaf_hash(roster.as_bytes())
                .test_unwrap(),
            genesis.merkle_leaf_hash().test_unwrap(),
        ] {
            let wrong = rotation(&fixture, 2, wrong_tip);
            let invalid = [
                KeyEvent(genesis),
                QuorumRosterLink(&roster),
                KeyEvent(&wrong),
            ];
            let invalid_heads = checkpoints(&fixture, &invalid);
            assert!(matches!(
                KeyLogState::replay_complete(&invalid, &invalid_heads, &[], &fixture.policy),
                Err(KeyringError::PredecessorMismatch)
            ));
        }

        // A witnessed checkpoint at the key-event ordinal actually covers the roster.
        let misplaced = activation(&fixture, &next, &mut heads[1]);
        assert!(matches!(
            KeyLogState::replay_complete(&leaves, &heads, &[misplaced], &fixture.policy),
            Err(KeyringError::InvalidWitnessActivation)
        ));
    }

    #[test]
    fn mixed_prefix_requires_genesis_and_every_intervening_domain() {
        let fixture = HistoryFixture::new();
        let genesis = &fixture.events[0];
        let roster = quorum_body(1);
        let next = rotation(&fixture, 2, genesis.event_hash().test_unwrap());
        let leaves = [
            KeyEvent(genesis),
            QuorumRosterLink(&roster),
            KeyEvent(&next),
        ];
        let heads = checkpoints(&fixture, &leaves);
        KeyLogState::replay_complete(&leaves, &heads, &[], &fixture.policy).test_unwrap();
        // The Merkle inputs are unchanged by a stale pair of authorizations.
        let mut stale = next.clone();
        stale.authorizations = fixture.events[1].authorizations.clone();
        let unauthorized = [
            KeyEvent(genesis),
            QuorumRosterLink(&roster),
            KeyEvent(&stale),
        ];
        assert!(matches!(
            KeyLogState::replay_complete(&unauthorized, &heads, &[], &fixture.policy),
            Err(KeyringError::InvalidSignature)
        ));
        let relabelled = [
            KeyEvent(genesis),
            QuorumEpochCheckpoint(&roster),
            KeyEvent(&next),
        ];
        assert!(matches!(
            KeyLogState::replay_complete(&relabelled, &heads, &[], &fixture.policy),
            Err(KeyringError::InvalidCheckpoint("root hash mismatch"))
        ));
        let gap = [KeyEvent(genesis), KeyEvent(&next)];
        assert!(matches!(
            KeyLogState::replay_complete(&gap, &heads, &[], &fixture.policy),
            Err(KeyringError::InvalidWitnessActivation)
        ));
        assert!(matches!(
            KeyLogState::replay_complete(&gap, &checkpoints(&fixture, &gap), &[], &fixture.policy),
            Err(KeyringError::SequenceMismatch {
                expected: 1,
                actual: 2
            })
        ));
        let first = quorum_body(0);
        let no_genesis = [QuorumRosterLink(&first)];
        assert!(matches!(
            KeyLogState::replay_complete(
                &no_genesis,
                &checkpoints(&fixture, &no_genesis),
                &[],
                &fixture.policy
            ),
            Err(KeyringError::StateInvariant("genesis must be first"))
        ));
    }

    #[test]
    fn quorum_leaves_advance_tree_size_without_replacing_the_key_event_tip() {
        let fixture = HistoryFixture::new();
        let genesis = &fixture.events[0];
        let roster = quorum_body(1);
        let epoch = quorum_body(2);
        let slot = quorum_body(3);
        let tip = genesis.event_hash().test_unwrap();
        for predecessor in [
            tip,
            genesis.merkle_leaf_hash().test_unwrap(),
            sha256(roster.as_bytes()),
            sha256(epoch.as_bytes()),
            sha256(slot.as_bytes()),
            KeyLogLeafKind::QuorumRosterLink
                .leaf_hash(roster.as_bytes())
                .test_unwrap(),
            KeyLogLeafKind::QuorumEpochCheckpoint
                .leaf_hash(epoch.as_bytes())
                .test_unwrap(),
            KeyLogLeafKind::QuorumCompletedSlot
                .leaf_hash(slot.as_bytes())
                .test_unwrap(),
        ] {
            let next = rotation(&fixture, 4, predecessor);
            let leaves = [
                KeyEvent(genesis),
                QuorumRosterLink(&roster),
                QuorumEpochCheckpoint(&epoch),
                QuorumCompletedSlot(&slot),
                KeyEvent(&next),
            ];
            let heads = checkpoints(&fixture, &leaves);
            let result = KeyLogState::replay_complete(&leaves, &heads, &[], &fixture.policy);
            if predecessor == tip {
                assert_eq!(
                    result.test_unwrap().tree_size(),
                    LogPosition::from_tree_size(5)
                );
            } else {
                assert!(matches!(result, Err(KeyringError::PredecessorMismatch)));
            }
        }
    }

    #[test]
    fn trailing_quorum_leaf_preserves_the_latest_authenticated_rotation() {
        let fixture = HistoryFixture::new();
        let genesis = &fixture.events[0];
        let roster = quorum_body(1);
        let next = rotation(&fixture, 2, genesis.event_hash().test_unwrap());
        let slot = quorum_body(3);
        let mut leaves = [
            KeyEvent(genesis),
            QuorumRosterLink(&roster),
            KeyEvent(&next),
            QuorumCompletedSlot(&slot),
        ];
        let mut heads = checkpoints(&fixture, &leaves);
        let commits = [activation(&fixture, &next, &mut heads[2])];
        let state =
            KeyLogState::replay_complete(&leaves, &heads, &commits, &fixture.policy).test_unwrap();
        assert_eq!(state.tree_size(), LogPosition::from_tree_size(4));
        assert_eq!(
            state.active_signing_key().test_unwrap().activated_position,
            Some(LogPosition::from_tree_size(3))
        );
        let other = quorum_body(4);
        leaves[3] = QuorumCompletedSlot(&other);
        assert!(matches!(
            KeyLogState::replay_complete(&leaves, &heads, &commits, &fixture.policy),
            Err(KeyringError::InvalidCheckpoint("root hash mismatch"))
        ));

        // Re-sign both histories, keeping the same activation at the common prefix.
        for previous in [
            next.event_hash().test_unwrap(),
            genesis.event_hash().test_unwrap(),
        ] {
            let body = KeyLogEventBody {
                sequence: 4,
                event_id: EventId::new("event.revoke").test_unwrap(),
                previous_event_hash: Some(previous),
                operation: KeyLogOperation::Revoke,
                issued_at: 6_500,
                effective_at: 6_500,
                ..genesis.body.clone()
            };
            let revoke = SignedKeyLogEvent {
                authorizations: KeyLogAuthorizations::active_key(
                    ActiveKeyAuthorization::sign(&body, support::keypair(3).as_ref()).test_unwrap(),
                ),
                body,
            };
            let chain = [
                KeyEvent(genesis),
                QuorumRosterLink(&roster),
                KeyEvent(&next),
                QuorumCompletedSlot(&slot),
                KeyEvent(&revoke),
            ];
            let mut full = checkpoints(&fixture, &chain);
            full[..4].clone_from_slice(&heads);
            let result = KeyLogState::replay_complete(&chain, &full, &commits, &fixture.policy);
            if previous == next.event_hash().test_unwrap() {
                assert_eq!(
                    result
                        .test_unwrap()
                        .key(&genesis.body.key_id)
                        .test_unwrap()
                        .deactivated_position,
                    Some(LogPosition::from_tree_size(5))
                );
            } else {
                assert!(matches!(result, Err(KeyringError::PredecessorMismatch)));
            }
        }
    }
}
