//! Federation validates the quorum objects. Keyring authenticates the same
//! unsigned bodies in a complete, in-memory history under signed operator heads.
use super::*;
use chio_core_types::{sha256, CanonicalBytes};
use chio_keyring::{
    verify_key_log_leaf_inclusion, AuthorityId, BootstrapAuthorization, EventId,
    KeyLogAuthorizations, KeyLogCheckpointBody, KeyLogEventBody, KeyLogHistoryLeaf,
    KeyLogOperation, KeyLogPolicy, KeyLogPolicyConfig, KeyLogState, KeyringError, LogId,
    NewKeyProofOfPossession, OldKeyAuthorization, RecoveryPolicyId, SignedKeyLogCheckpoint,
    SignedKeyLogEvent, WitnessId, WitnessRosterId, KEY_LOG_CHECKPOINT_SCHEMA, KEY_LOG_EVENT_SCHEMA,
};

fn key_genesis(operator: &RoleSigner, old: &Keypair) -> (KeyLogPolicy, SignedKeyLogEvent) {
    let bootstrap = Keypair::from_seed(&[131; 32]);
    let witness = signer(AuthorityRole::KeyLogWitness, 132);
    let mut body = KeyLogEventBody {
        schema: KEY_LOG_EVENT_SCHEMA.into(),
        log_id: ok(LogId::new("log.mixed.test")),
        sequence: 0,
        event_id: ok(EventId::new("event.genesis")),
        previous_event_hash: None,
        authority_id: ok(AuthorityId::new("authority.mixed.test")),
        key_id: old.public_key().id(),
        public_key: old.public_key(),
        operation: KeyLogOperation::Genesis {
            role: AuthorityRole::Receipt,
        },
        effective_at: 80,
        verify_until: None,
        reason: None,
        issued_at: 80,
    };
    let cold_root = ok(chio_keyring::test_support::test_cold_root());
    let policy = ok(chio_keyring::test_support::enrolled_genesis_policy(
        KeyLogPolicyConfig {
            role: AuthorityRole::Receipt,
            cold_root: cold_root.public_key().clone(),
            log_id: ok(LogId::new("log.mixed.test")),
            authority_id: ok(AuthorityId::new("authority.mixed.test")),
            bootstrap_key: bootstrap.public_key(),
            operator_key: ok(operator.public_key()),
            witness_roster_id: ok(WitnessRosterId::new("roster.mixed.v1")),
            witness_keys: BTreeMap::from([(
                ok(WitnessId::new("witness.a")),
                ok(witness.public_key()),
            )]),
            recovery_policy_id: ok(RecoveryPolicyId::new("recovery.mixed.v1")),
            recovery_keys: BTreeMap::new(),
            recovery_threshold: 0,
            max_checkpoint_future_skew: 100,
        },
        &mut body,
    ));
    let event = SignedKeyLogEvent {
        authorizations: KeyLogAuthorizations::bootstrap(ok(BootstrapAuthorization::sign(
            &body, &bootstrap,
        ))),
        body,
    };
    (policy, event)
}

fn rotate(
    policy: &KeyLogPolicy,
    old: &Keypair,
    new: &Keypair,
    sequence: u64,
    predecessor: Hash,
) -> SignedKeyLogEvent {
    let body = KeyLogEventBody {
        schema: KEY_LOG_EVENT_SCHEMA.into(),
        log_id: policy.log_id().clone(),
        sequence,
        event_id: ok(EventId::new("event.rotate")),
        previous_event_hash: Some(predecessor),
        authority_id: policy.authority_id().clone(),
        key_id: new.public_key().id(),
        public_key: new.public_key(),
        operation: KeyLogOperation::Rotate {
            previous_key_id: old.public_key().id(),
            witness_roster_id: policy.witness_roster_id().clone(),
            witness_roster_binding: ok(policy.witness_roster_binding()),
        },
        effective_at: 200,
        verify_until: Some(300),
        reason: None,
        issued_at: 130,
    };
    let event = SignedKeyLogEvent {
        authorizations: KeyLogAuthorizations::rotation(
            ok(OldKeyAuthorization::sign(&body, old)),
            ok(NewKeyProofOfPossession::sign(&body, new)),
        ),
        body,
    };
    ok(event.verify_rotation(&old.public_key()));
    event
}

impl TestLog {
    fn push_key_event(&mut self, event: &SignedKeyLogEvent) {
        self.leaves.push(Leaf {
            kind: KeyLogLeafKind::KeyEvent,
            input: ok(event.merkle_leaf_input()),
            roster: None,
        });
    }

    fn sign_next_head(
        &self,
        policy: &KeyLogPolicy,
        operator: &RoleSigner,
        heads: &mut Vec<SignedKeyLogCheckpoint>,
    ) {
        let sequence = ok(u64::try_from(heads.len()));
        let body = KeyLogCheckpointBody {
            schema: KEY_LOG_CHECKPOINT_SCHEMA.into(),
            log_id: policy.log_id().clone(),
            checkpoint_sequence: sequence,
            tree_size: sequence + 1,
            root_hash: self.tree(heads.len() + 1).root(),
            previous_checkpoint_hash: heads.last().map(|head| ok(head.checkpoint_hash())),
            issued_at: 100 + sequence * 10,
        };
        let head = ok(SignedKeyLogCheckpoint::sign(body, operator));
        ok(head.verify_operator(policy.operator_public_key()));
        heads.push(head);
    }
}

fn quorum_after_genesis(first: &SignedKeyLogEvent) -> Fixture {
    let mut log = TestLog::default();
    log.push_key_event(first);

    let seeds = [1, 2, 3];
    let roster = genesis(SCOPE, CLEARING, &seeds);
    let proof = certificate(body(&roster, CLEARING, Some(&clearing())), &seeds);
    let f = Fixture::with_log(roster, proof, &seeds, log);
    let verified = ok(f.execute());
    assert_eq!(verified.roster_position().get(), 2);
    assert_eq!(verified.authorization_id(), f.proof.body.authorization_id);
    f
}

#[test]
fn quorum_leaves_advance_tree_size_without_replacing_the_key_event_tip() {
    use KeyLogHistoryLeaf::{
        KeyEvent, QuorumCompletedSlot, QuorumEpochCheckpoint, QuorumRosterLink,
    };

    let operator = signer(AuthorityRole::KeyLogOperator, 133);
    let old = Keypair::from_seed(&[134; 32]);
    let new = Keypair::from_seed(&[135; 32]);
    let (policy, first) = key_genesis(&operator, &old);
    let f = quorum_after_genesis(&first);

    let roster = ok(CanonicalBytes::from_serializable(&f.roster));
    let epoch = ok(CanonicalBytes::from_serializable(&f.epoch.checkpoint.body));
    let slot = ok(CanonicalBytes::from_serializable(&f.slot.checkpoint.body));
    let prefix = [
        KeyEvent(&first),
        QuorumRosterLink(&roster),
        QuorumEpochCheckpoint(&epoch),
        QuorumCompletedSlot(&slot),
    ];
    let mut heads = Vec::new();
    for size in 1..=prefix.len() {
        f.log.sign_next_head(&policy, &operator, &mut heads);
        let state = ok(KeyLogState::replay_complete(
            &prefix[..size],
            &heads,
            &[],
            &policy,
        ));
        assert_eq!(state.tree_size().tree_size(), ok(u64::try_from(size)));
        assert_eq!(ok(state.active_signing_key()).key_id, first.body.key_id);
        assert!(state.pending_rotation_key().is_none());
    }

    let tree = f.log.tree(prefix.len());
    let mut wrong_tips = vec![ok(first.merkle_leaf_hash())];
    for (index, kind, body) in [
        (1, KeyLogLeafKind::QuorumRosterLink, &roster),
        (2, KeyLogLeafKind::QuorumEpochCheckpoint, &epoch),
        (3, KeyLogLeafKind::QuorumCompletedSlot, &slot),
    ] {
        let inclusion = ok(tree.inclusion_proof(index));
        let bytes = body.as_bytes();
        ok(verify_key_log_leaf_inclusion(
            kind,
            bytes,
            &inclusion,
            &tree.root(),
        ));
        assert!(verify_key_log_leaf_inclusion(
            KeyLogLeafKind::KeyEvent,
            bytes,
            &inclusion,
            &tree.root()
        )
        .is_err());
        wrong_tips.extend([sha256(bytes), ok(kind.leaf_hash(bytes))]);
    }

    // Re-sign each alternative, including its final checkpoint, so the
    // predecessor and sequence checks are isolated from signature failures.
    let replay = |event: &SignedKeyLogEvent| {
        let mut log = f.log.clone();
        log.push_key_event(event);
        let mut checkpoints = heads.clone();
        log.sign_next_head(&policy, &operator, &mut checkpoints);
        let mut leaves = prefix.to_vec();
        leaves.push(KeyEvent(event));
        KeyLogState::replay_complete(&leaves, &checkpoints, &[], &policy)
    };
    let tip = ok(first.body.body_digest());
    let next = rotate(&policy, &old, &new, 4, tip);
    let state = ok(replay(&next));
    assert_eq!(state.tree_size().tree_size(), 5);
    assert_eq!(ok(state.active_signing_key()).key_id, first.body.key_id);
    assert_eq!(
        state.pending_rotation_key().map(|key| key.key_id),
        Some(next.body.key_id)
    );
    for wrong in wrong_tips {
        assert!(matches!(
            replay(&rotate(&policy, &old, &new, 4, wrong)),
            Err(KeyringError::PredecessorMismatch)
        ));
    }
    assert!(matches!(
        replay(&rotate(&policy, &old, &new, 5, tip)),
        Err(KeyringError::SequenceMismatch {
            expected: 4,
            actual: 5
        })
    ));
    assert!(matches!(
        KeyLogState::replay_complete(
            &[KeyEvent(&first), KeyEvent(&next)],
            &heads[..2],
            &[],
            &policy
        ),
        Err(KeyringError::SequenceMismatch {
            expected: 1,
            actual: 4
        })
    ));
}

#[test]
fn signed_mixed_history_extends_across_a_boundary_inside_the_quorum_run() {
    use KeyLogHistoryLeaf::{
        KeyEvent, QuorumCompletedSlot, QuorumEpochCheckpoint, QuorumRosterLink,
    };

    let operator = signer(AuthorityRole::KeyLogOperator, 133);
    let old = Keypair::from_seed(&[134; 32]);
    let new = Keypair::from_seed(&[135; 32]);
    let (policy, first) = key_genesis(&operator, &old);
    let f = quorum_after_genesis(&first);
    let roster = ok(CanonicalBytes::from_serializable(&f.roster));
    let epoch = ok(CanonicalBytes::from_serializable(&f.epoch.checkpoint.body));
    let slot = ok(CanonicalBytes::from_serializable(&f.slot.checkpoint.body));

    // Retain a signed prefix ending at the epoch checkpoint. This exercises
    // proof and replay boundaries in memory, without a transport codec.
    let retained = [
        KeyEvent(&first),
        QuorumRosterLink(&roster),
        QuorumEpochCheckpoint(&epoch),
    ];
    let mut heads = Vec::new();
    for _ in &retained {
        f.log.sign_next_head(&policy, &operator, &mut heads);
    }
    let before = ok(KeyLogState::replay_complete(
        &retained,
        &heads,
        &[],
        &policy,
    ));
    assert_eq!(before.tree_size().tree_size(), 3);
    assert_eq!(
        ok(before.active_signing_key()).key_id,
        old.public_key().id()
    );
    assert!(before.pending_rotation_key().is_none());

    let next = rotate(&policy, &old, &new, 4, ok(first.body.body_digest()));
    let suffix = [QuorumCompletedSlot(&slot), KeyEvent(&next)];
    let mut log = f.log;
    log.push_key_event(&next);
    for _ in &suffix {
        log.sign_next_head(&policy, &operator, &mut heads);
    }
    let earlier = &heads[2].body;
    let later = &heads[4].body;
    let proof = ok(log
        .tree(heads.len())
        .consistency_proof_record(retained.len()));
    assert_eq!((proof.old_size, proof.new_size), (3, 5));
    assert_eq!(
        (earlier.tree_size, later.tree_size),
        (proof.old_size, proof.new_size)
    );
    ok(proof.verify(&earlier.root_hash, &later.root_hash));
    assert!(proof
        .verify(&heads[1].body.root_hash, &later.root_hash)
        .is_err());
    assert!(proof
        .verify(&earlier.root_hash, &heads[3].body.root_hash)
        .is_err());
    let mut incomplete = proof;
    incomplete.audit_path.truncate(1);
    assert!(incomplete
        .verify(&earlier.root_hash, &later.root_hash)
        .is_err());

    let replay = |leaves: &[KeyLogHistoryLeaf<'_>]| {
        KeyLogState::replay_complete(leaves, &heads, &[], &policy)
    };
    let mut history = retained.to_vec();
    history.extend_from_slice(&suffix);
    let after = ok(replay(&history));
    assert_eq!(after.tree_size().tree_size(), 5);
    assert_eq!(ok(after.active_signing_key()).key_id, old.public_key().id());
    assert_eq!(
        after.pending_rotation_key().map(|key| key.key_id),
        Some(new.public_key().id())
    );
    assert_eq!(after.signing_epoch(), before.signing_epoch());

    // Even with a valid consistency proof, every supplied leaf must reproduce
    // the signed roots. Keep the heads and the rotation signature unchanged.
    let mut missing = history.clone();
    missing.remove(3);
    assert!(matches!(
        replay(&missing),
        Err(KeyringError::InvalidWitnessActivation)
    ));
    // Dropping the matching checkpoint restores equal counts but leaves
    // the rotation at the wrong absolute index.
    let mut sparse_heads = heads.clone();
    sparse_heads.remove(3);
    assert!(matches!(
        KeyLogState::replay_complete(&missing, &sparse_heads, &[], &policy),
        Err(KeyringError::SequenceMismatch {
            expected: 3,
            actual: 4
        })
    ));
    let mut reordered = history.clone();
    reordered.swap(2, 3);
    assert!(matches!(
        replay(&reordered),
        Err(KeyringError::InvalidCheckpoint("root hash mismatch"))
    ));
    history[3] = QuorumEpochCheckpoint(&slot);
    assert!(matches!(
        replay(&history),
        Err(KeyringError::InvalidCheckpoint("root hash mismatch"))
    ));
}
