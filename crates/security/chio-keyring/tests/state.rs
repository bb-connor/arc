use chio_test_support::prelude::*;

use std::collections::BTreeMap;
use std::sync::Arc;

use chio_core_types::{
    sha256, AuthorityRole, Hash, Keypair, MerkleTree, PublicKey, RoleSigner, Signer,
};
use chio_keyring::{
    ActiveKeyAuthorization, AnchorId, ArtifactTimeAnchorBody, ArtifactTimeAnchorKind,
    ArtifactTimeEvidence, AuthorityId, BootstrapAuthorization, EventId, EventReason,
    KeyActivationCommitBody, KeyLogAuthorizations, KeyLogCheckpointBody, KeyLogEventBody,
    KeyLogOperation, KeyLogPolicy, KeyLogPolicyConfig, KeyLogState, KeyStatus, KeyringError, LogId,
    LogPosition, NewKeyProofOfPossession, OldKeyAuthorization, RecoveryAuthorization,
    RecoveryAuthorizerId, RecoveryPolicyId, SignedArtifactTimeAnchor, SignedKeyActivationCommit,
    SignedKeyLogCheckpoint, SignedKeyLogEvent, WitnessId, WitnessRosterId, WitnessSignature,
    WitnessedActivationSet, ARTIFACT_TIME_ANCHOR_SCHEMA, KEY_ACTIVATION_COMMIT_SCHEMA,
    KEY_LOG_CHECKPOINT_SCHEMA, KEY_LOG_EVENT_SCHEMA, MAX_CANONICAL_RECORD_BYTES,
    MAX_RECOVERY_AUTHORIZATIONS, MAX_WITNESS_SIGNATURES,
};

mod support;

use support::{keypair, role_signer};

const TIME_ANCHOR_SEED: u8 = 70;

/// The public key of a role-bound signer.
fn role_key(signer: &RoleSigner) -> PublicKey {
    Signer::public_key(signer).test_unwrap()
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
    new: Arc<Keypair>,
    witness_a: RoleSigner,
    witness_b: RoleSigner,
    witness_c: RoleSigner,
    recovery_a: RoleSigner,
    recovery_b: RoleSigner,
}

impl Fixture {
    fn new() -> Self {
        Self {
            bootstrap: keypair(1),
            operator: role_signer(AuthorityRole::KeyLogOperator, 10),
            old: keypair(2),
            new: keypair(3),
            witness_a: role_signer(AuthorityRole::KeyLogWitness, 20),
            witness_b: role_signer(AuthorityRole::KeyLogWitness, 21),
            witness_c: role_signer(AuthorityRole::KeyLogWitness, 22),
            recovery_a: role_signer(AuthorityRole::KeyLogRecovery, 30),
            recovery_b: role_signer(AuthorityRole::KeyLogRecovery, 31),
        }
    }

    fn witness_keys(&self) -> BTreeMap<WitnessId, PublicKey> {
        BTreeMap::from([
            (
                WitnessId::new("witness.a").test_unwrap(),
                role_key(&self.witness_a),
            ),
            (
                WitnessId::new("witness.b").test_unwrap(),
                role_key(&self.witness_b),
            ),
            (
                WitnessId::new("witness.c").test_unwrap(),
                role_key(&self.witness_c),
            ),
        ])
    }

    fn recovery_keys(&self) -> BTreeMap<RecoveryAuthorizerId, PublicKey> {
        BTreeMap::from([
            (
                RecoveryAuthorizerId::new("recovery.a").test_unwrap(),
                role_key(&self.recovery_a),
            ),
            (
                RecoveryAuthorizerId::new("recovery.b").test_unwrap(),
                role_key(&self.recovery_b),
            ),
        ])
    }

    fn policy_config(&self) -> KeyLogPolicyConfig {
        KeyLogPolicyConfig {
            role: support::LOG_ROLE,
            cold_root: support::cold_root(),
            log_id: chio_keyring::genesis_derived_log_id(&self.genesis_body()).test_unwrap(),
            authority_id: AuthorityId::new("authority.enterprise.test").test_unwrap(),
            bootstrap_key: self.bootstrap.public_key(),
            operator_key: role_key(&self.operator),
            witness_roster_id: WitnessRosterId::new("roster.enterprise.v1").test_unwrap(),
            witness_keys: self.witness_keys(),
            recovery_policy_id: RecoveryPolicyId::new("recovery.enterprise.v1").test_unwrap(),
            recovery_keys: self.recovery_keys(),
            recovery_threshold: 2,
            max_checkpoint_future_skew: 100,
        }
    }

    fn policy_without_auditors(&self) -> KeyLogPolicy {
        chio_keyring::test_support::enrolled_genesis_policy(
            self.policy_config(),
            &mut self.genesis_body(),
        )
        .test_unwrap()
            .with_artifact_time_roots(time_roots())
            .test_unwrap()
    }

    fn auditor_public_keys(&self) -> BTreeMap<String, PublicKey> {
        BTreeMap::from([
            ("audit.a".to_string(), keypair(80).public_key()),
            ("audit.b".to_string(), keypair(81).public_key()),
        ])
    }

    fn policy(&self) -> KeyLogPolicy {
        self.policy_without_auditors()
            .with_auditor_roots(self.auditor_public_keys())
            .test_unwrap()
    }

    /// An unsigned body for the event after `previous`, naming `key`.
    fn body_after(
        &self,
        previous: &SignedKeyLogEvent,
        event_id: &str,
        key: &PublicKey,
        operation: KeyLogOperation,
        at: u64,
    ) -> KeyLogEventBody {
        KeyLogEventBody {
            schema: KEY_LOG_EVENT_SCHEMA.to_string(),
            log_id: previous.body.log_id.clone(),
            sequence: previous.body.sequence + 1,
            event_id: EventId::new(event_id).test_unwrap(),
            previous_event_hash: Some(previous.event_hash().test_unwrap()),
            authority_id: previous.body.authority_id.clone(),
            key_id: key.id(),
            public_key: key.clone(),
            operation,
            effective_at: at,
            verify_until: None,
            reason: Some(EventReason::new("test event").test_unwrap()),
            issued_at: at,
        }
    }

    fn genesis(&self) -> SignedKeyLogEvent {
        let mut body = self.genesis_body();
        body.log_id = chio_keyring::genesis_derived_log_id(&body).test_unwrap();
        SignedKeyLogEvent {
            authorizations: KeyLogAuthorizations::bootstrap(
                BootstrapAuthorization::sign(&body, &*self.bootstrap).test_unwrap(),
            ),
            body,
        }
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
            operation: KeyLogOperation::Genesis {
                role: support::LOG_ROLE,
            },
            effective_at: 1_000,
            verify_until: None,
            reason: Some(EventReason::new("initial authority key").test_unwrap()),
            issued_at: 1_000,
        }
    }

    fn rotation(&self, genesis: &SignedKeyLogEvent) -> SignedKeyLogEvent {
        let mut body = self.body_after(
            genesis,
            "event.rotation.1",
            &self.new.public_key(),
            KeyLogOperation::Rotate {
                previous_key_id: genesis.body.key_id,
                witness_roster_id: WitnessRosterId::new("roster.enterprise.v1").test_unwrap(),
                witness_roster_binding: self.policy().witness_roster_binding().test_unwrap(),
            },
            2_000,
        );
        body.verify_until = Some(9_000);
        body.reason = Some(EventReason::new("scheduled rotation").test_unwrap());
        SignedKeyLogEvent {
            authorizations: KeyLogAuthorizations::rotation(
                OldKeyAuthorization::sign(&body, &*self.old).test_unwrap(),
                NewKeyProofOfPossession::sign(&body, &*self.new).test_unwrap(),
            ),
            body,
        }
    }

    /// `Retire` or `Revoke` of `target`, authorized by `active` in the
    /// active-key slot.
    fn deactivation(
        &self,
        previous: &SignedKeyLogEvent,
        target: &PublicKey,
        operation: KeyLogOperation,
        active: &Keypair,
        at: u64,
    ) -> SignedKeyLogEvent {
        let body = self.body_after(previous, "event.deactivate", target, operation, at);
        SignedKeyLogEvent {
            authorizations: KeyLogAuthorizations::active_key(
                ActiveKeyAuthorization::sign(&body, active).test_unwrap(),
            ),
            body,
        }
    }

    /// An `AbortRotation` body for `rotation`, unsigned.
    fn abort_body(&self, rotation: &SignedKeyLogEvent, by_recovery: bool) -> KeyLogEventBody {
        let policy = self.policy();
        let (recovery_policy_id, recovery_policy_binding) = if by_recovery {
            (
                Some(RecoveryPolicyId::new("recovery.enterprise.v1").test_unwrap()),
                Some(policy.recovery_policy_binding().test_unwrap()),
            )
        } else {
            (None, None)
        };
        let mut body = self.body_after(
            rotation,
            "event.abort.1",
            &rotation.body.public_key,
            KeyLogOperation::AbortRotation {
                previous_key_id: self.old.public_key().id(),
                recovery_policy_id,
                recovery_policy_binding,
            },
            2_500,
        );
        body.reason = Some(EventReason::new("rotation cancelled").test_unwrap());
        body
    }

    fn checkpoints(
        &self,
        events: &[&SignedKeyLogEvent],
        witnessed_index: Option<usize>,
    ) -> Vec<SignedKeyLogCheckpoint> {
        let leaves = events
            .iter()
            .map(|event| event.merkle_leaf_input().test_unwrap())
            .collect::<Vec<_>>();
        let mut checkpoints = Vec::with_capacity(events.len());
        let mut predecessor = None;
        for (index, event) in events.iter().enumerate() {
            let mut checkpoint = SignedKeyLogCheckpoint::sign(
                KeyLogCheckpointBody {
                    schema: KEY_LOG_CHECKPOINT_SCHEMA.to_string(),
                    log_id: event.body.log_id.clone(),
                    checkpoint_sequence: u64::try_from(index).test_unwrap(),
                    tree_size: u64::try_from(index + 1).test_unwrap(),
                    root_hash: MerkleTree::from_leaves(&leaves[..=index])
                        .test_unwrap()
                        .root(),
                    previous_checkpoint_hash: predecessor,
                    issued_at: event.body.issued_at + 1_000,
                },
                &self.operator,
            )
            .test_unwrap();
            if witnessed_index == Some(index) {
                checkpoint.witness_signatures = vec![
                    WitnessSignature::sign(
                        &checkpoint,
                        WitnessId::new("witness.a").test_unwrap(),
                        &self.witness_a,
                    )
                    .test_unwrap(),
                    WitnessSignature::sign(
                        &checkpoint,
                        WitnessId::new("witness.b").test_unwrap(),
                        &self.witness_b,
                    )
                    .test_unwrap(),
                ];
            }
            predecessor = Some(checkpoint.checkpoint_hash().test_unwrap());
            checkpoints.push(checkpoint);
        }
        checkpoints
    }

    fn activation_materials(
        &self,
        events: &[&SignedKeyLogEvent],
        activation_index: usize,
    ) -> (Vec<SignedKeyLogCheckpoint>, SignedKeyActivationCommit) {
        let checkpoints = self.checkpoints(events, Some(activation_index));
        let checkpoint = &checkpoints[activation_index];
        let commit = SignedKeyActivationCommit::sign(
            KeyActivationCommitBody {
                schema: KEY_ACTIVATION_COMMIT_SCHEMA.to_string(),
                log_id: events[activation_index].body.log_id.clone(),
                event_id: events[activation_index].body.event_id.clone(),
                checkpoint_hash: checkpoint.checkpoint_hash().test_unwrap(),
                checkpoint_sequence: checkpoint.body.checkpoint_sequence,
                tree_size: checkpoint.body.tree_size,
                root_hash: checkpoint.body.root_hash,
                event_leaf_hash: events[activation_index].merkle_leaf_hash().test_unwrap(),
                witness_ids: checkpoint
                    .witness_signatures
                    .iter()
                    .map(|slot| slot.witness_id.clone())
                    .collect(),
                committed_at: checkpoint.body.issued_at + 10,
                signing_epoch: 1,
            },
            checkpoint.witness_signatures.clone(),
            &self.operator,
        )
        .test_unwrap();
        (checkpoints, commit)
    }

    fn history(
        &self,
        events: &[&SignedKeyLogEvent],
        activation_index: Option<usize>,
    ) -> WitnessedActivationSet {
        let owned = events
            .iter()
            .map(|event| (*event).clone())
            .collect::<Vec<_>>();
        let (checkpoints, commits) = if let Some(index) = activation_index {
            let (checkpoints, commit) = self.activation_materials(events, index);
            (checkpoints, vec![commit])
        } else {
            (self.checkpoints(events, None), Vec::new())
        };
        WitnessedActivationSet::verify_complete(&owned, &checkpoints, &commits, &self.policy())
            .test_unwrap()
    }
}

fn time_roots() -> BTreeMap<AnchorId, PublicKey> {
    BTreeMap::from([(
        AnchorId::new("timestamp.service.v1").test_unwrap(),
        keypair(TIME_ANCHOR_SEED).public_key(),
    )])
}

/// Verified time evidence for an artifact anchored at `anchored_at` to the
/// key-log checkpoint at `checkpoint_sequence`, so at position
/// `checkpoint_sequence + 1`.
fn anchored_evidence(
    policy: &KeyLogPolicy,
    artifact_hash: Hash,
    anchored_at: u64,
    checkpoint_sequence: u64,
    checkpoint_hash: Hash,
) -> ArtifactTimeEvidence {
    let signer = role_signer(AuthorityRole::KeyLogTimeAnchor, TIME_ANCHOR_SEED);
    let verifier = policy
        .artifact_time_verifier(Arc::new(FixedClock(anchored_at)), 0)
        .test_unwrap();
    verifier
        .verify(
            &SignedArtifactTimeAnchor::sign(
                ArtifactTimeAnchorBody {
                    schema: ARTIFACT_TIME_ANCHOR_SCHEMA.to_string(),
                    anchor_id: AnchorId::new("timestamp.service.v1").test_unwrap(),
                    artifact_hash,
                    anchored_at,
                    anchor: ArtifactTimeAnchorKind::KeyLogCheckpoint {
                        checkpoint_sequence,
                        checkpoint_hash,
                    },
                },
                &signer,
            )
            .test_unwrap(),
        )
        .test_unwrap()
}

/// [`anchored_evidence`] at a checkpoint the test built.
fn evidence_at(
    policy: &KeyLogPolicy,
    artifact_hash: Hash,
    anchored_at: u64,
    checkpoint: &SignedKeyLogCheckpoint,
) -> ArtifactTimeEvidence {
    anchored_evidence(
        policy,
        artifact_hash,
        anchored_at,
        checkpoint.body.checkpoint_sequence,
        checkpoint.checkpoint_hash().test_unwrap(),
    )
}

#[test]
fn trust_policy_bindings_commit_roster_keys_and_recovery_threshold() {
    let fixture = Fixture::new();
    let policy = fixture.policy();
    let changed_recovery_threshold = KeyLogPolicy::new(KeyLogPolicyConfig {
        recovery_threshold: 1,
        ..fixture.policy_config()
    })
    .test_unwrap()
    .with_artifact_time_roots(time_roots())
    .test_unwrap()
    .with_auditor_roots(fixture.auditor_public_keys())
    .test_unwrap();
    assert_eq!(
        policy.witness_roster_binding().test_unwrap(),
        changed_recovery_threshold
            .witness_roster_binding()
            .test_unwrap()
    );
    assert_ne!(
        policy.recovery_policy_binding().test_unwrap(),
        changed_recovery_threshold
            .recovery_policy_binding()
            .test_unwrap()
    );
    assert_ne!(
        policy.configuration_binding().test_unwrap(),
        changed_recovery_threshold
            .configuration_binding()
            .test_unwrap()
    );
}

#[test]
fn auditor_policy_requires_exactly_two_unique_identifiers_and_role_keys() {
    let fixture = Fixture::new();
    let base = fixture.policy_without_auditors();

    assert!(base.clone().with_auditor_roots(BTreeMap::new()).is_err());
    assert!(matches!(
        base.clone().with_auditor_roots(BTreeMap::from([(
            "audit.a".to_string(),
            keypair(80).public_key(),
        )])),
        Err(KeyringError::StateInvariant(_))
    ));
    assert!(matches!(
        base.clone().with_auditor_roots(BTreeMap::from([
            ("audit.a".to_string(), keypair(80).public_key()),
            ("audit.b".to_string(), keypair(81).public_key()),
            ("audit.c".to_string(), keypair(82).public_key()),
        ])),
        Err(KeyringError::StateInvariant(_))
    ));
    assert!(matches!(
        base.clone().with_auditor_roots(BTreeMap::from([
            ("audit.a".to_string(), keypair(80).public_key()),
            ("audit.b".to_string(), keypair(80).public_key()),
        ])),
        Err(KeyringError::DuplicateIdentifier)
    ));
    assert!(matches!(
        base.clone().with_auditor_roots(BTreeMap::from([
            ("audit valid".to_string(), keypair(80).public_key()),
            ("audit.b".to_string(), keypair(81).public_key()),
        ])),
        Err(KeyringError::InvalidIdentifier { .. })
    ));

    let policy = base
        .with_auditor_roots(fixture.auditor_public_keys())
        .test_unwrap();
    assert_eq!(policy.auditor_public_keys(), &fixture.auditor_public_keys());
}

#[test]
fn auditor_keys_cannot_overlap_any_fixed_or_lifecycle_authority_role() {
    let fixture = Fixture::new();
    for overlapping_key in [
        fixture.bootstrap.public_key(),
        role_key(&fixture.operator),
        role_key(&fixture.witness_a),
        role_key(&fixture.recovery_a),
        keypair(TIME_ANCHOR_SEED).public_key(),
    ] {
        assert!(matches!(
            fixture
                .policy_without_auditors()
                .with_auditor_roots(BTreeMap::from([
                    ("audit.a".to_string(), overlapping_key),
                    ("audit.b".to_string(), keypair(81).public_key()),
                ])),
            Err(KeyringError::DuplicateIdentifier)
        ));
    }

    let policy = fixture.policy();
    let auditor = keypair(80);
    let mut active_overlap = fixture.genesis();
    active_overlap.body.key_id = auditor.public_key().id();
    active_overlap.body.public_key = auditor.public_key();
    active_overlap.authorizations = KeyLogAuthorizations::bootstrap(
        BootstrapAuthorization::sign(&active_overlap.body, &*fixture.bootstrap).test_unwrap(),
    );
    let active_history = fixture.history(&[&active_overlap], None);
    assert!(KeyLogState::replay([&active_overlap], &active_history, &policy).is_err());

    let genesis = fixture.genesis();
    let mut pending_overlap = fixture.rotation(&genesis);
    pending_overlap.body.key_id = auditor.public_key().id();
    pending_overlap.body.public_key = auditor.public_key();
    pending_overlap.authorizations = KeyLogAuthorizations::rotation(
        OldKeyAuthorization::sign(&pending_overlap.body, &*fixture.old).test_unwrap(),
        NewKeyProofOfPossession::sign(&pending_overlap.body, &*auditor).test_unwrap(),
    );
    let pending_history = fixture.history(&[&genesis, &pending_overlap], None);
    assert!(KeyLogState::replay([&genesis, &pending_overlap], &pending_history, &policy).is_err());
}

#[test]
fn configuration_binding_commits_the_canonical_auditor_roster() {
    let fixture = Fixture::new();
    let base = fixture.policy_without_auditors();
    let original = base
        .clone()
        .with_auditor_roots(fixture.auditor_public_keys())
        .test_unwrap();
    let changed_identifier = base
        .clone()
        .with_auditor_roots(BTreeMap::from([
            ("audit.a".to_string(), keypair(80).public_key()),
            ("audit.c".to_string(), keypair(81).public_key()),
        ]))
        .test_unwrap();
    let changed_key = base
        .with_auditor_roots(BTreeMap::from([
            ("audit.a".to_string(), keypair(80).public_key()),
            ("audit.b".to_string(), keypair(82).public_key()),
        ]))
        .test_unwrap();

    assert_ne!(
        original.auditor_policy_binding().test_unwrap(),
        changed_identifier.auditor_policy_binding().test_unwrap()
    );
    assert_ne!(
        original.auditor_policy_binding().test_unwrap(),
        changed_key.auditor_policy_binding().test_unwrap()
    );
    assert_ne!(
        original.configuration_binding().test_unwrap(),
        changed_identifier.configuration_binding().test_unwrap()
    );
    assert_ne!(
        original.configuration_binding().test_unwrap(),
        changed_key.configuration_binding().test_unwrap()
    );
}

#[test]
fn genesis_and_pending_rotation_preserve_one_active_signer() {
    let fixture = Fixture::new();
    let policy = fixture.policy();
    let genesis = fixture.genesis();
    let rotation = fixture.rotation(&genesis);

    let genesis_history = fixture.history(&[&genesis], None);
    let genesis_state = KeyLogState::replay([&genesis], &genesis_history, &policy).test_unwrap();
    let genesis_key = genesis_state.active_signing_key().test_unwrap();
    assert_eq!(genesis_key.key_id, genesis.body.key_id);
    assert_eq!(
        genesis_key.activated_position,
        Some(LogPosition::from_tree_size(1))
    );
    assert_eq!(genesis_state.tree_size(), LogPosition::from_tree_size(1));

    let pending_history = fixture.history(&[&genesis, &rotation], None);
    let pending =
        KeyLogState::replay([&genesis, &rotation], &pending_history, &policy).test_unwrap();
    assert_eq!(
        pending.active_signing_key().test_unwrap().key_id,
        genesis.body.key_id
    );
    let pending_key = pending.pending_rotation_key().test_unwrap();
    assert_eq!(pending_key.key_id, rotation.body.key_id);
    assert_eq!(pending_key.status, KeyStatus::Pending);
    assert_eq!(pending_key.activated_position, None);
    assert_eq!(pending.signing_epoch(), 0);
}

#[test]
fn artifact_time_roots_cannot_leave_uncommitted_key_exclusions() {
    let fixture = Fixture::new();
    let roots = BTreeMap::from([(
        AnchorId::new("timestamp.service.v1").test_unwrap(),
        keypair(TIME_ANCHOR_SEED + 1).public_key(),
    )]);
    let replacement = KeyLogPolicy::new(fixture.policy_config())
        .test_unwrap()
        .with_artifact_time_roots(roots.clone())
        .test_unwrap();
    let initial = fixture.policy_without_auditors();
    assert_ne!(
        initial.configuration_binding().test_unwrap(),
        replacement.configuration_binding().test_unwrap()
    );
    assert!(matches!(
        initial.with_artifact_time_roots(roots),
        Err(KeyringError::InvalidArtifactTimeEvidence)
    ));
}

#[test]
fn witnessed_rotation_requires_the_policy_that_verified_the_checkpoints() {
    let fixture = Fixture::new();
    let policy = fixture.policy();
    let genesis = fixture.genesis();
    let rotation = fixture.rotation(&genesis);
    let (checkpoints, commit) = fixture.activation_materials(&[&genesis, &rotation], 1);
    let events = [genesis, rotation];
    let commits = [commit];
    let history = WitnessedActivationSet::verify_complete(&events, &checkpoints, &commits, &policy)
        .test_unwrap();
    assert_eq!(history.activation_count(), 1);

    // Reconstruct the policy independently. Identity is the configuration,
    // not the allocation that verified this history.
    let state = KeyLogState::replay(&events, &history, &fixture.policy()).test_unwrap();
    assert_eq!(
        state.active_signing_key().test_unwrap().key_id,
        events[1].body.key_id
    );
    assert_eq!(state.signing_epoch(), 1);

    let build_policy = |config| {
        KeyLogPolicy::new(config)
            .test_unwrap()
            .with_artifact_time_roots(time_roots())
            .test_unwrap()
            .with_auditor_roots(fixture.auditor_public_keys())
            .test_unwrap()
    };
    let changed_operator = build_policy(KeyLogPolicyConfig {
        operator_key: keypair(11).public_key(),
        ..fixture.policy_config()
    });
    // The new operator cannot authenticate the original checkpoints.
    assert!(matches!(
        WitnessedActivationSet::verify_complete(&events, &checkpoints, &commits, &changed_operator),
        Err(KeyringError::InvalidSignature)
    ));
    let changed_role = build_policy(KeyLogPolicyConfig {
        role: AuthorityRole::Dispatch,
        ..fixture.policy_config()
    });
    let changed_threshold = build_policy(KeyLogPolicyConfig {
        recovery_threshold: 1,
        ..fixture.policy_config()
    });
    for other in [changed_operator, changed_role, changed_threshold] {
        assert_eq!(other.log_id(), policy.log_id());
        assert_eq!(
            other.witness_roster_binding().test_unwrap(),
            policy.witness_roster_binding().test_unwrap()
        );
        assert_ne!(
            other.configuration_binding().test_unwrap(),
            policy.configuration_binding().test_unwrap()
        );
        assert!(matches!(
            KeyLogState::replay(&events, &history, &other),
            Err(KeyringError::InvalidWitnessActivation)
        ));
    }
}

#[test]
fn empty_and_genesis_histories_are_bound_to_the_verifying_policy() {
    let fixture = Fixture::new();
    let policy = fixture.policy();
    let other = fixture.policy_without_auditors();
    let genesis = fixture.genesis();
    let empty = fixture.history(&[], None);
    let initial = fixture.history(&[&genesis], None);
    assert_eq!(empty.activation_count(), 0);
    assert_eq!(initial.activation_count(), 0);
    assert!(matches!(
        KeyLogState::replay([], &empty, &policy),
        Err(KeyringError::StateInvariant("active key is absent"))
    ));
    assert!(matches!(
        KeyLogState::replay([], &empty, &other),
        Err(KeyringError::InvalidWitnessActivation)
    ));
    assert!(matches!(
        KeyLogState::replay([&genesis], &initial, &other),
        Err(KeyringError::InvalidWitnessActivation)
    ));
    let state = KeyLogState::replay([&genesis], &initial, &policy).test_unwrap();
    assert_eq!(
        state.active_signing_key().test_unwrap().key_id,
        genesis.body.key_id
    );
}

#[test]
fn witnessed_rotation_uses_signed_commit_time_and_strict_majority() {
    let fixture = Fixture::new();
    let policy = fixture.policy();
    let genesis = fixture.genesis();
    let mut rotation = fixture.rotation(&genesis);
    rotation.body.effective_at = 8_000;
    rotation.authorizations = KeyLogAuthorizations::rotation(
        OldKeyAuthorization::sign(&rotation.body, &*fixture.old).test_unwrap(),
        NewKeyProofOfPossession::sign(&rotation.body, &*fixture.new).test_unwrap(),
    );
    let events = vec![genesis.clone(), rotation.clone()];
    let (checkpoints, commit) = fixture.activation_materials(&[&genesis, &rotation], 1);
    let history = WitnessedActivationSet::verify_complete(
        &events,
        &checkpoints,
        std::slice::from_ref(&commit),
        &policy,
    )
    .test_unwrap();
    let state = KeyLogState::replay([&genesis, &rotation], &history, &policy).test_unwrap();
    let active = state.active_signing_key().test_unwrap();
    assert_eq!(active.key_id, rotation.body.key_id);
    assert_eq!(active.activated_at, 3_010);
    assert_eq!(
        active.activated_position,
        Some(LogPosition::from_tree_size(2))
    );
    assert_eq!(state.signing_epoch(), 1);

    let mut insufficient_body = commit.body.clone();
    insufficient_body.witness_ids.truncate(1);
    let insufficient = SignedKeyActivationCommit::sign(
        insufficient_body,
        commit.witness_signatures[..1].to_vec(),
        &fixture.operator,
    )
    .test_unwrap();
    insufficient
        .verify_operator(&role_key(&fixture.operator))
        .test_unwrap();
    assert!(WitnessedActivationSet::verify_complete(
        &events,
        &checkpoints,
        std::slice::from_ref(&insufficient),
        &policy,
    )
    .is_err());

    let bad_time = SignedKeyActivationCommit::sign(
        KeyActivationCommitBody {
            committed_at: 2_999,
            ..commit.body
        },
        commit.witness_signatures,
        &fixture.operator,
    )
    .test_unwrap();
    assert!(
        WitnessedActivationSet::verify_complete(&events, &checkpoints, &[bad_time], &policy)
            .is_err()
    );
}

#[test]
fn kg2_untimed_projection_cannot_grant_unbounded_verification_only_authority() {
    let fixture = Fixture::new();
    let policy = fixture.policy();
    let genesis = fixture.genesis();
    let rotation = fixture.rotation(&genesis);
    let events = vec![genesis.clone(), rotation.clone()];
    let (checkpoints, commit) = fixture.activation_materials(&[&genesis, &rotation], 1);
    let history = WitnessedActivationSet::verify_complete(
        &events,
        &checkpoints,
        std::slice::from_ref(&commit),
        &policy,
    )
    .test_unwrap();
    let state = KeyLogState::replay([&genesis, &rotation], &history, &policy).test_unwrap();
    let keys = state.witnessed_verification_keys();
    assert_eq!(
        keys.len(),
        1,
        "verification-only keys require an explicit current time"
    );
    assert_eq!(keys[0].key_id, rotation.body.key_id);
    assert_eq!(state.witnessed_verification_keys_at(8_999).len(), 2);
    assert_eq!(state.witnessed_verification_keys_at(9_000).len(), 1);
    assert_eq!(state.witnessed_verification_keys_at(9_001).len(), 1);
    assert!(state.witnessed_verification_keys_at(0).is_empty());
}

#[test]
fn trusted_artifact_time_evidence_blocks_post_deactivation_and_preactivation_use() {
    let fixture = Fixture::new();
    let policy = fixture.policy();
    let genesis = fixture.genesis();
    let rotation = fixture.rotation(&genesis);
    // The new key revokes the old one at sequence 2, so the old key stops at
    // tree size 3.
    let revoke = fixture.deactivation(
        &rotation,
        &genesis.body.public_key,
        KeyLogOperation::Revoke,
        &fixture.new,
        4_000,
    );
    let events = [&genesis, &rotation, &revoke];
    let history = fixture.history(&events, Some(1));
    let (checkpoints, _) = fixture.activation_materials(&events, 1);
    let state = KeyLogState::replay(events, &history, &policy).test_unwrap();
    let artifact_hash = sha256(b"artifact");
    let old_key = genesis.body.key_id;
    let new_key = rotation.body.key_id;

    // Before the revocation and before the rotation's commit time.
    let valid_old = evidence_at(&policy, artifact_hash, 2_500, &checkpoints[1]);
    let verified = state
        .verification_key_for_artifact(&old_key, &artifact_hash, &valid_old)
        .test_unwrap();
    assert_eq!(verified.key().record().key_id, old_key);
    assert_eq!(
        verified.key().anchor_position(),
        LogPosition::from_tree_size(2)
    );
    assert!(!verified.is_key_status_archive_verified());

    // Evidence under another log's time policy.
    let foreign_policy = KeyLogPolicy::new(KeyLogPolicyConfig {
        log_id: LogId::new("log.foreign.enterprise.test").test_unwrap(),
        authority_id: AuthorityId::new("authority.foreign.enterprise.test").test_unwrap(),
        witness_roster_id: WitnessRosterId::new("roster.foreign.enterprise.v1").test_unwrap(),
        recovery_policy_id: RecoveryPolicyId::new("recovery.foreign.enterprise.v1").test_unwrap(),
        ..fixture.policy_config()
    })
    .test_unwrap()
    .with_artifact_time_roots(time_roots())
    .test_unwrap();
    let foreign_evidence = evidence_at(&foreign_policy, artifact_hash, 2_500, &checkpoints[1]);
    assert!(matches!(
        state.verification_key_for_artifact(&old_key, &artifact_hash, &foreign_evidence),
        Err(KeyringError::InvalidArtifactTimeEvidence)
    ));

    // At the revoking tree size.
    let at_revocation = evidence_at(&policy, artifact_hash, 2_500, &checkpoints[2]);
    assert!(matches!(
        state.verification_key_for_artifact(&old_key, &artifact_hash, &at_revocation),
        Err(KeyringError::InvalidArtifactTimeEvidence)
    ));

    // After the rotation's commit time, at a position before the revocation.
    let after_rotation = evidence_at(&policy, artifact_hash, 3_011, &checkpoints[1]);
    assert!(matches!(
        state.verification_key_for_artifact(&old_key, &artifact_hash, &after_rotation),
        Err(KeyringError::InvalidArtifactTimeEvidence)
    ));

    // Evidence for another artifact.
    assert!(matches!(
        state.verification_key_for_artifact(&old_key, &sha256(b"other"), &valid_old),
        Err(KeyringError::InvalidArtifactTimeEvidence)
    ));

    // The new key before its position, and before its activation time.
    let before_new_position = evidence_at(&policy, artifact_hash, 3_500, &checkpoints[0]);
    assert!(matches!(
        state.verification_key_for_artifact(&new_key, &artifact_hash, &before_new_position),
        Err(KeyringError::InvalidArtifactTimeEvidence)
    ));
    let before_new_time = evidence_at(&policy, artifact_hash, 3_009, &checkpoints[1]);
    assert!(matches!(
        state.verification_key_for_artifact(&new_key, &artifact_hash, &before_new_time),
        Err(KeyringError::InvalidArtifactTimeEvidence)
    ));
    let new_in_window = evidence_at(&policy, artifact_hash, 3_500, &checkpoints[1]);
    assert!(state
        .verification_key_for_artifact(&new_key, &artifact_hash, &new_in_window)
        .is_ok());

    // A position beyond the replayed log is refused for every key.
    let beyond = anchored_evidence(&policy, artifact_hash, 3_500, 3, sha256(b"future head"));
    assert!(matches!(
        state.verification_key_for_artifact(&new_key, &artifact_hash, &beyond),
        Err(KeyringError::InvalidArtifactTimeEvidence)
    ));
}

#[test]
fn historical_and_live_verification_share_a_half_open_window() {
    let fixture = Fixture::new();
    let policy = fixture.policy();
    let genesis = fixture.genesis();
    let mut rotation = fixture.rotation(&genesis);
    rotation.body.verify_until = Some(2_500);
    rotation.authorizations = KeyLogAuthorizations::rotation(
        OldKeyAuthorization::sign(&rotation.body, &*fixture.old).test_unwrap(),
        NewKeyProofOfPossession::sign(&rotation.body, &*fixture.new).test_unwrap(),
    );
    let events = [&genesis, &rotation];
    let history = fixture.history(&events, Some(1));
    let (checkpoints, _) = fixture.activation_materials(&events, 1);
    let state = KeyLogState::replay(events, &history, &policy).test_unwrap();
    let old = state.key(&genesis.body.key_id).test_unwrap();
    assert_eq!(old.verify_until, Some(2_500));
    assert!(old
        .deactivated_at
        .is_some_and(|deactivated| deactivated > 2_500));
    // A rotation bounds the old key by time, not by position.
    assert_eq!(old.deactivated_position, None);
    let artifact_hash = sha256(b"artifact");
    // Every instant is judged at the same position, the tree that includes
    // the rotation, so only the time window decides.
    let historical = |anchored_at| {
        state
            .verification_key_for_artifact(
                &genesis.body.key_id,
                &artifact_hash,
                &evidence_at(&policy, artifact_hash, anchored_at, &checkpoints[1]),
            )
            .is_ok()
    };
    let live = |now| {
        state
            .witnessed_verification_keys_at(now)
            .iter()
            .any(|record| record.key_id == genesis.body.key_id)
    };

    for (instant, valid) in [
        (old.activated_at - 1, false),
        (old.activated_at, true),
        (2_499, true),
        (2_500, false),
    ] {
        assert_eq!(historical(instant), valid, "artifact anchored at {instant}");
        assert_eq!(live(instant), valid, "live verification at {instant}");
    }
}

#[test]
fn revocation_at_the_anchor_boundary_is_judged_by_tree_size() {
    let fixture = Fixture::new();
    let policy = fixture.policy();
    let genesis = fixture.genesis();
    let rotation = fixture.rotation(&genesis);
    let revoke = fixture.deactivation(
        &rotation,
        &genesis.body.public_key,
        KeyLogOperation::Revoke,
        &fixture.new,
        4_000,
    );
    let events = [&genesis, &rotation, &revoke];
    let history = fixture.history(&events, Some(1));
    let (checkpoints, _) = fixture.activation_materials(&events, 1);
    let state = KeyLogState::replay(events, &history, &policy).test_unwrap();
    let old = state.key(&genesis.body.key_id).test_unwrap();
    // The revoke has sequence 2: the first tree that includes it has size 3.
    assert_eq!(old.status, KeyStatus::Revoked);
    assert_eq!(
        old.deactivated_position,
        Some(LogPosition::from_tree_size(3))
    );
    let artifact_hash = sha256(b"boundary artifact");

    let one_before = evidence_at(&policy, artifact_hash, 2_500, &checkpoints[1]);
    assert_eq!(one_before.position(), LogPosition::from_tree_size(2));
    assert!(state
        .verification_key_for_artifact(&genesis.body.key_id, &artifact_hash, &one_before)
        .is_ok());

    let at_revocation = evidence_at(&policy, artifact_hash, 2_500, &checkpoints[2]);
    assert_eq!(at_revocation.position(), LogPosition::from_tree_size(3));
    assert!(matches!(
        state.verification_key_for_artifact(&genesis.body.key_id, &artifact_hash, &at_revocation),
        Err(KeyringError::InvalidArtifactTimeEvidence)
    ));
}

#[test]
fn abort_retire_and_revoke_are_immutable_events() {
    let fixture = Fixture::new();
    let policy = fixture.policy();
    let genesis = fixture.genesis();
    let rotation = fixture.rotation(&genesis);
    let abort_body = fixture.abort_body(&rotation, false);
    let abort = SignedKeyLogEvent {
        authorizations: KeyLogAuthorizations::rotation(
            OldKeyAuthorization::sign(&abort_body, &*fixture.old).test_unwrap(),
            NewKeyProofOfPossession::sign(&abort_body, &*fixture.new).test_unwrap(),
        ),
        body: abort_body,
    };
    let abort_history = fixture.history(&[&genesis, &rotation, &abort], None);
    let state =
        KeyLogState::replay([&genesis, &rotation, &abort], &abort_history, &policy).test_unwrap();
    assert!(state.pending_rotation_key().is_none());
    let aborted = state.key(&rotation.body.key_id).test_unwrap();
    assert_eq!(aborted.status, KeyStatus::Retired);
    assert_eq!(
        aborted.deactivated_position,
        Some(LogPosition::from_tree_size(3))
    );

    let revoke = fixture.deactivation(
        &rotation,
        &genesis.body.public_key,
        KeyLogOperation::Revoke,
        &fixture.new,
        4_000,
    );
    let revoke_history = fixture.history(&[&genesis, &rotation, &revoke], Some(1));
    let revoked =
        KeyLogState::replay([&genesis, &rotation, &revoke], &revoke_history, &policy).test_unwrap();
    assert_eq!(
        revoked.key(&genesis.body.key_id).test_unwrap().status,
        KeyStatus::Revoked
    );

    // The old-key slot no longer authorizes a revocation.
    let mut wrong_slot = revoke.clone();
    wrong_slot.authorizations = KeyLogAuthorizations {
        old_key: Some(OldKeyAuthorization::sign(&wrong_slot.body, &*fixture.new).test_unwrap()),
        ..KeyLogAuthorizations::default()
    };
    let wrong_slot_history = fixture.history(&[&genesis, &rotation, &wrong_slot], Some(1));
    assert!(matches!(
        KeyLogState::replay(
            [&genesis, &rotation, &wrong_slot],
            &wrong_slot_history,
            &policy
        ),
        Err(KeyringError::InvalidAuthorizationSet)
    ));
}

#[test]
fn abort_rotation_signed_by_the_active_key_alone_is_refused() {
    let fixture = Fixture::new();
    let policy = fixture.policy();
    let genesis = fixture.genesis();
    let rotation = fixture.rotation(&genesis);
    let body = fixture.abort_body(&rotation, false);
    let abort = SignedKeyLogEvent {
        authorizations: KeyLogAuthorizations {
            old_key: Some(OldKeyAuthorization::sign(&body, &*fixture.old).test_unwrap()),
            ..KeyLogAuthorizations::default()
        },
        body,
    };
    let history = fixture.history(&[&genesis, &rotation, &abort], None);
    assert!(matches!(
        KeyLogState::replay([&genesis, &rotation, &abort], &history, &policy),
        Err(KeyringError::InvalidAuthorizationSet)
    ));
}

#[test]
fn abort_rotation_signed_by_the_pending_key_alone_is_refused() {
    let fixture = Fixture::new();
    let policy = fixture.policy();
    let genesis = fixture.genesis();
    let rotation = fixture.rotation(&genesis);
    let body = fixture.abort_body(&rotation, false);
    let abort = SignedKeyLogEvent {
        authorizations: KeyLogAuthorizations {
            new_key: Some(NewKeyProofOfPossession::sign(&body, &*fixture.new).test_unwrap()),
            ..KeyLogAuthorizations::default()
        },
        body,
    };
    let history = fixture.history(&[&genesis, &rotation, &abort], None);
    assert!(matches!(
        KeyLogState::replay([&genesis, &rotation, &abort], &history, &policy),
        Err(KeyringError::InvalidAuthorizationSet)
    ));
}

#[test]
fn abort_rotation_with_both_keys_or_the_recovery_quorum_is_accepted() {
    let fixture = Fixture::new();
    let policy = fixture.policy();
    let genesis = fixture.genesis();
    let rotation = fixture.rotation(&genesis);

    let dual_body = fixture.abort_body(&rotation, false);
    let dual = SignedKeyLogEvent {
        authorizations: KeyLogAuthorizations::rotation(
            OldKeyAuthorization::sign(&dual_body, &*fixture.old).test_unwrap(),
            NewKeyProofOfPossession::sign(&dual_body, &*fixture.new).test_unwrap(),
        ),
        body: dual_body,
    };
    let dual_history = fixture.history(&[&genesis, &rotation, &dual], None);
    let state =
        KeyLogState::replay([&genesis, &rotation, &dual], &dual_history, &policy).test_unwrap();
    assert!(state.pending_rotation_key().is_none());

    let quorum_body = fixture.abort_body(&rotation, true);
    let sign = |signer: &RoleSigner, id: &str| {
        RecoveryAuthorization::sign(
            &quorum_body,
            RecoveryAuthorizerId::new(id).test_unwrap(),
            signer,
        )
        .test_unwrap()
    };
    let quorum = SignedKeyLogEvent {
        authorizations: KeyLogAuthorizations::recovery(vec![
            sign(&fixture.recovery_a, "recovery.a"),
            sign(&fixture.recovery_b, "recovery.b"),
        ]),
        body: quorum_body.clone(),
    };
    let quorum_history = fixture.history(&[&genesis, &rotation, &quorum], None);
    let state =
        KeyLogState::replay([&genesis, &rotation, &quorum], &quorum_history, &policy).test_unwrap();
    assert!(state.pending_rotation_key().is_none());
    assert_eq!(
        state.key(&rotation.body.key_id).test_unwrap().status,
        KeyStatus::Retired
    );

    // Threshold minus one.
    let short_authorizations =
        KeyLogAuthorizations::recovery(vec![sign(&fixture.recovery_a, "recovery.a")]);
    let short = SignedKeyLogEvent {
        authorizations: short_authorizations,
        body: quorum_body,
    };
    let short_history = fixture.history(&[&genesis, &rotation, &short], None);
    assert!(matches!(
        KeyLogState::replay([&genesis, &rotation, &short], &short_history, &policy),
        Err(KeyringError::InvalidSignature)
    ));
}

#[test]
fn review_recovery_requires_new_key_proof_and_distinct_threshold_authorizers() {
    let fixture = Fixture::new();
    let policy = fixture.policy();
    let genesis = fixture.genesis();
    let recovered = keypair(4);
    let mut body = fixture.body_after(
        &genesis,
        "event.recover.1",
        &recovered.public_key(),
        KeyLogOperation::Recover {
            previous_key_id: genesis.body.key_id,
            witness_roster_id: WitnessRosterId::new("roster.enterprise.v1").test_unwrap(),
            witness_roster_binding: policy.witness_roster_binding().test_unwrap(),
            recovery_policy_id: RecoveryPolicyId::new("recovery.enterprise.v1").test_unwrap(),
            recovery_policy_binding: policy.recovery_policy_binding().test_unwrap(),
        },
        2_000,
    );
    body.reason = Some(EventReason::new("threshold recovery").test_unwrap());
    let mut recovery = SignedKeyLogEvent {
        authorizations: KeyLogAuthorizations::recovery(vec![
            RecoveryAuthorization::sign(
                &body,
                RecoveryAuthorizerId::new("recovery.a").test_unwrap(),
                &fixture.recovery_a,
            )
            .test_unwrap(),
            RecoveryAuthorization::sign(
                &body,
                RecoveryAuthorizerId::new("recovery.b").test_unwrap(),
                &fixture.recovery_b,
            )
            .test_unwrap(),
        ]),
        body,
    };
    // Decoding cannot grant fresh key authority without possession.
    let decoded = SignedKeyLogEvent::from_canonical_envelope_bytes(
        &recovery.canonical_envelope_bytes().test_unwrap(),
    )
    .test_unwrap();
    assert_eq!(decoded, recovery);
    let directory = support::private_tempdir().test_unwrap();
    let store = chio_keyring::SqliteKeyLogStore::open_with_clock(
        support::trusted_temp_path(&directory, "recovery-possession.sqlite"),
        policy.clone(),
        chio_keyring::SigningTopology::LocalSingleWriter,
        Arc::new(FixedClock(5_000)),
    )
    .test_unwrap();
    store
        .append_event(&genesis, &fixture.operator)
        .test_unwrap();
    let fresh_rejected = store.append_event(&decoded, &fixture.operator).is_err();
    let unproven_history = fixture.history(&[&genesis, &recovery], None);
    assert!(
        fresh_rejected,
        "fresh append accepted recovery without possession"
    );
    assert!(
        matches!(
            KeyLogState::replay([&genesis, &recovery], &unproven_history, &policy),
            Err(KeyringError::InvalidAuthorizationSet)
        ),
        "recovery quorum activated a key without proof of possession"
    );
    recovery.authorizations.new_key =
        Some(NewKeyProofOfPossession::sign(&recovery.body, &*recovered).test_unwrap());
    store
        .append_event(&recovery, &fixture.operator)
        .test_unwrap();

    // An unsealed recover is retained without effect: the replaced key
    // stays current and the recovered key is not introduced as active.
    let history = fixture.history(&[&genesis, &recovery], None);
    let state = KeyLogState::replay([&genesis, &recovery], &history, &policy).test_unwrap();
    assert_eq!(
        state.active_signing_key().test_unwrap().key_id,
        genesis.body.key_id
    );
    assert_eq!(
        state.key(&genesis.body.key_id).test_unwrap().status,
        KeyStatus::Active
    );
    assert_eq!(
        state.unsealed_recover(),
        Some(LogPosition::from_tree_size(2))
    );
    assert!(matches!(
        state.key(&recovery.body.key_id),
        Err(KeyringError::UnknownKey)
    ));

    // An activation commit cannot give an unsealed recover effect.
    let (checkpoints, commit) = fixture.activation_materials(&[&genesis, &recovery], 1);
    let witnessed = WitnessedActivationSet::verify_complete(
        &[genesis.clone(), recovery.clone()],
        &checkpoints,
        &[commit],
        &policy,
    )
    .test_unwrap();
    assert!(matches!(
        KeyLogState::replay([&genesis, &recovery], &witnessed, &policy),
        Err(KeyringError::InvalidWitnessActivation)
    ));

    let mut wrong_proof = recovery.clone();
    wrong_proof.authorizations.new_key =
        Some(NewKeyProofOfPossession::sign(&wrong_proof.body, &*fixture.new).test_unwrap());
    let wrong_proof_history = fixture.history(&[&genesis, &wrong_proof], None);
    assert!(matches!(
        KeyLogState::replay([&genesis, &wrong_proof], &wrong_proof_history, &policy),
        Err(KeyringError::InvalidSignature)
    ));

    let mut oversized = recovery;
    oversized.authorizations.recovery =
        vec![oversized.authorizations.recovery[0].clone(); MAX_RECOVERY_AUTHORIZATIONS + 1];
    let oversized_history = fixture.history(&[&genesis, &oversized], None);
    assert!(matches!(
        KeyLogState::replay([&genesis, &oversized], &oversized_history, &policy),
        Err(KeyringError::InvalidAuthorizationSet)
    ));
}

#[test]
fn complete_history_and_replay_reject_malformed_sequences_and_role_key_overlap() {
    let fixture = Fixture::new();
    let policy = fixture.policy();
    let genesis = fixture.genesis();
    let rotation = fixture.rotation(&genesis);

    // Authenticate the checkpoint under the very same policy used for
    // replay. Only the lifecycle key's overlap with the operator must fail.
    let overlap = Fixture {
        old: keypair(10),
        ..Fixture::new()
    };
    let overlapping_policy = overlap.policy();
    let overlapping_genesis = overlap.genesis();
    assert_eq!(
        overlapping_genesis.body.key_id,
        overlapping_policy.operator_public_key().id()
    );
    let verified = overlap.history(&[&overlapping_genesis], None);
    assert!(matches!(
        KeyLogState::replay([&overlapping_genesis], &verified, &overlapping_policy),
        Err(KeyringError::StateInvariant(
            "lifecycle key overlaps an independent trust role"
        ))
    ));
    let history = fixture.history(&[&genesis], None);

    let duplicate_role_policy = KeyLogPolicy::new(KeyLogPolicyConfig {
        witness_keys: BTreeMap::from([(
            WitnessId::new("witness.operator").test_unwrap(),
            role_key(&fixture.operator),
        )]),
        recovery_keys: BTreeMap::new(),
        recovery_threshold: 0,
        ..fixture.policy_config()
    });
    assert!(matches!(
        duplicate_role_policy,
        Err(KeyringError::DuplicateIdentifier)
    ));

    let witness_key = role_key(&fixture.witness_a);
    let mut lifecycle_overlap = fixture.rotation(&genesis);
    lifecycle_overlap.body.key_id = witness_key.id();
    lifecycle_overlap.body.public_key = witness_key;
    lifecycle_overlap.authorizations = KeyLogAuthorizations::rotation(
        OldKeyAuthorization::sign(&lifecycle_overlap.body, &*fixture.old).test_unwrap(),
        NewKeyProofOfPossession::sign(&lifecycle_overlap.body, &fixture.witness_a).test_unwrap(),
    );
    let overlap_history = fixture.history(&[&genesis, &lifecycle_overlap], None);
    assert!(
        KeyLogState::replay([&genesis, &lifecycle_overlap], &overlap_history, &policy).is_err()
    );

    for malformed in [
        {
            let mut event = rotation.clone();
            event.body.event_id = genesis.body.event_id.clone();
            event.authorizations = KeyLogAuthorizations::rotation(
                OldKeyAuthorization::sign(&event.body, &*fixture.old).test_unwrap(),
                NewKeyProofOfPossession::sign(&event.body, &*fixture.new).test_unwrap(),
            );
            event
        },
        {
            let mut event = rotation.clone();
            event.body.sequence = 2;
            event
        },
        {
            let mut event = rotation;
            event.body.issued_at = 999;
            event.body.effective_at = 999;
            event.authorizations = KeyLogAuthorizations::rotation(
                OldKeyAuthorization::sign(&event.body, &*fixture.old).test_unwrap(),
                NewKeyProofOfPossession::sign(&event.body, &*fixture.new).test_unwrap(),
            );
            event
        },
    ] {
        let events = vec![genesis.clone(), malformed.clone()];
        let checkpoints = fixture.checkpoints(&[&genesis, &malformed], None);
        if let Ok(history) =
            WitnessedActivationSet::verify_complete(&events, &checkpoints, &[], &policy)
        {
            assert!(KeyLogState::replay([&genesis, &malformed], &history, &policy).is_err());
        }
    }

    let first = KeyLogState::replay([&genesis], &history, &policy).test_unwrap();
    let second = KeyLogState::replay([&genesis], &history, &policy).test_unwrap();
    assert_eq!(first, second);
    assert!(matches!(
        first.key(&keypair(99).public_key().id()),
        Err(KeyringError::UnknownKey)
    ));
}

#[test]
fn largest_event_and_activation_commit_fit_the_record_limit() {
    let fixture = Fixture::new();
    let policy = fixture.policy();
    let genesis = fixture.genesis();
    let recovered = keypair(4);
    // The recovery signatures need not verify: only their encoded size is
    // under test. One role signer stands in for every member.
    let member = role_signer(AuthorityRole::KeyLogRecovery, 30);
    let body = fixture.body_after(
        &genesis,
        "event.recover.largest",
        &recovered.public_key(),
        KeyLogOperation::Recover {
            previous_key_id: genesis.body.key_id,
            witness_roster_id: WitnessRosterId::new("roster.enterprise.v1").test_unwrap(),
            witness_roster_binding: policy.witness_roster_binding().test_unwrap(),
            recovery_policy_id: RecoveryPolicyId::new("recovery.enterprise.v1").test_unwrap(),
            recovery_policy_binding: policy.recovery_policy_binding().test_unwrap(),
        },
        2_000,
    );
    let authorizations = (0..MAX_RECOVERY_AUTHORIZATIONS)
        .map(|index| {
            RecoveryAuthorization::sign(
                &body,
                RecoveryAuthorizerId::new(format!("recovery.{index:02}")).test_unwrap(),
                &member,
            )
            .test_unwrap()
        })
        .collect::<Vec<_>>();
    let largest_event = SignedKeyLogEvent {
        authorizations: KeyLogAuthorizations::recovery_with_new_key(
            authorizations,
            NewKeyProofOfPossession::sign(&body, &*recovered).test_unwrap(),
        ),
        body,
    };
    let event_bytes = largest_event.canonical_envelope_bytes().test_unwrap();
    assert!(
        event_bytes.len() <= MAX_CANONICAL_RECORD_BYTES,
        "largest event is {} bytes",
        event_bytes.len()
    );
    assert_eq!(
        SignedKeyLogEvent::from_canonical_envelope_bytes(&event_bytes).test_unwrap(),
        largest_event
    );

    let checkpoints = fixture.checkpoints(&[&genesis], None);
    let checkpoint = &checkpoints[0];
    let witness = role_signer(AuthorityRole::KeyLogWitness, 20);
    let witness_signatures = (0..MAX_WITNESS_SIGNATURES)
        .map(|index| {
            WitnessSignature::sign(
                checkpoint,
                WitnessId::new(format!("witness.{index:02}")).test_unwrap(),
                &witness,
            )
            .test_unwrap()
        })
        .collect::<Vec<_>>();
    let largest_commit = SignedKeyActivationCommit::sign(
        KeyActivationCommitBody {
            schema: KEY_ACTIVATION_COMMIT_SCHEMA.to_string(),
            log_id: genesis.body.log_id.clone(),
            event_id: genesis.body.event_id.clone(),
            checkpoint_hash: checkpoint.checkpoint_hash().test_unwrap(),
            checkpoint_sequence: checkpoint.body.checkpoint_sequence,
            tree_size: checkpoint.body.tree_size,
            root_hash: checkpoint.body.root_hash,
            event_leaf_hash: genesis.merkle_leaf_hash().test_unwrap(),
            witness_ids: witness_signatures
                .iter()
                .map(|slot| slot.witness_id.clone())
                .collect(),
            committed_at: checkpoint.body.issued_at + 10,
            signing_epoch: 1,
        },
        witness_signatures,
        &fixture.operator,
    )
    .test_unwrap();
    let commit_bytes = largest_commit.canonical_bytes().test_unwrap();
    assert!(
        commit_bytes.len() <= MAX_CANONICAL_RECORD_BYTES,
        "largest activation commit is {} bytes",
        commit_bytes.len()
    );
    assert_eq!(
        SignedKeyActivationCommit::from_canonical_bytes(&commit_bytes).test_unwrap(),
        largest_commit
    );
}
