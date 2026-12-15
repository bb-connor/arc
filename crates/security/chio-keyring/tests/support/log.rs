//! A key-log fixture shared by the revocation, suspend, seal, role and
//! verification-result tests: one policy, in-memory event builders, and a
//! durable store for the router and sealer hooks. A test file includes it
//! after `mod support;` with `#[path = "support/log.rs"] mod log_fixture;`.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, OnceLock};

use chio_core_types::{AuthorityRole, Hash, Keypair, MerkleTree, PublicKey, RoleSigner, Signer};
use chio_keyring::{
    ActiveKeyAuthorization, AnchorId, ArtifactTimeAnchorBody, ArtifactTimeAnchorKind,
    ArtifactTimeEvidence, AuthorityId, BootstrapAuthorization, EventId, EventReason,
    KeyActivationCommitBody, KeyLogAuthorizations, KeyLogCheckpointBody, KeyLogEventBody,
    KeyLogOperation, KeyLogPolicy, KeyLogPolicyConfig, KeyLogState, LogId, NewKeyProofOfPossession,
    OldKeyAuthorization, RecoveryAuthorization, RecoveryAuthorizerId, RecoveryPolicyId,
    SignedArtifactTimeAnchor, SignedKeyActivationCommit, SignedKeyLogCheckpoint, SignedKeyLogEvent,
    SigningTopology, SqliteKeyLogStore, WitnessId, WitnessRosterId, WitnessSignature,
    WitnessedActivationSet, ARTIFACT_TIME_ANCHOR_SCHEMA, KEY_ACTIVATION_COMMIT_SCHEMA,
    KEY_LOG_CHECKPOINT_SCHEMA, KEY_LOG_EVENT_SCHEMA,
};
use chio_test_support::prelude::*;

use chio_core_types::crypto::SignedSealDelegation;
use chio_keyring::test_support::{
    delegate_seal_key, enrolled_genesis_policy, seal_key_log_head, TestSealKey, UNDERIVED_LOG_ID,
};
use chio_keyring::{genesis_derived_log_id, LogPosition, SealEvidence};

use crate::support::{cold_root, cold_root_key, keypair, role_signer, LOG_ROLE};

pub const TIME_ANCHOR_SEED: u8 = 70;
pub const ANCHOR_ID: &str = "timestamp.service.v1";
/// The fixture log's id: derived from its Genesis for [`LOG_ROLE`].
pub fn log_id() -> LogId {
    LogFixture::new().policy().log_id().clone()
}
pub const AUTHORITY_ID: &str = "authority.revocation.test";
pub const ROSTER_ID: &str = "roster.revocation.v1";
pub const RECOVERY_POLICY_ID: &str = "recovery.revocation.v1";
pub const RECOVERY_IDS: [&str; 3] = ["recovery.a", "recovery.b", "recovery.c"];
pub const WITNESS_IDS: [&str; 3] = ["witness.a", "witness.b", "witness.c"];

pub struct FixedClock(pub u64);

impl chio_security_types::clock::Clock for FixedClock {
    fn read(
        &self,
    ) -> core::result::Result<
        chio_security_types::clock::ClockReading,
        chio_security_types::clock::ClockError,
    > {
        chio_security_types::clock::Clock::read(
            &chio_security_types::clock::FixedClock::from_millis(self.0),
        )
    }
}

/// The public key of a role-bound signer.
pub fn role_key(signer: &RoleSigner) -> PublicKey {
    Signer::public_key(signer).test_unwrap()
}

/// Keys of one test key log: `old` is the genesis key, `new` the rotation
/// or recovery key. The recovery threshold is two of three.
pub struct LogFixture {
    pub bootstrap: Arc<Keypair>,
    pub operator: RoleSigner,
    pub old: Arc<Keypair>,
    pub new: Arc<Keypair>,
    pub witnesses: [RoleSigner; 3],
    pub recovery: [RoleSigner; 3],
    pub time_anchor: RoleSigner,
}

impl LogFixture {
    pub fn new() -> Self {
        Self {
            bootstrap: keypair(1),
            operator: role_signer(AuthorityRole::KeyLogOperator, 10),
            old: keypair(2),
            new: keypair(3),
            witnesses: [20, 21, 22].map(|seed| role_signer(AuthorityRole::KeyLogWitness, seed)),
            recovery: [30, 31, 32].map(|seed| role_signer(AuthorityRole::KeyLogRecovery, seed)),
            time_anchor: role_signer(AuthorityRole::KeyLogTimeAnchor, TIME_ANCHOR_SEED),
        }
    }

    pub fn policy_config(&self, role: AuthorityRole) -> KeyLogPolicyConfig {
        KeyLogPolicyConfig {
            role,
            cold_root: cold_root(),
            log_id: genesis_derived_log_id(&self.genesis_body_for_role(role)).test_unwrap(),
            authority_id: AuthorityId::new(AUTHORITY_ID).test_unwrap(),
            bootstrap_key: self.bootstrap.public_key(),
            operator_key: role_key(&self.operator),
            witness_roster_id: WitnessRosterId::new(ROSTER_ID).test_unwrap(),
            witness_keys: WITNESS_IDS
                .iter()
                .zip(&self.witnesses)
                .map(|(id, signer)| (WitnessId::new(*id).test_unwrap(), role_key(signer)))
                .collect(),
            recovery_policy_id: RecoveryPolicyId::new(RECOVERY_POLICY_ID).test_unwrap(),
            recovery_keys: RECOVERY_IDS
                .iter()
                .zip(&self.recovery)
                .map(|(id, signer)| {
                    (
                        RecoveryAuthorizerId::new(*id).test_unwrap(),
                        role_key(signer),
                    )
                })
                .collect(),
            recovery_threshold: 2,
            max_checkpoint_future_skew: 100,
        }
    }

    pub fn policy_for_role(&self, role: AuthorityRole) -> KeyLogPolicy {
        let mut genesis = self.genesis_body_for_role(role);
        enrolled_genesis_policy(self.policy_config(role), &mut genesis)
            .test_unwrap()
            .with_artifact_time_roots(BTreeMap::from([(
                AnchorId::new(ANCHOR_ID).test_unwrap(),
                role_key(&self.time_anchor),
            )]))
            .test_unwrap()
    }

    pub fn policy(&self) -> KeyLogPolicy {
        self.policy_for_role(LOG_ROLE)
    }

    /// An unsigned body for the event after `previous`, naming `key`.
    pub fn body_after(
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

    /// The genesis of the fixture log for [`LOG_ROLE`].
    pub fn genesis(&self) -> SignedKeyLogEvent {
        self.genesis_for_role(LOG_ROLE)
    }

    /// The genesis of the fixture log for `role`: the same keys and name,
    /// under the log id of `role`'s policy.
    pub fn genesis_for_role(&self, role: AuthorityRole) -> SignedKeyLogEvent {
        let mut body = self.genesis_body_for_role(role);
        body.log_id = genesis_derived_log_id(&body).test_unwrap();
        SignedKeyLogEvent {
            authorizations: KeyLogAuthorizations::bootstrap(
                BootstrapAuthorization::sign(&body, &*self.bootstrap).test_unwrap(),
            ),
            body,
        }
    }

    /// The unsigned Genesis of the fixture log for `role`, before its log id
    /// is derived.
    pub fn genesis_body_for_role(&self, role: AuthorityRole) -> KeyLogEventBody {
        KeyLogEventBody {
            schema: KEY_LOG_EVENT_SCHEMA.to_string(),
            log_id: LogId::new(UNDERIVED_LOG_ID).test_unwrap(),
            sequence: 0,
            event_id: EventId::new("event.genesis").test_unwrap(),
            previous_event_hash: None,
            authority_id: AuthorityId::new(AUTHORITY_ID).test_unwrap(),
            key_id: self.old.public_key().id(),
            public_key: self.old.public_key(),
            operation: KeyLogOperation::Genesis { role },
            effective_at: 1_000,
            verify_until: None,
            reason: Some(EventReason::new("initial authority key").test_unwrap()),
            issued_at: 1_000,
        }
    }

    /// `Rotate` from `old` to `new`, with `verify_until` 9,000.
    pub fn rotation(&self, previous: &SignedKeyLogEvent, at: u64) -> SignedKeyLogEvent {
        let mut body = self.body_after(
            previous,
            "event.rotation",
            &self.new.public_key(),
            KeyLogOperation::Rotate {
                previous_key_id: self.old.public_key().id(),
                witness_roster_id: WitnessRosterId::new(ROSTER_ID).test_unwrap(),
                witness_roster_binding: self.policy().witness_roster_binding().test_unwrap(),
            },
            at,
        );
        body.verify_until = Some(9_000);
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
    pub fn deactivation(
        &self,
        previous: &SignedKeyLogEvent,
        event_id: &str,
        target: &PublicKey,
        operation: KeyLogOperation,
        active: &Keypair,
        at: u64,
    ) -> SignedKeyLogEvent {
        let body = self.body_after(previous, event_id, target, operation, at);
        SignedKeyLogEvent {
            authorizations: KeyLogAuthorizations::active_key(
                ActiveKeyAuthorization::sign(&body, active).test_unwrap(),
            ),
            body,
        }
    }

    /// An unsigned `Suspend` body naming `key`.
    pub fn suspend_body(
        &self,
        previous: &SignedKeyLogEvent,
        key: &PublicKey,
        at: u64,
    ) -> KeyLogEventBody {
        self.body_after(
            previous,
            "event.suspend",
            key,
            KeyLogOperation::Suspend {
                recovery_policy_id: RecoveryPolicyId::new(RECOVERY_POLICY_ID).test_unwrap(),
                recovery_policy_binding: self.policy().recovery_policy_binding().test_unwrap(),
            },
            at,
        )
    }

    /// Recovery signatures over `body` by the quorum members at `members`.
    pub fn quorum(&self, body: &KeyLogEventBody, members: &[usize]) -> Vec<RecoveryAuthorization> {
        members
            .iter()
            .map(|&index| {
                RecoveryAuthorization::sign(
                    body,
                    RecoveryAuthorizerId::new(RECOVERY_IDS[index]).test_unwrap(),
                    &self.recovery[index],
                )
                .test_unwrap()
            })
            .collect()
    }

    /// `Suspend` of `key` by the first two quorum members.
    pub fn suspend(
        &self,
        previous: &SignedKeyLogEvent,
        key: &PublicKey,
        at: u64,
    ) -> SignedKeyLogEvent {
        let body = self.suspend_body(previous, key, at);
        SignedKeyLogEvent {
            authorizations: KeyLogAuthorizations::recovery(self.quorum(&body, &[0, 1])),
            body,
        }
    }

    /// `Recover` from `previous_key` to `new`, by the first two quorum
    /// members with the new key's proof of possession.
    pub fn recover(
        &self,
        previous: &SignedKeyLogEvent,
        previous_key: &PublicKey,
        at: u64,
    ) -> SignedKeyLogEvent {
        let policy = self.policy();
        let body = self.body_after(
            previous,
            "event.recover",
            &self.new.public_key(),
            KeyLogOperation::Recover {
                previous_key_id: previous_key.id(),
                witness_roster_id: WitnessRosterId::new(ROSTER_ID).test_unwrap(),
                witness_roster_binding: policy.witness_roster_binding().test_unwrap(),
                recovery_policy_id: RecoveryPolicyId::new(RECOVERY_POLICY_ID).test_unwrap(),
                recovery_policy_binding: policy.recovery_policy_binding().test_unwrap(),
            },
            at,
        );
        SignedKeyLogEvent {
            authorizations: KeyLogAuthorizations::recovery_with_new_key(
                self.quorum(&body, &[0, 1]),
                NewKeyProofOfPossession::sign(&body, &*self.new).test_unwrap(),
            ),
            body,
        }
    }

    /// One operator-signed checkpoint per event; the checkpoint at
    /// `witnessed_index` carries a witness majority.
    pub fn checkpoints(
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
                checkpoint.witness_signatures = WITNESS_IDS[..2]
                    .iter()
                    .zip(&self.witnesses)
                    .map(|(id, witness)| {
                        WitnessSignature::sign(
                            &checkpoint,
                            WitnessId::new(*id).test_unwrap(),
                            witness,
                        )
                        .test_unwrap()
                    })
                    .collect();
            }
            predecessor = Some(checkpoint.checkpoint_hash().test_unwrap());
            checkpoints.push(checkpoint);
        }
        checkpoints
    }

    /// The checkpoints of `events` and, if `activation_index` is set, the
    /// witnessed activation commit for the event at that index.
    pub fn materials(
        &self,
        events: &[&SignedKeyLogEvent],
        activation_index: Option<usize>,
    ) -> (Vec<SignedKeyLogCheckpoint>, Vec<SignedKeyActivationCommit>) {
        let checkpoints = self.checkpoints(events, activation_index);
        let Some(index) = activation_index else {
            return (checkpoints, Vec::new());
        };
        let checkpoint = &checkpoints[index];
        let commit = SignedKeyActivationCommit::sign(
            KeyActivationCommitBody {
                schema: KEY_ACTIVATION_COMMIT_SCHEMA.to_string(),
                log_id: events[index].body.log_id.clone(),
                event_id: events[index].body.event_id.clone(),
                checkpoint_hash: checkpoint.checkpoint_hash().test_unwrap(),
                checkpoint_sequence: checkpoint.body.checkpoint_sequence,
                tree_size: checkpoint.body.tree_size,
                root_hash: checkpoint.body.root_hash,
                event_leaf_hash: events[index].merkle_leaf_hash().test_unwrap(),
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
        (checkpoints, vec![commit])
    }

    /// Replays `events` under the fixture policy.
    pub fn replay(
        &self,
        events: &[&SignedKeyLogEvent],
        activation_index: Option<usize>,
    ) -> chio_keyring::Result<KeyLogState> {
        self.replay_under(&self.policy(), events, activation_index)
    }

    /// Replays `events` under `policy`, as a verifier holding that policy.
    pub fn replay_under(
        &self,
        policy: &KeyLogPolicy,
        events: &[&SignedKeyLogEvent],
        activation_index: Option<usize>,
    ) -> chio_keyring::Result<KeyLogState> {
        let owned = events
            .iter()
            .map(|event| (*event).clone())
            .collect::<Vec<_>>();
        let (checkpoints, commits) = self.materials(events, activation_index);
        let history =
            WitnessedActivationSet::verify_complete(&owned, &checkpoints, &commits, policy)?;
        KeyLogState::replay(events.iter().copied(), &history, policy)
    }

    /// Verified time evidence for `artifact_hash`, anchored at
    /// `anchored_at` to `checkpoint`, so at position
    /// `checkpoint_sequence + 1`.
    pub fn evidence_at(
        &self,
        artifact_hash: Hash,
        anchored_at: u64,
        checkpoint: &SignedKeyLogCheckpoint,
    ) -> ArtifactTimeEvidence {
        self.policy()
            .artifact_time_verifier(Arc::new(FixedClock(anchored_at)), 0)
            .test_unwrap()
            .verify(&self.anchor(artifact_hash, anchored_at, checkpoint))
            .test_unwrap()
    }

    /// A signed time anchor for `artifact_hash` at `checkpoint`.
    pub fn anchor(
        &self,
        artifact_hash: Hash,
        anchored_at: u64,
        checkpoint: &SignedKeyLogCheckpoint,
    ) -> SignedArtifactTimeAnchor {
        SignedArtifactTimeAnchor::sign(
            ArtifactTimeAnchorBody {
                schema: ARTIFACT_TIME_ANCHOR_SCHEMA.to_string(),
                anchor_id: AnchorId::new(ANCHOR_ID).test_unwrap(),
                artifact_hash,
                anchored_at,
                anchor: ArtifactTimeAnchorKind::KeyLogCheckpoint {
                    checkpoint_sequence: checkpoint.body.checkpoint_sequence,
                    checkpoint_hash: checkpoint.checkpoint_hash().test_unwrap(),
                },
            },
            &self.time_anchor,
        )
        .test_unwrap()
    }

    /// A durable store at `path` holding the fixture's genesis, with every
    /// checkpoint witnessed by a majority.
    pub fn store_with_genesis(&self, path: &Path, now: u64) -> Arc<SqliteKeyLogStore> {
        let store = Arc::new(
            SqliteKeyLogStore::open_with_clock(
                path,
                self.policy(),
                SigningTopology::LocalSingleWriter,
                Arc::new(FixedClock(now)),
            )
            .test_unwrap(),
        );
        self.append_witnessed(&store, &self.genesis());
        store
    }

    /// Appends `event` to `store` and witnesses its checkpoint.
    pub fn append_witnessed(
        &self,
        store: &SqliteKeyLogStore,
        event: &SignedKeyLogEvent,
    ) -> SignedKeyLogCheckpoint {
        let checkpoint = store.append_event(event, &self.operator).test_unwrap();
        let checkpoint_hash = checkpoint.checkpoint_hash().test_unwrap();
        for (id, witness) in WITNESS_IDS[..2].iter().zip(&self.witnesses) {
            let signature =
                WitnessSignature::sign(&checkpoint, WitnessId::new(*id).test_unwrap(), witness)
                    .test_unwrap();
            store
                .store_witness_signature(&checkpoint_hash, &signature)
                .test_unwrap();
        }
        checkpoint
    }
}

/// The checkpoint-seal key the cold root delegates for [`log_id`].
pub fn seal_key() -> &'static TestSealKey {
    static KEY: OnceLock<TestSealKey> = OnceLock::new();
    KEY.get_or_init(|| TestSealKey::from_seed(0xc1).test_unwrap())
}

/// The cold root's grant of [`seal_key`] for [`log_id`] from position 1,
/// made once per test binary.
pub fn seal_grant() -> &'static SignedSealDelegation {
    static GRANT: OnceLock<SignedSealDelegation> = OnceLock::new();
    GRANT.get_or_init(|| {
        delegate_seal_key(
            cold_root_key(),
            seal_key().public_key(),
            &log_id(),
            LogPosition::from_tree_size(1),
        )
        .test_unwrap()
    })
}

/// A real seal over `checkpoint` under [`seal_grant`], with no revocation.
pub fn seal_evidence(checkpoint: &SignedKeyLogCheckpoint) -> SealEvidence {
    SealEvidence {
        head: seal_key_log_head(seal_key(), checkpoint).test_unwrap(),
        delegation: seal_grant().clone(),
        revocations: Vec::new(),
        checkpoint: Some(checkpoint.clone()),
    }
}
