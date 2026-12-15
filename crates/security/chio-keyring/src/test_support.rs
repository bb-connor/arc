//! Test support: genuine seal keys, cold-root delegations, sealed heads and
//! sealed key logs.
//!
//! Built only with the `test-support` feature, which only dev-dependencies
//! enable. Every artifact here is real: seals are SLH-DSA-SHA2-256s
//! signatures made with `slh-dsa`, every ML-DSA-87 signature is made by a
//! deterministic test key, and a [`SealedKeyLog`] comes only from
//! [`SealedKeyLog::verify`]. Production seals are made by OpenSSL on the
//! sealing host; nothing here is a production signer.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock};

use chio_core_types::crypto::{
    OperatorEnrolmentAction, OperatorEnrolmentBody, SealDelegationAction, SealDelegationBody,
    SealKeyClass, SignedOperatorEnrolment, SignedSealDelegation, CHECKPOINT_SEAL_SCOPES,
    CHIO_SEAL_KEY_DELEGATION_SCHEMA, CHIO_SEAL_OPERATOR_ENROLMENT_SCHEMA,
};
use chio_core_types::{
    AuthorityRole, CanonicalBytes, Keypair, MerkleProof, MerkleTree, PublicKey, RoleSigner,
    SealPublicKey, SealSignature, Signer, SigningWrapper,
};
use slh_dsa::{Sha2_256s, SigningKey, VerifyingKey};

use crate::{
    AuthorityId, BootstrapAuthorization, EventId, KeyLogAuthorizations, KeyLogCheckpointBody,
    KeyLogEventBody, KeyLogHistoryLeaf, KeyLogLeafKind, KeyLogOperation, KeyLogPolicy,
    KeyLogPolicyConfig, KeyringError, LogId, LogPosition, RecoveryPolicyId, Result, SealedKeyLog,
    SealedKeyLogHead, SignedKeyLogCheckpoint, SignedKeyLogEvent, WitnessId, WitnessRosterId,
    WitnessSignature, KEY_LOG_CHECKPOINT_SCHEMA, KEY_LOG_EVENT_SCHEMA,
};

/// A deterministic SLH-DSA-SHA2-256s test key: a cold root or a delegated
/// seal key.
pub struct TestSealKey {
    key: SigningKey<Sha2_256s>,
    public: SealPublicKey,
}

impl TestSealKey {
    /// The key whose FIPS 205 seeds are 32 copies of `seed`.
    pub fn from_seed(seed: u8) -> Result<Self> {
        let key =
            SigningKey::<Sha2_256s>::slh_keygen_internal(&[seed; 32], &[seed; 32], &[seed; 32]);
        let verifying: &VerifyingKey<Sha2_256s> = key.as_ref();
        let public = SealPublicKey::from_bytes(&verifying.to_bytes()[..])?;
        Ok(Self { key, public })
    }

    #[must_use]
    pub fn public_key(&self) -> &SealPublicKey {
        &self.public
    }

    /// SLH-DSA-SHA2-256s, pure, empty context, over `wrapper`.
    pub fn seal(&self, wrapper: &SigningWrapper) -> Result<SealSignature> {
        let signature = self
            .key
            .try_sign_with_context(wrapper.as_bytes(), &[], None)
            .map_err(|_| KeyringError::SealRejected("test seal signing failed"))?;
        Ok(SealSignature::from_bytes(&signature.to_bytes()[..])?)
    }
}

/// The cold root delegates `seal_key` as a checkpoint-seal key of `log_id`,
/// effective from `effective_position`.
pub fn delegate_seal_key(
    cold_root: &TestSealKey,
    seal_key: &SealPublicKey,
    log_id: &LogId,
    effective_position: LogPosition,
) -> Result<SignedSealDelegation> {
    let body = SealDelegationBody {
        schema: CHIO_SEAL_KEY_DELEGATION_SCHEMA.to_string(),
        action: SealDelegationAction::Delegate,
        delegation_body_digest: None,
        key_class: SealKeyClass::CheckpointSeal,
        seal_key: seal_key.clone(),
        scopes: CHECKPOINT_SEAL_SCOPES.map(String::from).to_vec(),
        log_id: Some(log_id.as_str().to_string()),
        effective_position: Some(effective_position.tree_size()),
        issued_at: 1,
    };
    seal_statement(cold_root, body)
}

/// The cold root revokes `delegation` from `effective_position` on.
pub fn revoke_seal_key(
    cold_root: &TestSealKey,
    delegation: &SignedSealDelegation,
    effective_position: LogPosition,
) -> Result<SignedSealDelegation> {
    let body = SealDelegationBody {
        action: SealDelegationAction::Revoke,
        delegation_body_digest: Some(delegation.body.digest()?),
        effective_position: Some(effective_position.tree_size()),
        issued_at: delegation.body.issued_at.saturating_add(1),
        ..delegation.body.clone()
    };
    seal_statement(cold_root, body)
}

/// Seal any delegation body under `cold_root`, including a malformed one
/// for negative tests: the cold root seals what it is given.
pub fn seal_statement(
    cold_root: &TestSealKey,
    body: SealDelegationBody,
) -> Result<SignedSealDelegation> {
    let canonical = CanonicalBytes::from_serializable(&body)?;
    let wrapper = SigningWrapper::new(CHIO_SEAL_KEY_DELEGATION_SCHEMA, &canonical)?;
    Ok(SignedSealDelegation {
        seal: cold_root.seal(&wrapper)?,
        body,
    })
}

/// The cold root's enrolment (`action` enrol or revoke) of
/// `bootstrap_key` for `log_id`. Uncached: every call seals.
pub fn seal_operator_enrolment(
    cold_root: &TestSealKey,
    action: OperatorEnrolmentAction,
    log_id: &LogId,
    bootstrap_key: &PublicKey,
) -> Result<SignedOperatorEnrolment> {
    let body = OperatorEnrolmentBody {
        schema: CHIO_SEAL_OPERATOR_ENROLMENT_SCHEMA.to_string(),
        action,
        log_id: log_id.as_str().to_string(),
        operator_key: bootstrap_key.clone(),
        issued_at: 1,
    };
    Ok(SignedOperatorEnrolment {
        seal: cold_root.seal(&body.wrapper()?)?,
        body,
    })
}

/// The cold root enrols `bootstrap_key` for `log_id`. SLH-DSA signing is
/// slow, so each enrolment is made once per test process.
pub fn enrol_bootstrap_key(
    cold_root: &TestSealKey,
    log_id: &LogId,
    bootstrap_key: &PublicKey,
) -> Result<SignedOperatorEnrolment> {
    type Cache = Mutex<BTreeMap<(String, String, String), SignedOperatorEnrolment>>;
    static CACHE: OnceLock<Cache> = OnceLock::new();
    let key = (
        cold_root.public_key().id().to_string(),
        log_id.as_str().to_string(),
        bootstrap_key.id().to_string(),
    );
    let cache = CACHE.get_or_init(|| Mutex::new(BTreeMap::new()));
    if let Some(enrolment) = cache
        .lock()
        .map_err(|_| KeyringError::Synchronization)?
        .get(&key)
    {
        return Ok(enrolment.clone());
    }
    let enrolment = seal_operator_enrolment(
        cold_root,
        OperatorEnrolmentAction::Enrol,
        log_id,
        bootstrap_key,
    )?;
    cache
        .lock()
        .map_err(|_| KeyringError::Synchronization)?
        .insert(key, enrolment.clone());
    Ok(enrolment)
}

/// The shared test cold root, made once per test process.
pub fn test_cold_root() -> Result<&'static TestSealKey> {
    static KEY: OnceLock<Option<TestSealKey>> = OnceLock::new();
    KEY.get_or_init(|| TestSealKey::from_seed(COLD_ROOT_SEED).ok())
        .as_ref()
        .ok_or(KeyringError::SealRejected("test cold root is unavailable"))
}

/// Make `genesis` the first event of the log `config` describes: it names
/// `config.role`, both take the derived log id, the policy pins
/// [`test_cold_root`], and it carries that root's enrolment of the
/// bootstrap key.
pub fn enrolled_genesis_policy(
    mut config: KeyLogPolicyConfig,
    genesis: &mut KeyLogEventBody,
) -> Result<KeyLogPolicy> {
    let cold_root = test_cold_root()?;
    config.cold_root = cold_root.public_key().clone();
    genesis.operation = KeyLogOperation::Genesis { role: config.role };
    genesis.previous_event_hash = None;
    genesis.log_id = crate::genesis_derived_log_id(genesis)?;
    config.log_id = genesis.log_id.clone();
    let enrolment = enrol_bootstrap_key(cold_root, &config.log_id, &config.bootstrap_key)?;
    KeyLogPolicy::new(config)?.with_bootstrap_enrolment(enrolment, Vec::new())
}

/// Seal `checkpoint` under `seal_key`.
pub fn seal_key_log_head(
    seal_key: &TestSealKey,
    checkpoint: &SignedKeyLogCheckpoint,
) -> Result<SealedKeyLogHead> {
    Ok(SealedKeyLogHead {
        checkpoint_sequence: checkpoint.body.checkpoint_sequence,
        checkpoint_hash: checkpoint.checkpoint_hash()?,
        seal_key_id: seal_key.public_key().id(),
        seal: seal_key.seal(&checkpoint.seal_wrapper()?)?,
    })
}

const COLD_ROOT_SEED: u8 = 0xc0;
const SEAL_KEY_SEED: u8 = 0xc1;
const BOOTSTRAP_SEED: u8 = 0xb0;
const LEAF_SEED: u8 = 0xb1;
const OPERATOR_SEED: u8 = 0xb2;
const WITNESS_SEEDS: [(&str, u8); 3] = [
    ("witness.a", 0xb3),
    ("witness.b", 0xb4),
    ("witness.c", 0xb5),
];
const GENESIS_AT: u64 = 1_000;
/// Stands in for a log id until [`enrolled_genesis_policy`] derives it.
pub const UNDERIVED_LOG_ID: &str =
    "0x0000000000000000000000000000000000000000000000000000000000000000";

fn keypair(seed: u8) -> Arc<Keypair> {
    Arc::new(Keypair::from_seed(&[seed; 32]))
}

/// A complete in-memory key log: a genesis key event, then the quorum leaves
/// pushed in order. Every leaf has a checkpoint, and [`TestKeyLog::seal`]
/// witnesses and seals the last one under a delegated seal key.
pub struct TestKeyLog {
    policy: KeyLogPolicy,
    operator: RoleSigner,
    witnesses: Vec<(WitnessId, RoleSigner)>,
    cold_root: TestSealKey,
    seal_key: TestSealKey,
    genesis: SignedKeyLogEvent,
    quorum: Vec<QuorumLeaf>,
}

enum QuorumLeaf {
    RosterLink(CanonicalBytes),
    EpochCheckpoint(CanonicalBytes),
    CompletedSlot(CanonicalBytes),
}

/// The checkpoints and sealing statements of one sealed [`TestKeyLog`].
pub struct TestSealedHistory {
    pub checkpoints: Vec<SignedKeyLogCheckpoint>,
    pub head: SealedKeyLogHead,
    pub delegation: SignedSealDelegation,
}

impl TestKeyLog {
    /// A log for `role`, whose deterministic id is `0x` and 64 hex digits.
    pub fn new(role: AuthorityRole) -> Result<Self> {
        let authority_id = AuthorityId::new("authority.test-support")?;
        let bootstrap = keypair(BOOTSTRAP_SEED);
        let leaf = keypair(LEAF_SEED);
        let operator = RoleSigner::new(AuthorityRole::KeyLogOperator, keypair(OPERATOR_SEED));
        let mut witnesses = Vec::new();
        let mut witness_keys = BTreeMap::new();
        for (id, seed) in WITNESS_SEEDS {
            let signer = RoleSigner::new(AuthorityRole::KeyLogWitness, keypair(seed));
            let id = WitnessId::new(id)?;
            witness_keys.insert(id.clone(), signer.public_key()?);
            witnesses.push((id, signer));
        }
        let cold_root = TestSealKey::from_seed(COLD_ROOT_SEED)?;
        let mut body = KeyLogEventBody {
            schema: KEY_LOG_EVENT_SCHEMA.to_string(),
            log_id: LogId::new(UNDERIVED_LOG_ID)?,
            sequence: 0,
            event_id: EventId::new("event.genesis")?,
            previous_event_hash: None,
            authority_id: authority_id.clone(),
            key_id: leaf.public_key().id(),
            public_key: leaf.public_key(),
            operation: KeyLogOperation::Genesis { role },
            effective_at: GENESIS_AT,
            verify_until: None,
            reason: None,
            issued_at: GENESIS_AT,
        };
        let config = KeyLogPolicyConfig {
            role,
            cold_root: cold_root.public_key().clone(),
            log_id: LogId::new(UNDERIVED_LOG_ID)?,
            authority_id: authority_id.clone(),
            bootstrap_key: bootstrap.public_key(),
            operator_key: operator.public_key()?,
            witness_roster_id: WitnessRosterId::new("roster.test-support")?,
            witness_keys,
            recovery_policy_id: RecoveryPolicyId::new("recovery.test-support")?,
            recovery_keys: BTreeMap::new(),
            recovery_threshold: 0,
            max_checkpoint_future_skew: 100,
        };
        let policy = enrolled_genesis_policy(config, &mut body)?;
        let genesis = SignedKeyLogEvent {
            authorizations: KeyLogAuthorizations::bootstrap(BootstrapAuthorization::sign(
                &body,
                bootstrap.as_ref(),
            )?),
            body,
        };
        Ok(Self {
            policy,
            operator,
            witnesses,
            cold_root,
            seal_key: TestSealKey::from_seed(SEAL_KEY_SEED)?,
            genesis,
            quorum: Vec::new(),
        })
    }

    #[must_use]
    pub fn policy(&self) -> &KeyLogPolicy {
        &self.policy
    }

    #[must_use]
    pub fn cold_root(&self) -> &TestSealKey {
        &self.cold_root
    }

    #[must_use]
    pub fn seal_key(&self) -> &TestSealKey {
        &self.seal_key
    }

    /// Append a quorum leaf over its canonical unsigned body and return its
    /// zero-based leaf index. Key events are not appended here.
    pub fn push(&mut self, kind: KeyLogLeafKind, body: CanonicalBytes) -> Result<usize> {
        self.quorum.push(match kind {
            KeyLogLeafKind::QuorumRosterLink => QuorumLeaf::RosterLink(body),
            KeyLogLeafKind::QuorumEpochCheckpoint => QuorumLeaf::EpochCheckpoint(body),
            KeyLogLeafKind::QuorumCompletedSlot => QuorumLeaf::CompletedSlot(body),
            KeyLogLeafKind::KeyEvent => {
                return Err(KeyringError::StateInvariant(
                    "test key logs append quorum leaves only",
                ))
            }
        });
        Ok(self.quorum.len())
    }

    /// Every leaf from genesis, in order.
    #[must_use]
    pub fn leaves(&self) -> Vec<KeyLogHistoryLeaf<'_>> {
        std::iter::once(KeyLogHistoryLeaf::KeyEvent(&self.genesis))
            .chain(self.quorum.iter().map(|leaf| match leaf {
                QuorumLeaf::RosterLink(body) => KeyLogHistoryLeaf::QuorumRosterLink(body),
                QuorumLeaf::EpochCheckpoint(body) => KeyLogHistoryLeaf::QuorumEpochCheckpoint(body),
                QuorumLeaf::CompletedSlot(body) => KeyLogHistoryLeaf::QuorumCompletedSlot(body),
            }))
            .collect()
    }

    fn tree(&self) -> Result<MerkleTree> {
        let inputs = self
            .leaves()
            .into_iter()
            .map(KeyLogHistoryLeaf::merkle_leaf_input)
            .collect::<Result<Vec<_>>>()?;
        Ok(MerkleTree::from_leaves(&inputs)?)
    }

    /// Inclusion proof of the leaf at `index` in the complete log.
    pub fn inclusion_proof(&self, index: usize) -> Result<MerkleProof> {
        Ok(self.tree()?.inclusion_proof(index)?)
    }

    /// One operator-signed checkpoint per leaf. The last one is witnessed.
    pub fn checkpoints(&self) -> Result<Vec<SignedKeyLogCheckpoint>> {
        let tree = self.tree()?;
        let count = tree.leaf_count();
        let mut checkpoints = Vec::with_capacity(count);
        let mut previous_checkpoint_hash = None;
        for index in 0..count {
            let sequence = u64::try_from(index).map_err(|_| KeyringError::NumericRange)?;
            let mut checkpoint = SignedKeyLogCheckpoint::sign(
                KeyLogCheckpointBody {
                    schema: KEY_LOG_CHECKPOINT_SCHEMA.to_string(),
                    log_id: self.policy.log_id().clone(),
                    checkpoint_sequence: sequence,
                    tree_size: LogPosition::including_sequence(sequence)?.tree_size(),
                    root_hash: tree.prefix_root(index.saturating_add(1))?,
                    previous_checkpoint_hash,
                    issued_at: GENESIS_AT.saturating_add(sequence),
                },
                &self.operator,
            )?;
            if index.saturating_add(1) == count {
                checkpoint.witness_signatures = self
                    .witnesses
                    .iter()
                    .map(|(id, signer)| WitnessSignature::sign(&checkpoint, id.clone(), signer))
                    .collect::<Result<_>>()?;
            }
            previous_checkpoint_hash = Some(checkpoint.checkpoint_hash()?);
            checkpoints.push(checkpoint);
        }
        Ok(checkpoints)
    }

    /// The checkpoints, a seal over the last one, and the cold root's
    /// delegation of the seal key from position 1.
    pub fn sealed_history(&self) -> Result<TestSealedHistory> {
        let checkpoints = self.checkpoints()?;
        let last = checkpoints.last().ok_or(KeyringError::StateInvariant(
            "a test key log always holds genesis",
        ))?;
        Ok(TestSealedHistory {
            head: seal_key_log_head(&self.seal_key, last)?,
            delegation: delegate_seal_key(
                &self.cold_root,
                self.seal_key.public_key(),
                self.policy.log_id(),
                LogPosition::from_tree_size(1),
            )?,
            checkpoints,
        })
    }

    /// Verify the sealed history through [`SealedKeyLog::verify`].
    pub fn seal(&self) -> Result<SealedKeyLog> {
        let sealed = self.sealed_history()?;
        SealedKeyLog::verify(
            &self.policy,
            &self.leaves(),
            &sealed.checkpoints,
            &[],
            &sealed.head,
            &sealed.delegation,
            &[],
        )
    }
}
