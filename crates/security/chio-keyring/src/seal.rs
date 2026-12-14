//! Sealed key-log heads and the sealed view of a key log.
//!
//! A seal is an SLH-DSA-SHA2-256s signature over a checkpoint body's own
//! signing wrapper, made by a seal key that the pinned cold root delegated
//! with a `chio.seal.key-delegation.v1` statement for this log (cards
//! f1-seal and w2a B1). It is kept beside the checkpoint, outside the
//! checkpoint hash. This crate never makes a seal and has no `Signer` on a
//! seal key.
//!
//! [`SealedKeyLog::verify`] is the only way to accept a seal: it replays the
//! complete history, then verifies the cold root's delegation, its binding
//! to this log and to the head's position, every revocation of it, and the
//! seal over the head. A retained store or verifier does not import seals
//! yet: [`SealedKeyLogHead::check_names`] backs their refusal.

use chio_core_types::crypto::{
    verify_seal, SealDelegationAction, SealKeyClass, SignedSealDelegation, VerifiedSealDelegation,
};
use chio_core_types::{Hash, KeyId, MerkleTree, SealPublicKey, SealSignature};
use serde::{Deserialize, Serialize};

use crate::{
    KeyLogHistoryLeaf, KeyLogLeafKind, KeyLogPolicy, KeyLogState, KeyringError, LogId,
    LogPosition, Result, SignedKeyActivationCommit, SignedKeyLogCheckpoint,
};

const SEALED_VIEW_DOMAIN: &[u8] = b"chio.key-log.sealed-view.v1\0";

/// A checkpoint seal, kept beside the checkpoint and outside its hash.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedKeyLogHead {
    pub checkpoint_sequence: u64,
    pub checkpoint_hash: Hash,
    /// `SealPublicKey::id()` of the delegated seal key.
    pub seal_key_id: KeyId,
    /// Over the checkpoint body's own 152-byte signing wrapper.
    pub seal: SealSignature,
}

impl SealedKeyLogHead {
    /// The checks that need no delegation: the seal names `checkpoint`, and
    /// its key is not the cold root, which seals only delegations,
    /// enrolment and succession.
    pub(crate) fn check_names(
        &self,
        checkpoint: &SignedKeyLogCheckpoint,
        cold_root: &SealPublicKey,
    ) -> Result<()> {
        if checkpoint.body.checkpoint_sequence != self.checkpoint_sequence
            || checkpoint.checkpoint_hash()? != self.checkpoint_hash
        {
            return Err(KeyringError::SealRejected("seal names another checkpoint"));
        }
        if self.seal_key_id == cold_root.id() {
            return Err(KeyringError::SealRejected(
                "the cold root seals delegations, not key-log heads",
            ));
        }
        Ok(())
    }

    /// A retained store or verifier refuses every seal after
    /// [`Self::check_names`]: seal import into retained state is not
    /// implemented, so no retained head is marked sealed.
    pub(crate) fn refuse_import(
        &self,
        checkpoint: &SignedKeyLogCheckpoint,
        cold_root: &SealPublicKey,
    ) -> Result<()> {
        self.check_names(checkpoint, cold_root)?;
        Err(KeyringError::SealDelegationUnavailable)
    }
}

/// Verify `delegation` under the pinned cold root and require a
/// checkpoint-seal grant of `seal_key_id` for this log, effective at or
/// before position `position`.
fn verify_grant(
    policy: &KeyLogPolicy,
    delegation: &SignedSealDelegation,
    seal_key_id: &KeyId,
    position: LogPosition,
) -> Result<VerifiedSealDelegation> {
    let grant = delegation
        .verify(&policy.cold_root)
        .map_err(|_| KeyringError::SealRejected("delegation is not sealed by the cold root"))?;
    let body = grant.body();
    if body.action != SealDelegationAction::Delegate
        || body.key_class != SealKeyClass::CheckpointSeal
    {
        return Err(KeyringError::SealRejected(
            "statement is not a checkpoint-seal delegation",
        ));
    }
    if body.seal_key.id() != *seal_key_id {
        return Err(KeyringError::SealRejected(
            "seal key is not the delegated key",
        ));
    }
    if body.log_id.as_deref() != Some(policy.log_id.as_str()) {
        return Err(KeyringError::SealRejected(
            "delegation binds another key log",
        ));
    }
    if body
        .effective_position
        .is_none_or(|first| first > position.tree_size())
    {
        return Err(KeyringError::SealRejected(
            "delegation takes effect after the sealed head",
        ));
    }
    Ok(grant)
}

/// Verify each revocation under the pinned cold root. Each must end exactly
/// `grant` (its body digest, key, class, scope set and log), and none may
/// take effect at or before `position`.
fn check_revocations(
    policy: &KeyLogPolicy,
    grant: &VerifiedSealDelegation,
    revocations: &[SignedSealDelegation],
    position: LogPosition,
) -> Result<()> {
    let granted = grant.body();
    for revocation in revocations {
        let revoke = revocation.verify(&policy.cold_root).map_err(|_| {
            KeyringError::SealRejected("revocation is not sealed by the cold root")
        })?;
        let body = revoke.body();
        if body.action != SealDelegationAction::Revoke
            || body.delegation_body_digest.as_deref() != Some(grant.digest())
            || body.key_class != granted.key_class
            || body.seal_key != granted.seal_key
            || body.scopes != granted.scopes
            || body.log_id != granted.log_id
        {
            return Err(KeyringError::SealRejected(
                "revocation does not name this delegation",
            ));
        }
        if body
            .effective_position
            .is_none_or(|revoked| revoked <= position.tree_size())
        {
            return Err(KeyringError::SealRejected(
                "seal key is revoked at or before the sealed head",
            ));
        }
    }
    Ok(())
}

/// A complete key-log prefix through a sealed, witnessed head. Built only
/// by [`SealedKeyLog::verify`], so holding one means every check passed.
/// It exposes the leaves of the sealed prefix and nothing after it.
#[derive(Debug)]
pub struct SealedKeyLog {
    log_id: LogId,
    head: SignedKeyLogCheckpoint,
    seal_key_id: KeyId,
    delegation_digest: String,
    kinds: Vec<KeyLogLeafKind>,
    quorum_bodies: Vec<Option<Vec<u8>>>,
    tree: MerkleTree,
    snapshot: Hash,
}

impl SealedKeyLog {
    /// Verify a sealed head over a complete history.
    ///
    /// `leaves`, `checkpoints` and `activation_commits` are the whole log
    /// from genesis, as [`KeyLogState::replay_complete`] takes them. `head`
    /// seals one of `checkpoints`, which must be witnessed. `delegation` is
    /// the cold root's grant of the head's seal key for this log, effective
    /// at or before the head's position, and `revocations` are every known
    /// revocation of that grant, none effective at or before the head.
    pub fn verify(
        policy: &KeyLogPolicy,
        leaves: &[KeyLogHistoryLeaf<'_>],
        checkpoints: &[SignedKeyLogCheckpoint],
        activation_commits: &[SignedKeyActivationCommit],
        head: &SealedKeyLogHead,
        delegation: &SignedSealDelegation,
        revocations: &[SignedSealDelegation],
    ) -> Result<Self> {
        KeyLogState::replay_complete(leaves, checkpoints, activation_commits, policy)?;
        let checkpoint = usize::try_from(head.checkpoint_sequence)
            .ok()
            .and_then(|index| checkpoints.get(index))
            .ok_or(KeyringError::SealRejected(
                "seal names a checkpoint outside this history",
            ))?;
        head.check_names(checkpoint, &policy.cold_root)?;
        checkpoint.verify_witnesses(&policy.witness_keys)?;
        let position = LogPosition::including_sequence(head.checkpoint_sequence)?;
        if checkpoint.body.tree_size != position.tree_size() {
            return Err(KeyringError::InvalidCheckpoint(
                "sealed head size is not its sequence plus one",
            ));
        }
        let grant = verify_grant(policy, delegation, &head.seal_key_id, position)?;
        check_revocations(policy, &grant, revocations, position)?;
        verify_seal(
            &grant.body().seal_key,
            &checkpoint.seal_wrapper()?,
            &head.seal,
        )
        .map_err(|_| KeyringError::SealRejected("seal does not verify under the delegated key"))?;

        let size = usize::try_from(position.tree_size()).map_err(|_| KeyringError::NumericRange)?;
        let sealed = leaves.get(..size).ok_or(KeyringError::NumericRange)?;
        let inputs = sealed
            .iter()
            .map(|leaf| leaf.merkle_leaf_input())
            .collect::<Result<Vec<_>>>()?;
        let tree = MerkleTree::from_leaves(&inputs)?;
        if tree.root() != checkpoint.body.root_hash {
            return Err(KeyringError::InvalidCheckpoint(
                "sealed head root does not match its history",
            ));
        }
        let snapshot = snapshot_id(policy, checkpoint, &head.seal_key_id, grant.digest())?;
        Ok(Self {
            log_id: policy.log_id.clone(),
            head: checkpoint.clone(),
            seal_key_id: head.seal_key_id,
            delegation_digest: grant.digest().to_string(),
            kinds: sealed.iter().map(|leaf| leaf.kind()).collect(),
            quorum_bodies: sealed
                .iter()
                .map(|leaf| leaf.quorum_body().map(|body| body.as_bytes().to_vec()))
                .collect(),
            tree,
            snapshot,
        })
    }

    #[must_use]
    pub fn log_id(&self) -> &LogId {
        &self.log_id
    }

    /// The sealed, witnessed head.
    #[must_use]
    pub fn head(&self) -> &SignedKeyLogCheckpoint {
        &self.head
    }

    /// The head's position: the tree size of the sealed prefix.
    #[must_use]
    pub fn position(&self) -> LogPosition {
        LogPosition::from_tree_size(self.head.body.tree_size)
    }

    #[must_use]
    pub fn seal_key_id(&self) -> KeyId {
        self.seal_key_id
    }

    /// Body digest of the cold-root delegation the seal verified under.
    #[must_use]
    pub fn delegation_digest(&self) -> &str {
        &self.delegation_digest
    }

    /// Identity of this view: SHA-256 over the policy's configuration
    /// binding (role, cold root, log id, keys), the sealed head, the seal
    /// key and the delegation.
    #[must_use]
    pub fn snapshot_id(&self) -> Hash {
        self.snapshot
    }

    /// Number of leaves in the sealed prefix.
    #[must_use]
    pub fn leaf_count(&self) -> usize {
        self.kinds.len()
    }

    /// The kind of the leaf at zero-based `index` of the sealed prefix.
    #[must_use]
    pub fn leaf_kind(&self, index: usize) -> Option<KeyLogLeafKind> {
        self.kinds.get(index).copied()
    }

    /// The canonical unsigned body of the quorum leaf at `index`. `None`
    /// for a key event or an index past the sealed prefix.
    #[must_use]
    pub fn quorum_body(&self, index: usize) -> Option<&[u8]> {
        self.quorum_bodies.get(index).and_then(Option::as_deref)
    }

    /// The root of the first `size` leaves, for `1 <= size <=` the sealed
    /// prefix: every such root is authenticated by the sealed head.
    pub fn prefix_root(&self, size: usize) -> Result<Hash> {
        if size == 0 || size > self.kinds.len() {
            return Err(KeyringError::InvalidCheckpoint(
                "tree size is outside the sealed prefix",
            ));
        }
        Ok(self.tree.prefix_root(size)?)
    }
}

fn snapshot_id(
    policy: &KeyLogPolicy,
    head: &SignedKeyLogCheckpoint,
    seal_key_id: &KeyId,
    delegation_digest: &str,
) -> Result<Hash> {
    #[derive(Serialize)]
    struct View<'a> {
        configuration_binding: Hash,
        checkpoint_hash: Hash,
        seal_key_id: &'a KeyId,
        delegation_digest: &'a str,
    }
    let canonical = chio_core_types::canonical_json_bytes(&View {
        configuration_binding: policy.configuration_binding()?,
        checkpoint_hash: head.checkpoint_hash()?,
        seal_key_id,
        delegation_digest,
    })?;
    let mut input = Vec::with_capacity(SEALED_VIEW_DOMAIN.len() + canonical.len());
    input.extend_from_slice(SEALED_VIEW_DOMAIN);
    input.extend_from_slice(&canonical);
    Ok(chio_core_types::sha256(&input))
}
