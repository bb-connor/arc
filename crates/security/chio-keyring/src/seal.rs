//! Sealed key-log heads and the sealed view of a key log.
//!
//! A seal is an SLH-DSA-SHA2-256s signature over a checkpoint body's own
//! signing wrapper, made by a seal key that the pinned cold root delegated
//! with a `chio.seal.key-delegation.v1` statement for this log (cards
//! f1-seal and w2a B1). It is kept beside the checkpoint, outside the
//! checkpoint hash. This crate never makes a seal and has no `Signer` on a
//! seal key.
//!
//! A seal is accepted only with its [`SealEvidence`]: the cold root's
//! delegation of the seal key, its binding to this log and to the head's
//! position, every known revocation of it, and the seal over a witnessed
//! head. [`SealedKeyLog::verify`] checks that evidence over a complete
//! history it replays; a retained store or verifier checks it over the
//! retained checkpoint the head names, stores it, and checks it again
//! whenever it rebuilds state.

use chio_core_types::crypto::{
    verify_seal, SealDelegationAction, SealKeyClass, SignedSealDelegation, VerifiedSealDelegation,
};
use chio_core_types::{Hash, KeyId, MerkleTree, SealPublicKey, SealSignature};
use serde::{Deserialize, Serialize};

use crate::{
    KeyLogHistoryLeaf, KeyLogLeafKind, KeyLogPolicy, KeyLogState, KeyringError, LogId, LogPosition,
    Result, SignedKeyActivationCommit, SignedKeyLogCheckpoint,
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
}

/// The highest verified sealed checkpoint of a retained history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SealedHead {
    checkpoint_sequence: u64,
    tree_size: u64,
    checkpoint_hash: Hash,
    root_hash: Hash,
}

impl SealedHead {
    pub(crate) fn of(checkpoint: &SignedKeyLogCheckpoint) -> Result<Self> {
        Ok(Self {
            checkpoint_sequence: checkpoint.body.checkpoint_sequence,
            tree_size: checkpoint.body.tree_size,
            checkpoint_hash: checkpoint.checkpoint_hash()?,
            root_hash: checkpoint.body.root_hash,
        })
    }

    pub(crate) fn checkpoint_sequence(&self) -> u64 {
        self.checkpoint_sequence
    }

    /// The tree size the sealed checkpoint covers.
    pub(crate) fn position(&self) -> LogPosition {
        LogPosition::from_tree_size(self.tree_size)
    }

    /// The sealed checkpoint's pin at `signing_epoch`.
    pub(crate) fn pin(&self, signing_epoch: u64) -> crate::KeyLogPin {
        crate::KeyLogPin {
            checkpoint_sequence: self.checkpoint_sequence,
            tree_size: self.tree_size,
            checkpoint_hash: self.checkpoint_hash,
            root_hash: self.root_hash,
            signing_epoch,
        }
    }
}

/// A sealed head with the cold-root statements that make its seal key
/// valid at the head's position: the grant, and every revocation of that
/// grant known when the seal is presented.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealEvidence {
    pub head: SealedKeyLogHead,
    pub delegation: SignedSealDelegation,
    pub revocations: Vec<SignedSealDelegation>,
    /// The sealed checkpoint, carried for a receiver that may not retain
    /// it: a position past its head, or a branch other than its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<SignedKeyLogCheckpoint>,
}

impl SealEvidence {
    /// Verify this evidence over `checkpoint`, the witnessed checkpoint the
    /// head names, and return the sealed position and the verified grant.
    pub(crate) fn verify_over(
        &self,
        policy: &KeyLogPolicy,
        checkpoint: &SignedKeyLogCheckpoint,
    ) -> Result<(LogPosition, VerifiedSealDelegation)> {
        let head = &self.head;
        head.check_names(checkpoint, &policy.cold_root)?;
        checkpoint.verify_operator(&policy.operator_key)?;
        checkpoint.verify_witnesses(&policy.witness_keys)?;
        let position = LogPosition::including_sequence(head.checkpoint_sequence)?;
        if checkpoint.body.tree_size != position.tree_size() {
            return Err(KeyringError::InvalidCheckpoint(
                "sealed head size is not its sequence plus one",
            ));
        }
        let grant = verify_grant(policy, &self.delegation, &head.seal_key_id, position)?;
        check_revocations(policy, &grant, &self.revocations, position)?;
        verify_seal(
            &grant.body().seal_key,
            &checkpoint.seal_wrapper()?,
            &head.seal,
        )
        .map_err(|_| KeyringError::SealRejected("seal does not verify under the delegated key"))?;
        Ok((position, grant))
    }

    /// Verify `evidence` over the retained `checkpoints` and return the
    /// highest sealed position. Any seal that no longer verifies refuses the
    /// whole set: stored evidence is never skipped. A seal past the retained
    /// head verifies over the checkpoint it carries and covers nothing yet.
    pub(crate) fn sealed_through(
        policy: &KeyLogPolicy,
        checkpoints: &[SignedKeyLogCheckpoint],
        evidence: &[Self],
    ) -> Result<Option<SealedHead>> {
        let mut sealed: Option<SealedHead> = None;
        for seal in evidence {
            if seal.is_past(checkpoints)? {
                seal.verify_over(policy, seal.carried_checkpoint()?)?;
                continue;
            }
            let checkpoint = seal.retained_checkpoint(checkpoints)?;
            seal.verify_over(policy, checkpoint)?;
            if sealed
                .as_ref()
                .is_none_or(|highest| highest.tree_size < checkpoint.body.tree_size)
            {
                sealed = Some(SealedHead::of(checkpoint)?);
            }
        }
        Ok(sealed)
    }

    /// Whether the head names a sequence past the retained `checkpoints`.
    pub(crate) fn is_past(&self, checkpoints: &[SignedKeyLogCheckpoint]) -> Result<bool> {
        let retained = u64::try_from(checkpoints.len()).map_err(|_| KeyringError::NumericRange)?;
        Ok(self.head.checkpoint_sequence >= retained)
    }

    /// The checkpoint this evidence carries at the head's sequence.
    pub(crate) fn carried_checkpoint(&self) -> Result<&SignedKeyLogCheckpoint> {
        self.checkpoint
            .as_ref()
            .filter(|carried| carried.body.checkpoint_sequence == self.head.checkpoint_sequence)
            .ok_or(KeyringError::SealRejected(
                "seal names a checkpoint outside this history",
            ))
    }

    /// The retained checkpoint the head names by sequence. A carried
    /// checkpoint must be that same checkpoint.
    pub(crate) fn retained_checkpoint<'a>(
        &self,
        checkpoints: &'a [SignedKeyLogCheckpoint],
    ) -> Result<&'a SignedKeyLogCheckpoint> {
        let retained = usize::try_from(self.head.checkpoint_sequence)
            .ok()
            .and_then(|index| checkpoints.get(index))
            .filter(|checkpoint| {
                checkpoint.body.checkpoint_sequence == self.head.checkpoint_sequence
            })
            .ok_or(KeyringError::SealRejected(
                "seal names a checkpoint outside this history",
            ))?;
        if let Some(carried) = &self.checkpoint {
            if carried.checkpoint_hash()? != retained.checkpoint_hash()? {
                return Err(KeyringError::SealRejected(
                    "carried checkpoint differs from the retained one",
                ));
            }
        }
        Ok(retained)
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
        let revoke = revocation
            .verify(&policy.cold_root)
            .map_err(|_| KeyringError::SealRejected("revocation is not sealed by the cold root"))?;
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
        let evidence = SealEvidence {
            head: head.clone(),
            delegation: delegation.clone(),
            revocations: revocations.to_vec(),
            checkpoint: None,
        };
        let checkpoint = evidence.retained_checkpoint(checkpoints)?;
        let (position, grant) = evidence.verify_over(policy, checkpoint)?;
        KeyLogState::replay_complete_sealed(
            leaves,
            checkpoints,
            activation_commits,
            policy,
            Some(SealedHead::of(checkpoint)?),
        )?;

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

/// A sync page never replaces a sealed head: every checkpoint it carries
/// at a sealed sequence must be the sealed checkpoint.
pub(crate) fn ensure_sealed_heads_kept(
    checkpoints: &[SignedKeyLogCheckpoint],
    seals: &[SealEvidence],
) -> Result<()> {
    for checkpoint in checkpoints {
        for seal in seals {
            if seal.head.checkpoint_sequence == checkpoint.body.checkpoint_sequence
                && seal.head.checkpoint_hash != checkpoint.checkpoint_hash()?
            {
                return Err(KeyringError::InvalidCheckpoint(
                    "synchronization contradicts a sealed head",
                ));
            }
        }
    }
    Ok(())
}

/// Verify the seal a sync page carries over the retained history extended
/// by the page, under the pinned cold root, and retain it in `table`. Then
/// return the highest position the retained seals cover over that
/// extended history. A page that contradicts a retained seal is refused.
pub(crate) fn retain_page_seal(
    connection: &rusqlite::Connection,
    table: SealTable,
    policy: &KeyLogPolicy,
    retained: &[SignedKeyLogCheckpoint],
    response: &crate::KeyLogSyncResponse,
) -> Result<Option<SealedHead>> {
    let extended = retained
        .iter()
        .chain(&response.checkpoints)
        .cloned()
        .collect::<Vec<_>>();
    if let Some(seal) = &response.seal {
        let checkpoint = if seal.is_past(&extended)? {
            seal.carried_checkpoint()?
        } else {
            seal.retained_checkpoint(&extended)?
        };
        if checkpoint.body.log_id != policy.log_id {
            return Err(KeyringError::IdentityMismatch);
        }
        seal.verify_over(policy, checkpoint)?;
        table.store(connection, seal)?;
    }
    let seals = table.load(connection)?;
    ensure_sealed_heads_kept(&response.checkpoints, &seals)?;
    SealEvidence::sealed_through(policy, &extended, &seals)
}

/// Equal evidence apart from the carried checkpoint, which only locates
/// the checkpoint the head already names by hash.
fn same_seal(stored: &SealEvidence, seal: &SealEvidence) -> bool {
    stored.head == seal.head
        && stored.delegation == seal.delegation
        && stored.revocations == seal.revocations
}

/// The retained tables that hold seal evidence, one row per sealed
/// checkpoint. The table name comes only from this closed set.
#[derive(Clone, Copy)]
pub(crate) enum SealTable {
    Store,
    Verifier,
    Witness,
}

impl SealTable {
    fn name(self) -> &'static str {
        match self {
            Self::Store => "key_seals",
            Self::Verifier => "verifier_seals",
            Self::Witness => "witness_seals",
        }
    }

    /// Every stored seal, with its index columns checked against its body.
    pub(crate) fn load(self, connection: &rusqlite::Connection) -> Result<Vec<SealEvidence>> {
        let sql = format!(
            "SELECT checkpoint_sequence, checkpoint_hash, seal_key_id,
             CASE WHEN length(canonical_seal) <= ?1 THEN canonical_seal END
             FROM {} ORDER BY checkpoint_sequence",
            self.name()
        );
        let limit = i64::try_from(crate::MAX_CANONICAL_RECORD_BYTES)
            .map_err(|_| KeyringError::NumericRange)?;
        let mut statement = connection.prepare(&sql)?;
        let mut rows = statement.query([limit])?;
        let mut seals = Vec::new();
        while let Some(row) = rows.next()? {
            let bytes: Option<Vec<u8>> = row.get(3)?;
            let bytes = bytes.ok_or(KeyringError::StateInvariant("stored seal is oversized"))?;
            let seal: SealEvidence = crate::from_bounded_json(&bytes)?;
            let sequence =
                u64::try_from(row.get::<_, i64>(0)?).map_err(|_| KeyringError::NumericRange)?;
            if sequence != seal.head.checkpoint_sequence
                || row.get::<_, String>(1)? != seal.head.checkpoint_hash.to_string()
                || row.get::<_, String>(2)? != seal.head.seal_key_id.to_string()
            {
                return Err(KeyringError::StateInvariant(
                    "seal index differs from its body",
                ));
            }
            seals.push(seal);
        }
        Ok(seals)
    }

    /// Store verified `seal`. The same evidence again, with or without its
    /// carried checkpoint, is a no-op; other evidence for an already sealed
    /// sequence is refused.
    pub(crate) fn store(
        self,
        connection: &rusqlite::Connection,
        seal: &SealEvidence,
    ) -> Result<()> {
        let bytes = chio_core_types::canonical_json_bytes(seal)?;
        if bytes.len() > crate::MAX_CANONICAL_RECORD_BYTES {
            return Err(KeyringError::SealRejected("seal evidence is oversized"));
        }
        let sequence =
            i64::try_from(seal.head.checkpoint_sequence).map_err(|_| KeyringError::NumericRange)?;
        let existing: Option<Vec<u8>> = connection
            .query_row(
                &format!(
                    "SELECT canonical_seal FROM {} WHERE checkpoint_sequence = ?1",
                    self.name()
                ),
                [sequence],
                |row| row.get(0),
            )
            .map(Some)
            .or_else(|error| match error {
                rusqlite::Error::QueryReturnedNoRows => Ok(None),
                other => Err(other),
            })?;
        match existing {
            Some(stored) if same_seal(&crate::from_bounded_json(&stored)?, seal) => Ok(()),
            Some(_) => Err(KeyringError::SealRejected(
                "another seal is stored for this checkpoint",
            )),
            None => {
                let written = connection.execute(
                    &format!(
                        "INSERT INTO {} (checkpoint_sequence, checkpoint_hash, seal_key_id, canonical_seal)
                         VALUES (?1, ?2, ?3, ?4)",
                        self.name()
                    ),
                    rusqlite::params![
                        sequence,
                        seal.head.checkpoint_hash.to_string(),
                        seal.head.seal_key_id.to_string(),
                        bytes,
                    ],
                )?;
                if written != 1 {
                    return Err(KeyringError::StateInvariant("seal row was not written"));
                }
                Ok(())
            }
        }
    }
}
