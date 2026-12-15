use std::collections::{BTreeMap, BTreeSet};

use chio_core_types::crypto::SignedOperatorEnrolment;
use chio_core_types::{AuthorityRole, Hash, KeyId, PublicKey, SealPublicKey};
use serde::{Deserialize, Serialize};

use crate::seal::SealedHead;
use crate::{
    AnchorId, ArtifactTimeEvidence, ArtifactTimeVerifier, AuthorityId, Clock, EventId,
    KeyLogOperation, KeyLogPin, KeyStatusVerification, KeyringError, LogId, LogPosition,
    RecoveryAuthorizerId,
    RecoveryPolicyId, Result, SignedKeyActivationCommit, SignedKeyLogCheckpoint, SignedKeyLogEvent,
    VerifiedKey, WitnessId, WitnessRosterId, MAX_RECOVERY_AUTHORIZATIONS, MAX_WITNESS_SIGNATURES,
};

mod mixed;
mod prepare;


pub use mixed::KeyLogHistoryLeaf;
use mixed::{HistoryEntry, KeyEventTip};

#[derive(Clone, Debug)]
pub struct KeyLogPolicy {
    pub(crate) role: AuthorityRole,
    pub(crate) cold_root: SealPublicKey,
    pub(crate) log_id: LogId,
    pub(crate) authority_id: AuthorityId,
    pub(crate) bootstrap_key: PublicKey,
    pub(crate) operator_key: PublicKey,
    pub(crate) witness_roster_id: WitnessRosterId,
    pub(crate) witness_keys: BTreeMap<WitnessId, PublicKey>,
    pub(crate) recovery_policy_id: RecoveryPolicyId,
    pub(crate) recovery_keys: BTreeMap<RecoveryAuthorizerId, PublicKey>,
    pub(crate) recovery_threshold: usize,
    pub(crate) artifact_time_keys: BTreeMap<AnchorId, PublicKey>,
    pub(crate) auditor_keys: BTreeMap<String, PublicKey>,
    pub(crate) independent_role_key_ids: BTreeSet<KeyId>,
    pub(crate) max_checkpoint_future_skew: u64,
    /// The cold root's out-of-log enrolment of `bootstrap_key` for
    /// `log_id`, and every known revocation of it (w2a B2). Detached
    /// evidence: outside the configuration binding.
    pub(crate) bootstrap_enrolment: Option<SignedOperatorEnrolment>,
    pub(crate) bootstrap_enrolment_revocations: Vec<SignedOperatorEnrolment>,
    /// The cold root's verdict on each seal above, taken once at install
    /// so replay does not re-verify SLH-DSA signatures. The policy's keys
    /// and cold root do not change after construction.
    pub(crate) bootstrap_enrolment_sealed: bool,
    pub(crate) bootstrap_revocations_sealed: Vec<bool>,
}

#[derive(Clone, Debug)]
pub struct KeyLogPolicyConfig {
    /// The one authority role this log's keys sign for.
    pub role: AuthorityRole,
    /// The pinned SLH-DSA cold root that delegates seal keys.
    pub cold_root: SealPublicKey,
    pub log_id: LogId,
    pub authority_id: AuthorityId,
    pub bootstrap_key: PublicKey,
    pub operator_key: PublicKey,
    pub witness_roster_id: WitnessRosterId,
    pub witness_keys: BTreeMap<WitnessId, PublicKey>,
    pub recovery_policy_id: RecoveryPolicyId,
    pub recovery_keys: BTreeMap<RecoveryAuthorizerId, PublicKey>,
    pub recovery_threshold: usize,
    pub max_checkpoint_future_skew: u64,
}

impl KeyLogPolicy {
    pub fn new(config: KeyLogPolicyConfig) -> Result<Self> {
        let KeyLogPolicyConfig {
            role,
            cold_root,
            log_id,
            authority_id,
            bootstrap_key,
            operator_key,
            witness_roster_id,
            witness_keys,
            recovery_policy_id,
            recovery_keys,
            recovery_threshold,
            max_checkpoint_future_skew,
        } = config;
        if role.is_exempt() {
            return Err(KeyringError::RoleRefused);
        }
        if witness_keys.is_empty() || witness_keys.len() > MAX_WITNESS_SIGNATURES {
            return Err(KeyringError::InvalidWitnessActivation);
        }
        if recovery_keys.len() > MAX_RECOVERY_AUTHORIZATIONS
            || (recovery_keys.is_empty() && recovery_threshold != 0)
            || (!recovery_keys.is_empty()
                && (recovery_threshold == 0 || recovery_threshold > recovery_keys.len()))
        {
            return Err(KeyringError::InvalidAuthorizationSet);
        }
        let mut role_key_ids = BTreeSet::new();
        for key in std::iter::once(&bootstrap_key)
            .chain(std::iter::once(&operator_key))
            .chain(witness_keys.values())
            .chain(recovery_keys.values())
        {
            if !role_key_ids.insert(key.id()) {
                return Err(KeyringError::DuplicateIdentifier);
            }
        }
        Ok(Self {
            role,
            cold_root,
            log_id,
            authority_id,
            bootstrap_key,
            operator_key,
            witness_roster_id,
            witness_keys,
            recovery_policy_id,
            recovery_keys,
            recovery_threshold,
            artifact_time_keys: BTreeMap::new(),
            auditor_keys: BTreeMap::new(),
            independent_role_key_ids: role_key_ids,
            max_checkpoint_future_skew,
            bootstrap_enrolment: None,
            bootstrap_enrolment_revocations: Vec::new(),
            bootstrap_enrolment_sealed: false,
            bootstrap_revocations_sealed: Vec::new(),
        })
    }

    /// The authority role this log's keys sign for.
    #[must_use]
    pub fn role(&self) -> AuthorityRole {
        self.role
    }

    /// The pinned SLH-DSA cold root.
    #[must_use]
    pub fn cold_root(&self) -> &SealPublicKey {
        &self.cold_root
    }

    #[must_use]
    pub fn log_id(&self) -> &LogId {
        &self.log_id
    }

    #[must_use]
    pub fn authority_id(&self) -> &AuthorityId {
        &self.authority_id
    }

    #[must_use]
    pub fn operator_public_key(&self) -> &PublicKey {
        &self.operator_key
    }

    pub fn witness_threshold(&self) -> Result<usize> {
        self.witness_keys
            .len()
            .checked_div(2)
            .and_then(|half| half.checked_add(1))
            .ok_or(KeyringError::NumericRange)
    }

    #[must_use]
    pub fn witness_public_keys(&self) -> &BTreeMap<WitnessId, PublicKey> {
        &self.witness_keys
    }

    #[must_use]
    pub fn witness_public_key(&self, witness_id: &WitnessId) -> Option<&PublicKey> {
        self.witness_keys.get(witness_id)
    }

    #[must_use]
    pub fn witness_roster_id(&self) -> &WitnessRosterId {
        &self.witness_roster_id
    }

    pub fn witness_roster_binding(&self) -> Result<Hash> {
        #[derive(Serialize)]
        struct Binding<'a> {
            schema: &'static str,
            log_id: &'a LogId,
            authority_id: &'a AuthorityId,
            witness_roster_id: &'a WitnessRosterId,
            witness_threshold: usize,
            witness_keys: &'a BTreeMap<WitnessId, PublicKey>,
        }
        let canonical = chio_core_types::canonical_json_bytes(&Binding {
            schema: "chio.key-log.witness-roster-binding.v1",
            log_id: &self.log_id,
            authority_id: &self.authority_id,
            witness_roster_id: &self.witness_roster_id,
            witness_threshold: self.witness_threshold()?,
            witness_keys: &self.witness_keys,
        })?;
        Ok(chio_core_types::sha256(&canonical))
    }

    pub fn recovery_policy_binding(&self) -> Result<Hash> {
        #[derive(Serialize)]
        struct Binding<'a> {
            schema: &'static str,
            log_id: &'a LogId,
            authority_id: &'a AuthorityId,
            recovery_policy_id: &'a RecoveryPolicyId,
            recovery_threshold: usize,
            recovery_keys: &'a BTreeMap<RecoveryAuthorizerId, PublicKey>,
        }
        let canonical = chio_core_types::canonical_json_bytes(&Binding {
            schema: "chio.key-log.recovery-policy-binding.v1",
            log_id: &self.log_id,
            authority_id: &self.authority_id,
            recovery_policy_id: &self.recovery_policy_id,
            recovery_threshold: self.recovery_threshold,
            recovery_keys: &self.recovery_keys,
        })?;
        Ok(chio_core_types::sha256(&canonical))
    }

    pub fn configuration_binding(&self) -> Result<Hash> {
        #[derive(Serialize)]
        struct Binding<'a> {
            schema: &'static str,
            role: AuthorityRole,
            cold_root: &'a SealPublicKey,
            log_id: &'a LogId,
            authority_id: &'a AuthorityId,
            bootstrap_key: &'a PublicKey,
            operator_key: &'a PublicKey,
            witness_roster_binding: Hash,
            recovery_policy_binding: Hash,
            artifact_time_policy_binding: Hash,
            auditor_policy_binding: Hash,
            max_checkpoint_future_skew: u64,
        }
        let canonical = chio_core_types::canonical_json_bytes(&Binding {
            schema: "chio.key-log.configuration-binding.v1",
            role: self.role,
            cold_root: &self.cold_root,
            log_id: &self.log_id,
            authority_id: &self.authority_id,
            bootstrap_key: &self.bootstrap_key,
            operator_key: &self.operator_key,
            witness_roster_binding: self.witness_roster_binding()?,
            recovery_policy_binding: self.recovery_policy_binding()?,
            artifact_time_policy_binding: self.artifact_time_policy_binding()?,
            auditor_policy_binding: self.auditor_policy_binding()?,
            max_checkpoint_future_skew: self.max_checkpoint_future_skew,
        })?;
        Ok(chio_core_types::sha256(&canonical))
    }

    /// Install the cold root's enrolment of the bootstrap key and every
    /// known revocation of it, once. They are checked whenever a Genesis is
    /// authorized or replayed, not here.
    pub fn with_bootstrap_enrolment(
        mut self,
        enrolment: SignedOperatorEnrolment,
        revocations: Vec<SignedOperatorEnrolment>,
    ) -> Result<Self> {
        if self.bootstrap_enrolment.is_some() {
            return Err(KeyringError::DuplicateIdentifier);
        }
        self.bootstrap_enrolment_sealed = enrolment.verify(&self.cold_root).is_ok();
        self.bootstrap_revocations_sealed = revocations
            .iter()
            .map(|revocation| revocation.verify(&self.cold_root).is_ok())
            .collect();
        self.bootstrap_enrolment = Some(enrolment);
        self.bootstrap_enrolment_revocations = revocations;
        Ok(self)
    }

    /// Install the time roots once. Replacing them would leave obsolete
    /// lifecycle exclusions outside the configuration binding.
    pub fn with_artifact_time_roots(
        mut self,
        artifact_time_keys: BTreeMap<AnchorId, PublicKey>,
    ) -> Result<Self> {
        if !self.artifact_time_keys.is_empty()
            || artifact_time_keys.is_empty()
            || artifact_time_keys.len() > MAX_WITNESS_SIGNATURES
        {
            return Err(KeyringError::InvalidArtifactTimeEvidence);
        }
        for key in artifact_time_keys.values() {
            if !self.independent_role_key_ids.insert(key.id()) {
                return Err(KeyringError::DuplicateIdentifier);
            }
        }
        self.artifact_time_keys = artifact_time_keys;
        Ok(self)
    }

    pub fn with_auditor_roots(mut self, auditor_keys: BTreeMap<String, PublicKey>) -> Result<Self> {
        if auditor_keys.len() != 2 || !self.auditor_keys.is_empty() {
            return Err(KeyringError::StateInvariant(
                "production key-log policy requires exactly two auditor trust roots",
            ));
        }
        for (monitor_id, key) in &auditor_keys {
            crate::ipc::validate_service_identifier(monitor_id, "audit monitor identifier")?;
            if !self.independent_role_key_ids.insert(key.id()) {
                return Err(KeyringError::DuplicateIdentifier);
            }
        }
        self.auditor_keys = auditor_keys;
        Ok(self)
    }

    #[must_use]
    pub fn auditor_public_keys(&self) -> &BTreeMap<String, PublicKey> {
        &self.auditor_keys
    }

    #[must_use]
    pub fn auditor_public_key(&self, monitor_id: &str) -> Option<&PublicKey> {
        self.auditor_keys.get(monitor_id)
    }

    pub fn auditor_policy_binding(&self) -> Result<Hash> {
        #[derive(Serialize)]
        struct Binding<'a> {
            schema: &'static str,
            log_id: &'a LogId,
            authority_id: &'a AuthorityId,
            auditor_public_keys: &'a BTreeMap<String, PublicKey>,
        }
        let canonical = chio_core_types::canonical_json_bytes(&Binding {
            schema: "chio.key-log.auditor-policy-binding.v1",
            log_id: &self.log_id,
            authority_id: &self.authority_id,
            auditor_public_keys: &self.auditor_keys,
        })?;
        Ok(chio_core_types::sha256(&canonical))
    }

    pub fn artifact_time_verifier(
        &self,
        clock: std::sync::Arc<dyn Clock>,
        max_future_skew: u64,
    ) -> Result<ArtifactTimeVerifier> {
        ArtifactTimeVerifier::new(
            self.artifact_time_keys.clone(),
            self.artifact_time_policy_binding()?,
            clock,
            max_future_skew,
        )
    }

    pub(crate) fn artifact_time_key(&self, anchor_id: &AnchorId) -> Option<&PublicKey> {
        self.artifact_time_keys.get(anchor_id)
    }

    pub fn validate_checkpoint_time(&self, issued_at: u64, now: u64) -> Result<()> {
        let latest = now
            .checked_add(self.max_checkpoint_future_skew)
            .ok_or(KeyringError::NumericRange)?;
        if issued_at > latest {
            return Err(KeyringError::InvalidTimeOrdering);
        }
        Ok(())
    }

    pub(crate) fn artifact_time_policy_binding(&self) -> Result<Hash> {
        #[derive(Serialize)]
        struct Binding<'a> {
            schema: &'static str,
            log_id: &'a LogId,
            authority_id: &'a AuthorityId,
            trust_roots: &'a BTreeMap<AnchorId, PublicKey>,
        }
        let canonical = chio_core_types::canonical_json_bytes(&Binding {
            schema: "chio.key-log.artifact-time-policy.v1",
            log_id: &self.log_id,
            authority_id: &self.authority_id,
            trust_roots: &self.artifact_time_keys,
        })?;
        Ok(chio_core_types::sha256(&canonical))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyStatus {
    Active,
    Pending,
    VerificationOnly,
    /// Stopped by the recovery quorum until a sealed `Recover`.
    Suspended,
    Retired,
    Revoked,
}

impl KeyStatus {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Pending => "pending",
            Self::VerificationOnly => "verification-only",
            Self::Suspended => "suspended",
            Self::Retired => "retired",
            Self::Revoked => "revoked",
        }
    }
}

impl std::fmt::Display for KeyStatus {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyRecord {
    pub key_id: KeyId,
    pub public_key: PublicKey,
    pub status: KeyStatus,
    pub activated_at: u64,
    /// The tree size from which the key verifies artifacts. Absent for a key
    /// that never became active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activated_position: Option<LogPosition>,
    /// Time the key stopped signing on a rotation or an abort. A
    /// rotation-replaced key verifies artifacts anchored before it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deactivated_at: Option<u64>,
    /// The tree size that first includes the `Retire`, `Revoke`, `Suspend`
    /// or abort that deactivated the key. The key verifies no artifact
    /// anchored at or after it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deactivated_position: Option<LogPosition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_until: Option<u64>,
}

impl KeyRecord {
    /// The position rule of master plan 5.1 rule 1, with the time window of
    /// a rotation-replaced key: the key verifies an artifact anchored at
    /// `position` and `anchored_at` iff
    /// `activated_position <= position < deactivated_position`,
    /// `activated_at <= anchored_at`, and, after a rotation,
    /// `anchored_at < min(deactivated_at, verify_until)`. A pending key never
    /// verifies.
    ///
    /// The bound comes from the lifecycle state. `Retire`, `Revoke` and
    /// `Suspend` set no `deactivated_at`. Their bound is the position of the
    /// deactivating event. A key in one of those states that has no
    /// deactivation position verifies nothing.
    #[must_use]
    pub fn verifies_at(&self, position: LogPosition, anchored_at: u64) -> bool {
        let deactivation_bound = match self.status {
            KeyStatus::Pending => return false,
            KeyStatus::Active | KeyStatus::VerificationOnly => self.deactivated_position,
            KeyStatus::Suspended | KeyStatus::Retired | KeyStatus::Revoked => {
                match self.deactivated_position {
                    Some(deactivated) => Some(deactivated),
                    None => return false,
                }
            }
        };
        let in_positions = self
            .activated_position
            .is_some_and(|activated| activated <= position)
            && deactivation_bound.is_none_or(|deactivated| position < deactivated);
        let in_rotation_window = match self.deactivated_at {
            // A rotation must record both boundaries. An omitted cutoff
            // cannot restore an unrestricted verification window.
            None => self.status != KeyStatus::VerificationOnly,
            Some(deactivated) => {
                anchored_at < deactivated
                    && self.verify_until.is_some_and(|until| anchored_at < until)
            }
        };
        in_positions && anchored_at >= self.activated_at && in_rotation_window
    }
}

/// How final a key's last status change is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatusSeal {
    /// The key's status never changed after it became usable.
    Unchanged,
    /// The status changed at a position no sealed head covers yet; a sealed
    /// head that disagrees can still drop the change.
    PendingSeal(LogPosition),
    /// A sealed head covers the status change.
    Sealed(LogPosition),
}

/// A key's status and how final it is, as `chio key inspect` reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyStatusReport {
    pub status: KeyStatus,
    pub seal: StatusSeal,
}

impl std::fmt::Display for KeyStatusReport {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.seal {
            StatusSeal::Unchanged => write!(formatter, "{}", self.status),
            StatusSeal::PendingSeal(_) => write!(formatter, "{}, pending seal", self.status),
            StatusSeal::Sealed(_) => write!(formatter, "{}, sealed", self.status),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VerifiedActivation {
    committed_at: u64,
    signing_epoch: u64,
    checkpoint_sequence: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WitnessedActivationSet {
    // A history can only authorize replay under the trust policy that
    // authenticated its checkpoints, even when no key was rotated.
    configuration_binding: Hash,
    activations: BTreeMap<EventId, VerifiedActivation>,
    tree_size: u64,
    final_root: Option<Hash>,
    last_event_hash: Option<Hash>,
}

impl WitnessedActivationSet {
    #[must_use]
    pub fn tree_size(&self) -> u64 {
        self.tree_size
    }

    #[must_use]
    pub fn activation_count(&self) -> usize {
        self.activations.len()
    }

    pub fn verify_complete(
        events: &[SignedKeyLogEvent],
        checkpoints: &[SignedKeyLogCheckpoint],
        activation_commits: &[SignedKeyActivationCommit],
        policy: &KeyLogPolicy,
    ) -> Result<Self> {
        Self::verify_history(events, checkpoints, activation_commits, policy)
    }

    fn verify_history(
        history: &[impl HistoryEntry],
        checkpoints: &[SignedKeyLogCheckpoint],
        activation_commits: &[SignedKeyActivationCommit],
        policy: &KeyLogPolicy,
    ) -> Result<Self> {
        if history.len() != checkpoints.len() || activation_commits.len() > history.len() {
            return Err(KeyringError::InvalidWitnessActivation);
        }
        let configuration_binding = policy.configuration_binding()?;
        if history.is_empty() {
            // The count check above also excludes commits for an empty log.
            return Ok(Self {
                configuration_binding,
                activations: BTreeMap::new(),
                tree_size: 0,
                final_root: None,
                last_event_hash: None,
            });
        }

        let mut leaves = Vec::with_capacity(history.len());
        let mut candidate = KeyEventTip::default();
        for (index, entry) in history.iter().enumerate() {
            let leaf = entry.as_leaf();
            if let Some(event) = leaf.key_event() {
                let sequence = u64::try_from(index).map_err(|_| KeyringError::NumericRange)?;
                candidate.check(event, sequence, policy)?;
                candidate.advance(event)?;
            } else if index == 0 {
                return Err(KeyringError::StateInvariant("genesis must be first"));
            }
            leaves.push(leaf.merkle_leaf_input()?);
        }

        // One tree over every leaf; each checkpoint's root is a prefix root
        // of it, so the check is linear in the log, not quadratic.
        let tree = chio_core_types::MerkleTree::from_leaves(&leaves)?;
        let mut previous_checkpoint_hash = None;
        let mut previous_checkpoint_time = None;
        let mut checkpoint_indices = BTreeMap::new();
        for (index, checkpoint) in checkpoints.iter().enumerate() {
            let sequence = u64::try_from(index).map_err(|_| KeyringError::NumericRange)?;
            let tree_size = LogPosition::including_sequence(sequence)?.tree_size();
            let root = tree.prefix_root(index.checked_add(1).ok_or(KeyringError::NumericRange)?)?;
            checkpoint.validate(crate::KeyLogCheckpointExpectation {
                log_id: &policy.log_id,
                sequence,
                tree_size,
                root: &root,
                previous_checkpoint_hash: previous_checkpoint_hash.as_ref(),
                last_issued_at: previous_checkpoint_time,
            })?;
            checkpoint.verify_operator(&policy.operator_key)?;
            let leaf = history
                .get(index)
                .ok_or(KeyringError::NumericRange)?
                .as_leaf();
            if leaf
                .key_event()
                .is_some_and(|event| checkpoint.body.issued_at < event.body.issued_at)
            {
                return Err(KeyringError::InvalidTimeOrdering);
            }
            let hash = checkpoint.checkpoint_hash()?;
            if checkpoint_indices.insert(hash.to_string(), index).is_some() {
                return Err(KeyringError::DuplicateIdentifier);
            }
            previous_checkpoint_hash = Some(hash);
            previous_checkpoint_time = Some(checkpoint.body.issued_at);
        }

        let mut activations = BTreeMap::new();
        let mut previous_activation_index = None;
        let mut previous_activation_time = None;
        for (position, commit) in activation_commits.iter().enumerate() {
            commit.verify_operator(&policy.operator_key)?;
            if commit.body.log_id != policy.log_id {
                return Err(KeyringError::IdentityMismatch);
            }
            let expected_epoch = u64::try_from(position)
                .map_err(|_| KeyringError::NumericRange)?
                .checked_add(1)
                .ok_or(KeyringError::NumericRange)?;
            if commit.body.signing_epoch != expected_epoch {
                return Err(KeyringError::InvalidWitnessActivation);
            }
            let checkpoint_index = *checkpoint_indices
                .get(&commit.body.checkpoint_hash.to_string())
                .ok_or(KeyringError::InvalidWitnessActivation)?;
            if previous_activation_index.is_some_and(|previous| checkpoint_index <= previous) {
                return Err(KeyringError::InvalidWitnessActivation);
            }
            // A commit names an absolute checkpoint. A quorum leaf at that
            // position can never activate a key, even if a rotation follows it.
            let event = history
                .get(checkpoint_index)
                .and_then(|entry| entry.as_leaf().key_event())
                .ok_or(KeyringError::InvalidWitnessActivation)?;
            if commit.body.event_id != event.body.event_id
                || !matches!(
                    event.body.operation,
                    KeyLogOperation::Rotate { .. } | KeyLogOperation::Recover { .. }
                )
            {
                return Err(KeyringError::InvalidWitnessActivation);
            }
            let checkpoint = checkpoints
                .get(checkpoint_index)
                .ok_or(KeyringError::NumericRange)?;
            let mut witnessed_checkpoint = checkpoint.clone();
            witnessed_checkpoint
                .witness_signatures
                .clone_from(&commit.witness_signatures);
            witnessed_checkpoint.verify_witnesses(&policy.witness_keys)?;
            if commit.body.checkpoint_sequence != checkpoint.body.checkpoint_sequence
                || commit.body.tree_size != checkpoint.body.tree_size
                || commit.body.root_hash != checkpoint.body.root_hash
                || commit.body.event_leaf_hash != event.merkle_leaf_hash()?
            {
                return Err(KeyringError::InvalidWitnessActivation);
            }
            if commit.body.committed_at < checkpoint.body.issued_at
                || previous_activation_time
                    .is_some_and(|previous| commit.body.committed_at < previous)
            {
                return Err(KeyringError::InvalidTimeOrdering);
            }
            if activations
                .insert(
                    event.body.event_id.clone(),
                    VerifiedActivation {
                        committed_at: commit.body.committed_at,
                        signing_epoch: commit.body.signing_epoch,
                        checkpoint_sequence: commit.body.checkpoint_sequence,
                    },
                )
                .is_some()
            {
                return Err(KeyringError::DuplicateIdentifier);
            }
            previous_activation_index = Some(checkpoint_index);
            previous_activation_time = Some(commit.body.committed_at);
        }

        let final_root = tree.root();
        Ok(Self {
            configuration_binding,
            activations,
            tree_size: u64::try_from(history.len()).map_err(|_| KeyringError::NumericRange)?,
            final_root: Some(final_root),
            last_event_hash: candidate.body_hash,
        })
    }

    pub(crate) fn get(&self, event_id: &EventId) -> Option<&VerifiedActivation> {
        self.activations.get(event_id)
    }

    fn verify_event_binding(&self, events: &[&SignedKeyLogEvent]) -> Result<()> {
        if u64::try_from(events.len()).map_err(|_| KeyringError::NumericRange)? != self.tree_size {
            return Err(KeyringError::InvalidWitnessActivation);
        }
        if events.is_empty() {
            if self.final_root.is_none() && self.last_event_hash.is_none() {
                return Ok(());
            }
            return Err(KeyringError::InvalidWitnessActivation);
        }
        let leaves = events
            .iter()
            .map(|event| event.merkle_leaf_input())
            .collect::<Result<Vec<_>>>()?;
        let final_root = chio_core_types::MerkleTree::from_leaves(&leaves)?.root();
        let last_event_hash = events
            .last()
            .ok_or(KeyringError::InvalidWitnessActivation)?
            .event_hash()?;
        if self.final_root != Some(final_root) || self.last_event_hash != Some(last_event_hash) {
            return Err(KeyringError::InvalidWitnessActivation);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyLogState {
    keys: BTreeMap<KeyId, KeyRecord>,
    /// The key that signs: active, or suspended until a sealed `Recover`.
    current_key_id: Option<KeyId>,
    pending_key_id: Option<KeyId>,
    pending_event_id: Option<EventId>,
    signing_epoch: u64,
    artifact_time_policy_binding: Hash,
    tree_size: LogPosition,
    /// The highest position a verified seal covers, set by the retained
    /// store or verifier after it verifies its stored seals.
    sealed_through: Option<LogPosition>,
    /// The pin of the sealed head at [`Self::sealed_through`].
    sealed_head: Option<KeyLogPin>,
    /// Position of a `Recover` that waits for a seal. Until a sealed head
    /// covers it the event has no effect, and the log takes no further
    /// event.
    unsealed_recover: Option<LogPosition>,
    /// Body digest of the last authenticated key event, across any quorum
    /// leaves after it: the next event's `previous_event_hash`.
    key_event_tip: Option<Hash>,
}

impl KeyLogState {
    /// Reconstruct state from the same events and policy used for checkpoint
    /// verification. A policy change requires fresh history verification.
    /// With no verified seal a `Recover` stays without effect.
    pub fn replay<'a>(
        events: impl IntoIterator<Item = &'a SignedKeyLogEvent>,
        witnessed_activations: &WitnessedActivationSet,
        policy: &KeyLogPolicy,
    ) -> Result<Self> {
        Self::replay_sealed(events, witnessed_activations, policy, None)
    }

    /// [`Self::replay`] with `sealed_through`, the highest position the
    /// caller's verified seals over this same history cover. A `Recover` at
    /// or before it takes effect.
    pub(crate) fn replay_sealed<'a>(
        events: impl IntoIterator<Item = &'a SignedKeyLogEvent>,
        witnessed_activations: &WitnessedActivationSet,
        policy: &KeyLogPolicy,
        sealed_through: Option<SealedHead>,
    ) -> Result<Self> {
        if witnessed_activations.configuration_binding != policy.configuration_binding()? {
            return Err(KeyringError::InvalidWitnessActivation);
        }
        let events = events.into_iter().collect::<Vec<_>>();
        witnessed_activations.verify_event_binding(&events)?;
        Self::replay_verified(
            events.into_iter().map(KeyLogHistoryLeaf::KeyEvent),
            witnessed_activations,
            policy,
            sealed_through,
        )
    }

    // Call only with the exact history and policy that produced the
    // checkpoint and activation evidence. Recheck all event authorizations.
    fn replay_verified<'a>(
        leaves: impl IntoIterator<Item = KeyLogHistoryLeaf<'a>>,
        witnessed_activations: &WitnessedActivationSet,
        policy: &KeyLogPolicy,
        sealed: Option<SealedHead>,
    ) -> Result<Self> {
        let sealed_through = sealed.as_ref().map(SealedHead::position);
        let mut state = Self {
            keys: BTreeMap::new(),
            current_key_id: None,
            pending_key_id: None,
            pending_event_id: None,
            signing_epoch: 0,
            artifact_time_policy_binding: policy.artifact_time_policy_binding()?,
            tree_size: LogPosition::from_tree_size(0),
            sealed_through: None,
            sealed_head: None,
            unsealed_recover: None,
            key_event_tip: None,
        };
        let mut seen_event_ids = BTreeSet::new();
        let mut introduced_key_ids = BTreeSet::new();
        let mut used_activations = BTreeSet::new();
        let mut authenticated = KeyEventTip::default();

        for leaf in leaves {
            let expected_sequence = state.tree_size.tree_size();
            let position = LogPosition::including_sequence(expected_sequence)?;
            let Some(event) = leaf.key_event() else {
                if state.current_key_id.is_none()
                    || state.unsealed_recover.is_some()
                    || state.is_suspended()?
                {
                    return Err(KeyringError::StateInvariant(
                        "quorum leaf requires an active log",
                    ));
                }
                state.tree_size = position;
                continue;
            };
            authenticated.check(event, expected_sequence, policy)?;
            if !seen_event_ids.insert(event.body.event_id.clone()) {
                return Err(KeyringError::DuplicateIdentifier);
            }
            if policy.independent_role_key_ids.contains(&event.body.key_id) {
                return Err(KeyringError::StateInvariant(
                    "lifecycle key overlaps an independent trust role",
                ));
            }
            if state.unsealed_recover.is_some() {
                return Err(KeyringError::StateInvariant(
                    "an unsealed recover blocks the log until a sealed head covers it",
                ));
            }
            if state.is_suspended()?
                && !matches!(event.body.operation, KeyLogOperation::Recover { .. })
            {
                return Err(KeyringError::StateInvariant(
                    "a suspended log accepts only a sealed recover",
                ));
            }
            match &event.body.operation {
                KeyLogOperation::Genesis { role } => {
                    if *role != policy.role {
                        return Err(KeyringError::RoleRefused);
                    }
                    if expected_sequence != 0 || state.current_key_id.is_some() {
                        return Err(KeyringError::StateInvariant("genesis must be first"));
                    }
                    policy.verify_genesis_enrolment(&event.body)?;
                    event.verify_genesis(&policy.bootstrap_key)?;
                    introduce_key(&mut introduced_key_ids, event.body.key_id)?;
                    state.keys.insert(
                        event.body.key_id,
                        KeyRecord {
                            key_id: event.body.key_id,
                            public_key: event.body.public_key.clone(),
                            status: KeyStatus::Active,
                            activated_at: event.body.effective_at,
                            activated_position: Some(position),
                            deactivated_at: None,
                            deactivated_position: None,
                            verify_until: None,
                        },
                    );
                    state.current_key_id = Some(event.body.key_id);
                }
                KeyLogOperation::Rotate {
                    previous_key_id,
                    witness_roster_id,
                    witness_roster_binding,
                } => {
                    ensure_no_pending(&state)?;
                    let active = state.active_signing_key()?;
                    if active.key_id != *previous_key_id
                        || witness_roster_id != &policy.witness_roster_id
                        || *witness_roster_binding != policy.witness_roster_binding()?
                    {
                        return Err(KeyringError::StateInvariant(
                            "rotation does not name active key and configured roster",
                        ));
                    }
                    event.verify_rotation(&active.public_key)?;
                    introduce_key(&mut introduced_key_ids, event.body.key_id)?;
                    state.insert_pending(event)?;
                    if let Some(activation) = witnessed_activations.get(&event.body.event_id) {
                        state.apply_rotation_activation(event, activation, position)?;
                        used_activations.insert(event.body.event_id.clone());
                    }
                }
                KeyLogOperation::Suspend {
                    recovery_policy_id,
                    recovery_policy_binding,
                } => {
                    let current = state.active_signing_key()?.clone();
                    if recovery_policy_id != &policy.recovery_policy_id
                        || *recovery_policy_binding != policy.recovery_policy_binding()?
                    {
                        return Err(KeyringError::InvalidAuthorizationSet);
                    }
                    if event.body.key_id != current.key_id
                        || event.body.public_key != current.public_key
                    {
                        return Err(KeyringError::StateInvariant(
                            "suspend does not name the current key",
                        ));
                    }
                    event.verify_recovery(&policy.recovery_keys, policy.recovery_threshold)?;
                    state.deactivate(&current.key_id, KeyStatus::Suspended, position)?;
                    // The pending rotation was authorised by the key now in
                    // doubt, so it ends with the suspension.
                    if let Some(pending_key_id) = state.pending_key_id.take() {
                        state.deactivate(&pending_key_id, KeyStatus::Retired, position)?;
                        let pending = state
                            .keys
                            .get_mut(&pending_key_id)
                            .ok_or(KeyringError::UnknownKey)?;
                        pending.deactivated_at = Some(event.body.effective_at);
                        state.pending_event_id = None;
                    }
                }
                KeyLogOperation::Recover {
                    previous_key_id,
                    witness_roster_id,
                    witness_roster_binding,
                    recovery_policy_id,
                    recovery_policy_binding,
                } => {
                    if witness_roster_id != &policy.witness_roster_id
                        || *witness_roster_binding != policy.witness_roster_binding()?
                        || recovery_policy_id != &policy.recovery_policy_id
                        || *recovery_policy_binding != policy.recovery_policy_binding()?
                        || state.current_key()?.key_id != *previous_key_id
                    {
                        return Err(KeyringError::StateInvariant(
                            "recovery policy, roster, or prior key mismatch",
                        ));
                    }
                    event.verify_recovery(&policy.recovery_keys, policy.recovery_threshold)?;
                    introduce_key(&mut introduced_key_ids, event.body.key_id)?;
                    // A `Recover` takes effect only under a verified seal
                    // that covers it. Without one it is retained without
                    // effect: the current key stays as it is, and the log
                    // takes no further event. No activation may name it.
                    if witnessed_activations.get(&event.body.event_id).is_some() {
                        return Err(KeyringError::InvalidWitnessActivation);
                    }
                    if sealed_through.is_some_and(|sealed| position <= sealed) {
                        state.apply_sealed_recover(event, position)?;
                    } else {
                        state.unsealed_recover = Some(position);
                    }
                }
                KeyLogOperation::AbortRotation {
                    previous_key_id,
                    recovery_policy_id,
                    recovery_policy_binding,
                } => {
                    let active = state.active_signing_key()?.clone();
                    let pending_key_id = state
                        .pending_key_id
                        .ok_or(KeyringError::StateInvariant("no pending rotation to abort"))?;
                    let pending = state
                        .keys
                        .get(&pending_key_id)
                        .ok_or(KeyringError::UnknownKey)?
                        .clone();
                    if *previous_key_id != active.key_id
                        || event.body.key_id != pending.key_id
                        || event.body.public_key != pending.public_key
                    {
                        return Err(KeyringError::StateInvariant(
                            "abort does not bind active and pending keys",
                        ));
                    }
                    if let Some(recovery_policy_id) = recovery_policy_id {
                        if recovery_policy_id != &policy.recovery_policy_id {
                            return Err(KeyringError::InvalidAuthorizationSet);
                        }
                        if *recovery_policy_binding != Some(policy.recovery_policy_binding()?) {
                            return Err(KeyringError::InvalidAuthorizationSet);
                        }
                        event.verify_recovery(&policy.recovery_keys, policy.recovery_threshold)?;
                    } else {
                        if recovery_policy_binding.is_some() {
                            return Err(KeyringError::InvalidAuthorizationSet);
                        }
                        event.verify_dual_key_authorization(
                            &active.public_key,
                            &pending.public_key,
                        )?;
                    }
                    state.deactivate(&pending_key_id, KeyStatus::Retired, position)?;
                    let pending = state
                        .keys
                        .get_mut(&pending_key_id)
                        .ok_or(KeyringError::UnknownKey)?;
                    pending.deactivated_at = Some(event.body.effective_at);
                    state.pending_key_id = None;
                    state.pending_event_id = None;
                }
                KeyLogOperation::Retire | KeyLogOperation::Revoke => {
                    ensure_no_pending(&state)?;
                    let active = state.active_signing_key()?.clone();
                    if event.body.key_id == active.key_id {
                        return Err(KeyringError::StateInvariant(
                            "active key cannot be retired or revoked without recovery",
                        ));
                    }
                    event.verify_active_key_authorization(&active.public_key)?;
                    let target = state.key(&event.body.key_id)?;
                    if target.public_key != event.body.public_key {
                        return Err(KeyringError::KeyIdMismatch);
                    }
                    let status = if matches!(event.body.operation, KeyLogOperation::Retire) {
                        KeyStatus::Retired
                    } else {
                        KeyStatus::Revoked
                    };
                    // Retire ends a verification-only key; revoke may also
                    // escalate a retired one. Nothing reinstates a key or
                    // downgrades a revocation.
                    if !matches!(
                        (target.status, status),
                        (KeyStatus::VerificationOnly, _) | (KeyStatus::Retired, KeyStatus::Revoked)
                    ) {
                        return Err(KeyringError::StateInvariant(
                            "retire or revoke does not follow the key's lifecycle",
                        ));
                    }
                    state.deactivate(&event.body.key_id, status, position)?;
                }
            }

            authenticated.advance(event)?;
            state.tree_size = position;
        }
        if state.tree_size.tree_size() != witnessed_activations.tree_size
            || authenticated.body_hash != witnessed_activations.last_event_hash
        {
            return Err(KeyringError::InvalidWitnessActivation);
        }
        state.key_event_tip = authenticated.body_hash;
        if sealed_through.is_some_and(|sealed| sealed > state.tree_size) {
            return Err(KeyringError::SealRejected(
                "sealed position is beyond the replayed log",
            ));
        }
        state.sealed_through = sealed_through;
        if let Some(sealed) = &sealed {
            let epoch = witnessed_activations
                .activations
                .values()
                .filter(|activation| activation.checkpoint_sequence <= sealed.checkpoint_sequence())
                .count();
            state.sealed_head =
                Some(sealed.pin(u64::try_from(epoch).map_err(|_| KeyringError::NumericRange)?));
        }

        let active_count = state
            .keys
            .values()
            .filter(|record| record.status == KeyStatus::Active)
            .count();
        let current_honoured = match state.current_key()?.status {
            KeyStatus::Active => active_count == 1,
            KeyStatus::Suspended => active_count == 0,
            _ => false,
        };
        if !current_honoured {
            return Err(KeyringError::StateInvariant(
                "replay must end with one active key, or none after a suspend",
            ));
        }
        if used_activations.len() != witnessed_activations.activations.len() {
            return Err(KeyringError::InvalidWitnessActivation);
        }
        Ok(state)
    }

    /// The key that signs now. [`KeyringError::Suspended`] while the
    /// recovery quorum has suspended it.
    pub fn active_signing_key(&self) -> Result<&KeyRecord> {
        let record = self.current_key()?;
        match record.status {
            KeyStatus::Active => Ok(record),
            KeyStatus::Suspended => Err(KeyringError::Suspended),
            _ => Err(KeyringError::StateInvariant(
                "active selector names a non-active key",
            )),
        }
    }

    /// The selector's key, active or suspended.
    pub fn current_key(&self) -> Result<&KeyRecord> {
        let key_id = self
            .current_key_id
            .ok_or(KeyringError::StateInvariant("active key is absent"))?;
        self.keys.get(&key_id).ok_or(KeyringError::UnknownKey)
    }

    /// Whether the recovery quorum has suspended the current key.
    pub fn is_suspended(&self) -> Result<bool> {
        Ok(match self.current_key_id {
            None => false,
            Some(_) => self.current_key()?.status == KeyStatus::Suspended,
        })
    }

    #[must_use]
    pub fn pending_rotation_key(&self) -> Option<&KeyRecord> {
        self.pending_key_id
            .and_then(|key_id| self.keys.get(&key_id))
    }

    pub fn key(&self, key_id: &KeyId) -> Result<&KeyRecord> {
        self.keys.get(key_id).ok_or(KeyringError::UnknownKey)
    }

    #[must_use]
    pub fn signing_epoch(&self) -> u64 {
        self.signing_epoch
    }

    /// The tree size of the replayed log.
    #[must_use]
    pub fn tree_size(&self) -> LogPosition {
        self.tree_size
    }

    /// Body digest of the last authenticated key event, across any quorum
    /// leaves after it: what the next event names as `previous_event_hash`.
    #[must_use]
    pub fn authenticated_key_event_tip(&self) -> Option<Hash> {
        self.key_event_tip
    }

    /// The highest position a verified seal covers, or `None` when no
    /// retained seal verifies.
    #[must_use]
    pub fn sealed_through(&self) -> Option<LogPosition> {
        self.sealed_through
    }

    /// Position of a `Recover` that waits for a seal, if any.
    #[must_use]
    pub fn unsealed_recover(&self) -> Option<LogPosition> {
        self.unsealed_recover
    }

    /// The key's status and whether a sealed head covers its last change:
    /// "revoked, pending seal" against "revoked, sealed".
    pub fn status_report(&self, key_id: &KeyId) -> Result<KeyStatusReport> {
        let record = self.key(key_id)?;
        let seal = match record.deactivated_position {
            None => StatusSeal::Unchanged,
            Some(changed) if self.sealed_through.is_some_and(|sealed| changed <= sealed) => {
                StatusSeal::Sealed(changed)
            }
            Some(changed) => StatusSeal::PendingSeal(changed),
        };
        Ok(KeyStatusReport {
            status: record.status,
            seal,
        })
    }

    /// Without a current time only active keys can grant live authority.
    #[must_use]
    pub fn witnessed_verification_keys(&self) -> Vec<KeyRecord> {
        self.keys
            .values()
            .filter(|record| record.status == KeyStatus::Active)
            .cloned()
            .collect()
    }

    /// Current live authority, separate from time-anchored historical evidence.
    /// Verification deadlines are exclusive and cannot be omitted on old keys.
    #[must_use]
    pub fn witnessed_verification_keys_at(&self, now: u64) -> Vec<KeyRecord> {
        self.keys
            .values()
            .filter(|record| {
                now >= record.activated_at
                    && match record.status {
                        KeyStatus::Active => true,
                        KeyStatus::VerificationOnly => {
                            record.verify_until.is_some_and(|until| now < until)
                        }
                        KeyStatus::Pending
                        | KeyStatus::Suspended
                        | KeyStatus::Retired
                        | KeyStatus::Revoked => false,
                    }
            })
            .cloned()
            .collect()
    }

    #[must_use]
    pub fn pending_event_id(&self) -> Option<&EventId> {
        self.pending_event_id.as_ref()
    }

    /// Judges `key_id` for an artifact at the key-log position its trusted
    /// time anchor names (master plan 5.1 rule 1), not at "now". A retired,
    /// revoked or suspended key still verifies artifacts anchored before its
    /// deactivation event. An anchor beyond the replayed log is refused.
    ///
    /// A position a verified seal covers yields
    /// [`KeyStatusVerification::KeyStatusArchiveVerified`] with the sealed
    /// head's pin. Any other yields
    /// [`KeyStatusVerification::SignatureVerified`], with every status
    /// change after [`Self::sealed_through`] provisional. Either proves only
    /// the key's status, never the artifact's own inclusion in a sealed log.
    pub fn verification_key_for_artifact(
        &self,
        key_id: &KeyId,
        artifact_hash: &Hash,
        time_evidence: &ArtifactTimeEvidence,
    ) -> Result<KeyStatusVerification> {
        if time_evidence.artifact_hash() != *artifact_hash
            || time_evidence.policy_binding() != self.artifact_time_policy_binding
        {
            return Err(KeyringError::InvalidArtifactTimeEvidence);
        }
        let position = time_evidence.position();
        if position > self.tree_size {
            return Err(KeyringError::InvalidArtifactTimeEvidence);
        }
        let record = self.key(key_id)?;
        if !record.verifies_at(position, time_evidence.anchored_at()) {
            return Err(KeyringError::InvalidArtifactTimeEvidence);
        }
        // A sealed head at or after the anchor fixes every event up to it.
        // A later event can only narrow a key's window, so it cannot turn
        // this verdict.
        if let (Some(sealed), Some(sealed_head)) = (self.sealed_through, &self.sealed_head) {
            if position <= sealed {
                return Ok(KeyStatusVerification::KeyStatusArchiveVerified {
                    key: VerifiedKey::new(record.clone(), position, None),
                    sealed_head: sealed_head.clone(),
                });
            }
        }
        Ok(KeyStatusVerification::SignatureVerified(VerifiedKey::new(
            record.clone(),
            position,
            Some(
                self.sealed_through
                    .unwrap_or(LogPosition::from_tree_size(0)),
            ),
        )))
    }

    fn insert_pending(&mut self, event: &SignedKeyLogEvent) -> Result<()> {
        if self.keys.contains_key(&event.body.key_id) {
            return Err(KeyringError::DuplicateIdentifier);
        }
        self.keys.insert(
            event.body.key_id,
            KeyRecord {
                key_id: event.body.key_id,
                public_key: event.body.public_key.clone(),
                status: KeyStatus::Pending,
                activated_at: 0,
                activated_position: None,
                deactivated_at: None,
                deactivated_position: None,
                verify_until: None,
            },
        );
        self.pending_key_id = Some(event.body.key_id);
        self.pending_event_id = Some(event.body.event_id.clone());
        Ok(())
    }

    /// Sets `status` and keeps the earliest deactivation position.
    fn deactivate(
        &mut self,
        key_id: &KeyId,
        status: KeyStatus,
        position: LogPosition,
    ) -> Result<()> {
        let record = self.keys.get_mut(key_id).ok_or(KeyringError::UnknownKey)?;
        record.status = status;
        record.deactivated_position = Some(
            record
                .deactivated_position
                .map_or(position, |earlier| earlier.min(position)),
        );
        Ok(())
    }

    /// A sealed `Recover`: the key in doubt is revoked at the earlier of its
    /// suspension and this position, and the recovered key becomes active.
    /// The signing epoch counts witnessed activation commits, which a
    /// `Recover` never has, so it stays.
    fn apply_sealed_recover(
        &mut self,
        event: &SignedKeyLogEvent,
        position: LogPosition,
    ) -> Result<()> {
        ensure_no_pending(self)?;
        let previous_key_id = self.current_key()?.key_id;
        self.deactivate(&previous_key_id, KeyStatus::Revoked, position)?;
        self.keys.insert(
            event.body.key_id,
            KeyRecord {
                key_id: event.body.key_id,
                public_key: event.body.public_key.clone(),
                status: KeyStatus::Active,
                activated_at: event.body.effective_at,
                activated_position: Some(position),
                deactivated_at: None,
                deactivated_position: None,
                verify_until: None,
            },
        );
        self.current_key_id = Some(event.body.key_id);
        Ok(())
    }

    fn apply_rotation_activation(
        &mut self,
        event: &SignedKeyLogEvent,
        activation: &VerifiedActivation,
        position: LogPosition,
    ) -> Result<()> {
        let next_epoch = self
            .signing_epoch
            .checked_add(1)
            .ok_or(KeyringError::NumericRange)?;
        if activation.signing_epoch != next_epoch {
            return Err(KeyringError::InvalidWitnessActivation);
        }
        let activation_time = activation.committed_at;
        let old_key_id = self
            .current_key_id
            .ok_or(KeyringError::StateInvariant("active key is absent"))?;
        let old = self
            .keys
            .get_mut(&old_key_id)
            .ok_or(KeyringError::UnknownKey)?;
        // A rotation is not a deactivation event: the old key keeps signing
        // until the activation commit, so it is bounded by time
        // (`deactivated_at`, `verify_until`), not by position.
        old.status = KeyStatus::VerificationOnly;
        old.deactivated_at = Some(activation_time);
        old.verify_until = event.body.verify_until;

        let pending = self
            .keys
            .get_mut(&event.body.key_id)
            .ok_or(KeyringError::UnknownKey)?;
        if pending.status != KeyStatus::Pending {
            return Err(KeyringError::StateInvariant(
                "activation target is not pending",
            ));
        }
        pending.status = KeyStatus::Active;
        pending.activated_at = activation_time;
        pending.activated_position = Some(position);
        self.current_key_id = Some(event.body.key_id);
        self.pending_key_id = None;
        self.pending_event_id = None;
        self.signing_epoch = next_epoch;
        Ok(())
    }
}

fn introduce_key(introduced: &mut BTreeSet<KeyId>, key_id: KeyId) -> Result<()> {
    if !introduced.insert(key_id) {
        return Err(KeyringError::DuplicateIdentifier);
    }
    Ok(())
}

fn ensure_no_pending(state: &KeyLogState) -> Result<()> {
    if state.pending_key_id.is_some() || state.pending_event_id.is_some() {
        return Err(KeyringError::StateInvariant(
            "pending rotation blocks this transition",
        ));
    }
    Ok(())
}
