use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use chio_core_types::{
    canonical_json_bytes, AuthorityRole, Hash, KeyId, MerkleTree, RoleSigner, Signature,
    Signer as _, SigningWrapper,
};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};

use crate::{
    AnchorId, ArtifactTimeAnchorBody, ArtifactTimeAnchorKind, CheckpointStage, Clock, EventId,
    KeyActivationCommitBody, KeyEnterpriseReceiptStage, KeyLogCheckpointBody, KeyLogHead,
    KeyLogPin, KeyLogPolicy, KeyLogState, KeyLogSyncResponse, KeyStatusVerification,
    KeyringArtifactSignature, KeyringError, Result, SealedKeyLogHead, SignedArtifactTimeAnchor,
    SignedKeyActivationCommit, SignedKeyEnterpriseReceipt, SignedKeyLogCheckpoint,
    SignedKeyLogEvent, SigningTopology, StoredCheckpoint, SystemClock, WitnessId, WitnessSignature,
    WitnessedActivationSet, ARTIFACT_TIME_ANCHOR_SCHEMA, KEY_ACTIVATION_COMMIT_SCHEMA,
    KEY_LOG_CHECKPOINT_SCHEMA,
};

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS keyring_policy_binding (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    witness_roster_binding TEXT NOT NULL,
    recovery_policy_binding TEXT NOT NULL,
    artifact_time_policy_binding TEXT NOT NULL,
    auditor_policy_binding TEXT NOT NULL,
    configuration_binding TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS key_events (
    sequence INTEGER PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    canonical_envelope BLOB NOT NULL CHECK (typeof(canonical_envelope) = 'blob' AND length(canonical_envelope) <= 1048576),
    event_hash TEXT NOT NULL,
    leaf_hash TEXT NOT NULL,
    operation TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS key_state (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    active_key_id TEXT NOT NULL,
    selector_suspended INTEGER NOT NULL CHECK (selector_suspended IN (0, 1)),
    pending_key_id TEXT,
    pending_event_id TEXT,
    signing_epoch INTEGER NOT NULL CHECK (signing_epoch >= 0),
    last_sequence INTEGER NOT NULL CHECK (last_sequence >= 0),
    last_event_hash TEXT NOT NULL,
    tree_size INTEGER NOT NULL CHECK (tree_size > 0),
    root_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS key_checkpoints (
    checkpoint_sequence INTEGER PRIMARY KEY,
    checkpoint_hash TEXT NOT NULL UNIQUE,
    tree_size INTEGER NOT NULL CHECK (tree_size > 0),
    root_hash TEXT NOT NULL,
    canonical_body BLOB NOT NULL CHECK (typeof(canonical_body) = 'blob' AND length(canonical_body) <= 1048576),
    operator_key_id TEXT NOT NULL,
    operator_signature TEXT NOT NULL,
    stage TEXT NOT NULL CHECK (stage IN ('pending', 'witnessed', 'activated'))
);
CREATE TABLE IF NOT EXISTS key_checkpoint_witnesses (
    checkpoint_hash TEXT NOT NULL,
    witness_id TEXT NOT NULL,
    signature TEXT NOT NULL,
    PRIMARY KEY (checkpoint_hash, witness_id),
    FOREIGN KEY (checkpoint_hash) REFERENCES key_checkpoints(checkpoint_hash) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS key_activations (
    event_id TEXT PRIMARY KEY,
    signing_epoch INTEGER NOT NULL UNIQUE CHECK (signing_epoch > 0),
    canonical_activation BLOB NOT NULL CHECK (typeof(canonical_activation) = 'blob' AND length(canonical_activation) <= 1048576)
);
CREATE TABLE IF NOT EXISTS key_enterprise_receipts (
    receipt_id TEXT PRIMARY KEY,
    transaction_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    event_sequence INTEGER NOT NULL CHECK (event_sequence >= 0),
    stage TEXT NOT NULL CHECK (stage IN ('pending', 'active')),
    canonical_envelope BLOB NOT NULL CHECK (typeof(canonical_envelope) = 'blob' AND length(canonical_envelope) <= 1048576),
    UNIQUE (transaction_id, stage),
    FOREIGN KEY (event_id) REFERENCES key_events(event_id)
);
CREATE TRIGGER IF NOT EXISTS key_enterprise_receipts_no_update
BEFORE UPDATE ON key_enterprise_receipts
BEGIN
    SELECT RAISE(ABORT, 'key enterprise receipts are append-only');
END;
CREATE TRIGGER IF NOT EXISTS key_enterprise_receipts_no_delete
BEFORE DELETE ON key_enterprise_receipts
BEGIN
    SELECT RAISE(ABORT, 'key enterprise receipts are append-only');
END;
CREATE TABLE IF NOT EXISTS key_artifact_signatures (
    artifact_hash TEXT PRIMARY KEY,
    key_id TEXT NOT NULL,
    signing_epoch INTEGER NOT NULL CHECK (signing_epoch >= 0),
    canonical_signature BLOB NOT NULL CHECK (typeof(canonical_signature) = 'blob' AND length(canonical_signature) <= 1048576)
);
CREATE TABLE IF NOT EXISTS key_artifact_time_anchors (
    artifact_hash TEXT PRIMARY KEY,
    canonical_anchor BLOB NOT NULL CHECK (typeof(canonical_anchor) = 'blob' AND length(canonical_anchor) <= 1048576),
    FOREIGN KEY (artifact_hash) REFERENCES key_artifact_signatures(artifact_hash) ON DELETE CASCADE
);
CREATE TRIGGER IF NOT EXISTS key_artifact_signatures_no_update
BEFORE UPDATE ON key_artifact_signatures
BEGIN
    SELECT RAISE(ABORT, 'key artifact signatures are append-only');
END;
CREATE TRIGGER IF NOT EXISTS key_artifact_signatures_no_delete
BEFORE DELETE ON key_artifact_signatures
BEGIN
    SELECT RAISE(ABORT, 'key artifact signatures are append-only');
END;
CREATE TRIGGER IF NOT EXISTS key_artifact_time_anchors_no_update
BEFORE UPDATE ON key_artifact_time_anchors
BEGIN
    SELECT RAISE(ABORT, 'key artifact time anchors are append-only');
END;
CREATE TRIGGER IF NOT EXISTS key_artifact_time_anchors_no_delete
BEFORE DELETE ON key_artifact_time_anchors
BEGIN
    SELECT RAISE(ABORT, 'key artifact time anchors are append-only');
END;
"#;

fn durable_state_exists(connection: &Connection) -> Result<bool> {
    Ok(connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM key_events UNION ALL SELECT 1 FROM key_state UNION ALL SELECT 1 FROM key_checkpoints UNION ALL SELECT 1 FROM key_activations UNION ALL SELECT 1 FROM key_enterprise_receipts UNION ALL SELECT 1 FROM key_artifact_signatures UNION ALL SELECT 1 FROM key_artifact_time_anchors LIMIT 1)",
        [],
        |row| row.get::<_, i64>(0),
    )? != 0)
}

fn selector_lock_path(database_path: &Path) -> PathBuf {
    let mut value = database_path.as_os_str().to_os_string();
    value.push(".chio-selector.lock");
    PathBuf::from(value)
}

fn acquire_selector_writer_lock(database_path: &Path) -> Result<File> {
    let lock_path = selector_lock_path(database_path);
    let mut create_options = OpenOptions::new();
    create_options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        create_options.mode(0o600);
    }
    let file = match create_options.open(&lock_path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            validate_selector_lock_path(&lock_path)?;
            OpenOptions::new().read(true).write(true).open(&lock_path)?
        }
        Err(error) => return Err(KeyringError::Io(error)),
    };
    validate_open_selector_lock(&lock_path, &file)?;
    file.try_lock().map_err(|error| match error {
        TryLockError::WouldBlock => KeyringError::StateInvariant(
            "another local key selector writer already owns the durable log",
        ),
        TryLockError::Error(error) => KeyringError::Io(error),
    })?;
    Ok(file)
}

fn validate_selector_lock_path(lock_path: &Path) -> Result<()> {
    let metadata = std::fs::symlink_metadata(lock_path)?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        return Err(KeyringError::StateInvariant(
            "key selector lock must be a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.nlink() != 1 || metadata.mode() & 0o077 != 0 {
            return Err(KeyringError::StateInvariant(
                "key selector lock must be private and singly linked",
            ));
        }
    }
    Ok(())
}

fn validate_open_selector_lock(lock_path: &Path, file: &File) -> Result<()> {
    validate_selector_lock_path(lock_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let path_metadata = std::fs::symlink_metadata(lock_path)?;
        let file_metadata = file.metadata()?;
        if path_metadata.dev() != file_metadata.dev() || path_metadata.ino() != file_metadata.ino()
        {
            return Err(KeyringError::StateInvariant(
                "key selector lock changed while it was opened",
            ));
        }
    }
    Ok(())
}

pub struct SqliteKeyLogStore {
    connection: Mutex<Connection>,
    policy: KeyLogPolicy,
    clock: Arc<dyn Clock>,
    storage_file: crate::DurableSqliteFile,
    _selector_lock: Option<File>,
}

struct OperatorHistory {
    events: Vec<SignedKeyLogEvent>,
    checkpoints: Vec<StoredCheckpoint>,
    activation_commits: Vec<SignedKeyActivationCommit>,
    persisted_head: Option<KeyLogHead>,
}

impl OperatorHistory {
    fn read(connection: &Connection) -> Result<Self> {
        Ok(Self {
            events: load_events_from(connection)?,
            checkpoints: load_checkpoints_from(connection)?,
            activation_commits: load_activation_commits_from(connection)?,
            persisted_head: load_head_from(connection)?,
        })
    }

    fn pin(&self, accepted_only: bool) -> Result<Option<KeyLogPin>> {
        let Some(stored) = self
            .checkpoints
            .iter()
            .rev()
            .find(|row| !accepted_only || row.stage != CheckpointStage::Pending)
        else {
            return Ok(None);
        };
        let body = &stored.checkpoint.body;
        let epochs = self
            .activation_commits
            .iter()
            .filter(|commit| commit.body.checkpoint_sequence <= body.checkpoint_sequence)
            .count();
        Ok(Some(KeyLogPin {
            checkpoint_sequence: body.checkpoint_sequence,
            tree_size: body.tree_size,
            checkpoint_hash: stored.checkpoint.checkpoint_hash()?,
            root_hash: body.root_hash,
            signing_epoch: u64::try_from(epochs).map_err(|_| KeyringError::NumericRange)?,
        }))
    }
}

// Only the operator store freezes the checkpoint's witness slots at activation.
// A verifier's earlier, unsealed page can legitimately carry different slots.
fn check_operator_stage(
    stored: &StoredCheckpoint,
    has_quorum: bool,
    activation: Option<&SignedKeyActivationCommit>,
) -> Result<()> {
    if (stored.stage == CheckpointStage::Pending) == has_quorum {
        return Err(KeyringError::StateInvariant(
            "checkpoint stage does not match witness quorum",
        ));
    }
    if (stored.stage == CheckpointStage::Activated) != activation.is_some() {
        return Err(KeyringError::StateInvariant(
            "checkpoint activation stage does not match activation journal",
        ));
    }
    if let Some(commit) = activation {
        // The two signatures for one ID can differ under hedged signing.
        if stored
            .checkpoint
            .witness_signatures
            .iter()
            .map(|slot| &slot.witness_id)
            .ne(&commit.body.witness_ids)
        {
            return Err(KeyringError::InvalidWitnessActivation);
        }
    }
    Ok(())
}

impl SqliteKeyLogStore {
    pub fn configuration_binding(&self) -> Result<Hash> {
        self.policy.configuration_binding()
    }

    pub fn witness_threshold(&self) -> Result<usize> {
        self.policy.witness_threshold()
    }

    pub fn policy_clone(&self) -> KeyLogPolicy {
        self.policy.clone()
    }

    /// The authority role this log's keys sign for.
    #[must_use]
    pub fn role(&self) -> AuthorityRole {
        self.policy.role
    }

    /// Sealer hook (master plan 5.1, sealer rule): the wrapper a seal over
    /// the head at `checkpoint_sequence` signs, read from this local store
    /// after its operator signature and witness set are verified. A sealer
    /// never takes a head from a received message.
    pub fn checkpoint_wrapper_for_sealing(
        &self,
        checkpoint_sequence: u64,
    ) -> Result<SigningWrapper> {
        let stored = load_checkpoints_from(&*self.connection()?)?
            .into_iter()
            .find(|stored| stored.checkpoint.body.checkpoint_sequence == checkpoint_sequence)
            .ok_or(KeyringError::InvalidCheckpoint(
                "head to seal is not in the local key-log store",
            ))?;
        stored
            .checkpoint
            .verify_operator(&self.policy.operator_key)?;
        stored
            .checkpoint
            .verify_witnesses(&self.policy.witness_keys)?;
        stored.checkpoint.seal_wrapper()
    }

    /// Verifies `head` against the local checkpoint it names before storing
    /// it. Every seal is refused until seal delegations exist (w2a B1).
    pub fn attach_seal(&self, head: SealedKeyLogHead) -> Result<()> {
        let stored = load_checkpoints_from(&*self.connection()?)?
            .into_iter()
            .find(|stored| stored.checkpoint.body.checkpoint_sequence == head.checkpoint_sequence)
            .ok_or(KeyringError::SealRejected(
                "seal names a checkpoint the local store does not hold",
            ))?;
        head.verify(&stored.checkpoint, &self.policy.cold_root)
    }

    #[must_use]
    pub fn storage_identity(&self) -> Hash {
        self.storage_file.identity()
    }

    pub fn append_event(
        &self,
        event: &SignedKeyLogEvent,
        operator: &RoleSigner,
    ) -> Result<SignedKeyLogCheckpoint> {
        if operator.public_key()? != self.policy.operator_key {
            return Err(KeyringError::InvalidCheckpoint(
                "operator backend does not match configured key",
            ));
        }
        let mut connection = self.connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let snapshot = OperatorHistory::read(&transaction)?;
        // Authenticate the old head before replacing it. Verifying only the
        // candidate log could silently repair an inconsistent durable head.
        self.verify_operator_history(&snapshot)?;
        if let Ok(sequence) = usize::try_from(event.body.sequence) {
            if let Some(existing) = snapshot.events.get(sequence) {
                if existing != event {
                    return Err(KeyringError::SequenceMismatch {
                        expected: u64::try_from(snapshot.events.len())
                            .map_err(|_| KeyringError::NumericRange)?,
                        actual: event.body.sequence,
                    });
                }
                let checkpoint = &snapshot
                    .checkpoints
                    .get(sequence)
                    .ok_or(KeyringError::StateInvariant(
                        "persisted event is missing its checkpoint",
                    ))?
                    .checkpoint;
                let activation = snapshot
                    .activation_commits
                    .iter()
                    .find(|commit| commit.body.event_id == event.body.event_id);
                self.verify_event_receipts(&transaction, event, checkpoint, activation)?;
                transaction.rollback()?;
                return Ok(checkpoint.clone());
            }
        }
        let OperatorHistory {
            mut events,
            checkpoints: previous_checkpoints,
            activation_commits,
            ..
        } = snapshot;
        events.push(event.clone());
        let leaves = canonical_event_leaves(&events)?;
        let tree = MerkleTree::from_leaves(&leaves)?;
        let root_hash = tree.root();
        let tree_size = u64::try_from(events.len()).map_err(|_| KeyringError::NumericRange)?;
        let checkpoint_sequence =
            u64::try_from(previous_checkpoints.len()).map_err(|_| KeyringError::NumericRange)?;
        let previous_checkpoint_hash = previous_checkpoints
            .last()
            .map(|stored| stored.checkpoint.checkpoint_hash())
            .transpose()?;
        let last_checkpoint_time = previous_checkpoints
            .last()
            .map(|stored| stored.checkpoint.body.issued_at);
        let checkpoint_issued_at = self
            .clock
            .unix_millis()
            .map(chio_security_types::clock::UnixMillis::get)?;
        self.policy
            .validate_checkpoint_time(checkpoint_issued_at, checkpoint_issued_at)?;
        if checkpoint_issued_at < event.body.issued_at
            || last_checkpoint_time.is_some_and(|last| checkpoint_issued_at < last)
        {
            return Err(KeyringError::InvalidTimeOrdering);
        }
        let checkpoint = SignedKeyLogCheckpoint::sign(
            KeyLogCheckpointBody {
                schema: KEY_LOG_CHECKPOINT_SCHEMA.to_string(),
                log_id: self.policy.log_id.clone(),
                checkpoint_sequence,
                tree_size,
                root_hash,
                previous_checkpoint_hash,
                issued_at: checkpoint_issued_at,
            },
            operator,
        )?;
        checkpoint.validate(crate::KeyLogCheckpointExpectation {
            log_id: &self.policy.log_id,
            sequence: checkpoint_sequence,
            tree_size,
            root: &root_hash,
            previous_checkpoint_hash: previous_checkpoint_hash.as_ref(),
            last_issued_at: last_checkpoint_time,
        })?;
        checkpoint.verify_operator(&self.policy.operator_key)?;

        let mut checkpoints = previous_checkpoints
            .into_iter()
            .map(|stored| stored.checkpoint)
            .collect::<Vec<_>>();
        checkpoints.push(checkpoint.clone());
        let history = WitnessedActivationSet::verify_complete(
            &events,
            &checkpoints,
            &activation_commits,
            &self.policy,
        )?;
        let state = KeyLogState::replay(events.iter(), &history, &self.policy)?;
        let source_receipt_ids =
            latest_enterprise_receipt_lineage(&transaction, event.body.sequence)?;
        let receipt = SignedKeyEnterpriseReceipt::pending(
            event,
            &checkpoint,
            &self.policy,
            source_receipt_ids,
            operator,
        )?;

        insert_event(&transaction, event)?;
        insert_checkpoint(&transaction, &checkpoint, CheckpointStage::Pending)?;
        insert_enterprise_receipt(&transaction, &receipt)?;
        let head = derive_head(&state, &events, root_hash)?;
        persist_state(&transaction, &head)?;
        if !retained_append(&transaction, event, &checkpoint, &receipt)?
            || load_head_from(&transaction)? != Some(head)
        {
            return Err(KeyringError::StateInvariant(
                "stored key append differs from verified records",
            ));
        }
        transaction.commit()?;
        Ok(checkpoint)
    }

    pub fn store_witness_signature(
        &self,
        checkpoint_hash: &Hash,
        witness: &WitnessSignature,
    ) -> Result<StoredCheckpoint> {
        let mut connection = self.connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut stored = checkpoint_by_hash(&transaction, checkpoint_hash)?
            .ok_or(KeyringError::InvalidCheckpoint("checkpoint is unknown"))?;
        stored
            .checkpoint
            .verify_operator(&self.policy.operator_key)?;
        let witness_key = self
            .policy
            .witness_keys
            .get(&witness.witness_id)
            .ok_or(KeyringError::InvalidSignature)?;
        witness.verify(&stored.checkpoint, witness_key)?;

        // A hedged re-signing is a valid retry for the same witness slot.
        // Verify the incoming signature above, retain the first bytes, and
        // authenticate the stored signatures below before counting the slot.
        let existing = stored
            .checkpoint
            .witness_signatures
            .iter()
            .any(|slot| slot.witness_id == witness.witness_id);
        let adding = !existing && stored.stage != CheckpointStage::Activated;
        if adding {
            // An activated checkpoint's witness set is frozen into its activation
            // commit and active receipt. A signature that arrives later is
            // verified above but not recorded, so the stored set keeps matching.
            let inserted = transaction.execute(
                "INSERT INTO key_checkpoint_witnesses (checkpoint_hash, witness_id, signature) VALUES (?1, ?2, ?3)",
                params![
                    checkpoint_hash.to_string(),
                    witness.witness_id.as_str(),
                    witness.signature.to_text(),
                ],
            )?;
            if inserted != 1 {
                return Err(KeyringError::StateInvariant(
                    "witness signature was not retained",
                ));
            }
            let slots = &mut stored.checkpoint.witness_signatures;
            slots.push(witness.clone());
            slots.sort_unstable_by(|left, right| left.witness_id.cmp(&right.witness_id));
        }
        let verified = stored
            .checkpoint
            .verify_witness_signatures(&self.policy.witness_keys)?;
        let has_quorum = verified.len() >= self.policy.witness_threshold()?;
        if adding && has_quorum && stored.stage == CheckpointStage::Pending {
            let updated = transaction.execute(
                "UPDATE key_checkpoints SET stage = 'witnessed' WHERE checkpoint_hash = ?1 AND stage = 'pending'",
                [checkpoint_hash.to_string()],
            )?;
            if updated != 1 {
                return Err(KeyringError::StateInvariant(
                    "witnessed stage was not retained",
                ));
            }
            stored.stage = CheckpointStage::Witnessed;
        }
        // Row counts cannot detect a trigger that silently changes the slot or
        // undoes a promotion. Check the exact verified result before commit.
        if adding && checkpoint_by_hash(&transaction, checkpoint_hash)?.as_ref() != Some(&stored) {
            return Err(KeyringError::StateInvariant(
                "stored checkpoint differs from witnessed update",
            ));
        }
        self.check_checkpoint_journal(&transaction, &stored, has_quorum)?;
        transaction.commit()?;
        Ok(stored)
    }

    pub fn activate_rotation(
        &self,
        event_id: &EventId,
        checkpoint_hash: &Hash,
        operator: &RoleSigner,
    ) -> Result<KeyLogState> {
        if operator.public_key()? != self.policy.operator_key {
            return Err(KeyringError::InvalidCheckpoint(
                "operator backend does not match configured key",
            ));
        }
        let mut connection = self.connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let snapshot = OperatorHistory::read(&transaction)?;
        let current = self.verify_operator_history(&snapshot)?;
        if let Some(existing) = snapshot
            .activation_commits
            .iter()
            .find(|commit| &commit.body.event_id == event_id)
        {
            if existing.body.checkpoint_hash != *checkpoint_hash {
                return Err(KeyringError::InvalidWitnessActivation);
            }
            let state = current.ok_or(KeyringError::InvalidWitnessActivation)?;
            // Verified replay bound this sequence to the requested event and hash.
            let sequence = usize::try_from(existing.body.checkpoint_sequence)
                .map_err(|_| KeyringError::NumericRange)?;
            let event = snapshot
                .events
                .get(sequence)
                .ok_or(KeyringError::StateInvariant(
                    "activated event is absent from the durable log",
                ))?;
            let checkpoint = &snapshot
                .checkpoints
                .get(sequence)
                .ok_or(KeyringError::StateInvariant(
                    "activated checkpoint is absent from the durable log",
                ))?
                .checkpoint;
            self.verify_event_receipts(&transaction, event, checkpoint, Some(existing))?;
            transaction.rollback()?;
            return Ok(state);
        }
        let OperatorHistory {
            events,
            checkpoints,
            mut activation_commits,
            ..
        } = snapshot;
        let checkpoint_envelopes = checkpoints
            .iter()
            .map(|stored| stored.checkpoint.clone())
            .collect::<Vec<_>>();
        let mut stored = checkpoints
            .iter()
            .find(|stored| {
                stored.checkpoint.checkpoint_hash().ok().as_ref() == Some(checkpoint_hash)
            })
            .cloned()
            .ok_or(KeyringError::InvalidCheckpoint("checkpoint is unknown"))?;
        if stored.stage != CheckpointStage::Witnessed {
            return Err(KeyringError::InvalidWitnessActivation);
        }
        stored
            .checkpoint
            .verify_operator(&self.policy.operator_key)?;
        stored
            .checkpoint
            .verify_witnesses(&self.policy.witness_keys)?;
        let event = events
            .iter()
            .find(|event| &event.body.event_id == event_id)
            .ok_or(KeyringError::InvalidWitnessActivation)?;
        let event_tree_size = event
            .body
            .sequence
            .checked_add(1)
            .ok_or(KeyringError::NumericRange)?;
        if stored.checkpoint.body.tree_size != event_tree_size
            || stored.checkpoint.body.checkpoint_sequence != event.body.sequence
        {
            return Err(KeyringError::InvalidWitnessActivation);
        }
        let mut committed_at = self
            .clock
            .unix_millis()
            .map(chio_security_types::clock::UnixMillis::get)?;
        if let Some(latest_anchor) = latest_verified_artifact_anchor_time_for_epoch(
            &transaction,
            u64::try_from(activation_commits.len()).map_err(|_| KeyringError::NumericRange)?,
            &self.policy,
            &self.clock,
        )? {
            committed_at = committed_at.max(
                latest_anchor
                    .checked_add(1)
                    .ok_or(KeyringError::NumericRange)?,
            );
        }
        self.policy
            .validate_checkpoint_time(stored.checkpoint.body.issued_at, committed_at)?;
        if activation_commits
            .last()
            .is_some_and(|previous| committed_at < previous.body.committed_at)
        {
            return Err(KeyringError::InvalidTimeOrdering);
        }
        let signing_epoch = u64::try_from(activation_commits.len())
            .map_err(|_| KeyringError::NumericRange)?
            .checked_add(1)
            .ok_or(KeyringError::NumericRange)?;
        let pending_id =
            self.verify_event_receipts(&transaction, event, &stored.checkpoint, None)?;
        let activation = SignedKeyActivationCommit::sign(
            KeyActivationCommitBody {
                schema: KEY_ACTIVATION_COMMIT_SCHEMA.to_string(),
                log_id: self.policy.log_id.clone(),
                event_id: event_id.clone(),
                checkpoint_hash: *checkpoint_hash,
                checkpoint_sequence: stored.checkpoint.body.checkpoint_sequence,
                tree_size: stored.checkpoint.body.tree_size,
                root_hash: stored.checkpoint.body.root_hash,
                event_leaf_hash: event.merkle_leaf_hash()?,
                witness_ids: stored
                    .checkpoint
                    .witness_signatures
                    .iter()
                    .map(|witness| witness.witness_id.clone())
                    .collect(),
                committed_at,
                signing_epoch,
            },
            stored.checkpoint.witness_signatures.clone(),
            operator,
        )?;
        activation_commits.push(activation.clone());
        let history = WitnessedActivationSet::verify_complete(
            &events,
            &checkpoint_envelopes,
            &activation_commits,
            &self.policy,
        )?;
        let state = KeyLogState::replay(events.iter(), &history, &self.policy)?;
        let receipt = SignedKeyEnterpriseReceipt::active(
            event,
            &stored.checkpoint,
            &activation,
            &self.policy,
            vec![pending_id],
            operator,
        )?;
        let canonical_activation = activation.canonical_bytes()?;
        let inserted = transaction.execute(
            "INSERT INTO key_activations (event_id, signing_epoch, canonical_activation) VALUES (?1, ?2, ?3)",
            params![event_id.as_str(), to_i64(signing_epoch)?, canonical_activation],
        )?;
        insert_enterprise_receipt(&transaction, &receipt)?;
        let updated = transaction.execute(
            "UPDATE key_checkpoints SET stage = 'activated' WHERE checkpoint_hash = ?1 AND stage = 'witnessed'",
            [checkpoint_hash.to_string()],
        )?;
        let head = derive_head(&state, &events, merkle_root(&events)?)?;
        persist_state(&transaction, &head)?;
        stored.stage = CheckpointStage::Activated;
        if inserted != 1
            || updated != 1
            || checkpoint_by_hash(&transaction, checkpoint_hash)?.as_ref() != Some(&stored)
            || load_activation_commits_from(&transaction)? != activation_commits
            || enterprise_receipt_for_event_stage(
                &transaction,
                event_id,
                KeyEnterpriseReceiptStage::Active,
            )?
            .as_ref()
                != Some(&receipt)
            || load_head_from(&transaction)? != Some(head)
        {
            return Err(KeyringError::StateInvariant(
                "activation did not retain its checkpoint and journal",
            ));
        }
        transaction.commit()?;
        Ok(state)
    }

    pub fn load_events(&self) -> Result<Vec<SignedKeyLogEvent>> {
        load_events_from(&*self.connection()?)
    }

    pub fn load_checkpoints(&self) -> Result<Vec<StoredCheckpoint>> {
        load_checkpoints_from(&*self.connection()?)
    }

    fn check_checkpoint_journal(
        &self,
        connection: &Connection,
        stored: &StoredCheckpoint,
        has_quorum: bool,
    ) -> Result<()> {
        let hash = stored.checkpoint.checkpoint_hash()?;
        let activations = load_activation_commits_from(connection)?;
        let mut matching = activations
            .iter()
            .filter(|commit| commit.body.checkpoint_hash == hash);
        let activation = matching.next();
        if matching.next().is_some() {
            return Err(KeyringError::InvalidWitnessActivation);
        }
        if let Some(commit) = activation {
            commit.verify_operator(&self.policy.operator_key)?;
            // Same IDs can have freshly randomized signatures. Check both sets.
            if commit.witness_signatures != stored.checkpoint.witness_signatures {
                let mut committed = stored.checkpoint.clone();
                committed
                    .witness_signatures
                    .clone_from(&commit.witness_signatures);
                committed.verify_witnesses(&self.policy.witness_keys)?;
            }
        }
        check_operator_stage(stored, has_quorum, activation)
    }

    pub fn verified_checkpoint_stage(&self, checkpoint_hash: &Hash) -> Result<CheckpointStage> {
        let mut connection = self.connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Deferred)?;
        let stored = checkpoint_by_hash(&transaction, checkpoint_hash)?
            .ok_or(KeyringError::InvalidCheckpoint("checkpoint is unknown"))?;
        stored
            .checkpoint
            .verify_operator(&self.policy.operator_key)?;
        let verified = stored
            .checkpoint
            .verify_witness_signatures(&self.policy.witness_keys)?;
        self.check_checkpoint_journal(
            &transaction,
            &stored,
            verified.len() >= self.policy.witness_threshold()?,
        )?;
        transaction.commit()?;
        Ok(stored.stage)
    }

    // Capture all inputs in one SQLite snapshot, including any journal the
    // caller needs. Release the reader and mutex before cryptographic replay.
    fn verified_snapshot<T>(
        &self,
        extra: impl FnOnce(&Connection) -> Result<T>,
    ) -> Result<(OperatorHistory, T)> {
        let (history, extra) = {
            let mut connection = self.connection()?;
            let tx = connection.transaction_with_behavior(TransactionBehavior::Deferred)?;
            let history = OperatorHistory::read(&tx)?;
            let extra = extra(&tx)?;
            tx.commit()?;
            (history, extra)
        };
        self.verify_operator_history(&history)?;
        Ok((history, extra))
    }

    pub fn load_enterprise_receipts(&self) -> Result<Vec<SignedKeyEnterpriseReceipt>> {
        let (history, receipts) = self.verified_snapshot(load_enterprise_receipts_from)?;
        validate_enterprise_receipts(
            &self.policy,
            &history.events,
            &history.checkpoints,
            &history.activation_commits,
            &receipts,
        )?;
        Ok(receipts)
    }

    pub fn load_enterprise_receipt(
        &self,
        receipt_id: &str,
    ) -> Result<Option<SignedKeyEnterpriseReceipt>> {
        // A valid operator signature alone does not establish event authority
        // or receipt lineage. Select from the same authenticated journal.
        Ok(self
            .load_enterprise_receipts()?
            .into_iter()
            .find(|receipt| receipt.body.receipt_id == receipt_id))
    }

    pub fn head_pin(&self) -> Result<Option<KeyLogPin>> {
        self.verified_snapshot(|_| Ok(()))?.0.pin(false)
    }

    /// Returns the newest quorum-accepted checkpoint, excluding a pending
    /// operator tail that has not yet crossed the witness threshold.
    pub fn latest_accepted_pin(&self) -> Result<Option<KeyLogPin>> {
        self.verified_snapshot(|_| Ok(()))?.0.pin(true)
    }

    pub fn head_stage(&self) -> Result<Option<CheckpointStage>> {
        Ok(load_checkpoints_from(&*self.connection()?)?
            .last()
            .map(|stored| stored.stage))
    }

    pub fn load_state(&self) -> Result<Option<KeyLogState>> {
        let connection = self.connection()?;
        let events = load_events_from(&connection)?;
        if events.is_empty() {
            return Ok(None);
        }
        let checkpoints = load_checkpoints_from(&connection)?;
        let checkpoint_envelopes = checkpoints
            .into_iter()
            .map(|stored| stored.checkpoint)
            .collect::<Vec<_>>();
        let activation_commits = load_activation_commits_from(&connection)?;
        let history = WitnessedActivationSet::verify_complete(
            &events,
            &checkpoint_envelopes,
            &activation_commits,
            &self.policy,
        )?;
        Ok(Some(KeyLogState::replay(
            events.iter(),
            &history,
            &self.policy,
        )?))
    }

    pub fn head(&self) -> Result<Option<KeyLogHead>> {
        load_head_from(&*self.connection()?)
    }

    pub fn load_artifact_signatures(&self) -> Result<Vec<KeyringArtifactSignature>> {
        let connection = self.connection()?;
        let events = load_events_from(&connection)?;
        let checkpoints = load_checkpoints_from(&connection)?
            .into_iter()
            .map(|stored| stored.checkpoint)
            .collect::<Vec<_>>();
        let activation_commits = load_activation_commits_from(&connection)?;
        let history = WitnessedActivationSet::verify_complete(
            &events,
            &checkpoints,
            &activation_commits,
            &self.policy,
        )?;
        KeyLogState::replay(events.iter(), &history, &self.policy)?;
        let signatures = load_artifact_signatures_from(&connection)?;
        verify_artifact_signatures(&events, &activation_commits, &signatures)?;
        Ok(signatures)
    }

    pub fn validate_artifact_time_signer(
        &self,
        anchor_id: &AnchorId,
        public_key: &chio_core_types::PublicKey,
    ) -> Result<()> {
        if self.policy.artifact_time_key(anchor_id) != Some(public_key) {
            return Err(KeyringError::InvalidArtifactTimeEvidence);
        }
        Ok(())
    }

    pub fn build_local_artifact_time_anchor(
        &self,
        artifact_hash: Hash,
        anchor_id: &AnchorId,
        signer: &RoleSigner,
    ) -> Result<SignedArtifactTimeAnchor> {
        self.validate_artifact_time_signer(anchor_id, &signer.public_key()?)?;
        let connection = self.connection()?;
        let stored = load_checkpoints_from(&connection)?
            .into_iter()
            .rfind(|stored| stored.stage != CheckpointStage::Pending)
            .ok_or(KeyringError::StateInvariant(
                "artifact signing requires a witnessed key-log checkpoint",
            ))?;
        stored
            .checkpoint
            .verify_operator(&self.policy.operator_key)?;
        stored
            .checkpoint
            .verify_witnesses(&self.policy.witness_keys)?;
        let anchored_at = self
            .clock
            .unix_millis()
            .map(chio_security_types::clock::UnixMillis::get)?;
        if anchored_at < stored.checkpoint.body.issued_at {
            return Err(KeyringError::InvalidTimeOrdering);
        }
        let checkpoint_hash = stored.checkpoint.checkpoint_hash()?;
        let anchor = SignedArtifactTimeAnchor::sign(
            ArtifactTimeAnchorBody {
                schema: ARTIFACT_TIME_ANCHOR_SCHEMA.to_string(),
                anchor_id: anchor_id.clone(),
                artifact_hash,
                anchored_at,
                anchor: ArtifactTimeAnchorKind::KeyLogCheckpoint {
                    checkpoint_sequence: stored.checkpoint.body.checkpoint_sequence,
                    checkpoint_hash,
                },
            },
            signer,
        )?;
        let verifier = self.policy.artifact_time_verifier(
            Arc::clone(&self.clock),
            self.policy.max_checkpoint_future_skew,
        )?;
        verifier.verify(&anchor)?;
        verify_artifact_anchor_context(&connection, &anchor)?;
        Ok(anchor)
    }

    pub fn verify_artifact_with_trusted_time(
        &self,
        artifact: &[u8],
        expected_issuer: &chio_core_types::PublicKey,
        expected_signature: &Signature,
    ) -> Result<KeyStatusVerification> {
        let connection = self.connection()?;
        let events = load_events_from(&connection)?;
        let checkpoints = load_checkpoints_from(&connection)?
            .into_iter()
            .map(|stored| stored.checkpoint)
            .collect::<Vec<_>>();
        let activation_commits = load_activation_commits_from(&connection)?;
        let history = WitnessedActivationSet::verify_complete(
            &events,
            &checkpoints,
            &activation_commits,
            &self.policy,
        )?;
        let state = KeyLogState::replay(events.iter(), &history, &self.policy)?;
        let artifact_hash = crate::router::artifact_hash(artifact)?;
        let canonical = connection
            .query_row(
                "SELECT CASE WHEN length(canonical_signature) <= 1048576 THEN canonical_signature END FROM key_artifact_signatures WHERE artifact_hash = ?1",
                [artifact_hash.to_string()],
                |row| row.get::<_, Option<Vec<u8>>>(0),
            )
            .optional()?
            .flatten()
            .ok_or(KeyringError::InvalidArtifactTimeEvidence)?;
        let evidence = KeyringArtifactSignature::from_canonical_bytes(&canonical)?;
        let epoch_key = key_for_epoch(&events, &activation_commits, evidence.signing_epoch)?;
        if evidence.artifact_signature != *expected_signature
            || epoch_key.body.public_key != *expected_issuer
            || epoch_key.body.key_id != evidence.key_id
        {
            return Err(KeyringError::InvalidArtifactTimeEvidence);
        }
        evidence.verify_artifact_bytes(expected_issuer, artifact)?;
        let signed_anchor = load_artifact_time_anchor(&connection, &artifact_hash)?
            .ok_or(KeyringError::InvalidArtifactTimeEvidence)?;
        verify_artifact_anchor_context(&connection, &signed_anchor)?;
        let verifier = self.policy.artifact_time_verifier(
            Arc::clone(&self.clock),
            self.policy.max_checkpoint_future_skew,
        )?;
        let time_evidence = verifier.verify(&signed_anchor)?;
        let verification = state.verification_key_for_artifact(
            &evidence.key_id,
            &artifact_hash,
            &time_evidence,
        )?;
        if verification.key().record().public_key != *expected_issuer {
            return Err(KeyringError::InvalidArtifactTimeEvidence);
        }
        Ok(verification)
    }

    pub fn persist_artifact_time_anchor(
        &self,
        anchor: &SignedArtifactTimeAnchor,
    ) -> Result<SignedArtifactTimeAnchor> {
        let verifier = self.policy.artifact_time_verifier(
            Arc::clone(&self.clock),
            self.policy.max_checkpoint_future_skew,
        )?;
        let evidence = verifier.verify(anchor)?;
        let mut connection = self.connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_artifact_anchor_context(&transaction, anchor)?;
        let artifact_exists = transaction
            .query_row(
                "SELECT 1 FROM key_artifact_signatures WHERE artifact_hash = ?1",
                [evidence.artifact_hash().to_string()],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if !artifact_exists {
            return Err(KeyringError::InvalidArtifactTimeEvidence);
        }
        let canonical = canonical_json_bytes(anchor)?;
        if let Some(existing) = load_artifact_time_anchor(&transaction, &evidence.artifact_hash())?
        {
            if canonical_json_bytes(&existing)? != canonical {
                return Err(KeyringError::InvalidArtifactTimeEvidence);
            }
            transaction.rollback()?;
            return Ok(existing);
        }
        transaction.execute(
            "INSERT INTO key_artifact_time_anchors (artifact_hash, canonical_anchor) VALUES (?1, ?2)",
            params![evidence.artifact_hash().to_string(), canonical],
        )?;
        transaction.commit()?;
        Ok(anchor.clone())
    }

    pub(crate) fn persist_artifact_signature_with_time_anchor(
        &self,
        signature: &KeyringArtifactSignature,
        anchor: &SignedArtifactTimeAnchor,
    ) -> Result<KeyringArtifactSignature> {
        let verifier = self.policy.artifact_time_verifier(
            Arc::clone(&self.clock),
            self.policy.max_checkpoint_future_skew,
        )?;
        let time_evidence = verifier.verify(anchor)?;
        if time_evidence.artifact_hash() != signature.artifact_hash {
            return Err(KeyringError::InvalidArtifactTimeEvidence);
        }
        let mut connection = self.connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_artifact_anchor_context(&transaction, anchor)?;
        let events = load_events_from(&transaction)?;
        let checkpoints = load_checkpoints_from(&transaction)?;
        let checkpoint_envelopes = checkpoints
            .into_iter()
            .map(|stored| stored.checkpoint)
            .collect::<Vec<_>>();
        let activation_commits = load_activation_commits_from(&transaction)?;
        let history = WitnessedActivationSet::verify_complete(
            &events,
            &checkpoint_envelopes,
            &activation_commits,
            &self.policy,
        )?;
        let state = KeyLogState::replay(events.iter(), &history, &self.policy)?;
        let active = state.active_signing_key()?;
        if signature.key_id != active.key_id || signature.signing_epoch != state.signing_epoch() {
            return Err(KeyringError::StateInvariant("stale signing epoch"));
        }
        signature.verify(&active.public_key)?;

        let canonical_signature = signature.canonical_bytes()?;
        let persisted_signature = transaction
            .query_row(
                "SELECT CASE WHEN length(canonical_signature) <= 1048576 THEN canonical_signature END FROM key_artifact_signatures WHERE artifact_hash = ?1",
                [signature.artifact_hash.to_string()],
                |row| row.get::<_, Option<Vec<u8>>>(0),
            )
            .optional()?
            .flatten();
        let persisted = match persisted_signature {
            Some(bytes) => {
                let existing = KeyringArtifactSignature::from_canonical_bytes(&bytes)?;
                if existing != *signature {
                    return Err(KeyringError::StateInvariant(
                        "artifact signature conflicts with durable anchor",
                    ));
                }
                existing.verify(&active.public_key)?;
                existing
            }
            None => {
                transaction.execute(
                    "INSERT INTO key_artifact_signatures (artifact_hash, key_id, signing_epoch, canonical_signature) VALUES (?1, ?2, ?3, ?4)",
                    params![
                        signature.artifact_hash.to_string(),
                        signature.key_id.to_string(),
                        to_i64(signature.signing_epoch)?,
                        canonical_signature,
                    ],
                )?;
                signature.clone()
            }
        };

        let canonical_anchor = canonical_json_bytes(anchor)?;
        match load_artifact_time_anchor(&transaction, &signature.artifact_hash)? {
            Some(existing) if canonical_json_bytes(&existing)? == canonical_anchor => {}
            Some(_) => return Err(KeyringError::InvalidArtifactTimeEvidence),
            None => {
                transaction.execute(
                    "INSERT INTO key_artifact_time_anchors (artifact_hash, canonical_anchor) VALUES (?1, ?2)",
                    params![signature.artifact_hash.to_string(), canonical_anchor],
                )?;
            }
        }
        transaction.commit()?;
        Ok(persisted)
    }

    pub(crate) fn persist_artifact_signature(
        &self,
        evidence: &KeyringArtifactSignature,
    ) -> Result<KeyringArtifactSignature> {
        let mut connection = self.connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let events = load_events_from(&transaction)?;
        let checkpoints = load_checkpoints_from(&transaction)?;
        let checkpoint_envelopes = checkpoints
            .into_iter()
            .map(|stored| stored.checkpoint)
            .collect::<Vec<_>>();
        let activation_commits = load_activation_commits_from(&transaction)?;
        let history = WitnessedActivationSet::verify_complete(
            &events,
            &checkpoint_envelopes,
            &activation_commits,
            &self.policy,
        )?;
        let state = KeyLogState::replay(events.iter(), &history, &self.policy)?;
        let active = state.active_signing_key()?;
        if evidence.key_id != active.key_id || evidence.signing_epoch != state.signing_epoch() {
            return Err(KeyringError::StateInvariant("stale signing epoch"));
        }
        evidence.verify(&active.public_key)?;

        let existing = transaction
            .query_row(
                "SELECT CASE WHEN length(canonical_signature) <= 1048576 THEN canonical_signature END FROM key_artifact_signatures WHERE artifact_hash = ?1",
                [evidence.artifact_hash.to_string()],
                |row| row.get::<_, Option<Vec<u8>>>(0),
            )
            .optional()?
            .flatten();
        if let Some(canonical) = existing {
            let existing = KeyringArtifactSignature::from_canonical_bytes(&canonical)?;
            if existing.artifact_hash != evidence.artifact_hash
                || existing.key_id != evidence.key_id
                || existing.signing_epoch != evidence.signing_epoch
            {
                return Err(KeyringError::StateInvariant(
                    "artifact signature conflicts with durable anchor",
                ));
            }
            existing.verify(&active.public_key)?;
            transaction.rollback()?;
            return Ok(existing);
        }

        transaction.execute(
            "INSERT INTO key_artifact_signatures (artifact_hash, key_id, signing_epoch, canonical_signature) VALUES (?1, ?2, ?3, ?4)",
            params![
                evidence.artifact_hash.to_string(),
                evidence.key_id.to_string(),
                to_i64(evidence.signing_epoch)?,
                evidence.canonical_bytes()?,
            ],
        )?;
        transaction.commit()?;
        Ok(evidence.clone())
    }

    pub(crate) fn artifact_signature(
        &self,
        artifact_hash: &Hash,
    ) -> Result<Option<KeyringArtifactSignature>> {
        let connection = self.connection()?;
        let canonical = connection
            .query_row(
                "SELECT CASE WHEN length(canonical_signature) <= 1048576 THEN canonical_signature END FROM key_artifact_signatures WHERE artifact_hash = ?1",
                [artifact_hash.to_string()],
                |row| row.get::<_, Option<Vec<u8>>>(0),
            )
            .optional()?
            .flatten();
        canonical
            .map(|bytes| KeyringArtifactSignature::from_canonical_bytes(&bytes))
            .transpose()
    }

    pub(crate) fn artifact_time_anchor(
        &self,
        artifact_hash: &Hash,
    ) -> Result<Option<SignedArtifactTimeAnchor>> {
        let connection = self.connection()?;
        let anchor = load_artifact_time_anchor(&connection, artifact_hash)?;
        if let Some(anchor) = &anchor {
            let verifier = self.policy.artifact_time_verifier(
                Arc::clone(&self.clock),
                self.policy.max_checkpoint_future_skew,
            )?;
            let evidence = verifier.verify(anchor)?;
            if evidence.artifact_hash() != *artifact_hash {
                return Err(KeyringError::InvalidArtifactTimeEvidence);
            }
            verify_artifact_anchor_context(&connection, anchor)?;
        }
        Ok(anchor)
    }

    fn connection(&self) -> Result<MutexGuard<'_, Connection>> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| KeyringError::Synchronization)?;
        self.storage_file.validate()?;
        Ok(connection)
    }

    // Verify the receipts for this event against the same snapshot used for
    // replay. A pending receipt alone does not bind the activation roster.
    fn verify_event_receipts(
        &self,
        connection: &Connection,
        event: &SignedKeyLogEvent,
        checkpoint: &SignedKeyLogCheckpoint,
        activation: Option<&SignedKeyActivationCommit>,
    ) -> Result<String> {
        let pending = enterprise_receipt_for_event_stage(
            connection,
            &event.body.event_id,
            KeyEnterpriseReceiptStage::Pending,
        )?
        .ok_or(KeyringError::StateInvariant(
            "persisted event is missing its pending enterprise receipt",
        ))?;
        pending.verify_against(event, checkpoint, &self.policy, None)?;
        if pending.body.source_receipt_ids
            != latest_enterprise_receipt_lineage(connection, event.body.sequence)?
        {
            return Err(KeyringError::StateInvariant(
                "pending key receipt source lineage is inconsistent",
            ));
        }
        if let Some(commit) = activation {
            let active = enterprise_receipt_for_event_stage(
                connection,
                &event.body.event_id,
                KeyEnterpriseReceiptStage::Active,
            )?
            .ok_or(KeyringError::StateInvariant(
                "activated event is missing its enterprise receipt",
            ))?;
            active.verify_against(event, checkpoint, &self.policy, Some(commit))?;
            if active.body.source_receipt_ids != [pending.body.receipt_id.clone()] {
                return Err(KeyringError::StateInvariant(
                    "active key receipt source lineage is inconsistent",
                ));
            }
        }
        Ok(pending.body.receipt_id)
    }

    fn verify_operator_history(&self, snapshot: &OperatorHistory) -> Result<Option<KeyLogState>> {
        let OperatorHistory {
            events,
            checkpoints,
            activation_commits,
            persisted_head,
        } = snapshot;
        if events.is_empty() {
            if persisted_head.is_some() || !checkpoints.is_empty() || !activation_commits.is_empty()
            {
                return Err(KeyringError::StateInvariant(
                    "empty event log has persisted state or checkpoints",
                ));
            }
            return Ok(None);
        }
        if checkpoints.len() != events.len() {
            return Err(KeyringError::StateInvariant(
                "event and checkpoint counts differ",
            ));
        }
        let checkpoint_envelopes = checkpoints
            .iter()
            .map(|stored| stored.checkpoint.clone())
            .collect::<Vec<_>>();
        let now = self
            .clock
            .unix_millis()
            .map(chio_security_types::clock::UnixMillis::get)?;
        for checkpoint in &checkpoint_envelopes {
            self.policy
                .validate_checkpoint_time(checkpoint.body.issued_at, now)?;
        }
        let history = WitnessedActivationSet::verify_complete(
            events,
            &checkpoint_envelopes,
            activation_commits,
            &self.policy,
        )?;
        let state = KeyLogState::replay(events.iter(), &history, &self.policy)?;
        // verify_complete checked every prefix root against the event leaves.
        let expected_root = checkpoints
            .last()
            .ok_or(KeyringError::StateInvariant(
                "nonempty history has no checkpoint",
            ))?
            .checkpoint
            .body
            .root_hash;
        let expected_head = derive_head(&state, events, expected_root)?;
        if persisted_head.as_ref() != Some(&expected_head) {
            return Err(KeyringError::StateInvariant(
                "persisted key state does not match replay",
            ));
        }

        let by_checkpoint = activation_commits
            .iter()
            .map(|commit| (commit.body.checkpoint_sequence, commit))
            .collect::<std::collections::BTreeMap<_, _>>();
        let threshold = self.policy.witness_threshold()?;
        for stored in checkpoints {
            let verified = stored
                .checkpoint
                .verify_witness_signatures(&self.policy.witness_keys)?;
            // verify_complete already bound these sequences to the signed
            // checkpoint hashes and authenticated the activation quorums.
            let sequence = stored.checkpoint.body.checkpoint_sequence;
            check_operator_stage(
                stored,
                verified.len() >= threshold,
                by_checkpoint.get(&sequence).copied(),
            )?;
        }
        Ok(Some(state))
    }

    fn validate_startup(&self) -> Result<()> {
        let mut connection = self.connection()?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Deferred)?;
        let history = OperatorHistory::read(&tx)?;
        let enterprise_receipts = load_enterprise_receipts_from(&tx)?;
        let artifact_signatures = load_artifact_signatures_from(&tx)?;
        if history.events.is_empty()
            && (!enterprise_receipts.is_empty()
                || !artifact_signatures.is_empty()
                || artifact_time_anchor_count(&tx)? != 0)
        {
            return Err(KeyringError::StateInvariant(
                "empty event log has persisted state or checkpoints",
            ));
        }
        self.verify_operator_history(&history)?;
        validate_enterprise_receipts(
            &self.policy,
            &history.events,
            &history.checkpoints,
            &history.activation_commits,
            &enterprise_receipts,
        )?;
        verify_artifact_signatures(
            &history.events,
            &history.activation_commits,
            &artifact_signatures,
        )?;
        verify_artifact_time_anchors(&tx, &self.policy, Arc::clone(&self.clock))?;
        tx.commit()?;
        Ok(())
    }
}

// Compare final bytes and metadata after all writes, including any trigger
// effects. Primary-key lookups avoid a second walk or replay of the log.
fn retained_append(
    connection: &Connection,
    event: &SignedKeyLogEvent,
    checkpoint: &SignedKeyLogCheckpoint,
    receipt: &SignedKeyEnterpriseReceipt,
) -> Result<bool> {
    let retained = connection.query_row(
        "SELECT EXISTS (
            SELECT 1 FROM key_events AS e
            JOIN key_checkpoints AS c ON c.checkpoint_sequence = e.sequence
            JOIN key_enterprise_receipts AS r ON r.receipt_id = :receipt_id
            WHERE e.sequence = :sequence AND e.event_id = :event_id
              AND e.canonical_envelope = :event AND e.event_hash = :event_hash
              AND e.leaf_hash = :leaf_hash AND e.operation = :operation
              AND c.checkpoint_hash = :checkpoint_hash AND c.tree_size = :tree_size
              AND c.root_hash = :root_hash AND c.canonical_body = :body
              AND c.operator_key_id = :key_id AND c.operator_signature = :signature
              AND c.stage = 'pending'
              AND NOT EXISTS (
                  SELECT 1 FROM key_checkpoint_witnesses WHERE checkpoint_hash = c.checkpoint_hash
              )
              AND r.event_id = e.event_id AND r.event_sequence = e.sequence
              AND r.transaction_id = :transaction_id AND r.stage = 'pending'
              AND r.canonical_envelope = :receipt
        )",
        rusqlite::named_params! {
            ":sequence": to_i64(event.body.sequence)?,
            ":event_id": event.body.event_id.as_str(),
            ":event": event.canonical_envelope_bytes()?,
            ":event_hash": event.event_hash()?.to_string(),
            ":leaf_hash": event.merkle_leaf_hash()?.to_string(),
            ":operation": event.body.operation.name(),
            ":checkpoint_hash": checkpoint.checkpoint_hash()?.to_string(),
            ":tree_size": to_i64(checkpoint.body.tree_size)?,
            ":root_hash": checkpoint.body.root_hash.to_string(),
            ":body": checkpoint.canonical_body_bytes()?,
            ":key_id": checkpoint.operator_key_id.to_string(),
            ":signature": checkpoint.operator_signature.to_text(),
            ":receipt_id": receipt.body.receipt_id,
            ":transaction_id": receipt.body.transaction_id,
            ":receipt": receipt.canonical_bytes()?,
        },
        |row| row.get(0),
    )?;
    Ok(retained)
}

fn insert_event(connection: &Connection, event: &SignedKeyLogEvent) -> Result<()> {
    let inserted = connection.execute(
        "INSERT INTO key_events (sequence, event_id, canonical_envelope, event_hash, leaf_hash, operation) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            to_i64(event.body.sequence)?,
            event.body.event_id.as_str(),
            event.canonical_envelope_bytes()?,
            event.event_hash()?.to_string(),
            event.merkle_leaf_hash()?.to_string(),
            event.body.operation.name(),
        ],
    )?;
    if inserted != 1 {
        return Err(KeyringError::StateInvariant("key event was not inserted"));
    }
    Ok(())
}

fn insert_checkpoint(
    connection: &Connection,
    checkpoint: &SignedKeyLogCheckpoint,
    stage: CheckpointStage,
) -> Result<()> {
    let inserted = connection.execute(
        "INSERT INTO key_checkpoints (checkpoint_sequence, checkpoint_hash, tree_size, root_hash, canonical_body, operator_key_id, operator_signature, stage) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            to_i64(checkpoint.body.checkpoint_sequence)?,
            checkpoint.checkpoint_hash()?.to_string(),
            to_i64(checkpoint.body.tree_size)?,
            checkpoint.body.root_hash.to_string(),
            checkpoint.canonical_body_bytes()?,
            checkpoint.operator_key_id.to_string(),
            checkpoint.operator_signature.to_text(),
            stage.as_str(),
        ],
    )?;
    if inserted != 1 {
        return Err(KeyringError::StateInvariant(
            "key checkpoint was not inserted",
        ));
    }
    Ok(())
}

fn insert_enterprise_receipt(
    connection: &Connection,
    receipt: &SignedKeyEnterpriseReceipt,
) -> Result<()> {
    receipt.body.validate()?;
    let inserted = connection.execute(
        "INSERT INTO key_enterprise_receipts (receipt_id, transaction_id, event_id, event_sequence, stage, canonical_envelope) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            receipt.body.receipt_id,
            receipt.body.transaction_id,
            receipt.body.event_id.as_str(),
            to_i64(receipt.body.event_sequence)?,
            receipt.body.stage.as_str(),
            receipt.canonical_bytes()?,
        ],
    )?;
    if inserted != 1 {
        return Err(KeyringError::StateInvariant(
            "key enterprise receipt was not inserted",
        ));
    }
    Ok(())
}

fn latest_enterprise_receipt_lineage(
    connection: &Connection,
    event_sequence: u64,
) -> Result<Vec<String>> {
    if event_sequence == 0 {
        return Ok(Vec::new());
    }
    let previous_sequence = event_sequence
        .checked_sub(1)
        .ok_or(KeyringError::NumericRange)?;
    let receipt_id = connection
        .query_row(
            "SELECT receipt_id FROM key_enterprise_receipts WHERE event_sequence = ?1 ORDER BY CASE stage WHEN 'active' THEN 1 ELSE 0 END DESC LIMIT 1",
            [to_i64(previous_sequence)?],
            |row| row.get::<_, String>(0),
        )
        .optional()?
        .ok_or(KeyringError::StateInvariant(
            "new key event is missing its source receipt lineage",
        ))?;
    Ok(vec![receipt_id])
}

fn enterprise_receipt_for_event_stage(
    connection: &Connection,
    event_id: &EventId,
    stage: KeyEnterpriseReceiptStage,
) -> Result<Option<SignedKeyEnterpriseReceipt>> {
    let record = connection
        .query_row(
            "SELECT receipt_id, transaction_id, event_id, event_sequence, stage, CASE WHEN length(canonical_envelope) <= 1048576 THEN canonical_envelope END FROM key_enterprise_receipts WHERE event_id = ?1 AND stage = ?2",
            params![event_id.as_str(), stage.as_str()],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, Option<Vec<u8>>>(5)?,
                ))
            },
        )
        .optional()?;
    record.map(parse_enterprise_receipt_record).transpose()
}

fn load_enterprise_receipts_from(
    connection: &Connection,
) -> Result<Vec<SignedKeyEnterpriseReceipt>> {
    let mut statement = connection.prepare(
        "SELECT receipt_id, transaction_id, event_id, event_sequence, stage, CASE WHEN length(canonical_envelope) <= 1048576 THEN canonical_envelope END FROM key_enterprise_receipts ORDER BY event_sequence, CASE stage WHEN 'pending' THEN 0 ELSE 1 END",
    )?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, i64>(3)?,
            row.get::<_, String>(4)?,
            row.get::<_, Option<Vec<u8>>>(5)?,
        ))
    })?;
    let mut records = Vec::new();
    for row in rows {
        records.push(row?);
    }
    drop(statement);
    records
        .into_iter()
        .map(parse_enterprise_receipt_record)
        .collect()
}

fn parse_enterprise_receipt_record(
    (receipt_id, transaction_id, event_id, event_sequence, stage, canonical): (
        String,
        String,
        String,
        i64,
        String,
        Option<Vec<u8>>,
    ),
) -> Result<SignedKeyEnterpriseReceipt> {
    let canonical = canonical.ok_or(KeyringError::StateInvariant(
        "stored key enterprise receipt exceeds canonical byte limit",
    ))?;
    let receipt = SignedKeyEnterpriseReceipt::from_canonical_bytes(&canonical)?;
    if receipt.body.receipt_id != receipt_id
        || receipt.body.transaction_id != transaction_id
        || receipt.body.event_id.as_str() != event_id
        || to_i64(receipt.body.event_sequence)? != event_sequence
        || receipt.body.stage.as_str() != stage
    {
        return Err(KeyringError::StateInvariant(
            "stored key enterprise receipt metadata is inconsistent",
        ));
    }
    Ok(receipt)
}
