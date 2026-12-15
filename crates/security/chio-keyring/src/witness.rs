use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use chio_core_types::{canonical_json_bytes, AuthorityRole, Hash, RoleSigner, Signer};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};

use crate::gossip::Archive;
use crate::seal::{retain_page_seal, SealTable};
use crate::{
    Clock, KeyLogPolicy, KeyLogSyncResponse, KeyringError, Result, SignedKeyLogCheckpoint,
    WitnessId, WitnessSignature,
};

pub const CHECKPOINT_EQUIVOCATION_SCHEMA: &str = "chio.key-log.equivocation.v1";

pub(crate) const WITNESS_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS keyring_policy_binding (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    witness_roster_binding TEXT NOT NULL,
    recovery_policy_binding TEXT NOT NULL,
    artifact_time_policy_binding TEXT NOT NULL,
    auditor_policy_binding TEXT NOT NULL,
    configuration_binding TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS witness_events (
    sequence INTEGER PRIMARY KEY,
    canonical_envelope BLOB NOT NULL CHECK (typeof(canonical_envelope) = 'blob' AND length(canonical_envelope) <= 1048576)
);
CREATE TABLE IF NOT EXISTS witness_checkpoints (
    checkpoint_sequence INTEGER PRIMARY KEY,
    tree_size INTEGER NOT NULL UNIQUE,
    checkpoint_hash TEXT NOT NULL UNIQUE,
    root_hash TEXT NOT NULL,
    canonical_checkpoint BLOB NOT NULL CHECK (typeof(canonical_checkpoint) = 'blob' AND length(canonical_checkpoint) <= 1048576)
);
CREATE TABLE IF NOT EXISTS witness_activation_commits (
    signing_epoch INTEGER PRIMARY KEY,
    canonical_commit BLOB NOT NULL CHECK (typeof(canonical_commit) = 'blob' AND length(canonical_commit) <= 1048576)
);
CREATE TABLE IF NOT EXISTS witness_decisions (
    checkpoint_sequence INTEGER PRIMARY KEY,
    tree_size INTEGER NOT NULL UNIQUE,
    checkpoint_hash TEXT NOT NULL UNIQUE,
    canonical_signature BLOB NOT NULL CHECK (typeof(canonical_signature) = 'blob' AND length(canonical_signature) <= 1048576)
);
CREATE TABLE IF NOT EXISTS witness_pin (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    checkpoint_sequence INTEGER NOT NULL,
    tree_size INTEGER NOT NULL,
    checkpoint_hash TEXT NOT NULL,
    root_hash TEXT NOT NULL,
    signing_epoch INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS witness_seals (
    checkpoint_sequence INTEGER PRIMARY KEY CHECK (checkpoint_sequence >= 0),
    checkpoint_hash TEXT NOT NULL,
    seal_key_id TEXT NOT NULL,
    canonical_seal BLOB NOT NULL CHECK (typeof(canonical_seal) = 'blob' AND length(canonical_seal) <= 1048576)
);
CREATE TABLE IF NOT EXISTS witness_conflicts (
    conflict_hash TEXT PRIMARY KEY,
    canonical_evidence BLOB NOT NULL CHECK (typeof(canonical_evidence) = 'blob' AND length(canonical_evidence) <= 1048576)
);
CREATE TABLE IF NOT EXISTS witness_gossip (
    checkpoint_hash TEXT NOT NULL,
    witness_id TEXT NOT NULL,
    checkpoint_sequence INTEGER NOT NULL CHECK (checkpoint_sequence >= 0),
    tree_size INTEGER NOT NULL CHECK (tree_size > 0),
    canonical_gossip BLOB NOT NULL CHECK (typeof(canonical_gossip) = 'blob' AND length(canonical_gossip) <= 1048576),
    PRIMARY KEY (checkpoint_hash, witness_id)
);
"#;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckpointConflictKind {
    CheckpointSequence,
    TreeSize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointEquivocationEvidence {
    pub schema: String,
    pub kind: CheckpointConflictKind,
    pub first: SignedKeyLogCheckpoint,
    pub conflicting: SignedKeyLogCheckpoint,
    pub detected_at: u64,
}

impl CheckpointEquivocationEvidence {
    pub fn evidence_hash(&self) -> Result<Hash> {
        Ok(chio_core_types::sha256(&canonical_json_bytes(self)?))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointGossip {
    pub checkpoint: SignedKeyLogCheckpoint,
    pub witness_signature: WitnessSignature,
}

pub struct SqliteKeyLogWitness {
    connection: Mutex<Connection>,
    policy: KeyLogPolicy,
    witness_id: WitnessId,
    /// Shared so the witness service can sign readiness proofs with the
    /// same role-bound key.
    backend: Arc<RoleSigner>,
    clock: Arc<dyn Clock>,
    storage_file: crate::DurableSqliteFile,
}

impl SqliteKeyLogWitness {
    #[must_use]
    pub fn witness_id(&self) -> &WitnessId {
        &self.witness_id
    }

    #[must_use]
    pub fn storage_identity(&self) -> Hash {
        self.storage_file.identity()
    }

    pub fn provision(
        path: impl AsRef<Path>,
        policy: KeyLogPolicy,
        witness_id: WitnessId,
        backend: impl Into<Arc<RoleSigner>>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self> {
        let path = path.as_ref();
        crate::provision_durable_sqlite_path(path)?;
        match Self::open(path, policy, witness_id, backend, clock) {
            Ok(witness) => Ok(witness),
            Err(error) => {
                let _ = std::fs::remove_file(path);
                Err(error)
            }
        }
    }

    pub fn open(
        path: impl AsRef<Path>,
        policy: KeyLogPolicy,
        witness_id: WitnessId,
        backend: impl Into<Arc<RoleSigner>>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self> {
        let backend = backend.into();
        let configured = policy
            .witness_keys
            .get(&witness_id)
            .ok_or(KeyringError::InvalidSignature)?;
        crate::signing::require_role(&backend, AuthorityRole::KeyLogWitness)?;
        if backend.public_key()? != *configured {
            return Err(KeyringError::InvalidSignature);
        }
        let path = path.as_ref();
        crate::require_existing_durable_sqlite_path(path)?;
        let storage_file = crate::open_durable_sqlite_file(path, false, true)?;
        let connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        storage_file.validate_live_connection(&connection)?;
        connection.busy_timeout(std::time::Duration::from_secs(5))?;
        connection.execute_batch(
            "PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;",
        )?;
        connection.execute_batch(WITNESS_SCHEMA)?;
        let durable_state_exists = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM witness_events UNION ALL SELECT 1 FROM witness_checkpoints UNION ALL SELECT 1 FROM witness_activation_commits UNION ALL SELECT 1 FROM witness_decisions UNION ALL SELECT 1 FROM witness_pin UNION ALL SELECT 1 FROM witness_conflicts UNION ALL SELECT 1 FROM witness_seals UNION ALL SELECT 1 FROM witness_gossip LIMIT 1)",
            [],
            |row| row.get::<_, i64>(0),
        )? != 0;
        crate::persist_or_validate_policy_binding(&connection, &policy, durable_state_exists)?;
        let witness = Self {
            connection: Mutex::new(connection),
            policy,
            witness_id,
            backend,
            clock,
            storage_file,
        };
        witness.validate_startup()?;
        Ok(witness)
    }

    pub fn sign_candidate(
        &self,
        candidate: &SignedKeyLogCheckpoint,
        response: &KeyLogSyncResponse,
    ) -> Result<WitnessSignature> {
        crate::gossip::ensure_local_checkpoint(candidate, &self.policy)?;
        candidate.check_witness_order()?;
        candidate.verify_operator(&self.policy.operator_key)?;
        let now = self
            .clock
            .unix_millis()
            .map(chio_security_types::clock::UnixMillis::get)?;
        self.policy
            .validate_checkpoint_time(candidate.body.issued_at, now)?;
        let mut connection = self.connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;

        response.validate_bounds()?;
        crate::gossip::ensure_local_sync(response, &self.policy)?;
        for checkpoint in &response.checkpoints {
            checkpoint.verify_operator(&self.policy.operator_key)?;
            self.policy
                .validate_checkpoint_time(checkpoint.body.issued_at, now)?;
        }
        if let Some((first, conflicting, kind)) = response_conflict(&transaction, response)? {
            persist_conflict(&transaction, &self.policy, &first, &conflicting, kind, now)?;
            transaction.commit()?;
            return Err(KeyringError::EquivocationDetected);
        }
        let retained_gossip = match validate_retained_gossip(&transaction, &self.policy, now) {
            Ok(gossip) => gossip,
            Err(KeyringError::EquivocationDetected) => {
                transaction.commit()?;
                return Err(KeyringError::EquivocationDetected);
            }
            Err(error) => return Err(error),
        };
        for checkpoint in std::iter::once(candidate).chain(&response.checkpoints) {
            if let Some((retained, kind)) = gossip_conflict(&retained_gossip, checkpoint)? {
                persist_conflict(&transaction, &self.policy, &retained, checkpoint, kind, now)?;
                transaction.commit()?;
                return Err(KeyringError::EquivocationDetected);
            }
        }

        let history = Archive::Witness.load_history(&transaction)?;
        // Do this before invoking the signer, including on a fresh extension.
        // The combined replay below authenticates the retained prefix.
        let mut decisions = self.load_decisions(&transaction, history.checkpoints())?;
        let sequence = candidate.body.checkpoint_sequence;
        if let Some(signature) = decisions.get(&sequence).cloned() {
            let index = usize::try_from(sequence).map_err(|_| KeyringError::NumericRange)?;
            let checkpoint = history
                .checkpoints()
                .get(index)
                .ok_or(KeyringError::StateInvariant("decided checkpoint is absent"))?;
            if checkpoint.checkpoint_hash()? == candidate.checkpoint_hash()? {
                // A retry can return without applying a page.
                history
                    .replay(
                        &self.policy,
                        now,
                        self.sealed_through(&transaction, &history)?,
                    )?
                    .ok_or(KeyringError::StateInvariant(
                        "witness decision has no retained history",
                    ))?;
                let response_replays_candidate = response.activation_commits.is_empty()
                    && response
                        .checkpoints
                        .last()
                        .map(SignedKeyLogCheckpoint::checkpoint_hash)
                        .transpose()?
                        == Some(candidate.checkpoint_hash()?);
                if response_replays_candidate {
                    transaction.rollback()?;
                    return Ok(signature);
                }
                if !response.checkpoints.is_empty()
                    || !response.event_envelopes.is_empty()
                    || !response.activation_commits.is_empty()
                {
                    let sealed_through = retain_page_seal(
                        &transaction,
                        SealTable::Witness,
                        &self.policy,
                        history.checkpoints(),
                        response,
                    )?;
                    let verified = history.advance(response, &self.policy, now, sealed_through)?;
                    // The pin may only rest on a decided checkpoint. A replay of
                    // this candidate that carries newer checkpoints returns the
                    // existing signature without retaining them.
                    if verified.pin.checkpoint_sequence != candidate.body.checkpoint_sequence {
                        transaction.rollback()?;
                        return Ok(signature);
                    }
                    history.persist(&transaction, &verified)?;
                    self.confirm_decisions(&transaction, &verified.checkpoints, &decisions)?;
                    transaction.commit()?;
                    return Ok(signature);
                }
                transaction.rollback()?;
                return Ok(signature);
            }
            persist_conflict(
                &transaction,
                &self.policy,
                checkpoint,
                candidate,
                CheckpointConflictKind::CheckpointSequence,
                now,
            )?;
            transaction.commit()?;
            return Err(KeyringError::EquivocationDetected);
        }
        if let Some(existing) =
            checkpoint_for_sequence(&transaction, candidate.body.checkpoint_sequence)?
        {
            if existing.checkpoint_hash()? != candidate.checkpoint_hash()? {
                persist_conflict(
                    &transaction,
                    &self.policy,
                    &existing,
                    candidate,
                    CheckpointConflictKind::CheckpointSequence,
                    now,
                )?;
                transaction.commit()?;
                return Err(KeyringError::EquivocationDetected);
            }
        }
        if let Some(existing) = checkpoint_for_tree_size(&transaction, candidate.body.tree_size)? {
            if existing.checkpoint_hash()? != candidate.checkpoint_hash()? {
                persist_conflict(
                    &transaction,
                    &self.policy,
                    &existing,
                    candidate,
                    CheckpointConflictKind::TreeSize,
                    now,
                )?;
                transaction.commit()?;
                return Err(KeyringError::EquivocationDetected);
            }
        }

        let sealed_through = retain_page_seal(
            &transaction,
            SealTable::Witness,
            &self.policy,
            history.checkpoints(),
            response,
        )?;
        let verified = history.advance(response, &self.policy, now, sealed_through)?;
        let verified_candidate =
            verified
                .checkpoints
                .last()
                .ok_or(KeyringError::InvalidCheckpoint(
                    "witness candidate is absent",
                ))?;
        if verified_candidate.checkpoint_hash()? != candidate.checkpoint_hash()? {
            return Err(KeyringError::InvalidCheckpoint(
                "witness candidate is not the synchronization head",
            ));
        }

        let signature = WitnessSignature::sign(candidate, self.witness_id.clone(), &self.backend)?;
        // Retain the actual decision even when the signer uses fresh randomness.
        decisions.insert(sequence, signature.clone());
        crate::retained::require_write(transaction.execute(
            "INSERT INTO witness_decisions (checkpoint_sequence, tree_size, checkpoint_hash, canonical_signature) VALUES (?1, ?2, ?3, ?4)",
            params![
                to_i64(candidate.body.checkpoint_sequence)?,
                to_i64(candidate.body.tree_size)?,
                candidate.checkpoint_hash()?.to_string(),
                canonical_json_bytes(&signature)?,
            ],
        )?)?;
        history.persist(&transaction, &verified)?;
        self.confirm_decisions(&transaction, &verified.checkpoints, &decisions)?;
        transaction.commit()?;
        Ok(signature)
    }

    pub fn import_gossip(&self, gossip: &CheckpointGossip) -> Result<()> {
        crate::gossip::ensure_local_checkpoint(&gossip.checkpoint, &self.policy)?;
        gossip
            .checkpoint
            .verify_operator(&self.policy.operator_key)?;
        let witness_key = self
            .policy
            .witness_keys
            .get(&gossip.witness_signature.witness_id)
            .ok_or(KeyringError::InvalidSignature)?;
        gossip
            .witness_signature
            .verify(&gossip.checkpoint, witness_key)?;
        let now = self
            .clock
            .unix_millis()
            .map(chio_security_types::clock::UnixMillis::get)?;
        self.policy
            .validate_checkpoint_time(gossip.checkpoint.body.issued_at, now)?;
        let mut connection = self.connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Authentication precedes retention. Authentic disagreement is retained
        // with the refusal so a restart cannot erase a known signed split view.
        Archive::Witness.persist_gossip(&transaction, gossip)?;
        match validate_retained_gossip(&transaction, &self.policy, now) {
            Ok(_) => {}
            Err(KeyringError::EquivocationDetected) => {
                transaction.commit()?;
                return Err(KeyringError::EquivocationDetected);
            }
            Err(error) => return Err(error),
        }
        transaction.commit()?;
        Ok(())
    }

    pub fn gossip_observations(&self) -> Result<Vec<CheckpointGossip>> {
        crate::gossip::scoped_gossip(
            load_gossip(&*self.connection()?)?,
            &self.policy,
            self.clock.unix_millis()?.get(),
        )
    }

    pub fn service_gossip_observations(&self) -> Result<Vec<CheckpointGossip>> {
        let mut connection = self.connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Deferred)?;
        let now = self.clock.unix_millis()?.get();
        let mut observations =
            crate::gossip::scoped_gossip(load_gossip(&transaction)?, &self.policy, now)?;
        for gossip in self.local_observations(&transaction, now)? {
            if !observations.contains(&gossip) {
                observations.push(gossip);
            }
        }
        transaction.commit()?;
        observations.sort_by(|left, right| {
            left.checkpoint
                .body
                .checkpoint_sequence
                .cmp(&right.checkpoint.body.checkpoint_sequence)
                .then_with(|| {
                    left.witness_signature
                        .witness_id
                        .cmp(&right.witness_signature.witness_id)
                })
        });
        Ok(observations)
    }

    pub fn pin(&self) -> Result<Option<crate::KeyLogPin>> {
        Archive::Witness.load_pin(&*self.connection()?)
    }

    pub fn conflicts(&self) -> Result<Vec<CheckpointEquivocationEvidence>> {
        crate::gossip::scoped_conflicts(
            Archive::Witness.load_conflicts(&*self.connection()?)?,
            &self.policy,
        )
    }

    pub fn gossip_for_sequence(&self, sequence: u64) -> Result<Option<CheckpointGossip>> {
        let mut connection = self.connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Deferred)?;
        let observations =
            self.local_observations(&transaction, self.clock.unix_millis()?.get())?;
        transaction.commit()?;
        Ok(observations
            .into_iter()
            .find(|observation| observation.checkpoint.body.checkpoint_sequence == sequence))
    }

    /// The highest position the retained witness seals cover.
    fn sealed_through(
        &self,
        connection: &Connection,
        history: &crate::retained::StoredHistory,
    ) -> Result<Option<crate::seal::SealedHead>> {
        crate::SealEvidence::sealed_through(
            &self.policy,
            history.checkpoints(),
            &SealTable::Witness.load(connection)?,
        )
    }

    fn local_observations(
        &self,
        connection: &Connection,
        now: u64,
    ) -> Result<Vec<CheckpointGossip>> {
        let history = Archive::Witness.load_history(connection)?;
        let sealed_through = self.sealed_through(connection, &history)?;
        let Some(verified) = history.replay(&self.policy, now, sealed_through)? else {
            return Ok(Vec::new());
        };
        let mut decisions = self.load_decisions(connection, &verified.checkpoints)?;
        Ok(verified
            .checkpoints
            .into_iter()
            .filter_map(|checkpoint| {
                let witness_signature = decisions.remove(&checkpoint.body.checkpoint_sequence)?;
                Some(CheckpointGossip {
                    checkpoint,
                    witness_signature,
                })
            })
            .collect())
    }

    fn validate_startup(&self) -> Result<()> {
        let mut connection = self.connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = self.clock.unix_millis()?.get();
        match validate_retained_gossip(&transaction, &self.policy, now) {
            Ok(_) => {
                self.local_observations(&transaction, now)?;
                transaction.commit()?;
                Ok(())
            }
            Err(KeyringError::EquivocationDetected) => {
                // Preserve a fork observed during startup, even on refusal.
                transaction.commit()?;
                Err(KeyringError::EquivocationDetected)
            }
            Err(error) => Err(error),
        }
    }

    // A witness statement signs the checkpoint hash, not its storage
    // label. Bind the local label and its enrolled public key separately.
    fn load_decisions(
        &self,
        connection: &Connection,
        checkpoints: &[SignedKeyLogCheckpoint],
    ) -> Result<BTreeMap<u64, WitnessSignature>> {
        let key = self
            .policy
            .witness_keys
            .get(&self.witness_id)
            .ok_or(KeyringError::InvalidSignature)?;
        let mut stmt = connection.prepare(
            "SELECT checkpoint_sequence, tree_size, checkpoint_hash,
             CASE WHEN length(canonical_signature) <= 1048576 THEN canonical_signature END
             FROM witness_decisions ORDER BY checkpoint_sequence",
        )?;
        let mut rows = stmt.query([])?;
        let mut signatures = BTreeMap::new();
        while let Some(row) = rows.next()? {
            let sequence = from_i64(row.get(0)?)?;
            let index = usize::try_from(sequence).map_err(|_| KeyringError::NumericRange)?;
            let checkpoint = checkpoints.get(index).ok_or(KeyringError::StateInvariant(
                "witness decision references a checkpoint outside retained history",
            ))?;
            if sequence != checkpoint.body.checkpoint_sequence
                || from_i64(row.get(1)?)? != checkpoint.body.tree_size
                || row.get::<_, String>(2)? != checkpoint.checkpoint_hash()?.to_string()
            {
                return Err(KeyringError::StateInvariant(
                    "witness decision index differs from checkpoint",
                ));
            }
            let bytes = row.get_ref(3)?.as_blob().map_err(|_| {
                KeyringError::StateInvariant("retained witness decision is oversized or not a blob")
            })?;
            let signature: WitnessSignature = crate::from_bounded_json(bytes)?;
            if signature.witness_id != self.witness_id {
                return Err(KeyringError::StateInvariant(
                    "witness decision has a different signer",
                ));
            }
            signature.verify(checkpoint, key)?;
            signatures.insert(sequence, signature);
        }
        Ok(signatures)
    }

    fn confirm_decisions(
        &self,
        connection: &Connection,
        checkpoints: &[SignedKeyLogCheckpoint],
        expected: &BTreeMap<u64, WitnessSignature>,
    ) -> Result<()> {
        if &self.load_decisions(connection, checkpoints)? != expected {
            return Err(KeyringError::StateInvariant(
                "retained witness decisions changed",
            ));
        }
        Ok(())
    }

    fn connection(&self) -> Result<MutexGuard<'_, Connection>> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| KeyringError::Synchronization)?;
        self.storage_file.validate()?;
        Ok(connection)
    }
}

fn response_conflict(
    connection: &Connection,
    response: &KeyLogSyncResponse,
) -> Result<
    Option<(
        SignedKeyLogCheckpoint,
        SignedKeyLogCheckpoint,
        CheckpointConflictKind,
    )>,
> {
    let mut sequences = BTreeMap::new();
    let mut tree_sizes = BTreeMap::new();
    for checkpoint in &response.checkpoints {
        if let Some(first) =
            checkpoint_for_sequence(connection, checkpoint.body.checkpoint_sequence)?
        {
            if first.checkpoint_hash()? != checkpoint.checkpoint_hash()? {
                return Ok(Some((
                    first,
                    checkpoint.clone(),
                    CheckpointConflictKind::CheckpointSequence,
                )));
            }
        }
        if let Some(first) = checkpoint_for_tree_size(connection, checkpoint.body.tree_size)? {
            if first.checkpoint_hash()? != checkpoint.checkpoint_hash()? {
                return Ok(Some((
                    first,
                    checkpoint.clone(),
                    CheckpointConflictKind::TreeSize,
                )));
            }
        }
        if let Some(first) = sequences.insert(checkpoint.body.checkpoint_sequence, checkpoint) {
            if first.checkpoint_hash()? != checkpoint.checkpoint_hash()? {
                return Ok(Some((
                    first.clone(),
                    checkpoint.clone(),
                    CheckpointConflictKind::CheckpointSequence,
                )));
            }
        }
        if let Some(first) = tree_sizes.insert(checkpoint.body.tree_size, checkpoint) {
            if first.checkpoint_hash()? != checkpoint.checkpoint_hash()? {
                return Ok(Some((
                    first.clone(),
                    checkpoint.clone(),
                    CheckpointConflictKind::TreeSize,
                )));
            }
        }
    }
    Ok(None)
}

fn persist_conflict(
    connection: &Connection,
    policy: &KeyLogPolicy,
    first: &SignedKeyLogCheckpoint,
    conflicting: &SignedKeyLogCheckpoint,
    kind: CheckpointConflictKind,
    detected_at: u64,
) -> Result<()> {
    let evidence = CheckpointEquivocationEvidence {
        schema: CHECKPOINT_EQUIVOCATION_SCHEMA.to_string(),
        kind,
        first: first.clone(),
        conflicting: conflicting.clone(),
        detected_at,
    };
    Archive::Witness.persist_conflict(connection, policy, &evidence)
}

fn checkpoint_for_sequence(
    connection: &Connection,
    sequence: u64,
) -> Result<Option<SignedKeyLogCheckpoint>> {
    bounded_checkpoint_query(
        connection,
        "SELECT CASE WHEN length(canonical_checkpoint) <= 1048576 THEN canonical_checkpoint END FROM witness_checkpoints WHERE checkpoint_sequence = ?1",
        to_i64(sequence)?,
    )
}

fn checkpoint_for_tree_size(
    connection: &Connection,
    tree_size: u64,
) -> Result<Option<SignedKeyLogCheckpoint>> {
    bounded_checkpoint_query(
        connection,
        "SELECT CASE WHEN length(canonical_checkpoint) <= 1048576 THEN canonical_checkpoint END FROM witness_checkpoints WHERE tree_size = ?1",
        to_i64(tree_size)?,
    )
}

/// Retained gossip that names a different checkpoint at the same sequence or
/// tree size is signed evidence of a split view.
fn gossip_conflict(
    observations: &[CheckpointGossip],
    checkpoint: &SignedKeyLogCheckpoint,
) -> Result<Option<(SignedKeyLogCheckpoint, CheckpointConflictKind)>> {
    let hash = checkpoint.checkpoint_hash()?;
    for gossip in observations {
        let retained = &gossip.checkpoint;
        if retained.body.checkpoint_sequence == checkpoint.body.checkpoint_sequence
            && retained.checkpoint_hash()? != hash
        {
            return Ok(Some((
                retained.clone(),
                CheckpointConflictKind::CheckpointSequence,
            )));
        }
    }
    for gossip in observations {
        let retained = &gossip.checkpoint;
        if retained.body.tree_size == checkpoint.body.tree_size
            && retained.checkpoint_hash()? != hash
        {
            return Ok(Some((retained.clone(), CheckpointConflictKind::TreeSize)));
        }
    }
    Ok(None)
}

fn load_gossip(connection: &Connection) -> Result<Vec<CheckpointGossip>> {
    let mut statement = connection.prepare(
        "SELECT CASE WHEN length(canonical_gossip) <= 1048576 THEN canonical_gossip END FROM witness_gossip ORDER BY checkpoint_sequence, checkpoint_hash, witness_id",
    )?;
    let rows = statement.query_map([], |row| row.get::<_, Option<Vec<u8>>>(0))?;
    let mut observations = Vec::new();
    for row in rows {
        let bytes = row?.ok_or(KeyringError::StateInvariant(
            "witness gossip exceeds byte limit",
        ))?;
        observations.push(crate::from_bounded_json(&bytes)?);
    }
    Ok(observations)
}

fn validate_retained_gossip(
    connection: &Connection,
    policy: &KeyLogPolicy,
    now: u64,
) -> Result<Vec<CheckpointGossip>> {
    let observations = crate::gossip::scoped_gossip(load_gossip(connection)?, policy, now)?;
    crate::gossip::scoped_conflicts(Archive::Witness.load_conflicts(connection)?, policy)?;
    let checkpoints = Archive::Witness.load_checkpoints(connection)?;
    for checkpoint in &checkpoints {
        crate::gossip::ensure_local_checkpoint(checkpoint, policy)?;
        checkpoint.verify_operator(&policy.operator_key)?;
        policy.validate_checkpoint_time(checkpoint.body.issued_at, now)?;
    }
    let mut sequences = BTreeMap::<u64, &SignedKeyLogCheckpoint>::new();
    let mut tree_sizes = BTreeMap::<u64, &SignedKeyLogCheckpoint>::new();
    for checkpoint in checkpoints
        .iter()
        .chain(observations.iter().map(|gossip| &gossip.checkpoint))
    {
        let hash = checkpoint.checkpoint_hash()?;
        if let Some(first) = sequences.get(&checkpoint.body.checkpoint_sequence) {
            if first.checkpoint_hash()? != hash {
                persist_conflict(
                    connection,
                    policy,
                    first,
                    checkpoint,
                    CheckpointConflictKind::CheckpointSequence,
                    now,
                )?;
                return Err(KeyringError::EquivocationDetected);
            }
        }
        if let Some(first) = tree_sizes.get(&checkpoint.body.tree_size) {
            if first.checkpoint_hash()? != hash {
                persist_conflict(
                    connection,
                    policy,
                    first,
                    checkpoint,
                    CheckpointConflictKind::TreeSize,
                    now,
                )?;
                return Err(KeyringError::EquivocationDetected);
            }
        }
        sequences.insert(checkpoint.body.checkpoint_sequence, checkpoint);
        tree_sizes.insert(checkpoint.body.tree_size, checkpoint);
    }
    Ok(observations)
}

fn bounded_checkpoint_query(
    connection: &Connection,
    sql: &str,
    value: i64,
) -> Result<Option<SignedKeyLogCheckpoint>> {
    let bytes = connection
        .query_row(sql, [value], |row| row.get::<_, Option<Vec<u8>>>(0))
        .optional()?
        .flatten();
    bytes
        .map(|bytes| SignedKeyLogCheckpoint::from_canonical_bytes(&bytes))
        .transpose()
}

fn to_i64(value: u64) -> Result<i64> {
    i64::try_from(value).map_err(|_| KeyringError::NumericRange)
}

fn from_i64(value: i64) -> Result<u64> {
    u64::try_from(value).map_err(|_| KeyringError::NumericRange)
}
