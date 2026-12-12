use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use chio_core_types::crypto::{ensure_schema_role, SigningWrapper};
use chio_core_types::{canonical_json_bytes, Hash, KeyId};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use sha2::{Digest, Sha512};

use crate::{
    verify_retained_history, verify_sync_update, ArtifactTimeAnchorKind, ArtifactTimeEvidence,
    CheckpointConflictKind, CheckpointEquivocationEvidence, CheckpointGossip, Clock, KeyLogPin,
    KeyLogPolicy, KeyLogState, KeyLogSyncResponse, KeyStatusVerification, KeyringArtifactSignature,
    KeyringError, Result, SealedKeyLogHead, SignedArtifactTimeAnchor, SignedKeyActivationCommit,
    SignedKeyLogCheckpoint, SignedKeyLogEvent, WitnessId, CHECKPOINT_EQUIVOCATION_SCHEMA,
};

pub(crate) const VERIFIER_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS keyring_policy_binding (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    witness_roster_binding TEXT NOT NULL,
    recovery_policy_binding TEXT NOT NULL,
    artifact_time_policy_binding TEXT NOT NULL,
    auditor_policy_binding TEXT NOT NULL,
    configuration_binding TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS verifier_events (
    sequence INTEGER PRIMARY KEY,
    canonical_envelope BLOB NOT NULL CHECK (typeof(canonical_envelope) = 'blob' AND length(canonical_envelope) <= 1048576)
);
CREATE TABLE IF NOT EXISTS verifier_checkpoints (
    checkpoint_sequence INTEGER PRIMARY KEY,
    tree_size INTEGER NOT NULL UNIQUE,
    checkpoint_hash TEXT NOT NULL UNIQUE,
    root_hash TEXT NOT NULL,
    canonical_checkpoint BLOB NOT NULL CHECK (typeof(canonical_checkpoint) = 'blob' AND length(canonical_checkpoint) <= 1048576)
);
CREATE TABLE IF NOT EXISTS verifier_activation_commits (
    signing_epoch INTEGER PRIMARY KEY,
    canonical_commit BLOB NOT NULL CHECK (typeof(canonical_commit) = 'blob' AND length(canonical_commit) <= 1048576)
);
CREATE TABLE IF NOT EXISTS verifier_pin (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    checkpoint_sequence INTEGER NOT NULL,
    tree_size INTEGER NOT NULL,
    checkpoint_hash TEXT NOT NULL,
    root_hash TEXT NOT NULL,
    signing_epoch INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS verifier_conflicts (
    conflict_hash TEXT PRIMARY KEY,
    canonical_evidence BLOB NOT NULL CHECK (typeof(canonical_evidence) = 'blob' AND length(canonical_evidence) <= 1048576)
);
CREATE TABLE IF NOT EXISTS verifier_gossip (
    checkpoint_hash TEXT NOT NULL,
    witness_id TEXT NOT NULL,
    checkpoint_sequence INTEGER NOT NULL CHECK (checkpoint_sequence >= 0),
    tree_size INTEGER NOT NULL CHECK (tree_size > 0),
    canonical_gossip BLOB NOT NULL CHECK (typeof(canonical_gossip) = 'blob' AND length(canonical_gossip) <= 1048576),
    PRIMARY KEY (checkpoint_hash, witness_id)
);
CREATE TABLE IF NOT EXISTS verifier_witness_identities (
    witness_id TEXT PRIMARY KEY,
    storage_identity TEXT NOT NULL,
    highest_checkpoint_sequence INTEGER CHECK (highest_checkpoint_sequence >= 0)
);
"#;

pub struct SqlitePinnedKeyLogVerifier {
    connection: Mutex<Connection>,
    policy: KeyLogPolicy,
    clock: Arc<dyn Clock>,
    storage_file: crate::DurableSqliteFile,
}

impl SqlitePinnedKeyLogVerifier {
    #[must_use]
    pub fn storage_identity(&self) -> Hash {
        self.storage_file.identity()
    }

    pub fn provision(
        path: impl AsRef<Path>,
        policy: KeyLogPolicy,
        clock: Arc<dyn Clock>,
    ) -> Result<Self> {
        let path = path.as_ref();
        crate::provision_durable_sqlite_path(path)?;
        match Self::open(path, policy, clock) {
            Ok(verifier) => Ok(verifier),
            Err(error) => {
                let _ = std::fs::remove_file(path);
                Err(error)
            }
        }
    }

    pub fn open(
        path: impl AsRef<Path>,
        policy: KeyLogPolicy,
        clock: Arc<dyn Clock>,
    ) -> Result<Self> {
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
        connection.execute_batch(VERIFIER_SCHEMA)?;
        let durable_state_exists = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM verifier_events UNION ALL SELECT 1 FROM verifier_checkpoints UNION ALL SELECT 1 FROM verifier_activation_commits UNION ALL SELECT 1 FROM verifier_pin UNION ALL SELECT 1 FROM verifier_conflicts UNION ALL SELECT 1 FROM verifier_gossip UNION ALL SELECT 1 FROM verifier_witness_identities LIMIT 1)",
            [],
            |row| row.get::<_, i64>(0),
        )? != 0;
        crate::persist_or_validate_policy_binding(&connection, &policy, durable_state_exists)?;
        let verifier = Self {
            connection: Mutex::new(connection),
            policy,
            clock,
            storage_file,
        };
        verifier.validate_startup()?;
        Ok(verifier)
    }

    pub fn apply_sync(&self, response: &KeyLogSyncResponse) -> Result<KeyLogPin> {
        let now = self
            .clock
            .unix_millis()
            .map(chio_security_types::clock::UnixMillis::get)?;
        let mut connection = self.connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        response.validate_bounds()?;
        crate::gossip::ensure_local_sync(response, &self.policy)?;
        for checkpoint in &response.checkpoints {
            checkpoint.verify_operator(&self.policy.operator_key)?;
            self.policy
                .validate_checkpoint_time(checkpoint.body.issued_at, now)?;
        }
        let gossip = match validate_retained_gossip(&transaction, &self.policy, now) {
            Ok(gossip) => gossip,
            Err(KeyringError::EquivocationDetected) => {
                transaction.commit()?;
                return Err(KeyringError::EquivocationDetected);
            }
            Err(error) => return Err(error),
        };
        if let Some(conflict) = find_response_conflict(&transaction, response, &gossip, now)? {
            persist_conflict(&transaction, &conflict)?;
            transaction.commit()?;
            return Err(KeyringError::EquivocationDetected);
        }
        let events = load_events(&transaction)?;
        let checkpoints = load_checkpoints(&transaction)?;
        let commits = load_commits(&transaction)?;
        let verified = verify_sync_update(
            &events,
            &checkpoints,
            &commits,
            response,
            &self.policy,
            now,
            true,
        )?;
        persist_verified(&transaction, &verified)?;
        transaction.commit()?;
        Ok(verified.pin)
    }

    pub fn import_gossip(&self, gossip: &CheckpointGossip) -> Result<()> {
        crate::gossip::ensure_local_checkpoint(&gossip.checkpoint, &self.policy)?;
        gossip
            .checkpoint
            .verify_operator(&self.policy.operator_key)?;
        let key = self
            .policy
            .witness_keys
            .get(&gossip.witness_signature.witness_id)
            .ok_or(KeyringError::InvalidSignature)?;
        gossip.witness_signature.verify(&gossip.checkpoint, key)?;
        let now = self
            .clock
            .unix_millis()
            .map(chio_security_types::clock::UnixMillis::get)?;
        self.policy
            .validate_checkpoint_time(gossip.checkpoint.body.issued_at, now)?;
        let mut connection = self.connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        persist_gossip(&transaction, gossip)?;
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

    pub fn verify_key_for_artifact(
        &self,
        key_id: &KeyId,
        artifact_hash: &Hash,
        time_evidence: &ArtifactTimeEvidence,
    ) -> Result<KeyStatusVerification> {
        let connection = self.connection()?;
        let state = rebuild_state(
            &connection,
            &self.policy,
            self.clock
                .unix_millis()
                .map(chio_security_types::clock::UnixMillis::get)?,
        )?;
        state.verification_key_for_artifact(key_id, artifact_hash, time_evidence)
    }

    /// Imports a seal over a retained checkpoint. The seal is verified
    /// against the retained head before anything is stored, and every seal is
    /// refused until seal delegations exist (w2a B1).
    pub fn import_seal(&self, head: &SealedKeyLogHead) -> Result<()> {
        let checkpoint = load_checkpoints(&*self.connection()?)?
            .into_iter()
            .find(|checkpoint| checkpoint.body.checkpoint_sequence == head.checkpoint_sequence)
            .ok_or(KeyringError::SealRejected(
                "seal names a checkpoint this verifier does not retain",
            ))?;
        head.verify(&checkpoint, &self.policy.cold_root)
    }

    /// Verify the complete router evidence for exact artifact bytes against a
    /// single retained verifier snapshot. This binds the artifact's schema id
    /// and the log's role, the artifact signature, router fence,
    /// trusted-time signature, referenced checkpoint, signing epoch, and the
    /// key's status at the anchored key-log position in one operation.
    pub fn verify_artifact_signing_evidence(
        &self,
        schema_id: &str,
        artifact: &[u8],
        signature_evidence: &KeyringArtifactSignature,
        signed_time_anchor: &SignedArtifactTimeAnchor,
    ) -> Result<KeyStatusVerification> {
        let wrapper =
            SigningWrapper::from_bytes(artifact).map_err(|_| KeyringError::InvalidSignature)?;
        let schema_digest: [u8; 64] = Sha512::digest(schema_id.as_bytes()).into();
        if wrapper.schema_digest() != &schema_digest {
            return Err(KeyringError::InvalidSignature);
        }
        ensure_schema_role(schema_id, self.policy.role)?;
        let now = self
            .clock
            .unix_millis()
            .map(chio_security_types::clock::UnixMillis::get)?;
        let connection = self.connection()?;
        ensure_no_local_conflicts(&connection, &self.policy)?;
        let events = load_events(&connection)?;
        let checkpoints = load_checkpoints(&connection)?;
        let activation_commits = load_commits(&connection)?;
        let verified = verify_retained_history(
            &events,
            &checkpoints,
            &activation_commits,
            &self.policy,
            now,
            true,
        )?;
        let artifact_hash = crate::router::artifact_hash(artifact)?;
        if signature_evidence.artifact_hash != artifact_hash
            || signed_time_anchor.body.artifact_hash != artifact_hash
        {
            return Err(KeyringError::InvalidArtifactTimeEvidence);
        }
        verify_verifier_artifact_anchor_context(&checkpoints, signed_time_anchor)?;
        let time_verifier = self.policy.artifact_time_verifier(
            Arc::clone(&self.clock),
            self.policy.max_checkpoint_future_skew,
        )?;
        let time_evidence = time_verifier.verify(signed_time_anchor)?;
        if time_evidence.artifact_hash() != artifact_hash {
            return Err(KeyringError::InvalidArtifactTimeEvidence);
        }
        let epoch_key = verifier_key_for_epoch(
            &events,
            &activation_commits,
            signature_evidence.signing_epoch,
        )?;
        if epoch_key.body.key_id != signature_evidence.key_id {
            return Err(KeyringError::InvalidArtifactTimeEvidence);
        }
        signature_evidence.verify_artifact_bytes(&epoch_key.body.public_key, artifact)?;
        let verification = verified.state.verification_key_for_artifact(
            &signature_evidence.key_id,
            &artifact_hash,
            &time_evidence,
        )?;
        if verification.key().record().public_key != epoch_key.body.public_key {
            return Err(KeyringError::InvalidArtifactTimeEvidence);
        }
        Ok(verification)
    }

    pub fn pin(&self) -> Result<Option<KeyLogPin>> {
        load_pin(&*self.connection()?)
    }

    pub fn witnessed_state(&self) -> Result<Option<KeyLogState>> {
        let connection = self.connection()?;
        if load_events(&connection)?.is_empty() {
            return Ok(None);
        }
        rebuild_state(
            &connection,
            &self.policy,
            self.clock
                .unix_millis()
                .map(chio_security_types::clock::UnixMillis::get)?,
        )
        .map(Some)
    }

    pub fn conflicts(&self) -> Result<Vec<CheckpointEquivocationEvidence>> {
        crate::gossip::scoped_conflicts(load_conflicts(&*self.connection()?)?, &self.policy)
    }

    /// Pin a witness's durable storage identity the first time this verifier
    /// observes it, and refuse a later observation under the same witness
    /// identifier that presents another storage identity or a pin behind the
    /// highest checkpoint this verifier saw it hold. A replaced, restored or
    /// re-provisioned witness store has lost the decisions that keep its
    /// signatures non-equivocating. The record is durable, so it also binds
    /// the observations made after this verifier restarts.
    pub fn pin_witness_observation(
        &self,
        witness_id: &WitnessId,
        storage_identity: Hash,
        pin: Option<&KeyLogPin>,
    ) -> Result<()> {
        if !self.policy.witness_keys.contains_key(witness_id) {
            return Err(KeyringError::InvalidSignature);
        }
        let observed = pin.map(|pin| to_i64(pin.checkpoint_sequence)).transpose()?;
        let identity = storage_identity.to_hex();
        let mut connection = self.connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let recorded = transaction
            .query_row(
                "SELECT storage_identity, highest_checkpoint_sequence FROM verifier_witness_identities WHERE witness_id = ?1",
                params![witness_id.as_str()],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<i64>>(1)?)),
            )
            .optional()?;
        let highest = match recorded {
            None => observed,
            Some((recorded_identity, _)) if recorded_identity != identity => {
                return Err(KeyringError::WitnessIdentityChanged);
            }
            Some((_, Some(recorded))) if observed.is_none_or(|observed| observed < recorded) => {
                return Err(KeyringError::WitnessIdentityChanged);
            }
            Some((_, recorded)) => recorded.max(observed),
        };
        transaction.execute(
            "INSERT INTO verifier_witness_identities (witness_id, storage_identity, highest_checkpoint_sequence) VALUES (?1, ?2, ?3) ON CONFLICT (witness_id) DO UPDATE SET highest_checkpoint_sequence = excluded.highest_checkpoint_sequence",
            params![witness_id.as_str(), identity, highest],
        )?;
        transaction.commit()?;
        Ok(())
    }

    fn validate_startup(&self) -> Result<()> {
        let connection = self.connection()?;
        let events = load_events(&connection)?;
        let checkpoints = load_checkpoints(&connection)?;
        let commits = load_commits(&connection)?;
        let pin = load_pin(&connection)?;
        validate_retained_gossip(
            &connection,
            &self.policy,
            self.clock
                .unix_millis()
                .map(chio_security_types::clock::UnixMillis::get)?,
        )?;
        if events.is_empty() {
            if !checkpoints.is_empty() || !commits.is_empty() || pin.is_some() {
                return Err(KeyringError::StateInvariant(
                    "empty verifier has retained verification state",
                ));
            }
            return Ok(());
        }
        let verified = verify_retained_history(
            &events,
            &checkpoints,
            &commits,
            &self.policy,
            self.clock
                .unix_millis()
                .map(chio_security_types::clock::UnixMillis::get)?,
            true,
        )?;
        if pin.as_ref() != Some(&verified.pin) {
            return Err(KeyringError::StateInvariant(
                "verifier pin does not match retained history",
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

pub struct KeyLogAuditMonitor {
    verifier: SqlitePinnedKeyLogVerifier,
}

impl KeyLogAuditMonitor {
    #[must_use]
    pub fn new(verifier: SqlitePinnedKeyLogVerifier) -> Self {
        Self { verifier }
    }

    pub fn poll(&self, response: &KeyLogSyncResponse) -> Result<KeyLogPin> {
        self.verifier.apply_sync(response)
    }

    pub fn import_gossip(&self, gossip: &CheckpointGossip) -> Result<()> {
        self.verifier.import_gossip(gossip)
    }

    pub fn pin(&self) -> Result<Option<KeyLogPin>> {
        self.verifier.pin()
    }

    pub fn conflicts(&self) -> Result<Vec<CheckpointEquivocationEvidence>> {
        self.verifier.conflicts()
    }

    pub fn gossip_observations(&self) -> Result<Vec<CheckpointGossip>> {
        self.verifier.gossip_observations()
    }

    pub fn pin_witness_observation(
        &self,
        witness_id: &WitnessId,
        storage_identity: Hash,
        pin: Option<&KeyLogPin>,
    ) -> Result<()> {
        self.verifier
            .pin_witness_observation(witness_id, storage_identity, pin)
    }
}

fn rebuild_state(connection: &Connection, policy: &KeyLogPolicy, now: u64) -> Result<KeyLogState> {
    ensure_no_local_conflicts(connection, policy)?;
    let checkpoints = load_checkpoints(connection)?;
    let events = load_events(connection)?;
    let commits = load_commits(connection)?;
    Ok(verify_retained_history(&events, &checkpoints, &commits, policy, now, true)?.state)
}

fn verify_verifier_artifact_anchor_context(
    checkpoints: &[SignedKeyLogCheckpoint],
    anchor: &SignedArtifactTimeAnchor,
) -> Result<()> {
    let ArtifactTimeAnchorKind::KeyLogCheckpoint {
        checkpoint_sequence,
        checkpoint_hash,
    } = &anchor.body.anchor;
    let checkpoint = checkpoints
        .iter()
        .find(|checkpoint| checkpoint.body.checkpoint_sequence == *checkpoint_sequence)
        .ok_or(KeyringError::InvalidArtifactTimeEvidence)?;
    if checkpoint.checkpoint_hash()? != *checkpoint_hash
        || checkpoint.body.issued_at > anchor.body.anchored_at
    {
        return Err(KeyringError::InvalidArtifactTimeEvidence);
    }
    Ok(())
}

fn verifier_key_for_epoch<'a>(
    events: &'a [SignedKeyLogEvent],
    activation_commits: &[SignedKeyActivationCommit],
    signing_epoch: u64,
) -> Result<&'a SignedKeyLogEvent> {
    if signing_epoch == 0 {
        return events
            .first()
            .ok_or(KeyringError::InvalidArtifactTimeEvidence);
    }
    let index = usize::try_from(
        signing_epoch
            .checked_sub(1)
            .ok_or(KeyringError::NumericRange)?,
    )
    .map_err(|_| KeyringError::NumericRange)?;
    let commit = activation_commits
        .get(index)
        .ok_or(KeyringError::InvalidArtifactTimeEvidence)?;
    events
        .iter()
        .find(|event| event.body.event_id == commit.body.event_id)
        .ok_or(KeyringError::InvalidArtifactTimeEvidence)
}

fn persist_verified(connection: &Connection, verified: &crate::sync::VerifiedKeyLog) -> Result<()> {
    for event in &verified.events {
        connection.execute(
            "INSERT OR IGNORE INTO verifier_events (sequence, canonical_envelope) VALUES (?1, ?2)",
            params![
                to_i64(event.body.sequence)?,
                event.canonical_envelope_bytes()?
            ],
        )?;
    }
    for checkpoint in &verified.checkpoints {
        connection.execute(
            "INSERT OR IGNORE INTO verifier_checkpoints (checkpoint_sequence, tree_size, checkpoint_hash, root_hash, canonical_checkpoint) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                to_i64(checkpoint.body.checkpoint_sequence)?,
                to_i64(checkpoint.body.tree_size)?,
                checkpoint.checkpoint_hash()?.to_string(),
                checkpoint.body.root_hash.to_string(),
                canonical_json_bytes(checkpoint)?,
            ],
        )?;
    }
    for commit in &verified.activation_commits {
        connection.execute(
            "INSERT OR IGNORE INTO verifier_activation_commits (signing_epoch, canonical_commit) VALUES (?1, ?2)",
            params![to_i64(commit.body.signing_epoch)?, commit.canonical_bytes()?],
        )?;
    }
    connection.execute(
        "INSERT INTO verifier_pin (singleton, checkpoint_sequence, tree_size, checkpoint_hash, root_hash, signing_epoch) VALUES (1, ?1, ?2, ?3, ?4, ?5) ON CONFLICT(singleton) DO UPDATE SET checkpoint_sequence = excluded.checkpoint_sequence, tree_size = excluded.tree_size, checkpoint_hash = excluded.checkpoint_hash, root_hash = excluded.root_hash, signing_epoch = excluded.signing_epoch",
        params![
            to_i64(verified.pin.checkpoint_sequence)?,
            to_i64(verified.pin.tree_size)?,
            verified.pin.checkpoint_hash.to_string(),
            verified.pin.root_hash.to_string(),
            to_i64(verified.pin.signing_epoch)?,
        ],
    )?;
    Ok(())
}

fn find_response_conflict(
    connection: &Connection,
    response: &KeyLogSyncResponse,
    gossip: &[CheckpointGossip],
    detected_at: u64,
) -> Result<Option<CheckpointEquivocationEvidence>> {
    let mut sequences = BTreeMap::new();
    let mut tree_sizes = BTreeMap::new();
    for checkpoint in &response.checkpoints {
        if let Some(conflict) =
            find_checkpoint_conflict(connection, checkpoint, gossip, detected_at)?
        {
            return Ok(Some(conflict));
        }
        if let Some(first) = sequences.insert(checkpoint.body.checkpoint_sequence, checkpoint) {
            if first.checkpoint_hash()? != checkpoint.checkpoint_hash()? {
                return Ok(Some(evidence(
                    first.clone(),
                    checkpoint.clone(),
                    CheckpointConflictKind::CheckpointSequence,
                    detected_at,
                )));
            }
        }
        if let Some(first) = tree_sizes.insert(checkpoint.body.tree_size, checkpoint) {
            if first.checkpoint_hash()? != checkpoint.checkpoint_hash()? {
                return Ok(Some(evidence(
                    first.clone(),
                    checkpoint.clone(),
                    CheckpointConflictKind::TreeSize,
                    detected_at,
                )));
            }
        }
    }
    Ok(None)
}

fn find_checkpoint_conflict(
    connection: &Connection,
    candidate: &SignedKeyLogCheckpoint,
    gossip: &[CheckpointGossip],
    detected_at: u64,
) -> Result<Option<CheckpointEquivocationEvidence>> {
    if let Some(first) = checkpoint_query(
        connection,
        "SELECT CASE WHEN length(canonical_checkpoint) <= 1048576 THEN canonical_checkpoint END FROM verifier_checkpoints WHERE checkpoint_sequence = ?1",
        to_i64(candidate.body.checkpoint_sequence)?,
    )? {
        if first.checkpoint_hash()? != candidate.checkpoint_hash()? {
            return Ok(Some(evidence(
                first,
                candidate.clone(),
                CheckpointConflictKind::CheckpointSequence,
                detected_at,
            )));
        }
    }
    for observation in gossip {
        let first = &observation.checkpoint;
        if first.body.checkpoint_sequence == candidate.body.checkpoint_sequence
            && first.checkpoint_hash()? != candidate.checkpoint_hash()?
        {
            return Ok(Some(evidence(
                first.clone(),
                candidate.clone(),
                CheckpointConflictKind::CheckpointSequence,
                detected_at,
            )));
        }
    }
    if let Some(first) = checkpoint_query(
        connection,
        "SELECT CASE WHEN length(canonical_checkpoint) <= 1048576 THEN canonical_checkpoint END FROM verifier_checkpoints WHERE tree_size = ?1",
        to_i64(candidate.body.tree_size)?,
    )? {
        if first.checkpoint_hash()? != candidate.checkpoint_hash()? {
            return Ok(Some(evidence(
                first,
                candidate.clone(),
                CheckpointConflictKind::TreeSize,
                detected_at,
            )));
        }
    }
    for observation in gossip {
        let first = &observation.checkpoint;
        if first.body.tree_size == candidate.body.tree_size
            && first.checkpoint_hash()? != candidate.checkpoint_hash()?
        {
            return Ok(Some(evidence(
                first.clone(),
                candidate.clone(),
                CheckpointConflictKind::TreeSize,
                detected_at,
            )));
        }
    }
    Ok(None)
}

fn evidence(
    first: SignedKeyLogCheckpoint,
    conflicting: SignedKeyLogCheckpoint,
    kind: CheckpointConflictKind,
    detected_at: u64,
) -> CheckpointEquivocationEvidence {
    CheckpointEquivocationEvidence {
        schema: CHECKPOINT_EQUIVOCATION_SCHEMA.to_string(),
        kind,
        first,
        conflicting,
        detected_at,
    }
}

fn persist_conflict(
    connection: &Connection,
    evidence: &CheckpointEquivocationEvidence,
) -> Result<()> {
    connection.execute(
        "INSERT OR IGNORE INTO verifier_conflicts (conflict_hash, canonical_evidence) VALUES (?1, ?2)",
        params![
            evidence.evidence_hash()?.to_string(),
            canonical_json_bytes(evidence)?,
        ],
    )?;
    Ok(())
}

fn checkpoint_query(
    connection: &Connection,
    sql: &str,
    value: i64,
) -> Result<Option<SignedKeyLogCheckpoint>> {
    connection
        .query_row(sql, [value], |row| row.get::<_, Option<Vec<u8>>>(0))
        .optional()?
        .flatten()
        .map(|bytes| SignedKeyLogCheckpoint::from_canonical_bytes(&bytes))
        .transpose()
}

fn persist_gossip(connection: &Connection, gossip: &CheckpointGossip) -> Result<()> {
    connection.execute(
        "INSERT OR IGNORE INTO verifier_gossip (checkpoint_hash, witness_id, checkpoint_sequence, tree_size, canonical_gossip) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            gossip.checkpoint.checkpoint_hash()?.to_string(),
            gossip.witness_signature.witness_id.as_str(),
            to_i64(gossip.checkpoint.body.checkpoint_sequence)?,
            to_i64(gossip.checkpoint.body.tree_size)?,
            canonical_json_bytes(gossip)?,
        ],
    )?;
    Ok(())
}

fn load_gossip(connection: &Connection) -> Result<Vec<CheckpointGossip>> {
    load_bounded_rows(
        connection,
        "SELECT CASE WHEN length(canonical_gossip) <= 1048576 THEN canonical_gossip END FROM verifier_gossip ORDER BY checkpoint_sequence, checkpoint_hash, witness_id",
        crate::from_bounded_json,
    )
}

/// A conflicting sync stores the evidence but does not install the rejected
/// branch. Replaying the installed history alone would therefore miss a fork.
/// Only authenticated evidence for this log halts use of its unsealed state.
fn ensure_no_local_conflicts(connection: &Connection, policy: &KeyLogPolicy) -> Result<()> {
    if !crate::gossip::scoped_conflicts(load_conflicts(connection)?, policy)?.is_empty() {
        return Err(KeyringError::EquivocationDetected);
    }
    Ok(())
}

fn validate_retained_gossip(
    connection: &Connection,
    policy: &KeyLogPolicy,
    now: u64,
) -> Result<Vec<CheckpointGossip>> {
    ensure_no_local_conflicts(connection, policy)?;
    let observations = crate::gossip::scoped_gossip(load_gossip(connection)?, policy, now)?;
    let checkpoints = load_checkpoints(connection)?;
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
                    &evidence(
                        (*first).clone(),
                        checkpoint.clone(),
                        CheckpointConflictKind::CheckpointSequence,
                        now,
                    ),
                )?;
                return Err(KeyringError::EquivocationDetected);
            }
        }
        if let Some(first) = tree_sizes.get(&checkpoint.body.tree_size) {
            if first.checkpoint_hash()? != hash {
                persist_conflict(
                    connection,
                    &evidence(
                        (*first).clone(),
                        checkpoint.clone(),
                        CheckpointConflictKind::TreeSize,
                        now,
                    ),
                )?;
                return Err(KeyringError::EquivocationDetected);
            }
        }
        sequences.insert(checkpoint.body.checkpoint_sequence, checkpoint);
        tree_sizes.insert(checkpoint.body.tree_size, checkpoint);
    }
    Ok(observations)
}

fn load_events(connection: &Connection) -> Result<Vec<SignedKeyLogEvent>> {
    load_bounded_rows(
        connection,
        "SELECT CASE WHEN length(canonical_envelope) <= 1048576 THEN canonical_envelope END FROM verifier_events ORDER BY sequence",
        SignedKeyLogEvent::from_canonical_envelope_bytes,
    )
}

fn load_checkpoints(connection: &Connection) -> Result<Vec<SignedKeyLogCheckpoint>> {
    load_bounded_rows(
        connection,
        "SELECT CASE WHEN length(canonical_checkpoint) <= 1048576 THEN canonical_checkpoint END FROM verifier_checkpoints ORDER BY checkpoint_sequence",
        SignedKeyLogCheckpoint::from_canonical_bytes,
    )
}

fn load_commits(connection: &Connection) -> Result<Vec<SignedKeyActivationCommit>> {
    load_bounded_rows(
        connection,
        "SELECT CASE WHEN length(canonical_commit) <= 1048576 THEN canonical_commit END FROM verifier_activation_commits ORDER BY signing_epoch",
        SignedKeyActivationCommit::from_canonical_bytes,
    )
}

fn load_bounded_rows<T>(
    connection: &Connection,
    sql: &str,
    parse: fn(&[u8]) -> Result<T>,
) -> Result<Vec<T>> {
    let mut statement = connection.prepare(sql)?;
    let rows = statement.query_map([], |row| row.get::<_, Option<Vec<u8>>>(0))?;
    let mut values = Vec::new();
    for row in rows {
        let bytes = row?.ok_or(KeyringError::StateInvariant(
            "verifier record exceeds byte limit",
        ))?;
        values.push(parse(&bytes)?);
    }
    Ok(values)
}

fn load_pin(connection: &Connection) -> Result<Option<KeyLogPin>> {
    connection
        .query_row(
            "SELECT checkpoint_sequence, tree_size, checkpoint_hash, root_hash, signing_epoch FROM verifier_pin WHERE singleton = 1",
            [],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            },
        )
        .optional()?
        .map(|(sequence, size, checkpoint_hash, root_hash, epoch)| {
            Ok(KeyLogPin {
                checkpoint_sequence: from_i64(sequence)?,
                tree_size: from_i64(size)?,
                checkpoint_hash: Hash::from_hex(&checkpoint_hash)?,
                root_hash: Hash::from_hex(&root_hash)?,
                signing_epoch: from_i64(epoch)?,
            })
        })
        .transpose()
}

fn load_conflicts(connection: &Connection) -> Result<Vec<CheckpointEquivocationEvidence>> {
    load_bounded_rows(
        connection,
        "SELECT CASE WHEN length(canonical_evidence) <= 1048576 THEN canonical_evidence END FROM verifier_conflicts ORDER BY conflict_hash",
        crate::from_bounded_json,
    )
}

fn to_i64(value: u64) -> Result<i64> {
    i64::try_from(value).map_err(|_| KeyringError::NumericRange)
}

fn from_i64(value: i64) -> Result<u64> {
    u64::try_from(value).map_err(|_| KeyringError::NumericRange)
}
