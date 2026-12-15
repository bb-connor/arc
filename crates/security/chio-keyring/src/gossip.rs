use chio_core_types::{canonical_json_bytes, sha256};
use rusqlite::{params, Connection, OptionalExtension};

use crate::{
    CheckpointConflictKind, CheckpointEquivocationEvidence, CheckpointGossip, KeyLogPolicy,
    KeyLogSyncResponse, KeyringError, Result, SignedKeyLogCheckpoint,
    CHECKPOINT_EQUIVOCATION_SCHEMA,
};

pub(crate) fn ensure_local_checkpoint(
    checkpoint: &SignedKeyLogCheckpoint,
    policy: &KeyLogPolicy,
) -> Result<()> {
    if checkpoint.body.log_id != policy.log_id {
        return Err(KeyringError::IdentityMismatch);
    }
    Ok(())
}

pub(crate) fn ensure_local_sync(
    response: &KeyLogSyncResponse,
    policy: &KeyLogPolicy,
) -> Result<()> {
    if response
        .checkpoints
        .iter()
        .any(|checkpoint| checkpoint.body.log_id != policy.log_id)
        || response
            .event_envelopes
            .iter()
            .any(|event| event.body.log_id != policy.log_id)
        || response
            .activation_commits
            .iter()
            .any(|commit| commit.body.log_id != policy.log_id)
    {
        return Err(KeyringError::IdentityMismatch);
    }
    Ok(())
}

fn verify_checkpoint_evidence(
    checkpoint: &SignedKeyLogCheckpoint,
    policy: &KeyLogPolicy,
) -> Result<()> {
    checkpoint.verify_operator(&policy.operator_key)
}

/// Foreign signed rows remain in the durable archive. Authenticate every row
/// before using its signed namespace to select the configured log's live view.
pub(crate) fn scoped_gossip(
    observations: Vec<CheckpointGossip>,
    policy: &KeyLogPolicy,
    now: u64,
) -> Result<Vec<CheckpointGossip>> {
    let mut local = Vec::new();
    for gossip in observations {
        verify_checkpoint_evidence(&gossip.checkpoint, policy)?;
        let key = policy
            .witness_keys
            .get(&gossip.witness_signature.witness_id)
            .ok_or(KeyringError::InvalidSignature)?;
        gossip.witness_signature.verify(&gossip.checkpoint, key)?;
        if gossip.checkpoint.body.log_id == policy.log_id {
            policy.validate_checkpoint_time(gossip.checkpoint.body.issued_at, now)?;
            local.push(gossip);
        }
    }
    Ok(local)
}

pub(crate) fn scoped_conflicts(
    conflicts: Vec<CheckpointEquivocationEvidence>,
    policy: &KeyLogPolicy,
) -> Result<Vec<CheckpointEquivocationEvidence>> {
    let mut local = Vec::new();
    for conflict in conflicts {
        if conflict.schema != CHECKPOINT_EQUIVOCATION_SCHEMA {
            return Err(KeyringError::UnsupportedSchema(conflict.schema));
        }
        verify_checkpoint_evidence(&conflict.first, policy)?;
        verify_checkpoint_evidence(&conflict.conflicting, policy)?;
        if conflict.first.body.log_id == policy.log_id
            && conflict.conflicting.body.log_id == policy.log_id
        {
            validate_pair(&conflict)?;
            local.push(conflict);
        }
    }
    Ok(local)
}

/// Different checkpoint bodies must claim the same position in one log.
/// Re-signing a checkpoint or adding a witness is not a fork.
fn validate_pair(evidence: &CheckpointEquivocationEvidence) -> Result<()> {
    let first = &evidence.first;
    let other = &evidence.conflicting;
    let same_coordinate = match evidence.kind {
        CheckpointConflictKind::CheckpointSequence => {
            first.body.checkpoint_sequence == other.body.checkpoint_sequence
        }
        CheckpointConflictKind::TreeSize => first.body.tree_size == other.body.tree_size,
    };
    if first.body.log_id != other.body.log_id
        || !same_coordinate
        || first.checkpoint_hash()? == other.checkpoint_hash()?
    {
        return Err(KeyringError::StateInvariant(
            "invalid checkpoint conflict pair",
        ));
    }
    Ok(())
}

/// Both stores retain the same evidence format. The caller owns the
/// transaction and the decision whether a retained fork stops all replay.
#[derive(Clone, Copy)]
pub(crate) enum Archive {
    Verifier,
    Witness,
}

impl Archive {
    fn gossip_table(self) -> &'static str {
        match self {
            Self::Verifier => "verifier_gossip",
            Self::Witness => "witness_gossip",
        }
    }

    /// Import is transactional. The caller authenticates the incoming
    /// observation before writing, then authenticates the retained set before
    /// committing. A duplicate may carry fresh operator or witness signatures.
    pub(crate) fn persist_gossip(
        self,
        connection: &rusqlite::Transaction<'_>,
        gossip: &CheckpointGossip,
    ) -> Result<()> {
        let bytes = canonical_json_bytes(gossip)?;
        if bytes.len() > crate::MAX_CANONICAL_RECORD_BYTES {
            return Err(KeyringError::StateInvariant(
                "gossip observation exceeds byte limit",
            ));
        }
        if !matches!(crate::from_bounded_json::<CheckpointGossip>(&bytes),
            Ok(ref checked) if checked == gossip)
        {
            return Err(KeyringError::StateInvariant(
                "gossip observation cannot round trip",
            ));
        }
        let table = self.gossip_table();
        let hash = gossip.checkpoint.checkpoint_hash()?.to_string();
        let witness = gossip.witness_signature.witness_id.as_str();
        let body = &gossip.checkpoint.body;
        let sequence =
            i64::try_from(body.checkpoint_sequence).map_err(|_| KeyringError::NumericRange)?;
        let size = i64::try_from(body.tree_size).map_err(|_| KeyringError::NumericRange)?;
        connection.execute(
            &format!(
                "INSERT INTO {table} (checkpoint_hash, witness_id, checkpoint_sequence, tree_size, canonical_gossip) \
                 VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT(checkpoint_hash, witness_id) DO NOTHING"
            ),
            params![hash, witness, sequence, size, bytes],
        )?;
        let limit = i64::try_from(crate::MAX_CANONICAL_RECORD_BYTES)
            .map_err(|_| KeyringError::NumericRange)?;
        let stored: Option<Vec<u8>> = connection.query_row(
            &format!(
                "SELECT canonical_gossip FROM {table} WHERE checkpoint_hash = ?1 AND witness_id = ?2 \
                 AND checkpoint_sequence = ?3 AND tree_size = ?4 AND length(canonical_gossip) <= ?5"
            ),
            params![hash, witness, sequence, size, limit],
            |row| row.get(0),
        ).optional()?;
        let stored = stored.ok_or(KeyringError::StateInvariant(
            "gossip observation was not retained",
        ))?;
        if stored != bytes {
            let previous: CheckpointGossip = crate::from_bounded_json(&stored)?;
            if previous.checkpoint.body != *body
                || previous.checkpoint.operator_key_id != gossip.checkpoint.operator_key_id
                || previous.witness_signature.witness_id != gossip.witness_signature.witness_id
            {
                return Err(KeyringError::StateInvariant(
                    "gossip observation was not retained",
                ));
            }
        }
        Ok(())
    }

    fn conflict_table(self) -> &'static str {
        match self {
            Self::Verifier => "verifier_conflicts",
            Self::Witness => "witness_conflicts",
        }
    }

    pub(crate) fn persist_conflict(
        self,
        connection: &Connection,
        policy: &KeyLogPolicy,
        evidence: &CheckpointEquivocationEvidence,
    ) -> Result<()> {
        persist_evidence(connection, policy, evidence, self.conflict_table())
    }

    /// Record a conflict a sealed head resolved: the verifier dropped the
    /// unsealed branch. Unlike [`Self::persist_conflict`] it does not halt.
    pub(crate) fn persist_dropped_branch(
        self,
        connection: &Connection,
        policy: &KeyLogPolicy,
        evidence: &CheckpointEquivocationEvidence,
    ) -> Result<()> {
        persist_evidence(connection, policy, evidence, self.dropped_table()?)
    }

    fn dropped_table(self) -> Result<&'static str> {
        match self {
            Self::Verifier => Ok("verifier_dropped_branches"),
            Self::Witness => Err(KeyringError::StateInvariant(
                "a witness holds no dropped branches",
            )),
        }
    }

    pub(crate) fn load_conflicts(
        self,
        connection: &Connection,
    ) -> Result<Vec<CheckpointEquivocationEvidence>> {
        load_evidence(connection, self.conflict_table())
    }

    pub(crate) fn load_dropped_branches(
        self,
        connection: &Connection,
    ) -> Result<Vec<CheckpointEquivocationEvidence>> {
        load_evidence(connection, self.dropped_table()?)
    }
}

fn persist_evidence(
    connection: &Connection,
    policy: &KeyLogPolicy,
    evidence: &CheckpointEquivocationEvidence,
    table: &str,
) -> Result<()> {
    // Apply the same authentication rules as reopen before making a
    // rejected candidate part of the durable audit record.
    for head in [&evidence.first, &evidence.conflicting] {
        ensure_local_checkpoint(head, policy)?;
        verify_checkpoint_evidence(head, policy)?;
    }
    validate_pair(evidence)?;
    let bytes = canonical_json_bytes(evidence)?;
    // A bounded response can produce an oversized pair with a retained
    // checkpoint. Typed callers can also bypass wire-only witness checks.
    if !matches!(crate::from_bounded_json::<CheckpointEquivocationEvidence>(&bytes),
        Ok(ref checked) if checked == evidence)
    {
        return Err(KeyringError::StateInvariant(
            "conflict evidence cannot round trip",
        ));
    }
    let hash = sha256(&bytes).to_string();
    connection.execute(
        &format!(
            "INSERT INTO {table} (conflict_hash, canonical_evidence) VALUES (?1, ?2) \
             ON CONFLICT(conflict_hash) DO NOTHING"
        ),
        params![hash, bytes],
    )?;
    // Even on a duplicate the durable row must contain precisely the
    // evidence checked above. A suppressed write is not a recorded fork.
    let retained: Option<bool> = connection
        .query_row(
            &format!("SELECT canonical_evidence = ?2 FROM {table} WHERE conflict_hash = ?1"),
            params![hash, bytes],
            |row| row.get(0),
        )
        .optional()?;
    if retained != Some(true) {
        return Err(KeyringError::StateInvariant(
            "conflict evidence was not retained",
        ));
    }
    Ok(())
}

fn load_evidence(
    connection: &Connection,
    table: &str,
) -> Result<Vec<CheckpointEquivocationEvidence>> {
    let mut statement = connection.prepare(&format!(
        "SELECT conflict_hash, CASE WHEN length(canonical_evidence) <= ?1 \
         THEN canonical_evidence END FROM {table} ORDER BY conflict_hash"
    ))?;
    let limit =
        i64::try_from(crate::MAX_CANONICAL_RECORD_BYTES).map_err(|_| KeyringError::NumericRange)?;
    let mut rows = statement.query([limit])?;
    let mut conflicts = Vec::new();
    while let Some(row) = rows.next()? {
        let bytes = row
            .get_ref(1)?
            .as_blob()
            .map_err(|_| KeyringError::StateInvariant("invalid or oversized conflict evidence"))?;
        let expected = sha256(bytes).to_string();
        if row.get_ref(0)?.as_str().ok() != Some(expected.as_str()) {
            return Err(KeyringError::StateInvariant(
                "conflict evidence hash mismatch",
            ));
        }
        conflicts.push(crate::from_bounded_json(bytes)?);
    }
    Ok(conflicts)
}
