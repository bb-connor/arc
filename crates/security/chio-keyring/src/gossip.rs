use chio_core_types::{canonical_json_bytes, sha256};
use rusqlite::{params, Connection, OptionalExtension};

use crate::{
    CheckpointConflictKind, CheckpointEquivocationEvidence, CheckpointGossip, KeyLogPolicy,
    KeyLogSyncResponse, KeyringError, Result, SignedKeyLogCheckpoint,
    CHECKPOINT_EQUIVOCATION_SCHEMA, KEY_LOG_CHECKPOINT_SCHEMA,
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
    if checkpoint.body.schema != KEY_LOG_CHECKPOINT_SCHEMA {
        return Err(KeyringError::UnsupportedSchema(
            checkpoint.body.schema.clone(),
        ));
    }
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

/// A pair proves equivocation only when different operator commitments
/// claim the same position in the same log. Witnesses are not part of
/// those commitments. Compare the checkpoint hashes used by the log.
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
pub(crate) enum ConflictArchive {
    Verifier,
    Witness,
}

impl ConflictArchive {
    fn table(self) -> &'static str {
        match self {
            Self::Verifier => "verifier_conflicts",
            Self::Witness => "witness_conflicts",
        }
    }

    pub(crate) fn persist(
        self,
        connection: &Connection,
        evidence: &CheckpointEquivocationEvidence,
    ) -> Result<()> {
        validate_pair(evidence)?;
        let bytes = canonical_json_bytes(evidence)?;
        // A bounded response can produce an oversized pair with a retained
        // checkpoint. Typed callers can also bypass wire-only witness checks.
        if crate::from_bounded_json::<CheckpointEquivocationEvidence>(&bytes)
            .as_ref()
            .ok()
            != Some(evidence)
        {
            return Err(KeyringError::StateInvariant(
                "conflict evidence cannot round trip",
            ));
        }
        let hash = sha256(&bytes).to_string();
        let table = self.table();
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

    pub(crate) fn load(
        self,
        connection: &Connection,
    ) -> Result<Vec<CheckpointEquivocationEvidence>> {
        let mut statement = connection.prepare(&format!(
            "SELECT conflict_hash, CASE WHEN length(canonical_evidence) <= ?1 \
             THEN canonical_evidence END FROM {} ORDER BY conflict_hash",
            self.table()
        ))?;
        let limit = i64::try_from(crate::MAX_CANONICAL_RECORD_BYTES)
            .map_err(|_| KeyringError::NumericRange)?;
        let mut rows = statement.query([limit])?;
        let mut conflicts = Vec::new();
        while let Some(row) = rows.next()? {
            let bytes = row.get_ref(1)?.as_blob().map_err(|_| {
                KeyringError::StateInvariant("invalid or oversized conflict evidence")
            })?;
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
}
