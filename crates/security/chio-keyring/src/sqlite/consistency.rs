//! Local prefix evidence for the sealer, independent of seal authorization.

use super::*;
use crate::LogPosition;

impl SqliteKeyLogStore {
    /// Prove strict RFC 6962 growth between two witnessed local checkpoints.
    /// The caller binds the older body to its retained seal and checks freshness
    /// separately. This snapshot does not fence a subsequent publication.
    pub fn verify_extends(
        &self,
        older: &SignedKeyLogCheckpoint,
        newer: &SignedKeyLogCheckpoint,
    ) -> Result<()> {
        if older.body.tree_size >= newer.body.tree_size {
            return Err(KeyringError::InvalidCheckpoint(
                "expected strict tree growth",
            ));
        }
        for endpoint in [older, newer] {
            let body = &endpoint.body;
            if &body.log_id != self.policy.log_id() {
                return Err(KeyringError::IdentityMismatch);
            }
            if body.schema != KEY_LOG_CHECKPOINT_SCHEMA
                || LogPosition::including_sequence(body.checkpoint_sequence)?.tree_size()
                    != body.tree_size
            {
                return Err(KeyringError::InvalidCheckpoint("invalid proof endpoint"));
            }
            endpoint.verify_operator(self.policy.operator_public_key())?;
            endpoint.verify_witnesses(self.policy.witness_public_keys())?;
        }

        // Other writers can operate through independent SQLite connections.
        let (events, rows, commits, seals) = {
            let mut connection = self.connection()?;
            let tx = connection.transaction_with_behavior(TransactionBehavior::Deferred)?;
            let events = load_events_from(&tx)?;
            let rows = load_checkpoints_from(&tx)?;
            let commits = load_activation_commits_from(&tx)?;
            let seals = SealTable::Store.load(&tx)?;
            tx.commit()?;
            (events, rows, commits, seals)
        };

        let old_size =
            usize::try_from(older.body.tree_size).map_err(|_| KeyringError::NumericRange)?;
        let new_size =
            usize::try_from(newer.body.tree_size).map_err(|_| KeyringError::NumericRange)?;
        let prefix = events
            .get(..new_size)
            .ok_or(KeyringError::InvalidCheckpoint(
                "proof endpoint exceeds local history",
            ))?;
        // Use the append path's typed, unsigned event leaves. An RFC proof
        // can omit the old subtree, so also bind the new root to the entire
        // local prefix before checking the path against the retained root.
        let tree = MerkleTree::from_leaves(&canonical_event_leaves(prefix)?)?;
        if tree.root() != newer.body.root_hash {
            return Err(KeyringError::InvalidCheckpoint(
                "new root differs from local history",
            ));
        }
        tree.consistency_proof_record(old_size)?
            .verify(&older.body.root_hash, &newer.body.root_hash)
            .map_err(|_| KeyringError::InvalidCheckpoint("key-log consistency proof failed"))?;

        for endpoint in [older, newer] {
            let index = usize::try_from(endpoint.body.checkpoint_sequence)
                .map_err(|_| KeyringError::NumericRange)?;
            let row = rows.get(index).ok_or(KeyringError::InvalidCheckpoint(
                "proof endpoint absent from local history",
            ))?;
            // The seal names the body. A growing witness set does not change it.
            if row.stage == CheckpointStage::Pending || row.checkpoint.body != endpoint.body {
                return Err(KeyringError::InvalidCheckpoint(
                    "expected a witnessed local body",
                ));
            }
            row.checkpoint
                .verify_witnesses(self.policy.witness_public_keys())?;
        }

        // Preserve the store's existing event and checkpoint linkage rules.
        let checkpoints = rows
            .into_iter()
            .map(|row| row.checkpoint)
            .collect::<Vec<_>>();
        let history =
            WitnessedActivationSet::verify_complete(&events, &checkpoints, &commits, &self.policy)?;
        self.replay_sealed(&events, &checkpoints, &seals, &history)?;
        Ok(())
    }
}
