use super::*;

/// A page and its full operator head from one durable read snapshot.
/// The page stops before the head when the next whole event would take the
/// response past [`crate::MAX_CANONICAL_RECORD_BYTES`]; the reader resumes
/// from the page's last checkpoint.
#[derive(Clone, Debug)]
pub struct KeyLogSyncSnapshot {
    pub response: KeyLogSyncResponse,
    pub head: KeyLogPin,
    pub head_stage: CheckpointStage,
}

impl SqliteKeyLogStore {
    pub fn synchronization_response(&self, base: Option<&KeyLogPin>) -> Result<KeyLogSyncResponse> {
        Ok(self.synchronization_snapshot(base)?.response)
    }

    /// Read the page, signing epoch and stage together. A local connection mutex
    /// does not exclude the operator process writing through another connection.
    pub fn synchronization_snapshot(&self, base: Option<&KeyLogPin>) -> Result<KeyLogSyncSnapshot> {
        let (events, stored_checkpoints, activation_commits, seals, now) = {
            let mut connection = self.connection()?;
            let transaction =
                connection.transaction_with_behavior(TransactionBehavior::Deferred)?;
            let events = load_events_from(&transaction)?;
            let now = self
                .clock
                .unix_millis()
                .map(chio_security_types::clock::UnixMillis::get)?;
            let checkpoints = load_checkpoints_from(&transaction)?;
            let activation_commits = load_activation_commits_from(&transaction)?;
            let seals = SealTable::Store.load(&transaction)?;
            transaction.commit()?;
            (events, checkpoints, activation_commits, seals, now)
        };
        // Release the SQLite snapshot before full-history signature verification,
        // replay and page encoding. The loaders still hash captured records.
        let stored = stored_checkpoints
            .last()
            .ok_or(KeyringError::StateInvariant(
                "operator key log is uninitialized",
            ))?;
        let head = KeyLogPin {
            checkpoint_sequence: stored.checkpoint.body.checkpoint_sequence,
            tree_size: stored.checkpoint.body.tree_size,
            checkpoint_hash: stored.checkpoint.checkpoint_hash()?,
            root_hash: stored.checkpoint.body.root_hash,
            signing_epoch: u64::try_from(activation_commits.len())
                .map_err(|_| KeyringError::NumericRange)?,
        };
        let head_stage = stored.stage;
        let checkpoints = stored_checkpoints
            .into_iter()
            .map(|stored| stored.checkpoint)
            .collect::<Vec<_>>();
        let response = self.response_from_snapshot(
            base,
            &events,
            &checkpoints,
            &activation_commits,
            &seals,
            now,
        )?;
        Ok(KeyLogSyncSnapshot {
            response,
            head,
            head_stage,
        })
    }

    fn response_from_snapshot(
        &self,
        base: Option<&KeyLogPin>,
        events: &[SignedKeyLogEvent],
        checkpoints: &[SignedKeyLogCheckpoint],
        activation_commits: &[SignedKeyActivationCommit],
        seals: &[SealEvidence],
        now: u64,
    ) -> Result<KeyLogSyncResponse> {
        if events.is_empty() || events.len() != checkpoints.len() {
            return Err(KeyringError::StateInvariant(
                "key log cannot produce a synchronization response",
            ));
        }
        for checkpoint in checkpoints {
            self.policy
                .validate_checkpoint_time(checkpoint.body.issued_at, now)?;
        }
        let history = WitnessedActivationSet::verify_complete(
            events,
            checkpoints,
            activation_commits,
            &self.policy,
        )?;
        self.replay_sealed(events, checkpoints, seals, &history)?;
        crate::sync::synchronization_page(base, events, checkpoints, activation_commits, seals)
    }
}
