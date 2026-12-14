//! `chio key status`: every key of the log, its status and the head stage.
use std::collections::BTreeSet;

use chio_keyring::{CheckpointStage, SqliteKeyLogStore};

use super::{keyring_error, require_unix, KeyAdminReport};
use crate::CliError;

/// Replay the log read-only and show each key's status (with whether a
/// `Retire` or `Revoke` is still provisional or already sealed) and the
/// head stage, the activation commits that replay, and the `Rotate` a
/// witnessed head makes due. Signs nothing.
pub fn key_log_status(store: &SqliteKeyLogStore) -> Result<KeyAdminReport, CliError> {
    require_unix()?;
    let mut report = KeyAdminReport::new();
    let Some(state) = store.load_state().map_err(keyring_error)? else {
        report.fact("log", "empty");
        return Ok(report);
    };
    report.fact("tree_size", state.tree_size().tree_size().to_string());
    let mut seen = BTreeSet::new();
    for event in store.load_events().map_err(keyring_error)? {
        let key_id = event.body.key_id;
        if !seen.insert(key_id) {
            continue;
        }
        let status = state.status_report(&key_id).map_err(keyring_error)?;
        report.fact("key", format!("{} {status}", key_id.to_hex()));
    }
    let commits = super::witness::replayed_activation_commits(store)?;
    report.fact("activations", commits.len().to_string());
    let head = store.load_checkpoints().map_err(keyring_error)?.pop();
    report.fact(
        "head_stage",
        head.as_ref()
            .map_or("none", |stored| stage_name(stored.stage)),
    );
    // Only a witnessed head that covers the pending `Rotate` is due.
    if let (Some(stored), Some(event_id)) = (head.as_ref(), state.pending_event_id()) {
        if stored.stage == CheckpointStage::Witnessed
            && stored.checkpoint.body.tree_size == state.tree_size().tree_size()
        {
            report.fact("activation_due", event_id.as_str().to_string());
        }
    }
    Ok(report)
}

pub(super) fn stage_name(stage: CheckpointStage) -> &'static str {
    match stage {
        CheckpointStage::Pending => "pending",
        CheckpointStage::Witnessed => "witnessed",
        CheckpointStage::Activated => "activated",
    }
}
