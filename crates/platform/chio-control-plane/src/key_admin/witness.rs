//! `chio key witness` (card w8k 3.5 step 4): collect witness signatures on
//! the head checkpoint, and at the threshold activate the pending `Rotate`
//! the witnessed head covers.
use chio_core_types::crypto::{AuthorityRole, RoleSigner};
use chio_keyring::{
    CheckpointStage, IndependentKeyLogServices, KeyEnterpriseReceiptStage, KeyLogPolicy,
    KeyLogState, SignedKeyActivationCommit, SignedKeyLogCheckpoint, SignedKeyLogEvent,
    SqliteKeyLogStore, WitnessedActivationSet, KEY_ACTIVATION_COMMIT_SCHEMA,
    KEY_ENTERPRISE_RECEIPT_SCHEMA,
};

use super::report::SignatureLine;
use super::status::stage_name;
use super::{keyring_error, require_unix, KeyAdminExit, KeyAdminReport};
use crate::CliError;

/// Ask every reachable witness for its signature on the head and store it.
/// At the threshold the head is `witnessed`; a witnessed head that covers a
/// pending `Rotate` is then activated with the `KeyLogOperator` key. The
/// activation commit is reported only after a full replay of the log has
/// authenticated it. Exit 3 below the threshold.
pub fn witness_head(
    store: &SqliteKeyLogStore,
    services: &IndependentKeyLogServices,
    operator: &RoleSigner,
) -> Result<KeyAdminReport, CliError> {
    require_unix()?;
    let outcome = store
        .collect_head_witnesses(services)
        .map_err(keyring_error)?;
    let mut report = KeyAdminReport::new();
    let answered = outcome
        .answered
        .iter()
        .map(|witness| witness.as_str())
        .collect::<Vec<_>>()
        .join(",");
    report.fact(
        "witnesses",
        if answered.is_empty() {
            "none".to_string()
        } else {
            answered
        },
    );
    report.fact("checkpoint", outcome.checkpoint_hash.to_string());
    let mut stage = outcome.stage;
    if let Some(event_id) = outcome.activation_due {
        store
            .activate_rotation(&event_id, &outcome.checkpoint_hash, operator)
            .map_err(keyring_error)?;
        let commit = authenticated_activation_commit(store, &event_id)?;
        report.signed(SignatureLine::new(
            KEY_ACTIVATION_COMMIT_SCHEMA,
            &chio_core_types::canonical_json_bytes(&commit.body)?,
            commit.operator_key_id,
            Some(AuthorityRole::KeyLogOperator),
        ));
        let receipt = store
            .load_enterprise_receipts()
            .map_err(keyring_error)?
            .into_iter()
            .find(|receipt| {
                receipt.body.event_id == event_id
                    && receipt.body.stage == KeyEnterpriseReceiptStage::Active
            })
            .ok_or_else(|| {
                CliError::cli_other_error("activated event has no active enterprise receipt")
            })?;
        report.signed(SignatureLine::new(
            KEY_ENTERPRISE_RECEIPT_SCHEMA,
            &chio_core_types::canonical_json_bytes(&receipt.body)?,
            receipt.operator_key_id,
            Some(AuthorityRole::KeyLogOperator),
        ));
        report.fact("activated", event_id.as_str().to_string());
        stage = CheckpointStage::Activated;
    }
    report.fact("stage", stage_name(stage));
    if stage == CheckpointStage::Pending {
        report.exit_with(KeyAdminExit::NotYetWitnessed);
    }
    Ok(report)
}

/// The stored activation commits, trusted only after they replay: the
/// loaded list is authenticated against the stored events and checkpoints
/// (`WitnessedActivationSet::verify_complete`) and the events replay under
/// that set. A tampered, extra or unreplayable commit refuses.
pub(super) fn replayed_activation_commits(
    store: &SqliteKeyLogStore,
) -> Result<Vec<SignedKeyActivationCommit>, CliError> {
    let events = store.load_events().map_err(keyring_error)?;
    let checkpoints = store
        .load_checkpoints()
        .map_err(keyring_error)?
        .into_iter()
        .map(|stored| stored.checkpoint)
        .collect::<Vec<_>>();
    let commits = store.load_activation_commits().map_err(keyring_error)?;
    replay_activation_commits(&store.policy_clone(), &events, &checkpoints, commits)
}

/// Accept `commits` only when they authenticate against `events` and
/// `checkpoints` under `policy` and the events replay under them.
pub(super) fn replay_activation_commits(
    policy: &KeyLogPolicy,
    events: &[SignedKeyLogEvent],
    checkpoints: &[SignedKeyLogCheckpoint],
    commits: Vec<SignedKeyActivationCommit>,
) -> Result<Vec<SignedKeyActivationCommit>, CliError> {
    let verified = WitnessedActivationSet::verify_complete(events, checkpoints, &commits, policy)
        .map_err(keyring_error)?;
    KeyLogState::replay(events.iter(), &verified, policy).map_err(keyring_error)?;
    if verified.activation_count() != commits.len() {
        return Err(CliError::cli_other_error(
            "stored activation commits do not match the replayed log",
        ));
    }
    Ok(commits)
}

fn authenticated_activation_commit(
    store: &SqliteKeyLogStore,
    event_id: &chio_keyring::EventId,
) -> Result<SignedKeyActivationCommit, CliError> {
    replayed_activation_commits(store)?
        .into_iter()
        .find(|commit| &commit.body.event_id == event_id)
        .ok_or_else(|| CliError::cli_other_error("activation commit is missing after replay"))
}
