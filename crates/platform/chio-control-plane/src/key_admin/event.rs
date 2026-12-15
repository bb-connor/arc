//! Step 1 of a key-log event: build the unsigned body at the next position
//! of the local log and write it as a prepared-event file.
use std::path::Path;

use chio_core_types::crypto::{AuthorityRole, KeyId, PublicKey};
use chio_core_types::Hash;
use chio_keyring::{
    EventReason, KeyLogEventBody, KeyLogOperation, KeyLogPolicy, RecoveryPolicyId,
    SqliteKeyLogStore,
};
use serde::{Deserialize, Serialize};

use super::files::{read_public_document, write_new_public_file};
use super::{keyring_error, require_unix, KeyAdminReport};
use crate::CliError;

/// Schema of a prepared-event file.
pub const PREPARED_EVENT_SCHEMA: &str = "chio.key-log.prepared-event.v1";

/// An unsigned event body for one log, with the policy binding it was
/// prepared under and its body digest. Public; local only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedEvent {
    pub schema: String,
    pub role: AuthorityRole,
    pub configuration_binding: Hash,
    pub body: KeyLogEventBody,
    pub event_body_hash: Hash,
}

impl PreparedEvent {
    /// Refuse a file whose digest does not match its body, or that was
    /// prepared under another policy or for another role.
    pub(super) fn check_against(&self, policy: &KeyLogPolicy) -> Result<(), CliError> {
        if self.configuration_binding != policy.configuration_binding().map_err(keyring_error)? {
            return Err(CliError::cli_other_error(
                "prepared event was made under another key-log policy",
            ));
        }
        if self.role != policy.role() {
            return Err(CliError::cli_other_error(
                "prepared event is for another role's key log",
            ));
        }
        if self.event_body_hash != self.body.body_digest().map_err(keyring_error)? {
            return Err(CliError::cli_other_error(
                "prepared event body digest does not match its body",
            ));
        }
        Ok(())
    }
}

/// The event to prepare and the options it takes (card w8k event table).
#[derive(Clone, Debug)]
pub enum EventRequest {
    /// `Genesis` for a new leaf key.
    Enrol {
        public_key: PublicKey,
        verify_until: Option<u64>,
    },
    /// `Rotate` from the active key to `public_key`.
    Rotate { public_key: PublicKey },
    /// `AbortRotation` of the pending key: by the active and pending keys,
    /// or by the recovery quorum of `recovery_policy_id`.
    AbortRotation {
        recovery_policy_id: Option<RecoveryPolicyId>,
    },
    /// `Retire` of a non-active key.
    Retire { key_id: KeyId },
    /// `Revoke` of a non-active key.
    Revoke { key_id: KeyId, reason: EventReason },
    /// `Suspend` of the active key by the recovery quorum.
    Suspend {
        recovery_policy_id: RecoveryPolicyId,
        reason: EventReason,
    },
    /// `Recover` to `public_key` by the recovery quorum.
    Recover {
        public_key: PublicKey,
        recovery_policy_id: RecoveryPolicyId,
    },
}

/// Build the next event of the log. `store` is the opened log, or `None`
/// when no store exists yet (only `Enrol` is accepted then). Refused where
/// replay would refuse the body for its position or lifecycle. Signs
/// nothing.
pub fn prepare_event(
    store: Option<&SqliteKeyLogStore>,
    policy: &KeyLogPolicy,
    request: EventRequest,
    issued_at: u64,
) -> Result<(PreparedEvent, KeyAdminReport), CliError> {
    require_unix()?;
    let state = match store {
        Some(store) => store.load_state().map_err(keyring_error)?,
        None => None,
    };
    let body = match (request, &state, store) {
        (
            EventRequest::Enrol {
                public_key,
                verify_until,
            },
            None,
            _,
        ) => KeyLogEventBody::prepare_genesis(policy, public_key, verify_until, issued_at)
            .map_err(keyring_error)?,
        (EventRequest::Enrol { .. }, Some(_), _) => {
            return Err(CliError::cli_other_error(
                "the key log already has a Genesis; enrol only starts a new log",
            ));
        }
        (request, Some(state), Some(store)) => {
            let (operation, public_key, reason) = next_operation(policy, state, request)?;
            store
                .prepare_next_event(operation, public_key, reason, None, issued_at)
                .map_err(keyring_error)?
        }
        (_, _, _) => {
            return Err(CliError::cli_other_error(
                "the key log has no Genesis to follow; run chio key enrol first",
            ));
        }
    };
    let prepared = PreparedEvent {
        schema: PREPARED_EVENT_SCHEMA.to_string(),
        role: policy.role(),
        configuration_binding: policy.configuration_binding().map_err(keyring_error)?,
        event_body_hash: body.body_digest().map_err(keyring_error)?,
        body,
    };
    let mut report = KeyAdminReport::new();
    report.fact("operation", prepared.body.operation.name());
    report.fact("log_id", prepared.body.log_id.as_str());
    report.fact("sequence", prepared.body.sequence.to_string());
    report.fact("key_id", prepared.body.key_id.to_hex());
    if let Some(previous) = named_previous_key(&prepared.body.operation) {
        report.fact("previous_key_id", previous.to_hex());
    }
    report.fact("event_body_hash", prepared.event_body_hash.to_string());
    Ok((prepared, report))
}

fn next_operation(
    policy: &KeyLogPolicy,
    state: &chio_keyring::KeyLogState,
    request: EventRequest,
) -> Result<(KeyLogOperation, PublicKey, Option<EventReason>), CliError> {
    let active = || {
        state
            .active_signing_key()
            .map(|record| (record.key_id, record.public_key.clone()))
            .map_err(keyring_error)
    };
    let roster = || -> Result<_, CliError> {
        Ok((
            policy.witness_roster_id().clone(),
            policy.witness_roster_binding().map_err(keyring_error)?,
        ))
    };
    let recovery_binding = || policy.recovery_policy_binding().map_err(keyring_error);
    Ok(match request {
        EventRequest::Enrol { .. } => {
            return Err(CliError::cli_other_error(
                "the key log already has a Genesis; enrol only starts a new log",
            ));
        }
        EventRequest::Rotate { public_key } => {
            let (previous_key_id, _) = active()?;
            let (witness_roster_id, witness_roster_binding) = roster()?;
            (
                KeyLogOperation::Rotate {
                    previous_key_id,
                    witness_roster_id,
                    witness_roster_binding,
                },
                public_key,
                None,
            )
        }
        EventRequest::AbortRotation { recovery_policy_id } => {
            let (previous_key_id, _) = active()?;
            let pending = state
                .pending_rotation_key()
                .ok_or_else(|| CliError::cli_other_error("no pending rotation to abort"))?
                .public_key
                .clone();
            let recovery_policy_binding = match recovery_policy_id {
                Some(_) => Some(recovery_binding()?),
                None => None,
            };
            (
                KeyLogOperation::AbortRotation {
                    previous_key_id,
                    recovery_policy_id,
                    recovery_policy_binding,
                },
                pending,
                None,
            )
        }
        EventRequest::Retire { key_id } => (
            KeyLogOperation::Retire,
            state
                .key(&key_id)
                .map_err(keyring_error)?
                .public_key
                .clone(),
            None,
        ),
        EventRequest::Revoke { key_id, reason } => (
            KeyLogOperation::Revoke,
            state
                .key(&key_id)
                .map_err(keyring_error)?
                .public_key
                .clone(),
            Some(reason),
        ),
        EventRequest::Suspend {
            recovery_policy_id,
            reason,
        } => (
            KeyLogOperation::Suspend {
                recovery_policy_id,
                recovery_policy_binding: recovery_binding()?,
            },
            state
                .current_key()
                .map_err(keyring_error)?
                .public_key
                .clone(),
            Some(reason),
        ),
        EventRequest::Recover {
            public_key,
            recovery_policy_id,
        } => {
            let (witness_roster_id, witness_roster_binding) = roster()?;
            (
                KeyLogOperation::Recover {
                    previous_key_id: state.current_key().map_err(keyring_error)?.key_id,
                    witness_roster_id,
                    witness_roster_binding,
                    recovery_policy_id,
                    recovery_policy_binding: recovery_binding()?,
                },
                public_key,
                None,
            )
        }
    })
}

fn named_previous_key(operation: &KeyLogOperation) -> Option<&KeyId> {
    match operation {
        KeyLogOperation::Rotate {
            previous_key_id, ..
        }
        | KeyLogOperation::AbortRotation {
            previous_key_id, ..
        }
        | KeyLogOperation::Recover {
            previous_key_id, ..
        } => Some(previous_key_id),
        KeyLogOperation::Genesis { .. }
        | KeyLogOperation::Retire
        | KeyLogOperation::Revoke
        | KeyLogOperation::Suspend { .. } => None,
    }
}

/// Write a prepared event to a new public file.
pub fn write_prepared_event(path: &Path, prepared: &PreparedEvent) -> Result<(), CliError> {
    write_new_public_file(path, prepared)
}

/// Read a prepared-event file exactly: bounded, no unknown member, this
/// schema only.
pub fn read_prepared_event(path: &Path) -> Result<PreparedEvent, CliError> {
    read_public_document(path, PREPARED_EVENT_SCHEMA, |prepared: &PreparedEvent| {
        prepared.schema.as_str()
    })
}
