//! Step 3 of a key-log event: re-check the prepared event against the log,
//! assemble its detached authorizations and append it as the single writer.
use std::collections::BTreeSet;

use chio_core_types::crypto::{AuthorityRole, RoleSigner, Signer};
use chio_keyring::{
    ActiveKeyAuthorization, BootstrapAuthorization, KeyEnterpriseReceiptStage,
    KeyLogAuthorizations, KeyLogOperation, KeyLogPolicy, NewKeyProofOfPossession,
    OldKeyAuthorization, RecoveryAuthorization, SignedKeyLogEvent, SqliteKeyLogStore,
    KEY_ENTERPRISE_RECEIPT_SCHEMA, KEY_LOG_CHECKPOINT_SCHEMA,
};

use super::authorize::{slot_allowed, AuthorizeSlot};
use super::event::PreparedEvent;
use super::files::DetachedAuthorization;
use super::report::SignatureLine;
use super::{keyring_error, require_unix, KeyAdminExit, KeyAdminReport};
use crate::CliError;

/// Append `prepared` with `authorizations` to `store`, signed by the
/// `KeyLogOperator` key. Refused, with nothing written: a prepared event
/// made under another policy or at a stale position (no rebasing); an
/// authorization for another event, for a slot the operation does not
/// take, twice for one slot, or twice for one recovery authorizer. Append
/// replays every authorization rule before it writes. The event is durable
/// but not witnessed, so the report exits 3.
pub fn append_prepared_event(
    store: &SqliteKeyLogStore,
    policy: &KeyLogPolicy,
    operator: &RoleSigner,
    prepared: &PreparedEvent,
    authorizations: &[DetachedAuthorization],
) -> Result<KeyAdminReport, CliError> {
    require_unix()?;
    prepared.check_against(policy)?;
    if store.configuration_binding().map_err(keyring_error)? != prepared.configuration_binding {
        return Err(CliError::cli_other_error(
            "prepared event was made under another key-log store configuration",
        ));
    }
    let body = &prepared.body;
    match (&body.operation, store.load_state().map_err(keyring_error)?) {
        (KeyLogOperation::Genesis { .. }, None) => {
            policy
                .verify_genesis_enrolment(body)
                .map_err(keyring_error)?;
        }
        (KeyLogOperation::Genesis { .. }, Some(_)) => {
            return Err(CliError::cli_other_error(
                "the key log already has a Genesis",
            ));
        }
        (_, None) => {
            return Err(CliError::cli_other_error(
                "the key log has no Genesis to follow",
            ));
        }
        (_, Some(state)) => {
            if state.tree_size().tree_size() != body.sequence
                || state.authenticated_key_event_tip() != body.previous_event_hash
            {
                return Err(CliError::cli_other_error(
                    "prepared event is stale: the log has moved; prepare it again",
                ));
            }
        }
    }
    let event = SignedKeyLogEvent {
        body: body.clone(),
        authorizations: assemble(prepared, authorizations)?,
    };
    let checkpoint = store
        .append_event(&event, operator)
        .map_err(keyring_error)?;
    let operator_key_id = operator.public_key().map_err(CliError::from)?.id();

    let mut report = KeyAdminReport::new();
    report.signed(SignatureLine::new(
        KEY_LOG_CHECKPOINT_SCHEMA,
        &chio_core_types::canonical_json_bytes(&checkpoint.body)?,
        operator_key_id,
        Some(AuthorityRole::KeyLogOperator),
    ));
    let receipt = store
        .load_enterprise_receipts()
        .map_err(keyring_error)?
        .into_iter()
        .find(|receipt| {
            receipt.body.event_id == body.event_id
                && receipt.body.stage == KeyEnterpriseReceiptStage::Pending
        })
        .ok_or_else(|| {
            CliError::cli_other_error("appended event has no pending enterprise receipt")
        })?;
    report.signed(SignatureLine::new(
        KEY_ENTERPRISE_RECEIPT_SCHEMA,
        &chio_core_types::canonical_json_bytes(&receipt.body)?,
        receipt.operator_key_id,
        Some(AuthorityRole::KeyLogOperator),
    ));
    report.fact("appended_sequence", body.sequence.to_string());
    report.fact(
        "checkpoint",
        checkpoint
            .checkpoint_hash()
            .map_err(keyring_error)?
            .to_string(),
    );
    report.fact("stage", "pending");
    report.exit_with(KeyAdminExit::NotYetWitnessed);
    Ok(report)
}

fn assemble(
    prepared: &PreparedEvent,
    authorizations: &[DetachedAuthorization],
) -> Result<KeyLogAuthorizations, CliError> {
    let mut assembled = KeyLogAuthorizations::default();
    let mut recovery_ids = BTreeSet::new();
    let refuse = |message: &str| Err(CliError::cli_other_error(message.to_string()));
    for authorization in authorizations {
        if authorization.event_body_hash != prepared.event_body_hash {
            return refuse("an authorization is for another event");
        }
        if !slot_allowed(&prepared.body.operation, authorization.slot) {
            return refuse("an authorization fills a slot this operation does not take");
        }
        if authorization.authorizer_id.is_some() != (authorization.slot == AuthorizeSlot::Recovery)
        {
            return refuse("only a recovery authorization names an authorizer id");
        }
        let key_id = authorization.authorizer_key_id;
        let signature = authorization.signature.clone();
        let duplicate = match authorization.slot {
            AuthorizeSlot::Bootstrap => assembled
                .bootstrap
                .replace(BootstrapAuthorization { key_id, signature })
                .is_some(),
            AuthorizeSlot::OldKey => assembled
                .old_key
                .replace(OldKeyAuthorization { key_id, signature })
                .is_some(),
            AuthorizeSlot::NewKey => assembled
                .new_key
                .replace(NewKeyProofOfPossession { key_id, signature })
                .is_some(),
            AuthorizeSlot::ActiveKey => assembled
                .active_key
                .replace(ActiveKeyAuthorization { key_id, signature })
                .is_some(),
            AuthorizeSlot::Recovery => {
                let Some(authorizer_id) = authorization.authorizer_id.clone() else {
                    return refuse("a recovery authorization needs its authorizer id");
                };
                let fresh = recovery_ids.insert(authorizer_id.clone());
                assembled.recovery.push(RecoveryAuthorization {
                    authorizer_id,
                    signature,
                });
                !fresh
            }
        };
        if duplicate {
            return refuse("two authorizations fill one slot");
        }
    }
    assembled
        .recovery
        .sort_by(|left, right| left.authorizer_id.cmp(&right.authorizer_id));
    Ok(assembled)
}
