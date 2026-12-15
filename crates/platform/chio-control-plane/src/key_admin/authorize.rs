//! Step 2 of a key-log event: one authorizer checks a prepared event against
//! the public key-log policy, signs one slot with its own seed file and
//! writes a detached authorization.
use std::path::Path;

use chio_core_types::crypto::{AuthorityRole, KeyId, PublicKey, Signature, Signer};
use chio_keyring::seed_file::{RoleSeed, SeedBinding};
use chio_keyring::{
    ActiveKeyAuthorization, BootstrapAuthorization, KeyAuthorizationSlot,
    KeyAuthorizationStatement, KeyLogEventBody, KeyLogOperation, KeyLogPolicy,
    NewKeyProofOfPossession, OldKeyAuthorization, RecoveryAuthorization, RecoveryAuthorizerId,
    KEY_AUTHORIZATION_SCHEMA, KEY_LOG_EVENT_SCHEMA,
};
use serde::{Deserialize, Serialize};

use super::event::{read_prepared_event, PreparedEvent};
use super::files::{write_new_public_file, DetachedAuthorization, DETACHED_AUTHORIZATION_SCHEMA};
use super::report::SignatureLine;
use super::{keyring_error, require_unix, KeyAdminReport};
use crate::CliError;

/// The slot an authorization fills. The first four are the key-log
/// statement slots; `recovery` is one member of the recovery quorum.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorizeSlot {
    Bootstrap,
    OldKey,
    NewKey,
    ActiveKey,
    Recovery,
}

impl AuthorizeSlot {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bootstrap => "bootstrap",
            Self::OldKey => "old_key",
            Self::NewKey => "new_key",
            Self::ActiveKey => "active_key",
            Self::Recovery => "recovery",
        }
    }

    /// The seed binding that may fill this slot of `policy`'s log.
    fn seed_binding(self, policy: &KeyLogPolicy) -> SeedBinding {
        match self {
            Self::Bootstrap => SeedBinding::KeyLogBootstrap,
            Self::Recovery => SeedBinding::Role(AuthorityRole::KeyLogRecovery),
            Self::OldKey | Self::NewKey | Self::ActiveKey => SeedBinding::Role(policy.role()),
        }
    }

    fn statement_slot(self) -> Option<KeyAuthorizationSlot> {
        match self {
            Self::Bootstrap => Some(KeyAuthorizationSlot::Bootstrap),
            Self::OldKey => Some(KeyAuthorizationSlot::OldKey),
            Self::NewKey => Some(KeyAuthorizationSlot::NewKey),
            Self::ActiveKey => Some(KeyAuthorizationSlot::ActiveKey),
            Self::Recovery => None,
        }
    }
}

/// The slots each operation takes.
pub(super) fn slot_allowed(operation: &KeyLogOperation, slot: AuthorizeSlot) -> bool {
    use AuthorizeSlot::{ActiveKey, Bootstrap, NewKey, OldKey, Recovery};
    matches!(
        (operation, slot),
        (KeyLogOperation::Genesis { .. }, Bootstrap)
            | (KeyLogOperation::Rotate { .. }, OldKey | NewKey)
            | (
                KeyLogOperation::AbortRotation {
                    recovery_policy_id: None,
                    ..
                },
                OldKey | NewKey
            )
            | (
                KeyLogOperation::AbortRotation {
                    recovery_policy_id: Some(_),
                    ..
                },
                Recovery
            )
            | (KeyLogOperation::Retire | KeyLogOperation::Revoke, ActiveKey)
            | (KeyLogOperation::Suspend { .. }, Recovery)
            | (KeyLogOperation::Recover { .. }, Recovery | NewKey)
    )
}

/// What `chio key authorize` was given.
#[derive(Clone, Copy, Debug)]
pub struct AuthorizeRequest<'a> {
    pub event: &'a Path,
    pub policy: &'a Path,
    pub slot: AuthorizeSlot,
    pub seed_file: &'a Path,
    pub authorizer_id: Option<&'a RecoveryAuthorizerId>,
    pub out: &'a Path,
}

/// Check, sign one authorization and write it. Refused before signing: a
/// prepared event that does not parse exactly, was made under another
/// policy or whose digest does not match; a slot the operation does not
/// take; a seed with another binding; a seed whose key is not the key the
/// slot names, where the event and policy name it.
pub fn authorize_prepared_event(request: AuthorizeRequest<'_>) -> Result<KeyAdminReport, CliError> {
    require_unix()?;
    let prepared = read_prepared_event(request.event)?;
    let policy = chio_keyring::load_key_log_policy(request.policy).map_err(keyring_error)?;
    prepared.check_against(&policy)?;
    let body = &prepared.body;
    if !slot_allowed(&body.operation, request.slot) {
        return Err(CliError::cli_other_error(format!(
            "a {} event takes no {} authorization",
            body.operation.name(),
            request.slot.as_str()
        )));
    }
    if request.authorizer_id.is_some() != (request.slot == AuthorizeSlot::Recovery) {
        return Err(CliError::cli_other_error(
            "--authorizer-id is required for the recovery slot and accepted for no other",
        ));
    }
    if matches!(body.operation, KeyLogOperation::Genesis { .. }) {
        policy
            .verify_genesis_enrolment(body)
            .map_err(keyring_error)?;
    }
    let seed = crate::signing_custody::load_role_seed(
        request.seed_file,
        request.slot.seed_binding(&policy),
    )?;
    let seed_key = seed.public_key();
    check_slot_key(
        &policy,
        body,
        request.slot,
        request.authorizer_id,
        &seed_key,
    )?;

    let (detached, line) = sign_slot(
        &prepared,
        &policy,
        request.slot,
        request.authorizer_id,
        seed,
    )?;
    write_new_public_file(request.out, &detached)?;

    let mut report = KeyAdminReport::new();
    report.fact("operation", body.operation.name());
    report.fact("slot", request.slot.as_str());
    report.fact("event_body_hash", prepared.event_body_hash.to_string());
    report.fact("authorization", request.out.display().to_string());
    report.signed(line);
    Ok(report)
}

/// The key the slot names, where the event or policy names it. The active
/// key of a `Retire` or `Revoke` is known only to the log; append replays
/// the event and refuses any other key.
fn check_slot_key(
    policy: &KeyLogPolicy,
    body: &KeyLogEventBody,
    slot: AuthorizeSlot,
    authorizer_id: Option<&RecoveryAuthorizerId>,
    seed_key: &PublicKey,
) -> Result<(), CliError> {
    let seed_key_id = seed_key.id();
    let expected: Option<KeyId> = match (slot, &body.operation) {
        (AuthorizeSlot::Bootstrap, _) => Some(policy.bootstrap_public_key().id()),
        (
            AuthorizeSlot::OldKey,
            KeyLogOperation::Rotate {
                previous_key_id, ..
            }
            | KeyLogOperation::AbortRotation {
                previous_key_id, ..
            },
        ) => Some(*previous_key_id),
        (AuthorizeSlot::NewKey, _) => Some(body.key_id),
        (AuthorizeSlot::Recovery, _) => {
            let authorizer_id = authorizer_id.ok_or_else(|| {
                CliError::cli_other_error("the recovery slot needs --authorizer-id")
            })?;
            Some(
                policy
                    .recovery_public_key(authorizer_id)
                    .ok_or_else(|| {
                        CliError::cli_other_error(format!(
                            "the key-log policy has no recovery authorizer {}",
                            authorizer_id.as_str()
                        ))
                    })?
                    .id(),
            )
        }
        (AuthorizeSlot::ActiveKey, _) => {
            if seed_key_id == body.key_id {
                return Err(CliError::cli_other_error(
                    "the active key cannot authorize retiring or revoking itself",
                ));
            }
            None
        }
        (AuthorizeSlot::OldKey, _) => None,
    };
    match expected {
        Some(expected) if expected != seed_key_id => Err(CliError::cli_other_error(format!(
            "seed key {} is not the {} key {}",
            seed_key_id.to_hex(),
            slot.as_str(),
            expected.to_hex()
        ))),
        _ => Ok(()),
    }
}

fn sign_slot(
    prepared: &PreparedEvent,
    policy: &KeyLogPolicy,
    slot: AuthorizeSlot,
    authorizer_id: Option<&RecoveryAuthorizerId>,
    seed: RoleSeed,
) -> Result<(DetachedAuthorization, SignatureLine), CliError> {
    let body = &prepared.body;
    let (key_id, signature, line): (KeyId, Signature, SignatureLine) = match slot {
        AuthorizeSlot::Recovery => {
            let authorizer_id = authorizer_id
                .ok_or_else(|| {
                    CliError::cli_other_error("the recovery slot needs --authorizer-id")
                })?
                .clone();
            let signer = seed.role_signer(AuthorityRole::KeyLogRecovery)?;
            let key_id = signer.public_key().map_err(CliError::from)?.id();
            let authorization =
                RecoveryAuthorization::sign(body, authorizer_id, &signer).map_err(keyring_error)?;
            let canonical = body.signing_body().map_err(keyring_error)?;
            let line = SignatureLine::new(
                KEY_LOG_EVENT_SCHEMA,
                canonical.as_bytes(),
                key_id,
                Some(AuthorityRole::KeyLogRecovery),
            );
            (key_id, authorization.signature, line)
        }
        AuthorizeSlot::Bootstrap => {
            let signer = seed.bootstrap_signer()?;
            let authorization =
                BootstrapAuthorization::sign(body, &signer).map_err(keyring_error)?;
            statement_signed(
                prepared,
                slot,
                authorization.key_id,
                authorization.signature,
            )?
        }
        AuthorizeSlot::OldKey => {
            let signer = seed.role_signer(policy.role())?;
            let authorization = OldKeyAuthorization::sign(body, &signer).map_err(keyring_error)?;
            statement_signed(
                prepared,
                slot,
                authorization.key_id,
                authorization.signature,
            )?
        }
        AuthorizeSlot::NewKey => {
            let signer = seed.role_signer(policy.role())?;
            let authorization =
                NewKeyProofOfPossession::sign(body, &signer).map_err(keyring_error)?;
            statement_signed(
                prepared,
                slot,
                authorization.key_id,
                authorization.signature,
            )?
        }
        AuthorizeSlot::ActiveKey => {
            let signer = seed.role_signer(policy.role())?;
            let authorization =
                ActiveKeyAuthorization::sign(body, &signer).map_err(keyring_error)?;
            statement_signed(
                prepared,
                slot,
                authorization.key_id,
                authorization.signature,
            )?
        }
    };
    let detached = DetachedAuthorization {
        schema: DETACHED_AUTHORIZATION_SCHEMA.to_string(),
        event_body_hash: prepared.event_body_hash,
        slot,
        authorizer_key_id: key_id,
        authorizer_id: authorizer_id.cloned(),
        signature,
    };
    Ok((detached, line))
}

/// The report line of a key authorization: the statement the key signed.
fn statement_signed(
    prepared: &PreparedEvent,
    slot: AuthorizeSlot,
    key_id: KeyId,
    signature: Signature,
) -> Result<(KeyId, Signature, SignatureLine), CliError> {
    let statement_slot = slot
        .statement_slot()
        .ok_or_else(|| CliError::cli_other_error("the recovery slot signs no key statement"))?;
    let statement = KeyAuthorizationStatement {
        schema: KEY_AUTHORIZATION_SCHEMA.to_string(),
        log_id: prepared.body.log_id.clone(),
        event_body_hash: prepared.event_body_hash,
        authorizer_key_id: key_id,
        slot: statement_slot,
    };
    let canonical = chio_core_types::canonical_json_bytes(&statement)?;
    let line = SignatureLine::new(KEY_AUTHORIZATION_SCHEMA, &canonical, key_id, None);
    Ok((key_id, signature, line))
}
