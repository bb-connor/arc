// Dispatch handlers for the `chio key` command group (card w8k).

use super::*;

use crate::types_cli::KeyEvent;
use chio_control_plane::key_admin::{self, KeyAdminReport};

pub(crate) fn dispatch_key(command: KeyCommands, json_output: bool) -> Result<(), CliError> {
    let report = match command {
        KeyCommands::Generate { role, out } => key_admin::generate_seed_file(role, &out)?,
        KeyCommands::Show {
            seed_file,
            public_key,
        } => match (seed_file, public_key) {
            (Some(seed_file), None) => key_admin::show_seed_file(&seed_file)?,
            (None, Some(public_key)) => key_admin::show_public_key(&public_key, None)?,
            _ => {
                return Err(CliError::cli_other_error(
                    "chio key show takes exactly one of --seed-file and --public-key",
                ));
            }
        },
        KeyCommands::Authorize {
            event,
            policy,
            slot,
            seed_file,
            authorizer_id,
            out,
        } => {
            let authorizer_id = authorizer_id
                .map(chio_keyring::RecoveryAuthorizerId::new)
                .transpose()
                .map_err(|error| CliError::cli_other_error(error.to_string()))?;
            key_admin::authorize_prepared_event(key_admin::AuthorizeRequest {
                event: &event,
                policy: &policy,
                slot: slot.authorize_slot(),
                seed_file: &seed_file,
                authorizer_id: authorizer_id.as_ref(),
                out: &out,
            })?
        }
        KeyCommands::Prepare {
            store,
            policy,
            out,
            event,
        } => {
            let policy = chio_keyring::load_key_log_policy(&policy)
                .map_err(|error| CliError::cli_other_error(error.to_string()))?;
            let request = key_event_request(event)?;
            // Only an enrol starts a new log; every other event needs the
            // existing store.
            let opened = match std::fs::symlink_metadata(&store) {
                Ok(_) => Some(open_key_log(&store, &policy)?),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => return Err(error.into()),
            };
            let (prepared, report) = key_admin::prepare_event(
                opened.as_ref(),
                &policy,
                request,
                crate::input::time::seconds()?,
            )?;
            key_admin::write_prepared_event(&out, &prepared)?;
            report
        }
        KeyCommands::Submit {
            store,
            policy,
            operator_seed_file,
            event,
            authorizations,
        } => {
            let policy = chio_keyring::load_key_log_policy(&policy)
                .map_err(|error| CliError::cli_other_error(error.to_string()))?;
            let operator = chio_control_plane::load_role_seed(
                &operator_seed_file,
                chio_keyring::seed_file::SeedBinding::Role(
                    chio_core::crypto::AuthorityRole::KeyLogOperator,
                ),
            )?
            .role_signer(chio_core::crypto::AuthorityRole::KeyLogOperator)?;
            let prepared = key_admin::read_prepared_event(&event)?;
            let authorizations = authorizations
                .iter()
                .map(|path| key_admin::read_detached_authorization(path))
                .collect::<Result<Vec<_>, _>>()?;
            // A Genesis creates the log; every other event appends to it.
            let store = match prepared.body.operation {
                chio_keyring::KeyLogOperation::Genesis { .. } => {
                    chio_keyring::SqliteKeyLogStore::open(&store, policy.clone())
                        .map_err(|error| CliError::cli_other_error(error.to_string()))?
                }
                _ => open_key_log(&store, &policy)?,
            };
            key_admin::append_prepared_event(
                &store,
                &policy,
                &operator,
                &prepared,
                &authorizations,
            )?
        }
    };
    print_key_report(&report, json_output)?;
    match report.exit().code() {
        0 => Ok(()),
        code => {
            std::io::Write::flush(&mut std::io::stdout())?;
            std::process::exit(code)
        }
    }
}

fn print_key_report(report: &KeyAdminReport, json_output: bool) -> Result<(), CliError> {
    use std::io::Write as _;

    let mut stdout = std::io::stdout();
    if json_output {
        serde_json::to_writer(&mut stdout, &report.to_json())?;
        stdout.write_all(b"\n")?;
    } else {
        stdout.write_all(report.render_text().as_bytes())?;
    }
    Ok(())
}

fn open_key_log(
    store: &std::path::Path,
    policy: &chio_keyring::KeyLogPolicy,
) -> Result<chio_keyring::SqliteKeyLogStore, CliError> {
    chio_keyring::SqliteKeyLogStore::open_existing(store, policy.clone())
        .map_err(|error| CliError::cli_other_error(error.to_string()))
}

fn key_event_request(event: KeyEvent) -> Result<key_admin::EventRequest, CliError> {
    let public_key = |text: &str| chio_core::PublicKey::from_text(text).map_err(CliError::from);
    let key_id = |hex: &str| chio_core::crypto::KeyId::from_hex(hex).map_err(CliError::from);
    let reason = |text: String| {
        chio_keyring::EventReason::new(text)
            .map_err(|error| CliError::cli_other_error(error.to_string()))
    };
    let policy_id = |text: String| {
        chio_keyring::RecoveryPolicyId::new(text)
            .map_err(|error| CliError::cli_other_error(error.to_string()))
    };
    Ok(match event {
        KeyEvent::Enrol {
            public_key: key,
            verify_until,
        } => key_admin::EventRequest::Enrol {
            public_key: public_key(&key)?,
            verify_until,
        },
        KeyEvent::Rotate { public_key: key } => key_admin::EventRequest::Rotate {
            public_key: public_key(&key)?,
        },
        KeyEvent::AbortRotation { recovery_policy_id } => key_admin::EventRequest::AbortRotation {
            recovery_policy_id: recovery_policy_id.map(policy_id).transpose()?,
        },
        KeyEvent::Retire { key_id: id } => key_admin::EventRequest::Retire {
            key_id: key_id(&id)?,
        },
        KeyEvent::Revoke {
            key_id: id,
            reason: text,
        } => key_admin::EventRequest::Revoke {
            key_id: key_id(&id)?,
            reason: reason(text)?,
        },
        KeyEvent::Suspend {
            recovery_policy_id,
            reason: text,
        } => key_admin::EventRequest::Suspend {
            recovery_policy_id: policy_id(recovery_policy_id)?,
            reason: reason(text)?,
        },
        KeyEvent::Recover {
            public_key: key,
            recovery_policy_id,
        } => key_admin::EventRequest::Recover {
            public_key: public_key(&key)?,
            recovery_policy_id: policy_id(recovery_policy_id)?,
        },
    })
}
