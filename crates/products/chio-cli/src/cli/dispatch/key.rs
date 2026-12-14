// Dispatch handlers for the `chio key` command group (card w8k).

use super::*;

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
