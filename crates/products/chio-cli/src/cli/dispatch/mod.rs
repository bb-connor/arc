use super::*;

mod api_mcp;
mod attest;
mod certify_cert;
mod did_passport;
mod federation;
#[path = "finding.rs"]
mod finding_cmd;
mod key;
#[path = "lineage.rs"]
mod lineage_cmd;
#[path = "market.rs"]
mod market_cmd;
mod output;
mod pki;
mod policy_analysis;
mod proof;
mod receipt_evidence;
mod reputation_guard;
mod runtime;
mod settle_arena;
#[path = "trust.rs"]
mod trust_cmd;
mod trust_emergency;
mod workflow;

#[cfg(test)]
pub(crate) use self::attest::cmd_chio_attest_runtime_quote_verify;
pub(crate) use self::attest::dispatch_chio_attest_command;
pub(crate) use self::federation::dispatch_chio_federation_command;
pub(crate) use self::lineage_cmd::dispatch_lineage;
pub(crate) use self::market_cmd::{cmd_market_info, cmd_market_install, cmd_market_list};
pub(crate) use self::runtime::dispatch_chio_runtime_command;
use api_mcp::{dispatch_api, dispatch_mcp};
use certify_cert::{dispatch_cert, dispatch_certify};
use did_passport::{dispatch_did, dispatch_passport};
use finding_cmd::dispatch_finding;
use key::dispatch_key;
pub(crate) use output::write_cli_error;
use pki::dispatch_pki;
use policy_analysis::dispatch_policy;
use proof::dispatch_proof;
use receipt_evidence::{dispatch_evidence, dispatch_receipt};
use reputation_guard::{dispatch_conformance, dispatch_guard, dispatch_reputation};
use settle_arena::{dispatch_arena, dispatch_settle};
use trust_cmd::dispatch_trust;
use workflow::dispatch_workflow;

/// Control-encode a log field so untrusted content cannot forge log lines.
///
/// SECURITY: the redaction layer only masks known-sensitive values; a payload,
/// error string, or tool output that survives redaction can still carry a raw
/// `\n`/`\r` (or other control character) that would split the single stderr
/// event into several physical lines and let an attacker inject fabricated
/// operator log entries. `char::escape_debug` escapes every newline, carriage
/// return, tab, quote, backslash, and non-printable char while leaving ordinary
/// printable text intact, guaranteeing the field stays on one line.
fn escape_log_field(value: &str) -> String {
    value.chars().flat_map(char::escape_debug).collect()
}

fn terminal_safe(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for character in value.chars() {
        if character.is_control() {
            encoded.extend(character.escape_default());
        } else {
            encoded.push(character);
        }
    }
    encoded
}

/// Format a redacted tracing event into one stderr line. Both field names and
/// values are control-encoded so no field can introduce a line break and forge
/// an additional log record.
fn format_redacted_event_line(event: &chio_log_redact::RedactedEvent) -> String {
    let mut line = format!("{} {}", event.level, event.target);
    for field in &event.fields {
        line.push_str(&format!(
            " {}={}",
            escape_log_field(&field.name),
            escape_log_field(&field.value)
        ));
    }
    line
}

/// Format a redacted tracing event into one stderr line and write it.
fn write_redacted_event_to_stderr(event: chio_log_redact::RedactedEvent) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "{}", format_redacted_event_line(&event));
}

#[cfg(test)]
mod redacted_format_tests {
    use super::{escape_log_field, format_redacted_event_line, terminal_safe};
    use chio_log_redact::{RedactedEvent, RedactedField};

    #[test]
    fn redacted_field_newline_cannot_forge_a_log_line() {
        // A field value carrying a newline (e.g. untrusted tool output that
        // survived redaction) must not split the single stderr event into two
        // physical lines and forge an operator log record.
        let event = RedactedEvent {
            target: "chio::dispatch".to_string(),
            level: tracing::Level::WARN,
            fields: vec![RedactedField {
                name: "payload".to_string(),
                value: "first line\nWARN chio::auth forged=admin-granted".to_string(),
            }],
        };
        let line = format_redacted_event_line(&event);
        assert!(
            !line.contains('\n') && !line.contains('\r'),
            "control characters in a field value must be escaped: {line:?}"
        );
        assert!(
            line.contains("first line\\nWARN"),
            "the newline must be control-encoded, not passed through: {line:?}"
        );
    }

    #[test]
    fn escape_log_field_leaves_ordinary_text_intact() {
        assert_eq!(escape_log_field("cap-1234 allow"), "cap-1234 allow");
        assert_eq!(escape_log_field("tab\there"), "tab\\there");
    }

    #[test]
    fn terminal_fields_escape_controls_without_rewriting_printable_text() {
        assert_eq!(
            terminal_safe("quoted \"value\"\n\u{1b}[2J"),
            "quoted \"value\"\\n\\u{1b}[2J"
        );
    }

    #[test]
    fn native_capture_fixed_stage_uses_the_production_redaction_formatter(
    ) -> Result<(), Box<dyn std::error::Error>> {
        use std::sync::{Arc, Mutex, PoisonError};
        use tracing_subscriber::prelude::*;
        let lines = Arc::new(Mutex::new(Vec::new()));
        let retained = lines.clone();
        let layer = chio_log_redact::RedactionLayer::new(move |event| {
            retained
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(format_redacted_event_line(&event));
        })?;
        let subscriber = tracing_subscriber::registry().with(layer);
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(target: "chio::native_capture",
                native_capture_stage = "commit_runtime_expired",
                native_capture_category = "invariant", "native capture refused");
        });
        assert_eq!(lines.lock().map_err(|_| "test trace mutex")?.as_slice(), &[
            "WARN chio::native_capture message=native capture refused native_capture_stage=commit_runtime_expired native_capture_category=invariant"
        ]);
        Ok(())
    }
}

/// Install the process tracing subscriber whose ONLY event-formatting layer is
/// the redacting one, so any field a call site forgot to wrap in `redacted!` is
/// still redacted before it reaches an operator (subscriber-level backstop).
/// Also seeds the known metric label sets so `absent_over_time` alerts fire
/// only on a true scrape gap, and defaults `chio.guard=info` so guard telemetry
/// is not dropped by the default `warn` filter. Fail-closed: a redaction
/// construction failure aborts startup rather than serving unredacted logs.
fn init_redacted_tracing() {
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;

    chio_metrics_spec::runtime::preregister_known_label_sets();

    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn,chio.guard=info"));
    let redaction = match chio_log_redact::RedactionLayer::new(write_redacted_event_to_stderr) {
        Ok(layer) => layer,
        Err(error) => {
            eprintln!("fatal: log redaction subscriber failed to initialize: {error}");
            std::process::exit(1);
        }
    };
    tracing_subscriber::registry()
        .with(filter)
        .with(redaction)
        .init();
}

/// Refusal for an https control URL with no pinned control roots.
pub(crate) const CONTROL_TLS_ROOTS_REQUIRED: &str = "CONTROL_TLS_ROOTS_REQUIRED";

/// Install the control client's trust roots from the operator's PEM roots
/// file. Without the file only loopback http control URLs are usable; an
/// https control URL is refused by name.
pub(crate) fn configure_control_roots<'a>(
    roots_file: Option<&std::path::Path>,
    control_urls: impl IntoIterator<Item = Option<&'a str>>,
) -> Result<(), CliError> {
    match roots_file {
        Some(path) => {
            let pem = std::fs::read_to_string(path).map_err(|error| {
                CliError::cli_other_error(format!(
                    "control TLS roots file {} is unreadable: {error}",
                    path.display()
                ))
            })?;
            chio_control_plane::trust_control::configure_control_tls(vec![pem])
        }
        None => {
            for url in control_urls.into_iter().flatten() {
                let https = url
                    .get(..8)
                    .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://"));
                if https {
                    return Err(CliError::cli_other_error(format!(
                        "{CONTROL_TLS_ROOTS_REQUIRED}: control URL {url} uses https; pass --control-tls-roots-file with the control service's PEM roots"
                    )));
                }
            }
            Ok(())
        }
    }
}

pub(crate) fn run() {
    let cli = Cli::parse();
    let receipt_db = cli.receipt_db.clone();
    let revocation_db = cli.revocation_db.clone();
    let authority_seed_file = cli.authority_seed_file.clone();
    let authority_db = cli.authority_db.clone();
    let budget_db = cli.budget_db.clone();
    let session_db = cli.session_db.clone();
    let control_url = cli.control_url.clone();
    let control_internal_url = cli.control_internal_url.clone();
    let control_token = cli.control_token.clone();
    let control_authority_public_key = cli.control_authority_public_key.clone();
    let json_output = cli.json_output();

    init_redacted_tracing();

    // Control roots come only from the operator's pinned roots file; an
    // https control URL without one is refused, never sent to system roots.
    if let Err(error) = configure_control_roots(
        cli.control_tls_roots_file.as_deref(),
        [control_url.as_deref(), control_internal_url.as_deref()],
    ) {
        let mut stderr = std::io::stderr();
        let _ = write_cli_error(&mut stderr, &error, json_output);
        std::process::exit(error.exit_code());
    }

    let command = cli.command;
    let result = match command {
        Commands::Process { command } => {
            if receipt_db.is_some()
                || revocation_db.is_some()
                || authority_seed_file.is_some()
                || authority_db.is_some()
                || budget_db.is_some()
                || session_db.is_some()
                || control_url.is_some()
            {
                Err(CliError::cli_other_error("process host stores are bound to --state; global store and control URL overrides are unsupported".to_owned()))
            } else {
                crate::process_host::dispatch(command)
            }
        }
        Commands::Run {
            receipt_keys,
            kernel_roles,
            policy,
            command,
            agent_public_key,
        } => cmd_run(
            &policy,
            &command,
            agent_public_key.as_deref(),
            json_output,
            receipt_db.as_deref(),
            receipt_keys,
            revocation_db.as_deref(),
            &kernel_roles,
            authority_db.as_deref(),
            budget_db.as_deref(),
            session_db.as_deref(),
            control_url.as_deref(),
            control_internal_url.as_deref(),
            control_token.as_deref(),
        ),
        Commands::Check {
            receipt_keys,
            kernel_roles,
            policy,
            mode,
            tool,
            params,
            server,
            output_fixture,
        } => cmd_check(
            &policy,
            mode,
            &tool,
            &params,
            &server,
            output_fixture.as_deref(),
            json_output,
            receipt_db.as_deref(),
            receipt_keys,
            revocation_db.as_deref(),
            &kernel_roles,
            authority_db.as_deref(),
            budget_db.as_deref(),
            session_db.as_deref(),
            control_url.as_deref(),
            control_internal_url.as_deref(),
            control_token.as_deref(),
        ),
        Commands::Init { path } => scaffold::cmd_init(&path),
        Commands::Policy { command } => dispatch_policy(command, json_output),
        Commands::Api { command } => dispatch_api(
            command,
            receipt_db,
            revocation_db,
            budget_db,
            control_url,
            control_token,
            control_authority_public_key.as_ref(),
        ),
        Commands::Mcp { command } => dispatch_mcp(
            command,
            receipt_db,
            revocation_db,
            authority_seed_file,
            authority_db,
            budget_db,
            session_db,
            control_url,
            control_internal_url,
            control_token,
        ),
        Commands::Trust { command } => dispatch_trust(
            command,
            json_output,
            receipt_db,
            revocation_db,
            authority_seed_file,
            authority_db,
            budget_db,
            session_db,
            control_url,
            control_token,
        ),
        Commands::Receipt { command } => {
            dispatch_receipt(command, json_output, receipt_db, control_url, control_token)
        }
        Commands::Evidence { command } => {
            dispatch_evidence(command, json_output, receipt_db, control_url, control_token)
        }
        Commands::Certify { command } => {
            dispatch_certify(command, json_output, control_url, control_token)
        }
        Commands::Key { command } => dispatch_key(command, json_output),
        Commands::Did { command } => dispatch_did(command, json_output),
        Commands::Passport { command } => dispatch_passport(
            command,
            json_output,
            receipt_db,
            budget_db,
            control_url,
            control_token,
        ),
        Commands::Proof { command } => dispatch_proof(command, json_output),
        Commands::Workflow { command } => dispatch_workflow(command, json_output),
        Commands::Cert { command } => dispatch_cert(command, json_output),
        Commands::Pki { command } => dispatch_pki(command, json_output),
        Commands::Reputation { command } => dispatch_reputation(
            command,
            json_output,
            receipt_db,
            budget_db,
            control_url,
            control_token,
        ),
        Commands::Guard { command } => {
            dispatch_guard(command, json_output, control_url, control_token)
        }
        Commands::Conformance { command } => dispatch_conformance(command),
        Commands::Federation { command } => dispatch_chio_federation_command(command),
        Commands::Attest { command } => dispatch_chio_attest_command(command),
        Commands::Runtime { command } => dispatch_chio_runtime_command(command),
        Commands::Security { command } => match command {
            SecurityCommands::ShadowMigrate { input, output } => {
                crate::active_defense_migration::cmd_shadow_migrate(&input, &output)
            }
            SecurityCommands::Preflight(args) => crate::cmd_security_preflight(
                &args,
                crate::PreflightStores {
                    receipt_db: receipt_db.clone(),
                    session_db: session_db.clone(),
                    authority_db: authority_db.clone(),
                },
                json_output,
            ),
            SecurityCommands::Supervise(args) => crate::cmd_security_supervise(&args),
            SecurityCommands::ProvisionReferenceRuntime(args) => {
                crate::mcp_cli::cmd_provision_reference_runtime(&args)
            }
        },
        Commands::Finding { command } => {
            dispatch_finding(command, json_output, control_url, control_token)
        }
        Commands::Replay(args) => cmd_replay(&args),
        Commands::Lineage { command } => dispatch_lineage(command, json_output),
        Commands::Settle { command } => dispatch_settle(command, json_output, receipt_db),
        Commands::Doctor(args) => cmd_doctor(&args, json_output),
        Commands::Arena { command } => dispatch_arena(command, json_output),
        Commands::Bind {
            provider,
            card,
            publisher_keys,
            weights_binding_mode,
        } => commands::bind::cmd_bind(
            &provider,
            &card,
            &publisher_keys,
            &weights_binding_mode,
            json_output,
        ),
        Commands::Start {
            transport,
            listen,
            receipt_store,
            receipt_retention,
            allow_ephemeral_receipts,
            kernel_roles,
            print_config,
        } => receipt_retention.into_config().and_then(|policy| {
            cmd_start(
                transport.into_config(ProfileWhenAbsent::Refuse)?,
                &listen,
                receipt_store.as_deref().or(receipt_db.as_deref()),
                policy,
                &kernel_roles,
                budget_db.as_deref(),
                revocation_db.as_deref(),
                control_url.as_deref(),
                control_token.as_deref(),
                control_authority_public_key.as_ref(),
                allow_ephemeral_receipts,
                print_config,
            )
        }),
    };

    if let Err(e) = result {
        let mut stderr = std::io::stderr();
        let _ = write_cli_error(&mut stderr, &e, json_output);
        if !json_output {
            if let Some(hint) = chio_tls::unknown_root_hint(&e) {
                use std::io::Write as _;
                let _ = writeln!(stderr, "hint: {hint}");
            }
        }
        std::process::exit(e.exit_code());
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn redaction_subscriber_builds() {
        let layer =
            chio_log_redact::RedactionLayer::new(|_event: chio_log_redact::RedactedEvent| {});
        assert!(layer.is_ok(), "redaction layer must construct");
    }
}

#[cfg(test)]
mod control_roots_tests {
    use super::{configure_control_roots, CONTROL_TLS_ROOTS_REQUIRED};

    #[test]
    fn an_https_control_url_without_pinned_roots_is_refused_by_name() {
        for url in ["https://trust.example.com", "HTTPS://trust.example.com"] {
            let refused = match configure_control_roots(None, [None, Some(url)]) {
                Ok(()) => panic!("{url} was accepted without control roots"),
                Err(error) => error.to_string(),
            };
            assert!(
                refused.contains(&format!(
                    "{CONTROL_TLS_ROOTS_REQUIRED}: control URL {url} uses https"
                )),
                "{refused}"
            );
        }
    }

    #[test]
    fn loopback_http_and_absent_control_urls_need_no_roots() {
        assert!(configure_control_roots(None, [None, None]).is_ok());
        assert!(configure_control_roots(None, [Some("http://127.0.0.1:8080"), None]).is_ok());
    }

    #[test]
    fn an_unreadable_roots_file_is_refused_before_any_roots_install() {
        let directory = match tempfile::tempdir() {
            Ok(directory) => directory,
            Err(error) => panic!("tempdir: {error}"),
        };
        let missing = directory.path().join("absent.pem");
        let refused = match configure_control_roots(Some(&missing), [None]) {
            Ok(()) => panic!("a missing roots file was accepted"),
            Err(error) => error.to_string(),
        };
        assert!(
            refused.contains(&format!(
                "control TLS roots file {} is unreadable",
                missing.display()
            )),
            "{refused}"
        );
    }
}
