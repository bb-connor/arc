//! Administrative CLI for a local, persistent process host.

use std::path::PathBuf;

use clap::Subcommand;

use crate::CliError;

#[cfg(all(test, unix))]
#[path = "process_host/artifact_reader_tests.rs"]
mod artifact_reader_tests;

#[cfg(unix)]
#[path = "process_host/call_evidence.rs"]
mod call_evidence;
#[cfg(unix)]
#[path = "process_host/diagnostics.rs"]
mod diagnostics;
#[cfg(unix)]
#[path = "process_host/keyring.rs"]
mod keyring;
#[cfg(unix)]
#[path = "process_host/lifecycle.rs"]
mod lifecycle;
#[cfg(unix)]
#[path = "process_host/native_broker.rs"]
mod native_broker;
#[cfg(unix)]
#[path = "process_host/nonce_evidence.rs"]
mod nonce_evidence;
#[cfg(unix)]
#[path = "process_host/provision.rs"]
mod provision;
#[cfg(unix)]
#[path = "process_host/receipt_evidence.rs"]
mod receipt_evidence;
#[cfg(unix)]
#[path = "process_host/relocation.rs"]
mod relocation;
#[cfg(unix)]
#[path = "process_host/run_evidence.rs"]
mod run_evidence;
#[cfg(target_os = "linux")]
#[path = "process_host/runner/mod.rs"]
mod runner;
#[cfg(unix)]
#[path = "process_host/serving.rs"]
mod serving;
#[cfg(unix)]
#[path = "process_host/state.rs"]
mod state;
#[cfg(unix)]
#[path = "process_host/stop_control.rs"]
mod stop_control;
#[cfg(unix)]
#[path = "process_host/swarm.rs"]
mod swarm;

/// The host's independent key inputs: the Receipt keys its receipts verify
/// under and the kernel's own role seed files with their enrolled keys.
#[derive(clap::Args)]
pub(crate) struct ProcessHostKeys {
    /// Trusted Receipt signer in canonical pk1. text. Repeat for each enrolled key.
    #[arg(
        long = "trusted-receipt-key",
        value_name = "PK1_PUBLIC_KEY",
        required = true
    )]
    trusted_receipt_keys: Vec<String>,

    /// The host kernel's role seed files and enrolled keys.
    #[command(flatten)]
    kernel_roles: crate::KernelRoleSeedFiles,

    /// pk1 pin file of the OperatorConfig keys the host's signed swarm
    /// profile verifies under. Required when swarm admission is on.
    #[arg(long = "trusted-operator-config-keys-file", value_name = "PATH")]
    trusted_operator_config_keys_file: Option<PathBuf>,
}

#[cfg(unix)]
impl ProcessHostKeys {
    fn with_source(
        &self,
        run: impl FnOnce(
            &chio_kernel::receipt_store::ReceiptTrustSource,
            &crate::KernelRoleSeedFiles,
        ) -> Result<(), CliError>,
    ) -> Result<(), CliError> {
        // Keep the operator's controller alive for the entire host operation.
        let (_controller, source) = crate::runtime_cli::receipt_trust::operator_receipt_trust(
            &self.trusted_receipt_keys,
            None,
        )?;
        let mut kernel_roles = self.kernel_roles.clone();
        kernel_roles.operator_config_pins = self.trusted_operator_config_keys_file.clone();
        run(&source, &kernel_roles)
    }
}

#[derive(Subcommand)]
pub(crate) enum ProcessCommands {
    /// Sign one provider request with the host's retained process proof key.
    PrepareBrokerCall {
        #[command(flatten)]
        receipt_keys: ProcessHostKeys,
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        process: String,
        #[arg(long)]
        operation_key: String,
        #[arg(long)]
        capability: PathBuf,
        #[arg(long)]
        request: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Observe finished workers, issued graphs, call outcomes and durable family usage (Linux).
    AttestOutcomes {
        #[command(flatten)]
        receipt_keys: ProcessHostKeys,
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        plan: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify worker outcomes and their issued authority without opening host state.
    VerifyOutcomes {
        #[arg(long)]
        artifact: PathBuf,
        /// Role-keyed kernel keys file: `receipt` and `capability` pk1 keys
        /// required; `dispatch`, `checkpoint` and `swarm` optional.
        #[arg(long = "trusted-kernel-keys-file", value_name = "PATH")]
        trusted_kernel_keys_file: PathBuf,
        #[arg(long)]
        runtime_id: String,
        /// External operator pin for each native server, repeated as SERVER=PUBLIC_KEY.
        #[arg(long)]
        trusted_launch_policy_signer: Vec<String>,
    },
    /// Observe one retained call and its continuation custody while stopped (Linux).
    AttestCall {
        #[command(flatten)]
        receipt_keys: ProcessHostKeys,
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        request: PathBuf,
        #[arg(long)]
        context: PathBuf,
        #[arg(long)]
        response: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify a retained call observation without opening host state.
    VerifyCall {
        #[arg(long)]
        artifact: PathBuf,
        /// Role-keyed kernel keys file: `receipt` and `capability` pk1 keys
        /// required; `dispatch`, `checkpoint` and `swarm` optional.
        #[arg(long = "trusted-kernel-keys-file", value_name = "PATH")]
        trusted_kernel_keys_file: PathBuf,
        #[arg(long)]
        runtime_id: String,
        /// Original caller request, independently retained by the verifier.
        #[arg(long)]
        request: PathBuf,
        /// Original runtime/process/capability context, independently retained.
        #[arg(long)]
        context: PathBuf,
        /// Independently retained, normalized host config for brokered calls.
        #[arg(long)]
        trusted_broker_host_config: Option<PathBuf>,
        /// Existing independently synchronized verifier for governed parent issuance.
        #[arg(long)]
        trusted_keylog_verifier: Option<PathBuf>,
    },
    /// Attest completed fixed fan-out results and the retained aggregate usage (Linux).
    AttestRun {
        #[command(flatten)]
        receipt_keys: ProcessHostKeys,
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        plan: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Independently verify completed fan-out evidence against operator pins.
    VerifyRun {
        #[arg(long)]
        artifact: PathBuf,
        /// Role-keyed kernel keys file: `receipt` and `capability` pk1 keys
        /// required; `dispatch`, `checkpoint` and `swarm` optional.
        #[arg(long = "trusted-kernel-keys-file", value_name = "PATH")]
        trusted_kernel_keys_file: PathBuf,
        #[arg(long)]
        runtime_id: String,
        /// External operator pin for each native server, repeated as SERVER=PUBLIC_KEY.
        #[arg(long)]
        trusted_launch_policy_signer: Vec<String>,
    },
    /// Read retained application state without launching tools or issuing credentials.
    State {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        process: String,
        /// Read one immutable blob instead of the checkpoint.
        #[arg(long)]
        blob: Option<String>,
    },
    /// Read the last native-runner snapshot while the host is running or stopped.
    Status {
        #[arg(long)]
        state: PathBuf,
    },
    /// Read bounded, private stdout/stderr logs from a retained worker attempt.
    Logs {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        process: String,
        #[arg(long)]
        attempt: u32,
    },
    /// Initialize an empty private state directory from a host configuration.
    Init {
        #[command(flatten)]
        receipt_keys: ProcessHostKeys,
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        state: PathBuf,
        /// Signed invocation budget shared by the root and all descendants.
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
        aggregate_invocations: Option<u32>,
        /// Bind a bounded fan-out plan to this host's actual issued capabilities.
        #[arg(long, requires = "aggregate_invocations")]
        swarm_plan: Option<PathBuf>,
        /// Existing `operator_config` role seed file that signs the swarm
        /// profile. Required with --swarm-plan.
        #[arg(long, requires = "swarm_plan")]
        operator_config_seed_file: Option<PathBuf>,
    },
    /// Serve authenticated workers until SIGINT or SIGTERM, then drain calls.
    Serve {
        #[command(flatten)]
        receipt_keys: ProcessHostKeys,
        #[arg(long)]
        state: PathBuf,
        /// Socket in a separate private directory exposed to worker sandboxes.
        #[arg(long)]
        socket: PathBuf,
    },
    /// Stop the host's kernel durably: through its control socket while it
    /// serves, or by an offline append while it is down.
    Stop {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        reason: String,
        /// Refuse governed containment while stopped.
        #[arg(long)]
        forbid_containment: bool,
        /// The kernel's enrolled Receipt key. Required only when no host is
        /// serving: the offline append opens the authority database bound to it.
        #[arg(
            long = "kernel-receipt-key",
            value_name = "PK1_PUBLIC_KEY",
            value_parser = crate::cert::parse_trusted_pk1
        )]
        kernel_receipt_key: Option<chio_core::crypto::PublicKey>,
    },
    /// Resume a stopped kernel, naming the stopped head's epoch.
    Resume {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        expected_epoch: u64,
        /// The kernel's enrolled Receipt key. Required only when no host is
        /// serving: the offline append opens the authority database bound to it.
        #[arg(
            long = "kernel-receipt-key",
            value_name = "PK1_PUBLIC_KEY",
            value_parser = crate::cert::parse_trusted_pk1
        )]
        kernel_receipt_key: Option<chio_core::crypto::PublicKey>,
    },
    /// Report the durable stop state of the host's kernel.
    StopStatus {
        #[arg(long)]
        state: PathBuf,
        /// The kernel's enrolled Receipt key. Required only when no host is
        /// serving: the offline append opens the authority database bound to it.
        #[arg(
            long = "kernel-receipt-key",
            value_name = "PK1_PUBLIC_KEY",
            value_parser = crate::cert::parse_trusted_pk1
        )]
        kernel_receipt_key: Option<chio_core::crypto::PublicKey>,
    },
    /// Run a declared worker application with persistent, bounded restart attempts (Linux).
    Run {
        #[command(flatten)]
        receipt_keys: ProcessHostKeys,
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        plan: PathBuf,
    },
    /// Issue a private connection descriptor while the host is stopped.
    Credential {
        #[command(flatten)]
        receipt_keys: ProcessHostKeys,
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        process: String,
        #[arg(long)]
        socket: PathBuf,
        /// New file in a private directory. Existing files are never replaced.
        #[arg(long)]
        out: PathBuf,
    },
    /// Revoke a process's worker credentials while the host is stopped.
    Revoke {
        #[command(flatten)]
        receipt_keys: ProcessHostKeys,
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        process: String,
    },
    /// Permanently revoke the issued capability and its descendants while stopped.
    RevokeCapability {
        #[command(flatten)]
        receipt_keys: ProcessHostKeys,
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        process: String,
    },
    /// Permanently cancel a process subtree while the host is stopped.
    Cancel {
        #[command(flatten)]
        receipt_keys: ProcessHostKeys,
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        process: String,
    },
    /// Move a stopped host's state. Refused: PROCESS_HOST_RELOCATION_UNAVAILABLE (known gap).
    Export {
        #[arg(long)]
        state: PathBuf,
    },
    /// Re-anchor a copied host state directory. Refused: PROCESS_HOST_RELOCATION_UNAVAILABLE (known gap).
    Import {
        #[arg(long)]
        state: PathBuf,
    },
}

pub(crate) fn dispatch(command: ProcessCommands) -> Result<(), CliError> {
    #[cfg(unix)]
    {
        match command {
            ProcessCommands::AttestOutcomes {
                receipt_keys,
                state,
                plan,
                out,
            } => {
                #[cfg(target_os = "linux")]
                {
                    receipt_keys.with_source(|receipt_trust, kernel_roles| {
                        call_evidence::export_outcomes(&state, &plan, &out, receipt_trust, kernel_roles)
                    })
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = (receipt_keys, state, plan, out);
                    Err(state::error("worker outcome attestation requires Linux"))
                }
            }
            ProcessCommands::VerifyOutcomes {
                artifact,
                trusted_kernel_keys_file,
                runtime_id,
                trusted_launch_policy_signer,
            } => call_evidence::verify_outcomes(
                &artifact,
                &trusted_kernel_keys_file,
                &runtime_id,
                &trusted_launch_policy_signer,
            ),
            ProcessCommands::AttestCall {
                receipt_keys,
                state,
                request,
                context,
                response,
                out,
            } => {
                #[cfg(target_os = "linux")]
                {
                    receipt_keys.with_source(|receipt_trust, kernel_roles| {
                        call_evidence::export(
                            &state,
                            &request,
                            &context,
                            &response,
                            &out,
                            receipt_trust, kernel_roles
                        )
                    })
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = (receipt_keys, state, request, context, response, out);
                    Err(state::error("call custody attestation requires Linux"))
                }
            }
            ProcessCommands::VerifyCall {
                artifact,
                trusted_kernel_keys_file,
                runtime_id,
                request,
                context,
                trusted_broker_host_config,
                trusted_keylog_verifier,
            } => call_evidence::verify_file(
                &artifact,
                &trusted_kernel_keys_file,
                &runtime_id,
                &request,
                &context,
                trusted_broker_host_config.as_deref(),
                trusted_keylog_verifier.as_deref(),
            ),
            ProcessCommands::AttestRun {
                receipt_keys,
                state,
                plan,
                out,
            } => {
                #[cfg(target_os = "linux")]
                {
                    receipt_keys.with_source(|receipt_trust, kernel_roles| {
                        run_evidence::export(&state, &plan, &out, receipt_trust, kernel_roles)
                    })
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = (receipt_keys, state, plan, out);
                    Err(state::error("worker run attestation requires Linux"))
                }
            }
            ProcessCommands::VerifyRun {
                artifact,
                trusted_kernel_keys_file,
                runtime_id,
                trusted_launch_policy_signer,
            } => run_evidence::verify_file(
                &artifact,
                &trusted_kernel_keys_file,
                &runtime_id,
                &trusted_launch_policy_signer,
            ),
            ProcessCommands::State {
                state,
                process,
                blob,
            } => diagnostics::application_state(&state, &process, blob.as_deref()),
            ProcessCommands::Status { state } => diagnostics::status(&state),
            ProcessCommands::Logs {
                state,
                process,
                attempt,
            } => diagnostics::logs(&state, &process, attempt),
            ProcessCommands::Init {
                receipt_keys,
                config,
                state,
                aggregate_invocations,
                swarm_plan,
                operator_config_seed_file,
            } => receipt_keys.with_source(|receipt_trust, kernel_roles| {
                provision::init(
                    &config,
                    &state,
                    aggregate_invocations,
                    swarm_plan.as_deref(),
                    operator_config_seed_file.as_deref(),
                    receipt_trust, kernel_roles
                )
            }),
            ProcessCommands::Serve {
                receipt_keys,
                state,
                socket,
            } => receipt_keys.with_source(|receipt_trust, kernel_roles| {
                serving::serve(&state, &socket, receipt_trust, kernel_roles)
            }),
            ProcessCommands::Stop {
                state,
                reason,
                forbid_containment,
                kernel_receipt_key,
            } => stop_control::run(
                &state,
                stop_control::Action::Stop {
                    reason,
                    allow_containment: !forbid_containment,
                },
                kernel_receipt_key.as_ref(),
            ),
            ProcessCommands::Resume {
                state,
                expected_epoch,
                kernel_receipt_key,
            } => stop_control::run(
                &state,
                stop_control::Action::Resume { expected_epoch },
                kernel_receipt_key.as_ref(),
            ),
            ProcessCommands::StopStatus {
                state,
                kernel_receipt_key,
            } => stop_control::run(
                &state,
                stop_control::Action::Status,
                kernel_receipt_key.as_ref(),
            ),
            ProcessCommands::PrepareBrokerCall {
                receipt_keys,
                state,
                process,
                operation_key,
                capability,
                request,
                out,
            } => receipt_keys.with_source(|receipt_trust, kernel_roles| {
                native_broker::prepare_call(
                    &state,
                    &process,
                    &operation_key,
                    &capability,
                    &request,
                    &out,
                    receipt_trust, kernel_roles
                )
            }),
            ProcessCommands::Run {
                receipt_keys,
                state,
                plan,
            } => {
                #[cfg(target_os = "linux")]
                {
                    receipt_keys.with_source(|receipt_trust, kernel_roles| {
                        runner::run(&state, &plan, receipt_trust, kernel_roles)
                    })
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = (receipt_keys, state, plan);
                    Err(state::error("worker process supervision requires Linux"))
                }
            }
            ProcessCommands::Credential {
                receipt_keys,
                state,
                process,
                socket,
                out,
            } => receipt_keys.with_source(|receipt_trust, kernel_roles| {
                provision::credential(&state, &process, &socket, &out, receipt_trust, kernel_roles)
            }),
            ProcessCommands::Revoke {
                receipt_keys,
                state,
                process,
            } => receipt_keys.with_source(|receipt_trust, kernel_roles| {
                let host = state::Host::open(&state, false, receipt_trust, kernel_roles)?;
                let count = chio_process::worker::WorkerService::new(host.runtime.clone())
                    .revoke_credentials(&process)
                    .map_err(state::error)?;
                println!("{}", serde_json::json!({"revoked_credentials": count}));
                Ok(())
            }),
            ProcessCommands::RevokeCapability {
                receipt_keys,
                state,
                process,
            } => receipt_keys.with_source(|receipt_trust, kernel_roles| {
                let host = state::Host::open(&state, false, receipt_trust, kernel_roles)?;
                let capability = host
                    .runtime
                    .process(&process)
                    .map_err(state::error)?
                    .capability;
                host.kernel
                    .revoke_capability(&capability.id)
                    .map_err(state::error)?;
                println!(
                    "{}",
                    serde_json::json!({"process": process, "capability_id": capability.id, "capability_revoked": true})
                );
                Ok(())
            }),
            ProcessCommands::Cancel {
                receipt_keys,
                state,
                process,
            } => receipt_keys.with_source(|receipt_trust, kernel_roles| {
                let host = state::Host::open(&state, false, receipt_trust, kernel_roles)?;
                let count = host.runtime.cancel(&process).map_err(state::error)?;
                println!("{}", serde_json::json!({"cancelled_processes": count}));
                Ok(())
            }),
            ProcessCommands::Export { state } => relocation::export(&state),
            ProcessCommands::Import { state } => relocation::import(&state),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = command;
        Err(CliError::cli_other_error(
            "the process host requires Unix sockets".to_owned(),
        ))
    }
}

#[cfg(test)]
#[path = "process_host/state_clock_tests.rs"]
mod state_clock_tests;

#[cfg(all(test, unix))]
mod receipt_args_tests {
    use super::{CliError, ProcessCommands, ProcessHostKeys};
    use chio_core::crypto::{PublicKey, PUBLIC_KEY_LEN};
    use clap::{error::ErrorKind, Parser};

    #[derive(Parser)]
    struct Process {
        #[command(subcommand)]
        command: ProcessCommands,
    }

    fn parse_keys(
        command: &str,
        options: &[&str],
        keys: &[&str],
    ) -> Result<ProcessHostKeys, clap::Error> {
        let mut args = vec!["process", command, "--state", "host"];
        args.extend_from_slice(options);
        for key in keys {
            args.extend(["--trusted-receipt-key", *key]);
        }
        use ProcessCommands::*;
        match Process::try_parse_from(args)?.command {
            PrepareBrokerCall { receipt_keys, .. }
            | AttestOutcomes { receipt_keys, .. }
            | AttestCall { receipt_keys, .. }
            | AttestRun { receipt_keys, .. }
            | Init { receipt_keys, .. }
            | Serve { receipt_keys, .. }
            | Run { receipt_keys, .. }
            | Credential { receipt_keys, .. }
            | Revoke { receipt_keys, .. }
            | RevokeCapability { receipt_keys, .. }
            | Cancel { receipt_keys, .. } => Ok(receipt_keys),
            _ => panic!("expected a process command that opens the host"),
        }
    }

    #[test]
    fn host_commands_require_explicit_repeatable_receipt_keys(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let commands: &[(&str, &[&str])] = &[
            (
                "prepare-broker-call",
                &[
                    "--process",
                    "p",
                    "--operation-key",
                    "op",
                    "--capability",
                    "cap",
                    "--request",
                    "request",
                    "--out",
                    "out",
                ],
            ),
            ("attest-outcomes", &["--plan", "plan", "--out", "out"]),
            (
                "attest-call",
                &[
                    "--request",
                    "request",
                    "--context",
                    "context",
                    "--response",
                    "response",
                    "--out",
                    "out",
                ],
            ),
            ("attest-run", &["--plan", "plan", "--out", "out"]),
            ("init", &["--config", "config"]),
            ("serve", &["--socket", "socket"]),
            ("run", &["--plan", "plan"]),
            (
                "credential",
                &["--process", "p", "--socket", "socket", "--out", "out"],
            ),
            ("revoke", &["--process", "p"]),
            ("revoke-capability", &["--process", "p"]),
            ("cancel", &["--process", "p"]),
        ];
        let first = PublicKey::from_bytes(&[1; PUBLIC_KEY_LEN])?;
        let second = PublicKey::from_bytes(&[2; PUBLIC_KEY_LEN])?;
        for &(command, options) in commands {
            let Err(error) = parse_keys(command, options, &[]) else {
                panic!("{command} accepted missing Receipt keys");
            };
            assert_eq!(error.kind(), ErrorKind::MissingRequiredArgument);
            assert!(error.to_string().contains("--trusted-receipt-key"));
            let keys = parse_keys(command, options, &[&first.to_text(), &second.to_text()])?;
            keys.with_source(|source, _| {
                let selected = source.snapshot().map_err(super::state::error)?;
                assert_eq!(selected.keys().count(), 2);
                for expected in [&first, &second] {
                    assert!(selected
                        .keys()
                        .any(|key| key.id() == expected.id()
                            && key.as_bytes() == expected.as_bytes()));
                }
                source
                    .require_current(&selected)
                    .map_err(super::state::error)
            })?;
        }
        Ok(())
    }

    #[test]
    fn invalid_receipt_keys_never_enter_the_host_operation(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let key = PublicKey::from_bytes(&[3; PUBLIC_KEY_LEN])?.to_text();
        for keys in [
            ProcessHostKeys {
                trusted_receipt_keys: Vec::new(),
                kernel_roles: crate::KernelRoleSeedFiles::default(),
                trusted_operator_config_keys_file: None,
            },
            parse_keys("init", &["--config", "config"], &["invalid"])?,
            parse_keys("serve", &["--socket", "socket"], &[&key, &key])?,
        ] {
            assert!(matches!(
                keys.with_source(|_, _| panic!("host operation reached before enrollment")),
                Err(CliError::Chio(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn independent_verification_and_status_keep_their_own_inputs() -> Result<(), clap::Error> {
        Process::try_parse_from(["process", "status", "--state", "host"])?;
        Process::try_parse_from([
            "process",
            "verify-run",
            "--artifact",
            "artifact",
            "--trusted-receipt-key",
            "pin",
            "--runtime-id",
            "runtime",
        ])?;
        Ok(())
    }
}
