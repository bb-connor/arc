use super::*;

#[path = "types/runtime.rs"]
mod runtime;
pub(crate) use runtime::*;
#[path = "types/trust.rs"]
mod trust;
pub(crate) use trust::*;
#[path = "types/receipt.rs"]
mod receipt;
pub(crate) use receipt::*;
#[path = "types/passport.rs"]
mod passport_types;
pub(crate) use passport_types::*;
#[path = "types/proof.rs"]
mod proof;
pub(crate) use proof::*;
#[path = "types/workflow.rs"]
mod workflow;
pub(crate) use workflow::*;
#[path = "types/replay.rs"]
mod replay;
pub(crate) use replay::*;
#[path = "types/finding.rs"]
mod finding;
pub(crate) use finding::*;

/// Chio -- Chio.
///
/// Runtime security enforcement for AI agents via capability-based
/// authorization and signed audit receipts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum OutputFormat {
    #[default]
    Human,
    Json,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum PolicyAnalysisFailOn {
    Notice,
    #[default]
    Warning,
    Error,
}

fn parse_policy_analysis_max_atoms(value: &str) -> Result<usize, String> {
    let parsed = value
        .parse::<usize>()
        .map_err(|error| format!("invalid atom limit: {error}"))?;
    if (1..=1_000_000).contains(&parsed) {
        Ok(parsed)
    } else {
        Err("atom limit must be between 1 and 1000000".to_string())
    }
}

#[derive(Subcommand)]
pub(crate) enum PolicyCommands {
    /// Analyze policy rules and compare admission refinement.
    Analyze {
        /// Effective policy to analyze.
        policy: PathBuf,

        /// Older policy that the analyzed policy must narrow.
        #[arg(long)]
        against: Option<PathBuf>,

        /// Lowest finding severity that produces exit code 1.
        #[arg(long, value_enum, default_value_t = PolicyAnalysisFailOn::Warning)]
        fail_on: PolicyAnalysisFailOn,

        /// Analysis report output format.
        #[arg(long, value_enum)]
        format: Option<OutputFormat>,

        /// Maximum authored atoms accepted before analysis fails closed.
        #[arg(
            long,
            default_value_t = 10_000,
            value_parser = parse_policy_analysis_max_atoms
        )]
        max_atoms: usize,
    },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum CheckMode {
    #[default]
    Preflight,
    Full,
}

fn parse_control_authority_public_key(value: &str) -> Result<chio_core::PublicKey, String> {
    chio_core::PublicKey::from_hex(value)
        .map_err(|error| format!("invalid control authority public key: {error}"))
}

impl CheckMode {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Preflight => "preflight",
            Self::Full => "full",
        }
    }
}

#[derive(Parser)]
#[command(version, about)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub(crate) command: Commands,

    /// Short alias for `--format json`.
    #[arg(long, global = true, default_value_t = false)]
    json: bool,

    /// Output format for command results and terminal error reporting.
    #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
    format: OutputFormat,

    /// Optional SQLite database path for durable receipt persistence.
    #[arg(long, global = true)]
    pub(crate) receipt_db: Option<PathBuf>,

    /// Optional SQLite database path for durable capability revocation persistence.
    #[arg(long, global = true)]
    pub(crate) revocation_db: Option<PathBuf>,

    /// Optional file path for a persistent capability-authority seed.
    #[arg(long, global = true)]
    pub(crate) authority_seed_file: Option<PathBuf>,

    /// Optional SQLite database path for shared capability-authority state.
    #[arg(long, global = true)]
    pub(crate) authority_db: Option<PathBuf>,

    /// Optional SQLite database path for durable shared capability budget state.
    #[arg(long, global = true)]
    pub(crate) budget_db: Option<PathBuf>,

    /// Optional SQLite database path for durable admission, trust authority, and remote MCP session state.
    #[arg(long, global = true)]
    pub(crate) session_db: Option<PathBuf>,

    /// Optional shared trust-control service base URL.
    #[arg(long, global = true)]
    pub(crate) control_url: Option<String>,

    /// PEM root certificate of the control service. Control and finding HTTPS
    /// use the Chio profile (ML-KEM-1024, ML-DSA-87) and trust only this root.
    #[arg(long, global = true, env = "CHIO_CONTROL_TLS_ROOT", value_name = "PEM")]
    pub(crate) control_tls_root: Option<PathBuf>,

    /// Trust-control internal listener base URL, which a kernel host with
    /// durable admission reaches the admission authority through.
    #[arg(long, global = true, env = "CHIO_CONTROL_INTERNAL_URL")]
    pub(crate) control_internal_url: Option<String>,

    /// Bearer token used to authenticate to the shared trust-control service.
    /// Prefer `CHIO_CONTROL_TOKEN` env over the argv form so the bearer does
    /// not leak via `ps` / `/proc/<pid>/cmdline`.
    #[arg(
        long,
        global = true,
        env = "CHIO_CONTROL_TOKEN",
        hide_env_values = true
    )]
    pub(crate) control_token: Option<String>,

    /// Exact current public key expected from a remote capability authority.
    #[arg(
        long,
        global = true,
        env = "CHIO_CONTROL_AUTHORITY_PUBLIC_KEY",
        value_parser = parse_control_authority_public_key
    )]
    pub(crate) control_authority_public_key: Option<chio_core::PublicKey>,

    /// Additional historical public key expected in the remote authority trust set.
    #[arg(
        long,
        global = true,
        value_parser = parse_control_authority_public_key
    )]
    pub(crate) control_authority_trusted_public_keys: Vec<chio_core::PublicKey>,
}

impl Cli {
    pub(crate) fn json_output(&self) -> bool {
        self.json || matches!(self.format, OutputFormat::Json)
    }
}

#[cfg(test)]
mod cli_env_tests {
    use super::*;
    use std::ffi::OsString;
    use std::sync::{Mutex, MutexGuard, OnceLock};

    /// Parse a `chio` argv into [`Cli`] on a thread with an 8 MiB stack.
    ///
    /// The release binary parses argv on the process main thread (8 MiB
    /// stack); the libtest harness runs each test on a worker thread with a
    /// ~2 MiB stack, which the monomorphised clap parser for the 24-variant
    /// `Commands` enum overflows. Driving the parse through an 8 MiB worker
    /// mirrors the production main-thread stack without changing the CLI
    /// surface. Process env vars are shared across threads, so clap's `env`
    /// fallbacks still observe the vars the caller set under `env_lock`.
    fn parse_cli<I>(argv: I) -> clap::error::Result<Cli>
    where
        I: IntoIterator<Item = &'static str>,
    {
        let argv: Vec<&'static str> = argv.into_iter().collect();
        std::thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn(move || Cli::try_parse_from(argv))
            .unwrap_or_else(|error| panic!("spawn 8 MiB parse thread: {error}"))
            .join()
            .unwrap_or_else(|_| panic!("parse thread must not panic"))
    }

    #[test]
    fn final_f11_authority_replication_skew_cli_is_explicit_and_bounded() {
        let default = parse_cli(["chio", "trust", "serve", "--access-config", "access.toml"])
            .unwrap_or_else(|error| panic!("parse default authority skew: {error}"));
        assert!(matches!(
            default.command,
            Commands::Trust {
                command: TrustCommands::Serve {
                    authority_replication_max_future_skew_seconds: 0,
                    ..
                }
            }
        ));
        for skew in ["0", "1", "60"] {
            assert!(parse_cli([
                "chio",
                "trust",
                "serve",
                "--access-config",
                "access.toml",
                "--authority-replication-max-future-skew-seconds",
                skew,
            ])
            .is_ok());
        }
        for skew in ["61", "18446744073709551615"] {
            assert!(parse_cli([
                "chio",
                "trust",
                "serve",
                "--access-config",
                "access.toml",
                "--authority-replication-max-future-skew-seconds",
                skew,
            ])
            .is_err());
        }
    }

    #[test]
    fn receipt_retention_cli_accepts_explicit_policy_on_both_launchers() {
        for prefix in [
            vec!["chio", "start"],
            vec!["chio", "api", "protect", "--upstream", "http://127.0.0.1:1"],
        ] {
            let mut argv = prefix;
            argv.extend([
                "--receipt-retention-days",
                "7",
                "--receipt-archive",
                "/tmp/receipts-archive.db",
                "--receipt-retention-interval-secs",
                "60",
            ]);
            assert!(
                parse_cli(argv).is_ok(),
                "explicit retention arguments must parse"
            );
        }
    }

    #[test]
    fn receipt_retention_cli_rejects_partial_and_zero_policy() {
        for args in [
            vec!["--receipt-retention-days", "7"],
            vec!["--receipt-archive", "/tmp/a"],
            vec!["--receipt-retention-interval-secs", "60"],
            vec![
                "--receipt-retention-days",
                "0",
                "--receipt-archive",
                "/tmp/a",
                "--receipt-retention-interval-secs",
                "60",
            ],
        ] {
            let mut argv = vec!["chio", "start"];
            argv.extend(args);
            assert!(parse_cli(argv).is_err());
        }
    }

    fn env_lock() -> MutexGuard<'static, ()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn restore_env(name: &str, value: Option<OsString>) {
        if let Some(value) = value {
            std::env::set_var(name, value);
        } else {
            std::env::remove_var(name);
        }
    }

    #[test]
    fn active_response_authority_workflow_subcommands_parse() {
        let store_digest = parse_cli([
            "chio",
            "security",
            "authority-store",
            "digest",
            "--input",
            "/tmp/bundle.json",
        ])
        .unwrap_or_else(|error| panic!("parse authority store digest: {error}"));
        assert!(matches!(
            store_digest.command,
            Commands::Security {
                command: SecurityCommands::AuthorityStore {
                    command: AuthorityStoreCommands::Digest { .. }
                }
            }
        ));

        let deployment_validate = parse_cli([
            "chio",
            "security",
            "authority-deployment",
            "validate",
            "--input",
            "/tmp/deployment.json",
        ])
        .unwrap_or_else(|error| panic!("parse authority deployment validation: {error}"));
        assert!(matches!(
            deployment_validate.command,
            Commands::Security {
                command: SecurityCommands::AuthorityDeployment {
                    command: AuthorityDeploymentCommands::Validate { .. }
                }
            }
        ));
    }

    #[test]
    fn mcp_serve_http_reads_documented_token_env_vars() {
        let _guard = env_lock();
        let prior_auth = std::env::var_os("CHIO_AUTH_TOKEN");
        let prior_admin = std::env::var_os("CHIO_ADMIN_TOKEN");
        let prior_mcp_auth = std::env::var_os("CHIO_MCP_AUTH_TOKEN");
        let prior_mcp_admin = std::env::var_os("CHIO_MCP_ADMIN_TOKEN");
        let prior_workload = std::env::var_os("CHIO_REMOTE_AUTHORITY_WORKLOAD_TOKEN");
        let prior_authority_key = std::env::var_os("CHIO_CONTROL_AUTHORITY_PUBLIC_KEY");
        let authority_key = chio_core::Keypair::from_seed(&[0x51; 32])
            .public_key()
            .to_hex();
        std::env::set_var("CHIO_AUTH_TOKEN", "documented-auth-token");
        std::env::set_var("CHIO_ADMIN_TOKEN", "documented-admin-token");
        std::env::set_var(
            "CHIO_REMOTE_AUTHORITY_WORKLOAD_TOKEN",
            "documented-workload-token",
        );
        std::env::set_var("CHIO_CONTROL_AUTHORITY_PUBLIC_KEY", &authority_key);
        std::env::remove_var("CHIO_MCP_AUTH_TOKEN");
        std::env::remove_var("CHIO_MCP_ADMIN_TOKEN");

        let parsed = parse_cli([
            "chio",
            "mcp",
            "serve-http",
            "--policy",
            "policy.yaml",
            "--server-id",
            "mcp",
            "--cage-policy",
            "/tmp/cage-policy.json",
            "--cage-policy-signer",
            "ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "--resume-hmac-keyring",
            "/secure/resume-hmac-keyring.json",
            "/bin/true",
        ])
        .unwrap_or_else(|error| panic!("CLI parse failed: {error}"));
        assert_eq!(
            parsed
                .control_authority_public_key
                .as_ref()
                .map(chio_core::PublicKey::to_hex),
            Some(authority_key)
        );

        match parsed.command {
            Commands::Mcp {
                command:
                    McpCommands::ServeHttp {
                        auth_token,
                        admin_token,
                        remote_authority_workload_token,
                        resume_hmac_keyring,
                        ..
                    },
            } => {
                assert_eq!(auth_token.as_deref(), Some("documented-auth-token"));
                assert_eq!(admin_token.as_deref(), Some("documented-admin-token"));
                assert_eq!(
                    remote_authority_workload_token.as_deref(),
                    Some("documented-workload-token")
                );
                assert_eq!(
                    resume_hmac_keyring.as_deref(),
                    Some(std::path::Path::new("/secure/resume-hmac-keyring.json"))
                );
            }
            _ => panic!("expected mcp serve-http command"),
        }

        restore_env("CHIO_AUTH_TOKEN", prior_auth);
        restore_env("CHIO_ADMIN_TOKEN", prior_admin);
        restore_env("CHIO_MCP_AUTH_TOKEN", prior_mcp_auth);
        restore_env("CHIO_MCP_ADMIN_TOKEN", prior_mcp_admin);
        restore_env("CHIO_REMOTE_AUTHORITY_WORKLOAD_TOKEN", prior_workload);
        restore_env("CHIO_CONTROL_AUTHORITY_PUBLIC_KEY", prior_authority_key);
    }

    #[test]
    fn receipt_retention_repair_uses_the_advertised_nested_command() {
        // The bricked-store error text and operator guidance tell operators to
        // run `chio receipt retention repair --archive <path>`. That advertised
        // command must actually parse and route to the repair path.
        let parsed = parse_cli([
            "chio",
            "receipt",
            "retention",
            "repair",
            "--archive",
            "archive.sqlite3",
        ]);
        assert!(
            parsed.is_ok(),
            "advertised `chio receipt retention repair` must parse: {:?}",
            parsed.err().map(|error| error.to_string())
        );
        // The advertised nested spelling is the single supported one: the flat
        // `retention-repair` form must not linger and diverge from the guidance.
        assert!(
            parse_cli([
                "chio",
                "receipt",
                "retention-repair",
                "--archive",
                "a.sqlite3"
            ])
            .is_err(),
            "the flat `retention-repair` spelling must not be accepted"
        );
    }

    #[test]
    fn trust_serve_accepts_witnessed_authority_keyring_configuration() {
        let parsed = parse_cli([
            "chio",
            "--authority-seed-file",
            "/secure/authority.seed",
            "--receipt-db",
            "/var/lib/chio/receipts.sqlite3",
            "trust",
            "serve",
            "--access-config",
            "/etc/chio/trust-access.toml",
            "--authority-keyring-config",
            "/etc/chio/keyring.yaml",
            "--authority-keyring-receipt-anchor-root",
            "/anchors/keyring",
        ])
        .unwrap_or_else(|error| panic!("CLI parse failed: {error}"));

        match parsed.command {
            Commands::Trust {
                command:
                    TrustCommands::Serve {
                        authority_keyring_config,
                        authority_keyring_receipt_anchor_root,
                        access_config,
                        ..
                    },
            } => {
                assert_eq!(
                    authority_keyring_config.as_deref(),
                    Some(std::path::Path::new("/etc/chio/keyring.yaml"))
                );
                assert_eq!(
                    access_config,
                    std::path::Path::new("/etc/chio/trust-access.toml")
                );
                assert_eq!(
                    authority_keyring_receipt_anchor_root.as_deref(),
                    Some(std::path::Path::new("/anchors/keyring"))
                );
            }
            _ => panic!("expected trust serve command"),
        }
    }

    fn trust_serve_snapshot_quota(args: &[&str]) -> Result<u64, String> {
        use clap::CommandFactory;
        let argv: Vec<String> = [
            "chio",
            "trust",
            "serve",
            "--access-config",
            "/etc/chio/trust-access.toml",
        ]
        .into_iter()
        .chain(args.iter().copied())
        .map(str::to_owned)
        .collect();
        std::thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn(move || {
                let parsed = Cli::command()
                    .try_get_matches_from(argv)
                    .map_err(|error| error.to_string())?;
                let serve = parsed
                    .subcommand_matches("trust")
                    .and_then(|trust| trust.subcommand_matches("serve"))
                    .ok_or("missing trust serve command")?;
                serve
                    .try_get_one::<u64>("receipt_query_snapshot_quota_bytes")
                    .map_err(|error| error.to_string())?
                    .copied()
                    .ok_or_else(|| "missing receipt query snapshot quota".to_owned())
            })
            .unwrap_or_else(|error| panic!("spawn 8 MiB quota parse thread: {error}"))
            .join()
            .unwrap_or_else(|_| panic!("quota parse thread must not panic"))
    }

    #[test]
    fn trust_serve_snapshot_quota_defaults_to_two_gib() {
        assert_eq!(trust_serve_snapshot_quota(&[]), Ok(2_147_483_648));
    }

    #[test]
    fn trust_serve_snapshot_quota_accepts_exact_operator_bytes() {
        for (value, expected) in [
            ("1048576", 1_048_576),
            ("4294967296", 4_294_967_296),
            ("18446744073709551615", u64::MAX),
        ] {
            assert_eq!(
                trust_serve_snapshot_quota(&["--receipt-query-snapshot-quota-bytes", value]),
                Ok(expected)
            );
        }
    }

    #[test]
    fn trust_serve_snapshot_quota_reaches_the_typed_serve_command() {
        let parsed = parse_cli([
            "chio",
            "trust",
            "serve",
            "--access-config",
            "access.toml",
            "--receipt-query-snapshot-quota-bytes",
            "4294967296",
        ])
        .unwrap_or_else(|error| panic!("quota CLI parse failed: {error}"));
        match parsed.command {
            Commands::Trust {
                command:
                    TrustCommands::Serve {
                        receipt_query_snapshot_quota_bytes,
                        ..
                    },
            } => assert_eq!(receipt_query_snapshot_quota_bytes, 4_294_967_296),
            _ => panic!("expected typed trust serve command"),
        }
    }

    #[test]
    fn trust_serve_snapshot_quota_refuses_zero_negative_overflow_and_units() {
        for value in ["0", "1048575", "-1", "18446744073709551616", "2GiB", "NaN"] {
            assert!(
                trust_serve_snapshot_quota(&["--receipt-query-snapshot-quota-bytes", value])
                    .is_err(),
                "invalid quota accepted: {value}"
            );
        }
    }

    #[test]
    fn guard_publish_reads_registry_password_env_var() {
        let _guard = env_lock();
        let prior = std::env::var_os("CHIO_GUARD_REGISTRY_PASSWORD");
        std::env::set_var("CHIO_GUARD_REGISTRY_PASSWORD", "registry-password");

        let parsed = parse_cli([
            "chio",
            "guard",
            "publish",
            ".",
            "--ref",
            "oci://ghcr.io/chio/tool-gate:v1",
            "--epoch-id-seed",
            "seed-1",
            "--username",
            "registry-user",
        ])
        .unwrap_or_else(|error| panic!("CLI parse failed: {error}"));

        match parsed.command {
            Commands::Guard {
                command: GuardCommands::Publish { password, .. },
            } => {
                assert_eq!(password.as_deref(), Some("registry-password"));
            }
            _ => panic!("expected guard publish command"),
        }

        restore_env("CHIO_GUARD_REGISTRY_PASSWORD", prior);
    }

    #[test]
    fn guard_pull_reads_registry_password_env_var() {
        let _guard = env_lock();
        let prior = std::env::var_os("CHIO_GUARD_REGISTRY_PASSWORD");
        std::env::set_var("CHIO_GUARD_REGISTRY_PASSWORD", "registry-password");

        let parsed = parse_cli([
            "chio",
            "guard",
            "pull",
            "--ref",
            "oci://ghcr.io/chio/tool-gate@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--username",
            "registry-user",
        ])
        .unwrap_or_else(|error| panic!("CLI parse failed: {error}"));

        match parsed.command {
            Commands::Guard {
                command: GuardCommands::Pull { password, .. },
            } => {
                assert_eq!(password.as_deref(), Some("registry-password"));
            }
            _ => panic!("expected guard pull command"),
        }

        restore_env("CHIO_GUARD_REGISTRY_PASSWORD", prior);
    }
}

#[derive(Subcommand)]
pub(crate) enum Commands {
    /// Host durable agent processes backed by existing MCP tool servers.
    Process {
        #[command(subcommand)]
        command: crate::process_host::ProcessCommands,
    },
    /// Spawn an agent subprocess and enforce policy via the kernel.
    Run {
        #[command(flatten)]
        receipt_keys: crate::runtime_cli::LaunchReceiptKeys,

        /// Public key held by the agent. Required when policy requires invocation proofs.
        #[arg(long)]
        agent_public_key: Option<String>,

        /// Path to the policy YAML file.
        #[arg(long)]
        policy: PathBuf,

        /// The agent command and its arguments.
        #[arg(trailing_var_arg = true, required = true)]
        command: Vec<String>,
    },

    /// Evaluate a single tool call against a policy (no subprocess).
    Check {
        #[command(flatten)]
        receipt_keys: crate::runtime_cli::LaunchReceiptKeys,

        /// Path to the policy YAML file.
        #[arg(long)]
        policy: PathBuf,

        /// Evaluation mode. Preflight checks only policies that do not need tool output.
        #[arg(long, value_enum, default_value_t = CheckMode::Preflight)]
        mode: CheckMode,

        /// Tool name to evaluate.
        #[arg(long)]
        tool: String,

        /// Tool parameters as a JSON string.
        #[arg(long, default_value = "{}")]
        params: String,

        /// Server ID to use for the evaluation.
        #[arg(long, default_value = "*")]
        server: String,

        /// JSON value returned by the fixture-backed tool server in full mode.
        #[arg(long = "output-fixture", value_name = "JSON")]
        output_fixture: Option<PathBuf>,
    },

    /// Scaffold a runnable Chio example project with a governed demo flow.
    Init {
        /// Directory to create for the scaffolded project.
        path: PathBuf,
    },

    /// Analyze HushSpec policy rules and admission refinement.
    Policy {
        #[command(subcommand)]
        command: PolicyCommands,
    },

    /// Protect an HTTP API with Chio using an OpenAPI spec-backed sidecar.
    Api {
        #[command(subcommand)]
        command: ApiCommands,
    },

    /// Serve an MCP-compatible edge backed by the Chio kernel.
    Mcp {
        #[command(subcommand)]
        command: McpCommands,
    },

    /// Manage local trust-plane state such as persisted revocations.
    Trust {
        #[command(subcommand)]
        command: TrustCommands,
    },

    /// Query and list receipts from the receipt store.
    Receipt {
        #[command(subcommand)]
        command: ReceiptCommands,
    },

    /// Export an offline evidence package from the local receipt database.
    Evidence {
        #[command(subcommand)]
        command: EvidenceCommands,
    },

    /// Evaluate a conformance corpus and emit a signed certification artifact.
    Certify {
        #[command(subcommand)]
        command: CertifyCommands,
    },

    /// Resolve self-certifying did:chio identifiers into DID Documents.
    Did {
        #[command(subcommand)]
        command: DidCommands,
    },

    /// Create, verify, and present Agent Passport bundles.
    Passport {
        #[command(subcommand)]
        command: PassportCommands,
    },

    /// Verify proof bundles and Transaction Passport artifacts.
    Proof {
        #[command(subcommand)]
        command: ProofCommands,
    },

    /// Verify commerce proof bundles and payment evidence.
    Commerce {
        #[command(subcommand)]
        command: CommerceCommands,
    },

    /// Validate read-only workflow planning evidence before dispatch.
    Workflow {
        #[command(subcommand)]
        command: WorkflowCommands,
    },

    /// Inspect local reputation scorecards from persisted receipts and lineage state.
    Reputation {
        #[command(subcommand)]
        command: ReputationCommands,
    },

    /// Generate, verify, and inspect ACP session compliance certificates.
    Cert {
        #[command(subcommand)]
        command: CertCommands,
    },

    /// Guard development lifecycle: scaffold, build, and inspect WASM guards.
    Guard {
        #[command(subcommand)]
        command: GuardCommands,
    },

    /// Run the cross-language conformance harness against a peer adapter.
    Conformance {
        #[command(subcommand)]
        command: ConformanceCommands,
    },

    /// Produce and verify cross-kernel federation artifacts.
    Federation {
        #[command(subcommand)]
        command: ChioFederationCommands,
    },

    /// Verify offline attestation evidence and buyer proof packages.
    Attest {
        #[command(subcommand)]
        command: ChioAttestCommands,
    },

    /// Evaluate local live-runtime admission artifacts.
    Runtime {
        #[command(subcommand)]
        command: ChioRuntimeCommands,
    },

    /// Inspect and provision security migration artifacts.
    Security {
        #[command(subcommand)]
        command: SecurityCommands,
    },

    /// Receive, query, and relay pheromone artifacts.
    Pheromone {
        #[command(subcommand)]
        command: ChioPheromoneCommands,
    },

    /// Publish, discover, verify, and purchase cognition-market findings.
    Finding {
        #[command(subcommand)]
        command: FindingCommands,
    },

    /// Re-evaluate a captured receipt log against the current build.
    ///
    /// Reads a directory of signed receipts (or an NDJSON tee stream),
    /// re-verifies every signature, recomputes the Merkle root incrementally,
    /// and reports the first divergence by byte offset and JSON pointer.
    /// Composes with `chio tee` output.
    ///
    /// EXIT CODES:
    ///   0  All receipts (or tee frames) verify and root matches expectation.
    ///   10 Verdict drift: a receipt's allow/deny decision differs from the
    ///      current build for the same input.
    ///   20 Signature mismatch: Ed25519 verification failed on at least one
    ///      receipt or frame `tenant_sig`.
    ///   30 Parse error: malformed JSON or missing required field.
    ///   40 Schema mismatch: unsupported `schema_version` or schema validation
    ///      failed against the canonical-JSON schema set.
    ///   50 Redaction mismatch: `redaction_pass_id` unavailable, or rerunning
    ///      the redaction manifest produces a different result.
    Replay(ReplayArgs),

    /// Inspect local settlement lifecycle records.
    ///
    /// Lists pending IOU envelopes (minted but not yet settled),
    /// settled receipts (rows in `settlement_reconciliations` whose
    /// state is `settled`), and dead-lettered settlements (rows in
    /// `settle_dead_letters`).
    Settle {
        #[command(subcommand)]
        command: SettleCommands,
    },

    /// Query, diff, or list anchored roots in the lineage DAG.
    ///
    /// Surfaces the lineage graph (`chio-lineage`):
    /// - `query` walks forward or reverse from a seed node id over a
    ///   lineage JSON dump.
    /// - `diff` computes the symmetric edge diff between two dumps.
    /// - `roots` lists pinned-frontier artifacts in a directory.
    Lineage {
        #[command(subcommand)]
        command: LineageCommands,
    },

    /// Diagnose toolchain, registry, OTEL, and `chio.yaml` health.
    ///
    /// Probes (in order):
    ///
    /// 1. Toolchain version vs. workspace MSRV / `rust-toolchain.toml`.
    /// 2. OCI guard registry reachability.
    /// 3. Cosign guard-bundle freshness.
    /// 4. OTEL exporter endpoint resolution.
    /// 5. Kernel runtime `/metrics` (asserts the
    ///    `chio_kernel_dispatch_inflight` gauge is reachable).
    /// 6. `chio.yaml` schema validity.
    ///
    /// Exit codes follow the worst observed severity: 0 for ok / info /
    /// warning, 1 for error. The optional `--fix` flag
    /// runs idempotent repairs only; destructive operations are rejected.
    Doctor(DoctorArgs),

    /// chio-arena coliseum: run scenarios, replay bundles, evolve adversaries.
    ///
    /// `chio arena run scenarios/<name>.toml` loads a scenario, drives the
    /// kernel via the async surface, and writes a receipt bundle
    /// byte-compatible with the replay corpus under
    /// `target/arena/<scenario-id>/`. `chio arena replay <scenario-id>`
    /// resolves the bundle directory and delegates to `chio replay`.
    /// `chio arena evolve scenarios/<seed>.toml --generations N` runs the
    /// co-evolution driver under the bounded-budget gate.
    Arena {
        #[command(subcommand)]
        command: ArenaCommands,
    },

    /// Bind a provider under a signed model card.
    ///
    /// `chio bind <provider> --card <path>` loads the model card from
    /// `<path>` (canonical-JSON encoded per spec/schemas/model-card.v1.json),
    /// validates its structural shape, and prints the resolved
    /// `weights_hash` and `allowed_capability_set` so an operator can sanity
    /// check before promoting to production policy. The cosign bundle
    /// verify path consumes `chio-attest-verify` when `--bundle` is
    /// supplied; otherwise the helper prints the card fields without
    /// attesting authenticity.
    Bind {
        /// Provider identifier to bind under the card. Free-form string
        /// surfaced in the resolved-binding summary; not interpreted by
        /// the helper.
        provider: String,

        /// Path to the canonical-JSON encoded model card.
        #[arg(long, value_name = "PATH")]
        card: PathBuf,

        /// Optional path to the cosign bundle for the card. When supplied,
        /// the helper verifies the bundle through
        /// `chio_attest_verify::SigstoreVerifier::verify_bundle`
        /// and refuses to print the binding summary on failure.
        #[arg(long, value_name = "PATH")]
        bundle: Option<PathBuf>,

        /// Cosign certificate identity SAN regex required when `--bundle`
        /// is supplied. Forwarded verbatim to
        /// `chio_attest_verify::ExpectedIdentity::certificate_identity_regexp`.
        #[arg(long, value_name = "REGEX")]
        issuer_san_regex: Option<String>,

        /// OIDC issuer expected on the cosign certificate. Required with
        /// `--bundle`.
        #[arg(long, value_name = "URL")]
        issuer_oidc: Option<String>,

        /// Runtime weights binding mode. `required` and `required_with_pin`
        /// require `--bundle` so card verification cannot be silently skipped.
        #[arg(long, value_name = "MODE", default_value = "not_required")]
        weights_binding_mode: String,
    },

    /// Start the Chio sidecar with sensible zero-config defaults.
    ///
    /// Convenience alias for `chio api protect` aimed at SDK quickstart
    /// and chio-hermes integration users. It runs the same axum router
    /// (capability mint/release/validate, receipt verify, tool-call
    /// evaluate, HITL approval endpoints) but with:
    ///
    /// - no upstream proxy (the catch-all `/{*path}` 502s loud);
    /// - durable receipts by default (pass `--allow-ephemeral-receipts` for
    ///   the in-memory quickstart that leaves no on-disk artifacts);
    /// - a friendly startup banner that prints the bound address.
    ///
    /// `chio api protect` remains the canonical name for production
    /// deployments that need `--upstream`, `--spec`, and persistent
    /// stores.
    Start {
        #[command(flatten)]
        transport: ServerTransportArgs,
        /// Address to listen on. Defaults to `127.0.0.1:9090` to
        /// match `chio-sdk-python`'s `ChioClient.DEFAULT_BASE_URL`.
        /// Pass `127.0.0.1:0` to bind an ephemeral port; the bound
        /// address is then printed in the startup banner.
        #[arg(long, default_value = "127.0.0.1:9090")]
        listen: String,

        /// Optional SQLite receipt store path for a durable audit log.
        /// A durable store also owns the mediation budget; --budget-db and
        /// --control-url are rejected with it.
        #[arg(long = "receipt-store")]
        receipt_store: Option<PathBuf>,
        #[command(flatten)]
        receipt_retention: ReceiptRetentionArgs,

        /// Permit in-memory receipts, whose audit evidence is lost on every
        /// restart. Required to boot without `--receipt-store`. For local
        /// development only.
        #[arg(long, default_value_t = false)]
        allow_ephemeral_receipts: bool,

        /// Print the chio-hermes config snippet (env vars + slash
        /// commands) on startup so users can copy/paste into their
        /// shell before running their agent. Off by default to keep
        /// the banner short.
        #[arg(long, default_value_t = false)]
        print_config: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum SecurityCommands {
    /// Manage immutable pre-admitted active-response authority stores.
    AuthorityStore {
        #[command(subcommand)]
        command: AuthorityStoreCommands,
    },

    /// Validate the cryptographic binding of privileged active-defense roles.
    AuthorityDeployment {
        #[command(subcommand)]
        command: AuthorityDeploymentCommands,
    },

    /// Verify registry evidence and atomically write a deterministic migration report.
    ShadowMigrate {
        /// Closed JSON inventory containing registered keys, manifests, receipts, and observations.
        #[arg(long, value_name = "PATH")]
        input: PathBuf,

        /// Destination for the canonical JSON report.
        #[arg(long, value_name = "PATH")]
        output: PathBuf,
    },

    /// Provision signed launch material for one confined tool: a static cage
    /// helper, the target's digest, argument list and working directory, the
    /// manifest's read and write grants, and an enforced migration ledger
    /// registration.
    ProvisionReferenceRuntime(crate::mcp_cli::ProvisionReferenceRuntimeArgs),
    /// Prove the host, its bearer roles, its signed launch material and its
    /// durable stores before the confined runtime starts.
    ///
    /// The exit code follows the worst probe severity, like `chio doctor`.
    Preflight(crate::PreflightArgs),
    /// Run one service under systemd: credentials from the credentials
    /// directory, readiness on the notify socket, stop signals forwarded.
    ///
    /// With `--exec` it only delivers the credentials and replaces itself
    /// with the service, which is the form for `ExecStartPre=` checks.
    Supervise(crate::SuperviseArgs),
}

#[derive(Subcommand)]
pub(crate) enum AuthorityStoreCommands {
    /// Compute the content digest used to plan a combined deployment.
    Digest {
        /// Canonical JSON pre-admission bundle reviewed offline.
        #[arg(long, value_name = "PATH")]
        input: PathBuf,
    },

    /// Build a new immutable snapshot. Existing outputs are never overwritten.
    Build {
        /// Canonical JSON pre-admission bundle reviewed offline.
        #[arg(long, value_name = "PATH")]
        input: PathBuf,

        /// New SQLite snapshot path. Existing files are never overwritten.
        #[arg(long, value_name = "PATH")]
        output: PathBuf,

        /// New canonical JSON store-manifest path.
        #[arg(long, value_name = "PATH")]
        manifest: PathBuf,
    },
}

#[derive(Subcommand)]
pub(crate) enum AuthorityDeploymentCommands {
    /// Compute the digest of a structurally valid deployment draft.
    Digest {
        /// Canonical JSON deployment draft. Digest fields may be all zeroes.
        #[arg(long, value_name = "PATH")]
        input: PathBuf,
    },

    /// Validate one canonical combined deployment configuration.
    Validate {
        /// Canonical JSON combined deployment configuration.
        #[arg(long, value_name = "PATH")]
        input: PathBuf,
    },
}

#[derive(Subcommand)]
pub(crate) enum DidCommands {
    /// Resolve a did:chio identifier or Ed25519 public key into a DID Document.
    Resolve {
        /// Fully-qualified did:chio identifier to resolve.
        #[arg(long, conflicts_with = "public_key")]
        did: Option<String>,
        /// Hex-encoded Ed25519 public key to resolve as did:chio.
        #[arg(long, conflicts_with = "did")]
        public_key: Option<String>,
        /// Optional receipt log service endpoint to include in the resolved document.
        #[arg(long = "receipt-log-url")]
        receipt_log_urls: Vec<String>,
        /// Optional passport lifecycle endpoint to include in the resolved document.
        #[arg(long = "passport-status-url")]
        passport_status_urls: Vec<String>,
    },
}

#[derive(Subcommand)]
pub(crate) enum ReputationCommands {
    /// Compute the local reputation scorecard for one subject.
    Local {
        #[command(flatten)]
        receipt_keys: crate::runtime_cli::receipt_trust::ReportReceiptKeys,
        /// Subject Ed25519 public key in hex.
        #[arg(long)]
        subject_public_key: String,
        /// Optional lower bound for the evaluated receipt window, in Unix seconds.
        #[arg(long)]
        since: Option<u64>,
        /// Optional upper bound for the evaluated receipt window, in Unix seconds.
        #[arg(long)]
        until: Option<u64>,
        /// Optional policy file whose reputation scoring config should be applied for local evaluation.
        #[arg(long)]
        policy: Option<PathBuf>,
    },

    /// Compare the live local reputation corpus against a portable passport artifact.
    Compare {
        #[command(flatten)]
        receipt_keys: crate::runtime_cli::receipt_trust::ReportReceiptKeys,
        /// Subject Ed25519 public key in hex.
        #[arg(long)]
        subject_public_key: String,
        /// Passport JSON file to compare against live local state.
        #[arg(long)]
        passport: PathBuf,
        /// Optional lower bound for the evaluated local receipt window, in Unix seconds.
        #[arg(long)]
        since: Option<u64>,
        /// Optional upper bound for the evaluated local receipt window, in Unix seconds.
        #[arg(long)]
        until: Option<u64>,
        /// Optional HushSpec policy file whose local reputation scoring config should be applied.
        #[arg(long)]
        local_policy: Option<PathBuf>,
        /// Optional YAML or JSON verifier policy used to evaluate the passport during comparison.
        #[arg(long)]
        verifier_policy: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
pub(crate) enum CertCommands {
    /// Generate a compliance certificate for an ACP session.
    Generate {
        /// ACP session ID to certify.
        #[arg(long)]
        session_id: String,

        /// Path to the receipt database.
        #[arg(long)]
        receipt_db: PathBuf,

        /// Explicit bounded compliance profile (tool targets, guards, allowed receipt ceiling, tenant).
        #[arg(long)]
        profile: Option<PathBuf>,

        /// Allowed mediated receipt ceiling (0 = no check), not actual financial spend.
        /// A nonzero value requires a matching --profile for later full verification.
        #[arg(long, default_value_t = 0)]
        budget_limit: u64,

        /// Output file for the certificate JSON.
        #[arg(long)]
        output: Option<PathBuf>,
    },

    /// Verify a compliance certificate.
    Verify {
        /// Path to the certificate JSON file.
        #[arg(long)]
        certificate: PathBuf,

        /// File containing one independently trusted kernel public key for
        /// certificate verification. Use canonical `pk1.` text without whitespace
        /// or a trailing newline.
        #[arg(long, value_name = "PATH")]
        trusted_kernel_pubkey: PathBuf,

        /// The exact independent compliance profile used during generation.
        #[arg(long)]
        profile: Option<PathBuf>,

        /// Verify the exact authenticated retained tool snapshot and committed bundle.
        #[arg(long, default_value_t = false)]
        full: bool,

        /// Path to the receipt database (required for full-bundle mode).
        #[arg(long)]
        receipt_db: Option<PathBuf>,
    },

    /// Inspect a compliance certificate and display its contents.
    Inspect {
        /// Path to the certificate JSON file.
        #[arg(long)]
        certificate: PathBuf,
    },
}

#[derive(clap::Args)]
pub(crate) struct ServerTransportArgs {
    /// PEM certificate chain for the TLS listener.
    #[arg(long, requires = "tls_key", conflicts_with = "allow_plaintext")]
    tls_cert: Option<PathBuf>,
    /// Existing owner-only PEM private key matching the certificate.
    #[arg(long, requires = "tls_cert", conflicts_with = "allow_plaintext")]
    tls_key: Option<PathBuf>,
    /// Explicitly permit plaintext outside loopback, for a protected proxy network.
    #[arg(long)]
    allow_plaintext: bool,
    /// Who connects: other Chio processes (chio) or browsers and third parties (public).
    #[arg(long, value_enum, requires = "tls_cert")]
    tls_profile: Option<TlsProfileArg>,
}

/// The `--tls-profile` values. Each names one `chio-tls` server profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum TlsProfileArg {
    Chio,
    Public,
}

impl From<TlsProfileArg> for chio_http_serve::ListenerProfile {
    fn from(profile: TlsProfileArg) -> Self {
        match profile {
            TlsProfileArg::Chio => Self::Chio,
            TlsProfileArg::Public => Self::Public,
        }
    }
}

/// What a command does when TLS is configured and `--tls-profile` is absent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProfileWhenAbsent {
    /// Serve other Chio processes.
    Chio,
    /// Refuse to start: the operator must choose a profile.
    Refuse,
}

/// The refusal for a command that faces third parties as often as Chio peers.
pub(crate) const TLS_PROFILE_REQUIRED: &str = "--tls-profile is required when TLS is configured on this command. chio: admits only Chio processes (TLS 1.3, ML-KEM-1024 key exchange, ML-DSA-87 certificates). public: admits browsers and third-party clients (TLS 1.3, hybrid key exchange, a certificate from a public or operator CA).";

impl ServerTransportArgs {
    /// Resolve the listener posture. Fails closed when TLS is configured
    /// without a profile on a command that has no safe default.
    pub(crate) fn into_config(
        self,
        when_absent: ProfileWhenAbsent,
    ) -> Result<chio_http_serve::ServerTransportConfig, CliError> {
        let tls_profile = match (self.tls_profile, when_absent) {
            (Some(profile), _) => profile.into(),
            (None, ProfileWhenAbsent::Refuse) if self.tls_cert.is_some() => {
                return Err(CliError::Other(TLS_PROFILE_REQUIRED.to_owned()));
            }
            (None, ProfileWhenAbsent::Chio | ProfileWhenAbsent::Refuse) => {
                chio_http_serve::ListenerProfile::Chio
            }
        };
        Ok(chio_http_serve::ServerTransportConfig {
            tls_cert: self.tls_cert,
            tls_key: self.tls_key,
            allow_plaintext: self.allow_plaintext,
            tls_profile,
        })
    }
}
