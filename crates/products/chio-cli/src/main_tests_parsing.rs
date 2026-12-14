use super::cli_entrypoint_support::parse_cli;
use super::*;

#[test]
fn format_json_flag_enables_json_output() {
    let cli = parse_cli(["chio", "--format", "json", "init", "demo"]).unwrap();
    assert!(cli.json_output());
}

#[test]
fn json_shorthand_flag_enables_json_output() {
    let cli = parse_cli(["chio", "--json", "init", "demo"]).unwrap();
    assert!(cli.json_output());
}

#[test]
fn public_chio_command_type_boundaries_are_native() {
    let cli_types = include_str!("cli/types.rs");
    assert!(cli_types.contains("command: ChioRuntimeCommands"));
    assert!(cli_types.contains("command: ChioPheromoneCommands"));
    assert!(cli_types.contains("command: ChioFederationCommands"));
    assert!(cli_types.contains("command: ChioAttestCommands"));
    assert!(
        include_str!("cli/chio/types/runtime.rs").contains("command: ChioRuntimePolicyCommands")
    );
    assert!(include_str!("cli/chio/types/runtime.rs")
        .contains("command: ChioRuntimePeerWeightsCommands"));
    assert!(
        include_str!("cli/chio/types/runtime.rs").contains("command: ChioRuntimePheromoneCommands")
    );
    assert!(include_str!("cli/chio/types/runtime.rs")
        .contains("command: ChioRuntimeOrchestrateCommands"));
    assert!(include_str!("cli/chio/types/runtime.rs").contains("command: ChioRuntimeOpsCommands"));
    assert!(include_str!("cli/chio/types/pheromone/root.rs")
        .contains("command: ChioPheromoneRelayCommands"));
    assert!(include_str!("cli/chio/types/pheromone/relay.rs")
        .contains("command: ChioPheromoneRelayAlertCommands"));
    assert!(
        include_str!("cli/chio/types/authority.rs").contains("command: ChioTrustBundleCommands")
    );
}

#[test]
fn api_protect_subcommand_parses() {
    let cli = parse_cli([
        "chio",
        "api",
        "protect",
        "--upstream",
        "http://127.0.0.1:8080",
    ])
    .unwrap();

    match cli.command {
        Commands::Api {
            command:
                ApiCommands::Protect {
                    upstream,
                    spec,
                    listen,
                    receipt_store,
                    allow_ephemeral_receipts,
                    upstream_timeout_secs,
                    spec_sha256,
                    allow_anonymous_reads,
                    transport,
                    receipt_retention: _,
                },
        } => {
            let transport = transport.into_config(ProfileWhenAbsent::Refuse).unwrap();
            assert_eq!(
                transport.tls_profile,
                chio_http_serve::ListenerProfile::Chio
            );
            assert!(transport.tls_cert.is_none() && transport.tls_key.is_none());
            assert!(!transport.allow_plaintext);
            assert_eq!(upstream, "http://127.0.0.1:8080");
            assert!(spec.is_none());
            assert!(spec_sha256.is_none());
            assert!(!allow_anonymous_reads);
            assert_eq!(listen, "127.0.0.1:9090");
            assert!(receipt_store.is_none());
            assert!(!allow_ephemeral_receipts);
            assert!(upstream_timeout_secs.is_none());
        }
        _ => panic!("expected api protect subcommand"),
    }
}

#[test]
fn api_protect_budget_db_and_control_url_parse() {
    // Verify that global --budget-db, --control-url, and --control-token
    // options are accepted alongside `api protect` and land in the Cli struct
    // so they can be threaded into ProtectConfig.
    let cli = parse_cli([
        "chio",
        "--budget-db",
        "budget.sqlite3",
        "--control-url",
        "http://control.example:8080",
        "--control-token",
        "tok-abc",
        "api",
        "protect",
        "--upstream",
        "http://127.0.0.1:8080",
    ])
    .unwrap();

    assert_eq!(
        cli.budget_db.as_deref(),
        Some(std::path::Path::new("budget.sqlite3"))
    );
    assert_eq!(
        cli.control_url.as_deref(),
        Some("http://control.example:8080")
    );
    assert_eq!(cli.control_token.as_deref(), Some("tok-abc"));
    assert!(matches!(
        cli.command,
        Commands::Api {
            command: ApiCommands::Protect { .. }
        }
    ));
}

#[test]
fn start_budget_db_and_control_url_parse() {
    // Verify that global --budget-db, --control-url, and --control-token
    // options are accepted alongside `start` and land in the Cli struct so
    // cmd_start can thread them into the sidecar ProtectConfig and advertise
    // the mediated /v1/evaluate route only when a budget backend is present.
    let cli = parse_cli([
        "chio",
        "--budget-db",
        "budget.sqlite3",
        "--control-url",
        "http://control.example:8080",
        "--control-token",
        "tok-abc",
        "start",
    ])
    .unwrap();

    assert_eq!(
        cli.budget_db.as_deref(),
        Some(std::path::Path::new("budget.sqlite3"))
    );
    assert_eq!(
        cli.control_url.as_deref(),
        Some("http://control.example:8080")
    );
    assert_eq!(cli.control_token.as_deref(), Some("tok-abc"));
    assert!(matches!(cli.command, Commands::Start { .. }));
}

#[test]
fn receipt_flush_subcommand_parses() {
    let cli = parse_cli([
        "chio",
        "--receipt-db",
        "receipts.sqlite3",
        "receipt",
        "flush",
        "--timeout-ms",
        "2500",
    ])
    .unwrap();

    match cli.command {
        Commands::Receipt {
            command: ReceiptCommands::Flush { timeout_ms },
        } => assert_eq!(timeout_ms, 2500),
        _ => panic!("expected receipt flush subcommand"),
    }
}

#[test]
fn receipt_flush_rejects_zero_timeout() {
    let result = parse_cli([
        "chio",
        "--receipt-db",
        "receipts.sqlite3",
        "receipt",
        "flush",
        "--timeout-ms",
        "0",
    ]);

    assert!(result.is_err());
}

#[test]
fn receipt_list_cost_bounds_require_currency() {
    assert!(parse_cli([
        "chio",
        "receipt",
        "list",
        "--min-cost",
        "18446744073709551615",
        "--admin-all",
    ])
    .is_err());
    assert!(parse_cli([
        "chio",
        "receipt",
        "list",
        "--min-cost",
        "18446744073709551615",
        "--max-cost",
        "18446744073709551615",
        "--cost-currency",
        "USD",
        "--admin-all",
    ])
    .is_ok());
}

#[test]
fn receipt_checkpoint_create_subcommand_parses() {
    let cli = parse_cli([
        "chio",
        "--receipt-db",
        "receipts.sqlite3",
        "receipt",
        "checkpoint",
        "create",
        "--kernel-seed-file",
        "kernel.seed",
        "--max-batch",
        "250",
    ])
    .unwrap();

    match cli.command {
        Commands::Receipt {
            command:
                ReceiptCommands::Checkpoint {
                    command:
                        ReceiptCheckpointCommands::Create {
                            kernel_seed_file,
                            max_batch,
                        },
                },
        } => {
            assert_eq!(kernel_seed_file, PathBuf::from("kernel.seed"));
            assert_eq!(max_batch, 250);
        }
        _ => panic!("expected receipt checkpoint create subcommand"),
    }
}

#[test]
fn receipt_checkpoint_rejects_zero_max_batch() {
    let create = parse_cli([
        "chio",
        "--receipt-db",
        "receipts.sqlite3",
        "receipt",
        "checkpoint",
        "create",
        "--kernel-seed-file",
        "kernel.seed",
        "--max-batch",
        "0",
    ]);
    let status = parse_cli([
        "chio",
        "--receipt-db",
        "receipts.sqlite3",
        "receipt",
        "checkpoint",
        "status",
        "--max-batch",
        "0",
    ]);

    assert!(create.is_err());
    assert!(status.is_err());
}

#[test]
fn receipt_checkpoint_verify_subcommand_is_rejected() {
    let error = match parse_cli([
        "chio",
        "--receipt-db",
        "receipts.sqlite3",
        "receipt",
        "checkpoint",
        "verify",
    ]) {
        Ok(_) => panic!("chio receipt checkpoint verify must be rejected"),
        Err(error) => error,
    };

    assert_eq!(error.kind(), clap::error::ErrorKind::InvalidSubcommand);
}

#[test]
fn write_cli_error_emits_structured_json() {
    let error = CliError::Kernel(chio_kernel::KernelError::OutOfScope {
        tool: "read_file".to_string(),
        server: "fs".to_string(),
    });
    let mut output = Vec::new();

    write_cli_error(&mut output, &error, true).unwrap();

    let rendered: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(rendered["code"], "CHIO-KERNEL-OUT-OF-SCOPE-TOOL");
    assert_eq!(rendered["context"]["tool"], "read_file");
    assert!(rendered["suggested_fix"]
        .as_str()
        .expect("suggested_fix string")
        .contains("Issue a capability"));
}

#[test]
fn write_cli_error_emits_human_report() {
    let error = CliError::cli_other_error("bad inputs".to_string());
    let mut output = Vec::new();

    write_cli_error(&mut output, &error, false).unwrap();

    let rendered = String::from_utf8(output).unwrap();
    assert!(rendered.contains("error [urn:chio:error:cli:other]: bad inputs"));
    assert!(rendered.contains(r#"context: {"domain":"cli""#));
    assert!(rendered.contains("suggested fix: Preserve the original message"));
}

#[test]
fn mcp_wrap_subcommand_parses() {
    let cli = parse_cli([
        "chio",
        "mcp",
        "wrap",
        "--server-id",
        "fs",
        "--",
        "echo",
        "hello",
    ])
    .expect("mcp wrap parses");

    match cli.command {
        Commands::Mcp {
            command: McpCommands::Wrap(args),
        } => {
            assert_eq!(args.server_id, "fs");
            assert_eq!(args.command, vec!["echo".to_string(), "hello".to_string()]);
            assert!(args.emit_config.is_none());
            assert!(!args.print_scopes);
        }
        _ => panic!("expected mcp wrap subcommand"),
    }
}

#[test]
fn chio_native_command_surfaces_parse_representative_operations() {
    let commands: Vec<Vec<&str>> = vec![
        vec![
            "chio",
            "attest",
            "buyer",
            "verify",
            "--package",
            "package.json",
            "--trust-bundle",
            "verifier-trust-bundle.json",
            "--context",
            "verification-context.json",
            "--report",
            "report.json",
        ],
        vec![
            "chio",
            "pheromone",
            "receive",
            "--batch",
            "gossip-batch.json",
            "--transit-policy",
            "transit-policy.json",
            "--proof-package",
            "buyer-auditor-proof-package.json",
            "--trust-bundle",
            "verifier-trust-bundle.json",
            "--context",
            "verification-context.json",
            "--store",
            "pheromone.sqlite3",
            "--now-unix-ms",
            "1766000000500",
            "--report",
            "receive-report.json",
        ],
        vec![
            "chio",
            "pheromone",
            "query",
            "--store",
            "pheromone.sqlite3",
            "--subject-class",
            "support.prompt_injection",
            "--namespace",
            "dev.chio.support",
            "--reputation-epoch",
            "42",
            "--peer-weights",
            "peer-weights.json",
            "--now-unix-ms",
            "1766000000500",
            "--report",
            "query-report.json",
        ],
        vec![
            "chio",
            "pheromone",
            "relay",
            "enqueue",
            "--store",
            "relay.sqlite3",
            "--batch",
            "gossip-batch.json",
            "--transit-policy",
            "transit-policy.json",
            "--trust-bundle",
            "verifier-trust-bundle.json",
            "--peer-directory",
            "peer-directory.json",
            "--now-unix-ms",
            "1766000000500",
            "--report",
            "enqueue-report.json",
        ],
        vec![
            "chio",
            "pheromone",
            "relay",
            "observe",
            "--store",
            "relay.sqlite3",
            "--peer-directory-state",
            "peer-directory-state.json",
            "--profile",
            "production",
            "--trusted-issuers",
            "trusted-issuers.json",
            "--report-dir",
            "relay-reports",
            "--limit",
            "25",
            "--report",
            "relay-observability.json",
        ],
        vec![
            "chio",
            "pheromone",
            "relay",
            "metrics",
            "--store",
            "relay.sqlite3",
            "--format",
            "prometheus",
            "--output",
            "relay-metrics.prom",
        ],
        vec![
            "chio",
            "runtime",
            "policy",
            "sign",
            "--body",
            "runtime-policy-body.json",
            "--signing-seed-file",
            "verifier.seed",
            "--out",
            "runtime-policy.json",
        ],
        vec![
            "chio",
            "runtime",
            "run-loopback",
            "--scenario",
            "scenario.json",
            "--store-dir",
            "stores",
            "--now-unix-ms",
            "1800000001000",
            "--out-dir",
            "out",
        ],
        vec![
            "chio",
            "runtime",
            "orchestrate",
            "run",
            "--profile",
            "profile.json",
            "--run-contract",
            "run-contract.json",
            "--store",
            "runtime.sqlite3",
            "--evidence-dir",
            "evidence",
            "--now-unix-ms",
            "1800000001000",
            "--report",
            "run-report.json",
        ],
        vec![
            "chio",
            "federation",
            "authority",
            "issue",
            "--profile",
            "authority-profile.json",
            "--request",
            "issuance-request.json",
            "--signing-keys",
            "local-signing-keys.json",
            "--out-dir",
            "issued",
        ],
        vec![
            "chio",
            "federation",
            "treaty",
            "verify-packet",
            "--packet",
            "packet.json",
            "--lineage-statement",
            "lineage.json",
            "--continuation",
            "continuation.json",
            "--admission-report",
            "admission.json",
            "--bilateral-invocation",
            "bilateral.json",
            "--report",
            "report.json",
        ],
        vec![
            "chio",
            "attest",
            "buyer",
            "explain",
            "--report",
            "buyer-review-report.json",
            "--format",
            "text",
            "--out",
            "buyer-review.txt",
        ],
    ];

    for args in commands {
        parse_cli(args.clone()).unwrap_or_else(|error| {
            panic!("expected native Chio command to parse: {args:?}: {error}")
        });
    }
}

#[test]
fn chio_native_command_surfaces_preserve_required_arguments() {
    let relay_enqueue = parse_cli([
        "chio",
        "pheromone",
        "relay",
        "enqueue",
        "--store",
        "relay.sqlite3",
        "--peer-directory",
        "peer-directory.json",
        "--report",
        "enqueue-report.json",
    ]);
    let relay_enqueue_error = match relay_enqueue {
        Ok(_) => panic!("relay enqueue must require --batch"),
        Err(error) => error,
    };
    assert_eq!(
        relay_enqueue_error.kind(),
        clap::error::ErrorKind::MissingRequiredArgument
    );

    let buyer_verify = parse_cli([
        "chio",
        "attest",
        "buyer",
        "verify",
        "--package",
        "package.json",
        "--report",
        "report.json",
    ]);
    let buyer_verify_error = match buyer_verify {
        Ok(_) => panic!("buyer verify must require trust inputs"),
        Err(error) => error,
    };
    assert_eq!(
        buyer_verify_error.kind(),
        clap::error::ErrorKind::MissingRequiredArgument
    );
}

#[test]
fn chio_runtime_loopback_capability_window_is_scenario_relative() {
    let replay_now_unix_ms = 4_102_444_800_000;
    let replay_now_secs = replay_now_unix_ms / 1000;

    let (issued_at, expires_at) =
        chio_runtime_harness::runtime_loopback_capability_window(replay_now_unix_ms);

    assert_eq!(issued_at, replay_now_secs - 60);
    assert_eq!(expires_at, replay_now_secs + 157_680_000);
}

#[test]
fn hidden_chio_attest_verify_shortcut_is_rejected() {
    let error = match parse_cli([
        "chio",
        "attest",
        "verify",
        "--package",
        "proof-package.json",
        "--trust-bundle",
        "trust-bundle.json",
        "--context",
        "context.json",
        "--report",
        "report.json",
    ]) {
        Ok(_) => panic!("hidden chio attest verify shortcut must be rejected"),
        Err(error) => error,
    };

    assert_eq!(error.kind(), clap::error::ErrorKind::InvalidSubcommand);
}

#[test]
fn inbound_authority_native_cli_accepts_operator_bound_agent_key() {
    let key = chio_core::crypto::Keypair::generate().public_key().to_hex();
    let result = parse_cli([
        "chio",
        "run",
        "--policy",
        "policy.yaml",
        "--agent-public-key",
        &key,
        "--",
        "agent",
    ]);
    if let Err(error) = result {
        panic!("{error}");
    }
}

#[test]
fn server_transport_cli_flags_are_paired_and_explicit() {
    for base in [
        vec!["chio", "api", "protect", "--upstream", "http://127.0.0.1:1"],
        vec!["chio", "trust", "serve", "--access-config", "access.toml"],
    ] {
        let mut args = base.clone();
        args.extend(["--tls-cert", "cert.pem"]);
        assert!(parse_cli(args.clone()).is_err());
        args.extend(["--tls-key", "key.pem"]);
        assert!(parse_cli(args.clone()).is_ok());
        args.push("--allow-plaintext");
        assert!(parse_cli(args).is_err());
        let mut args = base;
        args.push("--allow-plaintext");
        assert!(parse_cli(args).is_ok());
    }
    let base = [
        "chio",
        "mcp",
        "serve-http",
        "--policy",
        "policy.yaml",
        "--server-id",
        "test",
        "--cage-policy",
        "cage.json",
        "--cage-policy-signer",
        "signer",
    ];
    let mut args = base.to_vec();
    args.extend([
        "--tls-cert",
        "cert.pem",
        "--tls-key",
        "key.pem",
        "--",
        "/bin/true",
    ]);
    assert!(parse_cli(args).is_ok());
}

#[test]
fn pki_issue_leaf_parses_names_usage_and_default_validity() {
    let cli = parse_cli([
        "chio",
        "pki",
        "issue-leaf",
        "--root-cert",
        "r.pem",
        "--root-key",
        "r.key",
        "--dns",
        "a.example",
        "--ip",
        "127.0.0.1",
        "--usage",
        "both",
        "--out-cert",
        "c.pem",
        "--out-key",
        "k.pem",
    ])
    .unwrap();
    match cli.command {
        Commands::Pki {
            command:
                PkiCommands::IssueLeaf {
                    dns_names,
                    ip_addresses,
                    usage,
                    validity_days,
                    ..
                },
        } => {
            assert_eq!(dns_names, ["a.example"]);
            assert_eq!(ip_addresses, [std::net::IpAddr::from([127, 0, 0, 1])]);
            assert_eq!(usage, PkiLeafUsage::Both);
            assert_eq!(validity_days, 7);
        }
        _ => panic!("expected chio pki issue-leaf"),
    }
}

const API_PROTECT: &[&str] = &["chio", "api", "protect", "--upstream", "http://127.0.0.1:1"];
const MCP_SERVE_HTTP: &[&str] = &[
    "chio",
    "mcp",
    "serve-http",
    "--policy",
    "policy.yaml",
    "--server-id",
    "test",
    "--cage-policy",
    "cage.json",
    "--cage-policy-signer",
    "signer",
];
const MCP_SERVE_HTTP_TAIL: &[&str] = &["--", "/bin/true"];
const START: &[&str] = &["chio", "start"];
const TRUST_SERVE: &[&str] = &["chio", "trust", "serve", "--access-config", "access.toml"];
const TLS_PAIR: &[&str] = &["--tls-cert", "cert.pem", "--tls-key", "key.pem"];

fn argv(base: &[&str], flags: &[&[&str]], tail: &[&str]) -> Vec<String> {
    base.iter()
        .chain(flags.iter().flat_map(|flag| flag.iter()))
        .chain(tail.iter())
        .map(|arg| (*arg).to_owned())
        .collect()
}

/// Parse `argv` and convert the transport flags of whichever listener
/// command it names, with the profile rule that command's dispatch uses.
fn listener_config(
    argv: Vec<String>,
) -> Result<chio_http_serve::ServerTransportConfig, Box<dyn std::error::Error>> {
    let config = match parse_cli(argv)?.command {
        Commands::Api {
            command: ApiCommands::Protect { transport, .. },
        }
        | Commands::Mcp {
            command: McpCommands::ServeHttp { transport, .. },
        }
        | Commands::Start { transport, .. } => transport.into_config(ProfileWhenAbsent::Refuse)?,
        Commands::Trust {
            command: TrustCommands::Serve { transport, .. },
        } => transport.into_config(ProfileWhenAbsent::Chio)?,
        _ => return Err("not a listener command".into()),
    };
    Ok(config)
}

fn assert_profile_required(argv: Vec<String>) {
    let error = listener_config(argv)
        .err()
        .expect("TLS without --tls-profile must be refused");
    let text = error.to_string();
    assert!(
        text.contains("--tls-profile is required")
            && text.contains("chio:")
            && text.contains("public:"),
        "wrong refusal: {text}"
    );
}

/// The four conversions every command that refuses a silent profile must pass.
fn assert_refuses_tls_without_a_profile(base: &[&str], tail: &[&str]) {
    use chio_http_serve::ListenerProfile;
    assert_profile_required(argv(base, &[TLS_PAIR], tail));
    for (value, expected) in [
        ("public", ListenerProfile::Public),
        ("chio", ListenerProfile::Chio),
    ] {
        let config = listener_config(argv(base, &[TLS_PAIR, &["--tls-profile", value]], tail))
            .expect("an explicit profile converts");
        assert_eq!(config.tls_profile, expected);
        assert!(config.tls_cert.is_some() && config.tls_key.is_some());
    }
    let config = listener_config(argv(base, &[], tail)).expect("no TLS converts");
    assert!(config.tls_cert.is_none() && config.tls_key.is_none());
}

#[test]
fn server_transport_profile_defaults_to_chio_and_parses_public() {
    use chio_http_serve::ListenerProfile;
    let config = listener_config(argv(TRUST_SERVE, &[TLS_PAIR], &[])).unwrap();
    assert_eq!(config.tls_profile, ListenerProfile::Chio);
    let config = listener_config(argv(
        TRUST_SERVE,
        &[TLS_PAIR, &["--tls-profile", "public"]],
        &[],
    ))
    .unwrap();
    assert_eq!(config.tls_profile, ListenerProfile::Public);
    for (base, tail) in [
        (API_PROTECT, &[][..]),
        (MCP_SERVE_HTTP, MCP_SERVE_HTTP_TAIL),
        (START, &[][..]),
        (TRUST_SERVE, &[][..]),
    ] {
        // A profile has no meaning without a certificate.
        assert!(parse_cli(argv(base, &[&["--tls-profile", "public"]], tail)).is_err());
        // No value widens a profile or names a third one.
        assert!(parse_cli(argv(
            base,
            &[TLS_PAIR, &["--tls-profile", "classical"]],
            tail
        ))
        .is_err());
    }
}

#[test]
fn api_protect_with_tls_and_no_profile_is_refused() {
    assert_refuses_tls_without_a_profile(API_PROTECT, &[]);
}

#[test]
fn mcp_serve_http_with_tls_and_no_profile_is_refused() {
    assert_refuses_tls_without_a_profile(MCP_SERVE_HTTP, MCP_SERVE_HTTP_TAIL);
}

#[test]
fn start_with_tls_and_no_profile_is_refused() {
    assert_refuses_tls_without_a_profile(START, &[]);
}

#[test]
fn start_without_tls_flags_is_unaffected() {
    let config = listener_config(argv(START, &[], &[])).unwrap();
    assert!(config.tls_cert.is_none() && config.tls_key.is_none());
    assert!(!config.allow_plaintext);
}

#[test]
fn other_commands_keep_the_chio_default() {
    let config = listener_config(argv(TRUST_SERVE, &[TLS_PAIR], &[])).unwrap();
    assert_eq!(config.tls_profile, chio_http_serve::ListenerProfile::Chio);
}

#[test]
fn key_generate_takes_only_the_closed_role_set() {
    let cli = parse_cli([
        "chio",
        "key",
        "generate",
        "--role",
        "receipt",
        "--out",
        "receipt.seed",
    ])
    .unwrap();
    match cli.command {
        Commands::Key {
            command: KeyCommands::Generate { role, out },
        } => {
            assert_eq!(
                role,
                chio_keyring::seed_file::SeedBinding::Role(
                    chio_core::crypto::AuthorityRole::Receipt
                )
            );
            assert_eq!(out, std::path::PathBuf::from("receipt.seed"));
        }
        _ => panic!("expected chio key generate"),
    }
    let bootstrap = parse_cli([
        "chio",
        "key",
        "generate",
        "--role",
        "key_log_bootstrap",
        "--out",
        "b.seed",
    ])
    .unwrap();
    assert!(matches!(
        bootstrap.command,
        Commands::Key {
            command: KeyCommands::Generate {
                role: chio_keyring::seed_file::SeedBinding::KeyLogBootstrap,
                ..
            }
        }
    ));
    for role in ["root_seal", "operator", "Receipt"] {
        assert!(
            parse_cli(["chio", "key", "generate", "--role", role, "--out", "x.seed"]).is_err(),
            "{role} must be refused"
        );
    }
}

#[test]
fn key_show_takes_exactly_one_source() {
    assert!(parse_cli(["chio", "key", "show"]).is_err());
    assert!(parse_cli([
        "chio",
        "key",
        "show",
        "--seed-file",
        "a.seed",
        "--public-key",
        "pk1.x"
    ])
    .is_err());
    assert!(parse_cli(["chio", "key", "show", "--seed-file", "a.seed"]).is_ok());
}
