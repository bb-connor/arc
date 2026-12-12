use super::*;

#[test]
fn publish_subcommand_parses() {
    let cli = parse_cli(["chio", "finding", "publish", "--file", "finding.json"]).unwrap();
    match cli.command {
        Commands::Finding {
            command: FindingCommands::Publish { file },
        } => assert_eq!(file, PathBuf::from("finding.json")),
        _ => panic!("expected finding publish command"),
    }
}

#[test]
fn search_subcommand_parses() {
    let cli = parse_cli([
        "chio",
        "finding",
        "search",
        "--topic-prefix",
        "repo:backbay/chio",
        "--context-sha256",
        &"a".repeat(64),
        "--after",
        GOLDEN_FINDING_ID,
        "--limit",
        "25",
    ])
    .unwrap();
    match cli.command {
        Commands::Finding {
            command:
                FindingCommands::Search {
                    topic_prefix,
                    context_sha256,
                    after,
                    limit,
                },
        } => {
            assert_eq!(topic_prefix, "repo:backbay/chio");
            assert_eq!(context_sha256.as_deref(), Some("a".repeat(64).as_str()));
            assert_eq!(after.as_deref(), Some(GOLDEN_FINDING_ID));
            assert_eq!(limit, Some(25));
        }
        _ => panic!("expected finding search command"),
    }
}

#[test]
fn verify_subcommand_parses() {
    let cli = parse_cli([
        "chio",
        "finding",
        "verify",
        "--file",
        "finding.json",
        "--trust-roots",
        "roots.json",
        "--evidence",
        "evidence.json",
        "--recipe",
        "recipe.bin",
        "--status-rollback-floor",
        "status-floor.json",
    ])
    .unwrap();
    match cli.command {
        Commands::Finding {
            command:
                FindingCommands::Verify {
                    file,
                    id,
                    trust_roots,
                    evidence,
                    recipe,
                    status_rollback_floor,
                    integrity_only,
                },
        } => {
            assert_eq!(file, Some(PathBuf::from("finding.json")));
            assert_eq!(id, None);
            assert_eq!(trust_roots, Some(PathBuf::from("roots.json")));
            assert_eq!(evidence, Some(PathBuf::from("evidence.json")));
            assert_eq!(recipe, Some(PathBuf::from("recipe.bin")));
            assert_eq!(
                status_rollback_floor,
                Some(PathBuf::from("status-floor.json"))
            );
            assert!(!integrity_only);
        }
        _ => panic!("expected finding verify command"),
    }
}

#[test]
fn verify_integrity_only_parses() {
    let cli = parse_cli([
        "chio",
        "finding",
        "verify",
        "--id",
        GOLDEN_FINDING_ID,
        "--integrity-only",
    ])
    .unwrap();
    match cli.command {
        Commands::Finding {
            command:
                FindingCommands::Verify {
                    file,
                    id,
                    integrity_only,
                    ..
                },
        } => {
            assert_eq!(file, None);
            assert_eq!(id.as_deref(), Some(GOLDEN_FINDING_ID));
            assert!(integrity_only);
        }
        _ => panic!("expected finding verify command"),
    }
}

#[test]
fn verify_refuses_both_artifact_sources() {
    let parsed = parse_cli([
        "chio",
        "finding",
        "verify",
        "--file",
        "finding.json",
        "--id",
        GOLDEN_FINDING_ID,
    ]);
    assert!(parsed.is_err(), "--file and --id must not combine");
}

#[test]
fn verify_refuses_evidence_inputs_with_integrity_only() {
    let parsed = parse_cli([
        "chio",
        "finding",
        "verify",
        "--file",
        "finding.json",
        "--integrity-only",
        "--trust-roots",
        "roots.json",
    ]);
    assert!(
        parsed.is_err(),
        "integrity-only must not accept evidence inputs"
    );
}

#[test]
fn buy_subcommand_parses() {
    let cli = parse_cli([
        "chio",
        "finding",
        "buy",
        "--id",
        GOLDEN_FINDING_ID,
        "--max-price",
        "4200",
        "--currency",
        "USD",
        "--payer",
        "buyer-1",
        "--deadline-secs",
        "900",
    ])
    .unwrap();
    match cli.command {
        Commands::Finding {
            command:
                FindingCommands::Buy {
                    id,
                    max_price,
                    currency,
                    payer,
                    deadline_secs,
                },
        } => {
            assert_eq!(id, GOLDEN_FINDING_ID);
            assert_eq!(max_price, 4_200);
            assert_eq!(currency, "USD");
            assert_eq!(payer.as_deref(), Some("buyer-1"));
            assert_eq!(deadline_secs, Some(900));
        }
        _ => panic!("expected finding buy command"),
    }
}

#[test]
fn status_subcommand_parses() {
    let cli = parse_cli([
        "chio",
        "finding",
        "status",
        "--id",
        GOLDEN_FINDING_ID,
        "--feed",
        "status-feed/venue-01",
        "--operator-authorization",
        "status-operator.json",
        "--service-bond",
        "status-service-bond.json",
        "--rollback-floor",
        "status-floor.json",
        "--max-epoch-age-secs",
        "300",
    ])
    .unwrap();
    match cli.command {
        Commands::Finding {
            command:
                FindingCommands::Status {
                    id,
                    feed,
                    operator_authorization,
                    service_bond,
                    rollback_floor,
                    max_epoch_age_secs,
                },
        } => {
            assert_eq!(id, GOLDEN_FINDING_ID);
            assert_eq!(feed, "status-feed/venue-01");
            assert_eq!(
                operator_authorization,
                PathBuf::from("status-operator.json")
            );
            assert_eq!(service_bond, PathBuf::from("status-service-bond.json"));
            assert_eq!(rollback_floor, PathBuf::from("status-floor.json"));
            assert_eq!(max_epoch_age_secs, 300);
        }
        _ => panic!("expected finding status command"),
    }
}
