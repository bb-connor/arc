use std::fs;
use std::path::{Path, PathBuf};

use chio_attest_loopback::{
    authority_issuance_request_for_package, authority_profile_document, authority_profile_json,
    authority_signing_keys_document, fresh_proof_package, issuance_request_json, package_json,
    peer_pins_document_for_package, peer_pins_json, proof_package_from_json, report_json,
    revocation_publication_request, revocation_publication_request_json, signing_keys_json,
    verification_context, verification_context_json, verifier_trust_bundle_document_for_package,
    verifier_trust_bundle_json, verify_package, write_signed_negative_case_inputs,
    ChioPackageError, ChioProofPackage, ChioVerificationContext, ChioVerifierTrustBundle,
    ChioVerifierTrustBundleDocument, LoopbackRoleSeeds, VerifierReport, LOOPBACK_ROLE_SEEDS_SCHEMA,
};

pub fn run_from_env() -> Result<(), ChioPackageError> {
    let args = std::env::args().collect::<Vec<_>>();
    run_with_args(&args)
}

pub fn run_with_args(args: &[String]) -> Result<(), ChioPackageError> {
    let (role_seeds, command) = parse_invocation(args)?;
    execute_command(&role_seeds, command)
}

/// Splits off the required leading `--role-seeds PATH`. There is no default.
fn parse_invocation(args: &[String]) -> Result<(PathBuf, Command), ChioPackageError> {
    match args {
        [argv0, flag, path, rest @ ..] if flag == "--role-seeds" => {
            let mode_args = std::iter::once(argv0.clone())
                .chain(rest.iter().cloned())
                .collect::<Vec<_>>();
            Ok((PathBuf::from(path), Command::parse(&mode_args)?))
        }
        _ => {
            let argv0 = args
                .first()
                .map_or("generate-chio-three-vendor-fixtures", String::as_str);
            Err(ChioPackageError::Json(usage(argv0)))
        }
    }
}

enum Command {
    PrintPackage,
    PrintReport,
    WriteOutDir { dir: PathBuf },
    WriteSignedNegativeDir { dir: PathBuf },
    WriteAuthorityInputDir { dir: PathBuf },
    WriteAuthorityInputForPackage { package: PathBuf, dir: PathBuf },
}

impl Command {
    fn parse(args: &[String]) -> Result<Self, ChioPackageError> {
        let argv0 = args
            .first()
            .cloned()
            .unwrap_or_else(|| "generate-chio-three-vendor-fixtures".to_string());
        match args {
            [_] => Ok(Self::PrintPackage),
            [_, flag] if flag == "--report" => Ok(Self::PrintReport),
            [_, flag, dir] if flag == "--out-dir" => Ok(Self::WriteOutDir {
                dir: PathBuf::from(dir),
            }),
            [_, flag, dir] if flag == "--signed-negative-dir" => Ok(Self::WriteSignedNegativeDir {
                dir: PathBuf::from(dir),
            }),
            [_, flag, dir] if flag == "--authority-input-dir" => Ok(Self::WriteAuthorityInputDir {
                dir: PathBuf::from(dir),
            }),
            [_, flag, package, dir] if flag == "--authority-input-package" => {
                Ok(Self::WriteAuthorityInputForPackage {
                    package: PathBuf::from(package),
                    dir: PathBuf::from(dir),
                })
            }
            _ => Err(ChioPackageError::Json(usage(&argv0))),
        }
    }
}

fn load_role_seeds(path: &Path) -> Result<LoopbackRoleSeeds, ChioPackageError> {
    let json = fs::read_to_string(path).map_err(|error| {
        ChioPackageError::Json(format!(
            "--role-seeds {} must name a {LOOPBACK_ROLE_SEEDS_SCHEMA} document: {error}",
            path.display()
        ))
    })?;
    LoopbackRoleSeeds::from_json(&json)
}

fn execute_command(role_seeds: &Path, command: Command) -> Result<(), ChioPackageError> {
    let seeds = load_role_seeds(role_seeds)?;
    match command {
        Command::PrintPackage => {
            let package = fresh_proof_package(&seeds)?;
            println!("{}", package_json(&package)?);
        }
        Command::PrintReport => {
            let VerifiedFixture {
                report,
                context: _,
                trust_bundle_document: _,
                package: _,
            } = verified_fixture(&seeds, fresh_proof_package(&seeds)?)?;
            println!("{}", report_json(&report)?);
        }
        Command::WriteOutDir { dir } => {
            let package = fresh_proof_package(&seeds)?;
            let VerifiedFixture {
                package,
                context,
                trust_bundle_document,
                report,
            } = verified_fixture(&seeds, package)?;
            write_out_dir(&package, &context, &trust_bundle_document, &report, dir)?;
        }
        Command::WriteSignedNegativeDir { dir } => {
            write_signed_negative_case_inputs(&seeds, &dir)?;
        }
        Command::WriteAuthorityInputDir { dir } => {
            let package = fresh_proof_package(&seeds)?;
            write_authority_input_dir(&seeds, &package, dir)?;
        }
        Command::WriteAuthorityInputForPackage { package, dir } => {
            let package_json = fs::read_to_string(package)
                .map_err(|error| ChioPackageError::Json(error.to_string()))?;
            let package = proof_package_from_json(&package_json)?;
            write_authority_input_dir(&seeds, &package, dir)?;
        }
    }
    Ok(())
}

fn usage(argv0: &str) -> String {
    format!(
        "usage: {argv0} --role-seeds PATH [--report|--out-dir DIR|--signed-negative-dir DIR|--authority-input-dir DIR|--authority-input-package PACKAGE DIR]"
    )
}

struct VerifiedFixture {
    package: ChioProofPackage,
    context: ChioVerificationContext,
    trust_bundle_document: ChioVerifierTrustBundleDocument,
    report: VerifierReport,
}

fn verified_fixture(
    seeds: &LoopbackRoleSeeds,
    package: ChioProofPackage,
) -> Result<VerifiedFixture, ChioPackageError> {
    let context = verification_context();
    let trust_bundle_document = verifier_trust_bundle_document_for_package(seeds, &package)?;
    let trust_bundle = ChioVerifierTrustBundle::from_document(trust_bundle_document.clone())?;
    let report = verify_package(&package, &trust_bundle, &context)?;
    Ok(VerifiedFixture {
        package,
        context,
        trust_bundle_document,
        report,
    })
}

fn write_out_dir(
    package: &ChioProofPackage,
    context: &ChioVerificationContext,
    trust_bundle_document: &ChioVerifierTrustBundleDocument,
    report: &VerifierReport,
    dir: PathBuf,
) -> Result<(), ChioPackageError> {
    fs::create_dir_all(&dir).map_err(|error| ChioPackageError::Json(error.to_string()))?;
    fs::write(
        dir.join("buyer-auditor-proof-package.json"),
        package_json(package)?,
    )
    .map_err(|error| ChioPackageError::Json(error.to_string()))?;
    fs::write(
        dir.join("verifier-trust-bundle.json"),
        verifier_trust_bundle_json(trust_bundle_document)?,
    )
    .map_err(|error| ChioPackageError::Json(error.to_string()))?;
    fs::write(
        dir.join("verification-context.json"),
        verification_context_json(context)?,
    )
    .map_err(|error| ChioPackageError::Json(error.to_string()))?;
    fs::write(
        dir.join("verifier-report.json"),
        format!("{}\n", report_json(report)?),
    )
    .map_err(|error| ChioPackageError::Json(error.to_string()))
}

fn write_authority_input_dir(
    seeds: &LoopbackRoleSeeds,
    package: &ChioProofPackage,
    dir: PathBuf,
) -> Result<(), ChioPackageError> {
    fs::create_dir_all(&dir).map_err(|error| ChioPackageError::Json(error.to_string()))?;
    fs::write(
        dir.join("authority-profile.json"),
        authority_profile_json(&authority_profile_document(seeds)?)?,
    )
    .map_err(|error| ChioPackageError::Json(error.to_string()))?;
    fs::write(
        dir.join("issuance-request.json"),
        issuance_request_json(&authority_issuance_request_for_package(seeds, package)?)?,
    )
    .map_err(|error| ChioPackageError::Json(error.to_string()))?;
    write_private_file(
        &dir.join("local-signing-keys.json"),
        signing_keys_json(&authority_signing_keys_document(seeds))?.as_bytes(),
    )?;
    fs::write(
        dir.join("peer-pins.json"),
        peer_pins_json(&peer_pins_document_for_package(package))?,
    )
    .map_err(|error| ChioPackageError::Json(error.to_string()))?;
    fs::write(
        dir.join("workflow-intersection.json"),
        serde_json::to_string_pretty(&package.workflow_intersection)
            .map_err(|error| ChioPackageError::Json(error.to_string()))?,
    )
    .map_err(|error| ChioPackageError::Json(error.to_string()))?;
    fs::write(
        dir.join("revocation-publication-request.json"),
        revocation_publication_request_json(&revocation_publication_request(Vec::new()))?,
    )
    .map_err(|error| ChioPackageError::Json(error.to_string()))
}

/// Writes signing-key material as a fresh, singly linked file readable only by
/// its owner, replacing any existing entry at `path` rather than writing
/// through it.
fn write_private_file(path: &std::path::Path, contents: &[u8]) -> Result<(), ChioPackageError> {
    use std::io::Write as _;

    match fs::symlink_metadata(path) {
        Ok(_) => {
            fs::remove_file(path).map_err(|error| ChioPackageError::Json(error.to_string()))?
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(ChioPackageError::Json(error.to_string())),
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options
        .open(path)
        .map_err(|error| ChioPackageError::Json(error.to_string()))?;
    file.write_all(contents)
        .and_then(|()| file.sync_all())
        .map_err(|error| ChioPackageError::Json(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::{
        fresh_proof_package, run_with_args, write_authority_input_dir, ChioPackageError, Command,
        LoopbackRoleSeeds,
    };
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    /// Deterministic role seeds for tests only, shared with the loopback
    /// crate tests and the fixture regeneration callers.
    const TEST_ROLE_SEEDS: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../crates/trust/chio-attest-loopback/fixtures/test-role-seeds.json"
    );

    fn test_seeds() -> Result<LoopbackRoleSeeds, ChioPackageError> {
        LoopbackRoleSeeds::from_json(include_str!(
            "../../../crates/trust/chio-attest-loopback/fixtures/test-role-seeds.json"
        ))
    }

    fn unique_dir(prefix: &str) -> Result<PathBuf, ChioPackageError> {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| ChioPackageError::Json(error.to_string()))?
            .as_nanos();
        Ok(std::env::temp_dir().join(format!("{prefix}-{nonce}")))
    }

    #[test]
    fn run_with_args_rejects_unknown_command_before_fixture_generation() {
        let args = vec![
            "generate-chio-three-vendor-fixtures".to_string(),
            "--role-seeds".to_string(),
            TEST_ROLE_SEEDS.to_string(),
            "--bogus".to_string(),
        ];

        let error = match run_with_args(&args) {
            Err(error) => error,
            Ok(()) => panic!("unknown command should fail"),
        };

        assert!(error
            .to_string()
            .contains("usage: generate-chio-three-vendor-fixtures --role-seeds PATH"));
    }

    #[test]
    fn missing_or_unreadable_role_seeds_fail_closed() -> Result<(), ChioPackageError> {
        let argv0 = "generate-chio-three-vendor-fixtures".to_string();
        let missing = run_with_args(&[argv0.clone(), "--report".to_string()]);
        match missing {
            Err(ChioPackageError::Json(message)) => {
                assert!(message.contains("--role-seeds PATH"));
            }
            Err(error) => panic!("expected usage error, got {error}"),
            Ok(()) => panic!("a run without --role-seeds must fail"),
        }

        let dir = unique_dir("chio-three-vendor-role-seeds")?;
        let absent = dir.join("absent.json");
        let unreadable = run_with_args(&[
            argv0.clone(),
            "--role-seeds".to_string(),
            absent.display().to_string(),
            "--report".to_string(),
        ]);
        assert!(unreadable.is_err(), "an absent seeds file must fail");

        fs::create_dir_all(&dir).map_err(|error| ChioPackageError::Json(error.to_string()))?;
        let invalid = dir.join("invalid.json");
        fs::write(&invalid, "{}\n").map_err(|error| ChioPackageError::Json(error.to_string()))?;
        let result = run_with_args(&[
            argv0,
            "--role-seeds".to_string(),
            invalid.display().to_string(),
            "--report".to_string(),
        ]);
        let _ = fs::remove_dir_all(&dir);
        assert!(result.is_err(), "an invalid seeds document must fail");
        Ok(())
    }

    #[test]
    fn retired_transit_flags_are_unknown() -> Result<(), ChioPackageError> {
        let argv0 = "generate-chio-three-vendor-fixtures".to_string();
        for args in [
            vec![
                "--sign-transit-policy",
                "transit-policy-body.json",
                "out.json",
            ],
            vec!["--pheromone-out-dir", "pheromone"],
            vec!["--pheromone-package", "package.json", "pheromone"],
            vec!["--relay-directory-out-dir", "relay"],
        ] {
            let args = std::iter::once(argv0.clone())
                .chain(args.into_iter().map(str::to_string))
                .collect::<Vec<_>>();
            match Command::parse(&args) {
                Err(ChioPackageError::Json(message)) => assert!(message.starts_with("usage: ")),
                Err(error) => panic!("expected usage error for {args:?}, got {error}"),
                Ok(_) => panic!("retired flag must be unknown: {args:?}"),
            }
        }
        let report = Command::parse(&[argv0, "--report".to_string()])?;
        assert!(matches!(report, Command::PrintReport));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn authority_input_signing_keys_are_private_and_singly_linked() -> Result<(), ChioPackageError>
    {
        use std::os::unix::fs::MetadataExt as _;

        let dir = unique_dir("chio-three-vendor-authority-input")?;
        let seeds = test_seeds()?;
        let package = fresh_proof_package(&seeds)?;
        fs::create_dir_all(&dir).map_err(|error| ChioPackageError::Json(error.to_string()))?;
        let keys = dir.join("local-signing-keys.json");
        let alias = dir.join("alias.json");
        fs::write(&keys, "{}\n").map_err(|error| ChioPackageError::Json(error.to_string()))?;
        fs::hard_link(&keys, &alias).map_err(|error| ChioPackageError::Json(error.to_string()))?;

        let result = write_authority_input_dir(&seeds, &package, dir.clone());
        let metadata = fs::symlink_metadata(&keys);
        let alias_contents = fs::read_to_string(&alias);
        let _ = fs::remove_dir_all(&dir);

        result?;
        let metadata = metadata.map_err(|error| ChioPackageError::Json(error.to_string()))?;
        assert!(metadata.file_type().is_file());
        assert_eq!(metadata.mode() & 0o777, 0o600);
        assert_eq!(metadata.nlink(), 1);
        assert_eq!(
            alias_contents.map_err(|error| ChioPackageError::Json(error.to_string()))?,
            "{}\n",
            "the previous link must not receive the key material"
        );
        Ok(())
    }
}
