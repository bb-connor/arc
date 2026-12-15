use std::fs;
use std::path::Path;

use crate::CliError;

/// Bound on the loopback role-seeds document.
const ROLE_SEEDS_MAX_BYTES: usize = 64 * 1024;

pub(crate) fn cmd_chio_runtime_run_loopback(
    scenario: &Path,
    role_seeds_file: &Path,
    static_package: Option<&Path>,
    static_report: Option<&Path>,
    store_dir: &Path,
    now_unix_ms: u64,
    out_dir: &Path,
) -> Result<(), CliError> {
    // The seeds file is private custody: owner-only, never created here.
    let bytes =
        chio_control_plane::read_private_signing_custody(role_seeds_file, ROLE_SEEDS_MAX_BYTES)?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| CliError::cli_other_error("Chio loopback role seeds file is not UTF-8"))?;
    let seeds = chio_attest_loopback::LoopbackRoleSeeds::from_json(text)
        .map_err(|error| CliError::cli_other_error(format!("Chio loopback role seeds: {error}")))?;
    match (static_package, static_report) {
        (Some(static_package), Some(static_report)) => {
            let static_package_json =
                read_runtime_loopback_baseline(static_package, "static proof package")?;
            let static_report_json =
                read_runtime_loopback_baseline(static_report, "static verifier report")?;
            chio_runtime_harness::run_runtime_loopback_scenario_with_static_artifacts(
                &seeds,
                scenario,
                store_dir,
                now_unix_ms,
                out_dir,
                &static_package_json,
                &static_report_json,
            )
        }
        (None, None) => chio_runtime_harness::run_runtime_loopback_scenario(
            &seeds,
            scenario,
            store_dir,
            now_unix_ms,
            out_dir,
        ),
        _ => {
            return Err(CliError::cli_other_error(
                "Chio runtime loopback requires --static-package and --static-report together",
            ))
        }
    }
    .map_err(|error| CliError::cli_other_error(format!("Chio runtime loopback: {error}")))
}

fn read_runtime_loopback_baseline(path: &Path, label: &str) -> Result<String, CliError> {
    fs::read_to_string(path).map_err(|error| {
        CliError::cli_io_error(format!(
            "failed to read Chio runtime loopback {label} {}: {error}",
            path.display()
        ))
    })
}
