use std::path::PathBuf;

use chio_conformance::{
    default_native_run_options, run_native_conformance_suite, NativeConformanceRunSummary,
};

fn main() {
    if let Err(error) = init_process_tls() {
        eprintln!("chio-native-conformance-runner: {error}");
        std::process::exit(2);
    }

    if let Err(error) = run() {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut options = default_native_run_options();
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--scenarios-dir" => options.scenarios_dir = next_path(&mut args, &flag)?,
            "--results-output" => options.results_output = next_path(&mut args, &flag)?,
            "--report-output" => options.report_output = next_path(&mut args, &flag)?,
            "--peer-label" => options.peer_label = next_string(&mut args, &flag)?,
            "--stdio-command" => options.stdio_command = Some(next_path(&mut args, &flag)?),
            "--http-base-url" => options.http_base_url = Some(next_string(&mut args, &flag)?),
            "--trace-output" => options.trace_output = Some(next_path(&mut args, &flag)?),
            "--trace-negative-output" => {
                options.trace_negative_output = Some(next_path(&mut args, &flag)?);
            }
            "--trace-monotone-negative-output" => {
                options.trace_monotone_negative_output = Some(next_path(&mut args, &flag)?);
            }
            "--trace-attenuation-negative-output" => {
                options.trace_attenuation_negative_output = Some(next_path(&mut args, &flag)?);
            }
            "--trace-freshness-negative-output" => {
                options.trace_freshness_negative_output = Some(next_path(&mut args, &flag)?);
            }
            "--trace-observer-key-output" => {
                options.trace_observer_key_output = Some(next_path(&mut args, &flag)?);
            }
            other => return Err(format!("unexpected flag: {other}").into()),
        }
    }

    let summary = run_native_conformance_suite(&options)?;
    print_summary(&summary);
    Ok(())
}

fn print_summary(summary: &NativeConformanceRunSummary) {
    println!("scenarios: {}", summary.scenario_count);
    println!("results:   {}", summary.results_output.display());
    println!("report:    {}", summary.report_output.display());
    if let Some(path) = &summary.trace_output {
        println!("trace:     {}", path.display());
    }
    if let Some(path) = &summary.trace_negative_output {
        println!("negative trace: {}", path.display());
    }
    if let Some(path) = &summary.trace_monotone_negative_output {
        println!("monotone negative trace: {}", path.display());
    }
    if let Some(path) = &summary.trace_attenuation_negative_output {
        println!("attenuation negative trace: {}", path.display());
    }
    if let Some(path) = &summary.trace_freshness_negative_output {
        println!("freshness negative trace: {}", path.display());
    }
    if let Some(path) = &summary.trace_observer_key_output {
        println!("trace observer key: {}", path.display());
    }
}

fn next_path(
    args: &mut impl Iterator<Item = String>,
    flag: &str,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    Ok(PathBuf::from(next_string(args, flag)?))
}

fn next_string(
    args: &mut impl Iterator<Item = String>,
    flag: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    args.next()
        .ok_or_else(|| format!("missing value for {flag}").into())
}

/// Install the `External` TLS provider as the process default before any
/// client is built, so a library that builds its own rustls config from the
/// default cannot offer a classical-only group, and announce every operator
/// extra trust anchor on standard error. A failure in either step stops the
/// process.
fn init_process_tls() -> Result<(), chio_tls::TlsError> {
    chio_tls::install_process_default()?;
    let fingerprints = chio_tls::operator_extra_root_fingerprints()?;
    if let Some(notice) = chio_tls::extra_roots_notice(&fingerprints) {
        eprintln!("chio-native-conformance-runner: {notice}");
    }
    Ok(())
}

#[cfg(test)]
mod process_tls_tests {
    use chio_tls::rustls::crypto::CryptoProvider;
    use chio_tls::rustls::NamedGroup;

    #[test]
    fn main_installs_the_external_tls_default() -> Result<(), Box<dyn std::error::Error>> {
        super::init_process_tls()?;
        let installed = CryptoProvider::get_default().ok_or("no process default provider")?;
        let groups: Vec<NamedGroup> = installed
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect();
        assert_eq!(groups, chio_tls::Profile::External.key_exchange_groups());
        Ok(())
    }
}
