use std::fs;
use std::path::PathBuf;

use chio_conformance::{
    generate_markdown_report, load_results_from_dir, load_scenarios_from_dir, CompatibilityReport,
};

fn main() {
    if let Err(error) = init_process_tls() {
        eprintln!("chio-conformance-report: {error}");
        std::process::exit(2);
    }

    if let Err(error) = run() {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let scenarios_dir = next_path(&mut args, "--scenarios-dir")?;
    let results_dir = next_path(&mut args, "--results-dir")?;
    let output_path = next_path(&mut args, "--output")?;

    if args.next().is_some() {
        return Err("unexpected trailing arguments".into());
    }

    let report = CompatibilityReport {
        scenarios: load_scenarios_from_dir(&scenarios_dir)?,
        results: load_results_from_dir(&results_dir)?,
    };
    let markdown = generate_markdown_report(&report);
    if let Some(parent) = output_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(output_path, markdown)?;
    Ok(())
}

fn next_path(
    args: &mut impl Iterator<Item = String>,
    expected_flag: &str,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    match args.next() {
        Some(flag) if flag == expected_flag => match args.next() {
            Some(value) => Ok(PathBuf::from(value)),
            None => Err(format!("missing value for {expected_flag}").into()),
        },
        Some(flag) => Err(format!("expected {expected_flag}, got {flag}").into()),
        None => Err(format!("expected {expected_flag}").into()),
    }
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
        eprintln!("chio-conformance-report: {notice}");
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
