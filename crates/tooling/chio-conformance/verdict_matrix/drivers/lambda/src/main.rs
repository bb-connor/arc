//! Lambda deployment-shape verdict-matrix driver entry point.
//!
//! Emits a JSON report on stdout per the verdict-matrix driver contract.
//! When neither `CHIO_VERDICT_MATRIX_SIDECAR_URL` nor `CHIO_SIDECAR_URL`
//! is set, every scenario is reported as `unsupported`.

#![forbid(clippy::unwrap_used)]
#![forbid(clippy::expect_used)]

use std::process::ExitCode;

use chio_verdict_matrix_driver_lambda::{
    resolve_scenario_root, run_driver, SIDECAR_ENV, SIDECAR_FALLBACK_ENV,
};

fn main() -> ExitCode {
    if let Err(error) = init_process_tls() {
        eprintln!("chio-verdict-matrix-driver-lambda: {error}");
        return ExitCode::from(2);
    }

    let scenario_root = match resolve_scenario_root() {
        Ok(root) => root,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(2);
        }
    };
    let sidecar_url = std::env::var(SIDECAR_ENV)
        .ok()
        .or_else(|| std::env::var(SIDECAR_FALLBACK_ENV).ok());
    let report = match run_driver(&scenario_root, sidecar_url.as_deref()) {
        Ok(report) => report,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(2);
        }
    };
    let json = match serde_json::to_string_pretty(&report) {
        Ok(json) => json,
        Err(err) => {
            eprintln!("error: failed to serialize report: {err}");
            return ExitCode::from(2);
        }
    };
    println!("{json}");
    if report.failed > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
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
        eprintln!("chio-verdict-matrix-driver-lambda: {notice}");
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
