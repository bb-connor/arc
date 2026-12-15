use crate::CliError;
use chio_egress_contract::{ureq_tls_config, BlockingContractTls};
use std::sync::OnceLock;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

static CONTROL_TLS: OnceLock<BlockingContractTls> = OnceLock::new();

/// Set this deployment's control roots once at startup. Existing clients
/// retain their original trust store, even if it was empty.
pub fn configure_control_tls(root_ca_pems: Vec<String>) -> Result<(), CliError> {
    let tls = BlockingContractTls::chio(&root_ca_pems, None)
        .map_err(|error| CliError::Other(error.to_string()))?;
    CONTROL_TLS
        .set(tls)
        .map_err(|_| CliError::Other("control TLS roots are already configured".to_owned()))
}

/// Build a control or finding agent. Before configure_control_tls it trusts
/// no HTTPS peer for its entire lifetime. Plain HTTP is loopback only.
pub fn control_agent(timeout: std::time::Duration) -> Result<ureq::Agent, CliError> {
    let tls = match CONTROL_TLS.get() {
        Some(tls) => ureq_tls_config(tls),
        None => TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .root_certs(RootCerts::new_with_certs(&[]))
            .unversioned_rustls_crypto_provider(
                chio_tls::Profile::Chio
                    .provider()
                    .map_err(|error| CliError::Other(error.to_string()))?,
            )
            .build(),
    };
    // CHIO_EGRESS_LINT_ALLOW_DIRECT_UREQ: trust-control client for the operator-configured control
    // endpoints, redirects off
    Ok(ureq::Agent::new_with_config(
        ureq::Agent::config_builder()
            .timeout_global(Some(timeout))
            .max_redirects(0)
            .max_redirects_will_error(false)
            .proxy(None)
            .http_status_as_error(false)
            .middleware(check_transport)
            .tls_config(tls)
            .build(),
    ))
}

pub(super) const TRANSPORT_ERROR: &str = "control URL must use https unless the host is loopback";

pub(super) fn allowed(scheme: &str, host: &str) -> bool {
    scheme == "https"
        || (scheme == "http"
            && (host.eq_ignore_ascii_case("localhost")
                || host == "[::1]"
                || host
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())))
}

// Check the exact authority ureq will use, including direct finding requests,
// before DNS or connection setup. Never include the URL in an error.
fn check_transport(
    request: ureq::http::Request<ureq::SendBody<'_>>,
    next: ureq::middleware::MiddlewareNext<'_>,
) -> Result<ureq::http::Response<ureq::Body>, ureq::Error> {
    let uri = request.uri();
    if !allowed(
        uri.scheme_str().unwrap_or_default(),
        uri.host().unwrap_or_default(),
    ) || uri
        .authority()
        .is_some_and(|authority| authority.as_str().contains('@'))
    {
        return Err(ureq::Error::BadUri(TRANSPORT_ERROR.to_owned()));
    }
    next.handle(request)
}
