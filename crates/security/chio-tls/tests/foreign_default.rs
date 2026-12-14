//! The process default provider is process-wide, so this test has its own
//! binary.

use chio_tls::rustls::crypto::aws_lc_rs;
use chio_tls::{install_process_default, TlsError};

#[test]
fn install_process_default_refuses_a_stock_default() -> Result<(), Box<dyn std::error::Error>> {
    aws_lc_rs::default_provider()
        .install_default()
        .map_err(|_| "a process default provider was already installed")?;
    let result = install_process_default();
    assert!(
        matches!(result, Err(TlsError::ForeignProcessDefault)),
        "unexpected result: {result:?}"
    );
    Ok(())
}
