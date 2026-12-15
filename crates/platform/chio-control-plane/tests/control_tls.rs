mod control_tls_support;
use chio_control_plane::trust_control::{
    configure_control_tls, service_runtime::client::build_client,
};
use control_tls_support::{service, TestResult, TOKEN};

#[test]
fn control_client_with_roots_reaches_a_chio_profile_service_only() -> TestResult {
    let server = service()?;
    assert!(
        matches!(configure_control_tls(Vec::new()), Err(chio_control_plane::CliError::Other(message)) if message.contains("at least one"))
    );
    configure_control_tls(vec![server.root])?;
    let client = build_client(&server.url, TOKEN)?;
    assert!(!client.revocation_status("probe")?.revoked);
    let unauthorized = build_client(&server.url, "wrong-token")?;
    assert!(matches!(
        unauthorized.revocation_status("probe"),
        Err(chio_control_plane::CliError::ControlPlane(
            chio_control_plane::ControlPlaneError::Unauthorized { .. }
        ))
    ));
    Ok(())
}
