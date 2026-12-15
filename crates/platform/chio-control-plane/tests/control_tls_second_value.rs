mod control_tls_support;
use chio_control_plane::trust_control::{
    configure_control_tls, service_runtime::client::build_client,
};
use chio_control_plane::{CliError, ControlPlaneError};
use control_tls_support::{service, TestResult, TOKEN};

#[test]
fn second_different_control_root_is_refused() -> TestResult {
    let a = service()?;
    let b = service()?;
    assert_ne!(a.root, b.root);
    configure_control_tls(vec![a.root.clone()])?;
    for root in [b.root, a.root] {
        assert!(
            matches!(configure_control_tls(vec![root]), Err(CliError::Other(text)) if text.contains("already configured"))
        );
    }
    assert!(
        !build_client(&a.url, TOKEN)?
            .revocation_status("probe")?
            .revoked
    );
    assert!(matches!(
        build_client(&b.url, TOKEN)?.revocation_status("probe"),
        Err(CliError::ControlPlane(ControlPlaneError::Unreachable(_)))
    ));
    Ok(())
}
