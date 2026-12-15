mod control_tls_support;
use chio_control_plane::trust_control::{
    configure_control_tls, service_runtime::client::build_client,
};
use chio_control_plane::{CliError, ControlPlaneError};
use chio_tls::rustls::{pki_types::PrivateKeyDer, ServerConnection};
use control_tls_support::{service, TestResult, TOKEN};
use std::net::TcpListener;
use std::time::Duration;

#[test]
fn control_client_built_before_roots_fails_closed() -> TestResult {
    const PUBLIC: &str = "CHIO_TEST_PUBLIC_CONTROL_URL";
    // Set the operator roots before the child starts, without racing the test harness.
    if let Ok(url) = std::env::var(PUBLIC) {
        assert_eq!(chio_tls::operator_extra_root_fingerprints()?.len(), 1);
        let server = service()?;
        let early = build_client(&server.url, TOKEN)?;
        let public = build_client(&url, TOKEN)?;
        for client in [&early, &public] {
            assert!(matches!(
                client.revocation_status("probe"),
                Err(CliError::ControlPlane(ControlPlaneError::Unreachable(_)))
            ));
        }
        configure_control_tls(vec![server.root])?;
        assert!(matches!(
            early.revocation_status("probe"),
            Err(CliError::ControlPlane(ControlPlaneError::Unreachable(_)))
        ));
        assert!(
            !build_client(&server.url, TOKEN)?
                .revocation_status("probe")?
                .revoked
        );
        return Ok(());
    }

    let directory = chio_test_support::private_tempdir()?;
    let fixture = chio_pki::fixtures::external_fixture(&["127.0.0.1"])?;
    let root = directory.path().join("public.pem");
    std::fs::write(&root, fixture.root_pem)?;
    let identity = chio_tls::Identity::new(
        vec![fixture.leaf_der],
        PrivateKeyDer::Pkcs8(fixture.leaf_key_der),
    )?;
    let config = chio_tls::public_server(identity, chio_tls::ClientAuth::None, &[b"http/1.1"])?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let mut connection = ServerConnection::new(std::sync::Arc::new(config))?;
    let (finished, result) = std::sync::mpsc::channel();
    let probe = std::thread::spawn(move || -> std::io::Result<()> {
        let (mut socket, _) = listener.accept()?;
        socket.set_read_timeout(Some(Duration::from_secs(5)))?;
        let result = connection.complete_io(&mut socket);
        let _ = finished.send(result.is_err() && connection.is_handshaking());
        Ok(())
    });
    let status = std::process::Command::new(std::env::current_exe()?)
        .env("CHIO_TLS_EXTRA_ROOTS", root)
        .env(PUBLIC, format!("https://{address}"))
        .status()?;
    assert!(status.success());
    assert!(
        result.recv_timeout(Duration::from_secs(6))?,
        "public handshake completed"
    );
    probe.join().map_err(|_| "public listener panicked")??;
    Ok(())
}
