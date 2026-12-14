//! ureq 3 accepts the `External` provider and roots from
//! `chio_tls::external_provider_parts` and completes a handshake on that
//! profile, with and without a client certificate. This is the first test of
//! the ureq conversion: if it fails, no call site is converted.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use chio_tls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use chio_tls::rustls::{NamedGroup, ServerConfig, ServerConnection, StreamOwned};
use chio_tls::{ClientAuth, ExternalTrust, Identity, Profile};
use ureq::tls::{Certificate, ClientCert, PrivateKey, RootCerts, TlsConfig, TlsProvider};

type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

const HOST: &str = "localhost";
const HTTP_1_1: &[&[u8]] = &[b"http/1.1"];

struct Fixture {
    root: CertificateDer<'static>,
    leaf: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    key_pem: String,
}

fn fixture() -> TestResult<Fixture> {
    let fixture = chio_pki::fixtures::external_fixture(&[HOST])?;
    Ok(Fixture {
        root: fixture.root_der,
        leaf: fixture.leaf_der,
        key: PrivateKeyDer::Pkcs8(fixture.leaf_key_der),
        key_pem: fixture.leaf_key_pem,
    })
}

fn server_config(fixture: &Fixture, clients: ClientAuth) -> TestResult<ServerConfig> {
    Ok(chio_tls::public_server(
        Identity::new(vec![fixture.leaf.clone()], fixture.key.clone_key())?,
        clients,
        HTTP_1_1,
    )?)
}

/// What the server saw on one connection.
struct Served {
    request_line: Vec<u8>,
    group: Option<NamedGroup>,
    external: bool,
}

/// Serves one connection on loopback, answers `200 ok`, and reports the
/// request line and the negotiated group.
fn serve_once(config: ServerConfig) -> TestResult<(u16, thread::JoinHandle<Option<Served>>)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let config = Arc::new(config);
    let handle = thread::spawn(move || {
        let (tcp, _) = listener.accept().ok()?;
        tcp.set_read_timeout(Some(Duration::from_secs(10))).ok()?;
        let connection = ServerConnection::new(config).ok()?;
        let mut stream = StreamOwned::new(connection, tcp);
        let mut head = Vec::new();
        let mut byte = [0_u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            match stream.read(&mut byte) {
                Ok(1) => head.push(byte[0]),
                _ => return None,
            }
        }
        let group = stream
            .conn
            .negotiated_key_exchange_group()
            .map(|group| group.name());
        let external = chio_tls::ensure_negotiated(&stream.conn, Profile::External).is_ok();
        let request_line = head
            .split(|byte| *byte == b'\n')
            .next()
            .map(<[u8]>::to_vec)
            .unwrap_or_default();
        stream
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
            .ok()?;
        stream.flush().ok()?;
        Some(Served {
            request_line,
            group,
            external,
        })
    });
    Ok((port, handle))
}

/// A ureq agent built from `chio_tls::external_provider_parts` only.
fn agent(root: CertificateDer<'static>, client: Option<ClientCert>) -> TestResult<ureq::Agent> {
    let parts = chio_tls::external_provider_parts(&ExternalTrust::web_pki_with(vec![root])?)?;
    let roots: Vec<Certificate<'static>> = parts
        .roots
        .iter()
        .map(|root| Certificate::from_der(root.as_ref()).to_owned())
        .collect();
    let tls = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(parts.provider)
        .root_certs(RootCerts::new_with_certs(&roots))
        .client_cert(client)
        .build();
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(10)))
        .proxy(None)
        .tls_config(tls)
        .build();
    Ok(ureq::Agent::new_with_config(config))
}

fn assert_external(served: Option<Served>) -> TestResult<()> {
    let served = served.ok_or("the server saw no request over a completed handshake")?;
    assert_eq!(served.request_line, b"GET / HTTP/1.1\r");
    assert!(served.external, "the handshake is not the External profile");
    assert!(
        served
            .group
            .is_some_and(|group| Profile::External.key_exchange_groups().contains(&group)),
        "negotiated {:?}",
        served.group
    );
    Ok(())
}

#[test]
fn ureq_completes_an_external_profile_handshake() -> TestResult<()> {
    let fixture = fixture()?;
    let (port, server) = serve_once(server_config(&fixture, ClientAuth::None)?)?;
    let mut response = agent(fixture.root.clone(), None)?
        .get(&format!("https://{HOST}:{port}/"))
        .call()?;
    assert_eq!(response.status().as_u16(), 200);
    assert_eq!(response.body_mut().read_to_string()?, "ok");
    assert_external(server.join().map_err(|_| "the server panicked")?)
}

#[test]
fn ureq_presents_a_client_certificate_on_the_external_profile() -> TestResult<()> {
    let fixture = fixture()?;
    let (port, server) = serve_once(server_config(
        &fixture,
        ClientAuth::Required(vec![fixture.root.clone()]),
    )?)?;
    let chain = [Certificate::from_der(fixture.leaf.as_ref()).to_owned()];
    // ureq 3.6 does not export the key kind its DER constructor takes.
    let key = PrivateKey::from_pem(fixture.key_pem.as_bytes())?;
    let client = ClientCert::new_with_certs(&chain, key);
    let mut response = agent(fixture.root.clone(), Some(client))?
        .get(&format!("https://{HOST}:{port}/"))
        .call()?;
    assert_eq!(response.status().as_u16(), 200);
    assert_eq!(response.body_mut().read_to_string()?, "ok");
    assert_external(server.join().map_err(|_| "the server panicked")?)
}
