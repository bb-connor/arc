//! reqwest accepts a `chio_tls::external_client` configuration through
//! `tls_backend_preconfigured` and completes a handshake on the `External`
//! profile, on the async and on the blocking client. This is the first test
//! of the reqwest client conversion: if it fails, no call site is converted.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chio_tls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use chio_tls::rustls::{NamedGroup, ServerConfig};
use chio_tls::{ClientAuth, ExternalTrust, Identity, Profile};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

const HOST: &str = "localhost";
const HTTP_1_1: &[&[u8]] = &[b"http/1.1"];

struct Fixture {
    root: CertificateDer<'static>,
    server: ServerConfig,
}

fn fixture() -> TestResult<Fixture> {
    let fixture = chio_pki::fixtures::external_fixture(&[HOST])?;
    let server = chio_tls::public_server(
        Identity::new(
            vec![fixture.leaf_der],
            PrivateKeyDer::Pkcs8(fixture.leaf_key_der),
        )?,
        ClientAuth::None,
        HTTP_1_1,
    )?;
    Ok(Fixture {
        root: fixture.root_der,
        server,
    })
}

fn client_config(root: CertificateDer<'static>) -> TestResult<chio_tls::rustls::ClientConfig> {
    Ok(chio_tls::external_client(
        &ExternalTrust::web_pki_with(vec![root])?,
        None,
        HTTP_1_1,
    )?)
}

/// The groups the server negotiated, one entry per completed handshake that
/// also passed `ensure_negotiated` for the `External` profile.
#[derive(Default)]
struct Observed {
    requests: AtomicUsize,
    groups: Mutex<Vec<NamedGroup>>,
}

async fn serve(
    listener: TcpListener,
    config: ServerConfig,
    observed: Arc<Observed>,
) -> std::io::Result<()> {
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let (tcp, _) = listener.accept().await?;
    let mut tls = acceptor.accept(tcp).await?;
    {
        let (_, connection) = tls.get_ref();
        chio_tls::ensure_negotiated(connection, Profile::External)
            .map_err(std::io::Error::other)?;
        if let Some(group) = connection.negotiated_key_exchange_group() {
            observed
                .groups
                .lock()
                .map_err(|_| std::io::Error::other("observation lock poisoned"))?
                .push(group.name());
        }
    }
    let mut head = Vec::new();
    let mut buffer = [0_u8; 1024];
    while !head.windows(4).any(|window| window == b"\r\n\r\n") {
        let read = tls.read(&mut buffer).await?;
        if read == 0 {
            break;
        }
        head.extend_from_slice(&buffer[..read]);
    }
    if head.starts_with(b"GET / HTTP/1.1\r\n") {
        observed.requests.fetch_add(1, Ordering::SeqCst);
    }
    tls.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
        .await?;
    tls.shutdown().await
}

fn assert_external(observed: &Observed) -> TestResult<()> {
    assert_eq!(observed.requests.load(Ordering::SeqCst), 1);
    let groups = observed
        .groups
        .lock()
        .map_err(|_| "observation lock poisoned")?;
    assert_eq!(groups.len(), 1, "{groups:?}");
    for group in groups.iter() {
        assert!(
            Profile::External.key_exchange_groups().contains(group),
            "negotiated {group:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn reqwest_completes_an_external_profile_handshake() -> TestResult<()> {
    let fixture = fixture()?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let observed = Arc::new(Observed::default());
    let server = tokio::spawn(serve(listener, fixture.server, observed.clone()));

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .tls_backend_preconfigured(client_config(fixture.root)?)
        .build()?;
    let response = client.get(format!("https://{HOST}:{port}/")).send().await?;
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(response.version(), reqwest::Version::HTTP_11);
    assert_eq!(response.text().await?, "ok");
    tokio::time::timeout(Duration::from_secs(5), server).await???;
    assert_external(&observed)
}

#[tokio::test]
async fn blocking_reqwest_completes_an_external_profile_handshake() -> TestResult<()> {
    let fixture = fixture()?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let observed = Arc::new(Observed::default());
    let server = tokio::spawn(serve(listener, fixture.server, observed.clone()));

    let config = client_config(fixture.root)?;
    let url = format!("https://{HOST}:{port}/");
    // The blocking client runs its own runtime, so it is built and used off
    // this test's runtime.
    let (status, body) = tokio::task::spawn_blocking(move || -> Result<_, reqwest::Error> {
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(5))
            .tls_backend_preconfigured(config)
            .build()?;
        let response = client.get(url).send()?;
        let status = response.status();
        Ok((status, response.text()?))
    })
    .await??;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(body, "ok");
    tokio::time::timeout(Duration::from_secs(5), server).await???;
    assert_external(&observed)
}
