//! The contract client speaks the `External` TLS profile of `chio-tls`: TLS
//! 1.3 with a hybrid key exchange group, the Mozilla roots plus operator
//! roots, and HTTP/1.1. Every refusal below is checked on the server side
//! too: no HTTP request reaches a server the client should not talk to.
use super::{
    base_client_builder, external_tls, external_tls_with, preconfigured, ExternalTls,
    TlsUnavailable,
};
use crate::{
    client_builder_with_contract, send_with_contract, ContractClient, HttpEgressContract,
    HttpEgressError,
};
use chio_tls::rustls::crypto::aws_lc_rs::{self, kx_group};
use chio_tls::rustls::crypto::CryptoProvider;
use chio_tls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use chio_tls::rustls::{NamedGroup, ServerConfig, SupportedProtocolVersion};
use chio_tls::{ClientAuth, ExternalTrust, Identity, Profile, TlsError};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

const HOST: &str = "localhost";

struct Fixture {
    root: CertificateDer<'static>,
    leaf: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
}

fn fixture() -> TestResult<Fixture> {
    let fixture = chio_pki::fixtures::external_fixture(&[HOST])?;
    Ok(Fixture {
        root: fixture.root_der,
        leaf: fixture.leaf_der,
        key: PrivateKeyDer::Pkcs8(fixture.leaf_key_der),
    })
}

fn public_server(fixture: &Fixture) -> TestResult<ServerConfig> {
    Ok(chio_tls::public_server(
        Identity::new(vec![fixture.leaf.clone()], fixture.key.clone_key())?,
        ClientAuth::None,
        &[b"http/1.1"],
    )?)
}

/// A server built without `chio-tls`, on `provider` and `versions`.
fn hand_built_server(
    fixture: &Fixture,
    provider: CryptoProvider,
    versions: &[&'static SupportedProtocolVersion],
) -> TestResult<ServerConfig> {
    Ok(ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)?
        .with_no_client_auth()
        .with_single_cert(vec![fixture.leaf.clone()], fixture.key.clone_key())?)
}

/// What the HTTPS server saw.
#[derive(Default)]
struct Observed {
    handshakes: AtomicUsize,
    requests: AtomicUsize,
    external_group: AtomicBool,
    group: Mutex<Option<NamedGroup>>,
}

/// Accept one connection, complete TLS, and answer one HTTP/1.1 request with
/// `200 ok`. A refused handshake records nothing and ends the task.
async fn serve_one(
    listener: TcpListener,
    config: ServerConfig,
    observed: Arc<Observed>,
) -> std::io::Result<()> {
    let (tcp, _) = listener.accept().await?;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let Ok(mut tls) = acceptor.accept(tcp).await else {
        return Ok(());
    };
    observed.handshakes.fetch_add(1, Ordering::SeqCst);
    {
        let (_, connection) = tls.get_ref();
        let group = connection
            .negotiated_key_exchange_group()
            .map(|group| group.name());
        if let Ok(mut slot) = observed.group.lock() {
            *slot = group;
        }
        observed.external_group.store(
            chio_tls::ensure_negotiated(connection, Profile::External).is_ok(),
            Ordering::SeqCst,
        );
    }
    let head = read_head(&mut tls).await?;
    if head.starts_with(b"GET ") {
        observed.requests.fetch_add(1, Ordering::SeqCst);
    }
    tls.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
        .await?;
    tls.shutdown().await
}

async fn read_head(stream: &mut (impl AsyncReadExt + Unpin)) -> std::io::Result<Vec<u8>> {
    let mut head = Vec::new();
    let mut buffer = [0_u8; 1024];
    while !head.windows(4).any(|window| window == b"\r\n\r\n") && head.len() < 16 * 1024 {
        let read = stream.read(&mut buffer).await?;
        if read == 0 {
            break;
        }
        head.extend_from_slice(&buffer[..read]);
    }
    Ok(head)
}

struct Exchange {
    outcome: Result<u16, HttpEgressError>,
    observed: Arc<Observed>,
}

/// One GET from a contract client built with `tls` to a local server built
/// with `server`.
async fn exchange(server: ServerConfig, tls: &ExternalTls) -> TestResult<Exchange> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let observed = Arc::new(Observed::default());
    let task = tokio::spawn(serve_one(listener, server, observed.clone()));
    let contract = HttpEgressContract::permissive_for_tests(&format!("{HOST}:{port}"));
    let client: ContractClient = client_builder_with_contract(&contract)
        .timeout(Duration::from_secs(5))
        .build_with_tls(tls, |builder| builder)?;
    let request = client.get(format!("https://{HOST}:{port}/")).build()?;
    let outcome = send_with_contract(&contract, &client, request)
        .await
        .map(|response| response.status().as_u16());
    match tokio::time::timeout(Duration::from_secs(5), task).await {
        Ok(joined) => joined??,
        Err(_) => return Err("the test server did not finish".into()),
    }
    Ok(Exchange { outcome, observed })
}

#[test]
fn contract_client_tls_is_the_external_profile() -> TestResult<()> {
    let config = external_tls()?;
    chio_tls::ensure_client_profile(&config, Profile::External)?;
    assert_eq!(config.alpn_protocols, vec![b"http/1.1".to_vec()]);
    Ok(())
}

#[test]
fn contract_client_build_fails_when_tls_is_unavailable() -> TestResult<()> {
    let unavailable: ExternalTls = Err(TlsError::ExtraRoots {
        reason: "the file cannot be opened",
    });
    let error = match base_client_builder(Duration::from_secs(5), &unavailable).build() {
        Ok(_) => return Err("a client was built without a TLS configuration".into()),
        Err(error) => error,
    };
    assert!(error.is_builder(), "{error:?}");

    let contract = HttpEgressContract::permissive_for_tests("localhost:443");
    let error = match client_builder_with_contract(&contract)
        .build_with_tls(&unavailable, |builder| builder)
    {
        Ok(_) => return Err("a contract client was built without a TLS configuration".into()),
        Err(error) => error,
    };
    assert!(error.is_builder(), "{error:?}");

    let error = match preconfigured(reqwest::Client::builder(), TlsUnavailable).build() {
        Ok(_) => return Err("reqwest accepted an unknown TLS backend".into()),
        Err(error) => error,
    };
    assert!(error.is_builder(), "{error:?}");
    Ok(())
}

#[tokio::test]
async fn contract_client_completes_an_external_handshake_with_a_trusted_root() -> TestResult<()> {
    let fixture = fixture()?;
    let tls = external_tls_with(&ExternalTrust::web_pki_with(vec![fixture.root.clone()])?);
    let exchange = exchange(public_server(&fixture)?, &tls).await?;
    assert_eq!(exchange.outcome?, 200);
    assert_eq!(exchange.observed.requests.load(Ordering::SeqCst), 1);
    assert!(exchange.observed.external_group.load(Ordering::SeqCst));
    let group = *exchange
        .observed
        .group
        .lock()
        .map_err(|_| "observation lock poisoned")?;
    assert!(
        group.is_some_and(|group| Profile::External.key_exchange_groups().contains(&group)),
        "negotiated {group:?}"
    );
    Ok(())
}

#[tokio::test]
async fn contract_client_refuses_a_classical_only_https_server() -> TestResult<()> {
    let fixture = fixture()?;
    let server = hand_built_server(
        &fixture,
        CryptoProvider {
            kx_groups: vec![kx_group::X25519],
            ..aws_lc_rs::default_provider()
        },
        &[&chio_tls::rustls::version::TLS13],
    )?;
    let tls = external_tls_with(&ExternalTrust::web_pki_with(vec![fixture.root.clone()])?);
    let exchange = exchange(server, &tls).await?;
    assert!(
        matches!(exchange.outcome, Err(HttpEgressError::Transport(_))),
        "{:?}",
        exchange.outcome
    );
    assert_eq!(exchange.observed.handshakes.load(Ordering::SeqCst), 0);
    assert_eq!(exchange.observed.requests.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn contract_client_refuses_a_tls12_only_server() -> TestResult<()> {
    let fixture = fixture()?;
    let server = hand_built_server(
        &fixture,
        aws_lc_rs::default_provider(),
        &[&chio_tls::rustls::version::TLS12],
    )?;
    let tls = external_tls_with(&ExternalTrust::web_pki_with(vec![fixture.root.clone()])?);
    let exchange = exchange(server, &tls).await?;
    assert!(
        matches!(exchange.outcome, Err(HttpEgressError::Transport(_))),
        "{:?}",
        exchange.outcome
    );
    assert_eq!(exchange.observed.handshakes.load(Ordering::SeqCst), 0);
    assert_eq!(exchange.observed.requests.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn unknown_root_hint_names_the_way_to_add_a_root() -> TestResult<()> {
    let fixture = fixture()?;
    let tls = external_tls_with(&ExternalTrust::web_pki());
    let exchange = exchange(public_server(&fixture)?, &tls).await?;
    let error = match exchange.outcome {
        Ok(status) => return Err(format!("an untrusted server answered {status}").into()),
        Err(error) => error,
    };
    assert!(matches!(error, HttpEgressError::Transport(_)), "{error:?}");
    let hint = chio_tls::unknown_root_hint(&error).ok_or("no hint for an unknown root")?;
    assert!(hint.contains("CHIO_TLS_EXTRA_ROOTS"), "{hint}");
    assert!(hint.contains("Mozilla root set"), "{hint}");
    let message = error.to_string();
    assert!(
        message.starts_with("urn:chio:error:transport:http-failed; "),
        "{message}"
    );
    assert!(message.ends_with(hint), "{message}");
    assert_eq!(exchange.observed.requests.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn extra_roots_file_makes_the_server_trusted() -> TestResult<()> {
    // The file half (reading the bundle) is tested in `chio-tls`, where the
    // path reader lives; here the roots it yields reach the contract client.
    let fixture = fixture()?;
    let untrusted = exchange(
        public_server(&fixture)?,
        &external_tls_with(&ExternalTrust::web_pki()),
    )
    .await?;
    assert!(untrusted
        .outcome
        .is_err_and(|error| { chio_tls::unknown_root_hint(&error).is_some() }));

    let trusted = exchange(
        public_server(&fixture)?,
        &external_tls_with(&ExternalTrust::web_pki_with(vec![fixture.root.clone()])?),
    )
    .await?;
    assert_eq!(trusted.outcome?, 200);
    Ok(())
}

#[tokio::test]
async fn contract_client_never_falls_back_to_plaintext() -> TestResult<()> {
    let fixture = fixture()?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let plaintext = tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await?;
        let mut first = vec![0_u8; 1024];
        let read = tcp.read(&mut first).await?;
        first.truncate(read);
        // Answer in plaintext at once. The client must treat this as a
        // broken TLS peer, not as an HTTP response. The client may already
        // have closed the socket, so a failed write is not a test failure.
        let _ = tcp
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
            .await;
        Ok::<_, std::io::Error>(first)
    });
    let contract = HttpEgressContract::permissive_for_tests(&format!("{HOST}:{port}"));
    let tls = external_tls_with(&ExternalTrust::web_pki_with(vec![fixture.root])?);
    let client = client_builder_with_contract(&contract)
        .timeout(Duration::from_secs(5))
        .build_with_tls(&tls, |builder| builder)?;
    let request = client.get(format!("https://{HOST}:{port}/")).build()?;
    let outcome = send_with_contract(&contract, &client, request).await;
    assert!(
        matches!(outcome, Err(HttpEgressError::Transport(_))),
        "{outcome:?}"
    );
    let head = match tokio::time::timeout(Duration::from_secs(5), plaintext).await {
        Ok(joined) => joined??,
        Err(_) => return Err("the plaintext server did not finish".into()),
    };
    // The first byte is a TLS handshake record, never an HTTP request line.
    assert_eq!(head.first(), Some(&0x16), "{head:?}");
    assert!(!head.starts_with(b"GET "));
    Ok(())
}
