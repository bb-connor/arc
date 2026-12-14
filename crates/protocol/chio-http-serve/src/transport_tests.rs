use super::*;
use axum::{extract::ConnectInfo, routing::get, Router};
use rustls::pki_types::CertificateDer;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[test]
fn transport_configuration_refuses_implicit_public_plaintext() -> TestResult {
    let mut config = ServerTransportConfig::default();
    for address in ["0.0.0.0:0", "[::]:0", "192.168.1.1:443"] {
        assert!(config.validate(address.parse()?).is_err());
    }
    config.validate("127.0.0.1:0".parse()?)?;
    config.validate("[::1]:0".parse()?)?;
    config.allow_plaintext = true;
    config.validate("0.0.0.0:0".parse()?)?;
    config.tls_cert = Some("cert.pem".into());
    assert!(config.validate("127.0.0.1:0".parse()?).is_err());
    config.tls_key = Some("key.pem".into());
    assert!(config.validate("127.0.0.1:0".parse()?).is_err());
    config.allow_plaintext = false;
    config.validate("0.0.0.0:443".parse()?)?;
    Ok(())
}

/// Chio profile fixture: ML-DSA-87 root and leaf for `localhost`.
fn identity() -> TestResult<chio_pki::fixtures::Fixture> {
    Ok(chio_pki::fixtures::chio_fixture(&["localhost"])?)
}

/// External profile fixture: P-384 root and leaf for `localhost`.
fn public_identity() -> TestResult<chio_pki::fixtures::Fixture> {
    Ok(chio_pki::fixtures::external_fixture(&["localhost"])?)
}

/// The certificate file a listener is given: the leaf, then its root.
fn chain_pem(fixture: &chio_pki::fixtures::Fixture) -> String {
    format!("{}{}", fixture.leaf_pem, fixture.root_pem)
}

fn prepare(
    profile: ListenerProfile,
    fixture: &chio_pki::fixtures::Fixture,
) -> Result<PreparedServerTransport, TransportError> {
    PreparedServerTransport::from_pem(
        profile,
        chain_pem(fixture).as_bytes(),
        fixture.leaf_key_pem.as_bytes(),
    )
}

/// A Chio-profile client that trusts `root`.
fn connector(root: &CertificateDer<'static>) -> TestResult<tokio_rustls::TlsConnector> {
    let trust = chio_tls::ChioTrust::from_roots(vec![root.clone()])?;
    let config = chio_tls::chio_client(&trust, None, &[b"http/1.1"])?;
    Ok(tokio_rustls::TlsConnector::from(Arc::new(config)))
}

/// An External-profile client that trusts `root` as an operator root.
fn public_connector(root: &CertificateDer<'static>) -> TestResult<tokio_rustls::TlsConnector> {
    let trust = chio_tls::ExternalTrust::web_pki_with(vec![root.clone()])?;
    let config = chio_tls::external_client(&trust, None, &[b"http/1.1"])?;
    Ok(tokio_rustls::TlsConnector::from(Arc::new(config)))
}

/// A client outside both profiles, on the stock provider with only the groups
/// given (all of them when `groups` is `None`). It trusts `root`.
fn stock_connector(
    root: &CertificateDer<'static>,
    groups: Option<Vec<&'static dyn rustls::crypto::SupportedKxGroup>>,
) -> TestResult<tokio_rustls::TlsConnector> {
    let stock = rustls::crypto::aws_lc_rs::default_provider();
    let provider = match groups {
        Some(kx_groups) => rustls::crypto::CryptoProvider { kx_groups, ..stock },
        None => stock,
    };
    let mut roots = rustls::RootCertStore::empty();
    roots.add(root.clone())?;
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(tokio_rustls::TlsConnector::from(Arc::new(config)))
}

async fn connect(
    addr: SocketAddr,
    connector: &tokio_rustls::TlsConnector,
) -> TestResult<tokio_rustls::client::TlsStream<TcpStream>> {
    Ok(connector
        .connect("localhost".try_into()?, TcpStream::connect(addr).await?)
        .await?)
}

async fn request_on(mut stream: tokio_rustls::client::TlsStream<TcpStream>) -> TestResult<String> {
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await?;
    let mut response = String::new();
    stream.read_to_string(&mut response).await?;
    Ok(response)
}

async fn request(addr: SocketAddr, connector: &tokio_rustls::TlsConnector) -> TestResult<String> {
    let stream = connect(addr, connector).await?;
    request_on(stream).await
}

/// The rustls error a failed client handshake carries, if any.
fn handshake_error<'a>(error: &'a (dyn std::error::Error + 'static)) -> Option<&'a rustls::Error> {
    error
        .downcast_ref::<std::io::Error>()
        .and_then(std::io::Error::get_ref)
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
}

/// The handshake was refused because the peers share no key exchange group.
async fn assert_no_common_group(
    addr: SocketAddr,
    connector: &tokio_rustls::TlsConnector,
) -> TestResult {
    let error = connect(addr, connector)
        .await
        .err()
        .ok_or("handshake without a common group completed")?;
    assert!(
        matches!(
            handshake_error(error.as_ref()),
            Some(rustls::Error::AlertReceived(
                rustls::AlertDescription::HandshakeFailure
            ))
        ),
        "wrong refusal: {error}"
    );
    Ok(())
}

/// Serve `GET /` with `ok` until the returned handle is aborted.
async fn serve_ok(
    prepared: PreparedServerTransport,
) -> TestResult<(SocketAddr, tokio::task::AbortHandle)> {
    let listener = prepared.bind("127.0.0.1:0".parse()?).await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(async move {
        axum::serve(
            MaxConnListener::new(listener, 4),
            Router::new().route("/", get(|| async { "ok" })),
        )
        .await
    });
    Ok((addr, server.abort_handle()))
}

fn push_extension(extensions: &mut Vec<u8>, kind: u16, body: &[u8]) -> TestResult {
    extensions.extend_from_slice(&kind.to_be_bytes());
    extensions.extend_from_slice(&u16::try_from(body.len())?.to_be_bytes());
    extensions.extend_from_slice(body);
    Ok(())
}

/// A well-formed ClientHello that offers TLS 1.2 only: legacy version 1.2, no
/// supported_versions extension, TLS 1.2 ECDHE suites and classical groups.
fn tls12_only_client_hello() -> TestResult<Vec<u8>> {
    let host = b"localhost";
    let mut server_name = u16::try_from(host.len() + 3)?.to_be_bytes().to_vec();
    server_name.push(0);
    server_name.extend_from_slice(&u16::try_from(host.len())?.to_be_bytes());
    server_name.extend_from_slice(host);
    let mut extensions = Vec::new();
    push_extension(&mut extensions, 0x0000, &server_name)?;
    // supported_groups: x25519, secp256r1, secp384r1.
    push_extension(&mut extensions, 0x000a, &[0, 6, 0, 0x1d, 0, 0x17, 0, 0x18])?;
    // ec_point_formats: uncompressed.
    push_extension(&mut extensions, 0x000b, &[1, 0])?;
    // signature_algorithms: ecdsa_secp256r1_sha256, ecdsa_secp384r1_sha384, rsa_pss_rsae_sha256.
    push_extension(&mut extensions, 0x000d, &[0, 6, 4, 3, 5, 3, 8, 4])?;
    let mut body = vec![3, 3];
    body.extend_from_slice(&[0x42; 32]);
    body.push(0);
    // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384.
    body.extend_from_slice(&[0, 4, 0xc0, 0x2c, 0xc0, 0x30]);
    body.extend_from_slice(&[1, 0]);
    body.extend_from_slice(&u16::try_from(extensions.len())?.to_be_bytes());
    body.extend_from_slice(&extensions);
    let length = u32::try_from(body.len())?.to_be_bytes();
    let mut handshake = vec![1];
    handshake.extend_from_slice(length.get(1..).ok_or("length")?);
    handshake.extend_from_slice(&body);
    let mut record = vec![0x16, 3, 1];
    record.extend_from_slice(&u16::try_from(handshake.len())?.to_be_bytes());
    record.extend_from_slice(&handshake);
    Ok(record)
}

/// Send a TLS 1.2-only ClientHello and require a fatal protocol_version
/// alert in reply: no ServerHello, no downgrade.
async fn assert_tls12_refused(addr: SocketAddr) -> TestResult {
    let mut stream = TcpStream::connect(addr).await?;
    stream.write_all(&tls12_only_client_hello()?).await?;
    let mut reply = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut reply)).await??;
    // Alert record, fatal level, protocol_version (70).
    assert_eq!(
        reply.first(),
        Some(&0x15),
        "reply is not an alert: {reply:?}"
    );
    assert_eq!(reply.get(5..7), Some([2_u8, 70].as_slice()), "{reply:?}");
    Ok(())
}

#[test]
fn tls_identity_refuses_malformed_mismatched_and_multiple_keys() -> TestResult {
    let first = identity()?;
    let second = identity()?;
    let chain = chain_pem(&first);
    for (key, mismatched) in [
        ("invalid".to_owned(), false),
        (second.leaf_key_pem.clone(), true),
        (first.leaf_key_pem.repeat(2), false),
    ] {
        let result = PreparedServerTransport::from_pem(
            ListenerProfile::Chio,
            chain.as_bytes(),
            key.as_bytes(),
        );
        if mismatched {
            assert!(
                matches!(
                    result,
                    Err(TransportError::Profile(chio_tls::TlsError::KeyMismatch))
                ),
                "mismatched key accepted or refused for the wrong reason"
            );
        } else {
            assert!(matches!(result, Err(TransportError::Pem(_))));
        }
    }
    for certificate in [b"invalid".as_slice(), b"".as_slice()] {
        assert!(matches!(
            PreparedServerTransport::from_pem(
                ListenerProfile::Chio,
                certificate,
                first.leaf_key_pem.as_bytes()
            ),
            Err(TransportError::IdentityShape | TransportError::Pem(_))
        ));
    }
    Ok(())
}

#[tokio::test]
async fn tls_preserves_peer_and_refuses_plaintext_untrusted_and_wrong_name() -> TestResult {
    let unrelated = identity()?;
    let identity = identity()?;
    let prepared = prepare(ListenerProfile::Chio, &identity)?;
    let listener = prepared.bind("127.0.0.1:0".parse()?).await?;
    let addr = listener.local_addr()?;
    let router = Router::new().route(
        "/",
        get(|ConnectInfo(peer): ConnectInfo<CappedPeerAddr>| async move { peer.ip().to_string() }),
    );
    let server = tokio::spawn(async move {
        axum::serve(
            MaxConnListener::new(listener, 4),
            router.into_make_service_with_connect_info::<CappedPeerAddr>(),
        )
        .await
    });
    let trusted = connector(&identity.root_der)?;
    assert!(request(addr, &trusted).await?.contains("127.0.0.1"));
    assert!(request(addr, &connector(&unrelated.root_der)?)
        .await
        .is_err());
    assert!(trusted
        .connect("wrong.example".try_into()?, TcpStream::connect(addr).await?)
        .await
        .is_err());
    let mut plain = TcpStream::connect(addr).await?;
    plain
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await?;
    let mut bytes = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(1), plain.read_to_end(&mut bytes)).await?;
    assert!(!String::from_utf8_lossy(&bytes).contains("200 OK"));
    server.abort();
    Ok(())
}

#[tokio::test]
async fn stalled_handshakes_are_concurrent_capped_and_release_on_timeout() -> TestResult {
    let identity = identity()?;
    let prepared = prepare(ListenerProfile::Chio, &identity)?;
    let mut listener = prepared.bind("127.0.0.1:0".parse()?).await?;
    listener.handshake_timeout = Duration::from_secs(2);
    let addr = listener.local_addr()?;
    let server = tokio::spawn(async move {
        axum::serve(
            MaxConnListener::new(listener, 2),
            Router::new().route("/", get(|| async { "ok" })),
        )
        .await
    });
    let idle = TcpStream::connect(addr).await?;
    let trusted = connector(&identity.root_der)?;
    assert!(
        tokio::time::timeout(Duration::from_secs(1), request(addr, &trusted))
            .await??
            .contains("200 OK")
    );
    let idle_two = TcpStream::connect(addr).await?;
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(50), request(addr, &trusted))
            .await
            .is_err()
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(3), request(addr, &trusted))
            .await??
            .contains("200 OK")
    );
    drop((idle, idle_two));
    server.abort();
    Ok(())
}

#[tokio::test]
async fn tls_connection_drains_an_inflight_response_before_flush() -> TestResult {
    use std::sync::atomic::{AtomicBool, Ordering};
    let identity = identity()?;
    let prepared = prepare(ListenerProfile::Chio, &identity)?;
    let listener = prepared.bind("127.0.0.1:0".parse()?).await?;
    let addr = listener.local_addr()?;
    let entered = Arc::new(tokio::sync::Notify::new());
    let received = Arc::new(AtomicBool::new(false));
    let route_entered = entered.clone();
    let route_received = received.clone();
    let router = Router::new().route(
        "/",
        get(move || {
            let entered = route_entered.clone();
            let received = route_received.clone();
            async move {
                entered.notify_one();
                tokio::time::sleep(Duration::from_millis(50)).await;
                received.store(true, Ordering::SeqCst);
                "drained"
            }
        }),
    );
    let controller = ShutdownController::manual();
    let server = axum::serve(MaxConnListener::new(listener, 2), router)
        .with_graceful_shutdown(controller.signalled());
    let task = tokio::spawn(run_until_drained(
        server,
        controller.subscribe(),
        Duration::from_secs(1),
        async move {
            assert!(
                received.load(Ordering::SeqCst),
                "flush preceded response finalization"
            );
            Ok::<(), String>(())
        },
    ));
    let trusted = connector(&identity.root_der)?;
    let client = tokio::spawn(async move {
        request(addr, &trusted)
            .await
            .map_err(|error| error.to_string())
    });
    tokio::time::timeout(Duration::from_secs(1), entered.notified()).await?;
    controller.trigger();
    assert!(client.await??.contains("drained"));
    assert!(matches!(task.await??, DrainOutcome::Clean));
    Ok(())
}

#[test]
fn private_pem_errors_redact_debug_and_every_source() -> TestResult {
    let identity = identity()?;
    for input in [
        b"-----BEGIN PRIVATE KEY-----PRIVATE-MARKER\n".as_slice(),
        b"-----BEGIN PRIVATE-MARKER-----\n".as_slice(),
    ] {
        let error = PreparedServerTransport::from_pem(
            ListenerProfile::Chio,
            chain_pem(&identity).as_bytes(),
            input,
        )
        .err()
        .ok_or("malformed key accepted")?;
        let mut cause: Option<&dyn std::error::Error> = Some(&error);
        while let Some(error) = cause {
            let diagnostic = format!("{error} {error:?}");
            assert!(
                !diagnostic.contains("PRIVATE-MARKER"),
                "private input in error text"
            );
            assert!(
                !diagnostic.contains("80, 82, 73, 86, 65, 84, 69, 45, 77, 65, 82, 75, 69, 82"),
                "private input in error bytes"
            );
            cause = error.source();
        }
    }
    Ok(())
}

#[tokio::test]
async fn chio_listener_negotiates_mlkem1024() -> TestResult {
    let identity = identity()?;
    let (addr, server) = serve_ok(prepare(ListenerProfile::Chio, &identity)?).await?;
    let stream = connect(addr, &connector(&identity.root_der)?).await?;
    let (_, client) = stream.get_ref();
    assert_eq!(
        client
            .negotiated_key_exchange_group()
            .map(|group| group.name()),
        Some(rustls::NamedGroup::MLKEM1024)
    );
    assert_eq!(
        client.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    assert!(request_on(stream).await?.contains("200 OK"));
    server.abort();
    Ok(())
}

#[tokio::test]
async fn chio_listener_refuses_stock_rustls_client() -> TestResult {
    let identity = identity()?;
    let (addr, server) = serve_ok(prepare(ListenerProfile::Chio, &identity)?).await?;
    let stock = stock_connector(&identity.root_der, None)?;
    assert!(request(addr, &stock).await.is_err());
    assert_no_common_group(addr, &stock).await?;
    // A refused peer does not poison the listener.
    assert!(request(addr, &connector(&identity.root_der)?)
        .await?
        .contains("200 OK"));
    server.abort();
    Ok(())
}

#[tokio::test]
async fn chio_listener_refuses_tls12_only_client_hello() -> TestResult {
    let identity = identity()?;
    let (addr, server) = serve_ok(prepare(ListenerProfile::Chio, &identity)?).await?;
    assert_tls12_refused(addr).await?;
    assert!(request(addr, &connector(&identity.root_der)?)
        .await?
        .contains("200 OK"));
    server.abort();
    Ok(())
}

#[test]
fn public_listener_refuses_a_key_that_does_not_match_the_leaf() -> TestResult {
    let first = public_identity()?;
    let second = public_identity()?;
    let result = PreparedServerTransport::from_pem(
        ListenerProfile::Public,
        chain_pem(&first).as_bytes(),
        second.leaf_key_pem.as_bytes(),
    );
    assert!(
        matches!(
            result,
            Err(TransportError::Profile(chio_tls::TlsError::KeyMismatch))
        ),
        "mismatched key accepted or refused for the wrong reason"
    );
    // Control: the matching pair loads.
    assert!(prepare(ListenerProfile::Public, &first)?.is_tls());
    Ok(())
}

#[test]
fn chio_listener_refuses_a_p384_identity() -> TestResult {
    let result = prepare(ListenerProfile::Chio, &public_identity()?);
    assert!(
        matches!(
            result,
            Err(TransportError::Profile(chio_tls::TlsError::Config(_)))
        ),
        "a P-384 identity was not refused by the Chio profile"
    );
    Ok(())
}

#[tokio::test]
async fn public_listener_negotiates_a_hybrid_group_and_refuses_classical_only() -> TestResult {
    use rustls::crypto::aws_lc_rs::kx_group;
    let identity = public_identity()?;
    let (addr, server) = serve_ok(prepare(ListenerProfile::Public, &identity)?).await?;
    let stream = connect(addr, &public_connector(&identity.root_der)?).await?;
    let (_, client) = stream.get_ref();
    assert_eq!(
        client
            .negotiated_key_exchange_group()
            .map(|group| group.name()),
        Some(rustls::NamedGroup::X25519MLKEM768)
    );
    assert!(request_on(stream).await?.contains("200 OK"));
    let classical = stock_connector(
        &identity.root_der,
        Some(vec![
            kx_group::X25519,
            kx_group::SECP256R1,
            kx_group::SECP384R1,
        ]),
    )?;
    assert_no_common_group(addr, &classical).await?;
    server.abort();
    Ok(())
}

#[tokio::test]
async fn public_listener_refuses_chio_profile_client() -> TestResult {
    let identity = public_identity()?;
    let (addr, server) = serve_ok(prepare(ListenerProfile::Public, &identity)?).await?;
    assert_no_common_group(addr, &connector(&identity.root_der)?).await?;
    server.abort();
    Ok(())
}

#[tokio::test]
async fn public_listener_refuses_tls12_only_client_hello() -> TestResult {
    let identity = public_identity()?;
    let (addr, server) = serve_ok(prepare(ListenerProfile::Public, &identity)?).await?;
    assert_tls12_refused(addr).await?;
    server.abort();
    Ok(())
}

#[test]
fn listener_profile_defaults_to_chio() {
    assert_eq!(ListenerProfile::default(), ListenerProfile::Chio);
    assert_eq!(
        ServerTransportConfig::default().tls_profile,
        ListenerProfile::Chio
    );
}
