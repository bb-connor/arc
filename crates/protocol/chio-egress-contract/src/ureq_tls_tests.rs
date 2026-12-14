//! The blocking agent speaks a `chio-tls` profile: `External` by default,
//! `Chio` when asked. Every refusal is checked on the server side too: no
//! HTTP request reaches a server the agent should not talk to.
use super::*;
use chio_tls::rustls::crypto::aws_lc_rs::{self, kx_group};
use chio_tls::rustls::crypto::CryptoProvider;
use chio_tls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use chio_tls::rustls::{
    NamedGroup, ProtocolVersion, ServerConfig, ServerConnection, StreamOwned,
    SupportedProtocolVersion,
};
use chio_tls::ClientAuth;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

const HOST: &str = "localhost";
const HTTP_1_1: &[&[u8]] = &[b"http/1.1"];
const NO_CONTENT: &[u8] =
    b"HTTP/1.1 204 No Content\r\nX-Egress: pinned\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// A root, a leaf for both server and client use, and the leaf key.
struct Materials {
    root_der: CertificateDer<'static>,
    root_pem: String,
    leaf_der: CertificateDer<'static>,
    leaf_pem: String,
    key_der: PrivateKeyDer<'static>,
    key_pem: String,
}

impl Materials {
    fn from_fixture(fixture: chio_pki::fixtures::Fixture) -> Self {
        Self {
            root_der: fixture.root_der,
            root_pem: fixture.root_pem,
            leaf_der: fixture.leaf_der,
            leaf_pem: fixture.leaf_pem,
            key_der: PrivateKeyDer::Pkcs8(fixture.leaf_key_der),
            key_pem: fixture.leaf_key_pem,
        }
    }

    fn identity(&self) -> Identity {
        Identity::new(vec![self.leaf_der.clone()], self.key_der.clone_key()).expect("identity")
    }

    fn client_identity(&self) -> ClientIdentityPem<'_> {
        ClientIdentityPem {
            cert_chain_pem: &self.leaf_pem,
            private_key_pem: &self.key_pem,
        }
    }

    fn clients(&self, require_client: bool) -> ClientAuth {
        if require_client {
            ClientAuth::Required(vec![self.root_der.clone()])
        } else {
            ClientAuth::None
        }
    }
}

/// P-384 materials from a P-384 root, for the `External` profile.
fn external_materials_naming(name: &str) -> Materials {
    Materials::from_fixture(chio_pki::fixtures::external_fixture(&[name]).expect("fixture"))
}

fn external_materials() -> Materials {
    external_materials_naming(HOST)
}

/// ML-DSA-87 materials, for the `Chio` profile.
fn chio_materials() -> Materials {
    Materials::from_fixture(chio_pki::fixtures::chio_fixture(&[HOST]).expect("fixture"))
}

fn public_server(materials: &Materials, require_client: bool) -> Arc<ServerConfig> {
    Arc::new(
        chio_tls::public_server(
            materials.identity(),
            materials.clients(require_client),
            HTTP_1_1,
        )
        .expect("server config"),
    )
}

fn chio_profile_server(materials: &Materials, require_client: bool) -> Arc<ServerConfig> {
    Arc::new(
        chio_tls::chio_server(
            materials.identity(),
            materials.clients(require_client),
            HTTP_1_1,
        )
        .expect("server config"),
    )
}

/// A server built without `chio-tls`, on `provider` and `versions`.
fn hand_built_server(
    materials: &Materials,
    provider: CryptoProvider,
    versions: &[&'static SupportedProtocolVersion],
) -> Arc<ServerConfig> {
    Arc::new(
        ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(versions)
            .expect("protocol versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![materials.leaf_der.clone()],
                materials.key_der.clone_key(),
            )
            .expect("server config"),
    )
}

/// What the server saw: whether an HTTP request arrived over a completed
/// handshake, and the key exchange group of that handshake.
struct Served {
    request: bool,
    group: Option<NamedGroup>,
}

const NOTHING_SERVED: Served = Served {
    request: false,
    group: None,
};

const MAX_REQUEST_BODY_BYTES: usize = 64 * 1024;
const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Serves one TLS connection on loopback and answers its request with
/// `reply`. Returns the port.
fn serve_tls_once(
    config: Arc<ServerConfig>,
    reply: &'static [u8],
) -> (u16, thread::JoinHandle<Served>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("address").port();
    let handle = thread::spawn(move || {
        let Ok((tcp, _)) = listener.accept() else {
            return NOTHING_SERVED;
        };
        if tcp.set_read_timeout(Some(REQUEST_READ_TIMEOUT)).is_err() {
            return NOTHING_SERVED;
        }
        let Ok(connection) = ServerConnection::new(config) else {
            return NOTHING_SERVED;
        };
        let mut stream = StreamOwned::new(connection, tcp);
        let mut request = Vec::new();
        let mut byte = [0_u8; 1];
        while !request.ends_with(b"\r\n\r\n") {
            match stream.read(&mut byte) {
                Ok(1) => request.push(byte[0]),
                _ => return NOTHING_SERVED,
            }
        }
        let group = stream
            .conn
            .negotiated_key_exchange_group()
            .map(|group| group.name());
        let length = content_length(&request);
        if length > MAX_REQUEST_BODY_BYTES {
            return NOTHING_SERVED;
        }
        let mut body = vec![0_u8; length];
        if stream.read_exact(&mut body).is_err() {
            return NOTHING_SERVED;
        }
        // The client may close first once it has the whole response, so a
        // failed write does not undo the request it sent.
        let _ = stream.write_all(reply).and_then(|()| stream.flush());
        Served {
            request: true,
            group,
        }
    });
    (port, handle)
}

/// The request body must be read before the reply: closing a socket with unread
/// bytes sends a reset that can reach the client before the response does.
fn content_length(head: &[u8]) -> usize {
    String::from_utf8_lossy(head)
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.trim().eq_ignore_ascii_case("content-length") {
                value.trim().parse().ok()
            } else {
                None
            }
        })
        .unwrap_or(0)
}

/// Every layer of an error, outermost first: the opaque transport class hides
/// the ureq, rustls or I/O error that caused it.
fn source_chain(error: &(dyn std::error::Error + 'static)) -> String {
    let mut chain = format!("{error:?}");
    let mut source = error.source();
    while let Some(inner) = source {
        chain.push_str(&format!(" <- {inner:?}"));
        source = inner.source();
    }
    chain
}

/// Whether a `ureq::Error` is in the source chain of `error`.
fn carries_ureq_error(error: &(dyn std::error::Error + 'static)) -> bool {
    let mut current = Some(error);
    while let Some(layer) = current {
        if layer.downcast_ref::<ureq::Error>().is_some() {
            return true;
        }
        current = layer.source();
    }
    false
}

/// An agent for `localhost:port` whose lookup answers loopback, with the
/// default TLS setting.
fn tls_agent(port: u16) -> BlockingContractAgent {
    let contract = HttpEgressContract::permissive_for_tests(&format!("{HOST}:{port}"));
    let lookup = ContractLookup::new(|_host: &str, port: u16| {
        Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))])
    });
    BlockingContractAgent::with_lookup(
        &contract,
        Duration::from_secs(2),
        Duration::from_secs(10),
        lookup,
    )
    .expect("agent")
}

fn url(port: u16) -> String {
    format!("https://{HOST}:{port}/")
}

/// Asserts a transport refusal that no HTTP request reached.
fn assert_refused(outcome: Result<BlockingContractResponse, HttpEgressError>, served: Served) {
    let refusal = outcome.expect_err("the handshake must be refused");
    assert!(
        matches!(refusal, HttpEgressError::Transport(_)),
        "{}",
        source_chain(&refusal)
    );
    assert!(carries_ureq_error(&refusal), "{}", source_chain(&refusal));
    assert!(!served.request, "a refused server saw an HTTP request");
}

#[test]
fn an_agent_trusts_a_server_signed_by_its_configured_root() {
    let materials = external_materials();
    let (port, server) = serve_tls_once(public_server(&materials, false), NO_CONTENT);
    let tls = BlockingContractTls::external(std::slice::from_ref(&materials.root_pem), None)
        .expect("tls");
    let response = tls_agent(port)
        .with_tls(tls)
        .delete(&url(port))
        .expect("allowed")
        .call()
        .unwrap_or_else(|error| panic!("response: {}", source_chain(&error)));
    assert_eq!(response.status(), 204);
    assert_eq!(response.header("x-egress"), Some("pinned"));
    assert!(server.join().expect("server").request);
}

#[test]
fn an_agent_refuses_a_server_its_roots_do_not_sign() {
    let materials = external_materials();
    let (port, server) = serve_tls_once(public_server(&materials, false), NO_CONTENT);
    let outcome = tls_agent(port).get(&url(port)).expect("allowed").call();
    assert_refused(outcome, server.join().expect("server"));

    let other = external_materials();
    let (port, server) = serve_tls_once(public_server(&materials, false), NO_CONTENT);
    let tls = BlockingContractTls::external(&[other.root_pem], None).expect("tls");
    let outcome = tls_agent(port)
        .with_tls(tls)
        .get(&url(port))
        .expect("allowed")
        .call();
    assert_refused(outcome, server.join().expect("server"));
}

#[test]
fn a_mutual_tls_server_admits_only_the_configured_identity() {
    let materials = external_materials();
    let (port, server) = serve_tls_once(public_server(&materials, true), NO_CONTENT);
    let tls = BlockingContractTls::external(
        std::slice::from_ref(&materials.root_pem),
        Some(materials.client_identity()),
    )
    .expect("tls");
    let response = tls_agent(port)
        .with_tls(tls)
        .post(&url(port))
        .expect("allowed")
        .send_bytes(b"{}")
        .unwrap_or_else(|error| panic!("response: {}", source_chain(&error)));
    assert_eq!(response.status(), 204);
    assert!(server.join().expect("server").request);

    let (port, server) = serve_tls_once(public_server(&materials, true), NO_CONTENT);
    let tls = BlockingContractTls::external(std::slice::from_ref(&materials.root_pem), None)
        .expect("tls");
    let outcome = tls_agent(port)
        .with_tls(tls)
        .post(&url(port))
        .expect("allowed")
        .send_bytes(b"{}");
    assert_refused(outcome, server.join().expect("server"));

    let stranger = external_materials();
    let (port, server) = serve_tls_once(public_server(&materials, true), NO_CONTENT);
    let tls = BlockingContractTls::external(
        std::slice::from_ref(&materials.root_pem),
        Some(stranger.client_identity()),
    )
    .expect("tls");
    let outcome = tls_agent(port)
        .with_tls(tls)
        .post(&url(port))
        .expect("allowed")
        .send_bytes(b"{}");
    assert_refused(outcome, server.join().expect("server"));
}

#[test]
fn malformed_tls_material_is_refused_at_construction() {
    let materials = external_materials();
    assert_eq!(
        BlockingContractTls::external(&["not a certificate".to_string()], None)
            .expect_err("no PEM certificate")
            .to_string(),
        "custom TLS root CA did not contain any PEM certificates"
    );
    let identity = ClientIdentityPem {
        cert_chain_pem: &materials.leaf_pem,
        private_key_pem: "not a key",
    };
    assert_eq!(
        BlockingContractTls::external(std::slice::from_ref(&materials.root_pem), Some(identity))
            .expect_err("no PEM key")
            .to_string(),
        "failed to parse mutual TLS client private key"
    );

    let sec1_label = materials.key_pem.replace("PRIVATE KEY", "EC PRIVATE KEY");
    let identity = ClientIdentityPem {
        cert_chain_pem: &materials.leaf_pem,
        private_key_pem: &sec1_label,
    };
    assert_eq!(
        BlockingContractTls::external(std::slice::from_ref(&materials.root_pem), Some(identity))
            .expect_err("a key that is not PKCS#8")
            .to_string(),
        "mutual TLS client private key is not PKCS#8"
    );

    let other = external_materials();
    let identity = ClientIdentityPem {
        cert_chain_pem: &materials.leaf_pem,
        private_key_pem: &other.key_pem,
    };
    let refusal =
        BlockingContractTls::external(std::slice::from_ref(&materials.root_pem), Some(identity))
            .expect_err("a key that is not the leaf's key")
            .to_string();
    assert!(
        refusal.starts_with("failed to build mutual TLS client identity: "),
        "{refusal}"
    );

    let chio = chio_materials();
    let refusal = BlockingContractTls::chio(
        std::slice::from_ref(&chio.root_pem),
        Some(materials.client_identity()),
    )
    .expect_err("a P-384 identity on the Chio profile")
    .to_string();
    assert!(
        refusal.starts_with("failed to build mutual TLS client identity: "),
        "{refusal}"
    );
}

#[test]
fn an_agent_refuses_a_trusted_certificate_issued_for_another_name() {
    let materials = external_materials_naming("wrong.example");
    let (port, server) = serve_tls_once(public_server(&materials, false), NO_CONTENT);
    let tls = BlockingContractTls::external(std::slice::from_ref(&materials.root_pem), None)
        .expect("tls");
    let outcome = tls_agent(port)
        .with_tls(tls)
        .get(&url(port))
        .expect("allowed")
        .call();
    assert_refused(outcome, server.join().expect("server"));
}

#[test]
fn an_external_agent_negotiates_a_hybrid_group() {
    let materials = external_materials();
    let (port, server) = serve_tls_once(public_server(&materials, false), NO_CONTENT);
    let tls = BlockingContractTls::external(std::slice::from_ref(&materials.root_pem), None)
        .expect("tls");
    let response = tls_agent(port)
        .with_tls(tls)
        .get(&url(port))
        .expect("allowed")
        .call()
        .unwrap_or_else(|error| panic!("response: {}", source_chain(&error)));
    assert_eq!(response.status(), 204);
    let served = server.join().expect("server");
    assert!(served.request);
    assert_eq!(served.group, Some(NamedGroup::X25519MLKEM768));
}

#[test]
fn an_external_agent_refuses_a_classical_only_server() {
    let materials = external_materials();
    let server = hand_built_server(
        &materials,
        CryptoProvider {
            kx_groups: vec![kx_group::X25519],
            ..aws_lc_rs::default_provider()
        },
        &[&chio_tls::rustls::version::TLS13],
    );
    let (port, server) = serve_tls_once(server, NO_CONTENT);
    let tls = BlockingContractTls::external(std::slice::from_ref(&materials.root_pem), None)
        .expect("tls");
    let outcome = tls_agent(port)
        .with_tls(tls)
        .get(&url(port))
        .expect("allowed")
        .call();
    assert_refused(outcome, server.join().expect("server"));
}

#[test]
fn an_external_agent_refuses_a_tls12_only_server() {
    let materials = external_materials();
    let server = hand_built_server(
        &materials,
        aws_lc_rs::default_provider(),
        &[&chio_tls::rustls::version::TLS12],
    );
    let (port, server) = serve_tls_once(server, NO_CONTENT);
    let tls = BlockingContractTls::external(std::slice::from_ref(&materials.root_pem), None)
        .expect("tls");
    let outcome = tls_agent(port)
        .with_tls(tls)
        .get(&url(port))
        .expect("allowed")
        .call();
    assert_refused(outcome, server.join().expect("server"));
}

#[test]
fn a_chio_agent_refuses_a_tls12_only_server() {
    let materials = external_materials();
    let server = hand_built_server(
        &materials,
        aws_lc_rs::default_provider(),
        &[&chio_tls::rustls::version::TLS12],
    );
    let (port, server) = serve_tls_once(server, NO_CONTENT);
    let tls =
        BlockingContractTls::chio(std::slice::from_ref(&materials.root_pem), None).expect("tls");
    let outcome = tls_agent(port)
        .with_tls(tls)
        .get(&url(port))
        .expect("allowed")
        .call();
    assert_refused(outcome, server.join().expect("server"));
}

#[test]
fn a_chio_agent_reaches_a_chio_profile_server() {
    let materials = chio_materials();
    let (port, server) = serve_tls_once(chio_profile_server(&materials, false), NO_CONTENT);
    let tls =
        BlockingContractTls::chio(std::slice::from_ref(&materials.root_pem), None).expect("tls");
    let response = tls_agent(port)
        .with_tls(tls)
        .get(&url(port))
        .expect("allowed")
        .call()
        .unwrap_or_else(|error| panic!("response: {}", source_chain(&error)));
    assert_eq!(response.status(), 204);
    let served = server.join().expect("server");
    assert!(served.request);
    assert_eq!(served.group, Some(NamedGroup::MLKEM1024));
}

#[test]
fn a_chio_agent_presents_its_identity_to_a_chio_server() {
    let materials = chio_materials();
    let (port, server) = serve_tls_once(chio_profile_server(&materials, true), NO_CONTENT);
    let tls = BlockingContractTls::chio(
        std::slice::from_ref(&materials.root_pem),
        Some(materials.client_identity()),
    )
    .expect("tls");
    let response = tls_agent(port)
        .with_tls(tls)
        .post(&url(port))
        .expect("allowed")
        .send_bytes(b"{}")
        .unwrap_or_else(|error| panic!("response: {}", source_chain(&error)));
    assert_eq!(response.status(), 204);
    assert!(server.join().expect("server").request);

    let (port, server) = serve_tls_once(chio_profile_server(&materials, true), NO_CONTENT);
    let tls =
        BlockingContractTls::chio(std::slice::from_ref(&materials.root_pem), None).expect("tls");
    let outcome = tls_agent(port)
        .with_tls(tls)
        .post(&url(port))
        .expect("allowed")
        .send_bytes(b"{}");
    assert_refused(outcome, server.join().expect("server"));
}

#[test]
fn a_chio_agent_refuses_an_external_profile_server() {
    // The agent trusts the server's root, so only the profile differs.
    let materials = external_materials();
    let (port, server) = serve_tls_once(public_server(&materials, false), NO_CONTENT);
    let tls =
        BlockingContractTls::chio(std::slice::from_ref(&materials.root_pem), None).expect("tls");
    let outcome = tls_agent(port)
        .with_tls(tls)
        .get(&url(port))
        .expect("allowed")
        .call();
    assert_refused(outcome, server.join().expect("server"));
}

#[test]
fn an_external_agent_refuses_a_chio_profile_server() {
    // The agent trusts the server's root, so only the profile differs.
    let materials = chio_materials();
    let (port, server) = serve_tls_once(chio_profile_server(&materials, false), NO_CONTENT);
    let tls = BlockingContractTls::external(std::slice::from_ref(&materials.root_pem), None)
        .expect("tls");
    let outcome = tls_agent(port)
        .with_tls(tls)
        .get(&url(port))
        .expect("allowed")
        .call();
    assert_refused(outcome, server.join().expect("server"));
}

#[test]
fn chio_trust_needs_at_least_one_root() {
    let refusal = BlockingContractTls::chio(&[], None).expect_err("no root");
    assert_eq!(
        refusal,
        InvalidTlsMaterial(
            "the Chio TLS profile needs at least one custom TLS root CA".to_string()
        )
    );
}

#[test]
fn a_tls_setting_carries_its_profile_provider_and_only_its_roots() {
    let chio = chio_materials();
    let tls = BlockingContractTls::chio(std::slice::from_ref(&chio.root_pem), None).expect("tls");
    assert_eq!(tls.profile(), Profile::Chio);
    let config = ureq_tls_config(&tls);
    assert_eq!(config.provider(), TlsProvider::Rustls);
    assert!(!config.disable_verification());
    let provider = config
        .unversioned_rustls_crypto_provider()
        .as_ref()
        .expect("an explicit provider");
    let groups: Vec<NamedGroup> = provider
        .kx_groups
        .iter()
        .map(|group| group.name())
        .collect();
    assert_eq!(groups, Profile::Chio.key_exchange_groups());
    assert!(provider
        .cipher_suites
        .iter()
        .all(|suite| suite.version().version == ProtocolVersion::TLSv1_3));
    match config.root_certs() {
        RootCerts::Specific(roots) => {
            assert_eq!(roots.len(), 1, "the Chio profile trusts its roots alone");
            assert_eq!(roots[0].der(), chio.root_der.as_ref());
        }
        _ => panic!("the Chio profile must name its roots"),
    }

    let external = external_materials();
    let tls =
        BlockingContractTls::external(std::slice::from_ref(&external.root_pem), None).expect("tls");
    assert_eq!(tls.profile(), Profile::External);
    let config = ureq_tls_config(&tls);
    let provider = config
        .unversioned_rustls_crypto_provider()
        .as_ref()
        .expect("an explicit provider");
    let groups: Vec<NamedGroup> = provider
        .kx_groups
        .iter()
        .map(|group| group.name())
        .collect();
    assert_eq!(groups, Profile::External.key_exchange_groups());
    assert!(provider
        .cipher_suites
        .iter()
        .all(|suite| suite.version().version == ProtocolVersion::TLSv1_3));
    match config.root_certs() {
        RootCerts::Specific(roots) => {
            assert!(roots.len() > 1, "the Mozilla roots are trusted too");
            assert!(roots
                .iter()
                .any(|root| root.der() == external.root_der.as_ref()));
        }
        _ => panic!("the External profile must name its roots"),
    }
}

#[test]
fn an_agent_without_explicit_tls_is_external() {
    let materials = external_materials();
    let (port, server) = serve_tls_once(public_server(&materials, false), NO_CONTENT);
    let agent = tls_agent(port);
    assert_eq!(agent.tls.profile(), Profile::External);
    let outcome = agent.get(&url(port)).expect("allowed").call();
    let refusal = outcome.as_ref().map(|_| ()).expect_err("an unknown root");
    let message = refusal.to_string();
    let hint = "add the issuing CA with CHIO_TLS_EXTRA_ROOTS=";
    assert!(
        message.starts_with("urn:chio:error:transport:http-failed; ")
            && message.contains(hint)
            && message.contains("Mozilla root set"),
        "an unknown root must carry the operator hint: {message} ({})",
        source_chain(refusal)
    );
    assert_refused(outcome, server.join().expect("server"));
}

#[test]
fn a_refusal_that_is_not_an_unknown_root_carries_no_hint() {
    let materials = external_materials_naming("wrong.example");
    let (port, server) = serve_tls_once(public_server(&materials, false), NO_CONTENT);
    let tls = BlockingContractTls::external(std::slice::from_ref(&materials.root_pem), None)
        .expect("tls");
    let outcome = tls_agent(port)
        .with_tls(tls)
        .get(&url(port))
        .expect("allowed")
        .call();
    let message = outcome
        .as_ref()
        .map(|_| ())
        .expect_err("wrong name")
        .to_string();
    assert_eq!(message, "urn:chio:error:transport:http-failed");
    assert_refused(outcome, server.join().expect("server"));
}

#[test]
fn an_agent_never_falls_back_to_plaintext() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("address").port();
    let plaintext = thread::spawn(move || {
        let (mut tcp, _) = listener.accept().expect("accept");
        tcp.set_read_timeout(Some(REQUEST_READ_TIMEOUT))
            .expect("read timeout");
        let mut first = vec![0_u8; 1024];
        let read = tcp.read(&mut first).expect("read");
        first.truncate(read);
        // Answer in plaintext at once. The agent must treat this as a broken
        // TLS peer, not as an HTTP response. It may already have closed the
        // socket, so a failed write is not a test failure.
        let _ =
            tcp.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        first
    });
    let materials = external_materials();
    let tls = BlockingContractTls::external(std::slice::from_ref(&materials.root_pem), None)
        .expect("tls");
    let outcome = tls_agent(port)
        .with_tls(tls)
        .get(&url(port))
        .expect("allowed")
        .call();
    let refusal = outcome.expect_err("a plaintext answer to TLS is refused");
    assert!(
        matches!(refusal, HttpEgressError::Transport(_)),
        "{}",
        source_chain(&refusal)
    );
    let first = plaintext.join().expect("server");
    // The first byte is a TLS handshake record, never an HTTP request line.
    assert_eq!(first.first(), Some(&0x16), "{first:?}");
    assert!(!first.starts_with(b"GET "));
}

#[test]
fn a_redirect_status_is_returned_unfollowed_over_tls() {
    let materials = external_materials();
    let (port, server) = serve_tls_once(
        public_server(&materials, false),
        b"HTTP/1.1 302 Found\r\nLocation: https://elsewhere.example/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );
    let tls = BlockingContractTls::external(std::slice::from_ref(&materials.root_pem), None)
        .expect("tls");
    let response = tls_agent(port)
        .with_tls(tls)
        .get(&url(port))
        .expect("allowed")
        .call()
        .unwrap_or_else(|error| panic!("response: {}", source_chain(&error)));
    assert_eq!(response.status(), 302);
    assert_eq!(
        response.header("location"),
        Some("https://elsewhere.example/")
    );
    assert!(server.join().expect("server").request);
}

#[test]
fn an_error_status_is_returned_with_its_body() {
    let materials = external_materials();
    let (port, server) = serve_tls_once(
        public_server(&materials, false),
        b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 6\r\nConnection: close\r\n\r\nbroken",
    );
    let tls = BlockingContractTls::external(std::slice::from_ref(&materials.root_pem), None)
        .expect("tls");
    let response = tls_agent(port)
        .with_tls(tls)
        .get(&url(port))
        .expect("allowed")
        .call()
        .unwrap_or_else(|error| panic!("response: {}", source_chain(&error)));
    assert_eq!(response.status(), 500);
    assert_eq!(response.body(), b"broken");
    assert!(server.join().expect("server").request);
}

#[test]
fn query_pairs_are_appended_and_the_fragment_is_dropped() {
    assert_eq!(
        request_uri(
            "https://localhost:8443/path?a=1#fragment",
            &[("b".to_string(), "two words".to_string())]
        )
        .expect("uri"),
        "https://localhost:8443/path?a=1&b=two+words"
    );
    assert_eq!(
        request_uri("https://localhost:8443/path", &[]).expect("uri"),
        "https://localhost:8443/path"
    );
}
