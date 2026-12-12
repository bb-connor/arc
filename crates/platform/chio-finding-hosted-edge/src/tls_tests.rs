//! Handshake-level tests of the hosted edge's TLS configuration. Everything
//! runs in memory: no sockets, no clock other than the system time.

use super::*;
use base64::Engine as _;
use rcgen::{
    generate_simple_self_signed, BasicConstraints, CertificateParams, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose,
};
use rustls::crypto::aws_lc_rs::kx_group;
use rustls::{ClientConfig, ClientConnection, ServerConnection};
use std::ops::DerefMut;
use std::os::unix::fs::PermissionsExt as _;
use std::time::{SystemTime, UNIX_EPOCH};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const ENDPOINT: &str = "https://market.example";
const HOST: &str = "market.example";

fn now() -> TestResult<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn pem(label: &str, der: &[u8]) -> TestResult<String> {
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in encoded.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line)?);
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    Ok(out)
}

fn write(path: &Path, contents: &str, mode: u32) -> TestResult {
    std::fs::write(path, contents)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    Ok(())
}

/// A P-384 certificate authority that issues leaves.
struct Ca {
    params: CertificateParams,
    key: KeyPair,
    certificate: rcgen::Certificate,
}

impl Ca {
    fn new(name: &str) -> TestResult<Self> {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)?;
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let certificate = params.self_signed(&key)?;
        Ok(Self {
            params,
            key,
            certificate,
        })
    }

    fn root_der(&self) -> CertificateDer<'static> {
        self.certificate.der().clone()
    }

    /// A P-384 leaf for `names` with one extended key usage.
    fn issue(
        &self,
        names: &[&str],
        usage: ExtendedKeyUsagePurpose,
    ) -> TestResult<(rcgen::Certificate, KeyPair)> {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)?;
        let mut params = CertificateParams::new(
            names
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<_>>(),
        )?;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![usage];
        let certificate = params.signed_by(&key, &Issuer::from_params(&self.params, &self.key))?;
        Ok((certificate, key))
    }

    /// A client identity issued by this CA.
    fn client_identity(&self) -> TestResult<chio_tls::Identity> {
        let (certificate, key) =
            self.issue(&["client.example"], ExtendedKeyUsagePurpose::ClientAuth)?;
        Ok(chio_tls::Identity::new(
            vec![certificate.der().clone()],
            PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )?)
    }
}

/// Server material for `market.example` under `server_ca`: the leaf and root
/// as the chain, an owner-only key, and the client CA when one is given.
fn write_server(
    directory: &Path,
    server_ca: &Ca,
    client_ca: Option<&Ca>,
) -> TestResult<HostedTlsConfig> {
    let (leaf, key) = server_ca.issue(&[HOST], ExtendedKeyUsagePurpose::ServerAuth)?;
    let certificate_chain_path = directory.join("chain.pem");
    let private_key_path = directory.join("key.pem");
    write(
        &certificate_chain_path,
        &format!("{}{}", leaf.pem(), server_ca.certificate.pem()),
        0o644,
    )?;
    write(&private_key_path, &key.serialize_pem(), 0o600)?;
    let client_ca_path = match client_ca {
        Some(ca) => {
            let path = directory.join("client-ca.pem");
            write(&path, &ca.certificate.pem(), 0o644)?;
            Some(path)
        }
        None => None,
    };
    Ok(HostedTlsConfig {
        public_endpoint: ENDPOINT.to_owned(),
        certificate_chain_path,
        private_key_path,
        require_client_certificate: client_ca_path.is_some(),
        client_ca_path,
        minimum_remaining_validity_secs: 300,
    })
}

fn external_client(
    server_root: CertificateDer<'static>,
    identity: Option<chio_tls::Identity>,
) -> TestResult<ClientConfig> {
    let trust = chio_tls::ExternalTrust::web_pki_with(vec![server_root])?;
    Ok(chio_tls::external_client(&trust, identity, &ALPN)?)
}

/// A TLS 1.3 client outside both profiles: classical groups only.
fn classical_client(server_root: CertificateDer<'static>) -> TestResult<ClientConfig> {
    let provider = rustls::crypto::CryptoProvider {
        kx_groups: vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1],
        ..(*chio_tls::Profile::External.provider()?).clone()
    };
    let mut roots = rustls::RootCertStore::empty();
    roots.add(server_root)?;
    Ok(ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

/// Run a handshake in memory. Returns the first error either side raises.
fn handshake(
    client: ClientConfig,
    server: Arc<ServerConfig>,
) -> Result<(ClientConnection, ServerConnection), rustls::Error> {
    let name = ServerName::try_from(HOST)
        .map_err(|_| rustls::Error::General("invalid test name".to_owned()))?;
    let mut client = ClientConnection::new(Arc::new(client), name)?;
    let mut server = ServerConnection::new(server)?;
    for _ in 0..32 {
        let to_server = transfer(&mut client, &mut server)?;
        let to_client = transfer(&mut server, &mut client)?;
        if !client.is_handshaking()
            && !server.is_handshaking()
            && !client.wants_write()
            && !server.wants_write()
        {
            return Ok((client, server));
        }
        if to_server == 0 && to_client == 0 {
            return Err(rustls::Error::General("test handshake stalled".to_owned()));
        }
    }
    Err(rustls::Error::General(
        "test handshake did not finish".to_owned(),
    ))
}

fn transfer<A, B, DA, DB>(from: &mut A, to: &mut B) -> Result<usize, rustls::Error>
where
    A: DerefMut<Target = rustls::ConnectionCommon<DA>>,
    B: DerefMut<Target = rustls::ConnectionCommon<DB>>,
{
    let mut buffer = Vec::new();
    while from.wants_write() {
        let written = from
            .write_tls(&mut buffer)
            .map_err(|error| rustls::Error::General(error.to_string()))?;
        if written == 0 {
            break;
        }
    }
    let mut rest: &[u8] = &buffer;
    while !rest.is_empty() {
        let read = to
            .read_tls(&mut rest)
            .map_err(|error| rustls::Error::General(error.to_string()))?;
        to.process_new_packets()?;
        if read == 0 {
            break;
        }
    }
    Ok(buffer.len())
}

fn no_common_group(result: &Result<(ClientConnection, ServerConnection), rustls::Error>) -> bool {
    matches!(
        result,
        Err(
            rustls::Error::PeerIncompatible(rustls::PeerIncompatible::NoKxGroupsInCommon)
                | rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure)
        )
    )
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
    let host = HOST.as_bytes();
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

#[test]
fn self_signed_certificate_with_a_corrupted_signature_is_refused() -> TestResult {
    let directory = tempfile::tempdir()?;
    let certified = generate_simple_self_signed([HOST.to_owned()])?;
    let mut der = certified.cert.der().to_vec();
    let certificate_chain_path = directory.path().join("certificate.pem");
    let private_key_path = directory.path().join("private-key.pem");
    write(
        &private_key_path,
        &certified.signing_key.serialize_pem(),
        0o600,
    )?;
    write(&certificate_chain_path, &pem("CERTIFICATE", &der)?, 0o644)?;
    let config = HostedTlsConfig {
        public_endpoint: ENDPOINT.to_owned(),
        certificate_chain_path: certificate_chain_path.clone(),
        private_key_path,
        client_ca_path: None,
        require_client_certificate: false,
        minimum_remaining_validity_secs: 300,
    };
    HostedTlsState::load(config.clone(), now()?)?;
    // The signature value is the last field of the certificate. Flipping its
    // final byte keeps the DER well formed and the signature invalid.
    let last = der.last_mut().ok_or("empty certificate")?;
    *last ^= 0x01;
    write(&certificate_chain_path, &pem("CERTIFICATE", &der)?, 0o644)?;
    assert!(
        matches!(
            HostedTlsState::load(config, now()?),
            Err(HostedEdgeError::Configuration)
        ),
        "a self-signed certificate with a corrupted signature loaded"
    );
    Ok(())
}

#[test]
fn loaded_server_config_is_the_external_profile() -> TestResult {
    let directory = tempfile::tempdir()?;
    let state = HostedTlsState::load(
        write_server(directory.path(), &Ca::new("server root")?, None)?,
        now()?,
    )?;
    let config = state.server_config();
    chio_tls::ensure_server_profile(&config, chio_tls::Profile::External)?;
    assert!(matches!(
        chio_tls::ensure_server_profile(&config, chio_tls::Profile::Chio),
        Err(chio_tls::TlsError::ProfileMismatch { .. })
    ));
    assert_eq!(
        config.alpn_protocols,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    );
    Ok(())
}

#[test]
fn external_client_negotiates_a_hybrid_group() -> TestResult {
    let directory = tempfile::tempdir()?;
    let server_ca = Ca::new("server root")?;
    let state = HostedTlsState::load(write_server(directory.path(), &server_ca, None)?, now()?)?;
    let (client, server) = handshake(
        external_client(server_ca.root_der(), None)?,
        state.server_config(),
    )?;
    chio_tls::ensure_negotiated(&client, chio_tls::Profile::External)?;
    chio_tls::ensure_negotiated(&server, chio_tls::Profile::External)?;
    assert_eq!(
        client
            .negotiated_key_exchange_group()
            .map(|group| group.name()),
        Some(rustls::NamedGroup::X25519MLKEM768)
    );
    Ok(())
}

#[test]
fn classical_only_and_chio_profile_clients_are_refused() -> TestResult {
    let directory = tempfile::tempdir()?;
    let server_ca = Ca::new("server root")?;
    let state = HostedTlsState::load(write_server(directory.path(), &server_ca, None)?, now()?)?;
    let result = handshake(
        classical_client(server_ca.root_der())?,
        state.server_config(),
    );
    assert!(
        no_common_group(&result),
        "classical client: {:?}",
        result.err()
    );
    let chio = chio_tls::chio_client(
        &chio_tls::ChioTrust::from_roots(vec![server_ca.root_der()])?,
        None,
        &ALPN,
    )?;
    let result = handshake(chio, state.server_config());
    assert!(no_common_group(&result), "Chio client: {:?}", result.err());
    Ok(())
}

#[test]
fn tls12_only_client_hello_is_refused_with_a_protocol_version_alert() -> TestResult {
    let directory = tempfile::tempdir()?;
    let state = HostedTlsState::load(
        write_server(directory.path(), &Ca::new("server root")?, None)?,
        now()?,
    )?;
    let mut server = ServerConnection::new(state.server_config())?;
    let hello = tls12_only_client_hello()?;
    server.read_tls(&mut hello.as_slice())?;
    assert!(matches!(
        server.process_new_packets(),
        Err(rustls::Error::PeerIncompatible(_))
    ));
    let mut reply = Vec::new();
    while server.wants_write() {
        if server.write_tls(&mut reply)? == 0 {
            break;
        }
    }
    // Alert record, fatal level, protocol_version (70). No ServerHello.
    assert_eq!(
        reply.first(),
        Some(&0x15),
        "reply is not an alert: {reply:?}"
    );
    assert_eq!(reply.get(5..7), Some([2_u8, 70].as_slice()), "{reply:?}");
    Ok(())
}

#[test]
fn required_client_certificate_refuses_anonymous_client() -> TestResult {
    let directory = tempfile::tempdir()?;
    let server_ca = Ca::new("server root")?;
    let client_ca = Ca::new("client root")?;
    let state = HostedTlsState::load(
        write_server(directory.path(), &server_ca, Some(&client_ca))?,
        now()?,
    )?;
    let anonymous = handshake(
        external_client(server_ca.root_der(), None)?,
        state.server_config(),
    );
    assert!(
        matches!(
            anonymous,
            Err(rustls::Error::NoCertificatesPresented
                | rustls::Error::AlertReceived(rustls::AlertDescription::CertificateRequired))
        ),
        "anonymous client: {:?}",
        anonymous.err()
    );
    let (_, server) = handshake(
        external_client(server_ca.root_der(), Some(client_ca.client_identity()?))?,
        state.server_config(),
    )?;
    assert_eq!(server.peer_certificates().map(<[_]>::len), Some(1));
    chio_tls::ensure_negotiated(&server, chio_tls::Profile::External)?;
    Ok(())
}

#[test]
fn client_certificate_outside_the_client_ca_is_refused() -> TestResult {
    let directory = tempfile::tempdir()?;
    let server_ca = Ca::new("server root")?;
    let client_ca = Ca::new("client root")?;
    let unrelated = Ca::new("unrelated root")?;
    let state = HostedTlsState::load(
        write_server(directory.path(), &server_ca, Some(&client_ca))?,
        now()?,
    )?;
    let result = handshake(
        external_client(server_ca.root_der(), Some(unrelated.client_identity()?))?,
        state.server_config(),
    );
    assert!(
        matches!(
            result,
            Err(
                rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer)
                    | rustls::Error::AlertReceived(rustls::AlertDescription::UnknownCA)
            )
        ),
        "foreign client certificate: {:?}",
        result.err()
    );
    Ok(())
}

#[test]
fn missing_tls_files_refuse_to_start() -> TestResult {
    let directory = tempfile::tempdir()?;
    let config = write_server(directory.path(), &Ca::new("server root")?, None)?;
    let missing_chain = HostedTlsConfig {
        certificate_chain_path: directory.path().join("absent-chain.pem"),
        ..config.clone()
    };
    assert!(matches!(
        HostedTlsState::load(missing_chain, now()?),
        Err(HostedEdgeError::Configuration)
    ));
    let missing_key = HostedTlsConfig {
        private_key_path: directory.path().join("absent-key.pem"),
        ..config
    };
    assert!(matches!(
        HostedTlsState::load(missing_key, now()?),
        Err(HostedEdgeError::Configuration)
    ));
    Ok(())
}
