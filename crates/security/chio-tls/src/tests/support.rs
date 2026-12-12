//! Test PKI and an in-memory handshake pump. No sockets.

use std::ops::DerefMut;
use std::sync::Arc;

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SignatureAlgorithm,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, ConnectionCommon, ServerConfig, ServerConnection};

pub(super) type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

/// A root and one leaf issued by it, with the leaf's private key.
pub(super) struct TestChain {
    pub(super) root: CertificateDer<'static>,
    pub(super) leaf: CertificateDer<'static>,
    pub(super) key: PrivateKeyDer<'static>,
}

/// A test CA that can issue more than one leaf.
pub(super) struct TestCa {
    params: CertificateParams,
    key: KeyPair,
    pub(super) root: CertificateDer<'static>,
    pub(super) root_pem: String,
}

impl TestCa {
    pub(super) fn new(algorithm: &'static SignatureAlgorithm) -> TestResult<Self> {
        let key = KeyPair::generate_for(algorithm)?;
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        params
            .distinguished_name
            .push(DnType::CommonName, "chio-tls test root");
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let certificate = params.self_signed(&key)?;
        let root = certificate.der().clone();
        let root_pem = certificate.pem();
        Ok(Self {
            params,
            key,
            root,
            root_pem,
        })
    }

    /// A leaf for `names`, with a fresh key of `algorithm`, usable for server
    /// and client authentication.
    pub(super) fn leaf(
        &self,
        algorithm: &'static SignatureAlgorithm,
        names: &[&str],
    ) -> TestResult<(CertificateDer<'static>, PrivateKeyDer<'static>)> {
        let leaf_key = KeyPair::generate_for(algorithm)?;
        let mut params = CertificateParams::new(
            names
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<_>>(),
        )?;
        params
            .distinguished_name
            .push(DnType::CommonName, "chio-tls test leaf");
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let issuer = Issuer::from_params(&self.params, &self.key);
        let leaf = params.signed_by(&leaf_key, &issuer)?.der().clone();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
        Ok((leaf, key))
    }

    pub(super) fn chain(
        &self,
        algorithm: &'static SignatureAlgorithm,
        names: &[&str],
    ) -> TestResult<TestChain> {
        let (leaf, key) = self.leaf(algorithm, names)?;
        Ok(TestChain {
            root: self.root.clone(),
            leaf,
            key,
        })
    }
}

/// An ML-DSA-87 root and an ML-DSA-87 leaf.
pub(super) fn ml_dsa_root_and_leaf(names: &[&str]) -> TestResult<TestChain> {
    TestCa::new(&rcgen::PKCS_ML_DSA_87)?.chain(&rcgen::PKCS_ML_DSA_87, names)
}

/// An ML-DSA-65 root and an ML-DSA-65 leaf.
pub(super) fn ml_dsa_65_root_and_leaf(names: &[&str]) -> TestResult<TestChain> {
    TestCa::new(&rcgen::PKCS_ML_DSA_65)?.chain(&rcgen::PKCS_ML_DSA_65, names)
}

/// A P-384 root and a P-384 leaf.
pub(super) fn p384_root_and_leaf(names: &[&str]) -> TestResult<TestChain> {
    TestCa::new(&rcgen::PKCS_ECDSA_P384_SHA384)?.chain(&rcgen::PKCS_ECDSA_P384_SHA384, names)
}

const MAX_ROUNDS: usize = 32;

/// Run a handshake in memory. Returns the first error either side raises.
pub(super) fn handshake(
    client: ClientConfig,
    server: ServerConfig,
    name: &str,
) -> Result<(ClientConnection, ServerConnection), rustls::Error> {
    let server_name = ServerName::try_from(name.to_owned())
        .map_err(|_| rustls::Error::General("invalid test server name".to_owned()))?;
    let mut client = ClientConnection::new(Arc::new(client), server_name)?;
    let mut server = ServerConnection::new(Arc::new(server))?;
    for _ in 0..MAX_ROUNDS {
        let to_server = transfer(&mut client, &mut server)?;
        let to_client = transfer(&mut server, &mut client)?;
        let done = !client.is_handshaking()
            && !server.is_handshaking()
            && !client.wants_write()
            && !server.wants_write();
        if done {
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

/// Move every pending TLS byte from `from` to `to` and let `to` process it.
/// A server flight with ML-DSA-87 certificates is about 20 KB, more than one
/// `read_tls` call takes, so the reader drains the whole buffer.
fn transfer<A, B, DA, DB>(from: &mut A, to: &mut B) -> Result<usize, rustls::Error>
where
    A: DerefMut<Target = ConnectionCommon<DA>>,
    B: DerefMut<Target = ConnectionCommon<DB>>,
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
