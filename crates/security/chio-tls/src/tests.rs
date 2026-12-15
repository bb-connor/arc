mod support;

use std::sync::Arc;

use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::CertificateDer;
use rustls::{
    CertificateError, CipherSuite, ClientConfig, HandshakeKind, NamedGroup, RootCertStore,
    ServerConfig, SignatureScheme, SupportedCipherSuite,
};

use std::io::Write;
use std::path::Path;

use sha2::{Digest, Sha256};

use super::*;
use crate::trust::{extra_roots_from_path, extra_roots_from_setting};
use support::{
    handshake, ml_dsa_65_root_and_leaf, ml_dsa_root_and_leaf, p384_root_and_leaf, TestCa,
    TestResult,
};

const NAME: &str = "localhost";

fn group_names(provider: &CryptoProvider) -> Vec<NamedGroup> {
    provider
        .kx_groups
        .iter()
        .map(|group| group.name())
        .collect()
}

/// A TLS 1.3 client on `provider` that trusts `root`, built without this
/// crate.
fn hand_built_client(
    provider: CryptoProvider,
    root: &CertificateDer<'static>,
) -> TestResult<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(root.clone())?;
    Ok(ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

/// A TLS 1.3 server on `provider` with `chain` and `key`, built without this
/// crate.
fn hand_built_server(
    provider: CryptoProvider,
    chain: Vec<CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
) -> TestResult<ServerConfig> {
    Ok(ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(chain, key)?)
}

fn classical_only_provider() -> CryptoProvider {
    CryptoProvider {
        kx_groups: vec![kx_group::X25519, kx_group::SECP384R1],
        ..aws_lc_rs::default_provider()
    }
}

fn is_refusal(error: &rustls::Error) -> bool {
    matches!(
        error,
        rustls::Error::PeerIncompatible(_) | rustls::Error::AlertReceived(_)
    )
}

#[test]
fn chio_provider_is_mlkem1024_aes256_ml_dsa_87_only() -> TestResult<()> {
    let provider = Profile::Chio.provider()?;
    assert_eq!(group_names(&provider), vec![NamedGroup::MLKEM1024]);
    let suites: Vec<CipherSuite> = provider.cipher_suites.iter().map(|s| s.suite()).collect();
    assert_eq!(suites, vec![CipherSuite::TLS13_AES_256_GCM_SHA384]);
    let schemes: Vec<SignatureScheme> = provider
        .signature_verification_algorithms
        .mapping
        .iter()
        .map(|(scheme, _)| *scheme)
        .collect();
    assert_eq!(schemes, vec![SignatureScheme::ML_DSA_87]);
    Ok(())
}

#[test]
fn external_provider_is_two_hybrid_groups_and_tls13_suites() -> TestResult<()> {
    let provider = Profile::External.provider()?;
    assert_eq!(
        group_names(&provider),
        vec![NamedGroup::X25519MLKEM768, NamedGroup::secp384r1MLKEM1024]
    );
    assert!(!provider.cipher_suites.is_empty());
    assert!(provider
        .cipher_suites
        .iter()
        .all(|suite| matches!(suite, SupportedCipherSuite::Tls13(_))));
    Ok(())
}

#[test]
fn chio_handshake_negotiates_mlkem1024_and_passes_ensure_negotiated() -> TestResult<()> {
    let chain = ml_dsa_root_and_leaf(&[NAME])?;
    let server = chio_server(
        Identity::new(vec![chain.leaf], chain.key)?,
        ClientAuth::None,
        &[],
    )?;
    let client = chio_client(&ChioTrust::from_roots(vec![chain.root])?, None, &[])?;
    let (client, server) = handshake(client, server, NAME)?;
    ensure_negotiated(&client, Profile::Chio)?;
    ensure_negotiated(&server, Profile::Chio)?;
    assert_eq!(
        client.negotiated_cipher_suite().map(|suite| suite.suite()),
        Some(CipherSuite::TLS13_AES_256_GCM_SHA384)
    );
    assert_eq!(
        client
            .negotiated_key_exchange_group()
            .map(|group| group.name()),
        Some(NamedGroup::MLKEM1024)
    );
    Ok(())
}

#[test]
fn chio_server_refuses_stock_rustls_client() -> TestResult<()> {
    let chain = ml_dsa_root_and_leaf(&[NAME])?;
    let server = chio_server(
        Identity::new(vec![chain.leaf], chain.key)?,
        ClientAuth::None,
        &[],
    )?;
    let client = hand_built_client(aws_lc_rs::default_provider(), &chain.root)?;
    let error = match handshake(client, server, NAME) {
        Ok(_) => return Err("a stock client reached a Chio server".into()),
        Err(error) => error,
    };
    assert!(is_refusal(&error), "unexpected error: {error:?}");
    Ok(())
}

/// Sends a key share for the first group only, so a server that accepts only
/// a later group must ask for it with a HelloRetryRequest.
#[derive(Debug)]
struct FirstGroupShareOnly;

impl rustls::client::KeyShareSelector for FirstGroupShareOnly {
    fn select_key_shares(
        &self,
        _hint: Option<usize>,
        _supported: &[&'static dyn rustls::crypto::SupportedKxGroup],
    ) -> rustls::client::KeyShareSelection {
        rustls::client::KeyShareSelection::new().with(0)
    }
}

#[test]
fn chio_server_moves_x25519_first_client_to_mlkem1024_by_hello_retry() -> TestResult<()> {
    // The client offers [X25519, MLKEM1024] and sends only an X25519 key
    // share. The Chio server has only MLKEM1024, so the one way to finish is a
    // HelloRetryRequest for MLKEM1024. This pins that path.
    let chain = ml_dsa_root_and_leaf(&[NAME])?;
    let server = chio_server(
        Identity::new(vec![chain.leaf], chain.key)?,
        ClientAuth::None,
        &[],
    )?;
    let mut client = hand_built_client(
        CryptoProvider {
            kx_groups: vec![kx_group::X25519, kx_group::MLKEM1024],
            ..aws_lc_rs::default_provider()
        },
        &chain.root,
    )?;
    // The default selector would also send an MLKEM1024 share.
    client.kx_selector = &FirstGroupShareOnly;
    let (client, server) = handshake(client, server, NAME)?;
    assert_eq!(
        client.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
    assert_eq!(
        server.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
    ensure_negotiated(&client, Profile::Chio)?;
    ensure_negotiated(&server, Profile::Chio)?;
    assert_eq!(
        client
            .negotiated_key_exchange_group()
            .map(|group| group.name()),
        Some(NamedGroup::MLKEM1024)
    );
    Ok(())
}

#[test]
fn public_server_accepts_secp384r1mlkem1024_only_client_without_retry() -> TestResult<()> {
    // The public server prefers X25519MLKEM768. A client that offers and
    // shares only secp384r1MLKEM1024 finishes on that group in one round.
    let chain = p384_root_and_leaf(&[NAME])?;
    let server = public_server(
        Identity::new(vec![chain.leaf], chain.key)?,
        ClientAuth::None,
        &[],
    )?;
    let client = hand_built_client(
        CryptoProvider {
            kx_groups: vec![kx_group::SECP384R1MLKEM1024],
            ..aws_lc_rs::default_provider()
        },
        &chain.root,
    )?;
    let (client, server) = handshake(client, server, NAME)?;
    assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
    ensure_negotiated(&client, Profile::External)?;
    ensure_negotiated(&server, Profile::External)?;
    assert_eq!(
        server
            .negotiated_key_exchange_group()
            .map(|group| group.name()),
        Some(NamedGroup::secp384r1MLKEM1024)
    );
    Ok(())
}

#[test]
fn chio_server_refuses_x25519_only_client() -> TestResult<()> {
    let chain = ml_dsa_root_and_leaf(&[NAME])?;
    let server = chio_server(
        Identity::new(vec![chain.leaf], chain.key)?,
        ClientAuth::None,
        &[],
    )?;
    let client = hand_built_client(
        CryptoProvider {
            kx_groups: vec![kx_group::X25519],
            ..aws_lc_rs::default_provider()
        },
        &chain.root,
    )?;
    let error = match handshake(client, server, NAME) {
        Ok(_) => return Err("an X25519-only client reached a Chio server".into()),
        Err(error) => error,
    };
    assert!(is_refusal(&error), "unexpected error: {error:?}");
    Ok(())
}

#[test]
fn chio_client_refuses_external_profile_server() -> TestResult<()> {
    let chain = p384_root_and_leaf(&[NAME])?;
    let server = public_server(
        Identity::new(vec![chain.leaf], chain.key)?,
        ClientAuth::None,
        &[],
    )?;
    let client = chio_client(&ChioTrust::from_roots(vec![chain.root])?, None, &[])?;
    let error = match handshake(client, server, NAME) {
        Ok(_) => return Err("a Chio client reached an External server".into()),
        Err(error) => error,
    };
    assert!(is_refusal(&error), "unexpected error: {error:?}");
    Ok(())
}

#[test]
fn chio_server_refuses_p384_private_key() -> TestResult<()> {
    let chain = p384_root_and_leaf(&[NAME])?;
    let result = chio_server(
        Identity::new(vec![chain.leaf], chain.key)?,
        ClientAuth::None,
        &[],
    );
    assert!(
        matches!(result, Err(TlsError::Config(rustls::Error::General(_)))),
        "unexpected result: {result:?}"
    );
    Ok(())
}

#[test]
fn chio_client_refuses_ml_dsa_65_chain() -> TestResult<()> {
    let chain = ml_dsa_65_root_and_leaf(&[NAME])?;
    let server = hand_built_server(
        CryptoProvider {
            kx_groups: vec![kx_group::MLKEM1024],
            ..aws_lc_rs::default_provider()
        },
        vec![chain.leaf],
        chain.key,
    )?;
    let client = chio_client(&ChioTrust::from_roots(vec![chain.root])?, None, &[])?;
    let error = match handshake(client, server, NAME) {
        Ok(_) => return Err("a Chio client accepted an ML-DSA-65 chain".into()),
        Err(error) => error,
    };
    assert!(
        matches!(
            error,
            rustls::Error::InvalidCertificate(_)
                | rustls::Error::PeerIncompatible(_)
                | rustls::Error::AlertReceived(_)
        ),
        "unexpected error: {error:?}"
    );
    Ok(())
}

#[test]
fn chio_leaf_pin_accepts_the_pinned_leaf_and_refuses_a_sibling() -> TestResult<()> {
    let ca = TestCa::new(&rcgen::PKCS_ML_DSA_87)?;
    let (first, first_key) = ca.leaf(&rcgen::PKCS_ML_DSA_87, &[NAME])?;
    let (second, second_key) = ca.leaf(&rcgen::PKCS_ML_DSA_87, &[NAME])?;
    let trust = ChioTrust::from_roots(vec![ca.root.clone()])?.with_leaf_pin(leaf_sha256(&first));

    let server = chio_server(
        Identity::new(vec![first], first_key)?,
        ClientAuth::None,
        &[],
    )?;
    let client = chio_client(&trust, None, &[])?;
    let (client, _server) = handshake(client, server, NAME)?;
    ensure_negotiated(&client, Profile::Chio)?;

    let server = chio_server(
        Identity::new(vec![second], second_key)?,
        ClientAuth::None,
        &[],
    )?;
    let client = chio_client(&trust, None, &[])?;
    let error = match handshake(client, server, NAME) {
        Ok(_) => return Err("a pinned client accepted a sibling leaf".into()),
        Err(error) => error,
    };
    assert!(
        matches!(
            error,
            rustls::Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
        ),
        "unexpected error: {error:?}"
    );
    Ok(())
}

/// Serves one fixed certified key, with no check that the key matches the
/// leaf. Stands in for a server that holds a pinned certificate but not its
/// private key.
#[derive(Debug)]
struct FixedCertifiedKey(Arc<rustls::sign::CertifiedKey>);

impl rustls::server::ResolvesServerCert for FixedCertifiedKey {
    fn resolve(
        &self,
        _client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.0.clone())
    }
}

#[test]
fn chio_leaf_pin_still_verifies_certificate_verify() -> TestResult<()> {
    // The pinned leaf is presented, but CertificateVerify is signed with
    // another ML-DSA-87 key. The pin must not stand in for the handshake
    // signature check.
    let pinned = ml_dsa_root_and_leaf(&[NAME])?;
    let impostor = ml_dsa_root_and_leaf(&[NAME])?;
    let provider = Profile::Chio.provider()?;
    let wrong_key = provider.key_provider.load_private_key(impostor.key)?;
    let certified = rustls::sign::CertifiedKey::new(vec![pinned.leaf.clone()], wrong_key);
    let server = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(FixedCertifiedKey(Arc::new(certified))));
    let trust =
        ChioTrust::from_roots(vec![pinned.root.clone()])?.with_leaf_pin(leaf_sha256(&pinned.leaf));
    let client = chio_client(&trust, None, &[])?;
    let error = match handshake(client, server, NAME) {
        Ok(_) => {
            return Err("a pinned client accepted a CertificateVerify from another key".into())
        }
        Err(error) => error,
    };
    assert!(
        matches!(
            error,
            rustls::Error::InvalidCertificate(CertificateError::BadSignature)
                | rustls::Error::AlertReceived(_)
        ),
        "unexpected error: {error:?}"
    );
    Ok(())
}

#[test]
fn chio_required_client_auth_refuses_anonymous_and_accepts_ml_dsa_87() -> TestResult<()> {
    let ca = TestCa::new(&rcgen::PKCS_ML_DSA_87)?;
    let (server_leaf, server_key) = ca.leaf(&rcgen::PKCS_ML_DSA_87, &[NAME])?;
    let (client_leaf, client_key) = ca.leaf(&rcgen::PKCS_ML_DSA_87, &["client.chio.test"])?;
    let trust = ChioTrust::from_roots(vec![ca.root.clone()])?;

    let server = chio_server(
        Identity::new(vec![server_leaf.clone()], server_key.clone_key())?,
        ClientAuth::Required(vec![ca.root.clone()]),
        &[],
    )?;
    let anonymous = chio_client(&trust, None, &[])?;
    let error = match handshake(anonymous, server, NAME) {
        Ok(_) => return Err("a required-auth server accepted an anonymous client".into()),
        Err(error) => error,
    };
    assert!(
        matches!(
            error,
            rustls::Error::AlertReceived(_) | rustls::Error::NoCertificatesPresented
        ),
        "unexpected error: {error:?}"
    );

    let server = chio_server(
        Identity::new(vec![server_leaf], server_key)?,
        ClientAuth::Required(vec![ca.root.clone()]),
        &[],
    )?;
    let client = chio_client(
        &trust,
        Some(Identity::new(vec![client_leaf], client_key)?),
        &[],
    )?;
    let (client, server) = handshake(client, server, NAME)?;
    ensure_negotiated(&client, Profile::Chio)?;
    ensure_negotiated(&server, Profile::Chio)?;
    assert_eq!(server.peer_certificates().map(<[_]>::len), Some(1));
    Ok(())
}

#[test]
fn external_handshake_negotiates_x25519mlkem768() -> TestResult<()> {
    let chain = p384_root_and_leaf(&[NAME])?;
    let server = public_server(
        Identity::new(vec![chain.leaf], chain.key)?,
        ClientAuth::None,
        &[],
    )?;
    let client = external_client(&ExternalTrust::web_pki_with(vec![chain.root])?, None, &[])?;
    let (client, server) = handshake(client, server, NAME)?;
    ensure_negotiated(&client, Profile::External)?;
    ensure_negotiated(&server, Profile::External)?;
    assert_eq!(
        client
            .negotiated_key_exchange_group()
            .map(|group| group.name()),
        Some(NamedGroup::X25519MLKEM768)
    );
    Ok(())
}

#[test]
fn external_client_refuses_classical_only_server() -> TestResult<()> {
    let chain = p384_root_and_leaf(&[NAME])?;
    let server = hand_built_server(classical_only_provider(), vec![chain.leaf], chain.key)?;
    let client = external_client(&ExternalTrust::web_pki_with(vec![chain.root])?, None, &[])?;
    let error = match handshake(client, server, NAME) {
        Ok(_) => return Err("an External client reached a classical-only server".into()),
        Err(error) => error,
    };
    assert!(is_refusal(&error), "unexpected error: {error:?}");
    Ok(())
}

#[test]
fn public_server_refuses_classical_only_client() -> TestResult<()> {
    let chain = p384_root_and_leaf(&[NAME])?;
    let server = public_server(
        Identity::new(vec![chain.leaf], chain.key)?,
        ClientAuth::None,
        &[],
    )?;
    let client = hand_built_client(classical_only_provider(), &chain.root)?;
    let error = match handshake(client, server, NAME) {
        Ok(_) => return Err("a classical-only client reached a public server".into()),
        Err(error) => error,
    };
    assert!(is_refusal(&error), "unexpected error: {error:?}");
    Ok(())
}

#[test]
fn ensure_client_profile_refuses_a_stock_config() -> TestResult<()> {
    let chain = p384_root_and_leaf(&[NAME])?;
    let stock = hand_built_client(aws_lc_rs::default_provider(), &chain.root)?;
    assert!(matches!(
        ensure_client_profile(&stock, Profile::Chio),
        Err(TlsError::ProfileMismatch {
            expected: Profile::Chio
        })
    ));
    assert!(matches!(
        ensure_client_profile(&stock, Profile::External),
        Err(TlsError::ProfileMismatch {
            expected: Profile::External
        })
    ));
    Ok(())
}

#[test]
fn ensure_negotiated_refuses_the_other_profile() -> TestResult<()> {
    let chain = p384_root_and_leaf(&[NAME])?;
    let server = public_server(
        Identity::new(vec![chain.leaf], chain.key)?,
        ClientAuth::None,
        &[],
    )?;
    let client = external_client(&ExternalTrust::web_pki_with(vec![chain.root])?, None, &[])?;
    let (client, _server) = handshake(client, server, NAME)?;
    assert!(matches!(
        ensure_negotiated(&client, Profile::Chio),
        Err(TlsError::WrongGroup {
            expected: Profile::Chio
        })
    ));
    Ok(())
}

#[test]
fn empty_inputs_are_refused() -> TestResult<()> {
    let chain = ml_dsa_root_and_leaf(&[NAME])?;
    assert!(matches!(
        Identity::new(vec![], chain.key.clone_key()),
        Err(TlsError::EmptyChain)
    ));
    assert!(matches!(
        Identity::new(vec![chain.leaf.clone(); 17], chain.key.clone_key()),
        Err(TlsError::ChainTooLong {
            found: 17,
            limit: 16
        })
    ));
    assert!(matches!(
        ChioTrust::from_roots(vec![]),
        Err(TlsError::EmptyTrust)
    ));
    assert!(matches!(
        chio_server(
            Identity::new(vec![chain.leaf.clone()], chain.key.clone_key())?,
            ClientAuth::Required(vec![]),
            &[],
        ),
        Err(TlsError::EmptyTrust)
    ));
    let junk = CertificateDer::from(vec![1_u8, 2, 3, 4]);
    assert!(matches!(
        ChioTrust::from_roots(vec![junk]),
        Err(TlsError::InvalidRoot(_))
    ));
    Ok(())
}

#[test]
fn provider_parts_refuse_a_leaf_pin() -> TestResult<()> {
    let chain = ml_dsa_root_and_leaf(&[NAME])?;
    let trust = ChioTrust::from_roots(vec![chain.root.clone()])?;
    let pinned = trust.clone().with_leaf_pin(leaf_sha256(&chain.leaf));
    assert!(matches!(
        chio_provider_parts(&pinned),
        Err(TlsError::PinUnsupported)
    ));
    let parts = chio_provider_parts(&trust)?;
    assert!(Arc::ptr_eq(&parts.provider, &Profile::Chio.provider()?));
    assert_eq!(parts.roots, vec![chain.root]);
    Ok(())
}

#[test]
fn external_provider_parts_end_with_the_operator_roots() -> TestResult<()> {
    let chain = p384_root_and_leaf(&[NAME])?;
    let parts = external_provider_parts(&ExternalTrust::web_pki_with(vec![chain.root.clone()])?)?;
    assert!(Arc::ptr_eq(&parts.provider, &Profile::External.provider()?));
    assert_eq!(parts.roots.last(), Some(&chain.root));
    assert_eq!(
        parts.roots.len(),
        webpki_root_certs::TLS_SERVER_ROOT_CERTS.len() + 1
    );
    Ok(())
}

#[test]
fn chio_identity_with_another_ml_dsa_87_key_is_refused() -> TestResult<()> {
    let first = ml_dsa_root_and_leaf(&[NAME])?;
    let second = ml_dsa_root_and_leaf(&[NAME])?;
    let result = chio_server(
        Identity::new(vec![first.leaf.clone()], second.key.clone_key())?,
        ClientAuth::None,
        &[],
    );
    assert!(
        matches!(result, Err(TlsError::KeyMismatch)),
        "unexpected result: {result:?}"
    );
    let trust = ChioTrust::from_roots(vec![first.root.clone()])?;
    let result = chio_client(
        &trust,
        Some(Identity::new(vec![first.leaf.clone()], second.key)?),
        &[],
    );
    assert!(
        matches!(result, Err(TlsError::KeyMismatch)),
        "unexpected result: {result:?}"
    );
    // The matching pair is accepted by both constructors.
    chio_server(
        Identity::new(vec![first.leaf.clone()], first.key.clone_key())?,
        ClientAuth::None,
        &[],
    )?;
    chio_client(
        &trust,
        Some(Identity::new(vec![first.leaf], first.key)?),
        &[],
    )?;
    Ok(())
}

#[test]
fn external_identity_with_another_p384_key_is_refused() -> TestResult<()> {
    let first = p384_root_and_leaf(&[NAME])?;
    let second = p384_root_and_leaf(&[NAME])?;
    let result = public_server(
        Identity::new(vec![first.leaf.clone()], second.key.clone_key())?,
        ClientAuth::None,
        &[],
    );
    assert!(
        matches!(result, Err(TlsError::KeyMismatch)),
        "unexpected result: {result:?}"
    );
    let trust = ExternalTrust::web_pki_with(vec![first.root.clone()])?;
    let result = external_client(
        &trust,
        Some(Identity::new(vec![first.leaf.clone()], second.key)?),
        &[],
    );
    assert!(
        matches!(result, Err(TlsError::KeyMismatch)),
        "unexpected result: {result:?}"
    );
    public_server(
        Identity::new(vec![first.leaf.clone()], first.key.clone_key())?,
        ClientAuth::None,
        &[],
    )?;
    external_client(
        &trust,
        Some(Identity::new(vec![first.leaf], first.key)?),
        &[],
    )?;
    Ok(())
}

#[test]
fn identity_with_a_malformed_leaf_is_refused() -> TestResult<()> {
    let chain = ml_dsa_root_and_leaf(&[NAME])?;
    let mut trailing = chain.leaf.to_vec();
    trailing.push(0);
    for leaf in [
        CertificateDer::from(vec![0x30_u8, 0x03, 1, 2, 3]),
        CertificateDer::from(vec![0x30_u8, 0x85, 0, 0, 0, 0, 1]),
        CertificateDer::from(trailing),
    ] {
        let result = chio_server(
            Identity::new(vec![leaf], chain.key.clone_key())?,
            ClientAuth::None,
            &[],
        );
        assert!(
            matches!(result, Err(TlsError::MalformedLeaf)),
            "unexpected result: {result:?}"
        );
    }
    Ok(())
}

/// A DER element's tag, the whole element, its contents, and what follows it.
type DerSplit<'a> = (u8, &'a [u8], &'a [u8], &'a [u8]);

/// The first DER element of `input`.
fn der_split(input: &[u8]) -> Option<DerSplit<'_>> {
    let (&tag, after_tag) = input.split_first()?;
    let (&first, after_first) = after_tag.split_first()?;
    let (length, after_header) = if first < 0x80 {
        (usize::from(first), after_first)
    } else {
        let count = usize::from(first & 0x7f);
        let length = after_first
            .get(..count)?
            .iter()
            .try_fold(0_usize, |acc, byte| {
                acc.checked_mul(256)?.checked_add(usize::from(*byte))
            })?;
        (length, after_first.get(count..)?)
    };
    let header = input.len().checked_sub(after_header.len())?;
    Some((
        tag,
        input.get(..header.checked_add(length)?)?,
        after_header.get(..length)?,
        after_header.get(length..)?,
    ))
}

/// Every whole element in a run of DER elements.
fn der_elements(mut input: &[u8]) -> Option<Vec<&[u8]>> {
    let mut elements = Vec::new();
    while !input.is_empty() {
        let (_, whole, _, rest) = der_split(input)?;
        elements.push(whole);
        input = rest;
    }
    Some(elements)
}

fn der_contents(element: &[u8]) -> Option<&[u8]> {
    der_split(element).map(|(_, _, contents, _)| contents)
}

/// A DER element with `tag` around `contents`.
fn der_tlv(tag: u8, contents: &[u8]) -> TestResult<Vec<u8>> {
    let mut out = vec![tag];
    let length = contents.len();
    if length < 0x80 {
        out.push(u8::try_from(length)?);
    } else {
        let bytes = u32::try_from(length)?.to_be_bytes();
        let significant: Vec<u8> = bytes
            .iter()
            .copied()
            .skip_while(|byte| *byte == 0)
            .collect();
        out.push(0x80 | u8::try_from(significant.len())?);
        out.extend_from_slice(&significant);
    }
    out.extend_from_slice(contents);
    Ok(out)
}

/// `leaf` with a DER NULL added as the parameters of its
/// SubjectPublicKeyInfo AlgorithmIdentifier. Everything else is kept; the
/// certificate signature no longer verifies, which the key binding never
/// looks at. Fails if the original AlgorithmIdentifier already had
/// parameters, because RFC 9881 requires them absent for ML-DSA.
fn with_null_spki_parameters(leaf: &CertificateDer<'_>) -> TestResult<CertificateDer<'static>> {
    let malformed = "leaf is not the expected DER";
    let certificate =
        der_elements(der_contents(leaf.as_ref()).ok_or(malformed)?).ok_or(malformed)?;
    let (tbs, signature_fields) = certificate.split_first().ok_or(malformed)?;
    let mut tbs_fields = der_elements(der_contents(tbs).ok_or(malformed)?).ok_or(malformed)?;
    let spki_index = if tbs_fields.first().and_then(|field| field.first()) == Some(&0xa0) {
        6
    } else {
        5
    };
    let spki = *tbs_fields.get(spki_index).ok_or(malformed)?;
    let spki_fields = der_elements(der_contents(spki).ok_or(malformed)?).ok_or(malformed)?;
    let (algorithm, key_bits) = match spki_fields.as_slice() {
        [algorithm, key_bits] => (*algorithm, *key_bits),
        _ => return Err(malformed.into()),
    };
    let algorithm_fields =
        der_elements(der_contents(algorithm).ok_or(malformed)?).ok_or(malformed)?;
    let oid = match algorithm_fields.as_slice() {
        [oid] => *oid,
        _ => return Err("the fixture's ML-DSA AlgorithmIdentifier already has parameters".into()),
    };
    let algorithm = der_tlv(0x30, &[oid, &[0x05, 0x00][..]].concat())?;
    let spki = der_tlv(0x30, &[algorithm.as_slice(), key_bits].concat())?;
    let slot = tbs_fields.get_mut(spki_index).ok_or(malformed)?;
    *slot = &spki;
    let tbs = der_tlv(0x30, &tbs_fields.concat())?;
    let mut certificate = tbs;
    for field in signature_fields {
        certificate.extend_from_slice(field);
    }
    Ok(CertificateDer::from(der_tlv(0x30, &certificate)?))
}

#[test]
fn chio_leaf_whose_spki_algorithm_carries_parameters_is_refused() -> TestResult<()> {
    let chain = ml_dsa_root_and_leaf(&[NAME])?;
    let with_parameters = with_null_spki_parameters(&chain.leaf)?;
    let result = chio_server(
        Identity::new(vec![with_parameters], chain.key.clone_key())?,
        ClientAuth::None,
        &[],
    );
    assert!(
        matches!(result, Err(TlsError::KeyMismatch)),
        "unexpected result: {result:?}"
    );
    // Control: the unmodified leaf and the same key are accepted.
    chio_server(
        Identity::new(vec![chain.leaf], chain.key)?,
        ClientAuth::None,
        &[],
    )?;
    Ok(())
}

#[test]
fn identity_debug_does_not_print_key_bytes() -> TestResult<()> {
    let chain = ml_dsa_root_and_leaf(&[NAME])?;
    let prefix: String = chain
        .key
        .secret_der()
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let identity = Identity::new(vec![chain.leaf], chain.key)?;
    let printed = format!("{identity:?}");
    assert!(!printed.contains(&prefix), "debug output: {printed}");
    assert!(printed.contains("chain_len: 1"), "debug output: {printed}");
    Ok(())
}

// Operator extra roots (`CHIO_TLS_EXTRA_ROOTS`) and the unknown-root hint.
// Every test reads a file through `extra_roots_from_path` or a value through
// `extra_roots_from_setting`; none touches the process environment.

fn bundle_file(contents: &[u8]) -> TestResult<tempfile::NamedTempFile> {
    let mut file = tempfile::NamedTempFile::new()?;
    file.write_all(contents)?;
    file.flush()?;
    Ok(file)
}

fn extra_roots_refusal(path: &Path) -> TestResult<&'static str> {
    match extra_roots_from_path(path) {
        Ok(roots) => Err(format!("{} extra roots were accepted", roots.len()).into()),
        Err(reason) => Ok(reason),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn unknown_root_hint_names_the_variable_for_an_unknown_issuer() -> TestResult<()> {
    let chain = p384_root_and_leaf(&[NAME])?;
    let server = public_server(
        Identity::new(vec![chain.leaf], chain.key)?,
        ClientAuth::None,
        &[],
    )?;
    let client = external_client(&ExternalTrust::web_pki(), None, &[])?;
    let error = match handshake(client, server, NAME) {
        Ok(_) => return Err("a server under an untrusted root was accepted".into()),
        Err(error) => error,
    };
    assert!(
        matches!(
            error,
            rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer)
        ),
        "unexpected error: {error:?}"
    );
    let hint = unknown_root_hint(&error).ok_or("no hint for the rustls error")?;
    assert!(hint.contains("CHIO_TLS_EXTRA_ROOTS"), "{hint}");
    assert!(hint.contains("Mozilla root set"), "{hint}");
    let wrapped = std::io::Error::new(std::io::ErrorKind::InvalidData, error);
    assert_eq!(unknown_root_hint(&wrapped), Some(hint));
    Ok(())
}

#[test]
fn unknown_root_hint_is_none_for_other_failures() -> TestResult<()> {
    let refused = std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
    assert_eq!(unknown_root_hint(&refused), None);

    let chain = p384_root_and_leaf(&["other.test"])?;
    let server = public_server(
        Identity::new(vec![chain.leaf], chain.key)?,
        ClientAuth::None,
        &[],
    )?;
    let client = external_client(&ExternalTrust::web_pki_with(vec![chain.root])?, None, &[])?;
    let error = match handshake(client, server, NAME) {
        Ok(_) => return Err("a certificate for another name was accepted".into()),
        Err(error) => error,
    };
    assert!(
        matches!(
            error,
            rustls::Error::InvalidCertificate(
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. }
            )
        ),
        "unexpected error: {error:?}"
    );
    assert_eq!(unknown_root_hint(&error), None);
    let wrapped = std::io::Error::new(std::io::ErrorKind::InvalidData, error);
    assert_eq!(unknown_root_hint(&wrapped), None);
    Ok(())
}

#[test]
fn extra_roots_file_makes_the_server_trusted() -> TestResult<()> {
    let ca = TestCa::new(&rcgen::PKCS_ECDSA_P384_SHA384)?;
    let chain = ca.chain(&rcgen::PKCS_ECDSA_P384_SHA384, &[NAME])?;
    let server = || {
        public_server(
            Identity::new(vec![chain.leaf.clone()], chain.key.clone_key())?,
            ClientAuth::None,
            &[],
        )
    };

    // Without the file the Mozilla roots alone refuse the server.
    let refused = handshake(
        external_client(&ExternalTrust::web_pki(), None, &[])?,
        server()?,
        NAME,
    );
    assert!(
        matches!(
            refused,
            Err(rustls::Error::InvalidCertificate(
                CertificateError::UnknownIssuer
            ))
        ),
        "unexpected result: {:?}",
        refused.map(|_| ())
    );

    let file = bundle_file(ca.root_pem.as_bytes())?;
    let roots = extra_roots_from_path(file.path())?;
    assert_eq!(roots, vec![chain.root.clone()]);
    let trust = ExternalTrust::web_pki_with(roots)?;
    let (client, server) = handshake(external_client(&trust, None, &[])?, server()?, NAME)?;
    ensure_negotiated(&client, Profile::External)?;
    ensure_negotiated(&server, Profile::External)?;
    Ok(())
}

#[test]
fn extra_roots_notice_names_count_and_fingerprints() -> TestResult<()> {
    let first = TestCa::new(&rcgen::PKCS_ECDSA_P384_SHA384)?;
    let second = TestCa::new(&rcgen::PKCS_ECDSA_P384_SHA384)?;
    let file = bundle_file(format!("{}{}", first.root_pem, second.root_pem).as_bytes())?;
    let roots = extra_roots_from_path(file.path())?;
    assert_eq!(roots, vec![first.root.clone(), second.root.clone()]);

    let fingerprints: Vec<[u8; 32]> = roots.iter().map(leaf_sha256).collect();
    let notice = extra_roots_notice(&fingerprints).ok_or("no notice for two roots")?;
    assert!(notice.starts_with("CHIO_TLS_EXTRA_ROOTS: "), "{notice}");
    assert!(notice.contains("2 extra trust anchors"), "{notice}");
    let first_hex = hex(&Sha256::digest(first.root.as_ref()));
    let second_hex = hex(&Sha256::digest(second.root.as_ref()));
    assert!(notice.contains(&first_hex), "{notice}");
    assert!(notice.contains(&second_hex), "{notice}");
    let first_at = notice.find(&first_hex).ok_or("first fingerprint missing")?;
    let second_at = notice
        .find(&second_hex)
        .ok_or("second fingerprint missing")?;
    assert!(first_at < second_at, "fingerprints are not in file order");

    assert_eq!(extra_roots_notice(&[]), None);
    Ok(())
}

#[test]
fn malformed_extra_roots_are_an_error() -> TestResult<()> {
    let ca = TestCa::new(&rcgen::PKCS_ECDSA_P384_SHA384)?;
    let dir = tempfile::tempdir()?;

    let missing = dir.path().join("absent.pem");
    assert_eq!(extra_roots_refusal(&missing)?, "the file cannot be opened");

    let empty = bundle_file(b"")?;
    assert_eq!(extra_roots_refusal(empty.path())?, "the file is empty");

    let no_certificate = bundle_file(b"this is not a PEM bundle\n")?;
    assert_eq!(
        extra_roots_refusal(no_certificate.path())?,
        "the file holds no PEM certificate"
    );

    let too_many = bundle_file(ca.root_pem.repeat(65).as_bytes())?;
    assert_eq!(
        extra_roots_refusal(too_many.path())?,
        "the file holds more than 64 certificates"
    );
    let at_the_limit = bundle_file(ca.root_pem.repeat(64).as_bytes())?;
    assert_eq!(extra_roots_from_path(at_the_limit.path())?.len(), 64);

    let key_pem = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)?.serialize_pem();
    let with_key = bundle_file(format!("{}{key_pem}", ca.root_pem).as_bytes())?;
    assert_eq!(
        extra_roots_refusal(with_key.path())?,
        "the file holds a PEM section that is not a certificate"
    );

    let junk_certificate =
        bundle_file(b"-----BEGIN CERTIFICATE-----\nAQIDBA==\n-----END CERTIFICATE-----\n")?;
    assert_eq!(
        extra_roots_refusal(junk_certificate.path())?,
        "a certificate in the file is not a usable trust anchor"
    );

    let unterminated = bundle_file(b"-----BEGIN CERTIFICATE-----\nAQIDBA==\n")?;
    assert_eq!(
        extra_roots_refusal(unterminated.path())?,
        "the file is not a well-formed PEM bundle"
    );

    let oversized = bundle_file(&vec![b'\n'; 2 * 1024 * 1024 + 1])?;
    assert_eq!(
        extra_roots_refusal(oversized.path())?,
        "the file is larger than 2 MiB"
    );
    Ok(())
}

#[test]
fn unreadable_extra_roots_file_is_an_error() -> TestResult<()> {
    let dir = tempfile::tempdir()?;
    let missing = dir.path().join("absent.pem");
    assert_eq!(
        extra_roots_from_setting(Some(missing.as_os_str())),
        Err("the file cannot be opened")
    );
    // A directory opens on some platforms but never reads as a bundle.
    let reason = extra_roots_refusal(dir.path())?;
    assert!(
        reason == "the file cannot be opened" || reason == "the file cannot be read",
        "{reason}"
    );
    // The public error names the variable and the reason, never the path.
    let error = TlsError::ExtraRoots { reason };
    let message = error.to_string();
    assert!(
        message.starts_with("CHIO_TLS_EXTRA_ROOTS could not be loaded: "),
        "{message}"
    );
    assert!(
        !message.contains(&*dir.path().to_string_lossy()),
        "{message}"
    );
    Ok(())
}

#[test]
fn extra_roots_setting_unset_is_empty_and_set_but_empty_is_an_error() -> TestResult<()> {
    assert_eq!(extra_roots_from_setting(None), Ok(Vec::new()));
    assert_eq!(
        extra_roots_from_setting(Some(std::ffi::OsStr::new(""))),
        Err("the variable is set but empty")
    );
    Ok(())
}
