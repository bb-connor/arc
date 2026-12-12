mod support;

use std::sync::Arc;

use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::CertificateDer;
use rustls::{
    CertificateError, CipherSuite, ClientConfig, HandshakeKind, NamedGroup, RootCertStore,
    ServerConfig, SignatureScheme, SupportedCipherSuite,
};

use super::*;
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
    let client = hand_built_client(
        CryptoProvider {
            kx_groups: vec![kx_group::X25519, kx_group::MLKEM1024],
            ..aws_lc_rs::default_provider()
        },
        &chain.root,
    )?;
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
