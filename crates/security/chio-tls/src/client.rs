use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, RootCertStore,
    SignatureScheme,
};

use crate::check::ensure_client_profile;
use crate::error::TlsError;
use crate::key_binding::{certified_key, OneCertifiedKey};
use crate::profile::Profile;
use crate::trust::{leaf_sha256, root_store, ChioTrust, ExternalTrust, Identity};

/// A client config for a link to another Chio process.
pub fn chio_client(
    trust: &ChioTrust,
    identity: Option<Identity>,
    alpn: &[&[u8]],
) -> Result<ClientConfig, TlsError> {
    let roots = root_store(trust.roots())?;
    build_client(Profile::Chio, roots, trust.leaf_pin(), identity, alpn)
}

/// A client config for a link to a third party.
pub fn external_client(
    trust: &ExternalTrust,
    identity: Option<Identity>,
    alpn: &[&[u8]],
) -> Result<ClientConfig, TlsError> {
    let roots = trust.root_store()?;
    build_client(Profile::External, roots, None, identity, alpn)
}

/// For an HTTP client that accepts a provider and root certificates but not a
/// whole config (ureq 3).
pub struct ProviderParts {
    pub provider: Arc<CryptoProvider>,
    pub roots: Vec<CertificateDer<'static>>,
}

/// The Chio provider and the trust roots. Fails with `PinUnsupported` when
/// `trust` carries a leaf pin, because the HTTP client builds its own
/// verifier and cannot enforce the pin.
pub fn chio_provider_parts(trust: &ChioTrust) -> Result<ProviderParts, TlsError> {
    if trust.leaf_pin().is_some() {
        return Err(TlsError::PinUnsupported);
    }
    Ok(ProviderParts {
        provider: Profile::Chio.provider()?,
        roots: trust.roots().to_vec(),
    })
}

/// The External provider. `roots` is the Mozilla set followed by the
/// operator roots.
pub fn external_provider_parts(trust: &ExternalTrust) -> Result<ProviderParts, TlsError> {
    Ok(ProviderParts {
        provider: Profile::External.provider()?,
        roots: trust.all_roots(),
    })
}

fn build_client(
    profile: Profile,
    roots: RootCertStore,
    pin: Option<[u8; 32]>,
    identity: Option<Identity>,
    alpn: &[&[u8]],
) -> Result<ClientConfig, TlsError> {
    let provider = profile.provider()?;
    let certified = match identity {
        Some(identity) => {
            let (chain, key) = identity.into_parts();
            Some(certified_key(profile, &provider, chain, key)?)
        }
        None => None,
    };
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(TlsError::Config)?;
    let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
        .build()
        .map_err(TlsError::Verifier)?;
    let builder = match pin {
        None => builder.with_webpki_verifier(verifier),
        Some(sha256) => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedLeaf {
                inner: verifier,
                sha256,
            })),
    };
    let mut config = match certified {
        Some(certified) => builder.with_client_cert_resolver(Arc::new(OneCertifiedKey(certified))),
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    ensure_client_profile(&config, profile)?;
    Ok(config)
}

/// WebPKI verification followed by a SHA-256 match of the leaf certificate.
#[derive(Debug)]
struct PinnedLeaf {
    inner: Arc<WebPkiServerVerifier>,
    sha256: [u8; 32],
}

impl ServerCertVerifier for PinnedLeaf {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        if leaf_sha256(end_entity) != self.sha256 {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }

    fn root_hint_subjects(&self) -> Option<&[DistinguishedName]> {
        self.inner.root_hint_subjects()
    }
}
