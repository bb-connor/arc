use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::server::danger::ClientCertVerifier;
use rustls::server::WebPkiClientVerifier;
use rustls::ServerConfig;

use crate::check::ensure_server_profile;
use crate::error::TlsError;
use crate::key_binding::{certified_key, OneCertifiedKey};
use crate::profile::Profile;
use crate::trust::{root_store, ClientAuth, Identity};

/// A listener other Chio processes connect to.
pub fn chio_server(
    identity: Identity,
    clients: ClientAuth,
    alpn: &[&[u8]],
) -> Result<ServerConfig, TlsError> {
    build_server(Profile::Chio, identity, clients, alpn)
}

/// A listener third parties and browsers connect to. The certificate comes
/// from a public or operator CA.
pub fn public_server(
    identity: Identity,
    clients: ClientAuth,
    alpn: &[&[u8]],
) -> Result<ServerConfig, TlsError> {
    build_server(Profile::External, identity, clients, alpn)
}

fn build_server(
    profile: Profile,
    identity: Identity,
    clients: ClientAuth,
    alpn: &[&[u8]],
) -> Result<ServerConfig, TlsError> {
    let provider = profile.provider()?;
    let (chain, key) = identity.into_parts();
    let certified = certified_key(profile, &provider, chain, key)?;
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(TlsError::Config)?;
    let builder = match clients {
        ClientAuth::None => builder.with_no_client_auth(),
        ClientAuth::Optional(roots) => {
            builder.with_client_cert_verifier(client_verifier(&roots, provider, true)?)
        }
        ClientAuth::Required(roots) => {
            builder.with_client_cert_verifier(client_verifier(&roots, provider, false)?)
        }
    };
    let mut config = builder.with_cert_resolver(Arc::new(OneCertifiedKey(certified)));
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    ensure_server_profile(&config, profile)?;
    Ok(config)
}

fn client_verifier(
    roots: &[rustls::pki_types::CertificateDer<'static>],
    provider: Arc<CryptoProvider>,
    allow_anonymous: bool,
) -> Result<Arc<dyn ClientCertVerifier>, TlsError> {
    let store = root_store(roots)?;
    let builder = WebPkiClientVerifier::builder_with_provider(Arc::new(store), provider);
    let builder = if allow_anonymous {
        builder.allow_unauthenticated()
    } else {
        builder
    };
    builder.build().map_err(TlsError::Verifier)
}
