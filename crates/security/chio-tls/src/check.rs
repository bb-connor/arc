use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, CommonState, ProtocolVersion, ServerConfig};

use crate::error::TlsError;
use crate::profile::{provider_matches, Profile};

/// The provider inside `config` has exactly the profile's key exchange
/// groups, in order, and only the profile's TLS 1.3 cipher suites.
pub fn ensure_client_profile(config: &ClientConfig, profile: Profile) -> Result<(), TlsError> {
    ensure_provider(config.crypto_provider(), profile)
}

/// The server-side twin of [`ensure_client_profile`].
pub fn ensure_server_profile(config: &ServerConfig, profile: Profile) -> Result<(), TlsError> {
    ensure_provider(config.crypto_provider(), profile)
}

fn ensure_provider(provider: &CryptoProvider, profile: Profile) -> Result<(), TlsError> {
    if provider_matches(provider, profile) {
        Ok(())
    } else {
        Err(TlsError::ProfileMismatch { expected: profile })
    }
}

/// Install the External provider as the process default, so a library that
/// builds its own config from the default cannot offer a classical-only group
/// or TLS 1.2 cipher suites.
///
/// Idempotent. Fails with `ForeignProcessDefault` when another provider is
/// already installed and it is not one of the two profile providers.
pub fn install_process_default() -> Result<(), TlsError> {
    let external = Profile::External.provider()?;
    if (*external).clone().install_default().is_err() {
        let current = CryptoProvider::get_default().ok_or(TlsError::ForeignProcessDefault)?;
        if provider_matches(current, Profile::External) || provider_matches(current, Profile::Chio)
        {
            return Ok(());
        }
        return Err(TlsError::ForeignProcessDefault);
    }
    let installed = CryptoProvider::get_default().ok_or(TlsError::ForeignProcessDefault)?;
    if provider_matches(installed, Profile::External) {
        Ok(())
    } else {
        Err(TlsError::ForeignProcessDefault)
    }
}

/// After a handshake: TLS 1.3 and a key exchange group from the profile.
pub fn ensure_negotiated(connection: &CommonState, profile: Profile) -> Result<(), TlsError> {
    if connection.is_handshaking() {
        return Err(TlsError::HandshakeIncomplete);
    }
    if connection.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
        return Err(TlsError::NotTls13);
    }
    let group = connection
        .negotiated_key_exchange_group()
        .map(|group| group.name())
        .ok_or(TlsError::WrongGroup { expected: profile })?;
    if profile.key_exchange_groups().contains(&group) {
        Ok(())
    } else {
        Err(TlsError::WrongGroup { expected: profile })
    }
}
