use crate::profile::Profile;

/// Every way building or checking a TLS configuration can fail.
///
/// No variant carries key bytes, certificate bytes or a path.
#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("certificate chain is empty")]
    EmptyChain,
    #[error("certificate chain has {found} certificates; the limit is {limit}")]
    ChainTooLong { found: usize, limit: usize },
    #[error("no trust root was given")]
    EmptyTrust,
    #[error("a trust root is not a usable certificate")]
    InvalidRoot(#[source] rustls::Error),
    #[error("the TLS library does not provide {0}")]
    ProviderMissing(&'static str),
    #[error("TLS configuration was refused")]
    Config(#[source] rustls::Error),
    #[error("certificate verifier could not be built")]
    Verifier(#[source] rustls::server::VerifierBuilderError),
    #[error("a leaf pin cannot be enforced by a client that takes only a provider")]
    PinUnsupported,
    #[error("a TLS provider that is not a Chio profile is already the process default")]
    ForeignProcessDefault,
    #[error("TLS configuration does not match the {expected:?} profile")]
    ProfileMismatch { expected: Profile },
    #[error("the private key does not match the leaf certificate")]
    KeyMismatch,
    #[error("the public key of the private key could not be determined")]
    KeyUnverifiable,
    #[error("the leaf certificate is not a well-formed X.509 certificate")]
    MalformedLeaf,
    #[error("the handshake is not complete")]
    HandshakeIncomplete,
    #[error("the connection is not TLS 1.3")]
    NotTls13,
    #[error("the negotiated key exchange group is not in the {expected:?} profile")]
    WrongGroup { expected: Profile },
}
