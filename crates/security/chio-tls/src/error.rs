use std::error::Error;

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
    #[error("CHIO_TLS_EXTRA_ROOTS could not be loaded: {reason}")]
    ExtraRoots { reason: &'static str },
}

const UNKNOWN_ROOT_HINT: &str = "the server certificate is not signed by a trusted root; Chio trusts the Mozilla root set, not the operating system store; add the issuing CA with CHIO_TLS_EXTRA_ROOTS=<path to a PEM bundle>";

/// How many links of a `source()` chain [`unknown_root_hint`] follows. Real
/// chains are a handful of links long; the bound only stops a cyclic chain.
const MAX_SOURCE_DEPTH: usize = 32;

/// The operator hint for a failure whose cause is a server certificate that
/// does not chain to a trusted root.
///
/// Walks `error` and its `source()` chain, looking inside a `std::io::Error`
/// as well (TLS stacks wrap the rustls error in one, and its own `source()`
/// skips the wrapped error). Returns the hint only for
/// `rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer)`; every
/// other failure gives `None`.
#[must_use]
pub fn unknown_root_hint(error: &(dyn Error + 'static)) -> Option<&'static str> {
    let mut current = Some(error);
    for _ in 0..MAX_SOURCE_DEPTH {
        let error = current?;
        if is_unknown_issuer(error) {
            return Some(UNKNOWN_ROOT_HINT);
        }
        current = match error
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref)
        {
            Some(inner) => {
                let inner: &(dyn Error + 'static) = inner;
                Some(inner)
            }
            None => error.source(),
        };
    }
    None
}

fn is_unknown_issuer(error: &(dyn Error + 'static)) -> bool {
    matches!(
        error.downcast_ref::<rustls::Error>(),
        Some(rustls::Error::InvalidCertificate(
            rustls::CertificateError::UnknownIssuer
        ))
    )
}
