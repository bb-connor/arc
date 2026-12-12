use std::fmt;

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::RootCertStore;
use sha2::{Digest, Sha256};

use crate::error::TlsError;

/// Server or client certificate chain with its private key.
///
/// The chain starts with the end-entity certificate. `Debug` prints the chain
/// length only.
pub struct Identity {
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
}

impl Identity {
    /// The longest chain an identity may carry.
    pub const MAX_CHAIN: usize = 16;

    /// Refuses an empty chain and a chain longer than `MAX_CHAIN`.
    pub fn new(
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<Self, TlsError> {
        if chain.is_empty() {
            return Err(TlsError::EmptyChain);
        }
        if chain.len() > Self::MAX_CHAIN {
            return Err(TlsError::ChainTooLong {
                found: chain.len(),
                limit: Self::MAX_CHAIN,
            });
        }
        Ok(Self { chain, key })
    }

    pub(crate) fn into_parts(self) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        (self.chain, self.key)
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("chain_len", &self.chain.len())
            .finish_non_exhaustive()
    }
}

/// Roots for a Chio-to-Chio link, and an optional SHA-256 pin of the peer's
/// leaf certificate.
#[derive(Clone, Debug)]
pub struct ChioTrust {
    roots: Vec<CertificateDer<'static>>,
    leaf_sha256: Option<[u8; 32]>,
}

impl ChioTrust {
    /// Refuses an empty list (`EmptyTrust`) and a root rustls cannot use as a
    /// trust anchor (`InvalidRoot`).
    pub fn from_roots(roots: Vec<CertificateDer<'static>>) -> Result<Self, TlsError> {
        root_store(&roots)?;
        Ok(Self {
            roots,
            leaf_sha256: None,
        })
    }

    /// Accept only a peer whose leaf certificate has this SHA-256 digest, in
    /// addition to chain verification against the roots.
    #[must_use]
    pub fn with_leaf_pin(self, leaf_sha256: [u8; 32]) -> Self {
        Self {
            leaf_sha256: Some(leaf_sha256),
            ..self
        }
    }

    pub(crate) fn roots(&self) -> &[CertificateDer<'static>] {
        &self.roots
    }

    pub(crate) fn leaf_pin(&self) -> Option<[u8; 32]> {
        self.leaf_sha256
    }
}

/// Trust for a third-party link: the Mozilla roots from `webpki-root-certs`,
/// plus operator roots.
#[derive(Clone, Debug, Default)]
pub struct ExternalTrust {
    extra_roots: Vec<CertificateDer<'static>>,
}

impl ExternalTrust {
    /// The Mozilla roots only.
    pub fn web_pki() -> Self {
        Self::default()
    }

    /// The Mozilla roots and operator roots. Each extra root must be usable as
    /// a trust anchor (`InvalidRoot`).
    pub fn web_pki_with(extra_roots: Vec<CertificateDer<'static>>) -> Result<Self, TlsError> {
        let mut store = RootCertStore::empty();
        for root in &extra_roots {
            store.add(root.clone()).map_err(TlsError::InvalidRoot)?;
        }
        Ok(Self { extra_roots })
    }

    /// The Mozilla roots followed by the operator roots.
    pub(crate) fn all_roots(&self) -> Vec<CertificateDer<'static>> {
        webpki_root_certs::TLS_SERVER_ROOT_CERTS
            .iter()
            .cloned()
            .chain(self.extra_roots.iter().cloned())
            .collect()
    }

    /// A root store with the Mozilla roots rustls can parse and every operator
    /// root. An operator root that does not parse is an error.
    pub(crate) fn root_store(&self) -> Result<RootCertStore, TlsError> {
        let mut store = RootCertStore::empty();
        store.add_parsable_certificates(webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().cloned());
        for root in &self.extra_roots {
            store.add(root.clone()).map_err(TlsError::InvalidRoot)?;
        }
        if store.is_empty() {
            return Err(TlsError::EmptyTrust);
        }
        Ok(store)
    }
}

/// Who may connect to a listener.
#[derive(Clone, Debug)]
pub enum ClientAuth {
    /// No client certificate is requested.
    None,
    /// A client certificate is verified against these roots when one is sent.
    Optional(Vec<CertificateDer<'static>>),
    /// A client certificate that chains to one of these roots is required.
    Required(Vec<CertificateDer<'static>>),
}

/// SHA-256 of the DER certificate. The only pin format.
pub fn leaf_sha256(certificate: &CertificateDer<'_>) -> [u8; 32] {
    Sha256::digest(certificate.as_ref()).into()
}

/// A root store holding every root in `roots`. Refuses an empty list and any
/// root rustls cannot use as a trust anchor.
pub(crate) fn root_store(roots: &[CertificateDer<'static>]) -> Result<RootCertStore, TlsError> {
    if roots.is_empty() {
        return Err(TlsError::EmptyTrust);
    }
    let mut store = RootCertStore::empty();
    for root in roots {
        store.add(root.clone()).map_err(TlsError::InvalidRoot)?;
    }
    Ok(store)
}
