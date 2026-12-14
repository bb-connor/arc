use std::ffi::OsStr;
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;

use rustls::pki_types::pem::{self, SectionKind};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::RootCertStore;
use sha2::{Digest, Sha256};

use crate::error::TlsError;

/// The environment variable that names the operator's PEM bundle of extra
/// trust anchors for `External` links.
pub const EXTRA_ROOTS_ENV: &str = "CHIO_TLS_EXTRA_ROOTS";

/// The largest extra-roots file read, in bytes.
const MAX_EXTRA_ROOTS_BYTES: usize = 2 * 1024 * 1024;

/// One byte past the limit, so a file over the limit is seen as such.
const EXTRA_ROOTS_READ_LIMIT: u64 = 2 * 1024 * 1024 + 1;

/// The most certificates an extra-roots file may hold.
const MAX_EXTRA_ROOTS: usize = 64;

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

    /// The Mozilla roots and the operator roots named by
    /// [`EXTRA_ROOTS_ENV`]: `web_pki_with(operator_extra_roots()?)`. A set
    /// variable whose file cannot be loaded is an error, never the Mozilla
    /// roots alone.
    pub fn from_environment() -> Result<Self, TlsError> {
        Self::web_pki_with(operator_extra_roots()?)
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

/// The operator's extra trust anchors for `External` links.
///
/// [`EXTRA_ROOTS_ENV`] unset gives an empty list. Set, it names a PEM bundle
/// of 1 to 64 certificates, at most 2 MiB, every one usable as a trust
/// anchor. An empty value, an unreadable, empty, oversized or malformed file,
/// or a PEM section that is not a certificate is `TlsError::ExtraRoots`; the
/// file is never ignored.
///
/// The variable and the file are read once per process, on the first call;
/// every later call returns the same roots or the same error. So the roots
/// announced at start by [`extra_roots_notice`] are exactly the roots every
/// client trusts, and a change to the file takes effect at restart.
pub fn operator_extra_roots() -> Result<Vec<CertificateDer<'static>>, TlsError> {
    static OPERATOR_EXTRA_ROOTS: OnceLock<Result<Vec<CertificateDer<'static>>, &'static str>> =
        OnceLock::new();
    OPERATOR_EXTRA_ROOTS
        .get_or_init(|| extra_roots_from_setting(std::env::var_os(EXTRA_ROOTS_ENV).as_deref()))
        .clone()
        .map_err(|reason| TlsError::ExtraRoots { reason })
}

/// The SHA-256 of each operator extra root ([`leaf_sha256`] of its DER), in
/// file order. Each binary prints these at start through
/// [`extra_roots_notice`], so an added trust anchor is never silent.
pub fn operator_extra_root_fingerprints() -> Result<Vec<[u8; 32]>, TlsError> {
    Ok(operator_extra_roots()?.iter().map(leaf_sha256).collect())
}

/// The start-up notice for the loaded extra roots: `None` for an empty list,
/// otherwise the count and each SHA-256 in lowercase hex.
#[must_use]
pub fn extra_roots_notice(fingerprints: &[[u8; 32]]) -> Option<String> {
    if fingerprints.is_empty() {
        return None;
    }
    let listed: Vec<String> = fingerprints
        .iter()
        .map(|fingerprint| {
            fingerprint
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect()
        })
        .collect();
    Some(format!(
        "{EXTRA_ROOTS_ENV}: {} extra trust anchors loaded: {}",
        fingerprints.len(),
        listed.join(", ")
    ))
}

/// The roots for one value of [`EXTRA_ROOTS_ENV`], or the reason they
/// cannot be loaded. `None` is the unset variable.
pub(crate) fn extra_roots_from_setting(
    setting: Option<&OsStr>,
) -> Result<Vec<CertificateDer<'static>>, &'static str> {
    match setting {
        None => Ok(Vec::new()),
        Some(path) if path.is_empty() => Err("the variable is set but empty"),
        Some(path) => extra_roots_from_path(Path::new(path)),
    }
}

/// Read and check the PEM bundle at `path`, or give the reason it cannot be
/// used. Takes the path so tests do not touch the process environment.
pub(crate) fn extra_roots_from_path(
    path: &Path,
) -> Result<Vec<CertificateDer<'static>>, &'static str> {
    let file = File::open(path).map_err(|_| "the file cannot be opened")?;
    let mut bytes = Vec::new();
    file.take(EXTRA_ROOTS_READ_LIMIT)
        .read_to_end(&mut bytes)
        .map_err(|_| "the file cannot be read")?;
    if bytes.len() > MAX_EXTRA_ROOTS_BYTES {
        return Err("the file is larger than 2 MiB");
    }
    if bytes.is_empty() {
        return Err("the file is empty");
    }
    let roots = certificates_from_pem(&bytes)?;
    if roots.is_empty() {
        return Err("the file holds no PEM certificate");
    }
    let mut store = RootCertStore::empty();
    for root in &roots {
        store
            .add(root.clone())
            .map_err(|_| "a certificate in the file is not a usable trust anchor")?;
    }
    Ok(roots)
}

/// Every PEM section in `bytes`, each of which must be a certificate. A
/// private key or any other recognised section is refused rather than
/// skipped: a trust bundle that carries one was assembled by mistake.
fn certificates_from_pem(bytes: &[u8]) -> Result<Vec<CertificateDer<'static>>, &'static str> {
    let mut reader = bytes;
    let mut roots = Vec::new();
    loop {
        let section =
            pem::from_buf(&mut reader).map_err(|_| "the file is not a well-formed PEM bundle")?;
        match section {
            None => return Ok(roots),
            Some((SectionKind::Certificate, der)) => {
                if roots.len() == MAX_EXTRA_ROOTS {
                    return Err("the file holds more than 64 certificates");
                }
                roots.push(CertificateDer::from(der));
            }
            Some(_) => return Err("the file holds a PEM section that is not a certificate"),
        }
    }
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
