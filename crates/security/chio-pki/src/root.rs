use std::fmt;
use std::net::IpAddr;

use rcgen::string::Ia5String;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PublicKeyData, SanType, SignatureAlgorithm, SigningKey,
    PKCS_ML_DSA_87,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, DnsName, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use zeroize::{Zeroize, Zeroizing};

use crate::error::PkiError;
use crate::pem;

/// The cap on every leaf a root signs. There is no revocation list, so a short life is the revocation.
pub const LEAF_VALIDITY_MAX_SECS: u64 = 7 * 24 * 60 * 60;
/// The cap on a pinned self-signed leaf only (90 days). Its revocation is a change of the pin.
pub const PINNED_LEAF_VALIDITY_MAX_SECS: u64 = 90 * 24 * 60 * 60;
pub const PINNED_LEAF_VALIDITY_DEFAULT_SECS: u64 = 30 * 24 * 60 * 60;
pub const ROOT_VALIDITY_DEFAULT_SECS: u64 = 365 * 24 * 60 * 60;
pub const ROOT_VALIDITY_MAX_SECS: u64 = 2 * 365 * 24 * 60 * 60;
/// Certificates are valid from this many seconds before `now`, for clock skew.
pub const BACKDATE_SECS: u64 = 300;

const LEAF_VALIDITY_MIN_SECS: u64 = 60;
const ROOT_VALIDITY_MIN_SECS: u64 = 24 * 60 * 60;
/// `ub-common-name` in RFC 5280.
const COMMON_NAME_MAX_CHARS: usize = 64;

/// A private key that is wiped when it is dropped.
pub(crate) struct SecretKey(pub(crate) KeyPair);

impl SecretKey {
    /// A fresh ML-DSA-87 key.
    pub(crate) fn ml_dsa_87() -> Result<Self, PkiError> {
        KeyPair::generate_for(&PKCS_ML_DSA_87)
            .map(Self)
            .map_err(PkiError::Generate)
    }

    /// The PKCS#8 PEM form, in a buffer that is wiped on drop.
    pub(crate) fn pkcs8_pem(&self) -> Zeroizing<String> {
        pem::private_key(self.0.serialized_der())
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl PublicKeyData for SecretKey {
    fn subject_public_key_info(&self) -> Vec<u8> {
        self.0.subject_public_key_info()
    }

    fn der_bytes(&self) -> &[u8] {
        self.0.der_bytes()
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        PublicKeyData::algorithm(&self.0)
    }
}

impl SigningKey for SecretKey {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        self.0.sign(message)
    }
}

/// A root certificate with its private key, able to issue leaves.
pub struct RootCa {
    certificate: CertificateDer<'static>,
    issuer: Issuer<'static, SecretKey>,
}

impl RootCa {
    /// Generate a new ML-DSA-87 root. `now` is Unix seconds.
    ///
    /// The root may sign end-entity certificates only (path length 0). Its
    /// validity is 86400 to `ROOT_VALIDITY_MAX_SECS` seconds.
    pub fn generate(common_name: &str, now: u64, validity_secs: u64) -> Result<Self, PkiError> {
        if !(ROOT_VALIDITY_MIN_SECS..=ROOT_VALIDITY_MAX_SECS).contains(&validity_secs) {
            return Err(PkiError::RootValidity {
                requested_secs: validity_secs,
            });
        }
        let params = ca_params(common_name, now, validity_secs)?;
        let key = SecretKey::ml_dsa_87()?;
        let certificate = params
            .self_signed(&key)
            .map_err(PkiError::Generate)?
            .der()
            .clone();
        Ok(Self {
            certificate,
            issuer: Issuer::new(params, key),
        })
    }

    /// Load a root written by this crate. Refuses a key that is not ML-DSA-87,
    /// a key that is not the certificate's key, and a certificate that may not
    /// sign certificates.
    pub fn from_pem(certificate_pem: &str, private_key_pem: &str) -> Result<Self, PkiError> {
        let key = load_private_key(private_key_pem)?;
        if !key.0.is_compatible(&PKCS_ML_DSA_87) {
            return Err(PkiError::RootKeyNotMlDsa87);
        }
        let certificate = CertificateDer::from_pem_slice(certificate_pem.as_bytes())
            .map_err(|_| PkiError::RootUnreadable(rcgen::Error::CouldNotParseCertificate))?;
        // A DER SubjectPublicKeyInfo is a complete TLV holding the whole public
        // key, and in a certificate it occurs only as the subject's key.
        if !contains(certificate.as_ref(), &key.subject_public_key_info()) {
            return Err(PkiError::RootKeyMismatch);
        }
        let issuer =
            Issuer::from_ca_cert_der(&certificate, key).map_err(PkiError::RootUnreadable)?;
        if !issuer.key_usages().contains(&KeyUsagePurpose::KeyCertSign) {
            return Err(PkiError::RootNotCa);
        }
        Ok(Self {
            certificate,
            issuer,
        })
    }

    pub fn certificate_der(&self) -> &CertificateDer<'static> {
        &self.certificate
    }

    pub fn certificate_pem(&self) -> String {
        pem::certificate(self.certificate.as_ref())
    }

    /// SHA-256 of `certificate_der`, the same pin form as
    /// [`IssuedLeaf::certificate_sha256`].
    pub fn certificate_sha256(&self) -> [u8; 32] {
        Sha256::digest(self.certificate.as_ref()).into()
    }

    /// PKCS#8 PEM, seed-only form.
    pub fn private_key_pem(&self) -> Zeroizing<String> {
        self.issuer.key().pkcs8_pem()
    }

    /// Issue a leaf with a fresh ML-DSA-87 key. Its validity is 60 to
    /// `LEAF_VALIDITY_MAX_SECS` seconds; nothing lifts that cap.
    pub fn issue_leaf(&self, request: &LeafRequest, now: u64) -> Result<IssuedLeaf, PkiError> {
        if !(LEAF_VALIDITY_MIN_SECS..=LEAF_VALIDITY_MAX_SECS).contains(&request.validity_secs) {
            return Err(PkiError::LeafValidity {
                requested_secs: request.validity_secs,
            });
        }
        let (params, not_after) = leaf_params(request, now)?;
        let key = SecretKey::ml_dsa_87()?;
        let certificate = params
            .signed_by(&key, &self.issuer)
            .map_err(PkiError::Generate)?
            .der()
            .clone();
        Ok(IssuedLeaf::new(certificate, &key, not_after))
    }
}

impl fmt::Debug for RootCa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RootCa")
            .field(
                "certificate_sha256",
                &Hex(&self.certificate_sha256()),
            )
            .finish_non_exhaustive()
    }
}

/// One self-signed ML-DSA-87 end-entity certificate with a fresh key, for a loopback link whose
/// client pins this exact certificate (the secret broker's local adapters). Validity is 60 seconds
/// to PINNED_LEAF_VALIDITY_MAX_SECS (90 days), else `PkiError::PinnedLeafValidity`. A stolen key of
/// such a certificate works until the pin is changed.
pub fn self_signed_leaf(request: &LeafRequest, now: u64) -> Result<IssuedLeaf, PkiError> {
    if !(LEAF_VALIDITY_MIN_SECS..=PINNED_LEAF_VALIDITY_MAX_SECS).contains(&request.validity_secs) {
        return Err(PkiError::PinnedLeafValidity {
            requested_secs: request.validity_secs,
        });
    }
    let (params, not_after) = leaf_params(request, now)?;
    let key = SecretKey::ml_dsa_87()?;
    let certificate = params
        .self_signed(&key)
        .map_err(PkiError::Generate)?
        .der()
        .clone();
    Ok(IssuedLeaf::new(certificate, &key, not_after))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeafUsage {
    Server,
    Client,
    ServerAndClient,
}

impl LeafUsage {
    fn purposes(self) -> Vec<ExtendedKeyUsagePurpose> {
        match self {
            LeafUsage::Server => vec![ExtendedKeyUsagePurpose::ServerAuth],
            LeafUsage::Client => vec![ExtendedKeyUsagePurpose::ClientAuth],
            LeafUsage::ServerAndClient => vec![
                ExtendedKeyUsagePurpose::ServerAuth,
                ExtendedKeyUsagePurpose::ClientAuth,
            ],
        }
    }
}

#[derive(Clone, Debug)]
pub struct LeafRequest {
    pub dns_names: Vec<String>,
    pub ip_addresses: Vec<IpAddr>,
    pub usage: LeafUsage,
    /// 60 to LEAF_VALIDITY_MAX_SECS for `RootCa::issue_leaf`; 60 to PINNED_LEAF_VALIDITY_MAX_SECS for `self_signed_leaf`.
    pub validity_secs: u64,
}

/// A leaf certificate and its private key. The key is wiped when this value
/// is dropped. `Debug` prints `not_after` only.
pub struct IssuedLeaf {
    pub certificate_der: CertificateDer<'static>,
    pub certificate_pem: String,
    pub private_key_der: PrivatePkcs8KeyDer<'static>,
    pub private_key_pem: Zeroizing<String>,
    pub not_after: u64,
}

impl IssuedLeaf {
    fn new(certificate_der: CertificateDer<'static>, key: &SecretKey, not_after: u64) -> Self {
        Self {
            certificate_pem: pem::certificate(certificate_der.as_ref()),
            certificate_der,
            private_key_der: PrivatePkcs8KeyDer::from(key.0.serialize_der()),
            private_key_pem: key.pkcs8_pem(),
            not_after,
        }
    }

    /// SHA-256 of `certificate_der`: the value a pinning client is given. Computed here with
    /// `sha2`, so a caller needs no second crate for it. Equal to `chio_tls::leaf_sha256`.
    pub fn certificate_sha256(&self) -> [u8; 32] {
        Sha256::digest(self.certificate_der.as_ref()).into()
    }
}

impl Drop for IssuedLeaf {
    fn drop(&mut self) {
        self.private_key_der.zeroize();
    }
}

impl fmt::Debug for IssuedLeaf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedLeaf")
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

/// Parameters of a CA certificate that may sign end entities only.
pub(crate) fn ca_params(
    common_name: &str,
    now: u64,
    validity_secs: u64,
) -> Result<CertificateParams, PkiError> {
    let mut params = CertificateParams::new(Vec::<String>::new()).map_err(PkiError::Generate)?;
    params.distinguished_name = distinguished_name(common_name)?;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let (not_before, not_after, _) = validity_window(now, validity_secs)?;
    params.not_before = not_before;
    params.not_after = not_after;
    Ok(params)
}

/// Parameters of an end-entity certificate, and its `not_after` in Unix
/// seconds. The caller has checked `validity_secs` against its own bound.
pub(crate) fn leaf_params(
    request: &LeafRequest,
    now: u64,
) -> Result<(CertificateParams, u64), PkiError> {
    let common_name = match (request.dns_names.first(), request.ip_addresses.first()) {
        (Some(dns_name), _) => dns_name.clone(),
        (None, Some(ip_address)) => ip_address.to_string(),
        (None, None) => return Err(PkiError::NoSubjectName),
    };
    let mut subject_alt_names = dns_names(&request.dns_names)?;
    subject_alt_names.extend(request.ip_addresses.iter().copied().map(SanType::IpAddress));

    let mut params = CertificateParams::new(Vec::<String>::new()).map_err(PkiError::Generate)?;
    params.subject_alt_names = subject_alt_names;
    params.distinguished_name = distinguished_name(&common_name)?;
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = request.usage.purposes();
    let (not_before, not_after, not_after_secs) = validity_window(now, request.validity_secs)?;
    params.not_before = not_before;
    params.not_after = not_after;
    Ok((params, not_after_secs))
}

/// Subject alternative names for DNS names. Each must be a valid DNS name; an
/// IP address written as text is not one.
pub(crate) fn dns_names(names: &[String]) -> Result<Vec<SanType>, PkiError> {
    names
        .iter()
        .map(|name| {
            DnsName::try_from(name.as_str()).map_err(|_| PkiError::InvalidDnsName)?;
            if name.parse::<IpAddr>().is_ok() {
                return Err(PkiError::InvalidDnsName);
            }
            Ia5String::try_from(name.as_str())
                .map(SanType::DnsName)
                .map_err(|_| PkiError::InvalidDnsName)
        })
        .collect()
}

/// A distinguished name holding one common name.
pub(crate) fn distinguished_name(common_name: &str) -> Result<DistinguishedName, PkiError> {
    let length = common_name.chars().count();
    if length == 0 || length > COMMON_NAME_MAX_CHARS || common_name.chars().any(char::is_control) {
        return Err(PkiError::InvalidCommonName);
    }
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, common_name);
    Ok(name)
}

/// `not_before = now - BACKDATE_SECS` and `not_after = now + validity_secs`,
/// with `not_after` also in Unix seconds.
fn validity_window(
    now: u64,
    validity_secs: u64,
) -> Result<(OffsetDateTime, OffsetDateTime, u64), PkiError> {
    let not_before = now.checked_sub(BACKDATE_SECS).ok_or(PkiError::Time)?;
    let not_after = now.checked_add(validity_secs).ok_or(PkiError::Time)?;
    Ok((unix_time(not_before)?, unix_time(not_after)?, not_after))
}

fn unix_time(secs: u64) -> Result<OffsetDateTime, PkiError> {
    let secs = i64::try_from(secs).map_err(|_| PkiError::Time)?;
    OffsetDateTime::from_unix_timestamp(secs).map_err(|_| PkiError::Time)
}

/// A PKCS#8 PEM private key. The decoded DER is wiped once rcgen has read it.
///
/// Only the 54-byte seed-only ML-DSA-87 PKCS#8 form this crate writes is
/// accepted; an expanded key, a key of another algorithm or trailing bytes is
/// `RootKeyNotMlDsa87`, before rcgen parses anything.
fn load_private_key(private_key_pem: &str) -> Result<SecretKey, PkiError> {
    let pkcs8 = PrivatePkcs8KeyDer::from_pem_slice(private_key_pem.as_bytes())
        .map_err(|_| PkiError::RootUnreadable(rcgen::Error::CouldNotParseKeyPair))?;
    let mut der = PrivateKeyDer::from(pkcs8);
    if !is_seed_only_ml_dsa_87(der.secret_der()) {
        der.zeroize();
        return Err(PkiError::RootKeyNotMlDsa87);
    }
    let key = KeyPair::try_from(&der);
    der.zeroize();
    key.map(SecretKey).map_err(PkiError::RootUnreadable)
}

/// PKCS#8 header of a seed-only ML-DSA-87 key: version 0, the ML-DSA-87
/// algorithm identifier (2.16.840.1.101.3.4.3.19), and an OCTET STRING that
/// holds the `[0]` seed of 32 bytes.
const SEED_ONLY_ML_DSA_87_PREFIX: [u8; 22] = [
    0x30, 0x34, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
    0x03, 0x13, 0x04, 0x22, 0x80, 0x20,
];
const SEED_ONLY_ML_DSA_87_LENGTH: usize = 54;

fn is_seed_only_ml_dsa_87(pkcs8: &[u8]) -> bool {
    pkcs8.len() == SEED_ONLY_ML_DSA_87_LENGTH && pkcs8.starts_with(&SEED_ONLY_ML_DSA_87_PREFIX)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

struct Hex<'a>(&'a [u8]);

impl fmt::Debug for Hex<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}
