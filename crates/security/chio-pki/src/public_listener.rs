use std::fmt;

use rcgen::{
    CertificateParams, ExtendedKeyUsagePurpose, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P384_SHA384,
};
use zeroize::Zeroizing;

use crate::error::PkiError;
use crate::root::{distinguished_name, dns_names as dns_subject_names, SecretKey};

/// A P-384 key and a PKCS#10 request for a browser-facing listener. The certificate comes from
/// a public or operator CA, not from this crate. Boundary register row 12.
///
/// `Debug` prints the request only.
pub struct PublicListenerRequest {
    pub private_key_pem: Zeroizing<String>,
    pub csr_pem: String,
}

impl fmt::Debug for PublicListenerRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicListenerRequest")
            .field("csr_pem", &self.csr_pem)
            .finish_non_exhaustive()
    }
}

/// The only classical key this crate generates. The request names every DNS
/// name in `dns_names`, the first one as the common name, and asks for server
/// authentication.
pub fn public_listener_request(dns_names: &[String]) -> Result<PublicListenerRequest, PkiError> {
    let first = dns_names.first().ok_or(PkiError::NoSubjectName)?;
    let mut params = CertificateParams::new(Vec::<String>::new()).map_err(PkiError::Generate)?;
    params.subject_alt_names = dns_subject_names(dns_names)?;
    params.distinguished_name = distinguished_name(first)?;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let key =
        SecretKey(KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).map_err(PkiError::Generate)?);
    let csr_pem = params
        .serialize_request(&key)
        .and_then(|request| request.pem())
        .map_err(PkiError::Generate)?;
    Ok(PublicListenerRequest {
        private_key_pem: key.pkcs8_pem(),
        csr_pem,
    })
}
