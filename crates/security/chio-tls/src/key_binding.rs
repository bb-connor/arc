//! Binds an identity's private key to its leaf certificate.
//!
//! rustls checks that a key matches its certificate only when the loaded
//! signing key reports its public half; when it cannot, rustls treats the
//! result as unknown and accepts the pair. This module never relies on that
//! check. For `Chio` it derives the ML-DSA-87 public key from the private key
//! itself, through aws-lc-rs. For both profiles it compares the public key,
//! as DER `SubjectPublicKeyInfo` bytes, with the leaf certificate's. A key
//! whose public half cannot be determined is refused.

use std::sync::Arc;

use aws_lc_rs::encoding::AsDer as _;
use aws_lc_rs::signature::{KeyPair as _, PqdsaKeyPair, ML_DSA_87_SIGNING};
use rustls::client::ResolvesClientCert;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::SignatureScheme;

use crate::error::TlsError;
use crate::profile::{Profile, ML_DSA_87_KEY_ONLY};

/// Load `key` with `provider`'s key loader and pair it with `chain`, after
/// proving that the key's public half is the leaf certificate's
/// `SubjectPublicKeyInfo`.
pub(crate) fn certified_key(
    profile: Profile,
    provider: &CryptoProvider,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<CertifiedKey>, TlsError> {
    let leaf = chain.first().ok_or(TlsError::EmptyChain)?;
    let leaf_spki = subject_public_key_info(leaf.as_ref())?.to_vec();
    // Derived from the private key by this crate, before rustls sees it.
    let derived_spki = match profile {
        Profile::Chio => Some(ml_dsa_87_spki(&key)?),
        Profile::External => None,
    };
    let signing_key = provider
        .key_provider
        .load_private_key(key)
        .map_err(TlsError::Config)?;
    let reported_spki = signing_key.public_key();
    let reported_matches = reported_spki.as_ref().map(|spki| {
        let reported: &[u8] = spki.as_ref();
        reported == leaf_spki.as_slice()
    });
    match (derived_spki, reported_matches) {
        // Chio: the derived key decides. A key rustls reports must agree too.
        (Some(derived), reported) => {
            if derived != leaf_spki || reported == Some(false) {
                return Err(TlsError::KeyMismatch);
            }
        }
        // External: rustls's report is the only source, so it must exist.
        (None, Some(true)) => {}
        (None, Some(false)) => return Err(TlsError::KeyMismatch),
        (None, None) => return Err(TlsError::KeyUnverifiable),
    }
    Ok(Arc::new(CertifiedKey::new(chain, signing_key)))
}

/// The DER `SubjectPublicKeyInfo` of the ML-DSA-87 key in a PKCS#8 document.
/// Any other key is refused with the same error the Chio key loader gives.
fn ml_dsa_87_spki(key: &PrivateKeyDer<'_>) -> Result<Vec<u8>, TlsError> {
    let wrong_key = || TlsError::Config(rustls::Error::General(ML_DSA_87_KEY_ONLY.to_owned()));
    let PrivateKeyDer::Pkcs8(pkcs8) = key else {
        return Err(wrong_key());
    };
    let key_pair = PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, pkcs8.secret_pkcs8_der())
        .map_err(|_| wrong_key())?;
    let spki = key_pair
        .public_key()
        .as_der()
        .map_err(|_| TlsError::KeyUnverifiable)?;
    let spki: &[u8] = spki.as_ref();
    Ok(spki.to_vec())
}

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;
const EXPLICIT_VERSION: u8 = 0xa0;

/// One DER element split off the front of `input`.
struct Element<'a> {
    tag: u8,
    /// Tag, length and contents.
    whole: &'a [u8],
    contents: &'a [u8],
    rest: &'a [u8],
}

fn split_element(input: &[u8]) -> Option<Element<'_>> {
    let (&tag, after_tag) = input.split_first()?;
    let (&first, after_first) = after_tag.split_first()?;
    let (length, after_header) = if first < 0x80 {
        (usize::from(first), after_first)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 {
            return None;
        }
        let length = after_first
            .get(..count)?
            .iter()
            .try_fold(0_usize, |acc, byte| {
                acc.checked_mul(256)?.checked_add(usize::from(*byte))
            })?;
        (length, after_first.get(count..)?)
    };
    let header = input.len().checked_sub(after_header.len())?;
    Some(Element {
        tag,
        whole: input.get(..header.checked_add(length)?)?,
        contents: after_header.get(..length)?,
        rest: after_header.get(length..)?,
    })
}

fn expect(input: &[u8], tag: u8) -> Result<Element<'_>, TlsError> {
    split_element(input)
        .filter(|element| element.tag == tag)
        .ok_or(TlsError::MalformedLeaf)
}

/// The DER `SubjectPublicKeyInfo` element of an X.509 certificate (RFC 5280
/// section 4.1). Only the structure up to that field is read; full validation
/// is the verifier's job.
fn subject_public_key_info(certificate: &[u8]) -> Result<&[u8], TlsError> {
    let outer = expect(certificate, SEQUENCE)?;
    if !outer.rest.is_empty() {
        return Err(TlsError::MalformedLeaf);
    }
    let mut fields = expect(outer.contents, SEQUENCE)?.contents;
    if fields.first() == Some(&EXPLICIT_VERSION) {
        fields = expect(fields, EXPLICIT_VERSION)?.rest;
    }
    fields = expect(fields, INTEGER)?.rest; // serialNumber
    for _signature_issuer_validity_subject in 0..4 {
        fields = expect(fields, SEQUENCE)?.rest;
    }
    Ok(expect(fields, SEQUENCE)?.whole)
}

/// Always presents the one certified key this crate built and checked.
#[derive(Debug)]
pub(crate) struct OneCertifiedKey(pub(crate) Arc<CertifiedKey>);

impl ResolvesServerCert for OneCertifiedKey {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

impl ResolvesClientCert for OneCertifiedKey {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }

    fn has_certs(&self) -> bool {
        true
    }
}
