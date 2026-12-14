use std::sync::{Arc, OnceLock};

use rustls::crypto::aws_lc_rs::{self, cipher_suite, kx_group};
use rustls::crypto::{CryptoProvider, KeyProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::PrivateKeyDer;
use rustls::sign::SigningKey;
use rustls::{CipherSuite, NamedGroup, SignatureScheme};

use crate::error::TlsError;

/// The two TLS profiles. There is no third and no way to widen either.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Profile {
    /// Chio-to-Chio links: `MLKEM1024`, ML-DSA-87 certificates, one suite.
    Chio,
    /// Third-party links: two hybrid groups and WebPKI trust.
    External,
}

const CHIO_GROUPS: &[NamedGroup] = &[NamedGroup::MLKEM1024];
const EXTERNAL_GROUPS: &[NamedGroup] =
    &[NamedGroup::X25519MLKEM768, NamedGroup::secp384r1MLKEM1024];

const CHIO_SUITES: &[CipherSuite] = &[CipherSuite::TLS13_AES_256_GCM_SHA384];
const EXTERNAL_SUITES: &[CipherSuite] = &[
    CipherSuite::TLS13_AES_256_GCM_SHA384,
    CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
];

/// The only signature scheme a `Chio` peer may use, for certificates and for
/// CertificateVerify.
const CHIO_SIGNATURE_SCHEME: SignatureScheme = SignatureScheme::ML_DSA_87;

/// The refusal for a `Chio` identity whose private key is not ML-DSA-87.
pub(crate) const ML_DSA_87_KEY_ONLY: &str =
    "the Chio profile accepts only an ML-DSA-87 private key";

type CachedProvider = Result<Arc<CryptoProvider>, &'static str>;

static CHIO_PROVIDER: OnceLock<CachedProvider> = OnceLock::new();
static EXTERNAL_PROVIDER: OnceLock<CachedProvider> = OnceLock::new();

impl Profile {
    /// Chio: `[MLKEM1024]`. External: `[X25519MLKEM768, secp384r1MLKEM1024]`,
    /// in that order.
    pub fn key_exchange_groups(self) -> &'static [NamedGroup] {
        match self {
            Profile::Chio => CHIO_GROUPS,
            Profile::External => EXTERNAL_GROUPS,
        }
    }

    /// The TLS 1.3 cipher suites of this profile, in preference order.
    pub(crate) fn cipher_suites(self) -> &'static [CipherSuite] {
        match self {
            Profile::Chio => CHIO_SUITES,
            Profile::External => EXTERNAL_SUITES,
        }
    }

    /// The restricted provider for this profile. Built once and cached.
    pub fn provider(self) -> Result<Arc<CryptoProvider>, TlsError> {
        let cell = match self {
            Profile::Chio => &CHIO_PROVIDER,
            Profile::External => &EXTERNAL_PROVIDER,
        };
        cell.get_or_init(|| build_provider(self))
            .clone()
            .map_err(TlsError::ProviderMissing)
    }
}

fn build_provider(profile: Profile) -> CachedProvider {
    let base = aws_lc_rs::default_provider();
    let provider = match profile {
        Profile::Chio => CryptoProvider {
            cipher_suites: vec![cipher_suite::TLS13_AES_256_GCM_SHA384],
            kx_groups: vec![kx_group::MLKEM1024],
            signature_verification_algorithms: ml_dsa_87_only(
                base.signature_verification_algorithms,
            )?,
            key_provider: &MlDsa87Keys,
            ..base
        },
        Profile::External => CryptoProvider {
            cipher_suites: vec![
                cipher_suite::TLS13_AES_256_GCM_SHA384,
                cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
            ],
            kx_groups: vec![kx_group::X25519MLKEM768, kx_group::SECP384R1MLKEM1024],
            ..base
        },
    };
    Ok(Arc::new(provider))
}

/// The ML-DSA-87 entry of the stock verification table, and nothing else.
///
/// The stock mapping is a `&'static` slice, so the one-element subslice is
/// `&'static` as well and nothing has to be leaked.
fn ml_dsa_87_only(
    stock: WebPkiSupportedAlgorithms,
) -> Result<WebPkiSupportedAlgorithms, &'static str> {
    const MISSING: &str = "ML-DSA-87 verification";
    let mapping = stock.mapping;
    let index = mapping
        .iter()
        .position(|(scheme, _)| *scheme == CHIO_SIGNATURE_SCHEME)
        .ok_or(MISSING)?;
    let entry = mapping.get(index..=index).ok_or(MISSING)?;
    let all = entry.first().map(|(_, algs)| *algs).ok_or(MISSING)?;
    if all.is_empty() {
        return Err(MISSING);
    }
    Ok(WebPkiSupportedAlgorithms {
        all,
        mapping: entry,
    })
}

/// True when `provider` has exactly the groups, suites and (for `Chio`)
/// signature schemes of `profile`.
pub(crate) fn provider_matches(provider: &CryptoProvider, profile: Profile) -> bool {
    let groups_match = provider
        .kx_groups
        .iter()
        .map(|group| group.name())
        .eq(profile.key_exchange_groups().iter().copied());
    let suites_are_tls13 = provider
        .cipher_suites
        .iter()
        .all(|suite| matches!(suite, rustls::SupportedCipherSuite::Tls13(_)));
    let suites_match = provider
        .cipher_suites
        .iter()
        .map(|suite| suite.suite())
        .eq(profile.cipher_suites().iter().copied());
    let signatures_match = match profile {
        Profile::Chio => {
            let algorithms = &provider.signature_verification_algorithms;
            algorithms.all.len() == 1
                && algorithms
                    .mapping
                    .iter()
                    .map(|(scheme, _)| *scheme)
                    .eq(std::iter::once(CHIO_SIGNATURE_SCHEME))
        }
        Profile::External => true,
    };
    groups_match && suites_are_tls13 && suites_match && signatures_match
}

/// Loads a private key with the stock aws-lc-rs loader and refuses any key
/// that cannot sign with ML-DSA-87.
#[derive(Debug)]
struct MlDsa87Keys;

impl KeyProvider for MlDsa87Keys {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, rustls::Error> {
        let key = aws_lc_rs::default_provider()
            .key_provider
            .load_private_key(key_der)?;
        // `SigningKey::algorithm()` reports an unknown value for ML-DSA, so
        // the scheme the key can sign with is the test.
        if key.choose_scheme(&[CHIO_SIGNATURE_SCHEME]).is_none() {
            return Err(rustls::Error::General(ML_DSA_87_KEY_ONLY.to_owned()));
        }
        Ok(key)
    }
}
