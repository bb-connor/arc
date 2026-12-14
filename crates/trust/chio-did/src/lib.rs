//! `did:chio` identifiers and their resolution to a checked key.
//!
//! `did:chio:<64 lowercase hex>` names a [`KeyId`]: the SHA-256 name of an
//! ML-DSA-87 public key. The identifier holds no key. A key is obtained only
//! by resolving the id through a caller's [`KeyResolver`] (a key directory, or
//! a [`chio_core_types::crypto::KeySet`] built from an envelope's `keys` side
//! table), and [`DidChio::resolve`] refuses any key whose recomputed id is not
//! the DID's id. No other DID method is parsed, and resolution never touches
//! the network.
//!
//! Whether a resolved key is trusted, current, revoked or suspended is the
//! resolver's and the verifier's question: a resolver that withholds a key
//! makes the DID unresolved. Production callers must supply a status-aware
//! resolver that withholds keys revoked or suspended at the artifact's
//! anchored position. This crate checks identity, not lifecycle status.
//!
//! A [`BoundDid`] renders a W3C DID document ([`DidDocument`]) for outside
//! consumers. Its one verification method is a `JsonWebKey` (W3C Controlled
//! Identifiers 1.0, section 2.2.3) whose `publicKeyJwk` is an `AKP` JWK with
//! `alg` `ML-DSA-87` (RFC 9964, "ML-DSA for JOSE and COSE", May 2026, published
//! from draft-ietf-cose-dilithium-11, section 3). Chio's own reader accepts
//! only that form.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod document;
#[cfg(feature = "fuzz")]
pub mod fuzz;

pub use document::DidDocument;

use std::fmt;
use std::str::FromStr;

use chio_core_types::canonical::JsonObject;
use chio_core_types::crypto::{KeyId, KeyResolver, PublicKey};
use serde::de::{Deserializer, Visitor};
use serde::{Deserialize, Serialize, Serializer};
use url::Url;

const DID_CHIO_PREFIX: &str = "did:chio:";
const VERIFICATION_METHOD_FRAGMENT: &str = "key-1";
pub const RECEIPT_LOG_SERVICE_TYPE: &str = "ChioReceiptLogService";
pub const PASSPORT_STATUS_SERVICE_TYPE: &str = "ChioPassportStatusService";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DidError {
    #[error("did:chio identifiers must start with did:chio:")]
    InvalidPrefix,

    #[error("did:chio method-specific identifier must be exactly 64 lowercase hex characters")]
    InvalidMethodSpecificId,

    #[error("did:chio key id is not known to the resolver")]
    Unresolved,

    #[error("did:chio resolver returned a key whose id is not the DID's key id")]
    KeyMismatch,

    #[error("invalid service endpoint URL: {0}")]
    InvalidServiceEndpoint(String),

    #[error("did:chio service {0:?} is not a fragment of the document's DID")]
    ForeignService(String),

    #[error("did:chio service id {0:?} appears twice")]
    DuplicateService(String),

    #[error("invalid did:chio document: {0}")]
    InvalidDocument(&'static str),
}

/// `did:chio:<KeyId as 64 lowercase hex>`. Holds no key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DidChio(KeyId);

impl DidChio {
    /// The DID that names `id`.
    #[must_use]
    pub const fn from_key_id(id: KeyId) -> Self {
        Self(id)
    }

    /// The DID that names `key`. The key itself is not kept.
    #[must_use]
    pub fn for_public_key(key: &PublicKey) -> Self {
        Self::from_key_id(key.id())
    }

    /// The key id this DID names.
    #[must_use]
    pub fn key_id(&self) -> &KeyId {
        &self.0
    }

    /// `did:chio:<hex>#key-1`, the DID's one verification method.
    #[must_use]
    pub fn verification_method_id(&self) -> String {
        format!("{self}#{VERIFICATION_METHOD_FRAGMENT}")
    }

    /// Resolve this DID's key through `keys` and check that the key hashes to
    /// this DID's id.
    ///
    /// The id check is made here even though [`chio_core_types::crypto::KeySet`]
    /// already re-hashes on load: [`KeyResolver`] is a trait, and the binding
    /// must not rest on every implementation getting it right.
    ///
    /// # Errors
    ///
    /// [`DidError::Unresolved`] when `keys` has no key for the id (an unknown,
    /// withheld, revoked or suspended key, a seal key, or any pre-cutover DID
    /// text), and [`DidError::KeyMismatch`] when `keys` returns a key whose
    /// recomputed id differs.
    pub fn resolve(&self, keys: &dyn KeyResolver) -> Result<BoundDid, DidError> {
        let key = keys.resolve(&self.0).ok_or(DidError::Unresolved)?;
        if key.id() != self.0 {
            return Err(DidError::KeyMismatch);
        }
        Ok(BoundDid { did: *self, key })
    }
}

impl fmt::Display for DidChio {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{DID_CHIO_PREFIX}{}", self.0)
    }
}

impl FromStr for DidChio {
    type Err = DidError;

    /// `did:chio:` followed by exactly 64 characters of `[0-9a-f]`. Upper
    /// case, `0x`, whitespace, a fragment, a query or any other length is
    /// refused.
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let suffix = value
            .strip_prefix(DID_CHIO_PREFIX)
            .ok_or(DidError::InvalidPrefix)?;
        KeyId::from_hex(suffix)
            .map(Self)
            .map_err(|_| DidError::InvalidMethodSpecificId)
    }
}

impl Serialize for DidChio {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for DidChio {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct DidChioVisitor;

        impl Visitor<'_> for DidChioVisitor {
            type Value = DidChio;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter
                    .write_str("a did:chio: identifier with a 64-character lowercase hex key id")
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<DidChio, E> {
                DidChio::from_str(value).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(DidChioVisitor)
    }
}

/// A DID whose key was resolved and checked against the DID's id. Only
/// [`DidChio::resolve`] builds one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundDid {
    did: DidChio,
    key: PublicKey,
}

impl BoundDid {
    /// The DID.
    #[must_use]
    pub fn did(&self) -> &DidChio {
        &self.did
    }

    /// The key the DID names, checked against its id.
    #[must_use]
    pub fn public_key(&self) -> &PublicKey {
        &self.key
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolveOptions {
    services: Vec<DidService>,
}

impl ResolveOptions {
    #[must_use]
    pub fn with_service(mut self, service: DidService) -> Self {
        self.services.push(service);
        self
    }

    #[must_use]
    pub fn services(&self) -> &[DidService] {
        &self.services
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DidService {
    pub id: String,
    #[serde(rename = "type")]
    pub service_type: String,
    #[serde(rename = "serviceEndpoint")]
    pub service_endpoint: String,
}

impl<'de> Deserialize<'de> for DidService {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields, rename_all = "camelCase")]
        struct Service {
            id: String,
            #[serde(rename = "type")]
            service_type: String,
            service_endpoint: String,
        }

        let JsonObject(service) = JsonObject::<Service>::deserialize(deserializer)?;
        Ok(Self {
            id: service.id,
            service_type: service.service_type,
            service_endpoint: service.service_endpoint,
        })
    }
}

impl DidService {
    /// A service whose endpoint is an `https` URL.
    ///
    /// # Errors
    ///
    /// [`DidError::InvalidServiceEndpoint`] when the endpoint does not parse
    /// as a URL or its scheme is not `https`.
    pub fn new(
        id: impl Into<String>,
        service_type: impl Into<String>,
        service_endpoint: impl Into<String>,
    ) -> Result<Self, DidError> {
        let service_endpoint = service_endpoint.into();
        check_https_endpoint(&service_endpoint)?;
        Ok(Self {
            id: id.into(),
            service_type: service_type.into(),
            service_endpoint,
        })
    }

    /// The `ordinal`-th receipt-log service of `did`.
    ///
    /// # Errors
    ///
    /// As [`DidService::new`].
    pub fn receipt_log(
        did: &DidChio,
        ordinal: usize,
        service_endpoint: impl Into<String>,
    ) -> Result<Self, DidError> {
        let fragment = service_fragment("receipt-log", ordinal);
        Self::new(
            format!("{did}#{fragment}"),
            RECEIPT_LOG_SERVICE_TYPE,
            service_endpoint,
        )
    }

    /// The `ordinal`-th passport-status service of `did`.
    ///
    /// # Errors
    ///
    /// As [`DidService::new`].
    pub fn passport_status(
        did: &DidChio,
        ordinal: usize,
        service_endpoint: impl Into<String>,
    ) -> Result<Self, DidError> {
        let fragment = service_fragment("passport-status", ordinal);
        Self::new(
            format!("{did}#{fragment}"),
            PASSPORT_STATUS_SERVICE_TYPE,
            service_endpoint,
        )
    }
}

fn check_https_endpoint(service_endpoint: &str) -> Result<(), DidError> {
    let parsed = Url::parse(service_endpoint)
        .map_err(|error| DidError::InvalidServiceEndpoint(error.to_string()))?;
    if parsed.scheme() != "https" {
        return Err(DidError::InvalidServiceEndpoint(
            "service endpoint must use https".to_string(),
        ));
    }
    Ok(())
}

fn service_fragment(base: &str, ordinal: usize) -> String {
    if ordinal == 0 {
        base.to_string()
    } else {
        format!("{base}-{}", ordinal as u128 + 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chio_core_types::crypto::{KeySet, SealPublicKey};
    use chio_core_types::Keypair;

    fn key(seed: u8) -> PublicKey {
        Keypair::from_seed(&[seed; 32]).public_key()
    }

    fn fixed_did() -> DidChio {
        DidChio::for_public_key(&key(7))
    }

    /// A resolver that answers every id with the one key it holds.
    struct AnswersWith(PublicKey);

    impl KeyResolver for AnswersWith {
        fn resolve(&self, _id: &KeyId) -> Option<PublicKey> {
            Some(self.0.clone())
        }
    }

    #[test]
    fn did_text_is_the_key_id_hex() {
        let key = key(7);
        let did = DidChio::for_public_key(&key);

        assert_eq!(did.key_id(), &key.id());
        assert_eq!(did, DidChio::from_key_id(key.id()));
        assert_eq!(did.to_string(), format!("did:chio:{}", key.id().to_hex()));
    }

    #[test]
    fn parse_and_display_round_trip() {
        let did = fixed_did();
        let text = did.to_string();
        let parsed = DidChio::from_str(&text).unwrap();

        assert_eq!(parsed, did);
        assert_eq!(parsed.to_string(), text);
    }

    #[test]
    fn rejects_invalid_method_specific_id() {
        let error = DidChio::from_str("did:chio:not-hex").unwrap_err();
        assert_eq!(error, DidError::InvalidMethodSpecificId);
    }

    #[test]
    fn rejects_uppercase_method_specific_id() {
        let canonical = fixed_did().to_string();
        let uppercase_suffix = canonical[DID_CHIO_PREFIX.len()..].to_uppercase();
        let did = format!("{DID_CHIO_PREFIX}{uppercase_suffix}");

        let error = DidChio::from_str(&did).unwrap_err();
        assert_eq!(error, DidError::InvalidMethodSpecificId);
    }

    #[test]
    fn uppercase_0x_and_wrong_length_suffixes_are_refused() {
        let hex = fixed_did().key_id().to_hex();
        let mut one_upper = hex.clone();
        one_upper.replace_range(0..1, "A");

        for suffix in [
            one_upper,
            format!("0x{hex}"),
            format!("0x{}", &hex[2..]),
            hex[..63].to_string(),
            format!("{hex}0"),
            String::new(),
            format!(" {}", &hex[1..]),
            format!("{}\n", &hex[..63]),
            format!("{}g", &hex[..63]),
            format!("{hex}#{VERIFICATION_METHOD_FRAGMENT}"),
            format!("{hex}?service=receipt-log"),
        ] {
            let text = format!("{DID_CHIO_PREFIX}{suffix}");
            assert_eq!(
                DidChio::from_str(&text),
                Err(DidError::InvalidMethodSpecificId),
                "{text:?} must be refused"
            );
        }
    }

    #[test]
    fn other_did_methods_and_prefix_spellings_are_refused() {
        let hex = fixed_did().key_id().to_hex();
        for text in [
            format!("did:key:z6Mk{hex}"),
            format!("did:jwk:{hex}"),
            "did:web:trust.example.com".to_string(),
            format!("DID:chio:{hex}"),
            format!("did:CHIO:{hex}"),
            format!("did:chio{hex}"),
            format!(" did:chio:{hex}"),
            hex.clone(),
            String::new(),
        ] {
            assert_eq!(
                DidChio::from_str(&text),
                Err(DidError::InvalidPrefix),
                "{text:?} must be refused"
            );
        }
    }

    #[test]
    fn resolve_through_a_key_set_binds_the_key() {
        let wanted = key(7);
        let keys = KeySet::from_untrusted_keys([key(3), wanted.clone(), key(11)]).unwrap();
        let did = DidChio::for_public_key(&wanted);

        let bound = did.resolve(&keys).unwrap();

        assert_eq!(bound.did(), &did);
        assert_eq!(bound.public_key().id(), wanted.id());
        assert_eq!(bound.public_key().as_bytes(), wanted.as_bytes());
    }

    #[test]
    fn resolve_refuses_an_unknown_id() {
        let did = fixed_did();

        assert_eq!(did.resolve(&KeySet::default()), Err(DidError::Unresolved));

        let others = KeySet::from_untrusted_keys([key(3), key(11)]).unwrap();
        assert_eq!(did.resolve(&others), Err(DidError::Unresolved));
    }

    #[test]
    fn resolve_refuses_a_resolver_that_returns_another_key() {
        let did = fixed_did();
        let other = key(8);
        assert_ne!(other.id(), *did.key_id());

        assert_eq!(did.resolve(&AnswersWith(other)), Err(DidError::KeyMismatch));
        // A resolver that answers honestly for this id still binds.
        assert!(did.resolve(&AnswersWith(key(7))).is_ok());
    }

    #[test]
    fn pre_cutover_did_text_is_unresolved() {
        // A key-bearing DID from before the cutover: 64 lowercase hex
        // characters of raw public key (here the RFC 8032 section 7.1 TEST 1
        // public key). It parses as a key id that no key hashes to.
        let text = "did:chio:d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        let did = DidChio::from_str(text).unwrap();
        let keys = KeySet::from_untrusted_keys([key(7), key(9)]).unwrap();

        assert_eq!(did.resolve(&keys), Err(DidError::Unresolved));
    }

    #[test]
    fn seal_key_did_does_not_resolve() {
        let seal = SealPublicKey::from_bytes(&[0x5a; 64]).unwrap();
        let did = DidChio::from_key_id(seal.id());
        let keys = KeySet::from_untrusted_keys([key(7), key(9)]).unwrap();

        assert_eq!(did.resolve(&keys), Err(DidError::Unresolved));
        // No signing key hashes to a seal key's id, so a resolver that
        // answers a seal id with a signing key is refused.
        assert_eq!(
            did.resolve(&AnswersWith(key(7))),
            Err(DidError::KeyMismatch)
        );
    }

    #[test]
    fn serde_uses_the_text_form_and_refuses_bad_text() {
        let did = fixed_did();
        let json = serde_json::to_string(&did).unwrap();
        assert_eq!(json, format!("\"{did}\""));
        assert_eq!(serde_json::from_str::<DidChio>(&json).unwrap(), did);

        let hex = did.key_id().to_hex();
        for bad in [
            format!("\"did:chio:{}\"", hex.to_uppercase()),
            format!("\"did:key:{hex}\""),
            format!("\"did:chio:{}\"", &hex[..63]),
            format!("\"{hex}\""),
            "42".to_string(),
            "null".to_string(),
            format!("{{\"id\":\"{did}\"}}"),
        ] {
            assert!(
                serde_json::from_str::<DidChio>(&bad).is_err(),
                "{bad} must be refused"
            );
        }
    }

    #[test]
    fn verification_method_id_uses_key_1() {
        let did = fixed_did();
        assert_eq!(
            did.verification_method_id(),
            format!("did:chio:{}#key-1", did.key_id().to_hex())
        );
    }

    #[test]
    fn service_fragment_uses_unsuffixed_first_entry_and_one_based_suffixes() {
        assert_eq!(service_fragment("receipt-log", 0), "receipt-log");
        assert_eq!(service_fragment("receipt-log", 1), "receipt-log-2");
        assert_eq!(service_fragment("passport-status", 9), "passport-status-10");
    }

    #[test]
    fn receipt_log_preserves_one_based_suffixes_at_the_ordinal_limit() -> Result<(), DidError> {
        let did = fixed_did();
        let endpoint = "https://trust.example.com/v1/receipts";
        let penultimate = DidService::receipt_log(&did, usize::MAX - 1, endpoint)?;
        let last = DidService::receipt_log(&did, usize::MAX, endpoint)?;
        assert_eq!(penultimate.id, format!("{did}#receipt-log-{}", usize::MAX));
        assert_eq!(
            last.id,
            format!("{did}#receipt-log-{}", 1_u128 << usize::BITS)
        );
        Ok(())
    }

    #[test]
    fn passport_status_preserves_one_based_suffixes_at_the_ordinal_limit() -> Result<(), DidError> {
        let did = fixed_did();
        let endpoint = "https://trust.example.com/v1/status";
        let penultimate = DidService::passport_status(&did, usize::MAX - 1, endpoint)?;
        let last = DidService::passport_status(&did, usize::MAX, endpoint)?;
        assert_eq!(
            penultimate.id,
            format!("{did}#passport-status-{}", usize::MAX)
        );
        assert_eq!(
            last.id,
            format!("{did}#passport-status-{}", 1_u128 << usize::BITS)
        );
        Ok(())
    }

    #[test]
    fn service_endpoints_are_still_validated_at_the_ordinal_limit() {
        let did = fixed_did();
        for ordinal in [usize::MAX - 1, usize::MAX] {
            for endpoint in ["not-a-url", "http://trust.example.com/"] {
                assert!(matches!(
                    DidService::receipt_log(&did, ordinal, endpoint),
                    Err(DidError::InvalidServiceEndpoint(_))
                ));
                assert!(matches!(
                    DidService::passport_status(&did, ordinal, endpoint),
                    Err(DidError::InvalidServiceEndpoint(_))
                ));
            }
        }
    }

    #[test]
    fn attaches_validated_receipt_log_services_deterministically() {
        let did = fixed_did();
        let options = ResolveOptions::default()
            .with_service(
                DidService::receipt_log(&did, 0, "https://trust.example.com/v1/receipts").unwrap(),
            )
            .with_service(
                DidService::receipt_log(&did, 1, "https://mirror.example.com/v1/receipts").unwrap(),
            );

        let services = options.services();
        assert_eq!(services.len(), 2);
        assert_eq!(services[0].id, format!("{did}#receipt-log"));
        assert_eq!(services[1].id, format!("{did}#receipt-log-2"));
        assert_eq!(services[0].service_type, RECEIPT_LOG_SERVICE_TYPE);
        assert_eq!(
            services[1].service_endpoint,
            "https://mirror.example.com/v1/receipts"
        );
    }

    #[test]
    fn rejects_invalid_receipt_log_service_endpoint() {
        let did = fixed_did();
        let error = DidService::receipt_log(&did, 0, "not-a-url").unwrap_err();
        assert!(matches!(error, DidError::InvalidServiceEndpoint(_)));
    }

    #[test]
    fn rejects_non_https_service_endpoints() {
        let did = fixed_did();

        for endpoint in [
            "http://trust.example.com/v1/receipts",
            "file:///var/lib/chio/receipts.sqlite3",
            "ftp://trust.example.com/receipts",
        ] {
            let error = DidService::receipt_log(&did, 0, endpoint)
                .expect_err("non-https service endpoint must reject");
            assert!(
                matches!(error, DidError::InvalidServiceEndpoint(_)),
                "endpoint {endpoint:?} returned {error:?}"
            );
        }
    }
}
