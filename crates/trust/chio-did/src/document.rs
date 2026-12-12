//! The W3C DID document view of a [`BoundDid`], and Chio's reader for it.
//!
//! The document is a derived view for outside consumers. It has one
//! verification method, `did:chio:<hex>#key-1`, of type `JsonWebKey` (W3C
//! Controlled Identifiers 1.0, section 2.2.3), controlled by the DID and named
//! by `authentication` and `assertionMethod`. Its `publicKeyJwk` is an `AKP`
//! JWK (RFC 9964, "ML-DSA for JSON Object Signing and Encryption (JOSE) and
//! CBOR Object Signing and Encryption (COSE)", May 2026, published from
//! draft-ietf-cose-dilithium-11, section 3):
//!
//! ```json
//! { "kty": "AKP", "alg": "ML-DSA-87", "pub": "<base64url, no padding>" }
//! ```
//!
//! `pub` is the 2,592-byte ML-DSA-87 public key (RFC 9964 section 5, FIPS 204
//! section 5.3) in base64url without padding (RFC 7515 section 2).
//!
//! Chio's reader accepts only this form and fails closed on everything else:
//! another verification method type, another `kty` or `alg`, a `pub` that is
//! not exactly one ML-DSA-87 key in canonical unpadded base64url, any member
//! it does not know (a private `priv` or `d` member included), a key whose id
//! is not the DID's id, a method id, controller or reference that is not the
//! DID's, and a service that is not an `https` fragment of the DID. A
//! resolver outside Chio that does not know `AKP` gets no key.

use std::collections::BTreeSet;
use std::fmt;

use chio_core_types::canonical::JsonObject;
use chio_core_types::crypto::PublicKey;
use serde::de::{self, Deserializer, Visitor};
use serde::{Deserialize, Serialize, Serializer};

use crate::{
    check_https_endpoint, BoundDid, DidChio, DidError, DidService, ResolveOptions,
    VERIFICATION_METHOD_FRAGMENT,
};

/// The document's `@context`: the DID v1 context, then the W3C Controlled
/// Identifiers v1 context, which defines `JsonWebKey` and, in its scoped
/// context, `publicKeyJwk`. Chosen on 2026-12-12 from the published context
/// documents <https://www.w3.org/ns/did/v1> and <https://www.w3.org/ns/cid/v1>:
/// both are `@protected`, the DID v1 context defines neither `JsonWebKey` nor
/// `publicKeyJwk`, and every term the two share (`id`, `type`, `alsoKnownAs`,
/// `assertionMethod`, `authentication`, `capabilityDelegation`,
/// `capabilityInvocation`, `controller`, `keyAgreement`, `service` with its
/// scoped context, `verificationMethod`) has an identical definition in both,
/// so listing both redefines no protected term. The DID 1.1 context
/// (<https://www.w3.org/ns/did/v1.1>) was not used: its published document
/// could not be read to confirm that it defines both terms.
const DID_CONTEXT: [&str; 2] = [
    "https://www.w3.org/ns/did/v1",
    "https://www.w3.org/ns/cid/v1",
];
const JSON_WEB_KEY_TYPE: &str = "JsonWebKey";
const AKP_KEY_TYPE: &str = "AKP";
const ML_DSA_87_ALG: &str = "ML-DSA-87";

/// The label of `chio-core-types`' `pk1.` public-key text. The text after it
/// is exactly the unpadded base64url of the key bytes, so the JWK `pub`
/// member is that text without the label, and is decoded by the same strict
/// decoder.
const PUBLIC_KEY_TEXT_LABEL: &str = "pk1.";

/// A unit type that serializes as one fixed string and deserializes only
/// from that string.
macro_rules! fixed_str {
    ($name:ident, $value:expr) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        struct $name;

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str($value)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct FixedVisitor;

                impl Visitor<'_> for FixedVisitor {
                    type Value = $name;

                    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                        write!(formatter, "the string {:?}", $value)
                    }

                    fn visit_str<E: de::Error>(self, value: &str) -> Result<$name, E> {
                        if value == $value {
                            Ok($name)
                        } else {
                            Err(E::invalid_value(de::Unexpected::Str(value), &self))
                        }
                    }
                }

                deserializer.deserialize_str(FixedVisitor)
            }
        }
    };
}

/// [`DID_CONTEXT`], exactly: the same two strings in the same order and
/// nothing else.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DidContext;

impl Serialize for DidContext {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        DID_CONTEXT.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for DidContext {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ContextVisitor;

        impl<'de> Visitor<'de> for ContextVisitor {
            type Value = DidContext;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, "the array {DID_CONTEXT:?}")
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<DidContext, A::Error> {
                for (index, expected) in DID_CONTEXT.iter().enumerate() {
                    match seq.next_element::<String>()? {
                        Some(entry) if entry == *expected => {}
                        Some(entry) => {
                            return Err(de::Error::invalid_value(
                                de::Unexpected::Str(&entry),
                                &self,
                            ))
                        }
                        None => return Err(de::Error::invalid_length(index, &self)),
                    }
                }
                if seq.next_element::<de::IgnoredAny>()?.is_some() {
                    return Err(de::Error::invalid_length(DID_CONTEXT.len() + 1, &self));
                }
                Ok(DidContext)
            }
        }

        deserializer.deserialize_seq(ContextVisitor)
    }
}
fixed_str!(JsonWebKeyType, JSON_WEB_KEY_TYPE);
fixed_str!(AkpKeyType, AKP_KEY_TYPE);
fixed_str!(MlDsa87Alg, ML_DSA_87_ALG);

/// A DID document for one `did:chio` key. Built only by
/// [`BoundDid::document`] or by Chio's reader (deserialization), and in both
/// cases the key hashes to the DID's id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DidDocument {
    did: DidChio,
    key: PublicKey,
    services: Vec<DidService>,
}

impl DidDocument {
    /// The DID the document describes.
    #[must_use]
    pub fn did(&self) -> &DidChio {
        &self.did
    }

    /// The services, in document order.
    #[must_use]
    pub fn services(&self) -> &[DidService] {
        &self.services
    }

    fn to_wire(&self) -> WireDocument {
        let method_id = self.did.verification_method_id();
        WireDocument {
            context: DidContext,
            id: self.did,
            verification_method: vec![JsonObject(WireMethod {
                id: method_id.clone(),
                method_type: JsonWebKeyType,
                controller: self.did,
                public_key_jwk: JsonObject(AkpJwk {
                    kty: AkpKeyType,
                    alg: MlDsa87Alg,
                    key: self.key.clone(),
                }),
            })],
            authentication: vec![method_id.clone()],
            assertion_method: vec![method_id],
            service: self.services.clone(),
        }
    }

    fn from_wire(wire: WireDocument) -> Result<Self, DidError> {
        let WireDocument {
            context: DidContext,
            id: did,
            verification_method,
            authentication,
            assertion_method,
            service,
        } = wire;
        let method_id = did.verification_method_id();
        let [JsonObject(method)]: [JsonObject<WireMethod>; 1] = verification_method
            .try_into()
            .map_err(|_| DidError::InvalidDocument("expected exactly one verification method"))?;
        if method.id != method_id {
            return Err(DidError::InvalidDocument(
                "the verification method id is not the DID's #key-1",
            ));
        }
        if method.controller != did {
            return Err(DidError::InvalidDocument(
                "the verification method's controller is not the DID",
            ));
        }
        let JsonObject(AkpJwk { key, .. }) = method.public_key_jwk;
        if key.id() != *did.key_id() {
            return Err(DidError::KeyMismatch);
        }
        if authentication != [method_id.as_str()] {
            return Err(DidError::InvalidDocument(
                "authentication must name exactly the DID's #key-1",
            ));
        }
        if assertion_method != [method_id.as_str()] {
            return Err(DidError::InvalidDocument(
                "assertionMethod must name exactly the DID's #key-1",
            ));
        }
        check_services(&did, &service)?;
        Ok(Self {
            did,
            key,
            services: service,
        })
    }
}

impl Serialize for DidDocument {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_wire().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for DidDocument {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let JsonObject(wire) = JsonObject::<WireDocument>::deserialize(deserializer)?;
        Self::from_wire(wire).map_err(de::Error::custom)
    }
}

impl BoundDid {
    /// The DID document for this DID, its checked key and the services in
    /// `options`.
    ///
    /// # Errors
    ///
    /// [`DidError::ForeignService`] when a service id is not a fragment of
    /// this DID, [`DidError::DuplicateService`] when two services share an
    /// id, [`DidError::InvalidDocument`] when a service reuses the verification
    /// method id, and [`DidError::InvalidServiceEndpoint`] when an endpoint is not
    /// an `https` URL (a service built field by field skips that check in
    /// [`DidService::new`]). The document never carries what Chio's reader
    /// would refuse.
    pub fn document(&self, options: &ResolveOptions) -> Result<DidDocument, DidError> {
        check_services(&self.did, options.services())?;
        Ok(DidDocument {
            did: self.did,
            key: self.key.clone(),
            services: options.services().to_vec(),
        })
    }
}

/// Every service id is a non-empty fragment of `did`, no id repeats, and
/// every endpoint is an `https` URL.
fn check_services(did: &DidChio, services: &[DidService]) -> Result<(), DidError> {
    let prefix = format!("{did}#");
    let mut seen = BTreeSet::new();
    for service in services {
        let fragment = service
            .id
            .strip_prefix(&prefix)
            .ok_or_else(|| DidError::ForeignService(service.id.clone()))?;
        if fragment.is_empty() {
            return Err(DidError::ForeignService(service.id.clone()));
        }
        if fragment == VERIFICATION_METHOD_FRAGMENT {
            return Err(DidError::InvalidDocument(
                "service id conflicts with the verification method",
            ));
        }
        if !seen.insert(service.id.as_str()) {
            return Err(DidError::DuplicateService(service.id.clone()));
        }
        check_https_endpoint(&service.service_endpoint)?;
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct WireDocument {
    #[serde(rename = "@context")]
    context: DidContext,
    id: DidChio,
    verification_method: Vec<JsonObject<WireMethod>>,
    authentication: Vec<String>,
    assertion_method: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    service: Vec<DidService>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct WireMethod {
    id: String,
    #[serde(rename = "type")]
    method_type: JsonWebKeyType,
    controller: DidChio,
    public_key_jwk: JsonObject<AkpJwk>,
}

/// RFC 9964 section 3 `AKP` JWK for one ML-DSA-87 public key. `alg` is
/// required there and is required here.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AkpJwk {
    kty: AkpKeyType,
    alg: MlDsa87Alg,
    #[serde(
        rename = "pub",
        serialize_with = "serialize_pub",
        deserialize_with = "deserialize_pub"
    )]
    key: PublicKey,
}

fn serialize_pub<S: Serializer>(key: &PublicKey, serializer: S) -> Result<S::Ok, S::Error> {
    let text = key.to_text();
    let encoded = text.strip_prefix(PUBLIC_KEY_TEXT_LABEL).ok_or_else(|| {
        <S::Error as serde::ser::Error>::custom("public key text lost its pk1. label")
    })?;
    serializer.serialize_str(encoded)
}

fn deserialize_pub<'de, D: Deserializer<'de>>(deserializer: D) -> Result<PublicKey, D::Error> {
    struct PubVisitor;

    impl Visitor<'_> for PubVisitor {
        type Value = PublicKey;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("an ML-DSA-87 public key in unpadded base64url")
        }

        fn visit_str<E: de::Error>(self, value: &str) -> Result<PublicKey, E> {
            PublicKey::from_text(&format!("{PUBLIC_KEY_TEXT_LABEL}{value}")).map_err(|_| {
                E::custom(
                    "pub is not a 2592-byte ML-DSA-87 public key in canonical unpadded base64url",
                )
            })
        }
    }

    deserializer.deserialize_str(PubVisitor)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chio_core_types::crypto::{KeySet, PUBLIC_KEY_LEN};
    use chio_core_types::Keypair;
    use serde_json::{json, Value};

    fn bound(seed: u8) -> BoundDid {
        let key = Keypair::from_seed(&[seed; 32]).public_key();
        let keys = KeySet::from_untrusted_keys([key.clone()]).unwrap();
        DidChio::for_public_key(&key).resolve(&keys).unwrap()
    }

    fn document_json(seed: u8) -> Value {
        let bound = bound(seed);
        let options = ResolveOptions::default().with_service(
            DidService::receipt_log(bound.did(), 0, "https://trust.example.com/v1/receipts")
                .unwrap(),
        );
        serde_json::to_value(bound.document(&options).unwrap()).unwrap()
    }

    fn read(value: &Value) -> Result<DidDocument, serde_json::Error> {
        serde_json::from_value(value.clone())
    }

    fn jwk(value: &mut Value) -> &mut Value {
        &mut value["verificationMethod"][0]["publicKeyJwk"]
    }

    /// `own` with one change applied must be refused.
    fn refused_after(own: &Value, what: &str, mutate: impl FnOnce(&mut Value)) {
        let mut value = own.clone();
        mutate(&mut value);
        assert_refused(&value, what);
    }

    fn assert_refused(value: &Value, what: &str) {
        assert!(read(value).is_err(), "{what} must be refused: {value}");
    }

    #[test]
    fn did_document_verification_method_is_akp_ml_dsa_87() {
        let bound = bound(7);
        let did = bound.did().to_string();
        let method_id = bound.did().verification_method_id();
        let value =
            serde_json::to_value(bound.document(&ResolveOptions::default()).unwrap()).unwrap();

        let encoded = bound.public_key().to_text()[PUBLIC_KEY_TEXT_LABEL.len()..].to_string();
        assert_eq!(
            value,
            json!({
                "@context": ["https://www.w3.org/ns/did/v1", "https://www.w3.org/ns/cid/v1"],
                "id": did,
                "verificationMethod": [{
                    "id": method_id,
                    "type": "JsonWebKey",
                    "controller": did,
                    "publicKeyJwk": { "kty": "AKP", "alg": "ML-DSA-87", "pub": encoded },
                }],
                "authentication": [method_id],
                "assertionMethod": [method_id],
            })
        );
        // 2,592 bytes in unpadded base64url.
        assert_eq!(encoded.len(), 3456);
        assert!(!encoded.contains('='));
    }

    #[test]
    fn did_document_round_trips_and_pub_is_the_bound_key() {
        let bound = bound(9);
        let options = ResolveOptions::default()
            .with_service(
                DidService::receipt_log(bound.did(), 0, "https://trust.example.com/v1/receipts")
                    .unwrap(),
            )
            .with_service(
                DidService::passport_status(bound.did(), 0, "https://trust.example.com/v1/status")
                    .unwrap(),
            );
        let document = bound.document(&options).unwrap();
        let text = serde_json::to_string(&document).unwrap();
        let read: DidDocument = serde_json::from_str(&text).unwrap();

        assert_eq!(read, document);
        assert_eq!(read.did(), bound.did());
        assert_eq!(read.services(), options.services());
        assert_eq!(read.key.as_bytes(), bound.public_key().as_bytes());

        // The pub member alone decodes to the bound key's bytes.
        let value: Value = serde_json::from_str(&text).unwrap();
        let encoded = value["verificationMethod"][0]["publicKeyJwk"]["pub"]
            .as_str()
            .unwrap();
        let decoded = PublicKey::from_text(&format!("{PUBLIC_KEY_TEXT_LABEL}{encoded}")).unwrap();
        assert_eq!(decoded.as_bytes().len(), PUBLIC_KEY_LEN);
        assert_eq!(decoded.as_bytes(), bound.public_key().as_bytes());
        assert_eq!(
            value["verificationMethod"][0]["id"],
            bound.did().verification_method_id()
        );
    }

    #[test]
    fn did_document_without_services_has_no_service_member() {
        let value =
            serde_json::to_value(bound(7).document(&ResolveOptions::default()).unwrap()).unwrap();
        assert!(value.get("service").is_none());
        assert!(read(&value).is_ok());
    }

    #[test]
    fn did_document_with_another_key_type_is_refused() {
        for method_type in [
            "JsonWebKey2020",
            "Multikey",
            "EcdsaSecp256k1VerificationKey2019",
            "jsonwebkey",
            "",
        ] {
            let mut value = document_json(7);
            value["verificationMethod"][0]["type"] = json!(method_type);
            assert_refused(&value, method_type);
        }
        let mut multibase = document_json(7);
        let method = multibase["verificationMethod"][0].as_object_mut().unwrap();
        method.remove("publicKeyJwk");
        method.insert("type".into(), json!("Multikey"));
        method.insert("publicKeyMultibase".into(), json!("z6Mk"));
        assert_refused(&multibase, "a Multikey method");
    }

    #[test]
    fn akp_jwk_with_another_kty_alg_or_pub_is_refused() {
        for (member, bad) in [
            ("kty", json!("OKP")),
            ("kty", json!("EC")),
            ("kty", json!("RSA")),
            ("kty", json!("akp")),
            ("kty", json!(null)),
            ("alg", json!("ML-DSA-65")),
            ("alg", json!("ML-DSA-44")),
            ("alg", json!("EdDSA")),
            ("alg", json!("ml-dsa-87")),
            ("alg", json!(-50)),
        ] {
            let mut value = document_json(7);
            jwk(&mut value)[member] = bad.clone();
            assert_refused(&value, &format!("{member} = {bad}"));
        }

        let encoded = document_json(7)["verificationMethod"][0]["publicKeyJwk"]["pub"]
            .as_str()
            .unwrap()
            .to_string();
        let standard_alphabet = format!("+{}", &encoded[1..]);
        for bad_pub in [
            encoded[..encoded.len() - 4].to_string(),
            format!("{encoded}AAAA"),
            format!("{}=", &encoded[..encoded.len() - 1]),
            format!("{encoded}="),
            standard_alphabet,
            format!(" {}", &encoded[1..]),
            format!("pk1.{encoded}"),
            String::new(),
        ] {
            let mut value = document_json(7);
            jwk(&mut value)["pub"] = json!(bad_pub);
            assert_refused(&value, "a malformed pub");
        }

        for missing in ["kty", "alg", "pub"] {
            let mut value = document_json(7);
            jwk(&mut value).as_object_mut().unwrap().remove(missing);
            assert_refused(&value, &format!("a JWK without {missing}"));
        }
        for extra in ["priv", "seed", "d", "kid", "use", "crv"] {
            let mut value = document_json(7);
            jwk(&mut value)[extra] = json!("AAAA");
            assert_refused(&value, &format!("a JWK with {extra}"));
        }
    }

    #[test]
    fn akp_jwk_refuses_duplicate_pub_even_when_one_key_matches_the_did() {
        let mut own = document_json(7);
        let mut other = document_json(8);
        let text = serde_json::to_string(&own).unwrap();
        assert!(serde_json::from_str::<DidDocument>(&text).is_ok());

        // Preserve duplicate members on the wire. A Value would collapse them.
        let matching = format!(r#""pub":{}"#, jwk(&mut own)["pub"]);
        let foreign = format!(r#""pub":{}"#, jwk(&mut other)["pub"]);
        assert_ne!(matching, foreign);
        for pair in [
            format!("{matching},{foreign}"),
            format!("{foreign},{matching}"),
            format!("{matching},{matching}"),
        ] {
            let duplicate = text.replacen(&matching, &pair, 1);
            assert!(serde_json::from_str::<DidDocument>(&duplicate).is_err());
        }
    }

    #[test]
    fn raw_did_document_refuses_duplicate_identity_members(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let own = bound(7).document(&ResolveOptions::default())?;
        let other = bound(8).document(&ResolveOptions::default())?;
        let text = serde_json::to_string(&own)?;
        assert_eq!(serde_json::from_str::<DidDocument>(&text)?, own);
        assert_ne!(own.did(), other.did());

        // Keep both members on the wire. Parsing through Value would discard one.
        for (field, local, foreign) in [
            ("id", own.did().to_string(), other.did().to_string()),
            (
                "id",
                own.did().verification_method_id(),
                other.did().verification_method_id(),
            ),
            ("controller", own.did().to_string(), other.did().to_string()),
        ] {
            let matching = format!(r#""{field}":"{local}""#);
            let conflicting = format!(r#""{field}":"{foreign}""#);
            assert_eq!(text.matches(&matching).count(), 1);
            for pair in [
                format!("{matching},{conflicting}"),
                format!("{conflicting},{matching}"),
                format!("{matching},{matching}"),
            ] {
                let duplicate = text.replacen(&matching, &pair, 1);
                assert!(
                    matches!(serde_json::from_str::<DidDocument>(&duplicate), Err(e) if e.is_data()),
                    "expected rejection of duplicate {pair}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn document_requires_objects_at_every_level() -> Result<(), serde_json::Error> {
        let doc = document_json(7);
        let method = &doc["verificationMethod"][0];
        let jwk = &method["publicKeyJwk"];
        let service = &doc["service"][0];
        let parsed = read(&doc)?;
        assert_eq!(serde_json::to_value(&parsed)?, doc);

        // Use the actual field order. All values, including the key, remain valid.
        let as_array = json!([
            doc["@context"],
            doc["id"],
            doc["verificationMethod"],
            doc["authentication"],
            doc["assertionMethod"],
            doc["service"]
        ]);
        let mut array_method = doc.clone();
        array_method["verificationMethod"][0] =
            json!([method["id"], method["type"], method["controller"], jwk]);
        let mut array_jwk = doc.clone();
        array_jwk["verificationMethod"][0]["publicKeyJwk"] =
            json!([jwk["kty"], jwk["alg"], jwk["pub"]]);
        let mut array_service = doc.clone();
        array_service["service"][0] =
            json!([service["id"], service["type"], service["serviceEndpoint"]]);
        let mut extra_service_field = doc.clone();
        extra_service_field["service"][0]["unknown"] = json!(true);

        for invalid in [&array_service, &extra_service_field] {
            assert!(serde_json::from_value::<DidService>(invalid["service"][0].clone()).is_err());
        }
        for invalid in [
            as_array,
            array_method,
            array_jwk,
            array_service,
            extra_service_field,
        ] {
            let wire = serde_json::to_vec(&invalid)?;
            assert!(matches!(serde_json::from_slice::<DidDocument>(&wire), Err(e) if e.is_data()));
            assert!(matches!(read(&invalid), Err(e) if e.is_data()));
        }
        Ok(())
    }

    #[test]
    fn service_cannot_reuse_the_verification_method_id() -> Result<(), Box<dyn std::error::Error>> {
        let owner = bound(7);
        let mut doc = document_json(7);
        let method_id = owner.did().verification_method_id();
        doc["service"][0]["id"] = json!(method_id);
        let service = serde_json::from_value::<DidService>(doc["service"][0].clone())?;
        assert_eq!(
            owner.document(&ResolveOptions::default().with_service(service)),
            Err(DidError::InvalidDocument(
                "service id conflicts with the verification method"
            ))
        );
        assert!(matches!(read(&doc), Err(e) if e.is_data()));
        Ok(())
    }

    #[test]
    fn did_document_whose_key_is_not_the_did_key_is_refused() {
        let mut value = document_json(7);
        let other = document_json(8);
        value["verificationMethod"][0]["publicKeyJwk"] =
            other["verificationMethod"][0]["publicKeyJwk"].clone();

        let error = read(&value).unwrap_err();
        assert!(
            error
                .to_string()
                .contains(&DidError::KeyMismatch.to_string()),
            "{error}"
        );
    }

    #[test]
    fn did_document_with_foreign_ids_or_references_is_refused() {
        let own = document_json(7);
        let other = document_json(8);
        let other_did = other["id"].clone();
        let other_method = other["verificationMethod"][0]["id"].clone();
        let own_method = own["verificationMethod"][0]["id"]
            .as_str()
            .unwrap()
            .to_string();

        refused_after(&own, "another document id", |v| v["id"] = other_did.clone());
        refused_after(&own, "another method id", |v| {
            v["verificationMethod"][0]["id"] = other_method.clone();
        });
        refused_after(&own, "a #key-2 method", |v| {
            v["verificationMethod"][0]["id"] = json!(own_method.replace("#key-1", "#key-2"));
        });
        refused_after(&own, "another controller", |v| {
            v["verificationMethod"][0]["controller"] = other_did.clone();
        });
        refused_after(&own, "authentication naming another method", |v| {
            v["authentication"] = json!([other_method]);
        });
        refused_after(&own, "an empty assertionMethod", |v| {
            v["assertionMethod"] = json!([]);
        });
        refused_after(&own, "authentication naming the method twice", |v| {
            v["authentication"] = json!([own_method, own_method]);
        });
        refused_after(&own, "two verification methods", |v| {
            let method = v["verificationMethod"][0].clone();
            v["verificationMethod"] = json!([method.clone(), method]);
        });
        refused_after(&own, "no verification method", |v| {
            v["verificationMethod"] = json!([]);
        });
        for (what, context) in [
            (
                "the DID v1 context as a string",
                json!("https://www.w3.org/ns/did/v1"),
            ),
            (
                "the DID v1 context alone",
                json!(["https://www.w3.org/ns/did/v1"]),
            ),
            (
                "the CID v1 context alone",
                json!(["https://www.w3.org/ns/cid/v1"]),
            ),
            (
                "the two contexts reversed",
                json!([
                    "https://www.w3.org/ns/cid/v1",
                    "https://www.w3.org/ns/did/v1"
                ]),
            ),
            (
                "an extra context",
                json!([
                    "https://www.w3.org/ns/did/v1",
                    "https://www.w3.org/ns/cid/v1",
                    "https://w3id.org/security/jwk/v1"
                ]),
            ),
            (
                "an extra inline context",
                json!([
                    "https://www.w3.org/ns/did/v1",
                    "https://www.w3.org/ns/cid/v1",
                    { "JsonWebKey": "https://example.com/other#JsonWebKey" }
                ]),
            ),
            (
                "the DID 1.1 context",
                json!(["https://www.w3.org/ns/did/v1.1"]),
            ),
            ("an empty context", json!([])),
            ("no context", Value::Null),
        ] {
            refused_after(&own, what, |v| {
                if context.is_null() {
                    v.as_object_mut().unwrap().remove("@context");
                } else {
                    v["@context"] = context.clone();
                }
            });
        }
        refused_after(&own, "an unknown member", |v| {
            v["alsoKnownAs"] = json!(["did:web:trust.example.com"]);
        });
        refused_after(&own, "an unknown method member", |v| {
            v["verificationMethod"][0]["publicKeyMultibase"] = json!("z6Mk");
        });
    }

    #[test]
    fn did_document_refuses_foreign_duplicate_or_plain_http_services() {
        let bound = bound(7);
        let other = bound_did_of(8);
        let foreign =
            DidService::receipt_log(&other, 0, "https://trust.example.com/v1/receipts").unwrap();
        let own = DidService::receipt_log(bound.did(), 0, "https://trust.example.com/v1/receipts")
            .unwrap();
        let plain_http = DidService {
            id: format!("{}#receipt-log-2", bound.did()),
            service_type: crate::RECEIPT_LOG_SERVICE_TYPE.to_string(),
            service_endpoint: "http://trust.example.com/v1/receipts".to_string(),
        };
        let bare_fragment = DidService {
            id: format!("{}#", bound.did()),
            ..own.clone()
        };

        let document = |service: &DidService| {
            bound.document(&ResolveOptions::default().with_service(service.clone()))
        };
        assert_eq!(
            document(&foreign),
            Err(DidError::ForeignService(foreign.id.clone()))
        );
        assert_eq!(
            document(&bare_fragment),
            Err(DidError::ForeignService(bare_fragment.id.clone()))
        );
        assert!(matches!(
            document(&plain_http),
            Err(DidError::InvalidServiceEndpoint(_))
        ));
        assert_eq!(
            bound.document(
                &ResolveOptions::default()
                    .with_service(own.clone())
                    .with_service(own.clone())
            ),
            Err(DidError::DuplicateService(own.id.clone()))
        );

        // The reader applies the same rules to a document it did not build.
        for service in [&foreign, &plain_http, &bare_fragment] {
            let mut value = document_json(7);
            value["service"] = json!([service]);
            assert_refused(&value, &service.id);
        }
        let mut repeated = document_json(7);
        let first = repeated["service"][0].clone();
        repeated["service"] = json!([first.clone(), first]);
        assert_refused(&repeated, "a repeated service id");
    }

    #[test]
    fn every_document_the_builder_emits_reads_back() {
        let bound = bound(7);
        let did = bound.did();
        let other = bound_did_of(8);
        let service = |id: String, endpoint: &str| DidService {
            id,
            service_type: crate::RECEIPT_LOG_SERVICE_TYPE.to_string(),
            service_endpoint: endpoint.to_string(),
        };
        // (candidate, whether a document may carry it)
        let candidates = [
            (
                DidService::receipt_log(did, 0, "https://trust.example.com/v1/receipts").unwrap(),
                true,
            ),
            (
                DidService::receipt_log(did, 1, "https://mirror.example.com/v1/receipts").unwrap(),
                true,
            ),
            (
                DidService::passport_status(did, 0, "https://trust.example.com/v1/status").unwrap(),
                true,
            ),
            (
                DidService::passport_status(did, 9, "https://trust.example.com/v1/status/10")
                    .unwrap(),
                true,
            ),
            (
                DidService::receipt_log(&other, 0, "https://trust.example.com/v1/receipts")
                    .unwrap(),
                false,
            ),
            (
                service(
                    format!("{did}#plain"),
                    "http://trust.example.com/v1/receipts",
                ),
                false,
            ),
            (
                service(format!("{did}#"), "https://trust.example.com/v1/receipts"),
                false,
            ),
        ];

        // Every subset, in candidate order, plus the first service twice.
        let mut combinations: Vec<Vec<DidService>> = (0u32..1 << candidates.len())
            .map(|mask| {
                candidates
                    .iter()
                    .enumerate()
                    .filter(|(index, _)| mask & (1 << index) != 0)
                    .map(|(_, (service, _))| service.clone())
                    .collect()
            })
            .collect();
        combinations.push(vec![candidates[0].0.clone(), candidates[0].0.clone()]);

        let mut emitted = 0;
        for services in combinations {
            let expect_ok = services.iter().all(|service| {
                candidates
                    .iter()
                    .any(|(candidate, allowed)| candidate == service && *allowed)
            }) && services
                .iter()
                .map(|service| &service.id)
                .collect::<BTreeSet<_>>()
                .len()
                == services.len();
            let options = services
                .iter()
                .cloned()
                .fold(ResolveOptions::default(), ResolveOptions::with_service);
            match bound.document(&options) {
                Ok(document) => {
                    assert!(expect_ok, "built a document with {services:?}");
                    let text = serde_json::to_string(&document).unwrap();
                    let read: DidDocument = serde_json::from_str(&text).unwrap();
                    assert_eq!(read, document);
                    assert_eq!(read.services(), services.as_slice());
                    emitted += 1;
                }
                Err(error) => assert!(!expect_ok, "refused {services:?}: {error}"),
            }
        }
        // The 16 subsets of the four valid candidates.
        assert_eq!(emitted, 16);
    }

    fn bound_did_of(seed: u8) -> DidChio {
        *bound(seed).did()
    }
}
