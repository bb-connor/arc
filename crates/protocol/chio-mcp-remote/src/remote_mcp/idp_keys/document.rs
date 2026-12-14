//! JWKS document admission.

use std::collections::{BTreeMap, BTreeSet};

use chio_core::canonical::UntrustedJsonText;
use chio_core::root_authority::Jwk;
use serde::Deserialize;
use serde_json::Value;

use super::{MAX_ADMITTED_KEYS, MAX_JWKS_DOCUMENT_BYTES};
use crate::jws_algorithm::{JwsAlgorithm, RsaModulusFloor};
use crate::root_exchange::jws::VerifyingKey;

/// Why a JWKS document is refused as a whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum JwksDocumentError {
    #[error("JWKS document has {bytes} bytes, above {MAX_JWKS_DOCUMENT_BYTES}")]
    TooLarge { bytes: usize },
    #[error("JWKS document is not a JSON object with a `keys` array")]
    Malformed,
    #[error("JWKS document has no admissible signing key")]
    NoUsableKeys,
    #[error("JWKS document admits {count} keys, above {MAX_ADMITTED_KEYS}")]
    TooManyKeys { count: usize },
}

/// Members other than `keys` are not read.
#[derive(Deserialize)]
struct JwksDocument {
    keys: Vec<Value>,
}

/// Decode a fetched JWKS document into its admitted keys, ordered by `kid`.
///
/// A key is dropped when it does not decode as a public [`Jwk`] once its
/// `key_ops` and `x5u` members are checked ([`external_jwk`]), declares a
/// `use` other than `sig`, declares an `alg` this boundary refuses or its
/// key type cannot carry, is an RSA key below the default
/// [`RsaModulusFloor`], or has no verification material the exchange can
/// use ([`VerifyingKey::from_jwk`]: off-curve points, P-256, P-521 and OKP
/// keys). A `kid` named by
/// more than one entry of the document is dropped with every entry that
/// names it, whether or not those entries decode or are admissible.
pub fn admit_jwks_document(bytes: &[u8]) -> Result<Vec<Jwk>, JwksDocumentError> {
    if bytes.len() > MAX_JWKS_DOCUMENT_BYTES {
        return Err(JwksDocumentError::TooLarge { bytes: bytes.len() });
    }
    let document: JwksDocument = UntrustedJsonText::from_wire(bytes, MAX_JWKS_DOCUMENT_BYTES)
        .map_err(|_| JwksDocumentError::Malformed)?
        .decode_external()
        .map_err(|_| JwksDocumentError::Malformed)?;
    fn entry_kid(value: &Value) -> Option<&str> {
        value.get("kid").and_then(Value::as_str)
    }
    let mut kid_entries: BTreeMap<&str, usize> = BTreeMap::new();
    for kid in document.keys.iter().filter_map(entry_kid) {
        *kid_entries.entry(kid).or_default() += 1;
    }
    admit_keys(
        document
            .keys
            .iter()
            .filter(|value| entry_kid(value).is_some_and(|kid| kid_entries.get(kid) == Some(&1)))
            .filter_map(external_jwk)
            .collect(),
    )
}

/// Decode one published key. The RFC 7517 members `key_ops` and `x5u` are
/// checked and left out of the [`Jwk`]: `key_ops` must be an array of
/// distinct strings that lists `verify`, and `x5u` must be a string, which
/// is never fetched. Every other member, private key material included,
/// must be one [`Jwk`] admits.
fn external_jwk(value: &Value) -> Option<Jwk> {
    let mut members = value.as_object()?.clone();
    if let Some(operations) = members.remove("key_ops") {
        let mut listed = BTreeSet::new();
        for operation in operations.as_array()? {
            if !listed.insert(operation.as_str()?) {
                return None;
            }
        }
        if !listed.contains("verify") {
            return None;
        }
    }
    if let Some(location) = members.remove("x5u") {
        location.as_str()?;
    }
    <Jwk as Deserialize>::deserialize(Value::Object(members)).ok()
}

/// Apply the per-key checks and the set bounds to decoded keys. A `kid`
/// named by more than one candidate is dropped with every candidate that
/// names it, before any per-key check.
pub(super) fn admit_keys(candidates: Vec<Jwk>) -> Result<Vec<Jwk>, JwksDocumentError> {
    let mut by_kid: BTreeMap<String, Option<Jwk>> = BTreeMap::new();
    for key in candidates {
        by_kid
            .entry(key.kid.as_str().to_owned())
            .and_modify(|slot| *slot = None)
            .or_insert(Some(key));
    }
    let keys: Vec<Jwk> = by_kid
        .into_values()
        .flatten()
        .filter(key_is_admissible)
        .collect();
    if keys.is_empty() {
        return Err(JwksDocumentError::NoUsableKeys);
    }
    if keys.len() > MAX_ADMITTED_KEYS {
        return Err(JwksDocumentError::TooManyKeys { count: keys.len() });
    }
    Ok(keys)
}

fn key_is_admissible(key: &Jwk) -> bool {
    VerifyingKey::from_jwk(key, RsaModulusFloor::default()).is_some()
}

/// Whether `key` decodes to material that verifies `alg`.
pub(super) fn key_supports(key: &Jwk, alg: JwsAlgorithm) -> bool {
    VerifyingKey::from_jwk(key, RsaModulusFloor::default()).is_some_and(|key| key.admits(alg))
}
