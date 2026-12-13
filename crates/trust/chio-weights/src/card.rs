//! Model card schema and `ModelCard` type.
//!
//! A [`ModelCard`] is the signed declaration that binds a model's loaded
//! weights to an allowed capability set, banned tools, and a training-data
//! class. The body of a `chio.weights.model-card.v1` envelope uses:
//!
//! - object keys sorted by UTF-16 code units (RFC 8785 / JCS),
//! - sets serialised as sorted unique JSON arrays,
//! - RFC 3339 timestamps with whole seconds and a UTC `Z` suffix,
//! - no inter-token whitespace.
//!
//! The body digest identifies the statement across signatures.
//!
//! # Trust contract
//!
//! - `weights_hash` is a lowercase 64-character hexadecimal SHA-256 digest.
//!   The kernel binding refusal recomputes the digest from the loaded
//!   weights blob and rejects fail-closed on mismatch.
//! - `allowed_capability_set` is the upper bound on the kernel's grantable
//!   scope set under this card. Provider bind verifies subset containment
//!   for the requested capability set.
//! - `banned_tools` rejects at provider bind, not at first call.
//! - A card is live only while `issued_at <= now < expires_at`.

use std::collections::BTreeSet;

use chio_core_types::canonical::JsonObject;
use chrono::{DateTime, Datelike, SecondsFormat, SubsecRound, Utc};
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

use crate::error::WeightsError;

/// Schema version for v1 model cards. The `card_version` field on
/// [`ModelCard`] MUST be this literal string.
pub const CARD_VERSION_V1: &str = "1";

const MAX_SET_ITEMS: usize = 256;
const MAX_ENTRY_CHARS: usize = 256;
const MAX_TRAINING_CLASS_CHARS: usize = 256;
const MAX_ISSUER_CHARS: usize = 2048;
const BODY_DIGEST_DOMAIN: &[u8] = b"chio.weights.model-card.body-digest.v1\0";

/// Sorted unique-string set of capability scopes or tool identifiers.
///
/// Encoded as a JSON array in canonical (sorted) order. Set semantics are
/// enforced at construction time so the canonical-JSON encoding is
/// deterministic across implementations.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct StringSet(BTreeSet<String>);

impl<'de> Deserialize<'de> for StringSet {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct SetVisitor;

        impl<'de> de::Visitor<'de> for SetVisitor {
            type Value = StringSet;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a sorted array of distinct strings")
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut items: A) -> Result<StringSet, A::Error> {
                let mut set = BTreeSet::new();
                while let Some(item) = items.next_element::<String>()? {
                    if set.len() == MAX_SET_ITEMS {
                        return Err(de::Error::custom("too many string set entries"));
                    }
                    validate_entry(&item).map_err(de::Error::custom)?;
                    if set.last().is_some_and(|last| last >= &item) {
                        return Err(de::Error::custom(
                            "string set entries must be strictly increasing",
                        ));
                    }
                    set.insert(item);
                }
                Ok(StringSet(set))
            }
        }

        deserializer.deserialize_seq(SetVisitor)
    }
}

fn validate_entry(item: &str) -> Result<(), &'static str> {
    if item.trim().is_empty() {
        return Err("entries must be non-empty strings");
    }
    if item.trim() != item {
        return Err("entries must not contain surrounding whitespace");
    }
    if item.chars().count() > MAX_ENTRY_CHARS {
        return Err("entries must be at most 256 characters");
    }
    Ok(())
}

impl StringSet {
    /// Build a [`StringSet`] from any iterable. Duplicates are deduplicated;
    /// final order is lexicographic per `BTreeSet`.
    pub fn new<I, S>(items: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self(items.into_iter().map(Into::into).collect())
    }

    /// True if every item in `subset` is also in `self`.
    #[must_use]
    pub fn covers(&self, subset: &StringSet) -> bool {
        subset.0.is_subset(&self.0)
    }

    /// True if `self` and `other` share at least one element.
    #[must_use]
    pub fn intersects(&self, other: &StringSet) -> bool {
        self.0.intersection(&other.0).next().is_some()
    }

    /// True if `self` contains the given item.
    #[must_use]
    pub fn contains(&self, item: &str) -> bool {
        self.0.contains(item)
    }

    /// Iterate the items in canonical (lexicographic) order.
    pub fn iter(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(String::as_str)
    }

    /// Number of distinct items.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// True if no items are present.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Borrow the underlying `BTreeSet` (canonical iteration order).
    #[must_use]
    pub fn as_set(&self) -> &BTreeSet<String> {
        &self.0
    }

    fn validate_entries(&self, field: &'static str) -> Result<(), WeightsError> {
        if self.len() > MAX_SET_ITEMS {
            return Err(WeightsError::SchemaRejected(format!(
                "{field} must contain at most {MAX_SET_ITEMS} entries"
            )));
        }
        for item in &self.0 {
            validate_entry(item)
                .map_err(|reason| WeightsError::SchemaRejected(format!("{field} {reason}")))?;
        }
        Ok(())
    }
}

/// Signed declaration binding a model's loaded weights to a permitted
/// capability set, banned tools, and a training-data class.
///
/// The signed body uses canonical JSON (RFC 8785 / JCS). Its issuer is
/// descriptive text. The verifier authenticates a separately pinned signer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelCard {
    /// Schema version. MUST be [`CARD_VERSION_V1`] for v1 cards; any other
    /// value rejects at validation.
    pub card_version: String,
    /// Lowercase 64-character hexadecimal SHA-256 digest of the canonical
    /// weights blob.
    pub weights_hash: String,
    /// Capability scopes the kernel is permitted to grant against a
    /// provider bound under this card.
    pub allowed_capability_set: StringSet,
    /// Tool identifiers the kernel MUST NOT route to under this card.
    pub banned_tools: StringSet,
    /// Coarse-grained training-data classification (free-form).
    pub training_data_class: String,
    /// Publisher-supplied text with no authority to select a signing key.
    pub issuer: String,
    /// RFC 3339 UTC timestamp at which the issuer minted this card.
    pub issued_at: DateTime<Utc>,
    /// RFC 3339 UTC timestamp at which this card expires.
    pub expires_at: DateTime<Utc>,
}

// Share the exact field list between owned input and borrowed output. A
// ModelCard can be edited after construction, so every export validates it.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireCard<Text, Set> {
    card_version: Text,
    weights_hash: Text,
    allowed_capability_set: Set,
    banned_tools: Set,
    training_data_class: Text,
    issuer: Text,
    #[serde(deserialize_with = "deserialize_timestamp")]
    issued_at: DateTime<Utc>,
    #[serde(deserialize_with = "deserialize_timestamp")]
    expires_at: DateTime<Utc>,
}

impl Serialize for ModelCard {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.validated_wire()
            .map_err(serde::ser::Error::custom)?
            .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ModelCard {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // Require a map even inside an envelope and preserve duplicate keys
        // for the record decoder.
        let JsonObject(wire) =
            JsonObject::<WireCard<String, StringSet>>::deserialize(deserializer)?;
        let card = Self {
            card_version: wire.card_version,
            weights_hash: wire.weights_hash,
            allowed_capability_set: wire.allowed_capability_set,
            banned_tools: wire.banned_tools,
            training_data_class: wire.training_data_class,
            issuer: wire.issuer,
            issued_at: wire.issued_at,
            expires_at: wire.expires_at,
        };
        card.validate().map_err(de::Error::custom)?;
        Ok(card)
    }
}

fn deserialize_timestamp<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<DateTime<Utc>, D::Error> {
    const INVALID: &str = "expected an RFC 3339 UTC timestamp with whole seconds and a Z suffix";
    let text = String::deserialize(deserializer)?;
    if text.len() != 20 || !text.ends_with('Z') {
        return Err(de::Error::custom(INVALID));
    }
    let time = DateTime::parse_from_rfc3339(&text)
        .map_err(|_| de::Error::custom(INVALID))?
        .with_timezone(&Utc);
    if time.to_rfc3339_opts(SecondsFormat::Secs, true) != text {
        return Err(de::Error::custom(INVALID));
    }
    Ok(time)
}

impl ModelCard {
    /// Validate a v1 model card and truncate both timestamps to whole seconds.
    /// Check their original order first so truncation cannot hide a reversed interval.
    pub fn new(
        weights_hash: impl Into<String>,
        allowed_capability_set: StringSet,
        banned_tools: StringSet,
        training_data_class: impl Into<String>,
        issuer: impl Into<String>,
        issued_at: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> Result<Self, WeightsError> {
        let mut card = Self {
            card_version: CARD_VERSION_V1.to_string(),
            weights_hash: weights_hash.into(),
            allowed_capability_set,
            banned_tools,
            training_data_class: training_data_class.into(),
            issuer: issuer.into(),
            issued_at,
            expires_at,
        };
        card.validate_fields()?;
        card.issued_at = issued_at.trunc_subsecs(0);
        card.expires_at = expires_at.trunc_subsecs(0);
        Ok(card)
    }

    /// Validate a body without normalizing any signed field.
    pub fn validate(&self) -> Result<(), WeightsError> {
        self.validate_fields()?;
        if self.issued_at != self.issued_at.trunc_subsecs(0)
            || self.expires_at != self.expires_at.trunc_subsecs(0)
        {
            return Err(WeightsError::SchemaRejected(
                "model card timestamps must have whole seconds".into(),
            ));
        }
        Ok(())
    }

    fn validate_fields(&self) -> Result<(), WeightsError> {
        if self.card_version != CARD_VERSION_V1 {
            return Err(WeightsError::SchemaRejected(format!(
                "card_version must be {CARD_VERSION_V1:?}, got {:?}",
                self.card_version
            )));
        }
        if !is_lowercase_sha256_hex(&self.weights_hash) {
            return Err(WeightsError::SchemaRejected(format!(
                "weights_hash must be 64 lowercase hex chars, got {:?}",
                self.weights_hash
            )));
        }
        self.allowed_capability_set
            .validate_entries("allowed_capability_set")?;
        self.banned_tools.validate_entries("banned_tools")?;
        validate_required_text_field(
            &self.training_data_class,
            "training_data_class",
            MAX_TRAINING_CLASS_CHARS,
        )?;
        validate_required_text_field(&self.issuer, "issuer", MAX_ISSUER_CHARS)?;
        if !(0..=9999).contains(&self.issued_at.year())
            || !(0..=9999).contains(&self.expires_at.year())
        {
            return Err(WeightsError::SchemaRejected(
                "model card timestamps require a four-digit year".into(),
            ));
        }
        if self.expires_at < self.issued_at {
            return Err(WeightsError::SchemaRejected(format!(
                "expires_at ({}) precedes issued_at ({})",
                self.expires_at, self.issued_at,
            )));
        }
        Ok(())
    }

    /// Check the half-open validity interval against the verifier's clock.
    pub fn require_live(&self, now: DateTime<Utc>) -> Result<(), WeightsError> {
        if now < self.issued_at {
            return Err(WeightsError::NotYetValid);
        }
        if now >= self.expires_at {
            return Err(WeightsError::Expired {
                expires_at: self.expires_at,
                now,
            });
        }
        Ok(())
    }

    fn validated_wire(&self) -> Result<WireCard<&str, &StringSet>, WeightsError> {
        self.validate()?;
        Ok(WireCard {
            card_version: &self.card_version,
            weights_hash: &self.weights_hash,
            allowed_capability_set: &self.allowed_capability_set,
            banned_tools: &self.banned_tools,
            training_data_class: &self.training_data_class,
            issuer: &self.issuer,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
        })
    }

    /// Encode to canonical JSON bytes (RFC 8785 / JCS). Deterministic across
    /// any compliant implementation.
    pub fn to_canonical_json(&self) -> Result<Vec<u8>, WeightsError> {
        chio_core_types::canonical::canonical_json_bytes(&self.validated_wire()?)
            .map_err(|err| WeightsError::Encoding(format!("canonical-json encode: {err}")))
    }

    /// Lowercase SHA-256 identity of the validated canonical body, including
    /// the model-card domain and its terminating NUL byte.
    pub fn body_digest(&self) -> Result<String, WeightsError> {
        let mut digest = Sha256::new();
        digest.update(BODY_DIGEST_DOMAIN);
        digest.update(self.to_canonical_json()?);
        Ok(hex::encode(digest.finalize()))
    }

    /// Decode and validate a canonical model card, rejecting alternate encodings.
    pub fn from_canonical_json(bytes: &[u8]) -> Result<Self, WeightsError> {
        let wire = chio_core_types::canonical::UntrustedJsonText::from_wire(bytes, 1024 * 1024)?;
        wire.decode_canonical().map_err(WeightsError::from)
    }
}

/// Compute the lowercase hex SHA-256 of a byte slice. Used by the kernel
/// binding refusal path to recompute `weights_hash` from a loaded
/// weights blob.
#[must_use]
pub fn weights_hash_of(bytes: &[u8]) -> String {
    chio_core_types::crypto::sha256_hex(bytes)
}

#[inline]
fn is_lowercase_hex_byte(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'a'..=b'f')
}

#[inline]
fn is_lowercase_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(is_lowercase_hex_byte)
}

fn validate_required_text_field(
    value: &str,
    field: &'static str,
    max_chars: usize,
) -> Result<(), WeightsError> {
    if value.trim().is_empty() {
        return Err(WeightsError::MissingField(field));
    }
    if value.trim() != value {
        return Err(WeightsError::SchemaRejected(format!(
            "{field} must not contain surrounding whitespace"
        )));
    }
    if value.chars().count() > max_chars {
        return Err(WeightsError::SchemaRejected(format!(
            "{field} must be at most {max_chars} characters"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn fixed_issued_at() -> DateTime<Utc> {
        match Utc.with_ymd_and_hms(2026, 4, 30, 12, 0, 0) {
            chrono::LocalResult::Single(t) => t,
            _ => panic!("fixed_issued_at fixture must construct"),
        }
    }

    fn good_card() -> ModelCard {
        let issued = fixed_issued_at();
        let expires = issued + chrono::Duration::days(30);
        match ModelCard::new(
            "0000000000000000000000000000000000000000000000000000000000000001",
            StringSet::new(["tool:read", "tool:write"]),
            StringSet::new(["tool:exec"]),
            "public-internet",
            "https://example.com/issuer",
            issued,
            expires,
        ) {
            Ok(card) => card,
            Err(e) => panic!("good_card must construct: {e}"),
        }
    }

    fn good_card_value() -> serde_json::Value {
        serde_json::json!({
            "allowed_capability_set": ["tool:read", "tool:write"],
            "banned_tools": ["tool:exec"],
            "card_version": CARD_VERSION_V1,
            "expires_at": "2026-05-30T12:00:00Z",
            "issued_at": "2026-04-30T12:00:00Z",
            "issuer": "https://example.com/issuer",
            "training_data_class": "public-internet",
            "weights_hash": "0000000000000000000000000000000000000000000000000000000000000001",
        })
    }

    fn value_to_bytes(value: &serde_json::Value) -> Vec<u8> {
        match serde_json::to_vec(value) {
            Ok(bytes) => bytes,
            Err(e) => panic!("serialize fixture value: {e}"),
        }
    }

    #[test]
    fn lowercase_sha256_hex_helper_accepts_only_exact_lowercase_digest() {
        assert!(is_lowercase_sha256_hex(
            "0000000000000000000000000000000000000000000000000000000000000001"
        ));
        assert!(!is_lowercase_sha256_hex(
            "ABCDEF0000000000000000000000000000000000000000000000000000000001"
        ));
        assert!(!is_lowercase_sha256_hex("abcdef"));
        assert!(!is_lowercase_sha256_hex(
            "000000000000000000000000000000000000000000000000000000000000000g"
        ));
    }

    #[test]
    fn validate_rejects_uppercase_weights_hash() {
        let issued = fixed_issued_at();
        let res = ModelCard::new(
            "ABCDEF0000000000000000000000000000000000000000000000000000000001",
            StringSet::new(["tool:read"]),
            StringSet::default(),
            "public-internet",
            "https://example.com/issuer",
            issued,
            issued + chrono::Duration::days(1),
        );
        assert!(matches!(res, Err(WeightsError::SchemaRejected(_))));
    }

    #[test]
    fn validate_rejects_short_weights_hash() {
        let issued = fixed_issued_at();
        let res = ModelCard::new(
            "abcdef",
            StringSet::default(),
            StringSet::default(),
            "public-internet",
            "https://example.com/issuer",
            issued,
            issued + chrono::Duration::days(1),
        );
        assert!(matches!(res, Err(WeightsError::SchemaRejected(_))));
    }

    #[test]
    fn validate_rejects_empty_training_data_class() {
        let issued = fixed_issued_at();
        let res = ModelCard::new(
            "0000000000000000000000000000000000000000000000000000000000000001",
            StringSet::default(),
            StringSet::default(),
            "",
            "https://example.com/issuer",
            issued,
            issued + chrono::Duration::days(1),
        );
        assert!(matches!(res, Err(WeightsError::MissingField(_))));
    }

    #[test]
    fn validate_rejects_blank_or_padded_required_text_fields() {
        let issued = fixed_issued_at();
        let blank_training = ModelCard::new(
            "0000000000000000000000000000000000000000000000000000000000000001",
            StringSet::default(),
            StringSet::default(),
            " ",
            "https://example.com/issuer",
            issued,
            issued + chrono::Duration::days(1),
        );
        assert!(matches!(
            blank_training,
            Err(WeightsError::MissingField("training_data_class"))
        ));

        let padded_issuer = ModelCard::new(
            "0000000000000000000000000000000000000000000000000000000000000001",
            StringSet::default(),
            StringSet::default(),
            "public-internet",
            " https://example.com/issuer",
            issued,
            issued + chrono::Duration::days(1),
        );
        assert!(matches!(
            padded_issuer,
            Err(WeightsError::SchemaRejected(message)) if message.contains("issuer")
        ));
    }

    #[test]
    fn validate_rejects_expires_before_issued() {
        let issued = fixed_issued_at();
        let res = ModelCard::new(
            "0000000000000000000000000000000000000000000000000000000000000001",
            StringSet::default(),
            StringSet::default(),
            "public-internet",
            "https://example.com/issuer",
            issued,
            issued - chrono::Duration::seconds(1),
        );
        assert!(matches!(res, Err(WeightsError::SchemaRejected(_))));
    }

    #[test]
    fn from_canonical_json_rejects_unknown_fields() {
        let mut value = good_card_value();
        match value {
            serde_json::Value::Object(ref mut map) => {
                map.insert(
                    "unexpected".to_string(),
                    serde_json::Value::String("field".to_string()),
                );
            }
            _ => panic!("fixture must be a JSON object"),
        }
        let bytes = value_to_bytes(&value);
        let res = ModelCard::from_canonical_json(&bytes);
        assert!(matches!(res, Err(WeightsError::Input(_))));
    }

    #[test]
    fn from_canonical_json_rejects_duplicate_set_entries() {
        let mut value = good_card_value();
        match value {
            serde_json::Value::Object(ref mut map) => {
                map.insert(
                    "allowed_capability_set".to_string(),
                    serde_json::json!(["tool:read", "tool:read"]),
                );
            }
            _ => panic!("fixture must be a JSON object"),
        }
        let bytes = value_to_bytes(&value);
        let res = ModelCard::from_canonical_json(&bytes);
        assert!(matches!(res, Err(WeightsError::Input(_))));
    }

    #[test]
    fn from_canonical_json_rejects_empty_set_entries() {
        let mut value = good_card_value();
        match value {
            serde_json::Value::Object(ref mut map) => {
                map.insert(
                    "banned_tools".to_string(),
                    serde_json::json!(["tool:exec", ""]),
                );
            }
            _ => panic!("fixture must be a JSON object"),
        }
        let bytes = value_to_bytes(&value);
        let res = ModelCard::from_canonical_json(&bytes);
        assert!(matches!(res, Err(WeightsError::Input(_))));
    }

    #[test]
    fn new_rejects_empty_set_entries() {
        let issued = fixed_issued_at();
        let res = ModelCard::new(
            "0000000000000000000000000000000000000000000000000000000000000001",
            StringSet::new([""]),
            StringSet::default(),
            "public-internet",
            "https://example.com/issuer",
            issued,
            issued + chrono::Duration::days(1),
        );
        assert!(matches!(res, Err(WeightsError::SchemaRejected(_))));
    }

    #[test]
    fn new_rejects_blank_or_padded_set_entries() {
        let issued = fixed_issued_at();
        let blank = ModelCard::new(
            "0000000000000000000000000000000000000000000000000000000000000001",
            StringSet::new([" "]),
            StringSet::default(),
            "public-internet",
            "https://example.com/issuer",
            issued,
            issued + chrono::Duration::days(1),
        );
        assert!(matches!(
            blank,
            Err(WeightsError::SchemaRejected(message)) if message.contains("allowed_capability_set")
        ));

        let padded = ModelCard::new(
            "0000000000000000000000000000000000000000000000000000000000000001",
            StringSet::default(),
            StringSet::new([" tool:exec"]),
            "public-internet",
            "https://example.com/issuer",
            issued,
            issued + chrono::Duration::days(1),
        );
        assert!(matches!(
            padded,
            Err(WeightsError::SchemaRejected(message)) if message.contains("banned_tools")
        ));
    }

    #[test]
    fn require_live_rejects_expired_card() {
        let card = good_card();
        let later = card.expires_at + chrono::Duration::seconds(1);
        let res = card.require_live(later);
        assert!(matches!(res, Err(WeightsError::Expired { .. })));
    }

    #[test]
    fn canonical_round_trip_is_byte_stable() {
        let card = good_card();
        let bytes = match card.to_canonical_json() {
            Ok(b) => b,
            Err(e) => panic!("encode must succeed: {e}"),
        };
        let again = match ModelCard::from_canonical_json(&bytes) {
            Ok(c) => c,
            Err(e) => panic!("decode must succeed: {e}"),
        };
        let bytes2 = match again.to_canonical_json() {
            Ok(b) => b,
            Err(e) => panic!("re-encode must succeed: {e}"),
        };
        assert_eq!(bytes, bytes2, "canonical-json bytes must round-trip stably");
    }

    #[test]
    fn from_canonical_json_rejects_noncanonical_whitespace() {
        let card = good_card();
        let pretty = match serde_json::to_vec_pretty(&card) {
            Ok(bytes) => bytes,
            Err(e) => panic!("pretty encode must succeed: {e}"),
        };
        let res = ModelCard::from_canonical_json(&pretty);
        assert!(
            matches!(res, Err(WeightsError::Input(_))),
            "signed model cards must be presented as RFC 8785 canonical bytes"
        );
    }

    #[test]
    fn weights_hash_of_matches_known_vector() {
        // sha256(b"") = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
        assert_eq!(
            weights_hash_of(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn allowed_capability_set_covers_subset() {
        let card = good_card();
        let req = StringSet::new(["tool:read"]);
        assert!(card.allowed_capability_set.covers(&req));
        let bad = StringSet::new(["tool:read", "tool:admin"]);
        assert!(!card.allowed_capability_set.covers(&bad));
    }

    #[test]
    fn banned_tools_intersects_detects_overlap() {
        let card = good_card();
        let req = StringSet::new(["tool:read", "tool:exec"]);
        assert!(card.banned_tools.intersects(&req));
        let benign = StringSet::new(["tool:read"]);
        assert!(!card.banned_tools.intersects(&benign));
    }
}
