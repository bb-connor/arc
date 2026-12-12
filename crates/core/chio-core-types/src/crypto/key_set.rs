//! Keys that arrive beside a signed body, indexed by their recomputed ids.
//!
//! A signed body names its signer by [`KeyId`]. The public key travels
//! beside the body, in a side table that anyone can edit. A [`KeySet`] is
//! built only from such untrusted input, and it trusts no id it is given:
//! every key's id is recomputed from its bytes. A set that names one key
//! under another key's id, or names one key twice, is refused whole.
//!
//! A key set says which key has which id. It says nothing about whether a
//! key is trusted: that is the verifier's pin or its [`super::RoleKeyResolver`].

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use serde::de::{Deserializer, MapAccess, Visitor};
use serde::ser::{SerializeMap, Serializer};
use serde::{Deserialize, Serialize};

use super::{KeyId, PublicKey};
use crate::error::{Error, Result};

/// Looks up a public key by its id.
pub trait KeyResolver {
    /// The key with id `id`, or `None`.
    fn resolve(&self, id: &KeyId) -> Option<PublicKey>;
}

/// Keys that arrived beside a signed body, not inside it. Built only from
/// untrusted input.
///
/// There is no constructor that trusts a supplied id and no way to add a
/// key after construction.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeySet {
    keys: BTreeMap<KeyId, PublicKey>,
}

impl KeySet {
    /// Index `keys` by the id each one's bytes give. A key given twice
    /// refuses the whole set.
    pub fn from_untrusted_keys<I: IntoIterator<Item = PublicKey>>(keys: I) -> Result<Self> {
        Self::from_untrusted_entries(keys.into_iter().map(|key| (key.id(), key)))
    }

    /// Index `(claimed id, key)` entries. Refuses the whole set, with
    /// [`Error::InvalidKeyId`], when a claimed id is not the id the key's
    /// bytes give, when one id names two different keys, or when the same
    /// entry appears twice.
    pub fn from_untrusted_entries<I: IntoIterator<Item = (KeyId, PublicKey)>>(
        entries: I,
    ) -> Result<Self> {
        let mut keys: BTreeMap<KeyId, PublicKey> = BTreeMap::new();
        for (claimed, key) in entries {
            let id = key.id();
            if claimed != id {
                return Err(Error::InvalidKeyId(alloc::format!(
                    "key set entry {claimed} holds the key with id {id}"
                )));
            }
            if let Some(existing) = keys.get(&id) {
                let reason = if existing.as_bytes() == key.as_bytes() {
                    alloc::format!("key set repeats the entry for {id}")
                } else {
                    alloc::format!("key set names two keys for {id}")
                };
                return Err(Error::InvalidKeyId(reason));
            }
            keys.insert(id, key);
        }
        Ok(Self { keys })
    }

    /// The key with id `id`, or `None`.
    #[must_use]
    pub fn get(&self, id: &KeyId) -> Option<&PublicKey> {
        self.keys.get(id)
    }

    /// Number of keys.
    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether the set holds no key.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// The keys in id order.
    pub fn iter(&self) -> impl Iterator<Item = (&KeyId, &PublicKey)> {
        self.keys.iter()
    }
}

impl KeyResolver for KeySet {
    fn resolve(&self, id: &KeyId) -> Option<PublicKey> {
        self.keys.get(id).cloned()
    }
}

/// A JSON object from key-id hex to `pk1.` text, in id order.
impl Serialize for KeySet {
    fn serialize<S: Serializer>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.keys.len()))?;
        for (id, key) in &self.keys {
            map.serialize_entry(id, key)?;
        }
        map.end()
    }
}

/// Goes through [`KeySet::from_untrusted_entries`]. A repeated member is
/// refused as a duplicate field.
impl<'de> Deserialize<'de> for KeySet {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> core::result::Result<Self, D::Error> {
        struct KeySetVisitor;

        impl<'de> Visitor<'de> for KeySetVisitor {
            type Value = KeySet;

            fn expecting(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                formatter.write_str("an object from key-id hex to pk1. public keys")
            }

            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> core::result::Result<KeySet, A::Error> {
                let mut seen: BTreeSet<KeyId> = BTreeSet::new();
                let mut entries: Vec<(KeyId, PublicKey)> = Vec::new();
                while let Some(id) = map.next_key::<KeyId>()? {
                    if !seen.insert(id) {
                        return Err(serde::de::Error::custom(format_args!(
                            "duplicate field `{id}`"
                        )));
                    }
                    entries.push((id, map.next_value::<PublicKey>()?));
                }
                KeySet::from_untrusted_entries(entries).map_err(serde::de::Error::custom)
            }
        }

        deserializer.deserialize_map(KeySetVisitor)
    }
}
