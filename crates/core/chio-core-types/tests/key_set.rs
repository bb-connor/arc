//! `KeySet`: keys that travel beside a signed body, indexed by recomputed id.

use chio_core_types::crypto::{KeyId, KeyResolver, KeySet, Keypair, PublicKey};
use chio_core_types::Error;
use chio_test_support::duplicate_keys::assert_repeated_member_refused;
use chio_test_support::prelude::*;

fn key(seed: u8) -> PublicKey {
    Keypair::from_seed(&[seed; 32]).public_key()
}

#[test]
fn keys_are_indexed_by_recomputed_id() {
    let (a, b) = (key(1), key(2));
    let set = KeySet::from_untrusted_keys([b.clone(), a.clone()]).test_unwrap();
    assert_eq!(set.len(), 2);
    assert!(!set.is_empty());
    assert_eq!(set.get(&a.id()), Some(&a));
    assert_eq!(set.get(&b.id()), Some(&b));
    for (id, key) in set.iter() {
        assert_eq!(*id, key.id());
    }

    let from_entries =
        KeySet::from_untrusted_entries([(a.id(), a.clone()), (b.id(), b.clone())]).test_unwrap();
    assert_eq!(from_entries, set);
    assert!(KeySet::from_untrusted_keys(Vec::<PublicKey>::new())
        .test_unwrap()
        .is_empty());
}

#[test]
fn claimed_id_that_does_not_match_rejects_the_whole_set() {
    let (a, b) = (key(3), key(4));
    let result = KeySet::from_untrusted_entries([(a.id(), a.clone()), (a.id(), b.clone())]);
    assert!(matches!(result, Err(Error::InvalidKeyId(_))), "{result:?}");
    let result = KeySet::from_untrusted_entries([(b.id(), a), (b.id(), b)]);
    assert!(matches!(result, Err(Error::InvalidKeyId(_))), "{result:?}");
}

#[test]
fn one_id_with_two_keys_rejects_the_whole_set() {
    // The second key arrives under the first key's id: the id is
    // recomputed, so the set cannot hold two keys for one id.
    let (a, b, c) = (key(5), key(6), key(7));
    let result = KeySet::from_untrusted_entries([
        (c.id(), c.clone()),
        (a.id(), a.clone()),
        (a.id(), b.clone()),
    ]);
    assert!(matches!(result, Err(Error::InvalidKeyId(_))), "{result:?}");
}

#[test]
fn repeated_entry_rejects_the_whole_set() {
    let (a, b) = (key(8), key(9));
    let result = KeySet::from_untrusted_entries([
        (a.id(), a.clone()),
        (b.id(), b.clone()),
        (a.id(), a.clone()),
    ]);
    assert!(matches!(result, Err(Error::InvalidKeyId(_))), "{result:?}");
    let result = KeySet::from_untrusted_keys([a.clone(), a]);
    assert!(matches!(result, Err(Error::InvalidKeyId(_))), "{result:?}");
}

#[test]
fn serde_round_trip_is_in_id_order() {
    let keys = [key(10), key(11), key(12)];
    let set = KeySet::from_untrusted_keys(keys.iter().rev().cloned()).test_unwrap();
    let json = serde_json::to_string(&set).test_unwrap();

    let object: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(&json).test_unwrap();
    let mut ids: Vec<String> = keys.iter().map(|key| key.id().to_hex()).collect();
    ids.sort();
    let mut written: Vec<String> = Vec::new();
    let mut rest = json.as_str();
    for id in &ids {
        let at = rest.find(id.as_str()).test_expect("id is written");
        written.push(id.clone());
        rest = &rest[at + id.len()..];
    }
    assert_eq!(written, ids, "members appear in id order");
    for key in &keys {
        assert_eq!(
            object.get(&key.id().to_hex()),
            Some(&serde_json::Value::String(key.to_text()))
        );
    }

    let restored: KeySet = serde_json::from_str(&json).test_unwrap();
    assert_eq!(restored, set);
    assert_eq!(serde_json::to_string(&restored).test_unwrap(), json);
}

#[test]
fn deserialize_refuses_repeated_member_and_bad_id_text() {
    let set = KeySet::from_untrusted_keys([key(13), key(14)]).test_unwrap();
    let json = serde_json::to_string(&set).test_unwrap();
    assert_repeated_member_refused::<KeySet>(&json, &json);

    let (a, b) = (key(15), key(16));
    let mislabelled = format!(r#"{{"{}":"{}"}}"#, a.id().to_hex(), b.to_text());
    assert!(serde_json::from_str::<KeySet>(&mislabelled).is_err());

    let upper = format!(
        r#"{{"{}":"{}"}}"#,
        a.id().to_hex().to_uppercase(),
        a.to_text()
    );
    assert!(serde_json::from_str::<KeySet>(&upper).is_err());
    let short = format!(r#"{{"{}":"{}"}}"#, &a.id().to_hex()[1..], a.to_text());
    assert!(serde_json::from_str::<KeySet>(&short).is_err());
    let prefixed = format!(r#"{{"0x{}":"{}"}}"#, &a.id().to_hex()[2..], a.to_text());
    assert!(serde_json::from_str::<KeySet>(&prefixed).is_err());
    assert!(serde_json::from_str::<KeySet>("[]").is_err());
    assert!(serde_json::from_str::<KeySet>("{}")
        .test_unwrap()
        .is_empty());
}

#[test]
fn resolver_returns_none_for_an_unknown_id() {
    let (a, b) = (key(17), key(18));
    let set = KeySet::from_untrusted_keys([a.clone()]).test_unwrap();
    assert_eq!(set.resolve(&a.id()), Some(a));
    assert_eq!(set.resolve(&b.id()), None);
    assert_eq!(set.resolve(&KeyId::from_bytes([0; 32])), None);
    assert_eq!(set.get(&b.id()), None);
}
