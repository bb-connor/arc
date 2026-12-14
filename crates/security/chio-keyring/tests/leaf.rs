//! Leaf kinds of the key log: every leaf is hashed under its kind's domain,
//! so no leaf of one kind proves inclusion as another (lead ruling B1 for
//! w2d).

use chio_test_support::prelude::*;

use chio_core_types::{leaf_hash, MerkleTree};
use chio_keyring::{verify_key_log_leaf_inclusion, KeyLogLeafKind, KeyringError};

#[path = "support/log.rs"]
mod log_fixture;
#[path = "support/keys.rs"]
mod support;

use log_fixture::LogFixture;

#[test]
fn key_event_leaf_presented_as_a_federation_leaf_fails_inclusion() {
    let fixture = LogFixture::new();
    let genesis = fixture.genesis();
    let rotation = fixture.rotation(&genesis, 2_000);
    let leaves = [&genesis, &rotation]
        .iter()
        .map(|event| event.merkle_leaf_input().test_unwrap())
        .collect::<Vec<_>>();
    let tree = MerkleTree::from_leaves(&leaves).test_unwrap();
    let root = tree.root();
    let proof = tree.inclusion_proof(1).test_unwrap();
    let body = rotation.body.signing_body().test_unwrap();

    verify_key_log_leaf_inclusion(KeyLogLeafKind::KeyEvent, body.as_bytes(), &proof, &root)
        .test_unwrap();
    for kind in KeyLogLeafKind::ALL
        .into_iter()
        .filter(|kind| *kind != KeyLogLeafKind::KeyEvent)
    {
        assert!(matches!(
            verify_key_log_leaf_inclusion(kind, body.as_bytes(), &proof, &root),
            Err(KeyringError::InvalidCheckpoint(_))
        ));
    }
    // The bare body, without any kind's domain, is not a leaf either.
    assert!(!proof.verify(body.as_bytes(), &root));
}

#[test]
fn event_leaf_is_the_key_event_domain_over_the_unsigned_body() {
    let fixture = LogFixture::new();
    let genesis = fixture.genesis();
    let body = genesis.body.signing_body().test_unwrap();
    let mut expected = b"chio.key-log.leaf.key-event.v1\0".to_vec();
    expected.extend_from_slice(body.as_bytes());
    assert_eq!(genesis.merkle_leaf_input().test_unwrap(), expected);
    assert_eq!(
        genesis.merkle_leaf_hash().test_unwrap(),
        leaf_hash(&expected)
    );
    assert_eq!(
        KeyLogLeafKind::KeyEvent
            .leaf_hash(body.as_bytes())
            .test_unwrap(),
        leaf_hash(&expected)
    );
}

#[test]
fn leaf_domains_are_distinct_and_nul_terminated() {
    let domains = KeyLogLeafKind::ALL.map(KeyLogLeafKind::domain);
    for (index, domain) in domains.iter().enumerate() {
        assert_eq!(domain.last(), Some(&0));
        assert!(domain.starts_with(b"chio.key-log.leaf."));
        assert!(domains[index + 1..].iter().all(|other| other != domain));
    }
}
