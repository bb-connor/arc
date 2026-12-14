//! Raw Merkle membership under a caller-supplied root. The shared body is
//! synthetic and carries no schema, checkpoint or seal evidence.

use chio_core_types::{leaf_hash, sha256, Hash, MerkleProof, MerkleTree};
use chio_keyring::{verify_key_log_leaf_inclusion, KeyLogLeafKind, KeyringError};
use chio_test_support::prelude::*;

const BODY: &[u8] = br#"{"n":1}"#;
const CASES: [(KeyLogLeafKind, &[u8]); 4] = [
    (
        KeyLogLeafKind::KeyEvent,
        b"chio.key-log.leaf.key-event.v1\0",
    ),
    (
        KeyLogLeafKind::QuorumRosterLink,
        b"chio.key-log.leaf.quorum-roster-link.v1\0",
    ),
    (
        KeyLogLeafKind::QuorumEpochCheckpoint,
        b"chio.key-log.leaf.quorum-epoch-checkpoint.v1\0",
    ),
    (
        KeyLogLeafKind::QuorumCompletedSlot,
        b"chio.key-log.leaf.quorum-completed-slot.v1\0",
    ),
];

fn assert_refused(kind: KeyLogLeafKind, body: &[u8], proof: &MerkleProof, root: &Hash) {
    assert!(
        matches!(
            verify_key_log_leaf_inclusion(kind, body, proof, root),
            Err(KeyringError::InvalidCheckpoint(_))
        ),
        "unexpected result for {kind:?} at index {}",
        proof.leaf_index
    );
}

#[test]
fn same_body_proves_only_its_committed_kind_at_each_index() {
    assert_eq!(CASES.map(|(kind, _)| kind), KeyLogLeafKind::ALL);
    let inputs = CASES.map(|(_, domain)| [domain, BODY].concat());
    let tree = MerkleTree::from_leaves(&inputs).test_unwrap();
    let root = tree.root();

    for (index, ((kind, domain), input)) in CASES.into_iter().zip(inputs).enumerate() {
        assert_eq!(kind.domain(), domain);
        assert_eq!(kind.leaf_input(BODY).test_unwrap(), input);
        let expected = sha256(&[&[0x00][..], domain, BODY].concat());
        assert_eq!(kind.leaf_hash(BODY).test_unwrap(), expected);
        let proof = tree.inclusion_proof(index).test_unwrap();
        assert!(proof.verify_hash(expected, &root));
        verify_key_log_leaf_inclusion(kind, BODY, &proof, &root).test_unwrap();
        for other in KeyLogLeafKind::ALL {
            if other != kind {
                assert_refused(other, BODY, &proof, &root);
            }
        }
    }
}

#[test]
fn interior_node_with_a_valid_sibling_is_never_a_typed_leaf() {
    let [left, right, sibling, _] = CASES.map(|(_, domain)| [domain, BODY].concat());
    let mut preimage = vec![0x01];
    preimage.extend_from_slice(leaf_hash(&left).as_bytes());
    preimage.extend_from_slice(leaf_hash(&right).as_bytes());
    let node = sha256(&preimage);
    let tree = MerkleTree::from_leaves(&[left, right, sibling]).test_unwrap();
    let root = tree.root();
    let sibling_proof = tree.inclusion_proof(2).test_unwrap();
    assert_eq!(sibling_proof.audit_path, [node]);
    let kind = KeyLogLeafKind::QuorumEpochCheckpoint;
    verify_key_log_leaf_inclusion(kind, BODY, &sibling_proof, &root).test_unwrap();

    // Collapse the left subtree. Its digest works as a prehash at this
    // level, so rejection cannot be attributed to an invalid audit path.
    let sibling_hash = kind.leaf_hash(BODY).test_unwrap();
    let proof = MerkleProof {
        tree_size: 2,
        leaf_index: 0,
        audit_path: vec![sibling_hash],
    };
    assert!(proof.verify_hash(node, &root));
    for candidate in KeyLogLeafKind::ALL {
        assert_refused(candidate, node.as_bytes(), &proof, &root);
    }
}

#[test]
fn changing_body_path_root_or_index_invalidates_membership() {
    let [first, second, _, _] = CASES.map(|(_, domain)| [domain, BODY].concat());
    let tree = MerkleTree::from_leaves(&[first, second]).test_unwrap();
    let root = tree.root();
    let proof = tree.inclusion_proof(0).test_unwrap();
    let kind = KeyLogLeafKind::KeyEvent;
    verify_key_log_leaf_inclusion(kind, BODY, &proof, &root).test_unwrap();

    assert_refused(kind, br#"{"n":2}"#, &proof, &root);
    let mut bad_path = proof.clone();
    bad_path.audit_path = vec![kind.leaf_hash(BODY).test_unwrap()];
    assert_ne!(bad_path.audit_path, proof.audit_path);
    assert_refused(kind, BODY, &bad_path, &root);
    let wrong_root = kind.leaf_hash(BODY).test_unwrap();
    assert_ne!(wrong_root, root);
    assert_refused(kind, BODY, &proof, &wrong_root);
    let mut invalid = proof.clone();
    invalid.leaf_index = proof.tree_size;
    assert_refused(kind, BODY, &invalid, &root);
}
