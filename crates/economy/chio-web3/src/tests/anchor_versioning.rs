use super::*;

#[test]
fn anchor_inclusion_proof_refuses_unregistered_schemas() {
    let mut proof = sample_anchor_inclusion_proof();
    proof.schema = "chio.anchor-inclusion-proof.v2".to_string();
    assert!(matches!(
        validate_anchor_inclusion_proof(&proof),
        Err(Web3ContractError::UnsupportedSchema(schema))
            if schema == "chio.anchor-inclusion-proof.v2"
    ));

    let mut proof = sample_anchor_inclusion_proof();
    proof.checkpoint_statement.schema = "chio.checkpoint_statement.v2".to_string();
    assert!(matches!(
        validate_anchor_inclusion_proof(&proof),
        Err(Web3ContractError::UnsupportedSchema(schema))
            if schema == "chio.checkpoint_statement.v2"
    ));
}

#[test]
fn web3_checkpoint_verification_requires_valid_first_chain_root() {
    let mut missing = sample_anchor_inclusion_proof();
    missing.receipt_inclusion.checkpoint_seq = 1;
    missing.checkpoint_statement.checkpoint_seq = 1;
    missing.checkpoint_statement.chain_root = None;
    if let Some(chain_anchor) = missing.chain_anchor.as_mut() {
        chain_anchor.anchored_checkpoint_seq = 1;
    }
    resign_checkpoint(&mut missing.checkpoint_statement, &checkpoint_keypair());

    assert!(matches!(
        verify_anchor_inclusion_proof(&missing, &operator_pins(), &fixture_keys().unwrap()),
        Err(Web3ContractError::InvalidProof(message))
            if message == "checkpoint 1 must carry chain_root"
    ));

    let mut incorrect = missing;
    incorrect.checkpoint_statement.chain_root = Some(Hash::zero());
    resign_checkpoint(&mut incorrect.checkpoint_statement, &checkpoint_keypair());

    assert!(matches!(
        verify_anchor_inclusion_proof(&incorrect, &operator_pins(), &fixture_keys().unwrap()),
        Err(Web3ContractError::InvalidProof(message))
            if message.contains("does not commit its own chain leaf")
    ));
}

#[test]
fn first_checkpoint_requires_the_domain_separated_chain_leaf() {
    let mut proof = sample_anchor_inclusion_proof();
    proof.receipt_inclusion.checkpoint_seq = 1;
    proof.chain_anchor.as_mut().unwrap().anchored_checkpoint_seq = 1;
    proof.checkpoint_statement.checkpoint_seq = 1;
    let statement = &proof.checkpoint_statement;
    let leaf = canonical_json_bytes(&json!({
        "checkpoint_seq": 1,
        "batch_start_seq": statement.batch_start_seq,
        "batch_end_seq": statement.batch_end_seq,
        "merkle_root": statement.merkle_root,
    }))
    .unwrap();

    proof.checkpoint_statement.chain_root = Some(crate::merkle::leaf_hash(&leaf));
    resign_checkpoint(&mut proof.checkpoint_statement, &checkpoint_keypair());
    assert!(matches!(
        verify_anchor_inclusion_proof(&proof, &operator_pins(), &fixture_keys().unwrap()),
        Err(Web3ContractError::InvalidProof(reason))
            if reason.contains("does not commit its own chain leaf")
    ));
    let mut preimage = b"chio.checkpoint-chain-leaf.v1\0".to_vec();
    preimage.extend_from_slice(&leaf);
    proof.checkpoint_statement.chain_root = Some(crate::merkle::leaf_hash(&preimage));
    resign_checkpoint(&mut proof.checkpoint_statement, &checkpoint_keypair());
    verify_anchor_inclusion_proof(&proof, &operator_pins(), &fixture_keys().unwrap()).unwrap();
}

#[test]
fn web3_checkpoint_verification_rejects_tree_size_outside_signed_batch_range() {
    let mut proof = sample_anchor_inclusion_proof();
    proof.checkpoint_statement.tree_size = 2;
    proof.receipt_inclusion.proof.tree_size = 2;
    resign_checkpoint(&mut proof.checkpoint_statement, &checkpoint_keypair());

    assert!(matches!(
        verify_anchor_inclusion_proof(&proof, &operator_pins(), &fixture_keys().unwrap()),
        Err(Web3ContractError::InvalidProof(message))
            if message.contains("tree_size 2 does not match covered entry count 1")
    ));
}

#[test]
fn web3_checkpoint_verification_checks_tree_size_conversion_before_comparison() {
    let mut proof = sample_anchor_inclusion_proof();
    let claimed_tree_size = u64::from(u32::MAX) + 2;
    proof.checkpoint_statement.batch_start_seq = 1;
    proof.checkpoint_statement.batch_end_seq = claimed_tree_size;
    proof.checkpoint_statement.tree_size = claimed_tree_size;

    let expected_message = if usize::BITS == 32 {
        "tree_size cannot be represented by this platform's Merkle proof index"
    } else {
        "tree_size must match receipt inclusion proof"
    };
    assert!(matches!(
        validate_anchor_inclusion_proof(&proof),
        Err(Web3ContractError::InvalidProof(message))
            if message.contains(expected_message)
    ));
}
