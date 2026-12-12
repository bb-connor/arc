use chio_test_support::prelude::*;

use std::collections::BTreeMap;

use chio_core_types::canonical::UntrustedJsonError;
use chio_core_types::{sha256, AuthorityRole, RoleSigner, Signer};
use chio_keyring::{
    KeyLogCheckpointExpectation, KeyringError, LogId, SignedKeyLogCheckpoint, WitnessId,
    WitnessSignature, KEY_LOG_CHECKPOINT_SCHEMA, MAX_WITNESS_SIGNATURES,
};

#[path = "support/keys.rs"]
mod support;

fn operator(seed: u8) -> RoleSigner {
    support::role_signer(AuthorityRole::KeyLogOperator, seed)
}

fn witness(seed: u8) -> RoleSigner {
    support::role_signer(AuthorityRole::KeyLogWitness, seed)
}

#[test]
fn checkpoint_deserialization_rejects_oversized_witness_vectors() {
    let operator = operator(10);
    let mut checkpoint = checkpoint(&operator);
    checkpoint.witness_signatures = (0..=MAX_WITNESS_SIGNATURES)
        .map(|index| {
            WitnessSignature::sign(
                &checkpoint,
                WitnessId::new(format!("witness.{index:03}")).test_unwrap(),
                &witness(u8::try_from(index + 50).test_unwrap()),
            )
            .test_unwrap()
        })
        .collect();
    let encoded = serde_json::to_vec(&checkpoint).test_unwrap();
    assert_eq!(
        checkpoint.witness_signatures.len(),
        MAX_WITNESS_SIGNATURES + 1
    );
    let result = SignedKeyLogCheckpoint::from_canonical_bytes(&encoded);
    assert!(
        matches!(
            result,
            Err(KeyringError::UntrustedInput(UntrustedJsonError::Decode(_)))
        ),
        "{result:?}"
    );
}

fn checkpoint(operator: &RoleSigner) -> SignedKeyLogCheckpoint {
    checkpoint_issued_at(operator, 1_000)
}

fn checkpoint_issued_at(operator: &RoleSigner, issued_at: u64) -> SignedKeyLogCheckpoint {
    SignedKeyLogCheckpoint::sign(
        chio_keyring::KeyLogCheckpointBody {
            schema: KEY_LOG_CHECKPOINT_SCHEMA.to_string(),
            log_id: LogId::new("log.enterprise.test").test_unwrap(),
            checkpoint_sequence: 0,
            tree_size: 1,
            root_hash: sha256(b"root"),
            previous_checkpoint_hash: None,
            issued_at,
        },
        operator,
    )
    .test_unwrap()
}

#[test]
fn checkpoint_operator_signature_and_identity_are_canonical() {
    let operator = operator(10);
    let checkpoint = checkpoint(&operator);
    let canonical = checkpoint.canonical_body_bytes().test_unwrap();
    let restored_body: chio_keyring::KeyLogCheckpointBody =
        serde_json::from_slice(&canonical).test_unwrap();

    assert_eq!(restored_body, checkpoint.body);
    checkpoint
        .verify_operator(&operator.public_key().test_unwrap())
        .test_unwrap();
    let result = checkpoint.verify_operator(&support::keypair(11).public_key());
    assert!(
        matches!(result, Err(KeyringError::InvalidSignature)),
        "{result:?}"
    );
}

#[test]
fn key_log_checkpoint_refuses_the_operator_key_under_other_roles() {
    let key = support::keypair(10);
    let operator = RoleSigner::new(AuthorityRole::KeyLogOperator, key.clone());
    let signed = checkpoint(&operator);
    signed.verify_operator(&key.public_key()).test_unwrap();

    // The receipt-log checkpoint role has a different schema. Neither a
    // recovery quorum member nor a witness may sign the operator's body.
    for role in [
        AuthorityRole::Checkpoint,
        AuthorityRole::KeyLogRecovery,
        AuthorityRole::KeyLogWitness,
    ] {
        let wrong = RoleSigner::new(role, key.clone());
        assert_eq!(wrong.public_key().test_unwrap(), key.public_key());
        assert!(matches!(
            SignedKeyLogCheckpoint::sign(signed.body.clone(), &wrong),
            Err(KeyringError::RoleRefused)
        ));
        assert!(matches!(
            chio_core_types::sign_wrapped(&wrong, KEY_LOG_CHECKPOINT_SCHEMA, &signed.body),
            Err(chio_core_types::Error::RoleRefusedSchema { role: refused }) if refused == role
        ));
    }
}

#[test]
fn witness_signatures_bind_checkpoint_hash_and_require_distinct_known_quorum() {
    let operator = operator(10);
    let witness_a = witness(20);
    let witness_b = witness(21);
    let witness_c = witness(22);
    let mut checkpoint = checkpoint(&operator);
    let identity_before = checkpoint.checkpoint_hash().test_unwrap();
    checkpoint.witness_signatures = vec![
        WitnessSignature::sign(
            &checkpoint,
            WitnessId::new("witness.a").test_unwrap(),
            &witness_a,
        )
        .test_unwrap(),
        WitnessSignature::sign(
            &checkpoint,
            WitnessId::new("witness.b").test_unwrap(),
            &witness_b,
        )
        .test_unwrap(),
    ];
    let keys = BTreeMap::from([
        (
            WitnessId::new("witness.a").test_unwrap(),
            witness_a.public_key().test_unwrap(),
        ),
        (
            WitnessId::new("witness.b").test_unwrap(),
            witness_b.public_key().test_unwrap(),
        ),
        (
            WitnessId::new("witness.c").test_unwrap(),
            witness_c.public_key().test_unwrap(),
        ),
    ]);

    assert_eq!(checkpoint.checkpoint_hash().test_unwrap(), identity_before);
    assert_eq!(checkpoint.verify_witnesses(&keys).test_unwrap().len(), 2);

    let mut altered_operator_envelope = checkpoint.clone();
    altered_operator_envelope.operator_signature =
        checkpoint_issued_at(&operator, 2_000).operator_signature;
    let result = altered_operator_envelope.verify_witness_signatures(&keys);
    assert!(
        matches!(result, Err(KeyringError::InvalidSignature)),
        "{result:?}"
    );

    let mut insufficient = checkpoint.clone();
    insufficient.witness_signatures.pop();
    assert_eq!(insufficient.witness_signatures.len(), 1);
    assert_eq!(
        insufficient
            .verify_witness_signatures(&keys)
            .test_unwrap()
            .len(),
        1
    );
    let result = insufficient.verify_witnesses(&keys);
    assert!(
        matches!(result, Err(KeyringError::InvalidWitnessActivation)),
        "{result:?}"
    );

    checkpoint
        .witness_signatures
        .push(checkpoint.witness_signatures[0].clone());
    assert_eq!(checkpoint.witness_signatures.len(), 3);
    let result = checkpoint.verify_witnesses(&keys);
    assert!(
        matches!(result, Err(KeyringError::DuplicateIdentifier)),
        "{result:?}"
    );

    let mut excessive = checkpoint;
    excessive
        .witness_signatures
        .push(excessive.witness_signatures[0].clone());
    assert_eq!(excessive.witness_signatures.len(), 4);
    assert_eq!(keys.len(), 3);
    let result = excessive.verify_witnesses(&keys);
    assert!(
        matches!(result, Err(KeyringError::InvalidWitnessActivation)),
        "{result:?}"
    );
}

#[test]
fn checkpoint_validation_rejects_root_size_sequence_and_predecessor_mismatch() {
    let operator = operator(10);
    let checkpoint = checkpoint(&operator);
    checkpoint
        .validate(KeyLogCheckpointExpectation {
            log_id: &LogId::new("log.enterprise.test").test_unwrap(),
            sequence: 0,
            tree_size: 1,
            root: &sha256(b"root"),
            previous_checkpoint_hash: None,
            last_issued_at: None,
        })
        .test_unwrap();

    let sequence_result = checkpoint.validate(KeyLogCheckpointExpectation {
        log_id: &LogId::new("log.enterprise.test").test_unwrap(),
        sequence: 1,
        tree_size: 1,
        root: &sha256(b"root"),
        previous_checkpoint_hash: None,
        last_issued_at: None,
    });
    assert!(
        matches!(
            sequence_result,
            Err(KeyringError::InvalidCheckpoint(
                "checkpoint sequence mismatch"
            ))
        ),
        "{sequence_result:?}"
    );
    let tree_size_result = checkpoint.validate(KeyLogCheckpointExpectation {
        log_id: &LogId::new("log.enterprise.test").test_unwrap(),
        sequence: 0,
        tree_size: 2,
        root: &sha256(b"root"),
        previous_checkpoint_hash: None,
        last_issued_at: None,
    });
    assert!(
        matches!(
            tree_size_result,
            Err(KeyringError::InvalidCheckpoint("tree size mismatch"))
        ),
        "{tree_size_result:?}"
    );
}
