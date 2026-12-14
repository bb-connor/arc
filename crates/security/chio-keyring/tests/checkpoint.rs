use chio_test_support::prelude::*;

use std::collections::BTreeMap;

use chio_core_types::canonical::UntrustedJsonError;
use chio_core_types::{canonical_json_bytes, sha256, AuthorityRole, RoleSigner, Signer};
use chio_keyring::{
    EventId, KeyActivationCommitBody, KeyLogCheckpointExpectation, KeyringError, LogId,
    SignedKeyActivationCommit, SignedKeyLogCheckpoint, WitnessId, WitnessSignature,
    KEY_ACTIVATION_COMMIT_SCHEMA, KEY_LOG_CHECKPOINT_SCHEMA, MAX_WITNESS_SIGNATURES,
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

    let mut body_input = b"chio.key-log.checkpoint-body.v1\0".to_vec();
    body_input.extend(canonical_json_bytes(&checkpoint.body).test_unwrap());
    let identity = checkpoint.checkpoint_hash().test_unwrap();
    assert_eq!(identity, sha256(&body_input));
    // The retired envelope commitment excluded witnesses but included the
    // operator signature. Reconstruct it without using either hash helper.
    let mut old_input = b"chio.key-log.checkpoint-envelope.v1\0".to_vec();
    old_input.extend(
        canonical_json_bytes(&serde_json::json!({
            "body": checkpoint.body,
            "operator_key_id": checkpoint.operator_key_id,
            "operator_signature": checkpoint.operator_signature,
        }))
        .test_unwrap(),
    );
    assert_ne!(identity, sha256(&old_input));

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
fn checkpoint_predecessor_is_absent_exactly_at_sequence_zero() {
    let operator = operator(10);
    let pin = operator.public_key().test_unwrap();
    let genesis = checkpoint(&operator);
    let predecessor = genesis.checkpoint_hash().test_unwrap();
    let mut next = genesis.body.clone();
    next.checkpoint_sequence = 1;
    next.tree_size = 2;
    next.previous_checkpoint_hash = Some(predecessor);
    for valid in [genesis.body, next] {
        let signed = SignedKeyLogCheckpoint::sign(valid.clone(), &operator).test_unwrap();
        signed.verify_operator(&pin).test_unwrap();
        let mut invalid = valid;
        invalid.previous_checkpoint_hash = if invalid.checkpoint_sequence == 0 {
            Some(predecessor)
        } else {
            None
        };
        assert!(matches!(
            SignedKeyLogCheckpoint::sign(invalid, &operator),
            Err(KeyringError::InvalidCheckpoint(_))
        ));
    }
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

    let mut reversed = checkpoint.clone();
    reversed.witness_signatures.reverse();
    for slot in &reversed.witness_signatures {
        slot.verify(&reversed, &keys[&slot.witness_id])
            .test_unwrap();
    }
    assert!(matches!(
        reversed.verify_witness_signatures(&keys),
        Err(KeyringError::InvalidWitnessActivation)
    ));
    assert!(matches!(
        reversed.verify_witnesses(&keys),
        Err(KeyringError::InvalidWitnessActivation)
    ));

    // ARC #2054 K2: witnesses bind only the checkpoint body. The operator
    // signature still needs its own check against the independent pin.
    let pin = operator.public_key().test_unwrap();
    let mut resigned =
        SignedKeyLogCheckpoint::sign(checkpoint.body.clone(), &operator).test_unwrap();
    assert_ne!(resigned.operator_signature, checkpoint.operator_signature);
    resigned.witness_signatures = checkpoint.witness_signatures.clone();
    resigned.verify_operator(&pin).test_unwrap();
    assert_eq!(resigned.checkpoint_hash().test_unwrap(), identity_before);
    assert_eq!(resigned.verify_witnesses(&keys).test_unwrap().len(), 2);

    let mut altered_operator_envelope = checkpoint.clone();
    altered_operator_envelope.operator_signature =
        checkpoint_issued_at(&operator, 2_000).operator_signature;
    assert!(matches!(
        altered_operator_envelope.verify_operator(&pin),
        Err(KeyringError::InvalidSignature)
    ));
    assert_eq!(
        altered_operator_envelope.checkpoint_hash().test_unwrap(),
        identity_before
    );
    assert_eq!(
        altered_operator_envelope
            .verify_witnesses(&keys)
            .test_unwrap()
            .len(),
        2
    );

    let mut changed = checkpoint.clone();
    changed.body.issued_at = 2_000;
    assert_ne!(changed.checkpoint_hash().test_unwrap(), identity_before);
    assert!(matches!(
        changed.verify_operator(&pin),
        Err(KeyringError::InvalidSignature)
    ));
    assert!(matches!(
        changed.verify_witness_signatures(&keys),
        Err(KeyringError::InvalidSignature)
    ));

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

#[test]
fn matching_expectation_cannot_admit_an_impossible_signed_position() {
    let operator = operator(10);
    let pin = operator.public_key().test_unwrap();
    let genesis = checkpoint(&operator);
    let predecessor = genesis.checkpoint_hash().test_unwrap();
    let validate = |sequence, tree_size| {
        let mut body = genesis.body.clone();
        body.checkpoint_sequence = sequence;
        body.tree_size = tree_size;
        body.previous_checkpoint_hash = (sequence != 0).then_some(predecessor);
        // Contradictory operator statements remain verifiable fork evidence.
        let signed = SignedKeyLogCheckpoint::sign(body, &operator).test_unwrap();
        signed.verify_operator(&pin).test_unwrap();
        signed.validate(KeyLogCheckpointExpectation {
            log_id: &signed.body.log_id,
            sequence,
            tree_size,
            root: &signed.body.root_hash,
            previous_checkpoint_hash: signed.body.previous_checkpoint_hash.as_ref(),
            last_issued_at: None,
        })
    };

    let max_safe = (1_u64 << 53) - 1;
    for (sequence, tree_size) in [(0, 1), (1, 2), (max_safe - 1, max_safe)] {
        validate(sequence, tree_size).test_unwrap();
    }
    for (sequence, tree_size) in [(0, 0), (0, 2), (1, 1), (1, 3), (9, 1)] {
        let result = validate(sequence, tree_size);
        assert!(
            matches!(
                result,
                Err(KeyringError::InvalidCheckpoint("tree size mismatch"))
            ),
            "sequence {sequence}, tree size {tree_size}: {result:?}"
        );
    }
    // u64::MAX cannot be signed as an I-JSON number. Exercise the checked
    // addition directly on an untrusted body before signature verification.
    let mut overflow = genesis;
    overflow.body.checkpoint_sequence = u64::MAX;
    overflow.body.tree_size = u64::MAX;
    overflow.body.previous_checkpoint_hash = Some(predecessor);
    assert!(matches!(
        overflow.validate(KeyLogCheckpointExpectation {
            log_id: &overflow.body.log_id,
            sequence: u64::MAX,
            tree_size: u64::MAX,
            root: &overflow.body.root_hash,
            previous_checkpoint_hash: Some(&predecessor),
            last_issued_at: None,
        }),
        Err(KeyringError::NumericRange)
    ));
}

fn activation(operator: &RoleSigner) -> SignedKeyActivationCommit {
    let head = checkpoint(operator);
    let witnesses = [("witness.a", 20), ("witness.b", 21)].map(|(id, seed)| {
        WitnessSignature::sign(&head, WitnessId::new(id).test_unwrap(), &witness(seed))
            .test_unwrap()
    });
    let body = KeyActivationCommitBody {
        schema: KEY_ACTIVATION_COMMIT_SCHEMA.to_string(),
        log_id: head.body.log_id.clone(),
        event_id: EventId::new("event.rotation").test_unwrap(),
        checkpoint_hash: head.checkpoint_hash().test_unwrap(),
        checkpoint_sequence: head.body.checkpoint_sequence,
        tree_size: head.body.tree_size,
        root_hash: head.body.root_hash,
        event_leaf_hash: head.body.root_hash,
        witness_ids: witnesses
            .iter()
            .map(|slot| slot.witness_id.clone())
            .collect(),
        committed_at: head.body.issued_at + 10,
        signing_epoch: 1,
    };
    SignedKeyActivationCommit::sign(body, witnesses.into(), operator).test_unwrap()
}

fn reject_activation_wire(value: &impl serde::Serialize, case: &str) {
    let bytes = canonical_json_bytes(value).test_unwrap();
    assert!(
        matches!(
            SignedKeyActivationCommit::from_canonical_bytes(&bytes),
            Err(KeyringError::UntrustedInput(UntrustedJsonError::Decode(_)))
        ),
        "wire accepted malformed activation or rejected it outside decoding: {case}"
    );
}

#[test]
fn activation_wire_requires_envelope_signatures_and_body_ids_only() {
    let operator = operator(10);
    let commit = activation(&operator);
    let bytes = commit.canonical_bytes().test_unwrap();
    let restored = SignedKeyActivationCommit::from_canonical_bytes(&bytes).test_unwrap();
    assert_eq!(restored, commit);
    restored
        .verify_operator(&operator.public_key().test_unwrap())
        .test_unwrap();

    let wire = serde_json::to_value(&commit).test_unwrap();
    let mut missing = wire.clone();
    missing
        .as_object_mut()
        .test_unwrap()
        .remove("witness_signatures")
        .test_unwrap();
    reject_activation_wire(&missing, "missing envelope signatures");
    let mut missing = wire.clone();
    missing["body"]
        .as_object_mut()
        .test_unwrap()
        .remove("witness_ids")
        .test_unwrap();
    reject_activation_wire(&missing, "missing body IDs");
    for (name, value) in [
        (
            "checkpoint_body_hash",
            wire["body"]["checkpoint_hash"].clone(),
        ),
        (
            "witness_set_hash",
            serde_json::json!(sha256(b"retired witness set")),
        ),
        ("witness_signatures", wire["witness_signatures"].clone()),
    ] {
        let mut changed = wire.clone();
        changed["body"][name] = value;
        reject_activation_wire(&changed, name);
    }
}

#[test]
fn activation_signing_and_wire_require_the_same_bounded_ordered_witness_list() {
    let operator = operator(10);
    let commit = activation(&operator);
    let reject = |case: &str, slots: Vec<WitnessSignature>, match_ids: bool| {
        let mut changed = commit.clone();
        changed.witness_signatures = slots;
        if match_ids {
            changed.body.witness_ids = changed
                .witness_signatures
                .iter()
                .map(|slot| slot.witness_id.clone())
                .collect();
        }
        reject_activation_wire(&changed, case);
        assert!(
            matches!(
                SignedKeyActivationCommit::sign(
                    changed.body,
                    changed.witness_signatures,
                    &operator
                ),
                Err(KeyringError::InvalidWitnessActivation)
            ),
            "signing accepted {case}"
        );
    };
    let a = commit.witness_signatures[0].clone();
    let b = commit.witness_signatures[1].clone();
    let c = WitnessSignature::sign(
        &checkpoint(&operator),
        WitnessId::new("witness.c").test_unwrap(),
        &witness(22),
    )
    .test_unwrap();
    reject("missing slot", vec![a.clone()], false);
    reject("extra slot", vec![a.clone(), b.clone(), c.clone()], false);
    reject("substituted slot", vec![a.clone(), c], false);
    reject("reordered slots", vec![b.clone(), a.clone()], false);
    reject("duplicate slots", vec![a.clone(), a.clone()], false);
    reject("matching empty lists", vec![], true);
    reject("matching unordered lists", vec![b, a.clone()], true);
    reject("matching duplicate lists", vec![a.clone(), a.clone()], true);

    // Isolate structural bounds with distinct ordered labels. Roster trust
    // and verification of each witness are separate history checks.
    let oversized = (0..=MAX_WITNESS_SIGNATURES)
        .map(|index| WitnessSignature {
            witness_id: WitnessId::new(format!("witness.{index:03}")).test_unwrap(),
            signature: a.signature.clone(),
        })
        .collect();
    reject("matching oversized lists", oversized, true);
}
