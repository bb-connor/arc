use chio_test_support::prelude::*;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chio_core_types::crypto::SigningWrapper;
use chio_core_types::{
    canonical_json_bytes, sign_wrapped_bytes, AuthorityRole, CanonicalBytes, Hash, Keypair,
    RoleSigner,
};

use super::{artifact_hash, KeyringArtifactSignature, KEYRING_ARTIFACT_SIGNATURE_SCHEMA};
use crate::signing::verify_role_value;
use crate::{
    AnchorId, ArtifactTimeAnchorBody, ArtifactTimeAnchorKind, AuditServiceReadinessBody,
    AuditServiceReadinessProof, KeyLogPin, SignedArtifactTimeAnchor, WitnessId,
    WitnessServiceReadinessBody, WitnessServiceReadinessProof, WitnessServiceView,
    ARTIFACT_TIME_ANCHOR_SCHEMA, KEY_LOG_AUDIT_READINESS_SCHEMA, KEY_LOG_CHECKPOINT_SCHEMA,
    KEY_LOG_WITNESS_READINESS_SCHEMA,
};

const ROUTER_SEED: u8 = 17;
const ANCHOR_SEED: u8 = 34;
const WITNESS_SEED: u8 = 51;
const AUDIT_SEED: u8 = 68;
const SIGNING_EPOCH: u64 = 7;
const CONFIGURATION_BINDING: &str =
    "0xb7d64a9221007dfd5390f7df6cd5b8f3ea4f82faa1237141e35ebf161f5511a1";
const STARTED_AT: u64 = 1_700_000_000_000;

// The committed vectors carry pre-cutover key and signature bytes, and
// ML-DSA-87 signatures are hedged, so the comparison tests are ignored until
// wave 8 regenerates the rows and pins a byte-exact check that does not
// depend on signature bytes.

fn keypair(seed: u8) -> Arc<Keypair> {
    Arc::new(Keypair::from_seed(&[seed; 32]))
}

fn role_signer(role: AuthorityRole, seed: u8) -> RoleSigner {
    RoleSigner::new(role, keypair(seed))
}

fn hash(hex: &str) -> Hash {
    Hash::from_hex(hex).test_unwrap()
}

fn vector_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../tests/bindings/vectors/security/signed-wire")
}

fn line(value: &impl serde::Serialize) -> Vec<u8> {
    let mut bytes = canonical_json_bytes(value).test_unwrap();
    bytes.push(b'\n');
    bytes
}

fn pin() -> KeyLogPin {
    KeyLogPin {
        checkpoint_sequence: 4,
        tree_size: 5,
        checkpoint_hash: hash("0x47320987f9a49d5b00119b960f247a956773f57543982b8bfcb6da5bb3afd9ef"),
        root_hash: hash("0x4813494d137e1631bba301d5acab6e7bb7aa74ce1185d456565ef51d737677b2"),
        signing_epoch: 2,
    }
}

fn witness_storage_identity() -> Hash {
    hash("0xe6a253898d7c5cf3e7c4ca7824498bd6e13b374e937ac42b5ac1fb764af1d9b6")
}

fn witness_body() -> WitnessServiceReadinessBody {
    WitnessServiceReadinessBody {
        schema: KEY_LOG_WITNESS_READINESS_SCHEMA.to_string(),
        witness_id: WitnessId::new("witness.vector.1").test_unwrap(),
        configuration_binding: hash(CONFIGURATION_BINDING),
        nonce: "witness-nonce-vector-1".to_string(),
        process_id: 4242,
        storage_identity: witness_storage_identity(),
        started_at: STARTED_AT,
        pin: Some(pin()),
        conflict_count: 0,
        gossip_observation_count: 3,
    }
}

fn witness_proof() -> WitnessServiceReadinessProof {
    WitnessServiceReadinessProof::sign(
        witness_body(),
        &role_signer(AuthorityRole::KeyLogWitness, WITNESS_SEED),
    )
    .test_unwrap()
}

fn audit_body() -> AuditServiceReadinessBody {
    let witness_id = WitnessId::new("witness.vector.1").test_unwrap();
    AuditServiceReadinessBody {
        schema: KEY_LOG_AUDIT_READINESS_SCHEMA.to_string(),
        monitor_id: "audit.vector.1".to_string(),
        configuration_binding: hash(CONFIGURATION_BINDING),
        nonce: "audit-nonce-vector-1".to_string(),
        process_id: 4343,
        storage_identity: hash(
            "0xc1681d8f87d9c6182c63c95346acef592038184455b05e0ad4de51cab528db43",
        ),
        started_at: STARTED_AT,
        last_successful_poll_at: 1_700_000_000_100,
        pin: Some(pin()),
        operator_head: pin(),
        witness_views: BTreeMap::from([(
            witness_id.clone(),
            WitnessServiceView {
                pin: Some(pin()),
                process_id: 4242,
                storage_identity: witness_storage_identity(),
                conflict_count: 0,
            },
        )]),
        witness_proofs: BTreeMap::from([(witness_id, witness_proof())]),
        conflict_count: 0,
    }
}

fn audit_proof() -> AuditServiceReadinessProof {
    AuditServiceReadinessProof::sign(
        audit_body(),
        &role_signer(AuthorityRole::KeyLogAuditor, AUDIT_SEED),
    )
    .test_unwrap()
}

fn artifact_canonical() -> CanonicalBytes {
    CanonicalBytes::from_serializable(&serde_json::json!({ "artifact": "signed-wire-vector" }))
        .test_unwrap()
}

fn artifact_bytes() -> Vec<u8> {
    SigningWrapper::new(KEY_LOG_CHECKPOINT_SCHEMA, &artifact_canonical())
        .test_unwrap()
        .as_bytes()
        .to_vec()
}

fn artifact_signature() -> KeyringArtifactSignature {
    let router = keypair(ROUTER_SEED);
    let public_key = router.public_key();
    let routed = RoleSigner::new(AuthorityRole::KeyLogOperator, router.clone());
    let outcome =
        sign_wrapped_bytes(&routed, KEY_LOG_CHECKPOINT_SCHEMA, &artifact_canonical()).test_unwrap();
    KeyringArtifactSignature::sign_fence(
        router.as_ref(),
        &public_key,
        artifact_hash(&artifact_bytes()).test_unwrap(),
        public_key.id(),
        SIGNING_EPOCH,
        outcome,
    )
    .test_unwrap()
}

fn time_anchor_body() -> ArtifactTimeAnchorBody {
    ArtifactTimeAnchorBody {
        schema: ARTIFACT_TIME_ANCHOR_SCHEMA.to_string(),
        anchor_id: AnchorId::new("anchor.vector.1").test_unwrap(),
        artifact_hash: artifact_hash(&artifact_bytes()).test_unwrap(),
        anchored_at: 1_700_000_000_123,
        anchor: ArtifactTimeAnchorKind::KeyLogCheckpoint {
            checkpoint_sequence: pin().checkpoint_sequence,
            checkpoint_hash: pin().checkpoint_hash,
        },
    }
}

fn time_anchor() -> SignedArtifactTimeAnchor {
    SignedArtifactTimeAnchor::sign(
        time_anchor_body(),
        &role_signer(AuthorityRole::KeyLogTimeAnchor, ANCHOR_SEED),
    )
    .test_unwrap()
}

fn generated_positives() -> Vec<(&'static str, Vec<u8>)> {
    let anchor = time_anchor();
    let witness = witness_proof();
    let audit = audit_proof();
    vec![
        (
            "positive/key-log-artifact-time-anchor-body-v1.json",
            line(&anchor.body),
        ),
        (
            "positive/key-log-artifact-time-anchor-envelope-v1.json",
            line(&anchor),
        ),
        (
            "positive/key-log-audit-readiness-body-v1.json",
            line(&audit.body),
        ),
        (
            "positive/key-log-audit-readiness-proof-v1.json",
            line(&audit),
        ),
        (
            "positive/key-log-witness-readiness-body-v1.json",
            line(&witness.body),
        ),
        (
            "positive/key-log-witness-readiness-proof-v1.json",
            line(&witness),
        ),
        (
            "positive/keyring-artifact-signature-v1.json",
            line(&artifact_signature()),
        ),
    ]
}

fn committed(relative: &str) -> Vec<u8> {
    std::fs::read(vector_root().join(relative)).test_unwrap()
}

fn canonical_of(relative: &str) -> Vec<u8> {
    let bytes = committed(relative);
    bytes
        .strip_suffix(b"\n")
        .test_expect("committed fixture ends with a newline")
        .to_vec()
}

#[test]
#[ignore = "pq-cutover-wave-8: tests/bindings/vectors/security/signed-wire/positive"]
fn committed_keyring_signed_wire_positives_match_the_signing_paths() {
    for (relative, expected) in generated_positives() {
        assert!(
            committed(relative) == expected,
            "fixture tests/bindings/vectors/security/signed-wire/{relative} is out of date"
        );
    }
}

#[test]
#[ignore = "pq-cutover-wave-8: tests/bindings/vectors/security/signed-wire/positive"]
fn committed_keyring_signed_wire_positives_verify_against_the_pinned_keys() {
    let anchor: SignedArtifactTimeAnchor = crate::from_bounded_json(&canonical_of(
        "positive/key-log-artifact-time-anchor-envelope-v1.json",
    ))
    .test_unwrap();
    let anchor_key = keypair(ANCHOR_SEED).public_key();
    assert_eq!(anchor.anchor_key_id, anchor_key.id());
    verify_role_value(
        AuthorityRole::KeyLogTimeAnchor,
        &anchor_key,
        ARTIFACT_TIME_ANCHOR_SCHEMA,
        &anchor.body,
        &anchor.signature,
    )
    .test_unwrap();

    let witness: WitnessServiceReadinessProof = crate::from_bounded_json(&canonical_of(
        "positive/key-log-witness-readiness-proof-v1.json",
    ))
    .test_unwrap();
    witness
        .verify(
            &WitnessId::new("witness.vector.1").test_unwrap(),
            &keypair(WITNESS_SEED).public_key(),
            hash(CONFIGURATION_BINDING),
            "witness-nonce-vector-1",
        )
        .test_unwrap();

    let audit: AuditServiceReadinessProof = crate::from_bounded_json(&canonical_of(
        "positive/key-log-audit-readiness-proof-v1.json",
    ))
    .test_unwrap();
    audit
        .verify(
            "audit.vector.1",
            &keypair(AUDIT_SEED).public_key(),
            hash(CONFIGURATION_BINDING),
            "audit-nonce-vector-1",
        )
        .test_unwrap();

    let evidence = KeyringArtifactSignature::from_canonical_bytes(&canonical_of(
        "positive/keyring-artifact-signature-v1.json",
    ))
    .test_unwrap();
    assert_eq!(evidence.schema, KEYRING_ARTIFACT_SIGNATURE_SCHEMA);
    evidence
        .verify_artifact_bytes(&keypair(ROUTER_SEED).public_key(), &artifact_bytes())
        .test_unwrap();
}

#[test]
#[ignore = "regenerator: rewrites the keyring rows of tests/bindings/vectors/security/signed-wire/positive"]
fn regenerate_keyring_signed_wire_positives() {
    for (relative, bytes) in generated_positives() {
        std::fs::write(vector_root().join(relative), bytes).test_unwrap();
    }
}
