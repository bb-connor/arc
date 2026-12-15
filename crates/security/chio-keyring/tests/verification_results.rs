//! The two verification results (master plan 5.1): every public verifier of
//! an artifact's key returns [`KeyStatusVerification`].

use chio_test_support::prelude::*;

use std::sync::Arc;

use chio_core_types::{sha256, Hash, KeyId, PublicKey, Signature};
use chio_keyring::{
    ArtifactTimeEvidence, KeyLogState, KeyStatusVerification, KeyringArtifactSignature,
    KeyringError, LogPosition, SignedArtifactTimeAnchor, SqliteKeyLogStore,
    SqlitePinnedKeyLogVerifier,
};

#[path = "support/log.rs"]
mod log_fixture;
mod support;

use log_fixture::{seal_evidence, FixedClock, LogFixture};
use support::{private_tempdir, trusted_temp_path};

type Verified = chio_keyring::Result<KeyStatusVerification>;

#[test]
fn no_public_verifier_returns_a_bare_success() {
    // Each public verifier of an artifact's key, pinned to its result type.
    // A verifier that returned `Result<()>` or `Result<KeyRecord>` would not
    // compile here.
    let _: fn(&KeyLogState, &KeyId, &Hash, &ArtifactTimeEvidence) -> Verified =
        KeyLogState::verification_key_for_artifact;
    let _: fn(&SqlitePinnedKeyLogVerifier, &KeyId, &Hash, &ArtifactTimeEvidence) -> Verified =
        SqlitePinnedKeyLogVerifier::verify_key_for_artifact;
    let _: fn(
        &SqlitePinnedKeyLogVerifier,
        &str,
        &[u8],
        &KeyringArtifactSignature,
        &SignedArtifactTimeAnchor,
    ) -> Verified = SqlitePinnedKeyLogVerifier::verify_artifact_signing_evidence;
    let _: fn(&SqliteKeyLogStore, &[u8], &PublicKey, &Signature) -> Verified =
        SqliteKeyLogStore::verify_artifact_with_trusted_time;
}

fn genesis_verification() -> (LogFixture, KeyStatusVerification) {
    let fixture = LogFixture::new();
    let genesis = fixture.genesis();
    let state = fixture.replay(&[&genesis], None).test_unwrap();
    let checkpoints = fixture.materials(&[&genesis], None).0;
    let artifact_hash = sha256(b"unsealed artifact");
    let evidence = fixture.evidence_at(artifact_hash, 1_500, &checkpoints[0]);
    let verification = state
        .verification_key_for_artifact(&fixture.old.public_key().id(), &artifact_hash, &evidence)
        .test_unwrap();
    (fixture, verification)
}

#[test]
fn unsealed_evidence_is_signature_verified_only() {
    let (fixture, verification) = genesis_verification();
    assert!(!verification.is_key_status_archive_verified());
    let KeyStatusVerification::SignatureVerified(key) = &verification else {
        panic!("unsealed evidence must be signature-verified");
    };
    assert_eq!(key.record().public_key, fixture.old.public_key());
    assert_eq!(key.anchor_position(), LogPosition::from_tree_size(1));
    assert_eq!(
        key.provisional_after(),
        Some(LogPosition::from_tree_size(0))
    );
}

#[test]
fn require_archive_verified_refuses_signature_verified() {
    let (_, verification) = genesis_verification();
    assert!(matches!(
        verification.require_key_status_archive_verified(),
        Err(KeyringError::NotArchiveVerified)
    ));
}

#[test]
fn seal_stripped_head_is_signature_verified_not_archive_verified() {
    // The head is sealed at the store, and the sync response that reaches
    // the verifier omits the seal: the verifier's result is
    // signature-verified.
    let fixture = LogFixture::new();
    let directory = private_tempdir().test_unwrap();
    let store = fixture.store_with_genesis(&trusted_temp_path(&directory, "keylog.sqlite"), 3_000);
    let verifier = SqlitePinnedKeyLogVerifier::provision(
        trusted_temp_path(&directory, "verifier.sqlite"),
        fixture.policy(),
        Arc::new(FixedClock(3_050)),
    )
    .test_unwrap();
    verifier
        .apply_sync(&store.synchronization_response(None).test_unwrap())
        .test_unwrap();
    let head = store.load_checkpoints().test_unwrap()[0].checkpoint.clone();
    store.attach_seal(seal_evidence(&head)).test_unwrap();
    let artifact_hash = sha256(b"seal stripped artifact");
    let evidence = fixture.evidence_at(artifact_hash, 1_500, &head);
    let stripped = verifier
        .verify_key_for_artifact(&fixture.old.public_key().id(), &artifact_hash, &evidence)
        .test_unwrap();
    assert!(!stripped.is_key_status_archive_verified());
    assert!(store
        .load_state()
        .test_unwrap()
        .test_unwrap()
        .sealed_through()
        .is_some());
}

#[test]
fn backdated_anchor_to_a_sealed_position_is_not_artifact_archive_verified() {
    // B1: an anchor names a sealed position for an artifact hash the sealed
    // log does not include. The keyring proves only the key's status
    // there (`KeyStatusArchiveVerified`, with the sealed head's pin); the
    // artifact-level result belongs to the receipt-log verifier (wave 3),
    // which must also find the artifact's own inclusion and refuses here.
    let fixture = LogFixture::new();
    let directory = private_tempdir().test_unwrap();
    let store = fixture.store_with_genesis(&trusted_temp_path(&directory, "keylog.sqlite"), 3_000);
    let head = store.load_checkpoints().test_unwrap()[0].checkpoint.clone();
    store.attach_seal(seal_evidence(&head)).test_unwrap();
    let artifact_hash = sha256(b"artifact the sealed log never included");
    let evidence = fixture.evidence_at(artifact_hash, 1_500, &head);
    let verification = store
        .load_state()
        .test_unwrap()
        .test_unwrap()
        .verification_key_for_artifact(&fixture.old.public_key().id(), &artifact_hash, &evidence)
        .test_unwrap();
    let (key, sealed_head) = verification
        .require_key_status_archive_verified()
        .test_unwrap();
    assert_eq!(key.anchor_position(), LogPosition::from_tree_size(1));
    assert_eq!(key.provisional_after(), None);
    assert_eq!(
        sealed_head.checkpoint_hash,
        head.checkpoint_hash().test_unwrap()
    );
    assert_eq!(sealed_head.tree_size, 1);
}
