//! Roles where signing happens and where trust is decided (master plan 3.1;
//! w1b section 3.4).

use chio_test_support::prelude::*;

use std::sync::Arc;

use chio_core_types::{
    sha256, AuthorityRole, CanonicalBytes, MerkleTree, RoleSigner, SigningWrapper,
};
use chio_keyring::{
    verify_key_log_leaf_inclusion, AnchorId, ArtifactTimeAnchorBody, ArtifactTimeAnchorKind,
    BootstrapAuthorization, CheckpointGossip, KeyLogAuthorizations, KeyLogCheckpointExpectation,
    KeyLogLeafKind, KeyLogPolicy, KeyringError, KeyringSigningRouter, RecoveryAuthorization,
    RecoveryAuthorizerId, SignedArtifactTimeAnchor, SignedKeyLogCheckpoint, SignedKeyLogEvent,
    SigningTopology, SqliteKeyLogStore, SqlitePinnedKeyLogVerifier, WitnessId, WitnessSignature,
    ARTIFACT_TIME_ANCHOR_SCHEMA,
};

#[path = "support/log.rs"]
mod log_fixture;
mod support;

use log_fixture::{FixedClock, LogFixture, ANCHOR_ID, RECOVERY_IDS, WITNESS_IDS};
use support::{
    keypair, private_tempdir, role_signer, trusted_temp_path, LOG_ROLE, LOG_ROLE_SCHEMA,
};

/// A schema id assigned to `Dispatch`, a role no test log serves.
const OTHER_ROLE_SCHEMA: &str = "chio.execution_nonce.v1";

fn anchor_body(fixture: &LogFixture) -> ArtifactTimeAnchorBody {
    let checkpoint = &fixture.materials(&[&fixture.genesis()], None).0[0];
    ArtifactTimeAnchorBody {
        schema: ARTIFACT_TIME_ANCHOR_SCHEMA.to_string(),
        anchor_id: AnchorId::new(ANCHOR_ID).test_unwrap(),
        artifact_hash: sha256(b"role artifact"),
        anchored_at: 1_500,
        anchor: ArtifactTimeAnchorKind::KeyLogCheckpoint {
            checkpoint_sequence: checkpoint.body.checkpoint_sequence,
            checkpoint_hash: checkpoint.checkpoint_hash().test_unwrap(),
        },
    }
}

#[test]
fn key_log_operator_key_and_routed_key_cannot_sign_a_time_anchor() {
    let fixture = LogFixture::new();
    let body = anchor_body(&fixture);

    // Bound to their own roles, neither signer may sign the anchor schema.
    assert!(matches!(
        SignedArtifactTimeAnchor::sign(body.clone(), &fixture.operator),
        Err(KeyringError::RoleRefused)
    ));
    let routed = RoleSigner::new(LOG_ROLE, fixture.old.clone());
    assert!(matches!(
        SignedArtifactTimeAnchor::sign(body.clone(), &routed),
        Err(KeyringError::RoleRefused)
    ));

    // Rebound to the anchor role, they sign, and the verifier refuses both
    // because the policy pins another key for the anchor.
    let verifier = fixture
        .policy()
        .artifact_time_verifier(Arc::new(FixedClock(1_500)), 0)
        .test_unwrap();
    for seed in [10, 2] {
        let rebound = role_signer(AuthorityRole::KeyLogTimeAnchor, seed);
        let anchor = SignedArtifactTimeAnchor::sign(body.clone(), &rebound).test_unwrap();
        assert!(matches!(
            verifier.verify(&anchor),
            Err(KeyringError::InvalidArtifactTimeEvidence)
        ));
    }
    let genuine = SignedArtifactTimeAnchor::sign(body, &fixture.time_anchor).test_unwrap();
    assert!(verifier.verify(&genuine).is_ok());
}

#[test]
fn recovery_role_signs_suspend_and_operator_role_cannot() {
    let fixture = LogFixture::new();
    let genesis = fixture.genesis();
    let body = fixture.suspend_body(&genesis, &fixture.old.public_key(), 2_000);
    let authorizer = RecoveryAuthorizerId::new(RECOVERY_IDS[0]).test_unwrap();
    assert!(RecoveryAuthorization::sign(&body, authorizer.clone(), &fixture.recovery[0]).is_ok());
    for wrong in [
        &fixture.operator,
        &fixture.witnesses[0],
        &fixture.time_anchor,
    ] {
        assert!(matches!(
            RecoveryAuthorization::sign(&body, authorizer.clone(), wrong),
            Err(KeyringError::RoleRefused)
        ));
    }
    let suspend = fixture.suspend(&genesis, &fixture.old.public_key(), 2_000);
    assert!(fixture.replay(&[&genesis, &suspend], None).is_ok());
}

#[test]
fn key_log_recovery_isolated() {
    use chio_core_types::{ensure_schema_role, sign_wrapped_bytes, Error};
    use chio_keyring::KEY_LOG_EVENT_SCHEMA;

    let fixture = LogFixture::new();
    let genesis = fixture.genesis();
    let body = fixture.suspend_body(&genesis, &fixture.old.public_key(), 2_000);
    let canonical = body.signing_body().test_unwrap();
    let authorizer = RecoveryAuthorizerId::new(RECOVERY_IDS[0]).test_unwrap();
    let member = keypair(30);
    assert_eq!(
        member.public_key(),
        log_fixture::role_key(&fixture.recovery[0])
    );

    // Change only the signing role of the same pinned quorum member.
    for role in [
        AuthorityRole::SemanticRootRecovery,
        AuthorityRole::FlowRecovery,
        AuthorityRole::AuthorityRecovery,
    ] {
        let wrong = RoleSigner::new(role, member.clone());
        assert!(matches!(
            RecoveryAuthorization::sign(&body, authorizer.clone(), &wrong),
            Err(KeyringError::RoleRefused)
        ));
        assert!(matches!(
            sign_wrapped_bytes(&wrong, KEY_LOG_EVENT_SCHEMA, &canonical),
            Err(Error::RoleRefusedSchema { role: refused }) if refused == role
        ));
        assert!(matches!(
            ensure_schema_role(KEY_LOG_EVENT_SCHEMA, role),
            Err(Error::RoleRefusedSchema { role: refused }) if refused == role
        ));
    }

    ensure_schema_role(KEY_LOG_EVENT_SCHEMA, AuthorityRole::KeyLogRecovery).test_unwrap();
    let authorized = RoleSigner::new(AuthorityRole::KeyLogRecovery, member);
    let first = RecoveryAuthorization::sign(&body, authorizer, &authorized).test_unwrap();
    let mut quorum = vec![first];
    quorum.extend(fixture.quorum(&body, &[1]));
    let suspend = SignedKeyLogEvent {
        authorizations: KeyLogAuthorizations::recovery(quorum),
        body,
    };
    let state = fixture.replay(&[&genesis, &suspend], None).test_unwrap();
    assert!(state.is_suspended().test_unwrap());
}

#[test]
fn key_authorization_for_another_key_is_refused() {
    let fixture = LogFixture::new();
    let genesis = fixture.genesis();
    // The new key states its own custody in the bootstrap slot: the
    // statement names a key other than the pinned bootstrap key.
    let by_other = SignedKeyLogEvent {
        authorizations: KeyLogAuthorizations::bootstrap(
            BootstrapAuthorization::sign(&genesis.body, &*fixture.new).test_unwrap(),
        ),
        body: genesis.body.clone(),
    };
    assert!(matches!(
        fixture.replay(&[&by_other], None),
        Err(KeyringError::InvalidSignature)
    ));
    // Relabelled with the bootstrap key's id, the signature does not verify
    // under the bootstrap key.
    let mut relabelled = by_other;
    if let Some(authorization) = relabelled.authorizations.bootstrap.as_mut() {
        authorization.key_id = fixture.bootstrap.public_key().id();
    }
    assert!(matches!(
        fixture.replay(&[&relabelled], None),
        Err(KeyringError::InvalidSignature)
    ));
}

/// A store with a witnessed genesis and a router on its active key.
fn routed(
    fixture: &LogFixture,
    directory: &tempfile::TempDir,
) -> (Arc<SqliteKeyLogStore>, KeyringSigningRouter) {
    let store = fixture.store_with_genesis(&trusted_temp_path(directory, "keylog.sqlite"), 3_000);
    let router = KeyringSigningRouter::open(Arc::clone(&store), fixture.old.clone()).test_unwrap();
    (store, router)
}

#[test]
fn fence_for_another_key_is_refused() {
    let fixture = LogFixture::new();
    let directory = private_tempdir().test_unwrap();
    let (_store, router) = routed(&fixture, &directory);
    let signed = router
        .sign_canonical(0, LOG_ROLE_SCHEMA, &serde_json::json!({"fence": "own key"}))
        .test_unwrap();
    signed.verify(&fixture.old.public_key()).test_unwrap();

    // The fence names the new key: the old key's signature is not a
    // statement about its own custody, and the new key never signed it.
    let mut other = signed;
    other.key_id = fixture.new.public_key().id();
    assert!(matches!(
        other.verify(&fixture.old.public_key()),
        Err(KeyringError::InvalidSignature)
    ));
    assert!(matches!(
        other.verify(&fixture.new.public_key()),
        Err(KeyringError::InvalidSignature)
    ));
}

#[test]
fn verifier_refuses_an_artifact_schema_outside_the_logs_role() {
    let fixture = LogFixture::new();
    let directory = private_tempdir().test_unwrap();
    let (store, router) = routed(&fixture, &directory);

    // The router's role signer refuses to sign another role's schema.
    assert!(matches!(
        router.sign_canonical(0, OTHER_ROLE_SCHEMA, &serde_json::json!({"nonce": 1})),
        Err(KeyringError::RoleRefused)
    ));

    let signed = router
        .sign_canonical(
            0,
            LOG_ROLE_SCHEMA,
            &serde_json::json!({"artifact": "routed"}),
        )
        .test_unwrap();
    // Anchored after the genesis checkpoint the store issued at 3,000.
    let checkpoints = store.load_checkpoints().test_unwrap();
    let head = &checkpoints[0].checkpoint;
    let anchor = fixture.anchor(signed.artifact_hash, 3_020, head);
    let verifier = SqlitePinnedKeyLogVerifier::provision(
        trusted_temp_path(&directory, "verifier.sqlite"),
        fixture.policy(),
        Arc::new(FixedClock(3_050)),
    )
    .test_unwrap();
    verifier
        .apply_sync(&store.synchronization_response(None).test_unwrap())
        .test_unwrap();

    // A wrapper under another role's schema, named truthfully, is refused
    // by role before any signature is read.
    let other_wrapper = SigningWrapper::new(
        OTHER_ROLE_SCHEMA,
        &CanonicalBytes::from_serializable(&serde_json::json!({"nonce": 1})).test_unwrap(),
    )
    .test_unwrap();
    assert!(matches!(
        verifier.verify_artifact_signing_evidence(
            OTHER_ROLE_SCHEMA,
            other_wrapper.as_bytes(),
            &signed,
            &anchor,
        ),
        Err(KeyringError::RoleRefused)
    ));

    // The routed wrapper named under another schema id does not match its
    // schema digest.
    let routed_wrapper = SigningWrapper::new(
        LOG_ROLE_SCHEMA,
        &CanonicalBytes::from_serializable(&serde_json::json!({"artifact": "routed"}))
            .test_unwrap(),
    )
    .test_unwrap();
    assert!(matches!(
        verifier.verify_artifact_signing_evidence(
            OTHER_ROLE_SCHEMA,
            routed_wrapper.as_bytes(),
            &signed,
            &anchor,
        ),
        Err(KeyringError::InvalidSignature)
    ));
    let verify_routed = || {
        verifier.verify_artifact_signing_evidence(
            LOG_ROLE_SCHEMA,
            routed_wrapper.as_bytes(),
            &signed,
            &anchor,
        )
    };
    let pin = verifier.pin().test_unwrap().test_unwrap();
    assert_eq!(pin.checkpoint_hash, head.checkpoint_hash().test_unwrap());
    assert!(!verify_routed()
        .test_unwrap()
        .is_key_status_archive_verified());

    // The third witness authenticates an operator-signed fork at the same
    // coordinate. Only the verifier's retained evidence changes on retry.
    let mut fork_body = head.body.clone();
    fork_body.root_hash = sha256(b"conflicting routed log root");
    let fork = SignedKeyLogCheckpoint::sign(fork_body, &fixture.operator).test_unwrap();
    let gossip = CheckpointGossip {
        witness_signature: WitnessSignature::sign(
            &fork,
            WitnessId::new(WITNESS_IDS[2]).test_unwrap(),
            &fixture.witnesses[2],
        )
        .test_unwrap(),
        checkpoint: fork,
    };
    assert!(matches!(
        verifier.import_gossip(&gossip),
        Err(KeyringError::EquivocationDetected)
    ));
    let conflicts = verifier.conflicts().test_unwrap();
    assert_eq!(conflicts.len(), 1);
    assert_eq!(
        conflicts[0].first.checkpoint_hash().test_unwrap(),
        pin.checkpoint_hash
    );
    assert_eq!(conflicts[0].conflicting, gossip.checkpoint);
    assert!(matches!(
        verify_routed(),
        Err(KeyringError::EquivocationDetected)
    ));
    assert_eq!(verifier.pin().test_unwrap(), Some(pin));
}

#[test]
fn policy_refuses_exempt_roles() {
    let fixture = LogFixture::new();
    for role in [AuthorityRole::ExemptJws, AuthorityRole::ExemptDsse] {
        assert!(matches!(
            KeyLogPolicy::new(fixture.policy_config(role)),
            Err(KeyringError::RoleRefused)
        ));
    }
    assert_eq!(fixture.policy().role(), LOG_ROLE);
}

#[test]
fn log_provisioned_for_one_role_is_refused_by_a_verifier_for_another() {
    let fixture = LogFixture::new();
    let other = fixture.policy_for_role(AuthorityRole::Capability);
    assert_ne!(
        fixture.policy().configuration_binding().test_unwrap(),
        other.configuration_binding().test_unwrap()
    );

    let directory = private_tempdir().test_unwrap();
    let store_path = trusted_temp_path(&directory, "keylog.sqlite");
    let store = fixture.store_with_genesis(&store_path, 3_000);
    let response = store.synchronization_response(None).test_unwrap();
    drop(store);
    let refused = SqliteKeyLogStore::open_with_clock(
        &store_path,
        other.clone(),
        SigningTopology::LocalSingleWriter,
        Arc::new(FixedClock(3_000)),
    )
    .test_unwrap_err();
    assert!(
        matches!(
            refused,
            KeyringError::StateInvariant(
                "durable key-log policy binding does not match configured trust roots"
            )
        ),
        "{refused:?}"
    );

    let verifier_path = trusted_temp_path(&directory, "verifier.sqlite");
    let verifier = SqlitePinnedKeyLogVerifier::provision(
        &verifier_path,
        fixture.policy(),
        Arc::new(FixedClock(3_050)),
    )
    .test_unwrap();
    verifier.apply_sync(&response).test_unwrap();
    drop(verifier);
    let refused =
        SqlitePinnedKeyLogVerifier::open(&verifier_path, other, Arc::new(FixedClock(3_050)))
            .test_unwrap_err();
    assert!(
        matches!(
            refused,
            KeyringError::StateInvariant(
                "durable key-log policy binding does not match configured trust roots"
            )
        ),
        "{refused:?}"
    );
}

/// A log made for `Capability` with the very keys and name of the
/// `Receipt` log is a different log: its genesis body names its role and its
/// log id is that body's hash. A `Receipt` verifier refuses it on replay and
/// on sync.
#[test]
#[ignore = "pq-cutover-freeze: key-log body binds role and log_id (tranche 1)"]
fn role_x_verifier_refuses_a_role_y_log_with_the_same_keys() {
    let fixture = LogFixture::new();
    let role_x = fixture.policy();
    let role_y = fixture.policy_for_role(AuthorityRole::Capability);
    assert_ne!(role_x.log_id(), role_y.log_id());

    let role_y_genesis = fixture.genesis_for_role(AuthorityRole::Capability);
    fixture
        .replay_under(&role_y, &[&role_y_genesis], None)
        .test_unwrap();
    assert!(matches!(
        fixture.replay_under(&role_x, &[&role_y_genesis], None),
        Err(KeyringError::IdentityMismatch)
    ));

    let directory = private_tempdir().test_unwrap();
    let store = SqliteKeyLogStore::open_with_clock(
        trusted_temp_path(&directory, "keylog-capability.sqlite"),
        role_y,
        SigningTopology::LocalSingleWriter,
        Arc::new(FixedClock(3_000)),
    )
    .test_unwrap();
    fixture.append_witnessed(&store, &role_y_genesis);
    let response = store.synchronization_response(None).test_unwrap();
    let verifier = SqlitePinnedKeyLogVerifier::provision(
        trusted_temp_path(&directory, "verifier-receipt.sqlite"),
        role_x,
        Arc::new(FixedClock(3_050)),
    )
    .test_unwrap();
    assert!(matches!(
        verifier.apply_sync(&response),
        Err(KeyringError::IdentityMismatch)
    ));
}

/// An inclusion proof is judged under a checkpoint, and a verifier takes a
/// root only from a checkpoint of its own log. A proof that a `Capability`
/// log includes an event, under that log's checkpoint, is valid Merkle
/// arithmetic but is refused by a `Receipt` verifier holding the same keys.
#[test]
#[ignore = "pq-cutover-freeze: key-log body binds role and log_id (tranche 1)"]
fn inclusion_proof_from_a_log_of_another_role_is_refused() {
    let fixture = LogFixture::new();
    let role_x = fixture.policy();
    let role_y_genesis = fixture.genesis_for_role(AuthorityRole::Capability);
    let checkpoint = &fixture.materials(&[&role_y_genesis], None).0[0];
    let leaves = [role_y_genesis.merkle_leaf_input().test_unwrap()];
    let tree = MerkleTree::from_leaves(&leaves).test_unwrap();
    let proof = tree.inclusion_proof(0).test_unwrap();
    let body = role_y_genesis.body.signing_body().test_unwrap();
    assert_eq!(tree.root(), checkpoint.body.root_hash);
    verify_key_log_leaf_inclusion(
        KeyLogLeafKind::KeyEvent,
        body.as_bytes(),
        &proof,
        &checkpoint.body.root_hash,
    )
    .test_unwrap();

    assert!(matches!(
        checkpoint.validate(KeyLogCheckpointExpectation {
            log_id: role_x.log_id(),
            sequence: 0,
            tree_size: 1,
            root: &checkpoint.body.root_hash,
            previous_checkpoint_hash: None,
            last_issued_at: None,
        }),
        Err(KeyringError::IdentityMismatch)
    ));
}

#[test]
fn every_key_log_signer_is_bound_to_its_role() {
    let fixture = LogFixture::new();
    assert_eq!(fixture.operator.role(), AuthorityRole::KeyLogOperator);
    assert!(fixture
        .witnesses
        .iter()
        .all(|witness| witness.role() == AuthorityRole::KeyLogWitness));
    assert!(fixture
        .recovery
        .iter()
        .all(|member| member.role() == AuthorityRole::KeyLogRecovery));
    // A store refuses an operator signer bound to another role, even over
    // the pinned operator key.
    let directory = private_tempdir().test_unwrap();
    let store = fixture.store_with_genesis(&trusted_temp_path(&directory, "keylog.sqlite"), 3_000);
    let misbound = RoleSigner::new(AuthorityRole::KeyLogWitness, keypair(10));
    let suspend = fixture.suspend(&fixture.genesis(), &fixture.old.public_key(), 2_000);
    let refused = store.append_event(&suspend, &misbound).test_unwrap_err();
    assert!(matches!(refused, KeyringError::RoleRefused), "{refused:?}");
}
