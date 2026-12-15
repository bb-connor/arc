//! Preparing unsigned key-log events and the pre-authorization checks used
//! by `chio key` (card w8k: prepare, authorize, append).

use chio_test_support::prelude::*;

use chio_core_types::crypto::OperatorEnrolmentAction;
use chio_core_types::AuthorityRole;
use chio_keyring::test_support::{enrol_bootstrap_key, seal_operator_enrolment, TestSealKey};
use chio_keyring::{
    genesis_derived_log_id, KeyAuthorizationSlot, KeyLogPolicy, KeyLogAuthorizations, KeyLogEventBody,
    KeyLogOperation, KeyringError, LogPosition, NewKeyProofOfPossession, OldKeyAuthorization,
    SignedKeyLogEvent, WitnessRosterId,
};

#[path = "support/log.rs"]
mod log_fixture;
mod support;

use log_fixture::{LogFixture, ROSTER_ID};
use support::{cold_root_key, private_tempdir, trusted_temp_path};

fn rotate_operation(fixture: &LogFixture) -> KeyLogOperation {
    KeyLogOperation::Rotate {
        previous_key_id: fixture.old.public_key().id(),
        witness_roster_id: WitnessRosterId::new(ROSTER_ID).test_unwrap(),
        witness_roster_binding: fixture.policy().witness_roster_binding().test_unwrap(),
    }
}

#[test]
fn prepared_rotation_is_the_next_event_and_appends_once_authorized() {
    let fixture = LogFixture::new();
    let directory = private_tempdir().test_unwrap();
    let store = fixture.store_with_genesis(&trusted_temp_path(&directory, "keylog.sqlite"), 3_000);
    let state = store.load_state().test_unwrap().test_unwrap();
    let body = store
        .prepare_next_event(
            rotate_operation(&fixture),
            fixture.new.public_key(),
            None,
            Some(9_000),
            2_000,
        )
        .test_unwrap();
    assert_eq!(body.sequence, 1);
    assert_eq!(state.tree_size(), LogPosition::from_tree_size(1));
    assert_eq!(
        body.previous_event_hash,
        Some(fixture.genesis().event_hash().test_unwrap())
    );
    assert_eq!(
        state.authenticated_key_event_tip(),
        body.previous_event_hash
    );
    assert_eq!(body.event_id.as_str(), "rotate.1");
    assert_eq!(body.effective_at, 2_000);

    let policy = fixture.policy();
    assert_eq!(
        policy
            .slot_key(Some(&state), &body, KeyAuthorizationSlot::OldKey)
            .test_unwrap(),
        fixture.old.public_key()
    );
    assert_eq!(
        policy
            .slot_key(Some(&state), &body, KeyAuthorizationSlot::NewKey)
            .test_unwrap(),
        fixture.new.public_key()
    );
    for slot in [KeyAuthorizationSlot::Bootstrap, KeyAuthorizationSlot::ActiveKey] {
        assert!(matches!(
            policy.slot_key(Some(&state), &body, slot),
            Err(KeyringError::InvalidAuthorizationSet)
        ));
    }

    let event = SignedKeyLogEvent {
        authorizations: KeyLogAuthorizations::rotation(
            OldKeyAuthorization::sign(&body, &*fixture.old).test_unwrap(),
            NewKeyProofOfPossession::sign(&body, &*fixture.new).test_unwrap(),
        ),
        body: body.clone(),
    };
    fixture.append_witnessed(&store, &event);

    // The same prepared body is now stale.
    let state = store.load_state().test_unwrap().test_unwrap();
    assert!(matches!(
        policy.slot_key(Some(&state), &body, KeyAuthorizationSlot::OldKey),
        Err(KeyringError::SequenceMismatch { .. })
    ));
}

#[test]
fn revoke_naming_the_active_key_is_refused_at_prepare() {
    let fixture = LogFixture::new();
    let directory = private_tempdir().test_unwrap();
    let store = fixture.store_with_genesis(&trusted_temp_path(&directory, "keylog.sqlite"), 3_000);
    assert!(matches!(
        store.prepare_next_event(
            KeyLogOperation::Revoke,
            fixture.old.public_key(),
            None,
            None,
            2_000,
        ),
        Err(KeyringError::StateInvariant(
            "active key cannot be retired or revoked without recovery"
        ))
    ));
    assert!(matches!(
        store.prepare_next_event(
            KeyLogOperation::Genesis {
                role: AuthorityRole::Receipt,
            },
            fixture.new.public_key(),
            None,
            None,
            2_000,
        ),
        Err(KeyringError::StateInvariant("genesis must be first"))
    ));
}

#[test]
fn prepared_genesis_carries_its_derived_log_id() {
    let fixture = LogFixture::new();
    let policy = fixture.policy();
    let body =
        KeyLogEventBody::prepare_genesis(&policy, fixture.old.public_key(), None, 1_000)
            .test_unwrap();
    assert_eq!(body.sequence, 0);
    assert_eq!(body.previous_event_hash, None);
    assert_eq!(body.log_id, genesis_derived_log_id(&body).test_unwrap());
    assert_eq!(body.log_id.as_str().len(), 66);
    assert!(body.log_id.as_str().starts_with("0x"));
    // The derived id ignores the log id the body carries.
    let mut relabelled = body.clone();
    relabelled.log_id = policy.log_id().clone();
    assert_eq!(
        genesis_derived_log_id(&relabelled).test_unwrap(),
        body.log_id
    );
    // Another leaf key is another log.
    let other =
        KeyLogEventBody::prepare_genesis(&policy, fixture.new.public_key(), None, 1_000)
            .test_unwrap();
    assert_ne!(other.log_id, body.log_id);

    assert_eq!(
        policy
            .slot_key(None, &body, KeyAuthorizationSlot::Bootstrap)
            .test_unwrap(),
        *policy.bootstrap_public_key()
    );
    assert!(matches!(
        policy.slot_key(None, &body, KeyAuthorizationSlot::NewKey),
        Err(KeyringError::InvalidAuthorizationSet)
    ));
}

#[test]
fn genesis_with_a_policy_key_as_its_leaf_is_refused() {
    let fixture = LogFixture::new();
    let policy = fixture.policy();
    for key in [
        policy.bootstrap_public_key().clone(),
        policy.operator_public_key().clone(),
    ] {
        assert!(matches!(
            KeyLogEventBody::prepare_genesis(&policy, key, None, 1_000),
            Err(KeyringError::DuplicateIdentifier)
        ));
    }
}

#[test]
fn genesis_requires_root_enrolled_bootstrap() {
    let fixture = LogFixture::new();
    let policy = fixture.policy();
    let body =
        KeyLogEventBody::prepare_genesis(&policy, fixture.old.public_key(), None, 1_000)
            .test_unwrap();
    // The fixture policy pins another log id.
    assert!(matches!(
        policy.verify_genesis_enrolment(&body),
        Err(KeyringError::IdentityMismatch)
    ));
    let mut config = fixture.policy_config(policy.role());
    config.log_id = body.log_id.clone();
    let bootstrap = policy.bootstrap_public_key().clone();
    let unenrolled = KeyLogPolicy::new(config.clone()).test_unwrap();
    assert!(matches!(
        unenrolled.verify_genesis_enrolment(&body),
        Err(KeyringError::SealRejected(
            "the bootstrap key has no cold-root enrolment"
        ))
    ));

    let enrolment = enrol_bootstrap_key(cold_root_key(), &body.log_id, &bootstrap).test_unwrap();
    let enrolled = KeyLogPolicy::new(config.clone())
        .test_unwrap()
        .with_bootstrap_enrolment(enrolment.clone(), Vec::new())
        .test_unwrap();
    enrolled.verify_genesis_enrolment(&body).test_unwrap();

    // A changed role, an explicit other id, or swapped keys are refused.
    let mut other_role = body.clone();
    other_role.operation = KeyLogOperation::Genesis {
        role: AuthorityRole::Checkpoint,
    };
    assert!(matches!(
        enrolled.verify_genesis_enrolment(&other_role),
        Err(KeyringError::RoleRefused)
    ));
    let mut relabelled = body.clone();
    relabelled.log_id = policy.log_id().clone();
    assert!(matches!(
        enrolled.verify_genesis_enrolment(&relabelled),
        Err(KeyringError::IdentityMismatch)
    ));
    let mut swapped = config.clone();
    swapped.bootstrap_key = fixture.new.public_key();
    let swapped = KeyLogPolicy::new(swapped)
        .test_unwrap()
        .with_bootstrap_enrolment(enrolment.clone(), Vec::new())
        .test_unwrap();
    assert!(matches!(
        swapped.verify_genesis_enrolment(&body),
        Err(KeyringError::SealRejected(
            "enrolment does not enrol this log's bootstrap key"
        ))
    ));

    // An enrolment for another id, or under another root, confers nothing.
    let elsewhere = enrol_bootstrap_key(cold_root_key(), policy.log_id(), &bootstrap).test_unwrap();
    let elsewhere = KeyLogPolicy::new(config.clone())
        .test_unwrap()
        .with_bootstrap_enrolment(elsewhere, Vec::new())
        .test_unwrap();
    assert!(matches!(
        elsewhere.verify_genesis_enrolment(&body),
        Err(KeyringError::SealRejected(
            "enrolment does not enrol this log's bootstrap key"
        ))
    ));
    let impostor = TestSealKey::from_seed(0xc5).test_unwrap();
    let forged = KeyLogPolicy::new(config.clone())
        .test_unwrap()
        .with_bootstrap_enrolment(
            seal_operator_enrolment(
                &impostor,
                OperatorEnrolmentAction::Enrol,
                &body.log_id,
                &bootstrap,
            )
            .test_unwrap(),
            Vec::new(),
        )
        .test_unwrap();
    assert!(matches!(
        forged.verify_genesis_enrolment(&body),
        Err(KeyringError::SealRejected(
            "enrolment is not sealed by the cold root"
        ))
    ));

    // A cold-root revocation of the pair ends it, whatever the order.
    let revocation = seal_operator_enrolment(
        cold_root_key(),
        OperatorEnrolmentAction::Revoke,
        &body.log_id,
        &bootstrap,
    )
    .test_unwrap();
    let revoked = KeyLogPolicy::new(config)
        .test_unwrap()
        .with_bootstrap_enrolment(enrolment, vec![revocation])
        .test_unwrap();
    assert!(matches!(
        revoked.verify_genesis_enrolment(&body),
        Err(KeyringError::SealRejected(
            "the bootstrap key's enrolment is revoked"
        ))
    ));
}

#[test]
fn genesis_wire_omits_its_log_id_and_decoding_derives_it() {
    let fixture = LogFixture::new();
    let genesis = fixture.genesis();
    let text = serde_json::to_value(&genesis.body).test_unwrap();
    assert!(text.get("log_id").is_none());
    assert!(text.get("previous_event_hash").is_none());
    assert_eq!(text["operation"]["role"], serde_json::json!("receipt"));
    let decoded: KeyLogEventBody = serde_json::from_value(text.clone()).test_unwrap();
    assert_eq!(decoded, genesis.body);
    assert_eq!(&decoded.log_id, fixture.policy().log_id());

    // A Genesis log id is refused even when correct, and so is null.
    for member in ["log_id", "previous_event_hash"] {
        for value in [
            serde_json::json!(genesis.body.log_id.as_str()),
            serde_json::Value::Null,
        ] {
            let mut carried = text.clone();
            carried[member] = value;
            assert!(serde_json::from_value::<KeyLogEventBody>(carried).is_err());
        }
    }

    // A successor carries both.
    let rotation = fixture.rotation(&genesis, 2_000);
    let successor = serde_json::to_value(&rotation.body).test_unwrap();
    for member in ["log_id", "previous_event_hash"] {
        let mut missing = successor.clone();
        missing.as_object_mut().test_unwrap().remove(member);
        let refused = serde_json::from_value::<KeyLogEventBody>(missing).test_unwrap_err();
        assert_eq!(
            refused.to_string(),
            "a successor body carries log_id and previous_event_hash"
        );
    }
}

#[test]
fn role_x_policy_refuses_a_role_y_genesis_with_the_same_keys() {
    let fixture = LogFixture::new();
    let other = fixture.genesis_for_role(AuthorityRole::Checkpoint);
    assert_ne!(&other.body.log_id, fixture.policy().log_id());
    assert!(matches!(
        fixture.replay(&[&other], None),
        Err(KeyringError::IdentityMismatch)
    ));
}

/// The f1-key-log deterministic Genesis hash vector (synthetic bytes, no
/// signatures).
#[test]
fn genesis_hash_vector_matches_f1_key_log() {
    let leaf = chio_core_types::PublicKey::from_bytes(&[0u8; 2_592]).test_unwrap();
    let bootstrap = chio_core_types::PublicKey::from_bytes(&[1u8; 2_592]).test_unwrap();
    assert_eq!(
        leaf.id().to_string(),
        "76632ed91b0f550031702f4522757700b37840ad14f6428cf86777ed0962303c"
    );
    assert_eq!(
        bootstrap.id().to_string(),
        "2a1f1d1bf541c12ec98d55013fa3296f60ff6c098ba5c83f42489f9bd60be017"
    );
    let mut body = KeyLogEventBody {
        schema: chio_keyring::KEY_LOG_EVENT_SCHEMA.to_string(),
        log_id: chio_keyring::LogId::new(chio_keyring::test_support::UNDERIVED_LOG_ID)
            .test_unwrap(),
        sequence: 0,
        event_id: chio_keyring::EventId::new("g").test_unwrap(),
        previous_event_hash: None,
        authority_id: chio_keyring::AuthorityId::new("a").test_unwrap(),
        key_id: leaf.id(),
        public_key: leaf,
        operation: KeyLogOperation::Genesis {
            role: AuthorityRole::Receipt,
        },
        effective_at: 1,
        verify_until: None,
        reason: None,
        issued_at: 1,
    };
    assert_eq!(
        genesis_derived_log_id(&body).test_unwrap().as_str(),
        "0x9d0edbafb2fd45fe4977d3a494294fd0ef63a1d8f87cfa09eb8d459f76cf9f1b"
    );
    assert_eq!(
        body.body_digest().test_unwrap().to_string(),
        "0x2491bf3e12c4fcaa1ef6e3a7ba00587fbc6a2d16ef55f604f982a06bb480c38e"
    );
    body.operation = KeyLogOperation::Genesis {
        role: AuthorityRole::Dispatch,
    };
    assert_eq!(
        genesis_derived_log_id(&body).test_unwrap().as_str(),
        "0x98638c90ea857767e6cf8807bb40d2f34a42461b27f33706f6b046862e18bcaf"
    );
}
