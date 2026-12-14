//! Preparing unsigned key-log events and the pre-authorization checks used
//! by `chio key` (card w8k: prepare, authorize, append).

use chio_test_support::prelude::*;

use chio_keyring::{
    genesis_derived_log_id, KeyAuthorizationSlot, KeyLogAuthorizations, KeyLogEventBody,
    KeyLogOperation, KeyringError, LogPosition, NewKeyProofOfPossession, OldKeyAuthorization,
    SignedKeyLogEvent, WitnessRosterId,
};

#[path = "support/log.rs"]
mod log_fixture;
mod support;

use log_fixture::{LogFixture, ROSTER_ID};
use support::{private_tempdir, trusted_temp_path};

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
            KeyLogOperation::Genesis,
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
fn genesis_enrolment_is_refused_without_a_verified_cold_root_enrolment() {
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
    let pinned = chio_keyring::KeyLogPolicy::new(config).test_unwrap();
    assert!(matches!(
        pinned.verify_genesis_enrolment(&body),
        Err(KeyringError::SealRejected(
            "the bootstrap key has no verified cold-root enrolment"
        ))
    ));
}
