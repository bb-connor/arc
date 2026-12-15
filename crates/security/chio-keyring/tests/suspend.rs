//! `Suspend` by the recovery quorum, and `Recover` waiting for a seal
//! (master plan 5.1 rule 4).

use chio_test_support::prelude::*;

use std::sync::Arc;

use chio_core_types::{sha256, AuthorityRole, RoleSigner};
use chio_keyring::{
    ActiveKeyAuthorization, KeyLogAuthorizations, KeyLogOperation, KeyStatus, KeyringError,
    KeyringSigningRouter, LogPosition, RecoveryAuthorization, RecoveryAuthorizerId,
    SignedKeyLogEvent, SqliteKeyLogWitness, WitnessId, WitnessRosterId,
};

#[path = "support/log.rs"]
mod log_fixture;
mod support;

use log_fixture::{seal_evidence, FixedClock, LogFixture, RECOVERY_IDS, ROSTER_ID, WITNESS_IDS};
use support::{keypair, private_tempdir, role_signer, trusted_temp_path, LOG_ROLE_SCHEMA};

/// Genesis of `old` and a `Suspend` of it by the quorum.
fn suspended(fixture: &LogFixture) -> (SignedKeyLogEvent, SignedKeyLogEvent) {
    let genesis = fixture.genesis();
    let suspend = fixture.suspend(&genesis, &fixture.old.public_key(), 2_000);
    (genesis, suspend)
}

#[test]
fn recovery_quorum_suspends_the_active_key() {
    let fixture = LogFixture::new();
    let (genesis, suspend) = suspended(&fixture);
    let state = fixture.replay(&[&genesis, &suspend], None).test_unwrap();
    let old_id = fixture.old.public_key().id();

    assert!(state.is_suspended().test_unwrap());
    assert!(matches!(
        state.active_signing_key(),
        Err(KeyringError::Suspended)
    ));
    let current = state.current_key().test_unwrap();
    assert_eq!(current.key_id, old_id);
    assert_eq!(current.status, KeyStatus::Suspended);
    assert_eq!(
        current.deactivated_position,
        Some(LogPosition::from_tree_size(2))
    );
    assert_eq!(current.deactivated_at, None);
    assert!(state.witnessed_verification_keys_at(2_500).is_empty());
    assert_eq!(
        state.status_report(&old_id).test_unwrap().to_string(),
        "suspended, pending seal"
    );
}

#[test]
fn suspend_refuses_valid_signatures_from_other_recovery_sets() {
    use chio_core_types::{
        sign_wrapped_bytes, verify_wrapped_bytes, DisjointRoleKeys, Error, RoleKeyResolver,
    };
    use chio_keyring::KEY_LOG_EVENT_SCHEMA;

    let fixture = LogFixture::new();
    let (genesis, genuine) = suspended(&fixture);
    let canonical = genuine.body.signing_body().test_unwrap();
    let member = log_fixture::role_key(&fixture.recovery[0]);
    let owner = AuthorityRole::KeyLogRecovery;

    for (role, seed) in [
        (AuthorityRole::SemanticRootRecovery, 80),
        (AuthorityRole::FlowRecovery, 81),
        (AuthorityRole::AuthorityRecovery, 82),
    ] {
        let foreign = keypair(seed);
        let key = foreign.public_key();
        let mut pins = DisjointRoleKeys::from_pins([(owner, member.clone()), (role, key.clone())])
            .test_unwrap();
        // A failed attempt to put the same key in two sets must leave
        // the original member and the independent foreign pin intact.
        assert!(matches!(
            pins.reload([(owner, key.clone()), (role, key.clone())]),
            Err(Error::InvalidKeyId(_))
        ));
        assert_eq!(pins.resolve(owner, &member.id()).as_ref(), Some(&member));
        assert_eq!(pins.resolve(role, &key.id()).as_ref(), Some(&key));
        assert!(pins.resolve(owner, &key.id()).is_none());

        // Produce a genuine signature on the identical event with the raw
        // test key. A signing API refusal alone cannot exercise replay.
        let signature = sign_wrapped_bytes(foreign.as_ref(), KEY_LOG_EVENT_SCHEMA, &canonical)
            .test_unwrap()
            .signature;
        verify_wrapped_bytes(&key, KEY_LOG_EVENT_SCHEMA, &canonical, &signature).test_unwrap();
        let mut substituted = genuine.clone();
        substituted.authorizations.recovery[0].signature = signature;
        assert!(matches!(
            fixture.replay(&[&genesis, &substituted], None),
            Err(KeyringError::InvalidSignature)
        ));
    }

    let state = fixture.replay(&[&genesis, &genuine], None).test_unwrap();
    assert!(state.is_suspended().test_unwrap());
}

#[test]
fn suspend_below_threshold_is_refused() {
    let fixture = LogFixture::new();
    let genesis = fixture.genesis();
    let body = fixture.suspend_body(&genesis, &fixture.old.public_key(), 2_000);
    let suspend = SignedKeyLogEvent {
        authorizations: KeyLogAuthorizations::recovery(fixture.quorum(&body, &[0])),
        body,
    };
    assert!(matches!(
        fixture.replay(&[&genesis, &suspend], None),
        Err(KeyringError::InvalidSignature)
    ));
}

#[test]
fn suspend_signed_by_the_active_key_is_refused() {
    let fixture = LogFixture::new();
    let genesis = fixture.genesis();
    let body = fixture.suspend_body(&genesis, &fixture.old.public_key(), 2_000);

    // In the active-key slot: a `Suspend` takes the recovery quorum only.
    let in_active_slot = SignedKeyLogEvent {
        authorizations: KeyLogAuthorizations::active_key(
            ActiveKeyAuthorization::sign(&body, &*fixture.old).test_unwrap(),
        ),
        body: body.clone(),
    };
    assert!(matches!(
        fixture.replay(&[&genesis, &in_active_slot], None),
        Err(KeyringError::InvalidAuthorizationSet)
    ));

    // As a quorum member: the active key bound to `KeyLogRecovery` signs in
    // `recovery.a`'s place, and the pinned recovery key refuses it.
    let active_as_recovery = RoleSigner::new(AuthorityRole::KeyLogRecovery, fixture.old.clone());
    let mut authorizations = fixture.quorum(&body, &[1]);
    authorizations.push(
        RecoveryAuthorization::sign(
            &body,
            RecoveryAuthorizerId::new(RECOVERY_IDS[0]).test_unwrap(),
            &active_as_recovery,
        )
        .test_unwrap(),
    );
    let as_member = SignedKeyLogEvent {
        authorizations: KeyLogAuthorizations::recovery(authorizations),
        body,
    };
    assert!(matches!(
        fixture.replay(&[&genesis, &as_member], None),
        Err(KeyringError::InvalidSignature)
    ));
}

#[test]
fn suspend_signed_by_the_operator_key_is_refused() {
    let fixture = LogFixture::new();
    let genesis = fixture.genesis();
    let body = fixture.suspend_body(&genesis, &fixture.old.public_key(), 2_000);

    // The operator's role signer cannot sign a key-log event at all.
    assert!(matches!(
        RecoveryAuthorization::sign(
            &body,
            RecoveryAuthorizerId::new(RECOVERY_IDS[0]).test_unwrap(),
            &fixture.operator,
        ),
        Err(KeyringError::RoleRefused)
    ));

    // Rebound to `KeyLogRecovery`, the operator key is still not a quorum key.
    let operator_as_recovery = RoleSigner::new(AuthorityRole::KeyLogRecovery, keypair(10));
    let mut authorizations = fixture.quorum(&body, &[1]);
    authorizations.push(
        RecoveryAuthorization::sign(
            &body,
            RecoveryAuthorizerId::new(RECOVERY_IDS[0]).test_unwrap(),
            &operator_as_recovery,
        )
        .test_unwrap(),
    );
    let suspend = SignedKeyLogEvent {
        authorizations: KeyLogAuthorizations::recovery(authorizations),
        body,
    };
    assert!(matches!(
        fixture.replay(&[&genesis, &suspend], None),
        Err(KeyringError::InvalidSignature)
    ));
}

#[test]
fn suspend_must_name_the_current_key_and_take_no_new_key_proof() {
    let fixture = LogFixture::new();
    let genesis = fixture.genesis();

    let other_key = fixture.suspend(&genesis, &fixture.new.public_key(), 2_000);
    assert!(matches!(
        fixture.replay(&[&genesis, &other_key], None),
        Err(KeyringError::StateInvariant(
            "suspend does not name the current key"
        ))
    ));

    let body = fixture.suspend_body(&genesis, &fixture.old.public_key(), 2_000);
    let with_proof = SignedKeyLogEvent {
        authorizations: KeyLogAuthorizations::recovery_with_new_key(
            fixture.quorum(&body, &[0, 1]),
            chio_keyring::NewKeyProofOfPossession::sign(&body, &*fixture.old).test_unwrap(),
        ),
        body,
    };
    assert!(matches!(
        fixture.replay(&[&genesis, &with_proof], None),
        Err(KeyringError::InvalidAuthorizationSet)
    ));
}

#[test]
fn suspended_key_verifies_artifacts_anchored_before_the_suspend_only() {
    let fixture = LogFixture::new();
    let (genesis, suspend) = suspended(&fixture);
    let events = [&genesis, &suspend];
    let state = fixture.replay(&events, None).test_unwrap();
    let checkpoints = fixture.materials(&events, None).0;
    let artifact_hash = sha256(b"suspended key artifact");
    let old_id = fixture.old.public_key().id();

    let before = fixture.evidence_at(artifact_hash, 1_500, &checkpoints[0]);
    let verification = state
        .verification_key_for_artifact(&old_id, &artifact_hash, &before)
        .test_unwrap();
    assert_eq!(
        verification.key().anchor_position(),
        LogPosition::from_tree_size(1)
    );

    let at_suspend = fixture.evidence_at(artifact_hash, 1_500, &checkpoints[1]);
    assert!(matches!(
        state.verification_key_for_artifact(&old_id, &artifact_hash, &at_suspend),
        Err(KeyringError::InvalidArtifactTimeEvidence)
    ));
}

#[test]
fn suspended_key_refuses_the_next_in_log_anchor_after_suspend() {
    let fixture = LogFixture::new();
    let (genesis, suspend) = suspended(&fixture);
    // Recovery is the only legal next event. Its presence must not move
    // the suspension boundary forward by one checkpoint.
    let recover = fixture.recover(&suspend, &fixture.old.public_key(), 3_000);
    let events = [&genesis, &suspend, &recover];
    let state = fixture.replay(&events, None).test_unwrap();
    let checkpoints = fixture.checkpoints(&events, None);
    let old_id = fixture.old.public_key().id();
    let artifact = sha256(b"suspension boundary");
    assert_eq!(state.tree_size(), LogPosition::from_tree_size(3));
    assert_eq!(
        state.key(&old_id).test_unwrap().deactivated_position,
        Some(LogPosition::from_tree_size(2))
    );
    assert_eq!(checkpoints.len(), 3);
    let mut anchors = checkpoints.iter();
    let before = fixture.evidence_at(artifact, 1_500, anchors.next().test_unwrap());
    assert_eq!(before.position(), LogPosition::from_tree_size(1));
    assert!(state
        .verification_key_for_artifact(&old_id, &artifact, &before)
        .is_ok());
    for (checkpoint, size) in anchors.zip(2_u64..=3) {
        let evidence = fixture.evidence_at(artifact, 1_500, checkpoint);
        assert_eq!(evidence.position(), LogPosition::from_tree_size(size));
        assert!(matches!(
            state.verification_key_for_artifact(&old_id, &artifact, &evidence),
            Err(KeyringError::InvalidArtifactTimeEvidence)
        ));
    }
}

#[test]
fn router_refuses_to_sign_while_suspended() {
    let fixture = LogFixture::new();
    let directory = private_tempdir().test_unwrap();
    let path = trusted_temp_path(&directory, "keylog.sqlite");
    let store = fixture.store_with_genesis(&path, 3_000);
    let router = KeyringSigningRouter::open(Arc::clone(&store), fixture.old.clone()).test_unwrap();
    router
        .sign_canonical(
            0,
            LOG_ROLE_SCHEMA,
            &serde_json::json!({"before": "suspend"}),
        )
        .test_unwrap();

    let suspend = fixture.suspend(&fixture.genesis(), &fixture.old.public_key(), 2_000);
    fixture.append_witnessed(&store, &suspend);
    assert!(store.head().test_unwrap().test_unwrap().suspended);

    // The open router reads the durable selector before it signs.
    assert!(matches!(
        router.sign_canonical(0, LOG_ROLE_SCHEMA, &serde_json::json!({"after": "suspend"})),
        Err(KeyringError::Suspended)
    ));
    // A new router refuses to open on the suspended key.
    assert!(matches!(
        KeyringSigningRouter::open(Arc::clone(&store), fixture.old.clone()),
        Err(KeyringError::Suspended)
    ));
    // And no rotation can be staged from it.
    let rotation = fixture.rotation(&suspend, 2_500);
    let refused = store
        .append_event(&rotation, &fixture.operator)
        .test_unwrap_err();
    assert!(
        matches!(
            refused,
            KeyringError::StateInvariant("a suspended log accepts only a sealed recover")
        ),
        "{refused:?}"
    );
}

#[test]
fn suspend_retires_a_pending_rotation_key() {
    let fixture = LogFixture::new();
    let genesis = fixture.genesis();
    let rotation = fixture.rotation(&genesis, 2_000);
    let suspend = fixture.suspend(&rotation, &fixture.old.public_key(), 3_000);
    let state = fixture
        .replay(&[&genesis, &rotation, &suspend], None)
        .test_unwrap();

    assert!(state.pending_rotation_key().is_none());
    assert!(state.pending_event_id().is_none());
    let pending = state.key(&fixture.new.public_key().id()).test_unwrap();
    assert_eq!(pending.status, KeyStatus::Retired);
    assert_eq!(
        pending.deactivated_position,
        Some(LogPosition::from_tree_size(3))
    );
    assert_eq!(
        state.current_key().test_unwrap().status,
        KeyStatus::Suspended
    );
}

#[test]
fn only_recover_is_accepted_after_suspend() {
    let fixture = LogFixture::new();
    let (genesis, suspend) = suspended(&fixture);
    let old = fixture.old.public_key();

    let second_suspend = {
        let mut event = fixture.suspend(&suspend, &old, 3_000);
        event.body.event_id = chio_keyring::EventId::new("event.suspend.again").test_unwrap();
        let body = event.body.clone();
        event.authorizations = KeyLogAuthorizations::recovery(fixture.quorum(&body, &[0, 1]));
        event
    };
    let rotate = fixture.rotation(&suspend, 3_000);
    let retire = fixture.deactivation(
        &suspend,
        "event.retire.after.suspend",
        &old,
        KeyLogOperation::Retire,
        &fixture.old,
        3_000,
    );
    let revoke = fixture.deactivation(
        &suspend,
        "event.revoke.after.suspend",
        &old,
        KeyLogOperation::Revoke,
        &fixture.old,
        3_000,
    );
    let abort_body = fixture.body_after(
        &suspend,
        "event.abort.after.suspend",
        &fixture.new.public_key(),
        KeyLogOperation::AbortRotation {
            previous_key_id: old.id(),
            recovery_policy_id: None,
            recovery_policy_binding: None,
        },
        3_000,
    );
    let abort = SignedKeyLogEvent {
        authorizations: KeyLogAuthorizations::rotation(
            chio_keyring::OldKeyAuthorization::sign(&abort_body, &*fixture.old).test_unwrap(),
            chio_keyring::NewKeyProofOfPossession::sign(&abort_body, &*fixture.new).test_unwrap(),
        ),
        body: abort_body,
    };
    for event in [&second_suspend, &rotate, &retire, &revoke, &abort] {
        assert!(matches!(
            fixture.replay(&[&genesis, &suspend, event], None),
            Err(KeyringError::StateInvariant(
                "a suspended log accepts only a sealed recover"
            ))
        ));
    }

    let recover = fixture.recover(&suspend, &old, 3_000);
    assert!(fixture
        .replay(&[&genesis, &suspend, &recover], None)
        .is_ok());
}

#[test]
fn unsealed_recover_does_not_lift_a_suspend() {
    let fixture = LogFixture::new();
    let (genesis, suspend) = suspended(&fixture);
    let recover = fixture.recover(&suspend, &fixture.old.public_key(), 3_000);
    let state = fixture
        .replay(&[&genesis, &suspend, &recover], None)
        .test_unwrap();

    assert!(state.is_suspended().test_unwrap());
    assert_eq!(
        state.unsealed_recover(),
        Some(LogPosition::from_tree_size(3))
    );
    assert!(matches!(
        state.active_signing_key(),
        Err(KeyringError::Suspended)
    ));
    assert!(matches!(
        state.key(&fixture.new.public_key().id()),
        Err(KeyringError::UnknownKey)
    ));

    // A witnessed activation cannot stand in for the seal.
    assert!(matches!(
        fixture.replay(&[&genesis, &suspend, &recover], Some(2)),
        Err(KeyringError::InvalidWitnessActivation)
    ));

    // Nothing follows an unsealed recover.
    let after = fixture.deactivation(
        &recover,
        "event.after.recover",
        &fixture.old.public_key(),
        KeyLogOperation::Revoke,
        &fixture.new,
        4_000,
    );
    assert!(matches!(
        fixture.replay(&[&genesis, &suspend, &recover, &after], None),
        Err(KeyringError::StateInvariant(
            "an unsealed recover blocks the log until a sealed head covers it"
        ))
    ));
}

#[test]
fn recover_must_name_the_suspended_key_and_the_configured_policy() {
    let fixture = LogFixture::new();
    let (genesis, suspend) = suspended(&fixture);
    let wrong_previous = fixture.recover(&suspend, &fixture.new.public_key(), 3_000);
    assert!(matches!(
        fixture.replay(&[&genesis, &suspend, &wrong_previous], None),
        Err(KeyringError::StateInvariant(
            "recovery policy, roster, or prior key mismatch"
        ))
    ));

    let mut wrong_roster = fixture.recover(&suspend, &fixture.old.public_key(), 3_000);
    if let KeyLogOperation::Recover {
        witness_roster_id, ..
    } = &mut wrong_roster.body.operation
    {
        *witness_roster_id = WitnessRosterId::new(format!("{ROSTER_ID}.other")).test_unwrap();
    }
    let refused = fixture
        .replay(&[&genesis, &suspend, &wrong_roster], None)
        .test_unwrap_err();
    assert!(
        matches!(
            refused,
            KeyringError::StateInvariant("recovery policy, roster, or prior key mismatch")
        ),
        "{refused:?}"
    );
}

#[test]
fn sealed_recover_lifts_it() {
    // A seal under a delegated key on the head that includes the
    // `Recover` makes it take effect: the suspended key becomes `Revoked`
    // at the earlier of its two positions, and the new key signs.
    let fixture = LogFixture::new();
    let directory = private_tempdir().test_unwrap();
    let store = fixture.store_with_genesis(&trusted_temp_path(&directory, "keylog.sqlite"), 4_000);
    let suspend = fixture.suspend(&fixture.genesis(), &fixture.old.public_key(), 2_000);
    fixture.append_witnessed(&store, &suspend);
    let recover = fixture.recover(&suspend, &fixture.old.public_key(), 3_000);
    let head = fixture.append_witnessed(&store, &recover);
    store.attach_seal(seal_evidence(&head)).test_unwrap();
    let state = store.load_state().test_unwrap().test_unwrap();
    assert_eq!(
        state.active_signing_key().test_unwrap().key_id,
        fixture.new.public_key().id()
    );
    let old = state.key(&fixture.old.public_key().id()).test_unwrap();
    assert_eq!(old.status, KeyStatus::Revoked);
    assert_eq!(
        old.deactivated_position,
        Some(LogPosition::from_tree_size(2))
    );
}

#[test]
fn a_witness_takes_an_event_past_a_sealed_recover_and_keeps_its_seal() {
    // The sync page carries the seal over the `Recover`. The third witness
    // verifies it under the pinned cold root, retains it across a restart
    // and signs the next head. The same page without its seal is refused.
    let fixture = LogFixture::new();
    let directory = private_tempdir().test_unwrap();
    let store = fixture.store_with_genesis(&trusted_temp_path(&directory, "keylog.sqlite"), 4_000);
    let suspend = fixture.suspend(&fixture.genesis(), &fixture.old.public_key(), 2_000);
    fixture.append_witnessed(&store, &suspend);
    let recover = fixture.recover(&suspend, &fixture.old.public_key(), 3_000);
    let head = fixture.append_witnessed(&store, &recover);
    store.attach_seal(seal_evidence(&head)).test_unwrap();
    let mut next_body = fixture.suspend_body(&recover, &fixture.new.public_key(), 3_500);
    next_body.event_id = chio_keyring::EventId::new("event.suspend.recovered").test_unwrap();
    let next = SignedKeyLogEvent {
        authorizations: KeyLogAuthorizations::recovery(fixture.quorum(&next_body, &[0, 1])),
        body: next_body,
    };
    let candidate = store.append_event(&next, &fixture.operator).test_unwrap();
    let response = store.synchronization_response(None).test_unwrap();
    assert_eq!(
        response.seal.as_ref().map(|seal| seal.head.checkpoint_sequence),
        Some(2)
    );

    let witness = |name: &str| {
        let path = trusted_temp_path(&directory, name);
        let id = WitnessId::new(WITNESS_IDS[2]).test_unwrap();
        let signer = role_signer(AuthorityRole::KeyLogWitness, 22);
        let clock = Arc::new(FixedClock(4_000));
        if path.exists() {
            SqliteKeyLogWitness::open(path, fixture.policy(), id, signer, clock)
        } else {
            SqliteKeyLogWitness::provision(path, fixture.policy(), id, signer, clock)
        }
        .test_unwrap()
    };
    let mut stripped = response.clone();
    stripped.seal = None;
    assert!(witness("stripped.sqlite")
        .sign_candidate(&candidate, &stripped)
        .is_err());

    witness("witness.sqlite")
        .sign_candidate(&candidate, &response)
        .test_unwrap();
    let reopened = witness("witness.sqlite");
    assert_eq!(
        reopened
            .pin()
            .test_unwrap()
            .test_unwrap()
            .checkpoint_sequence,
        3
    );
}
