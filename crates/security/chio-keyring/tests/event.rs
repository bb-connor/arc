use chio_test_support::prelude::*;

use chio_core_types::{
    sign_wrapped, verify_wrapped_bytes, AuthorityRole, Hash, KeyId, Keypair, RoleSigner,
};
use chio_keyring::{
    ActiveKeyAuthorization, AuthorityId, BootstrapAuthorization, EventId, EventReason,
    KeyAuthorizationSlot, KeyAuthorizationStatement, KeyLogAuthorizations, KeyLogEventBody,
    KeyLogOperation, KeyringError, LogId, NewKeyProofOfPossession, OldKeyAuthorization,
    RecoveryAuthorization, RecoveryAuthorizerId, RecoveryPolicyId, SignedKeyLogEvent,
    WitnessRosterId, KEY_AUTHORIZATION_SCHEMA, KEY_LOG_EVENT_SCHEMA, MAX_CANONICAL_RECORD_BYTES,
    MAX_RECOVERY_AUTHORIZATIONS,
};

#[path = "support/keys.rs"]
mod support;

use support::{keypair, role_signer};

#[test]
fn canonical_key_event_reader_rejects_alternate_encodings_of_a_signed_envelope() {
    let event = genesis(&keypair(1), &keypair(2));
    let canonical = event.canonical_envelope_bytes().test_unwrap();
    let text = String::from_utf8(canonical.clone()).test_unwrap();
    let escaped = text.replacen("event.genesis", r"event\u002egenesis", 1);
    let reordered = serde_json::to_string(&event).test_unwrap();
    assert_ne!(escaped, text);
    assert_ne!(reordered, text);
    for alternate in [
        format!(" {text}"),
        escaped,
        reordered,
        serde_json::to_string_pretty(&event).test_unwrap(),
    ] {
        // These encodings decode into exactly the signed value. The boundary
        // must reject them before they can be used as canonical stored bytes.
        let decoded: SignedKeyLogEvent = serde_json::from_str(&alternate).test_unwrap();
        assert_eq!(decoded, event);
        assert_eq!(
            decoded.event_hash().test_unwrap(),
            event.event_hash().test_unwrap()
        );
        assert!(matches!(
            SignedKeyLogEvent::from_canonical_envelope_bytes(alternate.as_bytes()),
            Err(KeyringError::UntrustedInput(
                chio_core_types::canonical::UntrustedJsonError::NonCanonical
            ))
        ));
    }
    assert_eq!(
        SignedKeyLogEvent::from_canonical_envelope_bytes(&canonical).test_unwrap(),
        event
    );
}

#[test]
fn canonical_key_event_reader_preserves_signed_full_width_timestamps() {
    let signer = keypair(1);
    for issued_at in [(1_u64 << 53) - 1, 1_u64 << 53, (1_u64 << 53) + 1, u64::MAX] {
        let mut event = genesis(&signer, &keypair(2));
        event.body.issued_at = issued_at;
        event.body.log_id = chio_keyring::genesis_derived_log_id(&event.body).test_unwrap();
        event.authorizations = KeyLogAuthorizations::bootstrap(
            BootstrapAuthorization::sign(&event.body, &*signer).test_unwrap(),
        );
        let canonical = event.canonical_envelope_bytes().test_unwrap();
        let decoded = SignedKeyLogEvent::from_canonical_envelope_bytes(&canonical).test_unwrap();
        assert_eq!(decoded.body.issued_at, issued_at);
        assert_eq!(decoded, event);
        assert_eq!(decoded.canonical_envelope_bytes().test_unwrap(), canonical);
    }
}

#[test]
fn recovery_authorizations_are_sorted_and_bounded_before_vector_growth() {
    let signer = role_signer(AuthorityRole::KeyLogRecovery, 50);
    let body = genesis(&keypair(1), &keypair(2)).body;
    let authorization = |id: &str| {
        RecoveryAuthorization::sign(&body, RecoveryAuthorizerId::new(id).test_unwrap(), &signer)
            .test_unwrap()
    };
    let sorted = KeyLogAuthorizations::recovery(vec![
        authorization("recovery.b"),
        authorization("recovery.a"),
    ]);
    assert_eq!(
        sorted
            .recovery
            .iter()
            .map(|item| item.authorizer_id.as_str())
            .collect::<Vec<_>>(),
        vec!["recovery.a", "recovery.b"]
    );

    let oversized = KeyLogAuthorizations {
        recovery: (0..=MAX_RECOVERY_AUTHORIZATIONS)
            .map(|index| authorization(&format!("recovery.{index:03}")))
            .collect(),
        ..KeyLogAuthorizations::default()
    };
    let encoded = serde_json::to_vec(&oversized).test_unwrap();
    assert!(serde_json::from_slice::<KeyLogAuthorizations>(&encoded).is_err());

    let bytes = vec![b' '; MAX_CANONICAL_RECORD_BYTES + 1];
    assert!(SignedKeyLogEvent::from_canonical_envelope_bytes(&bytes).is_err());
}

fn genesis(bootstrap: &Keypair, authority: &Keypair) -> SignedKeyLogEvent {
    let mut body = KeyLogEventBody {
        schema: KEY_LOG_EVENT_SCHEMA.to_string(),
        log_id: LogId::new("log.enterprise.test").test_unwrap(),
        sequence: 0,
        event_id: EventId::new("event.genesis").test_unwrap(),
        previous_event_hash: None,
        authority_id: AuthorityId::new("authority.enterprise.test").test_unwrap(),
        key_id: authority.public_key().id(),
        public_key: authority.public_key(),
        operation: KeyLogOperation::Genesis {
            role: AuthorityRole::Receipt,
        },
        effective_at: 1_000,
        verify_until: None,
        reason: Some(EventReason::new("initial authority key").test_unwrap()),
        issued_at: 1_000,
    };
    body.log_id = chio_keyring::genesis_derived_log_id(&body).test_unwrap();
    let authorization = BootstrapAuthorization::sign(&body, bootstrap).test_unwrap();
    SignedKeyLogEvent {
        body,
        authorizations: KeyLogAuthorizations::bootstrap(authorization),
    }
}

fn rotation_body(previous: &SignedKeyLogEvent, new: &Keypair) -> KeyLogEventBody {
    KeyLogEventBody {
        schema: KEY_LOG_EVENT_SCHEMA.to_string(),
        log_id: previous.body.log_id.clone(),
        sequence: 1,
        event_id: EventId::new("event.rotation.1").test_unwrap(),
        previous_event_hash: Some(previous.event_hash().test_unwrap()),
        authority_id: previous.body.authority_id.clone(),
        key_id: new.public_key().id(),
        public_key: new.public_key(),
        operation: KeyLogOperation::Rotate {
            previous_key_id: previous.body.key_id,
            witness_roster_id: WitnessRosterId::new("roster.enterprise.v1").test_unwrap(),
            witness_roster_binding: Hash::zero(),
        },
        effective_at: 2_000,
        verify_until: Some(9_000),
        reason: Some(EventReason::new("scheduled rotation").test_unwrap()),
        issued_at: 2_000,
    }
}

fn rotation(previous: &SignedKeyLogEvent, old: &Keypair, new: &Keypair) -> SignedKeyLogEvent {
    let body = rotation_body(previous, new);
    SignedKeyLogEvent {
        authorizations: KeyLogAuthorizations::rotation(
            OldKeyAuthorization::sign(&body, old).test_unwrap(),
            NewKeyProofOfPossession::sign(&body, new).test_unwrap(),
        ),
        body,
    }
}

/// A `Suspend` of the genesis key, signed by the two recovery members.
fn suspend(
    previous: &SignedKeyLogEvent,
    recovery_a: &RoleSigner,
    recovery_b: &RoleSigner,
) -> SignedKeyLogEvent {
    let body = KeyLogEventBody {
        schema: KEY_LOG_EVENT_SCHEMA.to_string(),
        log_id: previous.body.log_id.clone(),
        sequence: previous.body.sequence + 1,
        event_id: EventId::new("event.suspend.1").test_unwrap(),
        previous_event_hash: Some(previous.event_hash().test_unwrap()),
        authority_id: previous.body.authority_id.clone(),
        key_id: previous.body.key_id,
        public_key: previous.body.public_key.clone(),
        operation: KeyLogOperation::Suspend {
            recovery_policy_id: RecoveryPolicyId::new("recovery.enterprise.v1").test_unwrap(),
            recovery_policy_binding: Hash::zero(),
        },
        effective_at: 1_500,
        verify_until: None,
        reason: Some(EventReason::new("key in doubt").test_unwrap()),
        issued_at: 1_500,
    };
    sign_by_quorum(body, recovery_a, recovery_b)
}

fn sign_by_quorum(
    body: KeyLogEventBody,
    recovery_a: &RoleSigner,
    recovery_b: &RoleSigner,
) -> SignedKeyLogEvent {
    SignedKeyLogEvent {
        authorizations: KeyLogAuthorizations::recovery(vec![
            RecoveryAuthorization::sign(
                &body,
                RecoveryAuthorizerId::new("recovery.a").test_unwrap(),
                recovery_a,
            )
            .test_unwrap(),
            RecoveryAuthorization::sign(
                &body,
                RecoveryAuthorizerId::new("recovery.b").test_unwrap(),
                recovery_b,
            )
            .test_unwrap(),
        ]),
        body,
    }
}

#[test]
fn canonical_body_and_complete_envelope_are_stable_and_non_self_referential() {
    let event = genesis(&keypair(1), &keypair(2));

    let body_bytes = event.body.signing_body().test_unwrap().into_vec();
    let envelope_bytes = event.canonical_envelope_bytes().test_unwrap();
    let restored: SignedKeyLogEvent = serde_json::from_slice(&envelope_bytes).test_unwrap();

    assert_eq!(restored, event);
    assert_eq!(
        restored.body.signing_body().test_unwrap().into_vec(),
        body_bytes
    );
    assert_eq!(
        restored.canonical_envelope_bytes().test_unwrap(),
        envelope_bytes
    );
    let signature_text = event
        .authorizations
        .bootstrap
        .as_ref()
        .test_unwrap()
        .signature
        .to_text();
    assert!(!body_bytes
        .windows(signature_text.len())
        .any(|window| window == signature_text.as_bytes()));
}

#[test]
fn event_identity_and_merkle_leaf_bind_the_body_and_no_signature_byte() {
    let event = genesis(&keypair(1), &keypair(2));
    let original_event_hash = event.event_hash().test_unwrap();
    let original_leaf_hash = event.merkle_leaf_hash().test_unwrap();

    // Another bootstrap signature over the same body: same identity, same
    // leaf, so a re-signed event cannot fork the log.
    let mut resigned = event.clone();
    resigned.authorizations.bootstrap =
        Some(BootstrapAuthorization::sign(&resigned.body, &*keypair(9)).test_unwrap());
    assert_ne!(
        resigned.canonical_envelope_bytes().test_unwrap(),
        event.canonical_envelope_bytes().test_unwrap()
    );
    assert_eq!(resigned.event_hash().test_unwrap(), original_event_hash);
    assert_eq!(
        resigned.merkle_leaf_hash().test_unwrap(),
        original_leaf_hash
    );

    // Any body change moves both.
    let mut changed = event;
    changed.body.effective_at += 1;
    assert_ne!(changed.event_hash().test_unwrap(), original_event_hash);
    assert_ne!(changed.merkle_leaf_hash().test_unwrap(), original_leaf_hash);
}

#[test]
fn key_id_is_the_core_key_id() {
    let authority = keypair(2);
    let event = genesis(&keypair(1), &authority);
    let key_id: KeyId = event.body.key_id;
    assert_eq!(key_id, authority.public_key().id());
    assert_ne!(key_id, keypair(3).public_key().id());
    assert_eq!(KeyId::from_hex(&key_id.to_hex()).test_unwrap(), key_id);

    let mut mismatched = event;
    mismatched.body.key_id = keypair(3).public_key().id();
    assert!(matches!(
        mismatched.validate_common(
            0,
            None,
            &mismatched.body.log_id,
            &mismatched.body.authority_id,
            None,
        ),
        Err(KeyringError::KeyIdMismatch)
    ));
}

#[test]
fn event_with_an_algorithm_member_is_refused() {
    let event = genesis(&keypair(1), &keypair(2));
    let mut envelope = serde_json::to_value(&event).test_unwrap();
    envelope
        .get_mut("body")
        .and_then(serde_json::Value::as_object_mut)
        .test_unwrap()
        .insert("algorithm".to_string(), serde_json::json!("ml-dsa-87"));
    let canonical = chio_core_types::canonical_json_bytes(&envelope).test_unwrap();
    assert!(matches!(
        SignedKeyLogEvent::from_canonical_envelope_bytes(&canonical),
        Err(KeyringError::UntrustedInput(
            chio_core_types::canonical::UntrustedJsonError::Decode(_)
        ))
    ));

    let mut body = serde_json::to_value(&event.body).test_unwrap();
    body.as_object_mut()
        .test_unwrap()
        .insert("algorithm".to_string(), serde_json::json!("ml-dsa-87"));
    let refused = serde_json::from_value::<KeyLogEventBody>(body).test_unwrap_err();
    assert!(
        refused.to_string().contains("unknown field `algorithm`"),
        "{refused}"
    );
}

#[test]
fn genesis_and_rotation_require_exact_authorization_sets() {
    let bootstrap = keypair(1);
    let old = keypair(2);
    let new = keypair(3);
    let genesis = genesis(&bootstrap, &old);
    genesis
        .verify_genesis(&bootstrap.public_key())
        .test_unwrap();

    let rotation = rotation(&genesis, &old, &new);
    rotation.verify_rotation(&old.public_key()).test_unwrap();

    let mut bad_old = rotation.clone();
    bad_old.authorizations.old_key =
        Some(OldKeyAuthorization::sign(&bad_old.body, &*keypair(8)).test_unwrap());
    assert!(matches!(
        bad_old.verify_rotation(&old.public_key()),
        Err(KeyringError::InvalidSignature)
    ));

    let mut bad_new = rotation.clone();
    bad_new.authorizations.new_key =
        Some(NewKeyProofOfPossession::sign(&bad_new.body, &*keypair(8)).test_unwrap());
    assert!(matches!(
        bad_new.verify_rotation(&old.public_key()),
        Err(KeyringError::InvalidSignature)
    ));

    let mut missing = rotation;
    missing.authorizations.new_key = None;
    assert!(matches!(
        missing.verify_rotation(&old.public_key()),
        Err(KeyringError::InvalidAuthorizationSet)
    ));
}

#[test]
fn direct_genesis_verification_rejects_invalid_bodies_even_when_freshly_signed() {
    let bootstrap = keypair(1);
    let key = bootstrap.public_key();
    let mut event = genesis(&bootstrap, &keypair(2));
    event.verify_genesis(&key).test_unwrap();
    let verify_signed = |body: KeyLogEventBody| {
        let authorization = BootstrapAuthorization::sign(&body, &*bootstrap).test_unwrap();
        SignedKeyLogEvent {
            body,
            authorizations: KeyLogAuthorizations::bootstrap(authorization),
        }
        .verify_genesis(&key)
    };

    let body = event.body.clone();
    event.body.sequence = 1;
    assert!(matches!(
        event.verify_genesis(&key),
        Err(KeyringError::InvalidSignature)
    ));
    assert!(matches!(
        verify_signed(event.body),
        Err(KeyringError::SequenceMismatch {
            expected: 0,
            actual: 1
        })
    ));
    assert!(matches!(
        verify_signed(KeyLogEventBody {
            previous_event_hash: Some(Hash::zero()),
            ..body.clone()
        }),
        Err(KeyringError::PredecessorMismatch)
    ));
    assert!(matches!(
        verify_signed(KeyLogEventBody {
            key_id: keypair(3).public_key().id(),
            ..body.clone()
        }),
        Err(KeyringError::KeyIdMismatch)
    ));
    assert!(matches!(
        verify_signed(KeyLogEventBody {
            issued_at: 1_001,
            ..body.clone()
        }),
        Err(KeyringError::InvalidTimeOrdering)
    ));
    assert!(matches!(
        verify_signed(KeyLogEventBody {
            verify_until: Some(body.effective_at),
            ..body.clone()
        }),
        Err(KeyringError::InvalidTimeOrdering)
    ));
    assert!(matches!(
        verify_signed(KeyLogEventBody {
            schema: KEY_AUTHORIZATION_SCHEMA.to_string(),
            ..body
        }),
        Err(KeyringError::UnsupportedSchema(schema)) if schema == KEY_AUTHORIZATION_SCHEMA
    ));
}

#[test]
fn direct_genesis_verification_requires_distinct_bootstrap_and_leaf_keys() {
    let bootstrap = keypair(1);
    let key = bootstrap.public_key();
    genesis(&bootstrap, &keypair(2))
        .verify_genesis(&key)
        .test_unwrap();
    assert!(matches!(
        genesis(&bootstrap, &bootstrap).verify_genesis(&key),
        Err(KeyringError::DuplicateIdentifier)
    ));
}

#[test]
fn direct_rotation_verification_requires_distinct_old_and_new_keys() {
    let old = keypair(2);
    let new = keypair(3);
    let genesis = genesis(&keypair(1), &old);
    let active = old.public_key();
    rotation(&genesis, &old, &new)
        .verify_rotation(&active)
        .test_unwrap();

    let mut reused = rotation(&genesis, &old, &old);
    assert!(matches!(
        reused.verify_rotation(&active),
        Err(KeyringError::DuplicateIdentifier)
    ));

    // A bad second authorization must still fail before the reuse check.
    reused.authorizations.new_key =
        Some(NewKeyProofOfPossession::sign(&reused.body, &*new).test_unwrap());
    assert!(matches!(
        reused.verify_rotation(&active),
        Err(KeyringError::InvalidSignature)
    ));
}

#[test]
fn direct_rotation_verification_rejects_a_freshly_signed_mismatched_key_id() {
    let old = keypair(2);
    let new = keypair(3);
    let genesis = genesis(&keypair(1), &old);
    let active = old.public_key();
    let mut event = rotation(&genesis, &old, &new);
    event.verify_rotation(&active).test_unwrap();

    // Replay checks the derived id before deciding whether an id was reused.
    for claimed_id in [active.id(), keypair(4).public_key().id()] {
        event.body.key_id = claimed_id;
        assert!(matches!(
            event.verify_rotation(&active),
            Err(KeyringError::InvalidSignature)
        ));
        event.authorizations = KeyLogAuthorizations::rotation(
            OldKeyAuthorization::sign(&event.body, &*old).test_unwrap(),
            NewKeyProofOfPossession::sign(&event.body, &*new).test_unwrap(),
        );
        assert!(matches!(
            event.verify_rotation(&active),
            Err(KeyringError::KeyIdMismatch)
        ));
    }
}

#[test]
fn key_authorization_for_another_event_is_refused() {
    let bootstrap = keypair(1);
    let old = keypair(2);
    let new = keypair(3);
    let genesis = genesis(&bootstrap, &old);
    let rotation = rotation(&genesis, &old, &new);

    // Both authorizations were made for an earlier body of this event.
    let mut moved = rotation.clone();
    moved.body.effective_at = 2_001;
    assert!(matches!(
        moved.verify_rotation(&old.public_key()),
        Err(KeyringError::InvalidSignature)
    ));

    // A bootstrap authorization made for another log's genesis.
    let mut foreign = genesis.clone();
    foreign.body.log_id = LogId::new("log.foreign.test").test_unwrap();
    let foreign_authorization =
        BootstrapAuthorization::sign(&foreign.body, &*bootstrap).test_unwrap();
    let mut replayed = genesis;
    replayed.authorizations = KeyLogAuthorizations::bootstrap(foreign_authorization);
    assert!(matches!(
        replayed.verify_genesis(&bootstrap.public_key()),
        Err(KeyringError::InvalidSignature)
    ));
}

#[test]
fn key_authorization_in_the_wrong_slot_is_refused() {
    let old = keypair(2);
    let new = keypair(3);
    let genesis = genesis(&keypair(1), &old);
    let body = rotation_body(&genesis, &new);

    // The old key's statement for the active-key slot, placed in the
    // old-key slot.
    let active = ActiveKeyAuthorization::sign(&body, &*old).test_unwrap();
    let wrong_old = SignedKeyLogEvent {
        authorizations: KeyLogAuthorizations::rotation(
            OldKeyAuthorization {
                key_id: active.key_id,
                signature: active.signature,
            },
            NewKeyProofOfPossession::sign(&body, &*new).test_unwrap(),
        ),
        body: body.clone(),
    };
    assert!(matches!(
        wrong_old.verify_rotation(&old.public_key()),
        Err(KeyringError::InvalidSignature)
    ));

    // The new key's statement for the old-key slot, placed in the new-key
    // slot.
    let swapped = OldKeyAuthorization::sign(&body, &*new).test_unwrap();
    let wrong_new = SignedKeyLogEvent {
        authorizations: KeyLogAuthorizations::rotation(
            OldKeyAuthorization::sign(&body, &*old).test_unwrap(),
            NewKeyProofOfPossession {
                key_id: swapped.key_id,
                signature: swapped.signature,
            },
        ),
        body,
    };
    assert!(matches!(
        wrong_new.verify_rotation(&old.public_key()),
        Err(KeyringError::InvalidSignature)
    ));
}

#[test]
fn key_authorization_by_a_key_other_than_the_slot_key_is_refused() {
    let old = keypair(2);
    let new = keypair(3);
    let other = keypair(8);
    let genesis = genesis(&keypair(1), &old);
    let body = rotation_body(&genesis, &new);

    // Another key signs the old-key statement naming its own id.
    let honest_other = SignedKeyLogEvent {
        authorizations: KeyLogAuthorizations::rotation(
            OldKeyAuthorization::sign(&body, &*other).test_unwrap(),
            NewKeyProofOfPossession::sign(&body, &*new).test_unwrap(),
        ),
        body: body.clone(),
    };
    assert!(matches!(
        honest_other.verify_rotation(&old.public_key()),
        Err(KeyringError::InvalidSignature)
    ));

    // Another key signs a statement that names the old key as authorizer.
    let statement = KeyAuthorizationStatement {
        schema: KEY_AUTHORIZATION_SCHEMA.to_string(),
        log_id: body.log_id.clone(),
        event_body_hash: body.body_digest().test_unwrap(),
        authorizer_key_id: old.public_key().id(),
        slot: KeyAuthorizationSlot::OldKey,
    };
    let (outcome, _) = sign_wrapped(&*other, KEY_AUTHORIZATION_SCHEMA, &statement).test_unwrap();
    let impostor = SignedKeyLogEvent {
        authorizations: KeyLogAuthorizations::rotation(
            OldKeyAuthorization {
                key_id: old.public_key().id(),
                signature: outcome.signature,
            },
            NewKeyProofOfPossession::sign(&body, &*new).test_unwrap(),
        ),
        body,
    };
    assert!(matches!(
        impostor.verify_rotation(&old.public_key()),
        Err(KeyringError::InvalidSignature)
    ));
}

#[test]
fn two_signings_of_one_authorization_have_one_identity() {
    let old = keypair(2);
    let new = keypair(3);
    let genesis = genesis(&keypair(1), &old);
    let first = rotation(&genesis, &old, &new);
    let second = rotation(&genesis, &old, &new);

    // ML-DSA signing is hedged: the two signings differ.
    assert_ne!(
        first
            .authorizations
            .old_key
            .as_ref()
            .test_unwrap()
            .signature,
        second
            .authorizations
            .old_key
            .as_ref()
            .test_unwrap()
            .signature
    );
    assert_ne!(
        first.canonical_envelope_bytes().test_unwrap(),
        second.canonical_envelope_bytes().test_unwrap()
    );
    // Both verify, and both name one event.
    first.verify_rotation(&old.public_key()).test_unwrap();
    second.verify_rotation(&old.public_key()).test_unwrap();
    assert_eq!(
        first.event_hash().test_unwrap(),
        second.event_hash().test_unwrap()
    );
    assert_eq!(
        first.merkle_leaf_hash().test_unwrap(),
        second.merkle_leaf_hash().test_unwrap()
    );
}

#[test]
fn suspend_from_another_log_or_sequence_is_refused() {
    let recovery_a = role_signer(AuthorityRole::KeyLogRecovery, 30);
    let recovery_b = role_signer(AuthorityRole::KeyLogRecovery, 31);
    let genesis = genesis(&keypair(1), &keypair(2));
    let suspend = suspend(&genesis, &recovery_a, &recovery_b);
    let previous = genesis.event_hash().test_unwrap();
    let validate = |event: &SignedKeyLogEvent| {
        event.validate_common(
            1,
            Some(&previous),
            &genesis.body.log_id,
            &genesis.body.authority_id,
            Some(genesis.body.issued_at),
        )
    };
    validate(&suspend).test_unwrap();

    // The same suspend re-issued in another log, at another sequence, or
    // after another head, signed afresh by the quorum.
    let mut other_log = suspend.body.clone();
    other_log.log_id = LogId::new("log.foreign.test").test_unwrap();
    assert!(matches!(
        validate(&sign_by_quorum(other_log, &recovery_a, &recovery_b)),
        Err(KeyringError::IdentityMismatch)
    ));
    let mut later = suspend.body.clone();
    later.sequence = 2;
    assert!(matches!(
        validate(&sign_by_quorum(later, &recovery_a, &recovery_b)),
        Err(KeyringError::SequenceMismatch {
            expected: 1,
            actual: 2
        })
    ));
    let mut other_head = suspend.body.clone();
    other_head.previous_event_hash = Some(Hash::zero());
    assert!(matches!(
        validate(&sign_by_quorum(other_head, &recovery_a, &recovery_b)),
        Err(KeyringError::PredecessorMismatch)
    ));

    // The quorum's signatures bind the log id, sequence and predecessor: a
    // signature made for this suspend verifies for no altered body.
    let signature = &suspend.authorizations.recovery[0].signature;
    let recovery_key = chio_core_types::Signer::public_key(&recovery_a).test_unwrap();
    verify_wrapped_bytes(
        &recovery_key,
        KEY_LOG_EVENT_SCHEMA,
        &suspend.body.signing_body().test_unwrap(),
        signature,
    )
    .test_unwrap();
    for altered in [
        KeyLogEventBody {
            log_id: LogId::new("log.foreign.test").test_unwrap(),
            ..suspend.body.clone()
        },
        KeyLogEventBody {
            sequence: 2,
            ..suspend.body.clone()
        },
        KeyLogEventBody {
            previous_event_hash: Some(Hash::zero()),
            ..suspend.body.clone()
        },
    ] {
        assert!(matches!(
            verify_wrapped_bytes(
                &recovery_key,
                KEY_LOG_EVENT_SCHEMA,
                &altered.signing_body().test_unwrap(),
                signature,
            ),
            Err(chio_core_types::Error::SignatureRejected)
        ));
    }
}

#[test]
fn common_validation_rejects_schema_sequence_predecessor_and_time_errors() {
    let event = genesis(&keypair(1), &keypair(2));

    event
        .validate_common(0, None, &event.body.log_id, &event.body.authority_id, None)
        .test_unwrap();

    let mut unknown = serde_json::to_value(&event.body).test_unwrap();
    unknown
        .as_object_mut()
        .test_unwrap()
        .insert("unknown".to_string(), serde_json::json!(true));
    assert!(serde_json::from_value::<KeyLogEventBody>(unknown).is_err());

    assert!(event
        .validate_common(1, None, &event.body.log_id, &event.body.authority_id, None)
        .is_err());
    assert!(event
        .validate_common(
            0,
            Some(&Hash::zero()),
            &event.body.log_id,
            &event.body.authority_id,
            None,
        )
        .is_err());

    let mut reversed = event;
    reversed.body.effective_at = 999;
    assert!(reversed
        .validate_common(
            0,
            None,
            &reversed.body.log_id,
            &reversed.body.authority_id,
            None,
        )
        .is_err());
}
