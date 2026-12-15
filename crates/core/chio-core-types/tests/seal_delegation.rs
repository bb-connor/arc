//! `chio.seal.key-delegation.v1`: shape, identity and the cold root's seal
//! (card f1-seal). Seals here are made with `slh-dsa` signing, which is
//! test code only; signing is slow in unoptimised builds, so the seal tests
//! share one cold-root seal.

use std::sync::OnceLock;

use chio_core_types::crypto::{
    SealDelegationAction, SealDelegationBody, SealKeyClass, SealPublicKey, SealSignature,
    SignedSealDelegation, CHECKPOINT_SEAL_SCOPES, CHIO_SEAL_KEY_DELEGATION_SCHEMA,
    RELEASE_SEAL_SCOPES,
};
use chio_core_types::{sha256_hex, Error};
use chio_test_support::prelude::*;
use chio_test_support::stack::on_big_stack;
use slh_dsa::{Sha2_256s, SigningKey, VerifyingKey};

/// The f1-key-log receipt Genesis vector's log id (log A) and its sibling
/// with `authority_id` `b` (log B).
const LOG_A: &str = "0x9d0edbafb2fd45fe4977d3a494294fd0ef63a1d8f87cfa09eb8d459f76cf9f1b";
const LOG_B: &str = "0xd154067c3b2dd6b520cce97fa3b219374c530ccf6ff56086bafd56e11af9f925";

fn zero_key() -> SealPublicKey {
    SealPublicKey::from_bytes(&[0; 64]).test_unwrap()
}

fn checkpoint_grant(seal_key: SealPublicKey, log_id: &str) -> SealDelegationBody {
    SealDelegationBody {
        schema: CHIO_SEAL_KEY_DELEGATION_SCHEMA.to_string(),
        action: SealDelegationAction::Delegate,
        delegation_body_digest: None,
        key_class: SealKeyClass::CheckpointSeal,
        seal_key,
        scopes: CHECKPOINT_SEAL_SCOPES.map(String::from).to_vec(),
        log_id: Some(log_id.to_string()),
        effective_position: Some(1),
        issued_at: 1,
    }
}

fn release_grant(seal_key: SealPublicKey) -> SealDelegationBody {
    SealDelegationBody {
        key_class: SealKeyClass::ReleaseSeal,
        scopes: RELEASE_SEAL_SCOPES.map(String::from).to_vec(),
        log_id: None,
        effective_position: None,
        ..checkpoint_grant(seal_key, LOG_A)
    }
}

fn revoke_of(grant: &SealDelegationBody) -> SealDelegationBody {
    SealDelegationBody {
        action: SealDelegationAction::Revoke,
        delegation_body_digest: Some(grant.digest().test_unwrap()),
        effective_position: grant.effective_position.map(|_| 2),
        issued_at: 2,
        ..grant.clone()
    }
}

#[test]
fn delegation_digests_match_the_independent_f1_seal_controls() {
    let grant_a = checkpoint_grant(zero_key(), LOG_A);
    let grant_b = checkpoint_grant(zero_key(), LOG_B);
    assert_eq!(
        grant_a.digest().test_unwrap(),
        "0x006a201c2a34cc146ea687c2bf46676d0c7e1dc8b23963577a7cefa24440e041"
    );
    assert_eq!(
        release_grant(zero_key()).digest().test_unwrap(),
        "0xe0dc78b79de3c4fdb32cc2c17e8fa11ebe789cb602be92b39a45ac4a7015c117"
    );
    assert_eq!(
        grant_b.digest().test_unwrap(),
        "0x3c62690f0eefcd504295ca6e5331bd38c1d99fd003a7a807193dd964d0e12c3c"
    );
    // SHA-256 of each revoke's wrapper; these identify test inputs only.
    for (grant, expected) in [
        (
            grant_a,
            "72872df798ce757fc909ac1413dea76d74ec24776d480ea55c5e6c132e4b963e",
        ),
        (
            grant_b,
            "21c3728174281a956514455a540377c9f752ac0d24a18418889f4d231b828733",
        ),
    ] {
        let revoke = revoke_of(&grant);
        assert_eq!(
            sha256_hex(revoke.wrapper().test_unwrap().as_bytes()),
            expected
        );
    }
}

#[test]
fn delegation_shape_is_refused_outside_the_frozen_schema() {
    let grant = checkpoint_grant(zero_key(), LOG_A);
    grant.validate().test_unwrap();
    release_grant(zero_key()).validate().test_unwrap();
    revoke_of(&grant).validate().test_unwrap();
    revoke_of(&release_grant(zero_key()))
        .validate()
        .test_unwrap();

    let scopes = |scopes: &[&str]| SealDelegationBody {
        scopes: scopes.iter().map(|scope| scope.to_string()).collect(),
        ..grant.clone()
    };
    let cases = vec![
        ("empty scope set", scopes(&[])),
        ("one checkpoint scope", scopes(&[CHECKPOINT_SEAL_SCOPES[1]])),
        (
            "extra scope",
            scopes(&[
                CHECKPOINT_SEAL_SCOPES[0],
                CHECKPOINT_SEAL_SCOPES[1],
                "chio.receipt.v1",
            ]),
        ),
        (
            "reversed scopes",
            scopes(&[CHECKPOINT_SEAL_SCOPES[1], CHECKPOINT_SEAL_SCOPES[0]]),
        ),
        (
            "duplicate scope",
            scopes(&[CHECKPOINT_SEAL_SCOPES[0], CHECKPOINT_SEAL_SCOPES[0]]),
        ),
        (
            "checkpoint class with the release scope",
            scopes(&RELEASE_SEAL_SCOPES),
        ),
        (
            "wrong schema",
            SealDelegationBody {
                schema: "chio.seal.operator-enrolment.v1".into(),
                ..grant.clone()
            },
        ),
        (
            "checkpoint grant without log id",
            SealDelegationBody {
                log_id: None,
                ..grant.clone()
            },
        ),
        (
            "free-text log id",
            SealDelegationBody {
                log_id: Some("log.enterprise.test".into()),
                ..grant.clone()
            },
        ),
        (
            "checkpoint grant without position",
            SealDelegationBody {
                effective_position: None,
                ..grant.clone()
            },
        ),
        (
            "position zero",
            SealDelegationBody {
                effective_position: Some(0),
                ..grant.clone()
            },
        ),
        (
            "unsafe issued_at",
            SealDelegationBody {
                issued_at: 1 << 53,
                ..grant.clone()
            },
        ),
        (
            "delegate with a digest",
            SealDelegationBody {
                delegation_body_digest: Some(grant.digest().test_unwrap()),
                ..grant.clone()
            },
        ),
        (
            "revoke without a digest",
            SealDelegationBody {
                delegation_body_digest: None,
                ..revoke_of(&grant)
            },
        ),
        (
            "revoke with an uppercase digest",
            SealDelegationBody {
                delegation_body_digest: Some(grant.digest().test_unwrap().to_uppercase()),
                ..revoke_of(&grant)
            },
        ),
        (
            "release grant with a log id",
            SealDelegationBody {
                log_id: Some(LOG_A.into()),
                ..release_grant(zero_key())
            },
        ),
        (
            "release grant with a position",
            SealDelegationBody {
                effective_position: Some(1),
                ..release_grant(zero_key())
            },
        ),
    ];
    for (name, body) in cases {
        assert!(
            matches!(body.validate(), Err(Error::CanonicalJson(_))),
            "{name}"
        );
        assert!(body.digest().is_err(), "{name}");
    }
}

#[test]
fn delegation_decoding_refuses_null_unknown_and_role_members() {
    let grant = serde_json::to_value(checkpoint_grant(zero_key(), LOG_A)).test_unwrap();
    serde_json::from_value::<SealDelegationBody>(grant.clone()).test_unwrap();
    for (member, value) in [
        ("log_id", serde_json::Value::Null),
        ("delegation_body_digest", serde_json::Value::Null),
        ("role", serde_json::json!("checkpoint")),
        ("algorithm", serde_json::json!("slh-dsa")),
        ("key_class", serde_json::json!("cold_root")),
        ("action", serde_json::json!("suspend")),
        (
            "seal_key",
            serde_json::json!(format!("pk1.{}", "A".repeat(3456))),
        ),
    ] {
        let mut changed = grant.clone();
        changed[member] = value;
        assert!(
            serde_json::from_value::<SealDelegationBody>(changed).is_err(),
            "{member}"
        );
    }
}

/// A deterministic test SLH-DSA key.
fn seal_key(seed: u8) -> (SigningKey<Sha2_256s>, SealPublicKey) {
    let key = SigningKey::<Sha2_256s>::slh_keygen_internal(&[seed; 32], &[seed; 32], &[seed; 32]);
    let verifying: &VerifyingKey<Sha2_256s> = key.as_ref();
    let public = SealPublicKey::from_bytes(&verifying.to_bytes()[..]).test_unwrap();
    (key, public)
}

fn seal(key: &SigningKey<Sha2_256s>, body: &SealDelegationBody) -> SealSignature {
    let wrapper = body.wrapper().test_unwrap();
    let signature = key
        .try_sign_with_context(wrapper.as_bytes(), &[], None)
        .test_unwrap();
    SealSignature::from_bytes(&signature.to_bytes()[..]).test_unwrap()
}

struct Sealed {
    cold_root: SealPublicKey,
    other_root: SealPublicKey,
    statement: SignedSealDelegation,
}

/// One cold-root seal over a checkpoint grant. Call on a big stack only.
fn sealed() -> &'static Sealed {
    static SEALED: OnceLock<Sealed> = OnceLock::new();
    SEALED.get_or_init(|| {
        let (root, cold_root) = seal_key(0xc0);
        let (_, delegated) = seal_key(0xd1);
        let (_, other_root) = seal_key(0xe2);
        let body = checkpoint_grant(delegated, LOG_A);
        Sealed {
            cold_root,
            other_root,
            statement: SignedSealDelegation {
                seal: seal(&root, &body),
                body,
            },
        }
    })
}

#[test]
fn delegation_sealed_by_the_pinned_cold_root_verifies() {
    on_big_stack(|| {
        let sealed = sealed();
        let verified = sealed.statement.verify(&sealed.cold_root).test_unwrap();
        assert_eq!(verified.body(), &sealed.statement.body);
        assert_eq!(
            verified.digest(),
            sealed.statement.body.digest().test_unwrap()
        );
        let text = serde_json::to_string(&sealed.statement).test_unwrap();
        let decoded: SignedSealDelegation = serde_json::from_str(&text).test_unwrap();
        decoded.verify(&sealed.cold_root).test_unwrap();
    });
}

#[test]
fn delegation_not_sealed_by_the_pinned_cold_root_is_refused() {
    on_big_stack(|| {
        let sealed = sealed();
        assert!(matches!(
            sealed.statement.verify(&sealed.other_root),
            Err(Error::SignatureRejected)
        ));
    });
}

#[test]
fn changed_delegation_body_fails_the_cold_root_seal() {
    on_big_stack(|| {
        let sealed = sealed();
        let (_, other_key) = seal_key(0xf3);
        for body in [
            checkpoint_grant(other_key, LOG_A),
            SealDelegationBody {
                log_id: Some(LOG_B.into()),
                ..sealed.statement.body.clone()
            },
            SealDelegationBody {
                effective_position: Some(2),
                ..sealed.statement.body.clone()
            },
            revoke_of(&sealed.statement.body),
        ] {
            let changed = SignedSealDelegation {
                body,
                seal: sealed.statement.seal.clone(),
            };
            assert!(matches!(
                changed.verify(&sealed.cold_root),
                Err(Error::SignatureRejected)
            ));
        }
    });
}

#[test]
fn cold_root_never_delegates_itself() {
    on_big_stack(|| {
        let sealed = sealed();
        let statement = SignedSealDelegation {
            body: checkpoint_grant(sealed.cold_root.clone(), LOG_A),
            seal: sealed.statement.seal.clone(),
        };
        assert!(matches!(
            statement.verify(&sealed.cold_root),
            Err(Error::InvalidPublicKey(_))
        ));
    });
}
