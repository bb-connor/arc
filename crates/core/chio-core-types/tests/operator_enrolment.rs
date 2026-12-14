//! `chio.seal.operator-enrolment.v1`: shape and the cold root's seal (card
//! f1-seal 5.3, w2a B2). Seals here are made with `slh-dsa` signing, which
//! is test code only; the seal tests share one cold-root seal.

use std::sync::OnceLock;

use chio_core_types::crypto::{
    OperatorEnrolmentAction, OperatorEnrolmentBody, SealPublicKey, SealSignature,
    SignedOperatorEnrolment, CHIO_SEAL_OPERATOR_ENROLMENT_SCHEMA,
};
use chio_core_types::{Error, Keypair, PublicKey};
use chio_test_support::prelude::*;
use chio_test_support::stack::on_big_stack;
use slh_dsa::{Sha2_256s, SigningKey, VerifyingKey};

/// The f1-key-log receipt Genesis vector's log id, and another log.
const LOG_A: &str = "0x9d0edbafb2fd45fe4977d3a494294fd0ef63a1d8f87cfa09eb8d459f76cf9f1b";
const LOG_B: &str = "0xd154067c3b2dd6b520cce97fa3b219374c530ccf6ff56086bafd56e11af9f925";

fn operator_key(seed: u8) -> PublicKey {
    Keypair::from_seed(&[seed; 32]).public_key()
}

fn enrolment(log_id: &str, operator_key: PublicKey) -> OperatorEnrolmentBody {
    OperatorEnrolmentBody {
        schema: CHIO_SEAL_OPERATOR_ENROLMENT_SCHEMA.to_string(),
        action: OperatorEnrolmentAction::Enrol,
        log_id: log_id.to_string(),
        operator_key,
        issued_at: 1,
    }
}

#[test]
fn enrolment_shape_is_refused_outside_the_frozen_schema() {
    let good = enrolment(LOG_A, operator_key(1));
    good.validate().test_unwrap();
    for body in [
        OperatorEnrolmentBody {
            schema: "chio.seal.key-delegation.v1".to_string(),
            ..good.clone()
        },
        OperatorEnrolmentBody {
            log_id: "log.free-text".to_string(),
            ..good.clone()
        },
        OperatorEnrolmentBody {
            log_id: LOG_A.to_uppercase().replacen("0X", "0x", 1),
            ..good.clone()
        },
        OperatorEnrolmentBody {
            issued_at: 9_007_199_254_740_992,
            ..good.clone()
        },
    ] {
        assert!(body.validate().is_err(), "{body:?}");
        assert!(body.wrapper().is_err());
    }
}

#[test]
fn enrolment_decoding_refuses_unknown_and_missing_members() {
    let text = serde_json::to_value(enrolment(LOG_A, operator_key(1))).test_unwrap();
    let mut unknown = text.clone();
    unknown["role"] = serde_json::json!("key_log_operator");
    assert!(serde_json::from_value::<OperatorEnrolmentBody>(unknown).is_err());
    let mut missing = text.clone();
    missing.as_object_mut().test_unwrap().remove("log_id");
    assert!(serde_json::from_value::<OperatorEnrolmentBody>(missing).is_err());
    let mut action = text;
    action["action"] = serde_json::json!("delegate");
    assert!(serde_json::from_value::<OperatorEnrolmentBody>(action).is_err());
}

/// A deterministic test SLH-DSA key.
fn seal_key(seed: u8) -> (SigningKey<Sha2_256s>, SealPublicKey) {
    let key = SigningKey::<Sha2_256s>::slh_keygen_internal(&[seed; 32], &[seed; 32], &[seed; 32]);
    let verifying: &VerifyingKey<Sha2_256s> = key.as_ref();
    let public = SealPublicKey::from_bytes(&verifying.to_bytes()[..]).test_unwrap();
    (key, public)
}

struct Sealed {
    cold_root: SealPublicKey,
    other_root: SealPublicKey,
    statement: SignedOperatorEnrolment,
}

/// One cold-root seal over an enrolment. Call on a big stack only.
fn sealed() -> &'static Sealed {
    static SEALED: OnceLock<Sealed> = OnceLock::new();
    SEALED.get_or_init(|| {
        let (root, cold_root) = seal_key(0xc0);
        let (_, other_root) = seal_key(0xe2);
        let body = enrolment(LOG_A, operator_key(1));
        let wrapper = body.wrapper().test_unwrap();
        let signature = root
            .try_sign_with_context(wrapper.as_bytes(), &[], None)
            .test_unwrap();
        Sealed {
            cold_root,
            other_root,
            statement: SignedOperatorEnrolment {
                seal: SealSignature::from_bytes(&signature.to_bytes()[..]).test_unwrap(),
                body,
            },
        }
    })
}

#[test]
fn enrolment_sealed_by_the_pinned_cold_root_verifies() {
    on_big_stack(|| {
        let sealed = sealed();
        let verified = sealed.statement.verify(&sealed.cold_root).test_unwrap();
        assert_eq!(verified.body(), &sealed.statement.body);
        let text = serde_json::to_string(&sealed.statement).test_unwrap();
        let decoded: SignedOperatorEnrolment = serde_json::from_str(&text).test_unwrap();
        decoded.verify(&sealed.cold_root).test_unwrap();
    });
}

#[test]
fn operator_enrolment_not_signed_by_the_pinned_cold_root_is_refused() {
    on_big_stack(|| {
        let sealed = sealed();
        assert!(matches!(
            sealed.statement.verify(&sealed.other_root),
            Err(Error::SignatureRejected)
        ));
    });
}

#[test]
fn changed_enrolment_body_fails_the_cold_root_seal() {
    on_big_stack(|| {
        let sealed = sealed();
        for body in [
            enrolment(LOG_B, operator_key(1)),
            enrolment(LOG_A, operator_key(2)),
            OperatorEnrolmentBody {
                action: OperatorEnrolmentAction::Revoke,
                ..sealed.statement.body.clone()
            },
        ] {
            let changed = SignedOperatorEnrolment {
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
