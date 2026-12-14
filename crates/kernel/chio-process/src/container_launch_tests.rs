use std::sync::Arc;

use super::*;
use chio_core_types::crypto::{Keypair, SigningMessage, SigningOutcome};
use chio_test_support::prelude::*;

// Each assertion has a unique implementation unless the bound is met,
// in which case the inferred marker becomes ambiguous at compile time.
macro_rules! assert_not_impl_any {
    ($ty:ty: $($bound:path),+ $(,)?) => {
        $(
            const _: fn() = || {
                trait Ambiguous<Marker> { fn check() {} }
                impl<T> Ambiguous<()> for T {}
                impl<T: $bound> Ambiguous<u8> for T {}
                let _ = <$ty as Ambiguous<_>>::check;
            };
        )+
    };
}

assert_not_impl_any!(SignedContainerLaunchRecord: std::hash::Hash, Ord, PartialOrd);

fn keys(role: AuthorityRole, seed: u8) -> (RoleSigner, PublicKey) {
    let key = Keypair::from_seed(&[seed; 32]);
    let pin = key.public_key();
    (RoleSigner::new(role, Arc::new(key)), pin)
}

fn digest(byte: char) -> String {
    std::iter::repeat_n(byte, 64).collect()
}

pub(crate) fn enforced() -> ContainerLaunchRecord {
    ContainerLaunchRecord {
        schema: CONTAINER_LAUNCH_RECORD_SCHEMA.to_owned(),
        process_id: "root".to_owned(),
        attempt: 2,
        image_id: format!("sha256:{}", digest('1')),
        container_id: digest('a'),
        engine_identity: "test-engine".to_owned(),
        profile_digest: digest('2'),
        inspected_config_digest: Some(digest('3')),
        state: CageEnforcementState::FullyEnforced,
        started_at: Some("2026-01-01T00:00:00Z".to_owned()),
        failed_at_unix_ms: None,
        failure_class: None,
    }
}

fn failed(state: CageEnforcementState, class: ContainerLaunchFailure) -> ContainerLaunchRecord {
    ContainerLaunchRecord {
        state,
        inspected_config_digest: None,
        started_at: None,
        failed_at_unix_ms: Some(1_000),
        failure_class: Some(class),
        ..enforced()
    }
}

fn shape_error(record: ContainerLaunchRecord) -> bool {
    matches!(
        record.validate(),
        Err(ProcessError::Invalid("container launch record state"))
    )
}

#[test]
fn signed_fully_enforced_launch_yields_a_bound_container_profile() {
    let (signer, trusted) = keys(AuthorityRole::Receipt, 7);
    let signed =
        SignedContainerLaunchRecord::sign(enforced(), &signer, &trusted).test_expect("signed");
    assert_eq!(signed.verify(&trusted).test_expect("verified"), &enforced());
    assert_eq!(signed.signer, trusted.id());
    let profile = signed
        .verified_profile(&trusted, "root", &digest('a'), 2)
        .test_expect("profile");
    assert_eq!(profile.kind, WorkerProfileKind::Container);
    assert_eq!(profile.launch_attempt, 2);
    assert_eq!(profile.launch_ref.record_id, digest('a'));
    let mut expected = b"chio.process.container-launch.body-digest.v1".to_vec();
    expected.push(0);
    expected.extend(chio_core_types::canonical_json_bytes(&enforced()).test_expect("canonical"));
    assert_eq!(
        profile.launch_ref.record_sha256,
        chio_core_types::sha256_hex(&expected)
    );
    assert_eq!(
        serde_json::to_value(&profile).test_expect("encode")["kind"],
        "container"
    );
}

#[test]
fn launch_records_reject_contradictory_states() {
    assert!(failed(
        CageEnforcementState::Rejected,
        ContainerLaunchFailure::ProfileMismatch
    )
    .validate()
    .is_ok());
    for class in [
        ContainerLaunchFailure::StartFailed,
        ContainerLaunchFailure::StartUnconfirmed,
    ] {
        assert!(failed(CageEnforcementState::BootstrapFailed, class)
            .validate()
            .is_ok());
    }
    assert!(shape_error(ContainerLaunchRecord {
        started_at: None,
        ..enforced()
    }));
    assert!(shape_error(ContainerLaunchRecord {
        inspected_config_digest: None,
        ..enforced()
    }));
    assert!(shape_error(ContainerLaunchRecord {
        failure_class: Some(ContainerLaunchFailure::StartFailed),
        ..enforced()
    }));
    assert!(shape_error(failed(
        CageEnforcementState::Rejected,
        ContainerLaunchFailure::StartFailed
    )));
    assert!(shape_error(failed(
        CageEnforcementState::BootstrapFailed,
        ContainerLaunchFailure::ProfileMismatch
    )));
    assert!(shape_error(ContainerLaunchRecord {
        started_at: Some("2026-01-01T00:00:00Z".to_owned()),
        ..failed(
            CageEnforcementState::BootstrapFailed,
            ContainerLaunchFailure::StartUnconfirmed
        )
    }));
    for state in [
        CageEnforcementState::Unsupported,
        CageEnforcementState::Exited,
    ] {
        assert!(shape_error(ContainerLaunchRecord {
            state,
            ..enforced()
        }));
    }
    for record in [
        ContainerLaunchRecord {
            attempt: 0,
            ..enforced()
        },
        ContainerLaunchRecord {
            image_id: digest('1'),
            ..enforced()
        },
        ContainerLaunchRecord {
            container_id: "short".to_owned(),
            ..enforced()
        },
        ContainerLaunchRecord {
            schema: "chio.process.container-launch.v2".to_owned(),
            ..enforced()
        },
    ] {
        assert!(matches!(
            record.validate(),
            Err(ProcessError::Invalid("container launch record identity"))
        ));
    }
}

#[test]
fn launch_record_verification_fails_closed() {
    let (signer, trusted) = keys(AuthorityRole::Receipt, 8);
    let other = Keypair::from_seed(&[9; 32]);
    let signed =
        SignedContainerLaunchRecord::sign(enforced(), &signer, &trusted).test_expect("signed");
    assert!(matches!(
        signed.verify(&other.public_key()),
        Err(ProcessError::Invalid("container launch record signature"))
    ));
    let mut tampered = signed.clone();
    tampered.record.attempt = 3;
    assert!(matches!(
        tampered.verify(&trusted),
        Err(ProcessError::Invalid("container launch record signature"))
    ));
    let mut extra = serde_json::to_value(&signed).test_expect("encode");
    extra["record"]["network"] = serde_json::json!("host");
    assert!(serde_json::from_value::<SignedContainerLaunchRecord>(extra)
        .test_unwrap_err()
        .to_string()
        .starts_with("unknown field `network`"));

    let rejected = SignedContainerLaunchRecord::sign(
        failed(
            CageEnforcementState::Rejected,
            ContainerLaunchFailure::ProfileMismatch,
        ),
        &signer,
        &trusted,
    )
    .test_expect("signed rejection");
    rejected.verify(&trusted).test_expect("verified rejection");
    assert!(matches!(
        rejected.verified_profile(&trusted, "root", &digest('a'), 2),
        Err(ProcessError::Invalid(
            "only a fully enforced container launch supports a worker profile"
        ))
    ));
    assert!(matches!(
        SignedContainerLaunchRecord::sign(
            ContainerLaunchRecord {
                started_at: None,
                ..enforced()
            },
            &signer,
            &trusted,
        ),
        Err(ProcessError::Invalid("container launch record state"))
    ));
}

#[test]
fn container_launch_record_digest_excludes_the_signature() {
    let (signer, trusted) = keys(AuthorityRole::Receipt, 10);
    let sign =
        |record| SignedContainerLaunchRecord::sign(record, &signer, &trusted).test_expect("signed");
    let profile = |signed: &SignedContainerLaunchRecord| {
        signed.verified_profile(&trusted, "root", &digest('a'), 2)
    };
    let first = sign(enforced());
    let second = sign(enforced());
    assert_ne!(first.signature, second.signature);
    let first_profile = profile(&first).test_expect("first verified profile");
    assert_eq!(
        first_profile,
        profile(&second).test_expect("second verified profile")
    );

    let changed = sign(ContainerLaunchRecord {
        profile_digest: digest('d'),
        ..enforced()
    });
    assert_ne!(
        first_profile.launch_ref.record_sha256,
        profile(&changed)
            .test_expect("changed verified profile")
            .launch_ref
            .record_sha256
    );
    let forged = SignedContainerLaunchRecord {
        signature: changed.signature,
        ..first
    };
    assert!(matches!(
        profile(&forged),
        Err(ProcessError::Invalid("container launch record signature"))
    ));
}

#[test]
fn container_launch_envelope_with_a_public_key_signer_is_refused() {
    let (signer, trusted) = keys(AuthorityRole::Receipt, 11);
    let signed =
        SignedContainerLaunchRecord::sign(enforced(), &signer, &trusted).test_expect("signed");
    let mut value = serde_json::to_value(&signed).test_expect("encoded launch");
    assert_eq!(value["signer"], trusted.id().to_hex());
    assert_eq!(
        serde_json::from_value::<SignedContainerLaunchRecord>(value.clone())
            .test_expect("decoded launch"),
        signed
    );
    value["signer"] = serde_json::json!(trusted.to_text());
    assert!(serde_json::from_value::<SignedContainerLaunchRecord>(value).is_err());
}

#[test]
fn container_launch_record_with_state_unsupported_or_exited_is_refused() {
    let (signer, trusted) = keys(AuthorityRole::Receipt, 12);
    for state in [
        CageEnforcementState::Unsupported,
        CageEnforcementState::Exited,
    ] {
        let record = ContainerLaunchRecord {
            state,
            ..enforced()
        };
        let value = serde_json::to_value(&record).test_expect("encoded record");
        assert!(serde_json::from_value::<ContainerLaunchRecord>(value).is_err());
        assert!(matches!(
            SignedContainerLaunchRecord::sign(record.clone(), &signer, &trusted),
            Err(ProcessError::Invalid("container launch record state"))
        ));

        // A valid wrapper cannot override the launch state machine.
        let (outcome, _) =
            sign_wrapped_for_identity(&signer, &trusted, CONTAINER_LAUNCH_RECORD_SCHEMA, &record)
                .test_expect("signed invalid state");
        let signed = SignedContainerLaunchRecord {
            record,
            signer: trusted.id(),
            signature: outcome.signature,
        };
        assert!(matches!(
            signed.verify(&trusted),
            Err(ProcessError::Invalid("container launch record state"))
        ));
    }
}

#[test]
fn container_launch_record_with_unknown_member_is_refused() {
    let (signer, trusted) = keys(AuthorityRole::Receipt, 13);
    let signed =
        SignedContainerLaunchRecord::sign(enforced(), &signer, &trusted).test_expect("signed");
    let value = serde_json::to_value(&signed).test_expect("encoded launch");
    for field in ["algorithm", "public_key", "signer"] {
        let mut altered = value.clone();
        altered["record"][field] = serde_json::json!("extra");
        assert!(serde_json::from_value::<SignedContainerLaunchRecord>(altered).is_err());
    }
    let mut altered = value;
    altered["signerKey"] = serde_json::json!(trusted.to_text());
    assert!(serde_json::from_value::<SignedContainerLaunchRecord>(altered).is_err());
}

#[test]
fn container_launch_record_signed_by_a_capability_key_does_not_verify_as_receipt() {
    let (_, trusted) = keys(AuthorityRole::Receipt, 14);
    let (capability, capability_pin) = keys(AuthorityRole::Capability, 15);
    assert!(matches!(
        SignedContainerLaunchRecord::sign(enforced(), &capability, &capability_pin),
        Err(ProcessError::Invalid("container launch record signer"))
    ));
    assert!(matches!(
        sign_wrapped_for_identity(
            &capability,
            &capability_pin,
            CONTAINER_LAUNCH_RECORD_SCHEMA,
            &enforced()
        ),
        Err(chio_core_types::Error::RoleRefusedSchema {
            role: AuthorityRole::Capability
        })
    ));

    let (outcome, _) = sign_wrapped_for_identity(
        &capability,
        &capability_pin,
        "chio.capability.v1",
        &enforced(),
    )
    .test_expect("valid Capability wrapper");
    let mut signed = SignedContainerLaunchRecord {
        record: enforced(),
        signer: capability_pin.id(),
        signature: outcome.signature,
    };
    assert!(signed.verify(&trusted).is_err());
    signed.signer = trusted.id();
    assert!(signed.verify(&trusted).is_err());
    assert!(signed
        .verified_profile(&trusted, "root", &digest('a'), 2)
        .is_err());
}

#[test]
fn receipt_role_signs_the_container_launch_and_operator_config_refuses_it() {
    let (host, trusted) = keys(AuthorityRole::Receipt, 20);
    let (operator, operator_pin) = keys(AuthorityRole::OperatorConfig, 21);
    let launch = SignedContainerLaunchRecord::sign(enforced(), &host, &trusted)
        .test_expect("Receipt launch");
    launch.verify(&trusted).test_expect("verified Receipt host");
    assert!(matches!(
        SignedContainerLaunchRecord::sign(enforced(), &operator, &operator_pin),
        Err(ProcessError::Invalid("container launch record signer"))
    ));
    assert!(matches!(
        sign_wrapped_for_identity(
            &operator,
            &operator_pin,
            CONTAINER_LAUNCH_RECORD_SCHEMA,
            &enforced()
        ),
        Err(chio_core_types::Error::RoleRefusedSchema {
            role: AuthorityRole::OperatorConfig
        })
    ));
}

#[test]
fn receipt_signer_must_match_the_host_before_custody() {
    struct Unused(PublicKey);
    impl Signer for Unused {
        fn public_key(&self) -> chio_core_types::Result<PublicKey> {
            Ok(self.0.clone())
        }

        fn sign(&self, _: SigningMessage<'_>) -> chio_core_types::Result<SigningOutcome> {
            Err(chio_core_types::Error::SigningFailed(
                "unexpected signing request".to_owned(),
            ))
        }
    }
    let (_, trusted) = keys(AuthorityRole::Receipt, 16);
    let (_, other) = keys(AuthorityRole::Receipt, 17);
    let signer = RoleSigner::new(AuthorityRole::Receipt, Arc::new(Unused(other)));
    assert!(matches!(
        SignedContainerLaunchRecord::sign(enforced(), &signer, &trusted),
        Err(ProcessError::Invalid("container launch record signer"))
    ));
}

#[test]
fn verified_profile_requires_the_exact_worker_and_attempt() {
    let (signer, trusted) = keys(AuthorityRole::Receipt, 18);
    let signed =
        SignedContainerLaunchRecord::sign(enforced(), &signer, &trusted).test_expect("signed");
    for (process, container, attempt) in [
        ("other", digest('a'), 2),
        ("root", digest('b'), 2),
        ("root", digest('a'), 1),
        ("root", digest('a'), 3),
    ] {
        assert!(matches!(
            signed.verified_profile(&trusted, process, &container, attempt),
            Err(ProcessError::Invalid("container launch record binding"))
        ));
    }
    let (_, other) = keys(AuthorityRole::Receipt, 19);
    assert!(signed
        .verified_profile(&other, "root", &digest('a'), 2)
        .is_err());
}

#[test]
fn launch_shape_binds_optional_members_and_safe_failure_time() {
    for failed in [
        failed(
            CageEnforcementState::Rejected,
            ContainerLaunchFailure::ProfileMismatch,
        ),
        failed(
            CageEnforcementState::BootstrapFailed,
            ContainerLaunchFailure::StartFailed,
        ),
    ] {
        assert!(shape_error(ContainerLaunchRecord {
            inspected_config_digest: Some(digest('a')),
            ..failed.clone()
        }));
        assert!(shape_error(ContainerLaunchRecord {
            failed_at_unix_ms: Some(9_007_199_254_740_992),
            ..failed.clone()
        }));
        assert!(shape_error(ContainerLaunchRecord {
            failed_at_unix_ms: None,
            ..failed.clone()
        }));
        assert!(shape_error(ContainerLaunchRecord {
            failure_class: None,
            ..failed.clone()
        }));
        assert!(ContainerLaunchRecord {
            failed_at_unix_ms: Some(9_007_199_254_740_991),
            ..failed.clone()
        }
        .validate()
        .is_ok());
        for (record, optional) in [
            (&failed, "inspected_config_digest"),
            (&failed, "started_at"),
            (&enforced(), "failed_at_unix_ms"),
            (&enforced(), "failure_class"),
        ] {
            let mut value = serde_json::to_value(record).test_expect("encoded");
            assert!(value.get(optional).is_none());
            value[optional] = serde_json::Value::Null;
            assert!(serde_json::from_value::<ContainerLaunchRecord>(value).is_err());
        }
    }
}

#[test]
fn launch_identity_lengths_and_digests_are_bounded() {
    let max = ContainerLaunchRecord {
        process_id: "λ".repeat(256),
        engine_identity: "x".repeat(256),
        attempt: u32::MAX,
        ..enforced()
    };
    assert!(max.validate().is_ok());
    for invalid in [
        ContainerLaunchRecord {
            process_id: String::new(),
            ..max.clone()
        },
        ContainerLaunchRecord {
            process_id: "λ".repeat(257),
            ..max.clone()
        },
        ContainerLaunchRecord {
            engine_identity: String::new(),
            ..max.clone()
        },
        ContainerLaunchRecord {
            engine_identity: "x".repeat(257),
            ..max.clone()
        },
        ContainerLaunchRecord {
            profile_digest: digest('A'),
            ..max.clone()
        },
        ContainerLaunchRecord {
            inspected_config_digest: Some(digest('z')),
            ..max
        },
    ] {
        assert!(matches!(
            invalid.validate(),
            Err(ProcessError::Invalid("container launch record identity"))
        ));
    }
}

#[test]
fn launch_start_requires_a_bounded_utc_timestamp() {
    let record = |at: &str| ContainerLaunchRecord {
        started_at: Some(at.to_owned()),
        ..enforced()
    };
    for valid in [
        "2000-02-29T23:59:59Z",
        "2024-02-29T05:06:07.123456789Z",
        "2026-12-31T00:00:00+00:00",
        "2026-01-01t12:13:14z",
    ] {
        assert!(record(valid).validate().is_ok(), "{valid}");
    }
    for invalid in [
        "",
        "not-a-timestamp",
        "2026-01-01",
        "2026-01-01T01:00:00",
        "2026-01-01 00:00:00Z",
        "2026-01-01T00:00:00+01:00",
        "2026-01-01T00:00:00-00:00",
        "1900-02-29T01:00:00Z",
        "2026-04-31T01:00:00Z",
        "2026-13-01T00:00:00Z",
        "2026-01-00T00:00:00Z",
        "2026-01-01T24:00:00Z",
        "2026-01-01T00:60:00Z",
        "2026-01-01T00:00:61Z",
        "2026-01-01T00:00:00.Z",
        "2026-01-01T00:00:00.1xZ",
        "2026-01-01T0:00:00Z",
        "2026-01-01T00:00:00Z ",
    ] {
        assert!(shape_error(record(invalid)), "{invalid}");
    }
    assert!(record(&format!("2026-01-01T00:00:00.{}Z", "1".repeat(43)))
        .validate()
        .is_ok());
    assert!(shape_error(record(&format!(
        "2026-01-01T00:00:00.{}Z",
        "1".repeat(44)
    ))));
}
