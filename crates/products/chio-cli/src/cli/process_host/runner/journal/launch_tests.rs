//! Launch checks that do not need a container engine, worker, or journal file.

use std::sync::Arc;

use super::{Lease, RecordedLaunch};
use chio_cage::CageEnforcementState;
use chio_core::{AuthorityRole, Keypair, PublicKey, RoleSigner};
use chio_process::{ContainerLaunchFailure, ContainerLaunchRecord, SignedContainerLaunchRecord};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn authority() -> (RoleSigner, PublicKey) {
    let key = Keypair::generate();
    let pin = key.public_key();
    (RoleSigner::new(AuthorityRole::Receipt, Arc::new(key)), pin)
}

fn lease() -> Lease {
    Lease {
        owner: "lease-one".into(),
        engine: "engine-one".into(),
        id: Some("a".repeat(64)),
        create_rejected: false,
    }
}

fn body() -> ContainerLaunchRecord {
    ContainerLaunchRecord {
        schema: chio_process::CONTAINER_LAUNCH_RECORD_SCHEMA.into(),
        process_id: "worker-one".into(),
        attempt: 2,
        image_id: format!("sha256:{}", "1".repeat(64)),
        container_id: "a".repeat(64),
        engine_identity: "engine-one".into(),
        profile_digest: "2".repeat(64),
        inspected_config_digest: Some("3".repeat(64)),
        state: CageEnforcementState::FullyEnforced,
        started_at: Some("2026-01-01T00:00:00Z".into()),
        failed_at_unix_ms: None,
        failure_class: None,
    }
}

#[test]
fn verified_launch_keeps_the_exact_write_and_requires_the_original_attempt() -> TestResult {
    let (signer, trusted) = authority();
    let signed = SignedContainerLaunchRecord::sign(body(), &signer, &trusted)?;
    let launch = RecordedLaunch::verified(&lease(), &signed, &trusted, trusted.id())?;
    assert_eq!(launch.envelope, serde_json::to_string(&signed)?);
    assert!(launch.permits(&lease(), "worker-one", 2));
    assert!(!launch.permits(&lease(), "worker-one", 3));
    assert!(!launch.permits(&lease(), "worker-two", 2));
    let mut replaced = lease();
    replaced.owner = "lease-two".into();
    assert!(!launch.permits(&replaced, "worker-one", 2));
    for invalid in [
        Lease {
            id: None,
            ..lease()
        },
        Lease {
            id: Some("b".repeat(64)),
            ..lease()
        },
        Lease {
            engine: "engine-two".into(),
            ..lease()
        },
        Lease {
            create_rejected: true,
            ..lease()
        },
    ] {
        assert!(RecordedLaunch::verified(&invalid, &signed, &trusted, trusted.id()).is_err());
        assert!(!launch.permits(&invalid, "worker-one", 2));
    }
    Ok(())
}

#[test]
fn journal_refuses_tampering_and_a_valid_signature_from_a_different_run_key() -> TestResult {
    let (signer, trusted) = authority();
    let mut signed = SignedContainerLaunchRecord::sign(body(), &signer, &trusted)?;
    let other = Keypair::generate().public_key();
    assert!(RecordedLaunch::verified(&lease(), &signed, &trusted, other.id()).is_err());
    assert!(RecordedLaunch::verified(&lease(), &signed, &other, other.id()).is_err());
    signed.record.attempt += 1;
    assert!(RecordedLaunch::verified(&lease(), &signed, &trusted, trusted.id()).is_err());
    Ok(())
}

#[test]
fn authentic_failure_records_are_evidence_only() -> TestResult {
    let (signer, trusted) = authority();
    for (state, failure) in [
        (
            CageEnforcementState::Rejected,
            ContainerLaunchFailure::ProfileMismatch,
        ),
        (
            CageEnforcementState::BootstrapFailed,
            ContainerLaunchFailure::StartFailed,
        ),
        (
            CageEnforcementState::BootstrapFailed,
            ContainerLaunchFailure::StartUnconfirmed,
        ),
    ] {
        let failed = ContainerLaunchRecord {
            state,
            inspected_config_digest: None,
            started_at: None,
            failed_at_unix_ms: Some(1_000),
            failure_class: Some(failure),
            ..body()
        };
        let signed = SignedContainerLaunchRecord::sign(failed, &signer, &trusted)?;
        let launch = RecordedLaunch::verified(&lease(), &signed, &trusted, trusted.id())?;
        assert_eq!(launch.envelope, serde_json::to_string(&signed)?);
        assert!(!launch.permits(&lease(), "worker-one", 2));
    }
    Ok(())
}
