use super::*;
use std::sync::Arc;

use chio_core_types::crypto::sha256_hex;
use chio_kernel::admission_operation::{
    AdmissionAuthorityUse, AdmissionDigest, AdmissionIdentifier, AdmissionOperationBindingInputV1,
    AdmissionOperationKind, AdmissionParticipantRequirements, AdmissionRequestBindingV1,
    AuthenticatedRequestNamespace, InProcessToolCustody, IndependentToolCustody,
    OriginalAdmissionAuthorities, RetainedToolOrigins, SideEffectClass,
};
use chio_kernel::OriginalToolRecoveries;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn binding(request: &str) -> TestResult<AdmissionOperationBindingV1> {
    Ok(AdmissionOperationBindingV1::new(
        AdmissionOperationBindingInputV1 {
            kind: AdmissionOperationKind::ToolDispatch,
            namespace: AuthenticatedRequestNamespace::for_local_system(
                AdmissionIdentifier::try_new("coordinator_authority_id", "fence-test")?,
            )?,
            request_id: AdmissionIdentifier::try_new("request_id", request)?,
            capability_id: AdmissionIdentifier::try_new("capability_id", "fence-capability")?,
            authorization_capability_hash: AdmissionDigest::try_new(
                "authorization_capability_hash",
                sha256_hex(b"fence-capability"),
            )?,
            request_binding: AdmissionRequestBindingV1::new(
                AdmissionDigest::try_new("immutable_request_hash", sha256_hex(request.as_bytes()))?,
                AdmissionParticipantRequirements {
                    broker_attempt: true,
                    budget_capture: true,
                    ..AdmissionParticipantRequirements::NONE
                },
            )?,
            policy_hash: AdmissionDigest::try_new("policy_hash", sha256_hex(b"fence-policy"))?,
            effect_class: SideEffectClass::SideEffecting,
        },
    )?)
}

#[test]
fn a_binding_is_reserved_once_in_one_process() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let fence = SqliteRetainedOriginFence::open(directory.path().join("fence.sqlite3"))?;
    let first = binding("fence-first")?;
    fence.reserve(&first)?;
    assert_eq!(
        fence.reserve(&first),
        Err(AdmissionOperationStoreError::Fenced)
    );
    fence.reserve(&binding("fence-second")?)?;
    Ok(())
}

#[test]
fn a_reserved_binding_refuses_lookup_and_insert_after_reopening() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let path = directory.path().join("fence.sqlite3");
    let reserved = binding("fence-before-restart")?;
    SqliteRetainedOriginFence::open(&path)?.reserve(&reserved)?;

    // A new process: the reservation survives, the original does not.
    let reopened = Arc::new(SqliteRetainedOriginFence::open(&path)?);
    assert_eq!(
        reopened.reserve(&reserved),
        Err(AdmissionOperationStoreError::Fenced)
    );
    let fence: Arc<dyn FenceStore> = reopened;
    let custody = Arc::new(InProcessToolCustody::new(fence));
    assert_eq!(
        custody.lookup(&reserved).map(|_| ()),
        Err(AdmissionOperationStoreError::Fenced)
    );
    let origins = RetainedToolOrigins::new(custody);
    for usage in [
        AdmissionAuthorityUse::Fresh,
        AdmissionAuthorityUse::Historical,
    ] {
        assert_eq!(
            OriginalAdmissionAuthorities::resolve(&origins, &reserved, usage).map(|_| ()),
            Err(AdmissionOperationStoreError::Fenced)
        );
        assert_eq!(
            OriginalToolRecoveries::resolve(&origins, &reserved, usage).map(|_| ()),
            Err(AdmissionOperationStoreError::Fenced)
        );
    }
    Ok(())
}

#[test]
fn a_shared_or_aliased_file_is_refused() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    assert!(matches!(
        SqliteRetainedOriginFence::open(":memory:"),
        Err(SqliteRetainedOriginFenceError::Path(
            PrivateDbPathError::InvalidPath
        ))
    ));
    #[cfg(unix)]
    {
        let target = directory.path().join("target.sqlite3");
        drop(SqliteRetainedOriginFence::open(&target)?);
        let link = directory.path().join("link.sqlite3");
        std::os::unix::fs::symlink(&target, &link)?;
        assert!(matches!(
            SqliteRetainedOriginFence::open(&link),
            Err(SqliteRetainedOriginFenceError::Path(
                PrivateDbPathError::InvalidPath
            ))
        ));
    }
    Ok(())
}
