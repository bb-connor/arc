use super::*;
use chio_kernel::admission_operation::{
    AdmissionDigest, AdmissionIdentifier, AdmissionOperationBindingInputV1,
    AdmissionOperationBindingV1, AdmissionOperationKind, AdmissionParticipantRequirements,
    AdmissionRequestBindingV1, AuthenticatedRequestNamespace, SideEffectClass,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn prepared(authority: &str, request: &str) -> TestResult<AdmissionOperationV1> {
    let binding = AdmissionOperationBindingV1::new(AdmissionOperationBindingInputV1 {
        kind: AdmissionOperationKind::GovernedEconomicMutation,
        namespace: AuthenticatedRequestNamespace::for_local_system(AdmissionIdentifier::try_new(
            "coordinator_authority_id",
            authority,
        )?)?,
        request_id: AdmissionIdentifier::try_new("request_id", request)?,
        capability_id: AdmissionIdentifier::try_new("capability_id", "readback-capability")?,
        authorization_capability_hash: AdmissionDigest::try_new(
            "authorization_capability_hash",
            "a".repeat(64),
        )?,
        request_binding: AdmissionRequestBindingV1::new(
            AdmissionDigest::try_new("immutable_request_hash", "b".repeat(64))?,
            AdmissionParticipantRequirements::NONE,
        )?,
        policy_hash: AdmissionDigest::try_new("policy_hash", "c".repeat(64))?,
        effect_class: SideEffectClass::SideEffecting,
    })?;
    Ok(AdmissionOperationV1::prepare(binding, 1)?)
}

#[test]
fn operation_lookup_rejects_a_valid_record_for_another_operation() -> TestResult {
    let expected = prepared("authority-a", "request-a")?;
    let different = prepared("authority-a", "request-b")?;
    let id = expected.binding().operation_id();
    assert_eq!(Lookup::Operation(id).decode(None)?, None);
    assert_eq!(
        Lookup::Operation(id)
            .decode(Some(expected.to_persisted()))?
            .as_ref(),
        Some(&expected)
    );
    assert!(matches!(
        Lookup::Operation(id).decode(Some(different.to_persisted())),
        Err(AdmissionOperationStoreError::Invariant(_))
    ));
    Ok(())
}

#[test]
fn replay_lookup_binds_the_namespace_and_the_request_independently() -> TestResult {
    let expected = prepared("authority-a", "request-a")?;
    let key = expected.binding().replay_key();
    assert_eq!(Lookup::Replay(&key).decode(None)?, None);
    assert_eq!(
        Lookup::Replay(&key).decode(Some(expected.to_persisted()))?,
        Some(expected)
    );
    for other in [
        prepared("authority-b", "request-a")?,
        prepared("authority-a", "request-b")?,
    ] {
        assert!(matches!(
            Lookup::Replay(&key).decode(Some(other.to_persisted())),
            Err(AdmissionOperationStoreError::Invariant(_))
        ));
    }
    Ok(())
}

#[test]
fn matching_identity_still_requires_a_valid_persisted_operation() -> TestResult {
    let expected = prepared("authority-a", "request-a")?;
    let mut row = expected.to_persisted();
    row.version = 0;
    assert!(matches!(
        Lookup::Operation(expected.binding().operation_id()).decode(Some(row)),
        Err(AdmissionOperationStoreError::Operation(_))
    ));
    Ok(())
}

#[test]
fn outcome_lookup_requires_the_requested_operation() -> TestResult {
    let id = AdmissionOperationId::from_persisted("a".repeat(64))?;
    let different = AdmissionOperationId::from_persisted("b".repeat(64))?;
    outcome_id(&id, &id)?;
    assert!(matches!(
        outcome_id(&id, &different),
        Err(ToolOutcomeStoreError::Invariant(_))
    ));
    Ok(())
}
