//! A first-write reservation survives only an exact creation acknowledgment.

use super::super::super::original_enrollment::PendingEnrollment;
use super::enrollment::{capture, Lease};
use super::{enroll, Fixture, TestResult};
use crate::admission_operation::{
    AdmissionAuthorityUse::{Fresh, Historical},
    AdmissionBeginResult,
    AdmissionOperationStoreError::Fenced,
    AdmissionOperationV1, OriginalToolEnrollment,
};

fn check_abandonment(
    finish: impl FnOnce(PendingEnrollment, &AdmissionOperationV1, &OriginalToolEnrollment) -> TestResult,
) -> TestResult {
    let fixture = Fixture::new()?;
    let enrollment = capture(&fixture)?;
    let binding = &fixture.binding;
    let prepared = AdmissionOperationV1::prepare(binding.clone(), 1)?;
    let pending = PendingEnrollment::start(&enrollment);
    let lease = Lease::current(binding);
    let (authority, recovery) = enrollment.fresh(binding, lease.clone())?;
    let (prior, historical) = enrollment.historical(binding)?;
    recovery.require_original_attempt_fresh(binding, &authority)?;
    historical.require_original_historical(binding, &fixture.request, &prior)?;

    finish(pending, &prepared, &enrollment)?;

    // The lease remains current. Check each half independently so that an
    // authority refusal cannot mask a recovery that missed the abandonment.
    assert_eq!(authority.require_binding(binding, Fresh), Err(Fenced));
    assert_eq!(recovery.require_enrollment(binding, Fresh), Err(Fenced));
    assert_eq!(prior.require_binding(binding, Historical), Err(Fenced));
    assert_eq!(
        historical.require_enrollment(binding, Historical),
        Err(Fenced)
    );
    assert!(matches!(enrollment.fresh(binding, lease), Err(Fenced)));
    assert!(matches!(enrollment.historical(binding), Err(Fenced)));
    Ok(())
}

#[test]
fn dropping_an_unconfirmed_first_write_fences_all_credentials() -> TestResult {
    check_abandonment(|pending, _, _| {
        drop(pending);
        Ok(())
    })
}

#[test]
fn exact_replay_cannot_confirm_a_first_write() -> TestResult {
    check_abandonment(|pending, prepared, _| {
        let replay = AdmissionBeginResult::ExactReplay {
            operation: prepared.clone(),
            terminal_replay: None,
        };
        assert!(pending.confirm(prepared, &replay).is_err());
        Ok(())
    })
}

#[test]
fn conflict_cannot_confirm_a_first_write_even_with_the_same_operation_id() -> TestResult {
    check_abandonment(|pending, prepared, _| {
        let conflict = AdmissionBeginResult::Conflict {
            existing_operation_id: prepared.binding().operation_id().clone(),
        };
        assert!(pending.confirm(prepared, &conflict).is_err());
        Ok(())
    })
}

#[test]
fn created_with_a_different_lease_epoch_fences_the_enrollment() -> TestResult {
    check_abandonment(|pending, prepared, _| {
        let changed = AdmissionOperationV1::prepare(prepared.binding().clone(), 2)?;
        assert_eq!(prepared.binding(), changed.binding());
        assert_ne!(prepared, &changed);
        assert!(pending
            .confirm(prepared, &AdmissionBeginResult::Created(changed))
            .is_err());
        Ok(())
    })
}

#[test]
fn matching_creation_for_another_tenant_cannot_confirm_this_enrollment() -> TestResult {
    check_abandonment(|pending, prepared, enrollment| {
        let (binding, _) = enroll(enrollment.snapshot(), enrollment.request(), "tenant-b")?;
        assert_ne!(prepared.binding(), &binding);
        let other = AdmissionOperationV1::prepare(binding, 1)?;
        let created = AdmissionBeginResult::Created(other.clone());
        assert!(pending.confirm(&other, &created).is_err());
        Ok(())
    })
}

#[test]
fn exact_creation_cannot_revive_an_abandoned_identity() -> TestResult {
    check_abandonment(|pending, prepared, enrollment| {
        enrollment.identity().abandon();
        let created = AdmissionBeginResult::Created(prepared.clone());
        assert!(pending.confirm(prepared, &created).is_err());
        Ok(())
    })
}

#[test]
fn exact_creation_keeps_the_original_credentials_and_later_lookups_live() -> TestResult {
    let fixture = Fixture::new()?;
    let enrollment = capture(&fixture)?;
    let binding = &fixture.binding;
    let prepared = AdmissionOperationV1::prepare(binding.clone(), 1)?;
    let pending = PendingEnrollment::start(&enrollment);
    let (authority, recovery) = enrollment.fresh(binding, Lease::current(binding))?;
    let (prior, historical) = enrollment.historical(binding)?;
    pending.confirm(&prepared, &AdmissionBeginResult::Created(prepared.clone()))?;

    let (current, resolved) = enrollment.fresh(binding, Lease::current(binding))?;
    recovery.require_original_attempt_fresh(binding, &current)?;
    resolved.require_original_attempt_fresh(binding, &authority)?;
    let (old, evidence) = enrollment.historical(binding)?;
    historical.require_original_historical(binding, &fixture.request, &old)?;
    evidence.require_original_historical(binding, &fixture.request, &prior)?;
    Ok(())
}
