//! The fixture chooses the operation independently, before the first begin.
//! Keep the kernel's capture only to preserve its unique identity across both lookups.

use super::*;
use crate::admission_operation::{OriginalToolEnrollment, OriginalToolRotationGuard};

pub(super) struct PlainOriginal {
    enrollment: OriginalToolEnrollment,
    lease: Arc<FixtureLease>,
}

// The test registry has exactly one immutable selection and no rotation API.
// This lease is meaningful only inside that non-rotating fixture.
struct FixtureLease(AdmissionOperationBindingV1);

impl OriginalToolRotationGuard for FixtureLease {
    fn require_current(
        &self,
        binding: &AdmissionOperationBindingV1,
    ) -> Result<(), AdmissionOperationStoreError> {
        if binding != &self.0 {
            return Err(AdmissionOperationStoreError::Fenced);
        }
        Ok(())
    }
}

impl TestAdmissionEnrollment {
    pub(super) fn corroborate_plain(
        &self,
        enrollment: OriginalToolEnrollment,
    ) -> Result<(), AdmissionOperationStoreError> {
        let entry = self.exact(enrollment.binding())?;
        let (LocalProfile::Plain, Some(request), None, None) = (
            entry.profile,
            entry.plain_attempt.as_deref(),
            entry.cumulative.as_deref(),
            entry.governed.as_deref(),
        ) else {
            return Err(AdmissionOperationStoreError::Fenced);
        };
        enrollment.corroborate_test_original(
            &entry.binding,
            &entry.original,
            &entry.verified,
            &entry.issuer,
            &entry.retained,
            request,
        )?;
        self.plain
            .set(PlainOriginal {
                enrollment,
                lease: Arc::new(FixtureLease(entry.binding.clone())),
            })
            .map_err(|_| AdmissionOperationStoreError::Fenced)
    }

    pub(super) fn plain_pair(
        &self,
        binding: &AdmissionOperationBindingV1,
        usage: AdmissionAuthorityUse,
    ) -> Result<(OriginalAdmissionAuthority, OriginalToolRecovery), AdmissionOperationStoreError>
    {
        let original = self
            .plain
            .get()
            .ok_or(AdmissionOperationStoreError::Fenced)?;
        match usage {
            AdmissionAuthorityUse::Fresh => {
                original.enrollment.fresh(binding, original.lease.clone())
            }
            AdmissionAuthorityUse::Historical => original.enrollment.historical(binding),
        }
    }
}

#[test]
fn both_providers_keep_the_first_independently_confirmed_capture(
) -> Result<(), Box<dyn std::error::Error>> {
    use crate::kernel::tests::durable_admission_fixture;
    use AdmissionAuthorityUse::{Fresh, Historical};

    let (kernel, request, _, _) = durable_admission_fixture("plain-original-custody");
    let runtime = kernel.durable_runtime()?;
    let authorities = &runtime.original_authorities;
    let recoveries = &runtime.original_tool_recoveries;
    let snapshot = kernel.authority_snapshot();
    let verified = kernel.verify_capability_full_pre_admit(
        &snapshot,
        &request.capability,
        None,
        kernel.read_authority_time()?.as_secs(),
    )?;
    let receipt = snapshot.authorities().freeze(AuthorityRole::Receipt)?;
    let capture = |attempt: &ToolCallRequest| -> Result<_, Box<dyn std::error::Error>> {
        let (binding, retained) = prepare_local(
            &kernel,
            &snapshot,
            attempt,
            &receipt,
            None,
            LocalProfile::Plain,
            None,
        )?;
        Ok(OriginalToolEnrollment::capture(
            &binding,
            snapshot.clone(),
            &verified,
            attempt,
            &retained,
        )?)
    };
    let first = capture(&request)?;
    let binding = first.binding().clone();
    let mut other = request.clone();
    other.request_id = "other-plain-original".into();
    assert!(matches!(
        recoveries.retain_original(capture(&other)?),
        Err(AdmissionOperationStoreError::Fenced)
    ));
    assert!(matches!(
        TestAdmissionEnrollment::empty().retain_original(capture(&request)?),
        Err(AdmissionOperationStoreError::Fenced)
    ));
    for usage in [Fresh, Historical] {
        assert!(matches!(
            authorities.resolve(&binding, usage),
            Err(AdmissionOperationStoreError::Fenced)
        ));
        assert!(matches!(
            recoveries.resolve(&binding, usage),
            Err(AdmissionOperationStoreError::Fenced)
        ));
    }

    // Two valid captures have the same snapshot and bytes but distinct identities.
    let duplicate = capture(&request)?;
    let (accepted, _) = first.historical(&binding)?;
    let (rejected, _) = duplicate.historical(&binding)?;
    recoveries.retain_original(first)?;
    assert!(matches!(
        recoveries.retain_original(duplicate),
        Err(AdmissionOperationStoreError::Fenced)
    ));
    let history = recoveries.resolve(&binding, Historical)?;
    history.require_original_historical(&binding, &request, &accepted)?;
    history.require_original_historical(
        &binding,
        &request,
        &authorities.resolve(&binding, Historical)?,
    )?;
    assert!(history
        .require_original_historical(&binding, &request, &rejected)
        .is_err());

    let authority = authorities.resolve(&binding, Fresh)?;
    let recovery = recoveries.resolve(&binding, Fresh)?;
    recovery.require_original_fresh(&binding, &request, &authority)?;
    let (_, governed) = recovery.require_original_attempt_fresh(&binding, &authority)?;
    assert!(governed.is_none());
    assert!(history
        .require_original_attempt_fresh(&binding, &authority)
        .is_err());
    Ok(())
}
