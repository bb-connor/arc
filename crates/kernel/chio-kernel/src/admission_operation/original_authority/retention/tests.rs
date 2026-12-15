use super::*;
use crate::admission_operation::{
    AdmissionDigest, AdmissionIdentifier, AdmissionOperationBindingInputV1, AdmissionOperationKind,
    AdmissionParticipantRequirements, AdmissionRequestBindingV1, AuthenticatedRequestNamespace,
    SideEffectClass,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

fn binding() -> StoreResult<AdmissionOperationBindingV1> {
    Ok(AdmissionOperationBindingV1::new(
        AdmissionOperationBindingInputV1 {
            kind: AdmissionOperationKind::ToolDispatch,
            namespace: AuthenticatedRequestNamespace::for_local_system(
                AdmissionIdentifier::try_new("coordinator_authority_id", "test-coordinator")?,
            )?,
            request_id: AdmissionIdentifier::try_new("request_id", "retained-request")?,
            capability_id: AdmissionIdentifier::try_new("capability_id", "capability")?,
            authorization_capability_hash: AdmissionDigest::try_new(
                "capability_hash",
                "a".repeat(64),
            )?,
            request_binding: AdmissionRequestBindingV1::new(
                AdmissionDigest::try_new("request_hash", "b".repeat(64))?,
                AdmissionParticipantRequirements {
                    budget_capture: true,
                    broker_attempt: true,
                    ..AdmissionParticipantRequirements::NONE
                },
            )?,
            policy_hash: AdmissionDigest::try_new("policy_hash", "c".repeat(64))?,
            effect_class: SideEffectClass::SideEffecting,
        },
    )?)
}

#[derive(Default)]
struct MissingCustody {
    lookups: AtomicUsize,
    leases: AtomicUsize,
}

impl IndependentToolCustody for MissingCustody {
    fn insert_once(
        &self,
        _: Arc<OriginalToolEnrollment>,
    ) -> StoreResult<Arc<OriginalToolEnrollment>> {
        Err(AdmissionOperationStoreError::Fenced)
    }

    fn lookup(&self, _: &AdmissionOperationBindingV1) -> StoreResult<Arc<OriginalToolEnrollment>> {
        self.lookups.fetch_add(1, Ordering::Relaxed);
        Err(AdmissionOperationStoreError::Unavailable(
            "no original".into(),
        ))
    }

    fn acquire_rotation_lease(
        &self,
        _: &Arc<OriginalToolEnrollment>,
    ) -> StoreResult<(
        Arc<OriginalToolEnrollment>,
        Arc<dyn OriginalToolRotationGuard>,
    )> {
        self.leases.fetch_add(1, Ordering::Relaxed);
        Err(AdmissionOperationStoreError::Fenced)
    }
}

#[test]
fn both_providers_refuse_missing_originals_without_fallback() -> StoreResult<()> {
    let custody = Arc::new(MissingCustody::default());
    let origins = RetainedToolOrigins::new(custody.clone());
    let binding = binding()?;
    for usage in [
        AdmissionAuthorityUse::Fresh,
        AdmissionAuthorityUse::Historical,
    ] {
        assert!(matches!(
            OriginalAdmissionAuthorities::resolve(&origins, &binding, usage),
            Err(AdmissionOperationStoreError::Unavailable(_))
        ));
        assert!(matches!(
            OriginalToolRecoveries::resolve(&origins, &binding, usage),
            Err(AdmissionOperationStoreError::Unavailable(_))
        ));
    }
    assert_eq!(custody.lookups.load(Ordering::Relaxed), 4);
    assert_eq!(custody.leases.load(Ordering::Relaxed), 0);
    Ok(())
}

#[test]
fn recursive_lookup_is_fenced_before_calling_the_host() -> StoreResult<()> {
    let custody = Arc::new(MissingCustody::default());
    let origins = RetainedToolOrigins::new(custody.clone());
    let binding = binding()?;
    let result = in_custody(|| {
        OriginalToolRecoveries::resolve(&origins, &binding, AdmissionAuthorityUse::Fresh)
    });
    assert!(matches!(result, Err(AdmissionOperationStoreError::Fenced)));
    assert_eq!(custody.lookups.load(Ordering::Relaxed), 0);
    in_custody(|| Ok(()))
}

// Only the kernel can create an enrollment. Exercise the adapter's exact
// allocation checks with equal bindings in independently allocated Arcs.
#[test]
fn duplicate_insert_cannot_replace_the_installed_allocation() -> StoreResult<()> {
    let slot = OnceLock::new();
    let original = Arc::new(binding()?);
    let duplicate = Arc::new(original.as_ref().clone());
    let lookup = || {
        slot.get()
            .cloned()
            .ok_or(AdmissionOperationStoreError::Fenced)
    };
    let insert = |submitted: &Arc<AdmissionOperationBindingV1>| {
        checked_readback(
            submitted,
            || {
                slot.set(Arc::clone(submitted))
                    .map_err(|_| AdmissionOperationStoreError::Fenced)
            },
            lookup,
        )
    };
    insert(&original)?;
    assert_eq!(insert(&original), Err(AdmissionOperationStoreError::Fenced));
    assert_eq!(
        insert(&duplicate),
        Err(AdmissionOperationStoreError::Fenced)
    );
    same_allocation(&original, &lookup()?)
}

#[test]
fn replacement_and_withdrawal_fail_even_after_a_successful_lease_check() -> StoreResult<()> {
    let original = Arc::new(binding()?);
    let replacement = Arc::new(original.as_ref().clone());
    assert_eq!(original, replacement);
    assert_eq!(
        checked_readback(&original, || Ok(()), || Ok(replacement)),
        Err(AdmissionOperationStoreError::Fenced)
    );
    assert_eq!(
        checked_readback(
            &original,
            || Ok(()),
            || Err(AdmissionOperationStoreError::Fenced)
        ),
        Err(AdmissionOperationStoreError::Fenced)
    );
    Ok(())
}

#[test]
fn invalid_lease_stops_before_readback() -> StoreResult<()> {
    let original = Arc::new(binding()?);
    let mut consulted = false;
    let result = checked_readback(
        &original,
        || Err(AdmissionOperationStoreError::Fenced),
        || {
            consulted = true;
            Ok(Arc::clone(&original))
        },
    );
    assert_eq!(result, Err(AdmissionOperationStoreError::Fenced));
    assert!(!consulted);
    Ok(())
}

/// Every binding was reserved by an earlier process.
struct ReservedBeforeRestart;

impl FenceStore for ReservedBeforeRestart {
    fn reserve(&self, _: &AdmissionOperationBindingV1) -> StoreResult<()> {
        Err(AdmissionOperationStoreError::Fenced)
    }
}

#[test]
fn a_binding_reserved_before_a_restart_stays_fenced() -> StoreResult<()> {
    let custody = Arc::new(InProcessToolCustody::new(Arc::new(ReservedBeforeRestart)));
    let binding = binding()?;
    assert_eq!(
        custody.lookup(&binding).map(|_| ()),
        Err(AdmissionOperationStoreError::Fenced)
    );
    let origins = RetainedToolOrigins::new(custody);
    for usage in [
        AdmissionAuthorityUse::Fresh,
        AdmissionAuthorityUse::Historical,
    ] {
        assert_eq!(
            OriginalAdmissionAuthorities::resolve(&origins, &binding, usage).map(|_| ()),
            Err(AdmissionOperationStoreError::Fenced)
        );
        assert_eq!(
            OriginalToolRecoveries::resolve(&origins, &binding, usage).map(|_| ()),
            Err(AdmissionOperationStoreError::Fenced)
        );
    }
    Ok(())
}
