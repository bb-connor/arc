//! A host lease and the kernel's local publication fence must both hold.

use super::enrollment::{capture, Lease};
use super::{authorities, Fixture, TestResult};
use crate::admission_operation::{AdmissionAuthorityUse::Fresh, OriginalToolRotationGuard};
use crate::kernel::authorities::publication::{
    publish_next, publish_roots, select_request, AuthorityPublicationError,
};
use arc_swap::ArcSwap;
use std::sync::Arc;

#[test]
fn either_fresh_credential_blocks_slot_and_root_publication_until_last_drop() -> TestResult {
    for drop_authority_first in [true, false] {
        let fixture = Fixture::new()?;
        let binding = &fixture.binding;
        let original = &fixture.original;
        let live = ArcSwap::from(original.clone());
        let enrollment = capture(&fixture)?;
        let host = Lease::current(binding);
        let (prior, historical) = enrollment.historical(binding)?;
        let (authority, recovery) = enrollment.fresh(binding, host.clone())?;
        let next = Arc::new(authorities(15, 16, 13)?);
        let rotate = || {
            publish_next(
                &live,
                original,
                next.clone(),
                &Default::default(),
                &Default::default(),
                original.capability_trust_roots(),
            )
        };
        let clear_roots = || publish_roots(&live, original, &Default::default());
        let assert_blocked = || {
            assert!(matches!(rotate(), Err(AuthorityPublicationError::Stale)));
            assert!(matches!(
                clear_roots(),
                Err(AuthorityPublicationError::Stale)
            ));
            assert!(Arc::ptr_eq(original, &select_request(&live)));
        };
        assert_blocked();
        recovery.require_original_attempt_fresh(binding, &authority)?;
        let published = if drop_authority_first {
            drop(authority);
            assert_blocked();
            recovery.require_enrollment(binding, Fresh)?;
            drop(recovery);
            let rotated = rotate()?;
            assert_ne!(rotated.dispatch_id(), original.dispatch_id());
            rotated
        } else {
            drop(recovery);
            assert_blocked();
            authority.require_binding(binding, Fresh)?;
            drop(authority);
            let cleared = clear_roots()?;
            assert_eq!(cleared.dispatch_id(), original.dispatch_id());
            assert!(cleared.capability_trust_roots().is_empty());
            cleared
        };
        assert!(Arc::ptr_eq(&published, &select_request(&live)));

        // The host still approves the old binding. Local retirement alone
        // must stop new fresh lookups while preserving historical comparison.
        host.require_current(binding)?;
        assert!(enrollment.fresh(binding, host).is_err());
        historical.require_original_historical(binding, &fixture.request, &prior)?;
        assert!(historical
            .require_original_attempt_fresh(binding, &prior)
            .is_err());
        let (prior, historical) = enrollment.historical(binding)?;
        historical.require_original_historical(binding, &fixture.request, &prior)?;
    }
    Ok(())
}

#[test]
fn rejected_publication_preserves_fresh_access_to_the_enrolled_original() -> TestResult {
    let fixture = Fixture::new()?;
    let original = &fixture.original;
    let live = ArcSwap::from(original.clone());
    let enrollment = capture(&fixture)?;
    // The replacement issuer cannot inherit the original issuer's root.
    let result = publish_next(
        &live,
        original,
        Arc::new(authorities(15, 16, 17)?),
        &Default::default(),
        &Default::default(),
        original.capability_trust_roots(),
    );
    assert!(matches!(result, Err(AuthorityPublicationError::Build(_))));
    assert!(Arc::ptr_eq(original, &select_request(&live)));
    let binding = &fixture.binding;
    let (authority, recovery) = enrollment.fresh(binding, Lease::current(binding))?;
    recovery.require_original_attempt_fresh(binding, &authority)?;
    Ok(())
}
