//! Exercise the admission resolver itself against the portable verifier.
use super::CurrentCapabilityIssuers;
use crate::kernel::authorities::publication::{publish_next, select_request};
use crate::kernel::authorities::{KernelAuthorities, KernelAuthoritySnapshot, LocalRootSeed};
use arc_swap::ArcSwap;
use chio_core_types::capability::scope::{ChioScope, Operation, ResourceGrant};
use chio_core_types::capability::token::{CapabilityToken, CapabilityTokenBody};
use chio_core_types::crypto::{AuthorityRole, KeySet, Keypair, RoleKeyResolver, RoleSigner};
use chio_kernel_core::{verify_capability, CapabilityError, FixedClock};
use std::collections::BTreeMap;
use std::sync::Arc;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn admission_resolver_never_answers_other_roles() -> TestResult {
    let slots = Arc::new(KernelAuthorities::derive_local(&LocalRootSeed::new(
        [51; 32],
    ))?);
    let snapshot = KernelAuthoritySnapshot::new(slots, &BTreeMap::new(), &KeySet::default())?;
    let keys = CurrentCapabilityIssuers(&snapshot);
    let issuer = snapshot
        .authorities()
        .key_id(AuthorityRole::Capability)
        .ok_or("missing Capability slot")?;
    assert_eq!(
        keys.resolve(AuthorityRole::Capability, &issuer)
            .map(|key| key.id()),
        Some(issuer)
    );
    // Reject both a valid issuer queried as Dispatch and an actual Dispatch
    // slot queried under its own role. This view grants no Dispatch access.
    assert!(keys.resolve(AuthorityRole::Dispatch, &issuer).is_none());
    assert!(keys
        .resolve(AuthorityRole::Dispatch, &snapshot.dispatch_id())
        .is_none());
    assert!(keys
        .resolve(AuthorityRole::Capability, &snapshot.dispatch_id())
        .is_none());
    Ok(())
}

#[test]
fn captured_issuer_view_survives_retirement_but_never_extends_expiry() -> TestResult {
    let slots = Arc::new(KernelAuthorities::derive_local(&LocalRootSeed::new(
        [52; 32],
    ))?);
    let external = Arc::new(Keypair::from_seed(&[53; 32]));
    let issuer = external.public_key().id();
    let pins = KeySet::from_untrusted_keys([external.public_key()])?;
    let live = ArcSwap::from_pointee(KernelAuthoritySnapshot::new(
        slots.clone(),
        &BTreeMap::new(),
        &pins,
    )?);
    let held = select_request(&live);
    let captured = CurrentCapabilityIssuers(&held);
    let token = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "external-issuer".into(),
            issuer,
            subject: Keypair::from_seed(&[54; 32]).public_key().id(),
            scope: ChioScope {
                resource_grants: vec![ResourceGrant {
                    uri_pattern: "reports://quarterly".into(),
                    operations: vec![Operation::Read],
                }],
                ..ChioScope::default()
            },
            issued_at: 100,
            expires_at: 200,
            delegation_chain: Vec::new(),
            aggregate_invocation_budget: None,
        },
        &RoleSigner::new(AuthorityRole::Capability, external),
    )?;
    let now = FixedClock::new(199);
    assert!(verify_capability(&token, &captured, &now)
        .is_ok_and(|verified| verified.issuer() == issuer));
    let published = publish_next(
        &live,
        &held,
        slots,
        &BTreeMap::from([(AuthorityRole::Capability, pins)]),
        &KeySet::default(),
        &BTreeMap::new(),
    )?;
    let next = select_request(&live);
    assert!(Arc::ptr_eq(&published, &next));
    // The key is still enrolled for history. Admission must use the narrower view.
    assert!(next.resolve(AuthorityRole::Capability, &issuer).is_some());
    assert!(matches!(
        verify_capability(&token, &CurrentCapabilityIssuers(&next), &now),
        Err(CapabilityError::UntrustedIssuer)
    ));
    assert!(verify_capability(&token, &captured, &now)
        .is_ok_and(|verified| verified.issuer() == issuer));
    assert!(matches!(
        verify_capability(&token, &captured, &FixedClock::new(200)),
        Err(CapabilityError::Expired)
    ));
    Ok(())
}
