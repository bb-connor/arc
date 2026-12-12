//! Policy for current issuers is narrower than historical verification.
use super::{
    AuthorityProfile, KernelAuthorities, KernelAuthoritiesError, KernelAuthoritiesSpec,
    KernelAuthoritySnapshot, TestResult,
};
use chio_core_types::capability::attenuation::scope_hash;
use chio_core_types::capability::scope::{ChioScope, Operation, ToolGrant};
use chio_core_types::capability::token::{CapabilityToken, CapabilityTokenBody};
use chio_core_types::crypto::{
    AuthorityRole, KeySet, Keypair, PublicKey, RoleKeyResolver, RoleSigner,
};
use std::collections::BTreeMap;
use std::sync::Arc;

fn key(seed: u8) -> Arc<Keypair> {
    Arc::new(Keypair::from_seed(&[seed; 32]))
}

fn installed(issuer: &Arc<Keypair>) -> Result<Arc<KernelAuthorities>, KernelAuthoritiesError> {
    KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: RoleSigner::new(AuthorityRole::Receipt, key(11)),
            dispatch: RoleSigner::new(AuthorityRole::Dispatch, key(12)),
            capability: RoleSigner::new(AuthorityRole::Capability, issuer.clone()),
            checkpoint: None,
            finding_pool: None,
            exempt_dsse: None,
        },
        AuthorityProfile::Local,
    )
    .map(Arc::new)
}

fn policy_scope(limit: u32) -> ChioScope {
    ChioScope {
        grants: vec![ToolGrant {
            server_id: "docs".into(),
            tool_name: "read".into(),
            operations: vec![Operation::Invoke, Operation::Delegate],
            constraints: Vec::new(),
            max_invocations: Some(limit),
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }],
        ..ChioScope::default()
    }
}

fn assert_not_authorized(snapshot: &KernelAuthoritySnapshot, key: &PublicKey) {
    assert_eq!(snapshot.current_capability_issuer(&key.id()), None);
    assert_eq!(snapshot.trusted_scope_hash(&key.id()), None);
}

#[test]
fn current_issuers_use_only_their_explicit_scope_roots() -> TestResult {
    let local = key(13);
    let external = key(14).public_key();
    let local_pin = local.public_key();
    let issuers = KeySet::from_untrusted_keys([external.clone()])?;
    let local_hash = scope_hash(&policy_scope(8))?;
    let external_hash = scope_hash(&policy_scope(3))?;
    assert_ne!(local_hash, external_hash);
    let mut roots = BTreeMap::from([
        (local_pin.id(), local_hash.clone()),
        (external.id(), external_hash.clone()),
    ]);
    let slots = installed(&local)?;
    let snapshot =
        KernelAuthoritySnapshot::new_with_roots(slots.clone(), &BTreeMap::new(), &issuers, &roots)?;
    roots.clear();
    for (pin, hash) in [(&local_pin, &local_hash), (&external, &external_hash)] {
        assert_eq!(
            snapshot.current_capability_issuer(&pin.id()).as_ref(),
            Some(pin)
        );
        assert_eq!(snapshot.trusted_scope_hash(&pin.id()).as_ref(), Some(hash));
        assert_eq!(snapshot.resolve(AuthorityRole::Receipt, &pin.id()), None);
        assert_eq!(snapshot.resolve(AuthorityRole::Dispatch, &pin.id()), None);
    }
    for seed in [11, 12, 99] {
        assert_not_authorized(&snapshot, &key(seed).public_key());
    }

    // Replacing only one root neither inherits the other nor changes an
    // earlier request's policy, even with the same signing slots and pins.
    let replacement = scope_hash(&policy_scope(1))?;
    roots.insert(external.id(), replacement.clone());
    let narrowed = snapshot.next_with_roots(slots.clone(), &BTreeMap::new(), &issuers, &roots)?;
    assert_eq!(narrowed.trusted_scope_hash(&local_pin.id()), None);
    assert_eq!(
        narrowed.current_capability_issuer(&local_pin.id()),
        Some(local_pin.clone())
    );
    assert_eq!(
        narrowed.trusted_scope_hash(&external.id()),
        Some(replacement)
    );
    assert_eq!(
        snapshot.trusted_scope_hash(&external.id()),
        Some(external_hash)
    );
    assert_eq!(
        snapshot.trusted_scope_hash(&local_pin.id()),
        Some(local_hash)
    );

    let unrooted = narrowed.next(slots, &BTreeMap::new(), &issuers)?;
    assert_eq!(
        unrooted.current_capability_issuer(&external.id()),
        Some(external.clone())
    );
    assert_eq!(unrooted.trusted_scope_hash(&external.id()), None);
    Ok(())
}

#[test]
fn retired_capability_signature_verifies_without_current_issuer_authority() -> TestResult {
    let original = key(13);
    let issuer = original.public_key();
    let replacement = key(15);
    let external = key(14).public_key();
    let permitted = policy_scope(6);
    let anchor = scope_hash(&permitted)?;
    let before = KernelAuthoritySnapshot::new_with_roots(
        installed(&original)?,
        &BTreeMap::new(),
        &KeySet::from_untrusted_keys([external.clone()])?,
        &BTreeMap::from([
            (issuer.id(), anchor.clone()),
            (external.id(), scope_hash(&policy_scope(2))?),
        ]),
    )?;
    let token = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "issued-before-rotation".into(),
            issuer: issuer.id(),
            subject: key(16).public_key().id(),
            scope: permitted,
            issued_at: 100,
            expires_at: 200,
            delegation_chain: Vec::new(),
            aggregate_invocation_budget: None,
        },
        before.authorities().capability(),
    )?;
    let verify_only = BTreeMap::from([(
        AuthorityRole::Capability,
        KeySet::from_untrusted_keys([issuer.clone(), external.clone()])?,
    )]);
    let updated = installed(&replacement)?;
    let after = before.next_with_roots(
        updated.clone(),
        &verify_only,
        &KeySet::default(),
        &BTreeMap::from([(replacement.public_key().id(), scope_hash(&policy_scope(1))?)]),
    )?;
    for old in [&issuer, &external] {
        assert_eq!(
            after.resolve(AuthorityRole::Capability, &old.id()).as_ref(),
            Some(old)
        );
        assert_not_authorized(&after, old);
    }
    let historical = after
        .resolve(AuthorityRole::Capability, &issuer.id())
        .ok_or_else(|| std::io::Error::other("explicit historical pin missing"))?;
    assert!(token.verify_signature(&historical)?);
    assert_eq!(
        after.current_capability_issuer(&replacement.public_key().id()),
        Some(replacement.public_key())
    );

    let removed = after.next(updated, &BTreeMap::new(), &KeySet::default())?;
    assert_eq!(
        removed.resolve(AuthorityRole::Capability, &issuer.id()),
        None
    );
    assert_not_authorized(&removed, &issuer);
    assert_eq!(
        before.current_capability_issuer(&issuer.id()),
        Some(issuer.clone())
    );
    assert_eq!(before.trusted_scope_hash(&issuer.id()), Some(anchor));
    assert_not_authorized(&before, &replacement.public_key());
    Ok(())
}

#[test]
fn invalid_roots_cannot_enroll_keys_or_replace_current_policy() -> TestResult {
    let local = key(13);
    let external = key(14).public_key();
    let retired = key(15).public_key();
    let slots = installed(&local)?;
    let history = BTreeMap::from([(
        AuthorityRole::Capability,
        KeySet::from_untrusted_keys([retired.clone()])?,
    )]);
    let issuers = KeySet::from_untrusted_keys([external.clone()])?;
    let hash = scope_hash(&policy_scope(7))?;
    let mut roots = BTreeMap::from([(local.public_key().id(), hash.clone())]);
    let original =
        KernelAuthoritySnapshot::new_with_roots(slots.clone(), &history, &issuers, &roots)?;
    for forbidden in [
        key(11).public_key(),
        key(12).public_key(),
        retired,
        key(99).public_key(),
    ] {
        let mut invalid = roots.clone();
        invalid.insert(forbidden.id(), hash.clone());
        assert!(matches!(
            KernelAuthoritySnapshot::new_with_roots(slots.clone(), &history, &issuers, &invalid),
            Err(KernelAuthoritiesError::InvalidIssuerRoot)
        ));
        assert!(matches!(
            original.next_with_roots(slots.clone(), &history, &issuers, &invalid),
            Err(KernelAuthoritiesError::InvalidIssuerRoot)
        ));
        assert_not_authorized(&original, &forbidden);
    }
    let mut short = hash.clone();
    assert!(short.pop().is_some());
    let mut non_hex = hash.clone();
    non_hex.replace_range(..1, "g");
    let upper = hash.to_ascii_uppercase();
    assert_ne!(upper, hash);
    for malformed in [short, format!("{hash}0"), upper, non_hex] {
        roots.insert(external.id(), malformed);
        assert!(matches!(
            original.next_with_roots(slots.clone(), &history, &issuers, &roots),
            Err(KernelAuthoritiesError::InvalidIssuerRoot)
        ));
    }
    assert_eq!(original.generation(), 0);
    assert_eq!(original.trusted_scope_hash(&external.id()), None);
    assert_eq!(
        original.trusted_scope_hash(&local.public_key().id()),
        Some(hash)
    );
    Ok(())
}
