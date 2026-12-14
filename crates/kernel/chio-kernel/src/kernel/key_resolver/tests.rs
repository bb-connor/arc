use crate::kernel::authorities::{
    AuthorityProfile, KernelAuthorities, KernelAuthoritiesError, KernelAuthoritiesSpec,
    KernelAuthoritySnapshot,
};
use crate::kernel::key_resolver::KernelKeyResolver;
use chio_core_types::crypto::{
    AuthorityRole, KeySet, Keypair, PublicKey, RoleKeyResolver, RoleSigner,
};
use std::collections::BTreeMap;
use std::sync::Arc;

fn key(seed: u8) -> PublicKey {
    Keypair::from_seed(&[seed; 32]).public_key()
}

#[test]
fn pinned_key_resolves_under_its_role() -> Result<(), chio_core::Error> {
    let capability = key(1);
    let resolver = KernelKeyResolver::pinned([(AuthorityRole::Capability, capability.clone())])?;
    assert_eq!(
        resolver.resolve(AuthorityRole::Capability, &capability.id()),
        Some(capability)
    );
    Ok(())
}

#[test]
fn key_pinned_for_capability_does_not_resolve_for_another_role() -> Result<(), chio_core::Error> {
    let capability = key(2);
    let resolver = KernelKeyResolver::pinned([(AuthorityRole::Capability, capability.clone())])?;
    for role in AuthorityRole::ALL {
        if role == AuthorityRole::Capability {
            continue;
        }
        assert_eq!(resolver.resolve(role, &capability.id()), None, "{role}");
    }
    Ok(())
}

#[test]
fn unlisted_key_id_does_not_resolve() -> Result<(), chio_core::Error> {
    let resolver = KernelKeyResolver::pinned([(AuthorityRole::Capability, key(3))])?;
    assert_eq!(
        resolver.resolve(AuthorityRole::Capability, &key(4).id()),
        None
    );
    Ok(())
}

#[test]
fn empty_resolver_resolves_nothing() -> Result<(), chio_core::Error> {
    let resolver = KernelKeyResolver::pinned([])?;
    let probe = key(5);
    for role in AuthorityRole::ALL {
        assert_eq!(resolver.resolve(role, &probe.id()), None, "{role}");
    }
    Ok(())
}

#[test]
fn repeated_entry_is_refused() -> Result<(), chio_core::Error> {
    let capability = key(6);
    let single = KernelKeyResolver::pinned([(AuthorityRole::Capability, capability.clone())])?;
    assert_eq!(
        single.resolve(AuthorityRole::Capability, &capability.id()),
        Some(capability.clone())
    );
    assert!(matches!(
        KernelKeyResolver::pinned([
            (AuthorityRole::Capability, capability.clone()),
            (AuthorityRole::Capability, capability),
        ]),
        Err(chio_core::Error::InvalidKeyId(_))
    ));
    Ok(())
}

#[test]
fn one_key_pinned_for_two_roles_is_refused() -> Result<(), chio_core::Error> {
    let shared = key(7);
    assert!(matches!(
        KernelKeyResolver::pinned([
            (AuthorityRole::Receipt, shared.clone()),
            (AuthorityRole::Checkpoint, shared.clone()),
        ]),
        Err(chio_core::Error::InvalidKeyId(_))
    ));
    // Each pin still works on its own and confers no authority under other roles.
    for role in [AuthorityRole::Receipt, AuthorityRole::Checkpoint] {
        let resolver = KernelKeyResolver::pinned([(role, shared.clone())])?;
        assert_eq!(resolver.resolve(role, &shared.id()), Some(shared.clone()));
        assert_eq!(
            resolver.resolve(AuthorityRole::Capability, &shared.id()),
            None
        );
    }
    Ok(())
}

#[test]
fn checkpoint_requires_its_signer_under_the_checkpoint_role() -> Result<(), String> {
    use chio_kernel_core::evidence_verify::{
        verify_checkpoint_signature, CheckpointError, CheckpointSigner,
    };

    let signer = Keypair::from_seed(&[8; 32]);
    let role = RoleSigner::new(AuthorityRole::Checkpoint, Arc::new(signer.clone()));
    let checkpoint_signer = CheckpointSigner::new(&role).map_err(|error| error.to_string())?;
    let checkpoint =
        crate::checkpoint::build_checkpoint(1, 1, 1, &[b"{}".to_vec()], checkpoint_signer)
            .map_err(|error| error.to_string())?;
    let keys = KernelKeyResolver::pinned([
        (AuthorityRole::Receipt, signer.public_key()),
        (AuthorityRole::Checkpoint, key(9)),
    ])
    .map_err(|error| error.to_string())?;
    assert!(matches!(
        verify_checkpoint_signature(&checkpoint, &keys),
        Err(CheckpointError::UntrustedSigner)
    ));
    let pinned = KernelKeyResolver::pinned([(AuthorityRole::Checkpoint, signer.public_key())])
        .map_err(|error| error.to_string())?;
    verify_checkpoint_signature(&checkpoint, &pinned).map_err(|error| error.to_string())?;
    Ok(())
}

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn authorities(receipt: u8, dispatch: u8) -> Result<KernelAuthorities, KernelAuthoritiesError> {
    let signer = |role, seed| RoleSigner::new(role, Arc::new(Keypair::from_seed(&[seed; 32])));
    KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: signer(AuthorityRole::Receipt, receipt),
            dispatch: signer(AuthorityRole::Dispatch, dispatch),
            capability: signer(AuthorityRole::Capability, 12),
            checkpoint: Some(signer(AuthorityRole::Checkpoint, 13)),
            finding_pool: Some(signer(AuthorityRole::FindingPool, 14)),
            exempt_dsse: Some(signer(AuthorityRole::ExemptDsse, 15)),
        },
        AuthorityProfile::All,
    )
}

fn assert_only_role(resolver: &KernelKeyResolver, expected: AuthorityRole, public: &PublicKey) {
    for role in AuthorityRole::ALL {
        let resolved = resolver.resolve(role, &public.id());
        if role == expected {
            assert_eq!(
                resolved.as_ref().map(PublicKey::as_bytes),
                Some(public.as_bytes()),
                "{role}"
            );
        } else {
            assert_eq!(resolved, None, "{expected} resolved under {role}");
        }
    }
}

#[test]
fn active_slots_resolve_only_under_their_configured_roles() -> TestResult {
    let active = authorities(10, 11)?;
    let resolver =
        KernelKeyResolver::from_authorities(&active, &BTreeMap::new(), &KeySet::default())?;
    for (role, seed) in [
        (AuthorityRole::Receipt, 10),
        (AuthorityRole::Dispatch, 11),
        (AuthorityRole::Capability, 12),
        (AuthorityRole::Checkpoint, 13),
        (AuthorityRole::FindingPool, 14),
        (AuthorityRole::ExemptDsse, 15),
    ] {
        let public = key(seed);
        assert_eq!(active.key_id(role), Some(public.id()));
        assert_only_role(&resolver, role, &public);
    }
    let absent = key(99).id();
    for role in AuthorityRole::ALL {
        assert_eq!(resolver.resolve(role, &absent), None, "{role}");
    }
    Ok(())
}

#[test]
fn capability_key_does_not_resolve_as_receipt() -> TestResult {
    let active = authorities(10, 11)?;
    // The active Capability key may also be explicitly trusted as an issuer.
    let issuers = KeySet::from_untrusted_keys([key(12), key(16)])?;
    let resolver = KernelKeyResolver::from_authorities(&active, &BTreeMap::new(), &issuers)?;
    for (_, issuer) in issuers.iter() {
        assert_only_role(&resolver, AuthorityRole::Capability, issuer);
    }
    Ok(())
}

#[test]
fn receipt_key_does_not_resolve_as_capability() -> TestResult {
    let active = authorities(10, 11)?;
    let issuers = KeySet::from_untrusted_keys([key(16)])?;
    let historical = BTreeMap::from([(
        AuthorityRole::Receipt,
        KeySet::from_untrusted_keys([key(17)])?,
    )]);
    let resolver = KernelKeyResolver::from_authorities(&active, &historical, &issuers)?;
    assert_only_role(&resolver, AuthorityRole::Receipt, &key(10));
    assert_only_role(&resolver, AuthorityRole::Receipt, &key(17));
    Ok(())
}

#[test]
fn own_key_in_issuer_trust_set_is_refused() -> TestResult {
    let active = authorities(10, 11)?;
    for (role, seed) in [
        (AuthorityRole::Receipt, 10),
        (AuthorityRole::Dispatch, 11),
        (AuthorityRole::Checkpoint, 13),
        (AuthorityRole::FindingPool, 14),
        (AuthorityRole::ExemptDsse, 15),
    ] {
        let issuers = KeySet::from_untrusted_keys([key(16), key(seed)])?;
        assert!(
            matches!(
                KernelKeyResolver::from_authorities(&active, &BTreeMap::new(), &issuers),
                Err(KernelAuthoritiesError::OwnKeyInTrustSet { role: rejected }) if rejected == role
            ),
            "{role}"
        );
    }
    Ok(())
}

#[test]
fn verify_only_keys_cannot_duplicate_slots_or_reassign_issuers() -> TestResult {
    let active = authorities(10, 11)?;
    let issuers = KeySet::from_untrusted_keys([key(16)])?;
    for (role, seed) in [
        (AuthorityRole::Receipt, 10),
        (AuthorityRole::Capability, 12),
        (AuthorityRole::Capability, 16),
    ] {
        let same = BTreeMap::from([(role, KeySet::from_untrusted_keys([key(seed)])?)]);
        assert!(matches!(
            KernelKeyResolver::from_authorities(&active, &same, &issuers),
            Err(KernelAuthoritiesError::InvalidResolverKeys)
        ));
        let crossed = BTreeMap::from([(
            AuthorityRole::Dispatch,
            KeySet::from_untrusted_keys([key(seed)])?,
        )]);
        assert!(matches!(
            KernelKeyResolver::from_authorities(&active, &crossed, &issuers),
            Err(KernelAuthoritiesError::KeyInTwoRoles { first, second: AuthorityRole::Dispatch }) if first == role
        ));
    }
    let retired = KeySet::from_untrusted_keys([key(17)])?;
    let conflicting = BTreeMap::from([
        (AuthorityRole::Receipt, retired.clone()),
        (AuthorityRole::Dispatch, retired),
    ]);
    assert!(matches!(
        KernelKeyResolver::from_authorities(&active, &conflicting, &issuers),
        Err(KernelAuthoritiesError::KeyInTwoRoles {
            first: AuthorityRole::Receipt,
            second: AuthorityRole::Dispatch
        })
    ));
    Ok(())
}

#[test]
fn retired_key_resolves_only_when_listed_verify_only() -> TestResult {
    let before = authorities(10, 11)?;
    let after = authorities(18, 19)?;
    let issuers = KeySet::default();
    let original = KernelKeyResolver::from_authorities(&before, &BTreeMap::new(), &issuers)?;
    let rotated = KernelKeyResolver::from_authorities(&after, &BTreeMap::new(), &issuers)?;
    let retained = BTreeMap::from([(
        AuthorityRole::Receipt,
        KeySet::from_untrusted_keys([key(10)])?,
    )]);
    let listed = KernelKeyResolver::from_authorities(&after, &retained, &issuers)?;
    assert_only_role(&original, AuthorityRole::Receipt, &key(10));
    assert_eq!(
        original.resolve(AuthorityRole::Receipt, &key(18).id()),
        None
    );
    assert_eq!(rotated.resolve(AuthorityRole::Receipt, &key(10).id()), None);
    assert_only_role(&rotated, AuthorityRole::Receipt, &key(18));
    assert_only_role(&listed, AuthorityRole::Receipt, &key(10));
    assert_only_role(&listed, AuthorityRole::Receipt, &key(18));
    assert_eq!(listed.resolve(AuthorityRole::Dispatch, &key(11).id()), None);
    Ok(())
}

#[test]
fn explicit_dispatch_pin_does_not_select_an_active_signer() -> TestResult {
    let dispatch = key(11);
    let resolver = KernelKeyResolver::pinned([(AuthorityRole::Dispatch, dispatch.clone())])?;
    assert_only_role(&resolver, AuthorityRole::Dispatch, &dispatch);
    assert_eq!(resolver.selected_dispatch(&dispatch.id()), None);
    Ok(())
}

#[test]
fn nonce_issued_before_dispatch_rotation_is_refused_after() -> TestResult {
    use crate::execution_nonce::{
        mint_execution_nonce, validate_execution_nonce, ExecutionNonceConfig, ExecutionNonceError,
        NonceBinding, EXECUTION_NONCE_SCHEMA,
    };
    use chio_core_types::crypto::{sha256_hex, verify_wrapped};

    let issuers = KeySet::default();
    let before =
        KernelAuthoritySnapshot::new(Arc::new(authorities(10, 11)?), &BTreeMap::new(), &issuers)?;
    let binding = NonceBinding {
        subject_id: key(20).id().to_hex(),
        request_id: "req-rotation".into(),
        capability_id: "cap-rotation".into(),
        tool_server: "server".into(),
        tool_name: "compute".into(),
        parameter_hash: sha256_hex(b"{}"),
    };
    let config = ExecutionNonceConfig::default();
    let original = mint_execution_nonce(&before, binding.clone(), &config, 100)?;
    validate_execution_nonce(&original, &before, &binding, 101)?;
    let old_id = before.dispatch_id();
    assert_eq!(old_id, key(11).id());

    // Rotation retains the original Dispatch key solely to verify historical evidence.
    let retained = BTreeMap::from([(
        AuthorityRole::Dispatch,
        KeySet::from_untrusted_keys([key(11)])?,
    )]);
    let after = before.next(Arc::new(authorities(10, 19)?), &retained, &issuers)?;
    assert_eq!(before.generation(), 0);
    assert_eq!(after.generation(), 1);
    let current_id = after.dispatch_id();
    assert_eq!(current_id, key(19).id());
    assert_ne!(current_id, old_id);
    let resolver = after.resolver();
    let historical = resolver
        .resolve(AuthorityRole::Dispatch, &old_id)
        .ok_or_else(|| std::io::Error::other("missing explicit historical Dispatch pin"))?;
    assert_eq!(historical, key(11));
    verify_wrapped(
        &historical,
        EXECUTION_NONCE_SCHEMA,
        &original.nonce,
        &original.signature,
    )?;
    assert_eq!(resolver.selected_dispatch(&old_id), None);
    assert_eq!(resolver.selected_dispatch(&key(10).id()), None);
    assert_eq!(resolver.selected_dispatch(&key(99).id()), None);
    assert_eq!(resolver.selected_dispatch(&current_id), Some(key(19)));
    assert_eq!(after.dispatch_key(), &key(19));
    assert!(matches!(
        validate_execution_nonce(&original, &after, &binding, 101),
        Err(ExecutionNonceError::InvalidSignature)
    ));

    // A fresh nonce for the same binding and time window requires the new key.
    let fresh = mint_execution_nonce(&after, binding.clone(), &config, 100)?;
    validate_execution_nonce(&fresh, &after, &binding, 101)?;
    assert!(matches!(
        validate_execution_nonce(&fresh, &before, &binding, 101),
        Err(ExecutionNonceError::InvalidSignature)
    ));
    assert_eq!(before.resolver().selected_dispatch(&current_id), None);
    assert_eq!(before.resolver().selected_dispatch(&old_id), Some(key(11)));
    validate_execution_nonce(&original, &before, &binding, 101)?;
    Ok(())
}
