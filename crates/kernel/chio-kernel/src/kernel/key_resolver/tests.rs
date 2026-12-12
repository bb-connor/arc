use crate::kernel::key_resolver::KernelKeyResolver;
use chio_core::crypto::{AuthorityRole, Keypair, PublicKey, RoleKeyResolver};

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
fn repeated_entry_is_pinned_once() -> Result<(), chio_core::Error> {
    let capability = key(6);
    let resolver = KernelKeyResolver::pinned([
        (AuthorityRole::Capability, capability.clone()),
        (AuthorityRole::Capability, capability.clone()),
    ])?;
    assert_eq!(
        resolver.resolve(AuthorityRole::Capability, &capability.id()),
        Some(capability)
    );
    Ok(())
}

#[test]
fn one_key_pinned_for_two_roles_resolves_for_each_and_no_other() -> Result<(), chio_core::Error> {
    let shared = key(7);
    let resolver = KernelKeyResolver::pinned([
        (AuthorityRole::Receipt, shared.clone()),
        (AuthorityRole::Checkpoint, shared.clone()),
    ])?;
    assert_eq!(
        resolver.resolve(AuthorityRole::Receipt, &shared.id()),
        Some(shared.clone())
    );
    assert_eq!(
        resolver.resolve(AuthorityRole::Checkpoint, &shared.id()),
        Some(shared.clone())
    );
    assert_eq!(
        resolver.resolve(AuthorityRole::Capability, &shared.id()),
        None
    );
    Ok(())
}

#[test]
fn checkpoint_requires_its_signer_under_the_checkpoint_role() -> Result<(), String> {
    use chio_kernel_core::evidence_verify::{verify_checkpoint_signature, CheckpointError};

    let signer = Keypair::from_seed(&[8; 32]);
    let checkpoint = crate::checkpoint::build_checkpoint(1, 1, 1, &[b"{}".to_vec()], &signer)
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
