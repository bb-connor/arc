use super::super::SignedCagePolicyLaunchFactory;
use super::*;
use chio_core::Keypair;

fn keys() -> [KeyId; 3] {
    [95, 96, 97].map(|n| Keypair::from_seed(&[n; 32]).public_key().id())
}

fn select(ids: [KeyId; 3]) -> impl Fn(AuthorityRole) -> Option<KeyId> {
    move |role| match role {
        AuthorityRole::Receipt => Some(ids[0]),
        AuthorityRole::Dispatch => Some(ids[1]),
        AuthorityRole::Capability => Some(ids[2]),
        _ => None,
    }
}

#[test]
fn strict_wrap_binds_operator_server_and_exact_signed_body() -> Result<(), CliError> {
    let (manifest, _, pin, bytes) = SignedCagePolicyLaunchFactory::signed_route_fixture(10_000);
    let server = &manifest.server_id;
    let checked = admit(&bytes, &pin, server, select(keys()))?;
    assert_eq!(&checked.signed_manifest.manifest.server_id, server);
    assert_eq!(checked.limits.launch_timeout_ms, 10_000);
    let (_, _, _, reissued) = SignedCagePolicyLaunchFactory::signed_route_fixture(10_000);
    let second = admit(&reissued, &pin, server, select(keys()))?;
    assert_eq!(wire::body_digest(&checked)?, wire::body_digest(&second)?);
    assert!(admit(&bytes, &pin, "unrelated", select(keys())).is_err());
    let other = Keypair::from_seed(&[21; 32]).public_key();
    assert!(admit(&bytes, &other, server, select(keys())).is_err());
    let mut tampered = bytes;
    tampered.push(b' ');
    assert!(admit(&tampered, &pin, server, select(keys())).is_err());
    Ok(())
}

#[test]
fn strict_wrap_keeps_kernel_slots_separate_from_every_cage_pin() -> Result<(), CliError> {
    let (manifest, _, pin, bytes) = SignedCagePolicyLaunchFactory::signed_route_fixture(10_000);
    let server = &manifest.server_id;
    let policy = admit(&bytes, &pin, server, select(keys()))?;
    let receipt = PublicKey::from_text(&policy.receipt.trusted_signer_public_key)?;
    let migration = &policy.enterprise_migration.trusted_transition_signers;
    assert!(!migration.is_empty());
    for id in [pin.id(), policy.registered_public_key.id(), receipt.id()]
        .into_iter()
        .chain(migration.iter().map(PublicKey::id))
    {
        for index in 0..3 {
            let mut slots = keys();
            slots[index] = id;
            assert!(admit(&bytes, &pin, server, select(slots)).is_err());
        }
    }
    Ok(())
}

#[test]
fn strict_wrap_rejects_incomplete_or_repeated_installations() {
    let (manifest, _, pin, bytes) = SignedCagePolicyLaunchFactory::signed_route_fixture(10_000);
    let server = &manifest.server_id;
    let slots = keys();
    for index in 0..3 {
        let mut repeated = slots;
        repeated[index] = slots[(index + 1) % 3];
        assert!(admit(&bytes, &pin, server, select(repeated)).is_err());
        let missing = |role| select(slots)(role).filter(|id| *id != slots[index]);
        assert!(admit(&bytes, &pin, server, missing).is_err());
    }
}
