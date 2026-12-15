use super::*;
use crate::seed_file::SeedBinding;
use chio_core_types::Signer;

// Reuse the deterministic service fixture without touching custody storage.
const SERVICE_SEED: [u8; 32] = [9; 32];

#[test]
fn witness_loader_refuses_raw_32_byte_seed() {
    assert!(matches!(
        role_signer_from_seed(&SERVICE_SEED, AuthorityRole::KeyLogWitness),
        Err(KeyringError::StateInvariant("malformed service seed"))
    ));
}

fn unbound_hex() -> zeroize::Zeroizing<Vec<u8>> {
    let mut hex = zeroize::Zeroizing::new(Vec::with_capacity(65));
    for _ in 0..32 {
        hex.extend_from_slice(b"09");
    }
    hex
}

#[test]
fn witness_loader_refuses_unbound_hex() {
    let mut hex = unbound_hex();
    assert!(matches!(
        role_signer_from_seed(&hex, AuthorityRole::KeyLogWitness),
        Err(KeyringError::StateInvariant("malformed service seed"))
    ));
    hex.push(b'\n');
    assert!(matches!(
        role_signer_from_seed(&hex, AuthorityRole::KeyLogWitness),
        Err(KeyringError::StateInvariant("malformed service seed"))
    ));
}

#[test]
fn witness_loader_refuses_a_non_witness_binding() {
    for binding in [
        SeedBinding::Role(AuthorityRole::KeyLogAuditor),
        SeedBinding::Role(AuthorityRole::Receipt),
        SeedBinding::KeyLogBootstrap,
    ] {
        let bytes = RoleSeed::encode(binding, &SERVICE_SEED);
        assert!(matches!(
            role_signer_from_seed(&bytes, AuthorityRole::KeyLogWitness),
            Err(KeyringError::RoleRefused)
        ));
    }
}

#[test]
fn witness_loader_preserves_the_bound_identity() -> Result<()> {
    let bytes = RoleSeed::encode(
        SeedBinding::Role(AuthorityRole::KeyLogWitness),
        &SERVICE_SEED,
    );
    let expected = RoleSeed::parse(&bytes)
        .map_err(service_seed_error)?
        .key_id();
    let signer = role_signer_from_seed(&bytes, AuthorityRole::KeyLogWitness)?;
    assert_eq!(signer.role(), AuthorityRole::KeyLogWitness);
    assert_eq!(signer.public_key()?.id(), expected);
    Ok(())
}

#[test]
fn auditor_loader_refuses_raw_32_byte_seed() {
    assert!(matches!(
        role_signer_from_seed(&SERVICE_SEED, AuthorityRole::KeyLogAuditor),
        Err(KeyringError::StateInvariant("malformed service seed"))
    ));
}

#[test]
fn auditor_loader_refuses_unbound_hex() {
    let mut hex = unbound_hex();
    assert!(matches!(
        role_signer_from_seed(&hex, AuthorityRole::KeyLogAuditor),
        Err(KeyringError::StateInvariant("malformed service seed"))
    ));
    hex.push(b'\n');
    assert!(matches!(
        role_signer_from_seed(&hex, AuthorityRole::KeyLogAuditor),
        Err(KeyringError::StateInvariant("malformed service seed"))
    ));
}

#[test]
fn auditor_loader_refuses_a_non_auditor_binding() {
    for binding in [
        SeedBinding::Role(AuthorityRole::KeyLogWitness),
        SeedBinding::Role(AuthorityRole::Receipt),
        SeedBinding::KeyLogBootstrap,
    ] {
        let bytes = RoleSeed::encode(binding, &SERVICE_SEED);
        assert!(matches!(
            role_signer_from_seed(&bytes, AuthorityRole::KeyLogAuditor),
            Err(KeyringError::RoleRefused)
        ));
    }
}

#[test]
fn auditor_loader_preserves_the_bound_identity() -> Result<()> {
    let bytes = RoleSeed::encode(
        SeedBinding::Role(AuthorityRole::KeyLogAuditor),
        &SERVICE_SEED,
    );
    let expected = RoleSeed::parse(&bytes)
        .map_err(service_seed_error)?
        .key_id();
    let signer = role_signer_from_seed(&bytes, AuthorityRole::KeyLogAuditor)?;
    assert_eq!(signer.role(), AuthorityRole::KeyLogAuditor);
    assert_eq!(signer.public_key()?.id(), expected);
    Ok(())
}
