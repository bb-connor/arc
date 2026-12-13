//! Exercise the flat crypto API from outside the facade.
use std::sync::Arc;

use chio_core::capability::token::{CapabilityToken, CapabilityTokenBody, CHIO_CAPABILITY_SCHEMA};
use chio_core::crypto::{ensure_schema_role, DisjointRoleKeys};
use chio_core::{
    sign_wrapped_bytes, verify_wrapped_bytes, AuthorityRole, CanonicalBytes, Error, KeyId,
    KeyResolver, KeySet, Keypair, RoleKeyResolver, RoleSigner, Signer,
};

#[test]
fn facade_signs_canonical_capability_bytes_only_for_the_capability_role() -> Result<(), Error> {
    let issuer = Keypair::generate();
    let pinned = issuer.public_key();
    let policy = DisjointRoleKeys::from_pins([(AuthorityRole::Capability, pinned.clone())])?;
    let signer = RoleSigner::new(AuthorityRole::Capability, Arc::new(issuer));
    let token = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "facade-capability".into(),
            issuer: signer.public_key()?.id(),
            subject: Keypair::generate().public_key().id(),
            scope: Default::default(),
            issued_at: 100,
            expires_at: 200,
            delegation_chain: Vec::new(),
            aggregate_invocation_budget: None,
        },
        &signer,
    )?;
    let body = CanonicalBytes::from_serializable(&token.signing_body())?;
    let outcome = sign_wrapped_bytes(&signer, CHIO_CAPABILITY_SCHEMA, &body)?;
    ensure_schema_role(CHIO_CAPABILITY_SCHEMA, AuthorityRole::Capability)?;
    let id: KeyId = token.issuer;
    assert_eq!(
        policy.resolve(AuthorityRole::Capability, &id).as_ref(),
        Some(&pinned)
    );
    assert_eq!(outcome.public_key, pinned);
    verify_wrapped_bytes(&pinned, CHIO_CAPABILITY_SCHEMA, &body, &outcome.signature)?;

    let receipt = RoleSigner::new(AuthorityRole::Receipt, Arc::new(Keypair::generate()));
    assert!(matches!(
        sign_wrapped_bytes(&receipt, CHIO_CAPABILITY_SCHEMA, &body),
        Err(Error::RoleRefusedSchema {
            role: AuthorityRole::Receipt
        })
    ));
    Ok(())
}

#[test]
fn facade_key_table_cannot_supply_a_missing_role_pin() -> Result<(), Error> {
    let carried = Keypair::generate().public_key();
    let id = carried.id();
    let keys = KeySet::from_untrusted_keys([carried.clone()])?;
    assert_eq!(keys.resolve(&id), Some(carried.clone()));
    let policy = DisjointRoleKeys::from_pins([(AuthorityRole::Receipt, carried.clone())])?;
    assert_eq!(policy.resolve(AuthorityRole::Receipt, &id), Some(carried));
    assert_eq!(policy.resolve(AuthorityRole::Capability, &id), None);
    Ok(())
}
