//! A check verifies only under the operator's pinned certifiers: the key
//! comes from the pins, never from the check, and only a schema registered
//! to the `Subject` role is accepted.

use chio_core::crypto::{AuthorityRole, DisjointRoleKeys};
use chio_core::Keypair;

use super::test_fixtures::{artifact, certifier_pins, Fallible, SIGNER_SEED};
use super::*;
use crate::certify::artifact::sign_artifact;
use crate::certify::verify::{verify_check_under_schema, CERTIFIER_NOT_PINNED};

/// A schema registered to the `Capability` role, not `Subject`.
const CAPABILITY_SCHEMA: &str = "chio.capability.v1";

#[test]
fn self_signed_check_from_an_unpinned_key_is_refused() -> Fallible<()> {
    let pinned = artifact("tool-server-pins", 0)?;
    let stranger = sign_artifact(pinned.body.clone(), &Keypair::from_seed(&[82; 32]))?;
    let pins = certifier_pins()?;

    let Err(error) = verify_signed_certification_check(&stranger, &pins) else {
        return Err("an unpinned certifier must be refused".into());
    };
    assert!(error.to_string().contains(CERTIFIER_NOT_PINNED), "{error}");

    let mut registry = CertificationRegistry::default();
    let Err(error) = registry.publish(stranger, &pins) else {
        return Err("publish must refuse an unpinned certifier".into());
    };
    assert!(error.to_string().contains(CERTIFIER_NOT_PINNED), "{error}");
    assert!(registry.artifacts.is_empty());
    Ok(())
}

#[test]
fn check_from_a_pinned_key_verifies_and_publishes() -> Fallible<()> {
    let check = artifact("tool-server-pins", 0)?;
    let pins = certifier_pins()?;
    verify_signed_certification_check(&check, &pins)?;

    let mut registry = CertificationRegistry::default();
    let entry = registry.publish(check.clone(), &pins)?;
    assert_eq!(entry.artifact, check);
    assert_eq!(entry.artifact_id, certification_artifact_id(&check)?);
    Ok(())
}

#[test]
fn pinned_key_under_another_role_is_refused() -> Fallible<()> {
    let check = artifact("tool-server-pins", 0)?;
    let capability_pins = DisjointRoleKeys::from_pins([(
        AuthorityRole::Capability,
        Keypair::from_seed(&[SIGNER_SEED; 32]).public_key(),
    )])?;
    let Err(error) = verify_signed_certification_check(&check, &capability_pins) else {
        return Err("a key pinned under another role must be refused".into());
    };
    assert!(error.to_string().contains(CERTIFIER_NOT_PINNED), "{error}");
    Ok(())
}

#[test]
fn schema_registered_to_another_role_is_refused() -> Fallible<()> {
    let mut check = artifact("tool-server-pins", 0)?;
    let signer = Keypair::from_seed(&[SIGNER_SEED; 32]);
    check.signature = signer.sign_wrapped(
        CAPABILITY_SCHEMA,
        &chio_core::CanonicalBytes::from_serializable(&check.body)?,
    )?;
    let Err(error) = verify_check_under_schema(&check, &certifier_pins()?, CAPABILITY_SCHEMA)
    else {
        return Err("a schema outside the Subject role must be refused".into());
    };
    assert!(
        error.to_string().contains("may not sign this schema"),
        "{error}"
    );
    Ok(())
}
