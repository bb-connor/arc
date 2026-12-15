//! A certification's registry id is its signed-body reference: signing the
//! same check body again keeps the id, and publishing it again returns the
//! existing entry instead of superseding it.

use chio_core::Keypair;

use super::test_fixtures::{artifact, certifier_pins, resigned, Fallible};
use super::*;
use crate::certify::artifact::sign_artifact;

#[test]
fn resigned_check_keeps_its_id_and_publishes_once() -> Fallible<()> {
    let first = artifact("tool-server-identity", 0)?;
    let second = resigned(&first)?;
    assert_eq!(first.body, second.body);
    assert_ne!(first.signature, second.signature);
    assert_eq!(
        certification_artifact_id(&first)?,
        certification_artifact_id(&second)?
    );

    let pins = certifier_pins()?;
    let mut registry = CertificationRegistry::default();
    let published = registry.publish(first.clone(), &pins)?;
    let republished = registry.publish(second, &pins)?;
    assert_eq!(republished, published);
    assert_eq!(republished.artifact, first);
    assert_eq!(registry.artifacts.len(), 1);
    assert_eq!(
        registry
            .get(&published.artifact_id)
            .map(|entry| entry.status),
        Some(CertificationRegistryState::Active)
    );
    Ok(())
}

#[test]
fn different_body_or_signer_gets_a_different_id() -> Fallible<()> {
    let check = artifact("tool-server-identity", 0)?;
    let other_body = artifact("tool-server-identity", 1)?;
    let other_signer = sign_artifact(check.body.clone(), &Keypair::from_seed(&[82; 32]))?;
    let id = certification_artifact_id(&check)?;
    assert_ne!(id, certification_artifact_id(&other_body)?);
    assert_ne!(id, certification_artifact_id(&other_signer)?);
    Ok(())
}
