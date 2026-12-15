//! Network consumption verifies every remote entry against the certifier
//! pins with the same check publish uses, before any policy check.

use chio_core::Keypair;

use super::*;
use crate::certify::artifact::sign_artifact;
use crate::certify::registry::test_fixtures::{
    artifact, certifier_pins, published_entry, Fallible, CHECKED_AT,
};
use crate::certify::types::CertificationRegistryEntry;
use crate::certify::verify::{certification_artifact_id, CERTIFIER_NOT_PINNED};

const TOOL_SERVER: &str = "tool-server-remote";

fn request() -> CertificationConsumptionRequest {
    CertificationConsumptionRequest {
        tool_server_id: TOOL_SERVER.to_string(),
        operator_ids: Vec::new(),
        allowed_criteria_profiles: Vec::new(),
        allowed_evidence_profiles: Vec::new(),
    }
}

fn pinned_entry() -> Fallible<CertificationRegistryEntry> {
    published_entry(artifact(TOOL_SERVER, 0)?, CHECKED_AT + 60)
}

/// Run one remote listing through consumption: the admitted id and the
/// decision it recorded.
fn consume(
    current: CertificationRegistryEntry,
) -> Fallible<(Option<String>, CertificationConsumptionPeerDecision)> {
    let mut decision = CertificationConsumptionPeerDecision {
        operator_id: "remote".to_string(),
        operator_name: None,
        registry_url: "https://remote.example".to_string(),
        accepted: false,
        metadata_valid: true,
        reasons: Vec::new(),
        resolution: None,
    };
    let resolution = CertificationResolutionResponse {
        tool_server_id: TOOL_SERVER.to_string(),
        state: CertificationResolutionState::Active,
        total_entries: 1,
        current: Some(current),
    };
    let admitted =
        admit_remote_resolution(&mut decision, resolution, &request(), &certifier_pins()?);
    Ok((admitted, decision))
}

#[test]
fn remote_entry_from_an_unpinned_key_is_refused() -> Fallible<()> {
    let mut entry = pinned_entry()?;
    entry.artifact = sign_artifact(entry.artifact.body.clone(), &Keypair::from_seed(&[82; 32]))?;
    entry.artifact_id = certification_artifact_id(&entry.artifact)?;

    let (admitted, decision) = consume(entry)?;
    assert_eq!(admitted, None);
    assert!(!decision.accepted);
    assert!(
        decision
            .reasons
            .iter()
            .any(|reason| reason.contains(CERTIFIER_NOT_PINNED)),
        "{:?}",
        decision.reasons
    );
    Ok(())
}

#[test]
fn tampered_remote_entry_is_refused() -> Fallible<()> {
    let mut entry = pinned_entry()?;
    for finding in &mut entry.artifact.body.findings {
        finding.message.push_str(" tampered");
    }
    entry.artifact_id = certification_artifact_id(&entry.artifact)?;

    let (admitted, decision) = consume(entry)?;
    assert_eq!(admitted, None);
    assert!(!decision.accepted);
    assert!(
        decision
            .reasons
            .iter()
            .any(|reason| reason.contains("signature is invalid")),
        "{:?}",
        decision.reasons
    );
    Ok(())
}

#[test]
fn pinned_valid_remote_entry_is_accepted() -> Fallible<()> {
    let entry = pinned_entry()?;
    let artifact_id = entry.artifact_id.clone();

    let (admitted, decision) = consume(entry)?;
    assert_eq!(admitted, Some(artifact_id));
    assert!(decision.accepted, "{:?}", decision.reasons);
    assert!(decision.reasons.is_empty());
    Ok(())
}
