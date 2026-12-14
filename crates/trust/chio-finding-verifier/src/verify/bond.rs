use chio_finding::{verify_signed_market_terms, FindingBondClass};
use chio_fiscal::fee_schedule::{OpenMarketBondClass, OpenMarketBondRequirement};

use super::*;

pub(super) fn collateral_authority_failure(
    snapshot: &FindingBondSnapshot,
    trust: &FindingVerifierTrustRoots,
) -> Option<(FindingFacetResult, Option<String>)> {
    verify_authority_status(
        &*trust.keys,
        &trust.collateral_authority,
        snapshot.backing.body.issued_at,
        trust.trusted_time,
        trust.checkpoint_signer_status.as_ref(),
        "collateral authority",
    )
    .err()
    .map(|error| {
        (
            facet(
                FindingFacetKind::BondBacking,
                FindingFacetOutcome::Failed,
                error,
            ),
            None,
        )
    })
}

pub(super) fn verify_bond_requirement(
    finding: &Finding,
    finding_artifact_ref: SignedBodyRef,
    snapshot: &FindingBondSnapshot,
    trust: &FindingVerifierTrustRoots,
) -> Result<(), String> {
    let backing = &snapshot.backing.body;
    let terms = &snapshot.terms;
    let schedule = &snapshot.fee_schedule;
    let store_snapshot = &snapshot.store_snapshot.body;
    if store_snapshot.bond_ref != finding.bond_ref {
        return Err("collateral store snapshot resolves a different Finding bond_ref".to_string());
    }
    // The seller pin comes from the collateral-signed backing, never from
    // the terms themselves.
    verify_signed_market_terms(terms, &backing.seller, &*trust.keys)
        .map_err(|error| format!("market terms envelope rejected: {error}"))?;
    let terms_ref = terms
        .body_ref()
        .map_err(|error| format!("market terms reference rejected: {error}"))?;
    if terms_ref != backing.terms_ref {
        return Err("backing allocation names different market terms".to_string());
    }
    if terms.body.finding_id != finding.finding_id
        || terms.body.finding_artifact_ref != finding_artifact_ref
        || terms.body.listing_id != backing.listing_id
        || terms.body.seller != backing.seller
        || terms.body.verifier_profile_ref != backing.profile_ref
    {
        return Err("market terms do not bind the evaluated backing constituents".to_string());
    }
    if terms.body.issued_at > backing.issued_at || trust.trusted_time >= terms.body.expires_at {
        return Err("market terms are not active for the backing evaluation".to_string());
    }
    if trust.fee_schedule_authorities.is_empty()
        || !trust.fee_schedule_authorities.contains(&schedule.signer)
    {
        return Err("fee schedule signer is not deployment-pinned".to_string());
    }
    verify_pinned_envelope(
        schedule,
        &schedule.signer,
        "finding_fee_schedule",
        &*trust.keys,
    )
    .map_err(|error| format!("fee schedule envelope rejected: {error}"))?;
    schedule
        .body
        .validate()
        .map_err(|error| format!("fee schedule body rejected: {error}"))?;
    let schedule_ref = schedule
        .body_ref()
        .map_err(|error| format!("fee schedule reference rejected: {error}"))?;
    if schedule_ref != backing.fee_schedule_ref {
        return Err("backing allocation names a different fee schedule".to_string());
    }
    if schedule.body.issued_at > backing.issued_at
        || schedule
            .body
            .expires_at
            .is_some_and(|expires_at| trust.trusted_time >= expires_at)
    {
        return Err("fee schedule is not active for the backing evaluation".to_string());
    }

    let requirement = resolve_requirement(
        &schedule.body.bond_requirements,
        &backing.fee_requirement_sha256,
    )?;
    if requirement.bond_class != OpenMarketBondClass::Listing
        || backing.bond_class != FindingBondClass::Listing
    {
        return Err("backing allocation does not satisfy the Listing bond class".to_string());
    }
    if !requirement.slashable {
        return Err("referenced Listing bond requirement is not slashable".to_string());
    }
    let stake = &terms.body.backing_requirement.base_finding_stake;
    let exposure = &terms.body.backing_requirement.maximum_sale_exposure;
    if exposure != &backing.maximum_sale_exposure {
        return Err("backing allocation does not match the terms sale exposure".to_string());
    }
    if requirement.required_amount.currency != stake.currency
        || stake.currency != exposure.currency
        || exposure.currency != backing.locked_amount.currency
    {
        return Err("backing allocation currency differs from its requirement".to_string());
    }
    let promised_backing = terms
        .body
        .backing_requirement
        .required_backing_units()
        .map_err(|error| format!("market terms backing size rejected: {error}"))?;
    if requirement.required_amount.units < promised_backing {
        return Err("Listing requirement does not cover base stake plus sale exposure".to_string());
    }
    if backing.locked_amount.units < promised_backing {
        return Err("locked allocation does not cover base stake plus sale exposure".to_string());
    }
    Ok(())
}

fn resolve_requirement<'a>(
    requirements: &'a [OpenMarketBondRequirement],
    required_sha256: &str,
) -> Result<&'a OpenMarketBondRequirement, String> {
    let mut resolved = None;
    for requirement in requirements {
        let bytes = canonical_json_bytes(requirement)
            .map_err(|error| format!("fee requirement canonicalization failed: {error}"))?;
        if sha256_hex(&bytes) == required_sha256 {
            if resolved.is_some() {
                return Err("fee schedule resolves the requirement digest ambiguously".to_string());
            }
            resolved = Some(requirement);
        }
    }
    resolved.ok_or_else(|| "fee schedule does not resolve the backing requirement".to_string())
}
