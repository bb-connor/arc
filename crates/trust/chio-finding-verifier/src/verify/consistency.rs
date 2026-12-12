use super::{
    facet, CostFacetOutcome, Finding, FindingEvidenceClass, FindingFacetKind, FindingFacetOutcome,
    FindingFacetResult, FindingGuaranteeClass,
};

pub(super) fn cost_facet(kind: FindingFacetKind, outcome: &CostFacetOutcome) -> FindingFacetResult {
    match outcome {
        CostFacetOutcome::Verified { accounted_units } => facet(
            kind,
            FindingFacetOutcome::Verified,
            format!("kernel-accounted floor established: {accounted_units} units"),
        ),
        CostFacetOutcome::Unavailable { reason } => {
            facet(kind, FindingFacetOutcome::Unavailable, *reason)
        }
        CostFacetOutcome::Failed { reason } => {
            facet(kind, FindingFacetOutcome::Failed, reason.clone())
        }
    }
}

pub(super) fn evaluate_guarantee_consistency(
    finding: &Finding,
    artifact_ok: bool,
    facets: &[FindingFacetResult],
) -> FindingFacetResult {
    if !artifact_ok {
        return facet(
            FindingFacetKind::GuaranteeConsistency,
            FindingFacetOutcome::Failed,
            "artifact integrity failed",
        );
    }
    let outcome_of = |kind: FindingFacetKind| {
        facets
            .iter()
            .find(|result| result.facet == kind)
            .map(|result| result.outcome)
    };
    // A deterministic-replay guarantee is consistent only when the recipe
    // facet verified; a verified evidence class is consistent only when
    // receipts and membership verified. Weaker claims are consistent by
    // construction; nothing upgrades.
    if finding.guarantee_class == FindingGuaranteeClass::DeterministicReplay
        && outcome_of(FindingFacetKind::RecipeBinding) != Some(FindingFacetOutcome::Verified)
    {
        return facet(
            FindingFacetKind::GuaranteeConsistency,
            FindingFacetOutcome::Failed,
            "deterministic_replay claimed without a verified recipe binding",
        );
    }
    // A metered_attested guarantee needs receipt and membership backing plus
    // a kernel-accounted cost floor, or the strongest guarantee is cheapest.
    if finding.guarantee_class == FindingGuaranteeClass::MeteredAttested
        && (outcome_of(FindingFacetKind::ReceiptAuthenticity)
            != Some(FindingFacetOutcome::Verified)
            || outcome_of(FindingFacetKind::CheckpointMembership)
                != Some(FindingFacetOutcome::Verified)
            || outcome_of(FindingFacetKind::MeteredExposureBacking)
                != Some(FindingFacetOutcome::Verified))
    {
        return facet(
            FindingFacetKind::GuaranteeConsistency,
            FindingFacetOutcome::Failed,
            "metered_attested claimed without verified receipts, membership, and metered exposure",
        );
    }
    // Observed and verified evidence classes both assert that the
    // referenced receipts are real and checkpointed; only asserted is
    // free.
    if matches!(
        finding.evidence_class,
        FindingEvidenceClass::Verified | FindingEvidenceClass::Observed
    ) && (outcome_of(FindingFacetKind::ReceiptAuthenticity)
        != Some(FindingFacetOutcome::Verified)
        || outcome_of(FindingFacetKind::CheckpointMembership)
            != Some(FindingFacetOutcome::Verified))
    {
        return facet(
            FindingFacetKind::GuaranteeConsistency,
            FindingFacetOutcome::Failed,
            "evidence class claims receipts that are not verified and checkpoint-bound",
        );
    }
    // A positively failed facet is never consistent, whatever it is.
    if facets
        .iter()
        .any(|result| result.outcome == FindingFacetOutcome::Failed)
    {
        return facet(
            FindingFacetKind::GuaranteeConsistency,
            FindingFacetOutcome::Failed,
            "at least one evaluated facet failed",
        );
    }
    facet(
        FindingFacetKind::GuaranteeConsistency,
        FindingFacetOutcome::Verified,
        "claims are consistent with the evaluated facets",
    )
}
