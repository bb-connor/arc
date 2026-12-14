//! Authentication of the committed draw behind a bondless venue audit.

use chio_finding::{
    audit_epoch_precommitment_sha256, verify_signed_audit_epoch,
    verify_signed_audit_round_authorization, FindingChallenge, FindingChallengeAuthorization,
};
use chio_open_market::finding_audit::select_audit_targets;

use crate::input::{
    FindingChallengeEvaluationInput, FindingChallengeInadmissible,
    FindingVenueAuditSelectionEvidence,
};

pub(crate) fn require_venue_audit_selection(
    input: &FindingChallengeEvaluationInput<'_>,
    challenge: &FindingChallenge,
) -> Result<(), FindingChallengeInadmissible> {
    let FindingChallengeAuthorization::VenueAudit(audit) = &challenge.authorization else {
        if input.venue_audit_selection.is_some() {
            return Err(
                FindingChallengeInadmissible::VenueAuditSelectionNotEstablished(
                    "buyer submission carried audit evidence",
                ),
            );
        }
        return Ok(());
    };
    let evidence = input.venue_audit_selection.as_ref().ok_or(
        FindingChallengeInadmissible::VenueAuditSelectionNotEstablished("round evidence absent"),
    )?;
    require_exact_round(input, challenge, audit, evidence)
}

fn require_exact_round(
    input: &FindingChallengeEvaluationInput<'_>,
    challenge: &FindingChallenge,
    audit: &chio_finding::FindingVenueAuditAuthorization,
    evidence: &FindingVenueAuditSelectionEvidence<'_>,
) -> Result<(), FindingChallengeInadmissible> {
    let reject = FindingChallengeInadmissible::VenueAuditSelectionNotEstablished;
    if evidence.pinned_governance_authority != input.governance_authority
        || evidence.pinned_randomness_witness != input.pinned_audit_randomness_witness
    {
        return Err(reject("audit trust roots"));
    }
    let epoch = &evidence.epoch.statement.body;
    if epoch.fee_schedule_ref != input.pinned_admission_fee_schedule_ref {
        return Err(reject("fee_schedule_ref"));
    }
    let epoch_ref = evidence
        .epoch
        .statement
        .body_ref()
        .map_err(|_| reject("epoch reference"))?;
    if epoch_ref != audit.audit_epoch_ref {
        return Err(reject("audit_epoch_ref"));
    }
    verify_signed_audit_epoch(
        evidence.epoch,
        input.pinned_audit_authority,
        evidence.pinned_randomness_witness,
        input.keys,
    )
    .map_err(|_| reject("epoch signature"))?;
    let authorization_ref = evidence
        .authorization
        .body_ref()
        .map_err(|_| reject("authorization reference"))?;
    if authorization_ref != audit.authorization_ref || authorization_ref != epoch.authorization_ref
    {
        return Err(reject("authorization_ref"));
    }
    verify_signed_audit_round_authorization(
        evidence.authorization,
        evidence.pinned_governance_authority,
        input.keys,
    )
    .map_err(|_| reject("authorization signature"))?;
    evidence
        .authorization
        .body
        .validate()
        .map_err(|_| reject("authorization body"))?;
    if evidence.authorization.body.authorized_at > epoch.committed_at
        || evidence.authorization.body.expires_at <= epoch.committed_at
        || evidence.authorization.body.epoch_precommitment_sha256
            != audit_epoch_precommitment_sha256(epoch).map_err(|_| reject("epoch precommitment"))?
        || challenge.filed_at <= epoch.committed_at
    {
        return Err(reject("authorization epoch"));
    }
    let selection = select_audit_targets(
        evidence.epoch,
        input.pinned_audit_authority,
        evidence.pinned_randomness_witness,
        input.keys,
        evidence.revealed_seed,
        evidence.eligible,
    )
    .map_err(|_| reject("committed draw"))?;
    let drawn = selection
        .iter()
        .find(|target| {
            target.finding_id == challenge.finding_id && target.listing_id == challenge.listing_id
        })
        .ok_or(reject("selection"))?;
    if drawn.draw != audit.selection_digest {
        return Err(reject("selection_digest"));
    }
    Ok(())
}
