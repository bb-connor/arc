use std::collections::{BTreeMap, BTreeSet};

use super::{
    claim_failed, require_non_empty, RiskComptrollerReport, RiskCoverageBinding, RiskFacilityState,
    RiskFacilityTransition, TransactionPassportError,
};

pub(super) fn validate_risk_facility_state(
    facility: &RiskFacilityState,
    facility_lifecycle: &[RiskFacilityTransition],
) -> Result<(), TransactionPassportError> {
    for (field, value) in [
        ("facility_id", &facility.facility_id),
        ("facility_policy_id", &facility.policy_id),
        ("facility_state", &facility.state),
        ("capital_currency", &facility.capital_currency),
        ("reserve_currency", &facility.reserve_currency),
        ("reserve_ref", &facility.reserve_ref),
    ] {
        require_non_empty(value, field)?;
    }
    if !is_supported_risk_facility_state(&facility.state) {
        return Err(claim_failed("risk facility state unsupported"));
    }
    if facility.capital_units == 0 {
        return Err(claim_failed("risk capital state missing"));
    }
    if facility.reserve_units == 0 {
        return Err(claim_failed("risk reserve state missing"));
    }
    if facility.reserve_units > facility.capital_units {
        return Err(claim_failed("risk reserve exceeds capital"));
    }
    if facility.reserve_currency != facility.capital_currency {
        return Err(claim_failed("risk reserve currency mismatch"));
    }
    if risk_facility_lifecycle_requires_replay(&facility.state) && facility_lifecycle.is_empty() {
        return Err(claim_failed("risk facility lifecycle replay missing"));
    }
    validate_risk_facility_lifecycle(facility, facility_lifecycle)?;
    Ok(())
}

fn validate_risk_facility_lifecycle(
    facility: &RiskFacilityState,
    transitions: &[RiskFacilityTransition],
) -> Result<(), TransactionPassportError> {
    if transitions.is_empty() {
        return Ok(());
    }

    let mut transition_ids = BTreeSet::new();
    let mut transitions_by_from_state = BTreeMap::new();
    for (index, transition) in transitions.iter().enumerate() {
        validate_risk_facility_transition(transition)?;
        if transition.policy_id != facility.policy_id {
            return Err(claim_failed("risk facility lifecycle policy mismatch"));
        }
        if !transition_ids.insert(transition.transition_id.as_str()) {
            return Err(claim_failed("risk facility lifecycle duplicate transition"));
        }
        if transitions_by_from_state
            .insert(transition.from_state.as_str(), index)
            .is_some()
        {
            return Err(claim_failed("risk facility lifecycle replay gap"));
        }

        if !is_supported_risk_facility_state(&transition.from_state)
            || !is_supported_risk_facility_state(&transition.to_state)
        {
            return Err(claim_failed("risk facility lifecycle state unsupported"));
        }
        if !is_allowed_risk_facility_transition(&transition.from_state, &transition.to_state) {
            return Err(claim_failed("risk facility lifecycle replay gap"));
        }
    }

    let mut current_state = "evidence_cold";
    let mut used_transition_indexes = BTreeSet::new();
    while current_state != facility.state {
        let Some(index) = transitions_by_from_state.get(current_state).copied() else {
            if !used_transition_indexes.is_empty() {
                return Err(claim_failed("risk facility lifecycle final state mismatch"));
            }
            return Err(claim_failed("risk facility lifecycle replay gap"));
        };
        if !used_transition_indexes.insert(index) {
            return Err(claim_failed("risk facility lifecycle replay gap"));
        }
        current_state = transitions[index].to_state.as_str();
    }

    if used_transition_indexes.len() != transitions.len() {
        return Err(claim_failed("risk facility lifecycle replay gap"));
    }
    Ok(())
}

fn validate_risk_facility_transition(
    transition: &RiskFacilityTransition,
) -> Result<(), TransactionPassportError> {
    for (field, value) in [
        ("facility_transition_id", &transition.transition_id),
        ("facility_transition_policy_id", &transition.policy_id),
        ("facility_transition_from_state", &transition.from_state),
        ("facility_transition_to_state", &transition.to_state),
        (
            "facility_transition_authority_receipt_ref",
            &transition.authority_receipt_ref,
        ),
        ("facility_transition_evidence_ref", &transition.evidence_ref),
    ] {
        require_non_empty(value, field)?;
    }
    Ok(())
}

fn is_supported_risk_facility_state(state: &str) -> bool {
    matches!(
        state,
        "evidence_cold"
            | "underwriting_ready"
            | "facility_granted"
            | "reserve_held"
            | "capital_allocatable"
            | "coverage_bound"
            | "claim_open"
            | "claim_decided"
            | "payout_matched"
            | "settlement_matched"
            | "reserve_controlled"
            | "closed"
    )
}

fn risk_facility_lifecycle_requires_replay(state: &str) -> bool {
    matches!(
        state,
        "coverage_bound"
            | "capital_allocatable"
            | "claim_open"
            | "claim_decided"
            | "payout_matched"
            | "settlement_matched"
            | "reserve_controlled"
            | "closed"
    )
}

fn is_allowed_risk_facility_transition(from_state: &str, to_state: &str) -> bool {
    matches!(
        (from_state, to_state),
        ("evidence_cold", "underwriting_ready")
            | ("underwriting_ready", "facility_granted")
            | ("facility_granted", "reserve_held")
            | ("reserve_held", "capital_allocatable")
            | ("reserve_held", "coverage_bound")
            | ("capital_allocatable", "coverage_bound")
            | ("coverage_bound", "claim_open")
            | ("coverage_bound", "settlement_matched")
            | ("claim_open", "claim_decided")
            | ("claim_decided", "payout_matched")
            | ("payout_matched", "settlement_matched")
            | ("settlement_matched", "reserve_controlled")
            | ("reserve_controlled", "closed")
    )
}

pub(super) fn validate_risk_coverage_binding(
    report: &RiskComptrollerReport,
    coverage: &RiskCoverageBinding,
) -> Result<(), TransactionPassportError> {
    for (field, value) in [
        ("coverage_id", &coverage.coverage_id),
        ("coverage_order_id", &coverage.order_id),
        ("coverage_subject", &coverage.subject),
        ("coverage_currency", &coverage.currency),
        ("coverage_reserve_ref", &coverage.reserve_ref),
        ("coverage_status", &coverage.status),
    ] {
        require_non_empty(value, field)?;
    }
    if coverage.order_id != report.order_id {
        return Err(claim_failed("risk coverage order mismatch"));
    }
    if coverage.subject != report.subject {
        return Err(claim_failed("risk coverage subject mismatch"));
    }
    if let Some(beneficiary_subject) = &coverage.beneficiary_subject {
        require_non_empty(beneficiary_subject, "coverage_beneficiary_subject")?;
    }
    let mut covered_claim_ids = BTreeSet::new();
    for claim_id in &coverage.covered_claim_ids {
        require_non_empty(claim_id, "coverage_covered_claim_ids")?;
        if !covered_claim_ids.insert(claim_id.as_str()) {
            return Err(claim_failed("risk coverage duplicate claim id"));
        }
    }
    if coverage.reserve_ref != report.facility.reserve_ref {
        return Err(claim_failed("risk coverage reserve mismatch"));
    }
    if coverage.currency != report.facility.reserve_currency {
        return Err(claim_failed("risk coverage currency mismatch"));
    }
    if coverage.exposure_units == 0 {
        return Err(claim_failed("risk exposure state missing"));
    }
    if coverage.exposure_units > report.facility.capital_units {
        return Err(claim_failed("risk exposure exceeds capital"));
    }
    let total_obligation_units = coverage
        .exposure_units
        .checked_add(report.facility.reserve_units)
        .ok_or_else(|| claim_failed("risk capital adequacy overflow"))?;
    if total_obligation_units > report.facility.capital_units {
        return Err(claim_failed("risk capital adequacy breach"));
    }
    if coverage.status != "bound" {
        return Err(claim_failed("risk coverage is not bound"));
    }
    if !risk_facility_state_reaches_bound_coverage(&report.facility.state) {
        return Err(claim_failed("risk facility lifecycle replay missing"));
    }
    Ok(())
}

fn risk_facility_state_reaches_bound_coverage(state: &str) -> bool {
    matches!(
        state,
        "coverage_bound"
            | "claim_open"
            | "claim_decided"
            | "payout_matched"
            | "settlement_matched"
            | "reserve_controlled"
            | "closed"
    )
}
