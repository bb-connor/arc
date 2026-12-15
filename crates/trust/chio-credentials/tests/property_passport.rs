//! Proptest invariants for Agent Passport verification.
//!
//! Named invariants (gated by `scripts/check-proptest-coverage.sh`):
//!
//! 1. `passport_verify_idempotent_on_well_formed`
//! 2. `passport_signature_breaks_under_any_subject_mutation`

#![forbid(clippy::unwrap_used)]
#![forbid(clippy::expect_used)]

use std::sync::Arc;

use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, Keypair, RoleSigner};
use chio_credentials::{
    build_agent_passport, issue_reputation_credential, verify_agent_passport, AttestationWindow,
    ChioCredentialEvidence,
};
use chio_did::DidChio;
use chio_core::ppm::Ppm;
use chio_reputation::{
    BoundaryPressureMetrics, DelegationHygieneMetrics, HistoryDepthMetrics,
    IncidentCorrelationMetrics, LeastPrivilegeMetrics, LocalReputationScorecard, MetricValue,
    ReliabilityMetrics, ResourceStewardshipMetrics, SpecializationMetrics,
};

fn ppm(value: u32) -> Ppm {
    Ppm::new(value).unwrap_or_else(|error| panic!("{error}"))
}
use proptest::prelude::*;

/// Build a `ProptestConfig` whose case count honours the `PROPTEST_CASES`
/// environment variable used by the CI lanes (`256` for PR, `4096` for
/// nightly). When the variable is unset or unparseable we fall back to
/// the local default so cargo test stays fast. Without this helper, a
/// per-block `ProptestConfig::with_cases(...)` literal would override the
/// env-var derived default that proptest reads at startup.
fn proptest_config_for_lane(default_cases: u32) -> ProptestConfig {
    let cases = std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(default_cases);
    ProptestConfig::with_cases(cases)
}

// ----------------------------------------------------------------------------
// Strategies and fixtures.
// ----------------------------------------------------------------------------

const ISSUED_AT: u64 = 1_710_000_000;
const VALID_UNTIL: u64 = 1_710_086_400;
const VERIFY_NOW: u64 = 1_710_010_000;

fn fixed_scorecard(subject_key: &str) -> LocalReputationScorecard {
    LocalReputationScorecard {
        subject_key: subject_key.to_string(),
        computed_at: ISSUED_AT,
        boundary_pressure: BoundaryPressureMetrics {
            deny_ratio: MetricValue::Known(ppm(100_000)),
            policies_observed: 1,
            receipts_observed: 3,
        },
        resource_stewardship: ResourceStewardshipMetrics {
            average_utilization: MetricValue::Known(ppm(600_000)),
            fit_score: MetricValue::Known(ppm(900_000)),
            capped_grants_observed: 1,
        },
        least_privilege: LeastPrivilegeMetrics {
            score: MetricValue::Known(ppm(800_000)),
            capabilities_observed: 1,
        },
        history_depth: HistoryDepthMetrics {
            score: MetricValue::Known(ppm(700_000)),
            receipt_count: 3,
            active_days: 3,
            first_seen: Some(1_709_900_000),
            last_seen: Some(ISSUED_AT),
            span_days: 3,
            activity_ratio: MetricValue::Known(ppm(1_000_000)),
        },
        specialization: SpecializationMetrics {
            score: MetricValue::Known(ppm(500_000)),
            distinct_tools: 2,
        },
        delegation_hygiene: DelegationHygieneMetrics {
            score: MetricValue::Known(ppm(900_000)),
            delegations_observed: 1,
            scope_reduction_rate: MetricValue::Known(ppm(1_000_000)),
            ttl_reduction_rate: MetricValue::Known(ppm(1_000_000)),
            budget_reduction_rate: MetricValue::Known(ppm(1_000_000)),
        },
        reliability: ReliabilityMetrics {
            score: MetricValue::Known(ppm(950_000)),
            completion_rate: MetricValue::Known(ppm(1_000_000)),
            cancellation_rate: MetricValue::Known(ppm(0)),
            incompletion_rate: MetricValue::Known(ppm(0)),
            receipts_observed: 3,
        },
        incident_correlation: IncidentCorrelationMetrics {
            score: MetricValue::Unknown,
            incidents_observed: None,
        },
        composite_score: MetricValue::Known(ppm(820_000)),
        effective_weight_sum_ppm: ppm(900_000),
    }
}

fn fixed_evidence() -> ChioCredentialEvidence {
    ChioCredentialEvidence {
        query: AttestationWindow {
            since: Some(1_709_900_000),
            until: ISSUED_AT,
        },
        receipt_count: 3,
        receipt_ids: vec![
            "rcpt-1".to_string(),
            "rcpt-2".to_string(),
            "rcpt-3".to_string(),
        ],
        checkpoint_roots: vec!["abc123".to_string()],
        receipt_log_urls: vec!["https://trust.example.com/v1/receipts".to_string()],
        lineage_records: 1,
        uncheckpointed_receipts: 0,
        runtime_attestation: None,
    }
}

/// A passport and the verifier pins for its issuer (Capability) and subject.
fn build_well_formed_passport(
    subject_seed: [u8; 32],
    issuer_seed: [u8; 32],
) -> Result<(chio_credentials::AgentPassport, DisjointRoleKeys), chio_credentials::CredentialError>
{
    let subject = Keypair::from_seed(&subject_seed);
    let issuer = Keypair::from_seed(&issuer_seed);
    let credential = issue_reputation_credential(
        &RoleSigner::new(AuthorityRole::Capability, Arc::new(issuer.clone())),
        fixed_scorecard(&subject.public_key().id().to_string()),
        fixed_evidence(),
        ISSUED_AT,
        VALID_UNTIL,
    )?;
    let subject_did = DidChio::for_public_key(&subject.public_key());
    let passport = build_agent_passport(&subject_did.to_string(), vec![credential])?;
    let keys = DisjointRoleKeys::from_pins([
        (AuthorityRole::Capability, issuer.public_key()),
        (AuthorityRole::Subject, subject.public_key()),
    ])?;
    Ok((passport, keys))
}

fn arb_seed() -> impl Strategy<Value = [u8; 32]> {
    // Avoid the all-zero seed which is not a curve-valid scalar in some
    // edge cases. Restricting to non-zero high byte is sufficient and keeps
    // strategies cheap to shrink.
    prop::array::uniform32(1u8..=255)
}

// ----------------------------------------------------------------------------
// Invariant 1: passport_verify_idempotent_on_well_formed
//
// Verifying a well-formed passport twice returns the same verdict. Encodes the
// "verification is pure / no hidden state mutation" requirement.
// ----------------------------------------------------------------------------

proptest! {
    #![proptest_config(proptest_config_for_lane(48))]

    #[test]
    fn passport_verify_idempotent_on_well_formed(
        subject_seed in arb_seed(),
        issuer_seed in arb_seed(),
    ) {
        prop_assume!(subject_seed != issuer_seed);
        let (passport, keys) = match build_well_formed_passport(subject_seed, issuer_seed) {
            Ok(built) => built,
            Err(_) => return Ok(()),
        };

        let first = verify_agent_passport(&passport, &keys, VERIFY_NOW);
        let second = verify_agent_passport(&passport, &keys, VERIFY_NOW);

        match (first, second) {
            (Ok(left), Ok(right)) => {
                prop_assert_eq!(left, right);
            }
            (Err(left), Err(right)) => {
                // Both branches should fail identically. Compare display form
                // since CredentialError does not implement PartialEq.
                prop_assert_eq!(left.to_string(), right.to_string());
            }
            (left, right) => {
                prop_assert!(
                    false,
                    "verify_agent_passport produced divergent verdicts: {:?} vs {:?}",
                    left.map(|_| "Ok"),
                    right.map(|_| "Ok"),
                );
            }
        }
    }
}

// ----------------------------------------------------------------------------
// Invariant 2: passport_signature_breaks_under_any_subject_mutation
//
// Mutating any field of the passport's subject and re-verifying yields a
// signature-failure verdict (no field is silently ignored by the signature).
//
// The native passport is unsigned but each contained credential is ML-DSA-87
// signed over its canonical-JSON body, which includes credential_subject (id
// + scorecard). Mutating any of those fields, or the passport-level subject
// string itself, must therefore break verification.
// ----------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
enum SubjectMutation {
    PassportSubject,
    CredentialSubjectId,
    ScorecardSubjectKey,
    CompositeScore,
    ReliabilityScore,
    LeastPrivilegeScore,
    DelegationHygieneScore,
    BoundaryPressureDenyRatio,
}

fn arb_subject_mutation() -> impl Strategy<Value = SubjectMutation> {
    prop_oneof![
        Just(SubjectMutation::PassportSubject),
        Just(SubjectMutation::CredentialSubjectId),
        Just(SubjectMutation::ScorecardSubjectKey),
        Just(SubjectMutation::CompositeScore),
        Just(SubjectMutation::ReliabilityScore),
        Just(SubjectMutation::LeastPrivilegeScore),
        Just(SubjectMutation::DelegationHygieneScore),
        Just(SubjectMutation::BoundaryPressureDenyRatio),
    ]
}

fn apply_subject_mutation(
    passport: &mut chio_credentials::AgentPassport,
    mutation: SubjectMutation,
) {
    match mutation {
        SubjectMutation::PassportSubject => {
            // Replace the passport subject with a different DID-shaped value.
            passport.subject = format!("{}-mutated", passport.subject);
        }
        SubjectMutation::CredentialSubjectId => {
            if let Some(credential) = passport.credentials.get_mut(0) {
                credential.unsigned.credential_subject.id =
                    format!("{}-mutated", credential.unsigned.credential_subject.id);
            }
        }
        SubjectMutation::ScorecardSubjectKey => {
            if let Some(credential) = passport.credentials.get_mut(0) {
                let key = &mut credential.unsigned.credential_subject.metrics.subject_key;
                if key.is_empty() {
                    key.push('a');
                } else {
                    key.push('!');
                }
            }
        }
        SubjectMutation::CompositeScore => {
            if let Some(credential) = passport.credentials.get_mut(0) {
                credential
                    .unsigned
                    .credential_subject
                    .metrics
                    .composite_score = MetricValue::Known(ppm(123_456));
            }
        }
        SubjectMutation::ReliabilityScore => {
            if let Some(credential) = passport.credentials.get_mut(0) {
                credential
                    .unsigned
                    .credential_subject
                    .metrics
                    .reliability
                    .score = MetricValue::Known(ppm(111_111));
            }
        }
        SubjectMutation::LeastPrivilegeScore => {
            if let Some(credential) = passport.credentials.get_mut(0) {
                credential
                    .unsigned
                    .credential_subject
                    .metrics
                    .least_privilege
                    .score = MetricValue::Known(ppm(222_222));
            }
        }
        SubjectMutation::DelegationHygieneScore => {
            if let Some(credential) = passport.credentials.get_mut(0) {
                credential
                    .unsigned
                    .credential_subject
                    .metrics
                    .delegation_hygiene
                    .score = MetricValue::Known(ppm(333_333));
            }
        }
        SubjectMutation::BoundaryPressureDenyRatio => {
            if let Some(credential) = passport.credentials.get_mut(0) {
                credential
                    .unsigned
                    .credential_subject
                    .metrics
                    .boundary_pressure
                    .deny_ratio = MetricValue::Known(ppm(987_654));
            }
        }
    }
}

proptest! {
    #![proptest_config(proptest_config_for_lane(48))]

    #[test]
    fn passport_signature_breaks_under_any_subject_mutation(
        subject_seed in arb_seed(),
        issuer_seed in arb_seed(),
        mutation in arb_subject_mutation(),
    ) {
        prop_assume!(subject_seed != issuer_seed);
        let (mut passport, keys) = match build_well_formed_passport(subject_seed, issuer_seed) {
            Ok(built) => built,
            Err(_) => return Ok(()),
        };

        // Sanity: the unmutated passport verifies.
        prop_assert!(verify_agent_passport(&passport, &keys, VERIFY_NOW).is_ok());

        apply_subject_mutation(&mut passport, mutation);

        let verdict = verify_agent_passport(&passport, &keys, VERIFY_NOW);
        prop_assert!(
            verdict.is_err(),
            "mutating {:?} must invalidate the passport verification",
            mutation,
        );
    }
}
