use chio_core_types::capability::scope::MonetaryAmount;
use chio_core_types::crypto::{AuthorityRole, DisjointRoleKeys, Keypair, RoleSigner};
use chio_core_types::receipt::lineage::{SignedExportEnvelope, SignedExportPayload};
use chio_core_types::Error;
use chio_credit::{
    CapitalBookQuery, CapitalBookSourceKind, CapitalExecutionAuthorityStep,
    CapitalExecutionInstructionAction, CapitalExecutionInstructionArtifact,
    CapitalExecutionInstructionSupportBoundary, CapitalExecutionIntendedState,
    CapitalExecutionRail, CapitalExecutionRailKind, CapitalExecutionReconciledState,
    CapitalExecutionRole, CapitalExecutionWindow, CreditBondArtifact, CreditBondDisposition,
    CreditBondLifecycleState, CreditBondPrerequisites, CreditBondReport, CreditBondSupportBoundary,
    CreditBondTerms, CreditFacilityCapitalSource, CreditScorecardBand, CreditScorecardConfidence,
    CreditScorecardProbationStatus, CreditScorecardReport, CreditScorecardReputationContext,
    CreditScorecardSummary, CreditScorecardSupportBoundary, ExposureLedgerCurrencyPosition,
    ExposureLedgerQuery, ExposureLedgerSummary, SignedCapitalExecutionInstruction,
    SignedCreditBond, SignedCreditScorecardReport, TrustedCapitalAuthority,
    CAPITAL_EXECUTION_INSTRUCTION_ARTIFACT_SCHEMA, CREDIT_BOND_ARTIFACT_SCHEMA,
    CREDIT_BOND_REPORT_SCHEMA, CREDIT_SCORECARD_SCHEMA,
};
use std::sync::Arc;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn check_roles<T>(
    body: T,
    sign: fn(T, &RoleSigner) -> chio_core_types::Result<SignedExportEnvelope<T>>,
    required: AuthorityRole,
    refused: AuthorityRole,
) -> TestResult
where
    T: SignedExportPayload + Clone + PartialEq + std::fmt::Debug,
{
    let issuer = Keypair::generate();
    let other = Keypair::generate();
    let expected = issuer.public_key().id();
    let pins = DisjointRoleKeys::from_pins([
        (required, issuer.public_key()),
        (refused, other.public_key()),
    ])?;

    let signer = RoleSigner::new(required, Arc::new(issuer));
    let verified = sign(body.clone(), &signer)?.verify(&pins)?;
    assert_eq!(verified.signer(), &expected);
    assert_eq!(verified.body(), &body);

    let wrong = RoleSigner::new(refused, Arc::new(other));
    assert!(matches!(
        sign(body, &wrong),
        Err(Error::RoleRefusedSchema { role }) if role == refused
    ));
    Ok(())
}

fn usd(units: u64) -> MonetaryAmount {
    MonetaryAmount {
        units,
        currency: "USD".into(),
    }
}

fn filters() -> ExposureLedgerQuery {
    ExposureLedgerQuery {
        agent_subject: Some("subject-1".into()),
        ..ExposureLedgerQuery::default()
    }
}

fn scorecard_summary() -> CreditScorecardSummary {
    CreditScorecardSummary {
        matching_receipts: 1,
        returned_receipts: 1,
        matching_decisions: 0,
        returned_decisions: 0,
        currencies: vec!["USD".into()],
        mixed_currency_book: false,
        confidence: CreditScorecardConfidence::High,
        band: CreditScorecardBand::Prime,
        overall_score_ppm: chio_reputation::Ppm::from_const(950_000),
        anomaly_count: 0,
        probationary: false,
    }
}

#[test]
fn credit_scorecard_signed_by_a_subject_key_is_refused() -> TestResult {
    let body = CreditScorecardReport {
        schema: CREDIT_SCORECARD_SCHEMA.into(),
        generated_at: 10,
        filters: filters(),
        support_boundary: CreditScorecardSupportBoundary::default(),
        summary: scorecard_summary(),
        reputation: CreditScorecardReputationContext {
            effective_score_ppm: chio_reputation::Ppm::from_const(950_000),
            probationary: false,
            resolved_tier: None,
            imported_signal_count: 0,
            accepted_imported_signal_count: 0,
        },
        positions: vec![ExposureLedgerCurrencyPosition {
            currency: "USD".into(),
            governed_max_exposure_units: 4_000,
            reserved_units: 0,
            settled_units: 4_000,
            pending_units: 0,
            failed_units: 0,
            provisional_loss_units: 0,
            recovered_units: 0,
            quoted_premium_units: 0,
            active_quoted_premium_units: 0,
        }],
        probation: CreditScorecardProbationStatus {
            probationary: false,
            reasons: Vec::new(),
            receipt_count: 1,
            span_days: 1,
            target_receipt_count: 1,
            target_span_days: 1,
        },
        dimensions: Vec::new(),
        anomalies: Vec::new(),
    };
    check_roles(
        body,
        SignedCreditScorecardReport::sign,
        AuthorityRole::TrustServiceAttestation,
        AuthorityRole::Subject,
    )
}

#[test]
fn credit_bond_signed_by_capability_is_refused() -> TestResult {
    let body = CreditBondArtifact {
        schema: CREDIT_BOND_ARTIFACT_SCHEMA.into(),
        bond_id: "cbd-1".into(),
        issued_at: 10,
        expires_at: 20,
        lifecycle_state: CreditBondLifecycleState::Active,
        supersedes_bond_id: None,
        report: CreditBondReport {
            schema: CREDIT_BOND_REPORT_SCHEMA.into(),
            generated_at: 10,
            filters: filters(),
            exposure: ExposureLedgerSummary {
                matching_receipts: 1,
                returned_receipts: 1,
                matching_decisions: 0,
                returned_decisions: 0,
                active_decisions: 0,
                superseded_decisions: 0,
                actionable_receipts: 0,
                pending_settlement_receipts: 0,
                failed_settlement_receipts: 0,
                currencies: vec!["USD".into()],
                mixed_currency_book: false,
                truncated_receipts: false,
                truncated_decisions: false,
            },
            scorecard: scorecard_summary(),
            disposition: CreditBondDisposition::Hold,
            prerequisites: CreditBondPrerequisites {
                active_facility_required: false,
                active_facility_met: true,
                runtime_assurance_met: true,
                certification_required: false,
                certification_met: true,
                currency_coherent: true,
            },
            support_boundary: CreditBondSupportBoundary::default(),
            latest_facility_id: Some("cfd-1".into()),
            terms: Some(CreditBondTerms {
                facility_id: "cfd-1".into(),
                credit_limit: usd(4_000),
                collateral_amount: usd(400),
                reserve_requirement_amount: usd(400),
                outstanding_exposure_amount: usd(0),
                reserve_ratio_bps: 1_000,
                coverage_ratio_bps: 10_000,
                capital_source: CreditFacilityCapitalSource::OperatorInternal,
            }),
            findings: Vec::new(),
        },
    };
    check_roles(
        body,
        SignedCreditBond::sign,
        AuthorityRole::TrustServiceAttestation,
        AuthorityRole::Capability,
    )
}

#[test]
fn capital_instruction_signed_by_trust_service_attestation_is_refused() -> TestResult {
    let treasury = Keypair::generate();
    let custodian = Keypair::generate();
    let trust = TrustedCapitalAuthority::new(vec![treasury.public_key(), custodian.public_key()])?;
    let approval = |role, key: &Keypair| {
        CapitalExecutionAuthorityStep::signed(
            role,
            &key.public_key().id(),
            &RoleSigner::new(AuthorityRole::Subject, Arc::new(key.clone())),
            9,
            20,
            None,
        )
    };
    let body = CapitalExecutionInstructionArtifact {
        schema: CAPITAL_EXECUTION_INSTRUCTION_ARTIFACT_SCHEMA.into(),
        instruction_id: "cei-1".into(),
        issued_at: 10,
        query: CapitalBookQuery {
            agent_subject: Some("subject-1".into()),
            ..CapitalBookQuery::default()
        },
        subject_key: "subject-1".into(),
        source_id: "capital-source:bond:cbd-1".into(),
        source_kind: CapitalBookSourceKind::ReserveBook,
        governed_receipt_id: None,
        completion_flow_row_id: None,
        action: CapitalExecutionInstructionAction::LockReserve,
        owner_role: CapitalExecutionRole::OperatorTreasury,
        counterparty_role: CapitalExecutionRole::AgentCounterparty,
        counterparty_id: "subject-1".into(),
        amount: Some(usd(400)),
        authority_chain: vec![
            approval(CapitalExecutionRole::OperatorTreasury, &treasury)?,
            approval(CapitalExecutionRole::Custodian, &custodian)?,
        ],
        execution_window: CapitalExecutionWindow {
            not_before: 10,
            not_after: 20,
        },
        rail: CapitalExecutionRail {
            kind: CapitalExecutionRailKind::Manual,
            rail_id: "rail-1".into(),
            custody_provider_id: custodian.public_key().id().to_hex(),
            source_account_ref: Some("reserve-main".into()),
            destination_account_ref: None,
            jurisdiction: None,
        },
        intended_state: CapitalExecutionIntendedState::PendingExecution,
        reconciled_state: CapitalExecutionReconciledState::NotObserved,
        related_instruction_id: None,
        observed_execution: None,
        support_boundary: CapitalExecutionInstructionSupportBoundary::default(),
        evidence_refs: Vec::new(),
        description: "lock reserve".into(),
    };
    body.validate()?;
    trust.verify_chain(&body.authority_chain)?;
    check_roles(
        body,
        SignedCapitalExecutionInstruction::sign,
        AuthorityRole::Capability,
        AuthorityRole::TrustServiceAttestation,
    )
}
