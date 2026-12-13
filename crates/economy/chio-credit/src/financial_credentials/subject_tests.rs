use super::*;
use crate::financial_credentials as financial;
use crate::{
    CreditScorecardReport, ExposureLedgerDecisionEntry, ExposureLedgerReceiptEntry,
    SignedCreditScorecardReport, CREDIT_SCORECARD_SCHEMA,
};
use FinancialCredentialFamilyV1::{CreditScorecard, ExposureHistory};
use FinancialCredentialProjectionError::{
    InvalidSourceAttestationBinding, InvalidSourceSignature, InvalidSourceSubject,
};

fn did(seed: u8) -> String {
    chio_did::DidChio::for_public_key(&Keypair::from_seed(&[seed; 32]).public_key()).to_string()
}

fn decision(id: &str, subject: Option<&str>) -> ExposureLedgerDecisionEntry {
    ExposureLedgerDecisionEntry {
        decision_id: id.into(),
        issued_at: 150,
        capability_id: None,
        agent_subject: subject.map(str::to_owned),
        tool_server: None,
        tool_name: None,
        outcome: crate::UnderwritingDecisionOutcome::Approve,
        lifecycle_state: crate::UnderwritingDecisionLifecycleState::Active,
        review_state: crate::UnderwritingReviewState::Approved,
        risk_class: crate::UnderwritingRiskClass::Baseline,
        supersedes_decision_id: None,
        quoted_premium_amount: None,
        evidence_refs: vec![],
    }
}

// Sign deliberately invalid inputs independently of the public member builders.
fn submitted_member(
    query_key: FinancialSourceQueryKeyV1,
    schema: &str,
    row: &impl serde::Serialize,
    signer: &Keypair,
) -> TestResult<SignedFinancialSourceMemberV1> {
    Ok(SignedFinancialSourceMemberV1::sign(
        FinancialSourceMemberBodyV1 {
            schema: FINANCIAL_SOURCE_MEMBER_SCHEMA_V1.into(),
            query_key,
            artifact_schema: schema.into(),
            canonical_artifact: financial::canonical_json_string(row)?,
        },
        signer,
    )?)
}

#[test]
fn credential_subjects_require_exact_did_text() -> TestResult {
    let signer = Keypair::from_seed(&[21; 32]);
    let subject = did(22);
    assert_eq!(financial::source_subject_did(Some(&subject))?, subject);
    for invalid in [
        String::new(),
        "subject-credit-1".into(),
        "ab".repeat(32),
        subject[9..].to_owned(),
        signer.public_key().to_text(),
        format!("did:chio:{}", "AB".repeat(32)),
        format!(" {subject}"),
        format!("{subject}\n"),
        format!("{subject}#key-1"),
        format!("{subject}?x"),
        format!("{subject}0"),
        subject[..72].to_owned(),
    ]
    .iter()
    .map(|text| Some(text.as_str()))
    .chain([None])
    {
        let row = decision("d", invalid);
        assert_eq!(
            financial::source_subject_did(invalid),
            Err(InvalidSourceSubject)
        );
        assert!(matches!(
            financial::sign_exposure_decision_financial_source_member(
                ExposureHistory,
                &row,
                &signer
            ),
            Err(InvalidSourceSubject)
        ));
        let member = submitted_member(
            FinancialSourceQueryKeyV1 {
                source_family: ExposureHistory,
                subject: subject.clone(),
                occurred_at: row.issued_at,
                artifact_id: row.decision_id.clone(),
            },
            financial::EXPOSURE_DECISION_MEMBER_SCHEMA_V1,
            &row,
            &signer,
        )?;
        assert_eq!(
            inspect_financial_source_member(&member, ExposureHistory, &signer.public_key()),
            Err(InvalidSourceSubject)
        );
    }
    Ok(())
}

#[test]
fn signed_flattened_receipt_cannot_exclude_lineage_fallback() -> TestResult {
    let signer = Keypair::from_seed(&[21; 32]);
    let subject = did(22);
    for family in [CreditScorecard, ExposureHistory] {
        for subject_key in [Some(subject.clone()), None] {
            let row = ExposureLedgerReceiptEntry {
                receipt_id: "receipt".into(),
                timestamp: 150,
                capability_id: "cap".into(),
                subject_key,
                issuer_key: Some(did(23)),
                tool_server: "server".into(),
                tool_name: "tool".into(),
                decision: crate::Decision::Allow,
                settlement_status: crate::SettlementStatus::NotApplicable,
                action_required: false,
                governed_max_amount: None,
                financial_amount: None,
                reserve_required_amount: None,
                provisional_loss_amount: None,
                recovered_amount: None,
                metered_action_required: false,
                evidence_refs: vec![],
            };
            assert!(matches!(
                financial::sign_exposure_receipt_financial_source_member(family, &row, &signer),
                Err(InvalidSourceSubject)
            ));
            // Simulate an independently signed submission, bypassing the refusing public signer.
            let member = submitted_member(
                FinancialSourceQueryKeyV1 {
                    source_family: family,
                    subject: subject.clone(),
                    occurred_at: row.timestamp,
                    artifact_id: row.receipt_id.clone(),
                },
                EXPOSURE_RECEIPT_MEMBER_SCHEMA_V1,
                &row,
                &signer,
            )?;
            assert_eq!(
                inspect_financial_source_member(&member, family, &signer.public_key()),
                Err(InvalidSourceSubject)
            );
        }
    }
    Ok(())
}

#[test]
fn query_substitution_is_distinct_from_bad_signature() -> TestResult {
    let signer = Keypair::from_seed(&[21; 32]);
    let mut member = financial::sign_exposure_decision_financial_source_member(
        ExposureHistory,
        &decision("d", Some(&did(22))),
        &signer,
    )?;
    let original = member.body.clone();
    member.body.query_key.subject = did(23);
    assert_eq!(
        inspect_financial_source_member(&member, ExposureHistory, &signer.public_key()),
        Err(InvalidSourceSignature)
    );
    let mut wrong_time = original.clone();
    wrong_time.query_key.occurred_at += 1;
    let mut wrong_id = original;
    wrong_id.query_key.artifact_id = "other".into();
    for body in [member.body, wrong_time, wrong_id] {
        let forged = SignedFinancialSourceMemberV1::sign(body, &signer)?;
        assert_eq!(
            inspect_financial_source_member(&forged, ExposureHistory, &signer.public_key()),
            Err(InvalidSourceAttestationBinding)
        );
    }
    Ok(())
}

#[test]
fn premium_and_loss_reject_different_signed_subjects() -> TestResult {
    let signer = Keypair::from_seed(&[26; 32]);
    let window = FinancialCredentialWindowV1 {
        starts_at: 100,
        ends_at: 200,
    };
    let decisions = [
        signed_underwriting_decision_fixture(&did(22), &signer, 150)?,
        signed_underwriting_decision_fixture(&did(23), &signer, 160)?,
    ];
    assert_eq!(
        financial::prepare_premium_history_financial_source(&decisions, window.clone()),
        Err(InvalidSourceSubject)
    );
    let signer = Keypair::from_seed(&[27; 32]);
    let first = signed_loss_event_fixture(&did(22), &signer, 150)?;
    let mut next = signed_loss_event_fixture(&did(23), &signer, 160)?.body;
    next.event_id = "loss-2".into();
    let mut wrong_bond = first.body.clone();
    wrong_bond.report.summary.bond_id = "other".into();
    let event = SignedCreditLossLifecycle::sign(wrong_bond, &signer)?;
    assert!(matches!(
        financial::prepare_loss_history_financial_source(&[event], window.clone()),
        Err(FinancialCredentialProjectionError::InvalidSource(_))
    ));
    let second = SignedCreditLossLifecycle::sign(next, &signer)?;
    assert_eq!(
        financial::prepare_loss_history_financial_source(&[first, second], window),
        Err(InvalidSourceSubject)
    );
    Ok(())
}

fn reports(
    signer: &Keypair,
    subject: &str,
) -> TestResult<(SignedExposureLedgerReport, SignedCreditScorecardReport)> {
    let filters = ExposureLedgerQuery {
        agent_subject: Some(subject.into()),
        since: Some(100),
        until: Some(200),
        ..Default::default()
    };
    let positions = vec![crate::ExposureLedgerCurrencyPosition {
        currency: "USD".into(),
        governed_max_exposure_units: 0,
        reserved_units: 0,
        settled_units: 0,
        pending_units: 0,
        failed_units: 0,
        provisional_loss_units: 0,
        recovered_units: 0,
        quoted_premium_units: 0,
        active_quoted_premium_units: 0,
    }];
    let report = SignedExposureLedgerReport::sign(
        ExposureLedgerReport {
            schema: EXPOSURE_LEDGER_SCHEMA.into(),
            generated_at: 200,
            filters: filters.clone(),
            support_boundary: Default::default(),
            summary: ExposureLedgerSummary {
                matching_receipts: 0,
                returned_receipts: 0,
                matching_decisions: 2,
                returned_decisions: 2,
                active_decisions: 2,
                superseded_decisions: 0,
                actionable_receipts: 0,
                pending_settlement_receipts: 0,
                failed_settlement_receipts: 0,
                currencies: vec!["USD".into()],
                mixed_currency_book: false,
                truncated_receipts: false,
                truncated_decisions: false,
            },
            positions: positions.clone(),
            receipts: vec![],
            decisions: vec![
                decision("first", Some(subject)),
                decision("second", Some(subject)),
            ],
        },
        signer,
    )?;
    let scorecard = SignedCreditScorecardReport::sign(
        CreditScorecardReport {
            schema: CREDIT_SCORECARD_SCHEMA.into(),
            generated_at: 200,
            filters,
            support_boundary: Default::default(),
            summary: crate::CreditScorecardSummary {
                matching_receipts: 0,
                returned_receipts: 0,
                matching_decisions: 2,
                returned_decisions: 2,
                currencies: vec!["USD".into()],
                mixed_currency_book: false,
                confidence: crate::CreditScorecardConfidence::Low,
                band: crate::CreditScorecardBand::Standard,
                overall_score: 0.5,
                anomaly_count: 0,
                probationary: false,
            },
            reputation: crate::CreditScorecardReputationContext {
                effective_score: 0.5,
                probationary: false,
                resolved_tier: None,
                imported_signal_count: 0,
                accepted_imported_signal_count: 0,
            },
            positions,
            probation: crate::CreditScorecardProbationStatus {
                probationary: false,
                reasons: vec![],
                receipt_count: 0,
                span_days: 0,
                target_receipt_count: 0,
                target_span_days: 0,
            },
            dimensions: vec![],
            anomalies: vec![],
        },
        signer,
    )?;
    Ok((report, scorecard))
}

fn signed_proof(
    request: &FinancialSourceCompletenessAttestationRequestV1,
) -> TestResult<(
    SignedFinancialSourceCompletenessAttestationV1,
    QualifiedFinancialSourceCheckpointV1,
)> {
    let authority = Keypair::from_seed(&[24; 32]);
    let leaves = request
        .expected_members
        .iter()
        .enumerate()
        .map(|(index, item)| {
            Ok(FinancialSourceCommittedLeafV1 {
                index: u64::try_from(index)?,
                query_key: item.query_key.clone(),
                source_artifact_digest: item.source_artifact_digest.clone(),
            })
        })
        .collect::<TestResult<Vec<_>>>()?;
    let (tree, committed_leaves) = index_fixture(&leaves)?;
    let mut body = checkpoint_body(&authority, 1, 1);
    body.index_size = u64::try_from(leaves.len())?;
    body.index_root = tree.root().to_hex();
    body.range_root = body.index_root.clone();
    let checkpoint = financial::qualify_financial_source_checkpoint(
        &SignedFinancialSourceCheckpointV1::sign(body.clone(), &authority)?,
        &exact_checkpoint_pin(&body)?,
        210,
    )?;
    let proof = SignedFinancialSourceCompletenessAttestationV1::sign(
        FinancialSourceCompletenessAttestationBodyV1 {
            schema: FINANCIAL_SOURCE_COMPLETENESS_ATTESTATION_SCHEMA_V1.into(),
            source_id: body.source_id,
            source_family: request.source_family,
            subject: request.subject.clone(),
            source_signer_key: request.source_signer_key.clone(),
            checkpoint_authority_epoch: body.checkpoint_authority_epoch,
            checkpoint_authority_key: body.checkpoint_authority_key,
            store_generation: body.store_generation,
            checkpoint_sequence: body.checkpoint_sequence,
            checkpoint_digest: checkpoint.checkpoint_digest().into(),
            cutoff: body.cutoff,
            window: body.window,
            committed_leaves,
            range_root: body.range_root,
            index_root: body.index_root,
            lower_boundary: body.lower_boundary,
            upper_boundary: body.upper_boundary,
            source_artifact_digests: request.source_artifact_digests.clone(),
            disclosure_digest: request.disclosure_digest.clone(),
            attestation_reference: "proof".into(),
            issued_at: body.issued_at,
            expires_at: body.expires_at,
            source_evidence_class: ProvenanceEvidenceClass::Asserted,
        },
        &authority,
    )?;
    Ok((proof, checkpoint))
}

fn members(
    report: &SignedExposureLedgerReport,
    family: FinancialCredentialFamilyV1,
    signer: &Keypair,
) -> TestResult<Vec<SignedFinancialSourceMemberV1>> {
    report
        .body
        .decisions
        .iter()
        .map(|row| {
            Ok(financial::sign_exposure_decision_financial_source_member(
                family, row, signer,
            )?)
        })
        .collect()
}

#[test]
fn decision_reports_bind_every_member_at_preparation_disclosure_and_issuance() -> TestResult {
    let signer = Keypair::from_seed(&[21; 32]);
    let subject = did(22);
    let (report, card) = reports(&signer, &subject)?;
    for family in [CreditScorecard, ExposureHistory] {
        let prepare = |ledger: &SignedExposureLedgerReport,
                       rows: &[SignedFinancialSourceMemberV1]| {
            if family == CreditScorecard {
                financial::prepare_credit_scorecard_financial_source(&card, ledger, rows)
            } else {
                financial::prepare_exposure_history_financial_source(ledger, rows)
            }
        };
        let valid = members(&report, family, &signer)?;
        let request = prepare(&report, &valid)?;
        assert_eq!(request.subject, subject);
        let validated = validate_financial_source_disclosure(
            family,
            &subject,
            &signer.public_key(),
            &request.disclosure,
        )?;
        assert_eq!(validated.expected_members().len(), 2);
        for (item, row) in validated
            .expected_members()
            .iter()
            .zip(&report.body.decisions)
        {
            assert_eq!(item.query_key.subject, subject);
            assert_eq!(item.query_key.artifact_id, row.decision_id);
            assert_eq!(item.query_key.occurred_at, row.issued_at);
            assert_eq!(item.query_key.source_family, family);
        }
        let (proof, checkpoint) = signed_proof(&request)?;
        let issue = |ledger: &SignedExposureLedgerReport,
                     rows: &[SignedFinancialSourceMemberV1]| {
            if family == CreditScorecard {
                financial::verify_credit_scorecard_financial_credential_input(
                    &card,
                    ledger,
                    rows,
                    &proof,
                    &checkpoint,
                    210,
                )
            } else {
                financial::verify_exposure_history_financial_credential_input(
                    ledger,
                    rows,
                    &proof,
                    &checkpoint,
                    210,
                )
            }
        };
        assert_eq!(
            issue(&report, &valid)?.into_validated_parts().2,
            ProvenanceEvidenceClass::Asserted
        );
        let foreign = members(&report, family, &Keypair::from_seed(&[25; 32]))?;
        assert_eq!(
            prepare(&report, &foreign),
            Err(FinancialCredentialProjectionError::InvalidSourceSchema)
        );
        for index in 0..2 {
            let mut body = report.body.clone();
            body.decisions[index].agent_subject = Some(did(23));
            let mixed = SignedExposureLedgerReport::sign(body, &signer)?;
            let rows = members(&mixed, family, &signer)?;
            for row in &rows {
                inspect_financial_source_member(row, family, &signer.public_key())?;
            }
            assert_eq!(prepare(&mixed, &rows), Err(InvalidSourceSubject));
            assert!(matches!(issue(&mixed, &rows), Err(InvalidSourceSubject)));
            // Construct the standalone bundle without going through preparation.
            let mut artifacts = vec![financial::source_bundle_artifact(
                FinancialSourceArtifactRoleV1::Claim,
                EXPOSURE_LEDGER_SCHEMA,
                &mixed,
            )?];
            if family == CreditScorecard {
                artifacts.push(financial::source_bundle_artifact(
                    FinancialSourceArtifactRoleV1::Claim,
                    CREDIT_SCORECARD_SCHEMA,
                    &card,
                )?);
            }
            for row in rows {
                artifacts.push(financial::source_bundle_artifact(
                    FinancialSourceArtifactRoleV1::Member,
                    FINANCIAL_SOURCE_MEMBER_SCHEMA_V1,
                    &row,
                )?);
            }
            assert_eq!(
                validate_financial_source_disclosure(
                    family,
                    &subject,
                    &signer.public_key(),
                    &FinancialSourceDisclosureV1::Bundled { artifacts }
                ),
                Err(InvalidSourceSubject)
            );
        }
    }
    Ok(())
}

#[test]
fn scorecard_requires_identical_exposure_subject_and_filters() -> TestResult {
    let signer = Keypair::from_seed(&[21; 32]);
    let subject = did(22);
    let (report, card) = reports(&signer, &subject)?;
    for value in [None, Some(did(23))] {
        let mut body = report.body.clone();
        body.filters.agent_subject = value;
        let changed = SignedExposureLedgerReport::sign(body, &signer)?;
        assert_eq!(
            financial::validate_scorecard_exposure_binding(&card, &changed),
            Err(InvalidSourceSubject)
        );
    }
    let mut body = report.body;
    body.filters.since = Some(101);
    let changed = SignedExposureLedgerReport::sign(body, &signer)?;
    assert_eq!(
        financial::validate_scorecard_exposure_binding(&card, &changed),
        Err(FinancialCredentialProjectionError::IncompleteSource)
    );
    Ok(())
}
