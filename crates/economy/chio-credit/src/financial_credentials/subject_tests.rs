use super::*;
use crate::financial_credentials as financial;
use crate::{
    CreditScorecardReport, ExposureLedgerDecisionEntry, ExposureLedgerReceiptEntry,
    SignedCreditScorecardReport, CREDIT_SCORECARD_SCHEMA,
};
use FinancialCredentialFamilyV1::{CreditScorecard, ExposureHistory};
use FinancialCredentialProjectionError::{
    InvalidSourceAttestationBinding, InvalidSourceAuthority, InvalidSourceSignature,
    InvalidSourceSubject,
};

fn did(seed: u8) -> String {
    chio_did::DidChio::for_public_key(&Keypair::from_seed(&[seed; 32]).public_key()).to_string()
}

fn report_authorities() -> TestResult<(RoleSigner, RoleSigner, FinancialSourceTrustV1)> {
    let source = role_signer(AuthorityRole::TrustServiceAttestation);
    let member = role_signer(AuthorityRole::Subject);
    let trust = FinancialSourceTrustV1::new(source.public_key()?, Some(member.public_key()?))?;
    Ok((source, member, trust))
}

pub(super) fn decision(id: &str, subject: Option<&str>) -> ExposureLedgerDecisionEntry {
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
    signer: &RoleSigner,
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
    let (_, signer, trust) = report_authorities()?;
    let subject = did(22);
    assert_eq!(financial::source_subject_did(Some(&subject))?, subject);
    let mut truncated = subject.clone();
    truncated.pop().ok_or("empty DID")?;
    for invalid in [
        String::new(),
        "subject-credit-1".into(),
        "ab".repeat(32),
        subject
            .strip_prefix("did:chio:")
            .ok_or("missing DID prefix")?
            .to_owned(),
        signer.public_key()?.to_text(),
        format!("did:chio:{}", "AB".repeat(32)),
        format!(" {subject}"),
        format!("{subject}\n"),
        format!("{subject}#key-1"),
        format!("{subject}?x"),
        format!("{subject}0"),
        truncated,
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
            inspect_financial_source_member(&member, ExposureHistory, &trust),
            Err(InvalidSourceSubject)
        );
    }
    Ok(())
}

#[test]
fn signed_flattened_receipt_cannot_exclude_lineage_fallback() -> TestResult {
    let (_, signer, trust) = report_authorities()?;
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
                inspect_financial_source_member(&member, family, &trust),
                Err(InvalidSourceSubject)
            );
        }
    }
    Ok(())
}

#[test]
fn query_substitution_is_distinct_from_bad_signature() -> TestResult {
    let (_, signer, trust) = report_authorities()?;
    let mut member = financial::sign_exposure_decision_financial_source_member(
        ExposureHistory,
        &decision("d", Some(&did(22))),
        &signer,
    )?;
    let original = member.body.clone();
    member.body.query_key.subject = did(23);
    assert_eq!(
        inspect_financial_source_member(&member, ExposureHistory, &trust),
        Err(InvalidSourceSignature)
    );
    let mut wrong_time = original.clone();
    wrong_time.query_key.occurred_at += 1;
    let mut wrong_id = original;
    wrong_id.query_key.artifact_id = "other".into();
    for body in [member.body, wrong_time, wrong_id] {
        let forged = SignedFinancialSourceMemberV1::sign(body, &signer)?;
        assert_eq!(
            inspect_financial_source_member(&forged, ExposureHistory, &trust),
            Err(InvalidSourceAttestationBinding)
        );
    }
    Ok(())
}

#[test]
fn premium_and_loss_reject_different_signed_subjects() -> TestResult {
    let signer = role_signer(AuthorityRole::Capability);
    let trust = FinancialSourceTrustV1::new(signer.public_key()?, None)?;
    let window = FinancialCredentialWindowV1 {
        starts_at: 100,
        ends_at: 200,
    };
    let decisions = [
        signed_underwriting_decision_fixture(&did(22), &signer, 150)?,
        signed_underwriting_decision_fixture(&did(23), &signer, 160)?,
    ];
    assert_eq!(
        financial::prepare_premium_history_financial_source(&decisions, window.clone(), &trust),
        Err(InvalidSourceSubject)
    );
    let signer = role_signer(AuthorityRole::Capability);
    let trust = FinancialSourceTrustV1::new(signer.public_key()?, None)?;
    let first = signed_loss_event_fixture(&did(22), &signer, 150)?;
    let mut next = signed_loss_event_fixture(&did(23), &signer, 160)?.body;
    next.event_id = "loss-2".into();
    let mut wrong_bond = first.body.clone();
    wrong_bond.report.summary.bond_id = "other".into();
    let event = SignedCreditLossLifecycle::sign(wrong_bond, &signer)?;
    assert!(matches!(
        financial::prepare_loss_history_financial_source(&[event], window.clone(), &trust),
        Err(FinancialCredentialProjectionError::InvalidSource(_))
    ));
    let second = SignedCreditLossLifecycle::sign(next, &signer)?;
    assert_eq!(
        financial::prepare_loss_history_financial_source(&[first, second], window, &trust),
        Err(InvalidSourceSubject)
    );
    Ok(())
}

fn reports(
    signer: &RoleSigner,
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
                overall_score_ppm: chio_reputation::Ppm::from_const(500_000),
                anomaly_count: 0,
                probationary: false,
            },
            reputation: crate::CreditScorecardReputationContext {
                effective_score_ppm: chio_reputation::Ppm::from_const(500_000),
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

fn members(
    report: &SignedExposureLedgerReport,
    family: FinancialCredentialFamilyV1,
    signer: &RoleSigner,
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
fn report_and_member_authorities_are_independently_pinned() -> TestResult {
    let (source, member, trust) = report_authorities()?;
    let subject = did(22);
    let (report, _) = reports(&source, &subject)?;
    let rows = members(&report, ExposureHistory, &member)?;
    let request = financial::prepare_exposure_history_financial_source(&report, &rows, &trust)?;
    let inspect = |pins: &FinancialSourceTrustV1| {
        validate_financial_source_disclosure(ExposureHistory, &subject, pins, &request.disclosure)
    };
    assert_eq!(
        inspect(&trust)?.expected_members(),
        request.expected_members.as_slice()
    );
    assert!(matches!(
        FinancialSourceTrustV1::new(source.public_key()?, Some(source.public_key()?)),
        Err(InvalidSourceAuthority)
    ));
    let other_source = role_signer(AuthorityRole::TrustServiceAttestation);
    let other_member = role_signer(AuthorityRole::Subject);
    for pins in [
        FinancialSourceTrustV1::new(other_source.public_key()?, Some(member.public_key()?))?,
        FinancialSourceTrustV1::new(source.public_key()?, Some(other_member.public_key()?))?,
    ] {
        assert_eq!(inspect(&pins), Err(InvalidSourceAuthority));
    }
    let native = FinancialSourceTrustV1::new(source.public_key()?, None)?;
    let first = rows.first().ok_or("missing member")?;
    assert_eq!(
        inspect_financial_source_member(first, ExposureHistory, &native),
        Err(InvalidSourceAuthority)
    );
    Ok(())
}

#[test]
fn renewed_member_signatures_keep_body_refs_and_require_verification() -> TestResult {
    let (source, member, trust) = report_authorities()?;
    let (report, _) = reports(&source, &did(22))?;
    let prepare = |rows: &[SignedFinancialSourceMemberV1]| {
        financial::prepare_exposure_history_financial_source(&report, rows, &trust)
    };
    let request = prepare(&members(&report, ExposureHistory, &member)?)?;
    let (proof, checkpoint) = signed_proof(&request)?;
    let mut renewed = members(&report, ExposureHistory, &member)?;
    let rebound = prepare(&renewed)?;
    assert_eq!(
        rebound.source_artifact_digests,
        request.source_artifact_digests
    );
    assert_eq!(rebound.disclosure_digest, request.disclosure_digest);
    let issue = |rows: &[SignedFinancialSourceMemberV1]| {
        financial::verify_exposure_history_financial_credential_input(
            &report,
            rows,
            &proof,
            &checkpoint,
            210,
            &trust,
        )
    };
    assert_eq!(
        issue(&renewed)?.into_validated_parts().2,
        ProvenanceEvidenceClass::Asserted
    );
    let [first, second] = renewed.as_mut_slice() else {
        return Err("expected two decision members".into());
    };
    let original = first.body_ref()?;
    first.signature.clone_from(&second.signature);
    assert_eq!(first.body_ref()?, original);
    assert!(matches!(issue(&renewed), Err(InvalidSourceSignature)));
    Ok(())
}

#[test]
fn report_preflight_includes_claims_in_the_256_artifact_limit() -> TestResult {
    let (source, member, trust) = report_authorities()?;
    let (mut ledger, card) = reports(&source, &did(22))?;
    let row = ledger
        .body
        .decisions
        .first()
        .ok_or("missing decision")?
        .clone();
    for (scorecard, count, family) in [
        (Some(&card), 254, CreditScorecard),
        (None, 255, ExposureHistory),
    ] {
        let signed =
            financial::sign_exposure_decision_financial_source_member(family, &row, &member)?;
        // Repetition isolates the resource check. It cannot pass authentication.
        let mut rows = vec![signed.clone(); count];
        ledger.body.decisions = vec![row.clone(); count];
        financial::disclosure::preflight_report(scorecard, &ledger, &rows)?;
        let prepare = |report: &SignedExposureLedgerReport,
                       members: &[SignedFinancialSourceMemberV1]| {
            if let Some(card) = scorecard {
                financial::prepare_credit_scorecard_financial_source(card, report, members, &trust)
            } else {
                financial::prepare_exposure_history_financial_source(report, members, &trust)
            }
        };
        assert_eq!(prepare(&ledger, &rows), Err(InvalidSourceSignature));
        ledger.body.decisions.push(row.clone());
        rows.push(signed);
        assert_eq!(
            prepare(&ledger, &rows),
            Err(FinancialCredentialProjectionError::IncompleteSource)
        );
    }
    Ok(())
}

#[test]
fn distinct_members_normalize_before_issuance_but_attested_order_is_binding() -> TestResult {
    let (source, member, trust) = report_authorities()?;
    let subject = did(22);
    let (report, _) = reports(&source, &subject)?;
    let mut rows = members(&report, ExposureHistory, &member)?;
    let request = financial::prepare_exposure_history_financial_source(&report, &rows, &trust)?;
    let [first, second] = request.expected_members.as_slice() else {
        return Err("expected two signed decision members".into());
    };
    assert!(first.query_key < second.query_key);
    assert_ne!(first.source_artifact_digest, second.source_artifact_digest);
    let authority = role_signer(AuthorityRole::Subject);
    let (proof, checkpoint) = signed_proof_with_authority(&request, &authority)?;
    rows.reverse();
    let issued = financial::verify_exposure_history_financial_credential_input(
        &report,
        &rows,
        &proof,
        &checkpoint,
        210,
        &trust,
    )?;
    let (_, evidence, _, _, _) = issued.into_validated_parts();
    assert_eq!(
        evidence.source_disclosure.statement_digest()?,
        request.disclosure_digest
    );

    // Swap just the two carried members. Set validation normalizes them, but
    // even a freshly signed statement must use the canonical carrier order.
    let mut permuted = request.clone();
    let FinancialSourceDisclosureV1::Bundled { artifacts } = &mut permuted.disclosure else {
        return Err("missing carrier bytes".into());
    };
    let member_indices = artifacts
        .iter()
        .enumerate()
        .filter_map(|(index, item)| {
            (item.role == FinancialSourceArtifactRoleV1::Member).then_some(index)
        })
        .collect::<Vec<_>>();
    let &[left, right] = member_indices.as_slice() else {
        return Err("expected two member carriers".into());
    };
    artifacts.swap(left, right);
    let normalized = validate_financial_source_disclosure(
        ExposureHistory,
        &subject,
        &trust,
        &permuted.disclosure,
    )?;
    assert_eq!(
        normalized.expected_members(),
        request.expected_members.as_slice()
    );
    assert_eq!(
        normalized.source_artifact_digests(),
        request.source_artifact_digests.as_slice()
    );
    permuted.disclosure_digest = permuted.disclosure.statement_digest()?;
    assert_ne!(permuted.disclosure_digest, request.disclosure_digest);
    for swap_references in [false, true] {
        if swap_references {
            permuted.source_artifact_digests.swap(left, right);
        }
        let (reordered, bound) = signed_proof_with_authority(&permuted, &authority)?;
        bound.verify_attestation(&reordered)?;
        assert_eq!(
            verify_source_completeness_attestation(&permuted, &reordered, &bound, 210, &trust),
            Err(InvalidSourceAttestationBinding)
        );
    }

    // Keep each inclusion proof with its own leaf and re-sign the permutation.
    // The signer is valid, but the range must follow the expected query keys.
    let mut body = proof.body;
    body.committed_leaves.reverse();
    let reversed = SignedFinancialSourceCompletenessAttestationV1::sign(body, &authority)?;
    checkpoint.verify_attestation(&reversed)?;
    assert!(matches!(
        financial::verify_exposure_history_financial_credential_input(
            &report,
            &rows,
            &reversed,
            &checkpoint,
            210,
            &trust,
        ),
        Err(InvalidSourceAttestationBinding)
    ));
    // Rebuild the entire tree and checkpoint in reverse query order too.
    // Every proof now fits its index and both roots, yet order is still wrong.
    let mut wrong_order = request.clone();
    wrong_order.expected_members.reverse();
    let (reindexed, rebound) = signed_proof_with_authority(&wrong_order, &authority)?;
    rebound.verify_attestation(&reindexed)?;
    assert_eq!(
        verify_source_completeness_attestation(&request, &reindexed, &rebound, 210, &trust),
        Err(InvalidSourceAttestationBinding)
    );
    Ok(())
}

#[test]
fn a_resigned_duplicate_cannot_replace_a_distinct_member_at_the_same_count() -> TestResult {
    let (source, member, trust) = report_authorities()?;
    let subject = did(22);
    let (report, _) = reports(&source, &subject)?;
    let rows = members(&report, ExposureHistory, &member)?;
    let request = financial::prepare_exposure_history_financial_source(&report, &rows, &trust)?;
    let [first, second] = rows.as_slice() else {
        return Err("expected two signed decision members".into());
    };
    let renewed = SignedFinancialSourceMemberV1::sign(first.body.clone(), &member)?;
    assert_eq!(renewed.body_ref()?, first.body_ref()?);
    let replaced = second.body_ref()?;
    assert_ne!(replaced, renewed.body_ref()?);
    let FinancialSourceDisclosureV1::Bundled { mut artifacts } = request.disclosure else {
        return Err("missing carrier bytes".into());
    };
    *artifacts
        .iter_mut()
        .find(|item| item.artifact_digest == replaced)
        .ok_or("missing second member")? = financial::source_bundle_artifact(
        FinancialSourceArtifactRoleV1::Member,
        FINANCIAL_SOURCE_MEMBER_SCHEMA_V1,
        &renewed,
    )?;
    assert_eq!(
        validate_financial_source_disclosure(
            ExposureHistory,
            &subject,
            &trust,
            &FinancialSourceDisclosureV1::Bundled { artifacts },
        ),
        Err(FinancialCredentialProjectionError::IncompleteSource)
    );
    Ok(())
}

#[test]
fn decision_reports_bind_every_member_at_preparation_disclosure_and_issuance() -> TestResult {
    let (signer, member_signer, trust) = report_authorities()?;
    let subject = did(22);
    let (report, card) = reports(&signer, &subject)?;
    for family in [CreditScorecard, ExposureHistory] {
        let prepare = |ledger: &SignedExposureLedgerReport,
                       rows: &[SignedFinancialSourceMemberV1]| {
            if family == CreditScorecard {
                financial::prepare_credit_scorecard_financial_source(&card, ledger, rows, &trust)
            } else {
                financial::prepare_exposure_history_financial_source(ledger, rows, &trust)
            }
        };
        let valid = members(&report, family, &member_signer)?;
        let request = prepare(&report, &valid)?;
        assert_eq!(request.subject, subject);
        assert_eq!(request.source_signer_key, signer.public_key()?.id());
        assert_eq!(
            request.disclosure_digest,
            financial::source_disclosure_digest(&request.disclosure)?
        );
        let validated =
            validate_financial_source_disclosure(family, &subject, &trust, &request.disclosure)?;
        assert_eq!(validated.expected_members().len(), 2);
        for ((item, row), signed_member) in validated
            .expected_members()
            .iter()
            .zip(&report.body.decisions)
            .zip(&valid)
        {
            assert_eq!(item.source_artifact_digest, signed_member.body_ref()?);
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
                    &trust,
                )
            } else {
                financial::verify_exposure_history_financial_credential_input(
                    ledger,
                    rows,
                    &proof,
                    &checkpoint,
                    210,
                    &trust,
                )
            }
        };
        assert_eq!(
            issue(&report, &valid)?.into_validated_parts().2,
            ProvenanceEvidenceClass::Asserted
        );
        let foreign = members(&report, family, &role_signer(AuthorityRole::Subject))?;
        assert_eq!(prepare(&report, &foreign), Err(InvalidSourceAuthority));
        for index in 0..report.body.decisions.len() {
            let mut body = report.body.clone();
            body.decisions
                .get_mut(index)
                .ok_or("missing decision")?
                .agent_subject = Some(did(23));
            let mixed = SignedExposureLedgerReport::sign(body, &signer)?;
            let rows = members(&mixed, family, &member_signer)?;
            for row in &rows {
                inspect_financial_source_member(row, family, &trust)?;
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
                    &trust,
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
    let (signer, _, trust) = report_authorities()?;
    let subject = did(22);
    let (report, card) = reports(&signer, &subject)?;
    for value in [None, Some(did(23))] {
        let mut body = report.body.clone();
        body.filters.agent_subject = value;
        let changed = SignedExposureLedgerReport::sign(body, &signer)?;
        assert_eq!(
            financial::validate_scorecard_exposure_binding(&card, &changed, &trust),
            Err(InvalidSourceSubject)
        );
    }
    let mut body = report.body;
    body.filters.since = Some(101);
    let changed = SignedExposureLedgerReport::sign(body, &signer)?;
    assert_eq!(
        financial::validate_scorecard_exposure_binding(&card, &changed, &trust),
        Err(FinancialCredentialProjectionError::IncompleteSource)
    );
    Ok(())
}
