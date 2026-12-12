use super::*;

#[test]
fn capability_budget_report_reads_all_matching_rows_before_display_limit(
) -> Result<(), Box<dyn std::error::Error>> {
    let directory = chio_test_support::private_tempdir()?;
    let receipts = SqliteReceiptStore::open(directory.path().join("receipts.db"))?;
    let budgets = SqliteBudgetStore::open(directory.path().join("budgets.db"))?;
    for (capability, grant) in [("cap-a", 0), ("cap-a", 1), ("cap-b", 0)] {
        assert!(budgets.try_increment(capability, grant, None)?);
    }
    let query = OperatorReportQuery {
        capability_id: Some("cap-a".to_owned()),
        budget_limit: Some(1),
        ..OperatorReportQuery::default()
    };
    let report = build_budget_utilization_report(&receipts, &budgets, &query)
        .map_err(|response| format!("filtered report status {}", response.status()))?;
    assert_eq!(report.summary.matching_grants, 2);
    assert_eq!(report.summary.total_invocations, 2);
    assert_eq!(report.summary.returned_grants, 1);
    assert!(report.summary.truncated);
    let absent = build_budget_utilization_report(
        &receipts,
        &budgets,
        &OperatorReportQuery {
            capability_id: Some("absent".to_owned()),
            ..query
        },
    )
    .map_err(|response| format!("absent report status {}", response.status()))?;
    assert_eq!(absent.summary.matching_grants, 0);
    Ok(())
}

#[test]
fn schema_refusal_retains_receipt_http_conflict_status() {
    let error = super::trust_http_error_from_receipt_store(chio_kernel::ReceiptStoreError::Schema(
        chio_security_types::schema::SchemaRefusal::CatalogMismatch,
    ));
    assert_eq!(error.status, axum::http::StatusCode::CONFLICT);
    assert_eq!(
        error.message,
        "schema catalog differs from its canonical definition"
    );
}

mod certification_pin {
    use super::*;
    use crate::certify::test_fixtures::{
        artifact, artifact_signed_by, published_entry, trusted, untrusted_signer, CHECKED_AT,
    };
    use crate::certify::{CertificationRegistryState, CertificationVerdict};
    use chio_kernel::UnderwritingDecisionOutcome;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const TOOL: &str = "underwriting-tool";

    /// A resolution whose current entry has `state` and `verdict`, signed by
    /// the fixture certifier when `pinned` and by an unpinned one otherwise.
    /// `NotFound` has no current entry.
    fn resolution(
        state: CertificationResolutionState,
        verdict: CertificationVerdict,
        pinned: bool,
    ) -> Result<CertificationResolutionResponse, Box<dyn std::error::Error>> {
        let status = match state {
            CertificationResolutionState::Active => CertificationRegistryState::Active,
            CertificationResolutionState::Superseded => CertificationRegistryState::Superseded,
            CertificationResolutionState::Revoked => CertificationRegistryState::Revoked,
            CertificationResolutionState::NotFound => {
                return Ok(CertificationResolutionResponse {
                    tool_server_id: TOOL.to_string(),
                    state,
                    total_entries: 0,
                    current: None,
                });
            }
        };
        let check = if pinned {
            artifact(TOOL, 0)?
        } else {
            artifact_signed_by(TOOL, 0, &untrusted_signer())?
        };
        let mut entry = published_entry(check, CHECKED_AT + 60)?;
        // The stored fields the resolution and underwriting read; the
        // signed check is untouched, so the pin outcome is unchanged.
        entry.status = status;
        entry.verdict = verdict;
        Ok(CertificationResolutionResponse {
            tool_server_id: TOOL.to_string(),
            state,
            total_entries: 1,
            current: Some(entry),
        })
    }

    /// The decision for a tool-scoped input whose only evidence beyond one
    /// receipt is `certification`, so certification alone decides it.
    fn outcome(
        certification: UnderwritingCertificationEvidence,
        require_active_tool_certification: bool,
    ) -> Result<UnderwritingDecisionOutcome, Box<dyn std::error::Error>> {
        let query = UnderwritingPolicyInputQuery {
            tool_server: Some(TOOL.to_string()),
            ..UnderwritingPolicyInputQuery::default()
        };
        let receipts = UnderwritingReceiptEvidence {
            matching_receipts: 1,
            returned_receipts: 1,
            allow_count: 1,
            deny_count: 0,
            cancelled_count: 0,
            incomplete_count: 0,
            governed_receipts: 0,
            approval_receipts: 0,
            approved_receipts: 0,
            call_chain_receipts: 0,
            runtime_assurance_receipts: 0,
            pending_settlement_receipts: 0,
            failed_settlement_receipts: 0,
            actionable_settlement_receipts: 0,
            metered_receipts: 0,
            actionable_metered_receipts: 0,
            shared_evidence_reference_count: 0,
            shared_evidence_proof_required_count: 0,
            receipt_refs: Vec::new(),
        };
        let selection = chio_kernel::BehavioralFeedReceiptSelection {
            matching_receipts: 1,
            receipts: Vec::new(),
        };
        let signals = derive_underwriting_signals(
            &query,
            &receipts,
            &selection,
            None,
            Some(&certification),
            None,
        );
        let input = UnderwritingPolicyInput {
            schema: chio_kernel::UNDERWRITING_POLICY_INPUT_SCHEMA.to_string(),
            generated_at: CHECKED_AT + 120,
            filters: query,
            taxonomy: UnderwritingRiskTaxonomy::default(),
            receipts,
            reputation: None,
            certification: Some(certification),
            runtime_assurance: None,
            compliance_score: None,
            signals,
        };
        let policy = chio_kernel::UnderwritingDecisionPolicy {
            require_active_tool_certification,
            ..chio_kernel::UnderwritingDecisionPolicy::default()
        };
        Ok(chio_kernel::evaluate_underwriting_policy_input(input, &policy)?.outcome)
    }

    /// Every (state, verdict, pinned, policy flag) combination. Main reports
    /// an entry the same whether or not its signer is pinned, which is what
    /// the pinned row gives, so the pinned row is main's outcome.
    #[test]
    fn unpinned_certification_never_loosens_the_underwriting_outcome() -> TestResult {
        let states = [
            CertificationResolutionState::Active,
            CertificationResolutionState::Superseded,
            CertificationResolutionState::Revoked,
            CertificationResolutionState::NotFound,
        ];
        let verdicts = [CertificationVerdict::Pass, CertificationVerdict::Fail];
        let none_trusted = crate::certify::TrustedCertificationKeys::default();
        let mut cases = 0;
        for state in states {
            for verdict in verdicts {
                for require in [true, false] {
                    let main_evidence = underwriting_certification_evidence(
                        resolution(state, verdict, true)?,
                        &trusted(),
                    );
                    let main = outcome(main_evidence, require)?;
                    let no_evidence = outcome(unavailable_certification_evidence(TOOL), require)?;
                    for (label, evidence) in [
                        (
                            "unpinned signer",
                            underwriting_certification_evidence(
                                resolution(state, verdict, false)?,
                                &trusted(),
                            ),
                        ),
                        (
                            "no key configured",
                            underwriting_certification_evidence(
                                resolution(state, verdict, true)?,
                                &none_trusted,
                            ),
                        ),
                    ] {
                        let unpinned = outcome(evidence, require)?;
                        let case = format!("{state:?} {verdict:?} require={require} {label}");
                        assert!(unpinned >= main, "{case}: {unpinned:?} < main {main:?}");
                        if state == CertificationResolutionState::Active
                            && verdict == CertificationVerdict::Pass
                        {
                            // An unpinned pass yields the same outcome as no
                            // certification, for every policy flag.
                            assert_eq!(
                                unpinned, no_evidence,
                                "{case}: an unpinned pass must yield the same outcome as no certification"
                            );
                            if require {
                                assert_ne!(
                                    unpinned,
                                    UnderwritingDecisionOutcome::Approve,
                                    "{case}"
                                );
                            }
                        }
                        cases += 1;
                    }
                }
            }
        }
        assert_eq!(cases, 4 * 2 * 2 * 2);
        // The baseline is not vacuous: a pinned active pass approves.
        let pinned_pass = underwriting_certification_evidence(
            resolution(
                CertificationResolutionState::Active,
                CertificationVerdict::Pass,
                true,
            )?,
            &trusted(),
        );
        assert_eq!(
            outcome(pinned_pass, true)?,
            UnderwritingDecisionOutcome::Approve
        );
        Ok(())
    }

    #[test]
    fn underwriting_evidence_is_unavailable_for_unpinned_certification() -> TestResult {
        for state in [
            CertificationResolutionState::Active,
            CertificationResolutionState::Superseded,
        ] {
            let evidence = underwriting_certification_evidence(
                resolution(state, CertificationVerdict::Pass, false)?,
                &trusted(),
            );
            assert_eq!(
                evidence,
                unavailable_certification_evidence(TOOL),
                "{state:?}"
            );
        }
        // Negative evidence from an unpinned signer is kept as stored.
        for (state, verdict, expected) in [
            (
                CertificationResolutionState::Revoked,
                CertificationVerdict::Pass,
                UnderwritingCertificationState::Revoked,
            ),
            (
                CertificationResolutionState::Active,
                CertificationVerdict::Fail,
                UnderwritingCertificationState::Active,
            ),
        ] {
            let evidence =
                underwriting_certification_evidence(resolution(state, verdict, false)?, &trusted());
            assert_eq!(evidence.state, expected, "{state:?}");
            assert_eq!(
                evidence.verdict.as_deref(),
                Some(verdict.label()),
                "{state:?}"
            );
            assert!(evidence.artifact_id.is_some(), "{state:?}");
        }
        Ok(())
    }

    #[test]
    fn underwriting_evidence_is_present_for_pinned_certification() -> TestResult {
        let resolved = resolution(
            CertificationResolutionState::Active,
            CertificationVerdict::Pass,
            true,
        )?;
        let entry = resolved.current.clone().ok_or("a current entry")?;
        let evidence = underwriting_certification_evidence(resolved, &trusted());
        assert_eq!(
            evidence,
            UnderwritingCertificationEvidence {
                tool_server_id: TOOL.to_string(),
                state: UnderwritingCertificationState::Active,
                artifact_id: Some(entry.artifact_id),
                verdict: Some("pass".to_string()),
                checked_at: Some(entry.checked_at),
                published_at: Some(entry.published_at),
            }
        );
        Ok(())
    }
}
