use super::*;
use chio_core_types::crypto::registered_wrapper_schema_role;

pub fn validate_financial_source_disclosure(
    source_family: FinancialCredentialFamilyV1,
    subject: &str,
    trust: &FinancialSourceTrustV1,
    disclosure: &FinancialSourceDisclosureV1,
) -> Result<ValidatedFinancialSourceDisclosureV1, FinancialCredentialProjectionError> {
    let artifacts = match disclosure {
        FinancialSourceDisclosureV1::Bundled { artifacts } => artifacts,
        FinancialSourceDisclosureV1::Resolver { .. } => {
            return Err(FinancialCredentialProjectionError::ResolverProofSubstrateUnavailable);
        }
    };
    if artifacts.is_empty() || artifacts.len() > MAX_SOURCE_ARTIFACTS {
        return Err(FinancialCredentialProjectionError::IncompleteSource);
    }
    let mut references = BTreeSet::new();

    let (mut expected_members, maximum_source_evidence_class) = match source_family {
        FinancialCredentialFamilyV1::CreditScorecard => {
            let scorecard_artifact = one_bundled_artifact(
                artifacts,
                FinancialSourceArtifactRoleV1::Claim,
                CREDIT_SCORECARD_SCHEMA,
            )?;
            let exposure_artifact = one_bundled_artifact(
                artifacts,
                FinancialSourceArtifactRoleV1::Claim,
                EXPOSURE_LEDGER_SCHEMA,
            )?;
            let scorecard: SignedCreditScorecardReport =
                parse_bundled_source_artifact(scorecard_artifact, &mut references)?;
            let exposure: SignedExposureLedgerReport =
                parse_bundled_source_artifact(exposure_artifact, &mut references)?;
            if scorecard.body.schema != CREDIT_SCORECARD_SCHEMA
                || exposure.body.schema != EXPOSURE_LEDGER_SCHEMA
            {
                return Err(FinancialCredentialProjectionError::InvalidSourceSchema);
            }
            trust.verify_source(&scorecard)?;
            if project_credit_scorecard_subject(&scorecard)?.id != subject {
                return Err(FinancialCredentialProjectionError::InvalidSourceSubject);
            }
            validate_scorecard_exposure_binding(&scorecard, &exposure, trust)?;
            let members = parse_member_artifacts(artifacts, &mut references)?;
            if artifacts.len() != members.len() + 2 {
                return Err(FinancialCredentialProjectionError::InvalidSourceSchema);
            }
            let expected = validate_exposure_report_members(
                &exposure,
                FinancialCredentialFamilyV1::CreditScorecard,
                &members,
                trust,
            )?
            .1;
            (expected, ProvenanceEvidenceClass::Asserted)
        }
        FinancialCredentialFamilyV1::ExposureHistory => {
            let exposure_artifact = one_bundled_artifact(
                artifacts,
                FinancialSourceArtifactRoleV1::Claim,
                EXPOSURE_LEDGER_SCHEMA,
            )?;
            let exposure: SignedExposureLedgerReport =
                parse_bundled_source_artifact(exposure_artifact, &mut references)?;
            if exposure.body.schema != EXPOSURE_LEDGER_SCHEMA {
                return Err(FinancialCredentialProjectionError::InvalidSourceSchema);
            }
            trust.verify_source(&exposure)?;
            if project_exposure_history_subject(&exposure)?.id != subject {
                return Err(FinancialCredentialProjectionError::InvalidSourceSubject);
            }
            let members = parse_member_artifacts(artifacts, &mut references)?;
            if artifacts.len() != members.len() + 1 {
                return Err(FinancialCredentialProjectionError::InvalidSourceSchema);
            }
            let expected = validate_exposure_report_members(
                &exposure,
                FinancialCredentialFamilyV1::ExposureHistory,
                &members,
                trust,
            )?
            .1;
            (expected, ProvenanceEvidenceClass::Asserted)
        }
        FinancialCredentialFamilyV1::PremiumHistory => {
            if artifacts
                .iter()
                .any(|artifact| artifact.role != FinancialSourceArtifactRoleV1::Member)
            {
                return Err(FinancialCredentialProjectionError::InvalidSourceSchema);
            }
            let decisions: Vec<SignedUnderwritingDecision> = artifacts
                .iter()
                .map(|artifact| parse_bundled_source_artifact(artifact, &mut references))
                .collect::<Result<_, _>>()?;
            // Projection orders and authenticates every decision under the
            // source pin. Expected members are sorted by query key below.
            if project_premium_history_subject(&decisions, trust)?.id != subject {
                return Err(FinancialCredentialProjectionError::InvalidSourceSubject);
            }
            let mut expected = Vec::with_capacity(decisions.len());
            for decision in &decisions {
                expected.push(
                    expected_native_member(
                        source_family,
                        subject.to_string(),
                        decision.body.issued_at,
                        decision.body.decision_id.clone(),
                        crate::underwriting::UNDERWRITING_DECISION_ARTIFACT_SCHEMA,
                        decision,
                        ProvenanceEvidenceClass::Asserted,
                    )?
                    .1,
                );
            }
            (expected, ProvenanceEvidenceClass::Asserted)
        }
        FinancialCredentialFamilyV1::LossHistory => {
            if artifacts
                .iter()
                .any(|artifact| artifact.role != FinancialSourceArtifactRoleV1::Member)
            {
                return Err(FinancialCredentialProjectionError::InvalidSourceSchema);
            }
            let events: Vec<SignedCreditLossLifecycle> = artifacts
                .iter()
                .map(|artifact| parse_bundled_source_artifact(artifact, &mut references))
                .collect::<Result<_, _>>()?;
            let ordered = ordered_loss_events(&events, trust)?;
            validate_loss_lifecycle_continuity(&ordered)?;
            if project_loss_history_subject(&ordered)?.id != subject {
                return Err(FinancialCredentialProjectionError::InvalidSourceSubject);
            }
            let mut expected = Vec::with_capacity(ordered.len());
            for event in ordered {
                expected.push(
                    expected_native_member(
                        source_family,
                        subject.to_string(),
                        event.body.issued_at,
                        event.body.event_id.clone(),
                        CREDIT_LOSS_LIFECYCLE_ARTIFACT_SCHEMA,
                        event,
                        ProvenanceEvidenceClass::Asserted,
                    )?
                    .1,
                );
            }
            (expected, ProvenanceEvidenceClass::Observed)
        }
        FinancialCredentialFamilyV1::SettlementReliability => {
            return Err(FinancialCredentialProjectionError::ReliabilityProofSubstrateUnavailable);
        }
    };
    if references.len() != artifacts.len() {
        return Err(FinancialCredentialProjectionError::InvalidSourceSchema);
    }
    expected_members.sort_by(|left, right| left.query_key.cmp(&right.query_key));
    if expected_members
        .windows(2)
        .any(|pair| matches!(pair, [a, b] if a.query_key == b.query_key))
        || expected_members
            .iter()
            .any(|member| !references.contains(&member.source_artifact_digest))
    {
        return Err(FinancialCredentialProjectionError::IncompleteSource);
    }
    let mut source_evidence_class = maximum_source_evidence_class;
    for member in &expected_members {
        if evidence_class_rank(member.evidence_class) < evidence_class_rank(source_evidence_class) {
            source_evidence_class = member.evidence_class;
        }
    }
    Ok(ValidatedFinancialSourceDisclosureV1 {
        source_artifact_digests: references.into_iter().collect(),
        expected_members,
        source_evidence_class,
    })
}

/// Parse the original bytes under the family-selected payload type. Identity
/// is computed from the statement. Signature and signer authorization are
/// checked separately under the source or member pin before projection.
fn parse_bundled_source_artifact<T>(
    artifact: &FinancialSourceBundleArtifactV1,
    references: &mut BTreeSet<SignedBodyRef>,
) -> Result<SignedExportEnvelope<T>, FinancialCredentialProjectionError>
where
    T: SignedExportPayload + Clone + DeserializeOwned,
{
    if artifact.artifact_schema != T::SCHEMA_ID
        || registered_wrapper_schema_role(T::SCHEMA_ID).is_none()
        || artifact.canonical_artifact.len() > MAX_SOURCE_ARTIFACT_BYTES
    {
        return Err(FinancialCredentialProjectionError::InvalidSourceSchema);
    }
    let envelope: SignedExportEnvelope<T> =
        parse_canonical_source_artifact(&artifact.canonical_artifact)?;
    let reference = envelope
        .body_ref()
        .map_err(|_| FinancialCredentialProjectionError::InvalidSourceSchema)?;
    if artifact.artifact_digest != reference {
        return Err(FinancialCredentialProjectionError::InvalidSourceSchema);
    }
    if !references.insert(reference) {
        return Err(FinancialCredentialProjectionError::IncompleteSource);
    }
    Ok(envelope)
}

fn one_bundled_artifact<'a>(
    artifacts: &'a [FinancialSourceBundleArtifactV1],
    role: FinancialSourceArtifactRoleV1,
    schema: &str,
) -> Result<&'a FinancialSourceBundleArtifactV1, FinancialCredentialProjectionError> {
    let mut matches = artifacts
        .iter()
        .filter(|artifact| artifact.role == role && artifact.artifact_schema == schema);
    let artifact = matches
        .next()
        .ok_or(FinancialCredentialProjectionError::IncompleteSource)?;
    if matches.next().is_some() {
        return Err(FinancialCredentialProjectionError::IncompleteSource);
    }
    Ok(artifact)
}

fn parse_member_artifacts(
    artifacts: &[FinancialSourceBundleArtifactV1],
    references: &mut BTreeSet<SignedBodyRef>,
) -> Result<Vec<SignedFinancialSourceMemberV1>, FinancialCredentialProjectionError> {
    artifacts
        .iter()
        .filter(|artifact| artifact.role == FinancialSourceArtifactRoleV1::Member)
        .map(|artifact| {
            let member: SignedFinancialSourceMemberV1 =
                parse_bundled_source_artifact(artifact, references)?;
            if member.body.schema != FINANCIAL_SOURCE_MEMBER_SCHEMA_V1 {
                return Err(FinancialCredentialProjectionError::InvalidSourceSchema);
            }
            Ok(member)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chio_core_types::crypto::Keypair;
    use std::sync::Arc;
    use FinancialCredentialFamilyV1::ExposureHistory;
    use FinancialCredentialProjectionError as Error;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    struct Exposure {
        subject: String,
        trust: FinancialSourceTrustV1,
        report: FinancialSourceBundleArtifactV1,
        member: SignedFinancialSourceMemberV1,
        signer: RoleSigner,
        attester: RoleSigner,
    }

    impl Exposure {
        fn new() -> TestResult<Self> {
            let source = Arc::new(Keypair::generate());
            let member = Arc::new(Keypair::generate());
            let trust =
                FinancialSourceTrustV1::new(source.public_key(), Some(member.public_key()))?;
            let signer = RoleSigner::new(AuthorityRole::Subject, member);
            let subject = DidChio::for_public_key(&Keypair::generate().public_key()).to_string();
            let row = ExposureLedgerDecisionEntry {
                decision_id: "decision-1".into(),
                issued_at: 150,
                capability_id: None,
                agent_subject: Some(subject.clone()),
                tool_server: None,
                tool_name: None,
                outcome: crate::UnderwritingDecisionOutcome::Approve,
                lifecycle_state: crate::UnderwritingDecisionLifecycleState::Active,
                review_state: crate::UnderwritingReviewState::Approved,
                risk_class: crate::UnderwritingRiskClass::Baseline,
                supersedes_decision_id: None,
                quoted_premium_amount: None,
                evidence_refs: vec![],
            };
            let member =
                sign_exposure_decision_financial_source_member(ExposureHistory, &row, &signer)?;
            let attester = RoleSigner::new(AuthorityRole::TrustServiceAttestation, source);
            let report = SignedExposureLedgerReport::sign(
                crate::ExposureLedgerReport {
                    schema: EXPOSURE_LEDGER_SCHEMA.into(),
                    generated_at: 200,
                    filters: crate::ExposureLedgerQuery {
                        agent_subject: Some(subject.clone()),
                        since: Some(100),
                        until: Some(200),
                        ..Default::default()
                    },
                    support_boundary: Default::default(),
                    summary: crate::ExposureLedgerSummary {
                        matching_receipts: 0,
                        returned_receipts: 0,
                        matching_decisions: 1,
                        returned_decisions: 1,
                        active_decisions: 1,
                        superseded_decisions: 0,
                        actionable_receipts: 0,
                        pending_settlement_receipts: 0,
                        failed_settlement_receipts: 0,
                        currencies: vec!["USD".into()],
                        mixed_currency_book: false,
                        truncated_receipts: false,
                        truncated_decisions: false,
                    },
                    positions: vec![crate::ExposureLedgerCurrencyPosition {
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
                    }],
                    receipts: vec![],
                    decisions: vec![row],
                },
                &attester,
            )?;
            let report = source_bundle_artifact(
                FinancialSourceArtifactRoleV1::Claim,
                EXPOSURE_LEDGER_SCHEMA,
                &report,
            )?;
            Ok(Self {
                subject,
                trust,
                report,
                member,
                signer,
                attester,
            })
        }

        fn validate(
            &self,
            members: &[SignedFinancialSourceMemberV1],
        ) -> Result<ValidatedFinancialSourceDisclosureV1, Error> {
            let mut artifacts = vec![self.report.clone()];
            for member in members {
                artifacts.push(source_bundle_artifact(
                    FinancialSourceArtifactRoleV1::Member,
                    FINANCIAL_SOURCE_MEMBER_SCHEMA_V1,
                    member,
                )?);
            }
            validate_financial_source_disclosure(
                ExposureHistory,
                &self.subject,
                &self.trust,
                &FinancialSourceDisclosureV1::Bundled { artifacts },
            )
        }
    }

    #[test]
    fn disclosure_uses_sorted_signed_body_refs_and_rejects_resigned_duplicates() -> TestResult {
        let fixture = Exposure::new()?;
        let second =
            SignedFinancialSourceMemberV1::sign(fixture.member.body.clone(), &fixture.signer)?;
        let mut expected = [fixture.report.artifact_digest, fixture.member.body_ref()?];
        expected.sort();
        for member in [&fixture.member, &second] {
            let verified = fixture.validate(std::slice::from_ref(member))?;
            assert_eq!(verified.source_artifact_digests(), expected.as_slice());
            let [row] = verified.expected_members() else {
                return Err("expected a single verified member".into());
            };
            assert_eq!(row.source_artifact_digest, member.body_ref()?);
        }
        assert_eq!(
            fixture.validate(&[fixture.member.clone(), second]),
            Err(Error::IncompleteSource)
        );
        Ok(())
    }

    #[test]
    fn disclosure_rejects_a_different_attester_and_wrong_signed_claim_schema() -> TestResult {
        let mut fixture = Exposure::new()?;
        let mut report: SignedExposureLedgerReport =
            parse_canonical_source_artifact(&fixture.report.canonical_artifact)?;
        let other = RoleSigner::new(
            AuthorityRole::TrustServiceAttestation,
            Arc::new(Keypair::generate()),
        );
        let bundle = |body, signer: &RoleSigner| {
            source_bundle_artifact(
                FinancialSourceArtifactRoleV1::Claim,
                EXPOSURE_LEDGER_SCHEMA,
                &SignedExposureLedgerReport::sign(body, signer)
                    .map_err(|_| Error::InvalidSourceSignature)?,
            )
        };
        fixture.report = bundle(report.body.clone(), &other)?;
        assert_eq!(
            fixture.validate(std::slice::from_ref(&fixture.member)),
            Err(Error::InvalidSourceAuthority)
        );
        report.body.schema = CREDIT_SCORECARD_SCHEMA.into();
        fixture.report = bundle(report.body, &fixture.attester)?;
        assert_eq!(
            fixture.validate(std::slice::from_ref(&fixture.member)),
            Err(Error::InvalidSourceSchema)
        );
        Ok(())
    }

    #[test]
    fn disclosure_requires_independent_member_enrollment_and_valid_signature() -> TestResult {
        let fixture = Exposure::new()?;
        let other = RoleSigner::new(AuthorityRole::Subject, Arc::new(Keypair::generate()));
        let replaced = SignedFinancialSourceMemberV1::sign(fixture.member.body.clone(), &other)?;
        assert_eq!(
            fixture.validate(std::slice::from_ref(&replaced)),
            Err(Error::InvalidSourceAuthority)
        );
        let mut corrupted = fixture.member.clone();
        corrupted.signature = replaced.signature;
        assert_eq!(corrupted.body_ref()?, fixture.member.body_ref()?);
        assert_eq!(
            fixture.validate(&[corrupted]),
            Err(Error::InvalidSourceSignature)
        );
        Ok(())
    }

    #[test]
    fn disclosure_rejects_relabelled_schema_wrong_reference_and_noncanonical_member() -> TestResult
    {
        let fixture = Exposure::new()?;
        let valid = source_bundle_artifact(
            FinancialSourceArtifactRoleV1::Member,
            FINANCIAL_SOURCE_MEMBER_SCHEMA_V1,
            &fixture.member,
        )?;
        let validate = |member| {
            validate_financial_source_disclosure(
                ExposureHistory,
                &fixture.subject,
                &fixture.trust,
                &FinancialSourceDisclosureV1::Bundled {
                    artifacts: vec![member, fixture.report.clone()],
                },
            )
        };
        let mut relabelled = valid.clone();
        relabelled.artifact_schema = EXPOSURE_LEDGER_SCHEMA.into();
        assert_eq!(validate(relabelled), Err(Error::InvalidSourceSchema));
        let mut mismatched = valid.clone();
        mismatched.artifact_digest = fixture.report.artifact_digest;
        assert_eq!(validate(mismatched), Err(Error::InvalidSourceSchema));
        let mut padded = valid;
        padded.canonical_artifact.push(' ');
        assert!(matches!(validate(padded), Err(Error::Input(_))));
        Ok(())
    }
}
