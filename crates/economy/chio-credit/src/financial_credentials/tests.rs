use std::sync::Arc;

use chio_core_types::{
    canonical_json_bytes,
    crypto::{AuthorityRole, PublicKey, RoleSigner, Signer},
    Keypair, MerkleTree,
};
use chio_fincred::{
    FinancialCredentialFamilyV1, FinancialCredentialWindowV1, FinancialSourceArtifactReferenceV1,
    FinancialSourceArtifactRoleV1, FinancialSourceCheckpointBodyV1,
    FinancialSourceCommittedLeafProofV1, FinancialSourceCommittedLeafV1,
    FinancialSourceCompletenessAttestationBodyV1, FinancialSourceCompletenessBoundaryV1,
    FinancialSourceDisclosureV1, FinancialSourceMemberBodyV1, FinancialSourceMerkleProofV1,
    FinancialSourceQueryKeyV1, SignedFinancialSourceCheckpointV1,
    SignedFinancialSourceCompletenessAttestationV1, SignedFinancialSourceMemberV1,
    FINANCIAL_SOURCE_CHECKPOINT_SCHEMA_V1, FINANCIAL_SOURCE_COMPLETENESS_ATTESTATION_SCHEMA_V1,
    FINANCIAL_SOURCE_MEMBER_SCHEMA_V1,
};

use super::{
    inspect_financial_source_member, settlement_reliability_ratio_bps,
    validate_exposure_report_members, validate_financial_source_disclosure,
    verify_completeness_boundary, verify_source_completeness_attestation,
    FinancialCredentialProjectionError, FinancialSourceAuthorityPinConfigV1,
    FinancialSourceAuthorityPinV1, FinancialSourceCompletenessAttestationRequestV1,
    FinancialSourceTrustV1, QualifiedFinancialSourceCheckpointV1,
    EXPOSURE_RECEIPT_MEMBER_SCHEMA_V1, SOURCE_CHECKPOINT_DIGEST_DOMAIN,
};
use crate::capability::governance::ProvenanceEvidenceClass;
use crate::{
    ExposureLedgerQuery, ExposureLedgerReport, ExposureLedgerSummary,
    ExposureLedgerSupportBoundary, SignedCreditLossLifecycle, SignedExposureLedgerReport,
    CREDIT_LOSS_LIFECYCLE_ARTIFACT_SCHEMA, CREDIT_LOSS_LIFECYCLE_REPORT_SCHEMA,
    EXPOSURE_LEDGER_SCHEMA,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn role_signer(role: AuthorityRole) -> RoleSigner {
    RoleSigner::new(role, Arc::new(Keypair::generate()))
}

fn source_subject() -> String {
    chio_did::DidChio::for_public_key(&Keypair::generate().public_key()).to_string()
}

fn source_window() -> FinancialCredentialWindowV1 {
    FinancialCredentialWindowV1 {
        starts_at: 100,
        ends_at: 200,
    }
}

// Only the row at 150 is disclosed. Sign its neighbors under the same pin,
// including those outside the requested window, to build the full index.
fn boundary_fixture(
    family: FinancialCredentialFamilyV1,
    timestamps: &[u64],
) -> TestResult<(
    FinancialSourceCompletenessAttestationRequestV1,
    Vec<FinancialSourceCommittedLeafV1>,
)> {
    let signer = role_signer(AuthorityRole::Capability);
    let subject = source_subject();
    let trust = FinancialSourceTrustV1::new(signer.public_key()?, None)?;
    let mut selected = None;
    let mut leaves = Vec::new();
    for (index, &issued_at) in timestamps.iter().enumerate() {
        let window = if issued_at == 150 {
            source_window()
        } else {
            FinancialCredentialWindowV1 {
                starts_at: 0,
                ends_at: 300,
            }
        };
        let request = match family {
            FinancialCredentialFamilyV1::PremiumHistory => {
                super::prepare_premium_history_financial_source(
                    &[signed_underwriting_decision_fixture(
                        &subject, &signer, issued_at,
                    )?],
                    window,
                    &trust,
                )?
            }
            FinancialCredentialFamilyV1::LossHistory => {
                super::prepare_loss_history_financial_source(
                    &[signed_loss_event_fixture(&subject, &signer, issued_at)?],
                    window,
                    &trust,
                )?
            }
            _ => return Err("expected a native credit source".into()),
        };
        let [member] = request.expected_members.as_slice() else {
            return Err("expected a single committed source member".into());
        };
        leaves.push(FinancialSourceCommittedLeafV1 {
            index: u64::try_from(index)?,
            query_key: member.query_key.clone(),
            source_artifact_digest: member.source_artifact_digest,
        });
        if issued_at == 150 {
            selected = Some(request);
        }
    }
    Ok((selected.ok_or("missing disclosed row")?, leaves))
}

fn index_fixture(
    leaves: &[FinancialSourceCommittedLeafV1],
) -> TestResult<(MerkleTree, Vec<FinancialSourceCommittedLeafProofV1>)> {
    let bytes = leaves
        .iter()
        .map(canonical_json_bytes)
        .collect::<Result<Vec<_>, _>>()?;
    let tree = MerkleTree::from_leaves(&bytes)?;
    let proofs = leaves
        .iter()
        .enumerate()
        .map(|(index, leaf)| {
            let proof = tree.inclusion_proof(index)?;
            Ok(FinancialSourceCommittedLeafProofV1 {
                leaf: leaf.clone(),
                index_proof: FinancialSourceMerkleProofV1 {
                    tree_size: u64::try_from(proof.tree_size)?,
                    leaf_index: u64::try_from(proof.leaf_index)?,
                    audit_path: proof.audit_path.iter().map(|hash| hash.to_hex()).collect(),
                },
            })
        })
        .collect::<TestResult<Vec<_>>>()?;
    Ok((tree, proofs))
}

fn checkpoint_body(
    authority: &PublicKey,
    store_generation: u64,
    checkpoint_sequence: u64,
) -> FinancialSourceCheckpointBodyV1 {
    FinancialSourceCheckpointBodyV1 {
        schema: FINANCIAL_SOURCE_CHECKPOINT_SCHEMA_V1.to_string(),
        source_id: "source".to_string(),
        checkpoint_authority_epoch: 1,
        checkpoint_authority_key: authority.id(),
        store_generation,
        checkpoint_sequence,
        cutoff: 200,
        window: source_window(),
        index_size: 1,
        range_root: "22".repeat(32),
        index_root: "33".repeat(32),
        lower_boundary: FinancialSourceCompletenessBoundaryV1::SourceEdge,
        upper_boundary: FinancialSourceCompletenessBoundaryV1::SourceEdge,
        issued_at: 200,
        expires_at: 300,
    }
}

fn exact_checkpoint_pin(
    body: &FinancialSourceCheckpointBodyV1,
    authority: &PublicKey,
) -> TestResult<FinancialSourceAuthorityPinV1> {
    let digest = super::domain_digest(
        SOURCE_CHECKPOINT_DIGEST_DOMAIN,
        &canonical_json_bytes(body)?,
    );
    Ok(FinancialSourceAuthorityPinV1::from_operator_config(
        FinancialSourceAuthorityPinConfigV1 {
            source_id: body.source_id.clone(),
            checkpoint_authority_epoch: body.checkpoint_authority_epoch,
            checkpoint_authority_key: authority.clone(),
            store_generation: body.store_generation,
            checkpoint_sequence: body.checkpoint_sequence,
            checkpoint_digest: digest,
            cutoff: body.cutoff,
            index_root: body.index_root.clone(),
        },
    )?)
}

fn signed_proof(
    request: &FinancialSourceCompletenessAttestationRequestV1,
) -> TestResult<(
    SignedFinancialSourceCompletenessAttestationV1,
    QualifiedFinancialSourceCheckpointV1,
)> {
    signed_proof_with_authority(request, &role_signer(AuthorityRole::Subject))
}

fn signed_proof_with_authority(
    request: &FinancialSourceCompletenessAttestationRequestV1,
    authority: &RoleSigner,
) -> TestResult<(
    SignedFinancialSourceCompletenessAttestationV1,
    QualifiedFinancialSourceCheckpointV1,
)> {
    let authority_key = authority.public_key()?;
    let leaves = request
        .expected_members
        .iter()
        .enumerate()
        .map(|(index, item)| {
            Ok(FinancialSourceCommittedLeafV1 {
                index: u64::try_from(index)?,
                query_key: item.query_key.clone(),
                source_artifact_digest: item.source_artifact_digest,
            })
        })
        .collect::<TestResult<Vec<_>>>()?;
    let (tree, committed_leaves) = index_fixture(&leaves)?;
    let mut body = checkpoint_body(&authority_key, 1, 1);
    body.cutoff = request.cutoff;
    body.window = request.window.clone();
    body.index_size = u64::try_from(leaves.len())?;
    body.index_root = tree.root().to_hex();
    body.range_root = body.index_root.clone();
    let checkpoint = super::qualify_financial_source_checkpoint(
        &SignedFinancialSourceCheckpointV1::sign(body.clone(), authority)?,
        &exact_checkpoint_pin(&body, &authority_key)?,
        210,
    )?;
    let proof = SignedFinancialSourceCompletenessAttestationV1::sign(
        FinancialSourceCompletenessAttestationBodyV1 {
            schema: FINANCIAL_SOURCE_COMPLETENESS_ATTESTATION_SCHEMA_V1.into(),
            source_id: body.source_id,
            source_family: request.source_family,
            subject: request.subject.clone(),
            source_signer_key: request.source_signer_key,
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
        authority,
    )?;
    Ok((proof, checkpoint))
}

fn signed_underwriting_decision_fixture(
    subject_key: &str,
    signer: &RoleSigner,
    issued_at: u64,
) -> TestResult<crate::underwriting::SignedUnderwritingDecision> {
    let generated_at = issued_at - 1;
    let input = crate::underwriting::UnderwritingPolicyInput {
        schema: crate::underwriting::UNDERWRITING_POLICY_INPUT_SCHEMA.to_string(),
        generated_at,
        filters: crate::underwriting::UnderwritingPolicyInputQuery {
            agent_subject: Some(subject_key.to_string()),
            receipt_limit: Some(10),
            ..crate::underwriting::UnderwritingPolicyInputQuery::default()
        },
        taxonomy: crate::underwriting::UnderwritingRiskTaxonomy::default(),
        receipts: crate::underwriting::UnderwritingReceiptEvidence {
            matching_receipts: 2,
            returned_receipts: 2,
            allow_count: 2,
            deny_count: 0,
            cancelled_count: 0,
            incomplete_count: 0,
            governed_receipts: 2,
            approval_receipts: 2,
            approved_receipts: 2,
            call_chain_receipts: 0,
            runtime_assurance_receipts: 2,
            pending_settlement_receipts: 0,
            failed_settlement_receipts: 0,
            actionable_settlement_receipts: 0,
            metered_receipts: 0,
            actionable_metered_receipts: 0,
            shared_evidence_reference_count: 0,
            shared_evidence_proof_required_count: 0,
            receipt_refs: vec![crate::underwriting::UnderwritingEvidenceReference {
                kind: crate::underwriting::UnderwritingEvidenceKind::Receipt,
                reference_id: "unresolved-receipt".to_string(),
                observed_at: Some(generated_at - 1),
                digest_sha256: None,
                locator: Some("receipt:unresolved".to_string()),
            }],
        },
        reputation: Some(crate::underwriting::UnderwritingReputationEvidence {
            subject_key: subject_key.to_string(),
            effective_score_ppm: chio_core_types::Ppm::from_const(930_000),
            probationary: false,
            resolved_tier: Some("trusted".to_string()),
            imported_signal_count: 0,
            accepted_imported_signal_count: 0,
        }),
        certification: Some(crate::underwriting::UnderwritingCertificationEvidence {
            tool_server_id: "server-1".to_string(),
            state: crate::underwriting::UnderwritingCertificationState::Active,
            artifact_id: Some("cert-1".to_string()),
            verdict: Some("pass".to_string()),
            checked_at: Some(generated_at),
            published_at: Some(generated_at),
        }),
        runtime_assurance: Some(crate::underwriting::UnderwritingRuntimeAssuranceEvidence {
            governed_receipts: 2,
            runtime_assurance_receipts: 2,
            highest_tier: Some(
                crate::capability::runtime_attestation::RuntimeAssuranceTier::Verified,
            ),
            latest_schema: Some("chio.runtime-attestation.enterprise.v1".to_string()),
            latest_verifier_family: Some(
                crate::appraisal::AttestationVerifierFamily::EnterpriseVerifier,
            ),
            latest_verifier: Some("verifier.chio".to_string()),
            latest_evidence_sha256: Some("unresolved-runtime-evidence".to_string()),
            observed_verifier_families: vec![
                crate::appraisal::AttestationVerifierFamily::EnterpriseVerifier,
            ],
        }),
        compliance_score: None,
        signals: Vec::new(),
    };
    let evaluation = crate::underwriting::evaluate_underwriting_policy_input(
        input,
        &crate::underwriting::UnderwritingDecisionPolicy::default(),
    )?;
    let artifact = crate::underwriting::build_underwriting_decision_artifact(
        evaluation,
        issued_at,
        None,
        Some(crate::capability::scope::MonetaryAmount {
            units: 10_000,
            currency: "USD".to_string(),
        }),
    )?;
    Ok(crate::underwriting::SignedUnderwritingDecision::sign(
        artifact, signer,
    )?)
}

fn signed_loss_event_fixture(
    subject_key: &str,
    signer: &RoleSigner,
    issued_at: u64,
) -> TestResult<SignedCreditLossLifecycle> {
    let amount = crate::capability::scope::MonetaryAmount {
        units: 1_000,
        currency: "USD".to_string(),
    };
    Ok(SignedCreditLossLifecycle::sign(
        crate::CreditLossLifecycleArtifact {
            schema: CREDIT_LOSS_LIFECYCLE_ARTIFACT_SCHEMA.to_string(),
            event_id: format!("loss-{issued_at}"),
            issued_at,
            bond_id: "bond-1".to_string(),
            event_kind: crate::CreditLossLifecycleEventKind::Delinquency,
            projected_bond_lifecycle_state: crate::CreditBondLifecycleState::Active,
            reserve_control_source_id: None,
            authority_chain: Vec::new(),
            execution_window: None,
            rail: None,
            observed_execution: None,
            reconciled_state: None,
            execution_state: None,
            appeal_state: None,
            appeal_window_ends_at: None,
            description: Some("signed event without reconciliation evidence".to_string()),
            report: crate::CreditLossLifecycleReport {
                schema: CREDIT_LOSS_LIFECYCLE_REPORT_SCHEMA.to_string(),
                generated_at: issued_at - 1,
                query: crate::CreditLossLifecycleQuery {
                    bond_id: "bond-1".to_string(),
                    event_kind: crate::CreditLossLifecycleEventKind::Delinquency,
                    amount: Some(amount.clone()),
                },
                summary: crate::CreditLossLifecycleSummary {
                    bond_id: "bond-1".to_string(),
                    facility_id: Some("facility-1".to_string()),
                    capability_id: Some("capability-1".to_string()),
                    agent_subject: Some(subject_key.to_string()),
                    tool_server: Some("server-1".to_string()),
                    tool_name: Some("tool-1".to_string()),
                    current_bond_lifecycle_state: crate::CreditBondLifecycleState::Active,
                    projected_bond_lifecycle_state: crate::CreditBondLifecycleState::Active,
                    current_delinquent_amount: Some(amount.clone()),
                    current_recovered_amount: None,
                    current_written_off_amount: None,
                    current_released_reserve_amount: None,
                    current_slashed_reserve_amount: None,
                    outstanding_delinquent_amount: Some(amount.clone()),
                    releaseable_reserve_amount: Some(amount.clone()),
                    reserve_control_source_id: None,
                    execution_state: None,
                    appeal_state: None,
                    appeal_window_ends_at: None,
                    event_amount: Some(amount),
                },
                support_boundary: crate::CreditLossLifecycleSupportBoundary::default(),
                findings: Vec::new(),
            },
        },
        signer,
    )?)
}

#[test]
fn settlement_reliability_ratio_uses_exact_u128_floor_division() -> TestResult {
    assert_eq!(settlement_reliability_ratio_bps(2, 3)?, 6_666);
    assert_eq!(
        settlement_reliability_ratio_bps(
            chio_fincred::MAX_I_JSON_SAFE_INTEGER,
            chio_fincred::MAX_I_JSON_SAFE_INTEGER,
        )?,
        10_000
    );
    Ok(())
}

#[test]
fn settlement_reliability_ratio_rejects_zero_inconsistent_or_unsafe_counts() {
    assert!(matches!(
        settlement_reliability_ratio_bps(0, 0),
        Err(FinancialCredentialProjectionError::EmptyWindow)
    ));
    assert!(matches!(
        settlement_reliability_ratio_bps(4, 3),
        Err(FinancialCredentialProjectionError::InvalidReliabilityCounts)
    ));
    assert!(matches!(
        settlement_reliability_ratio_bps(1, chio_fincred::MAX_I_JSON_SAFE_INTEGER + 1),
        Err(FinancialCredentialProjectionError::IJsonIntegerOutOfRange)
    ));
}

#[test]
fn unresolved_signed_sources_cannot_overclaim_assurance() -> TestResult {
    let signer = role_signer(AuthorityRole::Capability);
    let trust = FinancialSourceTrustV1::new(signer.public_key()?, None)?;
    let subject = source_subject();
    let issued_at = 200;
    let window = FinancialCredentialWindowV1 {
        starts_at: 100,
        ends_at: 201,
    };

    let decision = signed_underwriting_decision_fixture(&subject, &signer, issued_at)?;
    let premium = super::prepare_premium_history_financial_source(
        std::slice::from_ref(&decision),
        window.clone(),
        &trust,
    )?;
    assert_eq!(premium.subject, subject);
    assert_eq!(premium.source_signer_key, signer.public_key()?.id());
    assert_eq!(premium.source_artifact_digests, [decision.body_ref()?]);
    assert_eq!(premium.expected_members.len(), 1);
    assert_eq!(
        premium.maximum_source_evidence_class,
        ProvenanceEvidenceClass::Asserted
    );
    assert!(premium
        .expected_members
        .iter()
        .all(|member| member.evidence_class == ProvenanceEvidenceClass::Asserted));
    assert_eq!(
        validate_financial_source_disclosure(
            premium.source_family,
            &premium.subject,
            &trust,
            &premium.disclosure,
        )?
        .source_evidence_class(),
        ProvenanceEvidenceClass::Asserted
    );

    let loss_signer = role_signer(AuthorityRole::Capability);
    let loss_trust = FinancialSourceTrustV1::new(loss_signer.public_key()?, None)?;
    let event = signed_loss_event_fixture(&subject, &loss_signer, issued_at)?;
    let loss = super::prepare_loss_history_financial_source(
        std::slice::from_ref(&event),
        window,
        &loss_trust,
    )?;
    assert_eq!(loss.subject, subject);
    assert_eq!(loss.source_signer_key, loss_signer.public_key()?.id());
    assert_eq!(loss.source_artifact_digests, [event.body_ref()?]);
    assert_eq!(loss.expected_members.len(), 1);
    assert_eq!(
        loss.maximum_source_evidence_class,
        ProvenanceEvidenceClass::Observed
    );
    assert!(loss
        .expected_members
        .iter()
        .all(|member| member.evidence_class == ProvenanceEvidenceClass::Asserted));
    assert_eq!(
        validate_financial_source_disclosure(
            loss.source_family,
            &loss.subject,
            &loss_trust,
            &loss.disclosure,
        )?
        .source_evidence_class(),
        ProvenanceEvidenceClass::Asserted
    );
    Ok(())
}

#[test]
fn exposure_completeness_rejects_summary_counts_that_do_not_match_rows() -> TestResult {
    let signer = role_signer(AuthorityRole::TrustServiceAttestation);
    let member_signer = role_signer(AuthorityRole::Subject);
    let trust =
        FinancialSourceTrustV1::new(signer.public_key()?, Some(member_signer.public_key()?))?;
    let subject = source_subject();
    let decision = subject_tests::decision("decision", Some(&subject));
    let family = FinancialCredentialFamilyV1::ExposureHistory;
    let member =
        super::sign_exposure_decision_financial_source_member(family, &decision, &member_signer)?;
    let report = SignedExposureLedgerReport::sign(
        ExposureLedgerReport {
            schema: EXPOSURE_LEDGER_SCHEMA.to_string(),
            generated_at: 200,
            filters: ExposureLedgerQuery {
                agent_subject: Some(subject),
                ..ExposureLedgerQuery::default()
            },
            support_boundary: ExposureLedgerSupportBoundary::default(),
            summary: ExposureLedgerSummary {
                matching_receipts: 0,
                returned_receipts: 0,
                matching_decisions: 1,
                returned_decisions: 1,
                active_decisions: 1,
                superseded_decisions: 0,
                actionable_receipts: 0,
                pending_settlement_receipts: 0,
                failed_settlement_receipts: 0,
                currencies: Vec::new(),
                mixed_currency_book: false,
                truncated_receipts: false,
                truncated_decisions: false,
            },
            positions: Vec::new(),
            receipts: Vec::new(),
            decisions: vec![decision],
        },
        &signer,
    )?;
    let members = std::slice::from_ref(&member);
    assert_eq!(trust.verify_source(&report)?, report.body_ref()?);
    let (artifacts, expected) = validate_exposure_report_members(&report, family, members, &trust)?;
    let ([artifact], [expected]) = (artifacts.as_slice(), expected.as_slice()) else {
        return Err("expected exactly one exposure decision member".into());
    };
    assert_eq!(artifact.artifact_digest, member.body_ref()?);
    assert_eq!(expected.source_artifact_digest, artifact.artifact_digest);
    let mut mismatched = report.body;
    mismatched.summary.matching_receipts = 1;
    mismatched.summary.returned_receipts = 1;
    let mismatched = SignedExposureLedgerReport::sign(mismatched, &signer)?;
    assert_eq!(trust.verify_source(&mismatched)?, mismatched.body_ref()?);
    assert_eq!(
        validate_exposure_report_members(&mismatched, family, members, &trust),
        Err(FinancialCredentialProjectionError::IncompleteSource)
    );
    Ok(())
}

#[test]
fn checkpoint_qualification_rejects_older_sequence_and_rollback_generation() -> TestResult {
    let authority = role_signer(AuthorityRole::Subject);
    let authority_key = authority.public_key()?;
    let current_body = checkpoint_body(&authority_key, 2, 8);
    let current = SignedFinancialSourceCheckpointV1::sign(current_body.clone(), &authority)?;
    let pin = exact_checkpoint_pin(&current_body, &authority_key)?;
    assert!(super::qualify_financial_source_checkpoint(&current, &pin, 250).is_ok());

    let older =
        SignedFinancialSourceCheckpointV1::sign(checkpoint_body(&authority_key, 2, 7), &authority)?;
    assert!(matches!(
        super::qualify_financial_source_checkpoint(&older, &pin, 250),
        Err(FinancialCredentialProjectionError::InvalidSourceAuthority)
    ));

    let rollback =
        SignedFinancialSourceCheckpointV1::sign(checkpoint_body(&authority_key, 1, 8), &authority)?;
    assert!(matches!(
        super::qualify_financial_source_checkpoint(&rollback, &pin, 250),
        Err(FinancialCredentialProjectionError::InvalidSourceAuthority)
    ));

    let mut substituted_body = current_body;
    substituted_body.schema = "chio.fincred.source-checkpoint.v9".to_string();
    let substituted =
        SignedFinancialSourceCheckpointV1::sign(substituted_body.clone(), &authority)?;
    let substituted_pin = exact_checkpoint_pin(&substituted_body, &authority_key)?;
    assert!(matches!(
        super::qualify_financial_source_checkpoint(&substituted, &substituted_pin, 250),
        Err(FinancialCredentialProjectionError::InvalidSourceAuthority)
    ));
    Ok(())
}

#[test]
fn source_member_and_resolver_boundaries_fail_closed() -> TestResult {
    let signer = role_signer(AuthorityRole::Subject);
    let source = role_signer(AuthorityRole::TrustServiceAttestation);
    let trust = FinancialSourceTrustV1::new(source.public_key()?, Some(signer.public_key()?))?;
    let family = FinancialCredentialFamilyV1::ExposureHistory;
    let subject = source_subject();
    let decision = subject_tests::decision("decision", Some(&subject));
    let member = super::sign_exposure_decision_financial_source_member(family, &decision, &signer)?;
    assert_eq!(
        inspect_financial_source_member(&member, family, &trust)?.source_artifact_digest,
        member.body_ref()?
    );
    let mut substituted = member.body;
    substituted.schema = "chio.fincred.source-member.v9".to_string();
    let substituted = SignedFinancialSourceMemberV1::sign(substituted, &signer)?;
    assert_eq!(
        inspect_financial_source_member(&substituted, family, &trust),
        Err(FinancialCredentialProjectionError::InvalidSourceSchema)
    );

    let native = role_signer(AuthorityRole::Capability);
    let native_trust = FinancialSourceTrustV1::new(native.public_key()?, None)?;
    let underwriting = signed_underwriting_decision_fixture(&subject, &native, 150)?;
    let resolver = FinancialSourceDisclosureV1::Resolver {
        resolver_id: "resolver-1".to_string(),
        references: vec![FinancialSourceArtifactReferenceV1 {
            role: FinancialSourceArtifactRoleV1::Member,
            artifact_schema: crate::underwriting::UNDERWRITING_DECISION_ARTIFACT_SCHEMA.to_string(),
            artifact_digest: underwriting.body_ref()?,
            artifact_id: underwriting.body.decision_id,
        }],
    };
    assert_eq!(
        validate_financial_source_disclosure(
            FinancialCredentialFamilyV1::PremiumHistory,
            &subject,
            &native_trust,
            &resolver,
        ),
        Err(FinancialCredentialProjectionError::ResolverProofSubstrateUnavailable)
    );
    Ok(())
}

#[test]
fn premium_history_rejects_an_omitted_oldest_member_inside_the_declared_window() -> TestResult {
    let family = FinancialCredentialFamilyV1::PremiumHistory;
    let (request, leaves) = boundary_fixture(family, &[100, 150, 250])?;
    let (tree, proofs) = index_fixture(&leaves)?;
    let [oldest, included, _] = proofs.as_slice() else {
        return Err("expected three premium history rows".into());
    };
    let boundary = FinancialSourceCompletenessBoundaryV1::Adjacent {
        leaf_proof: oldest.clone(),
    };

    assert_eq!(
        verify_completeness_boundary(
            &boundary,
            1,
            &included.leaf.query_key,
            true,
            &tree.root(),
            3,
            &request,
        ),
        Err(FinancialCredentialProjectionError::InvalidSourceAttestationBinding)
    );
    Ok(())
}

#[test]
fn loss_history_rejects_an_omitted_newest_member_inside_the_declared_window() -> TestResult {
    let family = FinancialCredentialFamilyV1::LossHistory;
    let (request, leaves) = boundary_fixture(family, &[50, 150, 199])?;
    let (tree, proofs) = index_fixture(&leaves)?;
    let [_, included, newest] = proofs.as_slice() else {
        return Err("expected three loss history rows".into());
    };
    let boundary = FinancialSourceCompletenessBoundaryV1::Adjacent {
        leaf_proof: newest.clone(),
    };

    assert_eq!(
        verify_completeness_boundary(
            &boundary,
            1,
            &included.leaf.query_key,
            false,
            &tree.root(),
            3,
            &request,
        ),
        Err(FinancialCredentialProjectionError::InvalidSourceAttestationBinding)
    );
    Ok(())
}

#[test]
fn exact_window_end_is_rejected_as_a_member_and_accepted_as_upper_adjacent() -> TestResult {
    let family = FinancialCredentialFamilyV1::PremiumHistory;
    let signer = role_signer(AuthorityRole::Capability);
    let trust = FinancialSourceTrustV1::new(signer.public_key()?, None)?;
    let subject = source_subject();
    for ends_at in [200, 100] {
        let decision = signed_underwriting_decision_fixture(&subject, &signer, ends_at)?;
        assert!(matches!(
            super::prepare_premium_history_financial_source(
                &[decision],
                FinancialCredentialWindowV1 {
                    starts_at: 100,
                    ends_at
                },
                &trust,
            ),
            Err(FinancialCredentialProjectionError::IncompleteSource)
        ));
    }

    let (request, leaves) = boundary_fixture(family, &[150, 200])?;
    let (tree, proofs) = index_fixture(&leaves)?;
    let [included, adjacent] = proofs.as_slice() else {
        return Err("expected the included and adjacent rows".into());
    };
    assert_eq!(
        verify_completeness_boundary(
            &FinancialSourceCompletenessBoundaryV1::Adjacent {
                leaf_proof: adjacent.clone(),
            },
            0,
            &included.leaf.query_key,
            false,
            &tree.root(),
            2,
            &request,
        ),
        Ok(())
    );
    Ok(())
}

#[test]
fn completeness_attestation_rejects_body_schema_substitution() -> TestResult {
    let source = role_signer(AuthorityRole::Capability);
    let trust = FinancialSourceTrustV1::new(source.public_key()?, None)?;
    let decision = signed_underwriting_decision_fixture(&source_subject(), &source, 150)?;
    let request =
        super::prepare_premium_history_financial_source(&[decision], source_window(), &trust)?;
    let authority = role_signer(AuthorityRole::Subject);
    let (proof, checkpoint) = signed_proof_with_authority(&request, &authority)?;
    let verify = |candidate: &SignedFinancialSourceCompletenessAttestationV1| {
        verify_source_completeness_attestation(&request, candidate, &checkpoint, 200, &trust)
    };
    assert_eq!(verify(&proof)?, ProvenanceEvidenceClass::Asserted);
    let mut substituted = proof.body;
    substituted.schema = "chio.fincred.source-completeness-attestation.v9".to_string();
    let substituted =
        SignedFinancialSourceCompletenessAttestationV1::sign(substituted, &authority)?;
    assert_eq!(
        verify(&substituted),
        Err(FinancialCredentialProjectionError::InvalidSourceAttestationBinding)
    );
    Ok(())
}

#[test]
fn completeness_proof_rejects_window_shrink_substitution() -> TestResult {
    let source = role_signer(AuthorityRole::Capability);
    let trust = FinancialSourceTrustV1::new(source.public_key()?, None)?;
    let decisions = [signed_underwriting_decision_fixture(
        &source_subject(),
        &source,
        150,
    )?];
    let prepare =
        |window| super::prepare_premium_history_financial_source(&decisions, window, &trust);
    let request = prepare(source_window())?;
    // The second case retains the original cutoff and changes just the start.
    for ends_at in [175, 200] {
        let narrower = prepare(FinancialCredentialWindowV1 {
            starts_at: 125,
            ends_at,
        })?;
        assert_eq!(request.disclosure_digest, narrower.disclosure_digest);
        let (proof, checkpoint) = signed_proof(&narrower)?;
        assert_eq!(
            verify_source_completeness_attestation(&narrower, &proof, &checkpoint, 200, &trust)?,
            ProvenanceEvidenceClass::Asserted
        );
        assert_eq!(
            verify_source_completeness_attestation(&request, &proof, &checkpoint, 200, &trust),
            Err(FinancialCredentialProjectionError::InvalidSourceAttestationBinding)
        );
    }
    Ok(())
}

#[test]
fn checkpoint_resigning_preserves_the_pin_but_cannot_replace_its_authority() -> TestResult {
    let authority = role_signer(AuthorityRole::Subject);
    let authority_key = authority.public_key()?;
    let body = checkpoint_body(&authority_key, 2, 8);
    let pin = exact_checkpoint_pin(&body, &authority_key)?;
    let original = SignedFinancialSourceCheckpointV1::sign(body.clone(), &authority)?;
    let renewed = SignedFinancialSourceCheckpointV1::sign(body.clone(), &authority)?;
    let expected = super::qualify_financial_source_checkpoint(&original, &pin, 250)?;
    let actual = super::qualify_financial_source_checkpoint(&renewed, &pin, 250)?;
    assert_eq!(renewed.body_ref()?, original.body_ref()?);
    assert_eq!(actual.checkpoint_digest(), expected.checkpoint_digest());

    let other = role_signer(AuthorityRole::Subject);
    let foreign_pin = exact_checkpoint_pin(&body, &other.public_key()?)?;
    assert!(matches!(
        super::qualify_financial_source_checkpoint(&original, &foreign_pin, 250),
        Err(FinancialCredentialProjectionError::InvalidSourceAuthority)
    ));
    let mut foreign = SignedFinancialSourceCheckpointV1::sign(body, &other)?;
    assert_ne!(foreign.body_ref()?, original.body_ref()?);
    assert!(matches!(
        super::qualify_financial_source_checkpoint(&foreign, &pin, 250),
        Err(FinancialCredentialProjectionError::InvalidSourceAuthority)
    ));
    foreign.signer = authority_key.id();
    assert_eq!(foreign.body_ref()?, original.body_ref()?);
    assert!(matches!(
        super::qualify_financial_source_checkpoint(&foreign, &pin, 250),
        Err(FinancialCredentialProjectionError::InvalidSourceAttestationSignature)
    ));
    Ok(())
}

#[test]
fn completeness_attestation_requires_the_checkpoint_signer_and_cannot_raise_assurance() -> TestResult
{
    let source = role_signer(AuthorityRole::Capability);
    let trust = FinancialSourceTrustV1::new(source.public_key()?, None)?;
    let event = signed_loss_event_fixture(&source_subject(), &source, 150)?;
    let request = super::prepare_loss_history_financial_source(&[event], source_window(), &trust)?;
    let authority = role_signer(AuthorityRole::Subject);
    let (proof, checkpoint) = signed_proof_with_authority(&request, &authority)?;
    let verify = |candidate: &SignedFinancialSourceCompletenessAttestationV1| {
        verify_source_completeness_attestation(&request, candidate, &checkpoint, 210, &trust)
    };
    let renewed =
        SignedFinancialSourceCompletenessAttestationV1::sign(proof.body.clone(), &authority)?;
    assert_eq!(renewed.body_ref()?, proof.body_ref()?);
    assert_eq!(verify(&renewed)?, ProvenanceEvidenceClass::Asserted);

    let other = role_signer(AuthorityRole::Subject);
    let mut foreign =
        SignedFinancialSourceCompletenessAttestationV1::sign(proof.body.clone(), &other)?;
    assert_eq!(
        verify(&foreign),
        Err(FinancialCredentialProjectionError::InvalidSourceAttestationBinding)
    );
    foreign.signer = authority.public_key()?.id();
    assert_eq!(foreign.body_ref()?, proof.body_ref()?);
    assert_eq!(
        verify(&foreign),
        Err(FinancialCredentialProjectionError::InvalidSourceAttestationSignature)
    );
    let mut overclaim = proof.body;
    overclaim.source_evidence_class = ProvenanceEvidenceClass::Verified;
    let overclaim = SignedFinancialSourceCompletenessAttestationV1::sign(overclaim, &authority)?;
    assert_eq!(
        verify(&overclaim),
        Err(FinancialCredentialProjectionError::InvalidSourceAttestationBinding)
    );
    Ok(())
}

#[test]
fn premium_history_rechecks_the_signature_when_a_signed_body_ref_is_reused() -> TestResult {
    let source = role_signer(AuthorityRole::Capability);
    let trust = FinancialSourceTrustV1::new(source.public_key()?, None)?;
    let decision = signed_underwriting_decision_fixture(&source_subject(), &source, 150)?;
    let request = super::prepare_premium_history_financial_source(
        std::slice::from_ref(&decision),
        source_window(),
        &trust,
    )?;
    let (proof, checkpoint) = signed_proof(&request)?;
    let renewed =
        crate::underwriting::SignedUnderwritingDecision::sign(decision.body.clone(), &source)?;
    assert_eq!(decision.body_ref()?, renewed.body_ref()?);
    let issuance = super::verify_premium_history_financial_credential_input(
        std::slice::from_ref(&renewed),
        source_window(),
        &proof,
        &checkpoint,
        210,
        &trust,
    )?;
    let (_, evidence, class, _, _) = issuance.into_validated_parts();
    assert_eq!(class, ProvenanceEvidenceClass::Asserted);
    assert_eq!(
        super::source_disclosure_digest(&evidence.source_disclosure)?,
        request.disclosure_digest
    );

    let other = role_signer(AuthorityRole::Capability);
    let foreign = crate::underwriting::SignedUnderwritingDecision::sign(decision.body, &other)?;
    assert_ne!(foreign.body_ref()?, renewed.body_ref()?);
    assert_eq!(
        super::prepare_premium_history_financial_source(
            std::slice::from_ref(&foreign),
            source_window(),
            &trust
        ),
        Err(FinancialCredentialProjectionError::InvalidSourceAuthority)
    );
    let mut invalid = renewed;
    invalid.signature = foreign.signature;
    let mut forged = request;
    let FinancialSourceDisclosureV1::Bundled { artifacts } = &mut forged.disclosure else {
        return Err("expected bundled underwriting evidence".into());
    };
    let [artifact] = artifacts.as_mut_slice() else {
        return Err("expected a single underwriting artifact".into());
    };
    assert_eq!(artifact.artifact_digest, invalid.body_ref()?);
    artifact.canonical_artifact = super::canonical_json_string(&invalid)?;
    assert_eq!(
        super::source_disclosure_digest(&forged.disclosure)?,
        forged.disclosure_digest
    );
    assert_eq!(
        verify_source_completeness_attestation(&forged, &proof, &checkpoint, 210, &trust),
        Err(FinancialCredentialProjectionError::InvalidSourceSignature)
    );
    Ok(())
}

#[test]
fn loss_history_resigning_preserves_the_disclosure_and_requires_the_capability_pin() -> TestResult {
    let source = role_signer(AuthorityRole::Capability);
    let source_key = source.public_key()?;
    let trust = FinancialSourceTrustV1::new(source_key.clone(), None)?;
    let event = signed_loss_event_fixture(&source_subject(), &source, 150)?;
    let request = super::prepare_loss_history_financial_source(
        std::slice::from_ref(&event),
        source_window(),
        &trust,
    )?;
    let (proof, checkpoint) = signed_proof(&request)?;
    let renewed = SignedCreditLossLifecycle::sign(event.body.clone(), &source)?;
    assert_eq!(event.body_ref()?, renewed.body_ref()?);
    let issuance = super::verify_loss_history_financial_credential_input(
        &[renewed],
        source_window(),
        &proof,
        &checkpoint,
        210,
        &trust,
    )?;
    let (_, evidence, class, _, _) = issuance.into_validated_parts();
    assert_eq!(class, ProvenanceEvidenceClass::Asserted);
    assert_eq!(
        super::source_disclosure_digest(&evidence.source_disclosure)?,
        request.disclosure_digest
    );

    let other = role_signer(AuthorityRole::Capability);
    let other_trust = FinancialSourceTrustV1::new(other.public_key()?, None)?;
    assert_eq!(
        validate_financial_source_disclosure(
            request.source_family,
            &request.subject,
            &other_trust,
            &request.disclosure
        ),
        Err(FinancialCredentialProjectionError::InvalidSourceAuthority)
    );
    assert_eq!(
        verify_source_completeness_attestation(&request, &proof, &checkpoint, 210, &other_trust),
        Err(FinancialCredentialProjectionError::InvalidSourceAttestationBinding)
    );
    let report_trust = FinancialSourceTrustV1::new(
        source_key,
        Some(role_signer(AuthorityRole::Subject).public_key()?),
    )?;
    assert_eq!(
        super::prepare_loss_history_financial_source(&[event], source_window(), &report_trust),
        Err(FinancialCredentialProjectionError::InvalidSourceSignature)
    );
    Ok(())
}

fn sized_loss_event(
    subject: &str,
    source: &RoleSigner,
    issued_at: u64,
    bytes: usize,
) -> TestResult<SignedCreditLossLifecycle> {
    let mut event = signed_loss_event_fixture(subject, source, issued_at)?;
    let padding = bytes
        .checked_sub(canonical_json_bytes(&event)?.len())
        .ok_or("loss fixture exceeds requested length")?;
    event
        .body
        .description
        .as_mut()
        .ok_or("missing description")?
        .push_str(&"x".repeat(padding));
    let event = SignedCreditLossLifecycle::sign(event.body, source)?;
    assert_eq!(canonical_json_bytes(&event)?.len(), bytes);
    Ok(event)
}

#[test]
fn loss_history_accepts_two_mib_of_signed_sources_and_refuses_one_more_byte() -> TestResult {
    let source = role_signer(AuthorityRole::Capability);
    let subject = source_subject();
    let trust = FinancialSourceTrustV1::new(source.public_key()?, None)?;
    let event = |time, size| sized_loss_event(&subject, &source, time, size);
    let limit = 512 * 1024;
    let mut events = [
        event(150, limit)?,
        event(151, limit)?,
        event(152, limit)?,
        event(153, limit / 2)?,
        event(154, limit / 2)?,
    ];
    let prepare = |events: &[SignedCreditLossLifecycle]| {
        super::prepare_loss_history_financial_source(events, source_window(), &trust)
    };
    let request = prepare(&events)?;
    let validate = |disclosure: &FinancialSourceDisclosureV1| {
        validate_financial_source_disclosure(request.source_family, &subject, &trust, disclosure)
    };
    assert_eq!(validate(&request.disclosure)?.expected_members().len(), 5);
    let FinancialSourceDisclosureV1::Bundled { mut artifacts } = request.disclosure else {
        return Err("expected a bundled disclosure".into());
    };
    let total = |items: &[super::FinancialSourceBundleArtifactV1]| {
        items
            .iter()
            .map(|item| item.canonical_artifact.len())
            .sum::<usize>()
    };
    assert_eq!(total(&artifacts), 2 * 1024 * 1024);
    let final_event = events.last_mut().ok_or("missing loss event")?;
    let prior = final_event.body_ref()?;
    *final_event = event(154, limit / 2 + 1)?;
    let replacement = super::source_bundle_artifact(
        FinancialSourceArtifactRoleV1::Member,
        CREDIT_LOSS_LIFECYCLE_ARTIFACT_SCHEMA,
        final_event,
    )?;
    *artifacts
        .iter_mut()
        .find(|item| item.artifact_digest == prior)
        .ok_or("missing final carrier")? = replacement;
    assert_eq!(total(&artifacts), 2 * 1024 * 1024 + 1);
    let too_large = || {
        FinancialCredentialProjectionError::InvalidSource(
            "source bundle exceeds the combined byte limit".into(),
        )
    };
    assert_eq!(prepare(&events), Err(too_large()));
    // A bad signature on the first item must not hide the final byte excess.
    events
        .first_mut()
        .ok_or("missing first event")?
        .body
        .issued_at = 140;
    assert_eq!(prepare(&events), Err(too_large()));
    assert_eq!(
        validate(&FinancialSourceDisclosureV1::Bundled { artifacts }),
        Err(too_large())
    );
    Ok(())
}

#[test]
fn source_byte_preflight_precedes_any_signature_or_json_check() -> TestResult {
    let source = role_signer(AuthorityRole::Capability);
    let subject = source_subject();
    let trust = FinancialSourceTrustV1::new(source.public_key()?, None)?;
    let mut first = signed_loss_event_fixture(&subject, &source, 150)?;
    first.body.issued_at = 140;
    let last = sized_loss_event(&subject, &source, 151, 512 * 1024 + 1)?;
    assert!(matches!(
        super::prepare_loss_history_financial_source(&[first, last], source_window(), &trust),
        Err(FinancialCredentialProjectionError::InvalidSource(message))
            if message.contains("source artifact exceeds")
    ));
    let mut artifact = super::FinancialSourceBundleArtifactV1 {
        role: FinancialSourceArtifactRoleV1::Member,
        artifact_schema: CREDIT_LOSS_LIFECYCLE_ARTIFACT_SCHEMA.into(),
        artifact_digest: signed_loss_event_fixture(&subject, &source, 152)?.body_ref()?,
        canonical_artifact: "x".repeat(512 * 1024),
    };
    let mut artifacts = vec![artifact.clone(); 4];
    artifact.canonical_artifact = "x".into();
    artifacts.push(artifact);
    assert!(matches!(
        validate_financial_source_disclosure(
            FinancialCredentialFamilyV1::LossHistory,
            &subject,
            &trust,
            &FinancialSourceDisclosureV1::Bundled { artifacts },
        ),
        Err(FinancialCredentialProjectionError::InvalidSource(message))
            if message.contains("combined byte limit")
    ));
    Ok(())
}

#[test]
fn bounded_proof_shape_precedes_source_and_attestation_verification() -> TestResult {
    use FinancialCredentialProjectionError::InvalidSourceAttestationBinding;
    let source = role_signer(AuthorityRole::Capability);
    let trust = FinancialSourceTrustV1::new(source.public_key()?, None)?;
    let mut event = signed_loss_event_fixture(&source_subject(), &source, 150)?;
    let request = super::prepare_loss_history_financial_source(
        std::slice::from_ref(&event),
        source_window(),
        &trust,
    )?;
    let (proof, checkpoint) = signed_proof(&request)?;
    let mut candidate = proof.clone();
    let first = proof.body.committed_leaves.first().ok_or("missing proof")?;
    // Exact preflight limits do not establish Merkle inclusion or coverage.
    candidate.body.committed_leaves = vec![first.clone(); 256];
    candidate.body.source_artifact_digests = vec![first.leaf.source_artifact_digest; 256];
    super::verification::preflight_attestation(&candidate, 256)?;
    candidate
        .body
        .source_artifact_digests
        .push(first.leaf.source_artifact_digest);
    assert_eq!(
        super::verification::preflight_attestation(&candidate, 256),
        Err(InvalidSourceAttestationBinding)
    );
    candidate.body.committed_leaves.push(first.clone());
    assert_eq!(
        super::verification::preflight_attestation(&candidate, 257),
        Err(InvalidSourceAttestationBinding)
    );

    let mut leaf = first.clone();
    leaf.index_proof.audit_path = vec!["ab".repeat(32); 64];
    let mut candidate = proof.clone();
    candidate.body.committed_leaves = vec![leaf.clone()];
    super::verification::preflight_attestation(&candidate, 1)?;
    assert_eq!(
        verify_source_completeness_attestation(&request, &candidate, &checkpoint, 210, &trust),
        Err(FinancialCredentialProjectionError::InvalidSourceAttestationSignature)
    );
    leaf.index_proof.audit_path.push("cd".repeat(32));
    candidate.body.committed_leaves = vec![leaf.clone()];
    assert_eq!(
        verify_source_completeness_attestation(&request, &candidate, &checkpoint, 210, &trust),
        Err(InvalidSourceAttestationBinding)
    );
    event.body.issued_at = 140;
    let verify = |candidate: &SignedFinancialSourceCompletenessAttestationV1| {
        super::verify_loss_history_financial_credential_input(
            std::slice::from_ref(&event),
            source_window(),
            candidate,
            &checkpoint,
            210,
            &trust,
        )
    };
    assert!(matches!(
        verify(&proof),
        Err(FinancialCredentialProjectionError::InvalidSourceSignature)
    ));
    assert!(matches!(
        verify(&candidate),
        Err(InvalidSourceAttestationBinding)
    ));
    for lower in [true, false] {
        let mut adjacent = proof.clone();
        let boundary = FinancialSourceCompletenessBoundaryV1::Adjacent {
            leaf_proof: leaf.clone(),
        };
        let mut body = checkpoint.body().clone();
        if lower {
            adjacent.body.lower_boundary = boundary.clone();
            body.lower_boundary = boundary;
        } else {
            adjacent.body.upper_boundary = boundary.clone();
            body.upper_boundary = boundary;
        }
        assert!(matches!(
            verify(&adjacent),
            Err(InvalidSourceAttestationBinding)
        ));
        let authority = role_signer(AuthorityRole::Subject);
        let key = authority.public_key()?;
        body.checkpoint_authority_key = key.id();
        let pin = exact_checkpoint_pin(&body, &key)?;
        let signed = SignedFinancialSourceCheckpointV1::sign(body, &authority)?;
        assert!(matches!(
            super::qualify_financial_source_checkpoint(&signed, &pin, 210),
            Err(InvalidSourceAttestationBinding)
        ));
    }
    Ok(())
}

#[path = "subject_tests.rs"]
mod subject_tests;
