use super::*;

use chio_core::{
    capability::{governance::ProvenanceEvidenceClass, scope::MonetaryAmount},
    Keypair, MerkleTree,
};
use chio_credit::financial_credentials::FinancialSourceTrustV1;
use chio_credit::underwriting::{
    SignedUnderwritingDecision, UnderwritingBudgetAction, UnderwritingBudgetRecommendation,
    UnderwritingDecisionArtifact, UnderwritingDecisionLifecycleState, UnderwritingDecisionOutcome,
    UnderwritingDecisionPolicy, UnderwritingDecisionReport, UnderwritingPolicyInput,
    UnderwritingPolicyInputQuery, UnderwritingPremiumQuote, UnderwritingPremiumState,
    UnderwritingReceiptEvidence, UnderwritingReviewState, UnderwritingRiskClass,
    UnderwritingRiskTaxonomy, UNDERWRITING_DECISION_ARTIFACT_SCHEMA,
    UNDERWRITING_DECISION_REPORT_SCHEMA, UNDERWRITING_POLICY_INPUT_SCHEMA,
};
use chio_test_support::duplicate_keys::assert_refused;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn role_signer(role: AuthorityRole, key: &Keypair) -> RoleSigner {
    RoleSigner::new(role, std::sync::Arc::new(key.clone()))
}

fn did(key: &Keypair) -> String {
    DidChio::for_public_key(&key.public_key()).to_string()
}

fn signed_envelope(
    issuer: &Keypair,
    subject: FinancialCredentialSubjectV1,
    evidence: FinancialCredentialEvidenceV1,
    source_evidence_class: ProvenanceEvidenceClass,
    issued_at: u64,
    expires_at: u64,
) -> TestResult<FinancialCredentialEnvelope> {
    let family = subject.family();
    let issuer_did = DidChio::for_public_key(&issuer.public_key());
    let issuance_date = rfc3339_from_unix(issued_at)?;
    let mut envelope = FinancialCredentialEnvelope {
        schema: family.schema().to_string(),
        family,
        credential_id: String::new(),
        context: vec![
            VC_CONTEXT_V1.to_string(),
            CHIO_CREDENTIAL_CONTEXT_V1.to_string(),
        ],
        credential_type: vec![VC_TYPE.to_string(), family.credential_type().to_string()],
        issuer: issuer_did.to_string(),
        issuer_key_epoch: 1,
        issuance_date: issuance_date.clone(),
        expiration_date: rfc3339_from_unix(expires_at)?,
        credential_subject: subject,
        evidence,
        source_evidence_class,
        presentation_evidence_class: ProvenanceEvidenceClass::Asserted,
        proof: CredentialProof {
            proof_type: PROOF_TYPE.to_string(),
            created: issuance_date,
            proof_purpose: PROOF_PURPOSE.to_string(),
            verification_method: issuer_did.verification_method_id(),
            proof_value: Signature::from_bytes(&[0; chio_core::crypto::SIGNATURE_LEN])?,
        },
    };
    envelope.credential_id = envelope.recompute_credential_id()?;
    let (outcome, _) = chio_core::crypto::sign_wrapped(
        &role_signer(AuthorityRole::Subject, issuer),
        envelope.family().schema(),
        &envelope.signing_body(),
    )?;
    envelope.proof.proof_value = outcome.signature;
    Ok(envelope)
}

fn signed_underwriting_decision(
    source: &Keypair,
    subject_key: &str,
    issued_at: u64,
) -> TestResult<SignedUnderwritingDecision> {
    let input = UnderwritingPolicyInput {
        schema: UNDERWRITING_POLICY_INPUT_SCHEMA.to_string(),
        generated_at: issued_at - 1,
        filters: UnderwritingPolicyInputQuery {
            agent_subject: Some(subject_key.to_string()),
            ..UnderwritingPolicyInputQuery::default()
        },
        taxonomy: UnderwritingRiskTaxonomy::default(),
        receipts: UnderwritingReceiptEvidence {
            matching_receipts: 0,
            returned_receipts: 0,
            allow_count: 0,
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
        },
        reputation: None,
        certification: None,
        runtime_assurance: None,
        compliance_score: None,
        signals: Vec::new(),
    };
    Ok(SignedUnderwritingDecision::sign(
        UnderwritingDecisionArtifact {
            schema: UNDERWRITING_DECISION_ARTIFACT_SCHEMA.to_string(),
            decision_id: "decision-at-window-end".to_string(),
            issued_at,
            evaluation: UnderwritingDecisionReport {
                schema: UNDERWRITING_DECISION_REPORT_SCHEMA.to_string(),
                generated_at: issued_at - 1,
                policy: UnderwritingDecisionPolicy::default(),
                outcome: UnderwritingDecisionOutcome::Approve,
                risk_class: UnderwritingRiskClass::Baseline,
                suggested_ceiling_factor_ppm: Some(chio_reputation::Ppm::from_const(1_000_000)),
                findings: Vec::new(),
                input,
            },
            lifecycle_state: UnderwritingDecisionLifecycleState::Active,
            review_state: UnderwritingReviewState::Approved,
            supersedes_decision_id: None,
            budget: UnderwritingBudgetRecommendation {
                action: UnderwritingBudgetAction::Preserve,
                ceiling_factor_ppm: Some(chio_reputation::Ppm::from_const(1_000_000)),
                rationale: "test".to_string(),
            },
            premium: UnderwritingPremiumQuote {
                state: UnderwritingPremiumState::Quoted,
                basis_points: Some(100),
                quoted_amount: Some(MonetaryAmount {
                    units: 7,
                    currency: "USD".to_string(),
                }),
                rationale: "test".to_string(),
            },
        },
        &role_signer(AuthorityRole::Capability, source),
    )?)
}

#[test]
fn signed_reliability_credential_is_explicitly_rejected() -> TestResult {
    let issuer = Keypair::from_seed(&[41; 32]);
    let holder = Keypair::from_seed(&[42; 32]);
    let subject = FinancialCredentialSubjectV1::SettlementReliability(
        SettlementReliabilityCredentialSubjectV1 {
            id: did(&holder),
            on_time_count: 1,
            obligation_count: 1,
            on_time_ratio_bps: 10_000,
        },
    );
    let credential = signed_envelope(
        &issuer,
        subject,
        FinancialCredentialEvidenceV1 {
            window: FinancialCredentialWindowV1 {
                starts_at: 100,
                ends_at: 200,
            },
            source_disclosure: FinancialSourceDisclosureV1::Bundled {
                artifacts: Vec::new(),
            },
            source_completeness_attestations: Vec::new(),
        },
        ProvenanceEvidenceClass::Observed,
        200,
        300,
    )?;
    let bytes = serde_json::to_vec(&credential)?;

    assert!(matches!(
        decode_financial_credential(&bytes),
        Err(CredentialError::FinancialReliabilityProofSubstrateUnavailable)
    ));
    let keys = chio_core::crypto::DisjointRoleKeys::from_pins([(
        AuthorityRole::Subject,
        issuer.public_key(),
    )])?;
    let source = Keypair::from_seed(&[40; 32]);
    assert!(matches!(
        inspect_financial_credential_signature(&credential, &keys, &source.public_key(), None, 200),
        Err(CredentialError::FinancialReliabilityProofSubstrateUnavailable)
    ));
    Ok(())
}

#[test]
fn credential_decode_and_inspection_reject_member_at_exact_window_end() -> TestResult {
    let source = Keypair::from_seed(&[43; 32]);
    let holder = Keypair::from_seed(&[44; 32]);
    let issuer = Keypair::from_seed(&[45; 32]);
    let authority = Keypair::from_seed(&[46; 32]);
    let decision = signed_underwriting_decision(&source, &did(&holder), 200)?;
    let request = chio_credit::financial_credentials::prepare_premium_history_financial_source(
        std::slice::from_ref(&decision),
        FinancialCredentialWindowV1 {
            starts_at: 100,
            ends_at: 201,
        },
        &FinancialSourceTrustV1::new(source.public_key(), None)?,
    )?;
    let expected = request
        .expected_members
        .first()
        .ok_or_else(|| std::io::Error::other("expected source member"))?;
    let leaf = FinancialSourceCommittedLeafV1 {
        index: 0,
        query_key: expected.query_key.clone(),
        source_artifact_digest: expected.source_artifact_digest,
    };
    let tree = MerkleTree::from_leaves(&[canonical_json_bytes(&leaf)?])?;
    let root = tree.root().to_hex();
    let window = FinancialCredentialWindowV1 {
        starts_at: 100,
        ends_at: 200,
    };
    let proof = SignedFinancialSourceCompletenessAttestationV1::sign(
        FinancialSourceCompletenessAttestationBodyV1 {
            schema: FINANCIAL_SOURCE_COMPLETENESS_ATTESTATION_SCHEMA_V1.to_string(),
            source_id: "premium-source".to_string(),
            source_family: FinancialCredentialFamilyV1::PremiumHistory,
            subject: request.subject.clone(),
            source_signer_key: source.public_key().id(),
            checkpoint_authority_epoch: 1,
            checkpoint_authority_key: authority.public_key().id(),
            store_generation: 1,
            checkpoint_sequence: 1,
            checkpoint_digest: "11".repeat(32),
            cutoff: window.ends_at,
            window: window.clone(),
            committed_leaves: vec![FinancialSourceCommittedLeafProofV1 {
                leaf,
                index_proof: FinancialSourceMerkleProofV1 {
                    tree_size: 1,
                    leaf_index: 0,
                    audit_path: Vec::new(),
                },
            }],
            range_root: root.clone(),
            index_root: root,
            lower_boundary: FinancialSourceCompletenessBoundaryV1::SourceEdge,
            upper_boundary: FinancialSourceCompletenessBoundaryV1::SourceEdge,
            source_artifact_digests: request.source_artifact_digests.clone(),
            disclosure_digest: request.disclosure_digest.clone(),
            attestation_reference: "premium-window-proof".to_string(),
            issued_at: 200,
            expires_at: 300,
            source_evidence_class: ProvenanceEvidenceClass::Asserted,
        },
        &role_signer(AuthorityRole::Subject, &authority),
    )?;
    let credential = signed_envelope(
        &issuer,
        FinancialCredentialSubjectV1::PremiumHistory(PremiumHistoryCredentialSubjectV1 {
            id: request.subject,
            quoted_count: 1,
            quoted_amounts: vec![MonetaryAmount {
                units: 7,
                currency: "USD".to_string(),
            }],
        }),
        FinancialCredentialEvidenceV1 {
            window,
            source_disclosure: request.disclosure,
            source_completeness_attestations: vec![proof],
        },
        ProvenanceEvidenceClass::Asserted,
        200,
        250,
    )?;

    let keys = chio_core::crypto::DisjointRoleKeys::from_pins([
        (AuthorityRole::Subject, issuer.public_key()),
        (AuthorityRole::Subject, authority.public_key()),
    ])?;
    // Decoding checks the shape only; the evidence binds under the
    // verifier's source pins, where the gap is refused.
    let bytes = serde_json::to_vec(&credential)?;
    assert_eq!(decode_financial_credential(&bytes)?, credential);
    let inspected =
        inspect_financial_credential_signature(&credential, &keys, &source.public_key(), None, 200);
    assert!(
        matches!(
            &inspected,
            Err(CredentialError::InvalidFinancialCredential(reason))
                if reason.contains("committed leaves contain a gap")
        ),
        "unexpected inspection result: {inspected:?}"
    );
    // The issuer signature is refused when its key is not pinned as Subject.
    let wrong_role = chio_core::crypto::DisjointRoleKeys::from_pins([
        (AuthorityRole::Capability, issuer.public_key()),
        (AuthorityRole::Subject, authority.public_key()),
    ])?;
    assert!(matches!(
        inspect_financial_credential_signature(
            &credential,
            &wrong_role,
            &source.public_key(),
            None,
            200
        ),
        Err(CredentialError::Core(chio_core::Error::UnresolvedSigner {
            role: AuthorityRole::Subject
        }))
    ));
    Ok(())
}

#[test]
fn raw_financial_credentials_refuse_a_repeated_subject_family_or_claims() -> TestResult {
    let issuer = Keypair::from_seed(&[44; 32]);
    let holder = Keypair::from_seed(&[45; 32]);
    let credential = signed_envelope(
        &issuer,
        FinancialCredentialSubjectV1::PremiumHistory(PremiumHistoryCredentialSubjectV1 {
            id: did(&holder),
            quoted_count: 1,
            quoted_amounts: vec![MonetaryAmount {
                units: 7,
                currency: "USD".to_string(),
            }],
        }),
        FinancialCredentialEvidenceV1 {
            window: FinancialCredentialWindowV1 {
                starts_at: 100,
                ends_at: 200,
            },
            source_disclosure: FinancialSourceDisclosureV1::Bundled {
                artifacts: Vec::new(),
            },
            source_completeness_attestations: Vec::new(),
        },
        ProvenanceEvidenceClass::Asserted,
        200,
        300,
    )?;
    let text = serde_json::to_string(&credential)?;
    assert_eq!(
        serde_json::from_str::<FinancialCredentialEnvelope>(&text)?,
        credential
    );
    let subject = serde_json::to_string(&credential.credential_subject)?;
    let claims = subject
        .strip_prefix(r#"{"family":"premium_history","claims":"#)
        .and_then(|rest| rest.strip_suffix('}'))
        .ok_or("subject is family then claims")?;
    let (before, after) = text
        .split_once(subject.as_str())
        .ok_or("credential embeds its subject")?;

    let head = format!(r#"{before}{{"family":"premium_history","family""#);
    let repeated_family = (
        format!(r#"{head}:"premium_history","claims":{claims}}}{after}"#),
        "family",
        head.len(),
    );
    let head = format!(r#"{before}{{"family":"premium_history","claims":{claims},"claims""#);
    let repeated_claims = (format!(r#"{head}:{claims}}}{after}"#), "claims", head.len());

    let wrapper = r#"{"kind":"financial","credential":"#;
    for (raw, key, column) in [repeated_family, repeated_claims] {
        assert_refused::<FinancialCredentialEnvelope>(&raw, key, column);
        assert_refused::<FinancialPassportCredential>(
            &format!("{wrapper}{raw}}}"),
            key,
            wrapper.len() + column,
        );
    }
    Ok(())
}
