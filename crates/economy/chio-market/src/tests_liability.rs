use super::*;

#[test]
fn liability_provider_report_rejects_duplicate_jurisdictions() {
    let mut report = sample_report();
    report.policies.push(report.policies[0].clone());
    let error = require_err(report.validate(), "duplicate jurisdiction rejected");
    assert!(error.detail().contains("duplicate jurisdiction policy"));
}

#[test]
fn liability_provider_report_rejects_invalid_currency() {
    let mut report = sample_report();
    report.policies[0].supported_currencies = vec!["usdollars".to_string()];
    let error = require_err(report.validate(), "invalid currency rejected");
    assert!(error.detail().contains("invalid currency"));
}

#[test]
fn liability_provider_resolution_query_normalizes_fields() {
    let query = LiabilityProviderResolutionQuery {
        provider_id: " carrier-alpha ".to_string(),
        jurisdiction: "US-NY".to_string(),
        coverage_class: LiabilityCoverageClass::ToolExecution,
        currency: "usd".to_string(),
    }
    .normalized();

    assert_eq!(query.provider_id, "carrier-alpha");
    assert_eq!(query.jurisdiction, "us-ny");
    assert_eq!(query.currency, "USD");
}

#[test]
fn liability_quote_request_rejects_currency_mismatch() {
    let report = sample_report();
    let request = LiabilityQuoteRequestArtifact {
        schema: LIABILITY_QUOTE_REQUEST_ARTIFACT_SCHEMA.to_string(),
        quote_request_id: "lqr-test".to_string(),
        issued_at: 1_700_000_000,
        provider_policy: LiabilityProviderPolicyReference {
            provider_id: report.provider_id.clone(),
            provider_record_id: "lpr-test".to_string(),
            display_name: report.display_name.clone(),
            jurisdiction: "us-ny".to_string(),
            coverage_class: LiabilityCoverageClass::ToolExecution,
            currency: "USD".to_string(),
            required_evidence: vec![LiabilityEvidenceRequirement::CreditProviderRiskPackage],
            max_coverage_amount: Some(MonetaryAmount {
                units: 50_000,
                currency: "USD".to_string(),
            }),
            claims_supported: true,
            quote_ttl_seconds: 3_600,
            bound_coverage_supported: true,
        },
        requested_coverage_amount: MonetaryAmount {
            units: 10_000,
            currency: "EUR".to_string(),
        },
        requested_effective_from: 1_700_010_000,
        requested_effective_until: 1_700_020_000,
        risk_package: sample_risk_package(),
        notes: None,
    };

    let error = require_err(request.validate(), "currency mismatch rejected");
    assert!(error
        .detail()
        .contains("currency must match provider policy currency"));
}

#[test]
fn liability_market_workflow_query_normalizes_fields() {
    let query = LiabilityMarketWorkflowQuery {
        quote_request_id: Some(" q-1 ".to_string()),
        provider_id: Some(" carrier-alpha ".to_string()),
        agent_subject: Some(" subject-1 ".to_string()),
        jurisdiction: Some("US-NY".to_string()),
        coverage_class: Some(LiabilityCoverageClass::ToolExecution),
        currency: Some("usd".to_string()),
        limit: Some(500),
    }
    .normalized();

    assert_eq!(query.quote_request_id.as_deref(), Some("q-1"));
    assert_eq!(query.provider_id.as_deref(), Some("carrier-alpha"));
    assert_eq!(query.agent_subject.as_deref(), Some("subject-1"));
    assert_eq!(query.jurisdiction.as_deref(), Some("us-ny"));
    assert_eq!(query.currency.as_deref(), Some("USD"));
    assert_eq!(query.limit, Some(MAX_LIABILITY_MARKET_WORKFLOW_LIMIT));
}

#[test]
fn liability_provider_list_query_normalizes_and_clamps_fields() {
    let query = LiabilityProviderListQuery {
        provider_id: Some("carrier-alpha".to_string()),
        jurisdiction: Some(" US-NY ".to_string()),
        coverage_class: Some(LiabilityCoverageClass::ToolExecution),
        currency: Some(" usd ".to_string()),
        lifecycle_state: Some(LiabilityProviderLifecycleState::Active),
        limit: Some(500),
    }
    .normalized();

    assert_eq!(query.jurisdiction.as_deref(), Some("us-ny"));
    assert_eq!(query.currency.as_deref(), Some("USD"));
    assert_eq!(query.limit, Some(MAX_LIABILITY_PROVIDER_LIST_LIMIT));
}

#[test]
fn liability_provider_resolution_query_rejects_invalid_currency() {
    let error = require_err(
        LiabilityProviderResolutionQuery {
            provider_id: "carrier-alpha".to_string(),
            jurisdiction: "us-ny".to_string(),
            coverage_class: LiabilityCoverageClass::ToolExecution,
            currency: "usdollars".to_string(),
        }
        .validate(),
        "invalid currency rejected",
    );

    assert!(error.detail().contains("three-letter uppercase"));
}

#[test]
fn liability_pricing_authority_envelope_requires_regulated_role() {
    let error = require_err(
        LiabilityPricingAuthorityEnvelope {
            kind: LiabilityPricingAuthorityEnvelopeKind::RegulatedRole,
            delegate_id: "delegate-1".to_string(),
            regulated_role: None,
            authority_chain_ref: None,
        }
        .validate(),
        "regulated role required",
    );

    assert!(error.detail().contains("regulated_role"));
}

#[test]
fn liability_quote_response_validates_quoted_terms_path() {
    let fixtures = sample_market_fixtures();
    assert!(fixtures.quote_response.body.validate().is_ok());
}

#[test]
fn liability_quote_response_rejects_wrong_schema_and_empty_id() {
    let fixtures = sample_market_fixtures();
    let mut response = fixtures.quote_response.body.clone();
    response.schema = "chio.market.quote-response.v0".to_string();
    let error = require_err(response.validate(), "wrong quote response schema rejected");
    assert!(error
        .detail()
        .contains("unsupported liability quote response schema"));

    let mut response = fixtures.quote_response.body.clone();
    response.quote_response_id = " ".to_string();
    let error = require_err(response.validate(), "empty quote response id rejected");
    assert!(error.detail().contains("quote_response_id"));

    let mut response = fixtures.quote_response.body.clone();
    response.quote_response_id = " quote-1 ".to_string();
    let error = require_err(response.validate(), "padded quote response id rejected");
    assert!(error.detail().contains("quote_response_id"));
}

#[test]
fn liability_quote_response_rejects_control_character_id() {
    let fixtures = sample_market_fixtures();
    let mut response = fixtures.quote_response.body.clone();
    response.quote_response_id = "quote-1\nquote-2".to_string();

    let error = require_err(
        response.validate(),
        "control-character quote response id rejected",
    );

    assert!(error.detail().contains("quote_response_id"));
    assert!(error.detail().contains("control characters"));
}

#[test]
fn liability_quote_response_declined_requires_reason() {
    let fixtures = sample_market_fixtures();
    let mut response = fixtures.quote_response.body.clone();
    response.disposition = LiabilityQuoteDisposition::Declined;
    response.quoted_terms = None;
    response.decline_reason = Some("   ".to_string());

    let error = require_err(response.validate(), "declined response requires reason");
    assert!(error
        .detail()
        .contains("declined quote responses require decline_reason"));
}

#[test]
fn liability_pricing_authority_validates_happy_path() {
    let fixtures = sample_market_fixtures();
    assert!(fixtures.pricing_authority.body.validate().is_ok());
}

#[test]
fn liability_pricing_authority_rejects_auto_bind_without_claim_support() {
    let fixtures = sample_market_fixtures();
    let mut authority = fixtures.pricing_authority.body.clone();
    let mut quote_request = authority.quote_request.body.clone();
    quote_request.provider_policy.claims_supported = false;
    authority.quote_request = sign_export(quote_request);
    authority.provider_policy = authority.quote_request.body.provider_policy.clone();

    let error = require_err(authority.validate(), "auto-bind requires claim support");
    assert!(error.detail().contains("cannot enable auto_bind"));
}

#[test]
fn liability_placement_rejects_expired_quote() {
    let fixtures = sample_market_fixtures();
    let mut placement = fixtures.placement.body.clone();
    let expires_at = require_some(
        placement.quote_response.body.quoted_terms.as_ref(),
        "quoted terms",
    )
    .expires_at;
    placement.issued_at = expires_at;

    let error = require_err(placement.validate(), "expired quote rejected");
    assert!(error
        .detail()
        .contains("cannot be issued after the quote expires"));
}

#[test]
fn liability_bound_coverage_rejects_provider_without_bound_coverage() {
    let fixtures = sample_market_fixtures();
    let mut coverage = fixtures.bound_coverage.body.clone();
    let mut placement = coverage.placement.body.clone();
    let mut quote_response = placement.quote_response.body.clone();
    let mut quote_request = quote_response.quote_request.body.clone();
    quote_request.provider_policy.bound_coverage_supported = false;
    quote_response.quote_request = sign_export(quote_request);
    placement.quote_response = sign_export(quote_response);
    coverage.placement = sign_export(placement);

    let error = require_err(coverage.validate(), "provider must support bound coverage");
    assert!(error.detail().contains("does not support bound coverage"));
}

#[test]
fn liability_auto_bind_decision_validates_auto_bound_flow() {
    let fixtures = sample_market_fixtures();
    let decision = LiabilityAutoBindDecisionArtifact {
        schema: LIABILITY_AUTO_BIND_DECISION_ARTIFACT_SCHEMA.to_string(),
        decision_id: "abd-1".to_string(),
        issued_at: 1_700_000_180,
        authority: fixtures.pricing_authority,
        quote_response: fixtures.quote_response,
        disposition: LiabilityAutoBindDisposition::AutoBound,
        findings: Vec::new(),
        placement: Some(fixtures.placement),
        bound_coverage: Some(fixtures.bound_coverage),
    };

    assert!(decision.validate().is_ok());
}

#[test]
fn liability_auto_bind_decision_rejects_manual_review_with_embedded_artifacts() {
    let fixtures = sample_market_fixtures();
    let decision = LiabilityAutoBindDecisionArtifact {
        schema: LIABILITY_AUTO_BIND_DECISION_ARTIFACT_SCHEMA.to_string(),
        decision_id: "abd-1".to_string(),
        issued_at: 1_700_000_180,
        authority: fixtures.pricing_authority,
        quote_response: fixtures.quote_response,
        disposition: LiabilityAutoBindDisposition::ManualReview,
        findings: Vec::new(),
        placement: Some(fixtures.placement),
        bound_coverage: Some(fixtures.bound_coverage),
    };

    let error = require_err(
        decision.validate(),
        "manual review cannot embed issued artifacts",
    );
    assert!(error
        .detail()
        .contains("cannot embed issued placement or bound coverage"));
}

#[test]
fn liability_claim_package_rejects_duplicate_receipts() {
    let fixtures = sample_market_fixtures();
    let mut claim = fixtures.claim_package.body.clone();
    claim.receipt_ids = vec!["rcpt-1".to_string(), "rcpt-1".to_string()];

    let error = require_err(claim.validate(), "duplicate receipt ids rejected");
    assert!(error.detail().contains("receipt references must be unique"));
}

#[test]
fn liability_claim_package_rejects_tampered_bound_coverage_signature() {
    let fixtures = sample_market_fixtures();
    let mut claim = fixtures.claim_package.body.clone();
    claim.bound_coverage.body.policy_number = "POL-forged".to_string();

    let error = require_err(claim.validate(), "tampered coverage rejected");
    assert!(error
        .detail()
        .contains("bound_coverage signature verification failed"));
}

#[test]
fn liability_claim_response_rejects_denied_without_reason() {
    let fixtures = sample_market_fixtures();
    let mut response = fixtures.claim_response.body.clone();
    response.disposition = LiabilityClaimResponseDisposition::Denied;
    response.covered_amount = None;
    response.denial_reason = None;

    let error = require_err(response.validate(), "denied responses require reason");
    assert!(error
        .detail()
        .contains("denied claim responses require denial_reason"));
}

#[test]
fn liability_claim_response_rejects_tampered_nested_claim_signature() {
    let fixtures = sample_market_fixtures();
    let mut response = fixtures.claim_response.body.clone();
    response.claim.body.claim_amount = usd(1);

    let error = require_err(response.validate(), "tampered claim rejected");
    assert!(error
        .detail()
        .contains("claim response claim signature verification failed"));
}

#[test]
fn liability_claim_dispute_rejects_fully_accepted_response() {
    let fixtures = sample_market_fixtures();
    let mut dispute = fixtures.claim_dispute.body.clone();
    let mut provider_response = dispute.provider_response.body.clone();
    provider_response.covered_amount = Some(provider_response.claim.body.claim_amount.clone());
    dispute.provider_response = sign_export(provider_response);

    let error = require_err(
        dispute.validate(),
        "fully accepted response cannot be disputed",
    );
    assert!(error.detail().contains("denied or partially accepted"));
}

#[test]
fn liability_claim_adjudication_rejects_partial_settlement_at_full_amount() {
    let fixtures = sample_market_fixtures();
    let mut adjudication = fixtures.claim_adjudication.body.clone();
    adjudication.awarded_amount = Some(
        adjudication
            .dispute
            .body
            .provider_response
            .body
            .claim
            .body
            .claim_amount
            .clone(),
    );

    let error = require_err(
        adjudication.validate(),
        "partial settlement must be less than full claim",
    );
    assert!(error.detail().contains("must be less than claim_amount"));
}

#[test]
fn liability_claim_workflow_query_normalizes_and_clamps_fields() {
    let query = LiabilityClaimWorkflowQuery {
        claim_id: Some(" clm-1 ".to_string()),
        provider_id: Some(" carrier-alpha ".to_string()),
        agent_subject: Some(" subject-1 ".to_string()),
        jurisdiction: Some("US-NY".to_string()),
        policy_number: Some(" POL-Chio-1 ".to_string()),
        limit: Some(500),
    }
    .normalized();

    assert_eq!(query.claim_id.as_deref(), Some("clm-1"));
    assert_eq!(query.provider_id.as_deref(), Some("carrier-alpha"));
    assert_eq!(query.agent_subject.as_deref(), Some("subject-1"));
    assert_eq!(query.jurisdiction.as_deref(), Some("us-ny"));
    assert_eq!(query.policy_number.as_deref(), Some("POL-Chio-1"));
    assert_eq!(query.limit, Some(MAX_LIABILITY_CLAIM_WORKFLOW_LIMIT));
}

#[test]
fn liability_claim_payout_instruction_validates_transfer_flow() {
    let fixtures = sample_market_fixtures();
    assert!(fixtures.payout_instruction.body.validate().is_ok());
}

#[test]
fn liability_claim_payout_instruction_rejects_observed_capital_instruction() {
    let fixtures = sample_market_fixtures();
    let mut payout = fixtures.payout_instruction.body.clone();
    let mut capital_instruction = payout.capital_instruction.body.clone();
    capital_instruction.observed_execution = Some(crate::credit::CapitalExecutionObservation {
        observed_at: 1_700_011_000,
        external_reference_id: "exec-early".to_string(),
        amount: usd(6_000),
    });
    capital_instruction.reconciled_state = crate::credit::CapitalExecutionReconciledState::Matched;
    payout.capital_instruction = sign_export(capital_instruction);

    let error = require_err(
        payout.validate(),
        "observed capital instruction should be rejected",
    );
    assert!(error
        .detail()
        .contains("require an unreconciled capital_instruction"));
}

#[test]
fn liability_claim_payout_receipt_rejects_matched_amount_mismatch() {
    let fixtures = sample_market_fixtures();
    let mut receipt = fixtures.payout_receipt.body.clone();
    receipt.observed_execution.amount = usd(5_500);

    let error = require_err(
        receipt.validate(),
        "matched payouts require identical amount",
    );
    assert!(error
        .detail()
        .contains("observed_execution amount to match payout_amount"));
}

#[test]
fn liability_claim_payout_receipt_rejects_tampered_nested_instruction_signature() {
    let fixtures = sample_market_fixtures();
    let mut receipt = fixtures.payout_receipt.body.clone();
    receipt.payout_instruction.body.payout_amount = usd(1);

    let error = require_err(receipt.validate(), "tampered payout instruction rejected");
    assert!(error
        .detail()
        .contains("payout_instruction signature verification failed"));
}

#[test]
fn liability_claim_settlement_instruction_validates_topology_and_authority_chain() {
    let fixtures = sample_market_fixtures();
    assert!(fixtures.settlement_instruction.body.validate().is_ok());
}

#[test]
fn liability_claim_settlement_instruction_rejects_missing_custodian_approval() {
    let fixtures = sample_market_fixtures();
    let mut instruction = fixtures.settlement_instruction.body.clone();
    instruction
        .authority_chain
        .retain(|step| step.role != crate::credit::CapitalExecutionRole::Custodian);

    let error = require_err(instruction.validate(), "custodian approval required");
    assert!(error
        .detail()
        .contains("missing the custody-provider execution step"));
}

fn settlement_chain_authority(
    instruction: &LiabilityClaimSettlementInstructionArtifact,
) -> crate::credit::TrustedCapitalAuthority {
    require_ok(
        crate::credit::TrustedCapitalAuthority::new(
            instruction
                .authority_chain
                .iter()
                .map(|step| step.authority_proof.signer_key.clone())
                .collect(),
        ),
        "settlement chain authority",
    )
}

#[test]
fn liability_claim_settlement_instruction_accepts_pinned_capital_authority() {
    let fixtures = sample_market_fixtures();
    let instruction = &fixtures.settlement_instruction.body;
    let trust = settlement_chain_authority(instruction);

    assert!(instruction.validate_with_capital_authority(&trust).is_ok());
}

#[test]
fn liability_claim_settlement_instruction_rejects_foreign_capital_authority() {
    let fixtures = sample_market_fixtures();
    let instruction = &fixtures.settlement_instruction.body;
    let trust = require_ok(
        crate::credit::TrustedCapitalAuthority::new(vec![
            crate::crypto::Keypair::generate().public_key()
        ]),
        "foreign capital authority",
    );

    let error = require_err(
        instruction.validate_with_capital_authority(&trust),
        "foreign capital authority must reject",
    );
    assert_eq!(error.code(), crate::MarketErrorCode::AuthorityUntrusted);
}

#[test]
fn liability_claim_settlement_instruction_rejects_self_asserted_authority_role() {
    let fixtures = sample_market_fixtures();
    let mut instruction = fixtures.settlement_instruction.body.clone();
    let trust = settlement_chain_authority(&instruction);
    instruction.authority_chain[0].principal_id = "facility-provider-self-asserted".to_string();

    let error = require_err(
        instruction.validate_with_capital_authority(&trust),
        "self-asserted settlement authority",
    );
    assert_eq!(error.code(), crate::MarketErrorCode::SignatureInvalid);
    assert!(error.detail().contains("signer must match principalId"));
}

#[test]
fn liability_claim_settlement_receipt_rejects_counterparty_match_in_mismatch_state() {
    let fixtures = sample_market_fixtures();
    let mut receipt = fixtures.settlement_receipt.body.clone();
    receipt.reconciliation_state =
        LiabilityClaimSettlementReconciliationState::CounterpartyMismatch;

    let error = require_err(
        receipt.validate(),
        "counterparty mismatch requires differing counterparties",
    );
    assert!(error
        .detail()
        .contains("require at least one observed counterparty to differ"));
}
