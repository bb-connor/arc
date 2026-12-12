use super::*;
use crate::operator_report::GovernedTransactionDiagnostics;
use crate::*;
use chio_core::capability::{
    governance::{
        GovernedCallChainContext, GovernedCallChainEvidenceSource, GovernedProvenanceEvidenceClass,
        GovernedTransactionIntent,
    },
    runtime_attestation::{RuntimeAssuranceTier, RuntimeAttestationEvidence},
    scope::{ChioScope, Operation, ToolGrant},
    token::{CapabilityToken, CapabilityTokenBody},
    trust_policy::{AttestationTrustPolicy, AttestationTrustRule},
};
use chio_core::crypto::{sha256_hex, AuthorityRole, RoleSigner};
use std::sync::Arc;

fn test_capability() -> CapabilityToken {
    test_capability_with_scope(ChioScope::default())
}

fn test_capability_with_scope(scope: ChioScope) -> CapabilityToken {
    let issuer = Keypair::generate();
    let pinned = issuer.public_key();
    let subject = Keypair::generate().public_key().id();
    let signer = RoleSigner::new(AuthorityRole::Capability, Arc::new(issuer));
    let capability = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "cap-test".to_string(),
            issuer: pinned.id(),
            subject,
            scope,
            issued_at: 100,
            expires_at: 200,
            delegation_chain: Vec::new(),
            aggregate_invocation_budget: None,
        },
        &signer,
    )
    .expect("test capability should sign");
    assert!(capability
        .verify_signature(&pinned)
        .expect("verify test capability"));
    capability
}

#[test]
fn receipt_attribution_records_distinct_capability_ids_and_matched_grant() {
    let grant = |tool_name: &str| ToolGrant {
        server_id: "srv-pay".to_string(),
        tool_name: tool_name.to_string(),
        operations: vec![Operation::Invoke],
        constraints: Vec::new(),
        max_invocations: None,
        max_cost_per_invocation: None,
        max_total_cost: None,
        dpop_required: None,
    };
    let capability = test_capability_with_scope(ChioScope {
        grants: vec![grant("quote"), grant("charge")],
        ..ChioScope::default()
    });
    assert_ne!(capability.subject, capability.issuer);
    let matched = capability
        .scope
        .grants
        .iter()
        .position(|grant| grant.server_id == "srv-pay" && grant.tool_name == "charge")
        .expect("charge grant");
    let metadata = receipt_attribution_metadata(&capability, Some(matched))
        .expect("attribution should build")
        .expect("attribution should be present");
    assert_eq!(
        metadata["attribution"],
        serde_json::json!({
            "subject_key": capability.subject.to_hex(),
            "issuer_key": capability.issuer.to_hex(),
            "delegation_depth": 0,
            "grant_index": 1,
        })
    );
}

fn trusted_attestation_trust_policy() -> AttestationTrustPolicy {
    AttestationTrustPolicy {
        rules: vec![AttestationTrustRule {
            name: "azure-contoso".to_string(),
            schema: "chio.runtime-attestation.azure-maa.jwt.v1".to_string(),
            verifier: "https://maa.contoso.test".to_string(),
            effective_tier: RuntimeAssuranceTier::Verified,
            verifier_family: Some(chio_core::appraisal::AttestationVerifierFamily::AzureMaa),
            max_evidence_age_seconds: Some(120),
            allowed_attestation_types: vec!["sgx".to_string()],
            required_assertions: std::collections::BTreeMap::new(),
        }],
    }
}

fn raw_runtime_attestation() -> RuntimeAttestationEvidence {
    RuntimeAttestationEvidence {
        schema: "chio.runtime-attestation.v1".to_string(),
        verifier: "verifier.chio".to_string(),
        tier: RuntimeAssuranceTier::Attested,
        issued_at: 100,
        expires_at: 200,
        evidence_sha256: sha256_hex(b"raw-runtime-attestation"),
        runtime_identity: Some("spiffe://chio/runtime/test".to_string()),
        workload_identity: None,
        claims: None,
    }
}

fn trusted_runtime_attestation() -> RuntimeAttestationEvidence {
    RuntimeAttestationEvidence {
        schema: "chio.runtime-attestation.azure-maa.jwt.v1".to_string(),
        verifier: "https://maa.contoso.test/".to_string(),
        tier: RuntimeAssuranceTier::Attested,
        issued_at: 100,
        expires_at: 200,
        evidence_sha256: sha256_hex(b"trusted-runtime-attestation"),
        runtime_identity: Some("spiffe://chio/runtime/test".to_string()),
        workload_identity: None,
        claims: Some(serde_json::json!({
            "azureMaa": {
                "attestationType": "sgx"
            }
        })),
    }
}

fn trusted_nitro_attestation_trust_policy() -> AttestationTrustPolicy {
    AttestationTrustPolicy {
        rules: vec![AttestationTrustRule {
            name: "aws-nitro".to_string(),
            schema: "chio.runtime-attestation.aws-nitro-attestation.v1".to_string(),
            verifier: "https://nitro.aws.example".to_string(),
            effective_tier: RuntimeAssuranceTier::Verified,
            verifier_family: Some(chio_core::appraisal::AttestationVerifierFamily::AwsNitro),
            max_evidence_age_seconds: Some(120),
            allowed_attestation_types: Vec::new(),
            required_assertions: std::collections::BTreeMap::new(),
        }],
    }
}

fn trusted_nitro_runtime_attestation() -> RuntimeAttestationEvidence {
    RuntimeAttestationEvidence {
        schema: "chio.runtime-attestation.aws-nitro-attestation.v1".to_string(),
        verifier: "https://nitro.aws.example/".to_string(),
        tier: RuntimeAssuranceTier::Attested,
        issued_at: 100,
        expires_at: 200,
        evidence_sha256: sha256_hex(b"trusted-nitro-runtime-attestation"),
        runtime_identity: None,
        workload_identity: None,
        claims: Some(serde_json::json!({
            "awsNitro": {
                "moduleId": "nitro-enclave-1",
                "digest": "sha384:aws-measurement",
                "pcrs": { "0": "0123" }
            }
        })),
    }
}

fn authenticated_runtime_attestation_record(
    evidence: &RuntimeAttestationEvidence,
    policy: &AttestationTrustPolicy,
) -> chio_appraisal::VerifiedRuntimeAttestationRecord {
    let authority = Keypair::generate();
    let pinned = authority.public_key();
    let signer = RoleSigner::new(AuthorityRole::AttestationAuthority, Arc::new(authority));
    let envelope =
        chio_core::receipt::lineage::SignedExportEnvelope::sign(evidence.clone(), &signer)
            .expect("test authority signs the complete attestation evidence");
    chio_appraisal::verify_signed_runtime_attestation_record(&envelope, &pinned, Some(policy), 150)
        .expect("record is authenticated by the independently pinned test authority")
}

#[test]
fn governed_request_metadata_preserves_asserted_call_chain_and_diagnostics() {
    let call_chain = GovernedCallChainContext {
        chain_id: "chain-1".to_string(),
        parent_request_id: "req-parent-1".to_string(),
        parent_receipt_id: Some("rcpt-parent-1".to_string()),
        origin_subject: "origin-subject".to_string(),
        delegator_subject: "delegator-subject".to_string(),
    };
    let request = ToolCallRequest {
        request_id: "req-current-1".to_string(),
        capability: test_capability(),
        tool_name: "charge".to_string(),
        server_id: "srv-pay".to_string(),
        agent_id: "agent-1".to_string(),
        arguments: serde_json::json!({ "invoice_id": "inv-1" }),
        dpop_proof: None,
        execution_nonce: None,
        governed_intent: Some(GovernedTransactionIntent {
            id: "intent-1".to_string(),
            server_id: "srv-pay".to_string(),
            tool_name: "charge".to_string(),
            purpose: "pay supplier".to_string(),
            max_amount: None,
            commerce: None,
            metered_billing: None,
            runtime_attestation: None,
            call_chain: Some(call_chain.clone()),
            autonomy: None,
            context: None,
            body: Default::default(),
        }),
        approval_token: None,
        approval_tokens: Vec::new(),
        threshold_approval_proposal: None,
        supplemental_authorization: None,
        model_metadata: None,
        federated_origin_kernel_id: None,
        declassification_grant: None,
    };

    let metadata = governed_request_metadata(&request, None, 0)
        .expect("metadata should build")
        .expect("governed metadata should exist");
    let governed: GovernedTransactionReceiptMetadata =
        serde_json::from_value(metadata["governed_transaction"].clone())
            .expect("receipt metadata should deserialize");
    let governed_call_chain = governed
        .call_chain
        .expect("asserted call-chain should remain visible on the signed receipt");
    assert_eq!(
        governed_call_chain.evidence_class,
        GovernedProvenanceEvidenceClass::Asserted
    );
    assert_eq!(
        metadata["governed_transaction_diagnostics"]["assertedCallChain"]["evidenceClass"],
        serde_json::json!("asserted")
    );
    assert_eq!(
        metadata["governed_transaction_diagnostics"]["assertedCallChain"]["chainId"],
        serde_json::json!("chain-1")
    );
    assert_eq!(
        metadata["governed_transaction_diagnostics"]["assertedCallChain"]["parentRequestId"],
        serde_json::json!("req-parent-1")
    );
    let diagnostics: GovernedTransactionDiagnostics =
        serde_json::from_value(metadata["governed_transaction_diagnostics"].clone())
            .expect("diagnostics should deserialize");
    let provenance = diagnostics
        .asserted_call_chain
        .expect("asserted call-chain should be preserved in diagnostics");
    assert_eq!(
        provenance.evidence_class,
        GovernedProvenanceEvidenceClass::Asserted
    );
    assert!(provenance.evidence_sources.is_empty());
    assert_eq!(provenance.into_inner(), call_chain);
}

#[test]
fn governed_request_metadata_marks_matching_local_call_chain_evidence_as_observed() {
    let call_chain = GovernedCallChainContext {
        chain_id: "chain-2".to_string(),
        parent_request_id: "req-parent-2".to_string(),
        parent_receipt_id: Some("rcpt-parent-2".to_string()),
        origin_subject: "subject-origin".to_string(),
        delegator_subject: "subject-delegator".to_string(),
    };
    let request = ToolCallRequest {
        request_id: "req-current-2".to_string(),
        capability: test_capability(),
        tool_name: "charge".to_string(),
        server_id: "srv-pay".to_string(),
        agent_id: "agent-1".to_string(),
        arguments: serde_json::json!({ "invoice_id": "inv-2" }),
        dpop_proof: None,
        execution_nonce: None,
        governed_intent: Some(GovernedTransactionIntent {
            id: "intent-2".to_string(),
            server_id: "srv-pay".to_string(),
            tool_name: "charge".to_string(),
            purpose: "pay supplier".to_string(),
            max_amount: None,
            commerce: None,
            metered_billing: None,
            runtime_attestation: None,
            call_chain: Some(call_chain.clone()),
            autonomy: None,
            context: None,
            body: Default::default(),
        }),
        approval_token: None,
        approval_tokens: Vec::new(),
        threshold_approval_proposal: None,
        supplemental_authorization: None,
        model_metadata: None,
        federated_origin_kernel_id: None,
        declassification_grant: None,
    };
    let _scope =
        scope_governed_call_chain_receipt_evidence(Some(GovernedCallChainReceiptEvidence {
            local_parent_request_id: Some("req-parent-2".to_string()),
            local_parent_receipt_id: Some("rcpt-parent-2".to_string()),
            capability_delegator_subject: Some("subject-delegator".to_string()),
            capability_origin_subject: Some("subject-origin".to_string()),
        }));

    let metadata = governed_request_metadata(&request, None, 0)
        .expect("metadata should build")
        .expect("governed metadata should exist");
    let governed: GovernedTransactionReceiptMetadata =
        serde_json::from_value(metadata["governed_transaction"].clone())
            .expect("receipt metadata should deserialize");
    let provenance = governed
        .call_chain
        .expect("call-chain provenance should be present");

    assert_eq!(
        provenance.evidence_class,
        GovernedProvenanceEvidenceClass::Observed
    );
    assert_eq!(
        provenance.evidence_sources,
        vec![
            GovernedCallChainEvidenceSource::SessionParentRequestLineage,
            GovernedCallChainEvidenceSource::LocalParentReceiptLinkage,
            GovernedCallChainEvidenceSource::CapabilityDelegatorSubject,
            GovernedCallChainEvidenceSource::CapabilityOriginSubject,
        ]
    );
    assert_eq!(provenance.into_inner(), call_chain);
    let wire = &metadata["governed_transaction"]["call_chain"];
    assert_eq!(wire["evidenceClass"], serde_json::json!("observed"));
    for field in ["upstreamProof", "continuationTokenId", "sessionAnchorId"] {
        assert!(wire.get(field).is_none(), "unexpected {field}");
    }
    assert!(metadata.get("governed_transaction_diagnostics").is_none());
}

#[test]
fn governed_request_metadata_keeps_mismatched_local_evidence_asserted() {
    let call_chain = GovernedCallChainContext {
        chain_id: "chain-verified".to_string(),
        parent_request_id: "req-parent-verified".to_string(),
        parent_receipt_id: Some("rcpt-parent-verified".to_string()),
        origin_subject: "subject-origin".to_string(),
        delegator_subject: "subject-delegator".to_string(),
    };
    let request = ToolCallRequest {
        request_id: "req-current-verified".to_string(),
        capability: test_capability(),
        tool_name: "charge".to_string(),
        server_id: "srv-pay".to_string(),
        agent_id: "agent-1".to_string(),
        arguments: serde_json::json!({ "invoice_id": "inv-verified" }),
        dpop_proof: None,
        execution_nonce: None,
        governed_intent: Some(GovernedTransactionIntent {
            id: "intent-verified".to_string(),
            server_id: "srv-pay".to_string(),
            tool_name: "charge".to_string(),
            purpose: "pay supplier".to_string(),
            max_amount: None,
            commerce: None,
            metered_billing: None,
            runtime_attestation: None,
            call_chain: Some(call_chain.clone()),
            autonomy: None,
            context: None,
            body: Default::default(),
        }),
        approval_token: None,
        approval_tokens: Vec::new(),
        threshold_approval_proposal: None,
        supplemental_authorization: None,
        model_metadata: None,
        federated_origin_kernel_id: None,
        declassification_grant: None,
    };
    let _scope =
        scope_governed_call_chain_receipt_evidence(Some(GovernedCallChainReceiptEvidence {
            local_parent_request_id: Some("different-request".to_string()),
            local_parent_receipt_id: Some("different-receipt".to_string()),
            capability_delegator_subject: Some("different-delegator".to_string()),
            capability_origin_subject: Some("different-origin".to_string()),
        }));

    let metadata = governed_request_metadata(&request, None, 0)
        .expect("metadata should build")
        .expect("governed metadata should exist");
    let governed: GovernedTransactionReceiptMetadata =
        serde_json::from_value(metadata["governed_transaction"].clone())
            .expect("receipt metadata should deserialize");
    let provenance = governed
        .call_chain
        .expect("call-chain provenance should be present");

    assert_eq!(
        provenance.evidence_class,
        GovernedProvenanceEvidenceClass::Asserted
    );
    assert!(provenance.evidence_sources.is_empty());
    assert_eq!(provenance.into_inner(), call_chain);
    let diagnostics = &metadata["governed_transaction_diagnostics"];
    assert_eq!(
        diagnostics["assertedCallChain"],
        metadata["governed_transaction"]["call_chain"]
    );
    assert!(diagnostics.get("lineageReferences").is_none());
}

#[test]
fn governed_request_metadata_omits_unverified_runtime_assurance() {
    let request = ToolCallRequest {
        request_id: "req-current-3".to_string(),
        capability: test_capability(),
        tool_name: "charge".to_string(),
        server_id: "srv-pay".to_string(),
        agent_id: "agent-1".to_string(),
        arguments: serde_json::json!({ "invoice_id": "inv-3" }),
        dpop_proof: None,
        execution_nonce: None,
        governed_intent: Some(GovernedTransactionIntent {
            id: "intent-3".to_string(),
            server_id: "srv-pay".to_string(),
            tool_name: "charge".to_string(),
            purpose: "pay supplier".to_string(),
            max_amount: None,
            commerce: None,
            metered_billing: None,
            runtime_attestation: Some(raw_runtime_attestation()),
            call_chain: None,
            autonomy: None,
            context: None,
            body: Default::default(),
        }),
        approval_token: None,
        approval_tokens: Vec::new(),
        threshold_approval_proposal: None,
        supplemental_authorization: None,
        model_metadata: None,
        federated_origin_kernel_id: None,
        declassification_grant: None,
    };

    let metadata = governed_request_metadata(&request, None, 150)
        .expect("metadata should build")
        .expect("governed metadata should exist");
    let governed: GovernedTransactionReceiptMetadata =
        serde_json::from_value(metadata["governed_transaction"].clone())
            .expect("receipt metadata should deserialize");

    assert!(
        governed.runtime_assurance.is_none(),
        "raw runtime attestation should not appear as verified receipt authority"
    );
}

#[test]
fn governed_request_metadata_requires_authenticated_scoped_runtime_assurance() {
    let request = ToolCallRequest {
        request_id: "req-current-4".to_string(),
        capability: test_capability(),
        tool_name: "charge".to_string(),
        server_id: "srv-pay".to_string(),
        agent_id: "agent-1".to_string(),
        arguments: serde_json::json!({ "invoice_id": "inv-4" }),
        dpop_proof: None,
        execution_nonce: None,
        governed_intent: Some(GovernedTransactionIntent {
            id: "intent-4".to_string(),
            server_id: "srv-pay".to_string(),
            tool_name: "charge".to_string(),
            purpose: "pay supplier".to_string(),
            max_amount: None,
            commerce: None,
            metered_billing: None,
            runtime_attestation: Some(trusted_runtime_attestation()),
            call_chain: None,
            autonomy: None,
            context: None,
            body: Default::default(),
        }),
        approval_token: None,
        approval_tokens: Vec::new(),
        threshold_approval_proposal: None,
        supplemental_authorization: None,
        model_metadata: None,
        federated_origin_kernel_id: None,
        declassification_grant: None,
    };

    let unsigned_metadata =
        governed_request_metadata(&request, Some(&trusted_attestation_trust_policy()), 150)
            .expect("metadata should build")
            .expect("governed metadata should exist");
    let unsigned: GovernedTransactionReceiptMetadata =
        serde_json::from_value(unsigned_metadata["governed_transaction"].clone())
            .expect("receipt metadata should deserialize");
    assert!(
        unsigned.runtime_assurance.is_none(),
        "matching a policy must not authenticate raw attestation claims"
    );

    // This scopes an authority-authenticated record for receipt projection. It
    // does not simulate hardware quote verification or fresh live admission.
    let record = authenticated_runtime_attestation_record(
        &trusted_runtime_attestation(),
        &trusted_attestation_trust_policy(),
    );
    let _scope = scope_governed_runtime_attestation_receipt_record(Some(record));
    let metadata = governed_request_metadata(&request, None, 150)
        .expect("metadata should build")
        .expect("governed metadata should exist");
    let governed: GovernedTransactionReceiptMetadata =
        serde_json::from_value(metadata["governed_transaction"].clone())
            .expect("receipt metadata should deserialize");
    let runtime_assurance = governed
        .runtime_assurance
        .expect("verified runtime assurance should be present");

    assert_eq!(runtime_assurance.tier, RuntimeAssuranceTier::Verified);
    assert_eq!(
        runtime_assurance.verifier_family,
        Some(chio_core::appraisal::AttestationVerifierFamily::AzureMaa)
    );
    assert_eq!(runtime_assurance.verifier, "https://maa.contoso.test");
    assert_eq!(
        runtime_assurance
            .workload_identity
            .expect("verified workload identity should be present")
            .trust_domain,
        "chio"
    );
}

#[test]
fn governed_request_metadata_prefers_scoped_nitro_verified_record() {
    let attestation = trusted_nitro_runtime_attestation();
    let verified_runtime_attestation = authenticated_runtime_attestation_record(
        &attestation,
        &trusted_nitro_attestation_trust_policy(),
    );
    let request = ToolCallRequest {
        request_id: "req-current-nitro".to_string(),
        capability: test_capability(),
        tool_name: "charge".to_string(),
        server_id: "srv-pay".to_string(),
        agent_id: "agent-1".to_string(),
        arguments: serde_json::json!({ "invoice_id": "inv-nitro" }),
        dpop_proof: None,
        execution_nonce: None,
        governed_intent: Some(GovernedTransactionIntent {
            id: "intent-nitro".to_string(),
            server_id: "srv-pay".to_string(),
            tool_name: "charge".to_string(),
            purpose: "pay supplier".to_string(),
            max_amount: None,
            commerce: None,
            metered_billing: None,
            runtime_attestation: Some(attestation),
            call_chain: None,
            autonomy: None,
            context: None,
            body: Default::default(),
        }),
        approval_token: None,
        approval_tokens: Vec::new(),
        threshold_approval_proposal: None,
        supplemental_authorization: None,
        model_metadata: None,
        federated_origin_kernel_id: None,
        declassification_grant: None,
    };
    let _scope =
        scope_governed_runtime_attestation_receipt_record(Some(verified_runtime_attestation));

    let metadata = governed_request_metadata(&request, None, 150)
        .expect("metadata should build")
        .expect("governed metadata should exist");
    let governed: GovernedTransactionReceiptMetadata =
        serde_json::from_value(metadata["governed_transaction"].clone())
            .expect("receipt metadata should deserialize");
    let runtime_assurance = governed
        .runtime_assurance
        .expect("scoped verified runtime assurance should be present");

    assert_eq!(runtime_assurance.tier, RuntimeAssuranceTier::Verified);
    assert_eq!(
        runtime_assurance.verifier_family,
        Some(chio_core::appraisal::AttestationVerifierFamily::AwsNitro)
    );
    assert_eq!(runtime_assurance.verifier, "https://nitro.aws.example");
    assert_eq!(
        runtime_assurance.evidence_sha256,
        sha256_hex(b"trusted-nitro-runtime-attestation")
    );
}

#[test]
fn governed_request_metadata_rejects_mismatched_scoped_runtime_attestation_record() {
    let attestation = trusted_nitro_runtime_attestation();
    let verified_runtime_attestation = authenticated_runtime_attestation_record(
        &attestation,
        &trusted_nitro_attestation_trust_policy(),
    );
    let mut mismatched_attestation = attestation.clone();
    mismatched_attestation.evidence_sha256 = sha256_hex(b"mismatched-nitro-runtime-attestation");
    let request = ToolCallRequest {
        request_id: "req-current-nitro-mismatch".to_string(),
        capability: test_capability(),
        tool_name: "charge".to_string(),
        server_id: "srv-pay".to_string(),
        agent_id: "agent-1".to_string(),
        arguments: serde_json::json!({ "invoice_id": "inv-nitro-mismatch" }),
        dpop_proof: None,
        execution_nonce: None,
        governed_intent: Some(GovernedTransactionIntent {
            id: "intent-nitro-mismatch".to_string(),
            server_id: "srv-pay".to_string(),
            tool_name: "charge".to_string(),
            purpose: "pay supplier".to_string(),
            max_amount: None,
            commerce: None,
            metered_billing: None,
            runtime_attestation: Some(mismatched_attestation),
            call_chain: None,
            autonomy: None,
            context: None,
            body: Default::default(),
        }),
        approval_token: None,
        approval_tokens: Vec::new(),
        threshold_approval_proposal: None,
        supplemental_authorization: None,
        model_metadata: None,
        federated_origin_kernel_id: None,
        declassification_grant: None,
    };
    let _scope =
        scope_governed_runtime_attestation_receipt_record(Some(verified_runtime_attestation));

    let error = governed_request_metadata(&request, None, 150)
        .expect_err("mismatched scoped runtime attestation should fail closed");
    assert!(
            error.to_string().contains(
                "governed request runtime attestation does not match the scoped verified runtime attestation record"
            ),
            "expected mismatch error, got {error}"
        );
}

#[test]
fn request_receipt_metadata_omits_economic_authorization_without_verified_payee_binding() {
    let request = ToolCallRequest {
        request_id: "req-economic-1".to_string(),
        capability: test_capability(),
        tool_name: "charge".to_string(),
        server_id: "srv-pay".to_string(),
        agent_id: "agent-1".to_string(),
        arguments: serde_json::json!({ "invoice_id": "inv-economic-1" }),
        dpop_proof: None,
        execution_nonce: None,
        governed_intent: Some(GovernedTransactionIntent {
            id: "intent-economic-1".to_string(),
            server_id: "srv-pay".to_string(),
            tool_name: "charge".to_string(),
            purpose: "pay supplier".to_string(),
            max_amount: Some(chio_core::capability::scope::MonetaryAmount {
                units: 500,
                currency: "USD".to_string(),
            }),
            commerce: Some(chio_core::capability::governance::GovernedCommerceContext {
                seller: "seller-1".to_string(),
                shared_payment_token_id: "shared-token-1".to_string(),
                settlement_destination_ref: Some("acct:seller-1".to_string()),
            }),
            metered_billing: Some(chio_core::capability::governance::MeteredBillingContext {
                settlement_mode:
                    chio_core::capability::governance::MeteredSettlementMode::HoldCapture,
                quote: chio_core::capability::governance::MeteredBillingQuote {
                    quote_id: "quote-1".to_string(),
                    provider: "meterd".to_string(),
                    billing_unit: "1k_tokens".to_string(),
                    quoted_units: 42,
                    quoted_cost: chio_core::capability::scope::MonetaryAmount {
                        units: 230,
                        currency: "USD".to_string(),
                    },
                    issued_at: 100,
                    expires_at: Some(200),
                },
                max_billed_units: Some(100),
                verified_outcome: None,
            }),
            runtime_attestation: None,
            call_chain: None,
            autonomy: None,
            context: None,
            body: Default::default(),
        }),
        approval_token: None,
        approval_tokens: Vec::new(),
        threshold_approval_proposal: None,
        supplemental_authorization: None,
        model_metadata: None,
        federated_origin_kernel_id: None,
        declassification_grant: None,
    };
    let extra_metadata = serde_json::json!({
        "financial": FinancialReceiptMetadata {
            grant_index: 1,
            cost_charged: 230,
            currency: "USD".to_string(),
            budget_remaining: Some(770),
            budget_total: Some(1000),
            delegation_depth: 0,
            root_budget_holder: "issuer-1".to_string(),
            payment_reference: Some("payref-1".to_string()),
            settlement_status: SettlementStatus::Pending,
            cost_breakdown: None,
            oracle_evidence: None,
            attempted_cost: Some(250),
        }
    });

    let metadata = request_receipt_metadata(&request, None, 150, Some(&extra_metadata))
        .expect("metadata should build")
        .expect("receipt metadata should exist");
    let governed: GovernedTransactionReceiptMetadata =
        serde_json::from_value(metadata["governed_transaction"].clone())
            .expect("governed metadata should deserialize");
    assert!(governed.economic_authorization.is_none());
}

#[test]
fn request_receipt_metadata_treats_untyped_financial_extra_metadata_as_pass_through() {
    let request = ToolCallRequest {
        request_id: "req-economic-legacy-financial".to_string(),
        capability: test_capability(),
        tool_name: "charge".to_string(),
        server_id: "srv-pay".to_string(),
        agent_id: "agent-1".to_string(),
        arguments: serde_json::json!({ "invoice_id": "inv-legacy-financial" }),
        dpop_proof: None,
        execution_nonce: None,
        governed_intent: Some(GovernedTransactionIntent {
            id: "intent-legacy-financial".to_string(),
            server_id: "srv-pay".to_string(),
            tool_name: "charge".to_string(),
            purpose: "pay supplier".to_string(),
            max_amount: None,
            commerce: None,
            metered_billing: None,
            runtime_attestation: None,
            call_chain: None,
            autonomy: None,
            context: None,
            body: Default::default(),
        }),
        approval_token: None,
        approval_tokens: Vec::new(),
        threshold_approval_proposal: None,
        supplemental_authorization: None,
        model_metadata: None,
        federated_origin_kernel_id: None,
        declassification_grant: None,
    };
    let extra_metadata = serde_json::json!({
        "financial": {
            "legacy_payload": true,
            "vendor": "custom-financial-metadata"
        }
    });

    let metadata = request_receipt_metadata(&request, None, 150, Some(&extra_metadata))
        .expect("legacy financial metadata should not fail receipt metadata")
        .expect("governed metadata should still exist");
    let governed: GovernedTransactionReceiptMetadata =
        serde_json::from_value(metadata["governed_transaction"].clone())
            .expect("governed metadata should deserialize");

    assert!(governed.economic_authorization.is_none());
}

/// The later object replaces a top-level non-object value and overrides
/// nested fields of an object value, so a caller block merged after a
/// kernel block would win. Refusing reserved caller keys before any merge is
/// the only barrier.
#[test]
fn later_metadata_overrides_earlier_kernel_blocks() {
    let kernel_blocks = Some(serde_json::json!({
        "delivery_contract": {"schema": "chio.delivery-contract.v1", "result": "matched"},
        "stream": 1
    }));
    let caller_blocks = Some(serde_json::json!({
        "delivery_contract": {"result": "mismatched"},
        "stream": {"forged": true}
    }));
    let merged = merge_metadata_objects(kernel_blocks, caller_blocks).expect("merged metadata");
    assert_eq!(
        merged["delivery_contract"],
        serde_json::json!({"schema": "chio.delivery-contract.v1", "result": "mismatched"})
    );
    assert_eq!(merged["stream"], serde_json::json!({"forged": true}));
}

#[test]
fn bind_decision_model_witness_refuses_a_carried_witness_key_without_a_witness() {
    let key = chio_core::receipt::metadata::DECISION_MODEL_WITNESS_METADATA_KEY;
    let carried = serde_json::json!({ key: {"forged": true} });
    let Err(KernelError::Internal(reason)) = bind_decision_model_witness(Some(carried), None)
    else {
        panic!("metadata carrying {key} without a witness was accepted");
    };
    assert_eq!(reason, format!("receipt metadata already carries {key}"));
}

#[test]
fn bind_decision_model_witness_refuses_a_carried_witness_key_with_a_witness() {
    use chio_core::receipt::metadata::{
        DecisionModelOutcome, DecisionModelWitness, DECISION_MODEL_WITNESS_METADATA_KEY,
    };
    let witness = DecisionModelWitness::evaluated(
        sha256_hex(b"decision-model-card"),
        sha256_hex(b"decision-model-artifact"),
        DecisionModelOutcome::Allow,
        1,
    )
    .expect("witness");
    let carried = serde_json::json!({ DECISION_MODEL_WITNESS_METADATA_KEY: {"forged": true} });
    let Err(KernelError::Internal(reason)) =
        bind_decision_model_witness(Some(carried), Some(&witness))
    else {
        panic!("metadata carrying {DECISION_MODEL_WITNESS_METADATA_KEY} was accepted");
    };
    assert_eq!(
        reason,
        format!("receipt metadata already carries {DECISION_MODEL_WITNESS_METADATA_KEY}")
    );
}

#[test]
fn bind_decision_model_witness_without_a_witness_leaves_other_metadata_unchanged() {
    let metadata = Some(serde_json::json!({"receipt_context": {"request_id": "req-1"}}));
    assert_eq!(
        bind_decision_model_witness(metadata.clone(), None).expect("metadata without a witness"),
        metadata
    );
    assert_eq!(
        bind_decision_model_witness(None, None).expect("no metadata and no witness"),
        None
    );
}
