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
use chio_core::crypto::{sha256_hex, AuthorityRole, DisjointRoleKeys, Keypair, RoleSigner};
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
    let pins = [(AuthorityRole::AttestationAuthority, pinned.clone())];
    let keys = DisjointRoleKeys::from_pins(pins).expect("test authority pin is disjoint");
    chio_appraisal::verify_signed_runtime_attestation_record(
        &envelope,
        &pinned.id(),
        &keys,
        Some(policy),
        150,
    )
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

    let metadata = governed_request_metadata(
        &request,
        None,
        0,
        ReceiptApprovalEvidence::Authenticated(None),
    )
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

    let metadata = governed_request_metadata(
        &request,
        None,
        0,
        ReceiptApprovalEvidence::Authenticated(None),
    )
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

    let metadata = governed_request_metadata(
        &request,
        None,
        0,
        ReceiptApprovalEvidence::Authenticated(None),
    )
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

    let metadata = governed_request_metadata(
        &request,
        None,
        150,
        ReceiptApprovalEvidence::Authenticated(None),
    )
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

    let unsigned_metadata = governed_request_metadata(
        &request,
        Some(&trusted_attestation_trust_policy()),
        150,
        ReceiptApprovalEvidence::Authenticated(None),
    )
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
    let metadata = governed_request_metadata(
        &request,
        None,
        150,
        ReceiptApprovalEvidence::Authenticated(None),
    )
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

    let metadata = governed_request_metadata(
        &request,
        None,
        150,
        ReceiptApprovalEvidence::Authenticated(None),
    )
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

    let error = governed_request_metadata(
        &request,
        None,
        150,
        ReceiptApprovalEvidence::Authenticated(None),
    )
    .expect_err("mismatched scoped runtime attestation should fail closed");
    assert!(
            error.to_string().contains(
                "governed request runtime attestation does not match the scoped verified runtime attestation record"
            ),
            "expected mismatch error, got {error}"
        );
}

fn economic_request_fixture() -> (ToolCallRequest, serde_json::Value) {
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

    (request, extra_metadata)
}

#[test]
fn request_receipt_metadata_omits_economic_authorization_without_verified_payee_binding() {
    let (request, extra_metadata) = economic_request_fixture();
    let metadata = request_receipt_metadata(
        &request,
        None,
        150,
        Some(&extra_metadata),
        ReceiptApprovalEvidence::Authenticated(None),
    )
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

    let metadata = request_receipt_metadata(
        &request,
        None,
        150,
        Some(&extra_metadata),
        ReceiptApprovalEvidence::Authenticated(None),
    )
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

mod receipt_approvals {
    use super::*;
    use crate::kernel::VerifiedGovernedPayeeBinding;
    use crate::runtime::ApprovalArtifactEvidence;
    use chio_core::capability::governance::{
        verify_approvals, ApprovalSetBody, GovernedApprovalTokenBody,
        GovernedTransactionIntentBody, ThresholdApprovalProposal, ThresholdApprovalProposalBody,
        THRESHOLD_APPROVAL_PROPOSAL_SCHEMA,
    };
    use chio_core::capability::threshold_approval::{
        ThresholdApprovalRefusal, ThresholdApprovalRequirement, ThresholdApproverIdentity,
    };
    use chio_core::crypto::{DisjointRoleKeys, KeyId, PublicKey, RoleKeyResolver, Signer};
    use serde_json::{json, Value};
    use std::cell::Cell;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    /// The receipt-signing refusal for approval evidence that `inner` rejected.
    fn approval_refusal(inner: chio_core::Error) -> String {
        format!("failed to verify governed approval for receipt metadata: {inner}")
    }

    fn signing_refused<T: std::fmt::Debug>(result: Result<T, KernelError>, expected: &str) -> bool {
        let refused = matches!(
            &result,
            Err(KernelError::ReceiptSigningFailed(detail)) if detail == expected
        );
        if !refused {
            eprintln!("expected ReceiptSigningFailed({expected:?}), got {result:?}");
        }
        refused
    }

    struct CountedPins {
        keys: DisjointRoleKeys,
        reads: Cell<usize>,
    }

    impl RoleKeyResolver for CountedPins {
        fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey> {
            self.reads.set(self.reads.get() + 1);
            self.keys.resolve(role, id)
        }
    }

    struct SignedRequest {
        request: ToolCallRequest,
        extra: Value,
        signer: RoleSigner,
        expected: KeyId,
        keys: CountedPins,
    }

    impl SignedRequest {
        fn new() -> TestResult<Self> {
            let (mut request, mut extra) = economic_request_fixture();
            request.capability = test_capability_with_scope(ChioScope {
                grants: vec![ToolGrant {
                    server_id: request.server_id.clone(),
                    tool_name: request.tool_name.clone(),
                    operations: vec![Operation::Invoke],
                    constraints: vec![],
                    max_invocations: None,
                    max_cost_per_invocation: None,
                    max_total_cost: None,
                    dpop_required: None,
                }],
                ..ChioScope::default()
            });
            request.agent_id = request.capability.subject.to_hex();
            extra["financial"]["grant_index"] = json!(0);
            extra["financial"]["root_budget_holder"] = json!(request.capability.issuer.to_hex());
            let intent = request
                .governed_intent
                .as_mut()
                .ok_or("missing governed intent")?;
            intent.body = GovernedTransactionIntentBody::BoundToolInvocation {
                capability_id: request.capability.id.clone(),
                parameters_hash: chio_core::sha256(&canonical_json_bytes(&request.arguments)?),
            };
            let signer = RoleSigner::new(AuthorityRole::Subject, Arc::new(Keypair::generate()));
            let expected = signer.public_key()?.id();
            let keys = CountedPins {
                keys: DisjointRoleKeys::from_pins([(
                    AuthorityRole::Subject,
                    signer.public_key()?,
                )])?,
                reads: Cell::new(0),
            };
            request.approval_token = Some(GovernedApprovalToken::sign(
                GovernedApprovalTokenBody {
                    id: "vote-1".into(),
                    approver: expected,
                    subject: request.capability.subject,
                    governed_intent_hash: intent.binding_hash()?,
                    request_id: request.request_id.clone(),
                    threshold_proposal_hash: None,
                    issued_at: 100,
                    expires_at: 180,
                    decision: GovernedApprovalDecision::Approved,
                },
                &signer,
            )?);
            Ok(Self {
                request,
                extra,
                signer,
                expected,
                keys,
            })
        }

        fn proof(&self) -> ApprovalArtifactEvidence<'_> {
            ApprovalArtifactEvidence::Singular {
                expected_approver: &self.expected,
                keys: &self.keys,
            }
        }

        fn payee(&self, digest: &str) -> TestResult<VerifiedGovernedPayeeBinding> {
            Ok(VerifiedGovernedPayeeBinding::for_test(
                "seller-1",
                "acct:seller-1",
                &self
                    .request
                    .governed_intent
                    .as_ref()
                    .ok_or("missing intent")?
                    .binding_hash()?,
                digest,
            )?)
        }
    }

    #[test]
    fn refusal_never_projects_unverified_approvals_or_copied_payee_evidence() -> TestResult {
        let f = SignedRequest::new()?;
        let refusal = ReceiptApprovalEvidence::UnauthenticatedRefusal;
        let projection = request_receipt_metadata(&f.request, None, 150, Some(&f.extra), refusal)?
            .ok_or("missing refusal intent")?;
        let governed = &projection["governed_transaction"];
        assert_eq!(governed["intent_id"], "intent-economic-1");
        assert!(governed.get("approval").is_none());
        assert!(governed.get("economic_authorization").is_none());
        assert_eq!(f.keys.reads.get(), 0);
        let digest = f
            .request
            .approval_token
            .as_ref()
            .ok_or("missing vote")?
            .artifact_digest()?;
        let payee = f.payee(&digest)?;
        // An unauthenticated refusal projects no approval to support a payee.
        assert!(signing_refused(
            request_receipt_metadata_with_payee_binding(
                &f.request,
                None,
                150,
                Some(&f.extra),
                Some(&payee),
                refusal,
            ),
            "verified governed payee binding has no approval artifact",
        ));
        for forged in [
            json!({"governed_transaction":{"approval":{"approved":true}}}),
            json!({"governed_transaction":{"economic_authorization":{"pre_action_authority_digest": digest}}}),
        ] {
            assert!(signing_refused(
                request_receipt_metadata(&f.request, None, 150, Some(&forged), refusal),
                "extra metadata conflicts with the governed receipt projection",
            ));
        }
        // A submitted vote with no verification evidence is refused.
        assert!(signing_refused(
            request_receipt_metadata(
                &f.request,
                None,
                150,
                None,
                ReceiptApprovalEvidence::Authenticated(None),
            ),
            &approval_refusal(chio_core::Error::InvalidSignature(
                "approval verification evidence is missing or mismatched".into(),
            )),
        ));
        Ok(())
    }

    #[test]
    fn receipt_approval_and_payee_use_one_verified_singular_digest() -> TestResult {
        let f = SignedRequest::new()?;
        let proof = f.proof();
        let selection = ReceiptApprovalEvidence::Authenticated(Some(&proof));
        let digest = f
            .request
            .approval_token
            .as_ref()
            .ok_or("missing vote")?
            .artifact_digest()?;
        let payee = f.payee(&digest)?;
        let metadata = request_receipt_metadata_with_payee_binding(
            &f.request,
            None,
            150,
            Some(&f.extra),
            Some(&payee),
            selection,
        )?
        .ok_or("missing verified projection")?;
        assert_eq!(f.keys.reads.get(), 1);
        let governed: GovernedTransactionReceiptMetadata =
            serde_json::from_value(metadata["governed_transaction"].clone())?;
        let approval = governed.approval.ok_or("missing approval")?;
        assert!(approval.approved);
        assert_eq!(approval.approver_key, f.expected.to_hex());
        assert_eq!(
            approval.approval_artifact_digest.as_deref(),
            Some(digest.as_str())
        );
        let economic = governed
            .economic_authorization
            .ok_or("missing economic authorization")?;
        assert_eq!(
            economic.pre_action_authority_digest.as_deref(),
            Some(digest.as_str())
        );
        let malformed = json!({"financial": {"unverified": true}});
        assert!(matches!(
            request_receipt_metadata_with_payee_binding(
                &f.request,
                None,
                150,
                Some(&malformed),
                Some(&payee),
                selection,
            ),
            Err(KernelError::ReceiptSigningFailed(_))
        ));
        let wrong = f.payee(&"f".repeat(64))?;
        assert!(signing_refused(
            request_receipt_metadata_with_payee_binding(
                &f.request,
                None,
                150,
                None,
                Some(&wrong),
                selection,
            ),
            "verified governed payee binding does not match the request",
        ));
        let unbound = approval_refusal(chio_core::Error::CanonicalJson(
            "approval does not bind the tool request".into(),
        ));
        let mut changed = f.request.clone();
        changed.arguments = json!({"invoice_id": "replacement"});
        assert!(signing_refused(
            request_receipt_metadata(&changed, None, 150, None, selection),
            &unbound,
        ));
        changed.governed_intent = None;
        assert!(signing_refused(
            request_receipt_metadata(&changed, None, 150, None, selection),
            &unbound,
        ));
        Ok(())
    }

    #[test]
    fn signed_denial_is_visible_but_cannot_support_payee_authority() -> TestResult {
        let f = SignedRequest::new()?;
        let mut request = f.request.clone();
        let mut body = request.approval_token.take().ok_or("missing vote")?.body();
        body.decision = GovernedApprovalDecision::Denied;
        let denied = GovernedApprovalToken::sign(body, &f.signer)?;
        let digest = denied.artifact_digest()?;
        request.approval_token = Some(denied);
        let proof = f.proof();
        let selection = ReceiptApprovalEvidence::Authenticated(Some(&proof));
        let projected = request_receipt_metadata(&request, None, 150, Some(&f.extra), selection)?
            .ok_or("missing signed denial")?;
        let approval = &projected["governed_transaction"]["approval"];
        assert_eq!(approval["approved"].as_bool(), Some(false));
        assert_eq!(approval["approval_artifact_digest"], digest);
        let payee = f.payee(&digest)?;
        assert!(matches!(
            request_receipt_metadata_with_payee_binding(
                &request,
                None,
                150,
                Some(&f.extra),
                Some(&payee),
                selection,
            ),
            Err(KernelError::ReceiptSigningFailed(_))
        ));
        Ok(())
    }

    #[test]
    fn threshold_receipt_rechecks_the_signed_attempt_against_the_retained_set() -> TestResult {
        let mut f = SignedRequest::new()?;
        let policy = RoleSigner::new(AuthorityRole::Capability, Arc::new(Keypair::generate()));
        let pin = policy.public_key()?.id();
        let keys = DisjointRoleKeys::from_pins([
            (AuthorityRole::Capability, policy.public_key()?),
            (AuthorityRole::Subject, f.signer.public_key()?),
        ])?;
        let requirement = ThresholdApprovalRequirement::new(
            "c".repeat(64),
            1,
            vec![ThresholdApproverIdentity {
                identifier: "reviewer".into(),
                public_key: f.signer.public_key()?,
            }],
            "v1".into(),
            90,
        )?;
        let request = &mut f.request;
        let singular = request.approval_token.take().ok_or("missing vote")?;
        let proposal = ThresholdApprovalProposal::sign(
            ThresholdApprovalProposalBody {
                schema: THRESHOLD_APPROVAL_PROPOSAL_SCHEMA.into(),
                proposal_id: "proposal-1".into(),
                request_id: request.request_id.clone(),
                governed_intent_hash: request
                    .governed_intent
                    .as_ref()
                    .ok_or("missing intent")?
                    .binding_hash()?,
                subject: request.capability.subject,
                authorizing_capability_digest:
                    crate::threshold_approval::authorization_capability_hash(&request.capability)?,
                policy_hash: requirement.policy_hash.clone(),
                eligible_set_digest: requirement.eligible_set_digest.clone(),
                threshold: requirement.threshold,
                proposal_created_at: 100,
                proposal_deadline: 190,
                policy_authority: pin,
            },
            &policy,
        )?;
        let vote = GovernedApprovalToken::sign(
            GovernedApprovalTokenBody {
                threshold_proposal_hash: Some(proposal.proposal_hash()?),
                ..singular.body()
            },
            &f.signer,
        )?;
        let verified = verify_approvals(
            std::slice::from_ref(&vote),
            &proposal,
            &requirement,
            &pin,
            &keys,
        )?;
        let set = ApprovalSetBody::new(&verified, &proposal)?;
        let digest = set.approval_set_hash()?;
        request.approval_tokens = vec![GovernedApprovalToken::sign(vote.body(), &f.signer)?];
        request.threshold_approval_proposal = Some(ThresholdApprovalProposal::sign(
            proposal.body().clone(),
            &policy,
        )?);
        let retained = crate::ThresholdApprovalReplayReservationV1::new(
            proposal,
            vec![vote],
            set,
            &requirement,
            &pin,
            &keys,
        )?;
        let proof = ApprovalArtifactEvidence::Threshold {
            retained: &retained,
            expected_policy_authority: &pin,
            keys: &keys,
        };
        let selection = ReceiptApprovalEvidence::Authenticated(Some(&proof));
        let projected = request_receipt_metadata(request, None, 150, None, selection)?
            .ok_or("missing threshold projection")?;
        let approval = &projected["governed_transaction"]["approval"];
        assert_eq!(approval["approved"].as_bool(), Some(true));
        assert_eq!(approval["approver_key"], pin.to_hex());
        assert_eq!(approval["token_id"], "proposal-1");
        assert_eq!(approval["approval_artifact_digest"], digest);
        request.approval_tokens[0].signature = singular.signature;
        assert!(signing_refused(
            request_receipt_metadata(request, None, 150, None, selection),
            &approval_refusal(chio_core::Error::ThresholdApprovalRefused(
                ThresholdApprovalRefusal::SignatureInvalid,
            )),
        ));
        Ok(())
    }
}
