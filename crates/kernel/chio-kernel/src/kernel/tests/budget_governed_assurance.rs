use super::*;
use chio_core_types::crypto::{AuthorityRole, KeyId, KeySet, RoleSigner, Signer};
use chio_test_support::plain::{TestResultErr, TestResultOk};

#[test]
fn governed_monetary_denial_without_required_runtime_assurance_consumes_no_budget() {
    let mut kernel = make_kernel(make_monetary_config());
    let agent_kp = Keypair::generate();
    kernel.register_tool_server(Box::new(MonetaryCostServer::new("cost-srv", 75, "USD")));

    let grant = with_minimum_runtime_assurance(
        make_governed_monetary_grant("cost-srv", "compute", 100, 1000, "USD", 50),
        RuntimeAssuranceTier::Attested,
    );
    let cap = kernel
        .issue_capability(&agent_kp.public_key(), make_scope(vec![grant]), 3600)
        .unwrap();

    let request_id = "req-governed-assurance-deny";
    let mut intent = make_governed_intent(
        "intent-governed-assurance-deny",
        "cost-srv",
        "compute",
        "execute governed payout",
        100,
        "USD",
    );
    let reviewer = bind_test_tool_approval(
        &mut kernel,
        &cap,
        &serde_json::json!({ "invoice_id": "inv-1001" }),
        request_id,
        &mut intent,
    );
    let approval_token =
        make_governed_approval_token(&reviewer, &agent_kp.public_key(), &intent, request_id);
    let response = kernel
        .evaluate_tool_call_blocking(&ToolCallRequest {
            request_id: request_id.to_string(),
            capability: cap.clone(),
            tool_name: "compute".to_string(),
            server_id: "cost-srv".to_string(),
            agent_id: agent_kp.public_key().id().to_hex(),
            arguments: serde_json::json!({ "invoice_id": "inv-1001" }),
            dpop_proof: None,
            execution_nonce: None,
            governed_intent: Some(intent),
            approval_token: Some(approval_token),
            approval_tokens: Vec::new(),
            threshold_approval_proposal: None,
            supplemental_authorization: None,
            model_metadata: None,
            federated_origin_kernel_id: None,
            declassification_grant: None,
        })
        .unwrap();

    assert_eq!(response.verdict, Verdict::Deny);
    assert!(
        response
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("runtime attestation tier")),
        "denial should explain the missing runtime attestation"
    );
    let financial = response
        .receipt
        .metadata
        .as_ref()
        .and_then(|metadata| metadata.get("financial"))
        .expect("deny receipt should carry financial metadata");
    assert_eq!(financial["budget_remaining"].as_u64(), Some(1000));
    assert!(kernel.budget_store.get_usage(&cap.id, 0).unwrap().is_none());
}

#[test]
fn governed_request_denies_unverified_attestation_when_runtime_assurance_is_required() {
    let mut kernel = make_kernel(make_monetary_config());
    let agent_kp = Keypair::generate();
    kernel.register_tool_server(Box::new(MonetaryCostServer::new("cost-srv", 75, "USD")));

    let grant = with_minimum_runtime_assurance(
        make_governed_monetary_grant("cost-srv", "compute", 100, 1000, "USD", 50),
        RuntimeAssuranceTier::Attested,
    );
    let cap = kernel
        .issue_capability(&agent_kp.public_key(), make_scope(vec![grant]), 3600)
        .unwrap();

    let request_id = "req-governed-assurance-allow";
    let mut intent = make_governed_intent(
        "intent-governed-assurance-allow",
        "cost-srv",
        "compute",
        "execute governed payout",
        100,
        "USD",
    );
    intent.runtime_attestation = Some(make_runtime_attestation(RuntimeAssuranceTier::Attested));
    let reviewer = bind_test_tool_approval(
        &mut kernel,
        &cap,
        &serde_json::json!({ "invoice_id": "inv-1001" }),
        request_id,
        &mut intent,
    );
    let approval_token =
        make_governed_approval_token(&reviewer, &agent_kp.public_key(), &intent, request_id);

    let response = kernel
        .evaluate_tool_call_blocking(&ToolCallRequest {
            request_id: request_id.to_string(),
            capability: cap,
            tool_name: "compute".to_string(),
            server_id: "cost-srv".to_string(),
            agent_id: agent_kp.public_key().id().to_hex(),
            arguments: serde_json::json!({ "invoice_id": "inv-1001" }),
            dpop_proof: None,
            execution_nonce: None,
            governed_intent: Some(intent),
            approval_token: Some(approval_token),
            approval_tokens: Vec::new(),
            threshold_approval_proposal: None,
            supplemental_authorization: None,
            model_metadata: None,
            federated_origin_kernel_id: None,
            declassification_grant: None,
        })
        .unwrap();

    assert_eq!(response.verdict, Verdict::Deny);
    assert!(
        response.reason.as_deref().is_some_and(|reason| {
            reason.contains("runtime attestation tier 'Attested' required by grant")
                && reason.contains("did not cross a local verified trust boundary")
        }),
        "denial should explain that raw attestation did not satisfy the local verified boundary"
    );
}

#[test]
fn governed_monetary_allow_omits_unverified_runtime_assurance_metadata_when_optional() {
    let mut kernel = make_kernel(make_monetary_config());
    let agent_kp = Keypair::generate();
    kernel.register_tool_server(Box::new(MonetaryCostServer::new("cost-srv", 75, "USD")));

    let grant = make_governed_monetary_grant("cost-srv", "compute", 100, 1000, "USD", 50);
    let cap = kernel
        .issue_capability(&agent_kp.public_key(), make_scope(vec![grant]), 3600)
        .unwrap();

    let request_id = "req-governed-assurance-optional";
    let mut intent = make_governed_intent(
        "intent-governed-assurance-optional",
        "cost-srv",
        "compute",
        "execute governed payout",
        100,
        "USD",
    );
    intent.runtime_attestation = Some(make_runtime_attestation(RuntimeAssuranceTier::Attested));
    let reviewer = bind_test_tool_approval(
        &mut kernel,
        &cap,
        &serde_json::json!({ "invoice_id": "inv-1001" }),
        request_id,
        &mut intent,
    );
    let approval_token =
        make_governed_approval_token(&reviewer, &agent_kp.public_key(), &intent, request_id);

    let response = kernel
        .evaluate_tool_call_blocking(&ToolCallRequest {
            request_id: request_id.to_string(),
            capability: cap,
            tool_name: "compute".to_string(),
            server_id: "cost-srv".to_string(),
            agent_id: agent_kp.public_key().id().to_hex(),
            arguments: serde_json::json!({ "invoice_id": "inv-1001" }),
            dpop_proof: None,
            execution_nonce: None,
            governed_intent: Some(intent),
            approval_token: Some(approval_token),
            approval_tokens: Vec::new(),
            threshold_approval_proposal: None,
            supplemental_authorization: None,
            model_metadata: None,
            federated_origin_kernel_id: None,
            declassification_grant: None,
        })
        .unwrap();

    assert_eq!(response.verdict, Verdict::Allow);
    let governed = response
        .receipt
        .metadata
        .as_ref()
        .and_then(|metadata| metadata.get("governed_transaction"))
        .expect("allow receipt should carry governed transaction metadata");
    assert_eq!(
        governed.get("runtime_assurance"),
        None,
        "optional raw attestation should not be emitted as verified runtime authority"
    );
}

#[test]
fn governed_request_denies_conflicting_workload_identity_binding() {
    let mut kernel = make_kernel(make_monetary_config());
    let agent_kp = Keypair::generate();
    kernel.register_tool_server(Box::new(MonetaryCostServer::new("cost-srv", 75, "USD")));

    let grant = make_governed_monetary_grant("cost-srv", "compute", 100, 1000, "USD", 50);
    let cap = kernel
        .issue_capability(&agent_kp.public_key(), make_scope(vec![grant]), 3600)
        .unwrap();

    let request_id = "req-governed-workload-identity-deny";
    let mut intent = make_governed_intent(
        "intent-governed-workload-identity-deny",
        "cost-srv",
        "compute",
        "execute governed payout",
        100,
        "USD",
    );
    intent.runtime_attestation = Some(
        chio_core::capability::runtime_attestation::RuntimeAttestationEvidence {
            schema: "chio.runtime-attestation.enterprise-verifier.json.v1".to_string(),
            verifier: "https://attest.chio.example".to_string(),
            tier: RuntimeAssuranceTier::Attested,
            issued_at: current_unix_timestamp().saturating_sub(1),
            expires_at: current_unix_timestamp() + 300,
            evidence_sha256: "digest-invalid-workload".to_string(),
            runtime_identity: Some("spiffe://chio/runtime/test".to_string()),
            workload_identity: Some(chio_core::capability::workload_identity::WorkloadIdentity {
                scheme: chio_core::capability::workload_identity::WorkloadIdentityScheme::Spiffe,
                credential_kind:
                    chio_core::capability::workload_identity::WorkloadCredentialKind::X509Svid,
                uri: "spiffe://other/runtime/test".to_string(),
                trust_domain: "other".to_string(),
                path: "/runtime/test".to_string(),
            }),
            claims: Some(serde_json::json!({
                "enterpriseVerifier": {
                    "attestationType": "enterprise_confidential_vm",
                    "hardwareModel": "AMD_SEV_SNP",
                    "secureBoot": "enabled",
                    "digest": "sha384:digest-invalid-workload"
                }
            })),
        },
    );
    let reviewer = bind_test_tool_approval(
        &mut kernel,
        &cap,
        &serde_json::json!({ "invoice_id": "inv-1002" }),
        request_id,
        &mut intent,
    );
    let approval_token =
        make_governed_approval_token(&reviewer, &agent_kp.public_key(), &intent, request_id);

    let response = kernel
        .evaluate_tool_call_blocking(&ToolCallRequest {
            request_id: request_id.to_string(),
            capability: cap,
            tool_name: "compute".to_string(),
            server_id: "cost-srv".to_string(),
            agent_id: agent_kp.public_key().id().to_hex(),
            arguments: serde_json::json!({ "invoice_id": "inv-1002" }),
            dpop_proof: None,
            execution_nonce: None,
            governed_intent: Some(intent),
            approval_token: Some(approval_token),
            approval_tokens: Vec::new(),
            threshold_approval_proposal: None,
            supplemental_authorization: None,
            model_metadata: None,
            federated_origin_kernel_id: None,
            declassification_grant: None,
        })
        .unwrap();

    assert_eq!(response.verdict, Verdict::Deny);
    assert!(
        response
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("workload identity is invalid")),
        "denial should explain the workload-identity binding failure"
    );
}

#[test]
fn governed_monetary_denies_unsigned_matching_attestation_without_effects() {
    for attestation in [
        make_trusted_azure_runtime_attestation(),
        make_trusted_google_runtime_attestation(),
        make_trusted_nitro_runtime_attestation(),
    ] {
        let mut kernel = make_kernel(make_monetary_config());
        kernel.set_attestation_trust_policy(make_attestation_trust_policy());
        let agent_kp = Keypair::generate();
        let invocations = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        kernel.register_tool_server(Box::new(CountingMonetaryServer {
            id: "cost-srv".to_owned(),
            invocations: invocations.clone(),
        }));

        let grant = with_minimum_runtime_assurance(
            make_governed_monetary_grant("cost-srv", "compute", 100, 1000, "USD", 50),
            RuntimeAssuranceTier::Verified,
        );
        let cap = kernel
            .issue_capability(&agent_kp.public_key(), make_scope(vec![grant]), 3600)
            .unwrap();

        let request_id = "req-governed-assurance-verified";
        let mut intent = make_governed_intent(
            "intent-governed-assurance-verified",
            "cost-srv",
            "compute",
            "execute governed payout",
            100,
            "USD",
        );
        intent.runtime_attestation = Some(attestation);
        let reviewer = bind_test_tool_approval(
            &mut kernel,
            &cap,
            &serde_json::json!({ "invoice_id": "inv-1003" }),
            request_id,
            &mut intent,
        );
        let approval_token =
            make_governed_approval_token(&reviewer, &agent_kp.public_key(), &intent, request_id);

        let response = kernel
            .evaluate_tool_call_blocking(&ToolCallRequest {
                request_id: request_id.to_string(),
                capability: cap.clone(),
                tool_name: "compute".to_string(),
                server_id: "cost-srv".to_string(),
                agent_id: agent_kp.public_key().id().to_hex(),
                arguments: serde_json::json!({ "invoice_id": "inv-1003" }),
                dpop_proof: None,
                execution_nonce: None,
                governed_intent: Some(intent),
                approval_token: Some(approval_token),
                approval_tokens: Vec::new(),
                threshold_approval_proposal: None,
                supplemental_authorization: None,
                model_metadata: None,
                federated_origin_kernel_id: None,
                declassification_grant: None,
            })
            .unwrap();

        assert_eq!(response.verdict, Verdict::Deny);
        assert_eq!(invocations.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(kernel.budget_store.get_usage(&cap.id, 0).unwrap().is_none());
        assert!(response
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("authenticated")));
        let tier = response
            .receipt
            .metadata
            .as_ref()
            .and_then(|metadata| metadata.get("governed_transaction"))
            .and_then(|governed| governed.get("runtime_assurance"))
            .and_then(|assurance| assurance.get("tier"))
            .and_then(serde_json::Value::as_str);
        assert_ne!(tier, Some("verified"));
    }
}
#[test]
fn governed_request_denies_untrusted_attestation_when_trust_policy_is_configured() {
    let mut kernel = make_kernel(make_monetary_config());
    kernel.set_attestation_trust_policy(make_attestation_trust_policy());
    let agent_kp = Keypair::generate();
    kernel.register_tool_server(Box::new(MonetaryCostServer::new("cost-srv", 75, "USD")));

    let grant = make_governed_monetary_grant("cost-srv", "compute", 100, 1000, "USD", 50);
    let cap = kernel
        .issue_capability(&agent_kp.public_key(), make_scope(vec![grant]), 3600)
        .unwrap();

    let request_id = "req-governed-assurance-untrusted";
    let mut intent = make_governed_intent(
        "intent-governed-assurance-untrusted",
        "cost-srv",
        "compute",
        "execute governed payout",
        100,
        "USD",
    );
    let mut attestation = make_trusted_azure_runtime_attestation();
    attestation.verifier = "https://maa.untrusted.test".to_string();
    intent.runtime_attestation = Some(attestation);
    let reviewer = bind_test_tool_approval(
        &mut kernel,
        &cap,
        &serde_json::json!({ "invoice_id": "inv-1004" }),
        request_id,
        &mut intent,
    );
    let approval_token =
        make_governed_approval_token(&reviewer, &agent_kp.public_key(), &intent, request_id);

    let response = kernel
        .evaluate_tool_call_blocking(&ToolCallRequest {
            request_id: request_id.to_string(),
            capability: cap,
            tool_name: "compute".to_string(),
            server_id: "cost-srv".to_string(),
            agent_id: agent_kp.public_key().id().to_hex(),
            arguments: serde_json::json!({ "invoice_id": "inv-1004" }),
            dpop_proof: None,
            execution_nonce: None,
            governed_intent: Some(intent),
            approval_token: Some(approval_token),
            approval_tokens: Vec::new(),
            threshold_approval_proposal: None,
            supplemental_authorization: None,
            model_metadata: None,
            federated_origin_kernel_id: None,
            declassification_grant: None,
        })
        .unwrap();

    assert_eq!(response.verdict, Verdict::Deny);
    assert!(
        response.reason.as_deref().is_some_and(|reason| {
            reason.contains("rejected by local verification boundary")
                && reason.contains("did not match any trusted verifier rule")
        }),
        "denial should explain the local verification-boundary mismatch"
    );
}

struct AutonomyAuthorities {
    evidence: RoleSigner,
    evidence_pin: KeyId,
    credit: RoleSigner,
}

fn autonomy_policy_kernel() -> (ChioKernel, AutonomyAuthorities) {
    let mut config = make_monetary_config();
    // Select both pins before the test chooses who will sign the bond.
    let mut enroll = |role| {
        let signer = RoleSigner::new(role, Arc::new(make_keypair()));
        let key = signer.public_key().test_unwrap();
        let id = key.id();
        let keys = KeySet::from_untrusted_keys([key]).test_unwrap();
        assert!(config.verify_only_keys.insert(role, keys).is_none());
        (signer, id)
    };
    let (evidence, evidence_pin) = enroll(AuthorityRole::AttestationAuthority);
    let (credit, _) = enroll(AuthorityRole::TrustServiceAttestation);
    let authorities = AutonomyAuthorities {
        evidence,
        evidence_pin,
        credit,
    };
    (make_kernel(config), authorities)
}

impl AutonomyAuthorities {
    // Authenticate a copy for the policy check only. The public dispatch
    // receives the original unsigned evidence and must still deny it.
    fn validate_policy(
        &self,
        kernel: &ChioKernel,
        request: &ToolCallRequest,
        minimum_tier: GovernedAutonomyTier,
    ) -> Result<(), KernelError> {
        let snapshot = kernel.authority_snapshot();
        let now = current_unix_timestamp();
        let intent = request.governed_intent.as_ref().test_unwrap();
        let evidence = intent.runtime_attestation.as_ref().test_unwrap();
        let signed = chio_core::receipt::lineage::SignedExportEnvelope::sign(
            evidence.clone(),
            &self.evidence,
        )
        .test_unwrap();
        let verified = chio_appraisal::verify_signed_runtime_attestation_record(
            &signed,
            &self.evidence_pin,
            snapshot.as_ref(),
            kernel.attestation_trust_policy.as_ref(),
            now,
        )
        .test_unwrap();
        kernel.validate_governed_autonomy(
            request,
            &request.capability,
            intent,
            Some(minimum_tier),
            Some(&verified),
            &GovernedValidationContext {
                snapshot: &snapshot,
                parent_context: None,
                now,
            },
        )
    }
}

#[test]
fn governed_autonomy_policy_denies_delegated_autonomy_without_bond_attachment() {
    let (mut kernel, authorities) = autonomy_policy_kernel();
    kernel.set_attestation_trust_policy(make_attestation_trust_policy());
    let agent_kp = Keypair::generate();
    kernel.register_tool_server(Box::new(MonetaryCostServer::new("cost-srv", 75, "USD")));

    let grant = with_minimum_autonomy_tier(
        make_governed_monetary_grant("cost-srv", "compute", 100, 1000, "USD", 50),
        GovernedAutonomyTier::Delegated,
    );
    let cap = kernel
        .issue_capability(&agent_kp.public_key(), make_scope(vec![grant]), 3600)
        .unwrap();

    let request_id = "req-governed-autonomy-missing-bond";
    let mut intent = make_governed_intent(
        "intent-governed-autonomy-missing-bond",
        "cost-srv",
        "compute",
        "execute delegated bonded payout",
        100,
        "USD",
    );
    intent.runtime_attestation = Some(make_trusted_azure_runtime_attestation());
    intent.call_chain = Some(make_governed_call_chain_context(
        "chain-bond-1",
        "req-parent-1",
    ));
    intent.autonomy = Some(make_governed_autonomy_context(
        GovernedAutonomyTier::Delegated,
        None,
    ));
    let reviewer = bind_test_tool_approval(
        &mut kernel,
        &cap,
        &serde_json::json!({ "invoice_id": "inv-bond-1" }),
        request_id,
        &mut intent,
    );
    let approval_token =
        make_governed_approval_token(&reviewer, &agent_kp.public_key(), &intent, request_id);

    let request = ToolCallRequest {
        request_id: request_id.to_string(),
        capability: cap,
        tool_name: "compute".to_string(),
        server_id: "cost-srv".to_string(),
        agent_id: agent_kp.public_key().id().to_hex(),
        arguments: serde_json::json!({ "invoice_id": "inv-bond-1" }),
        dpop_proof: None,
        execution_nonce: None,
        governed_intent: Some(intent),
        approval_token: Some(approval_token),
        approval_tokens: Vec::new(),
        threshold_approval_proposal: None,
        supplemental_authorization: None,
        model_metadata: None,
        federated_origin_kernel_id: None,
        declassification_grant: None,
    };
    let response = kernel.evaluate_tool_call_blocking(&request).unwrap();
    assert_eq!(response.verdict, Verdict::Deny);
    assert!(response
        .reason
        .as_deref()
        .is_some_and(|reason| reason.contains("authenticated")));
    assert!(kernel
        .budget_store
        .get_usage(&request.capability.id, 0)
        .unwrap()
        .is_none());

    let validation =
        authorities.validate_policy(&kernel, &request, GovernedAutonomyTier::Delegated);
    let error = validation.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("requires a delegation bond attachment"),
        "{error}"
    );
}

#[test]
fn governed_autonomy_policy_denies_autonomous_tier_with_weak_runtime_assurance() {
    let (mut kernel, authorities) = autonomy_policy_kernel();
    kernel.set_attestation_trust_policy(make_attested_attestation_trust_policy());
    let agent_kp = Keypair::generate();
    kernel.register_tool_server(Box::new(MonetaryCostServer::new("cost-srv", 75, "USD")));

    let grant = with_minimum_autonomy_tier(
        make_governed_monetary_grant("cost-srv", "compute", 100, 1000, "USD", 50),
        GovernedAutonomyTier::Autonomous,
    );
    let cap = kernel
        .issue_capability(&agent_kp.public_key(), make_scope(vec![grant]), 3600)
        .unwrap();

    let request_id = "req-governed-autonomy-weak-assurance";
    let mut intent = make_governed_intent(
        "intent-governed-autonomy-weak-assurance",
        "cost-srv",
        "compute",
        "execute autonomous bonded payout",
        100,
        "USD",
    );
    intent.runtime_attestation = Some(make_trusted_azure_runtime_attestation());
    intent.call_chain = Some(make_governed_call_chain_context(
        "chain-bond-2",
        "req-parent-2",
    ));
    intent.autonomy = Some(make_governed_autonomy_context(
        GovernedAutonomyTier::Autonomous,
        Some("bond-required"),
    ));
    let reviewer = bind_test_tool_approval(
        &mut kernel,
        &cap,
        &serde_json::json!({ "invoice_id": "inv-bond-2" }),
        request_id,
        &mut intent,
    );
    let approval_token =
        make_governed_approval_token(&reviewer, &agent_kp.public_key(), &intent, request_id);

    let request = ToolCallRequest {
        request_id: request_id.to_string(),
        capability: cap,
        tool_name: "compute".to_string(),
        server_id: "cost-srv".to_string(),
        agent_id: agent_kp.public_key().id().to_hex(),
        arguments: serde_json::json!({ "invoice_id": "inv-bond-2" }),
        dpop_proof: None,
        execution_nonce: None,
        governed_intent: Some(intent),
        approval_token: Some(approval_token),
        approval_tokens: Vec::new(),
        threshold_approval_proposal: None,
        supplemental_authorization: None,
        model_metadata: None,
        federated_origin_kernel_id: None,
        declassification_grant: None,
    };
    let response = kernel.evaluate_tool_call_blocking(&request).unwrap();
    assert_eq!(response.verdict, Verdict::Deny);
    assert!(response
        .reason
        .as_deref()
        .is_some_and(|reason| reason.contains("authenticated")));
    assert!(kernel
        .budget_store
        .get_usage(&request.capability.id, 0)
        .unwrap()
        .is_none());

    let validation =
        authorities.validate_policy(&kernel, &request, GovernedAutonomyTier::Autonomous);
    let error = validation.unwrap_err();
    assert!(
        error.to_string().contains("below required 'Verified'"),
        "{error}"
    );
}

#[test]
fn governed_autonomy_policy_denies_delegated_autonomy_with_expired_bond() {
    let (mut kernel, authorities) = autonomy_policy_kernel();
    kernel.set_attestation_trust_policy(make_attestation_trust_policy());
    let agent_kp = Keypair::generate();
    kernel.register_tool_server(Box::new(MonetaryCostServer::new("cost-srv", 75, "USD")));
    let path = unique_receipt_db_path("kernel-bond-expired");
    let store = SqliteReceiptStore::open(&path).unwrap();

    let grant = with_minimum_autonomy_tier(
        make_governed_monetary_grant("cost-srv", "compute", 100, 1000, "USD", 50),
        GovernedAutonomyTier::Delegated,
    );
    let cap = kernel
        .issue_capability(&agent_kp.public_key(), make_scope(vec![grant]), 3600)
        .unwrap();
    let bond = make_credit_bond(CreditBondFixture {
        signer: &authorities.credit,
        cap: &cap,
        server: "cost-srv",
        tool: "compute",
        disposition: CreditBondDisposition::Hold,
        lifecycle_state: CreditBondLifecycleState::Active,
        expires_at: current_unix_timestamp().saturating_sub(1),
        runtime_assurance_met: true,
    });
    let bond_id = bond.body.bond_id.clone();
    store
        .record_credit_bond(&bond, CreditBondLifecycleState::Active)
        .unwrap();
    kernel.set_receipt_store(Box::new(store)).unwrap();

    let request_id = "req-governed-autonomy-expired-bond";
    let mut intent = make_governed_intent(
        "intent-governed-autonomy-expired-bond",
        "cost-srv",
        "compute",
        "execute delegated bonded payout",
        100,
        "USD",
    );
    intent.runtime_attestation = Some(make_trusted_azure_runtime_attestation());
    intent.call_chain = Some(make_governed_call_chain_context(
        "chain-bond-3",
        "req-parent-3",
    ));
    intent.autonomy = Some(make_governed_autonomy_context(
        GovernedAutonomyTier::Delegated,
        Some(&bond_id),
    ));
    let reviewer = bind_test_tool_approval(
        &mut kernel,
        &cap,
        &serde_json::json!({ "invoice_id": "inv-bond-3" }),
        request_id,
        &mut intent,
    );
    let approval_token =
        make_governed_approval_token(&reviewer, &agent_kp.public_key(), &intent, request_id);

    let request = ToolCallRequest {
        request_id: request_id.to_string(),
        capability: cap,
        tool_name: "compute".to_string(),
        server_id: "cost-srv".to_string(),
        agent_id: agent_kp.public_key().id().to_hex(),
        arguments: serde_json::json!({ "invoice_id": "inv-bond-3" }),
        dpop_proof: None,
        execution_nonce: None,
        governed_intent: Some(intent),
        approval_token: Some(approval_token),
        approval_tokens: Vec::new(),
        threshold_approval_proposal: None,
        supplemental_authorization: None,
        model_metadata: None,
        federated_origin_kernel_id: None,
        declassification_grant: None,
    };
    let response = kernel.evaluate_tool_call_blocking(&request).unwrap();
    assert_eq!(response.verdict, Verdict::Deny);
    assert!(response
        .reason
        .as_deref()
        .is_some_and(|reason| reason.contains("authenticated")));
    assert!(kernel
        .budget_store
        .get_usage(&request.capability.id, 0)
        .unwrap()
        .is_none());

    let validation =
        authorities.validate_policy(&kernel, &request, GovernedAutonomyTier::Delegated);
    let error = validation.unwrap_err();
    assert!(error.to_string().contains("is expired"), "{error}");
}

enum BondCase {
    Active,
    UntrustedSigner,
    AlteredExpiry,
}

fn bonded_autonomy_validation(case: BondCase, db_label: &str) -> Result<(), KernelError> {
    let (mut kernel, authorities) = autonomy_policy_kernel();
    kernel.set_attestation_trust_policy(make_attestation_trust_policy());
    let agent_kp = Keypair::generate();
    kernel.register_tool_server(Box::new(MonetaryCostServer::new("cost-srv", 75, "USD")));
    let path = unique_receipt_db_path(db_label);
    let store = SqliteReceiptStore::open(&path).unwrap();

    let grant = with_minimum_autonomy_tier(
        make_governed_monetary_grant("cost-srv", "compute", 100, 1000, "USD", 50),
        GovernedAutonomyTier::Delegated,
    );
    let cap = kernel
        .issue_capability(&agent_kp.public_key(), make_scope(vec![grant]), 3600)
        .unwrap();
    let mut bond = make_credit_bond(CreditBondFixture {
        signer: &authorities.credit,
        cap: &cap,
        server: "cost-srv",
        tool: "compute",
        disposition: CreditBondDisposition::Hold,
        lifecycle_state: CreditBondLifecycleState::Active,
        expires_at: current_unix_timestamp() + 300,
        runtime_assurance_met: true,
    });
    match case {
        BondCase::Active => {}
        BondCase::UntrustedSigner => {
            // Sign exactly the same body under the right role, outside the pinned set.
            let untrusted = RoleSigner::new(
                AuthorityRole::TrustServiceAttestation,
                Arc::new(make_keypair()),
            );
            bond = SignedCreditBond::sign(bond.body, &untrusted).test_unwrap();
        }
        BondCase::AlteredExpiry => bond.body.expires_at += 1,
    }
    let bond_id = bond.body.bond_id.clone();
    store
        .record_credit_bond(&bond, CreditBondLifecycleState::Active)
        .unwrap();
    kernel.set_receipt_store(Box::new(store)).unwrap();

    let request_id = "req-governed-autonomy-allow";
    let mut intent = make_governed_intent(
        "intent-governed-autonomy-allow",
        "cost-srv",
        "compute",
        "execute delegated bonded payout",
        100,
        "USD",
    );
    intent.runtime_attestation = Some(make_trusted_azure_runtime_attestation());
    intent.call_chain = Some(make_governed_call_chain_context(
        "chain-bond-4",
        "req-parent-4",
    ));
    intent.autonomy = Some(make_governed_autonomy_context(
        GovernedAutonomyTier::Delegated,
        Some(&bond_id),
    ));
    let reviewer = bind_test_tool_approval(
        &mut kernel,
        &cap,
        &serde_json::json!({ "invoice_id": "inv-bond-4" }),
        request_id,
        &mut intent,
    );
    let approval_token =
        make_governed_approval_token(&reviewer, &agent_kp.public_key(), &intent, request_id);

    let request = ToolCallRequest {
        request_id: request_id.to_string(),
        capability: cap,
        tool_name: "compute".to_string(),
        server_id: "cost-srv".to_string(),
        agent_id: agent_kp.public_key().id().to_hex(),
        arguments: serde_json::json!({ "invoice_id": "inv-bond-4" }),
        dpop_proof: None,
        execution_nonce: None,
        governed_intent: Some(intent),
        approval_token: Some(approval_token),
        approval_tokens: Vec::new(),
        threshold_approval_proposal: None,
        supplemental_authorization: None,
        model_metadata: None,
        federated_origin_kernel_id: None,
        declassification_grant: None,
    };
    let response = kernel.evaluate_tool_call_blocking(&request).unwrap();
    assert_eq!(response.verdict, Verdict::Deny);
    assert!(response
        .reason
        .as_deref()
        .is_some_and(|reason| reason.contains("authenticated")));
    assert!(kernel
        .budget_store
        .get_usage(&request.capability.id, 0)
        .unwrap()
        .is_none());

    authorities.validate_policy(&kernel, &request, GovernedAutonomyTier::Delegated)
}

#[test]
fn governed_autonomy_policy_accepts_signed_active_bond_while_unsigned_dispatch_denies() {
    bonded_autonomy_validation(BondCase::Active, "kernel-bond-active").test_unwrap();
}

#[test]
fn governed_autonomy_policy_refuses_a_bond_self_signed_by_an_untrusted_key() {
    let error = bonded_autonomy_validation(BondCase::UntrustedSigner, "kernel-bond-untrusted")
        .test_unwrap_err();
    assert!(
        matches!(&error, KernelError::GovernedTransactionDenied(reason)
            if reason.starts_with("delegation bond `") && reason.ends_with("` signer is not the trusted credit authority")),
        "{error}"
    );
}

#[test]
fn governed_autonomy_policy_refuses_a_trusted_bond_changed_after_signing() {
    let error = bonded_autonomy_validation(BondCase::AlteredExpiry, "kernel-bond-altered")
        .test_unwrap_err();
    assert!(
        matches!(&error, KernelError::GovernedTransactionDenied(reason)
            if reason.starts_with("delegation bond `") && reason.contains("failed signature verification")),
        "{error}"
    );
}

#[test]
fn governed_monetary_denial_without_approval_consumes_no_budget_and_records_intent() {
    let mut kernel = make_kernel(make_monetary_config());
    let agent_kp = Keypair::generate();
    kernel.register_tool_server(Box::new(MonetaryCostServer::no_cost("cost-srv")));

    let grant = make_governed_monetary_grant("cost-srv", "compute", 100, 1000, "USD", 50);
    let cap = kernel
        .issue_capability(&agent_kp.public_key(), make_scope(vec![grant]), 3600)
        .unwrap();

    let mut intent = make_governed_intent(
        "intent-governed-deny",
        "cost-srv",
        "compute",
        "execute governed payout",
        100,
        "USD",
    );

    bind_test_tool_approval(
        &mut kernel,
        &cap,
        &serde_json::json!({ "invoice_id": "inv-1001" }),
        "req-governed-deny",
        &mut intent,
    );

    let response = kernel
        .evaluate_tool_call_blocking(&ToolCallRequest {
            request_id: "req-governed-deny".to_string(),
            capability: cap.clone(),
            tool_name: "compute".to_string(),
            server_id: "cost-srv".to_string(),
            agent_id: agent_kp.public_key().id().to_hex(),
            arguments: serde_json::json!({ "invoice_id": "inv-1001" }),
            dpop_proof: None,
            execution_nonce: None,
            governed_intent: Some(intent.clone()),
            approval_token: None,
            approval_tokens: Vec::new(),
            threshold_approval_proposal: None,
            supplemental_authorization: None,
            model_metadata: None,
            federated_origin_kernel_id: None,
            declassification_grant: None,
        })
        .unwrap();

    assert_eq!(response.verdict, Verdict::Deny);
    assert!(
        response
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("approval token required")),
        "denial should explain the missing approval token"
    );

    let metadata = response
        .receipt
        .metadata
        .as_ref()
        .expect("deny receipt should carry metadata");
    let governed = metadata
        .get("governed_transaction")
        .expect("deny receipt should carry governed transaction metadata");
    assert_eq!(governed["intent_id"], intent.id);
    assert!(governed["approval"].is_null());

    let financial = metadata
        .get("financial")
        .expect("deny receipt should carry financial metadata");
    assert_eq!(financial["cost_charged"].as_u64(), Some(0));
    assert_eq!(financial["attempted_cost"].as_u64(), Some(100));
    assert_eq!(financial["budget_remaining"].as_u64(), Some(1000));
    assert_eq!(financial["settlement_status"], "not_applicable");

    assert!(kernel.budget_store.get_usage(&cap.id, 0).unwrap().is_none());
}

#[test]
fn governed_monetary_incomplete_receipt_keeps_financial_and_governed_metadata() {
    let mut config = make_monetary_config();
    config.max_stream_total_bytes = 1;

    let mut kernel = make_kernel(config);
    let agent_kp = Keypair::generate();
    kernel.register_tool_server(Box::new(StreamingServer {
        id: "stream".to_string(),
        chunks: vec![serde_json::json!({ "chunk": "governed-stream-payload" })],
    }));

    let grant = make_governed_monetary_grant("stream", "stream_file", 100, 1000, "USD", 50);
    let cap = kernel
        .issue_capability(&agent_kp.public_key(), make_scope(vec![grant]), 3600)
        .unwrap();

    let request_id = "req-governed-incomplete";
    let mut intent = make_governed_intent(
        "intent-governed-incomplete",
        "stream",
        "stream_file",
        "stream governed artifact",
        100,
        "USD",
    );
    let reviewer = bind_test_tool_approval(
        &mut kernel,
        &cap,
        &serde_json::json!({ "path": "/tmp/governed.txt" }),
        request_id,
        &mut intent,
    );
    let approval_token =
        make_governed_approval_token(&reviewer, &agent_kp.public_key(), &intent, request_id);

    let response = kernel
        .evaluate_tool_call_blocking(&ToolCallRequest {
            request_id: request_id.to_string(),
            capability: cap,
            tool_name: "stream_file".to_string(),
            server_id: "stream".to_string(),
            agent_id: agent_kp.public_key().id().to_hex(),
            arguments: serde_json::json!({ "path": "/tmp/governed.txt" }),
            dpop_proof: None,
            execution_nonce: None,
            governed_intent: Some(intent.clone()),
            approval_token: Some(approval_token),
            approval_tokens: Vec::new(),
            threshold_approval_proposal: None,
            supplemental_authorization: None,
            model_metadata: None,
            federated_origin_kernel_id: None,
            declassification_grant: None,
        })
        .unwrap();

    assert_eq!(response.verdict, Verdict::Deny);
    assert!(matches!(
        response.terminal_state,
        OperationTerminalState::Incomplete { .. }
    ));

    let metadata = response
        .receipt
        .metadata
        .as_ref()
        .expect("incomplete receipt should carry metadata");
    let governed = metadata
        .get("governed_transaction")
        .expect("incomplete receipt should carry governed transaction metadata");
    assert_eq!(governed["intent_id"], intent.id);
    assert_eq!(governed["approval"]["approved"], true);

    let financial = metadata
        .get("financial")
        .expect("incomplete receipt should retain financial metadata");
    assert_eq!(financial["cost_charged"].as_u64(), Some(100));
    assert_eq!(financial["budget_remaining"].as_u64(), Some(900));

    let stream = match response
        .output
        .expect("partial stream output should be preserved")
    {
        ToolCallOutput::Stream(stream) => Some(stream),
        ToolCallOutput::Value(_) => None,
    }
    .expect("expected streamed partial output");
    assert!(
        stream.chunks.is_empty(),
        "truncated stream should drop chunks once byte limit is exceeded"
    );
}

#[test]
fn payment_authority_expiry_is_bounded_by_the_quote_expiry() {
    let kernel = make_kernel(make_monetary_config());
    let agent = make_keypair();
    let capability = make_capability(
        &kernel,
        &agent,
        make_scope(vec![make_monetary_grant(
            "cost-srv", "compute", 100, 1000, "USD",
        )]),
        3600,
    );
    let quote_expires_at = capability.expires_at - 600;
    let mut intent = super::sim_payment::make_mustprepay_intent(
        "intent-quote-expiry",
        "cost-srv",
        "compute",
        100,
        "USD",
    );
    if let Some(metered) = intent.metered_billing.as_mut() {
        metered.quote.expires_at = Some(quote_expires_at);
    }
    let mut request = make_request("req-quote-expiry", &capability, "compute", "cost-srv");
    request.governed_intent = Some(intent);
    assert_eq!(
        ChioKernel::payment_authority_expires_at(&request),
        quote_expires_at
    );

    if let Some(metered) = request
        .governed_intent
        .as_mut()
        .and_then(|intent| intent.metered_billing.as_mut())
    {
        metered.quote.expires_at = Some(capability.expires_at + 600);
    }
    assert_eq!(
        ChioKernel::payment_authority_expires_at(&request),
        capability.expires_at
    );
}

#[test]
fn governed_x402_without_a_presented_payment_denies_before_any_rail_call() {
    let invocations = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut kernel = make_kernel(make_monetary_config());
    kernel.set_payment_adapter(Box::new(
        X402PaymentAdapter::new(
            "http://127.0.0.1:1",
            crate::payment::X402RailConfig::new(
                crate::payment::X402Network::allowlisted("eip155:84532")
                    .expect("allowlisted network"),
                "0x036cbd53842c5426634e7929541ec2318f3dcf7e",
                "USD",
                2,
                "0x2000000000000000000000000000000000000002",
            )
            .expect("valid rail"),
            &crate::payment::EgressAllowanceSet::default(),
            kernel.authority_clock(),
            std::sync::Arc::new(crate::InMemoryExecutionNonceStore::default()),
        )
        .expect("valid facilitator")
        .with_timeout(Duration::from_millis(50)),
    ));
    kernel.register_tool_server(Box::new(CountingMonetaryServer {
        id: "cost-srv".to_string(),
        invocations: invocations.clone(),
    }));

    let agent_kp = Keypair::generate();
    let grant = make_governed_monetary_grant("cost-srv", "compute", 100, 1000, "USD", 50);
    let cap = kernel
        .issue_capability(&agent_kp.public_key(), make_scope(vec![grant]), 3600)
        .unwrap();

    let request_id = "req-governed-x402-unpaid";
    let mut intent = make_governed_intent(
        "intent-governed-x402-unpaid",
        "cost-srv",
        "compute",
        "purchase premium API result",
        100,
        "USD",
    );
    let reviewer = bind_test_tool_approval(
        &mut kernel,
        &cap,
        &serde_json::json!({ "sku": "dataset-pro" }),
        request_id,
        &mut intent,
    );
    let approval_token =
        make_governed_approval_token(&reviewer, &agent_kp.public_key(), &intent, request_id);

    let response = kernel
        .evaluate_tool_call_blocking(&ToolCallRequest {
            request_id: request_id.to_string(),
            capability: cap.clone(),
            tool_name: "compute".to_string(),
            server_id: "cost-srv".to_string(),
            agent_id: agent_kp.public_key().id().to_hex(),
            arguments: serde_json::json!({ "sku": "dataset-pro" }),
            dpop_proof: None,
            execution_nonce: None,
            governed_intent: Some(intent.clone()),
            approval_token: Some(approval_token),
            approval_tokens: Vec::new(),
            threshold_approval_proposal: None,
            supplemental_authorization: None,
            model_metadata: None,
            federated_origin_kernel_id: None,
            declassification_grant: None,
        })
        .unwrap();

    assert_eq!(response.verdict, Verdict::Deny);
    assert_eq!(
        response.reason.as_deref(),
        Some("payment authorization failed: declined")
    );
    assert_eq!(invocations.load(std::sync::atomic::Ordering::SeqCst), 0);

    let metadata = response
        .receipt
        .metadata
        .as_ref()
        .expect("deny receipt should carry metadata");
    let financial = metadata
        .get("financial")
        .expect("deny receipt should carry financial metadata");
    assert_eq!(financial["cost_charged"].as_u64(), Some(0));
    assert_eq!(financial["attempted_cost"].as_u64(), Some(100));
    assert_eq!(financial["budget_remaining"].as_u64(), Some(1000));
    assert_eq!(financial["settlement_status"], "not_applicable");

    let usage = kernel.budget_store.get_usage(&cap.id, 0).unwrap().unwrap();
    assert_eq!(usage.invocation_count, 0);
    assert_eq!(usage.committed_cost_units().unwrap(), 0);
}

#[test]
fn payment_authority_expiry_is_the_earliest_capability_or_approval_expiry() {
    let now = 1_744_000_000;
    let _clock = chio_test_support::clock::scope_unix_secs(now);
    let signed_request = |ttl| {
        let mut kernel = make_kernel(make_monetary_config());
        let agent = make_keypair();
        let grant = make_governed_monetary_grant("cost-srv", "compute", 100, 1000, "USD", 50);
        let cap = make_capability(&kernel, &agent, make_scope(vec![grant]), ttl);
        let mut request = make_request_with_arguments(
            "req-authority-expiry",
            &cap,
            "compute",
            "cost-srv",
            serde_json::json!({}),
        );
        let mut intent = make_governed_intent(
            "intent-authority-expiry",
            "cost-srv",
            "compute",
            "purchase premium API result",
            100,
            "USD",
        );
        let reviewer = bind_test_tool_approval(
            &mut kernel,
            &cap,
            &request.arguments,
            &request.request_id,
            &mut intent,
        );
        let approval = make_governed_approval_token(
            &reviewer,
            &agent.public_key(),
            &intent,
            &request.request_id,
        );
        request.governed_intent = Some(intent);
        (request, approval)
    };

    let (mut request, approval) = signed_request(600);
    assert_eq!(
        ChioKernel::payment_authority_expires_at(&request),
        now + 600
    );
    request.approval_token = Some(approval);
    assert_eq!(
        ChioKernel::payment_authority_expires_at(&request),
        now + 300
    );

    let (mut shorter, approval) = signed_request(200);
    shorter.approval_token = Some(approval);
    assert_eq!(
        ChioKernel::payment_authority_expires_at(&shorter),
        now + 200
    );
}

#[test]
fn payment_authority_expiry_includes_threshold_votes_and_the_pinned_policy_deadline() {
    let grant = make_governed_monetary_grant("threshold-server", "transfer", 100, 1000, "USD", 50);
    let fixture = super::threshold_verifiers::Fixture::with_grant(grant).test_unwrap();
    let snapshot = fixture.kernel.authority_snapshot();
    let policy_pin = snapshot
        .authorities()
        .key_id(AuthorityRole::Capability)
        .test_unwrap();
    let mut request = fixture.request;
    let proposal = request.threshold_approval_proposal.take().test_unwrap();
    assert!(proposal
        .verify_signature(&policy_pin, snapshot.as_ref())
        .test_unwrap());
    assert!(matches!(
        proposal.verify_signature(&request.capability.issuer, snapshot.as_ref()),
        Err(chio_core_types::Error::SignerKeyMismatch)
    ));

    // The signed vote and proposal share a deadline. Isolate each input so
    // dropping either from the expiry calculation would fail this test.
    let deadline = proposal.body.proposal_deadline;
    assert!(deadline < request.capability.expires_at);
    assert_eq!(ChioKernel::payment_authority_expires_at(&request), deadline);
    request.threshold_approval_proposal = Some(proposal);
    assert_eq!(ChioKernel::payment_authority_expires_at(&request), deadline);
    request.approval_tokens.clear();
    assert_eq!(ChioKernel::payment_authority_expires_at(&request), deadline);
}

#[test]
fn governed_acp_hold_flow_records_commerce_scope_and_payment_metadata() {
    let (url, request_rx, handle) = spawn_bound_acp_test_server();

    let invocations = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut kernel = make_kernel(make_monetary_config());
    kernel.set_payment_adapter(Box::new(
        AcpPaymentAdapter::new(url)
            .with_authorize_path("/commerce/authorize")
            .with_bearer_token("acp-token")
            .with_timeout(Duration::from_secs(2)),
    ));
    kernel.register_tool_server(Box::new(CountingMonetaryServer {
        id: "commerce-srv".to_string(),
        invocations: invocations.clone(),
    }));

    let agent_kp = Keypair::generate();
    let grant = make_governed_acp_monetary_grant(
        "commerce-srv",
        "compute",
        "merchant.example",
        100,
        1000,
        "USD",
        50,
    );
    let cap = kernel
        .issue_capability(&agent_kp.public_key(), make_scope(vec![grant]), 3600)
        .unwrap();

    let request_id = "req-governed-acp";
    let mut intent = make_governed_acp_intent(GovernedAcpIntentFixture {
        id: "intent-governed-acp",
        server: "commerce-srv",
        tool: "compute",
        purpose: "purchase seller-bound result",
        seller: "merchant.example",
        shared_payment_token_id: "spt_live_governed",
        settlement_destination_ref: Some("acct:merchant-primary"),
        units: 100,
        currency: "USD",
    });
    let reviewer = bind_test_tool_approval(
        &mut kernel,
        &cap,
        &serde_json::json!({ "sku": "merchant-result-pro" }),
        request_id,
        &mut intent,
    );
    let approval_token =
        make_governed_approval_token(&reviewer, &agent_kp.public_key(), &intent, request_id);

    let response = kernel
        .evaluate_tool_call_blocking(&ToolCallRequest {
            request_id: request_id.to_string(),
            capability: cap,
            tool_name: "compute".to_string(),
            server_id: "commerce-srv".to_string(),
            agent_id: agent_kp.public_key().id().to_hex(),
            arguments: serde_json::json!({ "sku": "merchant-result-pro" }),
            dpop_proof: None,
            execution_nonce: None,
            governed_intent: Some(intent.clone()),
            approval_token: Some(approval_token.clone()),
            approval_tokens: Vec::new(),
            threshold_approval_proposal: None,
            supplemental_authorization: None,
            model_metadata: None,
            federated_origin_kernel_id: None,
            declassification_grant: None,
        })
        .unwrap();

    assert_eq!(response.verdict, Verdict::Allow);
    assert_eq!(
        invocations.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "tool should run after ACP authorization succeeds"
    );

    let authorize_request = request_rx.recv().expect("request should be captured");
    assert!(authorize_request.starts_with("POST /commerce/authorize HTTP/1.1"));
    assert!(authorize_request.contains("Authorization: Bearer acp-token"));
    assert!(authorize_request.contains("chio.payment.acp-authorize-request.v1"));
    assert!(authorize_request.contains("\"commerce\":{"));
    assert!(authorize_request.contains("\"payee\":\"merchant.example\""));
    assert!(authorize_request.contains("\"seller\":\"merchant.example\""));
    assert!(authorize_request.contains("\"sharedPaymentTokenId\":\"spt_live_governed\""));
    assert!(authorize_request.contains("\"settlementDestinationRef\":\"acct:merchant-primary\""));
    let expected_payee_binding_digest =
        chio_credit::obligation::derive_obligation_payee_binding_digest(
            "merchant.example",
            "acct:merchant-primary",
        )
        .expect("payee binding should hash");
    let expected_approval_digest = approval_token
        .artifact_digest()
        .expect("approval token should hash");
    assert!(authorize_request.contains(&format!(
        "\"payeeBindingDigest\":\"{expected_payee_binding_digest}\""
    )));
    assert!(authorize_request.contains(&format!(
        "\"preActionAuthorityDigest\":\"{expected_approval_digest}\""
    )));

    let capture_request = request_rx
        .recv()
        .expect("capture request should be captured");
    assert!(capture_request.starts_with("POST /capture HTTP/1.1"));
    assert!(capture_request.contains("Authorization: Bearer acp-token"));
    assert!(capture_request.contains("chio.payment.acp-terminal-operation-request.v1"));
    assert!(capture_request.contains("\"operation\":\"capture\""));
    assert!(capture_request.contains("\"authorizationId\":\"acp_hold_governed\""));
    assert!(capture_request.contains("\"amountUnits\":100"));
    assert!(capture_request.contains("\"currency\":\"USD\""));
    assert!(capture_request.contains("\"reference\":\"req-governed-acp\""));

    let metadata = response
        .receipt
        .metadata
        .as_ref()
        .expect("allow receipt should carry metadata");
    let financial = metadata
        .get("financial")
        .expect("allow receipt should carry financial metadata");
    assert_eq!(financial["payment_reference"], "acp_capture_governed");
    assert_eq!(financial["settlement_status"], "settled");
    assert_eq!(
        financial["cost_breakdown"]["payment"]["authorization_id"],
        "acp_hold_governed"
    );
    assert_eq!(
        financial["cost_breakdown"]["payment"]["adapter_metadata"]["adapter"],
        "acp"
    );
    assert_eq!(
        financial["cost_breakdown"]["payment"]["adapter_metadata"]["mode"],
        "shared_payment_token_hold"
    );

    let governed = metadata
        .get("governed_transaction")
        .expect("allow receipt should carry governed transaction metadata");
    assert_eq!(governed["intent_id"], intent.id);
    assert_eq!(governed["commerce"]["seller"], "merchant.example");
    assert_eq!(
        governed["commerce"]["shared_payment_token_id"],
        "spt_live_governed"
    );
    assert_eq!(governed["approval"]["token_id"], approval_token.id);
    assert_eq!(
        governed["commerce"]["settlement_destination_ref"],
        "acct:merchant-primary"
    );
    assert_eq!(
        governed["economic_authorization"]["economic_intent_digest"],
        intent.binding_hash().expect("intent should hash")
    );
    assert_eq!(
        governed["economic_authorization"]["payee_binding_digest"],
        expected_payee_binding_digest
    );
    assert_eq!(
        governed["economic_authorization"]["pre_action_authority_digest"],
        expected_approval_digest
    );
    assert_eq!(
        governed["economic_authorization"]["payee"]["beneficiary_id"],
        "merchant.example"
    );
    assert_eq!(
        governed["economic_authorization"]["payee"]["settlement_destination_ref"],
        "acct:merchant-primary"
    );
    assert_ne!(
        governed["economic_authorization"]["payee"]["settlement_destination_ref"],
        financial["payment_reference"]
    );

    handle.join().expect("server thread should exit cleanly");
}

#[test]
fn governed_acp_seller_mismatch_denies_before_payment_or_tool_execution() {
    let invocations = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut kernel = make_kernel(make_monetary_config());
    kernel.set_payment_adapter(Box::new(
        AcpPaymentAdapter::new("http://127.0.0.1:1").with_timeout(Duration::from_millis(50)),
    ));
    kernel.register_tool_server(Box::new(CountingMonetaryServer {
        id: "commerce-srv".to_string(),
        invocations: invocations.clone(),
    }));

    let agent_kp = Keypair::generate();
    let grant = make_governed_acp_monetary_grant(
        "commerce-srv",
        "compute",
        "merchant.example",
        100,
        1000,
        "USD",
        50,
    );
    let cap = kernel
        .issue_capability(&agent_kp.public_key(), make_scope(vec![grant]), 3600)
        .unwrap();

    let request_id = "req-governed-acp-seller-mismatch";
    let mut intent = make_governed_acp_intent(GovernedAcpIntentFixture {
        id: "intent-governed-acp-seller-mismatch",
        server: "commerce-srv",
        tool: "compute",
        purpose: "attempt purchase for wrong seller",
        seller: "wrong-merchant.example",
        shared_payment_token_id: "spt_live_wrong",
        settlement_destination_ref: Some("acct:wrong-merchant"),
        units: 100,
        currency: "USD",
    });
    let reviewer = bind_test_tool_approval(
        &mut kernel,
        &cap,
        &serde_json::json!({ "sku": "merchant-result-pro" }),
        request_id,
        &mut intent,
    );
    let approval_token =
        make_governed_approval_token(&reviewer, &agent_kp.public_key(), &intent, request_id);

    let response = kernel
        .evaluate_tool_call_blocking(&ToolCallRequest {
            request_id: request_id.to_string(),
            capability: cap.clone(),
            tool_name: "compute".to_string(),
            server_id: "commerce-srv".to_string(),
            agent_id: agent_kp.public_key().id().to_hex(),
            arguments: serde_json::json!({ "sku": "merchant-result-pro" }),
            dpop_proof: None,
            execution_nonce: None,
            governed_intent: Some(intent.clone()),
            approval_token: Some(approval_token),
            approval_tokens: Vec::new(),
            threshold_approval_proposal: None,
            supplemental_authorization: None,
            model_metadata: None,
            federated_origin_kernel_id: None,
            declassification_grant: None,
        })
        .unwrap();

    assert_eq!(response.verdict, Verdict::Deny);
    assert!(
        response
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("seller")),
        "denial should explain the seller-scope mismatch"
    );
    assert_eq!(
        invocations.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "tool should not run when the seller scope does not match"
    );

    let metadata = response
        .receipt
        .metadata
        .as_ref()
        .expect("deny receipt should carry metadata");
    let financial = metadata
        .get("financial")
        .expect("deny receipt should carry financial metadata");
    assert_eq!(financial["cost_charged"].as_u64(), Some(0));
    assert_eq!(financial["attempted_cost"].as_u64(), Some(100));
    assert_eq!(financial["settlement_status"], "not_applicable");

    let governed = metadata
        .get("governed_transaction")
        .expect("deny receipt should carry governed transaction metadata");
    assert_eq!(governed["intent_id"], intent.id);
    assert_eq!(governed["commerce"]["seller"], "wrong-merchant.example");

    assert!(kernel.budget_store.get_usage(&cap.id, 0).unwrap().is_none());
}

#[test]
fn governed_acp_value_requires_signed_destination_authority() {
    for (request_id, destination, approval_threshold, include_approval, expected_reason) in [
        (
            "req-governed-acp-missing-destination",
            None,
            50,
            true,
            "settlement destination",
        ),
        (
            "req-governed-acp-missing-approval",
            Some("acct:merchant-primary"),
            1_000,
            false,
            "approval token required",
        ),
    ] {
        let invocations = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut kernel = make_kernel(make_monetary_config());
        kernel.set_payment_adapter(Box::new(
            AcpPaymentAdapter::new("http://127.0.0.1:1").with_timeout(Duration::from_millis(50)),
        ));
        kernel.register_tool_server(Box::new(CountingMonetaryServer {
            id: "commerce-srv".to_string(),
            invocations: invocations.clone(),
        }));

        let agent_kp = Keypair::generate();
        let grant = make_governed_acp_monetary_grant(
            "commerce-srv",
            "compute",
            "merchant.example",
            100,
            1000,
            "USD",
            approval_threshold,
        );
        let cap = kernel
            .issue_capability(&agent_kp.public_key(), make_scope(vec![grant]), 3600)
            .unwrap();
        let mut intent = make_governed_acp_intent(GovernedAcpIntentFixture {
            id: request_id,
            server: "commerce-srv",
            tool: "compute",
            purpose: "purchase seller-bound result",
            seller: "merchant.example",
            shared_payment_token_id: "spt_live_governed",
            settlement_destination_ref: destination,
            units: 100,
            currency: "USD",
        });
        let reviewer = bind_test_tool_approval(
            &mut kernel,
            &cap,
            &serde_json::json!({ "sku": "merchant-result-pro" }),
            request_id,
            &mut intent,
        );
        let approval_token = include_approval.then(|| {
            make_governed_approval_token(&reviewer, &agent_kp.public_key(), &intent, request_id)
        });

        let response = kernel
            .evaluate_tool_call_blocking(&ToolCallRequest {
                request_id: request_id.to_string(),
                capability: cap,
                tool_name: "compute".to_string(),
                server_id: "commerce-srv".to_string(),
                agent_id: agent_kp.public_key().id().to_hex(),
                arguments: serde_json::json!({ "sku": "merchant-result-pro" }),
                dpop_proof: None,
                execution_nonce: None,
                governed_intent: Some(intent),
                approval_token,
                approval_tokens: Vec::new(),
                threshold_approval_proposal: None,
                supplemental_authorization: None,
                model_metadata: None,
                federated_origin_kernel_id: None,
                declassification_grant: None,
            })
            .unwrap();

        assert_eq!(response.verdict, Verdict::Deny);
        assert!(
            response
                .reason
                .as_deref()
                .is_some_and(|reason| reason.contains(expected_reason)),
            "unexpected denial reason: {:?}",
            response.reason
        );
        assert_eq!(
            invocations.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "tool should not run without signed destination authority"
        );
    }
}
