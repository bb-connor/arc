//! Genuine purchase admission freezes finances without freezing output authority.
use super::*;
use crate::finding_purchase::{
    VerifiedFindingStatusProof, FINDING_PURCHASE_CONTEXT_KEY, FINDING_STATUS_PROOF_CONTEXT_KEY,
};
use crate::tool_outcome::PostReturnEvaluationStateV1;
use base64::Engine as _;
use chio_core::capability::scope::{FindingPurchaseMarkerV1, FindingSettlementSelector};
#[path = "publication_support.rs"]
mod support;
use support::*;

#[test]
fn review_target_current_finding_status_withholds_resolved_output() -> TestResult {
    use chio_core_types::crypto::{AuthorityRole, RoleSigner};

    let (mut kernel, mut request, store, invocations) =
        super::super::dpop_acquisition::selected_profile_fixture();
    let output = serde_json::json!({
        "media_type": "application/json",
        "payload_b64": base64::engine::general_purpose::STANDARD.encode(b"{\"finding\":true}"),
    });
    assert_eq!(
        crate::kernel::delivery_contract::check_reveal_envelope(
            &canonical_json_bytes(&output)?,
            "application/json",
        ),
        crate::kernel::delivery_contract::RevealEnvelopeCheck::Matched
    );
    let output_digest = sha256_hex(&canonical_json_bytes(&output)?);
    let grant = publication_grant(&output_digest);
    let buyer = Arc::new(Keypair::generate());
    request.capability =
        kernel.issue_capability(&buyer.public_key(), make_scope(vec![grant]), 300)?;
    request.agent_id = buyer.public_key().id().to_hex();
    request.request_id = "review-publication-current-status".into();
    request.arguments = serde_json::json!({"finding_id": "a".repeat(64)});
    let authority = kernel
        .dpop_authority
        .clone()
        .ok_or("original DPoP authority")?;
    request.dpop_proof = Some(crate::dpop::sign_dpop_proof(
        crate::dpop::DpopProofBody {
            schema: crate::dpop::DPOP_SCHEMA.into(),
            replay_authority: authority.proof_authority(),
            capability_id: request.capability.id.clone(),
            tool_server: request.server_id.clone(),
            tool_name: request.tool_name.clone(),
            action_hash: sha256_hex(&canonical_json_bytes(&request.arguments)?),
            nonce: "review-publication-proof".into(),
            issued_at: current_unix_timestamp(),
            agent_key_id: request.capability.subject,
        },
        &RoleSigner::new(AuthorityRole::Subject, buyer.clone()),
    )?);
    let proof_bytes = b"review-verified-status-proof";
    let proof = publication_proof(proof_bytes);
    let status = Arc::new(StatusVerifier {
        proof: proof.clone(),
        revoked: std::sync::atomic::AtomicBool::new(false),
        calls: AtomicU64::new(0),
    });
    let payer = buyer.public_key();
    assert_eq!(request.capability.subject, payer.id());
    kernel.set_finding_status_proof_verifier(status.clone());
    let mut intent = make_mustprepay_intent(
        "review-publication-current-status",
        "durable-server",
        "mutate",
        10,
        "USD",
    );
    intent.metered_billing = None;
    intent.context = Some(serde_json::json!({
        FINDING_PURCHASE_CONTEXT_KEY: base64::engine::general_purpose::STANDARD.encode(b"review-purchase-carrier"),
        FINDING_STATUS_PROOF_CONTEXT_KEY: base64::engine::general_purpose::STANDARD.encode(proof_bytes),
    }));
    let reviewer = bind_test_tool_approval(
        &mut kernel,
        &request.capability,
        &request.arguments,
        &request.request_id,
        &mut intent,
    );
    request.approval_token = Some(make_governed_approval_token(
        &reviewer,
        &buyer.public_key(),
        &intent,
        &request.request_id,
    ));
    request.governed_intent = Some(intent);
    // The selected DPoP profile supplies no original operation and tenant
    // enrollment. Never fill that gap from the first callback or store row.
    let purchase_verifier = Arc::new(PurchaseVerifier::new(
        payer,
        &request,
        None,
        output_digest,
        proof,
    )?);
    kernel.set_finding_purchase_verifier(purchase_verifier.clone());
    let rail = Arc::new(RailCalls::default());
    rail.capture_pending.store(true, Ordering::SeqCst);
    kernel.set_payment_adapter(Box::new(RecoveryRail {
        prepaid: false,
        calls: rail.clone(),
    }));
    kernel.register_tool_server(Box::new(RevealServer {
        output,
        invocations: invocations.clone(),
    }));
    let first = kernel.evaluate_tool_call_blocking(&request);
    assert!(
        matches!(&first, Err(KernelError::AdmissionRecovery(failure))
        if matches!(failure.as_ref(), crate::admission_operation::AdmissionRecoveryError::Item {
            kind: crate::admission_operation::AdmissionRecoveryFailureKind::PaymentPending,
            detail,
        } if detail == "payment settlement remains pending")),
        "purchase must reach pending settlement: {first:?}"
    );
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::Finalizing
    );
    let evaluation = store
        .state
        .lock()
        .map_err(|_| "state lock")?
        .post_return_evaluation
        .clone()
        .ok_or("resolved evaluation")?;
    assert!(matches!(
        evaluation.state(),
        PostReturnEvaluationStateV1::Resolved { .. }
    ));
    let before = status.calls.load(Ordering::SeqCst);
    status.revoked.store(true, Ordering::SeqCst);
    let resumed = kernel.evaluate_tool_call_blocking(&request)?;
    assert_eq!(
        resumed.verdict,
        Verdict::Deny,
        "current authority must withhold historical output"
    );
    assert!(resumed.output.is_none());
    assert!(resumed.execution_nonce.is_none());
    assert!(status.calls.load(Ordering::SeqCst) > before);
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::Completed
    );
    assert_eq!(
        store
            .payment_journal()
            .ok_or("settled journal")?
            .settle_amount_units,
        Some(10)
    );
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    assert_eq!(
        rail.authorizations
            .lock()
            .map_err(|_| "authorization lock")?
            .len(),
        1
    );
    assert!(rail.refunds.lock().map_err(|_| "refund lock")?.is_empty());
    // The host fenced the capture on the kernel's own admitted purchase.
    assert!(purchase_verifier.captures() >= 1);
    Ok(())
}

fn publication_grant(output_digest: &str) -> chio_core::capability::scope::ToolGrant {
    let mut grant = make_governed_monetary_grant("durable-server", "mutate", 10, 10, "USD", 4);
    grant.max_invocations = Some(1);
    grant.dpop_required = Some(true);
    grant
        .constraints
        .push(Constraint::RequireFindingPurchase(Box::new(
            FindingPurchaseMarkerV1 {
                finding_id: "a".repeat(64),
                listing_id: "review-publication-listing".into(),
                settlement: FindingSettlementSelector::LocalReversibleHold,
            },
        )));
    grant
        .constraints
        .push(Constraint::OutputDigestSha256(output_digest.to_owned()));
    grant
}

fn publication_proof(proof_bytes: &[u8]) -> VerifiedFindingStatusProof {
    VerifiedFindingStatusProof {
        feed_id: "status-feed/review-publication".into(),
        key_domain_nonce: 1,
        map_epoch: 1,
        status_epoch_id: "c".repeat(64),
        status_epoch_artifact_sha256: "d".repeat(64),
        proof_sha256: sha256_hex(proof_bytes),
        root_hash: "e".repeat(64),
        non_inclusion_checked_at: current_unix_timestamp(),
        operator_authorization_sha256: "f".repeat(64),
        service_bond_evidence_sha256: "0".repeat(64),
    }
}

#[test]
fn publication_caller_requires_the_original_enrollment_and_full_admission() -> TestResult {
    use crate::admission_operation::AdmissionOperationId;
    use crate::finding_denial::FindingDenialCode;
    use crate::finding_purchase::{
        FindingCallerBinding, FindingPurchaseVerifier, PurchaseSubjectUse,
    };
    use chio_core_types::capability::attenuation::scope_hash;
    use chio_core_types::crypto::AuthorityRole;

    // This independent resolver fixture never places a hold or dispatches.
    let buyer = make_keypair().public_key();
    let tenant = "publication-tenant";
    let operation =
        AdmissionOperationId::from_persisted(sha256_hex(b"publication-resolver-operation"))?;
    let digest = sha256_hex(b"publication-output");
    let scope = make_scope(vec![publication_grant(&digest)]);
    let mut config = make_config();
    let issuer = config
        .authorities
        .key_id(AuthorityRole::Capability)
        .ok_or("Capability slot")?;
    assert!(config
        .capability_trust_roots
        .insert(issuer, scope_hash(&scope)?)
        .is_none());
    let kernel = make_kernel(config);
    let snapshot = kernel.authority_snapshot();
    let capability = kernel.issue_capability(&buyer, scope.clone(), 300)?;
    let mut request = make_request_with_arguments(
        "publication-resolver-request",
        &capability,
        "mutate",
        "durable-server",
        serde_json::json!({"finding_id": "a".repeat(64)}),
    );
    let mut intent =
        make_mustprepay_intent(&request.request_id, "durable-server", "mutate", 10, "USD");
    intent.metered_billing = None;
    intent.context = Some(serde_json::json!({
        FINDING_PURCHASE_CONTEXT_KEY: base64::engine::general_purpose::STANDARD.encode(b"review-purchase-carrier"),
    }));
    request.governed_intent = Some(intent);
    let proof = publication_proof(b"review-verified-status-proof");
    let enrollment = || CallerEnrollment {
        operation: operation.clone(),
        tenant: Some(tenant.into()),
        usage: PurchaseSubjectUse::Fresh,
    };
    let enroll = |payer, mandate| {
        PurchaseVerifier::new(payer, &request, mandate, digest.clone(), proof.clone())
    };
    let verifier = enroll(buyer.clone(), Some(enrollment()))?;
    let unconfigured = enroll(buyer.clone(), None)?;
    let wrong_buyer = enroll(make_keypair().public_key(), Some(enrollment()))?;
    let wrong_purchase = PurchaseVerifier::new(
        buyer.clone(),
        &request,
        Some(enrollment()),
        sha256_hex(b"other-output"),
        proof.clone(),
    )?;
    let now = kernel.read_authority_time()?.as_secs();
    let admission = kernel.verify_capability_full_pre_admit(&snapshot, &capability, None, now)?;
    let binding = FindingCallerBinding {
        request: &request,
        tenant_id: Some(tenant),
        durable_operation_id: operation.as_str(),
        admission: &admission,
    };
    let fresh = PurchaseSubjectUse::Fresh;
    assert_eq!(verifier.resolve_caller(&binding, fresh)?, buyer);
    assert_eq!(
        unconfigured
            .resolve_caller(&binding, fresh)
            .unwrap_err()
            .code(),
        FindingDenialCode::Unavailable
    );
    assert_eq!(
        wrong_buyer
            .resolve_caller(&binding, fresh)
            .unwrap_err()
            .code(),
        FindingDenialCode::BindingMismatch
    );
    assert_eq!(
        verifier
            .resolve_caller(&binding, PurchaseSubjectUse::Historical)
            .unwrap_err()
            .code(),
        FindingDenialCode::BindingMismatch
    );
    assert_eq!(
        wrong_purchase
            .resolve_caller(&binding, fresh)
            .unwrap_err()
            .code(),
        FindingDenialCode::BindingMismatch
    );
    let other = kernel.issue_capability(&buyer, scope, 300)?;
    let other_admission = kernel.verify_capability_full_pre_admit(&snapshot, &other, None, now)?;
    assert_ne!(other.id, capability.id);
    let mut changed = request.clone();
    changed.arguments = serde_json::json!({"finding_id": "b".repeat(64)});
    let other_operation = sha256_hex(b"different-operation");
    for altered in [
        FindingCallerBinding {
            tenant_id: None,
            ..binding
        },
        FindingCallerBinding {
            tenant_id: Some("different-tenant"),
            ..binding
        },
        FindingCallerBinding {
            durable_operation_id: &other_operation,
            ..binding
        },
        FindingCallerBinding {
            request: &changed,
            ..binding
        },
        FindingCallerBinding {
            admission: &other_admission,
            ..binding
        },
    ] {
        assert_eq!(
            verifier.resolve_caller(&altered, fresh).unwrap_err().code(),
            FindingDenialCode::BindingMismatch
        );
    }
    assert_eq!(verifier.resolve_caller(&binding, fresh)?, buyer);
    Ok(())
}
