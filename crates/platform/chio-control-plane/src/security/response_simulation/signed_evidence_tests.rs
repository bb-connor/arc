use super::*;
use chio_core::crypto::{AuthorityRole, Keypair, RoleSigner};
use chio_core::{canonical_json_bytes, sha256, Hash};
use chio_response_model::{simulation::evaluate_response_simulation, state::build_response_plan};
use chio_security_types::{
    OperatorCapabilityBinding, ResponseApprovalRequirement, ResponseEffectSpec,
    ResponseExecutionBinding, ResponsePlanInput, ResponseTarget,
};
use std::error::Error;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn report_and_authority() -> TestResult<(ResponseSimulationReport, SecurityReceiptAuthority)> {
    let tenant_id = TenantId::new("simulation-tenant")?;
    let contribution = canonical_json_bytes(&serde_json::json!({"reason":"review"}))?;
    let capability = Digest32::new([3; 32]);
    let plan = build_response_plan(ResponsePlanInput {
        execution: ResponseExecutionBinding::new(ResponseExecutionMode::DryRun),
        action_id: ActionId::new("simulation-action")?,
        trigger_finding_id: RecordId::new("finding")?,
        trigger_finding_hash: Digest32::new([1; 32]),
        trigger_finding_receipt_id: OpaqueReceiptRef::new("finding-receipt")?,
        tenant_id: tenant_id.clone(),
        policy_version: RecordId::new("policy")?,
        policy_hash: Digest32::new([2; 32]),
        affected_ids: vec![RecordId::new("root")?],
        effects: vec![ResponseEffectSpec {
            kind: ResponseEffectKind::EscalateAlert,
            target: ResponseTarget::Tenant {
                tenant_id: tenant_id.clone(),
            },
            contribution_hash: Digest32::new(*sha256(&contribution).as_bytes()),
            canonical_contribution: CanonicalBody::new(contribution)?,
            observed_base_version_hash: Digest32::new([7; 32]),
        }],
        ttl_ms: 2000,
        created_at_unix_ms: 1000,
        operator_capability: OperatorCapabilityBinding {
            capability_id: RecordId::new("capability")?,
            capability_digest: capability,
            expires_at_unix_ms: 5000,
            executor_subject: RecordId::new("executor")?,
        },
        approval_requirement: ResponseApprovalRequirement::Automatic,
        submitter: RecordId::new("submitter")?,
        reason_hash: Digest32::new([4; 32]),
    })?;
    let snapshot = ResponseSimulationSnapshot {
        tenant_id,
        plan_hash: plan.plan_hash,
        captured_at_unix_ms: 1000,
        states: BoundedVec::new(vec![])?,
        scopes: BoundedVec::new(vec![])?,
    };
    let report = ResponseSimulationReport {
        schema: RESPONSE_SIMULATION_SCHEMA.to_owned(),
        configuration_digest: Digest32::new([11; 32]),
        authorization_capability_hash: Hash::from_bytes(*capability.as_bytes()).to_hex(),
        governed_intent_hash: "22".repeat(32),
        policy_decision_hash: "33".repeat(32),
        approval_set_hash: None,
        authorized_at_unix_ms: 1000,
        evaluation: evaluate_response_simulation(&plan, &snapshot)?,
        plan,
        snapshot,
    };
    let key = Keypair::generate();
    let pin = key.public_key();
    let signer = RoleSigner::new(AuthorityRole::Receipt, Arc::new(key));
    Ok((
        report,
        SecurityReceiptAuthority::new(Arc::new(signer), pin)?,
    ))
}

#[test]
fn append_and_index_must_retain_the_submitted_signature() -> TestResult {
    let (report, authority) = report_and_authority()?;
    let body = report.receipt_body(authority.pinned().clone())?;
    let receipt = authority.sign_system_receipt(body.clone())?;
    let replacement = authority.sign_system_receipt(body)?;
    // Hedged signatures can both verify and share the same content-derived ID.
    assert_eq!(receipt.id, replacement.id);
    assert_ne!(receipt.signature, replacement.signature);
    assert_eq!(
        verify_response_simulation_receipt(
            &replacement,
            &report.evidence_id()?,
            authority.pinned(),
            report.configuration_digest,
        )?,
        report
    );
    let signed = signed_evidence_bytes(&receipt)?;
    let readback = |stored: &ChioReceipt| Ok(Some((report.clone(), stored.clone())));
    let (_, accepted) = reconcile_append(&signed, Ok(receipt.clone()), readback(&receipt))?;
    assert_eq!(accepted.signature, receipt.signature);
    for outcome in [
        reconcile_append(&signed, Ok(replacement.clone()), readback(&receipt)),
        reconcile_append(&signed, Ok(receipt.clone()), readback(&replacement)),
        reconcile_append(&signed, Ok(receipt), Ok(None)),
    ] {
        assert_eq!(
            outcome.err().map(|e| e.kind()),
            Some(PortErrorKind::IntegrityFailure)
        );
    }
    Ok(())
}

#[test]
fn exact_readback_does_not_turn_a_failed_append_into_success() -> TestResult {
    let (report, authority) = report_and_authority()?;
    let body = report.receipt_body(authority.pinned().clone())?;
    let receipt = authority.sign_system_receipt(body)?;
    let signed = signed_evidence_bytes(&receipt)?;
    let error = reconcile_append(
        &signed,
        Err(chio_kernel::ReceiptStoreError::OutcomeUnknown(
            "interrupted".into(),
        )),
        Ok(Some((report, receipt))),
    )
    .err()
    .ok_or("failed append accepted")?;
    assert_eq!(error.kind(), PortErrorKind::Unavailable);
    assert!(matches!(
        error
            .source()
            .and_then(|source| source.downcast_ref::<chio_kernel::ReceiptStoreError>()),
        Some(chio_kernel::ReceiptStoreError::OutcomeUnknown(_))
    ));
    Ok(())
}

#[test]
fn simulation_authority_rejects_fields_outside_the_report() -> TestResult {
    let (report, authority) = report_and_authority()?;
    let body = report.receipt_body(authority.pinned().clone())?;
    let mut changed = body.clone();
    changed.capability_id = "different-capability".to_owned();
    assert!(authority.sign_system_receipt(changed).is_err());

    let mut changed = body.clone();
    let metadata = changed.metadata.as_mut().ok_or("missing report metadata")?;
    metadata["extra"] = serde_json::json!(true);
    assert!(authority.sign_system_receipt(changed).is_err());

    let receipt = authority.sign_system_receipt(body)?;
    assert!(receipt.verify_signature(authority.pinned())?);
    Ok(())
}
