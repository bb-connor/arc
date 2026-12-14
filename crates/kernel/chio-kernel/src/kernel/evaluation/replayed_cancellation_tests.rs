use super::*;
use crate::admission_operation::AdmissionOperationState;
use crate::budget_store::{BudgetHoldCleanupCustody, BudgetHoldDispositionView};
use crate::kernel::tests::durable_admission_fixture;
use chio_core_types::capability::attenuation::scope_hash;
use chio_core_types::capability::scope::{ChioScope, Operation, ToolGrant};
use chio_core_types::crypto::{AuthorityRole, Keypair};

#[test]
fn cancelled_replayed_invocation_preserves_original_saga() -> Result<(), Box<dyn std::error::Error>>
{
    let (kernel, mut request, store, invocations) =
        durable_admission_fixture("cancelled-replayed-invocation");
    // The shared fixture supplies the durable participants. Install this
    // test's independent invocation policy before issuing its capability.
    let policy = ChioScope {
        grants: vec![ToolGrant {
            server_id: "durable-server".into(),
            tool_name: "mutate".into(),
            operations: vec![Operation::Invoke],
            constraints: vec![],
            max_invocations: Some(3),
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }],
        ..ChioScope::default()
    };
    let issuer = kernel
        .authority_snapshot()
        .authorities()
        .slot_keys()
        .find_map(|(role, key)| (role == AuthorityRole::Capability).then(|| key.clone()))
        .ok_or("missing Capability slot")?;
    let root = scope_hash(&policy)?;
    let _previous = kernel.set_capability_trust_root(issuer.clone(), root.clone())?;
    let snapshot = kernel.authority_snapshot();
    assert_eq!(snapshot.trusted_scope_hash(&issuer.id()), Some(root));
    let subject = Keypair::generate().public_key();
    request.capability = kernel.issue_capability(&subject, policy, 300)?;
    request.agent_id = subject.id().to_hex();
    assert_eq!(request.capability.issuer, issuer.id());
    let matching = resolve_required_matching_grants(
        &request.capability,
        &request.tool_name,
        &request.server_id,
        &request.arguments,
        request.model_metadata.as_ref(),
    )?;
    let now = kernel.read_authority_time()?.get();
    let verified = kernel.verify_capability_full_pre_admit(
        &snapshot,
        &request.capability,
        request.federated_origin_kernel_id.as_deref(),
        now / 1_000,
    )?;
    let mut admission = kernel
        .begin_durable_tool_admission(
            &snapshot,
            &verified,
            crate::kernel::receipt_identity::ReceiptTenant::LocalSystem,
            &request,
            &matching,
            now,
        )?
        .ok_or("durable admission missing")?;
    let (_, first) = kernel
        .check_and_increment_budget(
            crate::kernel::validation::BudgetDecisionContext {
                snapshot: &snapshot,
                trusted_now_unix_ms: now,
            },
            &request,
            &request.capability,
            &matching,
            false,
            Some(&mut admission),
        )?
        .into_authorized()?;
    assert_eq!(
        first
            .durable_hold_result()
            .ok_or("first invocation hold missing")?
            .cleanup_custody,
        BudgetHoldCleanupCustody::Fresh
    );
    let (grant_index, replayed) = kernel
        .check_and_increment_budget(
            crate::kernel::validation::BudgetDecisionContext {
                snapshot: &snapshot,
                trusted_now_unix_ms: now,
            },
            &request,
            &request.capability,
            &matching,
            false,
            Some(&mut admission),
        )?
        .into_authorized()?;
    let PreExecutionBudgetMutation::InvocationHold(charge) = &replayed else {
        return Err("replayed authorization must retain an invocation hold".into());
    };
    assert_eq!(charge.cleanup_custody, BudgetHoldCleanupCustody::Replayed);
    assert!(charge.invocation_capture.is_none());
    let operation_before = store.operation();
    assert_eq!(operation_before, *admission.operation());
    assert_eq!(
        operation_before.state(),
        AdmissionOperationState::BudgetAuthorized
    );
    assert_eq!(
        operation_before.binding().request_id().as_str(),
        request.request_id
    );
    assert_eq!(
        operation_before.binding().capability_id().as_str(),
        request.capability.id
    );
    assert_eq!(
        operation_before.budget_hold_id().map(|hold| hold.as_str()),
        Some(charge.budget_hold_id.as_str())
    );
    let budget = store.budget_store();
    let hold_before = budget
        .get_budget_hold(&charge.budget_hold_id)?
        .ok_or("original invocation hold missing")?;
    assert_eq!(hold_before.disposition, BudgetHoldDispositionView::Open);
    let usage_before = budget
        .get_usage(&request.capability.id, grant_index)?
        .ok_or("invocation usage missing")?;
    assert_eq!(usage_before.invocation_count, 1);

    let receipts_before = kernel.receipt_log().len();
    assert_eq!(receipts_before, 0);
    let response = kernel.build_session_dispatch_refusal_response(
        PreDispatchCleanupDeny {
            request: &request,
            denial: &Denial::new(
                ClientDenialCode::Denied,
                "session request cancelled before dispatch",
            ),
            timestamp: now / 1_000,
            matched_grant_index: grant_index,
            cap: &request.capability,
            budget_mutation: &replayed,
            payment_authorization: None,
            durable_operation: Some(&operation_before),
            runtime_admission_metadata: None,
            validated_governed_admission: None,
            original_signing: (&snapshot, &verified),
            tenant: crate::kernel::receipt_identity::ReceiptTenant::LocalSystem,
            budget_lease_acquired: false,
        },
        true,
    );

    assert_eq!(store.operation(), operation_before);
    assert_eq!(
        budget.get_budget_hold(&charge.budget_hold_id)?,
        Some(hold_before)
    );
    assert_eq!(
        budget.get_usage(&request.capability.id, grant_index)?,
        Some(usage_before)
    );
    assert_eq!(invocations.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert!(matches!(
        response,
        Err(KernelError::BudgetStore(crate::budget_store::BudgetStoreError::Invariant(reason)))
            if reason == "budget hold cleanup requires fresh custody; current call custody is replayed"
    ));
    assert_eq!(kernel.receipt_log().len(), receipts_before);
    Ok(())
}
