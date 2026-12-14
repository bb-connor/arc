//! Stable trusted identity must be checked before durable terminal recovery.

use super::*;
use crate::kernel::evaluation::EvaluationAuthority;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[path = "security_binding/native_authority.rs"]
mod native_authority;
#[path = "security_binding/retention.rs"]
mod retention;

pub(super) fn matching(request: &ToolCallRequest) -> Result<Vec<MatchingGrant<'_>>, KernelError> {
    resolve_required_matching_grants(
        &request.capability,
        &request.tool_name,
        &request.server_id,
        &request.arguments,
        request.model_metadata.as_ref(),
    )
    .map_err(|error| KernelError::Internal(error.to_string()))
}

pub(super) fn verified(
    kernel: &ChioKernel,
    snapshot: &crate::kernel::authorities::KernelAuthoritySnapshot,
    request: &ToolCallRequest,
    now_ms: u64,
) -> Result<chio_kernel_core::VerifiedCapability, KernelError> {
    kernel
        .verify_capability_full_pre_admit(snapshot, &request.capability, None, now_ms / 1000)
        .map_err(KernelError::Internal)
}

pub(super) fn context(
    request: &ToolCallRequest,
    generation: u64,
) -> Result<SecurityInvocationContext, Box<dyn std::error::Error>> {
    Ok(SecurityInvocationContext::v1(
        SecurityInvocationContextV1::new(
            chio_security_types::ports::TenantId::new("admission-tenant")?,
            chio_security_types::ports::SessionId::new("admission-session")?,
            chio_security_types::PrincipalId::new(request.agent_id.clone())?,
            chio_security_types::ports::IsolationEpochId::new("admission-epoch")?,
            chio_security_types::ports::LineageId::new(request.capability.id.clone())?,
            generation,
        ),
    ))
}

#[test]
fn changed_security_identity_cannot_recover_a_completed_operation() -> TestResult {
    let (kernel, request, store, invocations) = durable_admission_fixture("security-replay");
    let first = kernel
        .evaluate_tool_call_blocking_with_security_context(&request, &context(&request, 1)?)?;
    assert_eq!(first.verdict, Verdict::Allow, "{first:?}");
    let operation = store.operation();
    let receipts = kernel.receipt_log().len();
    assert_conflict(
        kernel.evaluate_tool_call_blocking_with_security_context(&request, &context(&request, 2)?),
    );
    assert_eq!(kernel.receipt_log().len(), receipts);
    assert_eq!(store.operation(), operation);
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn security_bound_raw_return_recovers_without_a_live_request_or_redispatch() -> TestResult {
    let (kernel, request, store, invocations) = durable_admission_fixture("security-finalization");
    store.fail_next_evaluation_begin();
    assert!(kernel
        .evaluate_tool_call_blocking_with_security_context(&request, &context(&request, 1)?)
        .is_err());
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::Finalizing
    );
    let _clock = chio_test_support::clock::scope_unix_secs(current_unix_timestamp() + 61);
    assert_eq!(kernel.reconcile_recoverable_admissions()?, 1);
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::Completed
    );
    let replay = kernel
        .evaluate_tool_call_blocking_with_security_context(&request, &context(&request, 1)?)?;
    assert_eq!(replay.verdict, Verdict::Allow, "{replay:?}");
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    Ok(())
}

fn evaluate(
    kernel: &ChioKernel,
    request: &ToolCallRequest,
    context: Option<&SecurityInvocationContext>,
    parent: Option<&OperationContext>,
) -> Result<ToolCallResponse, KernelError> {
    if let Some(parent) = parent {
        kernel.evaluate_tool_call_with_nested_flow_client_and_security_context(
            EvaluationAuthority::local(&kernel.authority_snapshot()),
            parent,
            request,
            &mut NoopNestedFlowClient,
            None,
            context,
            None,
        )
    } else if let Some(context) = context {
        kernel.evaluate_tool_call_blocking_with_security_context(request, context)
    } else {
        kernel.evaluate_tool_call_blocking(request)
    }
}

fn assert_conflict(result: Result<ToolCallResponse, KernelError>) {
    let error = result.expect_err("conflicting identity cannot mint another receipt");
    assert!(
        matches!(error, KernelError::OperationConflict { .. }),
        "{error:?}"
    );
}

fn replay_matrix(nested: bool) -> TestResult {
    let (kernel, request, store, invocations) = durable_admission_fixture("security-matrix");
    let session = kernel.open_session(request.agent_id.clone(), vec![])?;
    kernel.activate_session(&session)?;
    let parent = make_operation_context(&session, "security-parent", &request.agent_id);
    kernel.begin_session_request(&parent, OperationKind::ToolCall, true)?;
    let mut original = serde_json::to_value(context(&request, 1)?)?;
    original["context"]["sessionId"] = serde_json::json!(session.as_str());
    let original: SecurityInvocationContext = serde_json::from_value(original)?;
    let parent = nested.then_some(&parent);
    let first = evaluate(&kernel, &request, Some(&original), parent)?;
    assert_eq!(first.verdict, Verdict::Allow, "{first:?}");
    let operation = store.operation();

    let receipts = kernel.receipt_log().len();
    for (field, value) in [
        ("tenantId", serde_json::json!("another-tenant")),
        ("sessionId", serde_json::json!("another-session")),
        ("isolationEpochId", serde_json::json!("another-epoch")),
        ("contextGeneration", serde_json::json!(2)),
        ("principalId", serde_json::json!("another-principal")),
        ("lineageRootId", serde_json::json!("another-lineage")),
    ] {
        let mut changed = serde_json::to_value(&original)?;
        changed["context"][field] = value;
        let changed = serde_json::from_value(changed)?;
        match evaluate(&kernel, &request, Some(&changed), parent) {
            Err(KernelError::OperationConflict { .. }) => {}
            Ok(response) => panic!("{field}: conflicting identity minted a receipt: {response:?}"),
            Err(KernelError::GuardDenied(_)) => {
                assert!(
                    field == "principalId"
                        || field == "lineageRootId"
                        || (nested && field == "sessionId")
                );
            }
            Err(error) => return Err(error.into()),
        }
        assert_eq!(store.operation(), operation, "{field}");
        assert_eq!(kernel.receipt_log().len(), receipts, "{field}");
    }
    assert_conflict(evaluate(&kernel, &request, None, parent));
    assert_eq!(kernel.receipt_log().len(), receipts);
    let advanced =
        SecurityInvocationContext::v1(original.as_v1().clone().with_flow_state_generation(7));
    let replay = evaluate(&kernel, &request, Some(&advanced), parent)?;
    assert_eq!(replay.verdict, Verdict::Allow);
    assert_eq!(replay.receipt.id, first.receipt.id);
    assert_eq!(replay.output, first.output);
    assert_eq!(store.operation(), operation);
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn ordinary_security_replay_checks_every_identity_field_and_preserves_flow_observations(
) -> TestResult {
    replay_matrix(false)
}

#[test]
fn nested_security_replay_checks_every_identity_field_and_preserves_flow_observations() -> TestResult
{
    replay_matrix(true)
}

struct NoopHook;
impl SecurityPreDispatchHook for NoopHook {
    fn name(&self) -> &str {
        "admission-binding-test"
    }
    fn commit(
        &self,
        _: &SecurityPreDispatchContext<'_>,
    ) -> Result<Option<SecurityDispatchOutcomeHandle>, KernelError> {
        Ok(None)
    }
}

#[test]
fn changed_security_requirements_cannot_recover_an_unbound_terminal() -> TestResult {
    for hook in [false, true] {
        let (mut kernel, request, store, invocations) =
            durable_admission_fixture("security-requirements");
        assert_eq!(
            kernel.evaluate_tool_call_blocking(&request)?.verdict,
            Verdict::Allow
        );
        let operation = store.operation();
        if hook {
            kernel.set_security_pre_dispatch_hook(Arc::new(NoopHook));
        } else {
            kernel.set_security_pre_dispatch_policy(SecurityPreDispatchPolicy::Enforce);
        }
        let receipts = kernel.receipt_log().len();
        assert_conflict(kernel.evaluate_tool_call_blocking(&request));
        assert_eq!(kernel.receipt_log().len(), receipts);
        assert_eq!(store.operation(), operation);
        assert_eq!(invocations.load(Ordering::SeqCst), 1);
    }
    Ok(())
}

#[test]
fn adding_security_context_cannot_recover_an_unbound_terminal() -> TestResult {
    let (kernel, request, store, invocations) = durable_admission_fixture("security-added");
    assert_eq!(
        kernel.evaluate_tool_call_blocking(&request)?.verdict,
        Verdict::Allow
    );
    let operation = store.operation();
    let receipts = kernel.receipt_log().len();
    assert_conflict(
        kernel.evaluate_tool_call_blocking_with_security_context(&request, &context(&request, 1)?),
    );
    assert_eq!(kernel.receipt_log().len(), receipts);
    assert_eq!(store.operation(), operation);
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn security_bound_oversized_request_is_refused_before_admission() -> TestResult {
    let (kernel, mut request, store, invocations) = durable_admission_fixture("security-large");
    request.arguments["payload"] = serde_json::json!("x".repeat(262_145));
    let receipts = kernel.receipt_log().len();
    let response = kernel
        .evaluate_tool_call_blocking_with_security_context(&request, &context(&request, 1)?)?;
    assert_eq!(response.verdict, Verdict::Deny);
    assert_eq!(
        response.reason.as_deref(),
        Some("durable admission failed: admission operation invariant failed: retained request exceeds its artifact bound")
    );
    assert!(response.output.is_none());
    assert!(response.receipt.verify_signature(&kernel_receipt_key(&kernel))?);
    assert_eq!(
        response
            .receipt
            .metadata
            .as_ref()
            .and_then(|metadata| metadata.pointer("/chio_runtime/identity_disposition"))
            .and_then(serde_json::Value::as_str),
        Some("reusable"),
    );
    assert_eq!(kernel.receipt_log().len(), receipts + 1);
    assert_eq!(invocations.load(Ordering::SeqCst), 0);
    let state = store.state.lock().map_err(|_| "test lock")?;
    assert!(state.operation.is_none());
    assert!(state.retained_request.is_none());
    Ok(())
}

#[test]
fn changed_security_identity_is_rejected_before_dispatch_capture() -> TestResult {
    use crate::kernel::admission_coordinator::DispatchTransport;
    let (kernel, request, store, invocations) = durable_admission_fixture("security-freeze");
    let now = current_unix_timestamp_ms();
    let matching = matching(&request)?;
    let original = context(&request, 1)?;
    let changed = context(&request, 2)?;
    let snapshot = kernel.authority_snapshot();
    let verified = verified(&kernel, &snapshot, &request, now)?;
    let mut admission = kernel
        .begin_durable_tool_admission_for_transport(
            &snapshot,
            &verified,
            crate::kernel::receipt_identity::ReceiptTenant::Authenticated(
                original.as_v1().tenant_id().as_str(),
            ),
            &request,
            &matching,
            Some(&original),
            None,
            now,
            DispatchTransport::KernelToolServer,
        )?
        .ok_or("durable admission")?;
    let (_, mut budget) = kernel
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
    kernel.mark_durable_capture_pending(&snapshot, &mut admission, now)?;
    let operation = store.operation();
    let result = kernel.freeze_and_commit_durable_dispatch(
        &snapshot,
        &verified,
        &mut admission,
        &request.capability,
        &mut budget,
        DurableToolReturnContextInput {
            request: &request,
            matched_grant_index: 0,
            extra_receipt_metadata: None,
            pre_invocation_guard_output: &crate::kernel::PreInvocationGuardOutput::default(),
            governed_admission: None,
            verified_purchase: None,
            verified_recovery: None,
            trusted_now_unix_ms: now,
            security_invocation_context: Some(&changed),
            security_release_required: false,
        },
    );
    assert!(matches!(
        result,
        Err(DurableDispatchCommitError::RejectedBeforeCommit(_))
    ));
    assert_eq!(store.operation(), operation);
    assert_eq!(invocations.load(Ordering::SeqCst), 0);
    Ok(())
}
