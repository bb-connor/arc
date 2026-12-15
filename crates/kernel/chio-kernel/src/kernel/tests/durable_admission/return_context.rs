use super::*;
use crate::admission_operation::I_JSON_MAX_SAFE_INTEGER;
use crate::kernel::evaluation::EvaluationAuthority;

#[path = "return_signing.rs"]
mod signing;

#[path = "stop_output.rs"]
mod stop_output;

type TestResult = Result<(), Box<dyn std::error::Error>>;

pub(super) fn substitute_captured_participant(
    operation: AdmissionOperationV1,
) -> Result<AdmissionOperationV1, AdmissionCaptureError> {
    let map = |error: serde_json::Error| AdmissionCaptureError::Invariant(error.to_string());
    let mut persisted = operation.to_persisted();
    let mut attachments = operation.attachments().to_vec();
    attachments.push(AdmissionAttachment::GovernedApprovalLedgerDigest(
        crate::admission_operation::AdmissionDigest::try_new("substituted_ledger", "a".repeat(64))
            .map_err(AdmissionCaptureError::Operation)?,
    ));
    persisted.attachments =
        serde_json::from_value(serde_json::to_value(attachments).map_err(map)?).map_err(map)?;
    AdmissionOperationV1::from_persisted(persisted).map_err(AdmissionCaptureError::Operation)
}

#[test]
fn changed_capture_participant_denies_before_tool_effect_and_retains_accounting() -> TestResult {
    let (kernel, request, store, invocations) =
        durable_admission_fixture("changed-capture-participant");
    store
        .substitute_capture_participant
        .store(true, Ordering::SeqCst);
    if let Ok(response) = kernel.evaluate_tool_call_blocking(&request) {
        assert_eq!(response.verdict, Verdict::Deny);
        assert!(response.output.is_none());
    }
    assert!(!store.substitute_capture_participant.load(Ordering::SeqCst));
    assert_eq!(invocations.load(Ordering::SeqCst), 0);
    let operation = store.operation();
    assert!(operation.dispatch_commit().is_some());
    assert!(operation.governed_approval_ledger_digest().is_none());
    assert!(store
        .state
        .lock()
        .map_err(|_| "test lock")?
        .raw_outcome
        .is_none());
    let usage = store
        .budget
        .get_usage(&request.capability.id, 0)?
        .ok_or("captured usage")?;
    assert_eq!(
        usage.invocation_count, 1,
        "unconfirmed capture cannot be refunded"
    );
    Ok(())
}

fn oversized_request_is_refused_before_admission(nested: bool) -> TestResult {
    let ((kernel, mut request, store, invocations), origin) = durable_approval_fixture(
        "ordinary-frozen-return-context",
        vec![make_grant("durable-server", "mutate")],
    );
    let signer = origin
        .authorities
        .freeze(chio_core_types::crypto::AuthorityRole::Receipt)?;
    request.arguments["payload"] = serde_json::Value::String("x".repeat(262_145));
    let matching = resolve_required_matching_grants(
        &request.capability,
        &request.tool_name,
        &request.server_id,
        &request.arguments,
        request.model_metadata.as_ref(),
    )?;
    assert!(matches!(
        crate::admission_operation::RetainedToolAdmissionRequestV1::from_admission(
            &request, &matching, &[], None,
            &crate::admission_operation::AdmissionAuthorityProfileV1::unconfigured_for_test()?,
            &signer,
        None,
        ),
        Err(crate::admission_operation::AdmissionOperationStoreError::Invariant(message))
            if message == "retained request exceeds its artifact bound"
    ));
    let (response, receipts_before) = if nested {
        let session = kernel.open_session("context-parent".into(), Vec::new())?;
        kernel.activate_session(&session)?;
        let parent = make_operation_context(&session, "parent-request", "context-parent");
        kernel.begin_session_request(&parent, OperationKind::ToolCall, true)?;
        let receipts = kernel.receipt_log().len();
        (
            kernel.evaluate_tool_call_with_nested_flow_client(
                EvaluationAuthority::local(&kernel.authority_snapshot()),
                &parent,
                &request,
                &mut NoopNestedFlowClient,
                None,
            )?,
            receipts,
        )
    } else {
        let receipts = kernel.receipt_log().len();
        (kernel.evaluate_tool_call_blocking(&request)?, receipts)
    };
    assert_eq!(response.verdict, Verdict::Deny, "{response:?}");
    assert_eq!(
        response.reason.as_deref(),
        Some("durable admission failed: admission operation invariant failed: retained request exceeds its artifact bound")
    );
    assert!(response.output.is_none());
    assert_eq!(invocations.load(Ordering::SeqCst), 0);
    let state = store.state.lock().map_err(|_| "test lock")?;
    assert!(state.operation.is_none());
    assert!(state.retained_request.is_none());
    assert!(state.raw_outcome.is_none());
    assert!(state.budget_authorization.is_none());
    assert!(response
        .receipt
        .verify_signature(&kernel_receipt_key(&kernel))?);
    assert_eq!(
        response
            .receipt
            .metadata
            .as_ref()
            .and_then(|metadata| metadata.pointer("/chio_runtime/identity_disposition"))
            .and_then(serde_json::Value::as_str),
        Some("reusable"),
    );
    assert_eq!(kernel.receipt_log().len(), receipts_before + 1);
    Ok(())
}

#[test]
fn ordinary_oversized_request_is_refused_before_admission() -> TestResult {
    oversized_request_is_refused_before_admission(false)
}

#[test]
fn nested_oversized_request_is_refused_before_admission() -> TestResult {
    oversized_request_is_refused_before_admission(true)
}

fn pending_admission(
    kernel: &ChioKernel,
    request: &ToolCallRequest,
) -> Result<(DurableToolAdmission, PreExecutionBudgetMutation), KernelError> {
    let (admission, mutation, _) = pending_with_original(kernel, request)?;
    Ok((admission, mutation))
}

struct PendingOriginal {
    snapshot: std::sync::Arc<crate::kernel::authorities::KernelAuthoritySnapshot>,
    verified: chio_kernel_core::VerifiedCapability,
}

fn pending_with_original(
    kernel: &ChioKernel,
    request: &ToolCallRequest,
) -> Result<
    (
        DurableToolAdmission,
        PreExecutionBudgetMutation,
        PendingOriginal,
    ),
    KernelError,
> {
    let matching = resolve_required_matching_grants(
        &request.capability,
        &request.tool_name,
        &request.server_id,
        &request.arguments,
        request.model_metadata.as_ref(),
    )
    .map_err(|error| KernelError::Internal(error.to_string()))?;
    let snapshot = kernel.authority_snapshot();
    let verified = kernel
        .verify_capability_full_pre_admit(
            &snapshot,
            &request.capability,
            None,
            kernel.read_authority_time()?.as_secs(),
        )
        .map_err(KernelError::Internal)?;
    let now = kernel.trusted_now_millis()?.get();
    let mut admission = kernel
        .begin_durable_tool_admission(
            &snapshot,
            &verified,
            crate::kernel::receipt_identity::ReceiptTenant::LocalSystem,
            request,
            &matching,
            now,
        )
        .map_err(|failure| *failure.error)?
        .ok_or_else(|| KernelError::Internal("test requires durable admission".into()))?;
    let (_, mutation) = kernel
        .check_and_increment_budget(
            crate::kernel::validation::BudgetDecisionContext {
                snapshot: &snapshot,
                trusted_now_unix_ms: now,
            },
            request,
            &request.capability,
            &matching,
            false,
            Some(&mut admission),
        )?
        .into_authorized()?;
    kernel.mark_durable_capture_pending(&snapshot, &mut admission, now)?;
    Ok((admission, mutation, PendingOriginal { snapshot, verified }))
}

static EMPTY_GUARD_OUTPUT: crate::kernel::PreInvocationGuardOutput =
    crate::kernel::PreInvocationGuardOutput {
        evidence: Vec::new(),
        witness: None,
    };

fn input(request: &ToolCallRequest) -> DurableToolReturnContextInput<'_> {
    DurableToolReturnContextInput {
        request,
        matched_grant_index: 0,
        extra_receipt_metadata: Some(serde_json::json!({"admitted_value": "original"})),
        pre_invocation_guard_output: &EMPTY_GUARD_OUTPUT,
        governed_admission: None,
        verified_purchase: None,
        verified_recovery: None,
        trusted_now_unix_ms: current_unix_timestamp_ms(),
        security_invocation_context: None,
        security_release_required: false,
    }
}

#[test]
fn capture_callback_panics_retain_uncertainty_without_poisoning_recovery() -> TestResult {
    for boundary in [1, 2] {
        let (kernel, request, store, invocations) = durable_admission_fixture("capture-panic");
        let (mut admission, mut mutation, original) = pending_with_original(&kernel, &request)?;
        store
            .panic_capture_boundary
            .store(boundary, Ordering::SeqCst);
        let result = kernel.freeze_and_commit_durable_dispatch(
            &original.snapshot,
            &original.verified,
            &mut admission,
            &request.capability,
            &mut mutation,
            input(&request),
        );
        assert!(matches!(
            result,
            Err(DurableDispatchCommitError::CommitUnconfirmed(_))
        ));
        assert_eq!(invocations.load(Ordering::SeqCst), 0);
        // A panic must not unwind through the mutation sequencer. Recovery
        // reads the actual operation rather than assuming the write failed.
        drop(admission);
        let _clock = chio_test_support::clock::scope_unix_secs(current_unix_timestamp() + 61);
        assert_eq!(kernel.reconcile_recoverable_admissions()?, 1);
        assert_eq!(kernel.reconcile_recoverable_admissions()?, 0);
        assert_eq!(
            store.operation().state(),
            if boundary == 1 {
                AdmissionOperationState::CompensatedBeforeDispatch
            } else {
                AdmissionOperationState::OutcomeUnknownAfterDispatch
            }
        );
        let usage = store
            .budget
            .get_usage(&request.capability.id, 0)?
            .ok_or("budget usage")?;
        assert_eq!(usage.invocation_count, u32::from(boundary == 2));
        assert_eq!(invocations.load(Ordering::SeqCst), 0);
    }
    Ok(())
}

#[test]
fn invalid_return_context_cannot_commit_dispatch_or_capture_budget() -> TestResult {
    let (mut kernel, request, store, invocations) = durable_admission_fixture("invalid-context");
    let (mut admission, mut mutation, original) = pending_with_original(&kernel, &request)?;
    let before = store.operation();
    kernel.config.memory_budget.max_stream_chunks = I_JSON_MAX_SAFE_INTEGER + 1;
    assert!(kernel
        .freeze_and_commit_durable_dispatch(
            &original.snapshot,
            &original.verified,
            &mut admission,
            &request.capability,
            &mut mutation,
            input(&request),
        )
        .is_err());
    assert_eq!(invocations.load(Ordering::SeqCst), 0);
    assert_eq!(store.operation(), before);
    assert!(store
        .state
        .lock()
        .map_err(|_| "test lock")?
        .raw_outcome
        .is_none());
    Ok(())
}

#[test]
fn return_context_rejects_request_or_grant_substitution_before_commit() -> TestResult {
    let (kernel, request, store, _) = durable_admission_fixture("substituted-context");
    let (mut admission, mut mutation, original) = pending_with_original(&kernel, &request)?;
    let before = store.operation();
    let mut changed_arguments = request.clone();
    changed_arguments.arguments["record"] = serde_json::json!("another");
    let mut changed_capability = request.clone();
    changed_capability.capability.id.push_str("-another");
    let mut changed_id = request.clone();
    changed_id.request_id.push_str("-another");
    for candidate in [&changed_arguments, &changed_capability, &changed_id] {
        assert!(kernel
            .freeze_and_commit_durable_dispatch(
                &original.snapshot,
                &original.verified,
                &mut admission,
                &candidate.capability,
                &mut mutation,
                input(candidate),
            )
            .is_err());
        assert_eq!(store.operation(), before);
    }
    let mut wrong_grant = input(&request);
    wrong_grant.matched_grant_index = usize::MAX;
    assert!(kernel
        .freeze_and_commit_durable_dispatch(
            &original.snapshot,
            &original.verified,
            &mut admission,
            &request.capability,
            &mut mutation,
            wrong_grant,
        )
        .is_err());
    assert_eq!(store.operation(), before);
    Ok(())
}

#[test]
fn frozen_return_context_keeps_limits_and_metadata_when_kernel_configuration_changes() -> TestResult
{
    let (mut kernel, request, store, _) = durable_admission_fixture("frozen-return-material");
    let (mut admission, mut mutation, original) = pending_with_original(&kernel, &request)?;
    let context = kernel.freeze_durable_tool_return_context(
        &original.snapshot,
        &original.verified,
        &admission,
        input(&request),
    )?;
    let limit = kernel.config.memory_budget.max_stream_chunks;
    kernel.config.memory_budget.max_stream_chunks = I_JSON_MAX_SAFE_INTEGER + 1;
    kernel.capture_and_commit_durable_dispatch(
        &mut admission,
        &request.capability,
        &mut mutation,
        None,
        current_unix_timestamp_ms(),
    )?;
    assert!(
        kernel
            .freeze_durable_tool_return_context(
                &original.snapshot,
                &original.verified,
                &admission,
                input(&request)
            )
            .is_err(),
        "context cannot be manufactured after dispatch commitment"
    );
    kernel.record_durable_tool_return(
        &mut admission,
        DurableToolReturnInput {
            request: &request,
            output: &ToolServerOutput::Value(serde_json::json!({"done": true})),
            reported_cost: None,
            context: &context,
            elapsed: Duration::ZERO,
            trusted_now_unix_ms: current_unix_timestamp_ms(),
        },
    )?;
    let state = store.state.lock().map_err(|_| "test lock")?;
    let raw = state.raw_outcome.as_ref().ok_or("missing raw outcome")?;
    assert_eq!(raw.stream_limits().max_chunks, limit);
    assert_eq!(
        raw.receipt_metadata_snapshot().ok_or("missing metadata")?["admitted_value"],
        "original"
    );
    Ok(())
}

#[test]
fn frozen_return_context_rejects_substituted_return_request_before_persistence() -> TestResult {
    let (kernel, request, store, _) = durable_admission_fixture("frozen-request-binding");
    let (mut admission, mut mutation, original) = pending_with_original(&kernel, &request)?;
    let context = kernel.freeze_and_commit_durable_dispatch(
        &original.snapshot,
        &original.verified,
        &mut admission,
        &request.capability,
        &mut mutation,
        input(&request),
    )?;
    let mut substituted = request.clone();
    substituted.arguments = serde_json::json!({"record": "another"});
    let result = kernel.record_durable_tool_return(
        &mut admission,
        DurableToolReturnInput {
            request: &substituted,
            output: &ToolServerOutput::Value(serde_json::json!({"done": true})),
            reported_cost: None,
            context: &context,
            elapsed: Duration::ZERO,
            trusted_now_unix_ms: current_unix_timestamp_ms(),
        },
    );
    assert!(result
        .as_ref()
        .is_err_and(|error| error.to_string().contains("request differs")));
    assert!(store
        .state
        .lock()
        .map_err(|_| "test lock")?
        .raw_outcome
        .is_none());
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::DispatchCommitted
    );
    Ok(())
}

#[test]
fn frozen_return_context_cannot_cross_operations_with_the_same_request_id() -> TestResult {
    let (kernel, request, _, _) = durable_admission_fixture("shared-request-id");
    let (admission, _, original) = pending_with_original(&kernel, &request)?;
    let context = kernel.freeze_durable_tool_return_context(
        &original.snapshot,
        &original.verified,
        &admission,
        input(&request),
    )?;
    let (other_kernel, other_request, other_store, _) =
        durable_admission_fixture("shared-request-id");
    let (mut other_admission, mut mutation) = pending_admission(&other_kernel, &other_request)?;
    other_kernel.capture_and_commit_durable_dispatch(
        &mut other_admission,
        &other_request.capability,
        &mut mutation,
        None,
        current_unix_timestamp_ms(),
    )?;
    let result = other_kernel.record_durable_tool_return(
        &mut other_admission,
        DurableToolReturnInput {
            request: &other_request,
            output: &ToolServerOutput::Value(serde_json::json!({"done": true})),
            reported_cost: None,
            context: &context,
            elapsed: Duration::ZERO,
            trusted_now_unix_ms: current_unix_timestamp_ms(),
        },
    );
    assert!(result
        .as_ref()
        .is_err_and(|error| error.to_string().contains("another operation")));
    assert!(other_store
        .state
        .lock()
        .map_err(|_| "test lock")?
        .raw_outcome
        .is_none());
    assert_eq!(
        other_store.operation().state(),
        AdmissionOperationState::DispatchCommitted
    );
    Ok(())
}

/// A witness frozen into the durable return context is persisted with the raw
/// outcome, and the terminal receipt built from that persisted outcome binds
/// the identical validated witness.
#[test]
fn frozen_return_context_binds_the_decision_model_witness_into_the_terminal_receipt() -> TestResult
{
    use chio_core::receipt::metadata::{
        DecisionModelOutcome, DecisionModelWitness, DECISION_MODEL_WITNESS_METADATA_KEY,
    };

    let (kernel, request, store, invocations) = durable_admission_fixture("frozen-dm-witness");
    let (mut admission, mut mutation, original) = pending_with_original(&kernel, &request)?;
    let witness = DecisionModelWitness::evaluated(
        chio_core::crypto::sha256_hex(b"decision-model-card"),
        chio_core::crypto::sha256_hex(b"decision-model-artifact"),
        DecisionModelOutcome::Allow,
        1_413,
    )?;
    let output = crate::kernel::PreInvocationGuardOutput {
        evidence: Vec::new(),
        witness: Some(witness.clone()),
    };
    let mut frozen = input(&request);
    frozen.pre_invocation_guard_output = &output;
    let context = kernel.freeze_and_commit_durable_dispatch(
        &original.snapshot,
        &original.verified,
        &mut admission,
        &request.capability,
        &mut mutation,
        frozen,
    )?;
    let returned = kernel.record_durable_tool_return(
        &mut admission,
        DurableToolReturnInput {
            request: &request,
            output: &ToolServerOutput::Value(serde_json::json!({"done": true})),
            reported_cost: None,
            context: &context,
            elapsed: Duration::ZERO,
            trusted_now_unix_ms: current_unix_timestamp_ms(),
        },
    )?;
    {
        let state = store.state.lock().map_err(|_| "test lock")?;
        let raw = state.raw_outcome.as_ref().ok_or("missing raw outcome")?;
        assert_eq!(
            raw.pre_invocation_guard_output().witness.as_ref(),
            Some(&witness)
        );
    }
    let response = kernel.finalize_durable_tool_return_with_security_release(
        &original.snapshot,
        &original.verified,
        &mut admission,
        &request,
        &returned,
        None,
    )?;
    assert_eq!(response.verdict, Verdict::Allow);
    let (_, pin) = original
        .snapshot
        .authorities()
        .slot_keys()
        .find(|(role, _)| *role == chio_core_types::crypto::AuthorityRole::Receipt)
        .ok_or("original Receipt slot missing")?;
    assert_eq!(response.receipt.signer, pin.id());
    assert!(response.receipt.verify_signature(pin)?);
    let block = response
        .receipt
        .metadata
        .as_ref()
        .and_then(|metadata| metadata.get(DECISION_MODEL_WITNESS_METADATA_KEY))
        .cloned()
        .ok_or("terminal receipt carries no witness")?;
    let bound: DecisionModelWitness = serde_json::from_value(block)?;
    bound.validate()?;
    assert_eq!(bound, witness);
    assert_eq!(invocations.load(Ordering::SeqCst), 0);
    Ok(())
}

struct DecisionModelWitnessGuard(chio_core::receipt::metadata::DecisionModelWitness);

impl Guard for DecisionModelWitnessGuard {
    fn name(&self) -> &str {
        "decision-model-witness"
    }

    fn evidence_declaration(&self) -> crate::GuardEvidenceDeclaration {
        crate::GuardEvidenceDeclaration::SAFE
    }

    fn evaluate(&self, _ctx: &GuardContext) -> Result<GuardDecision, KernelError> {
        Ok(GuardDecision::allow().with_witness(self.0.clone()))
    }
}

/// A completed replay validates the retained receipt against the retained raw
/// outcome, so the witness persisted with that outcome is part of the
/// expectation and the replay returns the original witness without
/// re-dispatching.
#[test]
fn completed_replay_returns_the_retained_decision_model_witness() -> TestResult {
    use chio_core::receipt::metadata::{
        DecisionModelOutcome, DecisionModelWitness, DECISION_MODEL_WITNESS_METADATA_KEY,
    };

    let (mut kernel, request, store, invocations) =
        durable_admission_fixture("completed-dm-witness-replay");
    let witness = DecisionModelWitness::evaluated(
        chio_core::crypto::sha256_hex(b"decision-model-card"),
        chio_core::crypto::sha256_hex(b"decision-model-artifact"),
        DecisionModelOutcome::Allow,
        1_413,
    )?;
    kernel.add_guard(Box::new(DecisionModelWitnessGuard(witness.clone())));
    let response = kernel.evaluate_tool_call_blocking(&request)?;
    assert_eq!(response.verdict, Verdict::Allow);
    let original = response
        .receipt
        .metadata
        .as_ref()
        .and_then(|metadata| metadata.get(DECISION_MODEL_WITNESS_METADATA_KEY))
        .cloned()
        .ok_or("original receipt carries no witness")?;
    assert_eq!(
        serde_json::from_value::<DecisionModelWitness>(original.clone())?,
        witness
    );

    let replay = kernel.evaluate_tool_call_blocking(&request)?;
    assert_same_receipt(&replay.receipt, &response.receipt);
    assert_eq!(
        replay
            .receipt
            .metadata
            .as_ref()
            .and_then(|metadata| metadata.get(DECISION_MODEL_WITNESS_METADATA_KEY)),
        Some(&original)
    );
    assert_eq!(replay.output, response.output);
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::Completed
    );
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn completed_in_session_replay_returns_the_session_anchor_and_the_witness() -> TestResult {
    use chio_core::receipt::metadata::{
        DecisionModelOutcome, DecisionModelWitness, ReceiptSessionAnchorV1,
        DECISION_MODEL_WITNESS_METADATA_KEY, SESSION_ANCHOR_METADATA_KEY,
    };

    let (mut kernel, request, store, invocations) =
        durable_admission_fixture("completed-anchor-dm-witness-replay");
    let witness = DecisionModelWitness::evaluated(
        chio_core::crypto::sha256_hex(b"decision-model-card"),
        chio_core::crypto::sha256_hex(b"decision-model-artifact"),
        DecisionModelOutcome::Allow,
        1_413,
    )?;
    kernel.add_guard(Box::new(DecisionModelWitnessGuard(witness.clone())));
    let session_id =
        kernel.open_session(request.agent_id.clone(), vec![request.capability.clone()])?;
    kernel.activate_session(&session_id)?;
    let anchor = kernel.with_session(&session_id, |session| {
        Ok(session.session_anchor().reference())
    })?;
    let anchor_block = ReceiptSessionAnchorV1::commit(&anchor)?.to_metadata_value()?;
    let evaluate =
        |owner_request_id: &str| -> Result<ToolCallResponse, Box<dyn std::error::Error>> {
            let owner = make_operation_context(&session_id, owner_request_id, &request.agent_id);
            kernel.begin_session_request(&owner, OperationKind::ToolCall, true)?;
            let response = kernel.evaluate_tool_call_with_nested_flow_client(
                EvaluationAuthority::local(&kernel.authority_snapshot()),
                &owner,
                &request,
                &mut NoopNestedFlowClient,
                None,
            )?;
            kernel.complete_session_request(&session_id, &owner.request_id)?;
            Ok(response)
        };

    let response = evaluate("completed-anchor-dm-witness-owner")?;
    assert_eq!(response.verdict, Verdict::Allow, "{:?}", response.reason);
    let metadata = response
        .receipt
        .metadata
        .as_ref()
        .ok_or("original receipt carries no metadata")?;
    assert_eq!(
        metadata.get(SESSION_ANCHOR_METADATA_KEY),
        Some(&anchor_block)
    );
    assert_eq!(
        serde_json::from_value::<DecisionModelWitness>(
            metadata
                .get(DECISION_MODEL_WITNESS_METADATA_KEY)
                .cloned()
                .ok_or("original receipt carries no witness")?
        )?,
        witness
    );

    let replay = evaluate("completed-anchor-dm-witness-replay-owner")?;
    assert_same_receipt(&replay.receipt, &response.receipt);
    let replayed = replay
        .receipt
        .metadata
        .as_ref()
        .ok_or("replayed receipt carries no metadata")?;
    assert_eq!(
        replayed.get(SESSION_ANCHOR_METADATA_KEY),
        Some(&anchor_block)
    );
    assert_eq!(
        replayed.get(DECISION_MODEL_WITNESS_METADATA_KEY),
        metadata.get(DECISION_MODEL_WITNESS_METADATA_KEY)
    );
    assert_eq!(replay.output, response.output);
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::Completed
    );
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    Ok(())
}
