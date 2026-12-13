//! Real kernel strict-nonce preflight and execution against the SQLite admission store.
#[path = "execution_nonce_kernel_lifecycle/security_binding.rs"]
mod security_binding;
#[path = "execution_nonce_kernel_lifecycle/support.rs"]
mod support;

use chio_core::receipt::decision::Decision;
use chio_core::session::OperationTerminalState;
use chio_kernel::execution_nonce::SignedExecutionNonce;
use chio_kernel::{ToolCallRequest, ToolCallResponse, Verdict};
use std::sync::atomic::Ordering;
use support::*;

fn preflight(runtime: &Runtime, request: &ToolCallRequest) -> TestResult<SignedExecutionNonce> {
    let response = runtime.kernel.evaluate_tool_call_blocking(request)?;
    assert_preflight(&response)?;
    Ok(*response.execution_nonce.ok_or("preflight nonce")?)
}

fn assert_preflight(response: &ToolCallResponse) -> TestResult {
    assert_eq!(response.verdict, Verdict::Allow, "{:?}", response.reason);
    assert!(response.output.is_none());
    assert!(matches!(
        &response.terminal_state,
        OperationTerminalState::Incomplete { .. }
    ));
    assert!(matches!(
        response.receipt.decision.as_ref(),
        Some(Decision::Incomplete { reason }) if reason.contains("execution nonce preflight")
    ));
    let nonce = response
        .execution_nonce
        .as_deref()
        .ok_or("preflight nonce")?;
    assert_eq!(nonce.nonce.schema, "chio.operation_execution_nonce.v1");
    assert!(nonce.reserved_hold_id().is_none());
    Ok(())
}

fn execute(
    runtime: &Runtime,
    request: &ToolCallRequest,
    nonce: &SignedExecutionNonce,
) -> TestResult<ToolCallResponse> {
    let mut execution = request.clone();
    execution.execution_nonce = Some(nonce.clone());
    Ok(runtime.kernel.evaluate_tool_call_blocking(&execution)?)
}

/// A refusal against a live retained operation returns the exact admission
/// error and signs no receipt; the operation keeps its owner.
fn assert_refused(
    runtime: &Runtime,
    request: &ToolCallRequest,
    nonce: Option<&SignedExecutionNonce>,
    reason: &str,
) -> TestResult {
    let mut presented = request.clone();
    presented.execution_nonce = nonce.cloned();
    let receipts = runtime.kernel.receipt_log().len();
    let refused = runtime.kernel.evaluate_tool_call_blocking(&presented);
    assert!(
        matches!(&refused, Err(chio_kernel::KernelError::DurableAdmission(actual)) if actual == reason),
        "{refused:?}"
    );
    assert_eq!(runtime.kernel.receipt_log().len(), receipts);
    Ok(())
}

fn assert_state(fixture: &Fixture, request: &ToolCallRequest, state: &str) -> TestResult<String> {
    let (operation_id, actual) =
        operation_state(fixture, &request.request_id)?.ok_or("retained operation")?;
    assert_eq!(actual, state);
    Ok(operation_id)
}

#[test]
fn crash_child_retains_four_distinct_authorities_and_the_original_subject() -> TestResult {
    use chio_core::AuthorityRole;

    let fixture = Fixture::new()?;
    let directory = fixture.directory.path();
    let seeds = fixture.child_seeds()?;
    let child = Fixture::attach(directory.to_owned(), &seeds)?;
    let original = fixture.authorities()?;
    let attached = child.authorities()?;
    let mut ids = std::collections::BTreeSet::from([fixture.agent.public_key().id()]);
    assert_eq!(child.agent.public_key(), fixture.agent.public_key());
    for role in [
        AuthorityRole::Receipt,
        AuthorityRole::Dispatch,
        AuthorityRole::Capability,
        AuthorityRole::Checkpoint,
    ] {
        let expected = original.key_id(role).ok_or("missing role")?;
        assert!(ids.insert(expected));
        assert_eq!(attached.key_id(role), Some(expected));
    }
    assert_eq!(
        attached.key_id(AuthorityRole::Receipt),
        Some(fixture.receipt_key().id())
    );
    assert_eq!(
        attached.key_id(AuthorityRole::Dispatch),
        Some(fixture.dispatch_key().id())
    );
    assert_eq!(
        attached.key_id(AuthorityRole::Capability),
        Some(fixture.capability_key().id())
    );

    let mut incomplete: serde_json::Value = serde_json::from_str(&seeds)?;
    incomplete
        .as_object_mut()
        .ok_or("fixture seeds")?
        .remove("dispatch");
    assert!(Fixture::attach(directory.to_owned(), &serde_json::to_string(&incomplete)?).is_err());
    Ok(())
}

#[test]
fn strict_preflight_issues_durable_nonce_then_executes_once() -> TestResult {
    let fixture = Fixture::new()?;
    let runtime = fixture.open()?;
    let request = fixture.request(&runtime, "preflight-execute")?;

    let nonce = preflight(&runtime, &request)?;
    assert_eq!(fixture.invocations.load(Ordering::SeqCst), 0);
    assert_state(&fixture, &request, "prepared")?;
    assert_eq!(count_rows(&fixture, "admission_nonce_preflight_holds")?, 1);
    assert_eq!(
        count_rows(&fixture, "admission_execution_nonce_issuances")?,
        1
    );
    assert_eq!(
        count_rows(&fixture, "admission_execution_nonce_reservations")?,
        0
    );
    assert_eq!(
        grant_quota(&runtime, &request)?,
        (0, 0),
        "the preflight hold is reversed before issuance"
    );

    let executed = execute(&runtime, &request, &nonce)?;
    assert_eq!(executed.verdict, Verdict::Allow, "{:?}", executed.reason);
    assert!(executed.output.is_some());
    assert!(executed.execution_nonce.is_none());
    assert_eq!(fixture.invocations.load(Ordering::SeqCst), 1);
    assert_state(&fixture, &request, "completed")?;
    assert_eq!(
        count_rows(&fixture, "admission_execution_nonce_reservations")?,
        1
    );
    assert_eq!(count_rows(&fixture, "budget_authorization_holds")?, 2);
    assert_eq!(grant_quota(&runtime, &request)?, (0, 1));

    let replay = execute(&runtime, &request, &nonce)?;
    assert_eq!(replay.verdict, Verdict::Allow, "{:?}", replay.reason);
    assert_eq!(replay.receipt.id, executed.receipt.id);
    assert_eq!(fixture.invocations.load(Ordering::SeqCst), 1);

    let fresh = fixture.request(&runtime, "second-request")?;
    let error = runtime
        .kernel
        .evaluate_tool_call_blocking(&fresh)
        .map(|response| response.verdict)?;
    assert_eq!(error, Verdict::Allow, "a new request preflights again");
    assert_refused(
        &runtime,
        &fresh,
        Some(&nonce),
        "presented execution nonce does not match its retained issuance",
    )?;
    assert_eq!(fixture.invocations.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn preflight_replay_redelivers_the_retained_nonce_without_a_second_hold() -> TestResult {
    let fixture = Fixture::new()?;
    let runtime = fixture.open()?;
    let request = fixture.request(&runtime, "preflight-replay")?;
    let first = preflight(&runtime, &request)?;
    let second = preflight(&runtime, &request)?;
    assert_eq!(first, second);
    assert_eq!(count_rows(&fixture, "admission_nonce_preflight_holds")?, 1);
    assert_eq!(count_rows(&fixture, "budget_authorization_holds")?, 1);
    assert_eq!(
        count_rows(&fixture, "admission_execution_nonce_issuances")?,
        1
    );
    assert_eq!(grant_quota(&runtime, &request)?, (0, 0));
    let executed = execute(&runtime, &request, &second)?;
    assert_eq!(executed.verdict, Verdict::Allow, "{:?}", executed.reason);
    assert_eq!(fixture.invocations.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn execution_rejects_foreign_nonces_without_touching_the_operation() -> TestResult {
    let fixture = Fixture::new()?;
    let runtime = fixture.open()?;
    let request = fixture.request(&runtime, "foreign-nonce")?;
    let other = fixture.request(&runtime, "other-request")?;
    let nonce = preflight(&runtime, &request)?;
    let foreign = preflight(&runtime, &other)?;

    for presented in [
        foreign.clone(),
        {
            let mut tampered = nonce.clone();
            tampered.nonce.expires_at += 1;
            tampered
        },
        {
            let mut resigned = nonce.clone();
            resigned.signature = foreign.signature.clone();
            resigned
        },
    ] {
        assert_refused(
            &runtime,
            &request,
            Some(&presented),
            "presented execution nonce does not match its retained issuance",
        )?;
    }
    let mut missing = request.clone();
    missing.request_id = "never-preflighted".into();
    assert_refused(
        &runtime,
        &missing,
        Some(&nonce),
        "presented execution nonce was never issued for this request",
    )?;
    assert_eq!(fixture.invocations.load(Ordering::SeqCst), 0);
    assert_state(&fixture, &request, "prepared")?;

    let executed = execute(&runtime, &request, &nonce)?;
    assert_eq!(executed.verdict, Verdict::Allow, "{:?}", executed.reason);
    assert_eq!(fixture.invocations.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn restart_between_preflight_and_execution_keeps_the_issuance() -> TestResult {
    use chio_kernel::admission_operation::{
        verify_operation_execution_nonce_at, AdmissionIdentifier, AdmissionOperationStore,
    };
    use chio_kernel::execution_nonce::NonceBinding;

    let fixture = Fixture::new()?;
    let nonce;
    let request;
    {
        let runtime = fixture.open()?;
        request = fixture.request(&runtime, "restart-request")?;
        nonce = preflight(&runtime, &request)?;
        let store = runtime.authority.admission_operation_store();
        let now = store.observed_authority_time()?.get();
        let (operation, _) = store
            .load_unambiguous_retained_tool_request(
                &AdmissionIdentifier::try_new("request_id", &request.request_id)?,
                &runtime.authority.mutation_fence(),
                now,
            )?
            .ok_or("retained nonce operation")?;
        let binding = NonceBinding {
            subject_id: fixture.agent.public_key().id().to_hex(),
            request_id: request.request_id.clone(),
            capability_id: request.capability.id.clone(),
            tool_server: request.server_id.clone(),
            tool_name: request.tool_name.clone(),
            parameter_hash: operation
                .binding()
                .action_parameter_hash()
                .as_str()
                .to_owned(),
        };
        assert_eq!(
            runtime.initial_snapshot.dispatch_key(),
            &fixture.dispatch_key()
        );
        verify_operation_execution_nonce_at(
            &nonce,
            operation.binding().operation_id(),
            &runtime.initial_snapshot,
            &binding,
            i64::try_from(now / 1_000)?,
        )?;
        drop(runtime);
    }
    let runtime = fixture.open()?;
    assert_state(&fixture, &request, "prepared")?;
    assert_eq!(grant_quota(&runtime, &request)?, (0, 0));
    let executed = execute(&runtime, &request, &nonce)?;
    assert_eq!(executed.verdict, Verdict::Allow, "{:?}", executed.reason);
    assert!(executed.receipt.verify_signature(&fixture.receipt_key())?);
    assert_eq!(fixture.invocations.load(Ordering::SeqCst), 1);
    assert_state(&fixture, &request, "completed")?;
    drop(runtime);

    let runtime = fixture.open()?;
    let replay = execute(&runtime, &request, &nonce)?;
    assert_eq!(replay.verdict, Verdict::Allow, "{:?}", replay.reason);
    assert_eq!(replay.receipt.id, executed.receipt.id);
    assert_eq!(fixture.invocations.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn expired_issuance_denies_execution_and_is_compensated_by_startup_recovery() -> TestResult {
    // Issuance must complete while live, then expire at the exact boundary.
    // Host scheduling must not expire the nonce during fixture setup.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let _clock = chio_test_support::clock::scope_unix_secs(now);
    let fixture = Fixture::with_nonce_ttl(1)?;
    let runtime = fixture.open()?;
    let request = fixture.request(&runtime, "expired-request")?;
    let nonce = preflight(&runtime, &request)?;
    let _expired = chio_test_support::clock::scope_unix_secs(u64::try_from(nonce.expires_at())?);

    assert_refused(&runtime, &request, Some(&nonce), "execution nonce expired")?;
    assert_refused(
        &runtime,
        &request,
        None,
        "retained execution nonce expired; retry with a fresh request",
    )?;
    assert_eq!(fixture.invocations.load(Ordering::SeqCst), 0);
    assert_state(&fixture, &request, "prepared")?;
    drop(runtime);

    let runtime = fixture.open()?;
    assert_state(&fixture, &request, "compensated_before_dispatch")?;
    assert_eq!(grant_quota(&runtime, &request)?, (0, 0));
    assert_eq!(
        count_rows(&fixture, "admission_execution_nonce_issuances")?,
        1,
        "expired issuance remains history"
    );
    let late = execute(&runtime, &request, &nonce)?;
    assert_eq!(late.verdict, Verdict::Deny);
    assert_eq!(fixture.invocations.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn live_issuance_survives_startup_recovery_until_it_expires() -> TestResult {
    // Test expiry boundaries, not whether a busy host can reopen SQLite in
    // under two seconds. The scoped clock is shared by the kernel and store.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let _clock = chio_test_support::clock::scope_unix_secs(now);
    let fixture = Fixture::with_nonce_ttl(2)?;
    let runtime = fixture.open()?;
    let request = fixture.request(&runtime, "live-recovery")?;
    let nonce = preflight(&runtime, &request)?;
    drop(runtime);

    let runtime = fixture.open()?;
    assert_state(&fixture, &request, "prepared")?;
    let _expired = chio_test_support::clock::scope_unix_secs(u64::try_from(nonce.expires_at())?);
    assert_eq!(runtime.kernel.reconcile_recoverable_admissions()?, 1);
    assert_state(&fixture, &request, "compensated_before_dispatch")?;
    let denied = execute(&runtime, &request, &nonce)?;
    assert_eq!(denied.verdict, Verdict::Deny);
    assert_eq!(fixture.invocations.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn unconfirmed_preflight_cleanup_is_compensated_by_startup_recovery() -> TestResult {
    let fixture = Fixture::new()?;
    let runtime = fixture.open()?;
    runtime
        .authority
        .budget_store()
        .inject_nonce_preflight_rollback_failure_for_test()?;
    let request = fixture.request(&runtime, "cleanup-cutpoint")?;
    assert_unconfirmed_cleanup(&runtime, &request)?;
    assert_state(&fixture, &request, "prepared")?;
    assert_eq!(count_rows(&fixture, "admission_nonce_preflight_holds")?, 1);
    assert_eq!(
        grant_quota(&runtime, &request)?,
        (1, 0),
        "the preflight hold stays reserved until the deterministic cleanup replays"
    );
    assert_eq!(
        count_rows(&fixture, "admission_execution_nonce_issuances")?,
        0
    );
    drop(runtime);

    let runtime = fixture.open()?;
    assert_state(&fixture, &request, "compensated_before_dispatch")?;
    assert_eq!(grant_quota(&runtime, &request)?, (0, 0));
    assert_eq!(fixture.invocations.load(Ordering::SeqCst), 0);
    let replay = runtime.kernel.evaluate_tool_call_blocking(&request)?;
    assert_eq!(replay.verdict, Verdict::Deny, "{:?}", replay.reason);
    Ok(())
}

#[test]
fn unconfirmed_preflight_cleanup_replays_on_the_next_preflight() -> TestResult {
    let fixture = Fixture::new()?;
    let runtime = fixture.open()?;
    runtime
        .authority
        .budget_store()
        .inject_nonce_preflight_rollback_failure_for_test()?;
    let request = fixture.request(&runtime, "cleanup-retry")?;
    assert_unconfirmed_cleanup(&runtime, &request)?;
    assert_eq!(grant_quota(&runtime, &request)?, (1, 0));

    let other = fixture.request(&runtime, "cleanup-other")?;
    preflight(&runtime, &other)?;
    let nonce = preflight(&runtime, &request)?;
    assert_eq!(count_rows(&fixture, "admission_nonce_preflight_holds")?, 2);
    assert_eq!(count_rows(&fixture, "budget_authorization_holds")?, 2);
    assert_eq!(grant_quota(&runtime, &request)?, (0, 0));
    let executed = execute(&runtime, &request, &nonce)?;
    assert_eq!(executed.verdict, Verdict::Allow, "{:?}", executed.reason);
    assert_eq!(fixture.invocations.load(Ordering::SeqCst), 1);
    Ok(())
}

/// Unconfirmed cleanup under a retained durable operation returns the typed
/// store error and signs nothing; the operation keeps its original owner.
fn assert_unconfirmed_cleanup(runtime: &Runtime, request: &ToolCallRequest) -> TestResult {
    let receipts = runtime.kernel.receipt_log().len();
    let error = runtime
        .kernel
        .evaluate_tool_call_blocking(request)
        .err()
        .ok_or("unconfirmed preflight cleanup signed a response")?;
    assert!(
        matches!(
            error,
            chio_kernel::KernelError::BudgetStore(chio_kernel::budget_store::BudgetStoreError::Sqlite(
                rusqlite::Error::SqliteFailure(ref code, Some(ref detail))
            )) if code.extended_code == 1811 && detail == "injected preflight rollback cutpoint"
        ),
        "{error}"
    );
    assert_eq!(runtime.kernel.receipt_log().len(), receipts);
    Ok(())
}

#[test]
fn reserved_nonce_operation_is_compensated_by_startup_recovery() -> TestResult {
    let fixture = Fixture::new()?;
    let runtime = fixture.open()?;
    runtime
        .authority
        .admission_operation_store()
        .inject_nonce_capture_preparation_failure_for_test()?;
    let request = fixture.request(&runtime, "reserved-nonce")?;
    let nonce = preflight(&runtime, &request)?;
    let receipts = runtime.kernel.receipt_log().len();
    let mut execution = request.clone();
    execution.execution_nonce = Some(nonce.clone());
    let error = runtime
        .kernel
        .evaluate_tool_call_blocking(&execution)
        .err()
        .ok_or("a refused capture preparation signed a response")?;
    assert_eq!(
        format!("{error:?}"),
        "AdmissionRecovery(Store(Unavailable(\"injected capture cutpoint\")))"
    );
    assert_eq!(runtime.kernel.receipt_log().len(), receipts);
    assert_state(&fixture, &request, "ready_to_dispatch")?;
    assert_eq!(
        count_rows(&fixture, "admission_execution_nonce_reservations")?,
        1
    );
    assert_eq!(grant_quota(&runtime, &request)?, (1, 0));
    drop(runtime);

    let runtime = fixture.open()?;
    assert_state(&fixture, &request, "compensated_before_dispatch")?;
    assert_eq!(grant_quota(&runtime, &request)?, (0, 0));
    assert_eq!(
        count_rows(&fixture, "admission_execution_nonce_transitions")?,
        1,
        "cancellation retains the nonce tombstone"
    );
    let retry = execute(&runtime, &request, &nonce)?;
    assert_eq!(retry.verdict, Verdict::Deny, "{:?}", retry.reason);
    assert_eq!(fixture.invocations.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn dropped_execution_after_dispatch_commit_never_redispatches() -> TestResult {
    let mut fixture = Fixture::new()?;
    let parking = std::sync::Arc::new(Parking::default());
    fixture.parking = Some(parking.clone());
    let runtime = fixture.open()?;
    let request = fixture.request(&runtime, "dropped-dispatch")?;
    let nonce = preflight(&runtime, &request)?;

    let tokio_runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let mut execution = request.clone();
    execution.execution_nonce = Some(nonce.clone());
    let kernel = runtime.kernel.clone();
    let evaluation =
        tokio_runtime.spawn(async move { kernel.evaluate_tool_call(&execution).await });
    tokio_runtime.block_on(async {
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            parking.started.notified(),
        )
        .await
    })?;
    // The coordinator committed the dispatch and the tool is running when the
    // evaluation is dropped: the outcome is unknown and must stay that way.
    evaluation.abort();
    assert!(tokio_runtime.block_on(evaluation).is_err());
    parking.release.notify_one();
    tokio_runtime.shutdown_timeout(std::time::Duration::from_secs(5));

    assert_eq!(fixture.invocations.load(Ordering::SeqCst), 1);
    assert_state(&fixture, &request, "dispatch_committed")?;
    drop(runtime);
    let runtime = fixture.open()?;
    assert_state(&fixture, &request, "outcome_unknown_after_dispatch")?;
    assert_eq!(
        grant_quota(&runtime, &request)?,
        (0, 1),
        "the captured invocation is never reversed after dispatch commit"
    );
    let retry = execute(&runtime, &request, &nonce)?;
    assert_eq!(retry.verdict, Verdict::Deny, "{:?}", retry.reason);
    assert_eq!(
        retry.reason.as_deref(),
        Some("dispatch outcome is unknown after recovery")
    );
    assert_eq!(fixture.invocations.load(Ordering::SeqCst), 1);
    drop(runtime);

    let runtime = fixture.open()?;
    assert_state(&fixture, &request, "outcome_unknown_after_dispatch")?;
    let retry = execute(&runtime, &request, &nonce)?;
    assert_eq!(retry.verdict, Verdict::Deny, "{:?}", retry.reason);
    assert_eq!(fixture.invocations.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn budget_exhaustion_at_execution_compensates_without_dispatch() -> TestResult {
    let fixture = Fixture::new()?;
    let runtime = fixture.open()?;
    let first = fixture.request(&runtime, "exhaust-first")?;
    let mut second = first.clone();
    second.request_id = "exhaust-second".into();
    let first_nonce = preflight(&runtime, &first)?;
    let second_nonce = preflight(&runtime, &second)?;
    assert_eq!(grant_quota(&runtime, &first)?, (0, 0));

    let executed = execute(&runtime, &first, &first_nonce)?;
    assert_eq!(executed.verdict, Verdict::Allow, "{:?}", executed.reason);
    let denied = execute(&runtime, &second, &second_nonce)?;
    assert_eq!(denied.verdict, Verdict::Deny, "{:?}", denied.reason);
    assert_eq!(fixture.invocations.load(Ordering::SeqCst), 1);
    assert_state(&fixture, &second, "compensated_before_dispatch")?;
    assert_eq!(grant_quota(&runtime, &first)?, (0, 1));
    let retry = execute(&runtime, &second, &second_nonce)?;
    assert_eq!(retry.verdict, Verdict::Deny);
    assert_eq!(fixture.invocations.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn cumulative_approval_grants_preflight_and_decide_approval_at_execution() -> TestResult {
    let fixture = Fixture::new()?;
    let runtime = fixture.open()?;
    let request = fixture.request_with_constraints(
        &runtime,
        "cumulative-request",
        vec![Fixture::cumulative_constraint()],
    )?;
    let nonce = preflight(&runtime, &request)?;
    assert_state(&fixture, &request, "prepared")?;
    assert_eq!(
        grant_quota(&runtime, &request)?,
        (0, 0),
        "the preflight hold never evaluates cumulative approval"
    );
    let executed = execute(&runtime, &request, &nonce)?;
    assert_ne!(
        executed.verdict,
        Verdict::Allow,
        "this runtime has no threshold requirement to satisfy: {:?}",
        executed.reason
    );
    assert_eq!(fixture.invocations.load(Ordering::SeqCst), 0);
    assert_state(&fixture, &request, "compensated_before_dispatch")?;
    Ok(())
}

#[test]
fn session_flow_preflights_and_executes_with_the_same_participant() -> TestResult {
    use chio_core::session::{OperationContext, RequestId, SessionOperation, ToolCallOperation};
    use chio_kernel::SessionOperationResponse;

    let fixture = Fixture::new()?;
    let runtime = fixture.open()?;
    let request = fixture.request(&runtime, "session-request")?;
    let session_id = runtime
        .kernel
        .open_session(request.agent_id.clone(), vec![request.capability.clone()])?;
    runtime.kernel.activate_session(&session_id)?;
    let context = OperationContext::new(
        session_id,
        RequestId::new(request.request_id.clone()),
        request.agent_id.clone(),
    );
    let operation = |nonce: Option<&SignedExecutionNonce>| -> TestResult<SessionOperation> {
        Ok(SessionOperation::ToolCall(Box::new(ToolCallOperation {
            dpop_proof: None,
            capability: request.capability.clone(),
            server_id: request.server_id.clone(),
            tool_name: request.tool_name.clone(),
            arguments: request.arguments.clone(),
            governed_intent: None,
            approval_token: None,
            approval_tokens: Vec::new(),
            threshold_approval_proposal: None,
            supplemental_authorization: None,
            execution_nonce: nonce.map(serde_json::to_value).transpose()?,
            model_metadata: None,
            extra_metadata: None,
        })))
    };
    let tool_call = |response: SessionOperationResponse| -> TestResult<ToolCallResponse> {
        match response {
            SessionOperationResponse::ToolCall(response) => Ok(response),
            _ => Err("tool call response missing".into()),
        }
    };

    let preflight = tool_call(
        runtime
            .kernel
            .evaluate_session_operation(&context, &operation(None)?)?,
    )?;
    assert_preflight(&preflight)?;
    let nonce = *preflight.execution_nonce.ok_or("session preflight nonce")?;
    assert_eq!(fixture.invocations.load(Ordering::SeqCst), 0);
    assert_state(&fixture, &request, "prepared")?;
    assert_eq!(grant_quota(&runtime, &request)?, (0, 0));
    {
        let session = runtime
            .kernel
            .session(&context.session_id)
            .ok_or("session missing")?;
        let pending = session
            .inflight()
            .get(&context.request_id)
            .ok_or("pending request missing")?;
        assert_eq!(
            pending.pending_execution_nonce_id.as_deref(),
            Some(nonce.nonce_id())
        );
    }

    let executed = tool_call(
        runtime
            .kernel
            .evaluate_session_operation(&context, &operation(Some(&nonce))?)?,
    )?;
    assert_eq!(executed.verdict, Verdict::Allow, "{:?}", executed.reason);
    assert!(executed.output.is_some());
    assert_eq!(fixture.invocations.load(Ordering::SeqCst), 1);
    assert_state(&fixture, &request, "completed")?;
    let session = runtime
        .kernel
        .session(&context.session_id)
        .ok_or("session missing")?;
    assert!(session.inflight().is_empty());
    assert_eq!(
        session.terminal().get(&context.request_id),
        Some(OperationTerminalState::Completed)
    );
    Ok(())
}

#[test]
fn reserve_for_caller_authorization_denies_durable_nonce_operations() -> TestResult {
    let fixture = Fixture::new()?;
    let runtime = fixture.open()?;
    let request = fixture.request(&runtime, "reserve-for-caller")?;
    let denied = runtime
        .kernel
        .authorize_tool_call_reserving_blocking_with_metadata(&request, None)?;
    assert_eq!(denied.verdict, Verdict::Deny);
    assert!(
        denied
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("reserve-for-caller")),
        "{:?}",
        denied.reason
    );
    assert!(denied.execution_nonce.is_none());
    assert_state(&fixture, &request, "compensated_before_dispatch")?;
    assert_eq!(count_rows(&fixture, "budget_authorization_holds")?, 0);
    assert_eq!(fixture.invocations.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn opt_in_nonces_deny_under_durable_admission() -> TestResult {
    let mut fixture = Fixture::new()?;
    fixture.require_nonce = false;
    let runtime = fixture.open()?;
    let request = fixture.request(&runtime, "opt-in-request")?;
    let denied = runtime.kernel.evaluate_tool_call_blocking(&request)?;
    assert_eq!(denied.verdict, Verdict::Deny);
    assert!(denied
        .reason
        .as_deref()
        .is_some_and(|reason| reason.contains("require strict issuance")));
    assert!(operation_state(&fixture, &request.request_id)?.is_none());
    assert_eq!(fixture.invocations.load(Ordering::SeqCst), 0);
    Ok(())
}
