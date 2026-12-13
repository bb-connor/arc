use super::recovery::{checking_server, enrolled, evaluation, plain, Original, RecoveryFixture};
use super::*;
use crate::kernel::admission_coordinator::DurableRefusalResponse;
use crate::kernel::admission_coordinator::TestAdmissionEnrollment;
use crate::kernel::authorities::KernelAuthoritySnapshot;
use crate::kernel::ValidatedGovernedAdmission;
use chio_kernel_core::VerifiedCapability;

type TestResult = Result<(), Box<dyn std::error::Error>>;

static REFUSED: std::sync::LazyLock<crate::kernel::Denial> = std::sync::LazyLock::new(|| {
    crate::kernel::Denial::new(crate::ClientDenialCode::Denied, "request is refused")
});

pub(super) fn compensation_response<'a>(
    original_signing: (&'a KernelAuthoritySnapshot, &'a VerifiedCapability),
    original_request: &'a ToolCallRequest,
    governed_admission: Option<&'a ValidatedGovernedAdmission>,
) -> DurableRefusalResponse<'a> {
    DurableRefusalResponse {
        original_signing,
        original_request,
        governed_admission,
        denial: &REFUSED,
        cancelled: false,
        matched_grant_index: None,
        metadata: None,
    }
}

struct RefusingServer {
    store: std::sync::Arc<TestAdmissionOperationStore>,
    calls: std::sync::Arc<AtomicU64>,
    refusal: Option<crate::ToolRefusal>,
}

#[async_trait::async_trait]
impl ToolServerConnection for RefusingServer {
    fn server_id(&self) -> &str {
        "durable-server"
    }

    fn tool_names(&self) -> Vec<String> {
        vec!["mutate".into()]
    }

    async fn invoke(
        &self,
        _: &str,
        _: serde_json::Value,
        _: Option<&mut dyn NestedFlowBridge>,
    ) -> Result<serde_json::Value, KernelError> {
        assert_eq!(
            self.store.operation().state(),
            AdmissionOperationState::DispatchCommitted
        );
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(self.refusal.map_or_else(
            || KernelError::ToolServerError("child scope is refused".into()),
            KernelError::ToolRefused,
        ))
    }
}

fn install_refusing_server(
    kernel: &mut ChioKernel,
    store: &std::sync::Arc<TestAdmissionOperationStore>,
    calls: &std::sync::Arc<AtomicU64>,
) {
    kernel.register_tool_server(Box::new(RefusingServer {
        store: store.clone(),
        calls: calls.clone(),
        refusal: None,
    }));
}

fn restarted(
    config: KernelConfig,
    enrollment: &Arc<TestAdmissionEnrollment>,
    store: &std::sync::Arc<TestAdmissionOperationStore>,
    calls: &std::sync::Arc<AtomicU64>,
) -> ChioKernel {
    let mut kernel = make_kernel(config);
    kernel
        .set_durable_admission_store(
            store.clone(),
            store.clone(),
            admission_test_fence(),
            enrollment.clone(),
            enrollment.clone(),
        )
        .expect("qualified retained store");
    kernel.set_budget_store_handle(store.budget_store());
    install_refusing_server(&mut kernel, store, calls);
    kernel
}

fn assert_exact_response(original: &ToolCallResponse, replay: &ToolCallResponse) {
    assert_eq!(replay.request_id, original.request_id);
    assert_eq!(replay.verdict, original.verdict);
    assert_eq!(replay.output, original.output);
    assert_eq!(replay.reason, original.reason);
    assert_eq!(replay.terminal_state, original.terminal_state);
    assert!(original.execution_nonce.is_none());
    assert!(replay.execution_nonce.is_none());
    assert_eq!(
        chio_core::canonical::canonical_json_bytes(&replay.receipt).expect("replay bytes"),
        chio_core::canonical::canonical_json_bytes(&original.receipt).expect("original bytes"),
    );
}

#[test]
fn closed_tool_refusal_signs_its_reason_and_keeps_the_outcome_unknown() -> TestResult {
    let refusal = crate::ToolRefusal::Conflict;
    let RecoveryFixture {
        kernel,
        request,
        store,
        calls: _,
        original,
    } = enrolled(
        "closed-tool-refusal",
        make_config(),
        None,
        |kernel, store, calls| {
            kernel.register_tool_server(Box::new(RefusingServer {
                store: store.clone(),
                calls: calls.clone(),
                refusal: Some(refusal),
            }))
        },
    )?;
    let incident = super::unknown_incident_assertions::IncidentOrigin::from_verified(
        &original.snapshot,
        &original.verified,
        &request,
    );
    let first = evaluation(&kernel, &original.snapshot, &request)?;
    let denied = kernel.evaluate_tool_call_blocking(first, &request)?;
    assert_eq!(
        denied.denial_code,
        Some(crate::ClientDenialCode::ToolUnavailable)
    );
    assert_original_unknown_incident(
        &incident,
        &store,
        &request,
        &chio_core::receipt::decision::Decision::Deny {
            reason: KernelError::ToolRefused(refusal).to_string(),
            guard: "kernel".into(),
        },
    );
    Ok(())
}

#[test]
fn dispatched_refusal_replays_one_signed_terminal_across_restart() -> TestResult {
    let RecoveryFixture {
        kernel,
        request,
        store,
        calls,
        original,
    } = enrolled(
        "retained-dispatched-refusal",
        make_config(),
        Some(1),
        install_refusing_server,
    )?;
    let recovered = restarted(
        original.restart_config,
        &original.enrollment,
        &store,
        &calls,
    );
    let recovered_snapshot = recovered.authority_snapshot();
    let second = evaluation(&recovered, &recovered_snapshot, &request)?;
    let incident = super::unknown_incident_assertions::IncidentOrigin::from_verified(
        &original.snapshot,
        &original.verified,
        &request,
    );
    let first = evaluation(&kernel, &original.snapshot, &request)?;
    let retry = evaluation(&kernel, &original.snapshot, &request)?;

    let initial = kernel.evaluate_tool_call_blocking(first, &request)?;
    assert_eq!(initial.verdict, Verdict::Deny);
    assert_eq!(
        initial.reason.as_deref(),
        Some("dispatch outcome is unknown after transport_return: CHIO-KERNEL-TOOL-SERVER")
    );
    assert!(initial.output.is_none());
    assert!(initial.receipt.verify_signature(&original.receipt)?);
    let operation = assert_original_unknown_incident(
        &incident,
        &store,
        &request,
        &unknown_after("transport_return", "CHIO-KERNEL-TOOL-SERVER"),
    );
    let hold_id = operation.budget_hold_id().ok_or("captured hold")?;
    let hold = store
        .budget
        .get_budget_hold(hold_id.as_str())?
        .ok_or("retained hold")?;
    let usage = store
        .budget
        .get_usage(&request.capability.id, 0)?
        .ok_or("captured quota")?;
    assert_eq!(usage.invocation_count, 1);
    assert_ne!(
        hold.disposition,
        crate::budget_store::BudgetHoldDispositionView::Reversed
    );
    assert_eq!(kernel.receipt_log().len(), 1);
    assert_exact_response(
        &initial,
        &kernel.evaluate_tool_call_blocking(retry, &request)?,
    );
    assert_eq!(kernel.receipt_log().len(), 1);

    assert_exact_response(
        &initial,
        &recovered.evaluate_tool_call_blocking(second, &request)?,
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(store.operation(), operation);
    assert_eq!(store.budget.get_budget_hold(hold_id.as_str())?, Some(hold));
    assert_eq!(
        store.budget.get_usage(&request.capability.id, 0)?,
        Some(usage)
    );
    Ok(())
}

#[test]
fn compensated_budget_denial_replays_original_signed_bytes() -> TestResult {
    let RecoveryFixture {
        kernel,
        request,
        store,
        calls,
        original,
    } = enrolled(
        "retained-budget-refusal",
        make_config(),
        Some(1),
        checking_server,
    )?;
    let recovered = restarted(
        original.restart_config,
        &original.enrollment,
        &store,
        &calls,
    );
    let recovered_snapshot = recovered.authority_snapshot();
    let second = evaluation(&recovered, &recovered_snapshot, &request)?;
    let first = evaluation(&kernel, &original.snapshot, &request)?;
    let retry = evaluation(&kernel, &original.snapshot, &request)?;

    assert!(kernel.with_budget_store(|budget| {
        Ok(budget.try_increment(&request.capability.id, 0, Some(1))?)
    })?);
    let initial = kernel.evaluate_tool_call_blocking(first, &request)?;
    assert_eq!(initial.verdict, Verdict::Deny);
    assert_eq!(
        initial.reason,
        Some(KernelError::BudgetExhausted(request.capability.id.clone()).to_string())
    );
    assert!(initial.receipt.verify_signature(&original.receipt)?);
    let terminal = store.operation();
    assert_eq!(
        terminal.state(),
        AdmissionOperationState::CompensatedBeforeDispatch
    );
    assert!(terminal.dispatch_commit().is_none());
    assert_exact_response(
        &initial,
        &kernel.evaluate_tool_call_blocking(retry, &request)?,
    );

    assert_exact_response(
        &initial,
        &recovered.evaluate_tool_call_blocking(second, &request)?,
    );
    assert_eq!(store.operation(), terminal);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(kernel.receipt_log().len(), 1);
    Ok(())
}

#[test]
fn refusal_replay_projects_the_signed_family_code() -> TestResult {
    let RecoveryFixture {
        kernel,
        request,
        store,
        calls,
        original,
    } = enrolled(
        "replayed-refusal-code",
        make_config(),
        Some(1),
        checking_server,
    )?;
    let recovered = restarted(
        original.restart_config,
        &original.enrollment,
        &store,
        &calls,
    );
    let recovered_snapshot = recovered.authority_snapshot();
    let second = evaluation(&recovered, &recovered_snapshot, &request)?;
    let first = evaluation(&kernel, &original.snapshot, &request)?;
    let retry = evaluation(&kernel, &original.snapshot, &request)?;

    assert!(kernel.with_budget_store(|budget| {
        Ok(budget.try_increment(&request.capability.id, 0, Some(1))?)
    })?);
    let initial = kernel.evaluate_tool_call_blocking(first, &request)?;
    assert_eq!(
        initial.denial_code,
        Some(crate::ClientDenialCode::BudgetExhausted)
    );
    assert_eq!(
        initial
            .receipt
            .metadata
            .as_ref()
            .and_then(|metadata| metadata.pointer("/chio_kernel/client_denial_code"))
            .and_then(serde_json::Value::as_str),
        Some("budget_exhausted")
    );
    let row = chio_core::receipt::metadata::metadata_key_spec("chio_kernel")
        .ok_or("chio_kernel is unregistered")?;
    assert_eq!(
        row.form,
        chio_core::receipt::metadata::MetadataForm::Projection
    );
    assert!(
        row.reason
            .contains("client_denial_code stays plaintext for durable refusal replay"),
        "{}",
        row.reason
    );
    let replay = kernel.evaluate_tool_call_blocking(retry, &request)?;
    assert_exact_response(&initial, &replay);
    assert_eq!(
        replay.denial_code,
        Some(crate::ClientDenialCode::BudgetExhausted)
    );

    let restarted_replay = recovered.evaluate_tool_call_blocking(second, &request)?;
    assert!(restarted_replay
        .receipt
        .verify_signature(&original.receipt)?);
    assert_exact_response(&initial, &restarted_replay);
    assert_eq!(
        restarted_replay.denial_code,
        Some(crate::ClientDenialCode::BudgetExhausted)
    );
    Ok(())
}

#[test]
fn refused_delivery_mirror_failure_retains_the_committed_receipt() -> TestResult {
    let RecoveryFixture {
        mut kernel,
        request,
        store,
        calls,
        original,
    } = enrolled(
        "refusal-mirror-failure",
        make_config(),
        None,
        install_refusing_server,
    )?;

    let mirror = AdmissionReceiptProjectionStore::default();
    mirror.fail_next_append();
    kernel.set_receipt_store(Box::new(mirror.clone()))?;
    let incident = super::unknown_incident_assertions::IncidentOrigin::from_verified(
        &original.snapshot,
        &original.verified,
        &request,
    );
    let first = evaluation(&kernel, &original.snapshot, &request)?;
    let retry = evaluation(&kernel, &original.snapshot, &request)?;
    let again = evaluation(&kernel, &original.snapshot, &request)?;
    let error = kernel
        .evaluate_tool_call_blocking(first, &request)
        .expect_err("mirror failure refuses delivery");
    let terminal = assert_original_unknown_incident(
        &incident,
        &store,
        &request,
        &unknown_after("transport_return", "CHIO-KERNEL-TOOL-SERVER"),
    );
    let original_receipt = store
        .state
        .lock()
        .map_err(|_| "state lock")?
        .receipt
        .clone()
        .ok_or("committed refusal")?;
    assert!(
        matches!(
            &error,
            KernelError::DeliveryFailedAfterReceipt {
                receipt_id,
                step: crate::kernel::ReceiptDeliveryStep::Trace,
                source,
            } if receipt_id == &original_receipt.id && matches!(
                source.as_ref(),
                KernelError::ReceiptPersistence(ReceiptStoreError::Conflict(reason))
                    if reason == "injected admission receipt projection failure"
            )
        ),
        "{error:?}"
    );
    assert!(mirror.receipt().is_none());
    let replay = kernel.evaluate_tool_call_blocking(retry, &request)?;
    assert_same_receipt(&original_receipt, &replay.receipt);
    assert_same_receipt(
        &original_receipt,
        &mirror.receipt().ok_or("repaired mirror")?,
    );
    assert_eq!(mirror.successful_appends(), 1);
    assert_eq!(store.operation(), terminal);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_exact_response(
        &replay,
        &kernel.evaluate_tool_call_blocking(again, &request)?,
    );
    assert_eq!(mirror.successful_appends(), 1);
    Ok(())
}

#[test]
fn terminal_refusal_replay_requires_its_canonical_receipt() -> TestResult {
    let RecoveryFixture {
        kernel,
        request,
        store,
        calls,
        original,
    } = enrolled(
        "refusal-receipt-absent",
        make_config(),
        None,
        install_refusing_server,
    )?;
    let first = evaluation(&kernel, &original.snapshot, &request)?;
    let retry = evaluation(&kernel, &original.snapshot, &request)?;

    let initial = kernel.evaluate_tool_call_blocking(first, &request)?;
    let terminal = store.operation();
    store.state.lock().map_err(|_| "state lock")?.receipt = None;
    let error = kernel
        .evaluate_tool_call_blocking(retry, &request)
        .expect_err("absent receipt refuses replay");
    assert!(
        matches!(error, KernelError::DurableAdmission(ref reason)
        if reason == "terminal refusal receipt is absent"),
        "{error:?}"
    );
    assert_eq!(store.operation(), terminal);
    assert_eq!(kernel.receipt_log().len(), 1);
    assert_same_receipt(
        &initial.receipt,
        kernel.receipt_log().get(0).ok_or("original receipt")?,
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    Ok(())
}

fn committed_operation(
    original: &Original,
    kernel: &ChioKernel,
    request: &ToolCallRequest,
) -> Result<AdmissionOperationV1, Box<dyn std::error::Error>> {
    let matching = resolve_required_matching_grants(
        &request.capability,
        &request.tool_name,
        &request.server_id,
        &request.arguments,
        request.model_metadata.as_ref(),
    )?;
    let now = current_unix_timestamp_ms();
    let snapshot = &original.snapshot;
    let mut admission = kernel
        .begin_durable_tool_admission(
            snapshot,
            &original.verified,
            crate::kernel::receipt_identity::ReceiptTenant::LocalSystem,
            request,
            &matching,
            now,
        )
        .map_err(|failure| *failure.error)?
        .ok_or_else(|| KernelError::Internal("test requires durable admission".into()))?;
    let (_, mut mutation) = kernel
        .check_and_increment_budget(
            crate::kernel::validation::BudgetDecisionContext {
                snapshot,
                trusted_now_unix_ms: now,
            },
            request,
            &request.capability,
            &matching,
            false,
            Some(&mut admission),
        )?
        .into_authorized()?;
    kernel.mark_durable_capture_pending(snapshot, &mut admission, now)?;
    kernel.freeze_and_commit_durable_dispatch(
        snapshot,
        &original.verified,
        &mut admission,
        &request.capability,
        &mut mutation,
        DurableToolReturnContextInput {
            request,
            matched_grant_index: 0,
            extra_receipt_metadata: None,
            pre_invocation_guard_output: &crate::kernel::PreInvocationGuardOutput::default(),
            governed_admission: None,
            verified_purchase: None,
            verified_recovery: None,
            trusted_now_unix_ms: now,
            security_invocation_context: None,
            security_release_required: false,
        },
    )?;
    Ok(admission.operation().clone())
}

#[test]
fn unknown_projection_requires_the_original_retained_request() -> TestResult {
    let RecoveryFixture {
        kernel,
        request,
        store,
        calls,
        original,
    } = plain("refusal-request-absent")?;

    let operation = committed_operation(&original, &kernel, &request)?;
    store
        .state
        .lock()
        .map_err(|_| "state lock")?
        .retained_request = None;
    let error = kernel
        .terminalize_dispatch_committed_admission(
            &operation,
            current_unix_timestamp_ms(),
            None,
            compensation_response((&original.snapshot, &original.verified), &request, None),
        )
        .expect_err("absent original request prevents terminal projection");
    assert!(
        matches!(error, KernelError::DurableAdmission(ref reason)
        if reason == "terminal refusal original request is absent"),
        "{error:?}"
    );
    assert_eq!(store.operation(), operation);
    assert!(store
        .state
        .lock()
        .map_err(|_| "state lock")?
        .receipt
        .is_none());
    assert!(kernel.receipt_log().is_empty());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn unknown_projection_refuses_a_replacement_signer() -> TestResult {
    use crate::admission_operation::{AdmissionRecoveryError, AdmissionRecoveryFailureKind};
    use crate::kernel::authorities::{AuthorityProfile, KernelAuthorities, KernelAuthoritiesSpec};
    use chio_core_types::crypto::{AuthorityRole, RoleSigner};
    // Keep the original Dispatch, Capability and Checkpoint slots. Only the
    // Receipt slot changes, and the signed admission remains the original.
    let dispatch = Arc::new(make_keypair());
    let capability = Arc::new(make_keypair());
    let checkpoint = Arc::new(make_keypair());
    let configured = || -> Result<KernelConfig, Box<dyn std::error::Error>> {
        let mut config = make_config();
        config.authorities = Arc::new(KernelAuthorities::new(
            KernelAuthoritiesSpec {
                receipt: RoleSigner::new(AuthorityRole::Receipt, Arc::new(make_keypair())),
                dispatch: RoleSigner::new(AuthorityRole::Dispatch, dispatch.clone()),
                capability: RoleSigner::new(AuthorityRole::Capability, capability.clone()),
                checkpoint: Some(RoleSigner::new(
                    AuthorityRole::Checkpoint,
                    checkpoint.clone(),
                )),
                finding_pool: None,
                exempt_dsse: None,
            },
            AuthorityProfile::Checkpointing,
        )?);
        Ok(config)
    };
    let RecoveryFixture {
        kernel,
        request,
        store,
        calls,
        original,
    } = enrolled(
        "refusal-original-signer",
        configured()?,
        None,
        checking_server,
    )?;
    let mut config = configured()?;
    config.policy_hash = original.restart_config.policy_hash.clone();
    config.capability_trust_roots = original.restart_config.capability_trust_roots.clone();
    let replacement = make_kernel(config).authority_snapshot();
    assert_eq!(replacement.dispatch_key(), original.snapshot.dispatch_key());
    assert_ne!(
        replacement.authorities().key_id(AuthorityRole::Receipt),
        Some(original.receipt.id())
    );
    let operation = committed_operation(&original, &kernel, &request)?;
    let error = kernel
        .terminalize_dispatch_committed_admission(
            &operation,
            current_unix_timestamp_ms(),
            None,
            compensation_response((&replacement, &original.verified), &request, None),
        )
        .expect_err("replacement signer cannot own the terminal");
    assert!(
        matches!(error, KernelError::AdmissionRecovery(ref failure)
        if matches!(failure.as_ref(), AdmissionRecoveryError::Item {
            kind: AdmissionRecoveryFailureKind::ContractChanged,
            detail,
        } if detail == "durable admission signing identity changed")),
        "{error:?}"
    );
    assert_eq!(store.operation(), operation);
    assert!(store
        .state
        .lock()
        .map_err(|_| "state lock")?
        .receipt
        .is_none());
    assert!(kernel.receipt_log().is_empty());
    let recovered = kernel.terminalize_dispatch_committed_admission(
        &operation,
        current_unix_timestamp_ms(),
        None,
        compensation_response((&original.snapshot, &original.verified), &request, None),
    )?;
    assert_eq!(recovered.verdict, Verdict::Deny);
    assert_eq!(recovered.receipt.signer, original.receipt.id());
    assert!(recovered.receipt.verify_signature(&original.receipt)?);
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::OutcomeUnknownAfterDispatch
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn compensation_refuses_financial_metadata_outside_the_original_grants() -> TestResult {
    for (grant_index, expected) in [
        (
            serde_json::json!("0"),
            "terminal refusal financial grant is invalid",
        ),
        (
            serde_json::json!(1),
            "terminal refusal financial grant is not retained",
        ),
    ] {
        let RecoveryFixture {
            kernel,
            request,
            store,
            calls,
            original,
        } = plain("compensation-financial-grant")?;

        let matching = resolve_required_matching_grants(
            &request.capability,
            &request.tool_name,
            &request.server_id,
            &request.arguments,
            request.model_metadata.as_ref(),
        )?;
        let now = current_unix_timestamp_ms();
        let snapshot = &original.snapshot;
        let admission = kernel
            .begin_durable_tool_admission(
                snapshot,
                &original.verified,
                crate::kernel::receipt_identity::ReceiptTenant::LocalSystem,
                &request,
                &matching,
                now,
            )
            .map_err(|failure| *failure.error)?
            .ok_or("missing admission")?;
        let mut refusal =
            compensation_response((&original.snapshot, &original.verified), &request, None);
        refusal.metadata = Some(serde_json::json!({
            "financial": {"grant_index": grant_index}
        }));
        let error = kernel
            .compensate_durable_admission_before_dispatch(
                admission.operation(),
                serde_json::json!({"authority": "original-admission-owner"}),
                now,
                None,
                refusal,
            )
            .expect_err("financial attribution must bind an original grant");
        assert!(
            matches!(error, KernelError::DurableAdmission(ref reason) if reason == expected),
            "{error:?}"
        );
        assert_eq!(&store.operation(), admission.operation());
        assert!(store
            .state
            .lock()
            .map_err(|_| "state lock")?
            .receipt
            .is_none());
        assert!(kernel.receipt_log().is_empty());
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
    Ok(())
}
