use super::super::recovery::{checking_server, enrolled, evaluation, RecoveryFixture};
use super::*;
use crate::admission_operation::AdmissionRecoveryError;
use crate::kernel::admission_coordinator::TestAdmissionEnrollment;
use crate::kernel::authorities::{
    AuthorityProfile, KernelAuthorities, KernelAuthoritiesSpec, KernelAuthoritySnapshot,
};
use chio_core_types::crypto::{AuthorityRole, RoleSigner, Signer};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

// Both installations are chosen before the first evaluation. Only the Receipt
// slot changes. The replay owner retains the exact original snapshot.
pub(super) fn rotating_fixture(id: &str) -> TestResult<(RecoveryFixture, Arc<KernelAuthorities>)> {
    rotating_fixture_with_signer(id, Arc::new(make_keypair()))
}

pub(super) fn rotating_fixture_with_signer(
    id: &str,
    original: Arc<dyn Signer>,
) -> TestResult<(RecoveryFixture, Arc<KernelAuthorities>)> {
    let dispatch = Arc::new(make_keypair());
    let capability = Arc::new(make_keypair());
    let checkpoint = Arc::new(make_keypair());
    let installation = |receipt: Arc<dyn Signer>| -> TestResult<Arc<KernelAuthorities>> {
        Ok(Arc::new(KernelAuthorities::new(
            KernelAuthoritiesSpec {
                receipt: RoleSigner::new(AuthorityRole::Receipt, receipt),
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
        )?))
    };
    let mut config = make_config();
    assert!(config.verify_only_keys.is_empty());
    assert!(config.capability_issuers.is_empty());
    config.authorities = installation(original)?;
    let replacement = installation(Arc::new(make_keypair()))?;
    let fixture = enrolled(id, config, None, checking_server)?;
    assert_eq!(
        fixture.original.verified.subject(),
        fixture.original.subject.id()
    );
    Ok((fixture, replacement))
}

pub(super) fn rotate_receipt(
    kernel: &ChioKernel,
    snapshot: &Arc<KernelAuthoritySnapshot>,
    replacement: Arc<KernelAuthorities>,
) -> TestResult {
    // The original fixture has no external issuers or verify-only keys.
    // Keep its installed scope roots and leave historical keys with the
    // original selection, outside the replacement's resolver.
    let published = kernel.reload_authorities(
        snapshot,
        replacement,
        &Default::default(),
        &Default::default(),
        snapshot.capability_trust_roots(),
    )?;
    assert_ne!(
        published.authorities().key_id(AuthorityRole::Receipt),
        snapshot.authorities().key_id(AuthorityRole::Receipt)
    );
    for role in [
        AuthorityRole::Dispatch,
        AuthorityRole::Capability,
        AuthorityRole::Checkpoint,
    ] {
        assert_eq!(
            published.authorities().key_id(role),
            snapshot.authorities().key_id(role)
        );
    }
    Ok(())
}

fn compensated_replay_retains_signer(cancelled: bool) -> TestResult {
    let (
        RecoveryFixture {
            kernel,
            request,
            store,
            calls: invocations,
            original: evidence,
        },
        replacement,
    ) = rotating_fixture("compensated-signing-authority")?;
    let retry = evaluation(&kernel, &evidence.snapshot, &request)?;

    let matching = resolve_required_matching_grants(
        &request.capability,
        &request.tool_name,
        &request.server_id,
        &request.arguments,
        request.model_metadata.as_ref(),
    )?;

    let admission = kernel
        .begin_durable_tool_admission(
            &evidence.snapshot,
            &evidence.verified,
            crate::kernel::receipt_identity::ReceiptTenant::LocalSystem,
            &request,
            &matching,
            0,
        )
        .map_err(|failure| *failure.error)?
        .ok_or("durable admission")?;
    let mut refusal =
        compensation_response((&evidence.snapshot, &evidence.verified), &request, None);
    refusal.cancelled = cancelled;
    let response = kernel.compensate_durable_admission_before_dispatch(
        admission.operation(),
        serde_json::json!({"authority": "receipt-owner"}),
        0,
        None,
        refusal,
    )?;
    drop(admission);
    assert_eq!(response.verdict, Verdict::Deny);
    assert!(response
        .receipt
        .verify_signature_for_subject(&evidence.receipt, &evidence.subject.id())?);
    assert!(matches!(
        (response.receipt.decision.as_ref(), cancelled),
        (Some(Decision::Deny { .. }), false) | (Some(Decision::Cancelled { .. }), true)
    ));
    let original = store.operation();
    assert_eq!(
        original.state(),
        AdmissionOperationState::CompensatedBeforeDispatch
    );
    let receipts_before = kernel.receipt_log().len();
    assert_eq!(response.receipt.signer, evidence.receipt.id());
    rotate_receipt(&kernel, &evidence.snapshot, replacement)?;
    let replay = kernel.evaluate_tool_call_blocking(retry, &request)?;
    assert!(replay
        .receipt
        .verify_signature_for_subject(&evidence.receipt, &evidence.subject.id())?);
    assert_same_receipt(&replay.receipt, &response.receipt);
    assert_eq!(replay.verdict, response.verdict);
    assert_eq!(replay.output, response.output);
    assert_eq!(replay.reason, response.reason);
    assert_eq!(replay.terminal_state, response.terminal_state);
    assert_eq!(store.operation(), original);
    assert_eq!(kernel.receipt_log().len(), receipts_before);
    assert_eq!(invocations.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn compensated_denial_replay_uses_original_signer_without_reinvocation() -> TestResult {
    compensated_replay_retains_signer(false)
}

#[test]
fn compensated_cancellation_replay_uses_original_signer_without_reinvocation() -> TestResult {
    compensated_replay_retains_signer(true)
}

#[test]
fn completed_replay_rejects_changed_arguments_after_signer_rotation() -> TestResult {
    let (
        RecoveryFixture {
            kernel,
            request,
            store,
            calls: invocations,
            original: evidence,
        },
        replacement,
    ) = rotating_fixture("rotated-signer-changed-request")?;
    // An unregistered argument change is fenced before the store. Prepare
    // a separate owner and exact second enrollment to exercise the original
    // operation conflict as well, without authorizing a changed lookup.
    let mut changed = request.clone();
    changed.arguments["value"] = serde_json::json!("changed");
    let rejected = evaluation(&kernel, &evidence.snapshot, &changed)?;
    let mut other = make_kernel(evidence.restart_config);
    let registry = TestAdmissionEnrollment::empty();
    other.set_durable_admission_store(
        store.clone(),
        store.clone(),
        admission_test_fence(),
        registry.clone(),
        registry.clone(),
    )?;
    other.set_budget_store_handle(store.budget_store());
    checking_server(&mut other, &store, &invocations);
    let second_snapshot = other.authority_snapshot();
    let second_verified = other.verify_capability_full_pre_admit(
        &second_snapshot,
        &changed.capability,
        None,
        other.read_authority_time()?.as_secs(),
    )?;
    registry.enroll_local(
        &other,
        second_snapshot.clone(),
        &evidence.policy,
        &changed,
        &second_verified,
        &evidence.subject,
    )?;
    let second = evaluation(&other, &second_snapshot, &changed)?;
    let first = evaluation(&kernel, &evidence.snapshot, &request)?;

    let response = kernel.evaluate_tool_call_blocking(first, &request)?;
    assert!(response
        .receipt
        .verify_signature_for_subject(&evidence.receipt, &evidence.subject.id())?);
    assert_eq!(response.verdict, Verdict::Allow);
    let original = store.operation();
    let receipts_before = kernel.receipt_log().len();
    rotate_receipt(&kernel, &evidence.snapshot, replacement.clone())?;
    rotate_receipt(&other, &second_snapshot, replacement)?;
    let refused = kernel
        .evaluate_tool_call_blocking(rejected, &changed)
        .expect_err("original registry fences changed arguments");
    assert!(
        matches!(
            &refused,
            KernelError::AdmissionRecovery(failure) if matches!(
                failure.as_ref(),
                AdmissionRecoveryError::Store(AdmissionOperationStoreError::Fenced)
            )
        ),
        "{refused:?}"
    );
    assert_eq!(store.operation(), original);
    let other_receipts_before = other.receipt_log().len();
    let error = other
        .evaluate_tool_call_blocking(second, &changed)
        .err()
        .ok_or("changed arguments must refuse replay")?;
    assert!(
        matches!(
            &error,
            KernelError::OperationConflict { operation_id }
                if operation_id == original.binding().operation_id().as_str()
        ),
        "{error:?}"
    );
    assert_eq!(store.operation(), original);
    assert_same_receipt(
        store
            .state
            .lock()
            .map_err(|_| "state lock")?
            .receipt
            .as_ref()
            .ok_or("retained receipt")?,
        &response.receipt,
    );
    assert_eq!(kernel.receipt_log().len(), receipts_before);
    assert_eq!(other.receipt_log().len(), other_receipts_before);
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn completed_replay_requires_retained_request_after_signer_rotation() -> TestResult {
    let (
        RecoveryFixture {
            kernel,
            request,
            store,
            calls: invocations,
            original: evidence,
        },
        replacement,
    ) = rotating_fixture("rotated-signer-missing-request")?;
    let retry = evaluation(&kernel, &evidence.snapshot, &request)?;
    let first = evaluation(&kernel, &evidence.snapshot, &request)?;

    let response = kernel.evaluate_tool_call_blocking(first, &request)?;
    assert!(response
        .receipt
        .verify_signature_for_subject(&evidence.receipt, &evidence.subject.id())?);
    assert_eq!(response.verdict, Verdict::Allow);
    let original = store.operation();
    let receipts_before = kernel.receipt_log().len();
    rotate_receipt(&kernel, &evidence.snapshot, replacement)?;
    store
        .state
        .lock()
        .map_err(|_| "state lock")?
        .retained_request = None;
    let error = kernel
        .evaluate_tool_call_blocking(retry, &request)
        .err()
        .ok_or("missing retained request must refuse replay")?;
    assert!(
        matches!(
            &error,
            KernelError::DurableAdmission(reason)
                if reason == "terminal refusal original request is absent"
        ),
        "{error:?}"
    );
    assert_eq!(store.operation(), original);
    assert_same_receipt(
        store
            .state
            .lock()
            .map_err(|_| "state lock")?
            .receipt
            .as_ref()
            .ok_or("retained receipt")?,
        &response.receipt,
    );
    assert_eq!(kernel.receipt_log().len(), receipts_before);
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn completed_replay_rejects_stale_fence_after_signer_rotation() -> TestResult {
    let (
        RecoveryFixture {
            kernel,
            request,
            store,
            calls: invocations,
            original: evidence,
        },
        replacement,
    ) = rotating_fixture("rotated-signer-stale-fence")?;
    let retry = evaluation(&kernel, &evidence.snapshot, &request)?;
    let first = evaluation(&kernel, &evidence.snapshot, &request)?;

    let response = kernel.evaluate_tool_call_blocking(first, &request)?;
    assert!(response
        .receipt
        .verify_signature_for_subject(&evidence.receipt, &evidence.subject.id())?);
    assert_eq!(response.verdict, Verdict::Allow);
    let original = store.operation();
    let receipts_before = kernel.receipt_log().len();
    rotate_receipt(&kernel, &evidence.snapshot, replacement)?;
    let fence = store.fence.lock().map_err(|_| "fence lock")?.clone();
    store.rotate_fence(StoreMutationFence {
        owner_epoch: fence.owner_epoch + 1,
        ..fence
    });
    let error = kernel
        .evaluate_tool_call_blocking(retry, &request)
        .err()
        .ok_or("stale fence must refuse replay")?;
    assert!(
        matches!(
            &error,
            KernelError::AdmissionRecovery(failure)
                if matches!(
                    failure.as_ref(),
                    AdmissionRecoveryError::Store(AdmissionOperationStoreError::Fenced)
                )
        ),
        "{error:?}"
    );
    assert_eq!(store.operation(), original);
    assert_same_receipt(
        store
            .state
            .lock()
            .map_err(|_| "state lock")?
            .receipt
            .as_ref()
            .ok_or("retained receipt")?,
        &response.receipt,
    );
    assert_eq!(kernel.receipt_log().len(), receipts_before);
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn completed_replay_rejects_failed_lookup_after_signer_rotation() -> TestResult {
    let (
        RecoveryFixture {
            kernel,
            request,
            store,
            calls: invocations,
            original: evidence,
        },
        replacement,
    ) = rotating_fixture("rotated-signer-failed-lookup")?;
    let retry = evaluation(&kernel, &evidence.snapshot, &request)?;
    let first = evaluation(&kernel, &evidence.snapshot, &request)?;

    let response = kernel.evaluate_tool_call_blocking(first, &request)?;
    assert!(response
        .receipt
        .verify_signature_for_subject(&evidence.receipt, &evidence.subject.id())?);
    assert_eq!(response.verdict, Verdict::Allow);
    let original = store.operation();
    let receipts_before = kernel.receipt_log().len();
    rotate_receipt(&kernel, &evidence.snapshot, replacement)?;
    store.fail_next_replay_read.store(true, Ordering::SeqCst);
    let error = kernel
        .evaluate_tool_call_blocking(retry, &request)
        .err()
        .ok_or("failed lookup must refuse replay")?;
    assert!(
        matches!(
            &error,
            KernelError::AdmissionRecovery(failure)
                if matches!(
                    failure.as_ref(),
                    AdmissionRecoveryError::Store(AdmissionOperationStoreError::Unavailable(reason))
                        if reason == "injected replay lookup failure"
                )
        ),
        "{error:?}"
    );
    assert_eq!(store.operation(), original);
    assert_same_receipt(
        store
            .state
            .lock()
            .map_err(|_| "state lock")?
            .receipt
            .as_ref()
            .ok_or("retained receipt")?,
        &response.receipt,
    );
    assert_eq!(kernel.receipt_log().len(), receipts_before);
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn completed_replay_rejects_another_operation_from_lookup() -> TestResult {
    let (
        RecoveryFixture {
            kernel,
            request,
            store,
            calls: invocations,
            original: evidence,
        },
        replacement,
    ) = rotating_fixture("rotated-signer-selector")?;
    let retry = evaluation(&kernel, &evidence.snapshot, &request)?;
    let RecoveryFixture {
        kernel: other_kernel,
        request: other_request,
        store: other_store,
        calls: other_invocations,
        original: other_origin,
    } = super::super::recovery::plain("rotated-signer-other-selector")?;
    let other_owner = evaluation(&other_kernel, &other_origin.snapshot, &other_request)?;
    let first = evaluation(&kernel, &evidence.snapshot, &request)?;

    let response = kernel.evaluate_tool_call_blocking(first, &request)?;
    assert!(response
        .receipt
        .verify_signature_for_subject(&evidence.receipt, &evidence.subject.id())?);
    assert_eq!(response.verdict, Verdict::Allow);
    let original = store.operation();
    let receipts_before = kernel.receipt_log().len();
    let other_response = other_kernel.evaluate_tool_call_blocking(other_owner, &other_request)?;
    assert!(other_response
        .receipt
        .verify_signature_for_subject(&other_origin.receipt, &other_origin.subject.id())?);
    assert_eq!(other_response.verdict, Verdict::Allow);
    let other_operation = other_store.operation();
    let other_receipts_before = other_kernel.receipt_log().len();
    assert_ne!(original.replay_key(), other_operation.replay_key());
    rotate_receipt(&kernel, &evidence.snapshot, replacement)?;
    *store
        .replay_lookup_override
        .lock()
        .map_err(|_| "replay lookup override lock")? = Some(other_operation.clone());
    let error = kernel
        .evaluate_tool_call_blocking(retry, &request)
        .err()
        .ok_or("another operation must refuse replay")?;
    assert!(
        matches!(
            &error,
            KernelError::DurableAdmission(reason)
                if reason == "retained operation does not match its replay selector"
        ),
        "{error:?}"
    );
    assert!(store
        .replay_lookup_override
        .lock()
        .map_err(|_| "replay lookup override lock")?
        .is_none());
    for (actual_store, expected_operation, expected_receipt) in [
        (&store, &original, &response.receipt),
        (&other_store, &other_operation, &other_response.receipt),
    ] {
        assert_eq!(&actual_store.operation(), expected_operation);
        assert_same_receipt(
            actual_store
                .state
                .lock()
                .map_err(|_| "state lock")?
                .receipt
                .as_ref()
                .ok_or("retained receipt")?,
            expected_receipt,
        );
    }
    assert_eq!(kernel.receipt_log().len(), receipts_before);
    assert_eq!(other_kernel.receipt_log().len(), other_receipts_before);
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    assert_eq!(other_invocations.load(Ordering::SeqCst), 1);
    Ok(())
}
