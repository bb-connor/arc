use super::*;

#[path = "recovery/returned_output_guard.rs"]
mod returned_output_guard;

use crate::kernel::admission_coordinator::TestAdmissionEnrollment;
use crate::kernel::authorities::KernelAuthoritySnapshot;
use crate::kernel::evaluation::OriginalEvaluationAuthority;
use crate::kernel::receipt_identity::ReceiptTenant;
use chio_core_types::crypto::AuthorityRole;
use chio_kernel_core::VerifiedCapability;

// Reserve both owners' configuration before issuance. Only the first owner
// enrolls an operation. A restart cannot enroll from the retained request.
pub(super) struct Original {
    pub(super) snapshot: Arc<KernelAuthoritySnapshot>,
    pub(super) verified: VerifiedCapability,
    pub(super) enrollment: Arc<TestAdmissionEnrollment>,
    pub(super) receipt: PublicKey,
    pub(super) subject: PublicKey,
    pub(super) policy: ChioScope,
    pub(super) restart_config: KernelConfig,
}

pub(super) fn evaluation<'a>(
    kernel: &'a ChioKernel,
    snapshot: &'a Arc<KernelAuthoritySnapshot>,
    request: &'a ToolCallRequest,
) -> Result<OriginalEvaluationAuthority<'a>, KernelError> {
    OriginalEvaluationAuthority::for_test_evaluation(
        kernel,
        snapshot,
        request,
        ReceiptTenant::LocalSystem,
    )
}

pub(super) struct RecoveryFixture {
    pub(super) kernel: ChioKernel,
    pub(super) request: ToolCallRequest,
    pub(super) store: Arc<TestAdmissionOperationStore>,
    pub(super) calls: Arc<AtomicU64>,
    pub(super) original: Original,
}

pub(super) fn checking_server(
    kernel: &mut ChioKernel,
    store: &Arc<TestAdmissionOperationStore>,
    calls: &Arc<AtomicU64>,
) {
    kernel.register_tool_server(Box::new(DurableAdmissionCheckingServer {
        id: "durable-server".to_owned(),
        tools: vec!["mutate".to_owned()],
        invocations: calls.clone(),
        store: store.clone(),
    }));
}

pub(super) fn plain(request_id: &str) -> Result<RecoveryFixture, Box<dyn std::error::Error>> {
    enrolled(request_id, make_config(), None, checking_server)
}

pub(super) fn enrolled(
    request_id: &str,
    mut config: KernelConfig,
    quota: Option<u32>,
    install: impl FnOnce(&mut ChioKernel, &Arc<TestAdmissionOperationStore>, &Arc<AtomicU64>),
) -> Result<RecoveryFixture, Box<dyn std::error::Error>> {
    let mut grant = make_grant("durable-server", "mutate");
    grant.max_invocations = quota;
    let policy = make_scope(vec![grant]);
    config.policy_hash = sha256_hex(b"durable-admission-test-policy");
    let issuer = config
        .authorities
        .key_id(AuthorityRole::Capability)
        .ok_or("missing Capability slot")?;
    let receipt = config
        .authorities
        .slot_keys()
        .find_map(|(role, key)| (role == AuthorityRole::Receipt).then(|| key.clone()))
        .ok_or("missing Receipt slot")?;
    assert!(config
        .capability_trust_roots
        .insert(issuer, scope_hash(&policy)?)
        .is_none());
    let mut restart_config = make_config();
    restart_config.authorities = config.authorities.clone();
    restart_config.policy_hash = config.policy_hash.clone();
    restart_config.capability_trust_roots = config.capability_trust_roots.clone();
    let mut kernel = make_kernel(config);
    let snapshot = kernel.authority_snapshot();
    let fence = admission_test_fence();
    let enrollment = TestAdmissionEnrollment::empty();
    let store = Arc::new(TestAdmissionOperationStore::new(
        fence.clone(),
        enrollment.clone(),
    ));
    kernel.set_durable_admission_store(
        store.clone(),
        store.clone(),
        fence,
        enrollment.clone(),
        enrollment.clone(),
    )?;
    kernel.set_budget_store_handle(store.budget_store());
    let calls = Arc::new(AtomicU64::new(0));
    install(&mut kernel, &store, &calls);
    let subject = make_keypair().public_key();
    let capability = kernel.issue_capability(&subject, policy.clone(), 300)?;
    let request = make_request_with_arguments(
        request_id,
        &capability,
        "mutate",
        "durable-server",
        serde_json::json!({"record": "ledger-7", "value": "settled"}),
    );
    let verified = kernel.verify_capability_full_pre_admit(
        &snapshot,
        &request.capability,
        None,
        kernel.read_authority_time()?.as_secs(),
    )?;
    enrollment.enroll_local(
        &kernel,
        snapshot.clone(),
        &policy,
        &request,
        &verified,
        &subject,
    )?;
    let original = Original {
        snapshot,
        verified,
        enrollment,
        receipt,
        subject,
        policy,
        restart_config,
    };
    Ok(RecoveryFixture {
        kernel,
        request,
        store,
        calls,
        original,
    })
}

fn competing_owner(
    original: &Original,
    request: &ToolCallRequest,
    store: &Arc<TestAdmissionOperationStore>,
    invocations: &Arc<AtomicU64>,
) -> (
    ChioKernel,
    Arc<KernelAuthoritySnapshot>,
    Arc<TestAdmissionEnrollment>,
) {
    let mut config = make_config();
    config.authorities = original.restart_config.authorities.clone();
    config.policy_hash = original.restart_config.policy_hash.clone();
    config.capability_trust_roots = original.restart_config.capability_trust_roots.clone();
    let mut other = make_kernel(config);
    let registry = TestAdmissionEnrollment::empty();
    other
        .set_durable_admission_store(
            store.clone(),
            store.clone(),
            admission_test_fence(),
            registry.clone(),
            registry.clone(),
        )
        .expect("conflict registry");
    other.set_budget_store_handle(store.budget_store());
    checking_server(&mut other, store, invocations);
    let other_snapshot = other.authority_snapshot();
    let verified = other
        .verify_capability_full_pre_admit(
            &other_snapshot,
            &request.capability,
            None,
            other
                .read_authority_time()
                .expect("authority time")
                .as_secs(),
        )
        .expect("verify second request");
    registry
        .enroll_local(
            &other,
            other_snapshot.clone(),
            &original.policy,
            request,
            &verified,
            &original.subject,
        )
        .expect("second exact enrollment");
    (other, other_snapshot, registry)
}

// Require the same independently retained pair when checking the original
// operation before startup or owner rotation. Historical evidence alone
// cannot grant permission to finalize or dispatch.
fn assert_original_pair(
    enrollment: &TestAdmissionEnrollment,
    snapshot: &KernelAuthoritySnapshot,
    operation: &AdmissionOperationV1,
    request: &ToolCallRequest,
) {
    use crate::admission_operation::{
        AdmissionAuthorityUse::{Fresh, Historical},
        OriginalAdmissionAuthorities,
    };
    use crate::OriginalToolRecoveries;

    let binding = operation.binding();
    let authority = OriginalAdmissionAuthorities::resolve(enrollment, binding, Historical)
        .expect("independent original signing roles");
    let recovery = OriginalToolRecoveries::resolve(enrollment, binding, Historical)
        .expect("independent original tool attempt");
    assert!(snapshot.matches_active_key(AuthorityRole::Receipt, authority.receipt_key()));
    assert!(snapshot.matches_active_key(AuthorityRole::Dispatch, authority.dispatch_key()));
    assert!(matches!(
        authority.require_binding(binding, Fresh),
        Err(AdmissionOperationStoreError::Fenced)
    ));
    recovery
        .require_original_historical(binding, request, &authority)
        .expect("original snapshot, signed request and verifier must agree");
}

#[test]
fn top_level_durable_admission_commits_before_dispatch_and_blocks_replay() {
    let RecoveryFixture {
        kernel,
        request,
        store,
        calls: invocations,
        original,
    } = plain("durable-top-level").expect("independent plain admission");

    let mut conflict = request.clone();
    conflict.arguments = serde_json::json!({"record": "ledger-7", "value": "reopened"});
    // The first registry must fence changed arguments. Independently enroll
    // a second binding so the original store conflict is still exercised.
    let changed = evaluation(&kernel, &original.snapshot, &conflict).expect("changed arguments");
    // Independently prepare the same challenger twice. Only the first
    // capture happens before dispatch. The second must fail after the row
    // exists even with the right issuer, request and an unused registry.
    let (other, other_snapshot, registry) =
        competing_owner(&original, &conflict, &store, &invocations);
    let (late, _, late_registry) = competing_owner(&original, &conflict, &store, &invocations);
    let mut wrong = conflict.clone();
    wrong.agent_id = make_keypair().public_key().id().to_hex();
    assert!(matches!(
        registry.retain_competing_attempt(&other, &wrong),
        Err(AdmissionOperationStoreError::Fenced)
    ));
    registry
        .retain_competing_attempt(&other, &conflict)
        .expect("retain competing authority before either admission");
    assert!(!store.has_operation());
    let separate = evaluation(&other, &other_snapshot, &conflict).expect("separate evaluation");
    let first = evaluation(&kernel, &original.snapshot, &request).expect("original evaluation");
    let retry = evaluation(&kernel, &original.snapshot, &request).expect("original evaluation");
    let response = kernel
        .evaluate_tool_call_blocking(first, &request)
        .expect("first durable dispatch");
    assert_eq!(response.verdict, Verdict::Allow);
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::Completed
    );
    assert_eq!(invocations.load(Ordering::SeqCst), 1);

    assert!(response
        .receipt
        .verify_signature_for_subject(&original.receipt, &original.subject.id())
        .expect("verify original receipt"));
    let replay = kernel
        .evaluate_tool_call_blocking(retry, &request)
        .expect("exact replay delivery");
    assert_eq!(replay.verdict, Verdict::Allow);
    assert_eq!(replay.receipt.id, response.receipt.id);
    assert_eq!(replay.output, response.output);
    assert_eq!(invocations.load(Ordering::SeqCst), 1);

    let operation = store.operation();
    assert!(matches!(
        late_registry.retain_competing_attempt(&late, &conflict),
        Err(AdmissionOperationStoreError::Fenced)
    ));
    assert_eq!(store.operation(), operation);
    let receipts = kernel.receipt_log().len();
    let refused = kernel
        .evaluate_tool_call_blocking(changed, &conflict)
        .expect_err("unregistered binding");
    assert!(
        matches!(
            &refused,
            KernelError::AdmissionRecovery(failure) if matches!(
                failure.as_ref(),
                crate::admission_operation::AdmissionRecoveryError::Store(
                    AdmissionOperationStoreError::Fenced
                )
            )
        ),
        "{refused:?}"
    );
    assert_eq!(store.operation(), operation);
    let other_receipts = other.receipt_log().len();
    let conflict = other
        .evaluate_tool_call_blocking(separate, &conflict)
        .expect_err("conflicting replay must not mint another receipt");
    assert!(
        matches!(&conflict, KernelError::OperationConflict { operation_id } if operation_id == operation.binding().operation_id().as_str()),
        "{conflict:?}"
    );
    assert_eq!(store.operation(), operation);
    assert_eq!(kernel.receipt_log().len(), receipts);
    assert_eq!(other.receipt_log().len(), other_receipts);
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
}

#[test]
fn durable_completion_projects_the_canonical_receipt_idempotently() {
    let RecoveryFixture {
        mut kernel,
        request,
        store: _,
        calls: invocations,
        original,
    } = plain("durable-receipt-projection").expect("independent plain admission");
    let projection = AdmissionReceiptProjectionStore::default();
    kernel
        .set_receipt_store(Box::new(projection.clone()))
        .expect("receipt projection store");

    let first = evaluation(&kernel, &original.snapshot, &request).expect("original evaluation");
    let retry = evaluation(&kernel, &original.snapshot, &request).expect("original evaluation");
    let response = kernel
        .evaluate_tool_call_blocking(first, &request)
        .expect("durable receipt projection");
    assert_same_receipt(
        projection.receipt().as_ref().expect("projected receipt"),
        &response.receipt,
    );
    assert_eq!(projection.successful_appends(), 1);

    let replay = kernel
        .evaluate_tool_call_blocking(retry, &request)
        .expect("idempotent durable receipt projection replay");
    assert_same_receipt(&replay.receipt, &response.receipt);
    assert_eq!(projection.successful_appends(), 1);
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
}

#[test]
fn completed_replay_heals_a_failed_receipt_projection_without_redispatch() {
    let RecoveryFixture {
        mut kernel,
        request,
        store,
        calls: invocations,
        original,
    } = plain("durable-receipt-projection-recovery").expect("independent plain admission");
    let projection = AdmissionReceiptProjectionStore::default();
    projection.fail_next_append();
    kernel
        .set_receipt_store(Box::new(projection.clone()))
        .expect("receipt projection store");

    let first = evaluation(&kernel, &original.snapshot, &request).expect("original evaluation");
    let retry = evaluation(&kernel, &original.snapshot, &request).expect("original evaluation");
    let error = kernel
        .evaluate_tool_call_blocking(first, &request)
        .expect_err("receipt projection failure must fail closed");
    assert!(error
        .to_string()
        .contains("injected admission receipt projection failure"));
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::Completed
    );
    assert!(projection.receipt().is_none());
    assert_eq!(invocations.load(Ordering::SeqCst), 1);

    let replay = kernel
        .evaluate_tool_call_blocking(retry, &request)
        .expect("completed replay must heal receipt projection");
    assert_same_receipt(
        projection.receipt().as_ref().expect("healed receipt"),
        &replay.receipt,
    );
    assert_eq!(projection.successful_appends(), 1);
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
}

#[test]
fn completed_federated_replay_remains_closed_until_cosign_succeeds(
) -> Result<(), Box<dyn std::error::Error>> {
    let fixture = super::federation_context::cosign_retry_fixture()?;
    assert!(matches!(
        fixture.evaluate(),
        Err(KernelError::Internal(reason)) if reason.contains("bilateral co-sign failed")
    ));
    let completed = fixture.store.operation();
    assert_eq!(completed.state(), AdmissionOperationState::Completed);
    assert_eq!(fixture.invocations.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.cosigns.load(Ordering::SeqCst), 1);

    assert!(matches!(
        fixture.evaluate(),
        Err(KernelError::Internal(reason)) if reason.contains("bilateral co-sign failed")
    ));
    assert_eq!(fixture.store.operation(), completed);
    assert_eq!(fixture.invocations.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.cosigns.load(Ordering::SeqCst), 2);
    Ok(())
}

#[test]
fn admission_receipt_reconciliation_heals_a_crash_gap_before_serving() {
    let RecoveryFixture {
        kernel,
        request,
        store,
        calls: invocations,
        original,
    } = plain("durable-receipt-startup-recovery").expect("independent plain admission");
    let mut recovered_kernel = make_kernel(original.restart_config);
    let projection = AdmissionReceiptProjectionStore::default();
    recovered_kernel
        .set_receipt_store(Box::new(projection.clone()))
        .expect("receipt projection store");
    recovered_kernel
        .set_durable_admission_store(
            store.clone(),
            store.clone(),
            admission_test_fence(),
            original.enrollment.clone(),
            original.enrollment.clone(),
        )
        .expect("qualified admission store");
    recovered_kernel.set_budget_store_handle(store.budget_store());

    let first = evaluation(&kernel, &original.snapshot, &request).expect("original evaluation");
    let completed = kernel
        .evaluate_tool_call_blocking(first, &request)
        .expect("canonical admission completion");

    assert_original_pair(
        &original.enrollment,
        &original.snapshot,
        &store.operation(),
        &request,
    );
    assert_eq!(
        recovered_kernel
            .reconcile_durable_admission_receipt_projections()
            .expect("startup receipt reconciliation"),
        1
    );
    let reconciled = projection.receipt().expect("reconciled receipt");
    assert_same_receipt(&reconciled, &completed.receipt);
    assert!(reconciled
        .verify_signature_for_subject(&original.receipt, &original.subject.id())
        .expect("reconciled receipt keeps the original signer and subject"));
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
}

#[test]
fn failed_tool_return_persistence_terminalizes_unknown_and_blocks_redispatch() {
    let RecoveryFixture {
        kernel,
        request,
        store,
        calls: invocations,
        original,
    } = plain("durable-return-write-failure").expect("independent plain admission");
    let incident = super::unknown_incident_assertions::IncidentOrigin::from_verified(
        &original.snapshot,
        &original.verified,
        &request,
    );
    let first = evaluation(&kernel, &original.snapshot, &request).expect("original evaluation");
    let retry = evaluation(&kernel, &original.snapshot, &request).expect("original evaluation");
    store.fail_next_outcome_write();

    let response = kernel
        .evaluate_tool_call_blocking(first, &request)
        .expect("unrecordable return persists its original terminal refusal");
    assert_eq!(
        response.reason.as_deref(),
        Some("dispatch outcome is unknown after durable_return: CHIO-KERNEL-DURABLE-ADMISSION")
    );
    let retained = assert_original_unknown_incident(
        &incident,
        &store,
        &request,
        &unknown_after("durable_return", "CHIO-KERNEL-DURABLE-ADMISSION"),
    );
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    let usage = store
        .budget
        .get_usage(&request.capability.id, 0)
        .expect("committed quota remains readable")
        .expect("committed quota remains retained");
    assert_eq!(
        usage.invocation_count, 1,
        "unknown return cannot refund an effect"
    );
    assert!(store
        .state
        .lock()
        .expect("outcome state")
        .raw_outcome
        .is_none());
    assert_unknown_replay(&incident, Ok(response), &retained, &store);
    assert_eq!(kernel.receipt_log().len(), 1);

    assert_unknown_replay(
        &incident,
        kernel.evaluate_tool_call_blocking(retry, &request),
        &retained,
        &store,
    );
    assert_eq!(kernel.receipt_log().len(), 1);
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    assert_eq!(
        store.operation(),
        retained,
        "replay keeps the exact original incident"
    );
}

#[test]
fn failed_terminal_projection_retains_finalizing_operation_and_blocks_redispatch() {
    let RecoveryFixture {
        kernel,
        request,
        store,
        calls: invocations,
        original,
    } = plain("durable-terminal-projection-failure").expect("independent plain admission");
    let first = evaluation(&kernel, &original.snapshot, &request).expect("original evaluation");
    let retry = evaluation(&kernel, &original.snapshot, &request).expect("original evaluation");
    store.fail_next_terminal_projection();

    let error = kernel
        .evaluate_tool_call_blocking(first, &request)
        .expect_err("terminal projection failure must fail closed");
    assert_eq!(error.report().code, "CHIO-KERNEL-RECEIPT-PERSISTENCE");
    assert!(matches!(
        &error,
        KernelError::ReceiptPersistence(ReceiptStoreError::Conflict(reason))
            if reason == "injected terminal projection failure"
    ));
    let source = std::error::Error::source(&error).expect("native receipt-store error");
    assert!(matches!(
        source.downcast_ref::<ReceiptStoreError>(),
        Some(ReceiptStoreError::Conflict(reason))
            if reason == "injected terminal projection failure"
    ));
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::Finalizing
    );
    assert_eq!(invocations.load(Ordering::SeqCst), 1);

    let replay = kernel
        .evaluate_tool_call_blocking(retry, &request)
        .expect("retained finalization must recover delivery");
    assert_eq!(replay.verdict, Verdict::Allow);
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::Completed
    );
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
}

#[test]
fn finalization_recovers_before_evaluation_creation() {
    assert_finalization_crash_recovers(
        "durable-evaluation-begin-failure",
        TestAdmissionOperationStore::fail_next_evaluation_begin,
        "injected evaluation begin failure",
        (None, Some(1)),
    );
}

#[test]
fn finalization_recovers_after_frozen_evaluation_creation() {
    assert_finalization_crash_recovers(
        "durable-evaluation-stage-failure",
        TestAdmissionOperationStore::fail_next_evaluation_stage,
        "injected evaluation stage failure",
        (Some(1), Some(1)),
    );
}

#[test]
fn finalization_recovers_after_pure_result_staging() {
    assert_finalization_crash_recovers(
        "durable-evaluation-finalization-failure",
        TestAdmissionOperationStore::fail_next_evaluation_finalization,
        "injected evaluation finalization failure",
        (Some(2), Some(1)),
    );
}

#[test]
fn finalization_recovers_after_store_owner_rotation() {
    let RecoveryFixture {
        kernel,
        request,
        store,
        calls: invocations,
        original,
    } = plain("durable-owner-rotation-recovery").expect("independent plain admission");
    let rotated_fence = StoreMutationFence {
        store_uuid: admission_test_fence().store_uuid,
        lease_id: "test-admission-lease-2".to_owned(),
        owner_epoch: 2,
    };
    let mut recovered_kernel = make_kernel(original.restart_config);
    recovered_kernel
        .set_durable_admission_store(
            store.clone(),
            store.clone(),
            rotated_fence.clone(),
            original.enrollment.clone(),
            original.enrollment.clone(),
        )
        .expect("rotated qualified admission store");
    recovered_kernel.set_budget_store_handle(store.budget_store());
    checking_server(&mut recovered_kernel, &store, &invocations);

    let second_snapshot = recovered_kernel.authority_snapshot();
    let second =
        evaluation(&recovered_kernel, &second_snapshot, &request).expect("new owner selection");
    let first = evaluation(&kernel, &original.snapshot, &request).expect("original evaluation");
    store.fail_next_evaluation_begin();

    kernel
        .evaluate_tool_call_blocking(first, &request)
        .expect_err("injected finalization crash must fail closed");
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::Finalizing
    );
    assert_eq!(invocations.load(Ordering::SeqCst), 1);

    assert_original_pair(
        &original.enrollment,
        &original.snapshot,
        &store.operation(),
        &request,
    );
    store.rotate_fence(rotated_fence);
    let recovered = recovered_kernel
        .evaluate_tool_call_blocking(second, &request)
        .expect("new serving owner must finish retained finalization");
    assert_original_pair(
        &original.enrollment,
        &original.snapshot,
        &store.operation(),
        &request,
    );
    assert_eq!(recovered.verdict, Verdict::Allow);
    assert!(recovered
        .receipt
        .verify_signature_for_subject(&original.receipt, &original.subject.id())
        .expect("verify retained receipt"));
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::Completed
    );
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
}
