//! Adversarial coordinator callbacks, not SQLite source or commit qualification.
use super::*;
use crate::kernel::evaluation::EvaluationAuthority;
use crate::admission_operation::dpop_claim::*;
use crate::admission_operation::{AdmissionDigest, AdmissionRecoveryLease};
use crate::dpop::authority::DpopReplayAuthority;
use crate::kernel::authorities::KernelAuthoritySnapshot;
use std::sync::{Arc, Mutex};

#[path = "dpop_acquisition/callbacks.rs"]
mod callbacks;
#[path = "dpop_acquisition/fixture.rs"]
mod fixture;
use callbacks::Mode;
pub(super) use callbacks::TestDpop;
pub(super) use fixture::read_only_profile_fixture;
use fixture::*;
pub(in crate::kernel::tests) use fixture::{
    fixture_authority, install_enrolled_fixture_authority, install_fixture_authority,
};

pub(super) fn selected_profile_fixture() -> (
    ChioKernel,
    ToolCallRequest,
    Arc<TestAdmissionOperationStore>,
    Arc<AtomicU64>,
) {
    fixture(Mode::Normal)
}

impl TestAdmissionOperationStore {
    pub(in crate::kernel::tests) fn dpop_history(&self) -> Vec<DpopReplayClaimHistoryV1> {
        self.dpop_recovery
            .0
            .lock()
            .expect("DPoP state")
            .history
            .clone()
    }
}

pub(in crate::kernel::tests) fn claim(
    kernel: &ChioKernel,
    request: &ToolCallRequest,
) -> DurableToolAdmission {
    let snapshot = kernel.authority_snapshot();
    let mut admission = begin(kernel, &snapshot, request);
    let prepared = kernel
        .prepare_dispatch_credentials(
            &snapshot,
            request,
            &request.capability,
            true,
            current_unix_timestamp(),
            false,
        )
        .expect("DPoP preparation");
    kernel
        .claim_prepared_dpop(&prepared, &mut admission, 0, current_unix_timestamp_ms())
        .expect("operation-owned DPoP claim");
    admission
}

#[test]
fn dpop_configuration_and_reservation_cannot_bypass_durable_custody() {
    let (kernel, request, store, _) = fixture(Mode::Normal);
    let domain = kernel.dpop_authority.clone().expect("configured domain");
    let mut no_runtime = make_kernel(make_config());
    assert!(no_runtime
        .set_operation_owned_dpop_authority(domain)
        .is_err());
    assert!(no_runtime.dpop_authority.is_none());
    assert!(matches!(
        no_runtime.verify_required_dpop_preview(&request, &request.capability),
        Err(KernelError::Dpop(crate::dpop::DpopError::MissingAuthority))
    ));
    let snapshot = kernel.authority_snapshot();
    let prepared = kernel
        .prepare_dispatch_credentials(
            &snapshot,
            &request,
            &request.capability,
            true,
            current_unix_timestamp(),
            false,
        )
        .expect("proof preparation is not a reservation");
    assert!(prepared.reserve().is_err());
    assert!(kernel
        .reserve_admitted_dispatch_credentials(
            &snapshot,
            &request,
            true,
            current_unix_timestamp(),
            None,
            0,
        )
        .is_err());
    assert!(store
        .dpop_recovery
        .0
        .lock()
        .expect("state")
        .history
        .is_empty());
}

#[test]
fn dispatch_deadline_keeps_the_original_dpop_window() {
    let (kernel, request, _, _) = fixture(Mode::Normal);
    let proof = request.dpop_proof.as_ref().expect("original proof");
    let deadline = (proof.body.issued_at + 300 + 1) * 1000;
    let snapshot = kernel.authority_snapshot();
    let prepared = kernel
        .prepare_dispatch_credentials(
            &snapshot,
            &request,
            &request.capability,
            true,
            current_unix_timestamp(),
            false,
        )
        .expect("verified original credentials");
    assert_eq!(
        prepared.valid_until_unix_ms(None).expect("deadline"),
        deadline
    );
    let _clock = chio_test_support::clock::scope_unix_secs(proof.body.issued_at + 5);
    assert_eq!(
        prepared
            .refresh()
            .expect("still valid")
            .valid_until_unix_ms(None)
            .expect("deadline"),
        deadline
    );
}

#[test]
fn lost_claim_and_history_acknowledgements_require_fresh_recovery() {
    let (kernel, request, store, calls) = fixture(Mode::LostAckAndHistoryPanic);
    let snapshot = kernel.authority_snapshot();
    let mut admission = begin(&kernel, &snapshot, &request);
    let original = admission.operation().clone();
    let decision = kernel.run_pre_budget_admission(
        &snapshot,
        &request,
        None,
        None,
        current_unix_timestamp(),
        current_unix_timestamp_ms(),
        0,
        true,
        Some(&mut admission),
    );
    assert!(!decision.allowed);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        admission.operation(),
        &original,
        "no acknowledgement may invent a successor"
    );
    let current = store.operation();
    assert!(current.version() > original.version());
    assert_eq!(
        store.dpop_recovery.0.lock().expect("state").history[0].disposition,
        DpopReplayClaimDisposition::ReservedBeforeDispatch
    );
    kernel
        .release_operation_owned_dpop_before_dispatch(Some(&current))
        .expect("fresh recovery owns the confirmed version");
    assert_eq!(
        store.dpop_recovery.0.lock().expect("state").history[0].disposition,
        DpopReplayClaimDisposition::ReleasedBeforeDispatch
    );
}

#[test]
fn foreign_prepared_kernel_cannot_claim_another_kernels_dpop_operation() {
    let agent = make_keypair();
    let (kernel, request, store, _) = fixture_with_agent(Mode::Normal, &agent);
    let (other, other_request, other_store, _) = fixture_with_agent(Mode::Normal, &agent);
    assert_eq!(request.capability.subject, agent.public_key().id());
    assert_eq!(other_request.capability.subject, request.capability.subject);
    assert_ne!(other_request.capability.issuer, request.capability.issuer);
    assert!(!Arc::ptr_eq(&store, &other_store));
    let other_snapshot = other.authority_snapshot();
    let prepared = other
        .prepare_dispatch_credentials(
            &other_snapshot,
            &request,
            &request.capability,
            true,
            current_unix_timestamp(),
            false,
        )
        .expect("same independently configured domain verifies the proof");
    let snapshot = kernel.authority_snapshot();
    let mut admission = begin(&kernel, &snapshot, &request);
    let original = admission.operation().clone();
    assert!(matches!(
        kernel.claim_prepared_dpop(&prepared, &mut admission, 0, current_unix_timestamp_ms()),
        Err(KernelError::DurableAdmission(reason)) if reason == "prepared credentials belong to a different kernel"
    ));
    assert!(other_store.dpop_history().is_empty());
    assert_eq!(admission.operation(), &original);
    assert!(store
        .dpop_recovery
        .0
        .lock()
        .expect("state")
        .history
        .is_empty());
}

fn begin(
    kernel: &ChioKernel,
    snapshot: &KernelAuthoritySnapshot,
    request: &ToolCallRequest,
) -> DurableToolAdmission {
    let now = kernel.read_authority_time().expect("authority time");
    let verified = kernel
        .verify_capability_full_pre_admit(snapshot, &request.capability, None, now.as_secs())
        .expect("verified original capability");
    assert!(verified.matches_verified_token_body(&request.capability));
    let matching = resolve_required_matching_grants(
        &request.capability,
        &request.tool_name,
        &request.server_id,
        &request.arguments,
        request.model_metadata.as_ref(),
    )
    .expect("grants");
    kernel
        .begin_durable_tool_admission(
            snapshot,
            &verified,
            crate::kernel::receipt_identity::ReceiptTenant::LocalSystem,
            request,
            &matching,
            now.get(),
        )
        .expect("begin")
        .expect("durable")
}

#[test]
fn dpop_claim_failures_preserve_the_confirmed_operation_for_cleanup() {
    for mode in [
        Mode::Normal,
        Mode::NoOp,
        Mode::LostAck,
        Mode::Panic,
        Mode::WrongReference,
        Mode::WrongSuccessor,
        Mode::HistoryPanic,
    ] {
        let (kernel, request, store, calls) = fixture(mode);
        let snapshot = kernel.authority_snapshot();
        let mut admission = begin(&kernel, &snapshot, &request);
        let original = admission.operation().clone();
        let decision = kernel.run_pre_budget_admission(
            &snapshot,
            &request,
            None,
            None,
            current_unix_timestamp(),
            current_unix_timestamp_ms(),
            0,
            true,
            Some(&mut admission),
        );
        assert_eq!(
            decision.allowed,
            matches!(mode, Mode::Normal),
            "{mode:?}: {:?}",
            decision.reason
        );
        assert_eq!(admission.operation(), &store.operation(), "{mode:?}");
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        if matches!(mode, Mode::NoOp) {
            assert_eq!(admission.operation(), &original);
        } else {
            assert!(admission.operation().version() > original.version());
            kernel
                .release_operation_owned_dpop_before_dispatch(Some(admission.operation()))
                .expect("exact cleanup");
            assert_eq!(
                store.dpop_recovery.0.lock().expect("state").history[0].disposition,
                DpopReplayClaimDisposition::ReleasedBeforeDispatch
            );
        }
    }
}

#[test]
fn dpop_reservation_requires_the_original_prepared_request_and_grant() {
    let (kernel, request, store, _) = fixture(Mode::Normal);
    let snapshot = kernel.authority_snapshot();
    let mut admission = begin(&kernel, &snapshot, &request);
    assert!(
        kernel
            .run_pre_budget_admission(
                &snapshot,
                &request,
                None,
                None,
                current_unix_timestamp(),
                current_unix_timestamp_ms(),
                0,
                true,
                Some(&mut admission)
            )
            .allowed
    );
    for substitute in ["arguments", "grant"] {
        let mut changed = request.clone();
        if substitute == "arguments" {
            changed.arguments = serde_json::json!({"replacement": true});
        }
        let result = kernel.reserve_admitted_dispatch_credentials(
            &snapshot,
            &changed,
            true,
            current_unix_timestamp(),
            Some(&admission),
            usize::from(substitute == "grant"),
        );
        assert!(result.is_err(), "{substitute}");
        assert_eq!(
            store.dpop_recovery.0.lock().expect("state").history[0].disposition,
            DpopReplayClaimDisposition::ReservedBeforeDispatch
        );
    }
    let reservation = kernel
        .reserve_admitted_dispatch_credentials(
            &snapshot,
            &request,
            true,
            current_unix_timestamp(),
            Some(&admission),
            0,
        )
        .expect("exact prepared owner");
    drop(reservation);
    assert_eq!(
        store.dpop_recovery.0.lock().expect("state").history[0].disposition,
        DpopReplayClaimDisposition::ReleasedBeforeDispatch
    );
}

#[test]
fn dpop_cleanup_requires_a_confirmed_exact_release() {
    let (kernel, request, store, _) = fixture(Mode::Normal);
    let snapshot = kernel.authority_snapshot();
    let mut admission = begin(&kernel, &snapshot, &request);
    assert!(
        kernel
            .run_pre_budget_admission(
                &snapshot,
                &request,
                None,
                None,
                current_unix_timestamp(),
                current_unix_timestamp_ms(),
                0,
                true,
                Some(&mut admission)
            )
            .allowed
    );
    store.dpop_recovery.0.lock().expect("state").release_noop = true;
    assert!(kernel
        .release_operation_owned_dpop_before_dispatch(Some(admission.operation()))
        .is_err());
    assert_eq!(
        store.dpop_recovery.0.lock().expect("state").history[0].disposition,
        DpopReplayClaimDisposition::ReservedBeforeDispatch
    );
    store.dpop_recovery.0.lock().expect("state").release_noop = false;
    kernel
        .release_operation_owned_dpop_before_dispatch(Some(admission.operation()))
        .expect("retry confirms release");
}

#[test]
fn dropping_an_old_reservation_cannot_release_its_successor_episode() {
    let (kernel, request, store, _) = fixture(Mode::Normal);
    let snapshot = kernel.authority_snapshot();
    let mut admission = begin(&kernel, &snapshot, &request);
    assert!(
        kernel
            .run_pre_budget_admission(
                &snapshot,
                &request,
                None,
                None,
                current_unix_timestamp(),
                current_unix_timestamp_ms(),
                0,
                true,
                Some(&mut admission)
            )
            .allowed
    );
    let first = kernel
        .reserve_admitted_dispatch_credentials(
            &snapshot,
            &request,
            true,
            current_unix_timestamp(),
            Some(&admission),
            0,
        )
        .expect("first owner");
    kernel
        .release_operation_owned_dpop_before_dispatch(Some(admission.operation()))
        .expect("first release");
    assert!(
        kernel
            .run_pre_budget_admission(
                &snapshot,
                &request,
                None,
                None,
                current_unix_timestamp(),
                current_unix_timestamp_ms(),
                0,
                true,
                Some(&mut admission)
            )
            .allowed
    );
    drop(first);
    let state = store.dpop_recovery.0.lock().expect("state");
    assert_eq!(state.history.len(), 2);
    assert_eq!(
        state.history[0].disposition,
        DpopReplayClaimDisposition::ReleasedBeforeDispatch
    );
    assert_eq!(
        state.history[1].disposition,
        DpopReplayClaimDisposition::ReservedBeforeDispatch
    );
}

#[test]
fn nested_flow_uses_operation_owned_dpop_acquisition() {
    let (kernel, request, store, calls) = fixture(Mode::Normal);
    let session = kernel
        .open_session("dpop-parent".into(), vec![])
        .expect("session");
    kernel.activate_session(&session).expect("active session");
    let parent = make_operation_context(&session, "parent-request", "dpop-parent");
    kernel
        .begin_session_request(&parent, OperationKind::ToolCall, true)
        .expect("parent");
    let response = kernel
        .evaluate_tool_call_with_nested_flow_client(
            EvaluationAuthority::local(&kernel.authority_snapshot()),
            &parent,
            &request,
            &mut NoopNestedFlowClient,
            None,
        )
        .expect("nested evaluation");
    assert_eq!(response.verdict, Verdict::Allow, "{:?}", response.reason);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        store.dpop_recovery.0.lock().expect("state").history.len(),
        1
    );
}
