//! Emergency stop and resume tests.

use super::*;
use crate::kernel::authorities::KernelAuthoritySnapshot;

fn kernel_with_echo() -> (ChioKernel, Keypair, ChioScope) {
    let mut kernel = make_kernel(make_config());
    kernel.register_tool_server(Box::new(EchoServer::new("srv-a", vec!["read_file"])));
    let agent_kp = make_keypair();
    let scope = make_scope(vec![make_grant("srv-a", "read_file")]);
    (kernel, agent_kp, scope)
}

// The echo fixture owns the one-grant policy before local issuance. Keep
// that same selection for each request, including workers crossing a stop.
fn local_echo_capability(
    kernel: &ChioKernel,
    agent: &Keypair,
    scope: ChioScope,
) -> (Arc<KernelAuthoritySnapshot>, CapabilityToken) {
    set_capability_trust_root_for_scope(kernel, &scope);
    let snapshot = kernel.authority_snapshot();
    let capability = make_capability(kernel, agent, scope, 300);
    assert_eq!(capability.subject, agent.public_key().id());
    (snapshot, capability)
}

fn local_echo_authority<'a>(
    kernel: &'a ChioKernel,
    snapshot: &'a Arc<KernelAuthoritySnapshot>,
    request: &'a ToolCallRequest,
) -> OriginalEvaluationAuthority<'a> {
    OriginalEvaluationAuthority::for_test_evaluation(
        kernel,
        snapshot,
        request,
        crate::kernel::receipt_identity::ReceiptTenant::LocalSystem,
    )
    .expect("enroll the original local echo request")
}

#[test]
fn emergency_stop_forces_deny_on_next_evaluate() {
    let (kernel, agent_kp, scope) = kernel_with_echo();
    let (snapshot, cap) = local_echo_capability(&kernel, &agent_kp, scope);
    let request = make_request("req-allow", &cap, "read_file", "srv-a");
    let denied = make_request("req-deny", &cap, "read_file", "srv-a");
    let first = local_echo_authority(&kernel, &snapshot, &request);
    let next = local_echo_authority(&kernel, &snapshot, &denied);

    // With the kill switch disengaged, a valid capability and guard
    // pipeline should allow.
    let response = kernel.evaluate_tool_call_blocking(first, &request).unwrap();
    assert_eq!(response.verdict, Verdict::Allow);

    // Engage the kill switch. Every subsequent evaluation must deny.
    kernel.emergency_stop("operator halted").unwrap();
    assert!(kernel.is_emergency_stopped());

    let response = kernel.evaluate_tool_call_blocking(next, &denied).unwrap();
    assert_eq!(response.verdict, Verdict::Deny);
    let reason = response.reason.as_deref().unwrap_or("");
    assert_eq!(reason, EMERGENCY_STOP_DENY_REASON);
    assert_eq!(
        response
            .receipt
            .metadata
            .as_ref()
            .and_then(|metadata| metadata.pointer("/chio_runtime/identity_disposition"))
            .and_then(serde_json::Value::as_str),
        Some("reusable")
    );
    assert_eq!(
        response
            .receipt
            .metadata
            .as_ref()
            .and_then(|metadata| metadata.pointer("/chio_runtime/retryable_after_resume")),
        Some(&serde_json::Value::Bool(true))
    );
}

#[test]
fn emergency_stop_reason_wins_before_federation_negotiation() {
    let (kernel, agent_kp, scope) = kernel_with_echo();
    let cap = make_capability(&kernel, &agent_kp, scope, 300);

    kernel.emergency_stop("operator halted").unwrap();

    let mut denied = make_request("req-stopped-fed", &cap, "read_file", "srv-a");
    denied.federated_origin_kernel_id = Some("kernel.unpinned".to_string());
    let response = kernel.evaluate_tool_call_blocking(&denied).unwrap();

    assert_eq!(response.verdict, Verdict::Deny);
    assert_eq!(response.reason.as_deref(), Some(EMERGENCY_STOP_DENY_REASON));
}

#[test]
fn emergency_status_exposes_since_and_reason() {
    let (kernel, _, _) = kernel_with_echo();
    assert!(!kernel.is_emergency_stopped());
    assert!(kernel.emergency_stopped_since().is_none());
    assert!(kernel.emergency_stop_reason().is_none());

    kernel.emergency_stop("compromised agent detected").unwrap();
    assert!(kernel.is_emergency_stopped());
    assert!(kernel.emergency_stopped_since().is_some());
    assert_eq!(
        kernel.emergency_stop_reason().as_deref(),
        Some("compromised agent detected")
    );

    kernel.emergency_resume().unwrap();
    assert!(!kernel.is_emergency_stopped());
    assert!(kernel.emergency_stopped_since().is_none());
    assert!(kernel.emergency_stop_reason().is_none());
}

#[test]
fn emergency_stop_then_resume_restores_allow_path() {
    let (kernel, agent_kp, scope) = kernel_with_echo();
    let (snapshot, cap) = local_echo_capability(&kernel, &agent_kp, scope);
    let stopped = make_request("req-1", &cap, "read_file", "srv-a");
    let resumed = make_request("req-2", &cap, "read_file", "srv-a");
    let first = local_echo_authority(&kernel, &snapshot, &stopped);
    let next = local_echo_authority(&kernel, &snapshot, &resumed);

    kernel.emergency_stop("drill").unwrap();
    let denied = kernel.evaluate_tool_call_blocking(first, &stopped);
    assert_eq!(denied.unwrap().verdict, Verdict::Deny);

    kernel.emergency_resume().unwrap();

    let response = kernel.evaluate_tool_call_blocking(next, &resumed).unwrap();
    assert_eq!(response.verdict, Verdict::Allow);
}

#[test]
fn concurrent_evaluate_and_emergency_stop_is_race_free() {
    // Spawn many evaluator threads and flip the kill switch mid-flight.
    // The kernel must not panic and at least one evaluation must observe
    // the kill switch engaged. All observed denials must use the stable
    // emergency deny reason.
    let (kernel, agent_kp, scope) = kernel_with_echo();
    let (snapshot, cap) = local_echo_capability(&kernel, &agent_kp, scope);
    let shared = Arc::new(kernel);

    let deny_count = Arc::new(AtomicUsize::new(0));
    let allow_count = Arc::new(AtomicUsize::new(0));

    let mut workers = Vec::new();
    for i in 0..16 {
        let kernel = Arc::clone(&shared);
        let snapshot = Arc::clone(&snapshot);
        let cap = cap.clone();
        let deny = Arc::clone(&deny_count);
        let allow = Arc::clone(&allow_count);
        workers.push(thread::spawn(move || {
            // Give the main thread a chance to fire the stop before we start
            // issuing requests, but spread some across pre/post.
            if i % 2 == 0 {
                thread::sleep(Duration::from_millis(1));
            }
            for j in 0..8 {
                let request_id = format!("race-{i}-{j}");
                let request = make_request(&request_id, &cap, "read_file", "srv-a");
                let original = local_echo_authority(&kernel, &snapshot, &request);
                match kernel.evaluate_tool_call_blocking(original, &request) {
                    Ok(response) => match response.verdict {
                        Verdict::Allow => {
                            allow.fetch_add(1, AtomicOrdering::SeqCst);
                        }
                        Verdict::Deny => {
                            deny.fetch_add(1, AtomicOrdering::SeqCst);
                            assert_eq!(
                                response.reason.as_deref(),
                                Some(EMERGENCY_STOP_DENY_REASON),
                                "only emergency stop should cause a deny in this test"
                            );
                        }
                        Verdict::PendingApproval => {
                            panic!("unexpected pending approval in emergency test");
                        }
                    },
                    Err(error) => panic!("evaluate_tool_call_blocking errored: {error}"),
                }
            }
        }));
    }

    // Engage the kill switch after workers have spawned.
    thread::sleep(Duration::from_millis(2));
    shared.emergency_stop("concurrent drill").unwrap();

    for worker in workers {
        worker.join().expect("worker thread panicked");
    }

    assert!(
        deny_count.load(AtomicOrdering::SeqCst) > 0,
        "expected at least one evaluation to observe the emergency stop"
    );
    // Allow count may legitimately be zero if stop flipped before any worker
    // ran. The invariant we care about is "no panic, and at least one deny".
    let _ = allow_count.load(AtomicOrdering::SeqCst);
}

#[test]
fn emergency_stop_receipt_records_deny_decision() {
    // The early-return path must still produce a signed deny receipt so
    // auditors see the kill-switch denial alongside every other denial.
    let (kernel, agent_kp, scope) = kernel_with_echo();
    let (snapshot, cap) = local_echo_capability(&kernel, &agent_kp, scope);
    let receipt_key = snapshot
        .authorities()
        .slot_keys()
        .find_map(|(role, key)| (role == chio_core::crypto::AuthorityRole::Receipt).then_some(key))
        .expect("original Receipt slot");
    let request = make_request("req-receipt", &cap, "read_file", "srv-a");
    let original = local_echo_authority(&kernel, &snapshot, &request);

    kernel.emergency_stop("audit trail").unwrap();
    let response = kernel
        .evaluate_tool_call_blocking(original, &request)
        .unwrap();

    assert_eq!(response.verdict, Verdict::Deny);
    assert_eq!(response.receipt.signer, receipt_key.id());
    assert!(
        response.receipt.verify_signature(receipt_key).unwrap(),
        "emergency stop deny receipt must verify"
    );
    match response.receipt.decision.clone() {
        Some(Decision::Deny { reason, .. }) => assert_eq!(reason, EMERGENCY_STOP_DENY_REASON),
        other => panic!("expected deny decision, got {other:?}"),
    }
}

#[path = "emergency/clock.rs"]
mod clock;

fn operator_stop(reason: &str) -> crate::stop::StopCommand {
    crate::stop::StopCommand {
        reason: reason.to_owned(),
        authorizer: crate::stop::StopAuthorizer::shared_credential("test"),
        requested_via: crate::stop::StopRequestPath::ControlSocket,
        allow_containment: true,
    }
}

#[test]
fn operator_stop_denies_admission_until_resume() {
    let (kernel, agent_kp, scope) = kernel_with_echo();
    let (snapshot, cap) = local_echo_capability(&kernel, &agent_kp, scope);
    let stopped = make_request("op-deny", &cap, "read_file", "srv-a");
    let resumed = make_request("op-allow", &cap, "read_file", "srv-a");
    let first = local_echo_authority(&kernel, &snapshot, &stopped);
    let next = local_echo_authority(&kernel, &snapshot, &resumed);
    kernel
        .stop_control()
        .stop(operator_stop("incident"))
        .unwrap();
    let denied = kernel.evaluate_tool_call_blocking(first, &stopped).unwrap();
    assert_eq!(denied.verdict, Verdict::Deny);
    assert_eq!(denied.reason.as_deref(), Some(EMERGENCY_STOP_DENY_REASON));
    kernel
        .stop_control()
        .resume(crate::stop::ResumeCommand {
            expected_epoch: None,
            authorizer: crate::stop::StopAuthorizer::shared_credential("test"),
            requested_via: crate::stop::StopRequestPath::ControlSocket,
        })
        .unwrap();
    let allowed = kernel.evaluate_tool_call_blocking(next, &resumed).unwrap();
    assert_eq!(allowed.verdict, Verdict::Allow);
}

#[test]
fn kernels_bound_to_one_stop_control_stop_together() {
    let (first, agent_kp, scope) = kernel_with_echo();
    let (mut second, _, _) = kernel_with_echo();
    second.set_stop_control(first.stop_control().clone());
    let (snapshot, cap) = local_echo_capability(&second, &agent_kp, scope);
    let request = make_request("shared-deny", &cap, "read_file", "srv-a");
    let original = local_echo_authority(&second, &snapshot, &request);

    first
        .stop_control()
        .stop(operator_stop("incident"))
        .unwrap();
    let denied = second
        .evaluate_tool_call_blocking(original, &request)
        .unwrap();
    assert_eq!(denied.verdict, Verdict::Deny);

    second.emergency_stop("component failed").unwrap();
    assert!(first.is_emergency_stopped());
    assert_eq!(
        first.emergency_stop_reason().as_deref(),
        Some("component failed")
    );
}
