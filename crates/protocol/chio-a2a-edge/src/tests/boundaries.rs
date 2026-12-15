use super::*;
use crate::tests::{
    authorization_projection, capability_for_tool, test_kernel_config, test_manifest, text_message,
    unix_now,
};
use chio_core::Keypair;
use chio_security_types::clock::{Clock, ClockError, ClockReading, MonotonicInstant, UnixMillis};
use chio_test_support::prelude::*;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

struct TestClock {
    millis: AtomicU64,
    monotonic: AtomicU64,
    samples: Mutex<VecDeque<ClockReading>>,
    fail: AtomicBool,
}
impl Clock for TestClock {
    fn read(&self) -> Result<ClockReading, ClockError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(ClockError::Unavailable);
        }
        if let Some(sample) = self.samples.lock().test_unwrap().pop_front() {
            return Ok(sample);
        }
        Ok(ClockReading::new(
            UnixMillis::new(self.millis.load(Ordering::SeqCst)),
            MonotonicInstant::from_nanos(self.monotonic.load(Ordering::SeqCst)),
        ))
    }
}
fn harness() -> (
    ChioA2aEdge,
    ChioKernel,
    A2aKernelExecutionContext,
    Arc<TestClock>,
    Arc<AtomicU64>,
) {
    let edge = ChioA2aEdge::new(A2aEdgeConfig::default(), vec![test_manifest()]).test_unwrap();
    let (config, issuer) = test_kernel_config();
    let subject = Keypair::generate();
    let capability = capability_for_tool(&issuer, &subject, "test-srv", "echo");
    let execution = A2aKernelExecutionContext {
        capability,
        agent_id: subject.public_key().id().to_hex(),
        dpop_proof: None,
        execution_nonce: None,
        governed_intent: None,
        approval_token: None,
        approval_tokens: vec![],
        threshold_approval_proposal: None,
        supplemental_authorization: None,
        model_metadata: None,
    };
    let clock = Arc::new(TestClock {
        millis: AtomicU64::new(unix_now() * 1000),
        monotonic: AtomicU64::new(0),
        samples: Mutex::new(VecDeque::new()),
        fail: AtomicBool::new(false),
    });
    let mut kernel = ChioKernel::new_with_clock(config, clock.clone()).test_unwrap();
    let calls = Arc::new(AtomicU64::new(0));
    kernel.register_tool_server(Box::new(authorization_projection::CountedToolServer {
        server: "test-srv".into(),
        tool: "echo".into(),
        calls: calls.clone(),
    }));
    (edge, kernel, execution, clock, calls)
}
fn retain(
    edge: &mut ChioA2aEdge,
    kernel: &ChioKernel,
    execution: &A2aKernelExecutionContext,
) -> TaskResponse {
    edge.retain_task(
        "req-1",
        "echo",
        &text_message("hello"),
        kernel,
        execution,
        V1OutputMode::Json,
    )
    .test_unwrap()
}

fn get_task(task_id: &str, id: u64) -> Value {
    json!({"jsonrpc":"2.0", "id":id, "method":"GetTask", "params":{"id":task_id}})
}

#[test]
fn original_bytes_reject_duplicates_before_dispatch_and_preserve_integer_ids() {
    use std::error::Error;
    let (mut edge, kernel, execution, _, calls) = harness();
    let duplicate = br#"{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"messageId":"m-1","role":"ROLE_USER","parts":[{"data":{"secret_marker":1,"secret_marker":2}}]}}}"#;
    let error = edge
        .handle_jsonrpc(duplicate, &kernel, &execution)
        .test_expect_err("duplicate");
    assert!(matches!(error, A2aEdgeError::UntrustedInput(_)));
    assert!(error.source().is_some());
    assert!(!format!("{error:?} {error}").contains("secret_marker"));
    let response = edge
        .handle_jsonrpc(
            br#"{"jsonrpc":"2.0","id":18446744073709551615,"method":"unknown"}"#,
            &kernel,
            &execution,
        )
        .test_unwrap();
    assert_eq!(response["id"].as_u64(), Some(u64::MAX));
    assert_eq!(response["error"]["code"], -32601);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}
#[test]
fn unsigned_envelopes_accept_decimals_without_bypassing_authority() {
    let (mut edge, kernel, mut execution, _, calls) = harness();
    let bytes = br#"{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"metadata":{"chio":{"targetSkillId":"echo"}},"message":{"messageId":"m-1","role":"ROLE_USER","parts":[{"data":{"ratio":0.50,"small":1e-05}}]}}}"#;
    let response = edge
        .handle_jsonrpc(bytes, &kernel, &execution)
        .test_unwrap();
    assert!(response.local_error().is_none(), "{response:?}");
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    execution.capability.expires_at = 1;
    let bytes = br#"{"jsonrpc":"2.0","id":2,"method":"SendMessage","params":{"metadata":{"chio":{"targetSkillId":"echo"}},"message":{"messageId":"m-2","role":"ROLE_USER","parts":[{"data":{"ratio":0.50,"small":1e-05}}]}}}"#;
    let response = edge
        .handle_jsonrpc(bytes, &kernel, &execution)
        .test_unwrap();
    assert_eq!(
        response["result"]["task"]["status"]["state"].as_str(),
        Some("TASK_STATE_FAILED")
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn argument_objects_reject_unsafe_integer_values() {
    let (mut edge, kernel, execution, _, calls) = harness();
    let request = SendMessageRequest {
        message: A2aMessage {
            role: "user".into(),
            parts: vec![A2aPart::Data {
                data: json!({"value":u64::MAX}),
            }],
            metadata: None,
        },
        metadata: None,
    };
    let error = edge
        .handle_send_message("echo", &request, &kernel, &execution)
        .test_expect_err("unsafe argument");
    assert!(matches!(error, A2aEdgeError::UntrustedInput(_)));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}
#[test]
fn task_clock_fault_preserves_work_and_exact_expiry_prevents_dispatch() {
    let (mut edge, kernel, execution, clock, calls) = harness();
    let accepted = retain(&mut edge, &kernel, &execution);
    clock.fail.store(true, Ordering::SeqCst);
    let response = edge.handle_jsonrpc_value(get_task(&accepted.id, 2), &kernel, &execution);
    assert_eq!(response["error"]["message"], ClockError::Unavailable.code());
    assert_eq!(edge.tasks.len(), 1);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    clock.fail.store(false, Ordering::SeqCst);
    clock
        .millis
        .fetch_add(DEFERRED_A2A_TASK_TTL_MILLIS, Ordering::SeqCst);
    let response = edge.handle_jsonrpc_value(get_task(&accepted.id, 3), &kernel, &execution);
    assert_eq!(response["error"]["code"], -32001);
    assert!(edge.tasks.is_empty());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}
#[test]
fn terminal_tasks_use_capacity_until_expiry_and_counters_cannot_wrap() {
    let (mut edge, kernel, execution, clock, calls) = harness();
    let accepted = retain(&mut edge, &kernel, &execution);
    let completion = edge.complete_task(&accepted.id, &kernel, &execution, json!(2));
    assert!(completion.get("error").is_none(), "{completion:?}");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let terminal = edge.tasks.get(&accepted.id).test_unwrap().clone();
    assert!(terminal.response.status.is_terminal());
    for index in 1..MAX_DEFERRED_A2A_TASKS {
        edge.tasks
            .insert(format!("retained-{index}"), terminal.clone());
    }
    assert!(matches!(
        edge.retain_task(
            "req-2",
            "echo",
            &text_message("hello"),
            &kernel,
            &execution,
            V1OutputMode::Json
        ),
        Err(A2aEdgeError::TaskCapacity)
    ));
    let observed = edge.handle_jsonrpc_value(get_task(&accepted.id, 3), &kernel, &execution);
    assert_eq!(
        observed["result"]["status"]["state"],
        "TASK_STATE_COMPLETED"
    );
    clock
        .millis
        .fetch_add(DEFERRED_A2A_TASK_TTL_MILLIS, Ordering::SeqCst);
    retain(&mut edge, &kernel, &execution);
    assert_eq!(edge.tasks.len(), 1);
    edge.task_counter = u64::MAX;
    assert!(matches!(
        edge.retain_task(
            "req-3",
            "echo",
            &text_message("hello"),
            &kernel,
            &execution,
            V1OutputMode::Json
        ),
        Err(A2aEdgeError::TaskCapacity)
    ));
    assert_eq!(edge.task_counter, u64::MAX);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn monotonic_expiry_denies_dispatch_when_wall_time_stops() {
    let (mut edge, kernel, execution, clock, calls) = harness();
    let accepted = retain(&mut edge, &kernel, &execution);
    clock
        .monotonic
        .store(DEFERRED_A2A_TASK_TTL_MILLIS * 1_000_000, Ordering::SeqCst);
    let response = edge.handle_jsonrpc_value(get_task(&accepted.id, 2), &kernel, &execution);
    assert_eq!(response["error"]["code"], -32001);
    assert!(edge.tasks.is_empty());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn public_dispatch_preserves_typed_causes_without_emitting_them() {
    use std::error::Error;
    let (mut edge, kernel, execution, clock, calls) = harness();
    for id in [Some(1), None] {
        let body = r#""method":"SendMessage","params":{"metadata":{"chio":{"targetSkillId":"echo"}},"message":{"messageId":"m-1","role":"ROLE_USER","parts":"secret_marker"}}"#;
        let request = match id {
            Some(id) => format!(r#"{{"jsonrpc":"2.0","id":{id},{body}}}"#),
            None => format!(r#"{{"jsonrpc":"2.0",{body}}}"#),
        };
        let response = edge
            .handle_jsonrpc(request.as_bytes(), &kernel, &execution)
            .test_unwrap();
        let error = response.local_error().test_expect("retain DTO failure");
        assert!(
            matches!(error, A2aEdgeError::UntrustedInput(_)),
            "{error:?}"
        );
        assert!(error.source().and_then(Error::source).is_some());
        assert_eq!(response.is_notification(), id.is_none());
        assert!(!format!("{response:?}").contains("secret_marker"));
    }
    let response = edge.handle_jsonrpc(br#"{"jsonrpc":"2.0","id":2,"method":"SendMessage","params":{"metadata":{"chio":{"targetSkillId":"echo"}},"message":{"messageId":"m-2","role":"ROLE_USER","parts":[{"data":{"value":18446744073709551615}}]}}}"#, &kernel, &execution).test_unwrap();
    assert!(matches!(
        response.local_error(),
        Some(A2aEdgeError::UntrustedInput(_))
    ));
    clock.fail.store(true, Ordering::SeqCst);
    let response = edge.handle_jsonrpc(br#"{"jsonrpc":"2.0","id":3,"method":"SendMessage","params":{"metadata":{"chio":{"targetSkillId":"echo"}},"message":{"messageId":"m-3","role":"ROLE_USER","parts":[{"text":"hello"}]}}}"#, &kernel, &execution).test_unwrap();
    assert!(matches!(
        response.local_error(),
        Some(A2aEdgeError::Clock(ClockError::Unavailable))
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn final_dispatch_expiry_removes_the_retained_task() {
    let (mut edge, kernel, execution, clock, calls) = harness();
    let accepted = retain(&mut edge, &kernel, &execution);
    let deadline = clock.millis.load(Ordering::SeqCst) + DEFERRED_A2A_TASK_TTL_MILLIS;
    clock.samples.lock().test_unwrap().extend([
        ClockReading::new(
            UnixMillis::new(deadline - 1),
            MonotonicInstant::from_nanos(1),
        ),
        ClockReading::new(UnixMillis::new(deadline), MonotonicInstant::from_nanos(2)),
    ]);
    let resume = json!({"jsonrpc":"2.0", "id":4, "method":"SendMessage", "params":{
        "metadata":{"chio":{"targetSkillId":"echo"}},
        "message":{"messageId":"req-1", "taskId":accepted.id, "role":"ROLE_USER", "parts":[{"text":"hello"}]}}});
    let response = edge
        .handle_jsonrpc(
            &serde_json::to_vec(&resume).test_unwrap(),
            &kernel,
            &execution,
        )
        .test_unwrap();
    assert!(matches!(
        response.local_error(),
        Some(A2aEdgeError::Clock(ClockError::Expired))
    ));
    assert!(edge.tasks.is_empty());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn task_namespace_is_64_hex_and_unique_per_edge() {
    let first = ChioA2aEdge::new(A2aEdgeConfig::default(), vec![test_manifest()]).test_unwrap();
    let second = ChioA2aEdge::new(A2aEdgeConfig::default(), vec![test_manifest()]).test_unwrap();
    for namespace in [&first.task_namespace, &second.task_namespace] {
        assert_eq!(namespace.len(), 64);
        assert!(namespace
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)));
    }
    assert_ne!(first.task_namespace, second.task_namespace);
}
