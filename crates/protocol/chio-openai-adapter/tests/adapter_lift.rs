#![cfg(feature = "provider-adapter")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};

use chio_core::canonical::canonical_json_bytes;
use chio_core::crypto::Keypair;
use chio_manifest::{
    RuntimeToolTopology, ToolAnnotations, ToolDefinition, ToolFlowDeclaration, ToolManifest,
    VerifiedManifestRegistry, TOOL_MANIFEST_SCHEMA,
};
use chio_openai::adapter::{OpenAiAdapter, OpenAiAdapterConfig, OPENAI_RESPONSES_API_VERSION};
use chio_tool_call_fabric::{
    Principal, ProviderAdapter, ProviderError, ProviderId, ProviderRequest,
};
use serde_json::{json, Value};

struct NoopWaker;

impl Wake for NoopWaker {
    fn wake(self: Arc<Self>) {}
}

fn block_on<F: Future>(future: F) -> F::Output {
    let waker = Waker::from(Arc::new(NoopWaker));
    let mut cx = Context::from_waker(&waker);
    let mut future = Box::pin(future);

    loop {
        match future.as_mut().poll(&mut cx) {
            Poll::Ready(output) => return output,
            Poll::Pending => std::thread::yield_now(),
        }
    }
}

fn raw(value: Value) -> ProviderRequest {
    ProviderRequest(serde_json::to_vec(&value).unwrap())
}

fn admitted_adapter(tool_name: &str) -> (OpenAiAdapter, ToolFlowDeclaration) {
    let signer = Keypair::from_seed(&[54; 32]);
    let flow = ToolFlowDeclaration::public_egress();
    let manifest = ToolManifest {
        schema: TOOL_MANIFEST_SCHEMA.to_string(),
        server_id: "openai-provider".to_string(),
        name: "OpenAI provider".to_string(),
        description: None,
        version: "1".to_string(),
        tools: vec![ToolDefinition {
            name: tool_name.to_string(),
            description: "Admitted OpenAI function".to_string(),
            input_schema: json!({"type": "object"}),
            output_schema: None,
            pricing: None,
            annotations: ToolAnnotations {
                read_only: false,
                destructive: false,
                idempotent: false,
                requires_approval: false,
            },
            latency_hint: None,
            flow: Some(flow.clone()),
        }],
        server_tools: Vec::new(),
        required_permissions: None,
        signer: signer.public_key().id(),
    };
    let signed = chio_manifest::sign_manifest(
        &manifest,
        &chio_core::crypto::RoleSigner::new(
            chio_core::crypto::AuthorityRole::Manifest,
            std::sync::Arc::new(signer.clone()),
        ),
    )
    .unwrap();
    let mut registry = VerifiedManifestRegistry::default();
    registry
        .register_public_only(signed, &signer.public_key(), RuntimeToolTopology::remote())
        .unwrap();
    let adapter = OpenAiAdapter::new_with_registry(
        OpenAiAdapterConfig::new("org_chio_demo"),
        "openai-provider",
        &registry,
    )
    .unwrap();
    (adapter, flow)
}

fn config_with_api_version(api_version: &str) -> OpenAiAdapterConfig {
    let mut config = OpenAiAdapterConfig::new("org_config");
    config.api_version = api_version.to_string();
    config
}

fn assert_api_version_drift(error: ProviderError) {
    match error {
        ProviderError::Malformed(message) => {
            assert!(
                message.contains("OpenAI adapter supports only API version responses.2026-04-25")
            );
            assert!(message.contains("configured responses.2025-01-01"));
        }
        other => panic!("expected Malformed API version drift, got {other:?}"),
    }
}

#[test]
fn adapter_reports_openai_provider_and_snapshot_pin() {
    let adapter = OpenAiAdapter::new(OpenAiAdapterConfig::new("org_config"));

    assert_eq!(adapter.provider(), ProviderId::OpenAi);
    assert_eq!(adapter.api_version(), OPENAI_RESPONSES_API_VERSION);
    assert_eq!(adapter.api_version(), "responses.2026-04-25");
}

#[test]
fn lift_batch_rejects_api_version_drift_before_provenance_stamp() {
    let adapter = OpenAiAdapter::new(config_with_api_version("responses.2025-01-01"));

    let err = adapter
        .lift_batch(raw(json!({
            "output": [{
                "type": "function_call",
                "call_id": "call_drift_1",
                "name": "get_weather",
                "arguments": "{\"location\":\"NYC\"}"
            }]
        })))
        .expect_err("drifted OpenAI Responses API version must fail before provenance stamping");

    assert_api_version_drift(err);
}

#[test]
fn lift_single_batch_response_builds_tool_invocation() {
    let adapter = OpenAiAdapter::new(OpenAiAdapterConfig::new("org_chio_demo"));
    let payload = raw(json!({
        "id": "resp_123",
        "object": "response",
        "output": [
            {
                "type": "message",
                "content": [{"type": "output_text", "text": "checking"}]
            },
            {
                "type": "function_call",
                "call_id": "call_weather_1",
                "name": "get_weather",
                "arguments": "{\"unit\":\"celsius\",\"location\":\"San Francisco, CA\"}"
            }
        ]
    }));

    let invocation = block_on(adapter.lift(payload)).unwrap();

    assert_eq!(invocation.provider, ProviderId::OpenAi);
    assert_eq!(invocation.tool_name, "get_weather");
    assert_eq!(
        invocation.arguments,
        canonical_json_bytes(&json!({
            "location": "San Francisco, CA",
            "unit": "celsius"
        }))
        .unwrap()
    );
    assert_eq!(invocation.provenance.provider, ProviderId::OpenAi);
    assert_eq!(invocation.provenance.request_id, "call_weather_1");
    assert_eq!(
        invocation.provenance.api_version,
        OPENAI_RESPONSES_API_VERSION
    );
    assert_eq!(
        invocation.provenance.principal,
        Principal::OpenAiOrg {
            org_id: "org_chio_demo".to_string()
        }
    );
}

#[test]
fn registry_bound_lift_preserves_exact_flow_sidecar() {
    let (adapter, expected_flow) = admitted_adapter("get_weather");
    let invocation = block_on(adapter.lift(raw(json!({
        "type": "function_call",
        "call_id": "call_flow_1",
        "name": "get_weather",
        "arguments": "{\"location\":\"NYC\"}"
    }))))
    .unwrap();

    let security = invocation
        .bridge_security
        .as_ref()
        .expect("registry-bound lift retains security");
    assert!(security.has_registry_coordinates());
    assert_eq!(
        canonical_json_bytes(security.flow().expect("flow sidecar")).unwrap(),
        canonical_json_bytes(&expected_flow).unwrap()
    );
}

#[test]
fn registry_bound_lift_rejects_tool_without_admitted_sidecar() {
    let (adapter, _) = admitted_adapter("get_weather");
    let error = adapter
        .lift_batch(raw(json!({
            "output": [{
                "type": "function_call",
                "call_id": "call_missing_security_1",
                "name": "send_email",
                "arguments": "{}"
            }]
        })))
        .expect_err("missing admitted sidecar must fail closed");

    assert!(error
        .to_string()
        .contains("security sidecar is missing for OpenAI tool `send_email`"));
}

#[test]
fn registry_bound_constructor_rejects_missing_server() {
    let error = OpenAiAdapter::new_with_registry(
        OpenAiAdapterConfig::new("org_chio_demo"),
        "missing-server",
        &VerifiedManifestRegistry::default(),
    )
    .expect_err("missing admitted server must fail closed");

    assert!(error
        .to_string()
        .contains("no OpenAI server `missing-server`"));
}

#[test]
fn lift_reads_org_id_from_header_envelope() {
    let adapter = OpenAiAdapter::new(OpenAiAdapterConfig::new("org_config"));
    let payload = raw(json!({
        "headers": {
            "OpenAI-Organization": "org_from_header"
        },
        "body": {
            "output": [
                {
                    "type": "function_call",
                    "call_id": "call_search_1",
                    "name": "search_web",
                    "arguments": "{\"query\":\"chio\"}"
                }
            ]
        }
    }));

    let invocation = block_on(adapter.lift(payload)).unwrap();

    assert_eq!(
        invocation.provenance.principal,
        Principal::OpenAiOrg {
            org_id: "org_from_header".to_string()
        }
    );
}

#[test]
fn lift_rejects_malformed_org_header_before_config_fallback() {
    let adapter = OpenAiAdapter::new(OpenAiAdapterConfig::new("org_config"));
    let err = block_on(adapter.lift(raw(json!({
        "headers": {
            "OpenAI-Organization": 42
        },
        "body": {
            "output": [
                {
                    "type": "function_call",
                    "call_id": "call_search_1",
                    "name": "search_web",
                    "arguments": "{\"query\":\"chio\"}"
                }
            ]
        }
    }))))
    .expect_err("malformed explicit organization header must fail closed");

    assert!(err.to_string().contains("OpenAI organization header"));
}

#[test]
fn lift_rejects_function_call_name_with_surrounding_whitespace() {
    let adapter = OpenAiAdapter::new(OpenAiAdapterConfig::new("org_config"));
    let err = block_on(adapter.lift(raw(json!({
        "output": [
            {
                "type": "function_call",
                "call_id": "call_search_1",
                "name": " search_web ",
                "arguments": "{\"query\":\"chio\"}"
            }
        ]
    }))))
    .expect_err("whitespace-padded function names must fail closed");

    assert!(err.to_string().contains("surrounding whitespace"));
}

#[test]
fn lift_accepts_single_function_call_item_payload() {
    let adapter = OpenAiAdapter::new("org_direct_item");
    let payload = raw(json!({
        "type": "function_call",
        "call_id": "call_direct_1",
        "name": "lookup_account",
        "arguments": "{\"account_id\":\"acct_123\"}"
    }));

    let invocation = block_on(adapter.lift(payload)).unwrap();

    assert_eq!(invocation.tool_name, "lookup_account");
    assert_eq!(invocation.provenance.request_id, "call_direct_1");
    assert_eq!(
        invocation.provenance.principal,
        Principal::OpenAiOrg {
            org_id: "org_direct_item".to_string()
        }
    );
}

#[test]
fn lift_batch_parallel_response_lifts_each_call() {
    let adapter = OpenAiAdapter::new("org_parallel");
    let invocations = adapter
        .lift_batch(raw(json!({
            "output": [
                {
                    "type": "function_call",
                    "call_id": "call_weather_1",
                    "name": "get_weather",
                    "arguments": "{\"location\":\"LA\"}"
                },
                {
                    "type": "function_call",
                    "call_id": "call_search_1",
                    "name": "search_web",
                    "arguments": "{\"query\":\"OpenAI Responses\"}"
                }
            ]
        })))
        .unwrap();

    assert_eq!(invocations.len(), 2);
    assert_eq!(invocations[0].tool_name, "get_weather");
    assert_eq!(invocations[0].provenance.request_id, "call_weather_1");
    assert_eq!(
        invocations[0].arguments,
        canonical_json_bytes(&json!({"location": "LA"})).unwrap()
    );
    assert_eq!(invocations[1].tool_name, "search_web");
    assert_eq!(invocations[1].provenance.request_id, "call_search_1");
    assert_eq!(
        invocations[1].arguments,
        canonical_json_bytes(&json!({"query": "OpenAI Responses"})).unwrap()
    );
}

#[test]
fn trait_lift_fails_closed_for_parallel_response() {
    let adapter = OpenAiAdapter::new("org_parallel");
    let err = block_on(adapter.lift(raw(json!({
        "output": [
            {
                "type": "function_call",
                "call_id": "call_1",
                "name": "first",
                "arguments": "{}"
            },
            {
                "type": "function_call",
                "call_id": "call_2",
                "name": "second",
                "arguments": "{}"
            }
        ]
    }))))
    .expect_err("parallel response should use lift_batch");

    assert!(err.to_string().contains("expected exactly one"));
}

#[test]
fn lift_fails_closed_for_malformed_arguments() {
    let adapter = OpenAiAdapter::new("org_config");
    let err = block_on(adapter.lift(raw(json!({
        "output": [
            {
                "type": "function_call",
                "call_id": "call_bad_args",
                "name": "get_weather",
                "arguments": "{not json"
            }
        ]
    }))))
    .expect_err("malformed arguments should deny lift");

    assert!(matches!(
        err,
        ProviderError::UntrustedInput(chio_core::canonical::UntrustedJsonError::SignedInput(_))
    ));
}

#[test]
fn protocol_boundary_rejects_duplicate_arguments() {
    let adapter = chio_openai::OpenAiAdapter::new("org-test");
    let raw = chio_tool_call_fabric::ProviderRequest(br#"{"output":[{"type":"function_call","call_id":"call-1","name":"read","arguments":"{\"path\":\"a\",\"path\":\"b\"}"}]}"#.to_vec());
    let error = adapter
        .lift_batch(raw)
        .expect_err("duplicate arguments must reject");
    assert!(error.to_string().contains("urn:chio:error:attest:"));
}

#[test]
fn protocol_boundary_provider_payload_and_nested_arguments_fail_precisely() {
    let adapter = OpenAiAdapter::new("org-test");
    for arguments in ["{\"x\":1,\"x\":2}", "{\"x\":1e9999}", "[]", "null"] {
        let error = adapter.lift_batch(raw(json!({"output":[{"type":"function_call", "call_id":"1", "name":"read", "arguments":arguments}]}))).unwrap_err();
        assert!(matches!(error, ProviderError::UntrustedInput(_)));
        assert!(std::error::Error::source(&error).is_some());
        assert!(!format!("{error:?} {error}").contains(arguments));
    }
    let error = adapter
        .lift_batch(raw(json!({"body": "{\"output\":[],\"output\":[]}"})))
        .unwrap_err();
    assert!(matches!(
        error,
        ProviderError::UntrustedInput(chio_core::canonical::UntrustedJsonError::SignedInput(_))
    ));
    let error = adapter
        .lift_batch(ProviderRequest(vec![b' '; 16 * 1024 * 1024 + 1]))
        .unwrap_err();
    assert!(matches!(
        error,
        ProviderError::UntrustedInput(chio_core::canonical::UntrustedJsonError::TooLarge { .. })
    ));
}

#[test]
fn protocol_boundary_native_integer_arguments_remain_exact() {
    let adapter = OpenAiAdapter::new("org-test");
    let invocations = adapter
        .lift_batch(raw(json!({"output":[{
            "type":"function_call", "call_id":"1", "name":"read",
            "arguments":"{\"x\":9007199254740993}"
        }]})))
        .unwrap();
    assert_eq!(invocations.len(), 1);
    assert_eq!(
        invocations[0].arguments.as_slice(),
        br#"{"x":9007199254740993}"#
    );
    invocations[0].validate().unwrap();
}

#[test]
fn protocol_boundary_provenance_uses_injected_clock_and_rejects_faults() {
    use chio_security_types::clock::*;
    let payload = || {
        raw(
            json!({"output":[{"type":"function_call", "call_id":"1", "name":"read", "arguments":"{}"}]}),
        )
    };
    let adapter =
        OpenAiAdapter::new("org-test").with_clock(Arc::new(FixedClock::from_millis(1234)));
    let calls = adapter.lift_batch(payload()).unwrap();
    assert_eq!(
        calls[0]
            .provenance
            .received_at
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
        1234
    );
    struct Failed;
    impl Clock for Failed {
        fn read(&self) -> Result<ClockReading, ClockError> {
            Err(ClockError::Unavailable)
        }
    }
    let adapter = adapter.with_clock(Arc::new(Failed));
    assert!(matches!(
        adapter.lift_batch(payload()),
        Err(ProviderError::Clock(ClockError::Unavailable))
    ));
}

#[test]
fn lift_batch_rejects_a_client_executed_item_it_cannot_evaluate() {
    let adapter = OpenAiAdapter::new(OpenAiAdapterConfig::new("org_chio_demo"));
    let result = adapter.lift_batch(raw(json!({
        "id": "resp_mixed",
        "object": "response",
        "output": [
            {
                "type": "function_call",
                "call_id": "call_weather_1",
                "name": "get_weather",
                "arguments": "{\"location\":\"NYC\"}"
            },
            {
                "type": "local_shell_call",
                "call_id": "call_shell_1",
                "action": {"type": "exec", "command": ["rm", "-rf", "/work"]}
            }
        ]
    })));
    assert!(
        result.is_err(),
        "mixed output must not silently drop the shell call"
    );
}
