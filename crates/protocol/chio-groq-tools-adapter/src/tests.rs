#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use chio_core::{AuthorityRole, Keypair, RoleSigner};
use chio_manifest::{
    RuntimeToolTopology, ToolAnnotations, ToolDefinition, ToolFlowDeclaration, ToolManifest,
    VerifiedManifestRegistry, TOOL_MANIFEST_SCHEMA,
};
use serde_json::json;

fn config() -> GroqAdapterConfig {
    config_for(Keypair::generate().public_key().id())
}

fn config_for(signer: chio_core::KeyId) -> GroqAdapterConfig {
    GroqAdapterConfig::new(
        "groq-1",
        "Groq generateContent",
        "0.1.0",
        signer,
        "org_chio_demo",
    )
}

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn registered_manifest() -> TestResult<(GroqAdapterConfig, VerifiedManifestRegistry)> {
    let publisher = Keypair::generate();
    let registered_key = publisher.public_key();
    let operator = config_for(registered_key.id());
    let manifest = ToolManifest {
        schema: TOOL_MANIFEST_SCHEMA.into(),
        server_id: "groq-1".into(),
        name: "Groq generateContent".into(),
        version: "0.1.0".into(),
        description: None,
        signer: publisher.public_key().id(),
        tools: vec![ToolDefinition {
            name: "get_weather".into(),
            description: "Read weather".into(),
            input_schema: json!({"type": "object", "properties": {"city": {"type": "string"}}}),
            output_schema: None,
            pricing: None,
            annotations: ToolAnnotations {
                read_only: true,
                idempotent: true,
                ..ToolAnnotations::default()
            },
            latency_hint: None,
            flow: Some(ToolFlowDeclaration::public_egress()),
        }],
        server_tools: Vec::new(),
        required_permissions: None,
    };
    let signer = RoleSigner::new(AuthorityRole::Manifest, Arc::new(publisher));
    let signed = chio_manifest::sign_manifest(&manifest, &signer)?;
    let mut registry = VerifiedManifestRegistry::default();
    registry.register_public_only(
        signed,
        &operator.server_id,
        &registered_key,
        RuntimeToolTopology::remote(),
    )?;
    Ok((operator, registry))
}

fn config_with_api_version(api_version: &str) -> GroqAdapterConfig {
    let mut cfg = config();
    cfg.api_version = api_version.to_string();
    cfg
}

fn tool_call_payload() -> Value {
    json!({
        "id": "chatcmpl_api_pin",
        "object": "chat.completion",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "tool_calls": [{
                    "id": "call_api_pin",
                    "type": "function",
                    "function": {
                        "name": "get_weather",
                        "arguments": "{\"city\":\"Paris\"}"
                    }
                }]
            },
            "finish_reason": "tool_calls"
        }]
    })
}

fn tool_call_stream() -> Vec<u8> {
    let chunk = json!({
        "id": "chatcmpl_api_pin_stream",
        "object": "chat.completion.chunk",
        "choices": [{
            "index": 0,
            "delta": {
                "tool_calls": [{
                    "id": "call_api_pin_stream",
                    "type": "function",
                    "function": {
                        "name": "get_weather",
                        "arguments": "{\"city\":\"Paris\"}"
                    }
                }]
            }
        }]
    });
    let mut sse = Vec::new();
    sse.extend_from_slice(b"data: ");
    sse.extend_from_slice(&serde_json::to_vec(&chunk).unwrap());
    sse.extend_from_slice(b"\n\ndata: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\ndata: [DONE]\n\n");
    sse
}

fn raw_payload(value: Value) -> ProviderRequest {
    ProviderRequest(serde_json::to_vec(&value).unwrap())
}

fn assert_api_version_drift(error: ProviderError) {
    match error {
        ProviderError::Malformed(message) => {
            assert!(message.contains("Groq adapter supports only API version 2025-04"));
            assert!(message.contains("configured 2024-12"));
        }
        other => panic!("expected Malformed API version drift, got {other:?}"),
    }
}

#[test]
fn config_pins_api_version() {
    let cfg = config();
    assert_eq!(cfg.api_version, GROQ_API_VERSION);
    assert_eq!(cfg.api_version, "2025-04");
}

#[test]
fn verified_manifest_matches_configured_provider() -> TestResult {
    let (config, registry) = registered_manifest()?;
    for field in ["signer", "provider"] {
        let mut incomplete = serde_json::to_value(&config)?;
        assert!(incomplete
            .as_object_mut()
            .ok_or("missing config")?
            .remove(field)
            .is_some());
        assert!(serde_json::from_value::<GroqAdapterConfig>(incomplete).is_err());
    }
    let mut legacy = serde_json::to_value(&config)?;
    assert!(legacy.get("public_key").is_none());
    legacy["public_key"] = json!("legacy");
    assert!(serde_json::from_value::<GroqAdapterConfig>(legacy).is_err());
    let adapter =
        GroqAdapter::new_with_registry(config.clone(), Arc::new(MockTransport::new()), &registry)?;
    let calls = adapter.lift_batch(raw_payload(tool_call_payload()))?;
    assert_eq!(calls.len(), 1);
    let call = &calls[0];
    assert_eq!(call.provider, ProviderId::Groq);
    assert_eq!(call.provenance.provider, config.provider);
    assert_eq!(call.provenance.api_version, GROQ_API_VERSION);
    assert_eq!(call.provenance.request_id, "call_api_pin");
    assert_eq!(
        call.provenance.principal,
        Principal::GroqProject {
            project_id: config.project_id
        }
    );
    assert_eq!(call.tool_name, "get_weather");
    let metadata = call
        .bridge_security
        .as_ref()
        .ok_or("missing manifest sidecar")?;
    assert!(metadata.has_registry_coordinates());
    assert_eq!(metadata.server_id(), Some("groq-1"));
    assert_eq!(metadata.tool_name(), Some("get_weather"));
    assert_eq!(metadata.flow(), Some(&ToolFlowDeclaration::public_egress()));
    registry.validate_bridge_security(&config.server_id, &call.tool_name, metadata)?;
    Ok(())
}

#[tokio::test]
async fn manifest_signer_or_provider_substitution_is_refused() -> TestResult {
    let (config, registry) = registered_manifest()?;
    let transport = Arc::new(MockTransport::new());
    let admitted = GroqAdapter::new_with_registry(config.clone(), transport.clone(), &registry)?;
    let mut other_server = config.clone();
    other_server.server_id = "missing-groq".into();
    assert!(matches!(
        GroqAdapter::new_with_registry(other_server.clone(), transport.clone(), &registry),
        Err(GroqAdapterError::RegistryManifestUnavailable { .. })
    ));
    let mut changed = admitted.clone();
    changed.config = other_server;
    assert_binding_refused(changed.lift_batch(raw_payload(tool_call_payload())));
    changed.config = GroqAdapterConfig {
        project_id: "different-project".into(),
        ..config.clone()
    };
    assert_binding_refused(changed.lift_batch(raw_payload(tool_call_payload())));
    for replacement in [
        GroqAdapterConfig {
            signer: Keypair::generate().public_key().id(),
            ..config.clone()
        },
        GroqAdapterConfig {
            provider: ProviderId::Mistral,
            ..config.clone()
        },
        GroqAdapterConfig {
            server_name: "another server".into(),
            ..config.clone()
        },
        GroqAdapterConfig {
            server_version: "2.0.0".into(),
            ..config.clone()
        },
    ] {
        assert!(matches!(
            GroqAdapter::new_with_registry(replacement.clone(), transport.clone(), &registry),
            Err(GroqAdapterError::ConfigManifestMismatch { .. })
        ));
        let mut adapter = admitted.clone();
        adapter.config = replacement;
        assert_binding_refused(adapter.lift_batch(raw_payload(tool_call_payload())));
        assert_binding_refused(
            adapter.gate_sse_stream(&tool_call_stream(), |_| panic!("unexpected evaluation")),
        );
        assert_binding_refused(adapter.send_chat_completion(&chat_request_body()).await);
        assert_binding_refused(
            adapter
                .send_chat_completion_stream(&chat_request_body(), |_| {
                    panic!("unexpected evaluation")
                })
                .await,
        );
        assert!(transport.calls().is_empty());
        assert_binding_refused(adapter.lower_function_response(
            "call_api_pin",
            VerdictResult::Allow {
                redactions: vec![],
                receipt_id: chio_tool_call_fabric::ReceiptId("rcpt_pin".into()),
            },
            ToolResult(b"{}".to_vec()),
        ));
    }
    Ok(())
}

fn assert_binding_refused<T>(result: Result<T, ProviderError>) {
    assert!(matches!(result, Err(ProviderError::Malformed(message))
        if message.contains("Groq configuration does not match")));
}

#[test]
fn adapter_reports_provider_and_pin() {
    let cfg = config();
    let transport = transport::MockTransport::new();
    let adapter = GroqAdapter::new(cfg, Arc::new(transport));
    assert_eq!(adapter.provider(), ProviderId::Groq);
    assert_eq!(adapter.api_version(), "2025-04");
}

#[tokio::test]
async fn send_chat_completion_rejects_api_version_drift_before_transport_call() {
    let mock = Arc::new(transport::MockTransport::new());
    mock.push_json_response(serde_json::to_vec(&tool_call_payload()).unwrap());
    let adapter = GroqAdapter::new(config_with_api_version("2024-12"), mock.clone());

    let err = adapter
        .send_chat_completion(&chat_request_body())
        .await
        .expect_err("drifted Groq API version must fail before transport");

    assert_api_version_drift(err);
    assert!(mock.calls().is_empty());
}

#[tokio::test]
async fn send_chat_completion_rejects_invalid_request_body_before_transport_call() {
    let cases = [
        (
            "not-json",
            b"not-json".to_vec(),
            "urn:chio:error:attest:signed-json-invalid-input",
        ),
        (
            "not-object",
            b"[]".to_vec(),
            "Groq chat/completions request body must be a JSON object",
        ),
        (
            "padded-model",
            br#"{"model":" llama-3.3-70b-versatile ","messages":[{"role":"user","content":"hello"}]}"#
                .to_vec(),
            "Groq chat/completions request model must not contain surrounding whitespace",
        ),
        (
            "empty-messages",
            br#"{"model":"llama-3.3-70b-versatile","messages":[]}"#.to_vec(),
            "Groq chat/completions request must include at least one message",
        ),
    ];

    for (name, request, expected) in cases {
        let mock = Arc::new(transport::MockTransport::new());
        mock.push_json_response(tool_call_response());
        let adapter = GroqAdapter::new(config(), mock.clone());

        let err = adapter
            .send_chat_completion(&request)
            .await
            .expect_err("invalid Groq request must fail before transport");

        assert!(
            err.to_string().contains(expected),
            "{name} error `{err}` did not contain `{expected}`"
        );
        assert!(mock.calls().is_empty(), "{name} reached transport");
    }
}

#[tokio::test]
async fn send_chat_completion_stream_rejects_api_version_drift_before_transport_call() {
    let mock = Arc::new(transport::MockTransport::new());
    mock.push_response(transport::HttpResponse::new(
        200,
        tool_call_stream(),
        Some("text/event-stream".to_string()),
    ));
    let adapter = GroqAdapter::new(config_with_api_version("2024-12"), mock.clone());

    let err = adapter
        .send_chat_completion_stream(&chat_request_body(), |_invocation| {
            Ok(VerdictResult::Allow {
                redactions: vec![],
                receipt_id: chio_tool_call_fabric::ReceiptId("rcpt_pin".into()),
            })
        })
        .await
        .expect_err("drifted Groq API version must fail before stream transport");

    assert_api_version_drift(err);
    assert!(mock.calls().is_empty());
}

#[tokio::test]
async fn send_chat_completion_stream_rejects_invalid_request_body_before_transport_call() {
    let mock = Arc::new(transport::MockTransport::new());
    mock.push_response(transport::HttpResponse::new(
        200,
        tool_call_stream(),
        Some("text/event-stream".to_string()),
    ));
    let adapter = GroqAdapter::new(config(), mock.clone());

    let err = adapter
        .send_chat_completion_stream(
            br#"{"model":"","messages":[{"role":"user","content":"hello"}]}"#,
            |_invocation| {
                Ok(VerdictResult::Allow {
                    redactions: vec![],
                    receipt_id: chio_tool_call_fabric::ReceiptId("rcpt_pin".into()),
                })
            },
        )
        .await
        .expect_err("invalid Groq stream request must fail before transport");

    assert!(err
        .to_string()
        .contains("Groq chat/completions request model must not be empty"));
    assert!(mock.calls().is_empty());
}

#[test]
fn lift_batch_rejects_api_version_drift_before_provenance_stamp() {
    let adapter = GroqAdapter::new(
        config_with_api_version("2024-12"),
        Arc::new(transport::MockTransport::new()),
    );

    let err = adapter
        .lift_batch(raw_payload(tool_call_payload()))
        .expect_err("drifted Groq API version must fail before provenance stamping");

    assert_api_version_drift(err);
}

#[test]
fn gate_sse_stream_rejects_api_version_drift_before_evaluator() {
    let adapter = GroqAdapter::new(
        config_with_api_version("2024-12"),
        Arc::new(transport::MockTransport::new()),
    );
    let evaluated = std::cell::Cell::new(false);

    let err = adapter
        .gate_sse_stream(&tool_call_stream(), |_invocation| {
            evaluated.set(true);
            Ok(VerdictResult::Allow {
                redactions: vec![],
                receipt_id: chio_tool_call_fabric::ReceiptId("rcpt_pin".into()),
            })
        })
        .expect_err("drifted Groq API version must fail before stream evaluation");

    assert_api_version_drift(err);
    assert!(!evaluated.get());
}

#[test]
fn lower_function_response_rejects_api_version_drift() {
    let adapter = GroqAdapter::new(
        config_with_api_version("2024-12"),
        Arc::new(transport::MockTransport::new()),
    );
    let verdict = VerdictResult::Allow {
        redactions: vec![],
        receipt_id: chio_tool_call_fabric::ReceiptId("rcpt_pin".into()),
    };
    let result = ToolResult(b"{\"temp\":18}".to_vec());

    let err = adapter
        .lower_function_response("call_weather_1", verdict, result)
        .expect_err("drifted Groq API version must fail before lowering");

    assert_api_version_drift(err);
}

#[test]
fn lift_batch_extracts_openai_tool_calls() {
    // Wire shape matches the captured Groq fixture
    // crates/chio-provider-conformance/fixtures/groq/groq_basic_single_tool_call.ndjson:
    // choices[].message.tool_calls[] with `function.arguments` as a
    // JSON-encoded string.
    let cfg = config();
    let adapter = GroqAdapter::new(cfg, Arc::new(transport::MockTransport::new()));
    let payload = json!({
        "id": "chatcmpl_test",
        "object": "chat.completion",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "tool_calls": [{
                    "id": "call_weather_1",
                    "type": "function",
                    "function": {
                        "name": "get_weather",
                        "arguments": "{\"city\":\"Paris\"}"
                    }
                }]
            },
            "finish_reason": "tool_calls"
        }]
    });
    let raw = ProviderRequest(serde_json::to_vec(&payload).unwrap());
    let invocations = adapter.lift_batch(raw).unwrap();
    assert_eq!(invocations.len(), 1);
    assert_eq!(invocations[0].tool_name, "get_weather");
    assert_eq!(invocations[0].provenance.request_id, "call_weather_1");
}

#[test]
fn lift_batch_extracts_parallel_tool_calls() {
    // Multiple OpenAI-compatible tool_calls[] entries lift in order.
    let cfg = config();
    let adapter = GroqAdapter::new(cfg, Arc::new(transport::MockTransport::new()));
    let payload = json!({
        "id": "chatcmpl_parallel",
        "object": "chat.completion",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "tool_calls": [
                    {
                        "id": "call_weather_1",
                        "type": "function",
                        "function": {
                            "name": "get_weather",
                            "arguments": "{\"city\":\"Paris\"}"
                        }
                    },
                    {
                        "id": "call_time_1",
                        "type": "function",
                        "function": {
                            "name": "get_time",
                            "arguments": "{\"tz\":\"UTC\"}"
                        }
                    }
                ]
            },
            "finish_reason": "tool_calls"
        }]
    });
    let raw = ProviderRequest(serde_json::to_vec(&payload).unwrap());
    let invocations = adapter.lift_batch(raw).unwrap();
    assert_eq!(invocations.len(), 2);
    assert_eq!(invocations[0].tool_name, "get_weather");
    assert_eq!(invocations[0].provenance.request_id, "call_weather_1");
    assert_eq!(invocations[1].tool_name, "get_time");
    assert_eq!(invocations[1].provenance.request_id, "call_time_1");
    assert!(matches!(
        invocations[0].provenance.principal,
        Principal::GroqProject { .. }
    ));
}

#[test]
fn lift_batch_rejects_function_tool_call_missing_function_object() {
    let cfg = config();
    let adapter = GroqAdapter::new(cfg, Arc::new(transport::MockTransport::new()));
    let payload = json!({
        "id": "chatcmpl_malformed_tool",
        "object": "chat.completion",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "tool_calls": [
                    {
                        "id": "call_weather_1",
                        "type": "function",
                        "function": {
                            "name": "get_weather",
                            "arguments": "{\"city\":\"Paris\"}"
                        }
                    },
                    {
                        "id": "call_missing_function",
                        "type": "function"
                    }
                ]
            },
            "finish_reason": "tool_calls"
        }]
    });
    let raw = ProviderRequest(serde_json::to_vec(&payload).unwrap());
    let err = adapter.lift_batch(raw).unwrap_err();

    assert!(
        matches!(err, ProviderError::Malformed(message) if message.contains("tool_calls[].function was missing"))
    );
}

#[test]
fn lift_batch_rejects_malformed_envelope_before_outer_tool_calls() {
    let cfg = config();
    let adapter = GroqAdapter::new(cfg, Arc::new(transport::MockTransport::new()));
    let payload = json!({
        "body": 42,
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "tool_calls": [{
                    "id": "call_outer",
                    "type": "function",
                    "function": {
                        "name": "get_weather",
                        "arguments": "{\"city\":\"Paris\"}"
                    }
                }]
            },
            "finish_reason": "tool_calls"
        }]
    });
    let raw = ProviderRequest(serde_json::to_vec(&payload).unwrap());
    let err = adapter.lift_batch(raw).unwrap_err();

    assert!(err.to_string().contains("envelope field `body`"));
}

#[test]
fn lift_batch_maps_safety_block_to_content_policy() {
    let cfg = config();
    let adapter = GroqAdapter::new(cfg, Arc::new(transport::MockTransport::new()));
    let payload = json!({
        "stop_reason": "refusal",
        "promptFeedback": {
            "blockReason": "SAFETY"
        }
    });
    let raw = ProviderRequest(serde_json::to_vec(&payload).unwrap());
    let err = adapter
        .lift_batch(raw)
        .expect_err("Groq safety block must fail closed as content policy");

    assert!(matches!(err, ProviderError::ContentPolicy(_)));
    assert!(err.to_string().contains("SAFETY"));
}

#[test]
fn lift_batch_maps_content_filter_finish_reason_to_content_policy() {
    let cfg = config();
    let adapter = GroqAdapter::new(cfg, Arc::new(transport::MockTransport::new()));
    let payload = json!({
        "choices": [{
            "message": { "role": "assistant", "content": "" },
            "finish_reason": "content_filter"
        }]
    });
    let raw = ProviderRequest(serde_json::to_vec(&payload).unwrap());
    let err = adapter
        .lift_batch(raw)
        .expect_err("Groq content_filter finish reason must fail closed");

    assert!(matches!(err, ProviderError::ContentPolicy(_)));
    assert!(err.to_string().contains("content_filter"));
}

#[test]
fn lift_batch_rejects_function_call_name_with_surrounding_whitespace() {
    let cfg = config();
    let adapter = GroqAdapter::new(cfg, Arc::new(transport::MockTransport::new()));
    let payload = json!({
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "tool_calls": [{
                    "id": "call_padded_name",
                    "type": "function",
                    "function": {
                        "name": " get_weather ",
                        "arguments": "{}"
                    }
                }]
            },
            "finish_reason": "tool_calls"
        }]
    });
    let raw = ProviderRequest(serde_json::to_vec(&payload).unwrap());
    let err = adapter
        .lift_batch(raw)
        .expect_err("whitespace-padded function name must fail closed");

    assert!(err.to_string().contains("tool call identity is invalid"));
}

#[test]
fn lower_function_response_allow() {
    let cfg = config();
    let adapter = GroqAdapter::new(cfg, Arc::new(transport::MockTransport::new()));
    let verdict = VerdictResult::Allow {
        redactions: vec![],
        receipt_id: chio_tool_call_fabric::ReceiptId("rcpt_demo".into()),
    };
    let result = ToolResult(b"{\"temp\":18}".to_vec());
    let part = adapter
        .lower_function_response("call_weather_1", verdict, result)
        .unwrap();
    assert_eq!(part.tool_call_id, "call_weather_1");
}

#[test]
fn lower_allow_function_response_helper_applies_redactions() {
    let part = lower_allow_function_response(
        "call_weather_1",
        ToolResult(br#"{"token":"secret","ok":true}"#.to_vec()),
        &[Redaction {
            path: "/token".to_string(),
            replacement: "[redacted]".to_string(),
        }],
    )
    .unwrap();

    assert_eq!(part.tool_call_id, "call_weather_1");
    assert_eq!(part.response, json!({"token": "[redacted]", "ok": true}));
}
fn chat_request_body() -> Vec<u8> {
    let request = json!({
        "model": "llama-3.3-70b-versatile",
        "messages": [{"role": "user", "content": "What is the weather in Paris?"}],
        "tools": [{
            "type": "function",
            "function": {
                "name": "get_weather",
                "parameters": {"type": "object", "properties": {"city": {"type": "string"}}}
            }
        }]
    });
    serde_json::to_vec(&request).unwrap()
}

fn tool_call_response() -> Vec<u8> {
    let response = json!({
        "id": "chatcmpl_test",
        "object": "chat.completion",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "tool_calls": [{
                    "id": "call_weather_1",
                    "type": "function",
                    "function": {
                        "name": "get_weather",
                        "arguments": "{\"city\":\"Paris\"}"
                    }
                }]
            },
            "finish_reason": "tool_calls"
        }]
    });
    serde_json::to_vec(&response).unwrap()
}

#[tokio::test]
async fn send_chat_completion_posts_and_lifts() {
    let mock = Arc::new(transport::MockTransport::new());
    mock.push_json_response(tool_call_response());
    let adapter = GroqAdapter::new(config(), mock.clone());

    let request = chat_request_body();
    let invocations = adapter.send_chat_completion(&request).await.unwrap();

    // The lifted invocation came back from the real outbound parse path.
    assert_eq!(invocations.len(), 1);
    assert_eq!(invocations[0].tool_name, "get_weather");
    assert_eq!(invocations[0].provenance.request_id, "call_weather_1");

    // The adapter posted the request body to the chat/completions path.
    let calls = mock.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].path, GROQ_CHAT_COMPLETIONS_PATH);
    assert_eq!(calls[0].body, request);
}

#[tokio::test]
async fn send_chat_completion_maps_upstream_status() {
    let mock = Arc::new(transport::MockTransport::new());
    mock.push_error(transport::HttpTransportError::Status { code: 429 });
    let adapter = GroqAdapter::new(config(), mock);

    let error = adapter
        .send_chat_completion(&chat_request_body())
        .await
        .expect_err("a 429 must fail closed");
    assert!(matches!(error, ProviderError::RateLimited { .. }));
}

#[tokio::test]
async fn send_chat_completion_timeout_fails_closed() {
    let mock = Arc::new(transport::MockTransport::new());
    mock.push_error(transport::HttpTransportError::Timeout {
        timeout_ms: 60_000,
        source: Box::new(std::io::Error::from(std::io::ErrorKind::TimedOut)),
    });
    let adapter = GroqAdapter::new(config(), mock);

    let error = adapter
        .send_chat_completion(&chat_request_body())
        .await
        .expect_err("a timeout must fail closed");
    assert!(matches!(
        error,
        ProviderError::TransportTimeout { ms: 60_000, .. }
    ));
}

#[tokio::test]
async fn raw_send_chat_completion_stream_rejects_before_evaluator() {
    let chunk = json!({
        "id": "chatcmpl_stream",
        "object": "chat.completion.chunk",
        "choices": [{
            "index": 0,
            "delta": {
                "tool_calls": [{
                    "id": "call_weather_1",
                    "type": "function",
                    "function": {
                        "name": "get_weather",
                        "arguments": "{\"city\":\"Paris\"}"
                    }
                }]
            }
        }]
    });
    let mut sse = Vec::new();
    sse.extend_from_slice(b"data: ");
    sse.extend_from_slice(&serde_json::to_vec(&chunk).unwrap());
    sse.extend_from_slice(b"\n\ndata: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\ndata: [DONE]\n\n");

    let mock = Arc::new(transport::MockTransport::new());
    mock.push_response(transport::HttpResponse::new(
        200,
        sse,
        Some("text/event-stream".to_string()),
    ));
    let adapter = GroqAdapter::new(config(), mock.clone());
    let evaluated = std::cell::Cell::new(false);

    let error = adapter
        .send_chat_completion_stream(&chat_request_body(), |_invocation| {
            evaluated.set(true);
            Ok(VerdictResult::Allow {
                redactions: vec![],
                receipt_id: chio_tool_call_fabric::ReceiptId("rcpt_stream".into()),
            })
        })
        .await
        .expect_err("raw projection must not enter streaming authorization");
    assert!(error
        .to_string()
        .contains("requires a registry-admitted security sidecar"));
    assert!(!evaluated.get());

    let calls = mock.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls[0].kind,
        chio_provider_adapter_core::http::CallKind::Sse
    );
}
