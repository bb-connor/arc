#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::sync::Arc;

use chio_bedrock_converse_adapter::{
    transport, BedrockAdapter, BedrockAdapterConfig, BEDROCK_CONVERSE_API_VERSION,
};
use chio_core::Keypair;
use chio_manifest::{
    RuntimeToolTopology, ToolAnnotations, ToolDefinition, ToolFlowDeclaration, ToolManifest,
    VerifiedManifestRegistry, TOOL_MANIFEST_SCHEMA,
};
use chio_tool_call_fabric::{
    DenyReason, ProviderError, ProviderId, ProviderRequest, ReceiptId, Redaction, ToolResult,
    VerdictResult, DEFAULT_MAX_BUFFERED_RAW_FRAMES,
};
use serde_json::{json, Value};

fn raw_adapter() -> BedrockAdapter {
    let config = BedrockAdapterConfig::new(
        "bedrock-1",
        "Bedrock Converse",
        "0.1.0",
        chio_core::Keypair::generate().public_key().id(),
        "arn:aws:iam::123456789012:role/ChioAgentRole",
        "123456789012",
    )
    .with_assumed_role_session_arn(
        "arn:aws:sts::123456789012:assumed-role/ChioAgentRole/session-1",
    );
    BedrockAdapter::new(config, Arc::new(transport::MockTransport::new())).unwrap()
}

fn adapter() -> BedrockAdapter {
    let signer = Keypair::from_seed(&[64; 32]);
    let config = BedrockAdapterConfig::new(
        "bedrock-1",
        "Bedrock Converse",
        "0.1.0",
        signer.public_key().id(),
        "arn:aws:iam::123456789012:role/ChioAgentRole",
        "123456789012",
    )
    .with_assumed_role_session_arn(
        "arn:aws:sts::123456789012:assumed-role/ChioAgentRole/session-1",
    );
    let manifest = ToolManifest {
        schema: TOOL_MANIFEST_SCHEMA.to_string(),
        server_id: config.server_id.clone(),
        name: config.server_name.clone(),
        description: None,
        version: config.server_version.clone(),
        tools: vec![ToolDefinition {
            name: "get_weather".to_string(),
            description: "Admitted Bedrock weather tool".to_string(),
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
            flow: Some(ToolFlowDeclaration::public_egress()),
        }],
        server_tools: Vec::new(),
        required_permissions: None,
        signer: signer.public_key().id(),
    };
    let registered_key = signer.public_key();
    let signer = chio_core::RoleSigner::new(
        chio_core::AuthorityRole::Manifest,
        std::sync::Arc::new(signer),
    );
    let signed = chio_manifest::sign_manifest(&manifest, &signer).unwrap();
    let mut registry = VerifiedManifestRegistry::default();
    registry
        .register_public_only(
            signed,
            &config.server_id,
            &registered_key,
            RuntimeToolTopology::remote(),
        )
        .unwrap();
    BedrockAdapter::new_with_registry(config, Arc::new(transport::MockTransport::new()), &registry)
        .unwrap()
}

fn allow_verdict() -> VerdictResult {
    VerdictResult::Allow {
        redactions: vec![],
        receipt_id: ReceiptId("rcpt_stream_allow".to_string()),
    }
}

fn deny_verdict() -> VerdictResult {
    VerdictResult::Deny {
        reason: DenyReason::PolicyDeny {
            rule_id: "rule_no_network".to_string(),
        },
        receipt_id: ReceiptId("rcpt_stream_deny".to_string()),
    }
}

fn raw(value: Value) -> ProviderRequest {
    ProviderRequest(serde_json::to_vec(&value).unwrap())
}

fn tool_result(value: Value) -> ToolResult {
    ToolResult(serde_json::to_vec(&value).unwrap())
}

fn stream_bytes(events: Value) -> Vec<u8> {
    serde_json::to_vec(&events).unwrap()
}

fn converse_stream_fixture() -> Value {
    json!([
        {"messageStart": {"role": "assistant"}},
        {"contentBlockDelta": {"contentBlockIndex": 0, "delta": {"text": "checking "}}},
        {"contentBlockStop": {"contentBlockIndex": 0}},
        {
            "contentBlockStart": {
                "contentBlockIndex": 1,
                "start": {
                    "toolUse": {
                        "toolUseId": "tooluse_weather_1",
                        "name": "get_weather"
                    }
                }
            }
        },
        {
            "contentBlockDelta": {
                "contentBlockIndex": 1,
                "delta": {
                    "toolUse": {
                        "input": "{\"location\":\"LA\""
                    }
                }
            }
        },
        {
            "contentBlockDelta": {
                "contentBlockIndex": 1,
                "delta": {
                    "toolUse": {
                        "input": ",\"unit\":\"f\"}"
                    }
                }
            }
        },
        {"contentBlockStop": {"contentBlockIndex": 1}},
        {"messageStop": {"stopReason": "tool_use"}}
    ])
}

fn converse_batch_fixture() -> Value {
    json!({
        "toolConfig": {
            "tools": [
                {
                    "toolSpec": {
                        "name": "get_weather",
                        "description": "Get weather",
                        "inputSchema": {
                            "json": {
                                "type": "object",
                                "properties": {
                                    "location": {"type": "string"},
                                    "unit": {"type": "string"}
                                }
                            }
                        }
                    }
                }
            ]
        },
        "output": {
            "message": {
                "role": "assistant",
                "content": [
                    {
                        "toolUse": {
                            "toolUseId": "tooluse_weather_1",
                            "name": "get_weather",
                            "input": {
                                "unit": "celsius",
                                "location": "Boston"
                            }
                        }
                    }
                ]
            }
        }
    })
}

#[test]
fn raw_projection_cannot_enter_stream_evaluator() {
    let adapter = raw_adapter();
    let mut evaluated = false;

    let error = adapter
        .gate_converse_stream(&stream_bytes(converse_stream_fixture()), |_invocation| {
            evaluated = true;
            Ok(allow_verdict())
        })
        .expect_err("raw projection must not be execution-ready");

    assert!(error
        .to_string()
        .contains("requires a registry-admitted security sidecar"));
    assert!(!evaluated);
}

#[test]
fn gates_tool_use_at_content_block_start_and_forwards_after_allow() {
    let adapter = adapter();
    let events = converse_stream_fixture();
    let mut calls = 0;
    let gated = adapter
        .gate_converse_stream(&stream_bytes(events.clone()), |invocation| {
            calls += 1;
            assert_eq!(invocation.provider, ProviderId::Bedrock);
            assert_eq!(invocation.tool_name, "get_weather");
            assert_eq!(invocation.provenance.request_id, "tooluse_weather_1");
            assert_eq!(
                invocation.provenance.api_version,
                BEDROCK_CONVERSE_API_VERSION
            );
            assert_eq!(
                String::from_utf8(invocation.arguments.clone()).unwrap(),
                "{\"location\":\"LA\",\"unit\":\"f\"}"
            );
            Ok(allow_verdict())
        })
        .unwrap();

    assert_eq!(calls, 1);
    assert_eq!(gated.invocations.len(), 1);
    assert_eq!(gated.verdicts, vec![allow_verdict()]);
    assert_eq!(gated.events, events.as_array().unwrap().clone());

    let forwarded: Value = serde_json::from_slice(&gated.bytes).unwrap();
    assert_eq!(forwarded, events);
}

#[test]
fn denied_tool_use_start_fails_closed() {
    let adapter = adapter();
    let err = adapter
        .gate_converse_stream(&stream_bytes(converse_stream_fixture()), |_invocation| {
            Ok(deny_verdict())
        })
        .expect_err("deny verdict should close the stream");

    assert!(err.to_string().contains("denied at contentBlockStop"));
}

#[test]
fn forbidden_late_tool_use_delta_fails_closed_before_forwarding() {
    let adapter = adapter();
    let err = adapter
        .gate_converse_stream(&stream_bytes(converse_stream_fixture()), |invocation| {
            let args = String::from_utf8(invocation.arguments.clone()).unwrap();
            if args.contains("\"unit\":\"f\"") {
                Ok(deny_verdict())
            } else {
                Ok(allow_verdict())
            }
        })
        .expect_err("late forbidden args should deny after reconstruction");

    assert!(err.to_string().contains("denied at contentBlockStop"));
}

#[test]
fn non_empty_start_input_with_delta_fails_closed() {
    let adapter = adapter();
    let stream = json!([
        {"messageStart":{"role":"assistant"}},
        {
            "contentBlockStart": {
                "contentBlockIndex": 0,
                "start": {
                    "toolUse": {
                        "toolUseId": "tooluse_split_1",
                        "name": "get_weather",
                        "input": {"secret": "forbidden"}
                    }
                }
            }
        },
        {
            "contentBlockDelta": {
                "contentBlockIndex": 0,
                "delta": {
                    "toolUse": {
                        "input": "{\"location\":\"LA\"}"
                    }
                }
            }
        },
        {"contentBlockStop": {"contentBlockIndex": 0}}
    ]);
    let mut calls = 0;
    let err = adapter
        .gate_converse_stream(&stream_bytes(stream), |_invocation| {
            calls += 1;
            Ok(allow_verdict())
        })
        .expect_err("mixed start and delta args should fail closed");

    assert_eq!(calls, 0);
    assert!(err.to_string().contains("mixed non-empty start input"));
}

#[test]
fn scalar_start_only_input_fails_closed_before_verdict() {
    let adapter = adapter();
    let stream = json!([
        {"messageStart":{"role":"assistant"}},
        {
            "contentBlockStart": {
                "contentBlockIndex": 0,
                "start": {
                    "toolUse": {
                        "toolUseId": "tooluse_scalar_1",
                        "name": "get_weather",
                        "input": "forbidden"
                    }
                }
            }
        },
        {"contentBlockStop": {"contentBlockIndex": 0}}
    ]);
    let mut calls = 0;
    let err = adapter
        .gate_converse_stream(&stream_bytes(stream), |_invocation| {
            calls += 1;
            Ok(allow_verdict())
        })
        .expect_err("start-only scalar args should fail closed");

    assert_eq!(calls, 0);
    assert!(matches!(err, ProviderError::BadToolArgs(_)));
    assert!(err.to_string().contains("input must be a JSON object"));
}

#[test]
fn streaming_tool_use_id_with_surrounding_whitespace_fails_closed() {
    let adapter = adapter();
    let stream = json!([
        {"messageStart":{"role":"assistant"}},
        {
            "contentBlockStart": {
                "contentBlockIndex": 0,
                "start": {
                    "toolUse": {
                        "toolUseId": " tooluse_padded_1 ",
                        "name": "get_weather"
                    }
                }
            }
        },
        {"contentBlockStop": {"contentBlockIndex": 0}}
    ]);
    let mut calls = 0;
    let err = adapter
        .gate_converse_stream(&stream_bytes(stream), |_invocation| {
            calls += 1;
            Ok(allow_verdict())
        })
        .expect_err("streaming toolUseId padding must fail closed");

    assert_eq!(calls, 0);
    assert!(err.to_string().contains(
        "contentBlockStart.start.toolUse.toolUseId must not contain surrounding whitespace"
    ));
}

#[test]
fn streaming_tool_use_name_with_surrounding_whitespace_fails_closed() {
    let adapter = adapter();
    let stream = json!([
        {"messageStart":{"role":"assistant"}},
        {
            "contentBlockStart": {
                "contentBlockIndex": 0,
                "start": {
                    "toolUse": {
                        "toolUseId": "tooluse_padded_name_1",
                        "name": " get_weather "
                    }
                }
            }
        },
        {"contentBlockStop": {"contentBlockIndex": 0}}
    ]);
    let mut calls = 0;
    let err = adapter
        .gate_converse_stream(&stream_bytes(stream), |_invocation| {
            calls += 1;
            Ok(allow_verdict())
        })
        .expect_err("streaming toolUse name padding must fail closed");

    assert_eq!(calls, 0);
    assert!(err
        .to_string()
        .contains("contentBlockStart.start.toolUse.name must not contain surrounding whitespace"));
}

#[test]
fn malformed_json_event_fails_closed() {
    let adapter = adapter();
    let err = adapter
        .gate_converse_stream(br#"[{"contentBlockStart":"#, |_invocation| {
            Ok(allow_verdict())
        })
        .expect_err("invalid stream JSON should fail closed");

    assert!(matches!(err, ProviderError::UntrustedInput(_)));
}

#[test]
fn tool_use_delta_without_active_start_fails_closed() {
    let adapter = adapter();
    let stream = json!([
        {"messageStart":{"role":"assistant"}},
        {
            "contentBlockDelta": {
                "contentBlockIndex": 0,
                "delta": {
                    "toolUse": {
                        "input": "{\"location\":\"LA\"}"
                    }
                }
            }
        }
    ]);
    let err = adapter
        .gate_converse_stream(&stream_bytes(stream), |_invocation| Ok(allow_verdict()))
        .expect_err("toolUse delta outside a content block should fail closed");

    assert!(err
        .to_string()
        .contains("without an active contentBlockStart"));
}

#[test]
fn mismatched_tool_use_block_index_fails_closed() {
    let adapter = adapter();
    let stream = json!([
        {"messageStart":{"role":"assistant"}},
        {
            "contentBlockStart": {
                "contentBlockIndex": 1,
                "start": {
                    "toolUse": {
                        "toolUseId": "tooluse_weather_1",
                        "name": "get_weather"
                    }
                }
            }
        },
        {
            "contentBlockDelta": {
                "contentBlockIndex": 2,
                "delta": {
                    "toolUse": {
                        "input": "{}"
                    }
                }
            }
        }
    ]);
    let err = adapter
        .gate_converse_stream(&stream_bytes(stream), |_invocation| Ok(allow_verdict()))
        .expect_err("mismatched toolUse block index should fail closed");

    assert!(err
        .to_string()
        .contains("did not match active content block"));
}

#[test]
fn text_stream_passes_without_verdict() {
    let adapter = adapter();
    let stream = json!([
        {"messageStart": {"role": "assistant"}},
        {"contentBlockDelta": {"contentBlockIndex": 0, "delta": {"text": "hello"}}},
        {"contentBlockStop": {"contentBlockIndex": 0}},
        {"metadata": {"usage": {"inputTokens": 3, "outputTokens": 1}}},
        {"messageStop": {"stopReason": "end_turn"}}
    ]);
    let mut calls = 0;
    let gated = adapter
        .gate_converse_stream(&stream_bytes(stream.clone()), |_invocation| {
            calls += 1;
            Ok(allow_verdict())
        })
        .unwrap();

    assert_eq!(calls, 0);
    assert!(gated.invocations.is_empty());
    assert_eq!(gated.events, stream.as_array().unwrap().clone());
}

#[test]
fn batch_lift_lower_behavior_still_round_trips() {
    let adapter = adapter();
    let invocations = adapter.lift_batch(raw(converse_batch_fixture())).unwrap();

    assert_eq!(invocations.len(), 1);
    assert_eq!(invocations[0].tool_name, "get_weather");
    assert_eq!(
        String::from_utf8(invocations[0].arguments.clone()).unwrap(),
        "{\"location\":\"Boston\",\"unit\":\"celsius\"}"
    );

    let lowered = adapter
        .lower_tool_result(
            "tooluse_weather_1",
            allow_verdict(),
            tool_result(json!({"temperature": 5, "unit": "celsius"})),
        )
        .unwrap();
    let lowered: Value = serde_json::from_slice(&lowered.0).unwrap();

    assert_eq!(lowered["toolResult"]["toolUseId"], "tooluse_weather_1");
    assert_eq!(lowered["toolResult"]["status"], "success");
    assert_eq!(
        lowered["toolResult"]["content"],
        json!([{"json": {"temperature": 5, "unit": "celsius"}}])
    );
}

#[test]
fn lower_allow_applies_redactions_before_serialization() {
    let adapter = adapter();
    let lowered = adapter
        .lower_tool_result(
            "tooluse_weather_1",
            VerdictResult::Allow {
                redactions: vec![Redaction {
                    path: "/secret".to_string(),
                    replacement: "[redacted]".to_string(),
                }],
                receipt_id: ReceiptId("rcpt_allow_redacted".to_string()),
            },
            tool_result(json!({"secret": "abc123", "status": "ok"})),
        )
        .unwrap();
    let lowered: Value = serde_json::from_slice(&lowered.0).unwrap();

    assert_eq!(
        lowered["toolResult"]["content"],
        json!([{"json": {"secret": "[redacted]", "status": "ok"}}])
    );
}

#[test]
fn evaluator_errors_fail_closed() {
    let adapter = adapter();
    let err = adapter
        .gate_converse_stream(&stream_bytes(converse_stream_fixture()), |_invocation| {
            Err(ProviderError::VerdictBudgetExceeded {
                observed_ms: 300,
                budget_ms: 250,
            })
        })
        .expect_err("verdict evaluator errors should fail closed");

    assert!(err.to_string().contains("verdict latency budget exceeded"));
}

#[test]
fn zero_length_tool_use_deltas_count_toward_buffered_frame_limit() {
    let adapter = adapter();
    let mut events = vec![
        json!({"messageStart":{"role":"assistant"}}),
        json!({
            "contentBlockStart": {
                "contentBlockIndex": 0,
                "start": {
                    "toolUse": {
                        "toolUseId": "tooluse_many_empty",
                        "name": "get_weather"
                    }
                }
            }
        }),
    ];
    for _ in 0..4097 {
        events.push(json!({
            "contentBlockDelta": {
                "contentBlockIndex": 0,
                "delta": {
                    "toolUse": {
                        "input": ""
                    }
                }
            }
        }));
    }
    events.push(json!({"contentBlockStop": {"contentBlockIndex": 0}}));

    let err = adapter
        .gate_converse_stream(&stream_bytes(Value::Array(events)), |_invocation| {
            Ok(allow_verdict())
        })
        .expect_err("too many buffered raw frames should fail closed");

    assert!(matches!(err, ProviderError::Malformed(_)));
    assert!(err.to_string().contains("raw frame count"));
}

#[test]
fn content_block_stop_is_forwarded_when_pre_verdict_frames_reach_limit() {
    let adapter = adapter();
    let mut events = vec![
        json!({"messageStart":{"role":"assistant"}}),
        json!({
            "contentBlockStart": {
                "contentBlockIndex": 0,
                "start": {
                    "toolUse": {
                        "toolUseId": "tooluse_limit",
                        "name": "get_weather"
                    }
                }
            }
        }),
    ];
    for _ in 0..(DEFAULT_MAX_BUFFERED_RAW_FRAMES - 1) {
        events.push(json!({
            "contentBlockDelta": {
                "contentBlockIndex": 0,
                "delta": {
                    "toolUse": {
                        "input": ""
                    }
                }
            }
        }));
    }
    events.push(json!({"contentBlockStop": {"contentBlockIndex": 0}}));
    events.push(json!({"messageStop": {"stopReason": "tool_use"}}));

    let mut calls = 0;
    let gated = adapter
        .gate_converse_stream(&stream_bytes(Value::Array(events.clone())), |invocation| {
            calls += 1;
            assert_eq!(invocation.provenance.request_id, "tooluse_limit");
            Ok(allow_verdict())
        })
        .unwrap();

    assert_eq!(calls, 1);
    assert_eq!(gated.invocations.len(), 1);
    assert_eq!(gated.verdicts, vec![allow_verdict()]);
    assert_eq!(gated.events, events);
}

#[test]
fn non_append_start_frame_bytes_count_toward_buffered_raw_byte_limit() {
    let adapter = adapter();
    let stream = json!([
        {"messageStart":{"role":"assistant"}},
        {
            "contentBlockStart": {
                "contentBlockIndex": 0,
                "start": {
                    "toolUse": {
                        "toolUseId": "tooluse_huge_start",
                        "name": "get_weather",
                        "padding": "x".repeat(2 * 1024 * 1024 + 2048)
                    }
                }
            }
        },
        {"contentBlockStop": {"contentBlockIndex": 0}}
    ]);

    let err = adapter
        .gate_converse_stream(&stream_bytes(stream), |_invocation| Ok(allow_verdict()))
        .expect_err("oversized non-append raw frame should fail closed");

    assert!(matches!(err, ProviderError::Malformed(_)));
    assert!(err.to_string().contains("raw frame bytes"));
}

#[test]
fn invalid_event_tail_prevents_every_evaluator_call() {
    let complete = converse_stream_fixture().as_array().unwrap().clone();
    let mut missing = complete.clone();
    missing.pop();
    let mut duplicate = missing.clone();
    duplicate.extend_from_slice(&complete[3..]);
    let mut trailing = complete.clone();
    trailing.push(json!({"contentBlockStop":{"contentBlockIndex":1}}));
    let malformed_envelope = json!({"events":complete, "eventStream":[]});
    for invalid in [
        Value::Array(missing),
        Value::Array(duplicate),
        Value::Array(trailing),
        malformed_envelope,
    ] {
        let mut calls = 0;
        let result = adapter().gate_converse_stream(&stream_bytes(invalid), |_| {
            calls += 1;
            Ok(allow_verdict())
        });
        assert!(result.is_err());
        assert_eq!(calls, 0);
    }
}
