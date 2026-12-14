//! Hermetic tests for the real `CohereTransport` `/v2/chat` path.
//!
//! These drive the adapter's real `reqwest`-backed transport against a local
//! `wiremock` server, so the outbound POST, bearer auth header, path, and the
//! response-to-`ToolInvocation` lift are all exercised without touching the
//! network.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use chio_cohere_tools_adapter::{CohereAdapter, CohereAdapterConfig, CohereTransport, Transport};
use chio_core::{AuthorityRole, KeyId, Keypair, RoleSigner};
use chio_manifest::{
    RuntimeToolTopology, ToolAnnotations, ToolDefinition, ToolManifest, VerifiedManifestRegistry,
    TOOL_MANIFEST_SCHEMA,
};
use chio_tool_call_fabric::{ProviderError, ProviderId, ReceiptId, VerdictResult};
use serde_json::json;
use wiremock::matchers::{body_string, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn config(signer: KeyId) -> CohereAdapterConfig {
    CohereAdapterConfig::new(
        "cohere-live",
        "Cohere v2 chat",
        "0.1.0",
        signer,
        "org_chio_live",
    )
}

fn registry_bound_adapter(transport: Arc<dyn Transport>) -> CohereAdapter {
    let key = Keypair::generate();
    let registered = key.public_key();
    let signer = RoleSigner::new(AuthorityRole::Manifest, Arc::new(key));
    let config = config(registered.id());
    let manifest = ToolManifest {
        schema: TOOL_MANIFEST_SCHEMA.to_string(),
        server_id: config.server_id.clone(),
        name: config.server_name.clone(),
        description: None,
        version: config.server_version.clone(),
        tools: vec![ToolDefinition {
            name: "get_weather".to_string(),
            description: "Get weather".to_string(),
            input_schema: json!({"type": "object"}),
            output_schema: None,
            pricing: None,
            annotations: ToolAnnotations {
                read_only: true,
                destructive: false,
                idempotent: true,
                requires_approval: false,
            },
            latency_hint: None,
            flow: None,
        }],
        server_tools: Vec::new(),
        required_permissions: None,
        signer: registered.id(),
    };
    let signed = chio_manifest::sign_manifest(&manifest, &signer).unwrap();
    let mut registry = VerifiedManifestRegistry::default();
    registry
        .register_public_only(
            signed,
            &config.server_id,
            &registered,
            RuntimeToolTopology::remote(),
        )
        .unwrap();
    CohereAdapter::new_with_registry(config, transport, &registry).unwrap()
}

#[tokio::test]
async fn chat_posts_to_v2_chat_with_bearer_and_lifts_tool_calls() {
    let server = MockServer::start().await;
    let request_body = "{\"model\":\"command-r\",\"messages\":[]}";
    let response_body = json!({
        "message": {
            "role": "assistant",
            "tool_plan": "I will look up the weather",
            "tool_calls": [
                {
                    "id": "call_live_1",
                    "type": "function",
                    "function": {
                        "name": "get_weather",
                        "arguments": "{\"city\":\"Paris\"}"
                    }
                }
            ]
        }
    });

    Mock::given(method("POST"))
        .and(path("/v2/chat"))
        .and(header("authorization", "Bearer live-key"))
        .and(body_string(request_body))
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            serde_json::to_vec(&response_body).unwrap(),
            "application/json",
        ))
        .mount(&server)
        .await;

    let transport = CohereTransport::with_base_url(server.uri(), "live-key").unwrap();
    let adapter = registry_bound_adapter(Arc::new(transport));

    let invocations = adapter.chat(request_body.as_bytes()).await.unwrap();
    assert_eq!(invocations.len(), 1);
    assert_eq!(invocations[0].tool_name, "get_weather");
    assert_eq!(invocations[0].provider, ProviderId::Cohere);
    assert_eq!(invocations[0].provenance.request_id, "call_live_1");
}

#[tokio::test]
async fn chat_maps_upstream_429_to_rate_limited() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v2/chat"))
        .respond_with(ResponseTemplate::new(429).set_body_string("rate limit exceeded"))
        .mount(&server)
        .await;

    let transport = CohereTransport::with_base_url(server.uri(), "live-key").unwrap();
    let adapter = CohereAdapter::new(
        config(Keypair::generate().public_key().id()),
        Arc::new(transport),
    );

    let error = adapter
        .chat(b"{}")
        .await
        .expect_err("a 429 upstream status must fail closed");
    assert!(matches!(error, ProviderError::RateLimited { .. }));
}

#[tokio::test]
async fn chat_stream_gates_sse_response() {
    let server = MockServer::start().await;
    let sse = "event: message-start\ndata: {\"type\":\"message-start\"}\n\nevent: tool-call-end\ndata: {\"tool_call\":{\"id\":\"call_live_2\",\"type\":\"function\",\"function\":{\"name\":\"get_weather\",\"arguments\":\"{\\\"city\\\":\\\"Paris\\\"}\"}}}\n\nevent: message-end\ndata: {\"type\":\"message-end\"}\n\n";
    Mock::given(method("POST"))
        .and(path("/v2/chat"))
        .and(header("authorization", "Bearer live-key"))
        .and(header("accept", "text/event-stream"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(sse.as_bytes(), "text/event-stream"))
        .mount(&server)
        .await;

    let transport = CohereTransport::with_base_url(server.uri(), "live-key").unwrap();
    let adapter = registry_bound_adapter(Arc::new(transport));

    let gated = adapter
        .chat_stream(b"{\"stream\":true}", |_invocation| {
            Ok(VerdictResult::Allow {
                redactions: vec![],
                receipt_id: ReceiptId("rcpt_live_allow".to_string()),
            })
        })
        .await
        .unwrap();
    assert_eq!(gated.invocations.len(), 1);
    assert_eq!(gated.invocations[0].tool_name, "get_weather");
    assert_eq!(gated.bytes, sse.as_bytes());
}
