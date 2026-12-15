use chio_core::crypto::Keypair;
use chio_kernel::{
    ChioKernel, InMemoryExecutionNonceStore, KernelError, NestedFlowBridge, ToolServerConnection,
};
use chio_manifest::{ToolDefinition, ToolManifest};
use chio_test_support::prelude::*;
use serde_json::{json, Value};

use super::*;
use crate::tests::{capability_for_tool, test_kernel_config};

struct MockToolServer;

#[async_trait::async_trait]
impl ToolServerConnection for MockToolServer {
    fn server_id(&self) -> &str {
        "test-srv"
    }

    fn tool_names(&self) -> Vec<String> {
        vec!["echo".to_string()]
    }

    async fn invoke(
        &self,
        _tool_name: &str,
        _arguments: Value,
        _nested_flow_bridge: Option<&mut dyn NestedFlowBridge>,
    ) -> Result<Value, KernelError> {
        Ok(json!({"result": "ok"}))
    }
}

fn test_manifest() -> ToolManifest {
    ToolManifest {
        schema: chio_manifest::TOOL_MANIFEST_SCHEMA.to_string(),
        server_id: "test-srv".to_string(),
        name: "Test Server".to_string(),
        description: Some("Test".to_string()),
        version: "1.0.0".to_string(),
        tools: vec![ToolDefinition {
            name: "echo".to_string(),
            description: "Echo input".to_string(),
            input_schema: json!({"type": "object"}),
            output_schema: None,
            pricing: None,
            annotations: chio_manifest::ToolAnnotations {
                read_only: true,
                destructive: false,
                idempotent: false,
                requires_approval: false,
            },
            latency_hint: None,
            flow: None,
        }],
        server_tools: Vec::new(),
        required_permissions: None,
        signer: FixtureAuthority::Test.pin().id(),
    }
}

fn text_message(text: &str) -> SendMessageRequest {
    SendMessageRequest {
        message: A2aMessage {
            role: "user".to_string(),
            parts: vec![A2aPart::Text {
                text: text.to_string(),
            }],
            metadata: None,
        },
        metadata: None,
    }
}

#[test]
fn strict_nonce_retries_require_and_accept_stable_request_ids() {
    let mut edge = ChioA2aEdge::new(A2aEdgeConfig::default(), vec![test_manifest()]).test_unwrap();
    let (config, kernel_issuer) = test_kernel_config();
    let mut kernel = ChioKernel::new(config).test_unwrap();
    let nonce_config = chio_kernel::ExecutionNonceConfig {
        require_nonce: true,
        ..Default::default()
    };
    kernel.set_execution_nonce_store(
        nonce_config.clone(),
        Box::new(InMemoryExecutionNonceStore::from_config(&nonce_config)),
    );
    kernel.register_tool_server(Box::new(MockToolServer));

    let subject = Keypair::generate();
    let execution = A2aKernelExecutionContext {
        capability: capability_for_tool(&kernel_issuer, &subject, "test-srv", "echo"),
        agent_id: subject.public_key().id().to_hex(),
        dpop_proof: None,
        execution_nonce: None,
        governed_intent: None,
        approval_token: None,
        approval_tokens: Vec::new(),
        threshold_approval_proposal: None,
        supplemental_authorization: None,
        model_metadata: None,
    };

    let request_id = "a2a-strict-nonce-retry";
    let request = text_message("hello");
    let response = edge
        .handle_send_message_with_request_id(request_id, "echo", &request, &kernel, &execution)
        .test_unwrap();

    assert_eq!(response.status, TaskStatus::Working);
    assert!(response.message.is_none());
    assert!(response
        .status_message
        .as_deref()
        .test_expect("preflight should explain retry requirement")
        .contains("execution nonce preflight"));
    let metadata = response
        .metadata
        .test_expect("strict preflight should attach metadata");
    assert_eq!(metadata["chio"]["decision"].as_str(), Some("allow"));
    assert_eq!(
        metadata["chio"]["terminalState"]["state"].as_str(),
        Some("incomplete")
    );
    assert!(metadata["chio"]["executionNonce"]["nonce"]["nonce_id"]
        .as_str()
        .is_some());
    let execution_nonce = serde_json::from_value(metadata["chio"]["executionNonce"].clone())
        .test_expect("preflight metadata should contain a signed execution nonce");
    let retry_execution = A2aKernelExecutionContext {
        execution_nonce: Some(execution_nonce),
        ..execution.clone()
    };

    let send_error = edge
        .handle_send_message("echo", &request, &kernel, &retry_execution)
        .test_expect_err("generated send IDs must reject execution nonces");
    assert!(send_error
        .to_string()
        .contains("handle_send_message_with_request_id"));

    let retry = edge
        .handle_send_message_with_request_id(
            request_id,
            "echo",
            &request,
            &kernel,
            &retry_execution,
        )
        .test_expect("stable send retry should execute");
    assert_eq!(retry.status, TaskStatus::Completed);
}
