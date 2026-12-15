#![allow(clippy::expect_used, clippy::unwrap_used)]

use chio_core::capability::scope::{ChioScope, Operation, ToolGrant};
use chio_core::crypto::Keypair;
use chio_kernel::test_support::edge;
use chio_kernel::{ChioKernel, KernelError, ToolServerConnection};
use chio_manifest::{ToolDefinition, ToolManifest};
use chio_mcp_edge::{ChioMcpEdge, McpEdgeConfig};
use serde_json::{json, Value};

struct EchoServer;

#[async_trait::async_trait]
impl ToolServerConnection for EchoServer {
    fn server_id(&self) -> &str {
        "srv"
    }

    fn tool_names(&self) -> Vec<String> {
        vec!["echo_json".to_string()]
    }

    async fn invoke(
        &self,
        _tool_name: &str,
        _arguments: Value,
        _nested_flow_bridge: Option<&mut dyn chio_kernel::NestedFlowBridge>,
    ) -> Result<Value, KernelError> {
        Ok(json!({
            "temperature": 22.5,
            "conditions": "Partly cloudy",
        }))
    }
}

fn make_edge() -> ChioMcpEdge {
    let authority = Keypair::generate();
    let mut config = edge::test_kernel_config(edge::role_authorities(authority.clone()).unwrap());
    config.max_delegation_depth = 5;
    config.policy_hash = "edge-policy".to_string();
    config.allow_sampling = true;
    let mut kernel = ChioKernel::new(config).unwrap();
    kernel.register_tool_server(Box::new(EchoServer));

    let agent = Keypair::generate();
    let capabilities = vec![edge::make_pinned_capability(
        &kernel,
        &agent.public_key(),
        ChioScope {
            grants: vec![ToolGrant {
                server_id: "srv".to_string(),
                tool_name: "echo_json".to_string(),
                operations: vec![Operation::Invoke],
                constraints: vec![],
                max_invocations: None,
                max_cost_per_invocation: None,
                max_total_cost: None,
                dpop_required: None,
            }],
            ..ChioScope::default()
        },
        300,
    )
    .expect("issue capability")];
    let manifest_key = Keypair::generate();

    ChioMcpEdge::new(
        McpEdgeConfig::default(),
        kernel,
        agent.public_key().id().to_hex(),
        capabilities,
        vec![ToolManifest {
            schema: chio_manifest::TOOL_MANIFEST_SCHEMA.to_string(),
            server_id: "srv".to_string(),
            name: "Echo Server".to_string(),
            description: Some("loopback echo server".to_string()),
            version: "0.1.0".to_string(),
            tools: vec![ToolDefinition {
                name: "echo_json".to_string(),
                description: "Echo structured weather data".to_string(),
                input_schema: json!({"type": "object"}),
                output_schema: Some(json!({
                    "type": "object",
                    "properties": {
                        "temperature": { "type": "number" },
                        "conditions": { "type": "string" }
                    }
                })),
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
            signer: manifest_key.public_key().id(),
        }],
    )
    .expect("create MCP edge")
}

#[test]
fn edge_handles_initialize_list_and_call_round_trip() {
    let mut edge = make_edge();

    let initialize = edge
        .handle_jsonrpc(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {}
        }))
        .expect("initialize response");
    assert!(initialize.get("error").is_none());

    assert!(edge
        .handle_jsonrpc(json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
            "params": {}
        }))
        .is_none());

    let listed = edge
        .handle_jsonrpc(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        }))
        .expect("tools/list response");
    assert_eq!(listed["result"]["tools"][0]["name"], "echo_json");
    assert_eq!(
        listed["result"]["tools"][0]["inputSchema"]["type"],
        "object"
    );

    let called = edge
        .handle_jsonrpc(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "echo_json",
                "arguments": { "city": "Boston" }
            }
        }))
        .expect("tools/call response");
    assert_eq!(called["result"]["isError"], false);
    assert_eq!(called["result"]["structuredContent"]["temperature"], 22.5);
    assert!(called["result"]["content"][0]["text"]
        .as_str()
        .expect("text content")
        .contains("temperature"));
}
