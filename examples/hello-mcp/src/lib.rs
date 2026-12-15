#![forbid(unsafe_code)]
use std::error::Error;
use std::io::{self, BufRead, Write};

use chio_core::capability::{
    scope::{ChioScope, Operation, ToolGrant},
    token::CapabilityToken,
};
use chio_core::{AuthorityRole, Keypair, RoleSigner};
use chio_kernel::{
    AuthorityProfile, ChioKernel, KernelAuthorities, KernelAuthoritiesSpec, KernelConfig,
    KernelError, ToolCallOutput, ToolCallRequest, ToolServerConnection,
    DEFAULT_CHECKPOINT_BATCH_SIZE, DEFAULT_MAX_STREAM_DURATION_SECS,
    DEFAULT_MAX_STREAM_TOTAL_BYTES,
};
use chio_manifest::{RuntimeToolTopology, ToolDefinition, ToolManifest, VerifiedManifestRegistry};
use chio_mcp_edge::{ChioMcpEdge, McpEdgeConfig};
use serde_json::{json, Value};

const SERVER_ID: &str = "hello-mcp-srv";
const TOOL_NAME: &str = "hello_tool";

pub type HelloMcpResult<T> = Result<T, Box<dyn Error + Send + Sync>>;

struct HelloServer;

#[async_trait::async_trait]
impl ToolServerConnection for HelloServer {
    fn server_id(&self) -> &str {
        SERVER_ID
    }

    fn tool_names(&self) -> Vec<String> {
        vec![TOOL_NAME.to_string()]
    }

    async fn invoke(
        &self,
        tool_name: &str,
        arguments: Value,
        _nested_flow_bridge: Option<&mut dyn chio_kernel::NestedFlowBridge>,
    ) -> Result<Value, KernelError> {
        if tool_name != TOOL_NAME {
            return Err(KernelError::ToolNotRegistered(tool_name.to_string()));
        }
        let name = arguments
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("world");
        Ok(json!({
            "message": format!("hello from mcp, {name}"),
            "arguments": arguments,
        }))
    }
}

pub struct HelloMcpDemoState {
    kernel: ChioKernel,
    capability: CapabilityToken,
    agent_id: String,
    registry: VerifiedManifestRegistry,
}

impl HelloMcpDemoState {
    fn into_edge_parts(
        self,
    ) -> (
        ChioKernel,
        CapabilityToken,
        String,
        VerifiedManifestRegistry,
    ) {
        (self.kernel, self.capability, self.agent_id, self.registry)
    }

    fn into_bridge_parts(self) -> (ChioKernel, CapabilityToken, String) {
        (self.kernel, self.capability, self.agent_id)
    }
}

/// A local demo kernel: one freshly generated ML-DSA-87 key for each
/// authority role the local profile requires (Receipt, Dispatch and
/// Capability), and no other trusted issuer.
fn kernel_config() -> HelloMcpResult<KernelConfig> {
    let signer = |role| RoleSigner::new(role, std::sync::Arc::new(Keypair::generate()));
    let authorities = KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: signer(AuthorityRole::Receipt),
            dispatch: signer(AuthorityRole::Dispatch),
            capability: signer(AuthorityRole::Capability),
            checkpoint: None,
            finding_pool: None,
            exempt_dsse: None,
        },
        AuthorityProfile::Local,
    )?;
    Ok(KernelConfig {
        authorities: std::sync::Arc::new(authorities),
        verify_only_keys: Default::default(),
        capability_issuers: Default::default(),
        capability_trust_roots: Default::default(),
        max_delegation_depth: 5,
        policy_hash: "hello-mcp-policy".to_string(),
        allow_sampling: false,
        allow_sampling_tool_use: false,
        allow_elicitation: false,
        max_stream_duration_secs: DEFAULT_MAX_STREAM_DURATION_SECS,
        max_stream_total_bytes: DEFAULT_MAX_STREAM_TOTAL_BYTES,
        require_web3_evidence: false,
        allow_ephemeral_receipt_log: true,
        allow_ephemeral_revocation_store: true,
        checkpoint_batch_size: DEFAULT_CHECKPOINT_BATCH_SIZE,
        retention_config: None,
        memory_budget: chio_kernel::MemoryBudgetConfig::defaults(),
        deadlines: chio_kernel::HotPathDeadlineConfig::default(),
    })
}

fn manifest_signer() -> (RoleSigner, chio_core::PublicKey) {
    let key = Keypair::generate();
    let pin = key.public_key();
    let signer = RoleSigner::new(AuthorityRole::Manifest, std::sync::Arc::new(key));
    (signer, pin)
}

pub fn demo_manifest(signer: chio_core::KeyId) -> ToolManifest {
    ToolManifest {
        schema: chio_manifest::TOOL_MANIFEST_SCHEMA.to_string(),
        server_id: SERVER_ID.to_string(),
        name: "Hello MCP Server".to_string(),
        description: Some("Minimal governed MCP hello tool".to_string()),
        version: "0.1.0".to_string(),
        tools: vec![ToolDefinition {
            name: TOOL_NAME.to_string(),
            description: "Return a greeting payload".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "name": {"type": "string"}
                }
            }),
            output_schema: Some(json!({
                "type": "object",
                "properties": {
                    "message": {"type": "string"},
                    "arguments": {"type": "object"}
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
        signer,
    }
}

fn register_manifest(
    signed: chio_manifest::SignedManifest,
    pin: &chio_core::PublicKey,
) -> Result<VerifiedManifestRegistry, chio_manifest::VerifiedManifestAdmissionError> {
    let mut registry = VerifiedManifestRegistry::default();
    registry.register_public_only(signed, SERVER_ID, pin, RuntimeToolTopology::local())?;
    Ok(registry)
}

fn demo_registry() -> HelloMcpResult<VerifiedManifestRegistry> {
    let (signer, pin) = manifest_signer();
    let signed = chio_manifest::sign_manifest(&demo_manifest(pin.id()), &signer)?;
    Ok(register_manifest(signed, &pin)?)
}

pub fn build_demo_state() -> HelloMcpResult<HelloMcpDemoState> {
    let mut kernel = ChioKernel::new(kernel_config()?)?;
    kernel.register_tool_server(Box::new(HelloServer));

    let agent = Keypair::generate();
    let capability = kernel
        .issue_capability(
            &agent.public_key(),
            ChioScope {
                grants: vec![ToolGrant {
                    server_id: SERVER_ID.to_string(),
                    tool_name: TOOL_NAME.to_string(),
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
        .map_err(|error| -> Box<dyn Error + Send + Sync> {
            format!("issue capability: {error}").into()
        })?;

    Ok(HelloMcpDemoState {
        kernel,
        capability,
        agent_id: agent.public_key().id().to_hex(),
        registry: demo_registry()?,
    })
}

pub fn make_edge() -> HelloMcpResult<ChioMcpEdge> {
    let (kernel, capability, agent_id, registry) = build_demo_state()?.into_edge_parts();
    ChioMcpEdge::new_with_manifest_registry(
        McpEdgeConfig::default(),
        kernel,
        agent_id,
        vec![capability],
        &registry,
    )
    .map_err(|error| -> Box<dyn Error + Send + Sync> {
        format!("create hello-mcp edge: {error}").into()
    })
}

pub fn serve_stdio() -> HelloMcpResult<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    serve_reader(stdin.lock(), stdout.lock())
}

pub fn serve_reader<R, W>(mut reader: R, mut writer: W) -> HelloMcpResult<()>
where
    R: BufRead,
    W: Write,
{
    let mut edge = make_edge()?;

    // Bound allocation before parsing or skipping whitespace. The extra byte
    // distinguishes an exact-size EOF frame from a truncated oversized frame.
    const MAX_FRAME_BYTES: usize = 1024 * 1024;
    loop {
        let mut frame = Vec::new();
        let count = std::io::Read::take(&mut reader, MAX_FRAME_BYTES as u64 + 1)
            .read_until(b'\n', &mut frame)?;
        if count == 0 {
            break;
        }
        if count > MAX_FRAME_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "JSON-RPC frame exceeds its byte limit",
            )
            .into());
        }
        if frame.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let message = chio_mcp_edge::decode_mcp_request(&frame, MAX_FRAME_BYTES)?;
        if let Some(response) = edge.handle_jsonrpc(message) {
            serde_json::to_writer(&mut writer, &response)?;
            writeln!(&mut writer)?;
            writer.flush()?;
        }
    }

    Ok(())
}

pub fn bridge_call_value() -> HelloMcpResult<Value> {
    let (kernel, capability, agent_id) = build_demo_state()?.into_bridge_parts();
    let response = kernel.evaluate_tool_call_blocking_with_metadata(
        &ToolCallRequest {
            request_id: "hello-mcp-bridge".to_string(),
            capability,
            tool_name: TOOL_NAME.to_string(),
            server_id: SERVER_ID.to_string(),
            agent_id,
            arguments: json!({"name": "world"}),
            dpop_proof: None,
            execution_nonce: None,
            governed_intent: None,
            approval_token: None,
            approval_tokens: Vec::new(),
            threshold_approval_proposal: None,
            supplemental_authorization: None,
            model_metadata: None,
            federated_origin_kernel_id: None,
            declassification_grant: None,
        },
        None,
    )?;

    let output = match response.output {
        Some(ToolCallOutput::Value(value)) => value,
        Some(ToolCallOutput::Stream(stream)) => json!({
            "chunks": stream
                .chunks
                .into_iter()
                .map(|chunk| chunk.data)
                .collect::<Vec<_>>(),
        }),
        None => Value::Null,
    };

    Ok(json!({
        "receipt_id": response.receipt.id,
        "decision": response.receipt.decision,
        "output": output,
    }))
}

pub fn write_bridge_call<W: Write>(mut writer: W) -> HelloMcpResult<()> {
    serde_json::to_writer_pretty(&mut writer, &bridge_call_value()?)?;
    writeln!(&mut writer)?;
    Ok(())
}

pub fn parse_mode_arg(args: impl IntoIterator<Item = String>) -> HelloMcpResult<String> {
    let mut args = args.into_iter();
    let _program = args.next();
    let mode = args.next().unwrap_or_else(|| "serve".to_string());
    if let Some(extra) = args.next() {
        return Err(format!("unexpected argument: {extra}").into());
    }
    Ok(mode)
}

pub fn run_mode(mode: &str) -> HelloMcpResult<()> {
    match mode {
        "serve" => serve_stdio(),
        "bridge-call" => write_bridge_call(io::stdout()),
        other => Err(format!("unknown mode: {other}").into()),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        bridge_call_value, make_edge, parse_mode_arg, serve_reader, HelloMcpResult, HelloServer,
        TOOL_NAME,
    };
    use chio_kernel::{KernelError, ToolServerConnection};
    use serde_json::{json, Value};
    use std::io::Cursor;

    #[test]
    fn foreign_manifest_pin_is_refused() -> HelloMcpResult<()> {
        let (signer, pin) = super::manifest_signer();
        let foreign_pin = super::Keypair::generate().public_key();
        assert_ne!(pin.id(), foreign_pin.id());
        let signed = chio_manifest::sign_manifest(&super::demo_manifest(pin.id()), &signer)?;
        let registry = super::register_manifest(signed.clone(), &pin)?;
        let verified = registry
            .verified_manifest(super::SERVER_ID)
            .ok_or("missing verified MCP manifest")?;
        assert_eq!(verified.manifest.signer, pin.id());
        chio_manifest::verify_manifest(verified, &pin)?;
        assert!(matches!(
            super::register_manifest(signed, &foreign_pin),
            Err(chio_manifest::VerifiedManifestAdmissionError::Manifest(
                chio_manifest::ManifestError::VerificationFailed
            ))
        ));
        Ok(())
    }

    #[test]
    fn inbound_authority_example_bounds_frames_before_whitespace_or_json() {
        let mut output = Vec::new();
        assert!(serve_reader(Cursor::new(vec![b' '; 1024 * 1024 + 1]), &mut output).is_err());
        assert!(output.is_empty());
    }

    fn initialize_edge(edge: &mut chio_mcp_edge::ChioMcpEdge) -> HelloMcpResult<()> {
        let initialize = edge
            .handle_jsonrpc(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {}
            }))
            .ok_or_else(|| {
                KernelError::ToolServerError("missing initialize response".to_string())
            })?;
        assert!(initialize.get("error").is_none());

        assert!(edge
            .handle_jsonrpc(json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized",
                "params": {}
            }))
            .is_none());
        Ok(())
    }

    #[test]
    fn parse_mode_arg_rejects_extra_positionals() {
        let result = parse_mode_arg([
            "hello-mcp".to_string(),
            "bridge-call".to_string(),
            "extra".to_string(),
        ]);

        assert!(result.is_err(), "extra positional args should be rejected");
    }

    #[test]
    fn mcp_lifecycle_direct_jsonrpc_lists_and_calls_tool() -> HelloMcpResult<()> {
        let mut edge = make_edge()?;
        initialize_edge(&mut edge)?;

        let listed = edge
            .handle_jsonrpc(json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/list",
                "params": {}
            }))
            .ok_or_else(|| {
                KernelError::ToolServerError("missing tools/list response".to_string())
            })?;
        assert_eq!(listed["result"]["tools"][0]["name"], TOOL_NAME);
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
                    "name": TOOL_NAME,
                    "arguments": { "name": "world" }
                }
            }))
            .ok_or_else(|| {
                KernelError::ToolServerError("missing tools/call response".to_string())
            })?;
        assert_eq!(called["result"]["isError"], false);
        assert_eq!(
            called["result"]["structuredContent"]["message"],
            "hello from mcp, world"
        );
        Ok(())
    }

    #[test]
    fn stdio_reader_ignores_notifications_and_writes_request_responses() -> HelloMcpResult<()> {
        let input = [
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}).to_string(),
            json!({"jsonrpc":"2.0","method":"notifications/initialized","params":{}}).to_string(),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}).to_string(),
        ]
        .join("\n");
        let mut output = Vec::new();

        serve_reader(Cursor::new(format!("{input}\n")), &mut output)?;

        let lines = String::from_utf8(output)?;
        let responses = lines
            .lines()
            .map(serde_json::from_str::<Value>)
            .collect::<Result<Vec<_>, _>>()?;
        assert_eq!(responses.len(), 2);
        assert_eq!(responses[0]["id"], 1);
        assert_eq!(responses[1]["id"], 2);
        assert_eq!(responses[1]["result"]["tools"][0]["name"], TOOL_NAME);
        Ok(())
    }

    #[test]
    fn inbound_authority_example_rejects_original_duplicate_fields() {
        let input = r#"{"jsonrpc":"2.0","id":1,"id":2,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"reader","version":"1"}}}"#;
        let mut output = Vec::new();
        assert!(serve_reader(Cursor::new(format!("{input}\n")), &mut output).is_err());
        assert!(output.is_empty());
    }

    #[test]
    fn bridge_call_value_exposes_receipt_and_output() -> HelloMcpResult<()> {
        let bridge = bridge_call_value()?;

        assert!(bridge["receipt_id"]
            .as_str()
            .is_some_and(|id| !id.is_empty()));
        assert_eq!(bridge["decision"]["verdict"], "allow");
        assert_eq!(bridge["output"]["message"], "hello from mcp, world");
        Ok(())
    }

    #[tokio::test]
    async fn hello_server_rejects_unknown_tool_names() -> HelloMcpResult<()> {
        let error = match HelloServer.invoke("not_hello_tool", json!({}), None).await {
            Ok(value) => {
                return Err(KernelError::ToolServerError(format!(
                    "unknown tool must fail closed, got {value}"
                ))
                .into());
            }
            Err(error) => error,
        };

        assert!(matches!(error, KernelError::ToolNotRegistered(tool) if tool == "not_hello_tool"));
        Ok(())
    }
}
