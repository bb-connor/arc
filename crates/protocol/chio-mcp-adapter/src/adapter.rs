use std::sync::{Arc, Mutex};

use chio_core::{
    CompletionResult, PromptDefinition, PromptResult, ResourceContent, ResourceDefinition,
    ResourceTemplateDefinition, ServerId,
};
use chio_kernel::{NestedFlowBridge, ToolDispatchContext};
use chio_manifest::ToolManifest;
use tracing::warn;

use crate::edge::{AdapterError, McpServerCapabilities, McpToolInfo, McpToolResult, McpTransport};
use crate::manifest;
use crate::result_mapping::mcp_tool_result_to_chio_value;
use crate::transport::StdioMcpTransport;

pub(crate) fn merge_shutdown_error(
    primary: AdapterError,
    shutdown: Result<(), AdapterError>,
) -> AdapterError {
    match shutdown {
        Ok(()) => primary,
        Err(shutdown_error) => AdapterError::ConnectionFailed(format!(
            "{primary}; terminal receipt persistence also failed: {shutdown_error}"
        )),
    }
}

/// Configuration for the MCP adapter.
#[derive(Clone)]
pub struct McpAdapterConfig {
    /// Server ID to assign to the wrapped MCP server.
    pub server_id: ServerId,

    /// Human-readable name for the adapted server.
    pub server_name: String,

    /// Version string for the adapted server.
    pub server_version: String,

    /// Manifest-role key ID provisioned for this server independently of discovery.
    pub signer: chio_core::KeyId,
}

/// Adapter that wraps an MCP server as a Chio tool server.
///
#[derive(Clone)]
pub struct McpAdapter {
    pub(crate) config: McpAdapterConfig,
    pub(crate) transport: Arc<dyn McpTransport>,
    native_enforcement_evidence: Option<chio_cage::FullyEnforcedEvidence>,
    native_enforcement_receipt: Option<chio_core::receipt::body::ChioReceipt>,
}

/// Transport wrapper that serializes upstream MCP calls through one shared gate.
///
/// This is useful when multiple Chio sessions need to share a single wrapped
/// MCP transport without tripping the transport's single-active-request guard.
pub struct SerializedMcpTransport {
    inner: Arc<dyn McpTransport>,
    request_gate: Mutex<()>,
}

impl SerializedMcpTransport {
    pub fn from_arc(inner: Arc<dyn McpTransport>) -> Self {
        Self {
            inner,
            request_gate: Mutex::new(()),
        }
    }

    fn with_request_gate<T>(
        &self,
        action: impl FnOnce(&dyn McpTransport) -> Result<T, AdapterError>,
    ) -> Result<T, AdapterError> {
        let _guard = self.request_gate.lock().map_err(|error| {
            AdapterError::ConnectionFailed(format!("shared MCP transport gate poisoned: {error}"))
        })?;
        action(self.inner.as_ref())
    }
}

impl McpTransport for SerializedMcpTransport {
    fn capabilities(&self) -> McpServerCapabilities {
        self.inner.capabilities()
    }

    fn list_tools(&self) -> Result<Vec<McpToolInfo>, AdapterError> {
        self.with_request_gate(|inner| inner.list_tools())
    }

    fn call_tool(
        &self,
        tool_name: &str,
        arguments: serde_json::Value,
    ) -> Result<McpToolResult, AdapterError> {
        self.with_request_gate(|inner| inner.call_tool(tool_name, arguments))
    }

    fn call_tool_with_nested_flow(
        &self,
        tool_name: &str,
        arguments: serde_json::Value,
        nested_flow_bridge: Option<&mut dyn NestedFlowBridge>,
    ) -> Result<McpToolResult, AdapterError> {
        self.with_request_gate(|inner| {
            inner.call_tool_with_nested_flow(tool_name, arguments, nested_flow_bridge)
        })
    }

    fn call_tool_in_context(
        &self,
        context: &ToolDispatchContext,
        tool_name: &str,
        arguments: serde_json::Value,
        nested_flow_bridge: Option<&mut dyn NestedFlowBridge>,
    ) -> Result<McpToolResult, AdapterError> {
        self.with_request_gate(|inner| {
            inner.call_tool_in_context(context, tool_name, arguments, nested_flow_bridge)
        })
    }

    fn prepare_delivery(&self) -> Result<(), AdapterError> {
        self.with_request_gate(|inner| inner.prepare_delivery())
    }

    fn list_resources(&self) -> Result<Vec<ResourceDefinition>, AdapterError> {
        self.with_request_gate(|inner| inner.list_resources())
    }

    fn list_resource_templates(&self) -> Result<Vec<ResourceTemplateDefinition>, AdapterError> {
        self.with_request_gate(|inner| inner.list_resource_templates())
    }

    fn read_resource(&self, uri: &str) -> Result<Option<Vec<ResourceContent>>, AdapterError> {
        self.with_request_gate(|inner| inner.read_resource(uri))
    }

    fn list_prompts(&self) -> Result<Vec<PromptDefinition>, AdapterError> {
        self.with_request_gate(|inner| inner.list_prompts())
    }

    fn get_prompt(
        &self,
        name: &str,
        arguments: serde_json::Value,
    ) -> Result<Option<PromptResult>, AdapterError> {
        self.with_request_gate(|inner| inner.get_prompt(name, arguments))
    }

    fn complete_prompt_argument(
        &self,
        name: &str,
        argument_name: &str,
        value: &str,
        context: &serde_json::Value,
    ) -> Result<Option<CompletionResult>, AdapterError> {
        self.with_request_gate(|inner| {
            inner.complete_prompt_argument(name, argument_name, value, context)
        })
    }

    fn complete_resource_argument(
        &self,
        uri: &str,
        argument_name: &str,
        value: &str,
        context: &serde_json::Value,
    ) -> Result<Option<CompletionResult>, AdapterError> {
        self.with_request_gate(|inner| {
            inner.complete_resource_argument(uri, argument_name, value, context)
        })
    }

    fn drain_notifications(&self) -> Vec<serde_json::Value> {
        self.with_request_gate(|inner| Ok(inner.drain_notifications()))
            .unwrap_or_else(|error| {
                warn!(error = %error, "wrapped MCP notification drain failed");
                vec![]
            })
    }

    fn shutdown(&self) -> Result<(), AdapterError> {
        // Shutdown must be able to cancel the request currently holding the
        // serialization gate. The underlying transport owns that cancellation
        // and terminal-evidence synchronization.
        self.inner.shutdown()
    }
}

impl McpAdapter {
    pub fn new(config: McpAdapterConfig, transport: Box<dyn McpTransport>) -> Self {
        Self {
            config,
            transport: Arc::from(transport),
            native_enforcement_evidence: None,
            native_enforcement_receipt: None,
        }
    }

    /// Shut down the upstream transport and persist terminal security evidence.
    pub fn shutdown(&self) -> Result<(), AdapterError> {
        self.transport.shutdown()
    }

    /// Create an adapter that spawns an MCP server as a subprocess.
    ///
    /// This is a convenience constructor that creates a [`StdioMcpTransport`]
    /// and wraps it in an `McpAdapter`. The MCP server is spawned immediately
    /// and the `initialize` handshake is performed before this returns.
    pub fn from_command(
        command: &str,
        args: &[&str],
        config: McpAdapterConfig,
        launch: crate::transport::CageRequiredLaunch,
    ) -> Result<Self, AdapterError> {
        Self::from_command_with_timeouts(
            command,
            args,
            config,
            launch,
            crate::transport::StdioRequestTimeouts::default(),
        )
    }

    /// Create an authorized subprocess adapter with operator-selected request deadlines.
    pub fn from_command_with_timeouts(
        command: &str,
        args: &[&str],
        config: McpAdapterConfig,
        launch: crate::transport::CageRequiredLaunch,
        request_timeouts: crate::transport::StdioRequestTimeouts,
    ) -> Result<Self, AdapterError> {
        if launch.server_id() != config.server_id {
            return Err(AdapterError::ConnectionFailed(
                "native MCP launch authorization belongs to a different server".to_string(),
            ));
        }
        let transport =
            StdioMcpTransport::spawn_with_timeouts(command, args, launch, request_timeouts)?;
        let (evidence, receipt) = spawn_enforcement(&transport)?;
        Ok(Self::with_native_enforcement(
            config,
            Box::new(transport),
            evidence,
            receipt,
        ))
    }

    /// Adapt a spawned cage-required transport that another owner also reads.
    /// The adapter serializes its requests over the shared transport and
    /// carries the spawn-time enforcement evidence and persisted receipt.
    pub fn from_shared_enforced_transport(
        config: McpAdapterConfig,
        transport: StdioMcpTransport,
    ) -> Result<(Arc<dyn McpTransport>, Self), AdapterError> {
        let (evidence, receipt) = spawn_enforcement(&transport)?;
        let shared: Arc<dyn McpTransport> = Arc::new(transport);
        let adapter = Self::with_native_enforcement(
            config,
            Box::new(SerializedMcpTransport::from_arc(Arc::clone(&shared))),
            evidence,
            receipt,
        );
        Ok((shared, adapter))
    }

    fn with_native_enforcement(
        config: McpAdapterConfig,
        transport: Box<dyn McpTransport>,
        evidence: chio_cage::FullyEnforcedEvidence,
        receipt: chio_core::receipt::body::ChioReceipt,
    ) -> Self {
        let mut adapter = Self::new(config, transport);
        adapter.native_enforcement_evidence = Some(evidence);
        adapter.native_enforcement_receipt = Some(receipt);
        adapter
    }

    #[must_use]
    pub fn native_enforcement_evidence(&self) -> Option<&chio_cage::FullyEnforcedEvidence> {
        self.native_enforcement_evidence.as_ref()
    }

    #[must_use]
    pub fn native_enforcement_receipt(&self) -> Option<&chio_core::receipt::body::ChioReceipt> {
        self.native_enforcement_receipt.as_ref()
    }

    /// Project the discovered tools into an unsigned manifest.
    /// Registration still requires the verified publisher manifest for this server.
    pub fn generate_manifest(&self) -> Result<ToolManifest, AdapterError> {
        let mcp_tools = self.transport.list_tools()?;
        manifest::generate_manifest(&self.config, mcp_tools)
    }

    pub fn capabilities(&self) -> McpServerCapabilities {
        self.transport.capabilities()
    }

    /// Invoke a tool on the wrapped MCP server.
    ///
    /// This translates the Chio-style call into an MCP `tools/call` request
    /// and converts the response back.
    pub fn invoke(
        &self,
        tool_name: &str,
        arguments: serde_json::Value,
    ) -> Result<serde_json::Value, AdapterError> {
        self.invoke_with_nested_flow(tool_name, arguments, None)
    }

    pub fn invoke_with_nested_flow(
        &self,
        tool_name: &str,
        arguments: serde_json::Value,
        nested_flow_bridge: Option<&mut dyn NestedFlowBridge>,
    ) -> Result<serde_json::Value, AdapterError> {
        let result =
            self.transport
                .call_tool_with_nested_flow(tool_name, arguments, nested_flow_bridge)?;

        Ok(mcp_tool_result_to_chio_value(result))
    }

    /// Invoke with the kernel's dispatch identity forwarded to the server.
    pub fn invoke_in_context(
        &self,
        context: &ToolDispatchContext,
        tool_name: &str,
        arguments: serde_json::Value,
        nested_flow_bridge: Option<&mut dyn NestedFlowBridge>,
    ) -> Result<serde_json::Value, AdapterError> {
        let result = self.transport.call_tool_in_context(
            context,
            tool_name,
            arguments,
            nested_flow_bridge,
        )?;
        Ok(mcp_tool_result_to_chio_value(result))
    }

    /// Prove the upstream is reachable before a durable dispatch commits.
    pub fn prepare_delivery(&self) -> Result<(), AdapterError> {
        self.transport.prepare_delivery()
    }

    pub fn list_resources(&self) -> Result<Vec<ResourceDefinition>, AdapterError> {
        self.transport.list_resources()
    }

    pub fn list_resource_templates(&self) -> Result<Vec<ResourceTemplateDefinition>, AdapterError> {
        self.transport.list_resource_templates()
    }

    pub fn read_resource(&self, uri: &str) -> Result<Option<Vec<ResourceContent>>, AdapterError> {
        self.transport.read_resource(uri)
    }

    pub fn list_prompts(&self) -> Result<Vec<PromptDefinition>, AdapterError> {
        self.transport.list_prompts()
    }

    pub fn get_prompt(
        &self,
        name: &str,
        arguments: serde_json::Value,
    ) -> Result<Option<PromptResult>, AdapterError> {
        self.transport.get_prompt(name, arguments)
    }

    pub fn complete_prompt_argument(
        &self,
        name: &str,
        argument_name: &str,
        value: &str,
        context: &serde_json::Value,
    ) -> Result<Option<CompletionResult>, AdapterError> {
        self.transport
            .complete_prompt_argument(name, argument_name, value, context)
    }

    pub fn complete_resource_argument(
        &self,
        uri: &str,
        argument_name: &str,
        value: &str,
        context: &serde_json::Value,
    ) -> Result<Option<CompletionResult>, AdapterError> {
        self.transport
            .complete_resource_argument(uri, argument_name, value, context)
    }
}

/// The fully enforced evidence and persisted receipt a cage-required spawn
/// must have produced. A spawn without both is shut down and refused.
fn spawn_enforcement(
    transport: &StdioMcpTransport,
) -> Result<
    (
        chio_cage::FullyEnforcedEvidence,
        chio_core::receipt::body::ChioReceipt,
    ),
    AdapterError,
> {
    let Some(evidence) = transport.enforcement_evidence().cloned() else {
        let error = AdapterError::ConnectionFailed(
            "cage-required transport returned no fully enforced evidence".into(),
        );
        return Err(merge_shutdown_error(error, transport.shutdown()));
    };
    let Some(receipt) = transport.enforcement_receipt().cloned() else {
        let error = AdapterError::ConnectionFailed(
            "cage-required transport returned no persisted enforcement receipt".into(),
        );
        return Err(merge_shutdown_error(error, transport.shutdown()));
    };
    Ok((evidence, receipt))
}
