// `chio mcp wrap` -- stdio child orchestration with verdict gating per
// `tools/call`.
//
// Flow:
//
//   1. Spawn the user's MCP server via [`StdioMcpTransport::spawn`] (the
//      transport performs the `initialize` handshake and drives
//      newline-delimited JSON-RPC over stdio).
//   2. Pull `tools/list` once on warmup so we can render the inferred
//      capability scope manifest scaffold and the IDE config blobs.
//   3. Stream a JSON-RPC frame loop on stdin: each `tools/call` is gated
//      by [`VerdictGate`] before being forwarded to the wrapped child;
//      denials are surfaced as JSON-RPC errors with a deterministic
//      `urn:chio:` reason code.
//
// The verdict gate is a trait so the e2e test can inject a pure-Rust gate.
// By default this stdio wrapper is manifest-gated pass-through. When
// `--strict-execution-nonce` is enabled, allowed tool calls are executed
// through a local kernel preflight plus nonce-presenting dispatch path.

use super::*;

use super::cage_policy::{load_native_mcp_launch, load_strict_wrap_launch};
use super::ide::IdeTarget;
use super::manifest::load_manifest_allowlist;
#[path = "wrap/authorities.rs"]
mod authorities;
use authorities::StrictWrap;

const MCP_WRAP_PROTOCOL_VERSION: &str = "2025-11-25";
const MAX_MCP_WRAP_FRAME_BYTES: usize = 1024 * 1024;

/// Decision returned by a [`VerdictGate`] for a single `tools/call`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WrapVerdict {
    /// Forward the request to the wrapped MCP server.
    Allow,
    /// Reject the request; render a JSON-RPC error using the supplied
    /// `urn:chio:error:*` code and human-readable reason.
    Deny { code: String, reason: String },
}

/// Verdict gate consumed by [`run_wrap_with_gate`]. The default gate
/// applied by `chio mcp wrap` infers per-tool scopes from `tools/list`
/// and denies any tool that is not yet promoted in the user's manifest.
pub(crate) trait VerdictGate {
    fn evaluate(&self, tool_name: &str, arguments: &serde_json::Value) -> WrapVerdict;
}

/// Default-deny gate keyed off the manifest scaffold. Tools whose
/// capability has been promoted to `allow = true` pass; everything else
/// denies with `urn:chio:error:capability:scope-exceeded`.
pub(crate) struct ManifestVerdictGate {
    pub allowed: std::collections::BTreeSet<String>,
}

impl VerdictGate for ManifestVerdictGate {
    fn evaluate(&self, tool_name: &str, _arguments: &serde_json::Value) -> WrapVerdict {
        if self.allowed.contains(tool_name) {
            WrapVerdict::Allow
        } else {
            WrapVerdict::Deny {
                code: "urn:chio:error:capability:scope-exceeded".to_string(),
                reason: format!(
                    "tool '{tool_name}' is not promoted in the chio mcp wrap manifest scaffold"
                ),
            }
        }
    }
}

/// CLI argument bundle for `chio mcp wrap`.
#[derive(clap::Args, Debug)]
#[command(
    after_help = "Receipt persistence is unsupported by mcp wrap. --receipt-db is rejected before startup; successful tool results carry no receipt-bound verification."
)]
pub(crate) struct McpWrapArgs {
    /// Server ID to assign to the wrapped MCP server inside the inferred
    /// manifest scaffold.
    #[arg(long, default_value = "mcp")]
    pub(crate) server_id: String,

    /// Optional path to the user's manifest scaffold. When absent the
    /// command renders the inferred scaffold to stdout instead of running
    /// the wrap loop.
    #[arg(long)]
    pub(crate) manifest: Option<std::path::PathBuf>,

    /// Canonical signed policy that authorizes the exact native launch.
    #[arg(
        long,
        value_name = "PATH",
        requires = "cage_policy_signer",
        conflicts_with_all = ["tools_fixture", "e2e_fixture"]
    )]
    pub(crate) cage_policy: Option<std::path::PathBuf>,

    /// Externally configured public key trusted to sign the launch policy.
    #[arg(long, value_name = "PUBLIC_KEY", requires = "cage_policy")]
    pub(crate) cage_policy_signer: Option<String>,

    /// Print the inferred capability-scope manifest scaffold and exit.
    #[arg(long, default_value_t = false)]
    pub(crate) print_scopes: bool,

    /// IDE target for `--emit-config`. When set, the command prints the
    /// paste-ready config for the requested IDE and exits without spawning
    /// the wrapped child.
    #[arg(long, value_enum)]
    pub(crate) emit_config: Option<IdeTarget>,

    /// Display name surfaced inside emitted IDE config blobs.
    #[arg(long)]
    pub(crate) display_name: Option<String>,

    /// Render the manifest scaffold from a JSON `tools/list` fixture file
    /// instead of spawning the wrapped child. Used by the scope inference
    /// and emit-config tests so they stay hermetic on shared CI runners.
    #[arg(long)]
    pub(crate) tools_fixture: Option<std::path::PathBuf>,

    /// Drive the wrap loop against an in-process JSON-RPC fixture (a
    /// JSON object with `tools` and `responses` arrays). Reads JSON-RPC
    /// frames from stdin and emits framed responses on stdout, gated by
    /// the manifest scaffold. Used by the e2e test so the
    /// stdio-orchestration round-trip can run without a real wrapped
    /// child.
    #[arg(long)]
    pub(crate) e2e_fixture: Option<std::path::PathBuf>,

    /// Execute allowed tool calls through a kernel path that mints and
    /// presents strict execution nonces before invoking the wrapped server.
    #[arg(
        long,
        default_value_t = false,
        conflicts_with_all = ["print_scopes", "emit_config", "tools_fixture"]
    )]
    pub(crate) strict_execution_nonce: bool,

    /// The kernel role seed files. Required for strict execution and
    /// refused without it.
    #[command(flatten)]
    pub(crate) kernel_roles: crate::KernelRoleSeedFiles,

    /// Independent Manifest public key in `pk1.` format. Required for strict
    /// in-process fixtures.
    #[arg(
        long,
        value_name = "PUBLIC_KEY",
        requires_all = ["strict_execution_nonce", "e2e_fixture"]
    )]
    pub(crate) fixture_manifest_key: Option<String>,

    /// The wrapped MCP server command and its arguments. Required unless
    /// `--tools-fixture` is supplied (the test-only path).
    #[arg(trailing_var_arg = true)]
    pub(crate) command: Vec<String>,
}

/// The strict-execution kernel authorities. The seed directory belongs to
/// strict execution only, so it is refused without it.
fn strict_authorities(
    args: &McpWrapArgs,
) -> Result<Option<chio_kernel::KernelAuthorities>, CliError> {
    match (args.strict_execution_nonce, args.kernel_roles.is_set()) {
        (true, _) => args
            .kernel_roles
            .authorities("--strict-execution-nonce")
            .map(Some),
        (false, true) => Err(CliError::cli_other_error(
            "the kernel role seed files apply only with --strict-execution-nonce",
        )),
        (false, false) => Ok(None),
    }
}

/// Render the wrap loop output for the dispatch arm. The default gate
/// reads the user's promoted manifest from disk; if no manifest is
/// supplied, every tool denies.
pub(crate) fn cmd_mcp_wrap_run(args: &McpWrapArgs) -> Result<(), CliError> {
    let authorities = strict_authorities(args)?;
    let allowed = match args.manifest.as_ref() {
        Some(path) => load_manifest_allowlist(path, &args.server_id)?,
        None => std::collections::BTreeSet::new(),
    };
    let gate = ManifestVerdictGate {
        allowed: allowed.clone(),
    };

    let (program, child_args) = split_wrapped_command(&args.command)?;
    let child_args_refs: Vec<&str> = child_args.iter().map(String::as_str).collect();
    let policy_path = args.cage_policy.as_deref().ok_or_else(|| {
        CliError::cli_other_error(
            "native MCP launch requires a signed, migration-bound cage policy".to_string(),
        )
    })?;
    let trusted_policy_signer = args.cage_policy_signer.as_deref().ok_or_else(|| {
        CliError::cli_other_error(
            "native MCP launch has no configured policy trust root".to_string(),
        )
    })?;
    let launch = match authorities.as_ref() {
        Some(installed) => load_strict_wrap_launch(
            policy_path,
            trusted_policy_signer,
            &program,
            &child_args_refs,
            &args.server_id,
            installed,
        )?,
        None => load_native_mcp_launch(
            policy_path,
            trusted_policy_signer,
            &program,
            &child_args_refs,
            None,
        )?,
    };
    if launch.server_id() != args.server_id {
        return Err(CliError::cli_other_error(
            "native MCP launch policy belongs to a different server".to_string(),
        ));
    }
    require_unprotected_wrap_compatible(launch.manifest_registry())?;
    let strict = authorities
        .map(|installed| StrictWrap::native(installed, &args.server_id, launch.manifest_registry()))
        .transpose()?;

    let transport = std::sync::Arc::new(
        chio_mcp_adapter::transport::StdioMcpTransport::spawn(&program, &child_args_refs, launch)
            .map_err(|e| {
            CliError::cli_other_error(format!(
                "failed to spawn wrapped MCP server '{program}': {e}"
            ))
        })?,
    );

    let operation = if transport.enforcement_evidence().is_none() {
        Err(CliError::cli_other_error(
            "cage-required MCP launch returned no fully enforced evidence".to_string(),
        ))
    } else if let Some(strict) = strict {
        match KernelMediatedMcpTransport::new(
            strict,
            Box::new(chio_mcp_adapter::adapter::SerializedMcpTransport::from_arc(
                transport.clone(),
            )),
            &allowed,
        ) {
            Ok(mediated) => run_wrap_with_gate(
                &mediated,
                &gate,
                std::io::stdin().lock(),
                std::io::stdout().lock(),
            )
            .map_err(|e| CliError::cli_other_error(format!("chio mcp wrap loop: {e}"))),
            Err(error) => Err(error),
        }
    } else {
        run_wrap_with_gate(
            transport.as_ref(),
            &gate,
            std::io::stdin().lock(),
            std::io::stdout().lock(),
        )
        .map_err(|e| CliError::cli_other_error(format!("chio mcp wrap loop: {e}")))
    };
    let shutdown = transport.shutdown().map_err(|error| {
        CliError::cli_other_error(format!(
            "wrapped MCP terminal receipt persistence failed: {error}"
        ))
    });
    let summary = match (operation, shutdown) {
        (Ok(summary), Ok(())) => summary,
        (Err(error), Ok(())) | (Ok(_), Err(error)) => return Err(error),
        (Err(operation_error), Err(shutdown_error)) => {
            return Err(CliError::cli_other_error(format!(
                "{operation_error}; shutdown also failed: {shutdown_error}"
            )))
        }
    };

    if summary.denied > 0 {
        tracing::warn!(
            target = "chio_cli::mcp::wrap",
            denied = summary.denied,
            allowed = summary.allowed,
            "chio mcp wrap loop exited with denied tool calls",
        );
    }
    Ok(())
}

pub(super) fn require_unprotected_wrap_compatible(
    registry: &chio_manifest::VerifiedManifestRegistry,
) -> Result<(), CliError> {
    if registry.requires_flow_runtime() {
        return Err(CliError::cli_other_error(
            "MCP wrapping without the active defense runtime rejects flow-required manifests"
                .to_string(),
        ));
    }
    Ok(())
}

struct KernelMediatedMcpTransport {
    kernel: chio_kernel::ChioKernel,
    agent_id: String,
    agent_public_key: chio_core::PublicKey,
    allowed: std::collections::BTreeSet<String>,
    server_id: String,
    tools: Vec<chio_mcp_adapter::edge::McpToolInfo>,
    request_counter: std::sync::atomic::AtomicU64,
}

impl KernelMediatedMcpTransport {
    fn issue_capability_for_tool(
        &self,
        tool_name: &str,
    ) -> Result<chio_core::capability::token::CapabilityToken, chio_mcp_adapter::edge::AdapterError>
    {
        if !self.allowed.contains(tool_name) {
            return Err(chio_mcp_adapter::edge::AdapterError::KernelRuntime(
                format!("tool '{tool_name}' is not authorized by the strict wrapper capability"),
            ));
        }
        let grant = chio_core::capability::scope::ToolGrant {
            server_id: self.server_id.clone(),
            tool_name: tool_name.to_string(),
            operations: vec![chio_core::capability::scope::Operation::Invoke],
            constraints: Vec::new(),
            max_invocations: None,
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        };
        let scope = chio_core::capability::scope::ChioScope {
            grants: vec![grant],
            ..chio_core::capability::scope::ChioScope::default()
        };
        self.kernel
            .issue_capability(&self.agent_public_key, scope, 300)
            .map_err(|e| {
                chio_mcp_adapter::edge::AdapterError::KernelRuntime(format!(
                    "failed to issue strict wrapper capability: {e}"
                ))
            })
    }

    fn kernel_runtime_error(message: impl Into<String>) -> chio_mcp_adapter::edge::AdapterError {
        chio_mcp_adapter::edge::AdapterError::KernelRuntime(message.into())
    }

    fn denial_error(
        response: chio_kernel::ToolCallResponse,
    ) -> chio_mcp_adapter::edge::AdapterError {
        let reason = response
            .reason
            .unwrap_or_else(|| format!("kernel returned {:?}", response.verdict));
        Self::kernel_runtime_error(reason)
    }

    fn output_to_mcp_result(
        output: chio_kernel::ToolCallOutput,
    ) -> Result<chio_mcp_adapter::edge::McpToolResult, chio_mcp_adapter::edge::AdapterError> {
        match output {
            chio_kernel::ToolCallOutput::Value(value) => {
                serde_json::from_value(value).map_err(|e| {
                    Self::kernel_runtime_error(format!(
                        "kernel output was not an MCP tool result: {e}"
                    ))
                })
            }
            chio_kernel::ToolCallOutput::Stream(_) => Err(Self::kernel_runtime_error(
                "strict mcp wrap does not support streaming tool output",
            )),
        }
    }
}

impl chio_mcp_adapter::edge::McpTransport for KernelMediatedMcpTransport {
    fn capabilities(&self) -> chio_mcp_adapter::edge::McpServerCapabilities {
        chio_mcp_adapter::edge::McpServerCapabilities::default()
    }

    fn list_tools(
        &self,
    ) -> Result<Vec<chio_mcp_adapter::edge::McpToolInfo>, chio_mcp_adapter::edge::AdapterError>
    {
        Ok(self.tools.clone())
    }

    fn call_tool(
        &self,
        tool_name: &str,
        arguments: serde_json::Value,
    ) -> Result<chio_mcp_adapter::edge::McpToolResult, chio_mcp_adapter::edge::AdapterError> {
        let capability = self.issue_capability_for_tool(tool_name)?;
        let sequence = self
            .request_counter
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let mut request = chio_kernel::ToolCallRequest {
            request_id: format!("mcp-wrap-strict-{sequence}"),
            capability,
            tool_name: tool_name.to_string(),
            server_id: self.server_id.clone(),
            agent_id: self.agent_id.clone(),
            arguments,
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
        };

        let preflight = self
            .kernel
            .evaluate_tool_call_blocking(&request)
            .map_err(|e| Self::kernel_runtime_error(e.to_string()))?;
        if preflight.verdict != chio_kernel::Verdict::Allow {
            return Err(Self::denial_error(preflight));
        }
        let nonce = preflight.execution_nonce.ok_or_else(|| {
            Self::kernel_runtime_error(
                "strict execution nonce preflight did not return an execution nonce",
            )
        })?;
        request.execution_nonce = Some(*nonce);

        let executed = self
            .kernel
            .evaluate_tool_call_blocking(&request)
            .map_err(|e| Self::kernel_runtime_error(e.to_string()))?;
        if executed.verdict != chio_kernel::Verdict::Allow {
            return Err(Self::denial_error(executed));
        }
        let output = executed.output.ok_or_else(|| {
            Self::kernel_runtime_error("strict execution returned no tool output")
        })?;
        Self::output_to_mcp_result(output)
    }
}

/// Split the trailing `command` slice into the program plus its argv.
pub(crate) fn split_wrapped_command(command: &[String]) -> Result<(String, Vec<String>), CliError> {
    let mut iter = command.iter();
    let program = iter.next().ok_or_else(|| {
        CliError::cli_other_error("chio mcp wrap requires a wrapped command".to_string())
    })?;
    Ok((program.clone(), iter.cloned().collect()))
}

/// Aggregate counters returned by [`run_wrap_with_gate`] so callers can
/// log totals after the loop drains.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WrapLoopSummary {
    pub allowed: usize,
    pub denied: usize,
    pub passthrough: usize,
}

/// Drive a JSON-RPC frame loop between the stdin reader and the wrapped
/// MCP server, gating each `tools/call` through `gate`.
///
/// The loop accepts newline-delimited JSON-RPC requests on `reader`,
/// forwards non-`tools/call` methods straight through to the wrapped
/// transport, and intercepts `tools/call` to consult the gate. Denials
/// produce a JSON-RPC error response on `writer`; allows forward to
/// the wrapped server and write the upstream response back. The loop
/// stops at EOF on `reader`.
pub(crate) fn run_wrap_with_gate<R, W, G>(
    transport: &dyn chio_mcp_adapter::edge::McpTransport,
    gate: &G,
    reader: R,
    mut writer: W,
) -> Result<WrapLoopSummary, std::io::Error>
where
    R: std::io::BufRead,
    W: std::io::Write,
    G: VerdictGate + ?Sized,
{
    let mut summary = WrapLoopSummary::default();
    let mut reader = reader;
    while let Some(line) = read_bounded_line(&mut reader, MAX_MCP_WRAP_FRAME_BYTES)? {
        if line.trim().is_empty() {
            continue;
        }
        let frame: serde_json::Value = match crate::input::text(&line) {
            Ok(value) => value,
            Err(_) => {
                let frame = json_rpc_error(
                    None,
                    -32700,
                    "urn:chio:error:transport:invalid-request-shape",
                    "malformed JSON frame",
                );
                writeln!(writer, "{frame}")?;
                writer.flush()?;
                continue;
            }
        };

        if frame.get("jsonrpc").and_then(serde_json::Value::as_str) != Some("2.0")
            || !frame
                .get("method")
                .is_some_and(serde_json::Value::is_string)
            || frame
                .get("id")
                .is_some_and(|id| !(id.is_null() || id.is_string() || id.is_number()))
            || frame
                .get("params")
                .is_some_and(|params| !params.is_object())
        {
            writeln!(
                writer,
                "{}",
                json_rpc_error(
                    None,
                    -32600,
                    "urn:chio:error:transport:invalid-request-shape",
                    "invalid JSON-RPC request"
                )
            )?;
            writer.flush()?;
            continue;
        }
        let id = frame.get("id").cloned();
        let method = frame
            .get("method")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");

        match method {
            "tools/call" => {
                let arguments = frame
                    .get("params")
                    .and_then(|params| params.get("arguments"))
                    .cloned()
                    .unwrap_or(serde_json::Value::Null);
                let tool_name = frame
                    .get("params")
                    .and_then(|params| params.get("name"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_string();

                match gate.evaluate(&tool_name, &arguments) {
                    WrapVerdict::Allow => {
                        summary.allowed += 1;
                        let response = match transport.call_tool(&tool_name, arguments) {
                            Ok(result) => {
                                let payload = serde_json::to_value(&result)
                                    .unwrap_or(serde_json::Value::Null);
                                serde_json::json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": payload,
                                })
                            }
                            Err(chio_mcp_adapter::edge::AdapterError::KernelRuntime(reason)) => {
                                json_rpc_error(
                                    id,
                                    -32001,
                                    "urn:chio:error:kernel:mediated-denial",
                                    &reason,
                                )
                            }
                            Err(error) => json_rpc_error(
                                id,
                                -32000,
                                "urn:chio:error:transport:upstream-failure",
                                &format!("upstream MCP error: {error}"),
                            ),
                        };
                        writeln!(writer, "{response}")?;
                    }
                    WrapVerdict::Deny { code, reason } => {
                        summary.denied += 1;
                        let response = json_rpc_error(id, -32001, &code, &reason);
                        writeln!(writer, "{response}")?;
                    }
                }
            }
            "tools/list" => {
                summary.passthrough += 1;
                let response = match transport.list_tools() {
                    Ok(tools) => serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "tools": tools },
                    }),
                    Err(error) => json_rpc_error(
                        id,
                        -32000,
                        "urn:chio:error:transport:upstream-failure",
                        &format!("upstream MCP error: {error}"),
                    ),
                };
                writeln!(writer, "{response}")?;
            }
            // Notifications carry no `id` per JSON-RPC 2.0 and must not
            // receive a response. The MCP handshake notification
            // `notifications/initialized` falls in this bucket.
            _method if id.is_none() => {
                summary.passthrough += 1;
                // Silently swallow the notification (the wrapped child has
                // already received it from the IDE-facing client in the
                // out-of-band initialize handshake driven by the transport).
            }
            // Well-known JSON-RPC handshake methods that the e2e fixture
            // transport does not implement directly. Returning a minimal
            // success keeps IDEs that re-issue these methods over our
            // wrapped stdio happy without lying about a generic passthrough.
            "ping" => {
                summary.passthrough += 1;
                let response = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {},
                });
                writeln!(writer, "{response}")?;
            }
            "initialize" => {
                summary.passthrough += 1;
                // Surface the wrapped child's tools/list capabilities so
                // re-initialization handshakes don't claim an empty server.
                let tools = transport.list_tools().unwrap_or_default();
                let response = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": MCP_WRAP_PROTOCOL_VERSION,
                        "serverInfo": {
                            "name": "chio-mcp-wrap",
                            "version": env!("CARGO_PKG_VERSION"),
                        },
                        "capabilities": {
                            "tools": { "listChanged": false },
                        },
                        "tools": tools,
                    },
                });
                writeln!(writer, "{response}")?;
            }
            other => {
                // Unknown methods get a JSON-RPC method-not-found error
                // (-32601) instead of a synthetic success. Returning a fake
                // success would mask client-side bugs and let unsupported
                // RPCs appear to work.
                summary.passthrough += 1;
                let response = json_rpc_error(
                    id,
                    -32601,
                    "urn:chio:error:transport:method-not-found",
                    &format!(
                        "MCP method `{other}` is not supported by `chio mcp wrap`; only \
                         `tools/list`, `tools/call`, `initialize`, `ping`, and \
                         JSON-RPC notifications are recognised"
                    ),
                );
                writeln!(writer, "{response}")?;
            }
        }
        writer.flush()?;
    }
    Ok(summary)
}

fn read_bounded_line<R: std::io::BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>, std::io::Error> {
    let mut bytes = Vec::new();
    loop {
        let (take, has_newline, exceeds_limit) = {
            let available = reader.fill_buf()?;
            if available.is_empty() {
                if bytes.is_empty() {
                    return Ok(None);
                }
                break;
            }

            let take = match available.iter().position(|byte| *byte == b'\n') {
                Some(index) => index + 1,
                None => available.len(),
            };
            let has_newline = available.get(take.saturating_sub(1)) == Some(&b'\n');
            let exceeds_limit = bytes.len().saturating_add(take) > max_bytes;
            if !exceeds_limit {
                bytes.extend_from_slice(&available[..take]);
            }
            (take, has_newline, exceeds_limit)
        };

        reader.consume(take);
        if exceeds_limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("MCP JSON-RPC frame exceeded {max_bytes} bytes"),
            ));
        }

        if has_newline {
            break;
        }
    }

    String::from_utf8(bytes).map(Some).map_err(|error| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("MCP JSON-RPC frame was not UTF-8: {error}"),
        )
    })
}

/// In-memory MCP transport backed by a JSON fixture. Used by CLI e2e tests
/// to exercise the full stdio orchestration loop without spawning a real MCP
/// child.
pub(crate) struct FixtureMcpTransport {
    tools: Vec<chio_mcp_adapter::edge::McpToolInfo>,
    responses: std::collections::BTreeMap<String, chio_mcp_adapter::edge::McpToolResult>,
}

impl chio_mcp_adapter::edge::McpTransport for FixtureMcpTransport {
    fn list_tools(
        &self,
    ) -> Result<Vec<chio_mcp_adapter::edge::McpToolInfo>, chio_mcp_adapter::edge::AdapterError>
    {
        Ok(self.tools.clone())
    }

    fn call_tool(
        &self,
        tool_name: &str,
        _arguments: serde_json::Value,
    ) -> Result<chio_mcp_adapter::edge::McpToolResult, chio_mcp_adapter::edge::AdapterError> {
        self.responses.get(tool_name).cloned().ok_or_else(|| {
            chio_mcp_adapter::edge::AdapterError::ToolNotFound(tool_name.to_string())
        })
    }
}

/// Drive the wrap loop against the supplied JSON fixture. Reads
/// JSON-RPC frames from stdin and writes responses to stdout. The
/// fixture shape is:
///
/// ```ignore
/// {
///   "tools": [ McpToolInfo, ... ],
///   "responses": { "<tool>": McpToolResult, ... },
///   "allow": ["<tool>", ...]   // promoted tools; everything else denies
/// }
/// ```
pub(crate) fn cmd_mcp_wrap_e2e_fixture(
    args: &McpWrapArgs,
    path: &std::path::Path,
) -> Result<(), CliError> {
    let strict = args
        .strict_execution_nonce
        .then(|| {
            StrictWrap::fixture(
                strict_authorities(args)?.ok_or_else(|| {
                    CliError::cli_other_error(
                        "--strict-execution-nonce requires the kernel role seed files",
                    )
                })?,
                &args.server_id,
                args.display_name.as_deref().unwrap_or(&args.server_id),
                args.fixture_manifest_key.as_deref(),
            )
        })
        .transpose()?;
    let raw = crate::input::read_text(path)
        .map_err(|e| CliError::cli_io_error(format!("failed to read e2e fixture {path:?}: {e}")))?;
    let value: serde_json::Value = crate::input::text(&raw).map_err(|e| {
        CliError::cli_other_error(format!("failed to parse e2e fixture {path:?}: {e}"))
    })?;

    let tools: Vec<chio_mcp_adapter::edge::McpToolInfo> =
        serde_json::from_value(value.get("tools").cloned().unwrap_or(serde_json::json!([])))
            .map_err(|e| CliError::cli_other_error(format!("failed to decode tools: {e}")))?;

    let mut responses: std::collections::BTreeMap<String, chio_mcp_adapter::edge::McpToolResult> =
        std::collections::BTreeMap::new();
    if let Some(map) = value
        .get("responses")
        .and_then(serde_json::Value::as_object)
    {
        for (key, val) in map.iter() {
            let result: chio_mcp_adapter::edge::McpToolResult = serde_json::from_value(val.clone())
                .map_err(|e| {
                    CliError::cli_other_error(format!("failed to decode response for {key}: {e}"))
                })?;
            responses.insert(key.clone(), result);
        }
    }

    let mut allowed = std::collections::BTreeSet::new();
    if let Some(list) = value.get("allow").and_then(serde_json::Value::as_array) {
        for entry in list {
            if let Some(name) = entry.as_str() {
                allowed.insert(name.to_string());
            }
        }
    }

    let transport = FixtureMcpTransport { tools, responses };
    let gate = ManifestVerdictGate { allowed };

    if let Some(strict) = strict {
        let mediated = KernelMediatedMcpTransport::new(strict, Box::new(transport), &gate.allowed)?;
        run_wrap_with_gate(
            &mediated,
            &gate,
            std::io::stdin().lock(),
            std::io::stdout().lock(),
        )
    } else {
        run_wrap_with_gate(
            &transport,
            &gate,
            std::io::stdin().lock(),
            std::io::stdout().lock(),
        )
    }
    .map_err(|e| CliError::cli_other_error(format!("e2e wrap loop: {e}")))?;

    Ok(())
}

/// Build a JSON-RPC error envelope with a Chio-namespaced reason code in
/// the `data` slot so downstream consumers can pattern-match the error
/// without parsing the human message.
fn json_rpc_error(
    id: Option<serde_json::Value>,
    code: i64,
    chio_code: &str,
    message: &str,
) -> serde_json::Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
            "data": { "chio_code": chio_code },
        }
    })
}

#[cfg(test)]
mod wrap_tests {
    use super::*;

    struct KernelRuntimeErrorTransport;

    impl chio_mcp_adapter::edge::McpTransport for KernelRuntimeErrorTransport {
        fn list_tools(
            &self,
        ) -> Result<Vec<chio_mcp_adapter::edge::McpToolInfo>, chio_mcp_adapter::edge::AdapterError>
        {
            Ok(Vec::new())
        }

        fn call_tool(
            &self,
            _tool_name: &str,
            _arguments: serde_json::Value,
        ) -> Result<chio_mcp_adapter::edge::McpToolResult, chio_mcp_adapter::edge::AdapterError>
        {
            Err(chio_mcp_adapter::edge::AdapterError::KernelRuntime(
                "kernel denied strict mediated execution".to_string(),
            ))
        }
    }

    #[test]
    fn malformed_original_frames_never_reach_the_verdict_gate() {
        struct Never;
        impl VerdictGate for Never {
            fn evaluate(&self, _: &str, _: &serde_json::Value) -> WrapVerdict {
                panic!("invalid request reached gate")
            }
        }
        let transport = FixtureMcpTransport {
            tools: vec![],
            responses: Default::default(),
        };
        for raw in [
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"tools/call"}"#,
            r#"{"id":1,"method":"tools/call"}"#,
            r#"{"jsonrpc":"2.0","id":{},"method":"tools/call"}"#,
        ] {
            let mut out = Vec::new();
            let summary = run_wrap_with_gate(
                &transport,
                &Never,
                std::io::Cursor::new(format!("{raw}\n")),
                &mut out,
            )
            .unwrap();
            assert_eq!(summary.allowed, 0);
            let response: serde_json::Value = crate::input::json(&out).unwrap();
            assert!(response.get("error").is_some());
        }
    }

    #[test]
    fn wrap_loop_rejects_oversized_json_rpc_frame() {
        let input = format!("{}\n", "x".repeat(MAX_MCP_WRAP_FRAME_BYTES + 1));
        let transport = FixtureMcpTransport {
            tools: Vec::new(),
            responses: std::collections::BTreeMap::new(),
        };
        let gate = ManifestVerdictGate {
            allowed: std::collections::BTreeSet::new(),
        };
        let mut output = Vec::new();

        let error = match run_wrap_with_gate(&transport, &gate, input.as_bytes(), &mut output) {
            Ok(_) => panic!("oversized frame must fail closed"),
            Err(error) => error,
        };

        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn wrap_loop_maps_kernel_runtime_errors_to_kernel_denial_code() {
        let input = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": { "name": "echo", "arguments": {} }
        })
        .to_string()
            + "\n";
        let transport = KernelRuntimeErrorTransport;
        let mut allowed = std::collections::BTreeSet::new();
        allowed.insert("echo".to_string());
        let gate = ManifestVerdictGate { allowed };
        let mut output = Vec::new();

        let summary = match run_wrap_with_gate(&transport, &gate, input.as_bytes(), &mut output) {
            Ok(summary) => summary,
            Err(error) => panic!("wrap loop should map kernel runtime error: {error}"),
        };

        assert_eq!(summary.allowed, 1);
        let frame: serde_json::Value = match crate::input::json(&output) {
            Ok(frame) => frame,
            Err(error) => panic!("output frame should be JSON: {error}"),
        };
        assert_eq!(
            frame.pointer("/error/data/chio_code"),
            Some(&serde_json::json!("urn:chio:error:kernel:mediated-denial"))
        );
        assert_eq!(
            frame.pointer("/error/message"),
            Some(&serde_json::json!(
                "kernel denied strict mediated execution"
            ))
        );
    }
}

#[cfg(test)]
#[path = "wrap/product_guard_tests.rs"]
mod product_guard_tests;
