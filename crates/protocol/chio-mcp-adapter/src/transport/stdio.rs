use std::io::{BufReader, Read, Write};
#[cfg(test)]
use std::process::Child;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use chio_core::receipt::{body::ChioReceipt, receipt_body_ref};
use chio_core::{
    AuthorityRole, CompletionResult, PromptDefinition, PromptResult, ResourceContent,
    ResourceDefinition, ResourceTemplateDefinition, RoleSigner, Signer,
};
use chio_kernel::{NestedFlowBridge, ReceiptStore, ReceiptStoreError, ToolDispatchContext};
use serde_json::json;
use tracing::{debug, warn};

use crate::edge::{AdapterError, McpServerCapabilities, McpToolInfo, McpToolResult, McpTransport};
use crate::framing::MAX_STDIO_MCP_FRAME_BYTES;

use super::handlers::{
    forward_upstream_notification, respond_to_upstream_nested_flow,
    respond_to_upstream_roots_without_bridge, service_active_request_runtime,
};
use super::nested_flow::NestedFlowTaskRuntime;
use super::utils::{
    adapter_jsonrpc_error, is_nested_flow_notification, proxy_client_capabilities, send_line,
    MAX_STDIO_MCP_BUFFERED_MESSAGES, MCP_PROTOCOL_VERSION, UPSTREAM_REQUEST_POLL_INTERVAL,
};

const UPSTREAM_INITIALIZATION_TIMEOUT: Duration = Duration::from_secs(10);
const UPSTREAM_DISCOVERY_TIMEOUT: Duration = Duration::from_secs(10);
const UPSTREAM_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
#[cfg(test)]
const TEST_CHILD_REAP_TIMEOUT: Duration = Duration::from_secs(2);

mod ingress_budget;
mod stderr;
use ingress_budget::{AccountedMessage, IngressBudget};

include!("stdio_parts/transport.inc");
include!("stdio_parts/lifecycle_and_tests.inc");

#[cfg(test)]
#[path = "stdio_parts/receipt_tests.rs"]
mod receipt_tests;

#[path = "stdio_writer.rs"]
mod writer;
use writer::{run_stdio_writer, BoundedStdioWriter, WriterCommand};

#[cfg(test)]
#[path = "stdio_test_process.rs"]
mod test_process;

#[cfg(test)]
mod final_response_tests;

#[cfg(test)]
mod ingress_limits_tests;
