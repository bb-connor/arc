//! Durable capability-addressed channels served through normal kernel tools.
//! The host registers this native server; callers hold send, receive,
//! acknowledge, claim, complete and optional renewal grants.

mod store;
mod types;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::Notify;

use chio_core_types::crypto::{AuthorityRole, KeyId, RoleSigner, Signer};
use chio_kernel::{
    ChioKernel, KernelError, NestedFlowBridge, ToolInvocationContext, ToolInvocationCost,
    ToolRefusal, ToolServerConnection,
};
use chio_manifest::{ToolDefinition, ToolManifest};
use serde_json::{json, Value};

use crate::{ProcessError, ProcessRegistry};
pub use types::{MailboxConfig, MailboxLimits};

pub const SERVER_ID: &str = "chio-ipc";

/// Native tool server. Its public invocation method is a trusted host API,
/// just like other ToolServerConnection implementations. Guests use the kernel.
pub struct MailboxServer {
    config: BTreeMap<String, MailboxConfig>,
    store: Mutex<store::MailboxStore>,
    /// Woken after every committed send on the channel, for waiting receives.
    arrivals: BTreeMap<String, Arc<Notify>>,
    /// The host's Manifest-role key that names this server's manifest.
    signer: KeyId,
    registry: Option<ProcessRegistry>,
    /// The kernel's fenced authority clock, which also authenticates claimants.
    clock: Arc<dyn chio_kernel::authority::Clock>,
}

impl MailboxServer {
    /// `signer` is the host's Manifest-role key. The manifest names it, and
    /// any other role is refused.
    pub fn open(
        path: impl AsRef<Path>,
        kernel: &ChioKernel,
        signer: &RoleSigner,
        mut config: Vec<MailboxConfig>,
    ) -> Result<Self, ProcessError> {
        if signer.role() != AuthorityRole::Manifest {
            return Err(ProcessError::Configuration(
                "mailbox manifests require a Manifest-role signer",
            ));
        }
        let signer = signer.public_key()?.id();
        if kernel.durable_admission_mode()
            != chio_kernel::admission_operation::DurableAdmissionMode::All
        {
            return Err(ProcessError::Configuration(
                "mailboxes require durable admission for all calls",
            ));
        }
        let authority =
            kernel
                .durable_admission_store_uuid()
                .ok_or(ProcessError::Configuration(
                    "mailboxes require qualified durable authority",
                ))?;
        if config.is_empty() || config.len() > 32 {
            return Err(ProcessError::Invalid("expected 1-32 mailboxes"));
        }
        config.sort_by(|a, b| a.id.cmp(&b.id));
        let mut previous = None;
        for channel in &config {
            channel.validate()?;
            if previous == Some(&channel.id) {
                return Err(ProcessError::Invalid("duplicate mailbox id"));
            }
            previous = Some(&channel.id);
        }
        let kernel_key =
            kernel
                .key_id(AuthorityRole::Receipt)
                .ok_or(ProcessError::Configuration(
                    "mailboxes require a kernel Receipt signing identity",
                ))?;
        let store =
            store::MailboxStore::open(path.as_ref(), authority, &kernel_key.to_hex(), &config)?;
        Ok(Self {
            arrivals: config
                .iter()
                .map(|c| (c.id.clone(), Arc::new(Notify::new())))
                .collect(),
            config: config.into_iter().map(|c| (c.id.clone(), c)).collect(),
            store: Mutex::new(store),
            signer,
            registry: None,
            clock: kernel.authority_clock(),
        })
    }

    /// Record the kernel-selected sending process on every message. Sends
    /// whose capability is not bound to one live process are rejected, and a
    /// message key belongs to the process that committed it.
    pub fn attest_senders(mut self, registry: ProcessRegistry) -> Self {
        self.registry = Some(registry);
        self
    }

    pub fn manifest(&self) -> ToolManifest {
        let mut tools = Vec::new();
        for (channel, config) in &self.config {
            for (operation, description, properties, optional) in [
                ("send", "Append a message, deduplicated by its stable key. Full queues report full without enqueueing.",
                    json!({"message_key": {"type": "string"}, "payload": {}}), &[][..]),
                ("receive", "Read messages after a sequence without consuming them, waiting up to wait_ms for a send when nothing is pending. A new logical poll observes later sends.",
                    json!({"after_sequence": {"type": "string"}, "limit": {"type": "integer", "minimum": 1, "maximum": 16},
                        "wait_ms": {"type": "integer", "minimum": 0, "maximum": 30000}}), &["wait_ms"][..]),
                ("ack", "Discard pending payloads through a sequence. This authority can acknowledge unread messages.",
                    json!({"through_sequence": {"type": "string"}}), &[][..]),
                ("claim", "Lease the oldest pending messages no live lease holds to this process. Expired leases are claimed again under a new generation.",
                    json!({"limit": {"type": "integer", "minimum": 1, "maximum": 16}, "lease_ms": {"type": "integer", "minimum": 1000, "maximum": 300000}}), &[][..]),
                ("complete", "Consume one message under the claim that holds it. A claim superseded after its lease expired is refused.",
                    json!({"sequence": {"type": "string"}, "claim": {"type": "string"}}), &[][..]),
                ("renew", "Extend this process's current unexpired claim without changing its generation. Replaying an operation returns its original deadline.",
                    json!({"sequence": {"type": "string"}, "claim": {"type": "string"}, "lease_ms": {"type": "integer", "minimum": 1000, "maximum": 300000}}), &[][..]),
            ] {
                if operation == "renew" && !config.renewable_leases { continue; }
                let required: Vec<_> = properties.as_object().into_iter().flat_map(|map| map.keys())
                    .filter(|key| !optional.contains(&key.as_str())).cloned().collect();
                tools.push(ToolDefinition {
                    name: format!("{operation}_{channel}"), description: description.to_owned(),
                    input_schema: json!({"type": "object", "properties": properties, "required": required, "additionalProperties": false}),
                    output_schema: None, pricing: None,
                    annotations: chio_manifest::ToolAnnotations {
                        read_only: operation == "receive",
                        destructive: operation != "receive",
                        ..Default::default()
                    },
                    latency_hint: None, flow: None,
                });
            }
        }
        tools.sort_by(|a, b| a.name.cmp(&b.name));
        ToolManifest {
            schema: chio_manifest::TOOL_MANIFEST_SCHEMA.to_owned(), server_id: SERVER_ID.to_owned(), name: "Chio process mailboxes".to_owned(),
            description: Some("Durable local channels; grants authorize endpoint operations, not a claimed sender identity".to_owned()),
            version: "1".to_owned(), tools, server_tools: Vec::new(), required_permissions: None, signer: self.signer,
        }
    }

    fn dispatch(
        &self,
        tool: &str,
        arguments: Value,
        context: Option<&ToolInvocationContext>,
    ) -> Result<Value, ProcessError> {
        let (operation, id) = tool
            .split_once('_')
            .ok_or(ProcessError::Invalid("unknown mailbox tool"))?;
        let channel = self
            .config
            .get(id)
            .ok_or(ProcessError::Invalid("unknown mailbox"))?;
        // Sends are attributed when a registry attests them; claims and
        // completions and renewals are owned by a process and require attestation.
        let caller = match (&self.registry, operation) {
            (Some(registry), "send" | "claim" | "complete" | "renew") => {
                let context = context.ok_or(ProcessError::Unauthenticated)?;
                Some(
                    registry
                        .caller(context)
                        .map_err(|error| match error {
                            ProcessError::Conflict => ProcessError::Unauthenticated,
                            other => other,
                        })?
                        .id,
                )
            }
            (None, "claim" | "complete" | "renew") => return Err(ProcessError::Unauthenticated),
            _ => None,
        };
        let mut store = self.store.lock().map_err(|_| ProcessError::StorePoisoned)?;
        match (operation, caller) {
            ("send", sender) => {
                let result = store.send(
                    channel,
                    serde_json::from_value(arguments)?,
                    sender.as_deref(),
                )?;
                if result.get("status").and_then(Value::as_str) == Some("sent") {
                    if let Some(arrivals) = self.arrivals.get(id) {
                        arrivals.notify_waiters();
                    }
                }
                Ok(result)
            }
            ("receive", _) => store.receive(channel, serde_json::from_value(arguments)?),
            ("ack", _) => store.acknowledge(channel, serde_json::from_value(arguments)?),
            ("claim", Some(claimant)) => store.claim(
                channel,
                serde_json::from_value(arguments)?,
                &claimant,
                || self.authority_now_ms(),
            ),
            ("complete", Some(claimant)) => {
                store.complete(channel, serde_json::from_value(arguments)?, &claimant)
            }
            ("renew", Some(claimant)) if channel.renewable_leases => store.renew(
                channel,
                serde_json::from_value(arguments)?,
                &claimant,
                || self.authority_now_ms(),
            ),
            _ => Err(ProcessError::Invalid("unknown mailbox operation")),
        }
    }

    /// Serve one call. A receive that finds nothing pending after its cursor
    /// waits up to its `wait_ms` for a send on the channel and reads again;
    /// the last read stands when the wait runs out.
    async fn serve(
        &self,
        tool: &str,
        arguments: Value,
        context: Option<&ToolInvocationContext>,
    ) -> Result<Value, ProcessError> {
        let Some((arrivals, wait)) = self.receive_wait(tool, &arguments)? else {
            return self.dispatch(tool, arguments, context);
        };
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            // Register for the wakeup before reading so a send between the read
            // and the wait is not missed.
            let arrived = arrivals.notified();
            tokio::pin!(arrived);
            arrived.as_mut().enable();
            let result = self.dispatch(tool, arguments.clone(), context)?;
            let empty = result.get("status").and_then(Value::as_str) == Some("received")
                && result
                    .get("messages")
                    .and_then(Value::as_array)
                    .is_some_and(Vec::is_empty);
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if !empty || remaining.is_zero() {
                return Ok(result);
            }
            if tokio::time::timeout(remaining, arrived).await.is_err() {
                return Ok(result);
            }
        }
    }

    /// The channel wakeup and bound for a receive that asks to wait.
    fn receive_wait(
        &self,
        tool: &str,
        arguments: &Value,
    ) -> Result<Option<(Arc<Notify>, Duration)>, ProcessError> {
        let Some(id) = tool.strip_prefix("receive_") else {
            return Ok(None);
        };
        let Some(arrivals) = self.arrivals.get(id) else {
            return Ok(None);
        };
        let wait_ms = match arguments.get("wait_ms") {
            None => return Ok(None),
            Some(value) => value
                .as_u64()
                .ok_or(ProcessError::Invalid("invalid mailbox receive wait"))?,
        };
        if wait_ms > types::MAX_WAIT_MS {
            return Err(ProcessError::Invalid(
                "mailbox receive wait must be at most 30000 milliseconds",
            ));
        }
        if wait_ms == 0 {
            return Ok(None);
        }
        Ok(Some((arrivals.clone(), Duration::from_millis(wait_ms))))
    }

    fn authority_now_ms(&self) -> Result<u64, ProcessError> {
        Ok(self.clock.unix_millis().map_err(KernelError::from)?.get())
    }

    /// Every refusal below is raised before a store commit, so it rolled back.
    fn tool_error(error: ProcessError) -> KernelError {
        let refusal = match error {
            ProcessError::Conflict => ToolRefusal::Conflict,
            ProcessError::Unauthenticated | ProcessError::Cancelled(_) => {
                ToolRefusal::CallerNotAttested
            }
            ProcessError::Invalid(_) | ProcessError::Json(_) => ToolRefusal::InvalidOperation,
            _ => return KernelError::ToolServerError("mailbox storage failed".to_owned()),
        };
        KernelError::ToolRefused(refusal)
    }
}

#[async_trait::async_trait]
impl ToolServerConnection for MailboxServer {
    fn server_id(&self) -> &str {
        SERVER_ID
    }
    fn tool_names(&self) -> Vec<String> {
        self.manifest().tools.into_iter().map(|t| t.name).collect()
    }
    fn tool_is_read_only(&self, tool: &str) -> bool {
        tool.strip_prefix("receive_")
            .is_some_and(|id| self.config.contains_key(id))
    }
    async fn invoke(
        &self,
        tool: &str,
        arguments: Value,
        _: Option<&mut dyn NestedFlowBridge>,
    ) -> Result<Value, KernelError> {
        self.serve(tool, arguments, None)
            .await
            .map_err(Self::tool_error)
    }
    async fn invoke_with_context(
        &self,
        context: &ToolInvocationContext,
        arguments: Value,
        _: Option<&mut dyn NestedFlowBridge>,
    ) -> Result<Value, KernelError> {
        self.serve(context.tool_name(), arguments, Some(context))
            .await
            .map_err(Self::tool_error)
    }
    async fn invoke_with_cost_and_context(
        &self,
        context: &ToolInvocationContext,
        arguments: Value,
        bridge: Option<&mut dyn NestedFlowBridge>,
    ) -> Result<(Value, Option<ToolInvocationCost>), KernelError> {
        Ok((
            self.invoke_with_context(context, arguments, bridge).await?,
            None,
        ))
    }
}
