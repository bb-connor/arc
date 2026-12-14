//! Strict wrap installs one local authority set before spawning the child.
//! Native discovery is checked against the admitted server's signed manifest.

use super::super::payment_config::PaymentAdapterConfig;
use super::{CliError, KernelMediatedMcpTransport};
use chio_control_plane::{RoleSeedDirectory, SeedBinding};
use chio_core::{AuthorityRole, PublicKey};
use chio_kernel::{AuthorityProfile, KernelAuthorities, KernelAuthoritiesError};
use chio_manifest::VerifiedManifestRegistry;
use chio_mcp_adapter::adapter::{McpAdapter, McpAdapterConfig};
use chio_mcp_adapter::server::AdaptedMcpServer;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

pub(super) fn load_local(directory: Option<&Path>) -> Result<KernelAuthorities, CliError> {
    let directory = directory
        .filter(|path| !path.as_os_str().is_empty())
        .ok_or_else(|| {
            CliError::cli_other_error("--strict-execution-nonce requires --kernel-seed-dir")
        })?;
    RoleSeedDirectory::new(directory)
        .load(AuthorityProfile::Local)
        .map_err(|error| match error {
            KernelAuthoritiesError::MissingSeed { role } => CliError::MissingSeed {
                binding: SeedBinding::Role(role),
                path: directory.join(format!("{}.seed", role.as_str())),
            },
            other => {
                CliError::cli_other_error(format!("strict MCP kernel authority error: {other}"))
            }
        })
}

enum ManifestSource {
    Admitted(Arc<VerifiedManifestRegistry>),
    InProcessFixture,
}

pub(super) struct StrictWrap {
    kernel: chio_kernel::ChioKernel,
    adapter: McpAdapterConfig,
    source: ManifestSource,
}

impl StrictWrap {
    pub(super) fn native(
        authorities: KernelAuthorities,
        server_id: &str,
        registry: &Arc<VerifiedManifestRegistry>,
    ) -> Result<Self, CliError> {
        let admitted = registry.verified_manifest(server_id).ok_or_else(|| {
            CliError::cli_other_error(
                "strict MCP server is absent from the verified launch registry",
            )
        })?;
        let manifest = &admitted.manifest;
        if manifest.server_id != server_id {
            return Err(CliError::cli_other_error(
                "strict MCP manifest server mismatch",
            ));
        }
        Self::new(
            authorities,
            McpAdapterConfig {
                server_id: server_id.into(),
                server_name: manifest.name.clone(),
                server_version: manifest.version.clone(),
                signer: manifest.signer,
            },
            ManifestSource::Admitted(Arc::clone(registry)),
        )
    }

    pub(super) fn fixture(
        authorities: KernelAuthorities,
        server_id: &str,
        display_name: &str,
        manifest_key: Option<&str>,
    ) -> Result<Self, CliError> {
        let text = manifest_key.ok_or_else(|| {
            CliError::cli_other_error("strict --e2e-fixture requires --fixture-manifest-key")
        })?;
        let key = PublicKey::from_text(text)
            .map_err(|_| CliError::cli_other_error("invalid --fixture-manifest-key"))?;
        if key.to_text() != text {
            return Err(CliError::cli_other_error(
                "noncanonical --fixture-manifest-key",
            ));
        }
        Self::new(
            authorities,
            McpAdapterConfig {
                server_id: server_id.into(),
                server_name: display_name.into(),
                server_version: env!("CARGO_PKG_VERSION").into(),
                signer: key.id(),
            },
            ManifestSource::InProcessFixture,
        )
    }

    fn new(
        authorities: KernelAuthorities,
        adapter: McpAdapterConfig,
        source: ManifestSource,
    ) -> Result<Self, CliError> {
        for role in [
            AuthorityRole::Receipt,
            AuthorityRole::Dispatch,
            AuthorityRole::Capability,
        ] {
            if authorities.key_id(role) == Some(adapter.signer) {
                return Err(CliError::cli_other_error(format!(
                    "strict MCP Manifest key duplicates the kernel {role} key"
                )));
            }
        }
        let policy_material = chio_core::canonical::canonical_json_bytes(&(
            "chio.mcp-wrap-policy.v1",
            "strict-execution-nonce",
            chio_guards::default_runtime_guard_profile_identity()?,
        ))?;
        let mut kernel = chio_kernel::ChioKernel::new(chio_kernel::KernelConfig {
            authorities: Arc::new(authorities),
            verify_only_keys: BTreeMap::new(),
            capability_issuers: chio_core::KeySet::default(),
            capability_trust_roots: BTreeMap::new(),
            max_delegation_depth: 5,
            policy_hash: chio_core::sha256_hex(&policy_material),
            allow_sampling: false,
            allow_sampling_tool_use: false,
            allow_elicitation: false,
            max_stream_duration_secs: chio_kernel::DEFAULT_MAX_STREAM_DURATION_SECS,
            max_stream_total_bytes: chio_kernel::DEFAULT_MAX_STREAM_TOTAL_BYTES,
            require_web3_evidence: false,
            allow_ephemeral_receipt_log: true,
            allow_ephemeral_revocation_store: true,
            // The Local profile installs no Checkpoint authority.
            checkpoint_batch_size: 0,
            retention_config: None,
            memory_budget: chio_kernel::MemoryBudgetConfig::defaults(),
            deadlines: chio_kernel::HotPathDeadlineConfig::default(),
        })
        .map_err(|error| {
            CliError::cli_other_error(format!("strict MCP kernel setup failed: {error}"))
        })?;
        let default_guard_profile = chio_guards::default_runtime_guard_profile();
        for guard in default_guard_profile.pre_invocation_guards {
            kernel.add_guard(guard);
        }
        kernel.set_post_invocation_pipeline(default_guard_profile.post_invocation_pipeline);
        let payment_adapter_config = PaymentAdapterConfig::from_env()
            .map_err(CliError::cli_other_error)?
            .unwrap_or_else(PaymentAdapterConfig::default_safe);
        payment_adapter_config
            .validate()
            .map_err(CliError::cli_other_error)?;
        kernel.set_payment_adapter(payment_adapter_config.build_adapter());
        let nonce_config = chio_kernel::ExecutionNonceConfig {
            nonce_ttl_secs: chio_kernel::DEFAULT_EXECUTION_NONCE_TTL_SECS,
            nonce_store_capacity: chio_kernel::DEFAULT_EXECUTION_NONCE_STORE_CAPACITY,
            require_nonce: true,
        };
        kernel.set_execution_nonce_store(
            nonce_config.clone(),
            Box::new(chio_kernel::InMemoryExecutionNonceStore::from_config(
                &nonce_config,
            )),
        );

        Ok(Self {
            kernel,
            adapter,
            source,
        })
    }
}

impl KernelMediatedMcpTransport {
    pub(super) fn new(
        strict: StrictWrap,
        transport: Box<dyn chio_mcp_adapter::edge::McpTransport>,
        allowed: &BTreeSet<String>,
    ) -> Result<Self, CliError> {
        let StrictWrap {
            mut kernel,
            adapter,
            source,
        } = strict;
        let tools = transport
            .list_tools()
            .map_err(|e| CliError::cli_other_error(format!("failed to list tools: {e}")))?;
        let server_id = adapter.server_id.clone();
        let adapter = McpAdapter::new(
            adapter,
            Box::new(CachedToolListTransport {
                inner: transport,
                tools: tools.clone(),
            }),
        );
        let adapted = match source {
            ManifestSource::Admitted(registry) => {
                AdaptedMcpServer::new_with_manifest_registry(adapter, &registry)
            }
            ManifestSource::InProcessFixture => AdaptedMcpServer::new(adapter),
        }
        .map_err(|e| {
            CliError::cli_other_error(format!("failed to build strict MCP adapter: {e}"))
        })?;
        kernel.register_tool_server(Box::new(adapted));

        // A fresh caller is the subject of the local grants. Drop its private
        // half immediately. Only the installed kernel slots sign statements.
        let agent_public_key = chio_core::Keypair::generate().public_key();
        Ok(Self {
            kernel,
            agent_id: agent_public_key.id().to_hex(),
            agent_public_key,
            allowed: allowed.clone(),
            server_id,
            tools,
            request_counter: std::sync::atomic::AtomicU64::new(0),
        })
    }
}

// Compare the same discovery response used for tools/list with the verified manifest.
struct CachedToolListTransport {
    inner: Box<dyn chio_mcp_adapter::edge::McpTransport>,
    tools: Vec<chio_mcp_adapter::edge::McpToolInfo>,
}

impl chio_mcp_adapter::edge::McpTransport for CachedToolListTransport {
    fn capabilities(&self) -> chio_mcp_adapter::edge::McpServerCapabilities {
        self.inner.capabilities()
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
        self.inner.call_tool(tool_name, arguments)
    }

    fn call_tool_with_nested_flow(
        &self,
        tool_name: &str,
        arguments: serde_json::Value,
        nested_flow_bridge: Option<&mut dyn chio_kernel::NestedFlowBridge>,
    ) -> Result<chio_mcp_adapter::edge::McpToolResult, chio_mcp_adapter::edge::AdapterError> {
        self.inner
            .call_tool_with_nested_flow(tool_name, arguments, nested_flow_bridge)
    }

    fn list_resources(
        &self,
    ) -> Result<Vec<chio_core::ResourceDefinition>, chio_mcp_adapter::edge::AdapterError> {
        self.inner.list_resources()
    }

    fn list_resource_templates(
        &self,
    ) -> Result<Vec<chio_core::ResourceTemplateDefinition>, chio_mcp_adapter::edge::AdapterError>
    {
        self.inner.list_resource_templates()
    }

    fn read_resource(
        &self,
        uri: &str,
    ) -> Result<Option<Vec<chio_core::ResourceContent>>, chio_mcp_adapter::edge::AdapterError> {
        self.inner.read_resource(uri)
    }

    fn list_prompts(
        &self,
    ) -> Result<Vec<chio_core::PromptDefinition>, chio_mcp_adapter::edge::AdapterError> {
        self.inner.list_prompts()
    }

    fn get_prompt(
        &self,
        name: &str,
        arguments: serde_json::Value,
    ) -> Result<Option<chio_core::PromptResult>, chio_mcp_adapter::edge::AdapterError> {
        self.inner.get_prompt(name, arguments)
    }

    fn complete_prompt_argument(
        &self,
        name: &str,
        argument_name: &str,
        value: &str,
        context: &serde_json::Value,
    ) -> Result<Option<chio_core::CompletionResult>, chio_mcp_adapter::edge::AdapterError> {
        self.inner
            .complete_prompt_argument(name, argument_name, value, context)
    }

    fn complete_resource_argument(
        &self,
        uri: &str,
        argument_name: &str,
        value: &str,
        context: &serde_json::Value,
    ) -> Result<Option<chio_core::CompletionResult>, chio_mcp_adapter::edge::AdapterError> {
        self.inner
            .complete_resource_argument(uri, argument_name, value, context)
    }

    fn drain_notifications(&self) -> Vec<serde_json::Value> {
        self.inner.drain_notifications()
    }
}
