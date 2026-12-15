use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

use chio_core::capability::{
    aggregate_invocation::{AggregateInvocationBudget, AggregateInvocationScope},
    scope::{ChioScope, Operation, ToolGrant},
    token::{CapabilityToken, CapabilityTokenBody},
};
use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, Keypair, RoleSigner};
use chio_core::receipt::body::ChioReceipt;
use chio_kernel::{
    ChioKernel, KernelConfig, KernelError, NestedFlowBridge, ToolCallRequest, ToolServerConnection,
};

#[path = "../support.rs"]
mod common;
use chio_manifest::{RuntimeToolTopology, VerifiedManifestRegistry};
use chio_store_sqlite::SqliteAuthorityStore;
pub use common::{shared_role, signer_key, LocalKernelKeys};
use serde_json::{json, Value};

#[path = "a2a_continuation_clock.rs"]
mod a2a_continuation_clock;
#[path = "a2a_v1.rs"]
mod a2a_v1;

pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
pub const SERVER: &str = "consumer-server";
pub const TOOL: &str = "read_file";
const APPROVAL_TENANT: &str = "consumer-boundary";

fn policy_hash() -> String {
    chio_core::sha256_hex(b"consumer-boundary-policy")
}

#[derive(Clone, Copy, Debug)]
pub enum Protocol {
    Native,
    Mcp,
    A2a,
    Acp,
}

pub struct Fixture {
    pub directory: tempfile::TempDir,
    /// The kernel's slots: its Capability slot issues the fixture
    /// capability and signs threshold proposals; its Receipt slot signs
    /// every receipt.
    pub keys: LocalKernelKeys,
    pub manifest: Arc<RoleSigner>,
    pub agent: Keypair,
    pub calls: Arc<AtomicU64>,
    pub capability: CapabilityToken,
    pub approvers: [Arc<RoleSigner>; 2],
    require_approvals: bool,
}

impl Fixture {
    pub fn new() -> TestResult<Self> {
        let directory = tempfile::tempdir()?;
        let locks = directory.path().join("locks");
        std::fs::create_dir(&locks)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))?;
            std::fs::set_permissions(&locks, std::fs::Permissions::from_mode(0o700))?;
        }
        SqliteAuthorityStore::provision(directory.path().join("authority.db"), locks)?;
        let keys = LocalKernelKeys::generate();
        let agent = Keypair::generate();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        let capability = CapabilityToken::sign(
            CapabilityTokenBody {
                id: "consumer-aggregate".to_string(),
                issuer: keys.capability_key().id(),
                subject: agent.public_key().id(),
                scope: ChioScope {
                    grants: vec![ToolGrant {
                        server_id: SERVER.to_string(),
                        tool_name: TOOL.to_string(),
                        operations: vec![Operation::Invoke],
                        constraints: vec![],
                        max_invocations: Some(2),
                        max_cost_per_invocation: None,
                        max_total_cost: None,
                        dpop_required: None,
                    }],
                    ..ChioScope::default()
                },
                issued_at: now,
                expires_at: now + 600,
                delegation_chain: vec![],
                aggregate_invocation_budget: Some(AggregateInvocationBudget {
                    scope: AggregateInvocationScope::Capability,
                    max_invocations: 1,
                    root_binding: None,
                }),
            },
            &keys.capability,
        )?;
        Ok(Self {
            directory,
            keys,
            manifest: shared_role(AuthorityRole::Manifest),
            agent,
            capability,
            calls: Arc::new(AtomicU64::new(0)),
            approvers: [
                shared_role(AuthorityRole::Subject),
                shared_role(AuthorityRole::Subject),
            ],
            require_approvals: false,
        })
    }

    pub fn with_threshold_approval(mut self) -> TestResult<Self> {
        let mut body = self.capability.body();
        // Qualify the supported cumulative-approval profile independently.
        // Joint aggregate/cumulative roots remain explicitly unsupported.
        body.aggregate_invocation_budget = None;
        body.scope.grants[0].constraints.push(
            chio_core::capability::scope::Constraint::RequireCumulativeApprovalAbove {
                threshold: chio_core::capability::scope::MonetaryAmount {
                    units: 100,
                    currency: "USD".to_string(),
                },
                approval_budget_id: "consumer-approval-budget".to_string(),
                approval_budget_epoch: 1,
                cumulative_approval_root_binding: None,
            },
        );
        self.capability = self.sign_capability(body)?;
        self.require_approvals = true;
        Ok(self)
    }

    /// Re-sign a capability body under the kernel's Capability slot.
    pub fn sign_capability(&self, body: CapabilityTokenBody) -> TestResult<CapabilityToken> {
        Ok(CapabilityToken::sign(body, &self.keys.capability)?)
    }

    /// The receipt names and verifies under the kernel's Receipt key.
    pub fn assert_kernel_receipt(&self, receipt: &ChioReceipt) -> TestResult {
        let key = self.keys.receipt_key();
        assert_eq!(receipt.signer, key.id());
        assert!(receipt.verify_signature(&key)?);
        Ok(())
    }

    /// The proposal names and verifies under the kernel's Capability key.
    pub fn assert_policy_proposal(
        &self,
        proposal: &chio_core::capability::governance::ThresholdApprovalProposal,
    ) -> TestResult {
        let key = self.keys.capability_key();
        assert_eq!(proposal.body.policy_authority, key.id());
        let pinned = DisjointRoleKeys::from_pins([(AuthorityRole::Capability, key.clone())])?;
        assert!(proposal.verify_signature(&key.id(), &pinned)?);
        Ok(())
    }

    fn approver_keys(&self) -> Vec<chio_core::crypto::PublicKey> {
        self.approvers
            .iter()
            .map(|approver| signer_key(approver))
            .collect()
    }

    pub fn request(&self, id: &str) -> TestResult<ToolCallRequest> {
        Ok(serde_json::from_value(json!({
            "request_id":id, "capability":self.capability, "agent_id":self.agent.public_key().id().to_hex(),
            "server_id":SERVER, "tool_name":TOOL, "arguments":{"record":"consumer-record"}
        }))?)
    }

    pub fn approval_request(&self, id: &str) -> TestResult<ToolCallRequest> {
        let mut request = self.request(id)?;
        let mut intent = serde_json::from_value(json!({
            "id": format!("intent-{id}"), "server_id": SERVER, "tool_name": TOOL,
            "purpose": "authorize one counted consumer invocation",
            "max_amount": {"units": 100, "currency": "USD"}
        }))?;
        chio_kernel::approval::ToolApprovalContext::bind(
            &mut intent,
            &request.capability,
            &request.arguments,
            &request.request_id,
            &policy_hash(),
            APPROVAL_TENANT,
        )?;
        request.governed_intent = Some(intent);
        Ok(request)
    }

    pub fn approved_request(
        &self,
        request: &ToolCallRequest,
        proposal: chio_core::capability::governance::ThresholdApprovalProposal,
    ) -> TestResult<ToolCallRequest> {
        use chio_core::capability::governance::{
            GovernedApprovalDecision, GovernedApprovalToken, GovernedApprovalTokenBody,
        };
        let mut request = request.clone();
        let proposal_hash = proposal.artifact_digest()?;
        let intent_hash = request
            .governed_intent
            .as_ref()
            .ok_or("intent")?
            .binding_hash()?;
        request.approval_tokens = self
            .approvers
            .iter()
            .enumerate()
            .map(|(index, approver)| {
                GovernedApprovalToken::sign(
                    GovernedApprovalTokenBody {
                        id: format!("consumer-approval-{index}"),
                        approver: signer_key(approver).id(),
                        subject: self.agent.public_key().id(),
                        governed_intent_hash: intent_hash.clone(),
                        request_id: request.request_id.clone(),
                        threshold_proposal_hash: Some(proposal_hash.clone()),
                        issued_at: proposal.body.proposal_created_at,
                        expires_at: proposal.body.proposal_deadline,
                        decision: GovernedApprovalDecision::Approved,
                    },
                    approver,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        request.threshold_approval_proposal = Some(proposal);
        Ok(request)
    }

    pub fn open(&self, protocol: Protocol) -> TestResult<Consumer> {
        self.open_with_clock(protocol, Arc::new(chio_security_types::clock::SystemClock))
    }

    pub fn open_with_clock(
        &self,
        protocol: Protocol,
        clock: Arc<dyn chio_security_types::clock::Clock>,
    ) -> TestResult<Consumer> {
        let authority = SqliteAuthorityStore::open_serving(
            self.directory.path().join("authority.db"),
            self.directory.path().join("locks"),
        )?;
        let mut kernel = ChioKernel::new_with_clock(
            KernelConfig {
                allow_ephemeral_receipt_log: false,
                allow_ephemeral_revocation_store: false,
                ..common::kernel_config(self.keys.authorities(), &policy_hash(), 5)
            },
            clock,
        )?;
        let receipts =
            common::trusted_receipt_store(&self.directory.path().join("receipts.db"), &self.keys);
        receipts.wait_for_writer_ready(std::time::Duration::from_secs(30))?;
        kernel.set_receipt_store_handle(Arc::new(receipts))?;
        kernel.set_durable_admission_store(
            Arc::new(authority.admission_operation_store()),
            Arc::new(authority.tool_outcome_store()),
            authority.mutation_fence(),
            chio_kernel::test_support::RetainedTestOrigins::new(),
            chio_kernel::test_support::RetainedTestOrigins::new(),
        )?;
        kernel.set_budget_store_handle(Arc::new(authority.budget_store()));
        kernel.set_revocation_store_handle(Arc::new(authority.revocation_store()));
        if self.require_approvals {
            use chio_core::capability::threshold_approval::{
                ThresholdApprovalRequirement, ThresholdApproverIdentity,
            };
            kernel.set_governed_approval_policy(APPROVAL_TENANT.into(), self.approver_keys())?;
            let policy = policy_hash();
            let requirement = ThresholdApprovalRequirement::new(
                policy.clone(),
                2,
                self.approver_keys()
                    .into_iter()
                    .enumerate()
                    .map(|(index, public_key)| ThresholdApproverIdentity {
                        identifier: format!("reviewer-{index}"),
                        public_key,
                    })
                    .collect(),
                "consumer-approver-directory-v1".to_string(),
                300,
            )?;
            kernel.set_threshold_approval_requirement_resolver(Arc::new(
                move |policy_hash: &str, server: &str, tool: &str| {
                    if policy_hash == policy && server == SERVER && tool == TOOL {
                        Ok(Some(requirement.clone()))
                    } else {
                        Err("unexpected approval authority request".to_string())
                    }
                },
            ));
        }
        kernel.register_tool_server(Box::new(CountedServer(self.calls.clone())));
        kernel.reconcile_durable_admission_startup()?;
        let manifest = chio_manifest::ToolManifest {
            schema: chio_manifest::TOOL_MANIFEST_SCHEMA.to_string(),
            server_id: SERVER.to_string(),
            name: "Consumer boundary fixture".to_string(),
            description: None,
            version: "1.0.0".to_string(),
            signer: signer_key(&self.manifest).id(),
            server_tools: vec![],
            required_permissions: None,
            tools: vec![chio_manifest::ToolDefinition {
                name: TOOL.to_string(),
                description: "Count one local invocation".to_string(),
                input_schema: json!({"type":"object"}),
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
        };
        let mut registry = VerifiedManifestRegistry::default();
        registry.register_public_only(
            chio_manifest::sign_manifest(&manifest, &self.manifest)?,
            SERVER,
            &signer_key(&self.manifest),
            RuntimeToolTopology::local(),
        )?;
        let peer = chio_mcp_edge::authorization::authorization_capabilities();
        let frontend = match protocol {
            Protocol::Native => Frontend::Native(Box::new(kernel)),
            Protocol::Mcp => {
                let mut edge = chio_mcp_edge::ChioMcpEdge::new_with_manifest_registry(
                    Default::default(),
                    kernel,
                    self.agent.public_key().id().to_hex(),
                    vec![self.capability.clone()],
                    &registry,
                )?;
                let initialized = edge
                    .handle_jsonrpc(
                        json!({"jsonrpc":"2.0", "id":"initialize", "method":"initialize",
                    "params":{"capabilities":{"experimental":{"chioAuthorization":peer}}}}),
                    )
                    .ok_or("initialize response")?;
                assert!(initialized.get("error").is_none(), "{initialized}");
                edge.handle_jsonrpc(json!({"jsonrpc":"2.0", "method":"notifications/initialized"}));
                Frontend::Mcp(Box::new(edge))
            }
            Protocol::A2a => Frontend::A2a(
                Box::new(kernel),
                chio_a2a_edge::ChioA2aEdge::new_with_registry(
                    chio_a2a_edge::A2aEdgeConfig {
                        peer_capabilities: peer,
                        ..Default::default()
                    },
                    &registry,
                )?,
            ),
            Protocol::Acp => Frontend::Acp(
                Box::new(kernel),
                chio_acp_edge::ChioAcpEdge::new_with_registry(
                    chio_acp_edge::AcpEdgeConfig {
                        peer_capabilities: peer,
                        ..Default::default()
                    },
                    &registry,
                )?,
            ),
        };
        Ok(Consumer {
            frontend,
            registry,
            authority,
            receipt_key: self.keys.receipt_key(),
        })
    }
}

struct CountedServer(Arc<AtomicU64>);
#[async_trait::async_trait]
impl ToolServerConnection for CountedServer {
    fn server_id(&self) -> &str {
        SERVER
    }
    fn tool_names(&self) -> Vec<String> {
        vec![TOOL.to_string()]
    }
    async fn invoke(
        &self,
        _: &str,
        arguments: Value,
        _: Option<&mut dyn NestedFlowBridge>,
    ) -> Result<Value, KernelError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(arguments)
    }
}

enum Frontend {
    Native(Box<ChioKernel>),
    Mcp(Box<chio_mcp_edge::ChioMcpEdge>),
    A2a(Box<ChioKernel>, chio_a2a_edge::ChioA2aEdge),
    Acp(Box<ChioKernel>, chio_acp_edge::ChioAcpEdge),
}

pub struct Consumer {
    frontend: Frontend,
    registry: VerifiedManifestRegistry,
    pub authority: SqliteAuthorityStore,
    receipt_key: chio_core::crypto::PublicKey,
}

pub struct Observed {
    pub receipt: ChioReceipt,
    pub decision: String,
    pub output: Value,
}

impl Consumer {
    pub fn invoke(&mut self, request: &ToolCallRequest) -> TestResult<Observed> {
        let (metadata, output) = match &mut self.frontend {
            Frontend::Native(kernel) => {
                let response =
                    chio_cross_protocol::orchestrator::CrossProtocolOrchestrator::new(
                        kernel,
                        &self.registry,
                    )
                    .with_peer_capabilities(
                        &chio_mcp_edge::authorization::authorization_capabilities(),
                    )?
                    .execute(&NativeBridge, projected_request(request, &self.registry)?)?;
                let output = chio_cross_protocol::execution::pending_approval_result(
                    response.response.verdict,
                    response.response.output.as_ref(),
                )
                .unwrap_or_else(|| match response.response.output.as_ref() {
                    Some(chio_kernel::ToolCallOutput::Value(value)) => value.clone(),
                    _ => Value::Null,
                });
                (response.metadata(), output)
            }
            Frontend::Mcp(edge) => {
                let mut meta = json!({"chioRequestId":request.request_id});
                let value = serde_json::to_value(request)?;
                for (field, target) in [
                    ("approval_tokens", "chioApprovalTokens"),
                    (
                        "threshold_approval_proposal",
                        "chioThresholdApprovalProposal",
                    ),
                    ("governed_intent", "chioGovernedIntent"),
                ] {
                    if let Some(value) = value.get(field) {
                        meta[target] = value.clone();
                    }
                }
                let response = edge.handle_jsonrpc(json!({"jsonrpc":"2.0", "id":request.request_id,
                    "method":"tools/call", "params":{"name":TOOL,"arguments":request.arguments,"_meta":meta}}))
                    .ok_or("MCP tools/call response")?;
                assert!(response.get("error").is_none(), "{response}");
                (
                    response["result"]["_meta"].clone(),
                    response["result"]["structuredContent"].clone(),
                )
            }
            Frontend::A2a(kernel, edge) => {
                let context = chio_a2a_edge::A2aKernelExecutionContext {
                    capability: request.capability.clone(),
                    agent_id: request.agent_id.clone(),
                    dpop_proof: request.dpop_proof.clone(),
                    execution_nonce: request.execution_nonce.clone(),
                    governed_intent: request.governed_intent.clone(),
                    approval_token: request.approval_token.clone(),
                    approval_tokens: request.approval_tokens.clone(),
                    threshold_approval_proposal: request.threshold_approval_proposal.clone(),
                    supplemental_authorization: request.supplemental_authorization.clone(),
                    model_metadata: request.model_metadata.clone(),
                };
                let response = edge.handle_send_message_with_request_id(
                    &request.request_id,
                    TOOL,
                    &chio_a2a_edge::SendMessageRequest {
                        message: chio_a2a_edge::A2aMessage {
                            role: "user".to_string(),
                            parts: vec![chio_a2a_edge::A2aPart::Data {
                                data: request.arguments.clone(),
                            }],
                            metadata: None,
                        },
                        metadata: None,
                    },
                    kernel,
                    &context,
                )?;
                let output = response
                    .message
                    .and_then(|message| {
                        message.parts.into_iter().find_map(|part| match part {
                            chio_a2a_edge::A2aPart::Data { data } => Some(data),
                            _ => None,
                        })
                    })
                    .unwrap_or(Value::Null);
                (response.metadata.ok_or("A2A receipt metadata")?, output)
            }
            Frontend::Acp(kernel, edge) => {
                let context = chio_acp_edge::AcpKernelExecutionContext {
                    capability: request.capability.clone(),
                    agent_id: request.agent_id.clone(),
                    dpop_proof: request.dpop_proof.clone(),
                    execution_nonce: request.execution_nonce.clone(),
                    governed_intent: request.governed_intent.clone(),
                    approval_token: request.approval_token.clone(),
                    approval_tokens: request.approval_tokens.clone(),
                    threshold_approval_proposal: request.threshold_approval_proposal.clone(),
                    supplemental_authorization: request.supplemental_authorization.clone(),
                    model_metadata: request.model_metadata.clone(),
                };
                let response = edge.invoke_with_request_id(
                    &request.request_id,
                    TOOL,
                    request.arguments.clone(),
                    kernel,
                    &context,
                )?;
                (
                    response.metadata.ok_or("ACP receipt metadata")?,
                    response.data,
                )
            }
        };
        let receipt: ChioReceipt = serde_json::from_value(metadata["chio"]["receipt"].clone())?;
        assert!(receipt.verify_signature(&self.receipt_key)?);
        Ok(Observed {
            receipt,
            decision: metadata["chio"]["decision"]
                .as_str()
                .ok_or("decision")?
                .to_string(),
            output,
        })
    }
}

fn projected_request(
    request: &ToolCallRequest,
    registry: &VerifiedManifestRegistry,
) -> TestResult<chio_cross_protocol::execution::CrossProtocolExecutionRequest> {
    Ok(
        chio_cross_protocol::execution::CrossProtocolExecutionRequest {
            origin_request_id: request.request_id.clone(),
            kernel_request_id: request.request_id.clone(),
            target_protocol: chio_cross_protocol::discovery::DiscoveryProtocol::Native,
            target_server_id: request.server_id.clone(),
            target_tool_name: request.tool_name.clone(),
            agent_id: request.agent_id.clone(),
            arguments: request.arguments.clone(),
            capability: request.capability.clone(),
            source_envelope: json!({}),
            dpop_proof: request.dpop_proof.clone(),
            execution_nonce: request.execution_nonce.clone(),
            governed_intent: request.governed_intent.clone(),
            approval_token: request.approval_token.clone(),
            approval_tokens: request.approval_tokens.clone(),
            threshold_approval_proposal: request.threshold_approval_proposal.clone(),
            supplemental_authorization: request.supplemental_authorization.clone(),
            model_metadata: request.model_metadata.clone(),
            authenticated_session_id: None,
            security_context: None,
            bridge_security: registry
                .bridge_security(SERVER, TOOL)
                .ok_or("manifest binding")?,
        },
    )
}

struct NativeBridge;
impl chio_cross_protocol::capability_bridge::CapabilityBridge for NativeBridge {
    fn source_protocol(&self) -> chio_cross_protocol::discovery::DiscoveryProtocol {
        chio_cross_protocol::discovery::DiscoveryProtocol::Native
    }
    fn extract_capability_ref(
        &self,
        _: &Value,
    ) -> Result<
        Option<chio_cross_protocol::capability_bridge::CrossProtocolCapabilityRef>,
        chio_cross_protocol::error::BridgeError,
    > {
        Ok(None)
    }
    fn inject_capability_ref(
        &self,
        envelope: &mut Value,
        reference: &chio_cross_protocol::capability_bridge::CrossProtocolCapabilityRef,
    ) -> Result<(), chio_cross_protocol::error::BridgeError> {
        envelope["capabilityRef"] = serde_json::to_value(reference).map_err(|error| {
            chio_cross_protocol::error::BridgeError::Canonical(error.to_string())
        })?;
        Ok(())
    }
    fn protocol_context(
        &self,
        _: &Value,
    ) -> Result<Option<Value>, chio_cross_protocol::error::BridgeError> {
        Ok(None)
    }
}
