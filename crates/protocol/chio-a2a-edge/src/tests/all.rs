#[cfg(test)]
mod tests {
    pub(super) mod authorization_projection {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../tests/bindings/support/authorization_projection.rs"
        ));
    }

    fn authorization_context(request: &chio_kernel::ToolCallRequest) -> A2aKernelExecutionContext {
        A2aKernelExecutionContext {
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
        }
    }

    #[test]
    fn a2a_execution_request_preserves_complete_authorization_context() {
        let expected = authorization_projection::complete_wire_request();
        let execution = authorization_context(&expected);
        validate_execution_context(
            &execution,
            &chio_mcp_edge::authorization::authorization_capabilities(),
        )
        .test_unwrap();
        let source = SendMessageRequest {
            message: A2aMessage {
                role: "user".to_string(),
                parts: vec![A2aPart::Data {
                    data: expected.arguments.clone(),
                }],
                metadata: None,
            },
            metadata: None,
        };
        let projected = ChioA2aEdge::build_execution_request(
            SkillBinding {
                target_protocol: DiscoveryProtocol::Native,
                server_id: expected.server_id.clone(),
                tool_name: expected.tool_name.clone(),
                security: BridgeSecurityMetadata::unconstrained(),
            },
            &expected.tool_name,
            &source,
            expected.arguments.clone(),
            &execution,
            "wire-origin".to_string(),
            expected.request_id.clone(),
        )
        .test_unwrap();
        authorization_projection::assert_authorization_preserved(
            &expected,
            &chio_cross_protocol::execution::kernel_tool_call_request(&projected),
        );
    }

    #[test]
    fn a2a_unnegotiated_extensions_deny_before_dispatch_or_receipt_mutation() {
        let mut edge =
            ChioA2aEdge::new(A2aEdgeConfig::default(), vec![test_manifest()]).test_unwrap();
        let config = test_kernel_config();
        let issuer = config.keypair.clone();
        let mut kernel = ChioKernel::new(config);
        let subject = Keypair::generate();
        let calls = Arc::new(std::sync::atomic::AtomicU64::new(0));
        kernel.register_tool_server(Box::new(authorization_projection::CountedToolServer {
            server: "test-srv".to_string(),
            tool: "echo".to_string(),
            calls: calls.clone(),
        }));
        let baseline: chio_kernel::ToolCallRequest = serde_json::from_value(json!({
            "request_id":"ordinary-positive", "capability":capability_for_tool(&issuer, &subject, "test-srv", "echo"),
            "agent_id":subject.public_key().id().to_hex(), "server_id":"test-srv", "tool_name":"echo", "arguments":{}
        })).test_unwrap();
        let source = SendMessageRequest {
            message: A2aMessage {
                role: "user".to_string(),
                parts: vec![A2aPart::Data { data: json!({}) }],
                metadata: None,
            },
            metadata: Some(
                json!({"chioAuthorization":chio_mcp_edge::authorization::authorization_capabilities()}),
            ),
        };
        let positive = edge
            .handle_send_message_with_request_id(
                &baseline.request_id,
                "echo",
                &source,
                &kernel,
                &authorization_context(&baseline),
            )
            .test_unwrap();
        assert_eq!(positive.status, TaskStatus::Completed);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let receipts = kernel.receipt_log().receipts().len();
        for (feature, request) in authorization_projection::extension_cases(&baseline) {
            let error = edge
                .handle_send_message_with_request_id(
                    &request.request_id,
                    "echo",
                    &source,
                    &kernel,
                    &authorization_context(&request),
                )
                .test_unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains(&format!("invocation feature {feature} was not negotiated")),
                "{error}"
            );
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(kernel.receipt_log().receipts().len(), receipts);
        }
    }
    use super::*;
    use chio_test_support::prelude::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, MutexGuard};
    use std::time::{SystemTime, UNIX_EPOCH};

    use chio_core::capability::{
        governance::{
            GovernedApprovalDecision, GovernedApprovalToken, GovernedApprovalTokenBody,
            ThresholdApprovalProposal, ThresholdApprovalProposalBody,
            THRESHOLD_APPROVAL_PROPOSAL_SCHEMA,
        },
        scope::{ChioScope, Operation, ToolGrant},
        token::CapabilityTokenBody,
    };
    use chio_core::crypto::Keypair;
    use chio_kernel::{
        ChioKernel, KernelConfig, KernelError, NestedFlowBridge, RuntimeAdmissionContext,
        RuntimeAdmissionDecision, RuntimeAdmissionHook, ToolCallChunk, ToolCallStream,
        ToolServerStreamResult, DEFAULT_CHECKPOINT_BATCH_SIZE, DEFAULT_MAX_STREAM_DURATION_SECS,
        DEFAULT_MAX_STREAM_TOTAL_BYTES,
    };
    use chio_manifest::LatencyHint;

    static METRICS_TEST_LOCK: Mutex<()> = Mutex::new(());
    pub(super) fn metrics_test_guard() -> MutexGuard<'static, ()> {
        match METRICS_TEST_LOCK.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    pub(super) struct MockToolServer {
        server_id: String,
        tools: Vec<String>,
        response: Value,
    }

    #[async_trait::async_trait]
    impl ToolServerConnection for MockToolServer {
        fn server_id(&self) -> &str {
            &self.server_id
        }

        fn tool_names(&self) -> Vec<String> {
            self.tools.clone()
        }

        async fn invoke(
            &self,
            _tool_name: &str,
            _arguments: Value,
            _nested_flow_bridge: Option<&mut dyn NestedFlowBridge>,
        ) -> Result<Value, KernelError> {
            Ok(self.response.clone())
        }
    }

    struct FailingToolServer;

    #[async_trait::async_trait]
    impl ToolServerConnection for FailingToolServer {
        fn server_id(&self) -> &str {
            "fail-srv"
        }

        fn tool_names(&self) -> Vec<String> {
            vec!["fail_tool".to_string()]
        }

        async fn invoke(
            &self,
            _tool_name: &str,
            _arguments: Value,
            _nested_flow_bridge: Option<&mut dyn NestedFlowBridge>,
        ) -> Result<Value, KernelError> {
            Err(KernelError::ToolServerError("simulated failure".into()))
        }
    }

    struct StreamingToolServer;

    #[async_trait::async_trait]
    impl ToolServerConnection for StreamingToolServer {
        fn server_id(&self) -> &str {
            "stream-srv"
        }

        fn tool_names(&self) -> Vec<String> {
            vec!["stream".to_string()]
        }

        async fn invoke(
            &self,
            _tool_name: &str,
            _arguments: Value,
            _nested_flow_bridge: Option<&mut dyn NestedFlowBridge>,
        ) -> Result<Value, KernelError> {
            Ok(json!({"result": "fallback"}))
        }

        async fn invoke_stream(
            &self,
            _tool_name: &str,
            _arguments: Value,
            _nested_flow_bridge: Option<&mut dyn NestedFlowBridge>,
        ) -> Result<Option<ToolServerStreamResult>, KernelError> {
            Ok(Some(ToolServerStreamResult::Complete(ToolCallStream {
                chunks: vec![
                    ToolCallChunk {
                        data: json!("chunk-1"),
                    },
                    ToolCallChunk {
                        data: json!({"content": [{"type": "text", "text": "chunk-2"}]}),
                    },
                ],
            })))
        }
    }

    struct CountingStreamingToolServer {
        invocations: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl ToolServerConnection for CountingStreamingToolServer {
        fn server_id(&self) -> &str {
            "stream-srv"
        }

        fn tool_names(&self) -> Vec<String> {
            vec!["stream".to_string()]
        }

        async fn invoke(
            &self,
            _tool_name: &str,
            _arguments: Value,
            _nested_flow_bridge: Option<&mut dyn NestedFlowBridge>,
        ) -> Result<Value, KernelError> {
            self.invocations.fetch_add(1, Ordering::SeqCst);
            Ok(json!({"result": "fallback"}))
        }

        async fn invoke_stream(
            &self,
            _tool_name: &str,
            _arguments: Value,
            _nested_flow_bridge: Option<&mut dyn NestedFlowBridge>,
        ) -> Result<Option<ToolServerStreamResult>, KernelError> {
            self.invocations.fetch_add(1, Ordering::SeqCst);
            Ok(Some(ToolServerStreamResult::Complete(ToolCallStream {
                chunks: vec![ToolCallChunk {
                    data: json!("should-not-dispatch"),
                }],
            })))
        }
    }

    struct DenyingRuntimeAdmissionHook;

    impl RuntimeAdmissionHook for DenyingRuntimeAdmissionHook {
        fn name(&self) -> &str {
            "a2a-edge-denying-runtime-admission"
        }

        fn evaluate(
            &self,
            _context: &RuntimeAdmissionContext<'_>,
        ) -> Result<RuntimeAdmissionDecision, KernelError> {
            Ok(RuntimeAdmissionDecision::deny(
                "a2a edge runtime admission denied",
                Some(json!({
                    "chio_runtime": {
                        "accepted": false,
                        "failure_code": "a2a_edge_runtime_admission_denied"
                    }
                })),
            ))
        }
    }

    pub(super) fn test_manifest() -> ToolManifest {
        ToolManifest {
            schema: chio_manifest::TOOL_MANIFEST_SCHEMA.to_string(),
            server_id: "test-srv".to_string(),
            name: "Test Server".to_string(),
            description: Some("Test".to_string()),
            version: "1.0.0".to_string(),
            tools: vec![
                ToolDefinition {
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
                },
                ToolDefinition {
                    name: "write".to_string(),
                    description: "Write data".to_string(),
                    input_schema: json!({"type": "object"}),
                    output_schema: None,
                    pricing: None,
                    annotations: chio_manifest::ToolAnnotations {
                        read_only: false,
                        destructive: true,
                        idempotent: false,
                        requires_approval: true,
                    },
                    latency_hint: None,
                    flow: None,
                },
            ],
            server_tools: Vec::new(),
            required_permissions: None,
            signer: FixtureAuthority::Test.pin().id(),
        }
    }

    pub(super) fn test_server() -> MockToolServer {
        MockToolServer {
            server_id: "test-srv".to_string(),
            tools: vec!["echo".to_string(), "write".to_string()],
            response: json!({"result": "ok"}),
        }
    }

    fn nontrivial_registry_flow() -> chio_manifest::ToolFlowDeclaration {
        serde_json::from_value(json!({
            "output_label": {
                "kind": "known",
                "owners": {},
                "compartments": ["audit", "pii"]
            },
            "input_clearance": {
                "kind": "known",
                "owners": {},
                "compartments": ["customer", "restricted"]
            },
            "egress": true,
            "declassification_purposes": ["audit", "support"]
        }))
        .test_unwrap()
    }

    fn registry_with_nontrivial_flow(
    ) -> (VerifiedManifestRegistry, chio_manifest::ToolFlowDeclaration) {
        let signer = FixtureAuthority::Test.signer();
        let flow = nontrivial_registry_flow();
        let mut manifest = test_manifest();
        manifest.tools[0].flow = Some(flow.clone());
        let signed = chio_manifest::sign_manifest(&manifest, &signer).test_unwrap();
        let flow_policy = chio_manifest::AuthoritativeToolPolicy::new(
            vec![flow
                .input_clearance
                .clone()
                .test_expect("flow fixture input clearance")],
            flow.output_label
                .clone()
                .test_expect("flow fixture output label"),
            flow.declassification_purposes.clone(),
        )
        .test_unwrap();
        let policies = BTreeMap::from([
            ("echo".to_string(), flow_policy),
            (
                "write".to_string(),
                chio_manifest::AuthoritativeToolPolicy::public_only(),
            ),
        ]);
        let topologies = BTreeMap::from([
            (
                "echo".to_string(),
                chio_manifest::RuntimeToolTopology::remote(),
            ),
            (
                "write".to_string(),
                chio_manifest::RuntimeToolTopology::remote(),
            ),
        ]);
        let mut registry = VerifiedManifestRegistry::default();
        registry
            .register(
                signed,
                FixtureAuthority::Test.server_id(),
                &FixtureAuthority::Test.pin(),
                &policies,
                &topologies,
            )
            .test_unwrap();
        (registry, flow)
    }

    fn stream_manifest() -> ToolManifest {
        ToolManifest {
            schema: chio_manifest::TOOL_MANIFEST_SCHEMA.to_string(),
            server_id: "stream-srv".to_string(),
            name: "Stream Server".to_string(),
            description: Some("Streaming test".to_string()),
            version: "1.0.0".to_string(),
            tools: vec![ToolDefinition {
                name: "stream".to_string(),
                description: "Stream output".to_string(),
                input_schema: json!({
                    "type": "object",
                    "x-chio-streaming": true,
                    "x-chio-partial-output": true
                }),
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
            signer: FixtureAuthority::Stream.pin().id(),
        }
    }

    fn approval_manifest() -> ToolManifest {
        ToolManifest {
            schema: chio_manifest::TOOL_MANIFEST_SCHEMA.to_string(),
            server_id: "approve-srv".to_string(),
            name: "Approval Server".to_string(),
            description: Some("Approval test".to_string()),
            version: "1.0.0".to_string(),
            tools: vec![ToolDefinition {
                name: "approve".to_string(),
                description: "Approval-gated operation".to_string(),
                input_schema: json!({
                    "type": "object",
                    "x-chio-approval-required": true
                }),
                output_schema: None,
                pricing: None,
                annotations: chio_manifest::ToolAnnotations {
                    read_only: false,
                    destructive: true,
                    idempotent: false,
                    requires_approval: true,
                },
                latency_hint: None,
                flow: None,
            }],
            server_tools: Vec::new(),
            required_permissions: None,
            signer: FixtureAuthority::Approval.pin().id(),
        }
    }

    fn cancellation_manifest() -> ToolManifest {
        ToolManifest {
            schema: chio_manifest::TOOL_MANIFEST_SCHEMA.to_string(),
            server_id: "cancel-srv".to_string(),
            name: "Cancellation Server".to_string(),
            description: Some("Cancel test".to_string()),
            version: "1.0.0".to_string(),
            tools: vec![ToolDefinition {
                name: "cancel_me".to_string(),
                description: "Requires cancellation".to_string(),
                input_schema: json!({
                    "type": "object",
                    "x-chio-cancellation": true
                }),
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
            signer: FixtureAuthority::Cancel.pin().id(),
        }
    }

    fn mcp_target_manifest() -> ToolManifest {
        ToolManifest {
            schema: chio_manifest::TOOL_MANIFEST_SCHEMA.to_string(),
            server_id: "test-srv".to_string(),
            name: "MCP Target Server".to_string(),
            description: Some("MCP target binding".to_string()),
            version: "1.0.0".to_string(),
            tools: vec![ToolDefinition {
                name: "echo".to_string(),
                description: "Echo via MCP target executor".to_string(),
                input_schema: json!({
                    "type": "object",
                    "x-chio-target-protocol": "mcp"
                }),
                output_schema: None,
                pricing: None,
                annotations: chio_manifest::ToolAnnotations {
                    read_only: true,
                    destructive: false,
                    idempotent: false,
                    requires_approval: false,
                },
                latency_hint: Some(LatencyHint::Fast),
                flow: None,
            }],
            server_tools: Vec::new(),
            required_permissions: None,
            signer: FixtureAuthority::Mcp.pin().id(),
        }
    }

    fn openai_target_manifest() -> ToolManifest {
        ToolManifest {
            schema: chio_manifest::TOOL_MANIFEST_SCHEMA.to_string(),
            server_id: "test-srv".to_string(),
            name: "OpenAI Target Server".to_string(),
            description: Some("OpenAI target binding".to_string()),
            version: "1.0.0".to_string(),
            tools: vec![ToolDefinition {
                name: "echo".to_string(),
                description: "Echo via OpenAI target executor".to_string(),
                input_schema: json!({
                    "type": "object",
                    "x-chio-target-protocol": "open_ai"
                }),
                output_schema: None,
                pricing: None,
                annotations: chio_manifest::ToolAnnotations {
                    read_only: true,
                    destructive: false,
                    idempotent: false,
                    requires_approval: false,
                },
                latency_hint: Some(LatencyHint::Fast),
                flow: None,
            }],
            server_tools: Vec::new(),
            required_permissions: None,
            signer: FixtureAuthority::OpenAi.pin().id(),
        }
    }

    fn invalid_target_manifest() -> ToolManifest {
        ToolManifest {
            schema: chio_manifest::TOOL_MANIFEST_SCHEMA.to_string(),
            server_id: "test-srv".to_string(),
            name: "Invalid Target Server".to_string(),
            description: Some("Invalid protocol binding".to_string()),
            version: "1.0.0".to_string(),
            tools: vec![ToolDefinition {
                name: "echo".to_string(),
                description: "Invalid binding".to_string(),
                input_schema: json!({
                    "type": "object",
                    "x-chio-target-protocol": "smtp"
                }),
                output_schema: None,
                pricing: None,
                annotations: chio_manifest::ToolAnnotations {
                    read_only: true,
                    destructive: false,
                    idempotent: false,
                    requires_approval: false,
                },
                latency_hint: Some(LatencyHint::Fast),
                flow: None,
            }],
            server_tools: Vec::new(),
            required_permissions: None,
            signer: FixtureAuthority::Invalid.pin().id(),
        }
    }

    fn hidden_manifest() -> ToolManifest {
        ToolManifest {
            schema: chio_manifest::TOOL_MANIFEST_SCHEMA.to_string(),
            server_id: "hidden-srv".to_string(),
            name: "Hidden Server".to_string(),
            description: Some("Hidden test".to_string()),
            version: "1.0.0".to_string(),
            tools: vec![ToolDefinition {
                name: "hidden".to_string(),
                description: "Hidden from publication".to_string(),
                input_schema: json!({
                    "type": "object",
                    "x-chio-publish": false
                }),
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
            signer: FixtureAuthority::Hidden.pin().id(),
        }
    }

    pub(super) fn text_message(text: &str) -> SendMessageRequest {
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

    pub(super) fn unix_now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .test_expect("system time should be after unix epoch")
            .as_secs()
    }

    pub(super) fn test_kernel_config() -> KernelConfig {
        let keypair = Keypair::generate();
        KernelConfig {
            ca_public_keys: vec![keypair.public_key()],
            keypair,
            max_delegation_depth: 8,
            policy_hash: "policy-a2a-test".to_string(),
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
        }
    }

    pub(super) fn capability_for_tool(
        issuer: &Keypair,
        subject: &Keypair,
        server_id: &str,
        tool_name: &str,
    ) -> chio_core::capability::token::CapabilityToken {
        let now = unix_now();
        chio_core::capability::token::CapabilityToken::sign(
            CapabilityTokenBody {
                id: format!("cap-{server_id}-{tool_name}"),
                issuer: issuer.public_key(),
                subject: subject.public_key(),
                scope: ChioScope {
                    grants: vec![ToolGrant {
                        server_id: server_id.to_string(),
                        tool_name: tool_name.to_string(),
                        operations: vec![Operation::Invoke],
                        constraints: vec![],
                        max_invocations: None,
                        max_cost_per_invocation: None,
                        max_total_cost: None,
                        dpop_required: None,
                    }],
                    resource_grants: vec![],
                    prompt_grants: vec![],
                },
                issued_at: now.saturating_sub(30),
                expires_at: now + 300,
                delegation_chain: vec![],
                aggregate_invocation_budget: None,
            },
            issuer,
        )
        .test_expect("capability should sign")
    }

    fn threshold_artifacts(
        subject: &Keypair,
        request_id: &str,
    ) -> (Vec<GovernedApprovalToken>, ThresholdApprovalProposal) {
        let policy_authority = Keypair::generate();
        let approvers = [Keypair::generate(), Keypair::generate()];
        let intent_hash = "a".repeat(64);
        let proposal = ThresholdApprovalProposal::sign(
            ThresholdApprovalProposalBody {
                schema: THRESHOLD_APPROVAL_PROPOSAL_SCHEMA.to_string(),
                proposal_id: format!("proposal-{request_id}"),
                request_id: request_id.to_string(),
                governed_intent_hash: intent_hash.clone(),
                subject: subject.public_key(),
                authorizing_capability_digest: "b".repeat(64),
                policy_hash: "c".repeat(64),
                threshold: 2,
                eligible_set_digest: "d".repeat(64),
                proposal_created_at: 100,
                proposal_deadline: 200,
                policy_authority: policy_authority.public_key(),
            },
            &policy_authority,
        )
        .test_expect("threshold proposal should sign");
        let proposal_hash = proposal
            .artifact_digest()
            .test_expect("threshold proposal should hash");
        let approvals = approvers
            .iter()
            .enumerate()
            .map(|(index, approver)| {
                GovernedApprovalToken::sign(
                    GovernedApprovalTokenBody {
                        id: format!("approval-{request_id}-{index}"),
                        approver: approver.public_key(),
                        subject: subject.public_key(),
                        governed_intent_hash: intent_hash.clone(),
                        request_id: request_id.to_string(),
                        threshold_proposal_hash: Some(proposal_hash.clone()),
                        issued_at: 100,
                        expires_at: 200,
                        decision: GovernedApprovalDecision::Approved,
                    },
                    approver,
                )
                .test_expect("approval should sign")
            })
            .collect();
        (approvals, proposal)
    }

    #[test]
    fn a2a_projection_preserves_complete_approval_set_and_opaque_extension() {
        let issuer = Keypair::generate();
        let subject = Keypair::generate();
        let capability = capability_for_tool(&issuer, &subject, "srv", "run");
        let (approvals, proposal) = threshold_artifacts(&subject, "a2a-auth-set");
        let supplemental =
            chio_core::capability::supplemental_authorization::OpaqueSupplementalAuthorization {
                signed_extension: "opaque-a2a-extension".to_string(),
            };
        let execution = A2aKernelExecutionContext {
            capability,
            agent_id: subject.public_key().id().to_hex(),
            dpop_proof: None,
            execution_nonce: None,
            governed_intent: None,
            approval_token: None,
            approval_tokens: approvals.clone(),
            threshold_approval_proposal: Some(proposal.clone()),
            supplemental_authorization: Some(supplemental.clone()),
            model_metadata: None,
        };
        let source = SendMessageRequest {
            message: A2aMessage {
                role: "user".to_string(),
                parts: vec![A2aPart::Data {
                    data: serde_json::json!({"value": 7}),
                }],
                metadata: None,
            },
            metadata: None,
        };

        let projected = ChioA2aEdge::build_execution_request(
            SkillBinding {
                target_protocol: DiscoveryProtocol::Native,
                server_id: "srv".to_string(),
                tool_name: "run".to_string(),
                security: BridgeSecurityMetadata::unconstrained(),
            },
            "run",
            &source,
            serde_json::json!({"value": 7}),
            &execution,
            "a2a-auth-set".to_string(),
            "a2a-kernel-auth-set".to_string(),
        )
        .test_expect("A2A request should project");

        assert_eq!(projected.approval_tokens, approvals);
        assert_eq!(projected.threshold_approval_proposal, Some(proposal));
        assert_eq!(projected.supplemental_authorization, Some(supplemental));
    }

    #[test]
    fn registry_admitted_flow_survives_a2a_execution_projection_canonically() {
        let (registry, expected_flow) = registry_with_nontrivial_flow();
        let edge =
            ChioA2aEdge::new_with_registry(A2aEdgeConfig::default(), &registry).test_unwrap();
        let config = test_kernel_config();
        let issuer = config.keypair.clone();
        let subject = Keypair::generate();
        let execution = A2aKernelExecutionContext {
            capability: capability_for_tool(&issuer, &subject, "test-srv", "echo"),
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
        let binding = edge.resolve_skill_binding("echo").test_unwrap();
        let source = text_message("preserve admitted flow");
        let request = ChioA2aEdge::build_execution_request(
            binding,
            "echo",
            &source,
            json!({"message":"preserve admitted flow"}),
            &execution,
            "a2a-flow-origin".to_string(),
            "a2a-flow-kernel".to_string(),
        )
        .test_unwrap();
        let projected_flow = request
            .bridge_security
            .flow()
            .test_expect("registry-admitted A2A binding must retain flow");

        assert_eq!(
            chio_core::canonical_json_bytes(projected_flow).test_unwrap(),
            chio_core::canonical_json_bytes(&expected_flow).test_unwrap()
        );
        assert!(request.bridge_security.has_registry_coordinates());
        assert!(request.bridge_security.effective_egress());
        assert_eq!(projected_flow.declassification_purposes.len(), 2);
    }

    #[test]
    fn a2a_execution_boundary_rejects_removed_or_mismatched_flow_sidecar() {
        let (registry, _) = registry_with_nontrivial_flow();
        let edge =
            ChioA2aEdge::new_with_registry(A2aEdgeConfig::default(), &registry).test_unwrap();
        let config = test_kernel_config();
        let issuer = config.keypair.clone();
        let kernel = ChioKernel::new(config);
        let subject = Keypair::generate();
        let execution = A2aKernelExecutionContext {
            capability: capability_for_tool(&issuer, &subject, "test-srv", "echo"),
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
        let binding = edge.resolve_skill_binding("echo").test_unwrap();
        let source = text_message("reject sidecar drift");
        let request = ChioA2aEdge::build_execution_request(
            binding,
            "echo",
            &source,
            json!({"message":"reject sidecar drift"}),
            &execution,
            "a2a-flow-reject-origin".to_string(),
            "a2a-flow-reject-kernel".to_string(),
        )
        .test_unwrap();

        let runtime_error = execute_orchestrated_a2a_request(
            &Default::default(),
            &kernel,
            &registry,
            request.clone(),
        )
        .test_expect_err("flow-required A2A registry must reject an unprotected kernel");
        assert!(matches!(
            runtime_error,
            A2aEdgeError::Bridge(BridgeError::Kernel(KernelError::FlowRuntimeUnavailable))
        ));

        let mut removed = request.clone();
        removed.bridge_security = BridgeSecurityMetadata::unconstrained();
        let removed_error =
            execute_orchestrated_a2a_request(&Default::default(), &kernel, &registry, removed)
                .test_expect_err("removed A2A flow sidecar must fail before dispatch");
        assert!(removed_error
            .to_string()
            .contains("bridge security does not match live registry entry for test-srv/echo"));

        let mut mismatched = request;
        mismatched.target_tool_name = "different-tool".to_string();
        let mismatch_error =
            execute_orchestrated_a2a_request(&Default::default(), &kernel, &registry, mismatched)
                .test_expect_err("mismatched A2A flow sidecar must fail before dispatch");
        assert!(mismatch_error.to_string().contains(
            "bridge security does not match live registry entry for test-srv/different-tool"
        ));
    }

    fn assert_receipt_write_prometheus_sample_at_least(outcome: &str, minimum: u64) {
        let body = render_a2a_edge_metrics_prometheus(chio_kernel::ReceiptWriterLiveness::Healthy);
        let prefix = format!("{CHIO_RECEIPT_WRITE_TOTAL}{{outcome=\"{outcome}\"}} ");
        let sample = body
            .lines()
            .find_map(|line| line.strip_prefix(&prefix))
            .test_expect("Prometheus sample should exist")
            .parse::<u64>()
            .test_expect("Prometheus sample should be an integer");
        assert!(
            sample >= minimum,
            "Prometheus sample for {outcome} must include the pending projection counter"
        );
    }

    include!("agent_card.rs");

    pub(super) fn kernel_for_server(
        server: impl ToolServerConnection + 'static,
    ) -> (ChioKernel, A2aKernelExecutionContext) {
        let config = test_kernel_config();
        let subject = Keypair::generate();
        let capability = capability_for_tool(
            &config.keypair,
            &subject,
            server.server_id(),
            &server.tool_names()[0],
        );
        let execution = A2aKernelExecutionContext {
            capability,
            agent_id: subject.public_key().id().to_hex(),
            dpop_proof: None,
            execution_nonce: None,
            governed_intent: None,
            approval_token: None,
            approval_tokens: vec![],
            threshold_approval_proposal: None,
            supplemental_authorization: None,
            model_metadata: None,
        };
        let mut kernel = ChioKernel::new(config);
        kernel.register_tool_server(Box::new(server));
        (kernel, execution)
    }

    // ---- SendMessage tests ----

    #[test]
    fn send_message_completes_successfully() {
        let mut edge =
            ChioA2aEdge::new(A2aEdgeConfig::default(), vec![test_manifest()]).test_unwrap();
        let (kernel, execution) = kernel_for_server(test_server());
        let request = text_message("hello");
        let response = edge
            .handle_send_message("echo", &request, &kernel, &execution)
            .test_unwrap();
        assert_eq!(response.status, TaskStatus::Completed);
        assert!(response.message.is_some());
        assert_eq!(
            response
                .metadata
                .as_ref()
                .and_then(|metadata| { metadata["chio"]["authorityPath"].as_str() }),
            Some("cross_protocol_orchestrator")
        );
    }

    #[test]
    fn send_message_returns_task_id() {
        let mut edge =
            ChioA2aEdge::new(A2aEdgeConfig::default(), vec![test_manifest()]).test_unwrap();
        let (kernel, execution) = kernel_for_server(test_server());
        let request = text_message("test");
        let r1 = edge
            .handle_send_message("echo", &request, &kernel, &execution)
            .test_unwrap();
        let r2 = edge
            .handle_send_message("echo", &request, &kernel, &execution)
            .test_unwrap();
        assert_ne!(r1.id, r2.id);
        assert!(r1.id.starts_with("a2a-task-"));
    }

    #[test]
    fn send_message_unknown_skill_errors() {
        let mut edge =
            ChioA2aEdge::new(A2aEdgeConfig::default(), vec![test_manifest()]).test_unwrap();
        let (kernel, execution) = kernel_for_server(test_server());
        let request = text_message("test");
        let err = edge
            .handle_send_message("nonexistent", &request, &kernel, &execution)
            .test_expect_err("unknown A2A skill must fail");
        assert!(matches!(err, A2aEdgeError::ToolNotFound(_)));
    }

    #[test]
    fn send_message_server_failure_returns_failed_task() {
        let (kernel, execution) = kernel_for_server(FailingToolServer);
        // Need a manifest for the failing server
        let manifest = ToolManifest {
            schema: chio_manifest::TOOL_MANIFEST_SCHEMA.to_string(),
            server_id: "fail-srv".to_string(),
            name: "Fail".to_string(),
            description: None,
            version: "1.0.0".to_string(),
            tools: vec![ToolDefinition {
                name: "fail_tool".to_string(),
                description: "Fails".to_string(),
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
            signer: FixtureAuthority::Failing.pin().id(),
        };
        let mut edge = ChioA2aEdge::new_for_fixture(
            A2aEdgeConfig::default(),
            manifest,
            FixtureAuthority::Failing,
        )
        .test_unwrap();
        let request = text_message("test");
        let response = edge
            .handle_send_message("fail_tool", &request, &kernel, &execution)
            .test_unwrap();
        assert_eq!(response.status, TaskStatus::Failed);
        assert!(response.status_message.is_some());
        assert_eq!(
            response
                .metadata
                .as_ref()
                .and_then(|metadata| { metadata["chio"]["authorityPath"].as_str() }),
            Some("cross_protocol_orchestrator")
        );
    }

    #[test]
    fn send_message_with_kernel_emits_signed_receipt_metadata() {
        let mut edge =
            ChioA2aEdge::new(A2aEdgeConfig::default(), vec![test_manifest()]).test_unwrap();
        let config = test_kernel_config();
        let kernel_issuer = config.keypair.clone();
        let mut kernel = ChioKernel::new(config);
        kernel.register_tool_server(Box::new(test_server()));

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

        let response = edge
            .handle_send_message("echo", &text_message("hello"), &kernel, &execution)
            .test_unwrap();
        assert_eq!(response.status, TaskStatus::Completed);
        let metadata = response
            .metadata
            .test_expect("kernel path should attach metadata");
        assert!(metadata["chio"]["receiptId"].as_str().is_some());
        assert_eq!(
            metadata["chio"]["authorityPath"].as_str(),
            Some("cross_protocol_orchestrator")
        );
        assert_eq!(
            metadata["chio"]["bridge"]["sourceProtocol"].as_str(),
            Some("a2a")
        );
        assert_eq!(
            metadata["chio"]["bridge"]["targetProtocol"].as_str(),
            Some("native")
        );
        assert_eq!(
            metadata["chio"]["lifecycle"]["messageSend"].as_str(),
            Some("blocking_terminal_task")
        );
        assert_eq!(
            metadata["chio"]["lifecycle"]["messageStream"].as_str(),
            Some("deferred_task_poll")
        );
        assert_eq!(
            metadata["chio"]["runtimeLifecycle"]["surface"].as_str(),
            Some("a2a_authoritative")
        );
        assert_eq!(
            metadata["chio"]["receipt"]["capability_id"].as_str(),
            Some("cap-test-srv-echo")
        );
    }

    #[test]
    fn send_message_rejects_blank_execution_agent_id_before_dispatch() {
        let mut edge =
            ChioA2aEdge::new(A2aEdgeConfig::default(), vec![test_manifest()]).test_unwrap();
        let config = test_kernel_config();
        let kernel_issuer = config.keypair.clone();
        let mut kernel = ChioKernel::new(config);
        kernel.register_tool_server(Box::new(test_server()));

        let subject = Keypair::generate();
        let execution = A2aKernelExecutionContext {
            capability: capability_for_tool(&kernel_issuer, &subject, "test-srv", "echo"),
            agent_id: "\t".to_string(),
            dpop_proof: None,
            execution_nonce: None,
            governed_intent: None,
            approval_token: None,
            approval_tokens: Vec::new(),
            threshold_approval_proposal: None,
            supplemental_authorization: None,
            model_metadata: None,
        };

        let error = edge
            .handle_send_message("echo", &text_message("hello"), &kernel, &execution)
            .test_expect_err("blank A2A execution agent_id must fail");

        assert_eq!(
            error.to_string(),
            "invalid request: A2A execution agent_id must not be empty"
        );
    }

    #[test]
    fn send_message_rejects_supplemental_authorization_without_stable_request_id() {
        let mut edge = ChioA2aEdge::new(
            A2aEdgeConfig {
                peer_capabilities: chio_mcp_edge::authorization::authorization_capabilities(),
                ..A2aEdgeConfig::default()
            },
            vec![test_manifest()],
        )
        .test_unwrap();
        let config = test_kernel_config();
        let kernel_issuer = config.keypair.clone();
        let mut kernel = ChioKernel::new(config);
        kernel.register_tool_server(Box::new(test_server()));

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
            supplemental_authorization: Some(
                chio_core::capability::supplemental_authorization::OpaqueSupplementalAuthorization {
                    signed_extension: "opaque-extension".to_string(),
                },
            ),
            model_metadata: None,
        };

        let error = edge
            .handle_send_message("echo", &text_message("hello"), &kernel, &execution)
            .test_expect_err("supplemental authorization must require a stable request id");

        let message = error.to_string();
        assert!(message.starts_with(
            "invalid request: A2A request-bound authorization artifacts and execution nonces require "
        ));
        assert!(message.contains("handle_send_message_with_request_id"));
    }

    #[test]
    fn send_message_rejects_singular_approval_token_without_stable_request_id() {
        let mut edge =
            ChioA2aEdge::new(A2aEdgeConfig::default(), vec![test_manifest()]).test_unwrap();
        let config = test_kernel_config();
        let kernel_issuer = config.keypair.clone();
        let mut kernel = ChioKernel::new(config);
        kernel.register_tool_server(Box::new(test_server()));

        let subject = Keypair::generate();
        let (approvals, _proposal) = threshold_artifacts(&subject, "a2a-singular-auth");
        let approval_token = approvals
            .into_iter()
            .next()
            .test_expect("threshold artifacts must yield at least one approval token");
        let execution = A2aKernelExecutionContext {
            capability: capability_for_tool(&kernel_issuer, &subject, "test-srv", "echo"),
            agent_id: subject.public_key().id().to_hex(),
            dpop_proof: None,
            execution_nonce: None,
            governed_intent: None,
            approval_token: Some(approval_token.clone()),
            approval_tokens: Vec::new(),
            threshold_approval_proposal: None,
            supplemental_authorization: None,
            model_metadata: None,
        };

        let error = edge
            .handle_send_message("echo", &text_message("hello"), &kernel, &execution)
            .test_expect_err("a singular approval token must require a stable request id");

        let message = error.to_string();
        assert!(message.starts_with(
            "invalid request: A2A request-bound authorization artifacts and execution nonces require "
        ));
        assert!(message.contains("handle_send_message_with_request_id"));
    }

    #[test]
    fn send_message_with_request_id_accepts_request_bound_artifacts() {
        let mut edge = ChioA2aEdge::new(
            A2aEdgeConfig {
                peer_capabilities: chio_mcp_edge::authorization::authorization_capabilities(),
                ..A2aEdgeConfig::default()
            },
            vec![test_manifest()],
        )
        .test_unwrap();
        let config = test_kernel_config();
        let kernel_issuer = config.keypair.clone();
        let mut kernel = ChioKernel::new(config);
        kernel.register_tool_server(Box::new(test_server()));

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
            supplemental_authorization: Some(
                chio_core::capability::supplemental_authorization::OpaqueSupplementalAuthorization {
                    signed_extension: "opaque-extension".to_string(),
                },
            ),
            model_metadata: None,
        };

        edge.handle_send_message_with_request_id(
            "caller-chosen-request",
            "echo",
            &text_message("hello"),
            &kernel,
            &execution,
        )
        .test_expect("stable request id path must accept request-bound artifacts");
    }

    #[test]
    fn execution_context_rejects_oversized_threshold_approval_set() {
        let subject = Keypair::generate();
        let approver = Keypair::generate();
        let token = GovernedApprovalToken::sign(
            GovernedApprovalTokenBody {
                id: "approval-oversize".to_string(),
                approver: approver.public_key(),
                subject: subject.public_key(),
                governed_intent_hash: "a".repeat(64),
                request_id: "a2a-request".to_string(),
                threshold_proposal_hash: Some("b".repeat(64)),
                issued_at: 1,
                expires_at: 2,
                decision: GovernedApprovalDecision::Approved,
            },
            &approver,
        )
        .test_unwrap();
        let execution = A2aKernelExecutionContext {
            capability: capability_for_tool(&Keypair::generate(), &subject, "test-srv", "echo"),
            agent_id: subject.public_key().id().to_hex(),
            dpop_proof: None,
            execution_nonce: None,
            governed_intent: None,
            approval_token: None,
            approval_tokens: vec![
                token;
                chio_core::capability::threshold_approval::MAX_THRESHOLD_APPROVAL_TOKENS
                    + 1
            ],
            threshold_approval_proposal: None,
            supplemental_authorization: None,
            model_metadata: None,
        };

        let error = validate_execution_context(&execution, &Default::default())
            .test_expect_err("oversized A2A threshold approval set must fail");

        assert_eq!(
            error.to_string(),
            format!(
                "invalid request: A2A threshold approval set exceeds {} tokens",
                chio_core::capability::threshold_approval::MAX_THRESHOLD_APPROVAL_TOKENS
            )
        );
    }

    #[test]
    fn execution_context_rejects_control_character_agent_id() {
        let subject = Keypair::generate();
        let execution = A2aKernelExecutionContext {
            capability: capability_for_tool(&Keypair::generate(), &subject, "test-srv", "echo"),
            agent_id: format!("{}{}suffix", subject.public_key().id().to_hex(), '\u{7}'),
            dpop_proof: None,
            execution_nonce: None,
            governed_intent: None,
            approval_token: None,
            approval_tokens: Vec::new(),
            threshold_approval_proposal: None,
            supplemental_authorization: None,
            model_metadata: None,
        };

        let error = validate_execution_context(&execution, &Default::default())
            .test_expect_err("control character A2A execution agent_id must fail");

        assert_eq!(
            error.to_string(),
            "invalid request: A2A execution agent_id must not include control characters"
        );
    }

    #[test]
    fn send_message_with_kernel_denial_still_returns_receipt_metadata() {
        let mut edge =
            ChioA2aEdge::new(A2aEdgeConfig::default(), vec![test_manifest()]).test_unwrap();
        let config = test_kernel_config();
        let kernel_issuer = config.keypair.clone();
        let mut kernel = ChioKernel::new(config);
        kernel.register_tool_server(Box::new(test_server()));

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

        let response = edge
            .handle_send_message("write", &text_message("blocked"), &kernel, &execution)
            .test_unwrap();
        assert_eq!(response.status, TaskStatus::Failed);
        let metadata = response
            .metadata
            .test_expect("deny path should attach metadata");
        assert_eq!(
            metadata["chio"]["authorityPath"].as_str(),
            Some("cross_protocol_orchestrator")
        );
        assert_eq!(metadata["chio"]["decision"].as_str(), Some("deny"));
        assert!(metadata["chio"]["receipt"]["id"].as_str().is_some());
    }

    #[test]
    fn pending_approval_is_not_reported_as_completed() {
        let _metrics_guard = metrics_test_guard();
        let config = test_kernel_config();
        let kernel_issuer = config.keypair.clone();
        let mut kernel = ChioKernel::new(config);
        kernel.register_tool_server(Box::new(test_server()));

        let subject = Keypair::generate();
        let request = text_message("blocked pending approval");
        let mut edge =
            ChioA2aEdge::new(A2aEdgeConfig::default(), vec![test_manifest()]).test_unwrap();
        let before_pending = receipt_write_total(RECEIPT_WRITE_OUTCOME_PENDING_APPROVAL);
        let before_error = receipt_write_total(RECEIPT_WRITE_OUTCOME_ERROR);

        let response = edge
            .project_pending_approval_for_test(
                "echo",
                &request,
                &kernel,
                &A2aKernelExecutionContext {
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
                },
                "approval required",
            )
            .test_unwrap();
        let metadata = response
            .metadata
            .test_expect("pending approval should attach metadata");

        assert_eq!(response.status, TaskStatus::Working);
        assert!(!response.status.is_terminal());
        assert_eq!(
            response.status_message.as_deref(),
            Some("Approval required")
        );
        assert!(response.message.is_none());
        assert_eq!(
            metadata["chio"]["decision"].as_str(),
            Some("pending_approval")
        );
        let pending_total = receipt_write_total(RECEIPT_WRITE_OUTCOME_PENDING_APPROVAL);
        assert!(pending_total > before_pending);
        assert_receipt_write_prometheus_sample_at_least(
            RECEIPT_WRITE_OUTCOME_PENDING_APPROVAL,
            pending_total,
        );
        assert_eq!(
            receipt_write_total(RECEIPT_WRITE_OUTCOME_ERROR),
            before_error
        );
    }

    #[test]
    fn send_message_kernel_error_records_receipt_write_error_outcome() {
        let _metrics_guard = metrics_test_guard();
        let mut edge =
            ChioA2aEdge::new(A2aEdgeConfig::default(), vec![test_manifest()]).test_unwrap();
        let mut config = test_kernel_config();
        config.require_web3_evidence = true;
        let kernel_issuer = config.keypair.clone();
        let mut kernel = ChioKernel::new(config);
        kernel.register_tool_server(Box::new(test_server()));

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
        let before_error = receipt_write_total(RECEIPT_WRITE_OUTCOME_ERROR);

        let error = edge
            .handle_send_message("echo", &text_message("boom"), &kernel, &execution)
            .test_expect_err("A2A web3 evidence prerequisite failure must reject");

        assert!(error
            .to_string()
            .contains("web3 evidence prerequisites unavailable"));
        assert!(
            receipt_write_total(RECEIPT_WRITE_OUTCOME_ERROR) > before_error,
            "a2a orchestrator error path must advance receipt write error"
        );
    }

    #[test]
    fn pre_kernel_bridge_error_does_not_record_receipt_write_error_outcome() {
        let _metrics_guard = metrics_test_guard();
        let mut edge =
            ChioA2aEdge::new(A2aEdgeConfig::default(), vec![test_manifest()]).test_unwrap();
        let config = test_kernel_config();
        let kernel_issuer = config.keypair.clone();
        let mut kernel = ChioKernel::new(config);
        kernel.register_tool_server(Box::new(test_server()));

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
        let capability_ref = CrossProtocolCapabilityRef {
            chio_capability_id: "wrong-capability".to_string(),
            origin_protocol: DiscoveryProtocol::A2a,
            protocol_context: Some(json!({ "targetSkillId": "echo" })),
            parent_capability_hash: "wrong-parent-hash".to_string(),
        };
        let mut request = text_message("boom");
        request.metadata = Some(json!({
            "chio": {
                "capabilityRef": serde_json::to_value(capability_ref).test_unwrap()
            }
        }));
        let before_error = receipt_write_total(RECEIPT_WRITE_OUTCOME_ERROR);

        let error = edge
            .handle_send_message("echo", &request, &kernel, &execution)
            .test_expect_err("A2A capability reference mismatch must reject");

        assert!(error.to_string().contains("capability reference mismatch"));
        assert_eq!(
            receipt_write_total(RECEIPT_WRITE_OUTCOME_ERROR),
            before_error,
            "pre-kernel A2A bridge errors must not advance receipt write error"
        );
    }

    #[test]
    fn send_message_kernel_failure_still_returns_receipt_metadata() {
        let manifest = ToolManifest {
            schema: chio_manifest::TOOL_MANIFEST_SCHEMA.to_string(),
            server_id: "fail-srv".to_string(),
            name: "Fail".to_string(),
            description: None,
            version: "1.0.0".to_string(),
            tools: vec![ToolDefinition {
                name: "fail_tool".to_string(),
                description: "Fails".to_string(),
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
            signer: FixtureAuthority::KernelFailure.pin().id(),
        };
        let mut edge = ChioA2aEdge::new_for_fixture(
            A2aEdgeConfig::default(),
            manifest,
            FixtureAuthority::KernelFailure,
        )
        .test_unwrap();
        let config = test_kernel_config();
        let kernel_issuer = config.keypair.clone();
        let mut kernel = ChioKernel::new(config);
        kernel.register_tool_server(Box::new(FailingToolServer));

        let subject = Keypair::generate();
        let execution = A2aKernelExecutionContext {
            capability: capability_for_tool(&kernel_issuer, &subject, "fail-srv", "fail_tool"),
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

        let response = edge
            .handle_send_message("fail_tool", &text_message("boom"), &kernel, &execution)
            .test_unwrap();
        assert_eq!(response.status, TaskStatus::Failed);
        let metadata = response
            .metadata
            .test_expect("kernel failure should attach metadata");
        assert_eq!(
            metadata["chio"]["authorityPath"].as_str(),
            Some("cross_protocol_orchestrator")
        );
        assert!(metadata["chio"]["receipt"]["id"].as_str().is_some());
        assert_eq!(metadata["chio"]["decision"].as_str(), Some("deny"));
    }

    include!("message_conversion.rs");

    // ---- JSON-RPC handler tests ----

    #[test]
    fn jsonrpc_send_message_infers_single_skill_and_rejects_invalid_params() {
        let mut edge = ChioA2aEdge::new(
            A2aEdgeConfig::default(),
            vec![{
                let mut manifest = test_manifest();
                manifest.tools.truncate(1);
                manifest
            }],
        )
        .test_unwrap();

        let skill_id = edge
            .resolve_jsonrpc_target_skill_id(&json!({"message": {"messageId": "m-1"}}))
            .test_unwrap();
        assert_eq!(skill_id, "echo");

        let (kernel, execution) = kernel_for_server(test_server());
        let response = edge
            .handle_jsonrpc(
                &serde_json::to_vec(&json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "SendMessage",
                    "params": {"message": {"messageId": "m-1", "role": "ROLE_USER", "parts": "bad"}}
                }))
                .test_unwrap(),
                &kernel,
                &execution,
            )
            .test_unwrap();
        assert_eq!(response["error"]["code"], -32602);
        assert_eq!(
            response["error"]["message"],
            "urn:chio:error:attest:signed-json-invalid-shape"
        );
        assert!(matches!(
            response.local_error(),
            Some(A2aEdgeError::UntrustedInput(
                chio_core::canonical::UntrustedJsonError::Decode(_)
            ))
        ));
        assert!(edge.tasks.is_empty());
    }

    #[test]
    fn jsonrpc_target_skill_resolution_requires_skill_id_for_multiple_skills() {
        let edge = ChioA2aEdge::new(A2aEdgeConfig::default(), vec![test_manifest()]).test_unwrap();

        let error = match edge.resolve_jsonrpc_target_skill_id(&json!({
                "message": {
                    "role": "user",
                    "parts": [{"type": "text", "text": "hi"}]
                }
            })) {
            Ok(_) => panic!("expected missing target skill error"),
            Err(error) => error,
        };
        let A2aEdgeError::InvalidRequest(message) = error else {
            panic!("expected invalid request error");
        };
        assert_eq!(
            message,
            "metadata.chio.targetSkillId is required when multiple skills are exposed"
        );
    }

    #[test]
    fn jsonrpc_single_skill_rejects_malformed_chio_metadata() {
        let edge = ChioA2aEdge::new(
            A2aEdgeConfig::default(),
            vec![{
                let mut manifest = test_manifest();
                manifest.tools.truncate(1);
                manifest
            }],
        )
        .test_unwrap();

        let error = match edge.resolve_jsonrpc_target_skill_id(&json!({
                "message": {
                    "role": "user",
                    "parts": [{"type": "text", "text": "hi"}]
                },
                "metadata": {
                    "chio": "not-an-object"
                }
            })) {
            Ok(_) => panic!("expected malformed metadata.chio to fail"),
            Err(error) => error,
        };
        let A2aEdgeError::InvalidRequest(message) = error else {
            panic!("expected invalid request error");
        };
        assert_eq!(message, "metadata.chio must be a JSON object");
    }

    #[test]
    fn jsonrpc_single_skill_rejects_non_string_target_skill_id() {
        let edge = ChioA2aEdge::new(
            A2aEdgeConfig::default(),
            vec![{
                let mut manifest = test_manifest();
                manifest.tools.truncate(1);
                manifest
            }],
        )
        .test_unwrap();

        let error = match edge.resolve_jsonrpc_target_skill_id(&json!({
                "message": {
                    "role": "user",
                    "parts": [{"type": "text", "text": "hi"}]
                },
                "metadata": {
                    "chio": {"targetSkillId": 123}
                }
            })) {
            Ok(_) => panic!("expected non-string targetSkillId to fail"),
            Err(error) => error,
        };
        let A2aEdgeError::InvalidRequest(message) = error else {
            panic!("expected invalid request error");
        };
        assert_eq!(message, "metadata.chio.targetSkillId must be a string");
    }

    #[test]
    fn jsonrpc_single_skill_rejects_empty_target_skill_id_before_lookup() {
        let edge = ChioA2aEdge::new(
            A2aEdgeConfig::default(),
            vec![{
                let mut manifest = test_manifest();
                manifest.tools.truncate(1);
                manifest
            }],
        )
        .test_unwrap();

        let error = match edge.resolve_jsonrpc_target_skill_id(&json!({
                "message": {
                    "role": "user",
                    "parts": [{"type": "text", "text": "hi"}]
                },
                "metadata": {
                    "chio": {"targetSkillId": "   "}
                }
            })) {
            Ok(_) => panic!("expected empty targetSkillId to fail before lookup"),
            Err(error) => error,
        };
        let A2aEdgeError::InvalidRequest(message) = error else {
            panic!("expected invalid request error");
        };
        assert_eq!(message, "metadata.chio.targetSkillId must not be empty");
    }

    #[test]
    fn jsonrpc_rejects_padded_target_skill_id_before_lookup() {
        let edge = ChioA2aEdge::new(A2aEdgeConfig::default(), vec![test_manifest()]).test_unwrap();

        let error = match edge.resolve_jsonrpc_target_skill_id(&json!({
                "message": {
                    "role": "user",
                    "parts": [{"type": "text", "text": "hi"}]
                },
                "metadata": {
                    "chio": {"targetSkillId": " echo "}
                }
            })) {
            Ok(_) => panic!("expected padded targetSkillId to fail before lookup"),
            Err(error) => error,
        };
        let A2aEdgeError::InvalidRequest(message) = error else {
            panic!("expected invalid request error");
        };
        assert_eq!(
            message,
            "metadata.chio.targetSkillId must not include leading or trailing whitespace"
        );
    }

    #[test]
    fn jsonrpc_send_message_single_skill() {
        let mut edge = ChioA2aEdge::new(
            A2aEdgeConfig::default(),
            vec![{
                let mut m = test_manifest();
                m.tools.truncate(1); // Only "echo"
                m
            }],
        )
        .test_unwrap();
        let config = test_kernel_config();
        let kernel_issuer = config.keypair.clone();
        let mut kernel = ChioKernel::new(config);
        kernel.register_tool_server(Box::new(test_server()));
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
        let response = edge.handle_jsonrpc_value(
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "SendMessage",
                "params": {
                    "message": {
                        "messageId": "m-1",
                        "role": "ROLE_USER",
                        "parts": [{"text": "hi"}]
                    }
                }
            }),
            &kernel,
            &execution,
        );
        assert!(response.get("result").is_some());
        assert_eq!(
            response["result"]["task"]["metadata"]["chio"]["authorityPath"].as_str(),
            Some("cross_protocol_orchestrator")
        );
    }

    #[test]
    fn jsonrpc_send_message_rejects_empty_parts() {
        let mut edge = ChioA2aEdge::new(
            A2aEdgeConfig::default(),
            vec![{
                let mut m = test_manifest();
                m.tools.truncate(1);
                m
            }],
        )
        .test_unwrap();
        let config = test_kernel_config();
        let kernel_issuer = config.keypair.clone();
        let mut kernel = ChioKernel::new(config);
        kernel.register_tool_server(Box::new(test_server()));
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

        let response = edge.handle_jsonrpc_value(
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "SendMessage",
                "params": {
                    "message": {
                        "messageId": "m-1",
                        "role": "ROLE_USER",
                        "parts": []
                    }
                }
            }),
            &kernel,
            &execution,
        );

        assert_eq!(response["error"]["code"], -32602);
        assert_eq!(
            response["error"]["message"],
            "message.parts must contain at least one part"
        );
    }

    #[test]
    fn jsonrpc_send_message_with_skill_id() {
        let mut edge =
            ChioA2aEdge::new(A2aEdgeConfig::default(), vec![test_manifest()]).test_unwrap();
        let config = test_kernel_config();
        let kernel_issuer = config.keypair.clone();
        let mut kernel = ChioKernel::new(config);
        kernel.register_tool_server(Box::new(test_server()));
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
        let response = edge.handle_jsonrpc_value(
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "SendMessage",
                "params": {
                    "message": {
                        "messageId": "m-1",
                        "role": "ROLE_USER",
                        "parts": [{"text": "hi"}]
                    },
                    "metadata": {
                        "chio": {"targetSkillId": "echo"}
                    }
                }
            }),
            &kernel,
            &execution,
        );
        assert!(response.get("result").is_some());
        assert_eq!(
            response["result"]["task"]["metadata"]["chio"]["authorityPath"].as_str(),
            Some("cross_protocol_orchestrator")
        );
    }

    #[test]
    fn jsonrpc_missing_skill_id_with_multiple_skills_errors() {
        let mut edge =
            ChioA2aEdge::new(A2aEdgeConfig::default(), vec![test_manifest()]).test_unwrap();
        let config = test_kernel_config();
        let kernel_issuer = config.keypair.clone();
        let mut kernel = ChioKernel::new(config);
        kernel.register_tool_server(Box::new(test_server()));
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
        let response = edge.handle_jsonrpc_value(
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "SendMessage",
                "params": {
                    "message": {
                        "messageId": "m-1",
                        "role": "ROLE_USER",
                        "parts": [{"text": "hi"}]
                    }
                }
            }),
            &kernel,
            &execution,
        );
        assert!(response.get("error").is_some());
    }

    #[test]
    fn jsonrpc_unknown_method_returns_error() {
        let mut edge =
            ChioA2aEdge::new(A2aEdgeConfig::default(), vec![test_manifest()]).test_unwrap();
        let config = test_kernel_config();
        let kernel_issuer = config.keypair.clone();
        let mut kernel = ChioKernel::new(config);
        kernel.register_tool_server(Box::new(test_server()));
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
        let response = edge.handle_jsonrpc_value(
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "unknown/method",
                "params": {}
            }),
            &kernel,
            &execution,
        );
        assert_eq!(response["error"]["code"], -32601);
    }

    #[test]
    fn jsonrpc_get_task_rejects_non_object_params_before_lookup() {
        let mut edge = ChioA2aEdge::new_for_fixture(
            A2aEdgeConfig::default(),
            stream_manifest(),
            FixtureAuthority::Stream,
        )
        .test_unwrap();
        let config = test_kernel_config();
        let kernel_issuer = config.keypair.clone();
        let kernel = ChioKernel::new(config);
        let subject = Keypair::generate();
        let execution = A2aKernelExecutionContext {
            capability: capability_for_tool(&kernel_issuer, &subject, "stream-srv", "stream"),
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

        let response = edge.handle_jsonrpc_value(
            json!({
                "jsonrpc": "2.0",
                "id": 42,
                "method": "GetTask",
                "params": []
            }),
            &kernel,
            &execution,
        );

        assert_eq!(response["error"]["code"], -32602);
        assert_eq!(
            response["error"]["message"],
            "urn:chio:error:attest:signed-json-invalid-shape"
        );
    }

    #[test]
    fn jsonrpc_rejects_non_scalar_request_ids_before_method_dispatch() {
        let mut edge =
            ChioA2aEdge::new(A2aEdgeConfig::default(), vec![test_manifest()]).test_unwrap();
        let config = test_kernel_config();
        let kernel_issuer = config.keypair.clone();
        let kernel = ChioKernel::new(config);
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

        for invalid_id in [json!(true), json!({"nested": 1}), json!([1])] {
            let response = edge.handle_jsonrpc_value(
                json!({
                    "jsonrpc": "2.0",
                    "id": invalid_id,
                    "method": "unknown/method",
                    "params": {}
                }),
                &kernel,
                &execution,
            );

            assert_eq!(response["id"], Value::Null);
            assert_eq!(response["error"]["code"], -32600);
            assert_eq!(
                response["error"]["message"],
                "request id must be string, number, or null"
            );
        }
    }

    #[test]
    fn jsonrpc_invalid_version_preserves_scalar_request_id() {
        let mut edge =
            ChioA2aEdge::new(A2aEdgeConfig::default(), vec![test_manifest()]).test_unwrap();
        let config = test_kernel_config();
        let kernel_issuer = config.keypair.clone();
        let kernel = ChioKernel::new(config);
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

        let response = edge.handle_jsonrpc_value(
            json!({
                "jsonrpc": "1.0",
                "id": "request-7",
                "method": "SendMessage",
                "params": {}
            }),
            &kernel,
            &execution,
        );

        assert_eq!(response["id"], "request-7");
        assert_eq!(response["error"]["code"], -32600);
        assert_eq!(response["error"]["message"], "invalid jsonrpc envelope");
    }

    #[test]
    fn jsonrpc_send_rejects_non_object_params_before_dispatch() {
        let mut edge = ChioA2aEdge::new(
            A2aEdgeConfig::default(),
            vec![{
                let mut m = test_manifest();
                m.tools.truncate(1);
                m
            }],
        )
        .test_unwrap();
        let (kernel, execution) = kernel_for_server(test_server());

        let response = edge.handle_jsonrpc_value(
            json!({
                "jsonrpc": "2.0",
                "id": 43,
                "method": "SendMessage",
                "params": []
            }),
            &kernel,
            &execution,
        );

        assert_eq!(response["error"]["code"], -32602);
        assert_eq!(
            response["error"]["message"],
            "urn:chio:error:attest:signed-json-invalid-shape"
        );
    }

    #[test]
    fn jsonrpc_send_reports_authoritative_path() {
        let mut edge = ChioA2aEdge::new(
            A2aEdgeConfig::default(),
            vec![{
                let mut m = test_manifest();
                m.tools.truncate(1);
                m
            }],
        )
        .test_unwrap();
        let (kernel, execution) = kernel_for_server(test_server());
        let response = edge.handle_jsonrpc_value(
            json!({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "SendMessage",
                "params": {
                    "message": {
                        "messageId": "m-1",
                        "role": "ROLE_USER",
                        "parts": [{"text": "hi"}]
                    }
                }
            }),
            &kernel,
            &execution,
        );
        assert_eq!(
            response["result"]["task"]["metadata"]["chio"]["authorityPath"].as_str(),
            Some("cross_protocol_orchestrator")
        );
        assert_eq!(
            response["result"]["task"]["metadata"]["chio"]["authoritative"].as_bool(),
            Some(true)
        );
        assert!(response["result"]["task"]["metadata"]["chio"]["receiptId"]
            .as_str()
            .is_some());
        assert_eq!(
            response["result"]["task"]["metadata"]["chio"]["lifecycle"]["messageStream"].as_str(),
            Some("deferred_task_poll")
        );
        assert_eq!(
            response["result"]["task"]["metadata"]["chio"]["runtimeLifecycle"]["surface"].as_str(),
            Some("a2a_authoritative")
        );
    }

    #[test]
    fn jsonrpc_send_with_streaming_tool_collates_output_into_final_message() {
        let mut edge = ChioA2aEdge::new_for_fixture(
            A2aEdgeConfig::default(),
            stream_manifest(),
            FixtureAuthority::Stream,
        )
        .test_unwrap();
        let config = test_kernel_config();
        let kernel_issuer = config.keypair.clone();
        let mut kernel = ChioKernel::new(config);
        kernel.register_tool_server(Box::new(StreamingToolServer));
        let subject = Keypair::generate();
        let execution = A2aKernelExecutionContext {
            capability: capability_for_tool(&kernel_issuer, &subject, "stream-srv", "stream"),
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

        let response = edge.handle_jsonrpc_value(
            json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "SendMessage",
                "params": {
                    "message": {
                        "messageId": "m-1",
                        "role": "ROLE_USER",
                        "parts": [{"text": "start"}]
                    },
                    "configuration": {"acceptedOutputModes": ["text/plain"]}
                }
            }),
            &kernel,
            &execution,
        );

        assert_eq!(
            response["result"]["task"]["metadata"]["chio"]["streamProjection"].as_str(),
            Some("collated_final_message")
        );
        let parts = response["result"]["task"]["artifacts"][0]["parts"]
            .as_array()
            .test_expect("stream response should contain parts");
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0]["text"], "chunk-1");
        assert_eq!(parts[1]["text"], "chunk-2");
    }

    fn stream_execution(issuer: &Keypair, subject: &Keypair) -> A2aKernelExecutionContext {
        A2aKernelExecutionContext {
            capability: capability_for_tool(issuer, subject, "stream-srv", "stream"),
            agent_id: subject.public_key().id().to_hex(),
            dpop_proof: None,
            execution_nonce: None,
            governed_intent: None,
            approval_token: None,
            approval_tokens: Vec::new(),
            threshold_approval_proposal: None,
            supplemental_authorization: None,
            model_metadata: None,
        }
    }

    fn retain_stream_task(
        edge: &mut ChioA2aEdge,
        kernel: &ChioKernel,
        execution: &A2aKernelExecutionContext,
        request_id: &str,
    ) -> TaskResponse {
        edge.retain_task(
            request_id,
            "stream",
            &text_message("start"),
            kernel,
            execution,
            V1OutputMode::Json,
        )
        .test_unwrap()
    }

    fn stream_send_request(id: u64, message_id: &str) -> Value {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "SendMessage",
            "params": {
                "message": {
                    "messageId": message_id,
                    "role": "ROLE_USER",
                    "parts": [{"text": "start"}]
                }
            }
        })
    }

    #[test]
    fn jsonrpc_send_runtime_admission_denies_before_dispatch() {
        let mut edge = ChioA2aEdge::new_for_fixture(
            A2aEdgeConfig::default(),
            stream_manifest(),
            FixtureAuthority::Stream,
        )
        .test_unwrap();
        let config = test_kernel_config();
        let kernel_issuer = config.keypair.clone();
        let mut kernel = ChioKernel::new(config);
        let invocations = Arc::new(AtomicUsize::new(0));
        kernel.register_tool_server(Box::new(CountingStreamingToolServer {
            invocations: Arc::clone(&invocations),
        }));
        let subject = Keypair::generate();
        let execution = stream_execution(&kernel_issuer, &subject);

        kernel.set_runtime_admission_hook(Arc::new(DenyingRuntimeAdmissionHook));
        let denied =
            edge.handle_jsonrpc_value(stream_send_request(11, "start-1"), &kernel, &execution);

        let task = &denied["result"]["task"];
        assert_eq!(task["status"]["state"].as_str(), Some("TASK_STATE_FAILED"));
        assert_eq!(
            task["status"]["message"]["parts"][0]["text"].as_str(),
            Some("Runtime admission denied")
        );
        assert_eq!(
            task["metadata"]["chio"]["denialCode"].as_str(),
            Some("runtime_admission_denied")
        );
        assert_eq!(
            task["metadata"]
                .pointer("/chio/receipt/metadata/chio_runtime/failure_code")
                .and_then(Value::as_str),
            Some("a2a_edge_runtime_admission_denied")
        );
        assert_eq!(invocations.load(Ordering::SeqCst), 0);
        assert!(edge.tasks.is_empty());
    }

    #[test]
    fn jsonrpc_task_methods_never_find_blank_or_unknown_task_ids() {
        let mut edge = ChioA2aEdge::new_for_fixture(
            A2aEdgeConfig::default(),
            stream_manifest(),
            FixtureAuthority::Stream,
        )
        .test_unwrap();
        let config = test_kernel_config();
        let kernel_issuer = config.keypair.clone();
        let kernel = ChioKernel::new(config);
        let subject = Keypair::generate();
        let execution = stream_execution(&kernel_issuer, &subject);

        for method in ["GetTask", "CancelTask"] {
            for task_id in ["", " task-1 ", "a2a-task-1\na2a-task-2", "absent"] {
                let response = edge.handle_jsonrpc_value(
                    json!({
                        "jsonrpc": "2.0",
                        "id": 32,
                        "method": method,
                        "params": { "id": task_id }
                    }),
                    &kernel,
                    &execution,
                );
                assert_eq!(response["error"]["code"], -32001, "{method} {task_id:?}");
                assert_eq!(response["error"]["message"], "task not found");
            }
        }
    }

    #[test]
    fn jsonrpc_task_methods_require_the_id_param() {
        let mut edge = ChioA2aEdge::new_for_fixture(
            A2aEdgeConfig::default(),
            stream_manifest(),
            FixtureAuthority::Stream,
        )
        .test_unwrap();
        let config = test_kernel_config();
        let kernel_issuer = config.keypair.clone();
        let kernel = ChioKernel::new(config);
        let subject = Keypair::generate();
        let execution = stream_execution(&kernel_issuer, &subject);

        for method in ["GetTask", "CancelTask"] {
            let response = edge.handle_jsonrpc_value(
                json!({
                    "jsonrpc": "2.0",
                    "id": 33,
                    "method": method,
                    "params": { "taskId": "task-1" }
                }),
                &kernel,
                &execution,
            );
            assert_eq!(response["error"]["code"], -32602, "{method}");
        }
    }

    #[test]
    fn jsonrpc_removed_slash_methods_are_not_found() {
        let mut edge = ChioA2aEdge::new_for_fixture(
            A2aEdgeConfig::default(),
            stream_manifest(),
            FixtureAuthority::Stream,
        )
        .test_unwrap();
        let config = test_kernel_config();
        let kernel_issuer = config.keypair.clone();
        let kernel = ChioKernel::new(config);
        let subject = Keypair::generate();
        let execution = stream_execution(&kernel_issuer, &subject);

        for method in ["message/send", "message/stream", "task/get", "task/cancel"] {
            let response = edge.handle_jsonrpc_value(
                json!({"jsonrpc": "2.0", "id": 34, "method": method, "params": {}}),
                &kernel,
                &execution,
            );
            assert_eq!(response["error"]["code"], -32601, "{method}");
        }
        assert!(edge.tasks.is_empty());
    }

    fn fill_retained_tasks(
        edge: &mut ChioA2aEdge,
        kernel: &ChioKernel,
        kernel_issuer: &Keypair,
        execution: &mut A2aKernelExecutionContext,
        terminal_status: Option<TaskStatus>,
    ) {
        for index in 0..MAX_DEFERRED_A2A_TASKS {
            if index % MAX_DEFERRED_A2A_TASKS_PER_SUBJECT == 0 {
                let subject = Keypair::generate();
                *execution = stream_execution(kernel_issuer, &subject);
            }
            let created = retain_stream_task(edge, kernel, execution, &format!("fill-{index}"));
            assert_eq!(created.status, TaskStatus::Working);
            if let Some(status) = terminal_status {
                edge.tasks
                    .get_mut(&created.id)
                    .test_expect("retained task should be present")
                    .response
                    .status = status;
            }
        }
    }

    #[test]
    fn jsonrpc_send_rejects_deferred_task_map_over_cap() {
        let mut edge = ChioA2aEdge::new_for_fixture(
            A2aEdgeConfig::default(),
            stream_manifest(),
            FixtureAuthority::Stream,
        )
        .test_unwrap();
        let config = test_kernel_config();
        let kernel_issuer = config.keypair.clone();
        let kernel = ChioKernel::new(config);
        let subject = Keypair::generate();
        let mut execution = stream_execution(&kernel_issuer, &subject);

        fill_retained_tasks(&mut edge, &kernel, &kernel_issuer, &mut execution, None);

        let subject = Keypair::generate();
        execution = stream_execution(&kernel_issuer, &subject);
        let rejected =
            edge.handle_jsonrpc_value(stream_send_request(2_000, "over-cap"), &kernel, &execution);

        assert!(rejected["error"]["message"]
            .as_str()
            .test_unwrap()
            .contains("urn:chio:error:transport:task-capacity-exceeded"));
    }

    #[test]
    fn jsonrpc_send_rejects_padded_execution_agent_id_before_task_retention() {
        let mut edge = ChioA2aEdge::new_for_fixture(
            A2aEdgeConfig::default(),
            stream_manifest(),
            FixtureAuthority::Stream,
        )
        .test_unwrap();
        let config = test_kernel_config();
        let kernel_issuer = config.keypair.clone();
        let kernel = ChioKernel::new(config);
        let subject = Keypair::generate();
        let mut execution = stream_execution(&kernel_issuer, &subject);
        execution.agent_id = format!(" {} ", subject.public_key().id().to_hex());

        let rejected =
            edge.handle_jsonrpc_value(stream_send_request(2_500, "padded"), &kernel, &execution);

        assert_eq!(rejected["error"]["code"], -32602);
        assert_eq!(
            rejected["error"]["message"].as_str(),
            Some("A2A execution agent_id must not include leading or trailing whitespace")
        );
        assert!(edge.tasks.is_empty());
    }

    #[test]
    fn jsonrpc_send_capacity_counts_retained_terminal_deferred_tasks() {
        for terminal_status in [TaskStatus::Cancelled, TaskStatus::Completed] {
            let mut edge = ChioA2aEdge::new_for_fixture(
                A2aEdgeConfig::default(),
                stream_manifest(),
                FixtureAuthority::Stream,
            )
            .test_unwrap();
            let config = test_kernel_config();
            let kernel_issuer = config.keypair.clone();
            let kernel = ChioKernel::new(config);
            let subject = Keypair::generate();
            let mut execution = stream_execution(&kernel_issuer, &subject);

            fill_retained_tasks(
                &mut edge,
                &kernel,
                &kernel_issuer,
                &mut execution,
                Some(terminal_status),
            );
            assert_eq!(edge.tasks.len(), MAX_DEFERRED_A2A_TASKS);

            // A fresh subject still encounters the global memory bound.
            let subject = Keypair::generate();
            execution = stream_execution(&kernel_issuer, &subject);
            let accepted = edge.handle_jsonrpc_value(
                stream_send_request(3_000, "terminal-cap"),
                &kernel,
                &execution,
            );

            assert_eq!(
                accepted["error"]["message"],
                "urn:chio:error:transport:task-capacity-exceeded"
            );
            assert_eq!(edge.tasks.len(), MAX_DEFERRED_A2A_TASKS);
        }
    }

    #[test]
    fn jsonrpc_cancel_task_marks_retained_task_cancelled() {
        let mut edge = ChioA2aEdge::new_for_fixture(
            A2aEdgeConfig::default(),
            stream_manifest(),
            FixtureAuthority::Stream,
        )
        .test_unwrap();
        let config = test_kernel_config();
        let kernel_issuer = config.keypair.clone();
        let kernel = ChioKernel::new(config);
        let subject = Keypair::generate();
        let execution = stream_execution(&kernel_issuer, &subject);
        let task_id = retain_stream_task(&mut edge, &kernel, &execution, "cancel-1").id;

        let cancel = json!({
            "jsonrpc": "2.0",
            "id": 13,
            "method": "CancelTask",
            "params": { "id": task_id }
        });
        let cancelled = edge.handle_jsonrpc_value(cancel.clone(), &kernel, &execution);
        assert_eq!(
            cancelled["result"]["status"]["state"].as_str(),
            Some("TASK_STATE_CANCELED")
        );
        assert_eq!(
            cancelled["result"]["metadata"]["chio"]["decision"].as_str(),
            Some("cancelled")
        );

        let cancelled_again = edge.handle_jsonrpc_value(cancel, &kernel, &execution);
        assert_eq!(
            cancelled_again["result"]["status"]["state"].as_str(),
            Some("TASK_STATE_CANCELED")
        );
        assert_eq!(
            cancelled_again["result"]["metadata"]["chio"]["decision"].as_str(),
            Some("cancelled")
        );
    }

    #[test]
    fn complete_task_preserves_cancelled_deferred_task() {
        let mut edge = ChioA2aEdge::new_for_fixture(
            A2aEdgeConfig::default(),
            stream_manifest(),
            FixtureAuthority::Stream,
        )
        .test_unwrap();
        let config = test_kernel_config();
        let kernel_issuer = config.keypair.clone();
        let mut kernel = ChioKernel::new(config);
        kernel.register_tool_server(Box::new(StreamingToolServer));
        let subject = Keypair::generate();
        let execution = stream_execution(&kernel_issuer, &subject);
        let task_id = retain_stream_task(&mut edge, &kernel, &execution, "cancel-2").id;

        let cancelled = edge.handle_jsonrpc_value(
            json!({
                "jsonrpc": "2.0",
                "id": 16,
                "method": "CancelTask",
                "params": { "id": task_id.clone() }
            }),
            &kernel,
            &execution,
        );
        assert_eq!(
            cancelled["result"]["status"]["state"].as_str(),
            Some("TASK_STATE_CANCELED")
        );

        let completed_after_cancel = edge.complete_task(&task_id, &kernel, &execution, json!(17));
        assert_eq!(
            completed_after_cancel["result"]["status"].as_str(),
            Some("cancelled")
        );
        assert_eq!(
            completed_after_cancel["result"]["metadata"]["chio"]["decision"].as_str(),
            Some("cancelled")
        );

        let repeated = edge.handle_jsonrpc_value(
            json!({
                "jsonrpc": "2.0",
                "id": 18,
                "method": "GetTask",
                "params": { "id": task_id }
            }),
            &kernel,
            &execution,
        );
        assert_eq!(
            repeated["result"]["status"]["state"].as_str(),
            Some("TASK_STATE_CANCELED")
        );
    }

    #[test]
    fn authoritative_send_uses_protocol_aware_target_binding() {
        let mut edge = ChioA2aEdge::new_for_fixture(
            A2aEdgeConfig::default(),
            mcp_target_manifest(),
            FixtureAuthority::Mcp,
        )
        .test_unwrap();
        let config = test_kernel_config();
        let kernel_issuer = config.keypair.clone();
        let mut kernel = ChioKernel::new(config);
        kernel.register_tool_server(Box::new(test_server()));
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

        let response = edge
            .handle_send_message(
                "echo",
                &SendMessageRequest {
                    message: A2aMessage {
                        role: "user".to_string(),
                        parts: vec![A2aPart::Data {
                            data: json!({"message": "hello"}),
                        }],
                        metadata: None,
                    },
                    metadata: None,
                },
                &kernel,
                &execution,
            )
            .test_unwrap();

        let metadata = response.metadata.test_unwrap();
        assert_eq!(
            metadata["chio"]["bridge"]["targetProtocol"].as_str(),
            Some("mcp")
        );
        assert_eq!(
            metadata["chio"]["targetExecution"]["projectedResult"].as_bool(),
            Some(true)
        );
        assert_eq!(
            metadata["chio"]["bridge"]["route"]["multiHop"].as_bool(),
            Some(true)
        );
        assert_eq!(
            metadata["chio"]["bridge"]["route"]["selectedProtocols"],
            json!(["a2a", "mcp", "native"])
        );
    }

    #[test]
    fn authoritative_send_supports_openai_target_binding() {
        let mut edge = ChioA2aEdge::new_for_fixture(
            A2aEdgeConfig::default(),
            openai_target_manifest(),
            FixtureAuthority::OpenAi,
        )
        .test_unwrap();
        let config = test_kernel_config();
        let kernel_issuer = config.keypair.clone();
        let mut kernel = ChioKernel::new(config);
        kernel.register_tool_server(Box::new(test_server()));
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

        let response = edge
            .handle_send_message(
                "echo",
                &SendMessageRequest {
                    message: A2aMessage {
                        role: "user".to_string(),
                        parts: vec![A2aPart::Data {
                            data: json!({"message": "hello"}),
                        }],
                        metadata: None,
                    },
                    metadata: None,
                },
                &kernel,
                &execution,
            )
            .test_unwrap();

        let metadata = response.metadata.test_unwrap();
        assert_eq!(
            metadata["chio"]["bridge"]["targetProtocol"].as_str(),
            Some("open_ai")
        );
        assert_eq!(
            metadata["chio"]["targetExecution"]["projectedResult"].as_bool(),
            Some(true)
        );
    }

    #[test]
    fn invalid_target_protocol_metadata_fails_closed() {
        let error = match ChioA2aEdge::new_for_fixture(
            A2aEdgeConfig::default(),
            invalid_target_manifest(),
            FixtureAuthority::Invalid,
        ) {
            Ok(_) => panic!("expected invalid target protocol metadata to fail"),
            Err(error) => error,
        };
        assert!(error
            .to_string()
            .contains("unsupported x-chio-target-protocol value"));
    }

    // ---- Error type tests ----

    #[test]
    fn error_display_tool_not_found() {
        let err = A2aEdgeError::ToolNotFound("missing".into());
        assert!(format!("{err}").contains("missing"));
    }

    #[test]
    fn error_display_invalid_request() {
        let err = A2aEdgeError::InvalidRequest("bad".into());
        assert!(format!("{err}").contains("bad"));
    }

    #[test]
    fn error_display_kernel() {
        let err = A2aEdgeError::Kernel("denied".into());
        assert!(format!("{err}").contains("denied"));
    }

    #[test]
    fn jsonrpc_internal_errors_return_fixed_messages_without_detail() {
        let leaked = "/var/lib/chio/receipts.sqlite3: database is locked";
        let cases = [
            (
                A2aEdgeError::Kernel(format!("task projection failed: {leaked}")),
                "internal error",
            ),
            (
                A2aEdgeError::Manifest(chio_manifest::ManifestError::DuplicateToolName(
                    leaked.to_string(),
                )),
                "internal error",
            ),
            (
                A2aEdgeError::Bridge(BridgeError::Canonical(leaked.to_string())),
                "internal error",
            ),
            (
                A2aEdgeError::Bridge(BridgeError::InvalidAttenuation(leaked.to_string())),
                "internal error",
            ),
            (
                A2aEdgeError::Bridge(BridgeError::Kernel(chio_kernel::KernelError::Internal(
                    leaked.to_string(),
                ))),
                "CHIO-KERNEL-INTERNAL",
            ),
            (
                A2aEdgeError::Bridge(BridgeError::Kernel(
                    chio_kernel::KernelError::ReceiptWriterUnavailable(leaked.to_string()),
                )),
                "CHIO-KERNEL-RECEIPT-WRITER-UNAVAILABLE",
            ),
        ];

        for (error, expected_message) in cases {
            let local_display = error.to_string();
            let response = ChioA2aEdge::jsonrpc_error_response(json!(7), error);

            assert_eq!(
                response.as_value(),
                Some(&json!({
                    "jsonrpc": "2.0",
                    "id": 7,
                    "error": { "code": -32603, "message": expected_message }
                }))
            );
            assert_eq!(
                response.local_error().map(ToString::to_string),
                Some(local_display)
            );
        }
    }

    #[test]
    fn jsonrpc_bridge_peer_refusals_return_fixed_messages() {
        let cases = [
            (
                A2aEdgeError::Bridge(BridgeError::InvalidRequest(
                    "metadata must be a JSON object".to_string(),
                )),
                -32602,
                "metadata must be a JSON object",
            ),
            (
                A2aEdgeError::Bridge(BridgeError::CapabilityRefMismatch {
                    expected: "capability-a".to_string(),
                    actual: "capability-b".to_string(),
                }),
                -32602,
                "capability reference mismatch",
            ),
            (
                A2aEdgeError::Bridge(BridgeError::UnsupportedTargetProtocol(
                    DiscoveryProtocol::A2a,
                )),
                -32004,
                "unsupported target protocol",
            ),
        ];

        for (error, expected_code, expected_message) in cases {
            let response = ChioA2aEdge::jsonrpc_error_response(json!("peer"), error);

            assert_eq!(
                response.as_value(),
                Some(&json!({
                    "jsonrpc": "2.0",
                    "id": "peer",
                    "error": { "code": expected_code, "message": expected_message }
                }))
            );
        }
    }

    // ---- Duplicate skill handling ----

    #[test]
    fn duplicate_skills_across_manifests_receive_qualified_ids() {
        let m1 = test_manifest();
        let m2 = test_manifest(); // Same tool names
        let edge =
            ChioA2aEdge::new_internal(A2aEdgeConfig::default(), vec![m1, m2], None).test_unwrap();
        assert!(edge.manifest_registry().is_err());
        assert_eq!(edge.skill_ids().len(), 4);
        assert!(edge.skill("test-srv::echo").is_some());
        assert!(edge.skill("test-srv::echo#2").is_some());
        assert!(edge.skill("test-srv::write").is_some());
        assert!(edge.skill("test-srv::write#2").is_some());
        assert_eq!(
            edge.bridge_fidelity("echo"),
            Some(&BridgeFidelity::Unsupported {
                reason: "skill id collides across manifests; use one of the qualified ids: test-srv::echo, test-srv::echo#2".to_string()
            })
        );
    }

    #[test]
    fn ambiguous_unqualified_skill_id_returns_guidance() {
        let m1 = test_manifest();
        let m2 = test_manifest(); // Same tool names
        let mut edge =
            ChioA2aEdge::new_internal(A2aEdgeConfig::default(), vec![m1, m2], None).test_unwrap();
        assert!(edge.manifest_registry().is_err());
        let (kernel, execution) = kernel_for_server(test_server());
        let error = edge
            .handle_send_message("echo", &text_message("hello"), &kernel, &execution)
            .test_expect_err("ambiguous unqualified A2A skill id must fail");

        let A2aEdgeError::InvalidRequest(message) = error else {
            panic!("expected invalid request");
        };
        assert!(message.contains("ambiguous"));
        assert!(message.contains("test-srv::echo"));
        assert!(message.contains("test-srv::echo#2"));
    }

    // ---- Default config tests ----

    #[test]
    fn default_config_has_reasonable_values() {
        let config = A2aEdgeConfig::default();
        assert!(!config.agent_name.is_empty());
        assert_eq!(config.protocol_binding, "JSONRPC");
    }

    // ---- TaskStatus serde ----

    #[test]
    fn task_status_serializes_correctly() {
        let json = serde_json::to_value(TaskStatus::Completed).test_unwrap();
        assert_eq!(json, "completed");
        let json = serde_json::to_value(TaskStatus::Failed).test_unwrap();
        assert_eq!(json, "failed");
    }

    #[test]
    fn bridge_fidelity_serializes_correctly() {
        let json = serde_json::to_value(BridgeFidelity::Lossless).test_unwrap();
        assert_eq!(json, json!({"kind": "lossless"}));
        let json = serde_json::to_value(BridgeFidelity::Adapted {
            caveats: vec!["stream collated".to_string()],
        })
        .test_unwrap();
        assert_eq!(
            json,
            json!({"kind": "adapted", "caveats": ["stream collated"]})
        );
        let json = serde_json::to_value(BridgeFidelity::Unsupported {
            reason: "needs cancellation".to_string(),
        })
        .test_unwrap();
        assert_eq!(
            json,
            json!({"kind": "unsupported", "reason": "needs cancellation"})
        );
    }
}
