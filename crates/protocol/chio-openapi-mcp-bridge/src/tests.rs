#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use chio_core::capability::{
    scope::{ChioScope, Operation, ToolGrant},
    token::CapabilityToken,
};
use chio_core::crypto::{AuthorityRole, Keypair, RoleSigner};
use chio_kernel::{
    AuthorityProfile, ChioKernel, KernelAuthorities, KernelAuthoritiesSpec, KernelConfig,
    RuntimeAdmissionContext, RuntimeAdmissionDecision, RuntimeAdmissionHook, ToolCallRequest,
    Verdict, DEFAULT_CHECKPOINT_BATCH_SIZE, DEFAULT_MAX_STREAM_DURATION_SECS,
    DEFAULT_MAX_STREAM_TOTAL_BYTES,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

/// The Manifest-role signer the petstore fixtures register.
const PETSTORE_MANIFEST_SEED: [u8; 32] = [17u8; 32];

/// Manifest-role signer and its registered public key for `seed`.
fn manifest_signer(seed: [u8; 32]) -> (PublicKey, RoleSigner) {
    let keypair = Keypair::from_seed(&seed);
    let public_key = keypair.public_key();
    (
        public_key,
        RoleSigner::new(AuthorityRole::Manifest, Arc::new(keypair)),
    )
}

fn role_signer(role: AuthorityRole) -> RoleSigner {
    RoleSigner::new(role, Arc::new(Keypair::generate()))
}

fn test_kernel_config() -> KernelConfig {
    let authorities = KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: role_signer(AuthorityRole::Receipt),
            dispatch: role_signer(AuthorityRole::Dispatch),
            capability: role_signer(AuthorityRole::Capability),
            checkpoint: None,
            finding_pool: None,
            exempt_dsse: None,
        },
        AuthorityProfile::Local,
    )
    .unwrap_or_else(|error| panic!("test kernel authorities: {error}"));
    KernelConfig {
        authorities: Arc::new(authorities),
        verify_only_keys: Default::default(),
        capability_issuers: Default::default(),
        capability_trust_roots: Default::default(),
        max_delegation_depth: 8,
        policy_hash: "test-policy".to_string(),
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

fn capability_for_tool(
    kernel: &ChioKernel,
    subject: &Keypair,
    server_id: &str,
    tool_name: &str,
) -> CapabilityToken {
    match kernel.issue_capability(
        &subject.public_key(),
        ChioScope {
            grants: vec![ToolGrant {
                server_id: server_id.to_string(),
                tool_name: tool_name.to_string(),
                operations: vec![Operation::Invoke],
                constraints: Vec::new(),
                max_invocations: None,
                max_cost_per_invocation: None,
                max_total_cost: None,
                dpop_required: None,
            }],
            resource_grants: Vec::new(),
            prompt_grants: Vec::new(),
        },
        3600,
    ) {
        Ok(capability) => capability,
        Err(error) => panic!("test capability should issue: {error}"),
    }
}

struct DenyingOpenApiRuntimeAdmissionHook;

impl RuntimeAdmissionHook for DenyingOpenApiRuntimeAdmissionHook {
    fn name(&self) -> &str {
        "openapi-denying-runtime-admission"
    }

    fn evaluate(
        &self,
        _context: &RuntimeAdmissionContext<'_>,
    ) -> Result<RuntimeAdmissionDecision, KernelError> {
        Ok(RuntimeAdmissionDecision::deny(
            "openapi runtime admission denied",
            Some(json!({
                "chio_runtime": {
                    "accepted": false,
                    "failure_code": "openapi_runtime_admission_denied"
                }
            })),
        ))
    }
}

const PETSTORE_SPEC: &str = r#"{
    "openapi": "3.0.3",
    "info": {
        "title": "Petstore",
        "description": "A sample pet store API",
        "version": "1.0.0"
    },
    "paths": {
        "/pets": {
            "get": {
                "operationId": "listPets",
                "summary": "List all pets",
                "parameters": [
                    {
                        "name": "limit",
                        "in": "query",
                        "schema": { "type": "integer" }
                    }
                ],
                "responses": {
                    "200": {
                        "description": "A list of pets"
                    }
                }
            },
            "post": {
                "operationId": "createPet",
                "summary": "Create a pet",
                "requestBody": {
                    "required": true,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "name": { "type": "string" }
                                }
                            }
                        }
                    }
                },
                "responses": {
                    "201": {
                        "description": "Created"
                    }
                }
            }
        },
        "/pets/{petId}": {
            "get": {
                "operationId": "getPet",
                "summary": "Get a pet by ID",
                "parameters": [
                    {
                        "name": "petId",
                        "in": "path",
                        "required": true,
                        "schema": { "type": "string" }
                    }
                ],
                "responses": {
                    "200": {
                        "description": "A pet"
                    }
                }
            },
            "delete": {
                "operationId": "deletePet",
                "summary": "Delete a pet",
                "parameters": [
                    {
                        "name": "petId",
                        "in": "path",
                        "required": true,
                        "schema": { "type": "string" }
                    }
                ],
                "responses": {
                    "204": {
                        "description": "Deleted"
                    }
                }
            }
        }
    }
}"#;

fn petstore_config() -> BridgeConfig {
    BridgeConfig {
        server_id: "petstore-bridge".to_string(),
        server_name: "Petstore Bridge".to_string(),
        server_version: "1.0.0".to_string(),
        signer_public_key: manifest_signer(PETSTORE_MANIFEST_SEED).0,
        base_url: "https://api.example.com".to_string(),
        egress_contract: None,
    }
}

fn petstore_config_with_egress() -> BridgeConfig {
    let mut config = petstore_config();
    config.base_url = "https://93.184.216.34".to_string();
    config.egress_contract = Some(HttpEgressContract::permissive_for_tests("93.184.216.34"));
    config
}

fn required_query_spec() -> &'static str {
    r#"{
        "openapi": "3.0.3",
        "info": { "title": "Search API", "version": "1.0.0" },
        "paths": {
            "/search": {
                "get": {
                    "operationId": "searchPets",
                    "parameters": [
                        {
                            "name": "q",
                            "in": "query",
                            "required": true,
                            "schema": { "type": "string" }
                        },
                        {
                            "name": "page",
                            "in": "query",
                            "schema": { "type": "integer" }
                        }
                    ],
                    "responses": { "200": { "description": "OK" } }
                }
            }
        }
    }"#
}

fn optional_request_body_spec() -> &'static str {
    r#"{
        "openapi": "3.0.3",
        "info": { "title": "Optional Body API", "version": "1.0.0" },
        "paths": {
            "/optional-body": {
                "post": {
                    "operationId": "optionalBody",
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "name": { "type": "string" }
                                    }
                                }
                            }
                        }
                    },
                    "responses": { "200": { "description": "OK" } }
                }
            }
        }
    }"#
}

fn flow_spec() -> (String, Value) {
    let flow = json!({
        "output_label": {"kind": "known", "owners": {"tenant-a": ["reader-a", "tenant-a"]}, "compartments": ["pii"]},
        "input_clearance": {"kind": "known", "owners": {}, "compartments": ["pii"]},
        "egress": true,
        "declassification_purposes": ["billing"]
    });
    let spec = json!({
        "openapi": "3.1.0",
        "info": {"title": "Flow API", "version": "1.0.0"},
        "paths": {
            "/records": {
                "post": {
                    "operationId": "storeRecord",
                    "x-chio-flow": flow.clone(),
                    "responses": {"200": {"description": "OK"}}
                }
            }
        }
    });
    (spec.to_string(), flow)
}

fn admit_bridge(
    bridge: &OpenApiMcpBridge,
    seed: [u8; 32],
    topology: chio_manifest::RuntimeToolTopology,
) -> chio_manifest::VerifiedManifestRegistry {
    admit_manifest(bridge.manifest(), seed, topology)
}

fn admit_manifest(
    manifest: &chio_manifest::ToolManifest,
    seed: [u8; 32],
    topology: chio_manifest::RuntimeToolTopology,
) -> chio_manifest::VerifiedManifestRegistry {
    let (registered_key, signer) = manifest_signer(seed);
    let signed = chio_manifest::sign_manifest(manifest, &signer)
        .unwrap_or_else(|error| panic!("sign bridge manifest: {error}"));
    let policies = signed
        .manifest
        .tools
        .iter()
        .map(|tool| {
            let policy = tool.flow.as_ref().map_or_else(
                chio_manifest::AuthoritativeToolPolicy::public_only,
                |flow| {
                    let policy_label = flow
                        .input_clearance
                        .as_ref()
                        .or(flow.output_label.as_ref())
                        .cloned()
                        .unwrap_or_else(|| {
                            panic!("flow-bearing bridge tool omitted both normative labels")
                        });
                    chio_manifest::AuthoritativeToolPolicy::new(
                        vec![flow
                            .input_clearance
                            .clone()
                            .unwrap_or_else(|| policy_label.clone())],
                        flow.output_label
                            .clone()
                            .unwrap_or_else(|| policy_label.clone()),
                        flow.declassification_purposes.clone(),
                    )
                    .unwrap_or_else(|error| panic!("authenticate bridge flow policy: {error}"))
                },
            );
            (tool.name.clone(), policy)
        })
        .collect::<BTreeMap<_, _>>();
    let topologies = signed
        .manifest
        .tools
        .iter()
        .map(|tool| (tool.name.clone(), topology))
        .collect::<BTreeMap<_, _>>();
    let mut registry = chio_manifest::VerifiedManifestRegistry::default();
    registry
        .register(
            signed,
            &manifest.server_id,
            &registered_key,
            &policies,
            &topologies,
        )
        .unwrap_or_else(|error| panic!("admit bridge manifest: {error}"));
    registry
}

fn admitted_flow_bridge() -> (
    OpenApiMcpBridge,
    chio_manifest::VerifiedManifestRegistry,
    Value,
) {
    let seed = [23_u8; 32];
    let mut config = petstore_config();
    config.server_id = "flow-api".to_string();
    config.server_name = "Flow API Bridge".to_string();
    config.signer_public_key = manifest_signer(seed).0;
    let (spec, expected_flow) = flow_spec();
    let bridge = OpenApiMcpBridge::from_spec(&spec, config)
        .unwrap_or_else(|error| panic!("build flow bridge: {error}"));
    let registry = admit_bridge(&bridge, seed, chio_manifest::RuntimeToolTopology::remote());
    (bridge, registry, expected_flow)
}

#[test]
fn bridged_tool_response_preserves_metadata_and_body() {
    let binding = RouteBinding {
        method: "GET".to_string(),
        path: "/pets".to_string(),
    };
    let response = BridgedResponse {
        status: 202,
        body: json!({"ok": true}),
        observed_body_bytes: Some(64),
        is_error: false,
    };

    let result = bridged_tool_response(&binding, response);

    assert_eq!(result["content"][0]["type"], "text");
    assert_eq!(result["content"][0]["text"], r#"{"ok":true}"#);
    assert_eq!(result["isError"], false);
    assert_eq!(result["structuredContent"]["httpStatus"], 202);
    assert_eq!(result["structuredContent"]["method"], "GET");
    assert_eq!(result["structuredContent"]["path"], "/pets");
    assert_eq!(result["structuredContent"]["body"]["ok"], true);
}

#[test]
fn bridge_parses_spec_and_generates_manifest() {
    let bridge = OpenApiMcpBridge::from_spec(PETSTORE_SPEC, petstore_config()).unwrap();
    assert_eq!(
        bridge.manifest().schema,
        chio_manifest::TOOL_MANIFEST_SCHEMA
    );
    assert_eq!(bridge.manifest().server_id, "petstore-bridge");
    assert_eq!(bridge.manifest().tools.len(), 4);
}

#[test]
fn bridge_generates_correct_tool_names() {
    let bridge = OpenApiMcpBridge::from_spec(PETSTORE_SPEC, petstore_config()).unwrap();
    let names = bridge.tool_names();
    assert!(names.contains(&"listPets".to_string()));
    assert!(names.contains(&"createPet".to_string()));
    assert!(names.contains(&"getPet".to_string()));
    assert!(names.contains(&"deletePet".to_string()));
}

#[test]
fn bridge_route_bindings_match_operations() {
    let bridge = OpenApiMcpBridge::from_spec(PETSTORE_SPEC, petstore_config()).unwrap();
    let binding = bridge.route_binding("listPets").expect("listPets binding");
    assert_eq!(binding.method, "GET");
    assert_eq!(binding.path, "/pets");

    let binding = bridge
        .route_binding("createPet")
        .expect("createPet binding");
    assert_eq!(binding.method, "POST");
    assert_eq!(binding.path, "/pets");

    let binding = bridge
        .route_binding("deletePet")
        .expect("deletePet binding");
    assert_eq!(binding.method, "DELETE");
    assert_eq!(binding.path, "/pets/{petId}");
}

#[test]
fn registry_bound_mcp_tools_list_entries() {
    let bridge = OpenApiMcpBridge::from_spec(PETSTORE_SPEC, petstore_config()).unwrap();
    let registry = admit_bridge(
        &bridge,
        PETSTORE_MANIFEST_SEED,
        chio_manifest::RuntimeToolTopology::remote(),
    );
    let mcp_tools = bridge.registry_bound_mcp_tools(&registry).unwrap();
    assert_eq!(mcp_tools.len(), 4);
    for tool in &mcp_tools {
        assert!(tool.tool().description.is_some());
        assert!(tool.security().effective_egress());
    }
}

#[test]
fn flow_bearing_plain_mcp_export_is_rejected() {
    let (spec, _) = flow_spec();
    let bridge = OpenApiMcpBridge::from_spec(&spec, petstore_config())
        .unwrap_or_else(|error| panic!("build constrained bridge: {error}"));

    let error = bridge
        .mcp_tools_list()
        .expect_err("plain MCP export must not erase flow metadata");

    assert!(matches!(
        error,
        BridgeError::PlainExportRequiresSecurityBinding {
            server_id,
            tool_name
        } if server_id == "petstore-bridge" && tool_name == "storeRecord"
    ));
}

#[test]
fn registry_bound_mcp_export_preserves_canonical_openapi_flow() {
    let (bridge, registry, expected_flow) = admitted_flow_bridge();
    let manifest_flow = bridge.manifest().tools[0]
        .flow
        .as_ref()
        .expect("OpenAPI flow must reach the normative manifest");
    let bindings = bridge
        .registry_bound_mcp_tools(&registry)
        .unwrap_or_else(|error| panic!("bind verified MCP export: {error}"));
    let binding = bindings.first().expect("one bound MCP tool");
    let security_flow = binding
        .security()
        .flow()
        .expect("bound MCP tool must retain flow sidecar");

    assert_eq!(binding.tool().name, "storeRecord");
    assert_eq!(binding.server_id(), "flow-api");
    assert_eq!(binding.tool_name(), "storeRecord");
    assert!(binding.security().has_registry_coordinates());
    assert!(binding.security().effective_egress());
    assert_eq!(
        chio_core::canonical_json_bytes(&expected_flow).unwrap(),
        chio_core::canonical_json_bytes(manifest_flow).unwrap()
    );
    assert_eq!(
        chio_core::canonical_json_bytes(manifest_flow).unwrap(),
        chio_core::canonical_json_bytes(security_flow).unwrap()
    );
}

#[test]
fn registry_bound_mcp_export_rejects_same_name_different_manifest() {
    let seed = [24_u8; 32];
    let (spec, _) = flow_spec();
    let mut config = petstore_config();
    config.server_id = "flow-api".to_string();
    config.signer_public_key = manifest_signer(seed).0;
    let bridge = OpenApiMcpBridge::from_spec(&spec, config)
        .unwrap_or_else(|error| panic!("build flow bridge: {error}"));
    let mut different_manifest = bridge.manifest_clone();
    different_manifest.tools[0].description = "Different admitted tool".to_string();
    let registry = admit_manifest(
        &different_manifest,
        seed,
        chio_manifest::RuntimeToolTopology::remote(),
    );

    let error = bridge
        .registry_bound_mcp_tools(&registry)
        .expect_err("same-name manifest substitution must fail closed");

    assert!(matches!(
        error,
        BridgeError::VerifiedManifestMismatch(server_id) if server_id == "flow-api"
    ));
}

#[test]
fn bridge_without_dispatcher_fails_closed() {
    let bridge = OpenApiMcpBridge::from_spec(PETSTORE_SPEC, petstore_config()).unwrap();
    let error = bridge
        .invoke_tool("listPets", json!({"limit": 10}))
        .unwrap_err();
    assert!(matches!(error, BridgeError::Kernel(_)));
}

#[test]
fn bridge_invoke_with_dispatcher() {
    let mut bridge =
        OpenApiMcpBridge::from_spec(PETSTORE_SPEC, petstore_config_with_egress()).unwrap();
    bridge.set_dispatcher(Box::new(|method, url, _args| {
        Ok(BridgedResponse {
            status: 200,
            body: json!({
                "method": method,
                "url": url,
                "pets": [{"name": "Fido"}]
            }),
            observed_body_bytes: Some(64),
            is_error: false,
        })
    }));
    let result = bridge.invoke_tool("listPets", json!({"limit": 5})).unwrap();
    assert_eq!(result["isError"], false);
    assert_eq!(result["structuredContent"]["httpStatus"], 200);
    assert_eq!(result["structuredContent"]["method"], "GET");
}

#[test]
fn bridge_invoke_dispatcher_error_response() {
    let mut bridge =
        OpenApiMcpBridge::from_spec(PETSTORE_SPEC, petstore_config_with_egress()).unwrap();
    bridge.set_dispatcher(Box::new(|_method, _url, _args| {
        Ok(BridgedResponse {
            status: 404,
            body: json!({"error": "not found"}),
            observed_body_bytes: Some(64),
            is_error: true,
        })
    }));
    let result = bridge
        .invoke_tool("getPet", json!({"petId": "999"}))
        .unwrap();
    assert_eq!(result["isError"], true);
    assert_eq!(result["structuredContent"]["httpStatus"], 404);
}

#[test]
fn bridge_dispatcher_without_egress_contract_fails_closed() {
    let mut bridge = OpenApiMcpBridge::from_spec(PETSTORE_SPEC, petstore_config()).unwrap();
    bridge.set_dispatcher(Box::new(|_method, _url, _args| {
        Ok(BridgedResponse {
            status: 200,
            body: json!({"ok": true}),
            observed_body_bytes: Some(64),
            is_error: false,
        })
    }));
    let error = bridge.invoke_tool("listPets", json!({})).unwrap_err();
    assert!(format!("{error}").contains("requires an HttpEgressContract"));
}

#[test]
fn bridge_dispatcher_response_body_cap_is_enforced() {
    let mut config = petstore_config_with_egress();
    config
        .egress_contract
        .as_mut()
        .expect("egress contract")
        .max_response_bytes = 8;
    let mut bridge = OpenApiMcpBridge::from_spec(PETSTORE_SPEC, config).unwrap();
    bridge.set_dispatcher(Box::new(|_method, _url, _args| {
        Ok(BridgedResponse {
            status: 200,
            body: json!({"oversized": "response"}),
            observed_body_bytes: Some(64),
            is_error: false,
        })
    }));
    let error = bridge.invoke_tool("listPets", json!({})).unwrap_err();
    assert!(format!("{error}").contains("response size"));
}

#[test]
fn bridge_dispatcher_response_body_cap_uses_observed_raw_bytes() {
    let mut config = petstore_config_with_egress();
    config
        .egress_contract
        .as_mut()
        .expect("egress contract")
        .max_response_bytes = 16;
    let mut bridge = OpenApiMcpBridge::from_spec(PETSTORE_SPEC, config).unwrap();
    bridge.set_dispatcher(Box::new(|_method, _url, _args| {
        Ok(BridgedResponse {
            status: 200,
            body: json!({"ok": true}),
            observed_body_bytes: Some(128),
            is_error: false,
        })
    }));
    let error = bridge.invoke_tool("listPets", json!({})).unwrap_err();
    assert!(format!("{error}").contains("response size"));
}

#[test]
fn bridge_dispatcher_requires_observed_response_body_bytes() {
    let mut bridge =
        OpenApiMcpBridge::from_spec(PETSTORE_SPEC, petstore_config_with_egress()).unwrap();
    bridge.set_dispatcher(Box::new(|_method, _url, _args| {
        Ok(BridgedResponse {
            status: 200,
            body: json!({"ok": true}),
            observed_body_bytes: None,
            is_error: false,
        })
    }));

    let error = bridge.invoke_tool("listPets", json!({})).unwrap_err();

    assert!(format!("{error}").contains("observed_body_bytes"));
}

#[test]
fn bridge_invoke_unknown_tool_returns_error() {
    let bridge = OpenApiMcpBridge::from_spec(PETSTORE_SPEC, petstore_config()).unwrap();
    let err = bridge.invoke_tool("nonexistent", json!({})).unwrap_err();
    assert!(matches!(err, BridgeError::ToolNotFound(_)));
}

#[test]
fn bridge_manifest_description_includes_api_info() {
    let bridge = OpenApiMcpBridge::from_spec(PETSTORE_SPEC, petstore_config()).unwrap();
    let desc = bridge.manifest().description.as_deref().unwrap_or("");
    assert!(desc.contains("Petstore"));
}

#[test]
fn bridge_manifest_clone() {
    let bridge = OpenApiMcpBridge::from_spec(PETSTORE_SPEC, petstore_config()).unwrap();
    let clone = bridge.manifest_clone();
    assert_eq!(clone.server_id, bridge.manifest().server_id);
    assert_eq!(clone.tools.len(), bridge.manifest().tools.len());
}

#[test]
fn bridge_as_tool_server_implements_connection() {
    let bridge = OpenApiMcpBridge::from_spec(PETSTORE_SPEC, petstore_config()).unwrap();
    let server = bridge.as_tool_server();
    assert_eq!(server.server_id(), "petstore-bridge");
    assert_eq!(server.tool_names().len(), 4);
}

#[tokio::test]
async fn bridge_tool_server_invoke_delegates() {
    let bridge = OpenApiMcpBridge::from_spec(PETSTORE_SPEC, petstore_config()).unwrap();
    let server = bridge.as_tool_server();
    let error = server
        .invoke("listPets", json!({}), None)
        .await
        .unwrap_err();
    assert!(matches!(error, KernelError::ToolServerError(_)));
}

#[tokio::test]
async fn bridge_tool_server_invoke_unknown_tool_errors() {
    let bridge = OpenApiMcpBridge::from_spec(PETSTORE_SPEC, petstore_config()).unwrap();
    let server = bridge.as_tool_server();
    let err = server
        .invoke("nonexistent", json!({}), None)
        .await
        .unwrap_err();
    assert!(matches!(err, KernelError::ToolServerError(_)));
}

#[tokio::test]
async fn owned_bridge_tool_server_implements_connection() {
    let bridge = OpenApiMcpBridge::from_spec(PETSTORE_SPEC, petstore_config()).unwrap();
    let owned = OwnedBridgeToolServer::from_bridge(bridge);
    assert_eq!(owned.server_id(), "petstore-bridge");
    assert_eq!(owned.tool_names().len(), 4);
    let error = owned.invoke("listPets", json!({}), None).await.unwrap_err();
    assert!(matches!(error, KernelError::ToolServerError(_)));
}

#[tokio::test]
async fn owned_bridge_tool_server_with_dispatcher() {
    let mut bridge =
        OpenApiMcpBridge::from_spec(PETSTORE_SPEC, petstore_config_with_egress()).unwrap();
    bridge.set_dispatcher(Box::new(|_method, _url, _args| {
        Ok(BridgedResponse {
            status: 200,
            body: json!({"ok": true}),
            observed_body_bytes: Some(64),
            is_error: false,
        })
    }));
    let owned = OwnedBridgeToolServer::from_bridge(bridge);
    let result = owned
        .invoke("createPet", json!({"body": {"name": "Buddy"}}), None)
        .await
        .unwrap();
    assert_eq!(result["structuredContent"]["httpStatus"], 200);
}

#[tokio::test]
async fn bridge_invocation_runtime_admission_denies_before_http_dispatch() {
    let mut bridge =
        OpenApiMcpBridge::from_spec(PETSTORE_SPEC, petstore_config_with_egress()).unwrap();
    let dispatches = Arc::new(AtomicUsize::new(0));
    let observed_dispatches = Arc::clone(&dispatches);
    bridge.set_dispatcher(Box::new(move |_method, _url, _args| {
        observed_dispatches.fetch_add(1, Ordering::SeqCst);
        Ok(BridgedResponse {
            status: 200,
            body: json!({"ok": true}),
            observed_body_bytes: Some(64),
            is_error: false,
        })
    }));
    let owned = OwnedBridgeToolServer::from_bridge(bridge);
    let mut kernel = ChioKernel::new(test_kernel_config())
        .unwrap_or_else(|error| panic!("build test kernel: {error}"));
    kernel.set_runtime_admission_hook(Arc::new(DenyingOpenApiRuntimeAdmissionHook));
    let subject = Keypair::generate();
    let capability = capability_for_tool(&kernel, &subject, "petstore-bridge", "listPets");
    kernel.register_tool_server(Box::new(owned));

    let response = kernel
        .evaluate_tool_call(&ToolCallRequest {
            request_id: "req-openapi-runtime-denied".to_string(),
            capability,
            tool_name: "listPets".to_string(),
            server_id: "petstore-bridge".to_string(),
            agent_id: subject.public_key().id().to_hex(),
            arguments: json!({"limit": 5}),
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
        })
        .await
        .unwrap();

    assert_eq!(response.verdict, Verdict::Deny);
    assert_eq!(
        response
            .receipt
            .metadata
            .as_ref()
            .and_then(|metadata| metadata.pointer("/chio_runtime/failure_code"))
            .and_then(Value::as_str),
        Some("openapi_runtime_admission_denied")
    );
    assert_eq!(dispatches.load(Ordering::SeqCst), 0);
}

#[test]
fn bridge_error_display_openapi() {
    let err = BridgeError::OpenApi(OpenApiError::MissingField("info".into()));
    assert_eq!(
        err.to_string(),
        "urn:chio:error:transport:invalid-request-shape"
    );
}

#[test]
fn bridge_error_display_tool_not_found() {
    let err = BridgeError::ToolNotFound("missing".into());
    assert!(format!("{err}").contains("missing"));
}

#[test]
fn bridge_error_display_upstream() {
    let err = BridgeError::UpstreamError("timeout".into());
    assert!(format!("{err}").contains("timeout"));
}

#[test]
fn bridge_error_display_kernel() {
    let err = BridgeError::Kernel("denied".into());
    assert!(format!("{err}").contains("denied"));
}

#[test]
fn bridge_registry_bound_mcp_tools_list_has_annotations() {
    let bridge = OpenApiMcpBridge::from_spec(PETSTORE_SPEC, petstore_config()).unwrap();
    let registry = admit_bridge(
        &bridge,
        PETSTORE_MANIFEST_SEED,
        chio_manifest::RuntimeToolTopology::remote(),
    );
    let tools = bridge.registry_bound_mcp_tools(&registry).unwrap();
    for tool in &tools {
        let annotations = tool.tool().annotations.as_ref().expect("annotations");
        assert!(annotations.get("readOnlyHint").is_some());
    }
}

#[test]
fn bridge_dispatcher_receives_correct_url() {
    let mut bridge =
        OpenApiMcpBridge::from_spec(PETSTORE_SPEC, petstore_config_with_egress()).unwrap();
    bridge.set_dispatcher(Box::new(|_method, url, _args| {
        Ok(BridgedResponse {
            status: 200,
            body: json!({"receivedUrl": url}),
            observed_body_bytes: Some(64),
            is_error: false,
        })
    }));
    let result = bridge
        .invoke_tool("getPet", json!({"petId": "42"}))
        .unwrap();
    let url = result["structuredContent"]["body"]["receivedUrl"]
        .as_str()
        .unwrap_or("");
    assert!(url.starts_with("https://93.184.216.34"));
}

#[test]
fn bridge_dispatcher_expands_path_parameters() {
    let mut bridge =
        OpenApiMcpBridge::from_spec(PETSTORE_SPEC, petstore_config_with_egress()).unwrap();
    bridge.set_dispatcher(Box::new(|_method, url, _args| {
        Ok(BridgedResponse {
            status: 200,
            body: json!({"receivedUrl": url}),
            observed_body_bytes: Some(64),
            is_error: false,
        })
    }));

    let result = bridge
        .invoke_tool("getPet", json!({"petId": "pet-42"}))
        .unwrap();

    assert_eq!(
        result["structuredContent"]["body"]["receivedUrl"],
        "https://93.184.216.34/pets/pet-42"
    );
}

#[test]
fn bridge_dispatcher_rejects_dot_segment_path_parameters() {
    let mut bridge =
        OpenApiMcpBridge::from_spec(PETSTORE_SPEC, petstore_config_with_egress()).unwrap();
    bridge.set_dispatcher(Box::new(|_method, _url, _args| {
        panic!("dispatcher must not run when path parameter is a dot segment")
    }));

    for pet_id in [".", ".."] {
        let error = bridge
            .invoke_tool("getPet", json!({"petId": pet_id}))
            .unwrap_err();
        assert!(format!("{error}").contains("must not be a dot segment"));
    }
}

#[test]
fn bridge_rejects_declared_path_parameter_missing_from_template() {
    let spec = r#"{
        "openapi": "3.0.3",
        "info": { "title": "Bad API", "version": "1" },
        "paths": {
            "/pets": {
                "get": {
                    "operationId": "getPet",
                    "parameters": [
                        { "name": "petId", "in": "path", "required": true, "schema": { "type": "string" } }
                    ],
                    "responses": { "200": { "description": "OK" } }
                }
            }
        }
    }"#;

    let error = match OpenApiMcpBridge::from_spec(spec, petstore_config()) {
        Ok(_) => panic!("bridge should reject unused declared path parameters"),
        Err(error) => error,
    };

    assert!(format!("{error}").contains("declares unused path parameter `petId`"));
}

#[test]
fn bridge_dispatcher_rejects_redirect_responses() {
    let mut bridge =
        OpenApiMcpBridge::from_spec(PETSTORE_SPEC, petstore_config_with_egress()).unwrap();
    bridge.set_dispatcher(Box::new(|_method, _url, _args| {
        Ok(BridgedResponse {
            status: 302,
            body: json!({"location": "https://169.254.169.254/latest/meta-data"}),
            observed_body_bytes: Some(64),
            is_error: true,
        })
    }));

    let error = bridge
        .invoke_tool("getPet", json!({"petId": "pet-42"}))
        .unwrap_err();

    assert!(format!("{error}").contains("must not follow redirects"));
}

#[test]
fn bridge_dispatcher_normalizes_base_url_trailing_slash() {
    let mut config = petstore_config_with_egress();
    config.base_url = "https://93.184.216.34/".to_string();
    let mut bridge = OpenApiMcpBridge::from_spec(PETSTORE_SPEC, config).unwrap();
    bridge.set_dispatcher(Box::new(|_method, url, _args| {
        Ok(BridgedResponse {
            status: 200,
            body: json!({"receivedUrl": url}),
            observed_body_bytes: Some(64),
            is_error: false,
        })
    }));

    let result = bridge
        .invoke_tool("getPet", json!({"petId": "pet-42"}))
        .unwrap();

    assert_eq!(
        result["structuredContent"]["body"]["receivedUrl"],
        "https://93.184.216.34/pets/pet-42"
    );
}

#[test]
fn bridge_dispatcher_appends_declared_query_parameters() {
    let spec = r#"{
        "openapi": "3.0.3",
        "info": { "title": "Search API", "version": "1.0.0" },
        "paths": {
            "/pets/{petId}/notes": {
                "get": {
                    "operationId": "searchPetNotes",
                    "parameters": [
                        {
                            "name": "petId",
                            "in": "path",
                            "required": true,
                            "schema": { "type": "string" }
                        },
                        {
                            "name": "q",
                            "in": "query",
                            "required": true,
                            "schema": { "type": "string" }
                        },
                        {
                            "name": "limit",
                            "in": "query",
                            "schema": { "type": "integer" }
                        }
                    ],
                    "responses": { "200": { "description": "OK" } }
                }
            }
        }
    }"#;
    let mut bridge = OpenApiMcpBridge::from_spec(spec, petstore_config_with_egress()).unwrap();
    bridge.set_dispatcher(Box::new(|_method, url, _args| {
        Ok(BridgedResponse {
            status: 200,
            body: json!({"receivedUrl": url}),
            observed_body_bytes: Some(64),
            is_error: false,
        })
    }));

    let result = bridge
        .invoke_tool(
            "searchPetNotes",
            json!({
                "petId": "pet 42",
                "q": "needs follow up",
                "limit": 10,
                "ignored": "not declared in OpenAPI"
            }),
        )
        .unwrap();

    assert_eq!(
        result["structuredContent"]["body"]["receivedUrl"],
        "https://93.184.216.34/pets/pet%2042/notes?q=needs%20follow%20up&limit=10"
    );
}

#[test]
fn bridge_dispatcher_rejects_missing_required_query_parameter() {
    let mut bridge =
        OpenApiMcpBridge::from_spec(required_query_spec(), petstore_config_with_egress()).unwrap();
    bridge.set_dispatcher(Box::new(|_method, _url, _args| {
        panic!("dispatcher must not run when required query parameter is missing")
    }));

    let error = bridge
        .invoke_tool("searchPets", json!({"page": 2}))
        .unwrap_err();

    assert!(format!("{error}").contains("missing required query parameter `q`"));
}

#[test]
fn bridge_dispatcher_rejects_missing_request_body_before_dispatcher() {
    let mut bridge =
        OpenApiMcpBridge::from_spec(PETSTORE_SPEC, petstore_config_with_egress()).unwrap();
    bridge.set_dispatcher(Box::new(|_method, _url, _args| {
        panic!("dispatcher must not run when required request body is missing")
    }));

    let error = bridge
        .invoke_tool("createPet", json!({"name": "no-body"}))
        .unwrap_err();

    assert!(format!("{error}").contains("missing required request body `body`"));
}

#[test]
fn bridge_dispatcher_allows_missing_optional_request_body() {
    let mut bridge =
        OpenApiMcpBridge::from_spec(optional_request_body_spec(), petstore_config_with_egress())
            .unwrap();
    bridge.set_dispatcher(Box::new(|method, url, args| {
        assert_eq!(method, "POST");
        assert_eq!(url, "https://93.184.216.34/optional-body");
        assert!(args.get("body").is_none());
        Ok(BridgedResponse {
            status: 200,
            body: json!({"ok": true}),
            observed_body_bytes: Some(11),
            is_error: false,
        })
    }));

    let result = bridge.invoke_tool("optionalBody", json!({})).unwrap();

    assert_eq!(result["structuredContent"]["body"]["ok"], true);
}

#[test]
fn bridge_dispatcher_rejects_null_or_empty_required_query_parameter() {
    let mut bridge =
        OpenApiMcpBridge::from_spec(required_query_spec(), petstore_config_with_egress()).unwrap();
    bridge.set_dispatcher(Box::new(|_method, _url, _args| {
        panic!("dispatcher must not run when required query parameter is empty")
    }));

    for arguments in [json!({"q": null}), json!({"q": []})] {
        let error = bridge.invoke_tool("searchPets", arguments).unwrap_err();
        assert!(format!("{error}").contains("missing required query parameter `q`"));
    }
}

#[tokio::test]
async fn owned_bridge_tool_server_rejects_missing_required_query_parameter() {
    let mut bridge =
        OpenApiMcpBridge::from_spec(required_query_spec(), petstore_config_with_egress()).unwrap();
    bridge.set_dispatcher(Box::new(|_method, _url, _args| {
        panic!("dispatcher must not run when owned bridge is missing a required query")
    }));
    let owned = OwnedBridgeToolServer::from_bridge(bridge);

    let error = owned
        .invoke("searchPets", json!({"page": 2}), None)
        .await
        .unwrap_err();

    assert!(format!("{error}").contains("missing required query parameter `q`"));
}

#[tokio::test]
async fn owned_bridge_tool_server_rejects_missing_request_body_before_dispatcher() {
    let mut bridge =
        OpenApiMcpBridge::from_spec(PETSTORE_SPEC, petstore_config_with_egress()).unwrap();
    bridge.set_dispatcher(Box::new(|_method, _url, _args| {
        panic!("dispatcher must not run when owned bridge is missing a required body")
    }));
    let owned = OwnedBridgeToolServer::from_bridge(bridge);

    let error = owned
        .invoke("createPet", json!({"name": "no-body"}), None)
        .await
        .unwrap_err();

    assert!(format!("{error}").contains("missing required request body `body`"));
}

#[test]
fn bridge_dispatcher_rejects_missing_path_parameter() {
    let mut bridge =
        OpenApiMcpBridge::from_spec(PETSTORE_SPEC, petstore_config_with_egress()).unwrap();
    bridge.set_dispatcher(Box::new(|_method, _url, _args| {
        panic!("dispatcher must not run when path parameter is missing")
    }));

    let error = bridge.invoke_tool("getPet", json!({})).unwrap_err();

    assert!(format!("{error}").contains("missing path parameter `petId`"));
}

#[test]
fn bridge_rejects_undeclared_path_template_parameter() {
    let spec = r#"{
        "openapi": "3.0.3",
        "info": { "title": "Bad Paths", "version": "1.0.0" },
        "paths": {
            "/pets/{petId}": {
                "get": {
                    "operationId": "getPet",
                    "responses": { "200": { "description": "OK" } }
                }
            }
        }
    }"#;

    let error = match OpenApiMcpBridge::from_spec(spec, petstore_config()) {
        Ok(_) => panic!("undeclared path template parameter must reject at ingest"),
        Err(error) => error,
    };

    assert!(format!("{error}").contains("undeclared path parameter `petId`"));
}

#[test]
fn expand_route_path_rejects_unmatched_closing_brace() {
    let error = expand_route_path("/pets/{petId}}", &json!({"petId": "42"})).unwrap_err();

    assert!(format!("{error}").contains("unmatched"));
}

#[test]
fn bridge_route_binding_unknown_returns_none() {
    let bridge = OpenApiMcpBridge::from_spec(PETSTORE_SPEC, petstore_config()).unwrap();
    assert!(bridge.route_binding("nope").is_none());
}

#[test]
fn unpublished_operations_are_not_routable() {
    let spec = r#"{
        "openapi": "3.0.3",
        "info": { "title": "Hidden API", "version": "1.0.0" },
        "paths": {
            "/visible": {
                "get": {
                    "operationId": "visibleOp",
                    "responses": { "200": { "description": "OK" } }
                }
            },
            "/hidden": {
                "post": {
                    "operationId": "hiddenOp",
                    "x-chio-publish": false,
                    "responses": { "200": { "description": "OK" } }
                }
            }
        }
    }"#;
    let bridge = OpenApiMcpBridge::from_spec(spec, petstore_config()).unwrap();

    assert!(bridge.tool_names().contains(&"visibleOp".to_string()));
    assert!(!bridge.tool_names().contains(&"hiddenOp".to_string()));
    assert!(bridge.route_binding("hiddenOp").is_none());
    assert!(matches!(
        bridge.invoke_tool("hiddenOp", json!({})),
        Err(BridgeError::ToolNotFound(name)) if name == "hiddenOp"
    ));
}

#[test]
fn bridge_manifest_has_correct_version() {
    let bridge = OpenApiMcpBridge::from_spec(PETSTORE_SPEC, petstore_config()).unwrap();
    assert_eq!(bridge.manifest().version, "1.0.0");
}

#[test]
fn bridge_get_side_effects_for_read_only_operations() {
    let bridge = OpenApiMcpBridge::from_spec(PETSTORE_SPEC, petstore_config()).unwrap();
    let list_pets = bridge
        .manifest()
        .tools
        .iter()
        .find(|t| t.name == "listPets")
        .expect("listPets tool");
    // GET operations should be marked as no side effects
    assert!(list_pets.annotations.read_only);

    let create_pet = bridge
        .manifest()
        .tools
        .iter()
        .find(|t| t.name == "createPet")
        .expect("createPet tool");
    // POST operations should have side effects
    assert!(!create_pet.annotations.read_only);
}

#[test]
fn bridge_delete_operation_has_side_effects() {
    let bridge = OpenApiMcpBridge::from_spec(PETSTORE_SPEC, petstore_config()).unwrap();
    let delete_pet = bridge
        .manifest()
        .tools
        .iter()
        .find(|t| t.name == "deletePet")
        .expect("deletePet tool");
    assert!(!delete_pet.annotations.read_only);
}

#[test]
fn bridge_tool_server_reports_read_only_classification() {
    let bridge = OpenApiMcpBridge::from_spec(PETSTORE_SPEC, petstore_config()).unwrap();
    let server = bridge.as_tool_server();
    assert!(server.tool_is_read_only("listPets"));
    assert!(!server.tool_is_read_only("createPet"));
    assert!(!server.tool_is_read_only("deletePet"));
    // Unknown tools stay side-effecting so an unmatched name cannot skip
    // durable side-effect admission.
    assert!(!server.tool_is_read_only("unknownTool"));
}

#[test]
fn owned_bridge_tool_server_reports_read_only_classification() {
    let bridge = OpenApiMcpBridge::from_spec(PETSTORE_SPEC, petstore_config()).unwrap();
    let server = OwnedBridgeToolServer::from_bridge(bridge);
    assert!(server.tool_is_read_only("listPets"));
    assert!(!server.tool_is_read_only("createPet"));
    assert!(!server.tool_is_read_only("deletePet"));
    assert!(!server.tool_is_read_only("unknownTool"));
}

#[test]
fn manifest_names_the_configured_manifest_signer() {
    let config = petstore_config();
    let expected = config.signer_public_key.id();
    let bridge = OpenApiMcpBridge::from_spec(PETSTORE_SPEC, config).unwrap();
    assert_eq!(bridge.manifest().signer, expected);
}

#[test]
fn signer_public_key_text_is_pk1_and_hex_is_refused() {
    let (public_key, _) = manifest_signer(PETSTORE_MANIFEST_SEED);
    let parsed = PublicKey::from_text(&public_key.to_text())
        .unwrap_or_else(|error| panic!("pk1 text must parse: {error}"));
    assert_eq!(parsed, public_key);

    let hex: String = public_key
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert!(
        PublicKey::from_text(&hex).is_err(),
        "a hex public key must be refused"
    );
    assert!(
        PublicKey::from_text(&public_key.id().to_hex()).is_err(),
        "a hex key id must be refused"
    );
}
