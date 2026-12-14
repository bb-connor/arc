use std::hint::black_box;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chio_cohere_tools_adapter::{
    transport, CohereAdapter, CohereAdapterConfig, COHERE_API_VERSION,
};
use chio_core::{canonical::canonical_json_bytes, AuthorityRole, Keypair, RoleSigner};
use chio_manifest::{
    RuntimeToolTopology, ToolAnnotations, ToolDefinition, ToolFlowDeclaration, ToolManifest,
    VerifiedManifestRegistry, TOOL_MANIFEST_SCHEMA,
};
use chio_tool_call_fabric::{ProviderError, ReceiptId, VerdictResult};
use serde_json::json;

const COLD_INIT_P99_BUDGET: Duration = Duration::from_millis(500);
const P99_SAMPLE_COUNT: usize = 128;

fn stream_bytes() -> Result<Vec<u8>, ProviderError> {
    let frame = b"event: message-start\ndata: {\"type\":\"message-start\"}\n\nevent: tool-call-end\ndata: {\"tool_call\": {\"id\": \"call_latency_1\", \"type\": \"function\", \"function\": {\"name\": \"lookup_policy\", \"arguments\": \"{\\\"policy_id\\\":\\\"pol_latency\\\"}\"}}}\n\nevent: message-end\ndata: {\"type\":\"message-end\"}\n\n";
    Ok(frame.to_vec())
}

fn cold_adapter() -> Result<CohereAdapter, ProviderError> {
    let key = Keypair::generate();
    let registered = key.public_key();
    let signer = RoleSigner::new(AuthorityRole::Manifest, Arc::new(key));
    let config = CohereAdapterConfig::new(
        "cohere-latency",
        "Cohere Latency",
        "0.1.0",
        registered.id(),
        "org_chio_latency",
    );
    let manifest = ToolManifest {
        schema: TOOL_MANIFEST_SCHEMA.to_string(),
        server_id: config.server_id.clone(),
        name: config.server_name.clone(),
        description: None,
        version: config.server_version.clone(),
        tools: vec![ToolDefinition {
            name: "lookup_policy".to_string(),
            description: "Read the benchmark policy".to_string(),
            input_schema: json!({"type":"object","required":["policy_id"],
                "properties":{"policy_id":{"type":"string"}},"additionalProperties":false}),
            output_schema: None,
            pricing: None,
            annotations: ToolAnnotations {
                read_only: true,
                destructive: false,
                idempotent: true,
                requires_approval: false,
            },
            latency_hint: None,
            flow: Some(ToolFlowDeclaration::public_egress()),
        }],
        server_tools: Vec::new(),
        required_permissions: None,
        signer: registered.id(),
    };
    let signed = chio_manifest::sign_manifest(&manifest, &signer).map_err(|error| {
        ProviderError::Malformed(format!("benchmark manifest signing: {error}"))
    })?;
    let mut registry = VerifiedManifestRegistry::default();
    registry
        .register_public_only(
            signed,
            &config.server_id,
            &registered,
            RuntimeToolTopology::remote(),
        )
        .map_err(|error| {
            ProviderError::Malformed(format!("benchmark registry admission: {error}"))
        })?;
    CohereAdapter::new_with_registry(config, Arc::new(transport::MockTransport::new()), &registry)
        .map_err(|error| ProviderError::Malformed(format!("benchmark adapter admission: {error}")))
}

fn allow_verdict() -> VerdictResult {
    VerdictResult::Allow {
        redactions: vec![],
        receipt_id: ReceiptId("rcpt_cohere_latency_allow".to_string()),
    }
}

fn run_cold_verdict_path() -> Result<(), ProviderError> {
    let adapter = cold_adapter()?;
    let stream = stream_bytes()?;
    let expected_flow = canonical_json_bytes(&ToolFlowDeclaration::public_egress())
        .map_err(|error| ProviderError::Malformed(format!("benchmark flow encoding: {error}")))?;
    let gated = adapter.gate_sse_stream(&stream, |invocation| {
        let security = invocation.bridge_security.as_ref().ok_or_else(|| {
            ProviderError::Malformed("benchmark invocation lacked admitted sidecar".into())
        })?;
        let flow = security.flow().ok_or_else(|| {
            ProviderError::Malformed("benchmark invocation lacked admitted flow".into())
        })?;
        let actual_flow = canonical_json_bytes(flow).map_err(|error| {
            ProviderError::Malformed(format!("benchmark flow encoding: {error}"))
        })?;
        if !security.has_registry_coordinates() || actual_flow != expected_flow {
            return Err(ProviderError::Malformed(
                "benchmark invocation did not retain the admitted registry flow".into(),
            ));
        }
        black_box(invocation);
        Ok(allow_verdict())
    })?;

    if gated.invocations.len() != 1 {
        return Err(ProviderError::Malformed(format!(
            "expected one Cohere tool invocation, observed {}",
            gated.invocations.len()
        )));
    }
    if adapter.api_version() != COHERE_API_VERSION {
        return Err(ProviderError::Malformed(format!(
            "Cohere API version drifted to {}",
            adapter.api_version()
        )));
    }
    black_box(gated);
    Ok(())
}

fn measure_p99() -> Result<Duration, ProviderError> {
    let mut samples = Vec::with_capacity(P99_SAMPLE_COUNT);
    for _ in 0..P99_SAMPLE_COUNT {
        let started = Instant::now();
        run_cold_verdict_path()?;
        samples.push(started.elapsed());
    }
    samples.sort_unstable();
    let p99_index = ((samples.len() * 99).div_ceil(100)).saturating_sub(1);
    samples.get(p99_index).copied().ok_or_else(|| {
        ProviderError::Malformed("Cohere verdict latency bench produced no samples".to_string())
    })
}

#[test]
fn cold_init_p99_stays_under_500ms() {
    let p99 = match measure_p99() {
        Ok(p99) => p99,
        Err(error) => panic!("Cohere verdict latency bench failed: {error}"),
    };
    assert!(
        p99 <= COLD_INIT_P99_BUDGET,
        "Cohere cold-init verdict latency p99 {:?} exceeded {:?}",
        p99,
        COLD_INIT_P99_BUDGET
    );
}
