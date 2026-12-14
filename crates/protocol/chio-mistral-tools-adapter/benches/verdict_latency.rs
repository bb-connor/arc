use std::hint::black_box;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chio_core::{AuthorityRole, KeyId, Keypair, RoleSigner};
use chio_manifest::{
    RuntimeToolTopology, ToolAnnotations, ToolDefinition, ToolManifest, VerifiedManifestRegistry,
    TOOL_MANIFEST_SCHEMA,
};
use chio_mistral_tools_adapter::{
    transport, MistralAdapter, MistralAdapterConfig, MISTRAL_API_VERSION,
};
use chio_tool_call_fabric::{ProviderError, ReceiptId, VerdictResult};
use serde_json::json;

const COLD_INIT_P99_BUDGET: Duration = Duration::from_millis(500);
const P99_SAMPLE_COUNT: usize = 128;
const SERVER_ID: &str = "mistral-latency";
const SERVER_NAME: &str = "Mistral Latency";
const SERVER_VERSION: &str = "0.1.0";

fn stream_bytes() -> Result<Vec<u8>, ProviderError> {
    // Mistral is OpenAI-compatible. Streaming chunks emit
    // choices[].delta.tool_calls[] with `function.arguments` as a
    // JSON-encoded string.
    let payload = json!({
        "id": "chatcmpl_mistral_latency",
        "object": "chat.completion.chunk",
        "choices": [{
            "index": 0,
            "delta": {
                "tool_calls": [{
                    "id": "call_latency_1",
                    "type": "function",
                    "function": {
                        "name": "lookup_policy",
                        "arguments": "{\"policy_id\":\"pol_latency\"}"
                    }
                }]
            }
        }]
    });
    let body = serde_json::to_vec(&payload).map_err(|error| {
        ProviderError::Malformed(format!("Mistral latency fixture encoding failed: {error}"))
    })?;
    let mut sse: Vec<u8> = Vec::with_capacity(body.len() + 8);
    sse.extend_from_slice(b"data: ");
    sse.extend_from_slice(&body);
    sse.extend_from_slice(b"\n\ndata: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\ndata: [DONE]\n\n");
    Ok(sse)
}

fn latency_registry() -> Result<(KeyId, VerifiedManifestRegistry), ProviderError> {
    let publisher = Keypair::generate();
    let registered_key = publisher.public_key();
    let signer = RoleSigner::new(AuthorityRole::Manifest, Arc::new(publisher));
    let manifest = ToolManifest {
        schema: TOOL_MANIFEST_SCHEMA.into(),
        server_id: SERVER_ID.into(),
        name: SERVER_NAME.into(),
        version: SERVER_VERSION.into(),
        description: None,
        signer: registered_key.id(),
        tools: vec![ToolDefinition {
            name: "lookup_policy".into(),
            description: "Look up a policy".into(),
            input_schema: json!({"type": "object", "properties": {"policy_id": {"type": "string"}}}),
            output_schema: None,
            pricing: None,
            annotations: ToolAnnotations::default(),
            latency_hint: None,
            flow: None,
        }],
        server_tools: Vec::new(),
        required_permissions: None,
    };
    let signed = chio_manifest::sign_manifest(&manifest, &signer).map_err(|error| {
        ProviderError::Malformed(format!("Mistral latency manifest signing failed: {error}"))
    })?;
    let mut registry = VerifiedManifestRegistry::default();
    registry
        .register_public_only(
            signed,
            SERVER_ID,
            &registered_key,
            RuntimeToolTopology::remote(),
        )
        .map_err(|error| {
            ProviderError::Malformed(format!("Mistral latency registration failed: {error}"))
        })?;
    Ok((registered_key.id(), registry))
}

fn cold_adapter(
    signer: KeyId,
    registry: &VerifiedManifestRegistry,
) -> Result<MistralAdapter, ProviderError> {
    let config = MistralAdapterConfig::new(
        SERVER_ID,
        SERVER_NAME,
        SERVER_VERSION,
        signer,
        "proj_chio_latency",
    );
    MistralAdapter::new_with_registry(config, Arc::new(transport::MockTransport::new()), registry)
        .map_err(|error| {
            ProviderError::Malformed(format!("Mistral latency admission failed: {error}"))
        })
}

fn allow_verdict() -> VerdictResult {
    VerdictResult::Allow {
        redactions: vec![],
        receipt_id: ReceiptId("rcpt_mistral_latency_allow".to_string()),
    }
}

fn run_cold_verdict_path(
    signer: KeyId,
    registry: &VerifiedManifestRegistry,
) -> Result<(), ProviderError> {
    let adapter = cold_adapter(signer, registry)?;
    let stream = stream_bytes()?;
    let gated = adapter.gate_sse_stream(&stream, |invocation| {
        black_box(invocation);
        Ok(allow_verdict())
    })?;

    if gated.invocations.len() != 1 {
        return Err(ProviderError::Malformed(format!(
            "expected one Mistral tool invocation, observed {}",
            gated.invocations.len()
        )));
    }
    if adapter.api_version() != MISTRAL_API_VERSION {
        return Err(ProviderError::Malformed(format!(
            "Mistral API version drifted to {}",
            adapter.api_version()
        )));
    }
    black_box(gated);
    Ok(())
}

fn measure_p99() -> Result<Duration, ProviderError> {
    // Prepare the publisher once. Each timed sample still constructs and binds a fresh adapter.
    let (signer, registry) = latency_registry()?;
    let mut samples = Vec::with_capacity(P99_SAMPLE_COUNT);
    for _ in 0..P99_SAMPLE_COUNT {
        let started = Instant::now();
        run_cold_verdict_path(signer, &registry)?;
        samples.push(started.elapsed());
    }
    samples.sort_unstable();
    let p99_index = ((samples.len() * 99).div_ceil(100)).saturating_sub(1);
    samples.get(p99_index).copied().ok_or_else(|| {
        ProviderError::Malformed("Mistral verdict latency bench produced no samples".to_string())
    })
}

#[test]
fn cold_init_p99_stays_under_500ms() {
    let p99 = match measure_p99() {
        Ok(p99) => p99,
        Err(error) => panic!("Mistral verdict latency bench failed: {error}"),
    };
    assert!(
        p99 <= COLD_INIT_P99_BUDGET,
        "Mistral cold-init verdict latency p99 {:?} exceeded {:?}",
        p99,
        COLD_INIT_P99_BUDGET
    );
}
