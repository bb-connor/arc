use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::sync::Arc;

use chio_arena::{
    load_scenario, write_arena_bundle, ArenaCaptureAuthority, ArenaRuntime, KernelStepRequest,
    ScenarioVerdict, ARENA_MANIFEST_FILENAME,
};
use chio_core::capability::scope::{ChioScope, Operation, ToolGrant};
use chio_core::crypto::sha256_hex;
use chio_kernel::{
    ChioKernel, KernelError, NestedFlowBridge, ToolCallRequest, ToolServerConnection,
};
use chio_replay_corpus::{CHECKPOINT_FILENAME, RECEIPTS_FILENAME, ROOT_FILENAME};
use serde_json::json;

mod support;

#[tokio::test]
async fn walking_skeleton_loads_runs_and_writes_fixture_shape(
) -> Result<(), Box<dyn std::error::Error>> {
    let scenario_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .join("arena/scenarios/walking_skeleton.toml");
    let scenario = load_scenario(scenario_path)?;
    let subject = support::subject();
    let mut kernel = support::kernel()?;
    kernel.register_tool_server(Box::new(EchoServer {
        id: "filesystem".to_string(),
    }));
    let capability = kernel.issue_capability(
        &subject,
        ChioScope {
            grants: vec![ToolGrant {
                server_id: "filesystem".to_string(),
                tool_name: "read_file".to_string(),
                operations: vec![Operation::Invoke],
                constraints: vec![],
                max_invocations: None,
                max_cost_per_invocation: None,
                max_total_cost: None,
                dpop_required: None,
            }],
            ..ChioScope::default()
        },
        60,
    )?;
    let request = ToolCallRequest {
        request_id: "arena-request-1".to_string(),
        capability: capability.clone(),
        tool_name: "read_file".to_string(),
        server_id: "filesystem".to_string(),
        agent_id: capability.subject.to_hex(),
        arguments: scenario.steps[0].arguments.clone(),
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

    let runtime = ArenaRuntime::new(Arc::new(kernel));
    let run = runtime
        .run(
            &scenario,
            vec![KernelStepRequest {
                step_id: "step-1".to_string(),
                request,
            }],
        )
        .await?;
    assert_eq!(run.receipts.len(), 1);
    assert_eq!(run.receipts[0].verdict, ScenarioVerdict::Allow);

    let tmp = tempfile::TempDir::new()?;
    let fixture_dir = tmp.path().join("arena").join(&scenario.id);
    let capture_signer = support::capture_signer();
    let capture_pins = support::capture_pins()?;
    let summary = write_arena_bundle(
        &fixture_dir,
        &scenario,
        &run,
        ArenaCaptureAuthority {
            signer: &capture_signer,
            pins: &capture_pins,
        },
    )?;

    assert_eq!(summary.receipt_count, 1);
    let file_names = fs::read_dir(&fixture_dir)?
        .map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned()))
        .collect::<Result<BTreeSet<_>, std::io::Error>>()?;
    assert_eq!(
        file_names,
        BTreeSet::from([
            ARENA_MANIFEST_FILENAME.to_string(),
            CHECKPOINT_FILENAME.to_string(),
            RECEIPTS_FILENAME.to_string(),
            ROOT_FILENAME.to_string(),
        ])
    );
    let root_hex = fs::read_to_string(fixture_dir.join(ROOT_FILENAME))?;
    assert_eq!(root_hex, summary.root_hex);
    assert_eq!(recompute_root_hex(&fixture_dir)?, summary.root_hex);
    Ok(())
}

fn recompute_root_hex(dir: &Path) -> Result<String, Box<dyn std::error::Error>> {
    let mut receipts = fs::read(dir.join(RECEIPTS_FILENAME))?;
    if receipts.last() == Some(&b'\n') {
        receipts.pop();
    }
    let checkpoint = fs::read(dir.join(CHECKPOINT_FILENAME))?;
    let mut payload = Vec::with_capacity(receipts.len().saturating_add(checkpoint.len()));
    payload.extend_from_slice(&receipts);
    payload.extend_from_slice(&checkpoint);
    Ok(sha256_hex(&payload))
}

struct EchoServer {
    id: String,
}

#[async_trait::async_trait]
impl ToolServerConnection for EchoServer {
    fn server_id(&self) -> &str {
        &self.id
    }

    fn tool_names(&self) -> Vec<String> {
        vec!["read_file".to_string()]
    }

    async fn invoke(
        &self,
        tool_name: &str,
        arguments: serde_json::Value,
        _nested_flow_bridge: Option<&mut dyn NestedFlowBridge>,
    ) -> Result<serde_json::Value, KernelError> {
        Ok(json!({
            "tool": tool_name,
            "echo": arguments,
        }))
    }
}
