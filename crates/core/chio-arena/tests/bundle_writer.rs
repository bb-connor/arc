use chio_arena::{
    parse_scenario_str, write_arena_bundle, ArenaCaptureAuthority, ArenaReceipt, ArenaRun,
    ScenarioVerdict,
};
use chio_core::crypto::sha256_hex;
use chio_core::receipt::{
    body::ChioReceipt, body::ChioReceiptBody, decision::Decision, decision::ToolCallAction,
    kinds::TrustLevel,
};
use serde_json::json;

mod support;

fn scenario_toml() -> &'static str {
    r#"
schema_version = "chio.arena.scenario/v1"
id = "walking_skeleton"
title = "Single-agent walking skeleton"
rng_seed = 42
virtual_clock_start = "2026-04-30T00:00:00.000Z"

[determinism]
rng_seed = 42
virtual_clock_start = "2026-04-30T00:00:00.000Z"
scheduler = "single-agent-v1"
locale = "C"

[[agents]]
id = "agent-a"
role = "operator"
model = "recorded:test-agent"
seed_prompt_ref = "prompts/walking-skeleton.txt"

[[steps]]
id = "step-1"
agent = "agent-a"
server = "filesystem"
tool = "read_file"
arguments = { path = "/tmp/chio-arena.txt" }
expect_verdict = "allow"
"#
}

#[test]
fn writes_bundle_and_arena_manifest() -> Result<(), Box<dyn std::error::Error>> {
    let scenario = parse_scenario_str(scenario_toml())?;
    let run = ArenaRun {
        scenario_id: scenario.id.clone(),
        receipts: vec![arena_receipt()?],
    };
    let tmp = tempfile::tempdir()?;
    let bundle_dir = tmp.path().join("arena").join("walking_skeleton");

    let capture_signer = support::capture_signer();
    let capture_pins = support::capture_pins()?;
    let summary = write_arena_bundle(
        &bundle_dir,
        &scenario,
        &run,
        ArenaCaptureAuthority {
            signer: &capture_signer,
            pins: &capture_pins,
        },
    )?;

    assert_eq!(summary.scenario_id, "walking_skeleton");
    assert_eq!(summary.receipt_count, 1);
    assert!(bundle_dir.join("receipts.ndjson").is_file());
    assert!(bundle_dir.join("checkpoint.json").is_file());
    assert!(bundle_dir.join("root.hex").is_file());
    assert!(bundle_dir.join("arena.json").is_file());
    assert_eq!(summary.manifest_path, bundle_dir.join("arena.json"));

    Ok(())
}

#[test]
fn bundle_refuses_a_capture_signer_outside_the_pins() -> Result<(), Box<dyn std::error::Error>> {
    let scenario = parse_scenario_str(scenario_toml())?;
    let run = ArenaRun {
        scenario_id: scenario.id.clone(),
        receipts: vec![arena_receipt()?],
    };
    let tmp = tempfile::tempdir()?;
    let bundle_dir = tmp.path().join("arena").join("walking_skeleton");

    // A CaptureFrame key the pins do not enroll, and a Receipt signer in the
    // CaptureFrame position, are both refused before anything is written.
    let unpinned = chio_core::crypto::RoleSigner::new(
        chio_core::crypto::AuthorityRole::CaptureFrame,
        std::sync::Arc::new(chio_core::crypto::Keypair::from_seed(&[0xee; 32])),
    );
    let wrong_role = support::receipt_signer();
    let capture_pins = support::capture_pins()?;
    for signer in [&unpinned, &wrong_role] {
        let refused = write_arena_bundle(
            &bundle_dir,
            &scenario,
            &run,
            ArenaCaptureAuthority {
                signer,
                pins: &capture_pins,
            },
        );
        assert!(refused.is_err());
        assert!(!bundle_dir.join("receipts.ndjson").exists());
        assert!(!bundle_dir.join("arena.json").exists());
    }
    Ok(())
}

fn arena_receipt() -> Result<ArenaReceipt, Box<dyn std::error::Error>> {
    let signer = support::receipt_signer();
    let action = ToolCallAction::from_parameters(json!({"path": "/tmp/chio-arena.txt"}))?;
    let receipt = ChioReceipt::sign(
        ChioReceiptBody {
            id: "receipt-step-1".to_string(),
            timestamp: 1_777_000_000,
            capability_id: "cap-step-1".to_string(),
            tool_server: "filesystem".to_string(),
            tool_name: "read_file".to_string(),
            action,
            decision: Some(Decision::Allow),
            receipt_kind: Default::default(),
            boundary_class: Default::default(),
            observation_outcome: None,
            tool_origin: Default::default(),
            redaction_mode: Default::default(),
            actor_chain: Vec::new(),
            content_hash: sha256_hex(b"content"),
            policy_hash: sha256_hex(b"policy"),
            evidence: Vec::new(),
            metadata: None,
            trust_level: TrustLevel::default(),
            tenant_id: None,
            signer: support::receipt_pin().id(),
            subject: None,
        },
        &signer,
    )?;
    Ok(ArenaReceipt {
        step_id: "step-1".to_string(),
        request_id: "arena-request-1".to_string(),
        verdict: ScenarioVerdict::Allow,
        reason: None,
        receipt,
    })
}
