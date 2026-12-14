use super::*;
use chio_core::crypto::Keypair;
use chio_core::receipt::{decision::ToolCallAction, kinds::RedactionMode};
use serde_json::json;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn receipt_key() -> Keypair {
    Keypair::from_seed(&[101; 32])
}

fn bootstrap(tool: &str) -> TestResult<ChioReceipt> {
    let action = ToolCallAction::from_parameters(json!({"runtime_id":"host-a"}))?;
    let body = ChioReceiptBody {
        id: String::new(),
        timestamp: 10,
        capability_id: "root-a".into(),
        tool_server: "chio-process-host".into(),
        tool_name: tool.into(),
        content_hash: action.parameter_hash.clone(),
        action,
        decision: None,
        receipt_kind: ReceiptKind::TraceObservation,
        boundary_class: BoundaryClass::DetectOnly,
        observation_outcome: Some(ObservationOutcome::Observed),
        tool_origin: ToolOrigin::ChioInternal,
        redaction_mode: RedactionMode::None,
        actor_chain: Vec::new(),
        policy_hash: "policy-a".into(),
        evidence: Vec::new(),
        metadata: None,
        trust_level: TrustLevel::Verified,
        tenant_id: Some("tenant-a".into()),
        signer: receipt_key().public_key().id(),
        subject: Some(Keypair::from_seed(&[102; 32]).public_key().id()),
    };
    let signer = RoleSigner::new(AuthorityRole::Receipt, Arc::new(receipt_key()));
    Ok(ChioReceipt::sign(body, &signer)?)
}

fn observation(bootstrap: &ChioReceipt, tool: &str, schema: &str) -> TestResult<ChioReceiptBody> {
    let mut body = bootstrap.body();
    body.id.clear();
    body.timestamp = 11;
    body.tool_name = tool.into();
    let mut parameters = json!({"schema":schema,"runtime_id":"host-a","bootstrap":bootstrap});
    if tool == "attest_completed_fanout" {
        parameters["authority"] = json!({"nowUnixMs": 11001});
    } else {
        parameters["observed_at_unix_ms"] = json!(11001);
    }
    body.action = ToolCallAction::from_parameters(parameters)?;
    body.content_hash.clone_from(&body.action.parameter_hash);
    Ok(body)
}

fn validate(body: &ChioReceiptBody) -> Result<(), CliError> {
    validate_observation(body, &receipt_key().public_key(), "host-a", "policy-a")
}

#[test]
fn evidence_is_limited_to_provisioned_host_observations() -> TestResult {
    let swarm = bootstrap("provision_swarm")?;
    let host = bootstrap("provision_process_host")?;
    for (tool, schema) in [
        ("attest_retained_call", "chio.process.call-observation.v1"),
        (
            "attest_retained_call",
            "chio.process.broker-call-observation.v1",
        ),
        ("attest_worker_outcomes", "chio.process.worker-outcomes.v1"),
        (
            "attest_completed_fanout",
            "chio.process.completed-fanout.v1",
        ),
    ] {
        validate(&observation(&swarm, tool, schema)?)?;
        let ordinary = observation(&host, tool, schema)?;
        assert_eq!(
            validate(&ordinary).is_ok(),
            schema == "chio.process.broker-call-observation.v1"
        );
    }
    assert!(validate(&observation(
        &swarm,
        "attest_worker_outcomes",
        "chio.process.call-observation.v1"
    )?)
    .is_err());
    Ok(())
}

#[test]
fn trace_identity_and_subject_cannot_be_rebound() -> TestResult {
    let body = observation(
        &bootstrap("provision_swarm")?,
        "attest_retained_call",
        "chio.process.call-observation.v1",
    )?;
    validate(&body)?;
    let mutations: &[fn(&mut ChioReceiptBody)] = &[
        |b| b.id = "signing-nonce".into(),
        |b| b.signer = Keypair::from_seed(&[103; 32]).public_key().id(),
        |b| b.subject = None,
        |b| b.subject = Some(b.signer),
        |b| b.tenant_id = None,
        |b| b.capability_id = "other".into(),
        |b| b.policy_hash = "other".into(),
        |b| b.metadata = Some(json!({"nonce":"replacement"})),
        |b| b.tool_server = "another-host".into(),
        |b| b.tool_name = "provision_swarm".into(),
        |b| b.receipt_kind = ReceiptKind::MediatedDecision,
        |b| b.boundary_class = BoundaryClass::Prevent,
        |b| b.observation_outcome = Some(ObservationOutcome::Dropped),
        |b| b.tool_origin = ToolOrigin::CallerExecuted,
        |b| b.trust_level = TrustLevel::Mediated,
        |b| b.timestamp += 1,
        |b| b.action.parameters["unexpected"] = json!(true),
        |b| b.content_hash.clear(),
    ];
    for (index, mutate) in mutations.iter().enumerate() {
        let mut changed = body.clone();
        mutate(&mut changed);
        assert!(validate(&changed).is_err(), "mutation {index}");
    }
    let pin = receipt_key().public_key();
    assert!(validate_observation(&body, &pin, "host-b", "policy-a").is_err());
    assert!(validate_observation(&body, &pin, "host-a", "policy-b").is_err());
    Ok(())
}

#[test]
fn signed_bootstrap_requires_the_original_id_signature_and_action_hash() -> TestResult {
    let original = bootstrap("provision_swarm")?;
    let pin = receipt_key().public_key();
    verify_receipt(&original, &pin)?;
    let mut forged = original.clone();
    forged.id = "0".repeat(64);
    let mut swapped = original.clone();
    swapped.signature = bootstrap("provision_process_host")?.signature;
    let signer = RoleSigner::new(AuthorityRole::Receipt, Arc::new(receipt_key()));
    let mut altered = original.body();
    altered.id.clear();
    altered.action.parameters["unexpected"] = json!(true);
    let wrong_hash = ChioReceipt::sign(altered, &signer)?;
    assert!(wrong_hash.verify_signature(&pin)?);
    for rejected in [forged, swapped, wrong_hash] {
        assert!(verify_receipt(&rejected, &pin).is_err());
        let body = observation(
            &rejected,
            "attest_worker_outcomes",
            "chio.process.worker-outcomes.v1",
        )?;
        assert!(validate(&body).is_err());
    }
    Ok(())
}

#[test]
fn an_enrolled_key_and_the_receipt_role_are_both_required() -> TestResult {
    let pin = receipt_key().public_key();
    let right = RoleSigner::new(AuthorityRole::Receipt, Arc::new(receipt_key()));
    require_signer(&right, &pin)?;
    let other = Keypair::from_seed(&[103; 32]).public_key();
    assert!(require_signer(&right, &other).is_err());
    let wrong = RoleSigner::new(AuthorityRole::Capability, Arc::new(receipt_key()));
    assert!(require_signer(&wrong, &pin).is_err());
    Ok(())
}
