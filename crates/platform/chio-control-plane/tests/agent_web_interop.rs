use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

use chio_control_plane::{
    agent_web::{
        agent_web_passport_scope_sha256, verify_agent_web_interop_with_trust,
        AgentWebInteropBundle, AgentWebInteropReport, AgentWebVerifierTrust,
        InMemoryAgentWebReplayStore,
    },
    transaction_passport::TransactionPassport,
};
use chio_core::Keypair;
use chio_test_support::prelude::*;
use serde_json::Value;

const STANDARD_WEBHOOKS_WEBHOOK_ID: &str = "msg_agent_web_001";
const STANDARD_WEBHOOKS_VERIFIER_SECRET: &[u8] =
    b"chio-agent-web-standard-webhooks-fixture-secret-v1";
const STANDARD_WEBHOOKS_VERIFIER_NOW: u64 = 1_770_508_860;
const STANDARD_WEBHOOKS_MAX_AGE_SECONDS: u64 = 300;
const TRANSACTION_PASSPORT_SIGNATURE_SEED: [u8; 32] = [7; 32];
const AGENT_WEB_RECEIPT_KERNEL_SIGNATURE_SEED: [u8; 32] = [18; 32];
const AGENT_WEB_PROOF_ENVELOPE_SCHEMA: &str = "chio.agent-web-proof-envelope.v1";

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .test_expect("workspace root resolves")
}

fn read_fixture_bytes(root: &Path, relative_path: &str) -> Vec<u8> {
    fs::read(root.join(relative_path)).test_expect("fixture artifact reads")
}

fn agent_web_fixture_bundle() -> AgentWebInteropBundle {
    let fixture_root =
        workspace_root().join("fixtures/proof-room/agent-web/valid-webhook-cloudevents");
    let passport_bytes = read_fixture_bytes(&fixture_root, "transaction-passport.json");
    let evidence_graph_bytes = read_fixture_bytes(&fixture_root, "evidence-graph.json");
    let verifier_policy_bytes = read_fixture_bytes(&fixture_root, "verifier-policy.json");
    let passport: TransactionPassport =
        serde_json::from_slice(&passport_bytes).test_expect("passport parses");

    let evidence_graph: Value =
        serde_json::from_slice(&evidence_graph_bytes).test_expect("evidence graph parses");
    let nodes = evidence_graph
        .get("nodes")
        .and_then(Value::as_array)
        .test_expect("evidence graph has nodes");
    let mut artifacts = BTreeMap::new();
    for node in nodes {
        let path = node
            .get("path")
            .and_then(Value::as_str)
            .test_expect("evidence graph node has path");
        artifacts.insert(path.to_string(), read_fixture_bytes(&fixture_root, path));
    }

    AgentWebInteropBundle {
        passport,
        evidence_graph_bytes,
        root_evidence_graph_bytes: None,
        verifier_policy_bytes,
        artifacts,
    }
}

fn agent_web_fixture_trust() -> AgentWebVerifierTrust {
    AgentWebVerifierTrust::new()
        .with_trusted_passport_signer_keys([transaction_passport_keypair().public_key()])
        .with_standard_webhooks_secret_for(
            STANDARD_WEBHOOKS_WEBHOOK_ID,
            STANDARD_WEBHOOKS_VERIFIER_SECRET.to_vec(),
        )
        .with_standard_webhooks_replay_window(
            STANDARD_WEBHOOKS_VERIFIER_NOW,
            STANDARD_WEBHOOKS_MAX_AGE_SECONDS,
        )
        .with_standard_webhooks_replay_store(Arc::new(InMemoryAgentWebReplayStore::new()))
        .with_trusted_receipt_kernel_keys([Keypair::from_seed(
            &AGENT_WEB_RECEIPT_KERNEL_SIGNATURE_SEED,
        )
        .public_key()])
}

fn transaction_passport_keypair() -> Keypair {
    Keypair::from_seed(&TRANSACTION_PASSPORT_SIGNATURE_SEED)
}

fn sign_transaction_passport(passport: &mut TransactionPassport) {
    let keypair = transaction_passport_keypair();
    passport.issuer = format!("did:chio:{}", keypair.public_key().id().to_hex());
    passport.signature =
        chio_control_plane::transaction_passport::sign_transaction_passport(passport, &keypair)
            .test_expect("transaction passport signs");
}

fn verify_agent_web_fixture(
    bundle: &AgentWebInteropBundle,
) -> Result<AgentWebInteropReport, chio_control_plane::transaction_passport::TransactionPassportError>
{
    verify_agent_web_interop_with_trust(bundle, &agent_web_fixture_trust())
}

fn mutate_agent_web_json_artifact(
    bundle: &mut AgentWebInteropBundle,
    relative_path: &str,
    mutate: impl FnOnce(&mut Value),
) -> String {
    let bytes = bundle
        .artifacts
        .get(relative_path)
        .test_expect("fixture artifact exists");
    let mut artifact: Value =
        serde_json::from_slice(bytes).test_expect("fixture artifact parses as JSON");
    mutate(&mut artifact);
    let updated_artifact =
        serde_json::to_vec(&artifact).test_expect("updated fixture artifact serializes");
    replace_agent_web_artifact(bundle, relative_path, updated_artifact)
}

fn replace_agent_web_artifact(
    bundle: &mut AgentWebInteropBundle,
    relative_path: &str,
    updated_artifact: Vec<u8>,
) -> String {
    let updated_digest = chio_core::sha256_hex(&updated_artifact);
    bundle
        .artifacts
        .insert(relative_path.to_string(), updated_artifact);
    let mut graph: Value =
        serde_json::from_slice(&bundle.evidence_graph_bytes).test_expect("evidence graph parses");
    let nodes = graph
        .get_mut("nodes")
        .and_then(Value::as_array_mut)
        .test_expect("evidence graph has mutable nodes");
    let node = nodes
        .iter_mut()
        .find(|node| node.get("path").and_then(Value::as_str) == Some(relative_path))
        .test_expect("evidence graph contains mutated artifact node");
    let previous_id = node
        .get("id")
        .and_then(Value::as_str)
        .test_expect("evidence graph node has id")
        .to_string();
    node["id"] = Value::String(updated_digest.clone());
    node["sha256"] = Value::String(updated_digest.clone());
    for edge in graph
        .get_mut("edges")
        .and_then(Value::as_array_mut)
        .test_expect("evidence graph has mutable edges")
    {
        if edge.get("from").and_then(Value::as_str) == Some(previous_id.as_str()) {
            edge["from"] = Value::String(updated_digest.clone());
        }
        if edge.get("to").and_then(Value::as_str) == Some(previous_id.as_str()) {
            edge["to"] = Value::String(updated_digest.clone());
        }
    }
    let updated_graph = serde_json::to_vec(&graph).test_expect("updated evidence graph serializes");
    bundle.passport.evidence_graph_sha256 = chio_core::sha256_hex(&updated_graph);
    bundle.evidence_graph_bytes = updated_graph;
    sign_transaction_passport(&mut bundle.passport);
    updated_digest
}

/// Re-sign the passport under the test key and re-scope every proof
/// envelope to it, so verification reaches the envelope itself.
fn rescope_agent_web_envelopes(bundle: &mut AgentWebInteropBundle) {
    sign_transaction_passport(&mut bundle.passport);
    let scope = agent_web_passport_scope_sha256(&bundle.passport)
        .test_expect("agent web passport scope digests");
    let envelope_paths = bundle
        .artifacts
        .iter()
        .filter(|(_, bytes)| {
            serde_json::from_slice::<Value>(bytes)
                .ok()
                .and_then(|value| value.get("schema").and_then(Value::as_str).map(str::to_owned))
                .as_deref()
                == Some(AGENT_WEB_PROOF_ENVELOPE_SCHEMA)
        })
        .map(|(path, _)| path.clone())
        .collect::<Vec<_>>();
    assert!(!envelope_paths.is_empty());
    for path in envelope_paths {
        mutate_agent_web_json_artifact(bundle, &path, |envelope| {
            envelope["agent_web_passport_scope_sha256"] = Value::String(scope.clone());
            let envelope_id = agent_web_envelope_id(envelope);
            envelope["envelope_id"] = Value::String(envelope_id);
        });
    }
}

fn agent_web_envelope_id(envelope: &Value) -> String {
    let object = envelope
        .as_object()
        .test_expect("agent web envelope is object");
    let mut payload = serde_json::Map::new();
    for field in [
        "schema",
        "transaction_passport_ref",
        "agent_web_passport_scope_sha256",
        "source_protocol",
        "source_protocol_version",
        "external_subject",
        "external_subject_path",
        "external_subject_digest",
        "external_subject_signature_ref",
        "projection_manifest_ref",
        "projection_manifest_sha256",
        "chio_claim_refs",
        "receipt_refs",
        "disclosure_capsule_refs",
        "settlement_refs",
        "risk_refs",
        "limitations",
    ] {
        let value = object
            .get(field)
            .test_expect("agent web envelope carries every id field");
        payload.insert(field.to_string(), value.clone());
    }
    let canonical = chio_core::canonical_json_bytes(&Value::Object(payload))
        .test_expect("agent web envelope canonicalizes");
    chio_core::sha256_hex(&canonical)
}

#[test]
fn control_plane_agent_web_refuses_retired_envelope_evidence() {
    let mut bundle = agent_web_fixture_bundle();
    rescope_agent_web_envelopes(&mut bundle);

    let error = verify_agent_web_fixture(&bundle)
        .test_expect_err("retired Agent Web proof envelopes must fail closed");

    assert!(
        error
            .to_string()
            .contains("chio.agent-web-proof-envelope.v1 is retired signed evidence (D2)"),
        "{error}"
    );
}

fn assert_agent_web_rejects_unsupported_source_protocol_version(
    manifest_path: &str,
    expected_message: &str,
) {
    assert_agent_web_rejects_unsupported_manifest_version(
        manifest_path,
        "future-unreviewed",
        expected_message,
    );
}

fn assert_agent_web_rejects_unsupported_manifest_version(
    manifest_path: &str,
    unsupported_version: &str,
    expected_message: &str,
) {
    let mut bundle = agent_web_fixture_bundle();
    mutate_agent_web_json_artifact(&mut bundle, manifest_path, |manifest| {
        manifest["source_version"] = Value::String(unsupported_version.to_string());
    });

    let error = verify_agent_web_fixture(&bundle)
        .test_expect_err("unsupported source protocol version must fail closed");

    let error_message = error.to_string();
    assert!(
        error_message.contains(expected_message),
        "expected error containing {expected_message:?}, got {error_message:?}"
    );
}

#[test]
fn agent_web_rejects_unsupported_payment_protocol_versions() {
    assert_agent_web_rejects_unsupported_source_protocol_version(
        "ap2-manifest.json",
        "unsupported AP2 source version",
    );
    assert_agent_web_rejects_unsupported_source_protocol_version(
        "x402-manifest.json",
        "unsupported x402 source version",
    );
}

#[test]
fn agent_web_rejects_unsupported_supply_chain_protocol_versions() {
    assert_agent_web_rejects_unsupported_source_protocol_version(
        "bbs-manifest.json",
        "unsupported BBS source version",
    );
    assert_agent_web_rejects_unsupported_source_protocol_version(
        "sd-jwt-vc-manifest.json",
        "unsupported SD-JWT VC source version",
    );
    assert_agent_web_rejects_unsupported_source_protocol_version(
        "sigstore-manifest.json",
        "unsupported Sigstore source version",
    );
    assert_agent_web_rejects_unsupported_source_protocol_version(
        "in-toto-manifest.json",
        "unsupported in-toto source version",
    );
    assert_agent_web_rejects_unsupported_source_protocol_version(
        "slsa-manifest.json",
        "unsupported SLSA source version",
    );
}

#[test]
fn agent_web_rejects_unsupported_core_protocol_versions() {
    assert_agent_web_rejects_unsupported_source_protocol_version(
        "mcp-manifest.json",
        "unsupported MCP source version",
    );
    assert_agent_web_rejects_unsupported_source_protocol_version(
        "a2a-manifest.json",
        "unsupported A2A source version",
    );
    assert_agent_web_rejects_unsupported_source_protocol_version(
        "acp-client-manifest.json",
        "unsupported ACP-Client source version",
    );
    assert_agent_web_rejects_unsupported_source_protocol_version(
        "ag-ui-manifest.json",
        "unsupported AG-UI source version",
    );
}

#[test]
fn agent_web_rejects_unsupported_operational_protocol_versions() {
    assert_agent_web_rejects_unsupported_source_protocol_version(
        "standard-webhooks-manifest.json",
        "unsupported Standard Webhooks source version",
    );
    assert_agent_web_rejects_unsupported_manifest_version(
        "cloudevents-manifest.json",
        "1.0-future",
        "unsupported CloudEvents source version",
    );
    assert_agent_web_rejects_unsupported_source_protocol_version(
        "acp-commerce-manifest.json",
        "unsupported ACP-Commerce source version",
    );
    assert_agent_web_rejects_unsupported_manifest_version(
        "browser-automation-manifest.json",
        "webdriver-bidi-future-unreviewed",
        "unsupported browser automation source version",
    );
    assert_agent_web_rejects_unsupported_manifest_version(
        "rpa-manifest.json",
        "uia-future-unreviewed",
        "unsupported RPA source version",
    );
}

#[test]
fn agent_web_rejects_graphql_http_without_authority_limitation() {
    let mut bundle = agent_web_fixture_bundle();
    mutate_agent_web_json_artifact(&mut bundle, "graphql-http-manifest.json", |manifest| {
        let unsupported_claims = manifest["unsupported_claims"]
            .as_array_mut()
            .test_expect("GraphQL manifest has unsupported claims");
        unsupported_claims.retain(|claim| {
            claim.as_str() != Some("claim.external.graphql_http_operation_is_chio_authority")
        });
    });

    let error = verify_agent_web_fixture(&bundle)
        .test_expect_err("GraphQL HTTP projection without authority limitation must fail closed");

    assert!(error.to_string().contains(
        "missing Agent Web unsupported authority limitation: claim.external.graphql_http_operation_is_chio_authority"
    ));
}

#[test]
fn agent_web_rejects_standard_webhooks_manifest_that_disables_required_signature() {
    let mut bundle = agent_web_fixture_bundle();
    mutate_agent_web_json_artifact(&mut bundle, "standard-webhooks-manifest.json", |manifest| {
        manifest["requires_external_signature"] = Value::Bool(false);
        manifest["signature_algorithm"] = Value::String("none".to_string());
    });

    let error = verify_agent_web_fixture(&bundle)
        .test_expect_err("Standard Webhooks manifest must declare its external signature");

    assert!(error
        .to_string()
        .contains("Standard Webhooks projection requires external signature"));
}
