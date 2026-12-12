//! Shared evidence fixture with an independently selected signer.

use super::*;

pub(super) fn mercury_receipt_with_ts(
    id: &str,
    capability_id: &str,
    timestamp: u64,
    keypair: &Keypair,
) -> ChioReceipt {
    let mut mercury_metadata = sample_mercury_receipt_metadata();
    mercury_metadata.bundle_refs =
        vec![
            MercuryBundleReference::from_manifest(&sample_mercury_bundle_manifest())
                .expect("bundle reference"),
        ];
    let metadata = mercury_metadata
        .into_receipt_metadata_value()
        .expect("mercury metadata value");
    ChioReceipt::sign(
        ChioReceiptBody {
            id: id.to_string(),
            timestamp,
            capability_id: capability_id.to_string(),
            tool_server: "mercury".to_string(),
            tool_name: "release_control".to_string(),
            action: ToolCallAction::from_parameters(serde_json::json!({
                "workflowId": mercury_metadata.business_ids.workflow_id,
                "eventId": mercury_metadata.chronology.event_id,
                "decisionType": mercury_metadata.decision_context.decision_type.as_str(),
                "stage": mercury_metadata.chronology.stage,
                "toolName": "release_control",
            }))
            .expect("action"),
            decision: Some(Decision::Allow),
            receipt_kind: Default::default(),
            boundary_class: Default::default(),
            observation_outcome: None,
            tool_origin: Default::default(),
            redaction_mode: Default::default(),
            actor_chain: Vec::new(),
            content_hash: "content-1".to_string(),
            policy_hash: "policy-1".to_string(),
            evidence: Vec::new(),
            metadata: Some(metadata),
            trust_level: chio_core::receipt::kinds::TrustLevel::default(),
            tenant_id: None,
            kernel_key: keypair.public_key(),
            bbs_projection_version: None,
        },
        keypair,
    )
    .expect("sign mercury receipt")
}

pub(super) fn export_fixture_package(receipt_db_path: &Path, output_dir: &Path) {
    evidence_export::cmd_evidence_export(
        output_dir,
        None,
        None,
        None,
        None,
        None,
        true,
        None,
        None,
        &evidence_export::TrustedFederationPolicyKeys::default(),
        false,
        Some(receipt_db_path),
        None,
        None,
        &Keypair::from_seed(&[58; 32]),
    )
    .expect("export evidence fixture package");
}

/// A `chio.verifier-trust.v1` file pinning `key` as the only kernel key.
pub(super) fn kernel_trust_file(key: &chio_core::crypto::PublicKey) -> PathBuf {
    let path = unique_path("chio-mercury-verifier-trust", ".json");
    let trust = serde_json::json!({
        "schema": "chio.verifier-trust.v1",
        "kernel_keys": [key.to_hex()],
        "exchange_keys": [],
        "root_policy_keys": [],
    });
    fs::write(
        &path,
        serde_json::to_vec(&trust).expect("encode trust file"),
    )
    .expect("write trust file");
    path
}
