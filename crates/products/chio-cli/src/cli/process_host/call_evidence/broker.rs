//! Verify a broker completion inside the original process-call observation.

use super::*;
use chio_secret_broker::kernel_admission::NativeBrokerCompletionEvidence;
use chio_secret_broker::protocol::{BrokerExecuteRequest, BrokerExecuteResponse};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Evidence {
    host_record: super::super::state::Record,
    capture: NativeBrokerCompletionEvidence,
    confinement: crate::mcp_cli::NativeLaunchEvidence,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keyring: Option<super::super::keyring::Evidence>,
}

fn response(value: &Value) -> Result<BrokerExecuteResponse, CliError> {
    require(
        value["verdict"] == "allow" && value["output"]["kind"] == "value",
        "broker observation requires a completed value response",
    )?;
    serde_json::from_value(value["output"]["value"].clone()).map_err(error)
}

pub(super) fn verify(
    evidence: &Evidence,
    call_evidence: &super::Evidence,
    call: &ChioReceipt,
    parent: &CapabilityToken,
    trusted: &super::super::state::Config,
    keylog_verifier: Option<&chio_keyring::SqlitePinnedKeyLogVerifier>,
) -> Result<(), CliError> {
    trusted.validate()?;
    let config = trusted
        .native_broker
        .as_ref()
        .ok_or_else(|| error("trusted host configuration has no broker route"))?;
    require(
        config.keyring.is_some() == evidence.keyring.is_some(),
        "governed parent evidence differs from the independently pinned host profile",
    )?;
    if let Some(keyring) = &evidence.keyring {
        keyring.verify(
            parent,
            keylog_verifier.ok_or_else(|| {
                error("governed parent requires an independently retained key-log verifier")
            })?,
        )?;
    }
    require(
        hash(&evidence.host_record.config)? == hash(trusted)?
            && call_evidence.bootstrap.action.parameters["record_sha256"]
                == hash(&evidence.host_record)?,
        "broker host configuration differs from external pins or provisioning",
    )?;
    let operation = call_evidence
        .operation
        .as_ref()
        .ok_or_else(|| error("missing broker operation"))?;
    let binding =
        AdmissionOperationBindingV1::from_persisted(operation.binding.clone()).map_err(error)?;
    let execute: BrokerExecuteRequest =
        serde_json::from_value(call_evidence.request["arguments"].clone()).map_err(error)?;
    let completed = response(&call_evidence.response)?;
    let route = config.route(&call.tool_server, &call.tool_name)?;
    let committed = operation
        .dispatch_commit
        .as_ref()
        .ok_or_else(|| error("missing original broker dispatch"))?;
    require(
        operation.state == AdmissionOperationState::Completed
            && execute.capability.body.parent_capability_id == parent.id
            && execute.capability.body.subject == parent.subject
            && execute.proof.body.authority_key == parent.subject
            && call.tool_server == route.quota.server_id
            && call.tool_name == route.quota.tool_name
            && execute.capability.body.provider_adapter_id == route.quota.provider_adapter_id
            && execute.capability.body.provider_adapter_version
                == route.quota.provider_adapter_version
            && evidence.capture.registration.revocation_authority_domain
                == route.revocation_authority_domain
            && completed.evidence.leader_epoch == committed.store_fence.owner_epoch,
        "broker completion differs from original process, provider or authority",
    )?;
    // Proof issuance is authenticated historical time. Current capability
    // expiry must not prevent verification of a completed original call.
    let issued = execute.proof.body.issued_at_unix_seconds;
    require(
        issued >= parent.issued_at
            && issued < parent.expires_at
            && issued <= completed.receipt.body.issued_at_unix_seconds,
        "broker proof time is outside parent authority or follows completion",
    )?;
    chio_secret_broker::capability::verify_capability(
        &execute.capability,
        &route.quota.issuer,
        &route.quota.audience,
        issued,
        true,
    )
    .map_err(error)?;
    chio_secret_broker::proof::verify_request_proof(
        &execute.proof,
        &execute.capability,
        &execute.request,
        issued,
        0,
    )
    .map_err(error)?;
    evidence
        .capture
        .verify(
            &binding,
            &execute,
            &completed,
            &route.broker_identity,
            call_evidence.observed_at_unix_ms,
        )
        .map_err(error)?;
    require(
        evidence.capture.invocation_quotas.iter().any(|quota| {
            matches!(
                quota.profile.as_str(),
                "chio.aggregate-capability-invocation.v1" | "chio.aggregate-family-invocation.v1"
            )
        }),
        "broker completion has no original aggregate quota participant",
    )?;

    let reference = &call
        .metadata
        .as_ref()
        .ok_or_else(|| error("missing call metadata"))?["native_launch"];
    let server = trusted
        .servers
        .iter()
        .find(|server| server.id == call.tool_server)
        .ok_or_else(|| error("missing selected broker server"))?;
    let manifest = evidence
        .host_record
        .manifests
        .iter()
        .find(|manifest| manifest.server_id == call.tool_server)
        .ok_or_else(|| error("missing selected broker manifest"))?;
    let signer = PublicKey::from_text(
        server
            .launch_policy_signer
            .as_deref()
            .ok_or_else(|| error("missing external launch signer"))?,
    )
    .map_err(error)?;
    let window = crate::mcp_cli::verify_broker_native_launch_evidence(
        &evidence.confinement,
        &server.id,
        &signer,
    )?;
    let enforcement = &evidence.confinement.enforcement;
    require(
        reference
            .as_object()
            .is_some_and(|fields| fields.len() == 2)
            && call.signer != enforcement.signer
            && reference["receipt_id"] == enforcement.id
            && reference["receipt_sha256"]
                == chio_core::receipt::receipt_body_ref(enforcement)
                    .map_err(error)?
                    .to_hex(),
        "broker cage receipt differs from the original call's prepared connection",
    )?;
    require(
        window.target_argv == server.command
            && hash(&window.manifest)? == hash(manifest)?
            && window.tools.contains(&call.tool_name)
            && completed.receipt.body.issued_at_unix_seconds >= window.started_at_unix_ms / 1000
            && completed.receipt.body.issued_at_unix_seconds <= window.exited_at_unix_ms / 1000
            && window.exited_at_unix_ms <= call_evidence.observed_at_unix_ms,
        "broker response is outside its original confined tool lifetime or manifest",
    )?;
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) fn export(
    host: &super::super::state::Host,
    call: &ChioReceipt,
    value: &Value,
    operation: &Operation,
    now: u64,
) -> Result<Evidence, CliError> {
    let completed = response(value)?;
    let capture = super::super::native_broker::completion_evidence(
        host,
        &call.tool_server,
        &call.tool_name,
        &operation.binding.operation_id,
        &completed,
        now,
    )?;
    let reference = &call
        .metadata
        .as_ref()
        .ok_or_else(|| error("missing original broker launch reference"))?["native_launch"];
    let id = reference["receipt_id"]
        .as_str()
        .ok_or_else(|| error("missing original broker launch ID"))?;
    let server = host
        .record
        .config
        .servers
        .iter()
        .find(|server| server.id == call.tool_server)
        .ok_or_else(|| error("missing broker route"))?;
    let signer = PublicKey::from_text(
        server
            .launch_policy_signer
            .as_deref()
            .ok_or_else(|| error("missing broker launch signer"))?,
    )
    .map_err(error)?;
    let mut launches = crate::mcp_cli::export_broker_native_launch_evidence(
        server
            .launch_policy
            .as_deref()
            .ok_or_else(|| error("missing broker launch policy"))?,
        &server.id,
        &signer,
        &BTreeSet::from([id.to_string()]),
    )?;
    let confinement = launches
        .remove(id)
        .ok_or_else(|| error("missing original broker confinement"))?;
    Ok(Evidence {
        host_record: host.record.clone(),
        capture,
        confinement,
        keyring: host
            .keyring
            .as_ref()
            .map(|keyring| {
                let process = host.runtime.process("root").map_err(error)?;
                keyring.evidence(&process.capability)
            })
            .transpose()?,
    })
}
