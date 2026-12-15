use chio_core::receipt::decision::ToolCallAction;
use chio_kernel::admission_operation::{AdmissionIdentifier, AdmissionOperationStore};
use chio_kernel::receipt_store::ReceiptStore;

use super::super::state::{write_secret, Host, HostReceiptSigner, MAX_CONFIG_BYTES};
use super::*;

pub(crate) fn export(
    state: &Path,
    request: &Path,
    context: &Path,
    response: &Path,
    output: &Path,
    receipt_trust: &chio_kernel::receipt_store::ReceiptTrustSource,
    kernel_roles: &crate::KernelRoleSeedFiles,
) -> Result<(), CliError> {
    let request: Value = crate::process_response_verify::read_document(request)?;
    let context: Value = crate::process_response_verify::read_document(context)?;
    let response: Value = crate::process_response_verify::read_document(response)?;
    let host = Host::open(state, false, receipt_trust, kernel_roles)?;
    let signer = host.receipt_signer()?;
    host.checkpoint_receipts()?;
    let now = host
        .kernel
        .authority_clock_reading()
        .map_err(error)?
        .unix_millis()
        .get();
    let source = ObservationSource::load(
        &host,
        &signer,
        now,
        host.record.config.native_broker.is_some(),
    )?;
    let signed = observe(&source, request, context, response)?;
    let bytes = canonical_json_bytes(&signed).map_err(error)?;
    require(bytes.len() as u64 <= LIMIT, "call evidence exceeds 32 MiB")?;
    publish(&signer, output, &bytes)?;
    println!(
        "{}",
        json!({"artifact": output, "receipt_id": signed.id, "request_id": signed.action.parameters["response"]["request_id"], "m5_acceptance_complete": false})
    );
    Ok(())
}

pub(super) fn publish(
    signer: &HostReceiptSigner,
    output: &Path,
    bytes: &[u8],
) -> Result<(), CliError> {
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let directory = chio_control_plane::prepare_private_directory(parent)?;
    let name = output
        .file_name()
        .ok_or_else(|| error("artifact needs a file name"))?;
    // The only operation under the publication guard is the synchronous write.
    let _publication = signer.hold_current()?;
    write_secret(&directory, name, bytes)
}

/// All observations in one export use the same authenticated provisioning
/// document, stopped host and independently selected Receipt authority.
pub(super) struct ObservationSource<'a> {
    host: &'a Host,
    signer: &'a HostReceiptSigner,
    bootstrap: ChioReceipt,
    now: u64,
}

impl<'a> ObservationSource<'a> {
    pub(super) fn load(
        host: &'a Host,
        signer: &'a HostReceiptSigner,
        now: u64,
        allow_process_host: bool,
    ) -> Result<Self, CliError> {
        signer.require_current()?;
        let directory = host.lease.directory.path();
        let swarm = directory.join("swarm-bootstrap.json");
        let (path, tool) = if allow_process_host && !swarm.try_exists()? {
            (
                directory.join("process-bootstrap.json"),
                "provision_process_host",
            )
        } else {
            (swarm, "provision_swarm")
        };
        let bytes = crate::input::read_regular(&path, MAX_CONFIG_BYTES as usize)?;
        let bootstrap = crate::receipt_verify::verify_original_receipt(
            std::str::from_utf8(&bytes).map_err(error)?,
            signer.pin(),
        )?;
        observation(&bootstrap, tool)?;
        let parameters = &bootstrap.action.parameters;
        require(
            parameters["runtime_id"] == host.runtime.runtime_id()
                && parameters["record_sha256"] == hash(&host.record)?
                && parameters["capabilities"]["root"]["id"] == bootstrap.capability_id
                && bootstrap.policy_hash == host.record.runtime_policy_hash
                && now > 0
                && now < (1_u64 << 53)
                && bootstrap.timestamp <= now / 1000,
            "bootstrap differs from the retained process host",
        )?;
        signer.require_current()?;
        Ok(Self {
            host,
            signer,
            bootstrap,
            now,
        })
    }

    pub(super) fn into_bootstrap(self) -> ChioReceipt {
        self.bootstrap
    }
}

pub(super) fn sign_observation(
    signer: &HostReceiptSigner,
    bootstrap: &ChioReceipt,
    now: u64,
    tool: &str,
    parameters: Value,
) -> Result<ChioReceipt, CliError> {
    let mut body = bootstrap.body();
    // Only the new observation gets a fresh content ID. A stored receipt ID
    // must never become the nonce of this signature or any verification.
    body.id.clear();
    body.timestamp = now / 1000;
    body.tool_name = tool.into();
    body.content_hash = hash(&parameters)?;
    body.action = ToolCallAction::from_parameters(parameters).map_err(error)?;
    let expected_id = chio_core::receipt::body::chio_receipt_id(&body).map_err(error)?;
    signer.require_current()?;
    let signed = signer.sign_evidence(body)?;
    require(
        signed.id == expected_id
            && signed.signer == signer.pin().id()
            && signed.subject == bootstrap.subject
            && signed.tenant_id == bootstrap.tenant_id
            && signed.metadata == bootstrap.metadata,
        "signed observation differs from the verified provisioning body",
    )?;
    signer.require_current()?;
    Ok(signed)
}

/// Read the same anchored state under the caller's existing stopped-host lease.
pub(super) fn observe(
    source: &ObservationSource<'_>,
    request: Value,
    context: Value,
    response: Value,
) -> Result<ChioReceipt, CliError> {
    let host = source.host;
    let now = source.now;
    let key = source.signer.pin();
    source.signer.require_current()?;
    let call = crate::process_response_verify::verify_values(&request, &context, &response, key)?;
    require(
        context["runtime_id"] == host.runtime.runtime_id(),
        "call belongs to another runtime",
    )?;
    let process = context["process_id"]
        .as_str()
        .ok_or_else(|| error("missing process"))?;
    let cap = host.runtime.process(process).map_err(error)?.capability;
    require(
        source.bootstrap.action.parameters["capabilities"][process]
            == serde_json::to_value(&cap).map_err(error)?
            && context["capability_id"] == cap.id,
        "issued capability differs from provisioning",
    )?;
    // A refusal before capability verification has no authenticated subject.
    // Preserve that absence without attributing the call to the claimed key.
    require(
        match call.subject {
            Some(subject) => subject == cap.subject,
            None => matches!(call.decision, Some(Decision::Deny { .. })),
        },
        "call subject differs from the retained process",
    )?;
    require(
        call.timestamp >= source.bootstrap.timestamp && call.timestamp <= now / 1000,
        "call receipt is outside observation interval",
    )?;
    let request_id = AdmissionIdentifier::try_new(
        "request_id",
        response["request_id"]
            .as_str()
            .ok_or_else(|| error("missing request ID"))?,
    )
    .map_err(error)?;
    let (store, fence) = host
        .authority
        .local_runtime_participant()
        .ok_or_else(|| error("missing local custody authority"))?;
    let retained = store
        .load_unambiguous_retained_tool_request(&request_id, &fence, now)
        .map_err(error)?;
    let operation = if let Some((operation, private_request)) = retained {
        // Validate through the anchored private store. Never export these request bytes.
        private_request
            .validate_binding(operation.binding())
            .map_err(error)?;
        let original = private_request.request_for_revalidation();
        private_request
            .validate_request_material(original)
            .map_err(error)?;
        require(
            original.request_id == request_id.as_str()
                && hash(&original.capability)? == hash(&cap)?
                && original.server_id == request["server_id"]
                && original.tool_name == request["tool_name"]
                && original.arguments == request["arguments"],
            "private retained request differs from caller evidence",
        )?;
        let intent_hash = original
            .governed_intent
            .as_ref()
            .map(|intent| intent.binding_hash())
            .transpose()
            .map_err(error)?;
        require(
            call.metadata
                .as_ref()
                .ok_or_else(|| error("missing call metadata"))?["governed_transaction"]
                ["intent_hash"]
                == serde_json::to_value(intent_hash).map_err(error)?,
            "governed intent differs from retained request",
        )?;
        let (current, history) = store
            .load_runtime_participant_evidence(operation.binding().operation_id(), &fence, now)
            .map_err(error)?
            .ok_or_else(|| error("retained operation disappeared"))?;
        require(
            current.to_persisted() == operation.to_persisted(),
            "operation changed during observation",
        )?;
        if matches!(
            operation.state(),
            AdmissionOperationState::CompensatedBeforeDispatch
                | AdmissionOperationState::OutcomeUnknownAfterDispatch
        ) {
            let Some(AdmissionTerminalReplay::Receipt { receipt_id, .. }) =
                operation.terminal_replay()
            else {
                return Err(error(
                    "retained operation lacks its actual terminal receipt",
                ));
            };
            let retained_receipt = store
                .load_chio_receipt(receipt_id.as_str())
                .map_err(error)?
                .ok_or_else(|| error("retained operation lacks its actual terminal receipt"))?;
            receipt(&retained_receipt, key)?;
            require(
                receipt_id.as_str() == call.id
                    && canonical_json_bytes(&retained_receipt).map_err(error)?
                        == canonical_json_bytes(&call).map_err(error)?,
                "retained operation differs from its actual terminal receipt",
            )?;
        }
        Some(Operation {
            binding: operation.binding().to_persisted(),
            state: operation.state(),
            version: operation.version(),
            dispatch_state: operation.dispatch_state(),
            dispatch_commit: operation.dispatch_commit().cloned(),
            terminal_replay: operation.terminal_replay().cloned(),
            execution_nonce_issuance_digest: operation.execution_nonce_issuance_digest().cloned(),
            history,
        })
    } else {
        None
    };
    let nonce = super::super::nonce_evidence::export(
        host,
        &call,
        operation
            .as_ref()
            .map(|operation| &operation.binding.operation_id),
        now,
    )?;
    let broker = if host.record.config.native_broker.is_some() {
        Some(super::broker::export(
            host,
            &call,
            &response,
            operation
                .as_ref()
                .ok_or_else(|| error("broker response has no retained operation"))?,
            now,
        )?)
    } else {
        None
    };
    let evidence = Evidence {
        schema: if broker.is_some() {
            BROKER_SCHEMA
        } else {
            SCHEMA
        }
        .into(),
        runtime_id: host.runtime.runtime_id().into(),
        observed_at_unix_ms: now,
        bootstrap: source.bootstrap.clone(),
        request,
        context,
        response,
        operation,
        nonce,
        receipt_log: super::super::receipt_evidence::export(host, &call, now)?,
        broker,
    };
    let parameters = serde_json::to_value(&evidence).map_err(error)?;
    let signed = sign_observation(
        source.signer,
        &evidence.bootstrap,
        now,
        "attest_retained_call",
        parameters,
    )?;
    let snapshot = host.kernel.authority_snapshot();
    verify_with_broker_config(
        &signed,
        &evidence,
        &host.evidence_keys()?,
        super::super::nonce_evidence::NonceTrust::Live(&snapshot),
        host.runtime.runtime_id(),
        Some(&host.record.config),
        None,
    )?;
    source.signer.require_current()?;
    Ok(signed)
}
