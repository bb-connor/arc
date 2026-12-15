use std::sync::Arc;

use chio_core::crypto::{AuthorityRole, KeySet};
use chio_kernel::{ChioKernel, ToolCallRequest as KernelToolCallRequest};

use crate::keys::{owned, public_key, LoopbackStepKeys};
use crate::runtime_loopback_capability_window;
use crate::scenario::RuntimeLoopbackStep;
use crate::treaty::insert_runtime_loopback_treaty_context;
use crate::RuntimeLoopbackError;

pub(crate) struct RuntimeLoopbackExecution {
    pub(crate) accepted: bool,
    pub(crate) failure_code: Option<String>,
    pub(crate) receipt: chio_core::receipt::body::ChioReceipt,
}

struct RuntimeLoopbackToolServer {
    id: String,
    tool_name: String,
    step_index: usize,
}

#[async_trait::async_trait]
impl chio_kernel::ToolServerConnection for RuntimeLoopbackToolServer {
    fn server_id(&self) -> &str {
        &self.id
    }

    fn tool_names(&self) -> Vec<String> {
        vec![self.tool_name.clone()]
    }

    async fn invoke(
        &self,
        tool_name: &str,
        arguments: serde_json::Value,
        _nested_flow_bridge: Option<&mut dyn chio_kernel::NestedFlowBridge>,
    ) -> Result<serde_json::Value, chio_kernel::KernelError> {
        if tool_name != self.tool_name {
            return Err(chio_kernel::KernelError::ToolServerError(format!(
                "runtime loopback tool {tool_name} is not registered on {}",
                self.id
            )));
        }
        Ok(serde_json::json!({
            "stepIndex": self.step_index,
            "serverId": self.id,
            "toolName": tool_name,
            "arguments": arguments,
            "runtimeReceiptSource": "chio_kernel_live_loopback"
        }))
    }
}

/// The capability the step's own Capability slot issues to the run's
/// generated subject, with the scope hash the kernel pins as its trust root.
fn runtime_loopback_capability(
    keys: &LoopbackStepKeys,
    capability_id: &str,
    server_id: &str,
    tool_name: &str,
    now_unix_ms: u64,
) -> Result<
    (
        chio_core::capability::token::CapabilityToken,
        chio_core::capability::attenuation::ScopeHash,
    ),
    RuntimeLoopbackError,
> {
    let (issued_at, expires_at) = runtime_loopback_capability_window(now_unix_ms);
    let scope = chio_core::capability::scope::ChioScope {
        grants: vec![chio_core::capability::scope::ToolGrant {
            server_id: server_id.to_string(),
            tool_name: tool_name.to_string(),
            operations: vec![chio_core::capability::scope::Operation::Invoke],
            constraints: Vec::new(),
            max_invocations: None,
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }],
        ..Default::default()
    };
    let root = chio_core::capability::attenuation::scope_hash(&scope).map_err(|error| {
        RuntimeLoopbackError::message(format!("Chio runtime loopback capability scope: {error}"))
    })?;
    let body = chio_core::capability::token::CapabilityTokenBody {
        id: capability_id.to_string(),
        issuer: public_key(&keys.capability)?.id(),
        subject: keys.agent.id(),
        scope,
        issued_at,
        expires_at,
        delegation_chain: Vec::new(),
        aggregate_invocation_budget: None,
    };
    let token = chio_core::capability::token::CapabilityToken::sign(body, &keys.capability)
        .map_err(|error| {
            RuntimeLoopbackError::message(format!(
                "Chio runtime loopback capability signing: {error}"
            ))
        })?;
    Ok((token, root))
}

pub(crate) fn runtime_loopback_policy_summary(
    step: &RuntimeLoopbackStep,
) -> chio_federation::bilateral_dsse::PolicyEvaluationSummary {
    let policy_version = "chio-ladder-v1".to_string();
    chio_federation::bilateral_dsse::PolicyEvaluationSummary {
        server_a_verdict: chio_federation::bilateral_dsse::PolicyVerdict {
            verdict: "allow".to_string(),
            policy_id: format!("buyer-policy:{}", step.request.tool_name),
            policy_version: policy_version.clone(),
            rationale_code: Some("lease-bound".to_string()),
        },
        server_b_verdict: chio_federation::bilateral_dsse::PolicyVerdict {
            verdict: "allow".to_string(),
            policy_id: format!(
                "{}-policy:{}",
                step.request.host_kernel_id, step.request.tool_name
            ),
            policy_version,
            rationale_code: Some("manifest-bound".to_string()),
        },
        joint_disposition: Some("allow".to_string()),
    }
}

fn runtime_loopback_vendor_id(step: &RuntimeLoopbackStep) -> Result<String, RuntimeLoopbackError> {
    let host_kernel_id = step.request.host_kernel_id.trim();
    if host_kernel_id.is_empty() || host_kernel_id != step.request.host_kernel_id {
        return Err(RuntimeLoopbackError::message(format!(
            "Chio runtime loopback host kernel id {:?} cannot derive vendor id",
            step.request.host_kernel_id
        )));
    }

    Ok(host_kernel_id
        .strip_prefix("did:chio:")
        .unwrap_or(host_kernel_id)
        .to_string())
}

fn runtime_loopback_receipt_metadata(
    step: &RuntimeLoopbackStep,
) -> Result<serde_json::Value, RuntimeLoopbackError> {
    Ok(serde_json::json!({
        "workflow_id": step.admission_bundle.workflow_id.clone(),
        "vendor_id": runtime_loopback_vendor_id(step)?,
    }))
}

type RuntimeLoopbackTrustInputs = (
    chio_runtime_core::SignedRuntimeVerifierTrustBundle,
    Vec<chio_runtime_core::RuntimeTrustedVerifierKey>,
);

/// The runtime verifier trust bundle, signed by the run's OperatorConfig
/// authority, and the verifier key pin that admits it.
pub(crate) fn runtime_loopback_trust_inputs(
    step: &RuntimeLoopbackStep,
    keys: &LoopbackStepKeys,
) -> Result<RuntimeLoopbackTrustInputs, RuntimeLoopbackError> {
    let verifier_id = step.admission_profile.verifier_id.clone();
    let key_id = "verifier-key-1".to_string();
    let issued_at_unix_ms = step.admission_profile.issued_at_unix_ms;
    let expires_at_unix_ms = step.admission_profile.expires_at_unix_ms;
    let trusted_keys = vec![chio_runtime_core::RuntimeTrustedVerifierKey {
        verifier_id: verifier_id.clone(),
        key_id: key_id.clone(),
        public_key: public_key(&keys.operator)?,
        valid_from_unix_ms: issued_at_unix_ms,
        valid_until_unix_ms: expires_at_unix_ms,
        status: "active".to_string(),
    }];
    let trust_body = chio_runtime_core::RuntimeVerifierTrustBundle {
        schema: chio_runtime_core::CHIO_RUNTIME_VERIFIER_TRUST_BUNDLE_SCHEMA.to_string(),
        verifier_id: verifier_id.clone(),
        key_id: key_id.clone(),
        version: 1,
        previous_hash_sha256: None,
        trust_bundle_sha256: step.admission_bundle.trust_bundle_sha256.clone(),
        verification_context_sha256: step.admission_bundle.verification_context_sha256.clone(),
        revocation_checkpoint_sha256: "d".repeat(64),
        revocation_authority_roots: vec!["did:chio:revocation-authority".to_string()],
        issued_at_unix_ms,
        expires_at_unix_ms,
    };
    let signed_trust =
        chio_core::receipt::lineage::SignedExportEnvelope::sign(trust_body, &keys.operator)
            .map_err(|error| {
                RuntimeLoopbackError::message(format!(
                    "Chio runtime loopback trust signing: {error}"
                ))
            })?;
    Ok((signed_trust, trusted_keys))
}

/// The host kernel's authority slots. Federated steps enroll the origin
/// kernel's identity and DSSE keys and pin both as verify-only keys.
fn runtime_loopback_kernel_config(
    step: &RuntimeLoopbackStep,
    step_index: usize,
    keys: &LoopbackStepKeys,
    capability_root: chio_core::capability::attenuation::ScopeHash,
) -> Result<chio_kernel::KernelConfig, RuntimeLoopbackError> {
    let refused = |error: chio_kernel::KernelAuthoritiesError| {
        RuntimeLoopbackError::message(format!("Chio runtime loopback kernel authorities: {error}"))
    };
    let mut authorities = chio_kernel::KernelAuthorities::new(
        chio_kernel::KernelAuthoritiesSpec {
            receipt: owned(&keys.vendor_receipt),
            dispatch: owned(&keys.dispatch),
            capability: owned(&keys.capability),
            checkpoint: Some(owned(&keys.checkpoint)),
            finding_pool: None,
            exempt_dsse: Some(owned(&keys.vendor_dsse)),
        },
        chio_kernel::AuthorityProfile::CheckpointingFederated,
    )
    .map_err(refused)?;
    let mut verify_only_keys = std::collections::BTreeMap::new();
    if let Some(origin_kernel_id) = step.request.origin_kernel_id.as_deref() {
        let identity = public_key(&keys.buyer_identity)?;
        let dsse = public_key(&keys.buyer_dsse)?;
        authorities = authorities
            .with_federation_peer(origin_kernel_id.to_string(), identity.clone(), dsse.clone())
            .map_err(refused)?;
        for (role, key) in [
            (AuthorityRole::FederationIdentity, identity),
            (AuthorityRole::ExemptDsse, dsse),
        ] {
            let pinned = KeySet::from_untrusted_keys([key]).map_err(|error| {
                RuntimeLoopbackError::message(format!(
                    "Chio runtime loopback {role:?} pin: {error}"
                ))
            })?;
            verify_only_keys.insert(role, pinned);
        }
    }
    let issuer = public_key(&keys.capability)?.id();
    Ok(chio_kernel::KernelConfig {
        authorities: Arc::new(authorities),
        verify_only_keys,
        capability_issuers: KeySet::default(),
        capability_trust_roots: [(issuer, capability_root)].into(),
        max_delegation_depth: 5,
        policy_hash: chio_core::sha256_hex(
            format!("runtime-loopback:{step_index}:policy").as_bytes(),
        ),
        allow_sampling: false,
        allow_sampling_tool_use: false,
        allow_elicitation: false,
        max_stream_duration_secs: chio_kernel::DEFAULT_MAX_STREAM_DURATION_SECS,
        max_stream_total_bytes: chio_kernel::DEFAULT_MAX_STREAM_TOTAL_BYTES,
        require_web3_evidence: false,
        checkpoint_batch_size: chio_kernel::DEFAULT_CHECKPOINT_BATCH_SIZE,
        retention_config: None,
        memory_budget: chio_kernel::MemoryBudgetConfig::defaults(),
        deadlines: chio_kernel::HotPathDeadlineConfig::default(),
        allow_ephemeral_receipt_log: false,
        allow_ephemeral_revocation_store: false,
    })
}

/// Pin the origin kernel through a FederationIdentity handshake and install
/// the in-process co-signer that holds the buyer's DSSE key.
fn pin_runtime_loopback_origin(
    kernel: ChioKernel,
    step: &RuntimeLoopbackStep,
    step_index: usize,
    origin_kernel_id: &str,
    keys: &LoopbackStepKeys,
    now_secs: u64,
) -> Result<ChioKernel, RuntimeLoopbackError> {
    let trust = chio_federation::trust_establishment::KernelTrustExchange::new_with_backend(
        &step.request.host_kernel_id,
        Box::new(owned(&keys.vendor_identity)),
    )
    .with_trusted_peer(origin_kernel_id, public_key(&keys.buyer_identity)?);
    let envelope = chio_federation::trust_establishment::PeerHandshakeEnvelope::sign_with_backend(
        origin_kernel_id,
        &step.request.host_kernel_id,
        &format!("loopback-origin-nonce-{step_index}"),
        now_secs,
        chio_federation::trust_establishment::ConformanceTier::Bronze,
        &keys.buyer_identity,
    )
    .map_err(|error| {
        RuntimeLoopbackError::message(format!(
            "Chio runtime loopback peer handshake signing: {error}"
        ))
    })?;
    let peer = trust
        .accept_envelope(&envelope, origin_kernel_id, now_secs)
        .map_err(|error| {
            RuntimeLoopbackError::message(format!("Chio runtime loopback peer pinning: {error}"))
        })?;
    let mut kernel = kernel.with_federation_peers(vec![peer]);
    let cosigner = chio_federation::bilateral::InProcessCoSigner::new(
        origin_kernel_id,
        owned(&keys.buyer_dsse),
        public_key(&keys.vendor_dsse)?,
        public_key(&keys.vendor_receipt)?,
    )
    .map_err(|error| {
        RuntimeLoopbackError::message(format!("Chio runtime loopback co-signer: {error}"))
    })?;
    kernel.set_federation_cosigner(Arc::new(cosigner));
    Ok(kernel)
}

/// The durable stores one loopback step admits against.
pub(crate) struct LoopbackStores<'a> {
    pub(crate) authority: &'a chio_store_sqlite::SqliteAuthorityStore,
    pub(crate) receipt_store: &'a std::sync::Arc<chio_store_sqlite::SqliteReceiptStore>,
    /// The run's custody of retained originals, shared by every step.
    pub(crate) origins: &'a std::sync::Arc<chio_kernel::admission_operation::RetainedToolOrigins>,
}

pub(crate) fn execute_runtime_loopback_step(
    step_index: usize,
    step: &RuntimeLoopbackStep,
    keys: &LoopbackStepKeys,
    arguments: serde_json::Value,
    stores: &LoopbackStores<'_>,
    now_unix_ms: u64,
    out_dir: &std::path::Path,
) -> Result<RuntimeLoopbackExecution, RuntimeLoopbackError> {
    let authority = stores.authority;
    let receipt_store = stores.receipt_store;
    let (expected_kernel_id, expected_server_id, expected_tool_name) =
        chio_attest_loopback::runtime_vendor_binding(step_index).map_err(|error| {
            RuntimeLoopbackError::message(format!("Chio runtime loopback vendor binding: {error}"))
        })?;
    if step.request.server_id != expected_server_id || step.request.tool_name != expected_tool_name
    {
        return Err(RuntimeLoopbackError::message(format!(
            "Chio runtime loopback step {} targets {}:{} but expected {}:{}",
            step_index,
            step.request.server_id,
            step.request.tool_name,
            expected_server_id,
            expected_tool_name
        )));
    }
    if step.request.host_kernel_id != expected_kernel_id {
        return Err(RuntimeLoopbackError::message(format!(
            "Chio runtime loopback step {} host kernel {} does not match {}",
            step_index, step.request.host_kernel_id, expected_kernel_id
        )));
    }
    let actual_args_sha256 = chio_runtime_core::tool_args_sha256(&arguments).map_err(|error| {
        RuntimeLoopbackError::message(format!(
            "Chio runtime loopback argument hash for step {}: {error}",
            step_index
        ))
    })?;
    if actual_args_sha256 != step.request.tool_args_sha256 {
        return Err(RuntimeLoopbackError::message(format!(
            "Chio runtime loopback step {} arguments hash {} does not match request {}",
            step_index, actual_args_sha256, step.request.tool_args_sha256
        )));
    }
    let (capability, capability_root) = runtime_loopback_capability(
        keys,
        &step.request.capability_id,
        &step.request.server_id,
        &step.request.tool_name,
        now_unix_ms,
    )?;
    let config = runtime_loopback_kernel_config(step, step_index, keys, capability_root)?;
    // The loopback's admission, federation and evidence use the same instant.
    let mut kernel = ChioKernel::new_with_clock(
        config,
        Arc::new(chio_security_types::clock::FixedClock::from_millis(
            now_unix_ms,
        )),
    )
    .map_err(|error| {
        RuntimeLoopbackError::message(format!("Chio runtime loopback kernel build: {error}"))
    })?;
    kernel.set_federation_local_kernel_id(step.request.host_kernel_id.clone());
    let fence = authority.mutation_fence();
    let admission_store = Arc::new(authority.admission_operation_store());
    let outcome_store = Arc::new(authority.tool_outcome_store());
    kernel
        .set_receipt_store_handle(receipt_store.clone())
        .map_err(|error| {
            RuntimeLoopbackError::message(format!(
                "Chio runtime loopback receipt store install: {error}"
            ))
        })?;
    // The run's custody holds the originals the kernel retains during admission.
    kernel
        .set_durable_admission_store(
            admission_store.clone(),
            outcome_store,
            fence.clone(),
            stores.origins.clone(),
            stores.origins.clone(),
        )
        .map_err(|error| {
            RuntimeLoopbackError::message(format!(
                "Chio runtime loopback admission store install: {error}"
            ))
        })?;
    kernel
        .reconcile_durable_admission_receipt_projections()
        .map_err(|error| {
            RuntimeLoopbackError::message(format!(
                "Chio runtime loopback admission receipt reconciliation: {error}"
            ))
        })?;
    kernel.set_revocation_store(Box::new(authority.revocation_store()));
    if let Some(origin_kernel_id) = step.request.origin_kernel_id.as_deref() {
        kernel = pin_runtime_loopback_origin(
            kernel,
            step,
            step_index,
            origin_kernel_id,
            keys,
            now_unix_ms / 1000,
        )?;
    }
    let hook_store = chio_runtime_core::SqliteRuntimeOrchestrationStore::open_with_clock(
        out_dir.join(format!("runtime-source-{step_index}.sqlite")),
        Arc::new(chio_security_types::clock::FixedClock::from_millis(
            now_unix_ms,
        )),
    )
    .map_err(|error| RuntimeLoopbackError::message(format!("Chio runtime source open: {error}")))?;
    let source_id = chio_kernel::admission_operation::AdmissionIdentifier::try_new(
        "source_id",
        format!("runtime-loopback-source-{step_index}"),
    )
    .map_err(|error| RuntimeLoopbackError::message(error.to_string()))?;
    let runtime_id = chio_kernel::admission_operation::AdmissionIdentifier::try_new(
        "runtime_id",
        step.request.host_kernel_id.clone(),
    )
    .map_err(|error| RuntimeLoopbackError::message(error.to_string()))?;
    let installed = admission_store
        .install_runtime_source(&source_id, &runtime_id, &hook_store, &fence, now_unix_ms)
        .map_err(|error| {
            RuntimeLoopbackError::message(format!("Chio runtime source install: {error}"))
        })?;
    let binding = chio_kernel::admission_operation::runtime_participant::RuntimeParticipantAuthorityBindingV1::new(
        runtime_id, installed.qualification_id().clone(),
    );
    hook_store
        .insert_bundle(step.admission_bundle.clone())
        .map_err(|error| {
            RuntimeLoopbackError::message(format!(
                "Chio runtime loopback hook store update: {error}"
            ))
        })?;
    let chio_treaty = if step.request.origin_kernel_id.is_some() {
        Some(insert_runtime_loopback_treaty_context(
            &hook_store,
            step_index,
            step,
            keys,
            &arguments,
        )?)
    } else {
        None
    };
    let (signed_trust, trusted_keys) = runtime_loopback_trust_inputs(step, keys)?;
    kernel.set_runtime_admission_hook(Arc::new(
        chio_runtime_core::ChioRuntimeAdmissionHook::new(
            step.admission_profile.clone(),
            hook_store,
            binding,
        )
        .with_runtime_trust_input(signed_trust, trusted_keys),
    ));
    kernel.register_tool_server(Box::new(RuntimeLoopbackToolServer {
        id: step.request.server_id.clone(),
        tool_name: step.request.tool_name.clone(),
        step_index,
    }));
    let bundle_sha256 = chio_runtime_core::runtime_admission_bundle_sha256(&step.admission_bundle)
        .map_err(|error| {
            RuntimeLoopbackError::message(format!(
                "Chio runtime loopback bundle hash for step {}: {error}",
                step_index
            ))
        })?;
    let governed_intent = chio_core::capability::governance::GovernedTransactionIntent {
        id: format!("intent:chio-runtime-loopback:{}", step_index),
        server_id: step.request.server_id.clone(),
        tool_name: step.request.tool_name.clone(),
        purpose: "Chio live runtime loopback proof regeneration".to_string(),
        max_amount: None,
        commerce: None,
        metered_billing: None,
        runtime_attestation: None,
        call_chain: None,
        autonomy: None,
        context: Some(if let Some(chio_treaty) = chio_treaty.as_ref() {
            serde_json::json!({
                "chioAdmission": {
                    "admissionId": step.admission_bundle.admission_id,
                    "bundleSha256": bundle_sha256
                },
                "chioTreaty": chio_treaty
            })
        } else {
            serde_json::json!({
                "chioAdmission": {
                    "admissionId": step.admission_bundle.admission_id,
                    "bundleSha256": bundle_sha256
                }
            })
        }),
        body: Default::default(),
    };
    let request = KernelToolCallRequest {
        request_id: step.request.request_id.clone(),
        capability,
        tool_name: step.request.tool_name.clone(),
        server_id: step.request.server_id.clone(),
        agent_id: keys.agent.id().to_hex(),
        arguments,
        dpop_proof: None,
        execution_nonce: None,
        governed_intent: Some(governed_intent),
        approval_token: None,
        approval_tokens: Vec::new(),
        threshold_approval_proposal: None,
        supplemental_authorization: None,
        model_metadata: None,
        federated_origin_kernel_id: step.request.origin_kernel_id.clone(),
        declassification_grant: None,
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| {
            RuntimeLoopbackError::message(format!("Chio runtime loopback executor: {error}"))
        })?;
    let receipt_metadata = runtime_loopback_receipt_metadata(step)?;
    let receipt_id_seed = format!("rcpt-runtime-loopback-{step_index}");
    let _fixed_runtime_scope = chio_kernel::scope_receipt_ids_for_current_thread([receipt_id_seed]);
    let response = runtime
        .block_on(kernel.evaluate_tool_call_with_metadata(&request, Some(receipt_metadata)))
        .map_err(|error| {
            RuntimeLoopbackError::message(format!(
                "Chio runtime loopback kernel evaluation step {}: {error}",
                step_index
            ))
        })?;
    let accepted = matches!(response.verdict, chio_kernel::Verdict::Allow);
    let failure_code = (!accepted).then(|| {
        response
            .receipt
            .metadata
            .as_ref()
            .and_then(|metadata| metadata.pointer("/chio_runtime/failure_code"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("runtime_kernel_denied")
            .to_owned()
    });
    Ok(RuntimeLoopbackExecution {
        accepted,
        failure_code,
        receipt: response.receipt,
    })
}

#[cfg(test)]
mod tests {
    use super::{runtime_loopback_receipt_metadata, runtime_loopback_trust_inputs};
    use crate::scenario::RuntimeLoopbackStep;

    fn fixed_hash(ch: char) -> String {
        ch.to_string().repeat(64)
    }

    fn runtime_loopback_step() -> RuntimeLoopbackStep {
        let request = chio_runtime_core::RuntimeRequestBinding {
            request_id: "req-loopback-policy".to_string(),
            capability_id: "cap-loopback-policy".to_string(),
            server_id: "server.vendor".to_string(),
            tool_name: "vendor.write_refund".to_string(),
            tool_args_sha256: fixed_hash('a'),
            origin_kernel_id: Some("kernel.buyer".to_string()),
            host_kernel_id: "kernel.vendor".to_string(),
        };
        RuntimeLoopbackStep {
            admission_profile: chio_runtime_core::RuntimeAdmissionProfile {
                schema: chio_runtime_core::CHIO_RUNTIME_ADMISSION_PROFILE_SCHEMA.to_string(),
                profile_id: "profile-loopback-policy".to_string(),
                local_kernel_id: "kernel.vendor".to_string(),
                verifier_id: "did:chio:buyer-verifier".to_string(),
                issued_at_unix_ms: 1_800_000_000_000,
                expires_at_unix_ms: 1_800_003_600_000,
            },
            admission_bundle: chio_runtime_core::RuntimeAdmissionBundle {
                schema: chio_runtime_core::CHIO_RUNTIME_ADMISSION_BUNDLE_SCHEMA.to_string(),
                admission_id: "adm-loopback-policy".to_string(),
                binding: request.clone(),
                workflow_id: "wf-loopback-policy".to_string(),
                workflow_grant_id: "grant-loopback-policy".to_string(),
                step_index: 0,
                destructive: false,
                lease_id: None,
                governance_receipt_id: None,
                trust_bundle_sha256: fixed_hash('b'),
                verification_context_sha256: fixed_hash('c'),
            },
            request,
            arguments: None,
        }
    }

    #[test]
    fn runtime_loopback_trust_inputs_emit_chio_runtime_schemas(
    ) -> Result<(), crate::RuntimeLoopbackError> {
        let step = runtime_loopback_step();
        let keys = crate::keys::LoopbackStepKeys::new(&crate::tests::role_seeds()?, 0)?;

        let (signed_trust, trusted_keys) = runtime_loopback_trust_inputs(&step, &keys)?;

        assert_eq!(
            signed_trust.body.schema,
            chio_runtime_core::CHIO_RUNTIME_VERIFIER_TRUST_BUNDLE_SCHEMA
        );
        let operator = crate::keys::public_key(&keys.operator)?;
        assert_eq!(signed_trust.signer, operator.id());
        assert_eq!(trusted_keys.len(), 1);
        assert!(trusted_keys
            .iter()
            .all(|trusted| trusted.public_key == operator));
        Ok(())
    }

    #[test]
    fn runtime_loopback_receipt_metadata_binds_workflow_and_vendor(
    ) -> Result<(), crate::RuntimeLoopbackError> {
        let step = runtime_loopback_step();
        let metadata = runtime_loopback_receipt_metadata(&step)?;

        assert_eq!(metadata["workflow_id"], "wf-loopback-policy");
        assert_eq!(metadata["vendor_id"], "kernel.vendor");
        Ok(())
    }
}
