//! The codec model supplies its own unsigned input to the production frame encoder.
//! Live capture, replay and restart are tested in the SQLite integration suite.

use super::*;
use crate::admission_operation::{
    immutable_tool_request_hash, qualify_recovery_claim_for_test,
    AdmissionExecutionNonceReservationV1, AdmissionOperationBindingInputV1, AdmissionOperationKind,
    AdmissionParticipantRequirements, AdmissionRequestBindingV1, AuthenticatedRequestNamespace,
    UntrustedAdmissionRecoveryClaim,
};
use crate::execution_nonce::ExecutionNonceConfig;
use crate::kernel::authorities::{AuthorityProfile, KernelAuthorities, KernelAuthoritiesSpec};
use chio_core::capability::scope::{ChioScope, Operation, ToolGrant};
use chio_core_types::capability::attenuation::scope_hash;
use chio_core_types::crypto::{Keypair, RoleSigner};

fn identifier(field: &'static str, value: impl Into<String>) -> TestResult<AdmissionIdentifier> {
    Ok(AdmissionIdentifier::try_new(field, value.into())?)
}

fn advance(
    operation: AdmissionOperationV1,
    attachments: Vec<AdmissionAttachment>,
    state: AdmissionOperationState,
    now: u64,
) -> TestResult<AdmissionOperationV1> {
    let fence = crate::admission_operation::StoreMutationFence {
        store_uuid: "codec-model-authority".into(),
        lease_id: "model-owner".into(),
        owner_epoch: 1,
    };
    let claim = UntrustedAdmissionRecoveryClaim::new(
        operation.binding().operation_id().clone(),
        identifier("claimant", "codec-model")?,
        identifier("coordinator_lease", "model-lease")?,
        operation.coordinator_lease_epoch(),
        operation.version(),
        now + 60_000,
        fence.clone(),
    )?;
    let lease = qualify_recovery_claim_for_test(&operation, claim, now, &fence)?;
    let command = AdmissionOperationCommand::new(
        operation.binding().operation_id().clone(),
        operation.version(),
        lease,
        attachments,
        Some(state),
        None,
        None,
    )?;
    Ok(operation.apply_command(&command, now)?.into_operation())
}

pub(super) fn slots(receipt: u8, dispatch: u8) -> TestResult<Arc<KernelAuthorities>> {
    let role = |role, seed| RoleSigner::new(role, Arc::new(Keypair::from_seed(&[seed; 32])));
    Ok(Arc::new(KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: role(AuthorityRole::Receipt, receipt),
            dispatch: role(AuthorityRole::Dispatch, dispatch),
            capability: role(AuthorityRole::Capability, 73),
            checkpoint: None,
            finding_pool: None,
            exempt_dsse: None,
        },
        AuthorityProfile::Local,
    )?))
}

pub(super) fn fixture() -> TestResult<Fixture> {
    let policy = ChioScope {
        grants: vec![ToolGrant {
            server_id: "caller-context-server".into(),
            tool_name: "mutate".into(),
            operations: vec![Operation::Invoke],
            constraints: vec![],
            max_invocations: Some(1),
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }],
        ..ChioScope::default()
    };
    let authorities = slots(71, 72)?;
    let issuer = authorities
        .key_id(AuthorityRole::Capability)
        .ok_or("Capability slot")?;
    let kernel = ChioKernel::new_with_clock(
        KernelConfig {
            authorities,
            capability_issuers: Default::default(),
            capability_trust_roots: [(issuer, scope_hash(&policy)?)].into(),
            verify_only_keys: Default::default(),
            max_delegation_depth: 5,
            policy_hash: sha256_hex(b"caller-context-codec-test"),
            allow_sampling: false,
            allow_sampling_tool_use: false,
            allow_elicitation: false,
            max_stream_duration_secs: DEFAULT_MAX_STREAM_DURATION_SECS,
            max_stream_total_bytes: DEFAULT_MAX_STREAM_TOTAL_BYTES,
            require_web3_evidence: false,
            allow_ephemeral_receipt_log: true,
            allow_ephemeral_revocation_store: true,
            checkpoint_batch_size: 0,
            retention_config: None,
            memory_budget: MemoryBudgetConfig::defaults(),
            deadlines: HotPathDeadlineConfig::default(),
        },
        chio_test_support::clock::clock(),
    )?;
    let snapshot = kernel.authority_snapshot();
    let receipt = snapshot.authorities().freeze(AuthorityRole::Receipt)?;
    let subject = Keypair::from_seed(&[75; 32]).public_key();
    let capability = kernel.issue_capability(&subject, policy, 600)?;
    let verified = kernel.verify_capability_full_pre_admit(
        &snapshot,
        &capability,
        None,
        kernel.read_authority_time()?.as_secs(),
    )?;
    assert_eq!(verified.subject(), subject.id());
    let mut request: ToolCallRequest = serde_json::from_value(serde_json::json!({
        "request_id": "caller-context-request", "capability": capability,
        "tool_name": "mutate", "server_id": "caller-context-server",
        "agent_id": subject.id().to_hex(), "arguments": {"protected_input": "private-request-input"}
    }))?;
    let matching = resolve_required_matching_grants(
        &request.capability,
        &request.tool_name,
        &request.server_id,
        &request.arguments,
        None,
    )?;
    let post_return_steps = kernel.durable_post_return_plan()?.frozen_steps;
    let original = RetainedToolAdmissionRequestV1::from_admission(
        &request,
        &matching,
        &post_return_steps,
        None,
        &crate::admission_operation::AdmissionAuthorityProfileV1::unconfigured_for_test()?,
        &receipt,
        None,
    )?;
    let binding = AdmissionOperationBindingV1::new(AdmissionOperationBindingInputV1 {
        kind: AdmissionOperationKind::ToolDispatch,
        namespace: AuthenticatedRequestNamespace::for_local_system(identifier(
            "authority",
            "codec-model-authority",
        )?)?,
        request_id: identifier("request_id", &request.request_id)?,
        capability_id: identifier("capability_id", &request.capability.id)?,
        authorization_capability_hash: AdmissionDigest::try_new(
            "capability",
            sha256_hex(&canonical_json_bytes(&request.capability)?),
        )?,
        request_binding: AdmissionRequestBindingV1::new_with_action_parameter_hash(
            immutable_tool_request_hash(
                &request,
                &matching,
                &post_return_steps,
                None,
                original.authority_profile(),
                original.frozen_receipt_signing_identity(),
                None,
            )?,
            AdmissionDigest::try_new(
                "action",
                sha256_hex(&canonical_json_bytes(&request.arguments)?),
            )?,
            AdmissionParticipantRequirements {
                broker_attempt: true,
                budget_capture: true,
                execution_nonce: true,
                ..AdmissionParticipantRequirements::NONE
            },
        )?,
        policy_hash: AdmissionDigest::try_new("policy", kernel.config.policy_hash.clone())?,
        effect_class: SideEffectClass::SideEffecting,
    })?;
    let now = current_unix_timestamp_ms();
    let mut operation = AdmissionOperationV1::prepare(binding, 1)?;
    let nonce = AdmissionExecutionNonceReservationV1::mint_for_operation(
        &operation,
        &original,
        &snapshot,
        &ExecutionNonceConfig::default(),
        now,
    )?;
    let attempt = ProviderAttemptBindingV1 {
        operation_id: operation.binding().operation_id().as_str().into(),
        attempt_id: "caller-attempt".into(),
        transport_id: "caller-report:caller-context-server".into(),
        transport_key_epoch: 1,
    };
    let hold = identifier(
        "hold",
        format!(
            "admission-budget:{}:0",
            operation.binding().operation_id().as_str()
        ),
    )?;
    for (state, attachments) in [
        (
            AdmissionOperationState::Prepared,
            vec![AdmissionAttachment::ExecutionNonceIssuanceDigest(
                AdmissionDigest::try_new("issuance", sha256_hex(nonce.canonical_bytes()))?,
            )],
        ),
        (
            AdmissionOperationState::BrokerAttemptRegistered,
            vec![AdmissionAttachment::BrokerAttempt(attempt)],
        ),
        (
            AdmissionOperationState::BudgetAuthorized,
            vec![AdmissionAttachment::BudgetHoldId(hold)],
        ),
        (
            AdmissionOperationState::ReadyToDispatch,
            vec![AdmissionAttachment::ExecutionNonceId(
                nonce.nonce_id().clone(),
            )],
        ),
        (AdmissionOperationState::CapturePending, vec![]),
    ] {
        operation = advance(operation, attachments, state, now)?;
    }
    request.execution_nonce = Some(nonce.signed_nonce().clone());
    let admission = DurableToolAdmission {
        attempt_launch: crate::admission_operation::AdmissionDispatchLaunchV1::default(),
        _live_owner: None,
        operation,
        retained_request: Some(original),
        aggregate_quota: None,
        supplemental_quota: None,
        issued_nonce: Some(nonce.clone()),
        nonce_preflight: None,
    };
    // Model the pre-dispatch facts directly. A codec fixture has no physical
    // store or independent live admission owner and cannot claim a dispatch.
    let frozen = DurableToolReturnContext {
        operation_id: admission.operation.binding().operation_id().clone(),
        request_binding_hash: admission.operation.binding().request_binding_hash().clone(),
        request_id: request.request_id.clone(),
        request_material_digest: RetainedToolAdmissionRequestV1::request_material_digest(&request)?,
        matched_grant_index: 0,
        stream_limits: kernel.durable_stream_limits()?,
        admitted_metadata: None,
        purchase_replay_metadata: None,
        recovery_replay_metadata: None,
        pre_invocation_guard_output: crate::kernel::PreInvocationGuardOutput::default(),
        security_invocation_context: None,
        security_release_required: false,
        original_security_dispatch_binding: None,
        caller_delivery_evidence: None,
        federation_context: None,
        receipt_signing_identity: receipt,
        participants: Box::new(FrozenDispatchParticipants::from_operation(
            &admission.operation,
        )?),
        caller_participant_custody: Some(
            kernel.read_caller_participant_custody(&admission, 0, now)?,
        ),
    };
    frozen.validate_binding(&admission, &request)?;
    let frame = kernel
        .frame_caller_return_context(&snapshot, &admission, &request, &frozen, now)?
        .ok_or("caller model frame")?;
    Ok(Fixture {
        kernel,
        snapshot,
        verified,
        admission,
        frame,
        nonce: nonce.signed_nonce().clone(),
    })
}
