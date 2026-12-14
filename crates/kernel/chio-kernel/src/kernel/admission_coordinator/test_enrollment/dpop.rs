//! One immutable test enrollment for the activated DPoP acquisition fixture
//! or its configured, unselected read-only control. No request or recovery
//! callback can populate a missing entry. No proof is kept for replay.

use super::*;
use crate::admission_operation::{AdmissionAuthoritySelectionV1, OriginalToolEnrollment};
use crate::dpop::authority::DpopReplayAuthority;
use chio_core_types::crypto::{sha256_hex, RoleKeyResolver};

pub(in crate::kernel) struct DpopFixture {
    subject: PublicKey,
    domain: DpopReplayAuthority,
    original: OnceLock<Original>,
}

struct Original {
    binding: AdmissionOperationBindingV1,
    snapshot: Arc<KernelAuthoritySnapshot>,
    verified: VerifiedCapability,
    issuer: PublicKey,
    retained: RetainedToolAdmissionRequestV1,
}

impl TestAdmissionEnrollment {
    /// Select both independent pins before issuing the capability. The same
    /// allocation must be installed in both recovery slots and in the store.
    pub(in crate::kernel) fn dpop_fixture(
        subject: PublicKey,
        domain: DpopReplayAuthority,
    ) -> Arc<DpopFixture> {
        Arc::new(DpopFixture {
            subject,
            domain,
            original: OnceLock::new(),
        })
    }
}

impl DpopFixture {
    fn exact(
        &self,
        binding: &AdmissionOperationBindingV1,
    ) -> Result<&Original, AdmissionOperationStoreError> {
        self.original
            .get()
            .filter(|entry| &entry.binding == binding)
            .ok_or(AdmissionOperationStoreError::Fenced)
    }

    pub(in crate::kernel) fn enroll(
        &self,
        kernel: &ChioKernel,
        policy: &ChioScope,
        request: &ToolCallRequest,
    ) -> Result<(), KernelError> {
        let mismatch = DurableAdmissionRuntime::authority_mismatch;
        let runtime = kernel.durable_runtime()?;
        let snapshot = kernel.authority_snapshot();
        if self.original.get().is_some()
            || !std::ptr::addr_eq(self, Arc::as_ptr(&runtime.original_authorities))
            || !std::ptr::addr_eq(self, Arc::as_ptr(&runtime.original_tool_recoveries))
            || runtime.installed_dispatch.id() != snapshot.dispatch_id()
            || runtime.installed_dispatch.as_bytes() != snapshot.dispatch_key().as_bytes()
            || snapshot
                .resolve(AuthorityRole::Subject, &self.subject.id())
                .is_none_or(|key| {
                    key.id() != self.subject.id() || key.as_bytes() != self.subject.as_bytes()
                })
            || snapshot.authorities().slot_keys().any(|(_, key)| {
                key.id() == self.subject.id() || key.as_bytes() == self.subject.as_bytes()
            })
        {
            return Err(mismatch());
        }
        let verified = kernel
            .verify_capability_full_pre_admit(
                &snapshot,
                &request.capability,
                None,
                kernel.read_authority_time()?.as_secs(),
            )
            .map_err(|_| mismatch())?;
        let issuer = snapshot
            .authorities()
            .slot_keys()
            .find(|(role, _)| *role == AuthorityRole::Capability)
            .map(|(_, key)| key.clone())
            .ok_or_else(mismatch)?;
        let root = scope_hash(policy).map_err(|_| mismatch())?;
        if verified.issuer() != issuer.id()
            || verified.subject() != self.subject.id()
            || request.agent_id != self.subject.id().to_hex()
            || !verified.matches_verified_token_body(&request.capability)
            || scope_hash(verified.scope()).map_err(|_| mismatch())? != root
            || snapshot.trusted_scope_hash(&issuer.id()) != Some(root)
        {
            return Err(mismatch());
        }
        let (binding, retained) = self.prepare(kernel, &snapshot, policy, request)?;
        let entry = Original {
            binding,
            snapshot,
            verified,
            issuer,
            retained,
        };
        let authority = entry
            .authority(AdmissionAuthorityUse::Fresh)
            .map_err(durable_store_error)?;
        entry
            .recovery(AdmissionAuthorityUse::Fresh)
            .map_err(durable_store_error)?
            .require_original_fresh(&entry.binding, request, &authority)?;
        if !Arc::ptr_eq(&entry.snapshot, &kernel.authority_snapshot()) {
            return Err(mismatch());
        }
        self.original.set(entry).map_err(|_| mismatch())
    }

    fn prepare(
        &self,
        kernel: &ChioKernel,
        snapshot: &KernelAuthoritySnapshot,
        policy: &ChioScope,
        request: &ToolCallRequest,
    ) -> Result<(AdmissionOperationBindingV1, RetainedToolAdmissionRequestV1), KernelError> {
        let mismatch = DurableAdmissionRuntime::authority_mismatch;
        let profile = AdmissionAuthorityProfileV1::new(AdmissionAuthoritySelectionV1 {
            runtime_hook_installed: false,
            swarm_admission_required: false,
            runtime_enforces_swarm_authority: false,
            runtime_requires_dispatch_revalidation: false,
            runtime: None,
            approval: None,
            dpop: Some(self.domain.clone()),
        })
        .map_err(durable_store_error)?;
        if kernel.admission_authority_profile()? != profile
            || !kernel.post_invocation_pipeline.is_empty()
            || kernel.execution_nonce_config.is_some()
            || kernel.admission_security_binding(None)?.is_some()
            || kernel.settlement_observer.is_some()
            || kernel.payment_adapter.is_some()
            || !kernel.tool_servers.contains_key(&request.server_id)
        {
            return Err(mismatch());
        }
        let read_only = kernel.tool_is_read_only(&request.server_id, &request.tool_name);
        let selected = check_case(kernel, policy, request, read_only)?;
        if selected {
            // Preview authenticates the activated domain and signed action only.
            // Replay acquisition and its recovery lease stay with dispatch.
            kernel.verify_required_dpop_preview_at(snapshot, request, &request.capability)?;
        }
        let matching = resolve_required_matching_grants(
            &request.capability,
            &request.tool_name,
            &request.server_id,
            &request.arguments,
            None,
        )?;
        if !matches!(matching.as_slice(), [matched] if matched.index == 0
            && request.capability.scope.grants.first().is_some_and(|grant| std::ptr::eq(grant, matched.grant)))
        {
            return Err(mismatch());
        }
        let receipt = snapshot
            .authorities()
            .freeze(AuthorityRole::Receipt)
            .map_err(|_| mismatch())?;
        let plan = checked_plan(kernel.durable_post_return_plan()?, None)?;
        let retained = RetainedToolAdmissionRequestV1::from_admission(
            request,
            &matching,
            &plan.frozen_steps,
            None,
            &profile,
            &receipt,
            None,
        )
        .map_err(durable_store_error)?;
        if retained.matching_grants_require_dpop() != selected {
            return Err(mismatch());
        }
        let immutable = immutable_tool_admission_request_hash(
            request, &matching, &plan, None, &profile, &receipt, None,
        )?;
        let action =
            ToolCallAction::from_parameters(request.arguments.clone()).map_err(|_| mismatch())?;
        let binding = AdmissionOperationBindingV1::new(AdmissionOperationBindingInputV1 {
            kind: AdmissionOperationKind::ToolDispatch,
            namespace: kernel.receipt_namespace_for_tenant(snapshot, ReceiptTenant::LocalSystem)?,
            request_id: AdmissionIdentifier::try_new("request_id", &request.request_id)?,
            capability_id: AdmissionIdentifier::try_new("capability_id", &request.capability.id)?,
            authorization_capability_hash: admission_digest(
                "authorization_capability_hash",
                &request.capability,
            )?,
            request_binding: AdmissionRequestBindingV1::new_with_action_parameter_hash(
                immutable,
                AdmissionDigest::try_new("action_parameter_hash", action.parameter_hash)?,
                AdmissionParticipantRequirements {
                    broker_attempt: true,
                    budget_capture: true,
                    ..AdmissionParticipantRequirements::NONE
                },
            )?,
            policy_hash: AdmissionDigest::try_new("policy_hash", &kernel.config.policy_hash)?,
            effect_class: if read_only {
                SideEffectClass::ReadOnly
            } else {
                SideEffectClass::SideEffecting
            },
        })?;
        Ok((binding, retained))
    }
}

// Only the issuance policy and the independent fixture selection decide
// whether a proof is required. A configured domain alone is insufficient.
fn check_case(
    kernel: &ChioKernel,
    policy: &ChioScope,
    request: &ToolCallRequest,
    read_only: bool,
) -> Result<bool, KernelError> {
    let mismatch = DurableAdmissionRuntime::authority_mismatch;
    let [grant] = policy.grants.as_slice() else {
        return Err(mismatch());
    };
    let token = &request.capability;
    if !policy.resource_grants.is_empty()
        || !policy.prompt_grants.is_empty()
        || grant.server_id != request.server_id
        || grant.tool_name != request.tool_name
        || grant.operations != [Operation::Invoke]
        || !grant.constraints.is_empty()
        || grant.max_invocations.is_some()
        || !free(grant)
        || token.aggregate_invocation_budget.is_some()
        || token.budget_share_bps.is_some()
        || !token.delegation_chain.is_empty()
        || token.keys.is_some()
        || !token.caveats.is_empty()
        || token.scope_attenuations.is_some()
        || token.attenuation_proof.is_some()
        || request.execution_nonce.is_some()
        || request.governed_intent.is_some()
        || request.approval_token.is_some()
        || !request.approval_tokens.is_empty()
        || request.threshold_approval_proposal.is_some()
        || request.supplemental_authorization.is_some()
        || request.model_metadata.is_some()
        || request.federated_origin_kernel_id.is_some()
        || request.declassification_grant.is_some()
    {
        return Err(mismatch());
    }
    let (policy_label, arguments, nonce) = match (
        request.request_id.as_str(),
        request.server_id.as_str(),
        request.tool_name.as_str(),
        read_only,
    ) {
        ("prepared-dpop-owner", "durable-server", "mutate", _) => (
            "dpop-admission-test-policy",
            serde_json::json!({"record":"ledger-7"}),
            Some("prepared-dpop-nonce"),
        ),
        ("unknown-configured-unselected-dpop", "durable-server", "mutate", true) => (
            "durable-admission-test-policy",
            serde_json::json!({"record":"ledger-7","value":"settled"}),
            None,
        ),
        ("req-dpop-allow", "dpop-srv", "secure_op", false) => (
            "dpop-test-policy",
            serde_json::json!({"action":"read"}),
            Some("dpop-nonce-abc-001"),
        ),
        ("committed-dpop", "durable-credential-server", "execute", false) => (
            "dpop-test-policy",
            serde_json::json!({"path":"/app/src/main.rs"}),
            Some("committed-dpop-nonce"),
        ),
        ("dropped-dpop", "srv-a", "read_file", false) => (
            "dpop-test-policy",
            serde_json::json!({"path":"/app/src/main.rs"}),
            Some("dropped-proof-nonce"),
        ),
        _ => return Err(mismatch()),
    };
    if kernel.config.policy_hash != sha256_hex(policy_label.as_bytes())
        || request.arguments != arguments
        || grant.dpop_required != nonce.map(|_| true)
        || request.dpop_proof.as_ref().map(|p| p.body.nonce.as_str()) != nonce
    {
        return Err(mismatch());
    }
    Ok(nonce.is_some())
}

impl Original {
    fn authority(
        &self,
        usage: AdmissionAuthorityUse,
    ) -> Result<OriginalAdmissionAuthority, AdmissionOperationStoreError> {
        OriginalAdmissionAuthority::for_test(&self.binding, self.snapshot.clone(), usage)
    }

    fn recovery(
        &self,
        usage: AdmissionAuthorityUse,
    ) -> Result<OriginalToolRecovery, AdmissionOperationStoreError> {
        OriginalToolRecovery::for_test(
            &self.binding,
            self.snapshot.clone(),
            self.verified.clone(),
            self.issuer.clone(),
            &self.retained,
            usage,
        )
    }
}

impl OriginalAdmissionAuthorities for DpopFixture {
    fn resolve(
        &self,
        binding: &AdmissionOperationBindingV1,
        usage: AdmissionAuthorityUse,
    ) -> Result<OriginalAdmissionAuthority, AdmissionOperationStoreError> {
        self.exact(binding)?.authority(usage)
    }
}

impl OriginalToolRecoveries for DpopFixture {
    fn retain_original(
        &self,
        _: OriginalToolEnrollment,
    ) -> Result<(), AdmissionOperationStoreError> {
        // Plain enrollment is a different fixture. These providers are
        // installed before the selected operation and never learn from it.
        Err(AdmissionOperationStoreError::Fenced)
    }

    fn resolve(
        &self,
        binding: &AdmissionOperationBindingV1,
        usage: AdmissionAuthorityUse,
    ) -> Result<OriginalToolRecovery, AdmissionOperationStoreError> {
        self.exact(binding)?.recovery(usage)
    }
}
