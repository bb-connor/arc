//! One pre-authorized local tool call with a single operation-owned approval.
//! The durable request omits transient tokens. Keep the signed attempt and
//! its independently validated approval together before the first store write.
use super::*;
use crate::admission_operation::governed_approval_claim::GovernedApprovalAuthorityBindingV1;
use crate::admission_operation::AdmissionAuthoritySelectionV1;
use crate::kernel::{GovernedValidationContext, ValidatedGovernedAdmission};
use crate::runtime::ApprovalArtifactEvidence;
use chio_core_types::crypto::RoleKeyResolver;

pub(super) struct Attempt {
    request: ToolCallRequest,
    validated: ValidatedGovernedAdmission,
}

impl Attempt {
    pub(super) fn attach(
        &self,
        original: OriginalToolRecovery,
    ) -> Result<OriginalToolRecovery, AdmissionOperationStoreError> {
        original.with_test_attempt(&self.request, Some(&self.validated))
    }
}

pub(super) fn expected_profile() -> Result<AdmissionAuthorityProfileV1, KernelError> {
    AdmissionAuthorityProfileV1::new(AdmissionAuthoritySelectionV1 {
        runtime_hook_installed: false,
        swarm_admission_required: false,
        runtime_enforces_swarm_authority: false,
        runtime_requires_dispatch_revalidation: false,
        runtime: None,
        approval: Some(GovernedApprovalAuthorityBindingV1::new(
            AdmissionIdentifier::try_new("authority", "test-authority")?,
            AdmissionIdentifier::try_new("generation", "test-generation")?,
        )),
        dpop: None,
    })
    .map_err(durable_store_error)
}

impl TestAdmissionEnrollment {
    pub(in crate::kernel) fn enroll_governed_local(
        &self,
        kernel: &ChioKernel,
        snapshot: Arc<KernelAuthoritySnapshot>,
        policy: &ChioScope,
        request: &ToolCallRequest,
        verified: &VerifiedCapability,
        (subject, reviewer): (&PublicKey, &PublicKey),
    ) -> Result<(), KernelError> {
        let mismatch = DurableAdmissionRuntime::authority_mismatch;
        let runtime = kernel.durable_runtime()?;
        let [grant] = request.capability.scope.grants.as_slice() else {
            return Err(mismatch());
        };
        if self.expected_hook.is_some()
            || runtime.fence.store_uuid != "test-admission-authority"
            || runtime.fence.lease_id != "test-admission-lease"
            || runtime.fence.owner_epoch != 1
            || kernel.config.policy_hash != sha256_hex(b"durable-admission-test-policy")
            || !kernel.guards.is_empty()
            || kernel.security_pre_dispatch_hook.is_some()
            || kernel.payment_adapter.is_some()
            || kernel.price_oracle.is_some()
            || kernel.threshold_approval_requirement_resolver.is_some()
            || kernel.governed_approval_tenant.as_deref() != Some(LOCAL_SYSTEM_TENANT_ID)
            || !matches!(kernel.governed_approvers.as_slice(), [pin]
                if pin.id() == reviewer.id() && pin.as_bytes() == reviewer.as_bytes())
            || reviewer.id() == subject.id()
            || reviewer.as_bytes() == subject.as_bytes()
            || snapshot
                .authorities()
                .slot_keys()
                .any(|(_, pin)| pin.as_bytes() == reviewer.as_bytes())
            || snapshot.external_capability_issuer_count() != 0
            || snapshot.capability_trust_roots().len() != 1
            || AuthorityRole::ALL.into_iter().any(|role| {
                snapshot.resolve(role, &subject.id()).is_some()
                    || snapshot.resolve(role, &reviewer.id()).is_some()
            })
            || request.request_id != "prepared-approval-owner"
            || request.server_id != "durable-server"
            || request.tool_name != "mutate"
            || request.arguments != serde_json::json!({"record":"ledger-7","value":"settled"})
            || !free(grant)
            || grant.max_invocations.is_some()
        {
            return Err(mismatch());
        }
        kernel.verify_configured_governed_approval_authority()?;
        let mut entry = self.checked_entry(
            kernel,
            snapshot,
            (policy, LocalProfile::Governed, None),
            request,
            verified,
            subject,
        )?;
        let now = kernel.read_authority_time()?.as_secs();
        let token = request.approval_token.as_ref().ok_or_else(mismatch)?;
        let intent = request.governed_intent.as_ref().ok_or_else(mismatch)?;
        if request.capability.issued_at > now
            || now >= request.capability.expires_at
            || token.id != "approval-prepared-approval-owner"
            || token.threshold_proposal_hash.is_some()
            || intent.id != request.request_id
            || intent.purpose != "test claim custody"
            || !matches!(intent.context.as_ref().and_then(serde_json::Value::as_object), Some(context) if context.len() == 1)
            || intent.max_amount.is_some()
            || intent.commerce.is_some()
            || intent.metered_billing.is_some()
            || intent.runtime_attestation.is_some()
            || intent.call_chain.is_some()
            || intent.autonomy.is_some()
        {
            return Err(mismatch());
        }
        let validated = kernel
            .validate_governed_transaction_pure(
                request,
                &request.capability,
                grant,
                GovernedValidationContext {
                    snapshot: &entry.original,
                    parent_context: None,
                    now,
                },
            )?
            .ok_or_else(mismatch)?;
        if !matches!(validated.approval_evidence(request)?,
            Some(ApprovalArtifactEvidence::Singular { expected_approver, .. })
                if *expected_approver == reviewer.id())
        {
            return Err(mismatch());
        }
        let attempt = Attempt {
            request: request.clone(),
            validated,
        };
        let authority = entry
            .authority(AdmissionAuthorityUse::Fresh)
            .map_err(durable_store_error)?;
        let recovery = entry
            .recovery(AdmissionAuthorityUse::Fresh)
            .map_err(durable_store_error)?;
        attempt
            .attach(recovery)
            .map_err(durable_store_error)?
            .require_original_attempt_fresh(&entry.binding, &authority)?;
        entry.governed = Some(Box::new(attempt));
        self.entry.set(entry).map_err(|_| mismatch())
    }
}
