//! Only the two preinstalled operation-owned claim fixtures. The selected
//! runtime and its fenced source are independent of the operation under test.
use super::*;
use crate::admission_operation::runtime_participant::RuntimeParticipantAuthorityBindingV1;
use crate::admission_operation::{AdmissionAuthoritySelectionV1, RuntimeSourceQualificationV1};

fn expected_binding() -> Result<RuntimeParticipantAuthorityBindingV1, KernelError> {
    Ok(RuntimeParticipantAuthorityBindingV1::new(
        AdmissionIdentifier::try_new("runtime", "test-runtime")?,
        AdmissionIdentifier::try_new("source", "test-source")?,
    ))
}

pub(super) fn expected_profile() -> Result<AdmissionAuthorityProfileV1, KernelError> {
    AdmissionAuthorityProfileV1::new(AdmissionAuthoritySelectionV1 {
        runtime_hook_installed: true,
        swarm_admission_required: false,
        runtime_enforces_swarm_authority: false,
        runtime_requires_dispatch_revalidation: true,
        runtime: Some(expected_binding()?),
        approval: None,
        dpop: None,
    })
    .map_err(durable_store_error)
}

impl TestAdmissionEnrollment {
    pub(in crate::kernel) fn enroll_claiming_local(
        &self,
        kernel: &ChioKernel,
        snapshot: Arc<KernelAuthoritySnapshot>,
        policy: &ChioScope,
        request: &ToolCallRequest,
        verified: &VerifiedCapability,
        subject: &PublicKey,
        verifier: Arc<dyn RuntimeAdmissionHook>,
    ) -> Result<(), KernelError> {
        let mismatch = DurableAdmissionRuntime::authority_mismatch;
        let installed = kernel
            .runtime_admission_hook
            .as_ref()
            .ok_or_else(mismatch)?;
        let binding = expected_binding()?;
        if !Arc::ptr_eq(installed, &verifier)
            || verifier.name() != "claim-boundary-test"
            || verifier.runtime_participant_binding() != Some(&binding)
            || !verifier.requires_dispatch_revalidation()
            || kernel.admission_authority_profile()? != expected_profile()?
            || self.expected_hook.is_some()
            || !kernel.post_invocation_pipeline.is_empty()
            || kernel.security_pre_dispatch_hook.is_some()
            || !kernel.guards.is_empty()
            || kernel.payment_adapter.is_some()
            || kernel.price_oracle.is_some()
            || kernel.config.policy_hash != sha256_hex(b"durable-admission-test-policy")
            || !matches!(
                request.request_id.as_str(),
                "runtime-claim-boundary" | "runtime-lease-panic"
            )
            || request.server_id != "durable-server"
            || request.tool_name != "mutate"
            || request.arguments != serde_json::json!({"record":"ledger-7","value":"settled"})
            || !matches!(policy.grants.as_slice(), [grant] if grant.max_invocations.is_none() && free(grant))
        {
            return Err(mismatch());
        }
        #[cfg(feature = "admission-test-support")]
        if kernel.durable_finalization_cutpoint_hook.is_some()
            || kernel.caller_execution_checkpoint_hook.is_some()
            || kernel.native_egress_checkpoint_hook.is_some()
            || kernel.native_capture_checkpoint_hook.is_some()
        {
            return Err(mismatch());
        }
        let runtime = kernel.durable_runtime()?;
        if runtime.fence.store_uuid != "test-admission-authority"
            || runtime.fence.lease_id != "test-admission-lease"
            || runtime.fence.owner_epoch != 1
        {
            return Err(mismatch());
        }
        let expected = RuntimeSourceQualificationV1::new(
            AdmissionIdentifier::try_new("source", "test-source")?,
            AdmissionIdentifier::try_new("runtime", "test-runtime")?,
            AdmissionIdentifier::try_new("destination", "test-admission-authority")?,
            1,
            2,
            1,
        )
        .map_err(durable_store_error)?;
        {
            let _guard = runtime.lock_mutations()?;
            let now = kernel.read_authority_time()?.get();
            let source = runtime
                .store
                .load_runtime_source_qualification(&binding, &runtime.fence, now)
                .map_err(durable_store_error)?;
            if source != expected {
                return Err(mismatch());
            }
        }
        self.enroll(
            kernel,
            snapshot,
            (policy, LocalProfile::ClaimingVerifier, None),
            request,
            verified,
            subject,
        )
    }
}
