//! Enroll only preinstalled operation-owned claim fixtures. The runtime
//! and its fenced source are independent of the operation under test.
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

// Each hook has its own request and grant shape. The exhausted-budget
// control is the only fixture allowed a one-use grant.
fn claim_profile(request_id: &str, hook: &str, max_invocations: Option<u32>) -> bool {
    matches!(
        (request_id, hook, max_invocations),
        (
            "runtime-claim-boundary" | "runtime-lease-panic",
            "claim-boundary-test",
            None
        ) | ("runtime-release-exhausted", "claim-boundary-test", Some(1))
            | ("runtime-claim-refused-metadata", "forging-claim-test", None)
    )
}

impl TestAdmissionEnrollment {
    pub(in crate::kernel) fn enroll_claiming_local(
        &self,
        input: EnrollmentInput<'_>,
        verified: &VerifiedCapability,
        verifier: Arc<dyn RuntimeAdmissionHook>,
    ) -> Result<(), KernelError> {
        let EnrollmentInput {
            kernel,
            snapshot,
            policy,
            request,
            subject,
        } = input;
        let mismatch = DurableAdmissionRuntime::authority_mismatch;
        let installed = kernel
            .runtime_admission_hook
            .as_ref()
            .ok_or_else(mismatch)?;
        let binding = expected_binding()?;
        let [grant] = policy.grants.as_slice() else {
            return Err(mismatch());
        };
        if !Arc::ptr_eq(installed, &verifier)
            || !claim_profile(&request.request_id, verifier.name(), grant.max_invocations)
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
            || request.server_id != "durable-server"
            || request.tool_name != "mutate"
            || request.arguments != serde_json::json!({"record":"ledger-7","value":"settled"})
            || !free(grant)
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

#[test]
fn runtime_claim_profiles_reject_crossed_hooks_and_invocation_limits() {
    let allowed = [
        ("runtime-claim-boundary", "claim-boundary-test", None),
        ("runtime-lease-panic", "claim-boundary-test", None),
        ("runtime-release-exhausted", "claim-boundary-test", Some(1)),
        ("runtime-claim-refused-metadata", "forging-claim-test", None),
    ];
    for id in allowed.iter().map(|row| row.0).chain(["unregistered"]) {
        for hook in ["claim-boundary-test", "forging-claim-test", "other"] {
            for limit in [None, Some(0), Some(1), Some(2)] {
                assert_eq!(
                    claim_profile(id, hook, limit),
                    allowed.contains(&(id, hook, limit)),
                    "{id} {hook} {limit:?}"
                );
            }
        }
    }
}
