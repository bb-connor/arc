//! Original custody for the two concurrent federated returns. Neither a
//! retained peer nor a recovered operation can populate this registry.
use super::*;
use crate::admission_operation::AdmissionAuthoritySelectionV1;
use crate::kernel::evaluation::EvaluationAuthority;
use chio_core_types::crypto::RoleKeyResolver;

pub(super) fn expected_profile() -> Result<AdmissionAuthorityProfileV1, KernelError> {
    AdmissionAuthorityProfileV1::new(AdmissionAuthoritySelectionV1 {
        runtime_hook_installed: true,
        swarm_admission_required: false,
        runtime_enforces_swarm_authority: false,
        runtime_requires_dispatch_revalidation: false,
        runtime: None,
        approval: None,
        dpop: None,
    })
    .map_err(durable_store_error)
}

impl TestAdmissionEnrollment {
    /// Bind the single dispatch to the same owner, snapshot and complete
    /// request that passed verification. Only Finalizing uses this recovery
    /// profile. It deliberately supplies no refusal or replay attempt.
    pub(in crate::kernel) fn enroll_federated_return<'a>(
        &self,
        input: EnrollmentInput<'a>,
        verifier: &Arc<dyn RuntimeAdmissionHook>,
        (identity, dsse): (&PublicKey, &PublicKey),
    ) -> Result<impl FnOnce() -> Result<ToolCallResponse, KernelError> + 'a, KernelError> {
        let EnrollmentInput {
            kernel,
            snapshot,
            policy,
            request,
            subject,
        } = input;
        let mismatch = DurableAdmissionRuntime::authority_mismatch;
        let now = kernel.read_authority_time()?.as_secs();
        let peer = kernel
            .federation_peer("kernel.org-a", now)
            .ok_or_else(mismatch)?;
        let pinned = snapshot
            .authorities()
            .federation_peer_dsse_key("kernel.org-a", identity)
            .ok_or_else(mismatch)?;
        let runtime = kernel.durable_runtime()?;
        let probe = PostInvocationHookIdentity::from_canonical_config(
            "retained-federation-recovery-probe",
            "1",
            "chio-kernel.tests.retained-federation-recovery-probe.v1",
            &(),
        )
        .map_err(|_| mismatch())?;
        if kernel.federation_local_kernel_id() != "kernel.org-b"
            || peer.kernel_id != "kernel.org-a"
            || peer.established_at > now
            || peer.public_key.id() != identity.id()
            || peer.public_key.as_bytes() != identity.as_bytes()
            || pinned.id() != dsse.id()
            || pinned.as_bytes() != dsse.as_bytes()
            || snapshot.authorities().exempt_dsse().is_none()
            || AuthorityRole::ALL
                .into_iter()
                .any(|role| snapshot.resolve(role, &subject.id()).is_some())
            || kernel.federation_cosigner.is_none()
            || !kernel
                .runtime_admission_hook
                .as_ref()
                .is_some_and(|hook| Arc::ptr_eq(hook, verifier))
            || verifier.name() != "distinct-local-federation-report"
            || self.expected_hook.as_ref() != Some(&probe)
            || kernel.security_pre_dispatch_hook.is_some()
            || !kernel.guards.is_empty()
            || kernel.payment_adapter.is_some()
            || kernel.price_oracle.is_some()
            || kernel.config.policy_hash != sha256_hex(b"durable-admission-test-policy")
            || runtime.fence.store_uuid != "test-admission-authority"
            || runtime.fence.lease_id != "test-admission-lease"
            || runtime.fence.owner_epoch != 1
            || request.request_id != "shared-recovery-request"
            || request.server_id != "durable-server"
            || request.tool_name != "mutate"
            || request.arguments != serde_json::json!({"record":"ledger-7","value":"settled"})
            || !matches!(policy.grants.as_slice(), [grant] if grant.max_invocations.is_none() && free(grant))
        {
            return Err(mismatch());
        }
        let verified = kernel
            .verify_capability_full_pre_admit(
                &snapshot,
                &request.capability,
                Some("kernel.org-a"),
                now,
            )
            .map_err(KernelError::DurableAdmission)?;
        crate::request_matching::check_time_bounds(&request.capability, verified.evaluated_at())?;
        crate::request_matching::check_subject_binding(&request.capability, &request.agent_id)?;
        let entry = self.checked_entry(
            kernel,
            snapshot.clone(),
            (policy, LocalProfile::FederatedReturn, None),
            request,
            &verified,
            subject,
        )?;
        self.entry.set(entry).map_err(|_| mismatch())?;
        // Same sessionless dispatch as the blocking wrapper. The closure
        // accepts no substituted owner, request, context, tenant or authority.
        Ok(move || {
            kernel.evaluate_tool_call_sync_with_session_and_security_context(
                EvaluationAuthority {
                    snapshot: &snapshot,
                    tenant: ReceiptTenant::LocalSystem,
                },
                request,
                None,
                None,
                None,
                None,
            )
        })
    }
}
