//! Only the direct federated recovery and refusal fixtures. The original
//! disjoint handshake and treaty pins must be installed before enrollment.
use super::*;
use chio_core_types::crypto::RoleKeyResolver;

// Reserve each replay before the first begin.
// A startup-only case owns an exact request but has no dispatch permission.
fn dispatches(id: &str) -> Option<usize> {
    match id {
        "federated-startup-recovery" => Some(0),
        "retained-federation-revoked" | "durable-federation-cosign-retry" => Some(2),
        "retained-federation-restart"
        | "retained-federation-private"
        | "federation-release-schema"
        | "retained-federation-tamper"
        | "retained-federation-wrong-pin"
        | "retained-federation-finalizing"
        | "retained-federation-signatures"
        | "retained-federation-expiry"
        | "retained-federation-local-key"
        | "retained-federation-fields"
        | "federated-refusal-artifact-replay"
        | "federated-refusal-missing-original-treaty"
        | "federated-refusal-unrelated-treaty"
        | "federated-refusal-conflicting-artifact"
        | "federated-refusal-other-artifact"
        | "federated-refusal-poisoned-cache" => Some(1),
        _ => None,
    }
}

impl TestAdmissionEnrollment {
    pub(in crate::kernel) fn enroll_federated_case(
        &self,
        input: EnrollmentInput<'_>,
        verifier: &Arc<dyn RuntimeAdmissionHook>,
        (identity, dsse): (&PublicKey, &PublicKey),
    ) -> Result<(VerifiedCapability, usize), KernelError> {
        let EnrollmentInput {
            kernel,
            snapshot,
            policy,
            request,
            subject,
        } = input;
        let mismatch = DurableAdmissionRuntime::authority_mismatch;
        let count = dispatches(&request.request_id).ok_or_else(mismatch)?;
        let now = kernel.read_authority_time()?.as_secs();
        let peer = kernel
            .federation_peer("kernel.org-a", now)
            .ok_or_else(mismatch)?;
        let pinned = snapshot
            .authorities()
            .federation_peer_dsse_key("kernel.org-a", identity)
            .ok_or_else(mismatch)?;
        let runtime = kernel.durable_runtime()?;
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
            || verifier.name() != "test-federation-treaty-dsse-admission"
            || self.expected_hook.is_some()
            || !kernel.post_invocation_pipeline.is_empty()
            || kernel.security_pre_dispatch_hook.is_some()
            || !kernel.guards.is_empty()
            || kernel.payment_adapter.is_some()
            || kernel.price_oracle.is_some()
            || kernel.config.policy_hash != sha256_hex(b"durable-admission-test-policy")
            || runtime.fence.store_uuid != "test-admission-authority"
            || runtime.fence.lease_id != "test-admission-lease"
            || runtime.fence.owner_epoch != 1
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
        let mut entry = self.checked_entry(
            kernel,
            snapshot,
            (policy, LocalProfile::FederatedCase, None),
            request,
            &verified,
            subject,
        )?;
        // A pre-dispatch refusal needs the complete verified attempt.
        // The stripped durable row cannot reconstruct it.
        let usage = AdmissionAuthorityUse::Fresh;
        let authority = entry.authority(usage).map_err(durable_store_error)?;
        let recovery = entry
            .recovery(usage)
            .map_err(durable_store_error)?
            .with_test_attempt(request, None)
            .map_err(durable_store_error)?;
        recovery.require_original_attempt_fresh(&entry.binding, &authority)?;
        entry.plain_attempt = Some(Box::new(request.clone()));
        self.entry.set(entry).map_err(|_| mismatch())?;
        Ok((verified, count))
    }
}

#[test]
fn federated_dispatch_limits_exclude_other_profiles() {
    assert_eq!(dispatches("federated-startup-recovery"), Some(0));
    assert_eq!(dispatches("federated-refusal-artifact-replay"), Some(1));
    assert_eq!(dispatches("retained-federation-revoked"), Some(2));
    assert_eq!(dispatches("durable-federation-cosign-retry"), Some(2));
    assert_eq!(dispatches("shared-recovery-request"), None);
    assert_eq!(dispatches("retained-federation-restart-extra"), None);
    assert_eq!(dispatches("runtime-claim-boundary"), None);
}
