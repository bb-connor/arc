//! The native flow authority is a separate selection from receipt tenancy.
use super::*;
use crate::admission_operation::NativeSecurityAuthorityBindingV1;
use crate::kernel::evaluation::EvaluationAuthority;
use chio_core::session::OperationContext;

fn capture_case(id: &str, nested: bool) -> bool {
    let parts: Vec<_> = id.split('-').collect();
    match parts.as_slice() {
        ["native", "capture", "once", site, entry, "StoreEntered" | "BeforeStore"] => {
            (*site == "Lifecycle"
                || (*site == "Checkpoint" && cfg!(feature = "admission-test-support")))
                && *entry == if nested { "Nested" } else { "Ordinary" }
        }
        ["native", "direct", "retention", "CommittedThenCaptureRefused"
        | "CommitAcknowledgementLost"
        | "AcquiredCommitRefused"
        | "LedgerWithUnreadableHistory"]
        | ["native", "retained", "capture", "PreWriteLease" | "PreWriteDeadline" | "PostWriteLease" | "PostWriteDeadline", "true" | "false"] => {
            !nested
        }
        _ => false,
    }
}

impl TestAdmissionEnrollment {
    pub(in crate::kernel) fn enroll_native_local(
        &self,
        input: EnrollmentInput<'_>,
        verified: &VerifiedCapability,
        (context, expected, parent): (
            &SecurityInvocationContext,
            &NativeSecurityAuthorityBindingV1,
            Option<&OperationContext>,
        ),
    ) -> Result<(), KernelError> {
        let EnrollmentInput {
            kernel,
            snapshot,
            policy,
            request,
            subject,
        } = input;
        let mismatch = DurableAdmissionRuntime::authority_mismatch;
        if self.expected_hook.is_some()
            || !capture_case(&request.request_id, parent.is_some())
            || request.server_id != "durable-server"
            || request.tool_name != "mutate"
            || request.arguments != serde_json::json!({"record":"ledger-7","value":"settled"})
            || !matches!(policy.grants.as_slice(), [grant] if grant.max_invocations == Some(1) && free(grant))
            || kernel.config.policy_hash != sha256_hex(b"durable-admission-test-policy")
            || kernel.payment_adapter.is_some()
            || !kernel.guards.is_empty()
            || kernel.security_pre_dispatch_policy != SecurityPreDispatchPolicy::Enforce
            || expected
                != &NativeSecurityAuthorityBindingV1::new(
                    AdmissionIdentifier::try_new("store", "native-store")?,
                    AdmissionIdentifier::try_new("authority", "native-authority")?,
                    AdmissionDigest::try_new("initialization", sha256_hex(b"native-init"))?,
                )
        {
            return Err(mismatch());
        }
        let session = parent.map(|operation| &operation.session_id);
        if let Some(parent) = parent {
            if parent.agent_id != subject.id().to_hex()
                || parent.request_id.as_str() != "native-capture-parent"
                || parent.parent_request_id.is_some()
                || parent.progress_token.is_some()
            {
                return Err(mismatch());
            }
            kernel.validate_parent_request_continuation(request, parent)?;
        }
        let local = EvaluationAuthority {
            snapshot: &snapshot,
            tenant: ReceiptTenant::LocalSystem,
        };
        if local.checked_session_tenant(kernel, session)?.is_some() {
            return Err(mismatch());
        }
        let fields = context.as_v1();
        if fields.tenant_id().as_str() != "admission-tenant"
            || fields.session_id().as_str() != session.map_or("admission-session", |id| id.as_str())
            || fields.isolation_epoch_id().as_str() != "admission-epoch"
            || fields.principal_id().as_str() != subject.id().to_hex()
            || fields.lineage_root_id().as_str() != verified.id()
            || fields.context_generation() != 1
            || fields.flow_state_generation().is_some()
        {
            return Err(mismatch());
        }
        kernel.validate_security_invocation_context_binding(
            request,
            Some(context),
            session,
            snapshot.as_ref(),
        )?;
        let security = AdmissionSecurityBindingV1::from_trusted_selection(
            Some(context),
            true,
            true,
            Some(expected.clone()),
        )
        .map_err(durable_store_error)?
        .ok_or_else(mismatch)?;
        if kernel.admission_security_binding(Some(context))?.as_ref() != Some(&security) {
            return Err(mismatch());
        }
        self.enroll(
            kernel,
            snapshot,
            (policy, LocalProfile::Native, Some(&security)),
            request,
            verified,
            subject,
        )
    }
}
