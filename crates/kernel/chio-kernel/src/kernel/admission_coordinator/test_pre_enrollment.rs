//! Test pre-enrollment of one exact tool admission, for any shape.
//!
//! A host would enroll a non-plain original in its own custody before the
//! first admission. No production host can yet (card (a)), so tests model it
//! here: the binding and retained request come from the same derivation the
//! admission uses, and the credentials from the fixture constructors.

use super::*;
use crate::admission_operation::RetainedToolAdmissionRequestV1;
use crate::kernel::authorities::KernelAuthoritySnapshot;
use crate::request_matching::resolve_required_matching_grants;
use chio_core_types::crypto::PublicKey;
use chio_kernel_core::VerifiedCapability;

/// The original of one admission, selected before its first write.
pub(crate) struct PreEnrolledOriginal {
    pub(crate) binding: AdmissionOperationBindingV1,
    pub(crate) snapshot: Arc<KernelAuthoritySnapshot>,
    pub(crate) verified: VerifiedCapability,
    pub(crate) issuer: PublicKey,
    pub(crate) retained: RetainedToolAdmissionRequestV1,
}

impl ChioKernel {
    /// Derive the binding `begin_durable_tool_admission_for_transport` would
    /// create for this first admission. `tenant` is the authenticated session
    /// tenant, or `None` for a local system call.
    pub(crate) fn pre_enrolled_tool_original(
        &self,
        request: &ToolCallRequest,
        security_context: Option<&SecurityInvocationContext>,
        admitted_receipt_metadata: Option<&serde_json::Value>,
        tenant: Option<&str>,
    ) -> Result<PreEnrolledOriginal, KernelError> {
        let snapshot = self.authority_snapshot();
        let now = self.read_authority_time()?.as_secs();
        let verified = self
            .verify_capability_full_pre_admit(&snapshot, &request.capability, None, now)
            .map_err(KernelError::Internal)?;
        let matching = resolve_required_matching_grants(
            &request.capability,
            &request.tool_name,
            &request.server_id,
            &request.arguments,
            request.model_metadata.as_ref(),
        )?;
        let admitted_receipt_metadata = admitted_receipt_metadata
            .map(|metadata| {
                metadata.as_object().ok_or_else(|| {
                    KernelError::InvalidReceiptMetadata(
                        "receipt metadata must be a JSON object".into(),
                    )
                })
            })
            .transpose()?
            .filter(|metadata| !metadata.is_empty());
        self.validate_security_invocation_context_binding(
            request,
            security_context,
            None,
            snapshot.as_ref(),
        )?;
        let security_binding = self.admission_security_binding(security_context)?;
        let authority_profile = self.admission_authority_profile()?;
        let runtime = self.durable_runtime()?;
        let projection = runtime.store.admission_projection_capabilities();
        let execution_nonce = self.durable_nonce_participant_required(&snapshot, &projection)?;
        let effect_class = self.tool_admission_effect_class(request, &matching);
        let post_return_plan = self.durable_post_return_plan()?;
        let signing_identity = snapshot
            .authorities()
            .freeze(chio_core_types::crypto::AuthorityRole::Receipt)
            .map_err(|_| DurableAdmissionRuntime::authority_mismatch())?;
        let namespace = self.receipt_namespace_for_tenant(
            snapshot.as_ref(),
            tenant.map_or(ReceiptTenant::LocalSystem, ReceiptTenant::Authenticated),
        )?;
        let (binding, retained) = self.tool_admission_binding(ToolAdmissionBindingInput {
            request,
            matching_grants: &matching,
            post_return_plan: &post_return_plan,
            security_binding: security_binding.as_ref(),
            authority_profile: &authority_profile,
            signing_identity: &signing_identity,
            admitted_receipt_metadata,
            namespace,
            participants: ToolAdmissionParticipants {
                execution_nonce,
                payment: effect_class == SideEffectClass::Monetary,
                observation_attempt_zero: self.settlement_observer.is_some(),
            },
            effect_class,
        })?;
        let issuer = snapshot
            .current_capability_issuer(&verified.issuer())
            .ok_or_else(DurableAdmissionRuntime::authority_mismatch)?;
        Ok(PreEnrolledOriginal {
            binding,
            snapshot,
            verified,
            issuer,
            retained,
        })
    }
}
