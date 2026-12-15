//! Historical verification cannot authorize a new lineage signature.
use super::*;
use crate::kernel::receipt_identity::ReceiptTenant;
use crate::kernel::responses::{FindingWriteAuthority, ResponseAuthority};
use crate::memory_provenance::{
    classify_memory_action, MemoryActionKind, FINDING_DELIVERY_RECEIPT_ID_ARGUMENT,
};

impl ChioKernel {
    pub(super) fn append_terminal_memory_write(
        &self,
        admission: &DurableToolAdmission,
        original: &OriginalAdmissionAuthority,
        verified: &VerifiedCapability,
        request: &ToolCallRequest,
        receipt: &ChioReceipt,
    ) -> Result<(), KernelError> {
        let Some(MemoryActionKind::Write { store, key }) =
            classify_memory_action(&request.tool_name, &request.arguments)
        else {
            return Ok(());
        };
        if request
            .arguments
            .get(FINDING_DELIVERY_RECEIPT_ID_ARGUMENT)
            .is_none()
        {
            return self.append_memory_provenance_for_write(None, &store, &key, request, receipt);
        }
        // Resolve the original pair again after publication callbacks. Keep
        // both the host rotation lease and the enrollment through the write.
        let runtime = self.durable_runtime()?;
        let binding = admission.operation.binding();
        let fresh = runtime.fresh_terminal_authority(admission, original)?;
        let enrollment =
            runtime.fresh_terminal_enrollment(admission.operation.binding(), &fresh)?;
        let (snapshot, admitted) = enrollment.require_original_fresh(binding, request, &fresh)?;
        if !verified.same_verified_body(admitted) {
            return Err(DurableAdmissionRuntime::authority_mismatch());
        }
        let persisted = binding.to_persisted();
        let tenant = ReceiptTenant::from_bound(persisted.authenticated_tenant_id.as_str());
        let authority = FindingWriteAuthority::Durable {
            authority: ResponseAuthority::authenticated(snapshot, tenant, admitted),
            binding,
            fresh: &fresh,
        };
        self.append_memory_provenance_for_write(Some(authority), &store, &key, request, receipt)
    }
}
