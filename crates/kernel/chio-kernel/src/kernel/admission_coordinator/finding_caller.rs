//! Bind marked operations to independently authenticated durable admission.
use super::*;
use crate::finding_denial::FindingDenial;
use crate::finding_purchase::{FindingCallerBinding, PurchaseSubjectUse};
use chio_core::capability::scope::{Constraint, ToolGrant};
use chio_kernel_core::VerifiedCapability;

pub(in crate::kernel) struct BoundFindingCaller<'a> {
    request: &'a ToolCallRequest,
    admission: &'a VerifiedCapability,
    tenant_id: Option<String>,
    operation_id: String,
}

impl BoundFindingCaller<'_> {
    pub(in crate::kernel) fn binding(&self) -> FindingCallerBinding<'_> {
        FindingCallerBinding {
            request: self.request,
            admission: self.admission,
            tenant_id: self.tenant_id.as_deref(),
            durable_operation_id: &self.operation_id,
        }
    }
}

impl ChioKernel {
    pub(in crate::kernel) fn bind_finding_caller<'a>(
        &self,
        original: (
            &crate::kernel::authorities::KernelAuthoritySnapshot,
            &'a VerifiedCapability,
        ),
        admission: Option<&DurableToolAdmission>,
        request: &'a ToolCallRequest,
        grant: &ToolGrant,
        usage: PurchaseSubjectUse,
    ) -> Result<Option<BoundFindingCaller<'a>>, FindingDenial> {
        if !grant.constraints.iter().any(|constraint| {
            matches!(
                constraint,
                Constraint::RequireFindingPurchase(_) | Constraint::RequireFindingRecovery(_)
            )
        }) {
            return Ok(None);
        }
        let admission = admission.ok_or_else(|| {
            FindingDenial::unavailable("marked finding requires original durable admission")
        })?;
        self.bound_finding_admission(original, admission, request, usage)
            .map(Some)
            .map_err(|_| {
                FindingDenial::unavailable(
                    "the original finding admission could not be authenticated",
                )
            })
    }

    pub(super) fn bound_finding_admission<'a>(
        &self,
        (snapshot, verified): (
            &crate::kernel::authorities::KernelAuthoritySnapshot,
            &'a VerifiedCapability,
        ),
        admission: &DurableToolAdmission,
        request: &'a ToolCallRequest,
        usage: PurchaseSubjectUse,
    ) -> Result<BoundFindingCaller<'a>, KernelError> {
        let runtime = self.durable_runtime()?;
        let binding = admission.operation().binding();
        let purpose = match usage {
            PurchaseSubjectUse::Fresh => AdmissionAuthorityUse::Fresh,
            PurchaseSubjectUse::Historical => AdmissionAuthorityUse::Historical,
        };
        runtime.terminal_authority(snapshot, verified, admission, request, purpose)?;
        if binding.request_id().as_str() != request.request_id.as_str()
            || binding.kind() != AdmissionOperationKind::ToolDispatch
            || binding.coordinator_authority_id().as_str() != runtime.fence.store_uuid.as_str()
            || verified.subject() != request.capability.subject
        {
            return Err(DurableAdmissionRuntime::authority_mismatch());
        }
        // Only the local-system sentinel in a fully corroborated original
        // binding represents an absent tenant.
        let persisted = binding.to_persisted();
        let tenant = persisted.authenticated_tenant_id.as_str();
        let selection = if tenant == LOCAL_SYSTEM_TENANT_ID {
            ReceiptTenant::LocalSystem
        } else {
            ReceiptTenant::Authenticated(tenant)
        };
        if self
            .receipt_namespace_for_tenant(snapshot, selection)?
            .digest()
            != binding.request_namespace_digest()
        {
            return Err(DurableAdmissionRuntime::authority_mismatch());
        }
        Ok(BoundFindingCaller {
            request,
            admission: verified,
            operation_id: admission.operation_id().to_owned(),
            tenant_id: (tenant != LOCAL_SYSTEM_TENANT_ID).then(|| tenant.to_owned()),
        })
    }
}
