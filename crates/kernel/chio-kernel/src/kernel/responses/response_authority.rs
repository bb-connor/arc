//! The selected issuer, tenant and Receipt installation travel with the
//! response. This borrow conveys no backend handle or independent admission
//! authority.
use super::{KernelError, ToolCallRequest};
use crate::kernel::authorities::KernelAuthoritySnapshot;
use crate::kernel::receipt_identity::ReceiptTenant;
use chio_kernel_core::VerifiedCapability;

#[cfg(test)]
mod tests;

#[derive(Clone, Copy)]
pub(in crate::kernel) struct ResponseAuthority<'a> {
    snapshot: &'a KernelAuthoritySnapshot,
    tenant: ReceiptTenant<'a>,
    admission: Option<&'a VerifiedCapability>,
}

fn mismatch() -> KernelError {
    KernelError::ReceiptSigningFailed(
        "response does not match its original capability admission".into(),
    )
}

impl<'a> ResponseAuthority<'a> {
    /// Only an initial refusal can precede the full capability check.
    pub(in crate::kernel) fn unverified(
        snapshot: &'a KernelAuthoritySnapshot,
        tenant: ReceiptTenant<'a>,
    ) -> Self {
        Self {
            snapshot,
            tenant,
            admission: None,
        }
    }

    pub(in crate::kernel) fn authenticated(
        snapshot: &'a KernelAuthoritySnapshot,
        tenant: ReceiptTenant<'a>,
        verified: &'a VerifiedCapability,
    ) -> Self {
        Self {
            snapshot,
            tenant,
            admission: Some(verified),
        }
    }

    pub(in crate::kernel) fn snapshot(self) -> &'a KernelAuthoritySnapshot {
        self.snapshot
    }

    /// The tenant selected at the request boundary, never re-derived.
    pub(in crate::kernel) fn tenant(self) -> ReceiptTenant<'a> {
        self.tenant
    }

    /// A mismatched authenticated response is an error even for a denial.
    /// The verified body intentionally excludes the hedged outer signature,
    /// so also verify that signature under the original issuer selection.
    pub(in crate::kernel) fn verified(
        self,
        request: &ToolCallRequest,
    ) -> Result<Option<&'a VerifiedCapability>, KernelError> {
        let Some(verified) = self.admission else {
            return Ok(None);
        };
        let token = &request.capability;
        if !verified.matches_verified_token_body(token) {
            return Err(mismatch());
        }
        let issuer = self
            .snapshot
            .current_capability_issuer(&verified.issuer())
            .ok_or_else(mismatch)?;
        if !token.verify_signature(&issuer).map_err(|_| mismatch())? {
            return Err(mismatch());
        }
        Ok(Some(verified))
    }

    /// The response wrapper is mutable, so also compare the request id
    /// committed in the signed receipt before any publication.
    pub(super) fn require_receipt(
        self,
        request: &ToolCallRequest,
        receipt: &chio_core_types::receipt::body::ChioReceipt,
    ) -> Result<(), KernelError> {
        use chio_core_types::crypto::AuthorityRole;
        use chio_core_types::receipt::decision::Decision;

        let verified = self.verified(request)?;
        let (_, key) = self
            .snapshot
            .authorities()
            .slot_keys()
            .find(|(role, _)| *role == AuthorityRole::Receipt)
            .ok_or(KernelError::OutputWithheld)?;
        let signed_request = receipt
            .metadata
            .as_ref()
            .and_then(|value| value.get("receipt_context"))
            .and_then(|value| value.get("request_id"))
            .and_then(serde_json::Value::as_str);
        if signed_request != Some(request.request_id.as_str())
            || receipt.capability_id != request.capability.id
            || receipt.tool_server != request.server_id
            || receipt.tool_name != request.tool_name
            || receipt.action.parameters != request.arguments
            || receipt.subject != verified.map(VerifiedCapability::subject)
            || (verified.is_none() && !matches!(receipt.decision, Some(Decision::Deny { .. })))
            || !receipt
                .verify_signature(key)
                .map_err(|_| KernelError::OutputWithheld)?
        {
            return Err(KernelError::OutputWithheld);
        }
        Ok(())
    }

    pub(in crate::kernel) fn require_verified(
        self,
        request: &ToolCallRequest,
    ) -> Result<&'a VerifiedCapability, KernelError> {
        self.verified(request)?.ok_or_else(mismatch)
    }
}
