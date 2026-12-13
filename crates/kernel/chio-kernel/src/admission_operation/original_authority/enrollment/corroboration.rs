//! Compare a pre-enrolled test fixture without issuing either credential.

use std::sync::Arc;

use chio_core::canonical::canonical_json_bytes;
use chio_core_types::crypto::PublicKey;
use chio_kernel_core::VerifiedCapability;

use super::{
    AdmissionOperationBindingV1, AdmissionOperationStoreError, KernelAuthoritySnapshot,
    OriginalToolEnrollment, RetainedToolAdmissionRequestV1, ToolCallRequest,
};

impl OriginalToolEnrollment {
    pub(crate) fn corroborate_test_original(
        &self,
        binding: &AdmissionOperationBindingV1,
        original: &Arc<KernelAuthoritySnapshot>,
        verified: &VerifiedCapability,
        issuer: &PublicKey,
        retained: &RetainedToolAdmissionRequestV1,
        request: &ToolCallRequest,
    ) -> Result<(), AdmissionOperationStoreError> {
        if !Arc::ptr_eq(self.snapshot(), original)
            || self.binding() != binding
            || self.retained().canonical_bytes() != retained.canonical_bytes()
            || !self.verified().same_verified_body(verified)
            || self.verified().issuer() != issuer.id()
            || verified.issuer() != issuer.id()
        {
            return Err(AdmissionOperationStoreError::Fenced);
        }

        let pin = original
            .current_capability_issuer(&verified.issuer())
            .filter(|key| key.id() == issuer.id() && key.as_bytes() == issuer.as_bytes())
            .ok_or(AdmissionOperationStoreError::Fenced)?;

        // The verified body excludes the outer signature. Compare the entire
        // signed attempt, including fields omitted from retained material.
        let signed_bytes = |attempt: &ToolCallRequest| {
            canonical_json_bytes(attempt).map_err(|_| AdmissionOperationStoreError::Fenced)
        };
        if signed_bytes(self.request())? != signed_bytes(request)?
            || !verified.matches_verified_token_body(&request.capability)
            || !request
                .capability
                .verify_signature(&pin)
                .is_ok_and(|valid| valid)
        {
            return Err(AdmissionOperationStoreError::Fenced);
        }
        self.identity().require_live()
    }
}
