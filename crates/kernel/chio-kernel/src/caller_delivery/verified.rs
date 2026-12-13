//! Proof of the original delivery only. Neither a dispatch nor a release permit.

use super::*;
use crate::tool_outcome::FrozenReceiptSigningIdentityV1;
use std::sync::Arc;

/// Copies of a checked return share immutable signed bytes. Deserializing the
/// wire record alone cannot create this value.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct VerifiedCallerDelivery {
    evidence: Arc<CallerDeliveryEvidenceV1>,
    receipt: FrozenReceiptSigningIdentityV1,
}

impl std::fmt::Debug for VerifiedCallerDelivery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedCallerDelivery")
            .finish_non_exhaustive()
    }
}

impl Serialize for VerifiedCallerDelivery {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.evidence().serialize(serializer)
    }
}

impl VerifiedCallerDelivery {
    pub(crate) fn evidence(&self) -> &CallerDeliveryEvidenceV1 {
        self.evidence.as_ref()
    }

    pub(crate) fn matches_receipt(&self, receipt: &FrozenReceiptSigningIdentityV1) -> bool {
        self.receipt == *receipt
            && self.receipt.public_key().as_bytes() == receipt.public_key().as_bytes()
    }

    /// The coordinator reconstructs the expected authorization from the
    /// original admission and the committed frame, independently of the report.
    pub(crate) fn verify_committed(
        snapshot: &KernelAuthoritySnapshot,
        original: &crate::admission_operation::RetainedToolAdmissionRequestV1,
        expected: &CallerDispatchAuthorizationBodyV1,
        authorization: &SignedCallerDispatchAuthorizationV1,
        report: &SignedCallerDeliveryReportV1,
    ) -> Result<Self, CallerDeliveryError> {
        let receipt = original.frozen_receipt_signing_identity();
        if &authorization.authorization != expected
            || original.authority_profile().caller_executor() != Some(&expected.executor)
            || receipt.public_key().id() == expected.signer
            || !snapshot.authorities().slot_keys().any(|(role, key)| {
                role == AuthorityRole::Receipt
                    && key == receipt.public_key()
                    && key.as_bytes() == receipt.public_key().as_bytes()
            })
        {
            return Err(CallerDeliveryError::Binding);
        }
        report.verify(
            authorization,
            snapshot,
            &expected.executor,
            &expected.invocation,
        )?;
        Ok(Self {
            evidence: Arc::new(CallerDeliveryEvidenceV1 {
                authorization: authorization.clone(),
                report: report.clone(),
            }),
            receipt: receipt.clone(),
        })
    }

    /// A historical read must supply the original authority and the records
    /// from the same fenced admission. The blob cannot select its own keys.
    pub(crate) fn verify_retained(
        evidence: Box<CallerDeliveryEvidenceV1>,
        history: &CallerDeliveryHistory<'_>,
        security: Option<&crate::kernel::SecurityInvocationContext>,
        release_required: bool,
    ) -> Result<Self, CallerDeliveryError> {
        let custody = evidence.validate_original(history)?;
        if let Some(custody) = custody {
            if !release_required || security != Some(custody.security_context()) {
                return Err(CallerDeliveryError::Binding);
            }
        } else if release_required {
            return Err(CallerDeliveryError::Binding);
        }
        Ok(Self {
            evidence: Arc::from(evidence),
            receipt: history.original.frozen_receipt_signing_identity().clone(),
        })
    }
}
