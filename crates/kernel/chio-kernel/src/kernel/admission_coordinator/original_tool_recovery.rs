//! Independent custody of the original tool admission. Retained request bytes
//! corroborate a selection but cannot supply any of its authority.

use std::sync::Arc;

use chio_core_types::crypto::{AuthorityRole, PublicKey};
use chio_kernel_core::VerifiedCapability;

use super::durable_store_error;
use crate::admission_operation::{
    AdmissionAuthorityUse, AdmissionDispatchLaunchV1, AdmissionOperationBindingV1,
    AdmissionOperationKind, AdmissionOperationStoreError, AdmissionParticipantRequirements,
    OriginalAdmissionAuthority, OriginalEnrollmentId, OriginalToolEnrollment,
    OriginalToolRotationGuard, RetainedToolAdmissionRequestV1, SideEffectClass,
};
use crate::approval::ToolApprovalContext;
use crate::kernel::authorities::KernelAuthoritySnapshot;
use crate::kernel::ValidatedGovernedAdmission;
use crate::runtime::{ApprovalArtifactEvidence, ToolCallRequest};
use crate::KernelError;

#[cfg(test)]
#[path = "original_tool_recovery/tests.rs"]
mod tests;

/// Independent original tool custody for a single operation and purpose.
///
/// Enroll the full verification together with its exact snapshot, issuer,
/// authenticated binding and signed request at original admission. A row,
/// current configuration or matching key ID cannot replace this enrollment.
/// Fresh custody must remain fenced against rotation through commit. Refuse
/// when that guarantee is unavailable. Historical custody is comparison only.
pub trait OriginalToolRecoveries: Send + Sync {
    /// Atomically retain the first original before the admission store writes
    /// its projection. Both resolvers must use this same enrollment and check
    /// the full authenticated binding. Never replace an original, including
    /// on an identical retry, or recreate missing custody from a replay.
    /// This callback must not re-enter the admission store.
    ///
    /// # Errors
    /// Fence duplicate, conflicting or ambiguous enrollment. Return
    /// `Unavailable` or `Fenced` if independent retention cannot be guaranteed.
    fn retain_original(
        &self,
        enrollment: OriginalToolEnrollment,
    ) -> Result<(), AdmissionOperationStoreError>;

    /// Select the independently enrolled operation, including its tenant.
    /// A fresh attempt also needs the unique signed request and validation
    /// retained together at admission, before the durable projection. Leave
    /// the attempt unavailable if custody is missing or ambiguous.
    ///
    /// # Errors
    /// Reject missing, ambiguous, substituted or unqualified custody.
    fn resolve(
        &self,
        binding: &AdmissionOperationBindingV1,
        usage: AdmissionAuthorityUse,
    ) -> Result<OriginalToolRecovery, AdmissionOperationStoreError>;
}

/// Opaque evidence retained independently of any presented recovery row.
/// The signing selection stays private even after a historical match.
pub struct OriginalToolRecovery {
    binding: AdmissionOperationBindingV1,
    original: Arc<KernelAuthoritySnapshot>,
    admission: VerifiedCapability,
    issuer: PublicKey,
    retained: RetainedToolAdmissionRequestV1,
    usage: AdmissionAuthorityUse,
    attempt: Option<Box<OriginalToolAttempt>>,
    enrollment_id: Option<Arc<OriginalEnrollmentId>>,
    // Keep the host's rotation lease alive for every borrow of fresh evidence.
    guard: Option<Arc<dyn OriginalToolRotationGuard>>,
}

// Only original admission can supply this pair. A row intentionally omits
// attempts and cannot distinguish two approvals for the same operation.
struct OriginalToolAttempt {
    binding: AdmissionOperationBindingV1,
    request: ToolCallRequest,
    governed: Option<ValidatedGovernedAdmission>,
}

// PublicKey equality compares IDs. Custody also requires the enrolled bytes.
pub(super) fn same_key(left: &PublicKey, right: &PublicKey) -> bool {
    left.id() == right.id() && left.as_bytes() == right.as_bytes()
}

impl OriginalToolRecovery {
    // The entire original scope must be a single free invocation grant.
    // An exhausted first grant with a free fallback still carries a budget
    // decision that a plain admission cannot reconstruct.
    fn plain_scope(request: &ToolCallRequest) -> bool {
        use chio_core_types::capability::scope::Operation;

        let token = &request.capability;
        let [grant] = token.scope.grants.as_slice() else {
            return false;
        };
        grant.server_id == request.server_id
            && grant.tool_name == request.tool_name
            && grant.operations == [Operation::Invoke]
            && grant.constraints.is_empty()
            && grant.dpop_required.is_none()
            && grant.max_cost_per_invocation.is_none()
            && grant.max_total_cost.is_none()
            && matches!(grant.max_invocations, None | Some(1))
            && token.scope.resource_grants.is_empty()
            && token.scope.prompt_grants.is_empty()
            && token.delegation_chain.is_empty()
            && token.aggregate_invocation_budget.is_none()
            && token.budget_share_bps.is_none()
            && token.caveats.is_empty()
            && token.scope_attenuations.is_none()
            && token.attenuation_proof.is_none()
    }

    /// Select the plain tool path only. Retention strips one-shot credentials,
    /// so check the complete attempt before comparing retained material.
    pub(crate) fn supports_plain_enrollment(
        binding: &AdmissionOperationBindingV1,
        request: &ToolCallRequest,
        retained: &RetainedToolAdmissionRequestV1,
    ) -> bool {
        let plain = AdmissionParticipantRequirements {
            broker_attempt: true,
            budget_capture: true,
            ..AdmissionParticipantRequirements::NONE
        };
        let profile = retained.authority_profile();
        binding.kind() == AdmissionOperationKind::ToolDispatch
            && binding.effect_class() != SideEffectClass::Monetary
            && binding.participant_requirements() == plain
            && Self::plain_scope(request)
            && retained.retained_matching_grant(0).is_some()
            && retained.security_binding().is_none()
            && !profile.has_operation_owned_authority()
            && !profile.selection().runtime_hook_installed
            && !profile.selection().swarm_admission_required
            && !retained.matching_grants_require_dpop()
            && request.model_metadata.is_none()
            && request
                .arguments
                .get(crate::memory_provenance::FINDING_DELIVERY_RECEIPT_ID_ARGUMENT)
                .is_none()
            && request.federated_origin_kernel_id.is_none()
            && request.dpop_proof.is_none()
            && request.execution_nonce.is_none()
            && request.supplemental_authorization.is_none()
            && request.declassification_grant.is_none()
            && matches!(
                ValidatedGovernedAdmission::receipt_approval_evidence(None, request),
                Ok(None)
            )
            && AdmissionDispatchLaunchV1::from_admitted_metadata(
                retained.admitted_receipt_metadata(),
            )
            .is_ok_and(|launch| launch == AdmissionDispatchLaunchV1::default())
    }

    pub(crate) fn from_enrollment(
        enrollment: &OriginalToolEnrollment,
        usage: AdmissionAuthorityUse,
        guard: Option<Arc<dyn OriginalToolRotationGuard>>,
    ) -> Result<Self, AdmissionOperationStoreError> {
        let binding = enrollment.binding();
        let request = enrollment.request();
        let retained = enrollment.retained();
        let admission = enrollment.verified();
        if !Self::supports_plain_enrollment(binding, request, retained)
            || !admission.matches_verified_token_body(&request.capability)
        {
            return Err(AdmissionOperationStoreError::Fenced);
        }
        retained.validate_request_material(request)?;
        let original = enrollment.snapshot();
        let issuer = original
            .current_capability_issuer(&admission.issuer())
            .ok_or(AdmissionOperationStoreError::Fenced)?;
        let recovery = Self {
            binding: binding.clone(),
            original: Arc::clone(original),
            admission: admission.clone(),
            issuer,
            retained: retained.clone(),
            usage,
            attempt: (usage == AdmissionAuthorityUse::Fresh).then(|| {
                Box::new(OriginalToolAttempt {
                    binding: binding.clone(),
                    request: request.clone(),
                    governed: None,
                })
            }),
            enrollment_id: Some(Arc::clone(enrollment.identity())),
            guard,
        };
        recovery.require_enrollment(binding, usage)?;
        Ok(recovery)
    }

    /// Model the host's independent original enrollment in a test fixture.
    ///
    /// # Errors
    /// Reject an inconsistent binding, role selection or signed capability.
    #[cfg(any(test, feature = "admission-test-support"))]
    pub fn for_test(
        binding: &AdmissionOperationBindingV1,
        original: Arc<KernelAuthoritySnapshot>,
        admission: VerifiedCapability,
        issuer: PublicKey,
        retained: &RetainedToolAdmissionRequestV1,
        usage: AdmissionAuthorityUse,
    ) -> Result<Self, AdmissionOperationStoreError> {
        let recovery = Self {
            binding: binding.clone(),
            original,
            admission,
            issuer,
            retained: retained.clone(),
            usage,
            // A stripped fixture does not prove which attempt was admitted.
            attempt: None,
            enrollment_id: None,
            guard: None,
        };
        recovery.require_enrollment(binding, usage)?;
        Ok(recovery)
    }

    /// Retain only a complete, independently pre-enrolled test attempt.
    /// Recovery must still verify authority and route before using this proof.
    #[cfg(test)]
    pub(super) fn with_test_attempt(
        mut self,
        request: &ToolCallRequest,
        validated: Option<&ValidatedGovernedAdmission>,
    ) -> Result<Self, AdmissionOperationStoreError> {
        self.require_enrollment(&self.binding, self.usage)?;
        self.retained.validate_request_material(request)?;
        if self.attempt.is_some()
            || request.dpop_proof.is_some()
            || request.execution_nonce.is_some()
            || request.supplemental_authorization.is_some()
            || request.declassification_grant.is_some()
            || !self
                .admission
                .matches_verified_token_body(&request.capability)
        {
            return Err(AdmissionOperationStoreError::Fenced);
        }
        let evidence = ValidatedGovernedAdmission::receipt_approval_evidence(validated, request)
            .map_err(|_| AdmissionOperationStoreError::Fenced)?;
        if evidence.is_some() && !self.binding.participant_requirements().approval {
            return Err(AdmissionOperationStoreError::Fenced);
        }
        self.attempt = Some(Box::new(OriginalToolAttempt {
            binding: self.binding.clone(),
            request: request.clone(),
            governed: validated.cloned(),
        }));
        Ok(self)
    }

    fn require_enrollment(
        &self,
        binding: &AdmissionOperationBindingV1,
        usage: AdmissionAuthorityUse,
    ) -> Result<(), AdmissionOperationStoreError> {
        if self.usage != usage || &self.binding != binding {
            return Err(AdmissionOperationStoreError::Fenced);
        }
        // Recompute namespace, operation ID and the hashes of the original
        // request, arguments and exact signed capability envelope.
        binding.validate()?;
        self.retained.validate_binding(binding)?;
        if let Some(id) = &self.enrollment_id {
            id.require_live()?;
        }
        match (self.enrollment_id.as_ref(), usage, self.guard.as_ref()) {
            (Some(_), AdmissionAuthorityUse::Fresh, Some(guard)) => {
                guard.require_current(binding)?
            }
            (Some(_), AdmissionAuthorityUse::Historical, None) => {}
            #[cfg(any(test, feature = "admission-test-support"))]
            (None, _, None) => {}
            _ => return Err(AdmissionOperationStoreError::Fenced),
        }

        let receipt = self
            .retained
            .frozen_receipt_signing_identity()
            .original_receipt_key(self.original.authorities())
            .ok_or(AdmissionOperationStoreError::Fenced)?;
        let dispatch = self.original.dispatch_key();
        if receipt.id() == dispatch.id()
            || self.issuer.id() == receipt.id()
            || self.issuer.id() == dispatch.id()
            || self.original.dispatch_id() != dispatch.id()
            || !self
                .original
                .matches_active_key(AuthorityRole::Receipt, receipt)
            || !self
                .original
                .matches_active_key(AuthorityRole::Dispatch, dispatch)
        {
            return Err(AdmissionOperationStoreError::Fenced);
        }

        let request = self.retained.request_for_revalidation();
        let token = &request.capability;
        // Resolve the originally active Capability role. A verify-only key
        // in that snapshot cannot stand in for the enrolled issuer.
        if token.issuer != self.admission.issuer()
            || !self
                .original
                .current_capability_issuer(&self.admission.issuer())
                .is_some_and(|pin| same_key(&pin, &self.issuer))
            || self.admission.issuer() != self.issuer.id()
            || self.admission.id() != binding.capability_id().as_str()
            || self.admission.subject() != token.subject
            || request.agent_id != self.admission.subject().to_hex()
            || !self.admission.matches_verified_token_body(token)
            || !token
                .verify_signature(&self.issuer)
                .is_ok_and(|valid| valid)
        {
            return Err(AdmissionOperationStoreError::Fenced);
        }
        let root = self
            .original
            .trusted_scope_hash(&self.admission.issuer())
            .ok_or(AdmissionOperationStoreError::Fenced)?;
        // The original full verifier has already authenticated any signed
        // ancestry. A delegated leaf alone cannot reproduce that traversal.
        if token.delegation_chain.is_empty() && token.validate_ordinary_scope(&root).is_err() {
            return Err(AdmissionOperationStoreError::Fenced);
        }
        Ok(())
    }

    fn require_original(
        &self,
        binding: &AdmissionOperationBindingV1,
        request: &ToolCallRequest,
        authority: &OriginalAdmissionAuthority,
        usage: AdmissionAuthorityUse,
    ) -> Result<(), AdmissionOperationStoreError> {
        authority.require_binding(binding, usage)?;
        self.require_enrollment(binding, usage)?;
        if !authority.matches_tool_enrollment(self.enrollment_id.as_ref())
            || (self.enrollment_id.is_some()
                && !Self::supports_plain_enrollment(binding, request, &self.retained))
            || !same_key(authority.dispatch_key(), self.original.dispatch_key())
            || !same_key(
                authority.receipt_key(),
                self.retained
                    .frozen_receipt_signing_identity()
                    .original_receipt_key(self.original.authorities())
                    .ok_or(AdmissionOperationStoreError::Fenced)?,
            )
            || !self
                .admission
                .matches_verified_token_body(&request.capability)
        {
            return Err(AdmissionOperationStoreError::Fenced);
        }
        // Compare all retained fields, including the exact outer signature.
        // Attempt-scoped credentials still require independent verification.
        self.retained.validate_request_material(request)
    }

    /// Borrow evidence for terminal recovery only. Do not authorize dispatch
    /// or replay a caller credential. The coordinator must still corroborate
    /// the durable approval state and recheck freshness before mutation.
    pub(super) fn require_original_attempt_fresh(
        &self,
        binding: &AdmissionOperationBindingV1,
        authority: &OriginalAdmissionAuthority,
    ) -> Result<(&ToolCallRequest, Option<&ValidatedGovernedAdmission>), KernelError> {
        let fenced = || durable_store_error(AdmissionOperationStoreError::Fenced);
        let attempt = self.attempt.as_deref().ok_or_else(fenced)?;
        let request = &attempt.request;
        if &attempt.binding != binding
            || request.dpop_proof.is_some()
            || request.execution_nonce.is_some()
            || request.supplemental_authorization.is_some()
            || request.declassification_grant.is_some()
        {
            return Err(fenced());
        }
        self.require_original(binding, request, authority, AdmissionAuthorityUse::Fresh)
            .map_err(durable_store_error)?;
        let governed = attempt.governed.as_ref();
        if let Some(evidence) =
            ValidatedGovernedAdmission::receipt_approval_evidence(governed, request)?
        {
            if !attempt.binding.participant_requirements().approval {
                return Err(fenced());
            }
            let policy = attempt.binding.policy_hash().as_str();
            match evidence {
                ApprovalArtifactEvidence::Singular { .. } => {
                    // Project the independently enrolled binding in memory.
                    // The caller's row cannot supply the tenant for this check.
                    let admitted = attempt.binding.to_persisted();
                    ToolApprovalContext::verify(
                        request.governed_intent.as_ref().ok_or_else(fenced)?,
                        &request.capability,
                        &request.arguments,
                        &request.request_id,
                        policy,
                        admitted.authenticated_tenant_id.as_str(),
                    )?;
                }
                ApprovalArtifactEvidence::Threshold { retained, .. } => {
                    if retained.requirement().policy_hash != policy
                        || retained.proposal().body().policy_hash != policy
                    {
                        return Err(fenced());
                    }
                }
            }
        }
        Ok((request, governed))
    }

    /// Borrow the original pair inside the coordinator only. All existing
    /// lease, liveness and mutation checks still apply.
    pub(super) fn require_original_fresh(
        &self,
        binding: &AdmissionOperationBindingV1,
        request: &ToolCallRequest,
        authority: &OriginalAdmissionAuthority,
    ) -> Result<(&KernelAuthoritySnapshot, &VerifiedCapability), KernelError> {
        self.require_original(binding, request, authority, AdmissionAuthorityUse::Fresh)
            .map_err(durable_store_error)?;
        Ok((self.original.as_ref(), &self.admission))
    }

    /// Compare immutable historical material without granting any right to
    /// sign, publish, release an output or commit a mutation.
    ///
    /// # Errors
    /// Reject a different purpose, operation, request or original authority.
    pub fn require_original_historical(
        &self,
        binding: &AdmissionOperationBindingV1,
        request: &ToolCallRequest,
        authority: &OriginalAdmissionAuthority,
    ) -> Result<(), KernelError> {
        self.require_original(
            binding,
            request,
            authority,
            AdmissionAuthorityUse::Historical,
        )
        .map_err(durable_store_error)
    }
}
