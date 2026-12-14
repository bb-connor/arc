//! Current collection authority from the original kernel admission, not a proposal.

use super::*;
use crate::admission_operation::{AdmissionAuthorityUse, OriginalThresholdRoute};
use crate::approval::{
    ApprovalStoreError, ThresholdApprovalProposalCreationContext,
    ThresholdApprovalProposalCreationParameters,
};
use crate::kernel::authorities::KernelAuthoritySnapshot;
use crate::threshold_approval::{
    ThresholdApprovalCollectionPolicy, ThresholdApprovalCollector, ThresholdApprovalCollectorStore,
    ThresholdApprovalContextResolver, ThresholdApprovalRequest,
};
use chio_core_types::crypto::{AuthorityRole, RoleKeyResolver};

struct KernelCollectionContextResolver {
    kernel: Arc<ChioKernel>,
    registration: Arc<KernelAuthoritySnapshot>,
    policy: ThresholdApprovalCollectionPolicy,
}

impl ThresholdApprovalContextResolver for KernelCollectionContextResolver {
    fn resolve_context(
        &self,
        _request_id: &str,
        _now: u64,
    ) -> Result<ThresholdApprovalProposalCreationContext, ApprovalStoreError> {
        Err(denied(
            "kernel collection requires its original signed proposal identity",
        ))
    }

    fn resolve_proposal_context(
        &self,
        proposal: &crate::threshold_approval::ThresholdApprovalProposal,
        now: u64,
    ) -> Result<ThresholdApprovalProposalCreationContext, ApprovalStoreError> {
        self.kernel.resolve_current_collection_context(
            &self.registration,
            &self.policy,
            proposal,
            now,
        )
    }
}

impl ChioKernel {
    /// Compose a collector with this kernel's original-request resolver. The
    /// operator must complete durable startup reconciliation first. Collection
    /// never reserves a budget, consumes approval evidence or dispatches a tool.
    ///
    /// The authenticated submitter is the original capability-bound agent, with
    /// DPoP enforced at original admission when required by its matching grants.
    /// This does not assert a separate human submitter or physical-person identity.
    pub fn create_threshold_approval_collector(
        self: &Arc<Self>,
        store: Arc<dyn ThresholdApprovalCollectorStore>,
        policy: ThresholdApprovalCollectionPolicy,
    ) -> Result<ThresholdApprovalCollector, ApprovalStoreError> {
        let snapshot = self.authority_snapshot();
        self.validate_collection_configuration(&policy)?;
        let resolver = KernelCollectionContextResolver {
            kernel: Arc::clone(self),
            registration: Arc::clone(&snapshot),
            policy,
        };
        Ok(ThresholdApprovalCollector::new(
            store,
            self.config.policy_hash.clone(),
            self.threshold_proposal_signing_key(&snapshot)
                .map_err(denied)?
                .id(),
            snapshot,
            Arc::new(resolver),
        ))
    }

    fn validate_collection_configuration(
        &self,
        policy: &ThresholdApprovalCollectionPolicy,
    ) -> Result<&DurableAdmissionRuntime, ApprovalStoreError> {
        if policy.policy_hash() != self.config.policy_hash {
            return Err(denied(
                "collection rules do not match the active kernel policy",
            ));
        }
        if self.is_emergency_stopped() || self.is_rss_shedding() {
            return Err(denied("kernel is unavailable for approval collection"));
        }
        let runtime = self.durable_runtime().map_err(denied)?;
        if !*runtime
            .startup_reconciled
            .lock()
            .map_err(|_| denied("startup reconciliation state is unavailable"))?
        {
            return Err(denied(
                "approval collection requires completed startup reconciliation",
            ));
        }
        Ok(runtime)
    }

    fn resolve_current_collection_context(
        &self,
        registration: &KernelAuthoritySnapshot,
        policy: &ThresholdApprovalCollectionPolicy,
        presented: &crate::threshold_approval::ThresholdApprovalProposal,
        now: u64,
    ) -> Result<ThresholdApprovalProposalCreationContext, ApprovalStoreError> {
        // One current selection for this collection request. The collector's
        // original proposal pins remain a separate registration check.
        let snapshot = self.authority_snapshot();
        let runtime = self.validate_collection_configuration(policy)?;
        let registered = self
            .threshold_proposal_signing_key(registration)
            .map_err(denied)?;
        let active = self
            .threshold_proposal_signing_key(&snapshot)
            .map_err(denied)?;
        if registered.id() != active.id() || registered.as_bytes() != active.as_bytes() {
            return Err(denied("collector proposal authority is no longer active"));
        }
        let selector = AdmissionIdentifier::try_new("request_id", &presented.body.request_id)
            .map_err(denied)?;
        let operation_id = crate::admission_operation::AdmissionOperationId::from_persisted(
            presented.body.proposal_id.clone(),
        )
        .map_err(denied)?;
        let now_ms = runtime.refresh_trusted_time(
            now.checked_mul(1000)
                .ok_or_else(|| denied("collection time overflow"))?,
        )?;
        let (operation, retained) = runtime
            .store
            .load_retained_tool_request(&operation_id, &runtime.fence, now_ms)
            .map_err(denied)?
            .ok_or_else(|| denied("original request material is unavailable"))?;
        let binding = operation.binding();
        if operation.state() != AdmissionOperationState::ApprovalRequired
            || binding.request_id() != &selector
            || binding.coordinator_authority_id().as_str() != runtime.fence.store_uuid
            || binding.policy_hash().as_str() != self.config.policy_hash
            || binding.operation_id() != &operation_id
        {
            return Err(denied(
                "original admission is not eligible for approval collection",
            ));
        }
        retained.validate_binding(binding).map_err(denied)?;
        let request = retained.request_for_revalidation();
        let now = now_ms / 1000;
        let initial = self
            .verify_capability_full_pre_admit(
                &snapshot,
                &request.capability,
                request.federated_origin_kernel_id.as_deref(),
                now,
            )
            .map_err(denied)?;
        self.check_revocation(&request.capability).map_err(denied)?;
        self.validate_delegation_admission(&request.capability)
            .map_err(denied)?;
        check_subject_binding(&request.capability, &request.agent_id).map_err(denied)?;
        // Only the original capability-bound agent may submit. Subject pins
        // corroborate that verified identity and cannot authorize a submitter.
        let subject_id = initial.subject();
        let submitter = registration
            .resolve(AuthorityRole::Subject, &subject_id)
            .filter(|key| key.id() == subject_id)
            .ok_or_else(|| denied("collector lacks the original Subject pin"))?;

        let matching = resolve_required_matching_grants(
            &request.capability,
            &request.tool_name,
            &request.server_id,
            &request.arguments,
            request.model_metadata.as_ref(),
        )
        .map_err(denied)?;
        let current_plan = self.durable_post_return_plan().map_err(denied)?;
        let required = self.security_pre_dispatch_policy == SecurityPreDispatchPolicy::Enforce;
        let hook_installed = self.security_pre_dispatch_hook.is_some();
        let native_authority = self.native_security_authority_binding().map_err(denied)?;
        if !retained
            .security_binding()
            .map_or(!required && !hook_installed, |binding| {
                binding.matches_requirements(required, hook_installed, native_authority.as_ref())
            })
        {
            return Err(denied(
                "security requirements changed since original admission",
            ));
        }
        self.validate_original_authority_profile(&retained)
            .map_err(denied)?;
        // Collection checks retained identity as historical data. Only a fresh
        // invocation can supply the trusted context required for execution.
        if immutable_tool_admission_request_hash(
            request,
            &matching,
            &current_plan,
            retained.security_binding(),
            retained.authority_profile(),
            retained.frozen_receipt_signing_identity(),
            retained.admitted_receipt_metadata(),
        )
        .map_err(denied)?
            != *binding.immutable_request_hash()
        {
            return Err(denied(
                "current request routing or post-return policy changed",
            ));
        }
        let proposal = operation
            .threshold_proposal()
            .ok_or_else(|| denied("pending admission has no signed proposal"))?;
        if proposal.body.proposal_id != binding.operation_id().as_str() {
            return Err(denied("pending proposal belongs to another operation"));
        }
        if !matches!(
            self.verified_original_threshold_route(
                &operation,
                Some(presented),
                AdmissionAuthorityUse::Fresh,
            )
            .map_err(denied)?,
            OriginalThresholdRoute::CumulativeParked
        ) {
            return Err(denied(
                "approval collection requires the original cumulative parked route",
            ));
        }
        let requirement = self
            .revalidated_threshold_requirement(request, &operation, now)
            .map_err(denied)?;
        self.validate_cumulative_threshold_proposal(&snapshot, request, proposal, requirement, now)
            .map_err(denied)?;
        self.validate_cumulative_threshold_proposal(
            &snapshot,
            request,
            presented,
            requirement,
            now,
        )
        .map_err(denied)?;
        let digest = proposal.artifact_digest().map_err(denied)?;
        if proposal.body() != presented.body()
            || operation
                .threshold_proposal_hash()
                .is_none_or(|expected| expected.as_str() != digest)
        {
            return Err(denied(
                "presented proposal does not match the authenticated pending proposal",
            ));
        }
        let intent = request
            .governed_intent
            .as_ref()
            .ok_or_else(|| denied("original governed intent is unavailable"))?;
        let refreshed_ms = runtime.refresh_trusted_time(now_ms)?;
        let current_requirement = self
            .threshold_approval_requirement(request, refreshed_ms / 1000)
            .map_err(denied)?;
        if &current_requirement != requirement {
            return Err(denied(
                "threshold policy changed during collection validation",
            ));
        }
        let verified = self
            .verify_capability_full_pre_admit(
                &snapshot,
                &request.capability,
                request.federated_origin_kernel_id.as_deref(),
                runtime.refresh_trusted_time(refreshed_ms)? / 1000,
            )
            .map_err(denied)?;
        if !initial.same_verified_body(&verified) || verified.subject() != subject_id {
            return Err(denied(
                "verified capability changed during collection validation",
            ));
        }
        self.check_revocation(&request.capability).map_err(denied)?;
        self.validate_delegation_admission(&request.capability)
            .map_err(denied)?;
        // Preserve the same alternative-grant semantics as tool admission,
        // using refreshed time after current-authority lookups. The pending
        // operation proves prior guard admission, not execution authority.
        // Execution re-evaluates guards and one-shot proofs independently.
        let current_now = runtime.refresh_trusted_time(refreshed_ms)? / 1000;
        if !matching.iter().any(|candidate| {
            self.validate_governed_transaction_pure(
                request,
                &request.capability,
                candidate.grant,
                GovernedValidationContext {
                    snapshot: &snapshot,
                    parent_context: None,
                    now: current_now,
                },
            )
            .is_ok()
        }) {
            return Err(denied("original governed intent is no longer admissible"));
        }
        self.validate_cumulative_threshold_proposal(
            &snapshot,
            request,
            proposal,
            requirement,
            runtime.refresh_trusted_time(refreshed_ms)? / 1000,
        )
        .map_err(denied)?;
        // Re-read through the qualified store after potentially slow authority
        // checks. A changed operation, new ambiguity or fenced owner cannot be
        // hidden by the earlier snapshot. Collection remains separate from the
        // independent execution admission and its durable replay reservation.
        self.validate_collection_configuration(policy)?;
        let (current, original) = runtime
            .store
            .load_retained_tool_request(
                &operation_id,
                &runtime.fence,
                runtime.refresh_trusted_time(refreshed_ms)?,
            )
            .map_err(denied)?
            .ok_or_else(|| denied("original request disappeared during validation"))?;
        if current != operation || original.canonical_bytes() != retained.canonical_bytes() {
            return Err(denied(
                "original admission changed during collection validation",
            ));
        }
        let subject = snapshot
            .resolve(AuthorityRole::Subject, &verified.subject())
            .filter(|key| key.id() == subject_id && key.as_bytes() == submitter.as_bytes())
            .ok_or_else(|| denied("current Subject pin differs from the registered agent"))?;
        ThresholdApprovalProposalCreationContext::new(ThresholdApprovalProposalCreationParameters {
            matched_request: ThresholdApprovalRequest::new(
                &request.request_id,
                &request.server_id,
                &request.tool_name,
            )
            .map_err(denied)?,
            requirement: requirement.clone(),
            subject,
            governed_intent_hash: intent.binding_hash().map_err(denied)?,
            authorization_capability_hash:
                crate::threshold_approval::authorization_capability_hash(&request.capability)
                    .map_err(denied)?,
            authorizing_capability_expires_at: verified.expires_at(),
            governed_operation_expires_at: intent
                .governed_operation_expires_at()
                .unwrap_or(u64::MAX),
            submitter: Some(submitter),
            separation_of_duties: policy.require_submitter_separation(),
        })
    }
}

fn denied(error: impl std::fmt::Display) -> ApprovalStoreError {
    ApprovalStoreError::Invalid(error.to_string())
}
