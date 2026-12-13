//! Cumulative approval holds, proposal issuance, and budget authorization.

use super::*;

impl ChioKernel {
    pub(super) fn cumulative_approval_request_for_grant(
        &self,
        snapshot: &crate::kernel::authorities::KernelAuthoritySnapshot,
        request: &ToolCallRequest,
        matching: &MatchingGrant<'_>,
        admission: Option<&DurableToolAdmission>,
        now: u64,
    ) -> Result<Option<BudgetCumulativeApprovalRequest>, KernelError> {
        use chio_core::capability::cumulative_approval::verify_cumulative_approval_constraints;

        let cumulative_constraint_count = matching
            .grant
            .constraints
            .iter()
            .filter(|constraint| {
                matches!(
                    constraint,
                    Constraint::RequireCumulativeApprovalAbove { .. }
                )
            })
            .count();
        if cumulative_constraint_count == 0 {
            return Ok(None);
        }
        if cumulative_constraint_count != 1 {
            return Err(KernelError::GovernedTransactionDenied(
                "a matching grant must contain exactly one cumulative approval constraint"
                    .to_owned(),
            ));
        }
        // A configured cumulative profile must be able to issue an admissible
        // proposal before reserving an allowance that could require approval.
        self.ensure_threshold_proposal_signer_ready(snapshot)?;
        let admission = admission.ok_or_else(|| {
            KernelError::DurableAdmission(
                "cumulative approval requires a durable admission operation".to_owned(),
            )
        })?;
        let peer = self
            .capability_negotiation_for_remote(request.federated_origin_kernel_id.as_deref(), now)
            .map_err(KernelError::GovernedTransactionDenied)?;
        if !peer.supports(chio_core::capability::features::CUMULATIVE_APPROVAL_BUDGET) {
            return Err(KernelError::GovernedTransactionDenied(
                "cumulative approval budgets were not negotiated".to_owned(),
            ));
        }
        let cap = &request.capability;
        let direct_root = self
            .negotiated_capability_root(cap, &peer)
            .map_err(KernelError::GovernedTransactionDenied)?;
        let verified = snapshot
            .current_capability_issuer(&cap.issuer)
            .ok_or_else(|| chio_core_types::Error::AttenuationViolation {
                reason: "cumulative approval capability issuer is not trusted".to_owned(),
            })
            .and_then(|issuer| {
                verify_cumulative_approval_constraints(cap, &[issuer], direct_root.as_ref())
            })
            .map_err(|error| KernelError::GovernedTransactionDenied(error.to_string()))?;
        let mut matching_constraints = verified
            .into_iter()
            .filter(|constraint| constraint.grant_index == matching.index);
        let constraint = matching_constraints.next().ok_or_else(|| {
            KernelError::GovernedTransactionDenied(
                "cumulative approval verification omitted the matching grant".to_owned(),
            )
        })?;
        if matching_constraints.next().is_some() {
            return Err(KernelError::GovernedTransactionDenied(
                "cumulative approval verification produced an ambiguous grant".to_owned(),
            ));
        }
        let intent = request.governed_intent.as_ref().ok_or_else(|| {
            KernelError::GovernedTransactionDenied(
                "cumulative approval requires a governed transaction intent".to_owned(),
            )
        })?;
        if intent.server_id != request.server_id || intent.tool_name != request.tool_name {
            return Err(KernelError::GovernedTransactionDenied(
                "cumulative approval intent target does not match the request".to_owned(),
            ));
        }
        let requested_authorized = intent.max_amount.clone().ok_or_else(|| {
            KernelError::GovernedTransactionDenied(
                "cumulative approval intent requires a maximum amount".to_owned(),
            )
        })?;
        if requested_authorized.currency != constraint.threshold.currency {
            return Err(KernelError::GovernedTransactionDenied(
                "cumulative approval intent currency does not match the capability".to_owned(),
            ));
        }
        Ok(Some(BudgetCumulativeApprovalRequest {
            operation_id: admission.operation_id().to_owned(),
            account_key: BudgetCumulativeApprovalAccountKey {
                authority_id: constraint.authority_id.to_hex(),
                owner_id: constraint.owner_id,
                approval_budget_id: constraint.approval_budget_id,
                approval_budget_epoch: constraint.approval_budget_epoch,
                root_grant_hash: constraint.root_grant_hash,
                delegation_root_id: constraint.delegation_root_id,
                root_binding_digest: constraint.root_binding_digest,
                currency: constraint.threshold.currency.clone(),
            },
            authority_threshold: constraint.authority_threshold,
            effective_threshold: constraint.threshold,
            requested_authorized,
        }))
    }

    pub(super) fn ensure_cumulative_approval_proposal(
        &self,
        snapshot: &crate::kernel::authorities::KernelAuthoritySnapshot,
        request: &ToolCallRequest,
        required: &ApprovalRequiredBudgetHold,
        admission: &mut DurableToolAdmission,
        trusted_now_unix_ms: u64,
    ) -> Result<chio_core::capability::governance::ThresholdApprovalProposal, KernelError> {
        let trusted_now_unix_ms = self.refresh_admission_trusted_time(trusted_now_unix_ms)?;
        let now = trusted_now_unix_ms / 1_000;
        if admission.operation.state() == AdmissionOperationState::ApprovalRequired {
            if admission
                .operation
                .budget_hold_id()
                .is_none_or(|hold_id| hold_id.as_str() != required.hold_id)
            {
                return Err(KernelError::DurableAdmission(
                    "retained approval proposal changed its budget hold".to_owned(),
                ));
            }
            let proposal = admission
                .operation
                .threshold_proposal()
                .cloned()
                .ok_or_else(|| {
                    KernelError::DurableAdmission(
                        "approval-required operation omitted its stored proposal".to_owned(),
                    )
                })?;
            let route = self.verified_original_threshold_route(
                &admission.operation,
                request.threshold_approval_proposal.as_ref(),
                crate::admission_operation::AdmissionAuthorityUse::Fresh,
            )?;
            if route != crate::admission_operation::OriginalThresholdRoute::CumulativeParked
                || proposal.body.proposal_id != admission.operation_id()
            {
                return Err(KernelError::DurableAdmission(
                    "retained threshold proposal changed its admission operation".into(),
                ));
            }
            let requirement =
                self.revalidated_threshold_requirement(request, &admission.operation, now)?;
            self.validate_cumulative_threshold_proposal(
                snapshot,
                request,
                &proposal,
                requirement,
                now,
            )?;
            let digest = proposal
                .artifact_digest()
                .map_err(|error| KernelError::GovernedTransactionDenied(error.to_string()))?;
            if admission
                .operation
                .threshold_proposal_hash()
                .is_none_or(|expected| expected.as_str() != digest)
            {
                return Err(KernelError::DurableAdmission(
                    "retained threshold proposal digest mismatch".into(),
                ));
            }
            return Ok(proposal);
        }
        let requirement = self.threshold_approval_requirement(request, now)?;
        let intent = request.governed_intent.as_ref().ok_or_else(|| {
            KernelError::GovernedTransactionDenied(
                "cumulative approval requires a governed transaction intent".to_owned(),
            )
        })?;
        let intent_hash = intent
            .binding_hash()
            .map_err(|error| KernelError::GovernedTransactionDenied(error.to_string()))?;
        let capability_digest = sha256_hex(
            &canonical_json_bytes(&request.capability)
                .map_err(|error| KernelError::GovernedTransactionDenied(error.to_string()))?,
        );
        let proposal_created_at = required.metadata.recorded_at_unix_seconds.ok_or_else(|| {
            KernelError::DurableAdmission(
                "cumulative approval authorization omitted its durable timestamp".to_owned(),
            )
        })?;
        // A bound nonce is verified at the proposal's creation time from here
        // on, and that time comes from the budget authority's clock rather than
        // the admission clock that already found the nonce live. Refuse to park
        // a nonce that has expired by the proposal's own clock.
        if let Some(nonce) = admission.issued_nonce() {
            let created_at_unix_ms = proposal_created_at.checked_mul(1_000).ok_or_else(|| {
                KernelError::DurableAdmission(
                    "approval proposal creation time overflows".to_owned(),
                )
            })?;
            crate::kernel::admission_coordinator::require_live_nonce(nonce, created_at_unix_ms)?;
        }
        let proposal_deadline =
            chio_core::capability::governance::ThresholdApprovalProposalBody::proposal_deadline(
                proposal_created_at,
                requirement.timeout_seconds,
                request.capability.expires_at,
                intent.governed_operation_expires_at(),
            )
            .map_err(|error| KernelError::GovernedTransactionDenied(error.to_string()))?;
        let proposal = self.sign_threshold_proposal(
            snapshot,
            chio_core::capability::governance::ThresholdApprovalProposalBody {
                schema: chio_core::capability::governance::THRESHOLD_APPROVAL_PROPOSAL_SCHEMA
                    .to_owned(),
                proposal_id: admission.operation_id().to_owned(),
                request_id: request.request_id.clone(),
                governed_intent_hash: intent_hash,
                subject: request.capability.subject,
                authorizing_capability_digest: capability_digest,
                policy_hash: requirement.policy_hash.clone(),
                threshold: requirement.threshold,
                eligible_set_digest: requirement.eligible_set_digest.clone(),
                proposal_created_at,
                proposal_deadline,
                policy_authority: self.threshold_proposal_signing_key(snapshot)?.id(),
            },
        )?;
        self.validate_cumulative_threshold_proposal(
            snapshot,
            request,
            &proposal,
            &requirement,
            now,
        )?;
        let proposal_hash = AdmissionDigest::try_new(
            "threshold_proposal_hash",
            proposal
                .artifact_digest()
                .map_err(|error| KernelError::GovernedTransactionDenied(error.to_string()))?,
        )?;
        // The issuer must have independently enrolled this operation and
        // proposal before the first durable write. The command is not proof.
        #[cfg(test)]
        if let Some(observer) = self.test_cumulative_observer() {
            observer.observe_cumulative_issuance(
                snapshot,
                request,
                admission.operation.binding(),
                (required, trusted_now_unix_ms),
                &proposal,
                &requirement,
            )?;
        }
        let _issuance_fence = self.require_original_cumulative_issuance(
            &admission.operation,
            &proposal,
            &requirement,
        )?;
        admission.operation = self.apply_admission_command(
            admission.operation.clone(),
            vec![
                AdmissionAttachment::ThresholdProposalHash(proposal_hash),
                AdmissionAttachment::BudgetHoldId(AdmissionIdentifier::try_new(
                    "budget_hold_id",
                    required.hold_id.clone(),
                )?),
                AdmissionAttachment::ThresholdProposal(Box::new(proposal.clone())),
                AdmissionAttachment::ThresholdApprovalRequirement(Box::new(requirement)),
            ],
            AdmissionOperationState::ApprovalRequired,
            trusted_now_unix_ms,
        )?;
        Ok(proposal)
    }

    pub(in crate::kernel) fn validate_cumulative_threshold_proposal(
        &self,
        snapshot: &crate::kernel::authorities::KernelAuthoritySnapshot,
        request: &ToolCallRequest,
        proposal: &chio_core::capability::governance::ThresholdApprovalProposal,
        requirement: &chio_core::capability::threshold_approval::ThresholdApprovalRequirement,
        now: u64,
    ) -> Result<(), KernelError> {
        use crate::threshold_approval::{
            authorization_capability_hash, verify_threshold_approval_proposal,
            ThresholdApprovalProposalVerificationInput,
        };
        // Budget persistence and policy lookup may cross a clock boundary.
        // Refresh from the trusted runtime, never from the proposal's timestamps.
        let now = self.refresh_admission_trusted_time(
            chio_security_types::clock::UnixMillis::from_secs(now)?.get(),
        )? / 1_000;
        let intent = request.governed_intent.as_ref().ok_or_else(|| {
            KernelError::GovernedTransactionDenied(
                "cumulative approval requires a governed transaction intent".into(),
            )
        })?;
        let intent_hash = intent
            .binding_hash()
            .map_err(|error| KernelError::GovernedTransactionDenied(error.to_string()))?;
        let capability_hash = authorization_capability_hash(&request.capability)
            .map_err(|error| KernelError::GovernedTransactionDenied(error.to_string()))?;
        verify_threshold_approval_proposal(
            &ThresholdApprovalProposalVerificationInput {
                request_id: &request.request_id,
                governed_intent_hash: &intent_hash,
                subject: &request.capability.subject,
                authorization_capability_hash: &capability_hash,
                authorizing_capability_expires_at: request.capability.expires_at,
                governed_operation_expires_at: intent
                    .governed_operation_expires_at()
                    .unwrap_or(u64::MAX),
                policy_hash: &self.config.policy_hash,
                proposal,
                expected_policy_authority: &self.threshold_proposal_signing_key(snapshot)?.id(),
                keys: snapshot,
                now,
            },
            requirement,
        )
        .map_err(|error| KernelError::GovernedTransactionDenied(error.to_string()))?;
        Ok(())
    }

    pub(super) fn authorize_cumulative_approval(
        &self,
        snapshot: &crate::kernel::authorities::KernelAuthoritySnapshot,
        request: &ToolCallRequest,
        grant_index: usize,
        required: &ApprovalRequiredBudgetHold,
        admission: &mut DurableToolAdmission,
        trusted_now_unix_ms: u64,
    ) -> Result<crate::budget_store::BudgetHoldMutationDecision, KernelError> {
        let proposal = self.ensure_cumulative_approval_proposal(
            snapshot,
            request,
            required,
            admission,
            trusted_now_unix_ms,
        )?;
        let trusted_now_unix_ms = self.refresh_admission_trusted_time(trusted_now_unix_ms)?;
        let intent_hash = request
            .governed_intent
            .as_ref()
            .ok_or_else(|| {
                KernelError::GovernedTransactionDenied(
                    "cumulative approval requires a governed transaction intent".to_owned(),
                )
            })?
            .binding_hash()
            .map_err(|error| KernelError::GovernedTransactionDenied(error.to_string()))?;
        let original = admission
            .operation
            .threshold_approval_requirement()
            .ok_or_else(|| {
                KernelError::DurableAdmission(
                    "threshold proposal lacks its original requirement".into(),
                )
            })?;
        let verified = self.validate_governed_threshold_set(
            snapshot,
            request,
            &request.capability,
            &intent_hash,
            trusted_now_unix_ms / 1_000,
            crate::kernel::governed_validation::ThresholdRequirementSource::Pending(
                &admission.operation,
            ),
        )?;
        // Both signatures have been authenticated against the same stored
        // requirement. Re-signing the same body preserves proposal identity.
        if verified.replay.proposal().body() != proposal.body()
            || verified.replay.requirement() != original
        {
            return Err(KernelError::GovernedTransactionDenied(
                "threshold approval request does not carry the stored proposal".to_owned(),
            ));
        }
        let approval_set_digest = verified
            .body
            .approval_set_hash()
            .map_err(|error| KernelError::GovernedTransactionDenied(error.to_string()))?;
        // A retained hold records its original owner for audit, not authority
        // to mutate after restart. The store verifies that historical owner
        // separately from this runtime's current fenced mutation authority.
        let (_, authority) = self.durable_budget_binding(admission, &request.capability)?;
        // Authorizing the hold is itself a mutation. Recheck both signed
        // inputs against the original host before committing the budget.
        let trusted_now_unix_ms = self.refresh_admission_trusted_time(trusted_now_unix_ms)?;
        let _approval_fence = self.require_original_threshold_set(
            &admission.operation,
            crate::admission_operation::AdmissionAuthorityUse::Fresh,
            &verified.replay,
            request,
            Some(trusted_now_unix_ms),
        )?;
        let decision = self.with_budget_store(|store| {
            Ok(
                store.authorize_cumulative_approval(BudgetAuthorizeCumulativeApprovalRequest {
                    capability_id: request.capability.id.clone(),
                    grant_index,
                    operation_id: admission.operation_id().to_owned(),
                    hold_id: required.hold_id.clone(),
                    admission_binding: required.admission_binding.clone(),
                    approval_set_digest,
                    event_id: format!("{}:authorize-cumulative", required.hold_id),
                    authority: Some(authority),
                })?,
            )
        })?;
        let mutation = match decision {
            BudgetCumulativeApprovalAuthorizationDecision::Authorized(mutation)
            | BudgetCumulativeApprovalAuthorizationDecision::AlreadyAuthorized(mutation) => {
                mutation
            }
        };
        admission.operation = self.apply_admission_command(
            admission.operation.clone(),
            Vec::new(),
            AdmissionOperationState::BudgetAuthorized,
            trusted_now_unix_ms,
        )?;
        Ok(mutation)
    }
}
