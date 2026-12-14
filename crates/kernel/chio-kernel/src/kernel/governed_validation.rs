//! Governed-admission validators for `ChioKernel`.
//!
//! Keeps approval tokens, runtime-attestation requirements, metered billing,
//! call-chain context validation, autonomy bond validation, and governed
//! transaction receipt evidence out of the capability and budget validation
//! module.

use chio_appraisal::VerifiedRuntimeAttestationRecord;

use super::*;
use crate::kernel::key_resolver::KernelKeyResolver;
use crate::runtime::ApprovalArtifactEvidence;
use chio_core::canonical::CanonicalBytes;
use chio_core_types::crypto::{ensure_schema_role, AuthorityRole, KeyId, RoleKeyResolver};
use chio_credit::{CREDIT_BOND_ARTIFACT_SCHEMA, CREDIT_BOND_REPORT_SCHEMA};

type VerifiedDispatchApproval = (String, KeyId, KernelKeyResolver);

// Retain only the selected verification key and its role. Neither a signer
// nor the rest of the snapshot is needed to authenticate this evidence.
#[derive(Debug, Clone)]
pub(super) struct VerifiedApprovalAuthority {
    pin: KeyId,
    keys: KernelKeyResolver,
}

#[derive(Clone)]
pub(super) struct AdmittedApprovalProof {
    authority: VerifiedApprovalAuthority,
    // The threshold variant retains its signed evidence in the reservation.
    singular: Option<Arc<GovernedApprovalToken>>,
    original_call: Arc<CanonicalBytes>,
}

impl std::fmt::Debug for AdmittedApprovalProof {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AdmittedApprovalProof")
            .field("pin", &self.authority.pin)
            .finish_non_exhaustive()
    }
}

fn has_approval_artifacts(request: &ToolCallRequest) -> bool {
    request.approval_token.is_some()
        || !request.approval_tokens.is_empty()
        || request.threshold_approval_proposal.is_some()
}

fn approval_mismatch() -> KernelError {
    KernelError::GovernedTransactionDenied(
        "approval evidence does not match the admitted tool request".into(),
    )
}

// An equality guard within this admission. Preserve the existing separation
// between the call and its per-attempt credentials without adding a wire ID.
fn original_call(request: &ToolCallRequest) -> Result<CanonicalBytes, KernelError> {
    CanonicalBytes::from_serializable(&request.attempt_identity())
        .map_err(|error| KernelError::GovernedTransactionDenied(error.to_string()))
}

impl VerifiedApprovalReservation {
    /// The durable row is not a signing authority. Authenticate its physical
    /// proposal with the pin from the same admission before comparing bodies.
    pub(super) fn require_parked_approval(
        &self,
        stored: &chio_core::capability::governance::ThresholdApprovalProposal,
        requirement: &chio_core::capability::threshold_approval::ThresholdApprovalRequirement,
    ) -> Result<(), KernelError> {
        let replay = self
            .threshold_replay
            .as_ref()
            .ok_or_else(approval_mismatch)?;
        let VerifiedApprovalAuthority { pin, keys } = &self.proof.authority;
        if self.proof.singular.is_some()
            || !stored
                .verify_signature(pin, keys)
                .map_err(|_| approval_mismatch())?
            || stored.body() != replay.proposal().body()
            || requirement != replay.requirement()
        {
            return Err(approval_mismatch());
        }
        Ok(())
    }
}

impl ValidatedGovernedAdmission {
    /// Every governed call must carry its original validation through receipt
    /// creation. Only an ungoverned request can lack that validation entirely.
    pub(crate) fn receipt_approval_evidence<'a>(
        validated: Option<&'a Self>,
        request: &'a ToolCallRequest,
    ) -> Result<Option<ApprovalArtifactEvidence<'a>>, KernelError> {
        match validated {
            Some(original) if request.governed_intent.is_some() => {
                original.approval_evidence(request)
            }
            None if request.governed_intent.is_none() && !has_approval_artifacts(request) => {
                Ok(None)
            }
            _ => Err(approval_mismatch()),
        }
    }

    /// Borrow verification material only for the call that earned it. This
    /// checks identity without renewing approval or authorizing another use.
    pub(crate) fn approval_evidence<'a>(
        &'a self,
        request: &'a ToolCallRequest,
    ) -> Result<Option<ApprovalArtifactEvidence<'a>>, KernelError> {
        let Some(reservation) = &self.approval_reservation else {
            if self.verified_payee_binding.is_some() || has_approval_artifacts(request) {
                return Err(approval_mismatch());
            }
            return Ok(None);
        };
        let proof = &reservation.proof;
        if proof.original_call.as_ref() != &original_call(request)? {
            return Err(approval_mismatch());
        }
        let VerifiedApprovalAuthority { pin, keys } = &proof.authority;
        let evidence = match (&proof.singular, &reservation.threshold_replay) {
            (Some(_), None) => ApprovalArtifactEvidence::Singular {
                expected_approver: pin,
                keys,
            },
            (None, Some(retained)) => ApprovalArtifactEvidence::Threshold {
                retained,
                expected_policy_authority: pin,
                keys,
            },
            _ => return Err(approval_mismatch()),
        };
        let digest = request
            .approval_artifact_digest(Some(&evidence))
            .map_err(|error| KernelError::GovernedTransactionDenied(error.to_string()))?
            .ok_or_else(approval_mismatch)?;
        if digest != reservation.approval_set_hash {
            return Err(approval_mismatch());
        }
        // The retained token was authenticated at admission. Compare its body
        // only after checking the submitted signature under that exact pin.
        if let Some(original) = &proof.singular {
            let submitted = request
                .approval_token
                .as_ref()
                .ok_or_else(approval_mismatch)?;
            if original.body() != submitted.body() || digest != reservation.threshold_proposal_hash
            {
                return Err(approval_mismatch());
            }
        } else if let Some(replay) = &reservation.threshold_replay {
            if replay.verified_set().threshold_proposal_hash()
                != reservation.threshold_proposal_hash
            {
                return Err(approval_mismatch());
            }
        }
        if let Some(payee) = &self.verified_payee_binding {
            let intent = request
                .governed_intent
                .as_ref()
                .ok_or_else(approval_mismatch)?;
            let commerce = intent.commerce.as_ref().ok_or_else(approval_mismatch)?;
            if payee.pre_action_authority_digest() != digest
                || payee.beneficiary_id() != commerce.seller
                || Some(payee.settlement_destination_ref())
                    != commerce.settlement_destination_ref.as_deref()
                || payee.economic_intent_digest()
                    != intent.binding_hash().map_err(|error| {
                        KernelError::GovernedTransactionDenied(error.to_string())
                    })?
            {
                return Err(approval_mismatch());
            }
        }
        Ok(Some(evidence))
    }
}

pub(super) enum ThresholdRequirementSource<'a> {
    Live,
    Pending(&'a crate::admission_operation::AdmissionOperationV1),
}

#[path = "governed_validation/tool_approval.rs"]
mod tool_approval;
#[path = "governed_validation/verified_outcome.rs"]
mod verified_outcome;

use verified_outcome::validate_verified_outcome_request;

// Check presence before any optional intent or call-chain handling. A null or
// malformed value still presents a retired proof and must never mean absence.
fn reject_retired_call_chain_proofs(request: &ToolCallRequest) -> Result<(), KernelError> {
    if request
        .governed_intent
        .as_ref()
        .and_then(|intent| intent.context.as_ref())
        .and_then(serde_json::Value::as_object)
        .is_some_and(|context| {
            context.contains_key("callChainContinuation")
                || context.contains_key("callChainUpstreamProof")
        })
    {
        return Err(KernelError::GovernedTransactionDenied(
            "retired governed call_chain proof is not accepted".to_string(),
        ));
    }
    Ok(())
}

impl ChioKernel {
    fn validate_bound_tool_invocation(
        request: &ToolCallRequest,
        cap: &CapabilityToken,
    ) -> Result<(), KernelError> {
        use chio_core::capability::governance::GovernedTransactionIntentBody;

        let Some(GovernedTransactionIntentBody::BoundToolInvocation {
            capability_id,
            parameters_hash,
        }) = request.governed_intent.as_ref().map(|intent| &intent.body)
        else {
            return Err(KernelError::GovernedTransactionDenied(
                "bound tool invocation is required for tool approval".to_string(),
            ));
        };
        if capability_id.is_empty() || capability_id != &cap.id {
            return Err(KernelError::GovernedTransactionDenied(
                "bound tool invocation capability does not match the authorizing capability"
                    .to_string(),
            ));
        }
        let canonical_arguments = canonical_json_bytes(&request.arguments).map_err(|error| {
            KernelError::GovernedTransactionDenied(format!(
                "bound tool invocation arguments are not canonicalizable: {error}"
            ))
        })?;
        if chio_core::sha256(&canonical_arguments) != *parameters_hash {
            return Err(KernelError::GovernedTransactionDenied(
                "bound tool invocation parameter hash does not match the tool call arguments"
                    .to_string(),
            ));
        }
        Ok(())
    }

    pub(crate) fn threshold_approval_requirement(
        &self,
        request: &ToolCallRequest,
        now: u64,
    ) -> Result<chio_core::capability::threshold_approval::ThresholdApprovalRequirement, KernelError>
    {
        let peer = self
            .capability_negotiation_for_remote(request.federated_origin_kernel_id.as_deref(), now)
            .map_err(KernelError::GovernedTransactionDenied)?;
        if !peer.supports(chio_core::capability::features::THRESHOLD_GOVERNED_APPROVALS) {
            return Err(KernelError::GovernedTransactionDenied(
                "threshold governed approvals were not negotiated".to_string(),
            ));
        }
        let resolver = self
            .threshold_approval_requirement_resolver
            .as_ref()
            .ok_or_else(|| {
                KernelError::GovernedTransactionDenied(
                    "threshold approval requirement resolver is unavailable".to_string(),
                )
            })?;
        let requirement = resolver
            .resolve_requirement(
                &self.config.policy_hash,
                &request.server_id,
                &request.tool_name,
            )
            .map_err(|error| {
                KernelError::GovernedTransactionDenied(format!(
                    "threshold approval requirement resolution failed: {error}"
                ))
            })?
            .ok_or_else(|| {
                KernelError::GovernedTransactionDenied(
                    "request has no matching threshold approval policy requirement".to_string(),
                )
            })?;
        requirement
            .validate()
            .map_err(KernelError::GovernedTransactionDenied)?;
        if requirement.policy_hash != self.config.policy_hash {
            return Err(KernelError::GovernedTransactionDenied(
                "threshold approval requirement is stale for the active policy".to_string(),
            ));
        }
        Ok(requirement)
    }

    pub(crate) fn validate_active_response_intent(
        &self,
        request: &ToolCallRequest,
        cap: &CapabilityToken,
        intent: &chio_core::capability::governance::GovernedTransactionIntent,
        now: u64,
    ) -> Result<(), KernelError> {
        use chio_core::capability::governance::{
            GovernedTransactionIntentBody, ACTIVE_RESPONSE_PLAN_TOOL_NAME,
            ACTIVE_RESPONSE_SERVER_ID,
        };

        let GovernedTransactionIntentBody::ActiveResponsePlan(plan) = &intent.body else {
            return Ok(());
        };
        let peer = self
            .capability_negotiation_for_remote(request.federated_origin_kernel_id.as_deref(), now)
            .map_err(KernelError::GovernedTransactionDenied)?;
        if !peer.supports(chio_core::capability::features::GOVERNED_ACTIVE_RESPONSE_PLAN) {
            return Err(KernelError::GovernedTransactionDenied(
                "governed active-response plans were not negotiated".to_string(),
            ));
        }
        plan.validate()
            .map_err(|error| KernelError::GovernedTransactionDenied(error.to_string()))?;
        let capability_hash = sha256_hex(&canonical_json_bytes(cap).map_err(|error| {
            KernelError::GovernedTransactionDenied(format!(
                "operator capability is not canonical: {error}"
            ))
        })?);
        if intent.id != plan.plan_id
            || request.request_id != plan.plan_id
            || intent.server_id != ACTIVE_RESPONSE_SERVER_ID
            || intent.tool_name != ACTIVE_RESPONSE_PLAN_TOOL_NAME
            || plan.operator_capability_id != cap.id
            || plan.operator_capability_hash != capability_hash
            || plan.operator_capability_expires_at != cap.expires_at
            || plan.executor_subject.id() != cap.subject
            || now >= plan.expires_at
        {
            return Err(KernelError::GovernedTransactionDenied(
                "active-response intent does not match its request or operator capability"
                    .to_string(),
            ));
        }
        let plan_body_effects = plan
            .canonical_plan_body
            .get("effects")
            .ok_or_else(|| {
                KernelError::GovernedTransactionDenied(
                    "active-response plan body must contain an effects list".to_string(),
                )
            })
            .and_then(|effects| {
                serde_json::from_value::<
                    Vec<chio_core::capability::governance::GovernedResponseEffect>,
                >(effects.clone())
                .map_err(|_| {
                    KernelError::GovernedTransactionDenied(
                        "active-response plan body effects list is invalid".to_string(),
                    )
                })
            })?;
        if plan_body_effects != plan.ordered_effects {
            return Err(KernelError::GovernedTransactionDenied(
                "active-response plan body effects do not match ordered effects".to_string(),
            ));
        }
        for effect in &plan.ordered_effects {
            let covered = cap.scope.grants.iter().any(|grant| {
                grant.server_id == ACTIVE_RESPONSE_SERVER_ID
                    && grant.tool_name == effect.tool_name()
                    && grant.operations.contains(&Operation::Invoke)
            });
            if !covered {
                return Err(KernelError::GovernedTransactionDenied(format!(
                    "operator capability does not grant active-response effect {}",
                    effect.tool_name()
                )));
            }
        }
        Ok(())
    }

    fn governed_requirements(
        grant: &ToolGrant,
    ) -> (
        bool,
        Option<u64>,
        Option<String>,
        Option<RuntimeAssuranceTier>,
        Option<GovernedAutonomyTier>,
    ) {
        let mut intent_required = false;
        let mut approval_threshold_units = None;
        let mut seller = None;
        let mut minimum_runtime_assurance = None;
        let mut minimum_autonomy_tier = None;

        for constraint in &grant.constraints {
            match constraint {
                Constraint::GovernedIntentRequired => {
                    intent_required = true;
                }
                Constraint::RequireApprovalAbove { threshold_units } => {
                    approval_threshold_units = Some(
                        approval_threshold_units.map_or(*threshold_units, |current: u64| {
                            current.max(*threshold_units)
                        }),
                    );
                }
                Constraint::SellerExact(expected_seller) => {
                    seller = Some(expected_seller.clone());
                }
                Constraint::MinimumRuntimeAssurance(required_tier) => {
                    minimum_runtime_assurance = Some(
                        minimum_runtime_assurance
                            .map_or(*required_tier, |current: RuntimeAssuranceTier| {
                                current.max(*required_tier)
                            }),
                    );
                }
                Constraint::MinimumAutonomyTier(required_tier) => {
                    minimum_autonomy_tier = Some(
                        minimum_autonomy_tier
                            .map_or(*required_tier, |current: GovernedAutonomyTier| {
                                current.max(*required_tier)
                            }),
                    );
                }
                // The argument/path matchers and the data-layer,
                // communication, financial, model-routing, and
                // memory-governance constraints do not contribute
                // governed-transaction requirements. Their enforcement is
                // wired into request_matching.rs (argument-level checks).
                // Unsupported domain constraints are rejected by scope
                // validation before admission or grant selection. This arm is exhaustive with no
                // `_` catch-all: a new Constraint variant must choose
                // explicitly here rather than be silently dropped from
                // governance requirements.
                Constraint::PathPrefix(_)
                | Constraint::DomainExact(_)
                | Constraint::DomainGlob(_)
                | Constraint::RegexMatch(_)
                | Constraint::MaxLength(_)
                | Constraint::Custom(_, _)
                | Constraint::TableAllowlist(_)
                | Constraint::ColumnDenylist(_)
                | Constraint::MaxRowsReturned(_)
                | Constraint::OperationClass(_)
                | Constraint::AudienceAllowlist(_)
                | Constraint::MaxArgsSize(_)
                | Constraint::ContentReviewTier(_)
                | Constraint::MaxTransactionAmountUsd(_)
                | Constraint::RequireDualApproval(_)
                | Constraint::RequireCumulativeApprovalAbove { .. }
                | Constraint::ModelConstraint { .. }
                | Constraint::MemoryStoreAllowlist(_)
                | Constraint::MemoryWriteDenyPatterns(_)
                | Constraint::OutputDigestSha256(_)
                | Constraint::RequireFindingPurchase(_)
                | Constraint::RequireFindingRecovery(_) => {}
            }
        }

        (
            intent_required,
            approval_threshold_units,
            seller,
            minimum_runtime_assurance,
            minimum_autonomy_tier,
        )
    }

    fn verify_governed_approval_signature(
        &self,
        snapshot: &authorities::KernelAuthoritySnapshot,
        approval_token: &GovernedApprovalToken,
    ) -> Result<(KeyId, KernelKeyResolver), String> {
        // Only the operator's tenant roster authorizes an ordinary vote.
        // The request snapshot can veto a conflicting pin, never add one.
        let key = self
            .governed_approvers
            .iter()
            .find(|key| key.id() == approval_token.approver)
            .ok_or_else(|| "approval signer is not in configured roster".to_owned())?;
        let pin = key.id();
        if AuthorityRole::ALL.into_iter().any(|role| {
            snapshot.resolve(role, &pin).is_some_and(|existing| {
                role != AuthorityRole::Subject
                    || existing.id() != pin
                    || existing.as_bytes() != key.as_bytes()
            })
        }) {
            return Err("approval signer conflicts with the original role selection".to_owned());
        }
        let keys = KernelKeyResolver::pinned([(AuthorityRole::Subject, key.clone())])
            .map_err(|error| error.to_string())?;
        if !approval_token
            .verify_signature(&pin, &keys)
            .map_err(|error| error.to_string())?
        {
            return Err("signature did not verify".to_owned());
        }
        Ok((pin, keys))
    }

    fn verify_governed_runtime_attestation(
        &self,
        attestation: &chio_core::capability::runtime_attestation::RuntimeAttestationEvidence,
        now: u64,
    ) -> Result<VerifiedRuntimeAttestationRecord, KernelError> {
        verify_governed_runtime_attestation_record(
            attestation,
            self.attestation_trust_policy.as_ref(),
            now,
        )
    }

    fn verify_governed_request_runtime_attestation(
        &self,
        request: &ToolCallRequest,
        now: u64,
    ) -> Result<Option<VerifiedRuntimeAttestationRecord>, KernelError> {
        request
            .governed_intent
            .as_ref()
            .and_then(|intent| intent.runtime_attestation.as_ref())
            .map(|attestation| self.verify_governed_runtime_attestation(attestation, now))
            .transpose()
    }

    fn validate_runtime_assurance(
        verified_runtime_attestation: Option<&VerifiedRuntimeAttestationRecord>,
        required_tier: RuntimeAssuranceTier,
        requirement_source: &str,
    ) -> Result<(), KernelError> {
        let Some(verified_runtime_attestation) = verified_runtime_attestation else {
            return Err(KernelError::GovernedTransactionDenied(format!(
                "runtime attestation tier '{required_tier:?}' required by {requirement_source}"
            )));
        };

        if !verified_runtime_attestation.is_locally_accepted() {
            let reason = verified_runtime_attestation
                .policy_outcome
                .reason
                .as_deref()
                .unwrap_or(
                    "runtime attestation evidence did not cross a local verified trust boundary",
                );
            return Err(KernelError::GovernedTransactionDenied(format!(
                "runtime attestation tier '{required_tier:?}' required by {requirement_source}; {reason}"
            )));
        }

        let effective_tier = verified_runtime_attestation.effective_tier();
        if effective_tier < required_tier {
            return Err(KernelError::GovernedTransactionDenied(format!(
                "runtime attestation tier '{effective_tier:?}' is below required '{required_tier:?}' for {requirement_source}"
            )));
        }

        Ok(())
    }

    fn validate_governed_approval_token_pure(
        &self,
        snapshot: &authorities::KernelAuthoritySnapshot,
        request: &ToolCallRequest,
        cap: &CapabilityToken,
        intent_hash: &str,
        approval_token: &GovernedApprovalToken,
        now: u64,
    ) -> Result<(KeyId, KernelKeyResolver), KernelError> {
        Self::validate_bound_tool_invocation(request, cap)?;
        self.validate_tool_approval_context(request, cap)?;
        let token_lifetime = approval_token
            .expires_at
            .checked_sub(approval_token.issued_at)
            .filter(|lifetime| *lifetime > 0)
            .ok_or(chio_security_types::clock::ClockError::InvalidWindow)?;
        if now < approval_token.issued_at {
            return Err(chio_security_types::clock::ClockError::NotYetValid.into());
        }
        if now >= approval_token.expires_at {
            return Err(chio_security_types::clock::ClockError::Expired.into());
        }

        if approval_token.request_id != request.request_id {
            return Err(KernelError::GovernedTransactionDenied(
                "approval token request binding does not match the tool call".to_string(),
            ));
        }

        if approval_token.governed_intent_hash != intent_hash {
            return Err(KernelError::GovernedTransactionDenied(
                "approval token intent binding does not match the governed intent".to_string(),
            ));
        }

        if approval_token.subject != cap.subject {
            return Err(KernelError::GovernedTransactionDenied(
                "approval token subject does not match the capability subject".to_string(),
            ));
        }

        if approval_token.decision != GovernedApprovalDecision::Approved {
            return Err(KernelError::GovernedTransactionDenied(
                "approval token does not approve the governed transaction".to_string(),
            ));
        }

        let pin = self
            .verify_governed_approval_signature(snapshot, approval_token)
            .map_err(|reason| {
                KernelError::GovernedTransactionDenied(format!(
                    "approval token verification failed: {reason}"
                ))
            })?;

        // Step 7: Cap approval token lifetime. Tokens with expires_at more
        // than MAX_APPROVAL_TTL_SECS beyond issued_at are rejected to prevent
        // long-lived tokens from outliving the replay store's eviction window.
        const MAX_APPROVAL_TTL_SECS: u64 = 3600; // 1 hour max
        if token_lifetime > MAX_APPROVAL_TTL_SECS {
            return Err(KernelError::GovernedApprovalLifetimeExceeded);
        }

        Ok(pin)
    }

    pub(crate) fn validate_governed_approval_for_dispatch_non_consuming(
        &self,
        snapshot: &authorities::KernelAuthoritySnapshot,
        request: &ToolCallRequest,
        cap: &CapabilityToken,
        now: u64,
    ) -> Result<Option<VerifiedDispatchApproval>, KernelError> {
        reject_retired_call_chain_proofs(request)?;
        let Some(approval_token) = request.approval_token.as_ref() else {
            return Ok(None);
        };
        let intent = request.governed_intent.as_ref().ok_or_else(|| {
            KernelError::GovernedTransactionDenied(
                "approval token requires a governed transaction intent".to_string(),
            )
        })?;
        let intent_hash = intent.binding_hash().map_err(|error| {
            KernelError::GovernedTransactionDenied(format!(
                "failed to hash governed transaction intent: {error}"
            ))
        })?;
        let (pin, keys) = self.validate_governed_approval_token_pure(
            snapshot,
            request,
            cap,
            &intent_hash,
            approval_token,
            now,
        )?;
        Ok(Some((intent_hash, pin, keys)))
    }

    #[cfg(test)]
    pub(crate) fn consume_governed_approval_for_dispatch(
        &self,
        request: &ToolCallRequest,
    ) -> Result<(), KernelError> {
        let snapshot = self.authority_snapshot();
        let (intent_hash, _, _) = self
            .validate_governed_approval_for_dispatch_non_consuming(
                &snapshot,
                request,
                &request.capability,
                current_unix_timestamp(),
            )?
            .ok_or_else(|| {
                KernelError::GovernedTransactionDenied(
                    "governed approval token is required".to_string(),
                )
            })?;
        let approval_token = request.approval_token.as_ref().ok_or_else(|| {
            KernelError::GovernedTransactionDenied(
                "governed approval token is required".to_string(),
            )
        })?;
        let store = self.approval_replay_store.as_deref().ok_or_else(|| {
            KernelError::GovernedTransactionDenied(
                "approval replay store not configured; denying as fail-closed".to_string(),
            )
        })?;
        let subject_id = approval_token.subject.to_hex();
        let reservation_id = uuid::Uuid::now_v7().as_hyphenated().to_string();
        if !store.reserve_for_dispatch(
            &subject_id,
            &approval_token.request_id,
            &intent_hash,
            approval_token.expires_at,
            &reservation_id,
        )? || !store.commit_dispatch_reservation(
            &subject_id,
            &approval_token.request_id,
            &intent_hash,
            &reservation_id,
        )? {
            return Err(KernelError::GovernedTransactionDenied(
                "approval token has already been consumed (replay detected)".to_string(),
            ));
        }
        Ok(())
    }

    pub(crate) fn validate_threshold_approval_set(
        &self,
        snapshot: &authorities::KernelAuthoritySnapshot,
        request: &ToolCallRequest,
        cap: &CapabilityToken,
        intent_hash: &str,
        now: u64,
    ) -> Result<VerifiedThresholdApprovalSet, KernelError> {
        self.validate_governed_threshold_set(
            snapshot,
            request,
            cap,
            intent_hash,
            now,
            ThresholdRequirementSource::Live,
        )
    }

    pub(super) fn validate_governed_threshold_set(
        &self,
        snapshot: &authorities::KernelAuthoritySnapshot,
        request: &ToolCallRequest,
        cap: &CapabilityToken,
        intent_hash: &str,
        now: u64,
        source: ThresholdRequirementSource<'_>,
    ) -> Result<VerifiedThresholdApprovalSet, KernelError> {
        use crate::threshold_approval::{
            authorization_capability_hash, verify_threshold_approval_set_with_requirement,
            ThresholdApprovalVerificationInput,
        };

        reject_retired_call_chain_proofs(request)?;
        if !matches!(
            request.governed_intent.as_ref().map(|intent| &intent.body),
            Some(chio_core::capability::governance::GovernedTransactionIntentBody::ActiveResponsePlan(_))
        ) {
            Self::validate_bound_tool_invocation(request, cap)?;
        }
        const MAX_APPROVAL_TOKENS: usize =
            chio_core::capability::threshold_approval::MAX_THRESHOLD_APPROVAL_TOKENS;
        if request.approval_tokens.is_empty() || request.approval_tokens.len() > MAX_APPROVAL_TOKENS
        {
            return Err(KernelError::GovernedTransactionDenied(format!(
                "threshold approval set must contain between 1 and {MAX_APPROVAL_TOKENS} tokens"
            )));
        }
        // This resolves negotiated, policy-owned authority exactly once. The
        // shared verifier must consume that resolution, not query it again.
        let live;
        let requirement = match source {
            ThresholdRequirementSource::Live => {
                live = self.threshold_approval_requirement(request, now)?;
                &live
            }
            ThresholdRequirementSource::Pending(operation) => {
                self.revalidated_threshold_requirement(request, operation, now)?
            }
        };
        let proposal = request
            .threshold_approval_proposal
            .as_ref()
            .ok_or_else(|| {
                KernelError::GovernedTransactionDenied(
                    "threshold approval set omitted its signed proposal".to_string(),
                )
            })?;
        let capability_digest = authorization_capability_hash(cap)
            .map_err(|error| KernelError::GovernedTransactionDenied(error.to_string()))?;
        let selected = self.threshold_proposal_signing_key(snapshot)?;
        check_threshold_roster_roles(snapshot, requirement)?;
        let expected_policy_authority = selected.id();
        let keys = KernelKeyResolver::pinned([(AuthorityRole::Capability, selected)])
            .map_err(|error| KernelError::GovernedTransactionDenied(error.to_string()))?;
        let verified = verify_threshold_approval_set_with_requirement(
            &ThresholdApprovalVerificationInput {
                request_id: &request.request_id,
                server_id: &request.server_id,
                tool_name: &request.tool_name,
                governed_intent_hash: intent_hash,
                subject: &cap.subject,
                authorization_capability_hash: &capability_digest,
                authorizing_capability_expires_at: cap.expires_at,
                governed_operation_expires_at: request
                    .governed_intent
                    .as_ref()
                    .and_then(|intent| intent.governed_operation_expires_at())
                    .unwrap_or(u64::MAX),
                policy_hash: &self.config.policy_hash,
                proposal,
                approval_tokens: &request.approval_tokens,
                expected_policy_authority: &expected_policy_authority,
                keys: &keys,
                now,
            },
            requirement,
        )
        .map_err(|error| KernelError::GovernedTransactionDenied(error.to_string()))?;
        let body = verified.body().clone();
        let replay = ThresholdApprovalReplayReservationV1::new(
            proposal.clone(),
            request.approval_tokens.clone(),
            body.clone(),
            requirement,
            &expected_policy_authority,
            &keys,
        )
        .map_err(|error| KernelError::GovernedTransactionDenied(error.to_string()))?;
        Ok(VerifiedThresholdApprovalSet {
            body,
            replay,
            authority: VerifiedApprovalAuthority {
                pin: expected_policy_authority,
                keys,
            },
        })
    }

    fn validate_metered_billing_context(
        intent: &chio_core::capability::governance::GovernedTransactionIntent,
        charge_currency: Option<&str>,
        now: u64,
    ) -> Result<(), KernelError> {
        let Some(metered) = intent.metered_billing.as_ref() else {
            return Ok(());
        };

        let quote = &metered.quote;
        if quote.quote_id.trim().is_empty() {
            return Err(KernelError::GovernedTransactionDenied(
                "metered billing quote_id must not be empty".to_string(),
            ));
        }
        if quote.provider.trim().is_empty() {
            return Err(KernelError::GovernedTransactionDenied(
                "metered billing provider must not be empty".to_string(),
            ));
        }
        if quote.billing_unit.trim().is_empty() {
            return Err(KernelError::GovernedTransactionDenied(
                "metered billing unit must not be empty".to_string(),
            ));
        }
        if quote.quoted_units == 0 {
            return Err(KernelError::GovernedTransactionDenied(
                "metered billing quoted_units must be greater than zero".to_string(),
            ));
        }
        if quote
            .expires_at
            .is_some_and(|expires_at| expires_at <= quote.issued_at)
        {
            return Err(KernelError::GovernedTransactionDenied(
                "metered billing quote expires_at must be after issued_at".to_string(),
            ));
        }
        if !quote.is_valid_at(now) {
            return Err(KernelError::GovernedTransactionDenied(
                "metered billing quote is not valid at the current time".to_string(),
            ));
        }
        if metered.max_billed_units == Some(0) {
            return Err(KernelError::GovernedTransactionDenied(
                "metered billing max_billed_units must be greater than zero when present"
                    .to_string(),
            ));
        }
        if metered
            .max_billed_units
            .is_some_and(|max_billed_units| max_billed_units < quote.quoted_units)
        {
            return Err(KernelError::GovernedTransactionDenied(
                "metered billing max_billed_units cannot be lower than quote.quoted_units"
                    .to_string(),
            ));
        }
        validate_verified_outcome_request(metered)?;
        if let Some(intent_amount) = intent.max_amount.as_ref() {
            if intent_amount.currency != quote.quoted_cost.currency {
                return Err(KernelError::GovernedTransactionDenied(
                    "metered billing quote currency does not match governed intent currency"
                        .to_string(),
                ));
            }
        }
        if let Some(currency) = charge_currency {
            if currency != quote.quoted_cost.currency {
                return Err(KernelError::GovernedTransactionDenied(
                    "metered billing quote currency does not match the grant currency".to_string(),
                ));
            }
        }

        Ok(())
    }

    fn mustprepay_prepaid_units(
        intent: &chio_core::capability::governance::GovernedTransactionIntent,
    ) -> Option<u64> {
        intent
            .metered_billing
            .as_ref()
            .filter(|metered| {
                metered.settlement_mode
                    == chio_core::capability::governance::MeteredSettlementMode::MustPrepay
            })
            .map(|metered| metered.quote.quoted_cost.units)
    }

    fn validate_governed_call_chain_context(
        &self,
        request: &ToolCallRequest,
        cap: &CapabilityToken,
        intent: &chio_core::capability::governance::GovernedTransactionIntent,
        context: &GovernedValidationContext<'_>,
    ) -> Result<(), KernelError> {
        let Some(call_chain) = intent.call_chain.as_ref() else {
            return Ok(());
        };

        if call_chain.chain_id.trim().is_empty() {
            return Err(KernelError::GovernedTransactionDenied(
                "governed call_chain.chain_id must not be empty".to_string(),
            ));
        }
        if call_chain.parent_request_id.trim().is_empty() {
            return Err(KernelError::GovernedTransactionDenied(
                "governed call_chain.parent_request_id must not be empty".to_string(),
            ));
        }
        if call_chain.parent_request_id == request.request_id {
            return Err(KernelError::GovernedTransactionDenied(
                "governed call_chain.parent_request_id must not equal the current request_id"
                    .to_string(),
            ));
        }
        if let Some(parent_context) = context.parent_context {
            let local_parent_request_id = parent_context.request_id.to_string();
            if call_chain.parent_request_id != local_parent_request_id {
                return Err(KernelError::GovernedTransactionDenied(
                    "governed call_chain.parent_request_id does not match the locally authenticated parent request".to_string(),
                ));
            }
            self.validate_parent_request_continuation(request, parent_context)?;
        }
        if call_chain.origin_subject.trim().is_empty() {
            return Err(KernelError::GovernedTransactionDenied(
                "governed call_chain.origin_subject must not be empty".to_string(),
            ));
        }
        if call_chain.delegator_subject.trim().is_empty() {
            return Err(KernelError::GovernedTransactionDenied(
                "governed call_chain.delegator_subject must not be empty".to_string(),
            ));
        }
        if call_chain
            .parent_receipt_id
            .as_deref()
            .is_some_and(|value| value.trim().is_empty())
        {
            return Err(KernelError::GovernedTransactionDenied(
                "governed call_chain.parent_receipt_id must not be empty when present".to_string(),
            ));
        }
        if let Some(capability_delegator_subject) = cap
            .delegation_chain
            .last()
            .map(|link| link.delegator.to_hex())
        {
            if call_chain.delegator_subject != capability_delegator_subject {
                return Err(KernelError::GovernedTransactionDenied(
                    "governed call_chain.delegator_subject does not match the validated capability delegation source".to_string(),
                ));
            }
        }
        if let Some(capability_origin_subject) = cap
            .delegation_chain
            .first()
            .map(|link| link.delegator.to_hex())
        {
            if call_chain.origin_subject != capability_origin_subject {
                return Err(KernelError::GovernedTransactionDenied(
                    "governed call_chain.origin_subject does not match the validated capability lineage origin".to_string(),
                ));
            }
        }

        Ok(())
    }

    fn validate_governed_autonomy_bond(
        &self,
        request: &ToolCallRequest,
        cap: &CapabilityToken,
        bond_id: &str,
        context: &GovernedValidationContext<'_>,
    ) -> Result<(), KernelError> {
        let Some(bond_row) = self.with_receipt_store(|store| {
            store.resolve_credit_bond(bond_id).map_err(|error| {
                KernelError::GovernedTransactionDenied(format!(
                    "failed to resolve delegation bond `{bond_id}`: {error}"
                ))
            })
        })?
        else {
            return Err(KernelError::GovernedTransactionDenied(
                "delegation bond lookup unavailable because no receipt store is configured"
                    .to_string(),
            ));
        };
        let bond_row = bond_row.ok_or_else(|| {
            KernelError::GovernedTransactionDenied(format!(
                "delegation bond `{bond_id}` was not found"
            ))
        })?;

        // The store supplies evidence. Only the request's original role pins
        // can authorize its signer, even if the kernel rotated during lookup.
        let verified = ensure_schema_role(
            CREDIT_BOND_ARTIFACT_SCHEMA,
            AuthorityRole::TrustServiceAttestation,
        )
        .and_then(|()| bond_row.bond.verify(context.snapshot))
        .map_err(|error| {
            KernelError::GovernedTransactionDenied(match error {
                chio_core_types::Error::UnresolvedSigner { .. }
                | chio_core_types::Error::SignerKeyMismatch => format!(
                    "delegation bond `{bond_id}` signer is not the trusted credit authority"
                ),
                _ => format!("delegation bond `{bond_id}` failed signature verification: {error}"),
            })
        })?;
        let bond = verified.body();
        if bond.bond_id != bond_id {
            return Err(KernelError::GovernedTransactionDenied(format!(
                "delegation bond `{bond_id}` does not match the signed bond ID"
            )));
        }
        if bond.schema != CREDIT_BOND_ARTIFACT_SCHEMA
            || bond.report.schema != CREDIT_BOND_REPORT_SCHEMA
        {
            return Err(KernelError::GovernedTransactionDenied(format!(
                "delegation bond `{bond_id}` has an unsupported bond or report schema"
            )));
        }
        if bond_row.lifecycle_state != CreditBondLifecycleState::Active
            || bond.lifecycle_state != CreditBondLifecycleState::Active
        {
            return Err(KernelError::GovernedTransactionDenied(format!(
                "delegation bond `{bond_id}` is not active"
            )));
        }
        if bond.expires_at <= context.now {
            return Err(KernelError::GovernedTransactionDenied(format!(
                "delegation bond `{bond_id}` is expired"
            )));
        }
        if bond.issued_at > context.now {
            return Err(KernelError::GovernedTransactionDenied(format!(
                "delegation bond `{bond_id}` is not yet valid"
            )));
        }

        let report = &bond.report;
        if !report.support_boundary.autonomy_gating_supported {
            return Err(KernelError::GovernedTransactionDenied(format!(
                "delegation bond `{bond_id}` does not advertise runtime autonomy gating support"
            )));
        }
        if !report.prerequisites.active_facility_met {
            return Err(KernelError::GovernedTransactionDenied(format!(
                "delegation bond `{bond_id}` is missing an active granted facility"
            )));
        }
        if !report.prerequisites.runtime_assurance_met {
            return Err(KernelError::GovernedTransactionDenied(format!(
                "delegation bond `{bond_id}` was issued without satisfied runtime assurance prerequisites"
            )));
        }
        if report.prerequisites.certification_required && !report.prerequisites.certification_met {
            return Err(KernelError::GovernedTransactionDenied(format!(
                "delegation bond `{bond_id}` requires an active certification record"
            )));
        }
        match report.disposition {
            CreditBondDisposition::Lock | CreditBondDisposition::Hold => {}
            CreditBondDisposition::Release => {
                return Err(KernelError::GovernedTransactionDenied(format!(
                    "delegation bond `{bond_id}` is released and does not back autonomous execution"
                )));
            }
            CreditBondDisposition::Impair => {
                return Err(KernelError::GovernedTransactionDenied(format!(
                    "delegation bond `{bond_id}` is impaired and does not back autonomous execution"
                )));
            }
        }

        let subject_key = cap.subject.to_hex();

        let mut bound_to_subject_or_capability = false;
        if let Some(bound_subject) = report.filters.agent_subject.as_deref() {
            if bound_subject != subject_key {
                return Err(KernelError::GovernedTransactionDenied(format!(
                    "delegation bond `{bond_id}` subject binding does not match the capability subject"
                )));
            }
            bound_to_subject_or_capability = true;
        }
        if let Some(bound_capability_id) = report.filters.capability_id.as_deref() {
            if bound_capability_id != cap.id {
                return Err(KernelError::GovernedTransactionDenied(format!(
                    "delegation bond `{bond_id}` capability binding does not match the executing capability"
                )));
            }
            bound_to_subject_or_capability = true;
        }
        if !bound_to_subject_or_capability {
            return Err(KernelError::GovernedTransactionDenied(format!(
                "delegation bond `{bond_id}` must be bound to the current capability or subject"
            )));
        }

        let Some(bound_server) = report.filters.tool_server.as_deref() else {
            return Err(KernelError::GovernedTransactionDenied(format!(
                "delegation bond `{bond_id}` must be scoped to the current tool server"
            )));
        };
        if bound_server != request.server_id {
            return Err(KernelError::GovernedTransactionDenied(format!(
                "delegation bond `{bond_id}` tool server scope does not match the governed request"
            )));
        }
        if let Some(bound_tool) = report.filters.tool_name.as_deref() {
            if bound_tool != request.tool_name {
                return Err(KernelError::GovernedTransactionDenied(format!(
                    "delegation bond `{bond_id}` tool scope does not match the governed request"
                )));
            }
        }

        Ok(())
    }

    pub(super) fn validate_governed_autonomy(
        &self,
        request: &ToolCallRequest,
        cap: &CapabilityToken,
        intent: &chio_core::capability::governance::GovernedTransactionIntent,
        minimum_autonomy_tier: Option<GovernedAutonomyTier>,
        verified_runtime_attestation: Option<&VerifiedRuntimeAttestationRecord>,
        context: &GovernedValidationContext<'_>,
    ) -> Result<(), KernelError> {
        let autonomy = match (intent.autonomy.as_ref(), minimum_autonomy_tier) {
            (None, None) => return Ok(()),
            (Some(autonomy), _) => autonomy,
            (None, Some(required_tier)) => {
                return Err(KernelError::GovernedTransactionDenied(format!(
                    "governed autonomy tier '{required_tier:?}' required by grant"
                )));
            }
        };

        if let Some(required_tier) = minimum_autonomy_tier {
            if autonomy.tier < required_tier {
                return Err(KernelError::GovernedTransactionDenied(format!(
                    "governed autonomy tier '{:?}' is below required '{required_tier:?}'",
                    autonomy.tier
                )));
            }
        }

        let bond_id = autonomy
            .delegation_bond_id
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty());

        if !autonomy.tier.requires_delegation_bond() {
            if bond_id.is_some() {
                return Err(KernelError::GovernedTransactionDenied(
                    "direct governed autonomy tier must not attach a delegation bond".to_string(),
                ));
            }
            return Ok(());
        }

        if autonomy.tier.requires_call_chain() && intent.call_chain.is_none() {
            return Err(KernelError::GovernedTransactionDenied(format!(
                "governed autonomy tier '{:?}' requires delegated call-chain context",
                autonomy.tier
            )));
        }

        let required_runtime_assurance = autonomy.tier.minimum_runtime_assurance();
        let requirement_source = format!("governed autonomy tier '{:?}'", autonomy.tier);
        Self::validate_runtime_assurance(
            verified_runtime_attestation,
            required_runtime_assurance,
            &requirement_source,
        )?;

        let bond_id = bond_id.ok_or_else(|| {
            KernelError::GovernedTransactionDenied(format!(
                "governed autonomy tier '{:?}' requires a delegation bond attachment",
                autonomy.tier
            ))
        })?;
        self.validate_governed_autonomy_bond(request, cap, bond_id, context)
    }

    pub(crate) fn validate_governed_transaction_pure(
        &self,
        request: &ToolCallRequest,
        cap: &CapabilityToken,
        grant: &ToolGrant,
        context: GovernedValidationContext<'_>,
    ) -> Result<Option<ValidatedGovernedAdmission>, KernelError> {
        reject_retired_call_chain_proofs(request)?;
        if matches!(
            request.governed_intent.as_ref().map(|intent| &intent.body),
            Some(chio_core::capability::governance::GovernedTransactionIntentBody::BoundToolInvocation { .. })
        ) {
            Self::validate_bound_tool_invocation(request, cap)?;
        }
        let snapshot = context.snapshot;
        let now = context.now;
        let (
            intent_required,
            approval_threshold_units,
            required_seller,
            minimum_runtime_assurance,
            minimum_autonomy_tier,
        ) = Self::governed_requirements(grant);
        let governed_request_present =
            request.governed_intent.is_some() || has_approval_artifacts(request);

        if !intent_required
            && approval_threshold_units.is_none()
            && required_seller.is_none()
            && minimum_runtime_assurance.is_none()
            && minimum_autonomy_tier.is_none()
            && !governed_request_present
        {
            return Ok(None);
        }

        let intent = request.governed_intent.as_ref().ok_or_else(|| {
            KernelError::GovernedTransactionDenied(
                "governed transaction intent required by grant or request".to_string(),
            )
        })?;

        // An unwind observation must name the original intent. Reject an
        // unreportable request before taking any budget or approval hold.
        if intent.id.is_empty() {
            return Err(KernelError::GovernedTransactionDenied(
                "governed transaction intent ID must not be empty".to_owned(),
            ));
        }

        if intent.server_id != request.server_id || intent.tool_name != request.tool_name {
            return Err(KernelError::GovernedTransactionDenied(
                "governed transaction intent target does not match the tool call".to_string(),
            ));
        }

        self.validate_active_response_intent(request, cap, intent, now)?;
        if matches!(
            &intent.body,
            chio_core::capability::governance::GovernedTransactionIntentBody::ActiveResponsePlan(_)
        ) {
            return Err(KernelError::GovernedTransactionDenied(
                "active-response plans require the approval-only admission API".to_owned(),
            ));
        }

        let verified_runtime_attestation =
            self.verify_governed_request_runtime_attestation(request, now)?;

        self.validate_governed_call_chain_context(request, cap, intent, &context)?;

        let intent_hash = intent.binding_hash().map_err(|error| {
            KernelError::GovernedTransactionDenied(format!(
                "failed to hash governed transaction intent: {error}"
            ))
        })?;
        let commerce = intent.commerce.as_ref();

        if let Some(commerce) = commerce {
            if commerce.seller.trim().is_empty() {
                return Err(KernelError::GovernedTransactionDenied(
                    "governed commerce seller scope must not be empty".to_string(),
                ));
            }
            if commerce.shared_payment_token_id.trim().is_empty() {
                return Err(KernelError::GovernedTransactionDenied(
                    "governed commerce approval requires a shared payment token reference"
                        .to_string(),
                ));
            }
            if intent.max_amount.is_none() {
                return Err(KernelError::GovernedTransactionDenied(
                    "governed commerce approval requires an explicit max_amount bound".to_string(),
                ));
            }
            if commerce
                .settlement_destination_ref
                .as_deref()
                .is_some_and(|destination| {
                    destination.is_empty()
                        || destination.trim() != destination
                        || destination.chars().count() > 2_048
                        || destination.chars().any(char::is_control)
                })
            {
                return Err(KernelError::GovernedTransactionDenied(
                    "governed commerce settlement destination is invalid".to_string(),
                ));
            }
        }

        if let Some(required_seller) = required_seller.as_deref() {
            let commerce = commerce.ok_or_else(|| {
                KernelError::GovernedTransactionDenied(
                    "seller-scoped governed request requires commerce approval context".to_string(),
                )
            })?;
            if commerce.seller != required_seller {
                return Err(KernelError::GovernedTransactionDenied(
                    "governed commerce seller does not match the grant seller scope".to_string(),
                ));
            }
        }

        if let Some(required_tier) = minimum_runtime_assurance {
            Self::validate_runtime_assurance(
                verified_runtime_attestation.as_ref(),
                required_tier,
                "grant",
            )?;
        }
        self.validate_governed_autonomy(
            request,
            cap,
            intent,
            minimum_autonomy_tier,
            verified_runtime_attestation.as_ref(),
            &context,
        )?;

        let projected_cost = grant
            .max_cost_per_invocation
            .as_ref()
            .map(|amount| (amount.units, amount.currency.as_str()));
        let charge_currency = projected_cost.map(|(_, currency)| currency).or_else(|| {
            grant
                .max_total_cost
                .as_ref()
                .map(|amount| amount.currency.as_str())
        });
        Self::validate_metered_billing_context(intent, charge_currency, now)?;
        if Self::mustprepay_prepaid_units(intent).is_some() && self.payment_adapter.is_none() {
            return Err(KernelError::GovernedTransactionDenied(
                "governed intent mandates prepayment (settlement_mode=MustPrepay) but no payment adapter is configured"
                    .to_string(),
            ));
        }

        if let (Some(intent_amount), Some((cost_units, currency))) =
            (intent.max_amount.as_ref(), projected_cost)
        {
            if intent_amount.currency != currency {
                return Err(KernelError::GovernedTransactionDenied(
                    "governed intent currency does not match the grant currency".to_string(),
                ));
            }
            if intent_amount.units < cost_units {
                return Err(KernelError::GovernedTransactionDenied(
                    "governed intent amount is lower than the provisional invocation charge"
                        .to_string(),
                ));
            }
        }

        let mustprepay_prepaid_units = Self::mustprepay_prepaid_units(intent);
        if let Some(prepaid_units) = mustprepay_prepaid_units {
            // The pre-execution budget debit is the per-invocation ceiling, so a grant that
            // declares only a cumulative ceiling debits nothing and never advances its own
            // total. Prepayment against that shape cannot be accounted across calls.
            if grant.max_cost_per_invocation.is_none() && grant.max_total_cost.is_some() {
                return Err(KernelError::GovernedTransactionDenied(
                    "MustPrepay against a cumulative-only grant cannot be accounted; declare max_cost_per_invocation"
                        .to_string(),
                ));
            }
            for (limit_name, limit) in [
                ("per-invocation", grant.max_cost_per_invocation.as_ref()),
                ("cumulative", grant.max_total_cost.as_ref()),
            ] {
                if limit.is_some_and(|amount| prepaid_units > amount.units) {
                    return Err(KernelError::GovernedTransactionDenied(format!(
                        "MustPrepay quoted cost exceeds the grant {limit_name} cost limit"
                    )));
                }
            }
        }
        if let (Some(intent_amount), Some(prepaid_units)) =
            (intent.max_amount.as_ref(), mustprepay_prepaid_units)
        {
            if intent_amount.units < prepaid_units {
                return Err(KernelError::GovernedTransactionDenied(
                    "governed intent amount is lower than the MustPrepay quoted cost".to_string(),
                ));
            }
        }

        let base_units = projected_cost
            .map(|(cost_units, _)| cost_units)
            .or_else(|| intent.max_amount.as_ref().map(|amount| amount.units));
        let requested_units = match (base_units, mustprepay_prepaid_units) {
            (Some(base), Some(prepaid)) => base.max(prepaid),
            (base, prepaid) => base.or(prepaid).unwrap_or(0),
        };
        let economy_value_requires_payee =
            projected_cost.is_some_and(|(cost_units, _)| cost_units > 0) && commerce.is_some();
        if economy_value_requires_payee
            && commerce
                .and_then(|commerce| commerce.settlement_destination_ref.as_ref())
                .is_none()
        {
            return Err(KernelError::GovernedTransactionDenied(
                "governed economy value requires an explicit settlement destination".to_string(),
            ));
        }
        let approval_required = approval_threshold_units
            .map(|threshold_units| requested_units >= threshold_units)
            .unwrap_or(false)
            || economy_value_requires_payee;

        if approval_required || !request.approval_tokens.is_empty() {
            Self::validate_bound_tool_invocation(request, cap)?;
        }

        if request.approval_token.is_some() && !request.approval_tokens.is_empty() {
            return Err(KernelError::GovernedTransactionDenied(
                "request must not supply both singular and threshold approval tokens".to_string(),
            ));
        }
        if request.threshold_approval_proposal.is_some() && request.approval_tokens.is_empty() {
            return Err(KernelError::GovernedTransactionDenied(
                "threshold approval proposal requires an approval token set".to_string(),
            ));
        }
        let (approval_artifact_digest, approval_reservation) = if let Some(approval_token) =
            request.approval_token.as_ref()
        {
            let (pin, keys) = self.validate_governed_approval_token_pure(
                snapshot,
                request,
                cap,
                &intent_hash,
                approval_token,
                now,
            )?;
            let digest = approval_token
                .artifact_digest()
                .map_err(|error| KernelError::GovernedTransactionDenied(error.to_string()))?;
            (
                Some(digest.clone()),
                Some(VerifiedApprovalReservation {
                    threshold_proposal_hash: digest.clone(),
                    approval_set_hash: digest,
                    threshold_replay: None,
                    proof: AdmittedApprovalProof {
                        authority: VerifiedApprovalAuthority { pin, keys },
                        singular: Some(Arc::new(approval_token.clone())),
                        original_call: Arc::new(original_call(request)?),
                    },
                }),
            )
        } else if !request.approval_tokens.is_empty() {
            let verified =
                self.validate_threshold_approval_set(snapshot, request, cap, &intent_hash, now)?;
            let digest = verified
                .body
                .approval_set_hash()
                .map_err(|error| KernelError::GovernedTransactionDenied(error.to_string()))?;
            (
                Some(digest.clone()),
                Some(VerifiedApprovalReservation {
                    threshold_proposal_hash: verified.body.threshold_proposal_hash().to_owned(),
                    approval_set_hash: digest,
                    threshold_replay: Some(verified.replay),
                    proof: AdmittedApprovalProof {
                        authority: verified.authority,
                        singular: None,
                        original_call: Arc::new(original_call(request)?),
                    },
                }),
            )
        } else {
            (None, None)
        };
        if approval_required && approval_artifact_digest.is_none() {
            return Err(KernelError::GovernedTransactionDenied(format!(
                "approval token required for governed transaction intent {}",
                intent.id
            )));
        }

        let verified_payee_binding = match (
            economy_value_requires_payee,
            commerce,
            approval_artifact_digest.as_ref(),
        ) {
            (true, Some(commerce), Some(approval_artifact_digest)) => {
                let settlement_destination_ref = commerce
                    .settlement_destination_ref
                    .as_ref()
                    .ok_or_else(|| {
                        KernelError::GovernedTransactionDenied(
                            "governed economy value requires an explicit settlement destination"
                                .to_string(),
                        )
                    })?;
                Some(
                    VerifiedGovernedPayeeBinding::new(
                        commerce.seller.clone(),
                        settlement_destination_ref.clone(),
                        intent_hash.clone(),
                        approval_artifact_digest.clone(),
                    )
                    .map_err(|error| KernelError::GovernedTransactionDenied(error.to_string()))?,
                )
            }
            _ => None,
        };

        Ok(Some(ValidatedGovernedAdmission {
            verified_runtime_attestation,
            verified_payee_binding,
            approval_reservation,
        }))
    }

    pub(crate) fn reserve_validated_governed_approval(
        &self,
        request: &ToolCallRequest,
        validated: Option<&ValidatedGovernedAdmission>,
        durable_admission: Option<&mut DurableToolAdmission>,
        trusted_now_unix_ms: u64,
    ) -> Result<(), KernelError> {
        // A strict nonce preflight authorizes without dispatching. The approval
        // set is reserved by the execution request that presents the nonce,
        // after its executable budget hold, so the Prepared operation keeps
        // only its preflight participant here.
        if request.execution_nonce.is_none()
            && durable_admission
                .as_deref()
                .is_some_and(DurableToolAdmission::requires_execution_nonce)
        {
            return Ok(());
        }
        let Some(validated) = validated else {
            if has_approval_artifacts(request) {
                return Err(approval_mismatch());
            }
            return Ok(());
        };
        // Recheck the call before the coordinator's idempotent return as
        // well as before a new reservation. Singular approvals have their
        // own dispatch replay path.
        let Some(ApprovalArtifactEvidence::Threshold { .. }) =
            validated.approval_evidence(request)?
        else {
            return Ok(());
        };
        let reservation = validated
            .approval_reservation
            .as_ref()
            .ok_or_else(approval_mismatch)?;
        let admission = durable_admission.ok_or_else(|| {
            KernelError::GovernedTransactionDenied(
                "threshold approval requires a durable admission operation".to_string(),
            )
        })?;
        self.reserve_durable_approval_set(
            admission,
            reservation,
            #[cfg(test)]
            validated,
            request,
            trusted_now_unix_ms,
        )?;
        Ok(())
    }

    pub(crate) fn governed_call_chain_receipt_evidence(
        &self,
        request: &ToolCallRequest,
        cap: &CapabilityToken,
        parent_context: Option<&OperationContext>,
    ) -> Result<Option<GovernedCallChainReceiptEvidence>, KernelError> {
        reject_retired_call_chain_proofs(request)?;
        let Some(call_chain) = request
            .governed_intent
            .as_ref()
            .and_then(|intent| intent.call_chain.as_ref())
        else {
            return Ok(None);
        };
        let local_parent_request_id = parent_context
            .map(|context| context.request_id.to_string())
            .filter(|_| {
                parent_context.is_some_and(|context| {
                    self.validate_parent_request_continuation(request, context)
                        .is_ok()
                })
            });
        // A store READ ERROR fails closed and propagates; only a genuine
        // presence check (`Ok(false)`) omits the id.
        let local_parent_receipt_id = match call_chain.parent_receipt_id.as_ref() {
            Some(receipt_id) if self.has_local_receipt_id(receipt_id)? => Some(receipt_id.clone()),
            _ => None,
        };
        let capability_delegator_subject = cap
            .delegation_chain
            .last()
            .map(|link| link.delegator.to_hex());
        let capability_origin_subject = cap
            .delegation_chain
            .first()
            .map(|link| link.delegator.to_hex());

        if local_parent_request_id.is_none()
            && local_parent_receipt_id.is_none()
            && capability_delegator_subject.is_none()
            && capability_origin_subject.is_none()
        {
            return Ok(None);
        }

        Ok(Some(GovernedCallChainReceiptEvidence {
            local_parent_request_id,
            local_parent_receipt_id,
            capability_delegator_subject,
            capability_origin_subject,
        }))
    }
}

// The policy owns the eligible set. Before narrowing to the proposal signer,
// veto role collisions even for members who did not submit a vote.
pub(super) fn check_threshold_roster_roles(
    snapshot: &authorities::KernelAuthoritySnapshot,
    requirement: &chio_core::capability::threshold_approval::ThresholdApprovalRequirement,
) -> Result<(), KernelError> {
    for eligible in &requirement.eligible_approvers {
        let key = &eligible.public_key;
        let pin = key.id();
        if AuthorityRole::ALL.into_iter().any(|role| {
            snapshot.resolve(role, &pin).is_some_and(|existing| {
                role != AuthorityRole::Subject
                    || existing.id() != pin
                    || existing.as_bytes() != key.as_bytes()
            })
        }) {
            return Err(KernelError::GovernedTransactionDenied(
                "threshold approver conflicts with the original role selection".into(),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod roster_tests {
    use super::{check_threshold_roster_roles, KernelError};
    use crate::kernel::authorities::{KernelAuthorities, KernelAuthoritySnapshot, LocalRootSeed};
    use chio_core::capability::threshold_approval::{
        ThresholdApprovalRequirement, ThresholdApproverIdentity,
    };
    use chio_core_types::crypto::{AuthorityRole, KeySet, Keypair, PublicKey, Signer};
    use std::{collections::BTreeMap, sync::Arc};

    fn roster(first: PublicKey, second: PublicKey) -> Result<ThresholdApprovalRequirement, String> {
        ThresholdApprovalRequirement::new(
            "a".repeat(64),
            1,
            vec![
                ThresholdApproverIdentity {
                    identifier: "alice".into(),
                    public_key: first,
                },
                ThresholdApproverIdentity {
                    identifier: "bob".into(),
                    public_key: second,
                },
            ],
            "directory-v1".into(),
            60,
        )
    }

    #[test]
    fn threshold_roster_allows_exact_subject_and_unrelated_policy_key(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let subject = Keypair::generate().public_key();
        let unrelated = Keypair::generate().public_key();
        let snapshot = KernelAuthoritySnapshot::new(
            Arc::new(KernelAuthorities::derive_local(&LocalRootSeed::new(
                [93; 32],
            ))?),
            &BTreeMap::from([(
                AuthorityRole::Subject,
                KeySet::from_untrusted_keys([subject.clone()])?,
            )]),
            &KeySet::default(),
        )?;
        check_threshold_roster_roles(&snapshot, &roster(subject, unrelated)?)?;
        Ok(())
    }

    #[test]
    fn threshold_roster_rejects_active_and_retired_roles_beyond_quorum(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let original = KernelAuthoritySnapshot::new(
            Arc::new(KernelAuthorities::derive_local(&LocalRootSeed::new(
                [94; 32],
            ))?),
            &BTreeMap::new(),
            &KeySet::default(),
        )?;
        let retired_dispatch = original.dispatch_key().clone();
        let retired_issuer = original.authorities().capability().public_key()?;
        let snapshot = original.next(
            Arc::new(KernelAuthorities::derive_local(&LocalRootSeed::new(
                [95; 32],
            ))?),
            &BTreeMap::from([
                (
                    AuthorityRole::Dispatch,
                    KeySet::from_untrusted_keys([retired_dispatch.clone()])?,
                ),
                (
                    AuthorityRole::Capability,
                    KeySet::from_untrusted_keys([retired_issuer.clone()])?,
                ),
            ]),
            &KeySet::default(),
        )?;
        assert_ne!(snapshot.dispatch_id(), retired_dispatch.id());
        assert!(snapshot
            .current_capability_issuer(&retired_issuer.id())
            .is_none());
        let unrelated = Keypair::generate().public_key();
        for conflict in [
            snapshot
                .authorities()
                .receipt()?
                .public_key()
                .map_err(|error| format!("fixture Receipt key: {error:?}"))?,
            snapshot.dispatch_key().clone(),
            snapshot.authorities().capability().public_key()?,
            retired_dispatch,
            retired_issuer,
        ] {
            let requirement = roster(unrelated.clone(), conflict)?;
            assert!(matches!(
                check_threshold_roster_roles(&snapshot, &requirement),
                Err(KernelError::GovernedTransactionDenied(reason))
                    if reason == "threshold approver conflicts with the original role selection"
            ));
        }
        Ok(())
    }
}
