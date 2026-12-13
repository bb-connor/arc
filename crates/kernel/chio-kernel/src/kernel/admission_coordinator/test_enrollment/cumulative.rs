//! Capture each authenticated attempt before the store sees it.
use super::*;
use crate::admission_operation::{
    AdmissionCommandResult, OriginalThresholdAuthority, OriginalThresholdRoute,
};
use crate::budget_store::{ApprovalRequiredBudgetHold, BudgetCumulativeApprovalState};
use crate::kernel::ValidatedGovernedAdmission;
use crate::receipt_store::ThresholdApprovalReplayReservationV1;
use chio_core_types::capability::cumulative_approval::verify_cumulative_approval_constraints;
use chio_core_types::capability::governance::{
    GovernedTransactionIntent, ThresholdApprovalProposal, ThresholdApprovalProposalBody,
    THRESHOLD_APPROVAL_PROPOSAL_SCHEMA,
};
use chio_core_types::capability::scope::{Constraint, MonetaryAmount};
use chio_core_types::capability::threshold_approval::ThresholdApprovalRequirement;
use chio_core_types::crypto::{canonical_json_bytes, DisjointRoleKeys, Keypair, RoleKeyResolver};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::kernel) enum CumulativeProfile {
    ThresholdIssuance,
    Dispatch,
    Identity,
    BelowThreshold,
    GuardDenial,
}

pub(in crate::kernel) struct CumulativeEnrollment<'a> {
    pub(in crate::kernel) profile: CumulativeProfile,
    pub(in crate::kernel) tenant: ReceiptTenant<'a>,
    pub(in crate::kernel) policy: &'a ChioScope,
    pub(in crate::kernel) issuer: &'a PublicKey,
    pub(in crate::kernel) subject: &'a PublicKey,
    pub(in crate::kernel) intent: Option<&'a GovernedTransactionIntent>,
    pub(in crate::kernel) requirement: Option<&'a ThresholdApprovalRequirement>,
}

pub(super) struct Evidence {
    original: ToolCallRequest,
    initial: OnceLock<Box<Attempt>>,
    policy: Option<ThresholdPolicy>,
}

struct ThresholdPolicy {
    requirement: ThresholdApprovalRequirement,
    keys: Arc<DisjointRoleKeys>,
    issuance: OnceLock<Box<Issuance>>,
}

struct Issuance {
    proposal: ThresholdApprovalProposal,
    observed: OnceLock<ObservedVotes>,
}

// Custody of a signed refusal attempt does not prove the store committed
// its votes. The two possible outcomes are mutually exclusive.
enum ObservedVotes {
    Reserved(Box<Attempt>),
    UnreservedCompensation(Box<Attempt>),
}

impl ObservedVotes {
    fn attempt(&self) -> &Attempt {
        match self {
            Self::Reserved(attempt) | Self::UnreservedCompensation(attempt) => attempt,
        }
    }
}

pub(in crate::kernel) struct CumulativeAttempt<'a> {
    binding: &'a AdmissionOperationBindingV1,
    issuance: &'a Issuance,
    verified: Box<Attempt>,
}

impl CumulativeAttempt<'_> {
    // An error, missing acknowledgement or mismatched result drops the
    // tentative witness. A readback cannot substitute for the first write.
    pub(in crate::kernel) fn acknowledge(
        self,
        expected: &AdmissionCommandResult,
        result: &AdmissionCommandResult,
    ) -> Result<(), KernelError> {
        if result != expected
            || !matches!(result, AdmissionCommandResult::Applied(operation)
            if operation.binding() == self.binding
                && operation.state() == AdmissionOperationState::ApprovalReserved)
        {
            return Err(mismatch());
        }
        self.issuance
            .observed
            .set(ObservedVotes::Reserved(self.verified))
            .map_err(|_| mismatch())
    }

    // Only the explicit compensation exercise uses this path. Keep its
    // pre-store attempt for refusal evidence only, never as a reserved set.
    pub(in crate::kernel) fn retain_for_compensation(
        self,
        operation: &AdmissionOperationV1,
    ) -> Result<(), KernelError> {
        if operation.binding() != self.binding
            || operation.state() != AdmissionOperationState::BudgetAuthorized
            || operation.threshold_proposal() != Some(&self.issuance.proposal)
            || operation.approval_set_hash().is_some()
        {
            return Err(mismatch());
        }
        self.issuance
            .observed
            .set(ObservedVotes::UnreservedCompensation(self.verified))
            .map_err(|_| mismatch())
    }
}

struct Attempt {
    request: ToolCallRequest,
    validated: ValidatedGovernedAdmission,
}

fn mismatch() -> KernelError {
    DurableAdmissionRuntime::authority_mismatch()
}

// PublicKey equality is ID-based. Preserve full independent reviewer pins.
fn same_roster(a: &ThresholdApprovalRequirement, b: &ThresholdApprovalRequirement) -> bool {
    a == b
        && a.eligible_approvers
            .iter()
            .zip(&b.eligible_approvers)
            .all(|(first, second)| first.public_key.as_bytes() == second.public_key.as_bytes())
}

fn usd(units: u64) -> MonetaryAmount {
    MonetaryAmount {
        units,
        currency: "USD".into(),
    }
}

impl CumulativeProfile {
    pub(super) fn has_intent(self) -> bool {
        self != Self::Identity
    }

    pub(super) fn permits(
        self,
        kernel: &ChioKernel,
        request: &ToolCallRequest,
        grants: &[ToolGrant],
    ) -> bool {
        let (id, budget, epoch) = match self {
            Self::ThresholdIssuance => {
                ("threshold-issuance-request", "threshold-issuance-budget", 1)
            }
            Self::Dispatch => ("cumulative-approval-dispatch", "budget-dispatch", 7),
            Self::Identity => ("cumulative-stable-operation", "budget-identity", 1),
            Self::BelowThreshold => ("cumulative-below-threshold", "budget-below-threshold", 1),
            Self::GuardDenial => ("cumulative-guard-denial", "budget-guard-denial", 1),
        };
        let [grant] = grants else { return false };
        let [Constraint::RequireCumulativeApprovalAbove {
            threshold,
            approval_budget_id,
            approval_budget_epoch,
            cumulative_approval_root_binding: None,
        }] = grant.constraints.as_slice()
        else {
            return false;
        };
        let guards = match self {
            Self::GuardDenial => {
                matches!(kernel.guards.as_slice(), [guard] if guard.name() == "cumulative-deny-all")
            }
            _ => kernel.guards.is_empty(),
        };
        guards
            && kernel.config.policy_hash == sha256_hex(b"durable-admission-test-policy")
            && kernel.payment_adapter.is_none()
            && kernel.price_oracle.is_none()
            && kernel.post_invocation_pipeline.is_empty()
            && kernel
                .durable_admission_runtime
                .as_ref()
                .is_some_and(|runtime| {
                    runtime.fence.store_uuid == "test-admission-authority"
                        && runtime.fence.lease_id == "test-admission-lease"
                        && runtime.fence.owner_epoch == 1
                })
            && request.server_id == "durable-server"
            && request.tool_name == "mutate"
            && request.arguments == serde_json::json!({"record":"ledger-7","value":"settled"})
            && request.request_id == id
            && request
                .capability
                .expires_at
                .checked_sub(request.capability.issued_at)
                == Some(300)
            && free(grant)
            && grant.max_invocations.is_none()
            && threshold == &usd(100)
            && approval_budget_id == budget
            && *approval_budget_epoch == epoch
    }

    fn expected_intent(
        self,
        kernel: &ChioKernel,
        request: &ToolCallRequest,
    ) -> Result<Option<GovernedTransactionIntent>, KernelError> {
        let (id, units, context) = match self {
            Self::Identity => return Ok(None),
            Self::ThresholdIssuance => (
                "threshold-issuance-intent",
                100,
                Some("threshold-issuance-test"),
            ),
            Self::Dispatch => (
                "cumulative-approval-intent",
                100,
                Some("cumulative-approval-test"),
            ),
            Self::BelowThreshold => ("cumulative-below-threshold-intent", 60, None),
            Self::GuardDenial => ("cumulative-guard-denial-intent", 60, None),
        };
        let mut intent = GovernedTransactionIntent {
            id: id.into(),
            server_id: "durable-server".into(),
            tool_name: "mutate".into(),
            purpose: if self == Self::ThresholdIssuance {
                "authorize a bounded mutation"
            } else {
                "authorize a bounded ledger mutation"
            }
            .into(),
            max_amount: Some(usd(units)),
            commerce: None,
            metered_billing: None,
            runtime_attestation: None,
            call_chain: None,
            autonomy: None,
            context: None,
            body: Default::default(),
        };
        if let Some(scope) = context {
            crate::approval::ToolApprovalContext::bind(
                &mut intent,
                &request.capability,
                &request.arguments,
                &request.request_id,
                kernel.policy_hash(),
                scope,
            )
            .map_err(|_| mismatch())?;
        }
        Ok(Some(intent))
    }

    fn roster(self, requirement: &ThresholdApprovalRequirement) -> bool {
        match (self, requirement.eligible_approvers.as_slice()) {
            (Self::ThresholdIssuance, [one]) => {
                one.identifier == "threshold-reviewer"
                    && one.public_key.as_bytes()
                        == Keypair::from_seed(&[71; 32]).public_key().as_bytes()
                    && requirement.directory_version == "threshold-issuance-directory-v1"
                    && requirement.timeout_seconds == 120
                    && requirement.threshold == 1
            }
            (Self::Dispatch, [a, b]) => {
                a.identifier == "approver-a"
                    && b.identifier == "approver-b"
                    && a.public_key.id() != b.public_key.id()
                    && a.public_key.as_bytes() != b.public_key.as_bytes()
                    && requirement.directory_version == "cumulative-approval-directory-v1"
                    && requirement.timeout_seconds == 300
                    && requirement.threshold == 2
            }
            _ => false,
        }
    }
}

impl TestAdmissionEnrollment {
    pub(in crate::kernel) fn enroll_cumulative_local(
        &self,
        kernel: &ChioKernel,
        snapshot: Arc<KernelAuthoritySnapshot>,
        request: &ToolCallRequest,
        verified: &VerifiedCapability,
        setup: CumulativeEnrollment<'_>,
    ) -> Result<(), KernelError> {
        if !matches!(setup.tenant, ReceiptTenant::LocalSystem)
            || AuthorityRole::ALL
                .into_iter()
                .any(|role| snapshot.resolve(role, &setup.subject.id()).is_some())
            || snapshot.external_capability_issuer_count() != 0
            || snapshot.capability_trust_roots().len() != 1
        {
            return Err(mismatch());
        }
        let mut entry = self.checked_entry(
            kernel,
            snapshot,
            (setup.policy, LocalProfile::Cumulative(setup.profile), None),
            request,
            verified,
            setup.subject,
        )?;
        let now = kernel.read_authority_time()?.as_secs();
        if setup.issuer != &entry.issuer
            || setup.issuer.as_bytes() != entry.issuer.as_bytes()
            || request.capability.issued_at > now
            || now >= request.capability.expires_at
            || setup.intent != setup.profile.expected_intent(kernel, request)?.as_ref()
            || setup.intent != request.governed_intent.as_ref()
        {
            return Err(mismatch());
        }

        let policy = match (setup.profile, setup.requirement) {
            (CumulativeProfile::ThresholdIssuance | CumulativeProfile::Dispatch, Some(roster)) => {
                roster.validate().map_err(|_| mismatch())?;
                if !setup.profile.roster(roster)
                    || roster.policy_hash != kernel.config.policy_hash
                    || !same_roster(
                        roster,
                        &kernel.threshold_approval_requirement(request, now)?,
                    )
                    || roster.eligible_approvers.iter().any(|a| {
                        a.public_key.id() == setup.subject.id()
                            || a.public_key.as_bytes() == setup.subject.as_bytes()
                            || AuthorityRole::ALL.into_iter().any(|role| {
                                entry.original.resolve(role, &a.public_key.id()).is_some()
                            })
                    })
                {
                    return Err(mismatch());
                }
                let pins = entry
                    .original
                    .authorities()
                    .slot_keys()
                    .map(|(role, key)| (role, key.clone()))
                    .chain([(AuthorityRole::Subject, setup.subject.clone())])
                    .chain(
                        roster
                            .eligible_approvers
                            .iter()
                            .map(|a| (AuthorityRole::Subject, a.public_key.clone())),
                    );
                let keys = DisjointRoleKeys::from_pins(pins).map_err(|_| mismatch())?;
                Some(ThresholdPolicy {
                    requirement: roster.clone(),
                    keys: Arc::new(keys),
                    issuance: OnceLock::new(),
                })
            }
            (
                CumulativeProfile::Identity
                | CumulativeProfile::GuardDenial
                | CumulativeProfile::BelowThreshold,
                None,
            ) if kernel.threshold_approval_requirement_resolver.is_none() => None,
            _ => return Err(mismatch()),
        };
        entry.cumulative = Some(Box::new(Evidence {
            original: request.clone(),
            initial: OnceLock::new(),
            policy,
        }));
        self.entry.set(entry).map_err(|_| mismatch())
    }

    /// Confirm the fixture's own original or its authenticated vote attempt.
    /// Admission still runs the live directory, time, guard and budget checks.
    pub(in crate::kernel) fn require_cumulative_enrollment(
        &self,
        kernel: &ChioKernel,
        snapshot: &Arc<KernelAuthoritySnapshot>,
        request: &ToolCallRequest,
        verified: &VerifiedCapability,
    ) -> Result<(), KernelError> {
        let entry = self.entry.get().ok_or_else(mismatch)?;
        let runtime = kernel.durable_runtime()?;
        let evidence = entry.evidence()?;
        if evidence.original.governed_intent.is_none()
            || !std::ptr::addr_eq(self, Arc::as_ptr(&runtime.original_authorities))
            || !std::ptr::addr_eq(self, Arc::as_ptr(&runtime.original_tool_recoveries))
            || !Arc::ptr_eq(snapshot, &entry.original)
            || !verified.same_verified_body(&entry.verified)
            || !verified.matches_verified_token_body(&request.capability)
            || !entry
                .profile
                .permits(kernel, entry.verified.scope(), request, None)
        {
            return Err(mismatch());
        }

        let authority = runtime.original_authority(&entry.binding, AdmissionAuthorityUse::Fresh)?;
        entry
            .recovery(AdmissionAuthorityUse::Fresh)
            .map_err(durable_store_error)?
            .require_original_fresh(&entry.binding, request, &authority)?;
        let receipt = FrozenReceiptSigningIdentityV1::new(authority.receipt_key().clone());
        let (binding, _) = prepare_local(
            kernel,
            snapshot,
            request,
            &receipt,
            None,
            entry.profile,
            None,
        )?;
        self.exact(&binding).map_err(durable_store_error)?;
        if request.threshold_approval_proposal.is_some() {
            entry.verify_attempt(request)?;
        } else {
            evidence.require_initial(request)?;
        }
        Ok(())
    }

    pub(in crate::kernel) fn observe_cumulative_initial(
        &self,
        binding: &AdmissionOperationBindingV1,
        request: &ToolCallRequest,
        validated: &ValidatedGovernedAdmission,
    ) -> Result<(), KernelError> {
        let evidence = self
            .exact(binding)
            .map_err(durable_store_error)?
            .evidence()?;
        evidence.require_initial(request)?;
        if request.governed_intent.is_none()
            || validated.verified_payee_binding.is_some()
            || validated.verified_runtime_attestation.is_some()
            || validated.approval_evidence(request)?.is_some()
        {
            return Err(mismatch());
        }
        // Only the first exact attempt enters custody. A plain retry never
        // replaces it and cannot erase a later vote-bearing attempt.
        if evidence.initial.get().is_some() {
            return Ok(());
        }
        evidence
            .initial
            .set(Box::new(Attempt {
                request: request.clone(),
                validated: validated.clone(),
            }))
            .map_err(|_| mismatch())
    }

    pub(in crate::kernel) fn observe_cumulative_issuance(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        request: &ToolCallRequest,
        binding: &AdmissionOperationBindingV1,
        (hold, now_unix_ms): (&ApprovalRequiredBudgetHold, u64),
        proposal: &ThresholdApprovalProposal,
        requirement: &ThresholdApprovalRequirement,
    ) -> Result<(), KernelError> {
        let entry = self.exact(binding).map_err(durable_store_error)?;
        let evidence = entry.evidence()?;
        let policy = evidence.policy.as_ref().ok_or_else(mismatch)?;
        evidence.require_initial(request)?;

        if !std::ptr::eq(snapshot, entry.original.as_ref())
            || policy.issuance.get().is_some()
            || evidence.initial.get().is_none()
            || !same_roster(requirement, &policy.requirement)
        {
            return Err(mismatch());
        }
        let issued = entry.check_hold(hold)?;
        let now = now_unix_ms / 1_000;
        let intent = evidence
            .original
            .governed_intent
            .as_ref()
            .ok_or_else(mismatch)?;
        let deadline = ThresholdApprovalProposalBody::proposal_deadline(
            issued,
            requirement.timeout_seconds,
            evidence.original.capability.expires_at,
            intent.governed_operation_expires_at(),
        )
        .map_err(|_| mismatch())?;
        let body = proposal.body();
        if body.schema != THRESHOLD_APPROVAL_PROPOSAL_SCHEMA
            || body.subject != entry.verified.subject()
            || body.governed_intent_hash != intent.binding_hash().map_err(|_| mismatch())?
            || body.policy_authority != entry.issuer.id()
            || issued < evidence.original.capability.issued_at
            || issued > now
            || now >= deadline
            || body.proposal_created_at != issued
            || body.proposal_deadline != deadline
        {
            return Err(mismatch());
        }
        // The authority constructor independently checks the full signature,
        // roster, operation, policy, request, and original capability digest.
        policy
            .authority(entry, AdmissionAuthorityUse::Fresh, proposal)
            .map_err(durable_store_error)?;
        policy
            .issuance
            .set(Box::new(Issuance {
                proposal: proposal.clone(),
                observed: OnceLock::new(),
            }))
            .map_err(|_| mismatch())
    }

    pub(in crate::kernel) fn prepare_cumulative_reservation(
        &self,
        binding: &AdmissionOperationBindingV1,
        request: &ToolCallRequest,
        validated: &ValidatedGovernedAdmission,
    ) -> Result<CumulativeAttempt<'_>, KernelError> {
        let entry = self.exact(binding).map_err(durable_store_error)?;
        let evidence = entry.evidence()?;
        let policy = evidence.policy.as_ref().ok_or_else(mismatch)?;
        let issued = policy.issuance.get().ok_or_else(mismatch)?;
        let presented = entry.verify_attempt(request)?;
        let reserved = validated
            .approval_reservation
            .as_ref()
            .ok_or_else(mismatch)?;
        reserved.require_parked_approval(&issued.proposal, &policy.requirement)?;

        let retained = reserved.threshold_replay.as_ref().ok_or_else(mismatch)?;
        let authority = entry
            .cumulative_authority(AdmissionAuthorityUse::Fresh)
            .map_err(durable_store_error)?;
        let checked = authority
            .verify_reservation(
                binding,
                AdmissionAuthorityUse::Fresh,
                retained.proposal().clone(),
                retained.requirement(),
                retained.tokens().to_vec(),
            )
            .map_err(durable_store_error)?;
        if !same_roster(retained.requirement(), &policy.requirement)
            || validated.verified_payee_binding.is_some()
            || validated.verified_runtime_attestation.is_some()
            || validated.approval_evidence(request)?.is_none()
            || !checked.same_verified_set(retained)
            || !checked.same_verified_set(&presented)
        {
            return Err(mismatch());
        }
        if issued.observed.get().is_some() {
            return Err(mismatch());
        }
        Ok(CumulativeAttempt {
            binding: &entry.binding,
            issuance: issued,
            verified: Box::new(Attempt {
                request: request.clone(),
                validated: validated.clone(),
            }),
        })
    }
}

impl Evidence {
    fn require_initial(&self, request: &ToolCallRequest) -> Result<(), KernelError> {
        if canonical_json_bytes(&self.original).map_err(|_| mismatch())?
            != canonical_json_bytes(request).map_err(|_| mismatch())?
        {
            return Err(mismatch());
        }
        Ok(())
    }

    pub(super) fn attach_attempt(
        &self,
        original: OriginalToolRecovery,
    ) -> Result<OriginalToolRecovery, AdmissionOperationStoreError> {
        let observed = self
            .policy
            .as_ref()
            .and_then(|policy| policy.issuance.get())
            .and_then(|issuance| issuance.observed.get())
            .map(ObservedVotes::attempt);
        match observed.or_else(|| self.initial.get().map(Box::as_ref)) {
            Some(attempt) => original.with_test_attempt(&attempt.request, Some(&attempt.validated)),
            None => Ok(original),
        }
    }
}

impl ThresholdPolicy {
    fn authority(
        &self,
        entry: &Enrolled,
        usage: AdmissionAuthorityUse,
        proposal: &ThresholdApprovalProposal,
    ) -> Result<OriginalThresholdAuthority, AdmissionOperationStoreError> {
        OriginalThresholdAuthority::new(
            &entry.binding,
            usage,
            OriginalThresholdRoute::CumulativeParked,
            proposal,
            &self.requirement,
            &entry.issuer.id(),
            self.keys.clone(),
        )
    }
}

impl Enrolled {
    fn evidence(&self) -> Result<&Evidence, KernelError> {
        self.cumulative.as_deref().ok_or_else(mismatch)
    }

    pub(super) fn cumulative_authority(
        &self,
        usage: AdmissionAuthorityUse,
    ) -> Result<OriginalThresholdAuthority, AdmissionOperationStoreError> {
        let policy = self
            .cumulative
            .as_deref()
            .and_then(|e| e.policy.as_ref())
            .ok_or_else(|| {
                AdmissionOperationStoreError::Unavailable(
                    "original threshold approval authority is unavailable".into(),
                )
            })?;
        let issuance = policy
            .issuance
            .get()
            .ok_or(AdmissionOperationStoreError::Fenced)?;
        let authority = policy.authority(self, usage, &issuance.proposal)?;
        if let Some(ObservedVotes::Reserved(approved)) = issuance.observed.get() {
            let replay = approved
                .validated
                .approval_reservation
                .as_ref()
                .and_then(|reservation| reservation.threshold_replay.as_ref())
                .ok_or(AdmissionOperationStoreError::Fenced)?;
            return authority.with_retained_set(replay.clone());
        }
        Ok(authority)
    }

    fn verify_attempt(
        &self,
        request: &ToolCallRequest,
    ) -> Result<ThresholdApprovalReplayReservationV1, KernelError> {
        let evidence = self.evidence()?;
        let policy = evidence.policy.as_ref().ok_or_else(mismatch)?;
        let proposal = request
            .threshold_approval_proposal
            .as_ref()
            .ok_or_else(mismatch)?;
        let mut base = request.clone();
        base.approval_tokens.clear();
        base.threshold_approval_proposal = None;
        // The projection is only for comparison to the complete enrollment.
        // Never use it as a source of recovery evidence.
        evidence.require_initial(&base)?;
        let roster = &policy.requirement.eligible_approvers;
        if request.approval_tokens.len() != roster.len()
            || !roster.iter().all(|reviewer| {
                let expected = match reviewer.identifier.as_str() {
                    "threshold-reviewer" => "threshold-issuance-vote",
                    "approver-a" => "cumulative-token-a",
                    "approver-b" => "cumulative-token-b",
                    _ => return false,
                };
                request.approval_tokens.iter().any(|vote| {
                    vote.id == expected
                        && vote.approver == reviewer.public_key.id()
                        && vote.issued_at == proposal.body.proposal_created_at
                        && vote.expires_at == proposal.body.proposal_deadline
                })
            })
        {
            return Err(mismatch());
        }

        self.cumulative_authority(AdmissionAuthorityUse::Fresh)
            .map_err(durable_store_error)?
            .verify_reservation(
                &self.binding,
                AdmissionAuthorityUse::Fresh,
                proposal.clone(),
                &policy.requirement,
                request.approval_tokens.clone(),
            )
            .map_err(durable_store_error)
    }

    fn check_hold(&self, hold: &ApprovalRequiredBudgetHold) -> Result<u64, KernelError> {
        use crate::budget_store::{BudgetInvocationState, BudgetMonetaryState};
        let request = &self.evidence()?.original;
        let constraints = verify_cumulative_approval_constraints(
            &request.capability,
            std::slice::from_ref(&self.issuer),
            None,
        )
        .map_err(|_| mismatch())?;
        let [constraint] = constraints.as_slice() else {
            return Err(mismatch());
        };
        let operation = self.binding.operation_id().as_str();
        let usage = &hold.cumulative_approval;
        let key = &usage.account_key;
        hold.admission_binding.validate().map_err(|_| mismatch())?;
        key.validate().map_err(|_| mismatch())?;
        if hold.hold_id != format!("admission-budget:{operation}:0")
            || hold.admission_binding.revocation_set.ids()
                != std::slice::from_ref(&request.capability.id)
            || !hold
                .admission_binding
                .authorization_artifact_digests
                .is_empty()
            || hold.admission_binding.last_observed_revocation.is_some()
            || hold.admission_binding.supplemental_verifier_id.is_some()
            || hold.admission_binding.operation_id != operation
            || usage.operation_id != operation
            || usage.state != BudgetCumulativeApprovalState::PendingApproval
            || hold.invocation_state != BudgetInvocationState::Authorized
            || hold.monetary_state != BudgetMonetaryState::None
            || hold.authorized_exposure_units != 0
            || usage.requested_authorized != usd(100)
            || usage.reserved_authorized_after != usd(100)
            || usage.captured_authorized_after != usd(0)
            || constraint.grant_index != 0
            || usage.authority_threshold != constraint.authority_threshold
            || usage.effective_threshold != constraint.threshold
            || key.authority_id != constraint.authority_id.to_hex()
            || key.owner_id != constraint.owner_id
            || key.approval_budget_id != constraint.approval_budget_id
            || key.approval_budget_epoch != constraint.approval_budget_epoch
            || key.root_grant_hash != constraint.root_grant_hash
            || key.currency != constraint.threshold.currency
            || key.delegation_root_id.is_some()
            || key.root_binding_digest.is_some()
        {
            return Err(mismatch());
        }
        hold.metadata.recorded_at_unix_seconds.ok_or_else(mismatch)
    }
}

#[test]
fn cumulative_enrollment_rejects_replaced_reviewer_and_crossed_profiles() -> Result<(), String> {
    use chio_core_types::capability::threshold_approval::ThresholdApproverIdentity;
    let reviewer = |seed| ThresholdApproverIdentity {
        identifier: "threshold-reviewer".into(),
        public_key: Keypair::from_seed(&[seed; 32]).public_key(),
    };
    let directory = |seed, timeout| {
        ThresholdApprovalRequirement::new(
            sha256_hex(b"durable-admission-test-policy"),
            1,
            vec![reviewer(seed)],
            "threshold-issuance-directory-v1".into(),
            timeout,
        )
    };
    let enrolled = directory(71, 120)?;
    let replaced = directory(72, 120)?;
    assert!(CumulativeProfile::ThresholdIssuance.roster(&enrolled));
    assert!(same_roster(&enrolled, &directory(71, 120)?));
    assert!(!same_roster(&enrolled, &replaced));
    assert!(!CumulativeProfile::ThresholdIssuance.roster(&replaced));
    assert!(!CumulativeProfile::ThresholdIssuance.roster(&directory(71, 121)?));
    for other in [
        CumulativeProfile::Dispatch,
        CumulativeProfile::Identity,
        CumulativeProfile::BelowThreshold,
        CumulativeProfile::GuardDenial,
    ] {
        assert!(!other.roster(&enrolled));
    }
    Ok(())
}
