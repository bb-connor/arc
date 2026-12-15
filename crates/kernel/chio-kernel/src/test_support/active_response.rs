//! Real signed active-response admission fixture.
//!
//! The artifacts are genuine: a signed correlated finding, an operator
//! capability, a governed response-plan intent, a submission proof, a threshold
//! proposal and an approval token. The kernel refuses ephemeral operation and
//! approval stores for governed active response, so the caller supplies the
//! durable stores and the executor. Kernel integration tests pass the
//! chio-store-sqlite stores. The control plane passes the same stores and its
//! durable executor.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use chio_core::capability::governance::{
    GovernedApprovalDecision, GovernedApprovalToken, GovernedApprovalTokenBody,
    GovernedResponseEffect, GovernedResponsePlanIntentBody, GovernedTransactionIntent,
    ACTIVE_RESPONSE_SERVER_ID, GOVERNED_RESPONSE_PLAN_SCHEMA, THRESHOLD_APPROVAL_PROPOSAL_SCHEMA,
};
use chio_core::capability::scope::{ChioScope, Operation, ToolGrant};
use chio_core::capability::threshold_approval::ThresholdApproverIdentity;
use chio_core::capability::token::{CapabilityToken, CapabilityTokenBody};
use chio_core::{canonical_json_bytes, sha256, Hash, Keypair, PublicKey};
use chio_core_types::crypto::{AuthorityRole, KeySet, RoleSigner, Signer};
use chio_core_types::receipt::security::{ActiveDefenseReceiptBody, CorrelatedFindingReceiptBody};
use chio_security_types::ports::{
    derive_attested_finding_action_id, derive_attested_finding_batch_id,
    derive_attested_finding_reservation_id, AdmissionArtifactRef, AlertDeliveryQuery,
    AlertDeliveryStatus, AttestedFindingBatchBinding, AutomaticResponsePreparationClaimOutcome,
    CanonicalBody, Digest32, EffectExecutionStatus, EffectOperation, EffectPort, EffectRequest,
    EffectResult, EffectResultQuery, IssuanceFreezeAdmissionQuery, LeaseOwnerId, OpaqueReceiptRef,
    PortError, PortResult, PreparedActiveResponseDispatchBinding, RecordId, ResponseDispatchLease,
    SecurityAlert, SecurityAlertPort, SessionId, TenantId,
};
use chio_security_types::{
    FreshLiveAdmission, OperatorCapabilityBinding, ResponseApprovalRequirement, ResponseEffectKind,
    ResponseEffectSpec, ResponseExecutionBinding, ResponseExecutionMode, ResponsePlan,
    ResponsePlanInput, ResponseTarget,
};

use crate::approval::ApprovalStore;
use crate::budget_store::BudgetStore;
use crate::security_admission_operation::{
    AdmissionOperationState, AdmissionOperationStore, ReplayReservationState,
};
use crate::threshold_approval::{
    authorization_capability_hash, ThresholdApprovalProposal, ThresholdApprovalProposalBody,
    ThresholdApprovalRequirement,
};
use crate::{
    ActiveResponseAdmissionRequest, ActiveResponseAuthorizationRequest,
    ActiveResponseCommittedDispatch, ActiveResponseExecutionApproval,
    ActiveResponseExecutionEvidence, ActiveResponseExecutionRequest,
    ActiveResponseExecutorAuthority, ActiveResponseExecutorAuthorityIdentity,
    ActiveResponseExecutorError, ActiveResponseFindingAuthority,
    ActiveResponseFindingAuthorityError, ActiveResponsePolicyRequest,
    ActiveResponsePolicyResolutionError, ActiveResponseRequirement,
    ActiveResponseRequirementResolver, ActiveResponseSubmissionProof,
    ActiveResponseSubmissionProofBody, AuthoritativeCorrelatedFindingEvidence,
    AutomaticActiveResponseDispatchFenceOutcome, CapabilityIssuanceAdmissionAuthority, ChioKernel,
    GovernedSecurityRuntimePublication, HotPathDeadlineConfig, KernelAuthorities, KernelConfig,
    KernelError, LocalRootSeed, MemoryBudgetConfig, PostInvocationPipeline,
    SecurityDispatchOutcomeHandle, SecurityPreDispatchContext, SecurityPreDispatchHook,
    DEFAULT_MAX_STREAM_DURATION_SECS, DEFAULT_MAX_STREAM_TOTAL_BYTES,
};

/// Setup failure of the fixture. Tests unwrap it.
pub type FixtureError = Box<dyn std::error::Error + Send + Sync>;
pub type FixtureResult<T> = Result<T, FixtureError>;

pub const OPERATOR_AUTHORITY_SEED: [u8; 32] = [0x81; 32];
pub const EXECUTOR_SEED: [u8; 32] = [0x82; 32];
pub const SUBMITTER_SEED: [u8; 32] = [0x83; 32];
pub const APPROVER_SEED: [u8; 32] = [0x86; 32];

/// Root of the kernel's own signing slots, distinct from every artifact key.
pub const KERNEL_ROOT_SEED: [u8; 32] = [0x80; 32];

const SESSION_ID: &str = "real-adapter-session";

fn role_signer(role: AuthorityRole, key: &Keypair) -> RoleSigner {
    RoleSigner::new(role, Arc::new(key.clone()))
}

fn record(value: &str) -> FixtureResult<RecordId> {
    Ok(RecordId::new(value)?)
}

fn digest_from_hex(value: &str) -> FixtureResult<Digest32> {
    Ok(Digest32::new(*Hash::from_hex(value)?.as_bytes()))
}

fn digest_hex(digest: &Digest32) -> String {
    Hash::from_bytes(*digest.as_bytes()).to_hex()
}

/// Effects port that applies each exact request once and replays it after.
#[derive(Default)]
pub struct FixtureEffects {
    state: Mutex<FixtureEffectState>,
}

#[derive(Default)]
struct FixtureEffectState {
    replay: BTreeMap<String, (EffectRequest, EffectResult)>,
    executions: usize,
}

impl FixtureEffects {
    /// Count of effects applied for the first time.
    #[must_use]
    pub fn executions(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .executions
    }
}

impl EffectPort for FixtureEffects {
    fn ensure_effects_ready(&self) -> PortResult<()> {
        self.state
            .lock()
            .map(|_| ())
            .map_err(|_| PortError::unavailable())
    }

    fn execute(&self, request: &EffectRequest) -> PortResult<EffectResult> {
        let mut state = self.state.lock().map_err(|_| PortError::unavailable())?;
        if let Some((stored_request, stored_result)) =
            state.replay.get(request.idempotency_key.as_str())
        {
            if stored_request != request {
                return Err(PortError::conflict());
            }
            return Ok(stored_result.clone());
        }
        let result = EffectResult {
            effect_id: request.effect_id.clone(),
            resulting_version_hash: match request.operation {
                EffectOperation::Apply => Digest32::new([0xa1_u8; 32]),
                EffectOperation::Remove => request.expected_version_hash,
            },
            applied: request.operation == EffectOperation::Apply,
        };
        state.executions = state.executions.saturating_add(1);
        state.replay.insert(
            request.idempotency_key.as_str().to_owned(),
            (request.clone(), result.clone()),
        );
        Ok(result)
    }

    fn load_result(&self, query: &EffectResultQuery) -> PortResult<EffectExecutionStatus> {
        let state = self.state.lock().map_err(|_| PortError::unavailable())?;
        let Some((request, result)) = state.replay.get(query.idempotency_key.as_str()) else {
            return Ok(EffectExecutionStatus::NotExecuted);
        };
        if request.tenant_id != query.tenant_id
            || request.action_id != query.action_id
            || request.plan_hash != query.plan_hash
            || request.effect_id != query.effect_id
            || request.effect_kind != query.effect_kind
            || request.target != query.target
            || request.plan_expires_at_unix_ms != query.plan_expires_at_unix_ms
            || request.operation != query.operation
            || request.expected_version_hash != query.expected_version_hash
            || request.contribution_hash != query.contribution_hash
            || request.scheduler_lease_owner_id != query.scheduler_lease_owner_id
            || request.scheduler_fencing_token != query.scheduler_fencing_token
        {
            return Err(PortError::conflict());
        }
        Ok(EffectExecutionStatus::Completed {
            result: result.clone(),
        })
    }
}

/// Alert port that reports every page as delivered once.
pub struct FixtureAlerts;

impl SecurityAlertPort for FixtureAlerts {
    fn ensure_alerts_ready(&self) -> PortResult<()> {
        Ok(())
    }

    fn page(&self, alert: &SecurityAlert) -> PortResult<AlertDeliveryStatus> {
        Ok(AlertDeliveryStatus::Delivered {
            attempts: 1,
            delivered_at_unix_ms: alert.occurred_at_unix_ms,
        })
    }

    fn load_delivery(&self, query: &AlertDeliveryQuery) -> PortResult<Option<AlertDeliveryStatus>> {
        Ok(Some(AlertDeliveryStatus::Delivered {
            attempts: 1,
            delivered_at_unix_ms: query.alert.occurred_at_unix_ms,
        }))
    }
}

/// Issuance admission that admits every issuance freeze query.
pub struct FixtureIssuanceAuthority;

impl CapabilityIssuanceAdmissionAuthority for FixtureIssuanceAuthority {
    fn ensure_ready(&self) -> PortResult<()> {
        Ok(())
    }

    fn authorize(&self, _: &IssuanceFreezeAdmissionQuery) -> PortResult<()> {
        Ok(())
    }
}

/// Pre-dispatch hook that commits no outcome handle.
pub struct FixturePreDispatch;

impl SecurityPreDispatchHook for FixturePreDispatch {
    fn name(&self) -> &str {
        "real-adapter-test-pre-dispatch"
    }

    fn commit(
        &self,
        _: &SecurityPreDispatchContext<'_>,
    ) -> Result<Option<SecurityDispatchOutcomeHandle>, KernelError> {
        Ok(None)
    }
}

/// Finding authority over a fixed set of authoritative findings.
pub struct FixtureFindingAuthority {
    findings: BTreeMap<OpaqueReceiptRef, AuthoritativeCorrelatedFindingEvidence>,
}

impl FixtureFindingAuthority {
    #[must_use]
    pub fn new(findings: &[AuthoritativeCorrelatedFindingEvidence]) -> Self {
        Self {
            findings: findings
                .iter()
                .map(|finding| (finding.evidence_id().clone(), finding.clone()))
                .collect(),
        }
    }
}

impl ActiveResponseFindingAuthority for FixtureFindingAuthority {
    fn ensure_ready(&self) -> Result<(), ActiveResponseFindingAuthorityError> {
        Ok(())
    }

    fn load_correlated_finding(
        &self,
        evidence_id: &OpaqueReceiptRef,
    ) -> Result<Option<AuthoritativeCorrelatedFindingEvidence>, ActiveResponseFindingAuthorityError>
    {
        Ok(self.findings.get(evidence_id).cloned())
    }
}

#[derive(Default)]
struct DispatchLedger {
    claims: BTreeMap<(String, String), PreparedActiveResponseDispatchBinding>,
    fenced: BTreeSet<String>,
    committed: BTreeMap<(String, String), ActiveResponseCommittedDispatch>,
}

/// Executor that commits each dispatch in memory and runs its effects through
/// the effects port directly. It signs no completion receipt, so every
/// execution that reaches the effects reports an unknown outcome.
pub struct EffectsExecutor {
    identity: ActiveResponseExecutorAuthorityIdentity,
    lease_owner: LeaseOwnerId,
    effects: Arc<dyn EffectPort>,
    ledger: Mutex<DispatchLedger>,
}

impl EffectsExecutor {
    pub fn new(
        identity: ActiveResponseExecutorAuthorityIdentity,
        effects: Arc<dyn EffectPort>,
    ) -> FixtureResult<Self> {
        Ok(Self {
            identity,
            lease_owner: LeaseOwnerId::new("real-adapter-executor")?,
            effects,
            ledger: Mutex::new(DispatchLedger::default()),
        })
    }

    fn ledger(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, DispatchLedger>, ActiveResponseExecutorError> {
        self.ledger
            .lock()
            .map_err(|_| ActiveResponseExecutorError::NotReady("dispatch ledger poisoned".into()))
    }
}

impl ActiveResponseExecutorAuthority for EffectsExecutor {
    fn identity(&self) -> ActiveResponseExecutorAuthorityIdentity {
        self.identity.clone()
    }

    fn ensure_ready(&self) -> Result<(), ActiveResponseExecutorError> {
        self.effects
            .ensure_effects_ready()
            .map_err(|error| ActiveResponseExecutorError::NotReady(error.to_string()))
    }

    fn claim_automatic_preparation(
        &self,
        response_plan: &ResponsePlan,
        binding: &PreparedActiveResponseDispatchBinding,
    ) -> Result<AutomaticResponsePreparationClaimOutcome, ActiveResponseExecutorError> {
        let key = (
            response_plan.tenant_id.as_str().to_owned(),
            response_plan.action_id.as_str().to_owned(),
        );
        let mut ledger = self.ledger()?;
        match ledger.claims.get(&key) {
            Some(existing) if existing == binding => Ok(
                AutomaticResponsePreparationClaimOutcome::Existing(Box::new(existing.clone())),
            ),
            Some(_) => Err(ActiveResponseExecutorError::RejectedBeforeCommit(
                "a different automatic preparation already claimed the action".into(),
            )),
            None => {
                ledger.claims.insert(key, binding.clone());
                Ok(AutomaticResponsePreparationClaimOutcome::Created(Box::new(
                    binding.clone(),
                )))
            }
        }
    }

    fn load_committed_active_response_dispatch(
        &self,
        tenant_id: &TenantId,
        dispatch_id: &RecordId,
    ) -> Result<Option<ActiveResponseCommittedDispatch>, ActiveResponseExecutorError> {
        let key = (
            tenant_id.as_str().to_owned(),
            dispatch_id.as_str().to_owned(),
        );
        Ok(self.ledger()?.committed.get(&key).cloned())
    }

    fn fence_uncommitted_automatic_dispatch(
        &self,
        response_plan: &ResponsePlan,
        binding: &PreparedActiveResponseDispatchBinding,
    ) -> Result<AutomaticActiveResponseDispatchFenceOutcome, ActiveResponseExecutorError> {
        let key = (
            response_plan.tenant_id.as_str().to_owned(),
            binding.dispatch_id.as_str().to_owned(),
        );
        let mut ledger = self.ledger()?;
        if ledger.committed.contains_key(&key) {
            return Ok(AutomaticActiveResponseDispatchFenceOutcome::DispatchCommitted);
        }
        ledger
            .fenced
            .insert(binding.dispatch_id.as_str().to_owned());
        Ok(AutomaticActiveResponseDispatchFenceOutcome::Fenced)
    }

    fn execute_active_response(
        &self,
        request: &ActiveResponseExecutionRequest,
    ) -> Result<ActiveResponseExecutionEvidence, ActiveResponseExecutorError> {
        let plan = request.response_plan();
        let lease = ResponseDispatchLease {
            lease_owner_id: self.lease_owner.clone(),
            lease_expires_at_unix_ms: request.expires_at_unix_ms(),
        };
        let prepared = request.prepare_dispatch(lease, request.authorized_at_unix_ms())?;
        {
            let mut ledger = self.ledger()?;
            if ledger.fenced.contains(request.dispatch_id().as_str()) {
                return Err(ActiveResponseExecutorError::RejectedBeforeCommit(
                    "the dispatch was fenced before commit".into(),
                ));
            }
            ledger.committed.insert(
                (
                    plan.tenant_id.as_str().to_owned(),
                    request.dispatch_id().as_str().to_owned(),
                ),
                ActiveResponseCommittedDispatch::new(
                    plan.clone(),
                    prepared.authorization,
                    prepared.response_plan,
                ),
            );
        }
        for effect in plan.effects.as_slice() {
            let idempotency_key = RecordId::new(format!(
                "{}-{}",
                request.dispatch_id().as_str(),
                effect.ordinal
            ))
            .map_err(|error| ActiveResponseExecutorError::OutcomeUnknown(error.to_string()))?;
            self.effects
                .execute(&EffectRequest {
                    tenant_id: plan.tenant_id.clone(),
                    action_id: plan.action_id.clone(),
                    plan_hash: plan.plan_hash,
                    effect_id: effect.effect_id.clone(),
                    effect_kind: effect.kind,
                    target: effect.target.clone(),
                    plan_expires_at_unix_ms: plan.expires_at_unix_ms,
                    operation: EffectOperation::Apply,
                    idempotency_key,
                    expected_version_hash: effect.observed_base_version_hash,
                    scheduler_lease_owner_id: self.lease_owner.clone(),
                    scheduler_fencing_token: 1,
                    canonical_contribution: effect.canonical_contribution.clone(),
                    contribution_hash: effect.contribution_hash,
                })
                .map_err(|error| ActiveResponseExecutorError::OutcomeUnknown(error.to_string()))?;
        }
        Err(ActiveResponseExecutorError::OutcomeUnknown(
            "the fixture executor signs no completion evidence".into(),
        ))
    }
}

/// Records each dispatch and the durable operation and approval states seen at
/// it, then forwards to the wrapped executor.
pub struct RecordingExecutor {
    inner: Arc<dyn ActiveResponseExecutorAuthority>,
    admission_operations: Arc<dyn AdmissionOperationStore>,
    approvals: Arc<dyn ApprovalStore>,
    calls: AtomicUsize,
    fail_before_effect_once: AtomicBool,
    preparation_lease: Mutex<Option<ResponseDispatchLease>>,
    observed_commit_states: Mutex<Vec<(AdmissionOperationState, ReplayReservationState)>>,
}

impl RecordingExecutor {
    #[must_use]
    pub fn new(
        inner: Arc<dyn ActiveResponseExecutorAuthority>,
        admission_operations: Arc<dyn AdmissionOperationStore>,
        approvals: Arc<dyn ApprovalStore>,
        fail_before_effect_once: bool,
    ) -> Self {
        Self {
            inner,
            admission_operations,
            approvals,
            calls: AtomicUsize::new(0),
            fail_before_effect_once: AtomicBool::new(fail_before_effect_once),
            preparation_lease: Mutex::new(None),
            observed_commit_states: Mutex::new(Vec::new()),
        }
    }

    #[must_use]
    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn observed_commit_states(&self) -> Vec<(AdmissionOperationState, ReplayReservationState)> {
        self.observed_commit_states
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Arm or disarm the one injected failure after dispatch commitment.
    pub fn set_fail_before_effect_once(&self, fail: bool) {
        self.fail_before_effect_once.store(fail, Ordering::Release);
    }

    /// Prepare each dispatch with this lease before forwarding it.
    pub fn set_preparation_lease(&self, lease: Option<ResponseDispatchLease>) {
        *self
            .preparation_lease
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = lease;
    }
}

impl ActiveResponseExecutorAuthority for RecordingExecutor {
    fn identity(&self) -> ActiveResponseExecutorAuthorityIdentity {
        self.inner.identity()
    }

    fn ensure_ready(&self) -> Result<(), ActiveResponseExecutorError> {
        self.inner.ensure_ready()
    }

    fn claim_automatic_preparation(
        &self,
        response_plan: &ResponsePlan,
        binding: &PreparedActiveResponseDispatchBinding,
    ) -> Result<AutomaticResponsePreparationClaimOutcome, ActiveResponseExecutorError> {
        self.inner
            .claim_automatic_preparation(response_plan, binding)
    }

    fn load_committed_active_response_dispatch(
        &self,
        tenant_id: &TenantId,
        dispatch_id: &RecordId,
    ) -> Result<Option<ActiveResponseCommittedDispatch>, ActiveResponseExecutorError> {
        self.inner
            .load_committed_active_response_dispatch(tenant_id, dispatch_id)
    }

    fn fence_uncommitted_automatic_dispatch(
        &self,
        response_plan: &ResponsePlan,
        binding: &PreparedActiveResponseDispatchBinding,
    ) -> Result<AutomaticActiveResponseDispatchFenceOutcome, ActiveResponseExecutorError> {
        self.inner
            .fence_uncommitted_automatic_dispatch(response_plan, binding)
    }

    fn execute_active_response(
        &self,
        request: &ActiveResponseExecutionRequest,
    ) -> Result<ActiveResponseExecutionEvidence, ActiveResponseExecutorError> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        let ActiveResponseExecutionApproval::Governed {
            admission_operation_id,
            ..
        } = request.approval()
        else {
            return Err(ActiveResponseExecutorError::RejectedBeforeCommit(
                "real adapter fixture requires governed dispatch".to_string(),
            ));
        };
        let operation = self
            .admission_operations
            .load(admission_operation_id)
            .map_err(|error| {
                ActiveResponseExecutorError::NotReady(format!(
                    "load governed operation at dispatch: {error}"
                ))
            })?
            .ok_or_else(|| {
                ActiveResponseExecutorError::NotReady(
                    "governed operation missing at dispatch".to_string(),
                )
            })?;
        let approval = self
            .approvals
            .get_approval_reservation(admission_operation_id)
            .map_err(|error| {
                ActiveResponseExecutorError::NotReady(format!(
                    "load governed approval at dispatch: {error}"
                ))
            })?
            .ok_or_else(|| {
                ActiveResponseExecutorError::NotReady(
                    "governed approval missing at dispatch".to_string(),
                )
            })?;
        self.observed_commit_states
            .lock()
            .map_err(|_| {
                ActiveResponseExecutorError::NotReady("record governed dispatch state".to_string())
            })?
            .push((operation.state(), approval.state()));
        if let Some(lease) = self
            .preparation_lease
            .lock()
            .map_err(|_| {
                ActiveResponseExecutorError::NotReady("preparation lease lock".to_owned())
            })?
            .clone()
        {
            request.prepare_dispatch(lease, request.authorized_at_unix_ms())?;
        }
        if self.fail_before_effect_once.swap(false, Ordering::AcqRel) {
            return Err(ActiveResponseExecutorError::NotReady(
                "injected failure after governed dispatch commitment".to_string(),
            ));
        }
        self.inner.execute_active_response(request)
    }
}

/// Current wall-clock seconds. Signed artifacts are minted at this time.
pub fn now_unix_seconds() -> FixtureResult<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

/// One signed correlated finding that occurred just before `now_unix_ms`.
pub fn finding(now_unix_ms: u64) -> FixtureResult<AuthoritativeCorrelatedFindingEvidence> {
    let occurred_at_unix_ms = now_unix_ms.saturating_sub(1);
    let body: CorrelatedFindingReceiptBody = serde_json::from_value(serde_json::json!({
        "header": {
            "schema_version": 1,
            "occurred_at_unix_ms": occurred_at_unix_ms,
            "tenant_id": "tenant-events",
            "transition_id": "real-adapter-finding-transition",
            "prior_receipt_ids": ["real-adapter-source-receipt"]
        },
        "policy": {
            "policy_version": "policy-v1",
            "policy_hash": vec![31_u8; 32]
        },
        "finding_id": "real-adapter-finding",
        "finding_hash": vec![0x32_u8; 32],
        "rule_id": "real-adapter-rule",
        "rule_version_hash": vec![0x33_u8; 32],
        "group_key_hash": vec![0x34_u8; 32],
        "ordered_event_ids": ["real-adapter-event"],
        "ordered_evidence_digests": [vec![0x35_u8; 32]],
        "ordered_source_receipt_ids": ["real-adapter-source-receipt"],
        "first_event_time_unix_ms": occurred_at_unix_ms.saturating_sub(2),
        "last_event_time_unix_ms": occurred_at_unix_ms.saturating_sub(1),
        "lineage_seed": "real-adapter-lineage"
    }))?;
    let evidence_id = ActiveDefenseReceiptBody::CorrelatedFinding(body.clone()).evidence_id()?;
    Ok(AuthoritativeCorrelatedFindingEvidence::from_verified_signed_receipt(evidence_id, body)?)
}

/// The batch binding a single-finding publication assigns at ordinal 0.
pub fn batch_binding(
    finding: &AuthoritativeCorrelatedFindingEvidence,
) -> FixtureResult<(RecordId, AttestedFindingBatchBinding)> {
    let evidence_id = finding.evidence_id().clone();
    let receipt = finding.body();
    let batch_id = derive_attested_finding_batch_id(std::slice::from_ref(&evidence_id))?;
    let action_id = derive_attested_finding_action_id(
        &batch_id,
        0,
        &receipt.header.tenant_id,
        &evidence_id,
        &receipt.finding_id,
        &receipt.finding_hash,
    )?;
    let reservation_id =
        derive_attested_finding_reservation_id(&batch_id, &action_id, &evidence_id)?;
    let binding = AttestedFindingBatchBinding {
        tenant_id: receipt.header.tenant_id.clone(),
        evidence_id,
        finding_id: receipt.finding_id.clone(),
        finding_hash: receipt.finding_hash,
        action_id,
        reservation_id,
    };
    Ok((batch_id, binding))
}

/// Operator capability granting the session throttle to the executor.
pub fn capability(
    operator_authority: &Keypair,
    executor_subject: &PublicKey,
    now_unix_seconds: u64,
) -> FixtureResult<CapabilityToken> {
    let scope = ChioScope {
        grants: vec![ToolGrant {
            server_id: ACTIVE_RESPONSE_SERVER_ID.to_string(),
            tool_name: GovernedResponseEffect::ThrottleSession
                .tool_name()
                .to_string(),
            operations: vec![Operation::Invoke],
            constraints: Vec::new(),
            max_invocations: None,
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }],
        ..ChioScope::default()
    };
    Ok(CapabilityToken::sign(
        CapabilityTokenBody {
            id: "real-adapter-operator-capability".to_string(),
            issuer: operator_authority.public_key().id(),
            subject: executor_subject.id(),
            scope,
            issued_at: now_unix_seconds.saturating_sub(1),
            expires_at: now_unix_seconds.saturating_add(300),
            delegation_chain: Vec::new(),
            aggregate_invocation_budget: None,
        },
        &role_signer(AuthorityRole::Capability, operator_authority),
    )?)
}

/// Submission proof over the plan body and governed intent, valid for 45s.
pub fn submission_proof(
    response_plan: &ResponsePlan,
    governed_intent: &GovernedTransactionIntent,
    submitter: &Keypair,
) -> FixtureResult<ActiveResponseSubmissionProof> {
    let canonical_plan_body = serde_json::to_value(response_plan.authorization_body())?;
    let plan_body_hash =
        GovernedResponsePlanIntentBody::compute_plan_body_hash(&canonical_plan_body)?;
    let governed_intent_hash = governed_intent.binding_hash()?;
    let proof_expires_at_unix_ms = response_plan
        .created_at_unix_ms
        .checked_add(45_000)
        .ok_or("submission proof expiry overflow")?;
    if proof_expires_at_unix_ms >= response_plan.expires_at_unix_ms {
        return Err("submission proof must expire before the plan".into());
    }
    let body = ActiveResponseSubmissionProofBody::new(
        response_plan.action_id.clone(),
        response_plan.tenant_id.clone(),
        plan_body_hash,
        governed_intent_hash,
        submitter.public_key(),
        response_plan.created_at_unix_ms,
        proof_expires_at_unix_ms,
    )?;
    Ok(ActiveResponseSubmissionProof::sign(body, submitter)?)
}

/// The operator capability names the executor by ID. The fixture enrolls that
/// executor only for Receipt signing, independently of the backend.
pub fn executor_identity() -> FixtureResult<ActiveResponseExecutorAuthorityIdentity> {
    Ok(ActiveResponseExecutorAuthorityIdentity::new(
        Keypair::from_seed(&EXECUTOR_SEED).public_key(),
        1,
    )?)
}

/// Every signed artifact of one live or dry-run active response.
pub struct ActiveResponseArtifacts {
    pub operator_authority: Keypair,
    pub executor_signer: Keypair,
    pub submitter: Keypair,
    /// The kernel's active Capability slot key, the only key that may sign
    /// a threshold proposal for this kernel.
    pub threshold_policy_authority: PublicKey,
    pub approver: Keypair,
    pub now_unix_seconds: u64,
    pub finding: AuthoritativeCorrelatedFindingEvidence,
    pub batch_id: RecordId,
    pub binding: AttestedFindingBatchBinding,
    pub capability: CapabilityToken,
    pub response_plan: ResponsePlan,
    pub governed_intent: GovernedTransactionIntent,
    pub submission_proof: ActiveResponseSubmissionProof,
    pub threshold_requirement: ThresholdApprovalRequirement,
    pub threshold_proposal: Option<ThresholdApprovalProposal>,
    pub approval_tokens: Vec<GovernedApprovalToken>,
    pub artifact_ref: AdmissionArtifactRef,
    pub native_request: Option<ActiveResponseAdmissionRequest>,
    /// A time inside the plan window at which execution runs.
    pub execution_now_unix_ms: u64,
}

impl ActiveResponseArtifacts {
    /// Mint the artifacts now. Only a live plan has a native request; only a
    /// governed plan carries the threshold proposal and approval token.
    pub fn build(mode: ResponseExecutionMode, governed: bool) -> FixtureResult<Self> {
        let now_unix_seconds = now_unix_seconds()?;
        let now_unix_ms = now_unix_seconds
            .checked_mul(1_000)
            .ok_or("current time exceeds milliseconds")?;
        let operator_authority = Keypair::from_seed(&OPERATOR_AUTHORITY_SEED);
        let executor_signer = Keypair::from_seed(&EXECUTOR_SEED);
        let submitter = Keypair::from_seed(&SUBMITTER_SEED);
        // A threshold proposal is signed by the kernel's own Capability slot.
        let kernel_authorities =
            KernelAuthorities::derive_local(&LocalRootSeed::new(KERNEL_ROOT_SEED))?;
        let threshold_policy_authority = kernel_authorities.capability().public_key()?;
        let approver = Keypair::from_seed(&APPROVER_SEED);
        let capability = capability(
            &operator_authority,
            &executor_signer.public_key(),
            now_unix_seconds,
        )?;
        let capability_hash = authorization_capability_hash(&capability)?;
        let capability_digest = digest_from_hex(&capability_hash)?;

        let finding = finding(now_unix_ms)?;
        let (batch_id, binding) = batch_binding(&finding)?;
        let canonical_contribution = CanonicalBody::new(canonical_json_bytes(
            &serde_json::json!({ "window_ms": 1000, "max_invocations": 1 }),
        )?)?;
        let contribution_hash =
            Digest32::new(*sha256(canonical_contribution.as_bytes()).as_bytes());
        let session_id = SessionId::new(SESSION_ID)?;
        let observed_base_version_hash = chio_security_types::ports::session_throttle_version_hash(
            &chio_security_types::ports::empty_session_throttle_snapshot(
                chio_security_types::ports::SessionThrottleKey {
                    tenant_id: binding.tenant_id.clone(),
                    session_id: session_id.clone(),
                },
            )?,
        )?;
        let response_plan = chio_response_model::state::build_response_plan(ResponsePlanInput {
            execution: ResponseExecutionBinding::new(mode),
            action_id: binding.action_id.clone(),
            trigger_finding_id: binding.finding_id.clone(),
            trigger_finding_hash: binding.finding_hash,
            trigger_finding_receipt_id: binding.evidence_id.clone(),
            tenant_id: binding.tenant_id.clone(),
            policy_version: finding.body().policy.policy_version.clone(),
            policy_hash: finding.body().policy.policy_hash,
            affected_ids: vec![record("real-adapter-affected-session")?],
            effects: vec![ResponseEffectSpec {
                kind: ResponseEffectKind::ThrottleSession,
                target: ResponseTarget::Session { session_id },
                canonical_contribution,
                contribution_hash,
                observed_base_version_hash,
            }],
            ttl_ms: 60_000,
            created_at_unix_ms: now_unix_ms,
            operator_capability: OperatorCapabilityBinding {
                capability_id: record(&capability.id)?,
                capability_digest,
                expires_at_unix_ms: capability
                    .expires_at
                    .checked_mul(1_000)
                    .ok_or("capability expiry overflow")?,
                executor_subject: record(&capability.subject.to_hex())?,
            },
            approval_requirement: if governed {
                ResponseApprovalRequirement::Governed {
                    policy_id: record("real-adapter-approval-policy")?,
                }
            } else {
                ResponseApprovalRequirement::Automatic
            },
            submitter: record(&submitter.public_key().id().to_hex())?,
            reason_hash: Digest32::new([0x45_u8; 32]),
        })?;

        let plan_body = response_plan.authorization_body();
        let canonical_plan_body = serde_json::to_value(&plan_body)?;
        let plan_body_hash =
            GovernedResponsePlanIntentBody::compute_plan_body_hash(&canonical_plan_body)?;
        if digest_from_hex(&plan_body_hash)? != response_plan.plan_hash {
            return Err("governed plan body hash differs from the plan hash".into());
        }
        let governed_intent =
            GovernedTransactionIntent::active_response_plan(GovernedResponsePlanIntentBody::new(
                GOVERNED_RESPONSE_PLAN_SCHEMA,
                response_plan.action_id.as_str(),
                capability.id.clone(),
                capability_hash.clone(),
                capability.expires_at,
                executor_signer.public_key(),
                canonical_plan_body,
                plan_body_hash.clone(),
                serde_json::json!({
                    "affectedSetHash": digest_hex(&response_plan.affected_set_hash),
                }),
                vec![GovernedResponseEffect::ThrottleSession],
                response_plan.expires_at_unix_ms / 1_000,
                serde_json::json!({ "responsePlanHash": plan_body_hash }),
            )?);
        let submission_proof = submission_proof(&response_plan, &governed_intent, &submitter)?;
        let authorization = ActiveResponseAuthorizationRequest::new(
            capability.clone(),
            plan_body,
            governed_intent.clone(),
            submission_proof.clone(),
        )?;

        let policy_hash = digest_hex(&response_plan.policy_hash);
        let threshold_requirement = ThresholdApprovalRequirement::new(
            policy_hash.clone(),
            1,
            vec![ThresholdApproverIdentity {
                identifier: "real-adapter-approver".to_string(),
                public_key: approver.public_key(),
            }],
            "real-adapter-directory-v1".to_string(),
            120,
        )?;
        let governed_intent_hash = governed_intent.binding_hash()?;
        let proposal = ThresholdApprovalProposal::sign(
            ThresholdApprovalProposalBody {
                schema: THRESHOLD_APPROVAL_PROPOSAL_SCHEMA.to_string(),
                proposal_id: "real-adapter-proposal".to_string(),
                request_id: response_plan.action_id.as_str().to_string(),
                governed_intent_hash: governed_intent_hash.clone(),
                subject: capability.subject,
                authorizing_capability_digest: capability_hash,
                policy_hash,
                threshold: threshold_requirement.required(),
                eligible_set_digest: threshold_requirement.eligible_set_digest().to_string(),
                proposal_created_at: now_unix_seconds,
                proposal_deadline: ThresholdApprovalProposalBody::proposal_deadline(
                    now_unix_seconds,
                    threshold_requirement.proposal_timeout_seconds(),
                    capability.expires_at,
                    Some(response_plan.expires_at_unix_ms / 1_000),
                )?,
                policy_authority: threshold_policy_authority.id(),
            },
            kernel_authorities.capability(),
        )?;
        let approval_token = GovernedApprovalToken::sign(
            GovernedApprovalTokenBody {
                id: "real-adapter-approval-token".to_string(),
                approver: approver.public_key().id(),
                subject: capability.subject,
                governed_intent_hash,
                threshold_proposal_hash: Some(proposal.proposal_hash()?),
                request_id: response_plan.action_id.as_str().to_string(),
                issued_at: now_unix_seconds,
                expires_at: proposal.body().proposal_deadline,
                decision: GovernedApprovalDecision::Approved,
            },
            &role_signer(AuthorityRole::Subject, &approver),
        )?;
        let (approval_tokens, threshold_proposal) = if governed {
            (vec![approval_token], Some(proposal))
        } else {
            (Vec::new(), None)
        };
        let artifact_ref = AdmissionArtifactRef::new("real-adapter-admission-artifacts")?;
        let native_request = if mode == ResponseExecutionMode::Live {
            Some(ActiveResponseAdmissionRequest::new(
                FreshLiveAdmission::new(response_plan.clone())?,
                authorization,
                artifact_ref.clone(),
                threshold_proposal.clone(),
                approval_tokens.clone(),
            )?)
        } else {
            None
        };
        let execution_now_unix_ms = response_plan
            .created_at_unix_ms
            .checked_add(30_000)
            .ok_or("execution time overflow")?;
        if execution_now_unix_ms >= response_plan.expires_at_unix_ms {
            return Err("execution time must fall inside the plan window".into());
        }
        Ok(Self {
            operator_authority,
            executor_signer,
            submitter,
            threshold_policy_authority,
            approver,
            now_unix_seconds,
            finding,
            batch_id,
            binding,
            capability,
            response_plan,
            governed_intent,
            submission_proof,
            threshold_requirement,
            threshold_proposal,
            approval_tokens,
            artifact_ref,
            native_request,
            execution_now_unix_ms,
        })
    }

    /// The live admission request. Dry-run artifacts have none.
    pub fn native_request(&self) -> FixtureResult<&ActiveResponseAdmissionRequest> {
        self.native_request
            .as_ref()
            .ok_or_else(|| "live request required".into())
    }
}

/// What the kernel must trust to admit one response plan.
pub struct KernelInputs<'a> {
    pub response_plan: &'a ResponsePlan,
    pub threshold_requirement: &'a ThresholdApprovalRequirement,
    pub finding: &'a AuthoritativeCorrelatedFindingEvidence,
    pub operator_authority: PublicKey,
    /// The operator policy the capability issuer is pinned to.
    pub operator_scope: &'a ChioScope,
    pub threshold_policy_authority: PublicKey,
}

impl ActiveResponseArtifacts {
    /// The trust inputs that admit exactly these artifacts.
    #[must_use]
    pub fn kernel_inputs(&self) -> KernelInputs<'_> {
        KernelInputs {
            response_plan: &self.response_plan,
            threshold_requirement: &self.threshold_requirement,
            finding: &self.finding,
            operator_authority: self.operator_authority.public_key(),
            operator_scope: &self.capability.scope,
            threshold_policy_authority: self.threshold_policy_authority.clone(),
        }
    }
}

pub type FindingAuthorityDecorator<'a> =
    &'a dyn Fn(Arc<dyn ActiveResponseFindingAuthority>) -> Arc<dyn ActiveResponseFindingAuthority>;
pub type RequirementResolverDecorator<'a> =
    &'a dyn Fn(
        Arc<dyn ActiveResponseRequirementResolver>,
    ) -> Arc<dyn ActiveResponseRequirementResolver>;
pub type ExecutorAuthorityDecorator<'a> = &'a dyn Fn(
    Arc<dyn ActiveResponseExecutorAuthority>,
) -> Arc<dyn ActiveResponseExecutorAuthority>;

/// Optional authority faults and whether the governed runtime is published.
pub struct KernelOptions<'a> {
    pub finding_authority: Option<FindingAuthorityDecorator<'a>>,
    pub requirement_resolver: Option<RequirementResolverDecorator<'a>>,
    pub executor_authority: Option<ExecutorAuthorityDecorator<'a>>,
    pub publish_runtime: bool,
}

impl Default for KernelOptions<'_> {
    fn default() -> Self {
        Self {
            finding_authority: None,
            requirement_resolver: None,
            executor_authority: None,
            publish_runtime: true,
        }
    }
}

/// The durable stores and executor the kernel is built over.
pub struct KernelStores {
    pub admission_operations: Arc<dyn AdmissionOperationStore>,
    pub approvals: Arc<dyn ApprovalStore>,
    pub budgets: Arc<dyn BudgetStore>,
    pub executor: Arc<dyn ActiveResponseExecutorAuthority>,
}

/// The kernel configuration the fixture kernel uses: its own local root
/// seed for every kernel slot, the operator key as the one capability issuer,
/// and the plan's policy hash.
pub fn kernel_config(inputs: &KernelInputs<'_>) -> FixtureResult<KernelConfig> {
    let policy_hash = digest_hex(&inputs.response_plan.policy_hash);
    Ok(KernelConfig {
        authorities: Arc::new(KernelAuthorities::derive_local(&LocalRootSeed::new(
            KERNEL_ROOT_SEED,
        ))?),
        verify_only_keys: BTreeMap::new(),
        capability_issuers: KeySet::from_untrusted_keys([inputs.operator_authority.clone()])?,
        capability_trust_roots: BTreeMap::from([(
            inputs.operator_authority.id(),
            chio_core_types::capability::attenuation::scope_hash(inputs.operator_scope)?,
        )]),
        max_delegation_depth: 5,
        policy_hash,
        allow_sampling: false,
        allow_sampling_tool_use: false,
        allow_elicitation: false,
        max_stream_duration_secs: DEFAULT_MAX_STREAM_DURATION_SECS,
        max_stream_total_bytes: DEFAULT_MAX_STREAM_TOTAL_BYTES,
        require_web3_evidence: false,
        allow_ephemeral_receipt_log: true,
        allow_ephemeral_revocation_store: true,
        // The local kernel has no Checkpoint slot, so it runs no background checkpoints.
        checkpoint_batch_size: 0,
        retention_config: None,
        memory_budget: MemoryBudgetConfig::defaults(),
        deadlines: HotPathDeadlineConfig::default(),
    })
}

/// Build a kernel on the test clock that admits exactly these inputs.
///
/// With `publish_runtime` the whole governed runtime is published. Without it
/// only the requirement resolver, finding authority and executor are set, so
/// active response stays disabled.
pub fn build_kernel(
    inputs: &KernelInputs<'_>,
    stores: KernelStores,
    options: &KernelOptions<'_>,
) -> FixtureResult<Arc<ChioKernel>> {
    let response_plan = inputs.response_plan;
    let policy_version = response_plan.policy_version.clone();
    let approval_policy_id = match &response_plan.approval_requirement {
        ResponseApprovalRequirement::Governed { policy_id } => policy_id.clone(),
        ResponseApprovalRequirement::Automatic => record("unused-automatic-policy")?,
    };
    let automatic = matches!(
        response_plan.approval_requirement,
        ResponseApprovalRequirement::Automatic
    );
    let active_response_policy_hash = digest_hex(&response_plan.policy_hash);
    let active_response_requirement: Arc<dyn ActiveResponseRequirementResolver> =
        Arc::new(move |_: &ActiveResponsePolicyRequest, received: &str| {
            if received != active_response_policy_hash {
                return Err(ActiveResponsePolicyResolutionError::StalePolicy {
                    expected: active_response_policy_hash.clone(),
                    received: received.to_string(),
                });
            }
            if automatic {
                return Ok(ActiveResponseRequirement::automatic(
                    active_response_policy_hash.clone(),
                    policy_version.clone(),
                    60_000,
                    60_000,
                ));
            }
            Ok(ActiveResponseRequirement::governed(
                active_response_policy_hash.clone(),
                policy_version.clone(),
                approval_policy_id.clone(),
                60_000,
            ))
        });
    let active_response_requirement = options.requirement_resolver.map_or_else(
        || Arc::clone(&active_response_requirement),
        |decorate| decorate(Arc::clone(&active_response_requirement)),
    );
    let threshold_requirement = inputs.threshold_requirement.clone();
    let threshold_resolver = Arc::new(move |received: &str, _: &str, _: &str| {
        if received != threshold_requirement.policy_hash {
            return Err(format!(
                "stale threshold policy: expected {}, received {received}",
                threshold_requirement.policy_hash
            ));
        }
        Ok(Some(threshold_requirement.clone()))
    });

    let mut kernel =
        ChioKernel::new_with_clock(kernel_config(inputs)?, chio_test_support::clock::clock())?;

    let executor_authority = options.executor_authority.map_or_else(
        || Arc::clone(&stores.executor),
        |decorate| decorate(Arc::clone(&stores.executor)),
    );
    let finding_authority: Arc<dyn ActiveResponseFindingAuthority> = Arc::new(
        FixtureFindingAuthority::new(std::slice::from_ref(inputs.finding)),
    );
    let finding_authority = options.finding_authority.map_or_else(
        || Arc::clone(&finding_authority),
        |decorate| decorate(Arc::clone(&finding_authority)),
    );
    if options.publish_runtime {
        kernel.publish_governed_security_runtime(GovernedSecurityRuntimePublication {
            active_response_requirement_resolver: active_response_requirement,
            threshold_approval_requirement_resolver: threshold_resolver,
            admission_operation_store: stores.admission_operations,
            approval_store: stores.approvals,
            budget_store: stores.budgets,
            finding_authority,
            executor_authority,
            capability_issuance_admission_authority: Arc::new(FixtureIssuanceAuthority),
            threshold_policy_authorities: vec![inputs.threshold_policy_authority.clone()],
            guards: Vec::new(),
            pre_dispatch_hook: Arc::new(FixturePreDispatch),
            post_invocation_pipeline: PostInvocationPipeline::new(),
        })?;
    } else {
        kernel.set_active_response_requirement_resolver(active_response_requirement)?;
        kernel.set_active_response_finding_authority(finding_authority)?;
        kernel.set_active_response_executor_authority(executor_authority)?;
    }
    Ok(Arc::new(kernel))
}
