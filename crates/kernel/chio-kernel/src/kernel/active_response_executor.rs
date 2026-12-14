mod dispatch_identity;

#[cfg(feature = "admission-test-support")]
#[path = "active_response_executor/test_support.rs"]
pub mod test_support;

use super::active_response_committed_recovery::{
    CommittedAdmissionAuthority, CommittedDispatchAuthority,
};
use chio_security_types::{DispatchRejection, FreshLiveAdmission};

use chio_core::crypto::KeyId;
use chio_core::receipt::body::ChioReceipt;
use chio_core::{canonical_json_bytes, sha256_hex, PublicKey};
use chio_security_types::ports::{
    ActionId, Digest32, EffectId, ErrorCode, OpaqueReceiptRef,
    PreparedActiveResponseDispatchBinding, RecordId, ResponseDispatchAuthorization,
    ResponsePlanRecord, TenantId,
};
use chio_security_types::ResponsePlan;
use serde::Serialize;
use std::sync::{Arc, Mutex};

const ACTIVE_RESPONSE_EXECUTOR_AUTHORITY_SCHEMA: &str =
    "chio.active-response-executor-authority.v1";
const ACTIVE_RESPONSE_EXECUTOR_AUTHORITY_DOMAIN: &[u8] =
    b"chio.active-response-executor-authority.v1\0";
const ACTIVE_RESPONSE_DISPATCH_SCHEMA: &str = "chio.active-response-dispatch.v1";
const ACTIVE_RESPONSE_DISPATCH_DOMAIN: &[u8] = b"chio.active-response-dispatch.v1\0";

/// Durable identity of the one executor authority trusted for active response.
///
/// The control plane owns the generation. Reopening the same authority after a
/// process restart must reuse its durable generation. Replacing its routing,
/// security configuration, or subject must durably increment the generation
/// before installing the replacement in a kernel.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActiveResponseExecutorAuthorityIdentity {
    subject: PublicKey,
    generation: u64,
    authority_id: String,
}

impl ActiveResponseExecutorAuthorityIdentity {
    pub fn new(
        subject: PublicKey,
        generation: u64,
    ) -> Result<Self, ActiveResponseExecutorIdentityError> {
        let authority_id = Self::derive_id(subject.id(), generation)?;
        Ok(Self {
            subject,
            generation,
            authority_id,
        })
    }

    // Prepared plans retain only the key ID. Both paths hash the same
    // canonical identity without treating the ID as a verification key.
    pub(super) fn derive_id(
        subject: KeyId,
        generation: u64,
    ) -> Result<String, ActiveResponseExecutorIdentityError> {
        if generation == 0 {
            return Err(ActiveResponseExecutorIdentityError::ZeroGeneration);
        }
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct IdentityBody {
            executor_subject: KeyId,
            generation: u64,
            schema: &'static str,
        }

        let canonical = canonical_json_bytes(&IdentityBody {
            executor_subject: subject,
            generation,
            schema: ACTIVE_RESPONSE_EXECUTOR_AUTHORITY_SCHEMA,
        })
        .map_err(|error| {
            ActiveResponseExecutorIdentityError::Canonicalization(error.to_string())
        })?;
        let mut preimage =
            Vec::with_capacity(ACTIVE_RESPONSE_EXECUTOR_AUTHORITY_DOMAIN.len() + canonical.len());
        preimage.extend_from_slice(ACTIVE_RESPONSE_EXECUTOR_AUTHORITY_DOMAIN);
        preimage.extend_from_slice(&canonical);
        Ok(sha256_hex(&preimage))
    }

    #[must_use]
    pub const fn subject(&self) -> &PublicKey {
        &self.subject
    }

    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub fn authority_id(&self) -> &str {
        &self.authority_id
    }
}

#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ActiveResponseExecutorIdentityError {
    #[error("active-response executor authority generation must be nonzero")]
    ZeroGeneration,
    #[error("active-response executor authority identity is not canonical: {0}")]
    Canonicalization(String),
}

/// Approval evidence bound to one exact executor request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ActiveResponseExecutionApproval {
    Automatic,
    Governed {
        admission_operation_id: String,
        admission_operation_version: u64,
        approval_set_hash: String,
    },
}

/// Failure to derive the one canonical dispatch identifier for an active response.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ActiveResponseDispatchIdError {
    /// The stable authorization timestamp is outside the response plan lifetime.
    #[error("active-response dispatch authorization time is outside the plan window")]
    AuthorizationTimeOutsidePlan,
    /// The dispatch commitment body could not be canonically serialized.
    #[error("active-response dispatch canonicalization failed: {0}")]
    Canonicalization(String),
    /// The derived digest could not be represented as a durable record identifier.
    #[error("active-response dispatch identifier is invalid: {0}")]
    InvalidIdentifier(String),
}

pub struct ActiveResponseDispatchIdInput<'a> {
    pub response_plan: &'a ResponsePlan,
    pub executor_authority: &'a ActiveResponseExecutorAuthorityIdentity,
    pub authorization_capability_hash: &'a str,
    pub governed_intent_hash: &'a str,
    pub policy_decision_hash: &'a str,
    pub admission_artifact_fingerprint: &'a Digest32,
    pub authorized_at_unix_ms: u64,
    pub approval: &'a ActiveResponseExecutionApproval,
}

pub fn derive_active_response_dispatch_id(
    input: ActiveResponseDispatchIdInput<'_>,
) -> Result<RecordId, ActiveResponseDispatchIdError> {
    let ActiveResponseDispatchIdInput {
        response_plan,
        executor_authority,
        authorization_capability_hash,
        governed_intent_hash,
        policy_decision_hash,
        admission_artifact_fingerprint,
        authorized_at_unix_ms,
        approval,
    } = input;
    derive_plan_dispatch_id(
        response_plan,
        dispatch_identity::DispatchIdentity {
            tenant_id: &response_plan.tenant_id,
            action_id: &response_plan.action_id,
            plan_hash: &response_plan.plan_hash,
            executor_authority_id: executor_authority.authority_id(),
            executor_authority_generation: executor_authority.generation(),
            authorization_capability_hash,
            governed_intent_hash,
            policy_decision_hash,
            admission_artifact_fingerprint,
            authorized_at_unix_ms,
            approval,
        },
    )
}

pub(super) fn derive_prepared_dispatch_id(
    response_plan: &ResponsePlan,
    binding: &PreparedActiveResponseDispatchBinding,
    approval: &ActiveResponseExecutionApproval,
) -> Result<RecordId, ActiveResponseDispatchIdError> {
    let hex = |digest: &Digest32| chio_core::Hash::from_bytes(*digest.as_bytes()).to_hex();
    derive_plan_dispatch_id(
        response_plan,
        dispatch_identity::DispatchIdentity {
            tenant_id: &response_plan.tenant_id,
            action_id: &response_plan.action_id,
            plan_hash: &response_plan.plan_hash,
            executor_authority_id: binding.executor_authority_id.as_str(),
            executor_authority_generation: binding.executor_authority_generation,
            authorization_capability_hash: &hex(&binding.authorization_capability_hash),
            governed_intent_hash: &hex(&binding.governed_intent_hash),
            policy_decision_hash: &hex(&binding.policy_decision_hash),
            admission_artifact_fingerprint: &binding.admission_artifact_fingerprint,
            authorized_at_unix_ms: binding.authorized_at_unix_ms,
            approval,
        },
    )
}

fn derive_plan_dispatch_id(
    response_plan: &ResponsePlan,
    identity: dispatch_identity::DispatchIdentity<'_>,
) -> Result<RecordId, ActiveResponseDispatchIdError> {
    let authorized_at_unix_ms = identity.authorized_at_unix_ms;
    if authorized_at_unix_ms < response_plan.created_at_unix_ms
        || authorized_at_unix_ms >= response_plan.expires_at_unix_ms
    {
        return Err(ActiveResponseDispatchIdError::AuthorizationTimeOutsidePlan);
    }
    dispatch_identity::derive_dispatch_id(identity)
}

/// Derive the original governed identity from durable anchor and compact evidence.
/// The terminal caller independently validates the signed response window/shape.
pub(in crate::kernel) fn derive_active_response_terminal_dispatch_id(
    binding: &chio_security_types::ResponseExecutionDispatchBinding,
    anchor: &super::active_response_operation_binding::ActiveResponseOperationAnchor,
    operation: &crate::security_admission_operation::AdmissionOperation,
    original_dispatch_version: u64,
) -> Result<RecordId, ActiveResponseDispatchIdError> {
    let approval = ActiveResponseExecutionApproval::Governed {
        admission_operation_id: operation.operation_id().to_owned(),
        admission_operation_version: original_dispatch_version,
        approval_set_hash: anchor.approval_set_hash.clone(),
    };
    dispatch_identity::derive_dispatch_id(dispatch_identity::DispatchIdentity {
        tenant_id: &binding.tenant_id,
        action_id: &binding.action_id,
        plan_hash: &binding.plan_hash,
        executor_authority_id: &anchor.executor_authority_id,
        executor_authority_generation: anchor.executor_authority_generation,
        authorization_capability_hash: &anchor.authorization_capability_hash,
        governed_intent_hash: &anchor.governed_intent_hash,
        admission_artifact_fingerprint: &anchor.admission_artifact_fingerprint,
        policy_decision_hash: &anchor.policy_decision_hash,
        authorized_at_unix_ms: anchor.authorized_at_unix_ms,
        approval: &approval,
    })
}

/// Closed durable result of one committed active-response dispatch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActiveResponseExecutionOutcome {
    Activated,
    FailedBeforeAnyEffect,
    RolledBackAfterPartial,
}

/// Durable resolution of an automatic dispatch's pre-commit fence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AutomaticActiveResponseDispatchFenceOutcome {
    /// The exact dispatch identity can no longer cross the commit boundary.
    Fenced,
    /// The exact dispatch crossed the commit boundary before the fence.
    DispatchCommitted,
}

/// Provenance of a sealed kernel request. Naming a variant grants no authority;
/// only the kernel's fresh validator or exact durable verifier can mint a request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActiveResponseExecutionOrigin {
    Fresh,
    CommittedDispatch,
    CommittedAdmission,
}

/// Immutable kernel-built request accepted by the trusted executor authority.
#[derive(Clone, Debug)]
pub struct ActiveResponseExecutionRequest {
    response_plan: ResponsePlan,
    dispatch_id: RecordId,
    executor_authority: ActiveResponseExecutorAuthorityIdentity,
    request_id: String,
    plan_body_hash: String,
    authorization_capability_hash: String,
    governed_intent_hash: String,
    policy_decision_hash: String,
    admission_artifact_fingerprint: Digest32,
    approval: ActiveResponseExecutionApproval,
    authorized_at_unix_ms: u64,
    expires_at_unix_ms: u64,
    origin: ActiveResponseExecutionOrigin,
    // Deliberately absent from the durable request parts and dispatch identity.
    automatic_window: Option<AutomaticDispatchWindow>,
}

#[derive(Clone, Debug)]
pub(crate) struct ActiveResponseExecutionRequestParts {
    pub(crate) response_plan: ResponsePlan,
    pub(crate) dispatch_id: RecordId,
    pub(crate) executor_authority: ActiveResponseExecutorAuthorityIdentity,
    pub(crate) request_id: String,
    pub(crate) plan_body_hash: String,
    pub(crate) authorization_capability_hash: String,
    pub(crate) governed_intent_hash: String,
    pub(crate) policy_decision_hash: String,
    pub(crate) admission_artifact_fingerprint: Digest32,
    pub(crate) approval: ActiveResponseExecutionApproval,
    pub(crate) authorized_at_unix_ms: u64,
    pub(crate) expires_at_unix_ms: u64,
}

// The cutoff is fixed by verification. Only the consuming handoff can add
// the final kernel clock sample, after the executor gate and all live checks.
#[derive(Clone, Debug)]
pub(super) struct AutomaticDispatchWindow {
    authorized_at: u64,
    plan_expiry: u64,
    deadline: u64,
    handoff: Option<u64>,
}

impl AutomaticDispatchWindow {
    pub(super) fn new(
        authorized_at: u64,
        plan_expiry: u64,
        deadline: u64,
    ) -> Result<Self, super::KernelError> {
        if deadline <= authorized_at || deadline > plan_expiry {
            return Err(super::active_response_coordinator::active_response_denied(
                "invalid automatic dispatch deadline",
            ));
        }
        Ok(Self {
            authorized_at,
            plan_expiry,
            deadline,
            handoff: None,
        })
    }

    pub(super) fn confirm(&mut self, sample: u64, deadline: u64) -> Result<(), super::KernelError> {
        if self.handoff.is_some()
            || self.deadline != deadline
            || sample < self.authorized_at
            || sample >= deadline
        {
            return Err(super::active_response_coordinator::active_response_denied(
                "invalid automatic dispatch handoff",
            ));
        }
        self.handoff = Some(sample);
        Ok(())
    }

    pub(super) fn checked(&self) -> Option<core::ops::Range<u64>> {
        self.handoff.map(|start| start..self.deadline)
    }

    pub(super) fn bound_lease(
        &self,
        now: u64,
        requested: u64,
    ) -> Result<u64, ActiveResponseExecutorError> {
        use ActiveResponseExecutorError::{DispatchRejectedBeforeCommit, RejectedBeforeCommit};

        let window = self
            .checked()
            .ok_or_else(|| RejectedBeforeCommit("missing automatic dispatch handoff".to_owned()))?;
        // Preserve the original lease rejection. Clipping first could make
        // an out-of-plan lease appear valid to the dispatch constructor.
        if requested <= self.authorized_at || requested > self.plan_expiry {
            return Err(DispatchRejectedBeforeCommit(
                DispatchRejection::LeaseOutsideWindow {
                    lease_expires_at_unix_ms: requested,
                    authorized_at_unix_ms: self.authorized_at,
                    plan_expires_at_unix_ms: self.plan_expiry,
                },
            ));
        }
        if !window.contains(&now) || requested <= now {
            return Err(RejectedBeforeCommit(
                "automatic dispatch window is not live".to_owned(),
            ));
        }
        Ok(requested.min(window.end))
    }
}

impl ActiveResponseExecutionRequest {
    pub(super) fn with_automatic_deadline(
        mut self,
        deadline: u64,
    ) -> Result<Self, super::KernelError> {
        if self.automatic_window.is_some()
            || self.origin != ActiveResponseExecutionOrigin::Fresh
            || !matches!(self.approval, ActiveResponseExecutionApproval::Automatic)
        {
            return Err(super::active_response_coordinator::active_response_denied(
                "automatic deadline requires an original fresh automatic request",
            ));
        }
        self.automatic_window = Some(AutomaticDispatchWindow::new(
            self.authorized_at_unix_ms,
            self.response_plan.expires_at_unix_ms,
            deadline,
        )?);
        Ok(self)
    }

    pub(super) fn confirm_automatic_handoff(
        &mut self,
        sample: u64,
        deadline: u64,
    ) -> Result<(), super::KernelError> {
        self.automatic_window
            .as_mut()
            .ok_or_else(|| {
                super::active_response_coordinator::active_response_denied(
                    "missing automatic dispatch window",
                )
            })?
            .confirm(sample, deadline)
    }

    /// The final kernel sample and exclusive cutoff for a fresh automatic
    /// dispatch. Other requests, including committed recovery, have no window.
    #[must_use]
    pub fn fresh_automatic_dispatch_window(&self) -> Option<core::ops::Range<u64>> {
        self.automatic_window.as_ref()?.checked()
    }

    /// Prepare fresh work or the first dispatch owed by a verified admission.
    /// Already-committed dispatch authority permits only exact durable readback.
    /// Recovery mode follows the private origin minted by the kernel verifier.
    pub fn prepare_dispatch(
        &self,
        mut initial_lease: chio_security_types::ports::ResponseDispatchLease,
        now_unix_ms: u64,
    ) -> Result<
        chio_security_types::ports::ResponseDispatchCommitRequest,
        ActiveResponseExecutorError,
    > {
        if let Some(window) = &self.automatic_window {
            // Clamp before deriving the normalized Applying record. The store
            // compares this same lease against its clock inside the transaction.
            initial_lease.lease_expires_at_unix_ms =
                window.bound_lease(now_unix_ms, initial_lease.lease_expires_at_unix_ms)?;
        }
        super::active_response_dispatch::prepare_kernel_dispatch(self, initial_lease, now_unix_ms)
    }

    pub(super) fn from_fresh(
        admission: &FreshLiveAdmission,
        parts: ActiveResponseExecutionRequestParts,
    ) -> Result<Self, super::KernelError> {
        if parts.admission_artifact_fingerprint.is_zero() {
            return Err(super::KernelError::ResponseDispatchRejected(
                chio_security_types::DispatchRejection::UnboundArtifactPreparation,
            ));
        }
        if &parts.response_plan != admission.plan() {
            return Err(super::active_response_coordinator::active_response_denied(
                "fresh admission plan differs from the execution commitment",
            ));
        }
        Ok(Self::from_parts(
            parts,
            ActiveResponseExecutionOrigin::Fresh,
        ))
    }

    pub(super) fn from_committed_dispatch(authority: &CommittedDispatchAuthority) -> Self {
        Self::from_parts(
            authority.execution().clone(),
            ActiveResponseExecutionOrigin::CommittedDispatch,
        )
    }

    pub(super) fn from_committed_admission(authority: &CommittedAdmissionAuthority) -> Self {
        Self::from_parts(
            authority.execution().clone(),
            ActiveResponseExecutionOrigin::CommittedAdmission,
        )
    }

    fn from_parts(
        parts: ActiveResponseExecutionRequestParts,
        origin: ActiveResponseExecutionOrigin,
    ) -> Self {
        let ActiveResponseExecutionRequestParts {
            response_plan,
            dispatch_id,
            executor_authority,
            request_id,
            plan_body_hash,
            authorization_capability_hash,
            governed_intent_hash,
            policy_decision_hash,
            admission_artifact_fingerprint,
            approval,
            authorized_at_unix_ms,
            expires_at_unix_ms,
        } = parts;
        Self {
            response_plan,
            dispatch_id,
            executor_authority,
            request_id,
            plan_body_hash,
            authorization_capability_hash,
            governed_intent_hash,
            policy_decision_hash,
            admission_artifact_fingerprint,
            approval,
            authorized_at_unix_ms,
            expires_at_unix_ms,
            origin,
            automatic_window: None,
        }
    }

    #[must_use]
    pub const fn response_plan(&self) -> &ResponsePlan {
        &self.response_plan
    }

    #[must_use]
    pub const fn dispatch_id(&self) -> &RecordId {
        &self.dispatch_id
    }

    #[must_use]
    pub const fn executor_authority(&self) -> &ActiveResponseExecutorAuthorityIdentity {
        &self.executor_authority
    }

    #[must_use]
    pub const fn executor_subject(&self) -> &PublicKey {
        self.executor_authority.subject()
    }

    #[must_use]
    pub const fn executor_authority_generation(&self) -> u64 {
        self.executor_authority.generation()
    }

    #[must_use]
    pub fn executor_authority_id(&self) -> &str {
        self.executor_authority.authority_id()
    }

    #[must_use]
    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    #[must_use]
    pub fn plan_body_hash(&self) -> &str {
        &self.plan_body_hash
    }

    #[must_use]
    pub fn authorization_capability_hash(&self) -> &str {
        &self.authorization_capability_hash
    }

    #[must_use]
    pub fn governed_intent_hash(&self) -> &str {
        &self.governed_intent_hash
    }

    #[must_use]
    pub const fn admission_artifact_fingerprint(&self) -> Digest32 {
        self.admission_artifact_fingerprint
    }

    #[must_use]
    pub fn policy_decision_hash(&self) -> &str {
        &self.policy_decision_hash
    }

    #[must_use]
    pub const fn approval(&self) -> &ActiveResponseExecutionApproval {
        &self.approval
    }

    #[must_use]
    pub const fn authorized_at_unix_ms(&self) -> u64 {
        self.authorized_at_unix_ms
    }

    #[must_use]
    pub const fn expires_at_unix_ms(&self) -> u64 {
        self.expires_at_unix_ms
    }

    #[must_use]
    pub const fn dispatch_committed_resume(&self) -> bool {
        matches!(
            self.origin,
            ActiveResponseExecutionOrigin::CommittedAdmission
        )
    }

    #[must_use]
    pub const fn origin(&self) -> ActiveResponseExecutionOrigin {
        self.origin
    }
}

/// Exact durable evidence for one applied effect.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActiveResponseEffectEvidence {
    effect_id: EffectId,
    transition_id: RecordId,
    generation: u64,
    resulting_version_hash: Digest32,
}

impl ActiveResponseEffectEvidence {
    #[must_use]
    pub const fn new(
        effect_id: EffectId,
        transition_id: RecordId,
        generation: u64,
        resulting_version_hash: Digest32,
    ) -> Self {
        Self {
            effect_id,
            transition_id,
            generation,
            resulting_version_hash,
        }
    }

    #[must_use]
    pub const fn effect_id(&self) -> &EffectId {
        &self.effect_id
    }

    #[must_use]
    pub const fn transition_id(&self) -> &RecordId {
        &self.transition_id
    }

    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub const fn resulting_version_hash(&self) -> &Digest32 {
        &self.resulting_version_hash
    }
}

/// Exact durable transition for the one effect rejected during application.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActiveResponseFailedEffectEvidence {
    effect_id: EffectId,
    transition_id: RecordId,
    generation: u64,
}

impl ActiveResponseFailedEffectEvidence {
    #[must_use]
    pub const fn new(effect_id: EffectId, transition_id: RecordId, generation: u64) -> Self {
        Self {
            effect_id,
            transition_id,
            generation,
        }
    }

    #[must_use]
    pub const fn effect_id(&self) -> &EffectId {
        &self.effect_id
    }

    #[must_use]
    pub const fn transition_id(&self) -> &RecordId {
        &self.transition_id
    }

    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }
}

/// Structured terminal failure bound to an active-response execution proof.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActiveResponseFailureEvidence {
    error_code: ErrorCode,
    failed_effect: Option<ActiveResponseFailedEffectEvidence>,
}

impl ActiveResponseFailureEvidence {
    #[must_use]
    pub const fn new(
        error_code: ErrorCode,
        failed_effect: Option<ActiveResponseFailedEffectEvidence>,
    ) -> Self {
        Self {
            error_code,
            failed_effect,
        }
    }

    #[must_use]
    pub const fn error_code(&self) -> &ErrorCode {
        &self.error_code
    }

    #[must_use]
    pub const fn failed_effect(&self) -> Option<&ActiveResponseFailedEffectEvidence> {
        self.failed_effect.as_ref()
    }
}

/// Verifiable durable proof of one exact closed active-response outcome.
#[derive(Clone, Debug)]
pub struct ActiveResponseExecutionEvidence {
    outcome: ActiveResponseExecutionOutcome,
    dispatch_id: RecordId,
    tenant_id: TenantId,
    action_id: ActionId,
    plan_hash: Digest32,
    executor_authority_generation: u64,
    response_generation: u64,
    response_transition_id: RecordId,
    response_body_hash: Digest32,
    response_record: ResponsePlanRecord,
    dispatch_authorization: ResponseDispatchAuthorization,
    proof_evidence_id: OpaqueReceiptRef,
    proof_body_hash: Digest32,
    completion_receipt: ChioReceipt,
    effects: Vec<ActiveResponseEffectEvidence>,
    failure: Option<ActiveResponseFailureEvidence>,
    recovered: bool,
}

pub struct ActiveResponseExecutionEvidenceParts {
    pub outcome: ActiveResponseExecutionOutcome,
    pub dispatch_id: RecordId,
    pub tenant_id: TenantId,
    pub action_id: ActionId,
    pub plan_hash: Digest32,
    pub executor_authority_generation: u64,
    pub response_generation: u64,
    pub response_transition_id: RecordId,
    pub response_body_hash: Digest32,
    pub response_record: ResponsePlanRecord,
    pub dispatch_authorization: ResponseDispatchAuthorization,
    pub proof_evidence_id: OpaqueReceiptRef,
    pub proof_body_hash: Digest32,
    pub completion_receipt: ChioReceipt,
    pub effects: Vec<ActiveResponseEffectEvidence>,
    pub failure: Option<ActiveResponseFailureEvidence>,
    pub recovered: bool,
}

impl ActiveResponseExecutionEvidence {
    #[must_use]
    pub fn new(parts: ActiveResponseExecutionEvidenceParts) -> Self {
        let ActiveResponseExecutionEvidenceParts {
            outcome,
            dispatch_id,
            tenant_id,
            action_id,
            plan_hash,
            executor_authority_generation,
            response_generation,
            response_transition_id,
            response_body_hash,
            response_record,
            dispatch_authorization,
            proof_evidence_id,
            proof_body_hash,
            completion_receipt,
            effects,
            failure,
            recovered,
        } = parts;
        Self {
            outcome,
            dispatch_id,
            tenant_id,
            action_id,
            plan_hash,
            executor_authority_generation,
            response_generation,
            response_transition_id,
            response_body_hash,
            response_record,
            dispatch_authorization,
            proof_evidence_id,
            proof_body_hash,
            completion_receipt,
            effects,
            failure,
            recovered,
        }
    }

    #[must_use]
    pub const fn outcome(&self) -> ActiveResponseExecutionOutcome {
        self.outcome
    }

    #[must_use]
    pub const fn dispatch_id(&self) -> &RecordId {
        &self.dispatch_id
    }

    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    #[must_use]
    pub const fn action_id(&self) -> &ActionId {
        &self.action_id
    }

    #[must_use]
    pub const fn plan_hash(&self) -> &Digest32 {
        &self.plan_hash
    }

    #[must_use]
    pub const fn executor_authority_generation(&self) -> u64 {
        self.executor_authority_generation
    }

    #[must_use]
    pub const fn response_generation(&self) -> u64 {
        self.response_generation
    }

    #[must_use]
    pub const fn response_transition_id(&self) -> &RecordId {
        &self.response_transition_id
    }

    #[must_use]
    pub const fn response_body_hash(&self) -> &Digest32 {
        &self.response_body_hash
    }

    #[must_use]
    pub const fn response_record(&self) -> &ResponsePlanRecord {
        &self.response_record
    }

    #[must_use]
    pub const fn dispatch_authorization(&self) -> &ResponseDispatchAuthorization {
        &self.dispatch_authorization
    }

    #[must_use]
    pub const fn proof_evidence_id(&self) -> &OpaqueReceiptRef {
        &self.proof_evidence_id
    }

    #[must_use]
    pub const fn proof_body_hash(&self) -> &Digest32 {
        &self.proof_body_hash
    }

    #[must_use]
    pub const fn completion_receipt(&self) -> &ChioReceipt {
        &self.completion_receipt
    }

    /// Verify the retained receipt against the kernel request and this proof's
    /// exact evidence ID and body hash. The kernel separately checks the full
    /// dispatch and response record before completing an operation.
    pub fn verify_completion_receipt(
        &self,
        request: &ActiveResponseExecutionRequest,
    ) -> Result<(), ActiveResponseExecutorError> {
        super::active_response_coordinator::verify_active_response_completion_receipt(request, self)
            .map(|_| ())
            .map_err(|error| {
                ActiveResponseExecutorError::OutcomeUnknown(format!(
                    "retained active-response completion receipt is invalid: {error}"
                ))
            })
    }

    #[must_use]
    pub fn effects(&self) -> &[ActiveResponseEffectEvidence] {
        &self.effects
    }

    #[must_use]
    pub const fn failure(&self) -> Option<&ActiveResponseFailureEvidence> {
        self.failure.as_ref()
    }

    #[must_use]
    pub const fn recovered(&self) -> bool {
        self.recovered
    }
}

#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ActiveResponseExecutorError {
    #[error("active-response executor is not ready: {0}")]
    NotReady(String),
    #[error("active-response dispatch was rejected before commit: {0}")]
    RejectedBeforeCommit(String),
    #[error("active-response dispatch was rejected before commit: {0}")]
    DispatchRejectedBeforeCommit(#[source] DispatchRejection),
    #[error("active-response dispatch outcome is unknown: {0}")]
    OutcomeUnknown(String),
}

/// Exact immutable executor record proving that one active-response dispatch
/// crossed the durable commit boundary.
///
/// The kernel treats this as untrusted readback until it has independently
/// checked the canonical authorization, committed response record, response
/// plan, dispatch identity, and installed executor identity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActiveResponseCommittedDispatch {
    response_plan: ResponsePlan,
    authorization: ResponseDispatchAuthorization,
    committed_response_record: ResponsePlanRecord,
}

impl ActiveResponseCommittedDispatch {
    #[must_use]
    pub const fn new(
        response_plan: ResponsePlan,
        authorization: ResponseDispatchAuthorization,
        committed_response_record: ResponsePlanRecord,
    ) -> Self {
        Self {
            response_plan,
            authorization,
            committed_response_record,
        }
    }

    #[must_use]
    pub const fn response_plan(&self) -> &ResponsePlan {
        &self.response_plan
    }

    #[must_use]
    pub const fn authorization(&self) -> &ResponseDispatchAuthorization {
        &self.authorization
    }

    #[must_use]
    pub const fn committed_response_record(&self) -> &ResponsePlanRecord {
        &self.committed_response_record
    }
}

/// Signed active-defense receipt readback used to prove durable execution.
pub trait ActiveResponseReceiptProofSource: Send + Sync {
    /// Require the receipt proof source to be bound to the independently
    /// configured executor key and ready for signed readback before dispatch.
    fn ensure_active_response_receipt_proofs_ready(
        &self,
        expected_executor: &PublicKey,
    ) -> Result<(), ActiveResponseExecutorError>;

    /// Load the exact signed receipt persisted under a deterministic evidence ID.
    fn load_signed_active_response_receipt(
        &self,
        evidence_id: &OpaqueReceiptRef,
    ) -> Result<Option<ChioReceipt>, ActiveResponseExecutorError>;
}

/// Callable trusted boundary for durable active-response execution.
pub trait ActiveResponseExecutorAuthority: Send + Sync {
    /// Return the live durable authority identity.
    fn identity(&self) -> ActiveResponseExecutorAuthorityIdentity;

    /// Verify that dispatch, effects, receipts, and recovery are live.
    fn ensure_ready(&self) -> Result<(), ActiveResponseExecutorError>;

    /// Atomically pin the first verified automatic preparation for the action.
    /// Return the store's actual creation outcome. Even an identical prior
    /// binding cannot prove that this attempt created the preparation.
    /// Unsupported authorities fail closed before a fresh permit is returned.
    fn claim_automatic_preparation(
        &self,
        _response_plan: &ResponsePlan,
        _candidate: &chio_security_types::ports::PreparedActiveResponseDispatchBinding,
    ) -> Result<
        chio_security_types::ports::AutomaticResponsePreparationClaimOutcome,
        ActiveResponseExecutorError,
    > {
        Err(ActiveResponseExecutorError::NotReady(
            "canonical automatic preparation claims are unsupported".to_string(),
        ))
    }

    /// Load the exact immutable authorization and response record retained at
    /// the durable commit boundary for one tenant-scoped dispatch identifier.
    ///
    /// This lookup must not re-evaluate current policy, capability revocation,
    /// submission authority, or approval-authority state. A missing record is
    /// distinct from an unavailable or invalid durable store.
    fn load_committed_active_response_dispatch(
        &self,
        _tenant_id: &TenantId,
        _dispatch_id: &RecordId,
    ) -> Result<Option<ActiveResponseCommittedDispatch>, ActiveResponseExecutorError> {
        Err(ActiveResponseExecutorError::NotReady(
            "active-response committed-dispatch readback is unavailable".to_string(),
        ))
    }

    /// Atomically close one exact automatic dispatch against future commit.
    ///
    /// The durable executor store must serialize this operation with the
    /// irreversible dispatch commit. Exact retries are idempotent. A different
    /// dispatch identity for the same tenant-scoped action must fail closed.
    fn fence_uncommitted_automatic_dispatch(
        &self,
        _response_plan: &ResponsePlan,
        _binding: &PreparedActiveResponseDispatchBinding,
    ) -> Result<AutomaticActiveResponseDispatchFenceOutcome, ActiveResponseExecutorError> {
        Err(ActiveResponseExecutorError::NotReady(
            "automatic active-response dispatch fencing is unavailable".to_string(),
        ))
    }

    /// Execute a fresh governed request only after this attempt receives an
    /// exact new dispatch commitment. Never map, recover, or reconcile a
    /// previous or uncertain commitment through this entry point.
    fn execute_fresh_governed_active_response(
        &self,
        _request: &ActiveResponseExecutionRequest,
    ) -> Result<ActiveResponseExecutionEvidence, ActiveResponseExecutorError> {
        Err(ActiveResponseExecutorError::NotReady(
            "fresh governed active-response execution is unsupported".to_string(),
        ))
    }

    /// Execute a fresh automatic request only after this attempt receives
    /// an exact new dispatch commitment. The kernel must first retain a
    /// newly created automatic preparation for the same request.
    fn execute_fresh_automatic_active_response(
        &self,
        _request: &ActiveResponseExecutionRequest,
    ) -> Result<ActiveResponseExecutionEvidence, ActiveResponseExecutorError> {
        Err(ActiveResponseExecutorError::NotReady(
            "fresh automatic active-response execution is unsupported".to_string(),
        ))
    }

    /// Read a signed completion for an already committed governed dispatch.
    /// Never create or resume work, repair a cursor, or issue a receipt here.
    fn read_completed_governed_active_response(
        &self,
        _request: &ActiveResponseExecutionRequest,
    ) -> Result<ActiveResponseExecutionEvidence, ActiveResponseExecutorError> {
        Err(ActiveResponseExecutorError::NotReady(
            "governed active-response completion readback is unsupported".to_owned(),
        ))
    }

    /// Apply or recover the exact deterministic dispatch.
    ///
    /// Success means the response is durably activated, failed before any
    /// effect applied, or rolled back after a partial application. Applied
    /// effects carry exact transition evidence. Unknown outcomes remain
    /// retryable using the same dispatch identifier.
    fn execute_active_response(
        &self,
        request: &ActiveResponseExecutionRequest,
    ) -> Result<ActiveResponseExecutionEvidence, ActiveResponseExecutorError>;
}

pub(super) struct InstalledActiveResponseExecutor {
    pub(super) authority: Arc<dyn ActiveResponseExecutorAuthority>,
    pub(super) identity: ActiveResponseExecutorAuthorityIdentity,
    pub(super) dispatch_gate: Mutex<()>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepared_authority_hash_binds_canonical_key_id(
    ) -> Result<(), ActiveResponseExecutorIdentityError> {
        let id = KeyId::from_bytes([0xab; 32]);
        let derive = ActiveResponseExecutorAuthorityIdentity::derive_id;
        let expected = "63541f6b92b7d0cd22b42dac16eaf7425407461341fe95d4e3c754ea9fc09ecc";
        assert_eq!(derive(id, 7)?, expected);
        assert_ne!(derive(id, 8)?, expected);
        assert_ne!(derive(KeyId::from_bytes([0xac; 32]), 7)?, expected);
        assert_eq!(
            derive(id, 0),
            Err(ActiveResponseExecutorIdentityError::ZeroGeneration)
        );
        Ok(())
    }

    #[test]
    fn authority_identity_hashes_the_subject_key_id_per_generation(
    ) -> Result<(), ActiveResponseExecutorIdentityError> {
        // The fixed vectors over a key ID live in
        // `prepared_authority_hash_binds_canonical_key_id`.
        let subject = chio_core::crypto::Keypair::from_seed(&[72; 32]).public_key();
        let derive = ActiveResponseExecutorAuthorityIdentity::derive_id;
        let seventh = ActiveResponseExecutorAuthorityIdentity::new(subject.clone(), 7)?;
        assert_eq!(seventh.authority_id(), derive(subject.id(), 7)?);
        let eighth = ActiveResponseExecutorAuthorityIdentity::new(subject.clone(), 8)?;
        assert_eq!(eighth.authority_id(), derive(subject.id(), 8)?);
        assert_ne!(seventh.authority_id(), eighth.authority_id());
        Ok(())
    }

    #[test]
    fn authority_identity_rejects_zero_generation() {
        assert!(matches!(
            ActiveResponseExecutorAuthorityIdentity::new(
                chio_core::crypto::Keypair::from_seed(&[73; 32]).public_key(),
                0,
            ),
            Err(ActiveResponseExecutorIdentityError::ZeroGeneration)
        ));
    }
}
