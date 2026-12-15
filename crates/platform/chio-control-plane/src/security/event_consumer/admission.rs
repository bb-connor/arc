use chio_core::crypto::KeyId;

use super::{
    active_response_admission_artifact_payload_digest, active_response_submission_proof_digest,
    authorization_capability_hash, canonical_json_bytes, map_approval_coordinator_error,
    opaque_admission_artifact, sha256, ActiveResponseAdmissionRequest,
    ActiveResponseAuthorizationRequest, ActiveResponseSubmissionProof, AdmissionArtifactRef,
    CapabilityToken, Digest32, GovernedApprovalRequest, GovernedApprovalToken,
    GovernedTransactionIntent, Hash, OperatorCapabilityBinding, PortError, PortResult, RecordId,
    ResponseApprovalRequirement, ResponseEffectSpec, ResponsePlan, Serialize,
    ThresholdApprovalProposal,
};
#[cfg(test)]
use super::{
    build_attested_finding_batch_publication, json, ActiveResponseExecutionEvidence,
    ActiveResponseExecutorAuthorityIdentity, ApprovalVerifierPort, Arc,
    AttestedFindingResponseCompletionOutcome, AttestedFindingResponseCompletionState,
    AttestedFindingResponseOutboxKey, AttestedFindingResponseOutboxStore,
    AttestedFindingResponseOutboxTransition, AuthoritativeCorrelatedFindingEvidence, BTreeMap,
    CanonicalBody, ChioKernel, Clock, GovernedApprovalReservationMutation, KernelError, Mutex,
    OpaqueReceiptRef, PortErrorKind, PreparedActiveResponseAdmission,
    PreparedActiveResponseDispatchBinding, SqliteSecurityStateStore, TenantId,
};

/// Policy-owned response fields for one authoritative finding.
///
/// Persistence identities and finding authority fields are absent by design.
/// The trusted durable planner supplies those fields after this selection is
/// returned.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttestedFindingResponsePolicySelection {
    pub execution: chio_security_types::ResponseExecutionBinding,
    pub affected_ids: Vec<RecordId>,
    pub effects: Vec<ResponseEffectSpec>,
    pub ttl_ms: u64,
    pub created_at_unix_ms: u64,
    pub operator_capability: OperatorCapabilityBinding,
    pub approval_requirement: ResponseApprovalRequirement,
    pub submitter: RecordId,
    pub reason_hash: Digest32,
    pub admission_artifact_ref: AdmissionArtifactRef,
}

pub(super) const ATTESTED_FINDING_ADMISSION_ARTIFACT_BUNDLE_SCHEMA: &str =
    "chio.attested-finding-admission-artifacts.v2";
pub(super) const ATTESTED_FINDING_ADMISSION_ARTIFACT_BUNDLE_DIGEST_DOMAIN: &[u8] =
    b"chio.attested-finding-admission-artifact-bundle-digest.v2\0";

#[derive(Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct CanonicalAttestedFindingAdmissionArtifactBundle<'a> {
    schema: &'static str,
    artifact_ref: &'a AdmissionArtifactRef,
    payload_digest: &'a Digest32,
}

/// Signed authorization material for one exact reserved response plan.
///
/// Policy code may select and retrieve these artifacts, but it cannot assert
/// that a response was admitted or executed. The production coordinator feeds
/// the artifacts and the trusted reserved plan into the kernel, which verifies
/// the operator capability for both automatic and governed plans and performs
/// approval replay reservation and dispatch commitment for governed plans.
#[derive(Clone, Debug)]
pub struct AttestedFindingAdmissionArtifacts {
    payload: AttestedFindingAdmissionArtifactPayload,
}

#[derive(Clone, Debug)]
pub(super) enum AttestedFindingAdmissionArtifactPayload {
    Kernel(Box<KernelAttestedFindingAdmissionArtifactPayload>),
    #[cfg(test)]
    Synthetic {
        digest: Digest32,
    },
}

#[derive(Clone, Debug)]
pub(super) struct KernelAttestedFindingAdmissionArtifactPayload {
    artifact_ref: AdmissionArtifactRef,
    operator_capability: CapabilityToken,
    governed_intent: GovernedTransactionIntent,
    submission_proof: ActiveResponseSubmissionProof,
    threshold_proposal: Option<ThresholdApprovalProposal>,
    approval_tokens: Vec<GovernedApprovalToken>,
}

impl AttestedFindingAdmissionArtifacts {
    #[must_use]
    pub fn new(
        artifact_ref: AdmissionArtifactRef,
        operator_capability: CapabilityToken,
        governed_intent: GovernedTransactionIntent,
        submission_proof: ActiveResponseSubmissionProof,
        threshold_proposal: Option<ThresholdApprovalProposal>,
        approval_tokens: Vec<GovernedApprovalToken>,
    ) -> Self {
        Self {
            payload: AttestedFindingAdmissionArtifactPayload::Kernel(Box::new(
                KernelAttestedFindingAdmissionArtifactPayload {
                    artifact_ref,
                    operator_capability,
                    governed_intent,
                    submission_proof,
                    threshold_proposal,
                    approval_tokens,
                },
            )),
        }
    }

    pub fn canonical_digest(&self, response_plan: &ResponsePlan) -> PortResult<Digest32> {
        match &self.payload {
            AttestedFindingAdmissionArtifactPayload::Kernel(payload) => {
                let payload = payload.as_ref();
                let payload_digest = active_response_admission_artifact_payload_digest(
                    &response_plan.authorization_body(),
                    &payload.operator_capability,
                    &payload.governed_intent,
                    &payload.submission_proof,
                    &payload.threshold_proposal,
                    &payload.approval_tokens,
                )
                .map_err(|_| PortError::integrity_failure())?;
                canonical_admission_artifact_bundle_digest(&payload.artifact_ref, &payload_digest)
            }
            #[cfg(test)]
            AttestedFindingAdmissionArtifactPayload::Synthetic { digest } => {
                if digest.is_zero() {
                    Err(PortError::integrity_failure())
                } else {
                    Ok(*digest)
                }
            }
        }
    }

    /// Binds the artifacts to the reserved plan. The submission proof must
    /// verify under the plan's pinned submitter key, carry the plan's action
    /// and tenant, and be live at admission time inside the plan window.
    pub fn verify_admission_artifacts(
        &self,
        expected_ref: &AdmissionArtifactRef,
        response_plan: &ResponsePlan,
        admission_time_unix_ms: u64,
    ) -> PortResult<Digest32> {
        match &self.payload {
            AttestedFindingAdmissionArtifactPayload::Kernel(payload) => {
                let payload = payload.as_ref();
                let payload_digest = active_response_admission_artifact_payload_digest(
                    &response_plan.authorization_body(),
                    &payload.operator_capability,
                    &payload.governed_intent,
                    &payload.submission_proof,
                    &payload.threshold_proposal,
                    &payload.approval_tokens,
                )
                .map_err(|_| PortError::integrity_failure())?;
                let proof_digest =
                    active_response_submission_proof_digest(&payload.submission_proof)
                        .map_err(|_| PortError::integrity_failure())?;
                // The reserved plan names its submitter by key id; the proof
                // verifies only under that pinned key, never the key it carries.
                let plan_submitter = KeyId::from_hex(response_plan.submitter.as_str())
                    .map_err(|_| PortError::integrity_failure())?;
                payload
                    .submission_proof
                    .verify_for_plan_submitter(&plan_submitter)
                    .map_err(|_| PortError::integrity_failure())?;
                let proof = &payload.submission_proof.body;
                if &payload.artifact_ref != expected_ref
                    || proof.action_id.as_str() != response_plan.action_id.as_str()
                    || proof.tenant_id != response_plan.tenant_id
                    || proof.issued_at_unix_ms < response_plan.created_at_unix_ms
                    || proof.issued_at_unix_ms >= response_plan.expires_at_unix_ms
                    || proof.issued_at_unix_ms > admission_time_unix_ms
                    || admission_time_unix_ms >= proof.expires_at_unix_ms
                    || proof.expires_at_unix_ms > response_plan.expires_at_unix_ms
                    || payload_digest.is_zero()
                    || proof_digest.is_zero()
                {
                    return Err(PortError::integrity_failure());
                }
                canonical_admission_artifact_bundle_digest(&payload.artifact_ref, &payload_digest)
            }
            #[cfg(test)]
            AttestedFindingAdmissionArtifactPayload::Synthetic { digest } => {
                if digest.is_zero() {
                    Err(PortError::integrity_failure())
                } else {
                    Ok(*digest)
                }
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn synthetic(digest: Digest32) -> Self {
        Self {
            payload: AttestedFindingAdmissionArtifactPayload::Synthetic { digest },
        }
    }
}

pub(super) fn governed_approval_request_from_native(
    request: &ActiveResponseAdmissionRequest,
) -> PortResult<GovernedApprovalRequest> {
    let response_plan = request.response_plan();
    let ResponseApprovalRequirement::Governed { policy_id } = &response_plan.approval_requirement
    else {
        return Err(PortError::integrity_failure());
    };
    let proposal = request
        .threshold_proposal()
        .ok_or_else(PortError::integrity_failure)?;
    let proposal_digest = digest_from_canonical_hex(
        &proposal
            .proposal_hash()
            .map_err(|_| PortError::integrity_failure())?,
    )?;
    let governed_intent_hash = digest_from_canonical_hex(
        &request
            .authorization()
            .governed_intent()
            .binding_hash()
            .map_err(|_| PortError::integrity_failure())?,
    )?;
    let operator_capability_digest = digest_from_canonical_hex(
        &authorization_capability_hash(request.authorization().operator_capability())
            .map_err(|_| PortError::integrity_failure())?,
    )?;
    let proposal_expires_at_unix_ms = proposal
        .body()
        .proposal_deadline
        .checked_mul(1_000)
        .ok_or_else(PortError::integrity_failure)?;
    let threshold_proposal = request.threshold_proposal().cloned();
    let payload_digest = active_response_admission_artifact_payload_digest(
        &response_plan.authorization_body(),
        request.authorization().operator_capability(),
        request.authorization().governed_intent(),
        request.authorization().submission_proof(),
        &threshold_proposal,
        request.approval_tokens(),
    )
    .map_err(|_| PortError::integrity_failure())?;
    let artifact_digest = canonical_admission_artifact_bundle_digest(
        request.admission_artifact_ref(),
        &payload_digest,
    )?;
    let admission_artifact =
        opaque_admission_artifact(request.admission_artifact_ref().clone(), artifact_digest)
            .map_err(map_approval_coordinator_error)?;
    Ok(GovernedApprovalRequest {
        tenant_id: response_plan.tenant_id.clone(),
        action_id: response_plan.action_id.clone(),
        plan_hash: response_plan.plan_hash,
        policy_hash: response_plan.policy_hash,
        approval_policy_id: policy_id.clone(),
        operator_capability_digest,
        proposal_digest,
        proposal_expires_at_unix_ms,
        governed_intent_hash,
        plan_expires_at_unix_ms: response_plan.expires_at_unix_ms,
        admission_artifact,
    })
}

pub(super) fn canonical_admission_artifact_bundle_digest(
    artifact_ref: &AdmissionArtifactRef,
    payload_digest: &Digest32,
) -> PortResult<Digest32> {
    if payload_digest.is_zero() {
        return Err(PortError::integrity_failure());
    }
    let body = CanonicalAttestedFindingAdmissionArtifactBundle {
        schema: ATTESTED_FINDING_ADMISSION_ARTIFACT_BUNDLE_SCHEMA,
        artifact_ref,
        payload_digest,
    };
    let canonical = canonical_json_bytes(&body).map_err(|_| PortError::integrity_failure())?;
    Ok(domain_separated_artifact_digest(
        ATTESTED_FINDING_ADMISSION_ARTIFACT_BUNDLE_DIGEST_DOMAIN,
        &canonical,
    ))
}

pub(super) fn digest_from_canonical_hex(value: &str) -> PortResult<Digest32> {
    let parsed = Hash::from_hex(value).map_err(|_| PortError::integrity_failure())?;
    if parsed.to_hex() != value || parsed.as_bytes().iter().all(|byte| *byte == 0) {
        return Err(PortError::integrity_failure());
    }
    Ok(Digest32::new(*parsed.as_bytes()))
}

pub(super) fn domain_separated_artifact_digest(domain: &[u8], canonical: &[u8]) -> Digest32 {
    let mut material = Vec::with_capacity(domain.len().saturating_add(canonical.len()));
    material.extend_from_slice(domain);
    material.extend_from_slice(canonical);
    Digest32::new(*sha256(&material).as_bytes())
}

#[path = "admission_request.rs"]
mod admission_request;

#[cfg(test)]
#[path = "tests/real_adapter.rs"]
mod real_adapter_tests;
