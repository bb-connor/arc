use chio_core::capability::governance::{GovernedApprovalToken, GovernedTransactionIntent};
use chio_core::capability::token::CapabilityToken;
use chio_core::{canonical_json_bytes, sha256};
use chio_security_types::ports::{AdmissionArtifactRef, Digest32};
use chio_security_types::ResponsePlanAuthorizationBody;
use serde::Serialize;

use crate::threshold_approval::ThresholdApprovalProposal;

use super::active_response_admission::ActiveResponseSubmissionProof;
use super::active_response_simulation::ActiveResponseApprovalInputs;
use super::KernelError;

pub const ACTIVE_RESPONSE_ADMISSION_ARTIFACT_PAYLOAD_SCHEMA: &str =
    "chio.attested-finding-admission-artifact-payload.v1";
const ACTIVE_RESPONSE_ADMISSION_ARTIFACT_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"chio.attested-finding-admission-artifact-payload.v1\0";
const ACTIVE_RESPONSE_SUBMISSION_PROOF_DIGEST_DOMAIN: &[u8] =
    b"chio.active-response-submission-proof-digest.v1\0";

#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ActiveResponseArtifactDigestError {
    #[error("active-response admission artifact is invalid: {0}")]
    Invalid(String),
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CanonicalActiveResponseAdmissionArtifactPayload<'a> {
    schema: &'static str,
    plan_body: &'a ResponsePlanAuthorizationBody,
    operator_capability: &'a CapabilityToken,
    governed_intent: &'a GovernedTransactionIntent,
    submission_proof: &'a ActiveResponseSubmissionProof,
    threshold_proposal: &'a Option<ThresholdApprovalProposal>,
    approval_tokens: Vec<&'a GovernedApprovalToken>,
}

pub fn active_response_admission_artifact_payload_digest(
    plan_body: &ResponsePlanAuthorizationBody,
    operator_capability: &CapabilityToken,
    governed_intent: &GovernedTransactionIntent,
    submission_proof: &ActiveResponseSubmissionProof,
    threshold_proposal: &Option<ThresholdApprovalProposal>,
    approval_tokens: &[GovernedApprovalToken],
) -> Result<Digest32, ActiveResponseArtifactDigestError> {
    let mut ordered_tokens = approval_tokens
        .iter()
        .map(|token| {
            canonical_json_bytes(token)
                .map(|canonical| (canonical, token))
                .map_err(|error| ActiveResponseArtifactDigestError::Invalid(error.to_string()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    ordered_tokens.sort_by(|left, right| left.0.cmp(&right.0));
    let canonical = canonical_json_bytes(&CanonicalActiveResponseAdmissionArtifactPayload {
        schema: ACTIVE_RESPONSE_ADMISSION_ARTIFACT_PAYLOAD_SCHEMA,
        plan_body,
        operator_capability,
        governed_intent,
        submission_proof,
        threshold_proposal,
        approval_tokens: ordered_tokens.into_iter().map(|(_, token)| token).collect(),
    })
    .map_err(|error| ActiveResponseArtifactDigestError::Invalid(error.to_string()))?;
    Ok(domain_digest(
        ACTIVE_RESPONSE_ADMISSION_ARTIFACT_PAYLOAD_DIGEST_DOMAIN,
        &canonical,
    ))
}

pub fn active_response_submission_proof_digest(
    submission_proof: &ActiveResponseSubmissionProof,
) -> Result<Digest32, ActiveResponseArtifactDigestError> {
    let canonical = canonical_json_bytes(submission_proof)
        .map_err(|error| ActiveResponseArtifactDigestError::Invalid(error.to_string()))?;
    Ok(domain_digest(
        ACTIVE_RESPONSE_SUBMISSION_PROOF_DIGEST_DOMAIN,
        &canonical,
    ))
}

pub(super) fn active_response_admission_artifact_fingerprint(
    request: &(impl ActiveResponseApprovalInputs + ?Sized),
) -> Result<Digest32, KernelError> {
    let payload_digest = active_response_admission_artifact_payload_digest(
        request.authorization().plan_body(),
        request.authorization().operator_capability(),
        request.authorization().governed_intent(),
        request.authorization().submission_proof(),
        request.threshold_proposal_option(),
        request.approval_tokens(),
    )
    .map_err(|error| denied(&error.to_string()))?;
    let canonical = canonical_json_bytes(&(request.admission_artifact_ref(), payload_digest))
        .map_err(|error| denied(&error.to_string()))?;
    let mut bytes = b"chio.active-response-artifact-fingerprint.v1\0".to_vec();
    bytes.extend_from_slice(&canonical);
    Ok(Digest32::new(*sha256(&bytes).as_bytes()))
}

fn domain_digest(domain: &[u8], canonical: &[u8]) -> Digest32 {
    let mut bytes = Vec::with_capacity(domain.len() + canonical.len());
    bytes.extend_from_slice(domain);
    bytes.extend_from_slice(canonical);
    Digest32::new(*sha256(&bytes).as_bytes())
}

fn denied(message: &str) -> KernelError {
    KernelError::GovernedTransactionDenied(format!("active response denied: {message}"))
}
