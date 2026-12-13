//! Plain pheromone policy and observation types.
//!
//! The crate holds no signed artifact: it defines no signing or verification
//! code, carries no key or signature, and hashes no signature bytes. What
//! remains are the receiver-owned scarcity policy, its deterministic window
//! id and policy digest, and the plain types later dependents still name.

#![forbid(unsafe_code)]

pub use chio_core_types::runtime_schema::CHIO_RUNTIME_TRUST_FLOOR_STATE_SCHEMA;

use serde::{Deserialize, Serialize};

mod validation;

use validation::{canonical_sha256, scarcity_windows_overlap};

pub const PHEROMONE_WORKFLOW_CONTEXT_SCHEMA: &str = "chio.pheromone-workflow-context.v1";
pub const PHEROMONE_CONCENTRATION_SCHEMA: &str = "chio.pheromone-concentration.v1";
pub const PHEROMONE_SCARCITY_POLICY_SCHEMA: &str = "chio.pheromone-scarcity-policy.v1";
pub const PHEROMONE_SCARCITY_WINDOW_ID_SCHEMA: &str = "chio.pheromone-scarcity-window-id.v1";
pub const OBSERVATION_COST_UNIT: &str = "chio.observation.microunit.v1";

pub const DEFAULT_NEWCOMER_DISCOUNT_HORIZON_EPOCHS: u64 = 8;

#[derive(Debug, thiserror::Error)]
pub enum PheromoneError {
    #[error("scarcity_policy_ambiguous: {0}")]
    ScarcityPolicyAmbiguous(String),
    #[error("canonical_json: {0}")]
    CanonicalJson(String),
}

impl PheromoneError {
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::ScarcityPolicyAmbiguous(_) => "scarcity_policy_ambiguous",
            Self::CanonicalJson(_) => "canonical_json",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PheromoneObservationCostAmount {
    pub unit: String,
    pub amount: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PheromoneRuntimeTrustFloorEntry {
    pub verifier_id: String,
    pub key_id: String,
    pub highest_version: u64,
    pub latest_bundle_sha256: String,
    pub latest_revocation_checkpoint_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PheromoneRuntimeTrustFloorState {
    pub schema: String,
    pub entries: Vec<PheromoneRuntimeTrustFloorEntry>,
}

impl Default for PheromoneRuntimeTrustFloorState {
    fn default() -> Self {
        Self {
            schema: CHIO_RUNTIME_TRUST_FLOOR_STATE_SCHEMA.to_string(),
            entries: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PheromoneWorkflowContext {
    pub schema: String,
    pub workflow_id: String,
    pub workflow_receipt_id: String,
    pub workflow_receipt_sha256: String,
    pub workflow_intersection_id: String,
    pub workflow_intersection_sha256: String,
    pub step_index: u64,
    pub tool_receipt_id: String,
    pub bilateral_dsse_sha256: String,
    pub consistency_anchor: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PheromoneConcentration {
    pub schema: String,
    pub subject_class: String,
    pub subject_class_namespace: String,
    pub total_strength: f64,
    pub unweighted_total_strength: f64,
    pub distinct_origin_pairs: u64,
    pub peak_confidence: f64,
    pub reputation_epoch: u64,
    pub evaluated_at_unix_ms: u64,
    pub treaty_scopes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CostCommitmentPolicy {
    NotRequired,
    Required,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationCostVerificationMode {
    NotRequired,
    Required,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PheromoneScarcityPolicy {
    pub schema: String,
    pub policy_id: String,
    pub reputation_epoch: u64,
    pub window_id: String,
    pub window_start_unix_ms: u64,
    pub window_end_unix_ms: u64,
    pub token_capacity: u64,
    pub newcomer_horizon_epochs: u64,
    pub treaty_scope: Vec<String>,
    pub subject_class_namespace: String,
    pub subject_class: String,
    pub observation_cost_verification: ObservationCostVerificationMode,
    pub verifier_id: String,
    pub runtime_policy_sha256: String,
    pub policy_sha256: String,
    pub active_peers_epoch: u64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PheromoneScarcityWindowIdPreimage<'a> {
    schema: &'a str,
    reputation_epoch: u64,
    window_start_unix_ms: u64,
    window_end_unix_ms: u64,
    treaty_id: &'a str,
    subject_class_namespace: &'a str,
    subject_class: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PheromoneScarcityAdmission {
    pub reputation_epoch: u64,
    pub window_id: String,
    pub treaty_id: String,
    pub subject_class_namespace: String,
    pub subject_class: String,
    pub token_capacity: u64,
    pub newcomer_horizon_epochs: u64,
    pub active_peers_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubjectClassPolicy {
    pub subject_class: String,
    pub subject_class_namespace: String,
    pub allowed_treaties: Vec<String>,
    pub cost_commitment: CostCommitmentPolicy,
    pub destructive: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepositQuery {
    pub subject_class: Option<String>,
    pub treaty_id: Option<String>,
}

pub fn reject_overlapping_scarcity_windows(
    policies: &[PheromoneScarcityPolicy],
) -> Result<(), PheromoneError> {
    for (left_index, left) in policies.iter().enumerate() {
        for right in policies.iter().skip(left_index + 1) {
            if left.reputation_epoch != right.reputation_epoch
                || left.subject_class_namespace != right.subject_class_namespace
                || left.subject_class != right.subject_class
                || !scarcity_windows_overlap(left, right)
            {
                continue;
            }
            if let Some(treaty_id) = left.treaty_scope.iter().find(|left_treaty| {
                right
                    .treaty_scope
                    .iter()
                    .any(|right_treaty| right_treaty == *left_treaty)
            }) {
                return Err(PheromoneError::ScarcityPolicyAmbiguous(format!(
                    "overlapping scarcity windows for epoch {} treaty {} {}:{}",
                    left.reputation_epoch,
                    treaty_id,
                    left.subject_class_namespace,
                    left.subject_class
                )));
            }
        }
    }
    Ok(())
}

pub fn scarcity_window_id(
    policy: &PheromoneScarcityPolicy,
    treaty_id: &str,
) -> Result<String, PheromoneError> {
    canonical_sha256(&PheromoneScarcityWindowIdPreimage {
        schema: PHEROMONE_SCARCITY_WINDOW_ID_SCHEMA,
        reputation_epoch: policy.reputation_epoch,
        window_start_unix_ms: policy.window_start_unix_ms,
        window_end_unix_ms: policy.window_end_unix_ms,
        treaty_id,
        subject_class_namespace: &policy.subject_class_namespace,
        subject_class: &policy.subject_class,
    })
}

pub fn scarcity_policy_sha256(policy: &PheromoneScarcityPolicy) -> Result<String, PheromoneError> {
    let mut value = serde_json::to_value(policy)
        .map_err(|error| PheromoneError::CanonicalJson(error.to_string()))?;
    let object = value.as_object_mut().ok_or_else(|| {
        PheromoneError::CanonicalJson("scarcity policy did not serialize as an object".to_string())
    })?;
    object.remove("policySha256");
    canonical_sha256(&value)
}

#[must_use]
pub fn default_newcomer_discount_horizon_epochs() -> u64 {
    DEFAULT_NEWCOMER_DISCOUNT_HORIZON_EPOCHS
}
