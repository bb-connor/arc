//! Inputs and local weighting constraints for reputation review.
//! Their structural checks confer no runtime admission.

use serde::{Deserialize, Serialize};

use crate::artifacts::FederationArtifactReference;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FederatedReputationInputKind {
    ReputationSummary,
    NegativeEvent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FederatedReputationInputReference {
    pub kind: FederatedReputationInputKind,
    pub artifact_ref: FederationArtifactReference,
    pub subject_key: String,
    pub issuer_operator_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_independence_group_id: Option<String>,
    pub weight_bps: u32,
    pub blocking: bool,
    pub published_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FederatedSybilControl {
    pub minimum_independent_issuers: u32,
    pub maximum_inputs_per_issuer: u32,
    pub oracle_cap_bps: u32,
    pub local_weighting_required: bool,
    pub negative_event_corroboration_required: bool,
}

impl Default for FederatedSybilControl {
    fn default() -> Self {
        Self {
            minimum_independent_issuers: 2,
            maximum_inputs_per_issuer: 2,
            oracle_cap_bps: 4_000,
            local_weighting_required: true,
            negative_event_corroboration_required: true,
        }
    }
}
