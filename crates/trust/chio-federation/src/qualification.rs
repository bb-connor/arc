//! Standalone conformance observations. A case describes an outcome and
//! confers no trust or proof that the scenario was exercised.

use serde::{Deserialize, Serialize};

use crate::error::FederationContractError;
use crate::validation::{ensure_non_empty, ensure_unique_strings};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FederationScenarioKind {
    HostilePublisher,
    ConflictingActivation,
    InsufficientQuorum,
    EclipseAttempt,
    ReputationSybil,
    GovernanceInterop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FederationQualificationOutcome {
    Pass,
    FailClosed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FederationQualificationCase {
    pub id: String,
    pub name: String,
    pub requirement_ids: Vec<String>,
    pub scenario: FederationScenarioKind,
    pub expected_outcome: FederationQualificationOutcome,
    pub observed_outcome: FederationQualificationOutcome,
    pub notes: String,
}

impl FederationQualificationCase {
    /// Check one case's required fields and requirement identifiers.
    pub fn validate(&self) -> Result<(), FederationContractError> {
        ensure_non_empty(&self.id, "federation_qualification.cases.id")?;
        ensure_non_empty(&self.name, "federation_qualification.cases.name")?;
        ensure_non_empty(&self.notes, "federation_qualification.cases.notes")?;
        if self.requirement_ids.is_empty() {
            return Err(FederationContractError::InvalidQualificationCase(format!(
                "qualification case `{}` requires at least one requirement id",
                self.id
            )));
        }
        ensure_unique_strings(
            &self.requirement_ids,
            "federation_qualification.cases.requirement_ids",
        )?;
        Ok(())
    }
}
