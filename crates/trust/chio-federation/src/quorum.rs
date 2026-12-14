//! Publisher visibility and observation records. These are independent of
//! the execution certificates in [`crate::quorum_cert`].

use serde::{Deserialize, Serialize};
use std::collections::HashSet;

use crate::artifacts::{FederationArtifactKind, FederationArtifactReference};
use crate::error::FederationContractError;
use crate::listing::{
    GenericListingReplicaFreshness, GenericRegistryPublisher, GenericRegistryPublisherRole,
};
use crate::validation::{
    ensure_non_empty, ensure_unique_strings, validate_federation_artifact_reference,
    validate_hex_digest,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FederationQuorumState {
    Converged,
    Stale,
    Conflicting,
    InsufficientQuorum,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FederationPublisherObservation {
    pub publisher: GenericRegistryPublisher,
    pub report_ref: FederationArtifactReference,
    pub observed_listing_sha256: String,
    pub freshness: GenericListingReplicaFreshness,
    pub observed_at: u64,
    pub upstream_hop_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FederationConflictEvidence {
    pub divergence_key: String,
    pub publisher_operator_ids: Vec<String>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FederationAntiEclipsePolicy {
    pub minimum_distinct_operators: u32,
    pub require_origin_publisher: bool,
    pub require_indexer_observation: bool,
    pub max_upstream_hops: u32,
}

impl Default for FederationAntiEclipsePolicy {
    fn default() -> Self {
        Self {
            minimum_distinct_operators: 2,
            require_origin_publisher: true,
            require_indexer_observation: true,
            max_upstream_hops: 1,
        }
    }
}

impl FederationAntiEclipsePolicy {
    /// Check the declared publisher identities, references and hop bounds.
    /// Callers must authenticate the observations and assess freshness.
    pub fn validate_observations(
        &self,
        origin_operator_id: &str,
        publishers: &[FederationPublisherObservation],
    ) -> Result<(), FederationContractError> {
        self.validate()?;
        ensure_non_empty(origin_operator_id, "federation_quorum.origin_operator_id")?;
        if publishers.is_empty() {
            return Err(FederationContractError::MissingField(
                "federation_quorum.publishers",
            ));
        }
        let mut publisher_ids = HashSet::new();
        let mut has_origin = false;
        let mut has_indexer = false;
        for publisher in publishers {
            publisher
                .publisher
                .validate()
                .map_err(FederationContractError::InvalidQuorum)?;
            validate_federation_artifact_reference(
                &publisher.report_ref,
                "federation_quorum.publishers.report_ref",
            )?;
            if publisher.report_ref.kind != FederationArtifactKind::ListingReport {
                return Err(FederationContractError::InvalidQuorum(
                    "publisher report_ref must reference a listing report".to_string(),
                ));
            }
            if publisher.report_ref.operator_id != publisher.publisher.operator_id {
                return Err(FederationContractError::InvalidQuorum(
                    "publisher report_ref operator_id must match publisher.operator_id".to_string(),
                ));
            }
            validate_hex_digest(
                &publisher.observed_listing_sha256,
                "federation_quorum.publishers.observed_listing_sha256",
            )?;
            publisher
                .freshness
                .validate()
                .map_err(FederationContractError::InvalidQuorum)?;
            if publisher.upstream_hop_count > self.max_upstream_hops {
                return Err(FederationContractError::InvalidQuorum(
                    "publisher upstream_hop_count exceeds anti-eclipse policy".to_string(),
                ));
            }
            if !publisher_ids.insert(publisher.publisher.operator_id.as_str()) {
                return Err(FederationContractError::DuplicateValue(
                    publisher.publisher.operator_id.clone(),
                ));
            }
            if publisher.publisher.role == GenericRegistryPublisherRole::Origin
                && publisher.publisher.operator_id == origin_operator_id
            {
                has_origin = true;
            }
            if publisher.publisher.role == GenericRegistryPublisherRole::Indexer {
                has_indexer = true;
            }
        }

        if self.require_origin_publisher && !has_origin {
            return Err(FederationContractError::InvalidQuorum(
                "anti-eclipse policy requires an origin publisher observation".to_string(),
            ));
        }
        if self.require_indexer_observation && !has_indexer {
            return Err(FederationContractError::InvalidQuorum(
                "anti-eclipse policy requires an indexer observation".to_string(),
            ));
        }
        if publisher_ids.len() < self.minimum_distinct_operators as usize {
            return Err(FederationContractError::InvalidQuorum(
                "insufficient distinct operators for anti-eclipse policy".to_string(),
            ));
        }

        Ok(())
    }
}

impl FederationConflictEvidence {
    /// Check one declared conflict without judging either publisher.
    pub fn validate(&self) -> Result<(), FederationContractError> {
        ensure_non_empty(
            &self.divergence_key,
            "federation_quorum.conflicts.divergence_key",
        )?;
        ensure_non_empty(&self.reason, "federation_quorum.conflicts.reason")?;
        ensure_unique_strings(
            &self.publisher_operator_ids,
            "federation_quorum.conflicts.publisher_operator_ids",
        )?;
        Ok(())
    }
}
