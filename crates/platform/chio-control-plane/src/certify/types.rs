use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use chio_conformance::ResultStatus;
use chio_core::{PublicKey, Signature};

use super::verify::{verify_signed_certification_check, TrustedCertificationKeys};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CertificationVerdict {
    Pass,
    Fail,
}

impl CertificationVerdict {
    pub fn label(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum CriterionStatus {
    Pass,
    Fail,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CertificationCriterion {
    pub(crate) id: String,
    pub(crate) description: String,
    pub(crate) status: CriterionStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CertificationFinding {
    pub(crate) kind: String,
    pub(crate) message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) scenario_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) peer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) deployment_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) transport: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) status: Option<ResultStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CertificationSummary {
    pub(crate) scenario_count: usize,
    pub(crate) result_count: usize,
    pub(crate) evaluated_peer_count: usize,
    pub(crate) pass_count: usize,
    pub(crate) fail_count: usize,
    pub(crate) unsupported_count: usize,
    pub(crate) skipped_count: usize,
    pub(crate) xfail_count: usize,
    pub(crate) missing_scenarios_count: usize,
    pub(crate) unknown_results_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CertificationEvidence {
    pub(crate) evidence_profile: String,
    pub(crate) scenarios_dir: String,
    pub(crate) results_dir: String,
    pub(crate) normalized_scenarios_sha256: String,
    pub(crate) normalized_results_sha256: String,
    pub(crate) generated_report_sha256: String,
    pub(crate) generated_report_bytes: usize,
    pub(crate) generated_report_media_type: String,
    pub(crate) provenance_mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) report_output: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CertificationTarget {
    pub(crate) tool_server_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) tool_server_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificationCheckBody {
    pub(crate) schema: String,
    pub(crate) criteria_profile: String,
    pub(crate) checked_at: u64,
    pub(crate) target: CertificationTarget,
    pub(crate) verdict: CertificationVerdict,
    pub(crate) summary: CertificationSummary,
    pub(crate) criteria: Vec<CertificationCriterion>,
    pub(crate) evidence: CertificationEvidence,
    pub(crate) findings: Vec<CertificationFinding>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedCertificationCheck {
    pub body: CertificationCheckBody,
    pub signer_public_key: PublicKey,
    pub signature: Signature,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CertificationRegistryState {
    Active,
    Superseded,
    Revoked,
}

impl CertificationRegistryState {
    pub fn label(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Superseded => "superseded",
            Self::Revoked => "revoked",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CertificationResolutionState {
    Active,
    Superseded,
    Revoked,
    NotFound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CertificationDisputeState {
    Open,
    UnderReview,
    ResolvedNoChange,
    ResolvedRevoked,
}

impl CertificationDisputeState {
    pub fn label(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::UnderReview => "under-review",
            Self::ResolvedNoChange => "resolved-no-change",
            Self::ResolvedRevoked => "resolved-revoked",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificationDisputeRecord {
    pub state: CertificationDisputeState,
    pub updated_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificationDisputeRequest {
    pub state: CertificationDisputeState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificationRegistryEntry {
    pub artifact_id: String,
    pub artifact_sha256: String,
    pub tool_server_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_server_name: Option<String>,
    pub verdict: CertificationVerdict,
    pub checked_at: u64,
    pub published_at: u64,
    pub status: CertificationRegistryState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dispute: Option<CertificationDisputeRecord>,
    pub artifact: SignedCertificationCheck,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificationRegistry {
    pub version: String,
    #[serde(default)]
    pub artifacts: BTreeMap<String, CertificationRegistryEntry>,
}

/// A registry entry as a read response carries it. `signer_pinned` is this
/// node's own statement, computed from its trusted certification keys when the
/// response is built; it is never stored and says nothing about other nodes.
/// `Deserialize` exists only so this node's CLI can parse its own responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificationEntryView {
    #[serde(flatten)]
    pub entry: CertificationRegistryEntry,
    pub signer_pinned: bool,
}

impl CertificationEntryView {
    pub fn new(entry: CertificationRegistryEntry, trusted: &TrustedCertificationKeys) -> Self {
        let signer_pinned = Self::signer_pinned(&entry.artifact, trusted);
        Self {
            entry,
            signer_pinned,
        }
    }

    /// The one place the flag is computed: the a8o pinned check passes.
    pub(crate) fn signer_pinned(
        artifact: &SignedCertificationCheck,
        trusted: &TrustedCertificationKeys,
    ) -> bool {
        verify_signed_certification_check(artifact, trusted).is_ok()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificationRegistryListResponse {
    pub configured: bool,
    pub count: usize,
    pub artifacts: Vec<CertificationEntryView>,
}

impl CertificationRegistryListResponse {
    pub(crate) fn from_registry(
        registry: CertificationRegistry,
        trusted: &TrustedCertificationKeys,
    ) -> Self {
        Self {
            configured: true,
            count: registry.artifacts.len(),
            artifacts: registry
                .artifacts
                .into_values()
                .map(|entry| CertificationEntryView::new(entry, trusted))
                .collect(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificationResolutionResponse {
    pub tool_server_id: String,
    pub state: CertificationResolutionState,
    pub total_entries: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current: Option<CertificationRegistryEntry>,
}

/// `CertificationResolutionResponse` as this node's read routes return it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificationResolutionView {
    pub tool_server_id: String,
    pub state: CertificationResolutionState,
    pub total_entries: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current: Option<CertificationEntryView>,
}

impl CertificationResolutionView {
    pub(crate) fn new(
        resolution: CertificationResolutionResponse,
        trusted: &TrustedCertificationKeys,
    ) -> Self {
        Self {
            tool_server_id: resolution.tool_server_id,
            state: resolution.state,
            total_entries: resolution.total_entries,
            current: resolution
                .current
                .map(|entry| CertificationEntryView::new(entry, trusted)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificationRevocationRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificationDiscoveryPeerResult {
    pub operator_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_name: Option<String>,
    pub registry_url: String,
    pub reachable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<CertificationPublicMetadata>,
    #[serde(default)]
    pub metadata_valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution: Option<CertificationResolutionResponse>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificationDiscoveryResponse {
    pub tool_server_id: String,
    pub peer_count: usize,
    pub reachable_count: usize,
    pub active_count: usize,
    pub revoked_count: usize,
    pub superseded_count: usize,
    pub not_found_count: usize,
    pub peers: Vec<CertificationDiscoveryPeerResult>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificationNetworkPublishPeerResult {
    pub operator_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_name: Option<String>,
    pub registry_url: String,
    pub published: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<CertificationRegistryEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificationNetworkPublishResponse {
    pub artifact_id: String,
    pub tool_server_id: String,
    pub peer_count: usize,
    pub success_count: usize,
    pub results: Vec<CertificationNetworkPublishPeerResult>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificationNetworkPublishRequest {
    pub artifact: SignedCertificationCheck,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub operator_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificationPublicPublisher {
    pub publisher_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher_name: Option<String>,
    pub registry_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificationSupportedProfile {
    pub criteria_profile: String,
    pub evidence_profile: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificationPublicMetadata {
    pub schema: String,
    pub generated_at: u64,
    pub expires_at: u64,
    pub publisher: CertificationPublicPublisher,
    pub public_resolve_path_template: String,
    pub public_search_path: String,
    pub public_transparency_path: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supported_profiles: Vec<CertificationSupportedProfile>,
    pub discovery_informational_only: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificationPublicSearchQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_server_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub criteria_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<CertificationRegistryState>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificationMarketplaceSearchQuery {
    #[serde(flatten)]
    pub filters: CertificationPublicSearchQuery,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_ids: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificationPublicSearchResult {
    pub publisher: CertificationPublicPublisher,
    pub metadata_expires_at: u64,
    pub entry: CertificationRegistryEntry,
}

/// `CertificationPublicSearchResult` as this node's public search returns it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificationPublicSearchResultView {
    pub publisher: CertificationPublicPublisher,
    pub metadata_expires_at: u64,
    pub entry: CertificationEntryView,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificationDiscoveryError {
    pub operator_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_name: Option<String>,
    pub registry_url: String,
    pub error: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificationPublicSearchResponse {
    pub schema: String,
    pub generated_at: u64,
    pub peer_count: usize,
    pub reachable_count: usize,
    pub count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub results: Vec<CertificationPublicSearchResult>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<CertificationDiscoveryError>,
}

/// `CertificationPublicSearchResponse` as this node's public search returns it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificationPublicSearchView {
    pub schema: String,
    pub generated_at: u64,
    pub peer_count: usize,
    pub reachable_count: usize,
    pub count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub results: Vec<CertificationPublicSearchResultView>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<CertificationDiscoveryError>,
}

impl CertificationPublicSearchView {
    pub(crate) fn new(
        response: CertificationPublicSearchResponse,
        trusted: &TrustedCertificationKeys,
    ) -> Self {
        Self {
            schema: response.schema,
            generated_at: response.generated_at,
            peer_count: response.peer_count,
            reachable_count: response.reachable_count,
            count: response.count,
            results: response
                .results
                .into_iter()
                .map(|result| CertificationPublicSearchResultView {
                    publisher: result.publisher,
                    metadata_expires_at: result.metadata_expires_at,
                    entry: CertificationEntryView::new(result.entry, trusted),
                })
                .collect(),
            errors: response.errors,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CertificationTransparencyEventKind {
    Published,
    Superseded,
    Revoked,
    DisputeOpened,
    DisputeUnderReview,
    DisputeResolvedNoChange,
    DisputeResolvedRevoked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificationTransparencyEvent {
    pub observed_at: u64,
    pub kind: CertificationTransparencyEventKind,
    pub publisher: CertificationPublicPublisher,
    pub tool_server_id: String,
    pub artifact_id: String,
    pub verdict: CertificationVerdict,
    pub status: CertificationRegistryState,
    pub criteria_profile: String,
    pub evidence_profile: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dispute: Option<CertificationDisputeRecord>,
    /// This node's own statement, computed when the event is built. A value
    /// read from any response, a peer's included, is dropped and parses as
    /// `false`.
    #[serde(default, skip_deserializing)]
    pub signer_pinned: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificationTransparencyQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_server_id: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificationMarketplaceTransparencyQuery {
    #[serde(flatten)]
    pub filters: CertificationTransparencyQuery,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_ids: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificationTransparencyResponse {
    pub schema: String,
    pub generated_at: u64,
    pub peer_count: usize,
    pub reachable_count: usize,
    pub count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<CertificationTransparencyEvent>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<CertificationDiscoveryError>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificationConsumptionRequest {
    pub tool_server_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub operator_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_criteria_profiles: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_evidence_profiles: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificationConsumptionPeerDecision {
    pub operator_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_name: Option<String>,
    pub registry_url: String,
    pub accepted: bool,
    pub metadata_valid: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution: Option<CertificationResolutionResponse>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificationConsumptionResponse {
    pub policy_profile: String,
    pub tool_server_id: String,
    pub admitted_count: usize,
    pub rejected_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub admitted_artifact_ids: Vec<String>,
    pub decisions: Vec<CertificationConsumptionPeerDecision>,
}

pub(crate) struct EvaluationArtifacts {
    pub(crate) verdict: CertificationVerdict,
    pub(crate) criteria: Vec<CertificationCriterion>,
    pub(crate) findings: Vec<CertificationFinding>,
    pub(crate) summary: CertificationSummary,
}

#[cfg(test)]
mod entry_view_tests {
    use super::super::registry::test_fixtures::{
        artifact, artifact_signed_by, published_entry, trusted, untrusted_signer, Fallible,
        CHECKED_AT,
    };
    use super::*;

    type TestResult = Fallible<()>;

    #[test]
    fn entry_view_is_pinned_only_for_a_trusted_signer() -> TestResult {
        let pinned = published_entry(artifact("view-tool", 0)?, CHECKED_AT + 1)?;
        assert!(CertificationEntryView::new(pinned.clone(), &trusted()).signer_pinned);
        let other = published_entry(
            artifact_signed_by("view-tool", 0, &untrusted_signer())?,
            CHECKED_AT + 1,
        )?;
        assert!(!CertificationEntryView::new(other, &trusted()).signer_pinned);
        let none_trusted = TrustedCertificationKeys::default();
        assert!(!CertificationEntryView::new(pinned.clone(), &none_trusted).signer_pinned);
        let mut altered = pinned;
        altered.artifact.body.checked_at += 1;
        assert!(!CertificationEntryView::new(altered, &trusted()).signer_pinned);
        Ok(())
    }

    #[test]
    fn entry_view_serialises_stored_fields_unchanged_plus_signer_pinned() -> TestResult {
        let entry = published_entry(artifact("view-tool", 0)?, CHECKED_AT + 1)?;
        let serde_json::Value::Object(stored) = serde_json::to_value(&entry)? else {
            return Err("an entry serialises as an object".into());
        };
        for (set, pinned) in [
            (trusted(), true),
            (TrustedCertificationKeys::default(), false),
        ] {
            let view = CertificationEntryView::new(entry.clone(), &set);
            let serde_json::Value::Object(mut viewed) = serde_json::to_value(&view)? else {
                return Err("a view serialises as an object".into());
            };
            assert_eq!(
                viewed.remove("signerPinned"),
                Some(serde_json::Value::Bool(pinned))
            );
            assert_eq!(viewed, stored);
        }
        Ok(())
    }

    #[test]
    fn transparency_event_drops_a_read_signer_pinned() -> TestResult {
        let event = serde_json::json!({
            "observedAt": CHECKED_AT,
            "kind": "published",
            "publisher": { "publisherId": "peer", "registryUrl": "https://peer.example" },
            "toolServerId": "view-tool",
            "artifactId": "a".repeat(64),
            "verdict": "pass",
            "status": "active",
            "criteriaProfile": "conformance-all-pass-v1",
            "evidenceProfile": "conformance-report-bundle-v1",
            "signerPinned": true
        });
        let parsed: CertificationTransparencyEvent = serde_json::from_value(event)?;
        assert!(!parsed.signer_pinned);
        Ok(())
    }
}
