use chio_core::receipt::lineage::{SignedBodyRef, SignedExportEnvelope};

fn validate_non_empty(value: &str, field: &str) -> Result<(), String> {
    if value.trim().is_empty() {
        Err(format!("{field} must be non-empty"))
    } else {
        Ok(())
    }
}

fn validate_http_url(value: &str, field: &str) -> Result<(), String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(format!("{field} must be non-empty"));
    }
    if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
        return Err(format!("{field} must start with http:// or https://"));
    }
    Ok(())
}

/// `numerator / denominator` as parts per million, rounded half up and
/// capped at one. `numerator` is already scaled by [`Ppm::MAX`].
fn ppm_quotient(numerator: u128, denominator: u128) -> Result<Ppm, CredentialError> {
    let overflow = || {
        CredentialError::InvalidPortableReputation(
            "portable reputation weighting overflowed".to_string(),
        )
    };
    if denominator == 0 {
        return Err(overflow());
    }
    let rounded = numerator
        .checked_add(denominator / 2)
        .ok_or_else(overflow)?
        / denominator;
    let capped = u32::try_from(rounded.min(u128::from(Ppm::MAX))).map_err(|_| overflow())?;
    Ppm::new(capped).map_err(|_| overflow())
}

pub const PORTABLE_REPUTATION_SUMMARY_SCHEMA: &str = "chio.portable-reputation-summary.v1";
pub const PORTABLE_NEGATIVE_EVENT_SCHEMA: &str = "chio.portable-negative-event.v1";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PortableNegativeEventKind {
    PolicyViolation,
    AvailabilityIncident,
    PaymentDefault,
    FraudSignal,
    DisputeLoss,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PortableNegativeEventEvidenceKind {
    Receipt,
    GovernanceCase,
    Listing,
    External,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PortableReputationFindingCode {
    SummaryUnverifiable,
    SummaryExpired,
    SummaryStale,
    NegativeEventUnverifiable,
    NegativeEventExpired,
    NegativeEventStale,
    SubjectMismatch,
    IssuerNotAllowed,
    DuplicateIssuer,
    ProbationaryRejected,
    BlockingNegativeEvent,
    DuplicateArtifact,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PortableNegativeEventEvidenceReference {
    pub kind: PortableNegativeEventEvidenceKind,
    pub reference_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

impl PortableNegativeEventEvidenceReference {
    fn validate(&self, field: &str) -> Result<(), CredentialError> {
        validate_non_empty(&self.reference_id, &format!("{field}.referenceId"))
            .map_err(CredentialError::InvalidPortableReputation)?;
        if let Some(uri) = self.uri.as_deref() {
            validate_http_url(uri, &format!("{field}.uri"))
                .map_err(CredentialError::InvalidPortableReputation)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PortableReputationSummaryArtifact {
    pub schema: String,
    pub summary_id: String,
    pub subject_key: String,
    pub issuer_operator_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_operator_name: Option<String>,
    pub issued_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    pub window: AttestationWindow,
    pub probationary: bool,
    pub effective_score_ppm: Ppm,
    pub scorecard: LocalReputationScorecard,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub imported_signal_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_imported_signal_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl PortableReputationSummaryArtifact {
    pub fn validate(&self) -> Result<(), CredentialError> {
        if self.schema != PORTABLE_REPUTATION_SUMMARY_SCHEMA {
            return Err(CredentialError::InvalidPortableReputation(format!(
                "unsupported portable reputation summary schema: {}",
                self.schema
            )));
        }
        validate_non_empty(&self.summary_id, "summaryId")
            .map_err(CredentialError::InvalidPortableReputation)?;
        validate_non_empty(&self.subject_key, "subjectKey")
            .map_err(CredentialError::InvalidPortableReputation)?;
        validate_non_empty(&self.issuer_operator_id, "issuerOperatorId")
            .map_err(CredentialError::InvalidPortableReputation)?;
        if self.scorecard.subject_key != self.subject_key {
            return Err(CredentialError::InvalidPortableReputation(
                "scorecard.subjectKey must match subjectKey".to_string(),
            ));
        }
        if let Some(expires_at) = self.expires_at {
            if expires_at <= self.issued_at {
                return Err(CredentialError::InvalidPortableReputation(
                    "expiresAt must be greater than issuedAt".to_string(),
                ));
            }
        }
        if self.window.until < self.window.since.unwrap_or(0) {
            return Err(CredentialError::InvalidPortableReputation(
                "window.until must be greater than or equal to window.since".to_string(),
            ));
        }
        Ok(())
    }
}

pub type SignedPortableReputationSummary = SignedExportEnvelope<PortableReputationSummaryArtifact>;

impl chio_core::receipt::lineage::SignedExportPayload for PortableReputationSummaryArtifact {
    const SCHEMA_ID: &'static str = PORTABLE_REPUTATION_SUMMARY_SCHEMA;
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PortableNegativeEventArtifact {
    pub schema: String,
    pub event_id: String,
    pub subject_key: String,
    pub issuer_operator_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_operator_name: Option<String>,
    pub kind: PortableNegativeEventKind,
    pub severity_ppm: Ppm,
    pub observed_at: u64,
    pub published_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_refs: Vec<PortableNegativeEventEvidenceReference>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl PortableNegativeEventArtifact {
    pub fn validate(&self) -> Result<(), CredentialError> {
        if self.schema != PORTABLE_NEGATIVE_EVENT_SCHEMA {
            return Err(CredentialError::InvalidPortableReputation(format!(
                "unsupported portable negative event schema: {}",
                self.schema
            )));
        }
        validate_non_empty(&self.event_id, "eventId")
            .map_err(CredentialError::InvalidPortableReputation)?;
        validate_non_empty(&self.subject_key, "subjectKey")
            .map_err(CredentialError::InvalidPortableReputation)?;
        validate_non_empty(&self.issuer_operator_id, "issuerOperatorId")
            .map_err(CredentialError::InvalidPortableReputation)?;
        if self.published_at < self.observed_at {
            return Err(CredentialError::InvalidPortableReputation(
                "publishedAt must be greater than or equal to observedAt".to_string(),
            ));
        }
        if let Some(expires_at) = self.expires_at {
            if expires_at <= self.published_at {
                return Err(CredentialError::InvalidPortableReputation(
                    "expiresAt must be greater than publishedAt".to_string(),
                ));
            }
        }
        for (index, evidence_ref) in self.evidence_refs.iter().enumerate() {
            evidence_ref.validate(&format!("evidenceRefs[{index}]"))?;
        }
        Ok(())
    }
}

pub type SignedPortableNegativeEvent = SignedExportEnvelope<PortableNegativeEventArtifact>;

impl chio_core::receipt::lineage::SignedExportPayload for PortableNegativeEventArtifact {
    const SCHEMA_ID: &'static str = PORTABLE_NEGATIVE_EVENT_SCHEMA;
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PortableReputationSummaryIssueRequest {
    pub subject_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issued_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PortableNegativeEventIssueRequest {
    pub subject_key: String,
    pub kind: PortableNegativeEventKind,
    pub severity_ppm: Ppm,
    pub observed_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_refs: Vec<PortableNegativeEventEvidenceReference>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PortableReputationWeightingProfile {
    pub profile_id: String,
    /// Signer key ids whose artifacts are admitted; empty admits every
    /// signer the resolver enrolls.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub allowed_issuers: BTreeSet<KeyId>,
    /// Relative integer weight per signer key id; a signer without an entry
    /// weighs 1.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub issuer_weights: BTreeMap<KeyId, u32>,
    pub max_summary_age_secs: u64,
    pub max_event_age_secs: u64,
    pub reject_probationary: bool,
    pub negative_event_weight_ppm: Ppm,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocking_event_kinds: Vec<PortableNegativeEventKind>,
}

impl PortableReputationWeightingProfile {
    pub fn validate(&self) -> Result<(), CredentialError> {
        validate_non_empty(&self.profile_id, "profileId")
            .map_err(CredentialError::InvalidPortableReputation)?;
        if self.max_summary_age_secs == 0 {
            return Err(CredentialError::InvalidPortableReputation(
                "maxSummaryAgeSecs must be greater than zero".to_string(),
            ));
        }
        if self.max_event_age_secs == 0 {
            return Err(CredentialError::InvalidPortableReputation(
                "maxEventAgeSecs must be greater than zero".to_string(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PortableReputationEvaluationRequest {
    pub subject_key: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub summaries: Vec<SignedPortableReputationSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub negative_events: Vec<SignedPortableNegativeEvent>,
    pub weighting_profile: PortableReputationWeightingProfile,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evaluated_at: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PortableReputationFinding {
    pub code: PortableReputationFindingCode,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_operator_id: Option<String>,
    /// The signer key id, present once the signature verified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<KeyId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PortableReputationEvaluation {
    pub subject_key: String,
    pub evaluated_at: u64,
    pub accepted_summary_count: usize,
    pub rejected_summary_count: usize,
    pub accepted_negative_event_count: usize,
    pub rejected_negative_event_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub imported_positive_score_ppm: Option<Ppm>,
    pub negative_event_penalty_ppm: Ppm,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_score_ppm: Option<Ppm>,
    pub blocked: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<PortableReputationFinding>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PortableReputationSummaryArtifactContext {
    pub issuer_operator_name: Option<String>,
    pub effective_score_ppm: Ppm,
    pub probationary: bool,
    pub imported_signal_count: Option<usize>,
    pub accepted_imported_signal_count: Option<usize>,
    pub issued_at: u64,
}

pub fn build_portable_reputation_summary_artifact(
    issuer_operator_id: &str,
    request: &PortableReputationSummaryIssueRequest,
    scorecard: &LocalReputationScorecard,
    context: PortableReputationSummaryArtifactContext,
) -> Result<PortableReputationSummaryArtifact, CredentialError> {
    let PortableReputationSummaryArtifactContext {
        issuer_operator_name,
        effective_score_ppm,
        probationary,
        imported_signal_count,
        accepted_imported_signal_count,
        issued_at,
    } = context;
    validate_non_empty(issuer_operator_id, "issuerOperatorId")
        .map_err(CredentialError::InvalidPortableReputation)?;
    validate_non_empty(&request.subject_key, "subjectKey")
        .map_err(CredentialError::InvalidPortableReputation)?;
    let identity = serde_json::json!({
        "issuerOperatorId": issuer_operator_id,
        "subjectKey": request.subject_key,
        "issuedAt": issued_at,
        "window": {
            "since": request.since,
            "until": request.until.unwrap_or(issued_at),
        },
    });
    let summary_id = format!(
        "portable-reputation-{}",
        sha256_hex(&canonical_json_bytes(&identity).map_err(CredentialError::Core)?)
    );
    let artifact = PortableReputationSummaryArtifact {
        schema: PORTABLE_REPUTATION_SUMMARY_SCHEMA.to_string(),
        summary_id,
        subject_key: request.subject_key.clone(),
        issuer_operator_id: issuer_operator_id.to_string(),
        issuer_operator_name,
        issued_at,
        expires_at: request.expires_at,
        window: AttestationWindow {
            since: request.since,
            until: request.until.unwrap_or(issued_at),
        },
        probationary,
        effective_score_ppm,
        scorecard: scorecard.clone(),
        imported_signal_count,
        accepted_imported_signal_count,
        note: request.note.clone(),
    };
    artifact.validate()?;
    Ok(artifact)
}

pub fn build_portable_negative_event_artifact(
    issuer_operator_id: &str,
    issuer_operator_name: Option<String>,
    request: &PortableNegativeEventIssueRequest,
    issued_at: u64,
) -> Result<PortableNegativeEventArtifact, CredentialError> {
    validate_non_empty(issuer_operator_id, "issuerOperatorId")
        .map_err(CredentialError::InvalidPortableReputation)?;
    validate_non_empty(&request.subject_key, "subjectKey")
        .map_err(CredentialError::InvalidPortableReputation)?;
    let published_at = request.published_at.unwrap_or(issued_at);
    let identity = serde_json::json!({
        "issuerOperatorId": issuer_operator_id,
        "subjectKey": request.subject_key,
        "kind": request.kind,
        "observedAt": request.observed_at,
        "publishedAt": published_at,
        "severityPpm": request.severity_ppm,
    });
    let event_id = format!(
        "portable-negative-event-{}",
        sha256_hex(&canonical_json_bytes(&identity).map_err(CredentialError::Core)?)
    );
    let artifact = PortableNegativeEventArtifact {
        schema: PORTABLE_NEGATIVE_EVENT_SCHEMA.to_string(),
        event_id,
        subject_key: request.subject_key.clone(),
        issuer_operator_id: issuer_operator_id.to_string(),
        issuer_operator_name,
        kind: request.kind,
        severity_ppm: request.severity_ppm,
        observed_at: request.observed_at,
        published_at,
        expires_at: request.expires_at,
        evidence_refs: request.evidence_refs.clone(),
        note: request.note.clone(),
    };
    artifact.validate()?;
    Ok(artifact)
}

/// Evaluate imported portable reputation. Each summary and negative event
/// verifies under the key `keys` enrolls for the `TrustServiceAttestation`
/// role with the envelope's signer id. The allow list, the weights and the
/// one-summary-per-issuer rule are keyed by that verified signer id, never by
/// the `issuerOperatorId` the signer writes; an artifact seen twice (same
/// `SignedBodyRef`) counts once.
pub fn evaluate_portable_reputation(
    request: &PortableReputationEvaluationRequest,
    keys: &dyn RoleKeyResolver,
    evaluated_at: u64,
) -> Result<PortableReputationEvaluation, CredentialError> {
    validate_non_empty(&request.subject_key, "subjectKey")
        .map_err(CredentialError::InvalidPortableReputation)?;
    request.weighting_profile.validate()?;

    let mut findings = Vec::new();
    let mut accepted_summary_count = 0usize;
    let mut rejected_summary_count = 0usize;
    let mut accepted_negative_event_count = 0usize;
    let mut rejected_negative_event_count = 0usize;
    // Integer accumulators: score ppm times weight, the weight total, and
    // severity ppm times event weight ppm times issuer weight (ppm squared).
    let overflow = || {
        CredentialError::InvalidPortableReputation(
            "portable reputation weighting overflowed".to_string(),
        )
    };
    let mut weighted_score_total: u128 = 0;
    let mut weight_total: u128 = 0;
    let mut negative_event_penalty_total: u128 = 0;
    let mut blocked = false;
    let mut accepted_issuers: BTreeSet<KeyId> = BTreeSet::new();
    let mut seen_artifacts: BTreeSet<SignedBodyRef> = BTreeSet::new();

    for summary in &request.summaries {
        let issuer = Some(summary.body.issuer_operator_id.clone());
        let reference = Some(summary.body.summary_id.clone());
        let verified = match summary.clone().verify(keys) {
            Ok(verified) => verified,
            Err(error) => {
                rejected_summary_count += 1;
                findings.push(PortableReputationFinding {
                    code: PortableReputationFindingCode::SummaryUnverifiable,
                    message: format!("portable reputation summary did not verify: {error}"),
                    issuer_operator_id: issuer,
                    signer: None,
                    reference_id: reference,
                });
                continue;
            }
        };
        let signer = *verified.signer();
        if !seen_artifacts.insert(verified.body_ref()) {
            rejected_summary_count += 1;
            findings.push(PortableReputationFinding {
                code: PortableReputationFindingCode::DuplicateArtifact,
                message: "portable reputation summary appears more than once".to_string(),
                issuer_operator_id: issuer,
                signer: Some(signer),
                reference_id: reference,
            });
            continue;
        }
        if let Err(error) = summary.body.validate() {
            rejected_summary_count += 1;
            findings.push(PortableReputationFinding {
                code: PortableReputationFindingCode::SummaryUnverifiable,
                message: error.to_string(),
                issuer_operator_id: issuer,
                signer: Some(signer),
                reference_id: reference,
            });
            continue;
        }
        if summary.body.subject_key != request.subject_key {
            rejected_summary_count += 1;
            findings.push(PortableReputationFinding {
                code: PortableReputationFindingCode::SubjectMismatch,
                message: "portable reputation summary subject does not match evaluation subject"
                    .to_string(),
                issuer_operator_id: issuer,
                signer: Some(signer),
                reference_id: reference,
            });
            continue;
        }
        if summary.body.issued_at > evaluated_at {
            rejected_summary_count += 1;
            findings.push(PortableReputationFinding {
                code: PortableReputationFindingCode::SummaryUnverifiable,
                message: "portable reputation summary is issued in the future".to_string(),
                issuer_operator_id: issuer,
                signer: Some(signer),
                reference_id: reference,
            });
            continue;
        }
        if summary
            .body
            .expires_at
            .is_some_and(|expires_at| expires_at <= evaluated_at)
        {
            rejected_summary_count += 1;
            findings.push(PortableReputationFinding {
                code: PortableReputationFindingCode::SummaryExpired,
                message: "portable reputation summary has expired".to_string(),
                issuer_operator_id: issuer,
                signer: Some(signer),
                reference_id: reference,
            });
            continue;
        }
        if evaluated_at.saturating_sub(summary.body.issued_at)
            > request.weighting_profile.max_summary_age_secs
        {
            rejected_summary_count += 1;
            findings.push(PortableReputationFinding {
                code: PortableReputationFindingCode::SummaryStale,
                message: "portable reputation summary is older than the local freshness window"
                    .to_string(),
                issuer_operator_id: issuer,
                signer: Some(signer),
                reference_id: reference,
            });
            continue;
        }
        if !request.weighting_profile.allowed_issuers.is_empty()
            && !request.weighting_profile.allowed_issuers.contains(&signer)
        {
            rejected_summary_count += 1;
            findings.push(PortableReputationFinding {
                code: PortableReputationFindingCode::IssuerNotAllowed,
                message: "portable reputation summary issuer is not allowed by the local weighting profile".to_string(),
                issuer_operator_id: issuer,
                signer: Some(signer),
                reference_id: reference,
            });
            continue;
        }
        if request.weighting_profile.reject_probationary && summary.body.probationary {
            rejected_summary_count += 1;
            findings.push(PortableReputationFinding {
                code: PortableReputationFindingCode::ProbationaryRejected,
                message:
                    "portable reputation summary is probationary under the local weighting profile"
                        .to_string(),
                issuer_operator_id: issuer,
                signer: Some(signer),
                reference_id: reference,
            });
            continue;
        }
        if !accepted_issuers.insert(signer) {
            rejected_summary_count += 1;
            findings.push(PortableReputationFinding {
                code: PortableReputationFindingCode::DuplicateIssuer,
                message:
                    "portable reputation summary set contains multiple accepted summaries from the same issuer".to_string(),
                issuer_operator_id: issuer,
                signer: Some(signer),
                reference_id: reference,
            });
            continue;
        }
        let issuer_weight = request
            .weighting_profile
            .issuer_weights
            .get(&signer)
            .copied()
            .unwrap_or(1);
        weighted_score_total = weighted_score_total
            .checked_add(
                u128::from(summary.body.effective_score_ppm.get()) * u128::from(issuer_weight),
            )
            .ok_or_else(overflow)?;
        weight_total = weight_total
            .checked_add(u128::from(issuer_weight))
            .ok_or_else(overflow)?;
        accepted_summary_count += 1;
    }

    for event in &request.negative_events {
        let issuer = Some(event.body.issuer_operator_id.clone());
        let reference = Some(event.body.event_id.clone());
        let verified = match event.clone().verify(keys) {
            Ok(verified) => verified,
            Err(error) => {
                rejected_negative_event_count += 1;
                findings.push(PortableReputationFinding {
                    code: PortableReputationFindingCode::NegativeEventUnverifiable,
                    message: format!("portable negative event did not verify: {error}"),
                    issuer_operator_id: issuer,
                    signer: None,
                    reference_id: reference,
                });
                continue;
            }
        };
        let signer = *verified.signer();
        if !seen_artifacts.insert(verified.body_ref()) {
            rejected_negative_event_count += 1;
            findings.push(PortableReputationFinding {
                code: PortableReputationFindingCode::DuplicateArtifact,
                message: "portable negative event appears more than once".to_string(),
                issuer_operator_id: issuer,
                signer: Some(signer),
                reference_id: reference,
            });
            continue;
        }
        if let Err(error) = event.body.validate() {
            rejected_negative_event_count += 1;
            findings.push(PortableReputationFinding {
                code: PortableReputationFindingCode::NegativeEventUnverifiable,
                message: error.to_string(),
                issuer_operator_id: issuer,
                signer: Some(signer),
                reference_id: reference,
            });
            continue;
        }
        if event.body.subject_key != request.subject_key {
            rejected_negative_event_count += 1;
            findings.push(PortableReputationFinding {
                code: PortableReputationFindingCode::SubjectMismatch,
                message: "portable negative event subject does not match evaluation subject"
                    .to_string(),
                issuer_operator_id: issuer,
                signer: Some(signer),
                reference_id: reference,
            });
            continue;
        }
        if event.body.published_at > evaluated_at {
            rejected_negative_event_count += 1;
            findings.push(PortableReputationFinding {
                code: PortableReputationFindingCode::NegativeEventUnverifiable,
                message: "portable negative event is published in the future".to_string(),
                issuer_operator_id: issuer,
                signer: Some(signer),
                reference_id: reference,
            });
            continue;
        }
        if event
            .body
            .expires_at
            .is_some_and(|expires_at| expires_at <= evaluated_at)
        {
            rejected_negative_event_count += 1;
            findings.push(PortableReputationFinding {
                code: PortableReputationFindingCode::NegativeEventExpired,
                message: "portable negative event has expired".to_string(),
                issuer_operator_id: issuer,
                signer: Some(signer),
                reference_id: reference,
            });
            continue;
        }
        if evaluated_at.saturating_sub(event.body.published_at)
            > request.weighting_profile.max_event_age_secs
        {
            rejected_negative_event_count += 1;
            findings.push(PortableReputationFinding {
                code: PortableReputationFindingCode::NegativeEventStale,
                message: "portable negative event is older than the local freshness window"
                    .to_string(),
                issuer_operator_id: issuer,
                signer: Some(signer),
                reference_id: reference,
            });
            continue;
        }
        if !request.weighting_profile.allowed_issuers.is_empty()
            && !request.weighting_profile.allowed_issuers.contains(&signer)
        {
            rejected_negative_event_count += 1;
            findings.push(PortableReputationFinding {
                code: PortableReputationFindingCode::IssuerNotAllowed,
                message:
                    "portable negative event issuer is not allowed by the local weighting profile"
                        .to_string(),
                issuer_operator_id: issuer,
                signer: Some(signer),
                reference_id: reference,
            });
            continue;
        }
        let issuer_weight = request
            .weighting_profile
            .issuer_weights
            .get(&signer)
            .copied()
            .unwrap_or(1);
        negative_event_penalty_total = negative_event_penalty_total
            .checked_add(
                u128::from(event.body.severity_ppm.get())
                    * u128::from(request.weighting_profile.negative_event_weight_ppm.get())
                    * u128::from(issuer_weight),
            )
            .ok_or_else(overflow)?;
        accepted_negative_event_count += 1;
        if request
            .weighting_profile
            .blocking_event_kinds
            .contains(&event.body.kind)
        {
            blocked = true;
            findings.push(PortableReputationFinding {
                code: PortableReputationFindingCode::BlockingNegativeEvent,
                message: "portable negative event kind is locally configured as blocking"
                    .to_string(),
                issuer_operator_id: issuer,
                signer: Some(signer),
                reference_id: reference,
            });
        }
    }

    let negative_event_penalty_ppm =
        ppm_quotient(negative_event_penalty_total, u128::from(Ppm::MAX))?;
    let imported_positive_score_ppm = if weight_total > 0 {
        Some(ppm_quotient(weighted_score_total, weight_total)?)
    } else {
        None
    };
    let effective_score_ppm = imported_positive_score_ppm.map(|score| {
        if blocked {
            Ppm::ZERO
        } else {
            score.saturating_sub(negative_event_penalty_ppm)
        }
    });

    Ok(PortableReputationEvaluation {
        subject_key: request.subject_key.clone(),
        evaluated_at,
        accepted_summary_count,
        rejected_summary_count,
        accepted_negative_event_count,
        rejected_negative_event_count,
        imported_positive_score_ppm,
        negative_event_penalty_ppm,
        effective_score_ppm,
        blocked,
        findings,
    })
}

#[cfg(test)]
mod portable_reputation_tests {
    use super::*;
    use chio_core::Keypair;

    fn trust_service_signer(key: &Keypair) -> RoleSigner {
        RoleSigner::new(
            AuthorityRole::TrustServiceAttestation,
            std::sync::Arc::new(key.clone()),
        )
    }

    fn trust_service_keys(key: &Keypair) -> chio_core::crypto::DisjointRoleKeys {
        chio_core::crypto::DisjointRoleKeys::from_pins([(
            AuthorityRole::TrustServiceAttestation,
            key.public_key(),
        )])
        .expect("pins")
    }
    use chio_reputation::{
        BoundaryPressureMetrics, DelegationHygieneMetrics, HistoryDepthMetrics,
        IncidentCorrelationMetrics, LeastPrivilegeMetrics, ReliabilityMetrics,
        ResourceStewardshipMetrics, SpecializationMetrics,
    };

    fn ppm(value: u32) -> Ppm {
        Ppm::new(value).unwrap_or_else(|error| panic!("{error}"))
    }

    #[test]
    fn portable_severity_is_integer_ppm() {
        let event = build_portable_negative_event_artifact(
            "https://issuer.example",
            None,
            &PortableNegativeEventIssueRequest {
                subject_key: "subject".to_string(),
                kind: PortableNegativeEventKind::PolicyViolation,
                severity_ppm: ppm(400_000),
                observed_at: 1_700_000_000,
                published_at: None,
                expires_at: None,
                evidence_refs: Vec::new(),
                note: None,
            },
            1_700_000_010,
        )
        .unwrap_or_else(|error| panic!("{error}"));
        let encoded = serde_json::to_value(&event).unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(encoded["severityPpm"], serde_json::json!(400_000));
        assert!(encoded.get("severity").is_none());
        for severity in [serde_json::json!(0.4), serde_json::json!(1_000_001)] {
            let mut tampered = encoded.clone();
            tampered["severityPpm"] = severity.clone();
            assert!(
                serde_json::from_value::<PortableNegativeEventArtifact>(tampered).is_err(),
                "severityPpm {severity} must be refused"
            );
        }
    }

    fn scorecard(subject_key: &str, composite: Ppm) -> LocalReputationScorecard {
        LocalReputationScorecard {
            subject_key: subject_key.to_string(),
            computed_at: 1_700_000_100,
            boundary_pressure: BoundaryPressureMetrics {
                deny_ratio: MetricValue::Known(ppm(100_000)),
                policies_observed: 4,
                receipts_observed: 8,
            },
            resource_stewardship: ResourceStewardshipMetrics {
                average_utilization: MetricValue::Known(ppm(800_000)),
                fit_score: MetricValue::Known(ppm(900_000)),
                capped_grants_observed: 3,
            },
            least_privilege: LeastPrivilegeMetrics {
                score: MetricValue::Known(ppm(900_000)),
                capabilities_observed: 6,
            },
            history_depth: HistoryDepthMetrics {
                score: MetricValue::Known(ppm(800_000)),
                receipt_count: 8,
                active_days: 4,
                first_seen: Some(1_700_000_000),
                last_seen: Some(1_700_000_100),
                span_days: 4,
                activity_ratio: MetricValue::Known(ppm(750_000)),
            },
            specialization: SpecializationMetrics {
                score: MetricValue::Known(ppm(700_000)),
                distinct_tools: 2,
            },
            delegation_hygiene: DelegationHygieneMetrics {
                score: MetricValue::Known(ppm(800_000)),
                delegations_observed: 2,
                scope_reduction_rate: MetricValue::Known(ppm(800_000)),
                ttl_reduction_rate: MetricValue::Known(ppm(800_000)),
                budget_reduction_rate: MetricValue::Known(ppm(800_000)),
            },
            reliability: ReliabilityMetrics {
                score: MetricValue::Known(ppm(900_000)),
                completion_rate: MetricValue::Known(ppm(950_000)),
                cancellation_rate: MetricValue::Known(ppm(20_000)),
                incompletion_rate: MetricValue::Known(ppm(30_000)),
                receipts_observed: 8,
            },
            incident_correlation: IncidentCorrelationMetrics {
                score: MetricValue::Known(ppm(900_000)),
                incidents_observed: Some(0),
            },
            composite_score: MetricValue::Known(composite),
            effective_weight_sum_ppm: ppm(1_000_000),
        }
    }

    #[test]
    fn portable_reputation_evaluation_applies_weighting_and_negative_events() {
        let issuer_key = Keypair::from_seed(&[71; 32]);
        let issuer = trust_service_signer(&issuer_key);
        let keys = trust_service_keys(&issuer_key);
        let subject_key = Keypair::from_seed(&[72; 32]).public_key().id().to_string();
        let summary = SignedPortableReputationSummary::sign(
            build_portable_reputation_summary_artifact(
                "https://issuer.example",
                &PortableReputationSummaryIssueRequest {
                    subject_key: subject_key.clone(),
                    since: Some(1_700_000_000),
                    until: Some(1_700_000_100),
                    issued_at: Some(1_700_000_100),
                    expires_at: Some(1_700_000_500),
                    note: None,
                },
                &scorecard(&subject_key, ppm(800_000)),
                PortableReputationSummaryArtifactContext {
                    issuer_operator_name: None,
                    effective_score_ppm: ppm(800_000),
                    probationary: false,
                    imported_signal_count: Some(0),
                    accepted_imported_signal_count: Some(0),
                    issued_at: 1_700_000_100,
                },
            )
            .expect("build summary"),
            &issuer,
        )
        .expect("sign summary");
        let event = SignedPortableNegativeEvent::sign(
            build_portable_negative_event_artifact(
                "https://issuer.example",
                None,
                &PortableNegativeEventIssueRequest {
                    subject_key: subject_key.clone(),
                    kind: PortableNegativeEventKind::PolicyViolation,
                    severity_ppm: ppm(400_000),
                    observed_at: 1_700_000_090,
                    published_at: Some(1_700_000_100),
                    expires_at: Some(1_700_000_600),
                    evidence_refs: vec![PortableNegativeEventEvidenceReference {
                        kind: PortableNegativeEventEvidenceKind::External,
                        reference_id: "case-1".to_string(),
                        uri: Some("https://issuer.example/cases/1".to_string()),
                        sha256: None,
                    }],
                    note: None,
                },
                1_700_000_100,
            )
            .expect("build event"),
            &issuer,
        )
        .expect("sign event");

        let evaluation = evaluate_portable_reputation(
            &PortableReputationEvaluationRequest {
                subject_key: subject_key.clone(),
                summaries: vec![summary],
                negative_events: vec![event],
                weighting_profile: PortableReputationWeightingProfile {
                    profile_id: "profile-1".to_string(),
                    allowed_issuers: BTreeSet::from([issuer_key.public_key().id()]),
                    issuer_weights: BTreeMap::from([(issuer_key.public_key().id(), 3)]),
                    max_summary_age_secs: 3600,
                    max_event_age_secs: 3600,
                    reject_probationary: false,
                    negative_event_weight_ppm: ppm(500_000),
                    blocking_event_kinds: Vec::new(),
                },
                evaluated_at: Some(1_700_000_120),
            },
            &keys,
            1_700_000_120,
        )
        .expect("evaluate");

        assert_eq!(evaluation.accepted_summary_count, 1);
        assert_eq!(evaluation.accepted_negative_event_count, 1);
        assert_eq!(evaluation.rejected_summary_count, 0);
        assert_eq!(evaluation.rejected_negative_event_count, 0);
        // One issuer of weight 3: the positive score is its own; the penalty
        // is severity 0.4 times event weight 0.5 times issuer weight 3.
        assert_eq!(evaluation.imported_positive_score_ppm, Some(ppm(800_000)));
        assert_eq!(evaluation.negative_event_penalty_ppm, ppm(600_000));
        assert_eq!(evaluation.effective_score_ppm, Some(ppm(200_000)));
        assert!(!evaluation.blocked);
    }

    #[test]
    fn portable_reputation_evaluation_rejects_duplicate_or_disallowed_issuers() {
        let issuer_key = Keypair::from_seed(&[71; 32]);
        let issuer = trust_service_signer(&issuer_key);
        let keys = trust_service_keys(&issuer_key);
        let subject_key = Keypair::from_seed(&[72; 32]).public_key().id().to_string();
        let summary = SignedPortableReputationSummary::sign(
            build_portable_reputation_summary_artifact(
                "https://issuer.example",
                &PortableReputationSummaryIssueRequest {
                    subject_key: subject_key.clone(),
                    since: None,
                    until: Some(1_700_000_100),
                    issued_at: Some(1_700_000_100),
                    expires_at: Some(1_700_000_500),
                    note: None,
                },
                &scorecard(&subject_key, ppm(700_000)),
                PortableReputationSummaryArtifactContext {
                    issuer_operator_name: None,
                    effective_score_ppm: ppm(700_000),
                    probationary: true,
                    imported_signal_count: Some(0),
                    accepted_imported_signal_count: Some(0),
                    issued_at: 1_700_000_100,
                },
            )
            .expect("build summary"),
            &issuer,
        )
        .expect("sign summary");

        let evaluation = evaluate_portable_reputation(
            &PortableReputationEvaluationRequest {
                subject_key,
                summaries: vec![summary.clone(), summary],
                negative_events: Vec::new(),
                weighting_profile: PortableReputationWeightingProfile {
                    profile_id: "profile-2".to_string(),
                    allowed_issuers: BTreeSet::from([Keypair::from_seed(&[73; 32])
                        .public_key()
                        .id()]),
                    issuer_weights: BTreeMap::new(),
                    max_summary_age_secs: 3600,
                    max_event_age_secs: 3600,
                    reject_probationary: true,
                    negative_event_weight_ppm: ppm(500_000),
                    blocking_event_kinds: Vec::new(),
                },
                evaluated_at: Some(1_700_000_120),
            },
            &keys,
            1_700_000_120,
        )
        .expect("evaluate");

        assert_eq!(evaluation.accepted_summary_count, 0);
        assert_eq!(evaluation.rejected_summary_count, 2);
        assert_eq!(evaluation.effective_score_ppm, None);
        let codes = evaluation
            .findings
            .iter()
            .map(|finding| finding.code)
            .collect::<Vec<_>>();
        assert_eq!(
            codes,
            vec![
                PortableReputationFindingCode::IssuerNotAllowed,
                PortableReputationFindingCode::DuplicateArtifact,
            ]
        );
    }

    #[test]
    fn signed_portable_reputation_summary_survives_json_roundtrip() {
        let issuer_key = Keypair::from_seed(&[71; 32]);
        let issuer = trust_service_signer(&issuer_key);
        let keys = trust_service_keys(&issuer_key);
        let subject_key = Keypair::from_seed(&[72; 32]).public_key().id().to_string();
        let summary = SignedPortableReputationSummary::sign(
            build_portable_reputation_summary_artifact(
                "https://issuer.example",
                &PortableReputationSummaryIssueRequest {
                    subject_key: subject_key.clone(),
                    since: Some(1_700_000_000),
                    until: Some(1_700_000_100),
                    issued_at: Some(1_700_000_100),
                    expires_at: Some(1_700_000_500),
                    note: None,
                },
                &scorecard(&subject_key, ppm(800_000)),
                PortableReputationSummaryArtifactContext {
                    issuer_operator_name: None,
                    effective_score_ppm: ppm(800_000),
                    probationary: false,
                    imported_signal_count: Some(1),
                    accepted_imported_signal_count: Some(1),
                    issued_at: 1_700_000_100,
                },
            )
            .expect("build summary"),
            &issuer,
        )
        .expect("sign summary");

        let encoded = serde_json::to_string(&summary).expect("serialize summary");
        let decoded: SignedPortableReputationSummary =
            serde_json::from_str(&encoded).expect("deserialize summary");
        decoded.verify(&keys).expect("verify decoded summary");
    }

    #[test]
    fn portable_summary_claiming_another_issuer_id_is_keyed_by_its_signer() {
        let issuer_key = Keypair::from_seed(&[71; 32]);
        let other_key = Keypair::from_seed(&[74; 32]);
        let subject_key = Keypair::from_seed(&[72; 32]).public_key().id().to_string();
        let summary_from = |key: &Keypair, claimed_issuer: &str, score: Ppm| {
            SignedPortableReputationSummary::sign(
                build_portable_reputation_summary_artifact(
                    claimed_issuer,
                    &PortableReputationSummaryIssueRequest {
                        subject_key: subject_key.clone(),
                        since: None,
                        until: Some(1_700_000_100),
                        issued_at: Some(1_700_000_100),
                        expires_at: Some(1_700_000_500),
                        note: None,
                    },
                    &scorecard(&subject_key, score),
                    PortableReputationSummaryArtifactContext {
                        issuer_operator_name: None,
                        effective_score_ppm: score,
                        probationary: false,
                        imported_signal_count: None,
                        accepted_imported_signal_count: None,
                        issued_at: 1_700_000_100,
                    },
                )
                .expect("build summary"),
                &trust_service_signer(key),
            )
            .expect("sign summary")
        };
        // The other signer writes the trusted issuer's operator id.
        let genuine = summary_from(&issuer_key, "https://issuer.example", ppm(900_000));
        let impostor = summary_from(&other_key, "https://issuer.example", ppm(100_000));
        let keys = chio_core::crypto::DisjointRoleKeys::from_pins([
            (
                AuthorityRole::TrustServiceAttestation,
                issuer_key.public_key(),
            ),
            (
                AuthorityRole::TrustServiceAttestation,
                other_key.public_key(),
            ),
        ])
        .expect("pins");

        let evaluation = evaluate_portable_reputation(
            &PortableReputationEvaluationRequest {
                subject_key: subject_key.clone(),
                summaries: vec![impostor, genuine],
                negative_events: Vec::new(),
                weighting_profile: PortableReputationWeightingProfile {
                    profile_id: "profile-3".to_string(),
                    allowed_issuers: BTreeSet::from([issuer_key.public_key().id()]),
                    issuer_weights: BTreeMap::new(),
                    max_summary_age_secs: 3600,
                    max_event_age_secs: 3600,
                    reject_probationary: false,
                    negative_event_weight_ppm: ppm(500_000),
                    blocking_event_kinds: Vec::new(),
                },
                evaluated_at: Some(1_700_000_120),
            },
            &keys,
            1_700_000_120,
        )
        .expect("evaluate");

        assert_eq!(evaluation.accepted_summary_count, 1);
        assert_eq!(evaluation.rejected_summary_count, 1);
        assert_eq!(
            evaluation.findings[0].code,
            PortableReputationFindingCode::IssuerNotAllowed
        );
        assert_eq!(
            evaluation.findings[0].signer,
            Some(other_key.public_key().id())
        );
        assert_eq!(evaluation.imported_positive_score_ppm, Some(ppm(900_000)));

        // An unpinned signer is unverifiable, whatever issuer id it claims.
        let unpinned = evaluate_portable_reputation(
            &PortableReputationEvaluationRequest {
                subject_key: subject_key.clone(),
                summaries: vec![summary_from(&issuer_key, "https://issuer.example", ppm(900_000))],
                negative_events: Vec::new(),
                weighting_profile: PortableReputationWeightingProfile {
                    profile_id: "profile-4".to_string(),
                    allowed_issuers: BTreeSet::new(),
                    issuer_weights: BTreeMap::new(),
                    max_summary_age_secs: 3600,
                    max_event_age_secs: 3600,
                    reject_probationary: false,
                    negative_event_weight_ppm: ppm(500_000),
                    blocking_event_kinds: Vec::new(),
                },
                evaluated_at: Some(1_700_000_120),
            },
            &trust_service_keys(&other_key),
            1_700_000_120,
        )
        .expect("evaluate");
        assert_eq!(unpinned.accepted_summary_count, 0);
        assert_eq!(
            unpinned.findings[0].code,
            PortableReputationFindingCode::SummaryUnverifiable
        );
    }
}
