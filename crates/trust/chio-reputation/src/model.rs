#[derive(Debug, thiserror::Error)]
pub enum ReputationError {
    #[error("failed to decode capability scope json: {0}")]
    InvalidScopeJson(#[from] chio_core::canonical::UntrustedJsonError),
    #[error("repeated receipt public key ID {0}")]
    DuplicateKernelKey(KeyId),
}

/// Normalized local view of a persisted capability-lineage snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityLineageRecord {
    pub capability_id: String,
    pub subject_key: String,
    pub issuer_key: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub scope: ChioScope,
    pub delegation_depth: u64,
    pub parent_capability_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CapabilityLineageScopeJsonInput<'a> {
    pub capability_id: String,
    pub subject_key: String,
    pub issuer_key: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub scope_json: &'a str,
    pub delegation_depth: u64,
    pub parent_capability_id: Option<String>,
}

/// Normalized local view of per-grant budget usage.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BudgetUsageRecord {
    pub capability_id: String,
    pub grant_index: u32,
    pub invocation_count: u32,
    pub updated_at: i64,
    pub total_cost_charged: u64,
}

/// Optional external incident data. `None` at the corpus level means the
/// incident metric is unavailable, not zero.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IncidentRecord {
    pub timestamp: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LocalReputationCorpus {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub receipts: Vec<ChioReceipt>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<CapabilityLineageRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub budget_usage: Vec<BudgetUsageRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incident_reports: Option<Vec<IncidentRecord>>,
}

/// A fraction in `[0, 1]` as integer parts per million: `0..=1_000_000`.
///
/// Signed and hashed bodies carry scores, rates and thresholds in this form
/// so no float enters canonical bytes. It serializes as a bare integer, and
/// decoding a value above [`Ppm::MAX`] (or any non-integer) is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub struct Ppm(u32);

/// A parts-per-million value above [`Ppm::MAX`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("parts-per-million value {0} exceeds 1000000")]
pub struct PpmOutOfRange(pub u32);

impl Ppm {
    /// The largest value, one whole.
    pub const MAX: u32 = 1_000_000;
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(Self::MAX);

    /// `value` parts per million; refused above [`Ppm::MAX`].
    pub const fn new(value: u32) -> Result<Self, PpmOutOfRange> {
        if value > Self::MAX {
            Err(PpmOutOfRange(value))
        } else {
            Ok(Self(value))
        }
    }

    /// A literal value for a `const` item, so an out-of-range literal fails
    /// the build rather than a run. Use [`Ppm::new`] for any runtime value.
    #[must_use]
    pub const fn from_const(value: u32) -> Self {
        assert!(value <= Self::MAX, "parts-per-million literal exceeds 1000000");
        Self(value)
    }

    /// The integer parts per million.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }

    /// The nearest value to a locally computed fraction, clamped to
    /// `[0, 1]`. `None` for NaN or an infinity, so a broken computation
    /// never becomes a score.
    #[must_use]
    pub fn from_fraction(value: f64) -> Option<Self> {
        if !value.is_finite() {
            return None;
        }
        let scaled = (value.clamp(0.0, 1.0) * f64::from(Self::MAX)).round();
        // `scaled` is finite and within `0..=MAX` after the clamp.
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let value = scaled as u32;
        Some(Self(value.min(Self::MAX)))
    }

    /// The value as a fraction, for local weighting only. The result never
    /// enters a signed or hashed body.
    #[must_use]
    pub fn fraction(self) -> f64 {
        f64::from(self.0) / f64::from(Self::MAX)
    }

    /// `self * other`, rounded half up.
    #[must_use]
    pub fn scale(self, other: Self) -> Self {
        let product = u64::from(self.0) * u64::from(other.0);
        let max = u64::from(Self::MAX);
        let rounded = (product + max / 2) / max;
        // Both factors are at most MAX, so `rounded <= MAX`.
        Self(u32::try_from(rounded).unwrap_or(Self::MAX))
    }

    /// `self - other`, floored at zero.
    #[must_use]
    pub const fn saturating_sub(self, other: Self) -> Self {
        Self(self.0.saturating_sub(other.0))
    }
}

impl TryFrom<u32> for Ppm {
    type Error = PpmOutOfRange;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<Ppm> for u32 {
    fn from(value: Ppm) -> Self {
        value.0
    }
}

impl std::fmt::Display for Ppm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}ppm", self.0)
    }
}

/// A metric that is either known, as parts per million, or unknown.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "state", content = "value_ppm", rename_all = "snake_case")]
pub enum MetricValue {
    Known(Ppm),
    Unknown,
}

impl MetricValue {
    /// A locally computed fraction; NaN or an infinity is unknown.
    fn known(value: f64) -> Self {
        Ppm::from_fraction(value).map_or(Self::Unknown, Self::Known)
    }

    #[must_use]
    pub fn as_option(self) -> Option<Ppm> {
        match self {
            Self::Known(value) => Some(value),
            Self::Unknown => None,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub struct ReputationWeights {
    pub boundary_pressure: f64,
    pub resource_stewardship: f64,
    pub least_privilege: f64,
    pub history_depth: f64,
    pub tool_diversity: f64,
    pub delegation_hygiene: f64,
    pub reliability: f64,
    pub incident_correlation: f64,
}

impl Default for ReputationWeights {
    fn default() -> Self {
        Self {
            boundary_pressure: 0.20,
            resource_stewardship: 0.10,
            least_privilege: 0.15,
            history_depth: 0.10,
            tool_diversity: 0.05,
            delegation_hygiene: 0.15,
            reliability: 0.15,
            incident_correlation: 0.10,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ReputationConfig {
    pub weights: ReputationWeights,
    pub target_utilization: f64,
    pub diversity_cap: f64,
    pub temporal_decay_half_life_days: u32,
    pub history_receipt_target: u64,
    pub history_day_target: u64,
    pub incident_penalty: f64,
    #[serde(default)]
    pub trusted_kernel_keys: TrustedKernelKeys,
}

/// Receipt authorities enrolled by the host, serialized as a list of
/// `pk1.` public keys. Each index entry comes from the public key itself.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(try_from = "Vec<PublicKey>")]
pub struct TrustedKernelKeys(BTreeMap<KeyId, PublicKey>);

impl TrustedKernelKeys {
    /// Validate the entire host policy before exposing it to scoring.
    /// Repeated IDs reject the policy. An empty policy admits no receipts.
    pub fn new(keys: impl IntoIterator<Item = PublicKey>) -> Result<Self, ReputationError> {
        let mut pins = BTreeMap::new();
        for key in keys {
            let id = key.id();
            if pins.insert(id, key).is_some() {
                return Err(ReputationError::DuplicateKernelKey(id));
            }
        }
        Ok(Self(pins))
    }

    /// Whether the host has enrolled no receipt keys.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Number of distinct receipt keys.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the host enrolled this ID for Receipt.
    #[must_use]
    pub fn contains(&self, id: &KeyId) -> bool {
        self.0.contains_key(id)
    }

    /// Iterate over the host's keys in ID order.
    pub fn iter(&self) -> impl Iterator<Item = &PublicKey> {
        self.0.values()
    }
}

impl TryFrom<Vec<PublicKey>> for TrustedKernelKeys {
    type Error = ReputationError;

    fn try_from(keys: Vec<PublicKey>) -> Result<Self, Self::Error> {
        Self::new(keys)
    }
}

impl Serialize for TrustedKernelKeys {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.iter())
    }
}

impl RoleKeyResolver for TrustedKernelKeys {
    fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey> {
        if role != AuthorityRole::Receipt {
            return None;
        }
        self.0.get(id).cloned()
    }
}

impl Default for ReputationConfig {
    /// Fail-closed default. The empty `trusted_kernel_keys` set will cause
    /// every receipt to fail integrity validation, which yields zero / unknown
    /// scores. Callers MUST populate trusted kernel keys via
    /// [`ReputationConfig::with_trusted_kernel_keys`] before scoring or the
    /// caller's reputation history will be silently filtered out. A
    /// `tracing::warn!` is emitted the first time integrity is checked with an
    /// empty trust set to surface the misconfiguration.
    fn default() -> Self {
        Self {
            weights: ReputationWeights::default(),
            target_utilization: 0.75,
            diversity_cap: 1.0,
            temporal_decay_half_life_days: 30,
            history_receipt_target: DEFAULT_HISTORY_RECEIPT_TARGET,
            history_day_target: DEFAULT_HISTORY_DAY_TARGET,
            incident_penalty: DEFAULT_INCIDENT_PENALTY,
            trusted_kernel_keys: TrustedKernelKeys::default(),
        }
    }
}

impl ReputationConfig {
    /// Replace all receipt authorities with the supplied host keys.
    /// Repeated IDs are an error. An empty set disables receipt scoring.
    pub fn with_trusted_kernel_keys(
        mut self,
        trusted_kernel_keys: impl IntoIterator<Item = PublicKey>,
    ) -> Result<Self, ReputationError> {
        self.trusted_kernel_keys = TrustedKernelKeys::new(trusted_kernel_keys)?;
        Ok(self)
    }

    /// Returns true when at least one receipt key is pinned.
    #[must_use]
    pub fn has_trusted_kernel_keys(&self) -> bool {
        !self.trusted_kernel_keys.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BoundaryPressureMetrics {
    pub deny_ratio: MetricValue,
    pub policies_observed: usize,
    pub receipts_observed: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ResourceStewardshipMetrics {
    pub average_utilization: MetricValue,
    pub fit_score: MetricValue,
    pub capped_grants_observed: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LeastPrivilegeMetrics {
    pub score: MetricValue,
    pub capabilities_observed: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HistoryDepthMetrics {
    pub score: MetricValue,
    pub receipt_count: usize,
    pub active_days: usize,
    pub first_seen: Option<u64>,
    pub last_seen: Option<u64>,
    pub span_days: u64,
    pub activity_ratio: MetricValue,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SpecializationMetrics {
    pub score: MetricValue,
    pub distinct_tools: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DelegationHygieneMetrics {
    pub score: MetricValue,
    pub delegations_observed: usize,
    pub scope_reduction_rate: MetricValue,
    pub ttl_reduction_rate: MetricValue,
    pub budget_reduction_rate: MetricValue,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ReliabilityMetrics {
    pub score: MetricValue,
    pub completion_rate: MetricValue,
    pub cancellation_rate: MetricValue,
    pub incompletion_rate: MetricValue,
    pub receipts_observed: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct IncidentCorrelationMetrics {
    pub score: MetricValue,
    pub incidents_observed: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LocalReputationScorecard {
    pub subject_key: String,
    pub computed_at: u64,
    pub boundary_pressure: BoundaryPressureMetrics,
    pub resource_stewardship: ResourceStewardshipMetrics,
    pub least_privilege: LeastPrivilegeMetrics,
    pub history_depth: HistoryDepthMetrics,
    pub specialization: SpecializationMetrics,
    pub delegation_hygiene: DelegationHygieneMetrics,
    pub reliability: ReliabilityMetrics,
    pub incident_correlation: IncidentCorrelationMetrics,
    pub composite_score: MetricValue,
    /// The configured weight of the known metrics as a share of all
    /// configured weight.
    pub effective_weight_sum_ppm: Ppm,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ImportedIssuerIdentity {
    pub issuer: String,
    pub signer: KeyId,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum ImportedTrustMode {
    #[default]
    BilateralEvidenceShare,
    NetworkCleared,
}

impl ImportedTrustMode {
    #[must_use]
    pub fn satisfies(self, required: Self) -> bool {
        matches!(required, Self::BilateralEvidenceShare) || self == required
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ImportedReputationProvenance {
    pub share_id: String,
    pub issuer: String,
    pub partner: String,
    /// The `KeyId` of the key that signed the exported evidence share.
    pub signer: KeyId,
    pub imported_at: u64,
    pub exported_at: u64,
    pub require_proofs: bool,
    pub tool_receipts: u64,
    pub capability_lineage: u64,
}

/// Why an imported-trust allow list was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ImportedAllowListError {
    #[error("imported-trust issuer allow list is empty")]
    EmptyIssuers,
    #[error("imported-trust issuer `{0}` is blank, padded, or contains control characters")]
    MalformedIssuer(String),
    #[error("imported-trust signer allow list is empty")]
    EmptySigners,
    #[error("repeated imported-trust issuer")]
    DuplicateIssuer,
    #[error("repeated imported-trust signer")]
    DuplicateSigner,
}

/// Distinct issuers permitted to contribute imported signals.
/// The configuration must identify at least one issuer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<String>", into = "Vec<String>")]
pub struct AllowedIssuers(BTreeSet<String>);

impl AllowedIssuers {
    /// The non-empty set of `issuers`. A blank, padded, or control-character
    /// issuer is refused.
    pub fn new<I, S>(issuers: I) -> Result<Self, ImportedAllowListError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut set = BTreeSet::new();
        for issuer in issuers {
            let issuer = issuer.into();
            if issuer.is_empty() || issuer.trim() != issuer || issuer.chars().any(char::is_control)
            {
                return Err(ImportedAllowListError::MalformedIssuer(issuer));
            }
            if !set.insert(issuer) {
                return Err(ImportedAllowListError::DuplicateIssuer);
            }
        }
        if set.is_empty() {
            return Err(ImportedAllowListError::EmptyIssuers);
        }
        Ok(Self(set))
    }

    /// Whether `issuer` is allowed.
    #[must_use]
    pub fn contains(&self, issuer: &str) -> bool {
        self.0.contains(issuer)
    }
}

impl TryFrom<Vec<String>> for AllowedIssuers {
    type Error = ImportedAllowListError;

    fn try_from(issuers: Vec<String>) -> Result<Self, Self::Error> {
        Self::new(issuers)
    }
}

impl From<AllowedIssuers> for Vec<String> {
    fn from(issuers: AllowedIssuers) -> Self {
        issuers.0.into_iter().collect()
    }
}

/// Distinct signer IDs permitted to contribute imported signals.
/// The configuration must identify at least one signer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<KeyId>", into = "Vec<KeyId>")]
pub struct AllowedSigners(BTreeSet<KeyId>);

impl AllowedSigners {
    /// The non-empty set of `signers`.
    pub fn new<I: IntoIterator<Item = KeyId>>(signers: I) -> Result<Self, ImportedAllowListError> {
        let mut set = BTreeSet::new();
        for signer in signers {
            if !set.insert(signer) {
                return Err(ImportedAllowListError::DuplicateSigner);
            }
        }
        if set.is_empty() {
            return Err(ImportedAllowListError::EmptySigners);
        }
        Ok(Self(set))
    }

    /// Whether `signer` is allowed.
    #[must_use]
    pub fn contains(&self, signer: &KeyId) -> bool {
        self.0.contains(signer)
    }
}

impl TryFrom<Vec<KeyId>> for AllowedSigners {
    type Error = ImportedAllowListError;

    fn try_from(signers: Vec<KeyId>) -> Result<Self, Self::Error> {
        Self::new(signers)
    }
}

impl From<AllowedSigners> for Vec<KeyId> {
    fn from(signers: AllowedSigners) -> Self {
        signers.0.into_iter().collect()
    }
}

/// How an imported reputation signal is admitted. Both allow lists are
/// required and non-empty, so a policy that would admit any issuer or any
/// signer cannot be built or decoded.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ImportedTrustPolicy {
    pub attenuation_factor_ppm: Ppm,
    pub require_proofs: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_signal_age_days: Option<u32>,
    pub allowed_issuers: AllowedIssuers,
    pub allowed_signers: AllowedSigners,
    #[serde(default)]
    pub required_trust_mode: ImportedTrustMode,
}

impl ImportedTrustPolicy {
    /// A policy admitting only `allowed_issuers` and `allowed_signers`, with
    /// attenuation one half (500000 ppm), proofs required, a 30-day age limit, and the
    /// bilateral-evidence-share trust mode.
    #[must_use]
    pub fn new(allowed_issuers: AllowedIssuers, allowed_signers: AllowedSigners) -> Self {
        Self {
            attenuation_factor_ppm: Ppm(500_000),
            require_proofs: true,
            max_signal_age_days: Some(30),
            allowed_issuers,
            allowed_signers,
            required_trust_mode: ImportedTrustMode::BilateralEvidenceShare,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ImportedReputationSignal {
    pub provenance: ImportedReputationProvenance,
    pub issuer_identity: ImportedIssuerIdentity,
    pub policy: ImportedTrustPolicy,
    pub trust_mode: ImportedTrustMode,
    pub accepted: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<String>,
    pub scorecard: LocalReputationScorecard,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attenuated_composite_score_ppm: Option<Ppm>,
}
