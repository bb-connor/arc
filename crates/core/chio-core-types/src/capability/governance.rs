use alloc::boxed::Box;
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};

use crate::canonical::{canonical_json_bytes, JsonObject};
use crate::crypto::{
    ensure_schema_role, sha256_hex, sign_wrapped_for_identity, verify_wrapped, wrapped_verdict,
    AuthorityRole, KeyId, PublicKey, RoleKeyResolver, RoleSigner, Signature, Signer,
};
use crate::error::{Error, Result};
use crate::hashing::Hash;

use super::runtime_attestation::{RuntimeAssuranceTier, RuntimeAttestationEvidence};
use super::scope::MonetaryAmount;
use super::threshold_approval::{
    ThresholdApprovalRefusal, ThresholdApprovalRequirement, MAX_THRESHOLD_APPROVAL_TOKENS,
};

/// Names an approval token by its signed body, never by its signature bytes:
/// signing is hedged, so two signatures over one body differ.
const GOVERNED_APPROVAL_TOKEN_DIGEST_DOMAIN: &[u8] = b"chio.governed-approval-token-digest.v2\0";

/// Signing-wrapper schema id of a governed approval token.
pub const GOVERNED_APPROVAL_TOKEN_SCHEMA: &str = "chio.governed-approval-token.v1";

pub const THRESHOLD_APPROVAL_PROPOSAL_SCHEMA: &str = "chio.threshold-approval-proposal.v1";

const THRESHOLD_APPROVAL_PROPOSAL_DIGEST_DOMAIN: &[u8] = b"chio.threshold-approval-proposal.v1\0";
const VERIFIED_APPROVAL_SET_DIGEST_DOMAIN: &[u8] = b"chio.verified-approval-set.v1\0";
const GOVERNED_RESPONSE_PLAN_BODY_DIGEST_DOMAIN: &[u8] = b"chio:response-plan:v1\0";
const MAX_RESPONSE_PLAN_IDENTIFIER_BYTES: usize = 256;
const MAX_RESPONSE_PLAN_BODY_BYTES: usize = 64 * 1024;
const MAX_RESPONSE_PLAN_BINDING_BYTES: usize = 16 * 1024;
const MAX_RESPONSE_PLAN_JSON_DEPTH: usize = 32;
const MAX_RESPONSE_PLAN_JSON_NODES: usize = 4_096;
const MAX_RESPONSE_PLAN_EFFECTS: usize = 5;

pub const GOVERNED_RESPONSE_PLAN_SCHEMA: &str = "chio.response-plan.v1";
pub const ACTIVE_RESPONSE_SERVER_ID: &str = "chio.control-plane.active-response";
pub const ACTIVE_RESPONSE_PLAN_TOOL_NAME: &str = "apply_plan";

/// Explicit governed autonomy tier requested for one economically sensitive action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum GovernedAutonomyTier {
    #[default]
    Direct,
    Delegated,
    Autonomous,
}

impl GovernedAutonomyTier {
    #[must_use]
    pub fn requires_delegation_bond(self) -> bool {
        !matches!(self, Self::Direct)
    }

    #[must_use]
    pub fn requires_call_chain(self) -> bool {
        !matches!(self, Self::Direct)
    }

    #[must_use]
    pub fn minimum_runtime_assurance(self) -> RuntimeAssuranceTier {
        match self {
            Self::Direct => RuntimeAssuranceTier::None,
            Self::Delegated => RuntimeAssuranceTier::Attested,
            Self::Autonomous => RuntimeAssuranceTier::Verified,
        }
    }
}

/// Policy-visible settlement posture for quoted metered billing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MeteredSettlementMode {
    /// The action should not execute unless the quoted amount is prepaid.
    MustPrepay,
    /// The action may execute against a hold and settle later via capture/release.
    HoldCapture,
    /// The action may execute first and settle later with truthful pending state.
    AllowThenSettle,
}

/// Stable quote describing pre-execution metered billing expectations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MeteredBillingQuote {
    /// Stable quote identifier from the billing or metering authority.
    pub quote_id: String,
    /// Billing or metering provider that issued the quote.
    pub provider: String,
    /// Billing unit used to interpret `quoted_units` (for example `1k_tokens`).
    pub billing_unit: String,
    /// Quoted number of billable units for the pre-execution estimate.
    pub quoted_units: u64,
    /// Quoted monetary amount for the estimate.
    pub quoted_cost: MonetaryAmount,
    /// Unix timestamp (seconds) when the quote was issued.
    pub issued_at: u64,
    /// Optional Unix timestamp (seconds) when the quote expires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
}

impl MeteredBillingQuote {
    #[must_use]
    pub fn is_valid_at(&self, now: u64) -> bool {
        now >= self.issued_at && self.expires_at.is_none_or(|expires_at| now < expires_at)
    }
}

pub const VERIFIED_OUTCOME_REQUEST_SCHEMA: &str = "chio.outcome.request.v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerifiedOutcomeRequestV1 {
    pub schema: String,
    pub listing_id: String,
    pub listing_digest: String,
    pub provider_binding_digest: String,
    pub pricing_id: String,
    pub pricing_digest: String,
    pub predicate_id: String,
    pub predicate_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sla_digest: Option<String>,
    pub receiver_binding_digest: String,
}

impl VerifiedOutcomeRequestV1 {
    pub fn validate(&self) -> Result<()> {
        if self.schema != VERIFIED_OUTCOME_REQUEST_SCHEMA
            || self.listing_id.is_empty()
            || self.listing_id.trim() != self.listing_id
            || self.listing_id.chars().count() > 2_048
            || self.listing_id.chars().any(char::is_control)
        {
            return Err(Error::CanonicalJson(
                "invalid verified outcome request identity".into(),
            ));
        }
        let digests = [
            self.listing_digest.as_str(),
            self.provider_binding_digest.as_str(),
            self.pricing_id.as_str(),
            self.pricing_digest.as_str(),
            self.predicate_id.as_str(),
            self.predicate_digest.as_str(),
            self.receiver_binding_digest.as_str(),
        ];
        if digests
            .into_iter()
            .chain(self.sla_digest.as_deref())
            .any(|value| {
                value.len() != 64
                    || !value
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            })
        {
            return Err(Error::CanonicalJson(
                "invalid verified outcome request digest".into(),
            ));
        }
        Ok(())
    }

    pub fn digest(&self) -> Result<String> {
        self.validate()?;
        canonical_json_bytes(self).map(|bytes| sha256_hex(&bytes))
    }
}

/// Generic metered-billing context attached to a governed request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MeteredBillingContext {
    /// Settlement posture expected for this metered tool action.
    pub settlement_mode: MeteredSettlementMode,
    /// Pre-execution quote bound to the governed request.
    pub quote: MeteredBillingQuote,
    /// Optional explicit upper bound on billable units for the request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_billed_units: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_outcome: Option<VerifiedOutcomeRequestV1>,
}

/// Delegated call-chain context bound into a governed request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GovernedCallChainContext {
    /// Stable identifier for the delegated transaction or call chain.
    pub chain_id: String,
    /// Upstream parent request identifier inside the trusted domain.
    pub parent_request_id: String,
    /// Optional upstream parent receipt identifier when already available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_receipt_id: Option<String>,
    /// Root or originating subject for the governed chain.
    pub origin_subject: String,
    /// Immediate delegator subject that handed control to the current subject.
    pub delegator_subject: String,
}

/// Evidence class describing how Chio learned or validated provenance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum GovernedProvenanceEvidenceClass {
    /// Caller-asserted provenance bound into the request, but not independently checked yet.
    #[default]
    Asserted,
    /// Provenance observed by Chio or a trusted subsystem, but not fully verified end-to-end.
    Observed,
    /// Provenance verified against authoritative evidence such as receipt linkage or signatures.
    Verified,
}

/// Generic evidence class used across Chio provenance artifacts.
pub type ProvenanceEvidenceClass = GovernedProvenanceEvidenceClass;

/// Authoritative local evidence Chio used to corroborate governed call-chain metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GovernedCallChainEvidenceSource {
    /// The call-chain parent request matched an authenticated parent request in the live session.
    SessionParentRequestLineage,
    /// The optional parent receipt identifier matched a receipt Chio already recorded locally.
    LocalParentReceiptLinkage,
    /// The asserted delegator subject matched the validated capability delegation source.
    CapabilityDelegatorSubject,
    /// The asserted origin subject matched the root delegator visible in capability lineage.
    CapabilityOriginSubject,
}

/// Typed provenance envelope for delegated governed call-chain metadata.
///
/// The wire object carries the `context` members inline beside the provenance
/// members and refuses unknown members.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    from = "crate::canonical::JsonObject<GovernedCallChainProvenanceWire>",
    into = "GovernedCallChainProvenanceWire"
)]
pub struct GovernedCallChainProvenance {
    /// Evidence class describing how strongly Chio should treat this provenance.
    pub evidence_class: GovernedProvenanceEvidenceClass,
    /// Specific authoritative local evidence Chio used when it upgraded the caller assertion.
    pub evidence_sources: Vec<GovernedCallChainEvidenceSource>,
    /// Optional preserved caller assertion when Chio upgraded or rewrote the effective context.
    pub asserted_context: Option<GovernedCallChainContext>,
    /// Optional session-anchor identifier that scoped the verified lineage edge.
    pub session_anchor_id: Option<String>,
    /// Optional receipt-lineage statement identifier that authenticated the receipt edge.
    pub receipt_lineage_statement_id: Option<String>,
    /// The delegated call-chain details carried with the governed request or receipt.
    pub context: GovernedCallChainContext,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GovernedCallChainProvenanceWire {
    #[serde(default)]
    evidence_class: GovernedProvenanceEvidenceClass,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    evidence_sources: Vec<GovernedCallChainEvidenceSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    asserted_context: Option<GovernedCallChainContext>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    session_anchor_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    receipt_lineage_statement_id: Option<String>,
    chain_id: String,
    parent_request_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    parent_receipt_id: Option<String>,
    origin_subject: String,
    delegator_subject: String,
}

impl From<crate::canonical::JsonObject<GovernedCallChainProvenanceWire>>
    for GovernedCallChainProvenance
{
    fn from(
        crate::canonical::JsonObject(wire): crate::canonical::JsonObject<
            GovernedCallChainProvenanceWire,
        >,
    ) -> Self {
        Self {
            evidence_class: wire.evidence_class,
            evidence_sources: wire.evidence_sources,
            asserted_context: wire.asserted_context,
            session_anchor_id: wire.session_anchor_id,
            receipt_lineage_statement_id: wire.receipt_lineage_statement_id,
            context: GovernedCallChainContext {
                chain_id: wire.chain_id,
                parent_request_id: wire.parent_request_id,
                parent_receipt_id: wire.parent_receipt_id,
                origin_subject: wire.origin_subject,
                delegator_subject: wire.delegator_subject,
            },
        }
    }
}

impl From<GovernedCallChainProvenance> for GovernedCallChainProvenanceWire {
    fn from(provenance: GovernedCallChainProvenance) -> Self {
        let GovernedCallChainContext {
            chain_id,
            parent_request_id,
            parent_receipt_id,
            origin_subject,
            delegator_subject,
        } = provenance.context;
        Self {
            evidence_class: provenance.evidence_class,
            evidence_sources: provenance.evidence_sources,
            asserted_context: provenance.asserted_context,
            session_anchor_id: provenance.session_anchor_id,
            receipt_lineage_statement_id: provenance.receipt_lineage_statement_id,
            chain_id,
            parent_request_id,
            parent_receipt_id,
            origin_subject,
            delegator_subject,
        }
    }
}

impl GovernedCallChainProvenance {
    #[must_use]
    pub fn new(
        context: GovernedCallChainContext,
        evidence_class: GovernedProvenanceEvidenceClass,
    ) -> Self {
        Self {
            evidence_class,
            evidence_sources: Vec::new(),
            asserted_context: None,
            session_anchor_id: None,
            receipt_lineage_statement_id: None,
            context,
        }
    }

    #[must_use]
    pub fn with_evidence_sources(
        mut self,
        evidence_sources: impl IntoIterator<Item = GovernedCallChainEvidenceSource>,
    ) -> Self {
        self.evidence_sources = evidence_sources.into_iter().collect();
        self
    }

    #[must_use]
    pub fn with_asserted_context(mut self, asserted_context: GovernedCallChainContext) -> Self {
        self.asserted_context = Some(asserted_context);
        self
    }

    #[must_use]
    pub fn with_session_anchor_id(mut self, session_anchor_id: impl Into<String>) -> Self {
        self.session_anchor_id = Some(session_anchor_id.into());
        self
    }

    #[must_use]
    pub fn with_receipt_lineage_statement_id(
        mut self,
        receipt_lineage_statement_id: impl Into<String>,
    ) -> Self {
        self.receipt_lineage_statement_id = Some(receipt_lineage_statement_id.into());
        self
    }

    #[must_use]
    pub fn asserted(context: GovernedCallChainContext) -> Self {
        Self::new(context, GovernedProvenanceEvidenceClass::Asserted)
    }

    #[must_use]
    pub fn observed(context: GovernedCallChainContext) -> Self {
        Self::new(context, GovernedProvenanceEvidenceClass::Observed)
    }

    #[must_use]
    pub fn verified(context: GovernedCallChainContext) -> Self {
        Self::new(context, GovernedProvenanceEvidenceClass::Verified)
    }

    #[must_use]
    pub fn is_asserted(&self) -> bool {
        matches!(
            self.evidence_class,
            GovernedProvenanceEvidenceClass::Asserted
        )
    }

    #[must_use]
    pub fn is_observed(&self) -> bool {
        matches!(
            self.evidence_class,
            GovernedProvenanceEvidenceClass::Observed
        )
    }

    #[must_use]
    pub fn is_verified(&self) -> bool {
        matches!(
            self.evidence_class,
            GovernedProvenanceEvidenceClass::Verified
        )
    }

    #[must_use]
    pub fn as_context(&self) -> &GovernedCallChainContext {
        &self.context
    }

    #[must_use]
    pub fn asserted_context(&self) -> Option<&GovernedCallChainContext> {
        self.asserted_context
            .as_ref()
            .or_else(|| self.is_asserted().then_some(&self.context))
    }

    #[must_use]
    pub fn verified_context(&self) -> Option<&GovernedCallChainContext> {
        self.is_verified().then_some(&self.context)
    }

    #[must_use]
    pub fn into_inner(self) -> GovernedCallChainContext {
        self.context
    }
}

impl From<GovernedCallChainContext> for GovernedCallChainProvenance {
    fn from(context: GovernedCallChainContext) -> Self {
        Self::asserted(context)
    }
}

impl core::ops::Deref for GovernedCallChainProvenance {
    type Target = GovernedCallChainContext;

    fn deref(&self) -> &Self::Target {
        self.as_context()
    }
}

/// Explicit autonomy and delegation-bond context attached to a governed request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GovernedAutonomyContext {
    /// Requested autonomy tier for this one governed action.
    pub tier: GovernedAutonomyTier,
    /// Optional signed delegation-bond artifact that backs higher-risk execution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation_bond_id: Option<String>,
}

/// Closed response effects that an operator capability may authorize.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GovernedResponseEffect {
    ThrottleSession,
    RestrictEgress,
    SuspendSession,
    SuspendCapabilitySet,
    FreezeIssuance,
}

impl GovernedResponseEffect {
    #[must_use]
    pub const fn tool_name(self) -> &'static str {
        match self {
            Self::ThrottleSession => "throttle_session",
            Self::RestrictEgress => "restrict_egress",
            Self::SuspendSession => "suspend_session",
            Self::SuspendCapabilitySet => "suspend_capability_set",
            Self::FreezeIssuance => "freeze_issuance",
        }
    }
}

/// Protocol-owned binding for a governed active-response plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GovernedResponsePlanIntentBody {
    pub plan_schema: String,
    pub plan_id: String,
    pub operator_capability_id: String,
    pub operator_capability_hash: String,
    pub operator_capability_expires_at: u64,
    pub executor_subject: PublicKey,
    pub canonical_plan_body: serde_json::Value,
    pub plan_body_hash: String,
    pub target_binding: serde_json::Value,
    pub ordered_effects: Vec<GovernedResponseEffect>,
    pub expires_at: u64,
    pub rollback_binding: serde_json::Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GovernedResponsePlanIntentBodyWire {
    plan_schema: String,
    plan_id: String,
    operator_capability_id: String,
    operator_capability_hash: String,
    operator_capability_expires_at: u64,
    executor_subject: PublicKey,
    canonical_plan_body: serde_json::Value,
    plan_body_hash: String,
    target_binding: serde_json::Value,
    ordered_effects: Vec<GovernedResponseEffect>,
    expires_at: u64,
    rollback_binding: serde_json::Value,
}

impl<'de> Deserialize<'de> for GovernedResponsePlanIntentBody {
    fn deserialize<D>(deserializer: D) -> core::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::Error as _;

        let wire = GovernedResponsePlanIntentBodyWire::deserialize(deserializer)?;
        let body = Self {
            plan_schema: wire.plan_schema,
            plan_id: wire.plan_id,
            operator_capability_id: wire.operator_capability_id,
            operator_capability_hash: wire.operator_capability_hash,
            operator_capability_expires_at: wire.operator_capability_expires_at,
            executor_subject: wire.executor_subject,
            canonical_plan_body: wire.canonical_plan_body,
            plan_body_hash: wire.plan_body_hash,
            target_binding: wire.target_binding,
            ordered_effects: wire.ordered_effects,
            expires_at: wire.expires_at,
            rollback_binding: wire.rollback_binding,
        };
        body.validate().map_err(D::Error::custom)?;
        Ok(body)
    }
}

impl GovernedResponsePlanIntentBody {
    /// Construct and validate a complete governed response-plan projection.
    #[allow(
        clippy::too_many_arguments,
        reason = "Keep the existing explicit boundary parameters together; changing the owning API is separate from enforcing unsafe and panic rules."
    )]
    pub fn new(
        plan_schema: impl Into<String>,
        plan_id: impl Into<String>,
        operator_capability_id: impl Into<String>,
        operator_capability_hash: impl Into<String>,
        operator_capability_expires_at: u64,
        executor_subject: PublicKey,
        canonical_plan_body: serde_json::Value,
        plan_body_hash: impl Into<String>,
        target_binding: serde_json::Value,
        ordered_effects: Vec<GovernedResponseEffect>,
        expires_at: u64,
        rollback_binding: serde_json::Value,
    ) -> Result<Self> {
        let body = Self {
            plan_schema: plan_schema.into(),
            plan_id: plan_id.into(),
            operator_capability_id: operator_capability_id.into(),
            operator_capability_hash: operator_capability_hash.into(),
            operator_capability_expires_at,
            executor_subject,
            canonical_plan_body,
            plan_body_hash: plan_body_hash.into(),
            target_binding,
            ordered_effects,
            expires_at,
            rollback_binding,
        };
        body.validate()?;
        Ok(body)
    }

    /// Domain-separated compatibility name used by active-response validation.
    pub fn compute_plan_body_digest(
        canonical_plan_body: &serde_json::Value,
    ) -> Result<crate::Hash> {
        crate::Hash::from_hex(&Self::plan_body_hash(canonical_plan_body)?)
    }

    /// Compatibility alias for the domain-separated canonical plan-body hash.
    pub fn compute_plan_body_hash(canonical_plan_body: &serde_json::Value) -> Result<String> {
        Self::plan_body_hash(canonical_plan_body)
    }

    #[must_use]
    pub fn plan_schema(&self) -> &str {
        &self.plan_schema
    }

    #[must_use]
    pub fn plan_id(&self) -> &str {
        &self.plan_id
    }

    #[must_use]
    pub fn operator_capability_id(&self) -> &str {
        &self.operator_capability_id
    }

    #[must_use]
    pub fn operator_capability_hash(&self) -> &str {
        &self.operator_capability_hash
    }

    #[must_use]
    pub const fn operator_capability_expires_at(&self) -> u64 {
        self.operator_capability_expires_at
    }

    #[must_use]
    pub fn executor_subject(&self) -> &PublicKey {
        &self.executor_subject
    }

    #[must_use]
    pub fn canonical_plan_body(&self) -> &serde_json::Value {
        &self.canonical_plan_body
    }

    #[must_use]
    pub fn plan_body_hash_value(&self) -> &str {
        &self.plan_body_hash
    }

    #[must_use]
    pub fn target_binding(&self) -> &serde_json::Value {
        &self.target_binding
    }

    #[must_use]
    pub fn ordered_effects(&self) -> &[GovernedResponseEffect] {
        &self.ordered_effects
    }

    #[must_use]
    pub const fn expires_at(&self) -> u64 {
        self.expires_at
    }

    #[must_use]
    pub fn rollback_binding(&self) -> &serde_json::Value {
        &self.rollback_binding
    }

    pub fn plan_body_hash(canonical_plan_body: &serde_json::Value) -> Result<String> {
        validate_response_plan_body(canonical_plan_body)?;
        validate_bounded_response_json(
            canonical_plan_body,
            MAX_RESPONSE_PLAN_BODY_BYTES,
            "canonical plan body",
        )?;
        let canonical = canonical_json_bytes(canonical_plan_body)?;
        let mut preimage =
            Vec::with_capacity(GOVERNED_RESPONSE_PLAN_BODY_DIGEST_DOMAIN.len() + canonical.len());
        preimage.extend_from_slice(GOVERNED_RESPONSE_PLAN_BODY_DIGEST_DOMAIN);
        preimage.extend_from_slice(&canonical);
        Ok(sha256_hex(&preimage))
    }

    pub fn validate(&self) -> Result<()> {
        if self.plan_schema != GOVERNED_RESPONSE_PLAN_SCHEMA {
            return Err(Error::CanonicalJson(
                "governed response plan schema is unsupported".into(),
            ));
        }
        validate_response_plan_identifier(&self.plan_id, "plan id")?;
        validate_response_plan_identifier(&self.operator_capability_id, "operator capability id")?;
        validate_response_plan_digest(&self.operator_capability_hash, "operator capability hash")?;
        validate_response_plan_digest(&self.plan_body_hash, "plan body hash")?;
        if self.ordered_effects.is_empty() || self.ordered_effects.len() > MAX_RESPONSE_PLAN_EFFECTS
        {
            return Err(Error::CanonicalJson(
                "governed response plan must contain between 1 and 5 effects".into(),
            ));
        }
        for (index, effect) in self.ordered_effects.iter().enumerate() {
            if self
                .ordered_effects
                .iter()
                .take(index)
                .any(|earlier| earlier == effect)
            {
                return Err(Error::CanonicalJson(
                    "governed response plan effects must be unique".into(),
                ));
            }
        }
        if self.expires_at == 0
            || self.operator_capability_expires_at == 0
            || self.expires_at > self.operator_capability_expires_at
        {
            return Err(Error::CanonicalJson(
                "governed response plan expiry exceeds operator capability expiry".into(),
            ));
        }
        validate_response_plan_body(&self.canonical_plan_body)?;
        validate_response_plan_binding(&self.target_binding, "target binding")?;
        validate_bounded_response_json(
            &self.target_binding,
            MAX_RESPONSE_PLAN_BINDING_BYTES,
            "target binding",
        )?;
        validate_response_plan_binding(&self.rollback_binding, "rollback binding")?;
        validate_bounded_response_json(
            &self.rollback_binding,
            MAX_RESPONSE_PLAN_BINDING_BYTES,
            "rollback binding",
        )?;
        if self.plan_body_hash != Self::plan_body_hash(&self.canonical_plan_body)? {
            return Err(Error::CanonicalJson(
                "governed response plan body hash does not match its canonical body".into(),
            ));
        }
        Ok(())
    }
}

fn validate_response_plan_identifier(value: &str, label: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > MAX_RESPONSE_PLAN_IDENTIFIER_BYTES
        || value.trim() != value
        || value.chars().any(char::is_control)
    {
        return Err(Error::CanonicalJson(alloc::format!(
            "governed response plan {label} is not canonical bounded text"
        )));
    }
    Ok(())
}

fn validate_response_plan_digest(value: &str, label: &str) -> Result<()> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(Error::CanonicalJson(alloc::format!(
            "governed response plan {label} must be lowercase SHA-256 hex"
        )));
    }
    Ok(())
}

fn validate_response_plan_body(value: &serde_json::Value) -> Result<()> {
    let Some(object) = value.as_object() else {
        return Err(Error::CanonicalJson(
            "governed response plan body must be an object".into(),
        ));
    };
    if object.is_empty() || object.contains_key("planHash") || object.contains_key("plan_hash") {
        return Err(Error::CanonicalJson(
            "governed response plan body is empty or recursively hashed".into(),
        ));
    }
    Ok(())
}

fn validate_response_plan_binding(value: &serde_json::Value, label: &str) -> Result<()> {
    if value.as_object().is_none_or(serde_json::Map::is_empty) {
        return Err(Error::CanonicalJson(alloc::format!(
            "governed response plan {label} must be a nonempty object"
        )));
    }
    Ok(())
}

fn validate_bounded_response_json(
    value: &serde_json::Value,
    max_bytes: usize,
    label: &str,
) -> Result<()> {
    let mut nodes = 0_usize;
    validate_response_json_shape(value, 0, &mut nodes, label)?;
    if canonical_json_bytes(value)?.len() > max_bytes {
        return Err(Error::CanonicalJson(alloc::format!(
            "governed response plan {label} exceeds the byte ceiling"
        )));
    }
    Ok(())
}

fn validate_response_json_shape(
    value: &serde_json::Value,
    depth: usize,
    nodes: &mut usize,
    label: &str,
) -> Result<()> {
    *nodes = nodes.checked_add(1).ok_or_else(|| {
        Error::CanonicalJson("governed response plan JSON node count overflowed".into())
    })?;
    if depth > MAX_RESPONSE_PLAN_JSON_DEPTH || *nodes > MAX_RESPONSE_PLAN_JSON_NODES {
        return Err(Error::CanonicalJson(alloc::format!(
            "governed response plan {label} exceeds the JSON shape ceiling"
        )));
    }
    match value {
        serde_json::Value::Array(values) => {
            for child in values {
                validate_response_json_shape(child, depth + 1, nodes, label)?;
            }
        }
        serde_json::Value::Object(values) => {
            for child in values.values() {
                validate_response_json_shape(child, depth + 1, nodes, label)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Typed extension carried by a governed transaction intent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum GovernedTransactionIntentBody {
    #[default]
    ToolInvocation,
    /// Tool invocation bound to one capability and SHA-256 of its RFC 8785 arguments.
    /// Approval cannot transfer to a different capability or parameter payload.
    BoundToolInvocation {
        capability_id: String,
        parameters_hash: Hash,
    },
    ActiveResponsePlan(Box<GovernedResponsePlanIntentBody>),
}

impl GovernedTransactionIntentBody {
    fn is_tool_invocation(&self) -> bool {
        matches!(self, Self::ToolInvocation)
    }
}

/// Canonical intent attached to a governed transaction request. Unknown
/// members are refused: the binding hash covers only declared fields, so a
/// member the kernel would drop must not reach it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GovernedTransactionIntent {
    /// Unique intent identifier (UUIDv7 recommended).
    pub id: String,
    /// Target tool server for this governed action.
    pub server_id: String,
    /// Target tool name for this governed action.
    pub tool_name: String,
    /// Human or policy-readable purpose for the governed action.
    pub purpose: String,
    /// Optional maximum amount explicitly approved for this intent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_amount: Option<MonetaryAmount>,
    /// Optional commerce approval context for seller-scoped payment rails.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commerce: Option<GovernedCommerceContext>,
    /// Optional metered-billing quote and settlement context for non-rail tools.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metered_billing: Option<MeteredBillingContext>,
    /// Optional runtime attestation evidence bound to this governed request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_attestation: Option<RuntimeAttestationEvidence>,
    /// Optional delegated call-chain context for upstream transaction provenance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_chain: Option<GovernedCallChainContext>,
    /// Optional explicit autonomy tier and delegation-bond attachment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autonomy: Option<GovernedAutonomyContext>,
    /// Optional structured context for downstream policy or operator inspection.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "intent_context"
    )]
    pub context: Option<serde_json::Value>,
    /// Typed governed-action body. Tool invocation remains the wire-compatible default.
    #[serde(
        default,
        skip_serializing_if = "GovernedTransactionIntentBody::is_tool_invocation"
    )]
    pub body: GovernedTransactionIntentBody,
}

// These names used to affect provenance. A present field, even null, must
// never be interpreted as an ordinary request with no upstream evidence.
mod intent_context {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use serde_json::Value;

    pub(super) fn validate(context: &Option<Value>) -> Result<(), &'static str> {
        if context
            .as_ref()
            .and_then(Value::as_object)
            .is_some_and(|fields| {
                fields.contains_key("callChainContinuation")
                    || fields.contains_key("callChainUpstreamProof")
            })
        {
            return Err("retired call-chain evidence in governed intent context");
        }
        Ok(())
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> {
        let context = Option::<Value>::deserialize(d)?;
        validate(&context).map_err(serde::de::Error::custom)?;
        Ok(context)
    }

    pub(super) fn serialize<S: Serializer>(
        context: &Option<Value>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        validate(context).map_err(serde::ser::Error::custom)?;
        context.serialize(s)
    }
}

impl GovernedTransactionIntent {
    /// Wrap a validated protocol-owned active-response plan.
    #[must_use]
    pub fn active_response_plan(body: GovernedResponsePlanIntentBody) -> Self {
        Self {
            id: body.plan_id.clone(),
            server_id: String::from(ACTIVE_RESPONSE_SERVER_ID),
            tool_name: String::from(ACTIVE_RESPONSE_PLAN_TOOL_NAME),
            purpose: String::from("execute governed active response"),
            max_amount: None,
            commerce: None,
            metered_billing: None,
            runtime_attestation: None,
            call_chain: None,
            autonomy: None,
            context: None,
            body: GovernedTransactionIntentBody::ActiveResponsePlan(Box::new(body)),
        }
    }

    #[must_use]
    pub fn as_active_response_plan(&self) -> Option<&GovernedResponsePlanIntentBody> {
        match &self.body {
            GovernedTransactionIntentBody::ActiveResponsePlan(plan) => Some(plan.as_ref()),
            GovernedTransactionIntentBody::ToolInvocation
            | GovernedTransactionIntentBody::BoundToolInvocation { .. } => None,
        }
    }

    /// Compute a stable canonical hash for approval-token binding and receipts.
    pub fn binding_hash(&self) -> Result<String> {
        intent_context::validate(&self.context)
            .map_err(|reason| Error::CanonicalJson(reason.into()))?;
        if let GovernedTransactionIntentBody::ActiveResponsePlan(plan) = &self.body {
            plan.validate()?;
        }
        let canonical = canonical_json_bytes(self)?;
        Ok(sha256_hex(&canonical))
    }

    #[must_use]
    pub const fn governed_operation_expires_at(&self) -> Option<u64> {
        match &self.body {
            GovernedTransactionIntentBody::ToolInvocation
            | GovernedTransactionIntentBody::BoundToolInvocation { .. } => None,
            GovernedTransactionIntentBody::ActiveResponsePlan(plan) => Some(plan.expires_at),
        }
    }
}

/// Seller-scoped commerce approval context attached to a governed request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernedCommerceContext {
    /// Seller or payee identifier that the approval is bound to.
    pub seller: String,
    /// Shared payment token or equivalent external commerce approval reference.
    pub shared_payment_token_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settlement_destination_ref: Option<String>,
}

/// Decision encoded by a governed approval token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GovernedApprovalDecision {
    Approved,
    Denied,
}

// Select the key once and bind the outcome to that same identity even if
// the underlying signing backend rotates during the call.
fn sign_approval(
    body: &impl Serialize,
    named: &KeyId,
    signer: &RoleSigner,
    schema: &str,
    role: AuthorityRole,
) -> Result<Signature> {
    ensure_schema_role(schema, role)?;
    if signer.role() != role {
        return Err(Error::RoleRefusedSchema {
            role: signer.role(),
        });
    }
    let selected = signer.public_key()?;
    if selected.id() != *named {
        return Err(Error::SignerKeyMismatch);
    }
    let (outcome, _) = sign_wrapped_for_identity(signer, &selected, schema, body)?;
    Ok(outcome.signature)
}

fn resolve_approval_key(
    named: &KeyId,
    pinned: &KeyId,
    schema: &str,
    role: AuthorityRole,
    keys: &dyn RoleKeyResolver,
) -> Result<PublicKey> {
    ensure_schema_role(schema, role)?;
    if named != pinned {
        return Err(Error::SignerKeyMismatch);
    }
    let key = keys
        .resolve(role, pinned)
        .ok_or(Error::UnresolvedSigner { role })?;
    if key.id() != *pinned {
        return Err(Error::SignerKeyMismatch);
    }
    Ok(key)
}

/// Signable body of a governed approval token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "JsonObject<ApprovalTokenWire>")]
pub struct GovernedApprovalTokenBody {
    pub id: String,
    pub approver: KeyId,
    pub subject: KeyId,
    pub governed_intent_hash: String,
    pub request_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold_proposal_hash: Option<String>,
    pub issued_at: u64,
    pub expires_at: u64,
    pub decision: GovernedApprovalDecision,
}

/// Signed approval artifact bound to one governed intent and one request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "JsonObject<ApprovalTokenWire>")]
pub struct GovernedApprovalToken {
    pub id: String,
    pub approver: KeyId,
    pub subject: KeyId,
    pub governed_intent_hash: String,
    pub request_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold_proposal_hash: Option<String>,
    pub issued_at: u64,
    pub expires_at: u64,
    pub decision: GovernedApprovalDecision,
    pub signature: Signature,
}

// Each signing body and its envelope share a closed JSON object. A
// signature must be present on an envelope and absent from a signing body.
// Explicit nulls cannot stand in for absent members.
fn present_approval_field<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> core::result::Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalTokenWire {
    id: String,
    approver: KeyId,
    subject: KeyId,
    governed_intent_hash: String,
    request_id: String,
    #[serde(default, deserialize_with = "present_approval_field")]
    threshold_proposal_hash: Option<String>,
    issued_at: u64,
    expires_at: u64,
    #[serde(deserialize_with = "read_approval_decision")]
    decision: GovernedApprovalDecision,
    #[serde(default, deserialize_with = "present_approval_field")]
    signature: Option<Signature>,
}

// A derived enum also accepts an object with a null payload for a unit
// variant. Only a string is a valid decision in an approval signing body.
fn read_approval_decision<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> core::result::Result<GovernedApprovalDecision, D::Error> {
    let text = String::deserialize(deserializer)?;
    GovernedApprovalDecision::deserialize(serde::de::value::StringDeserializer::new(text))
}

impl GovernedApprovalTokenBody {
    fn validate_proposal_hash(&self) -> Result<()> {
        if self
            .threshold_proposal_hash
            .as_deref()
            .is_some_and(|hash| !is_sha256_hex(hash))
        {
            return Err(Error::CanonicalJson(
                "approval proposal hash must be lowercase SHA-256 hex".into(),
            ));
        }
        Ok(())
    }
}

impl TryFrom<JsonObject<ApprovalTokenWire>> for GovernedApprovalTokenBody {
    type Error = Error;

    fn try_from(JsonObject(wire): JsonObject<ApprovalTokenWire>) -> Result<Self> {
        if wire.signature.is_some() {
            return Err(Error::InvalidSignature(
                "approval token body includes a signature".into(),
            ));
        }
        let body = Self {
            id: wire.id,
            approver: wire.approver,
            subject: wire.subject,
            governed_intent_hash: wire.governed_intent_hash,
            request_id: wire.request_id,
            threshold_proposal_hash: wire.threshold_proposal_hash,
            issued_at: wire.issued_at,
            expires_at: wire.expires_at,
            decision: wire.decision,
        };
        body.validate_proposal_hash()?;
        Ok(body)
    }
}

impl TryFrom<JsonObject<ApprovalTokenWire>> for GovernedApprovalToken {
    type Error = Error;

    fn try_from(JsonObject(mut wire): JsonObject<ApprovalTokenWire>) -> Result<Self> {
        let signature = wire
            .signature
            .take()
            .ok_or_else(|| Error::InvalidSignature("approval token lacks a signature".into()))?;
        let body = GovernedApprovalTokenBody::try_from(JsonObject(wire))?;
        Ok(Self::from_parts(body, signature))
    }
}

impl GovernedApprovalToken {
    #[must_use]
    pub fn body(&self) -> GovernedApprovalTokenBody {
        GovernedApprovalTokenBody {
            id: self.id.clone(),
            approver: self.approver,
            subject: self.subject,
            governed_intent_hash: self.governed_intent_hash.clone(),
            request_id: self.request_id.clone(),
            threshold_proposal_hash: self.threshold_proposal_hash.clone(),
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            decision: self.decision,
        }
    }

    /// Sign a governed approval token body.
    ///
    /// `body.approver` must equal the signer's current signing identity.
    pub fn sign(body: GovernedApprovalTokenBody, signer: &RoleSigner) -> Result<Self> {
        body.validate_proposal_hash()?;
        let signature = sign_approval(
            &body,
            &body.approver,
            signer,
            GOVERNED_APPROVAL_TOKEN_SCHEMA,
            AuthorityRole::Subject,
        )?;
        Ok(Self::from_parts(body, signature))
    }

    fn from_parts(body: GovernedApprovalTokenBody, signature: Signature) -> Self {
        Self {
            id: body.id,
            approver: body.approver,
            subject: body.subject,
            governed_intent_hash: body.governed_intent_hash,
            request_id: body.request_id,
            threshold_proposal_hash: body.threshold_proposal_hash,
            issued_at: body.issued_at,
            expires_at: body.expires_at,
            decision: body.decision,
            signature,
        }
    }

    /// Verify against the caller's independently authorized Subject pin.
    pub fn verify_signature(&self, pinned: &KeyId, keys: &dyn RoleKeyResolver) -> Result<bool> {
        let key = resolve_approval_key(
            &self.approver,
            pinned,
            GOVERNED_APPROVAL_TOKEN_SCHEMA,
            AuthorityRole::Subject,
            keys,
        )?;
        self.verify_under(&key)
    }

    // Quorum verification supplies the exact Subject key from the stored
    // requirement. A current directory lookup cannot replace that key.
    fn verify_under(&self, key: &PublicKey) -> Result<bool> {
        ensure_schema_role(GOVERNED_APPROVAL_TOKEN_SCHEMA, AuthorityRole::Subject)?;
        if key.id() != self.approver {
            return Err(Error::SignerKeyMismatch);
        }
        let body = self.body();
        body.validate_proposal_hash()?;
        wrapped_verdict(verify_wrapped(
            key,
            GOVERNED_APPROVAL_TOKEN_SCHEMA,
            &body,
            &self.signature,
        ))
    }

    /// Two signatures over the same token body share this identity. The
    /// digest alone provides no evidence of signature validity.
    pub fn artifact_digest(&self) -> Result<String> {
        domain_separated_digest(GOVERNED_APPROVAL_TOKEN_DIGEST_DOMAIN, &self.body())
    }

    /// Authenticate first, then enforce the half-open approval window
    /// [issued_at, expires_at) at the caller-supplied Unix time.
    pub fn verify_signature_at(
        &self,
        pinned: &KeyId,
        now: u64,
        keys: &dyn RoleKeyResolver,
    ) -> Result<bool> {
        if !self.verify_signature(pinned, keys)? {
            return Ok(false);
        }
        self.validate_time(now)?;
        Ok(true)
    }

    #[must_use]
    pub fn is_valid_at(&self, now: u64) -> bool {
        now >= self.issued_at && now < self.expires_at
    }

    pub fn validate_time(&self, now: u64) -> Result<()> {
        if now < self.issued_at {
            return Err(Error::CapabilityNotYetValid {
                not_before: self.issued_at,
            });
        }
        if now >= self.expires_at {
            return Err(Error::CapabilityExpired {
                expires_at: self.expires_at,
            });
        }
        Ok(())
    }
}

/// Canonical policy-authority statement that opens one threshold approval window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "JsonObject<ThresholdApprovalProposalWire>")]
pub struct ThresholdApprovalProposalBody {
    pub schema: String,
    pub proposal_id: String,
    pub request_id: String,
    pub governed_intent_hash: String,
    pub subject: KeyId,
    pub authorizing_capability_digest: String,
    pub policy_hash: String,
    pub threshold: u32,
    pub eligible_set_digest: String,
    pub proposal_created_at: u64,
    pub proposal_deadline: u64,
    pub policy_authority: KeyId,
}

impl ThresholdApprovalProposalBody {
    #[must_use]
    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    #[must_use]
    pub fn governed_intent_hash(&self) -> &str {
        &self.governed_intent_hash
    }

    #[must_use]
    pub fn subject(&self) -> &KeyId {
        &self.subject
    }

    #[must_use]
    pub fn authorization_capability_hash(&self) -> &str {
        &self.authorizing_capability_digest
    }

    #[must_use]
    pub fn policy_hash(&self) -> &str {
        &self.policy_hash
    }

    #[must_use]
    pub const fn required(&self) -> u32 {
        self.threshold
    }

    #[must_use]
    pub fn eligible_set_digest(&self) -> &str {
        &self.eligible_set_digest
    }

    #[must_use]
    pub const fn proposal_created_at(&self) -> u64 {
        self.proposal_created_at
    }

    pub fn proposal_deadline(
        proposal_created_at: u64,
        timeout_seconds: u64,
        authorizing_capability_expiry: u64,
        governed_operation_expiry: Option<u64>,
    ) -> Result<u64> {
        let timeout_deadline = proposal_created_at
            .checked_add(timeout_seconds)
            .ok_or_else(|| Error::CanonicalJson("threshold proposal deadline overflow".into()))?;
        Ok(timeout_deadline
            .min(authorizing_capability_expiry)
            .min(governed_operation_expiry.unwrap_or(u64::MAX)))
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema != THRESHOLD_APPROVAL_PROPOSAL_SCHEMA {
            return Err(Error::CanonicalJson(
                "threshold approval proposal schema is unsupported".into(),
            ));
        }
        if self.proposal_id.is_empty()
            || self.proposal_id.trim() != self.proposal_id
            || self.request_id.is_empty()
            || self.request_id.trim() != self.request_id
        {
            return Err(Error::CanonicalJson(
                "threshold proposal identifiers must be canonical text".into(),
            ));
        }
        for (field, value) in [
            ("governed intent hash", self.governed_intent_hash.as_str()),
            (
                "authorizing capability digest",
                self.authorizing_capability_digest.as_str(),
            ),
            ("policy hash", self.policy_hash.as_str()),
            ("eligible set digest", self.eligible_set_digest.as_str()),
        ] {
            if !is_sha256_hex(value) {
                return Err(Error::CanonicalJson(alloc::format!(
                    "threshold proposal {field} must be lowercase SHA-256 hex"
                )));
            }
        }
        if !valid_approval_threshold(self.threshold) {
            return Err(Error::CanonicalJson(
                "threshold proposal quorum must be between 1 and 32".into(),
            ));
        }
        if self.proposal_created_at >= self.proposal_deadline {
            return Err(Error::CanonicalJson(
                "threshold proposal deadline must follow creation time".into(),
            ));
        }
        Ok(())
    }
}

/// Signed threshold proposal issued by the active policy authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "JsonObject<ThresholdApprovalProposalWire>")]
pub struct ThresholdApprovalProposal {
    #[serde(flatten)]
    pub body: ThresholdApprovalProposalBody,
    pub signature: Signature,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ThresholdApprovalProposalWire {
    schema: String,
    proposal_id: String,
    request_id: String,
    governed_intent_hash: String,
    subject: KeyId,
    authorizing_capability_digest: String,
    policy_hash: String,
    threshold: u32,
    eligible_set_digest: String,
    proposal_created_at: u64,
    proposal_deadline: u64,
    policy_authority: KeyId,
    #[serde(default, deserialize_with = "present_approval_field")]
    signature: Option<Signature>,
}

impl TryFrom<JsonObject<ThresholdApprovalProposalWire>> for ThresholdApprovalProposalBody {
    type Error = Error;

    fn try_from(JsonObject(wire): JsonObject<ThresholdApprovalProposalWire>) -> Result<Self> {
        if wire.signature.is_some() {
            return Err(Error::InvalidSignature(
                "proposal body includes a signature".into(),
            ));
        }
        let body = Self {
            schema: wire.schema,
            proposal_id: wire.proposal_id,
            request_id: wire.request_id,
            governed_intent_hash: wire.governed_intent_hash,
            subject: wire.subject,
            authorizing_capability_digest: wire.authorizing_capability_digest,
            policy_hash: wire.policy_hash,
            threshold: wire.threshold,
            eligible_set_digest: wire.eligible_set_digest,
            proposal_created_at: wire.proposal_created_at,
            proposal_deadline: wire.proposal_deadline,
            policy_authority: wire.policy_authority,
        };
        body.validate()?;
        Ok(body)
    }
}

impl TryFrom<JsonObject<ThresholdApprovalProposalWire>> for ThresholdApprovalProposal {
    type Error = Error;

    fn try_from(JsonObject(mut wire): JsonObject<ThresholdApprovalProposalWire>) -> Result<Self> {
        let signature = wire.signature.take().ok_or_else(|| {
            Error::InvalidSignature("threshold approval proposal lacks a signature".into())
        })?;
        let body = ThresholdApprovalProposalBody::try_from(JsonObject(wire))?;
        Ok(Self { body, signature })
    }
}

impl ThresholdApprovalProposal {
    #[must_use]
    pub fn body(&self) -> &ThresholdApprovalProposalBody {
        &self.body
    }

    #[must_use]
    pub fn policy_authority(&self) -> &KeyId {
        &self.body.policy_authority
    }

    pub fn proposal_hash(&self) -> Result<String> {
        self.artifact_digest()
    }

    pub fn sign(body: ThresholdApprovalProposalBody, signer: &RoleSigner) -> Result<Self> {
        body.validate()?;
        let signature = sign_approval(
            &body,
            &body.policy_authority,
            signer,
            THRESHOLD_APPROVAL_PROPOSAL_SCHEMA,
            AuthorityRole::Capability,
        )?;
        Ok(Self { body, signature })
    }

    /// Resolve only the exact Capability authority authorized by stored policy.
    pub fn verify_signature(&self, pinned: &KeyId, keys: &dyn RoleKeyResolver) -> Result<bool> {
        let key = self.resolve_policy_authority(pinned, keys)?;
        self.verify_under(&key)
    }

    fn resolve_policy_authority(
        &self,
        pinned: &KeyId,
        keys: &dyn RoleKeyResolver,
    ) -> Result<PublicKey> {
        resolve_approval_key(
            self.policy_authority(),
            pinned,
            THRESHOLD_APPROVAL_PROPOSAL_SCHEMA,
            AuthorityRole::Capability,
            keys,
        )
    }

    fn verify_under(&self, key: &PublicKey) -> Result<bool> {
        ensure_schema_role(
            THRESHOLD_APPROVAL_PROPOSAL_SCHEMA,
            AuthorityRole::Capability,
        )?;
        if key.id() != self.body.policy_authority {
            return Err(Error::SignerKeyMismatch);
        }
        self.body.validate()?;
        wrapped_verdict(verify_wrapped(
            key,
            THRESHOLD_APPROVAL_PROPOSAL_SCHEMA,
            self.body(),
            &self.signature,
        ))
    }

    pub fn validate_at(&self, now: u64) -> Result<()> {
        self.body.validate()?;
        if now < self.body.proposal_created_at {
            return Err(Error::CapabilityNotYetValid {
                not_before: self.body.proposal_created_at,
            });
        }
        if now >= self.body.proposal_deadline {
            return Err(Error::CapabilityExpired {
                expires_at: self.body.proposal_deadline,
            });
        }
        Ok(())
    }

    /// Replay identity includes the policy authority id and every other
    /// unsigned field. A fresh signature cannot create a new proposal.
    pub fn artifact_digest(&self) -> Result<String> {
        domain_separated_digest(THRESHOLD_APPROVAL_PROPOSAL_DIGEST_DOMAIN, self.body())
    }
}

/// One approval token that passed [`verify_approvals`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedApproval {
    token: GovernedApprovalToken,
    approver: KeyId,
    token_digest: String,
}

impl VerifiedApproval {
    #[must_use]
    pub fn token(&self) -> &GovernedApprovalToken {
        &self.token
    }

    #[must_use]
    pub fn approver(&self) -> KeyId {
        self.approver
    }

    /// The body-only token digest.
    #[must_use]
    pub fn token_digest(&self) -> &str {
        &self.token_digest
    }
}

/// A threshold approval set that passed [`verify_approvals`]: every approver
/// key is eligible and distinct, and their number reaches the threshold.
/// The fields are private, so holding one means every check passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedApprovals {
    approvals: Vec<VerifiedApproval>,
    proposal_hash: String,
    // Retain the verified policy key so set construction can authenticate
    // a different signature over the same proposal without a second lookup.
    policy_authority: PublicKey,
}

impl VerifiedApprovals {
    /// The approvals, ordered by token digest.
    #[must_use]
    pub fn approvals(&self) -> &[VerifiedApproval] {
        &self.approvals
    }

    /// The number of distinct approver keys.
    #[must_use]
    pub fn approver_count(&self) -> usize {
        self.approvals.len()
    }
}

/// Verifies a threshold approval set against its signed proposal and the
/// requirement the proposal was issued under. Used both when admitting a set
/// and when reloading a stored one.
///
/// The caller supplies the exact Capability pin authorized by the stored
/// policy, independently of the proposal. Authenticate the proposal before
/// processing any token, including during historical replay.
///
/// The requirement's eligible-set digest is recomputed from its content and
/// compared with the signed proposal; a digest the requirement carries is
/// never read. Its threshold and policy hash must equal the proposal's. Each
/// token must be bound to the proposal (hash, request, intent, subject),
/// approve, carry a canonical id, lie inside the proposal window, name an
/// eligible approver key and verify under that key. A repeated approver key
/// or token id refuses the whole set; it never counts once. Checks against
/// the current time stay with the caller, because reloads replay past sets.
pub fn verify_approvals(
    tokens: &[GovernedApprovalToken],
    proposal: &ThresholdApprovalProposal,
    requirement: &ThresholdApprovalRequirement,
    expected_policy_authority: &KeyId,
    keys: &dyn RoleKeyResolver,
) -> Result<VerifiedApprovals> {
    if tokens.is_empty() {
        return Err(refused(ThresholdApprovalRefusal::EmptySet));
    }
    if tokens.len() > MAX_THRESHOLD_APPROVAL_TOKENS {
        return Err(refused(ThresholdApprovalRefusal::TooManyApprovals));
    }
    if proposal.policy_authority() != expected_policy_authority {
        return Err(refused(ThresholdApprovalRefusal::ProposalMismatch));
    }
    let policy_authority = proposal.resolve_policy_authority(expected_policy_authority, keys)?;
    if !proposal.verify_under(&policy_authority)? {
        return Err(refused(ThresholdApprovalRefusal::SignatureInvalid));
    }
    // The stored requirement authorizes the Subject keys. Check the role
    // boundary across these independent sources before counting any vote.
    if requirement.eligible_approvers.len() > MAX_THRESHOLD_APPROVAL_TOKENS
        || requirement
            .eligible_approvers
            .iter()
            .any(|entry| entry.public_key.id() == *expected_policy_authority)
    {
        return Err(refused(ThresholdApprovalRefusal::RequirementInvalid));
    }
    let body = proposal.body();
    let computed = ThresholdApprovalRequirement::new(
        requirement.policy_hash.clone(),
        requirement.threshold,
        requirement.eligible_approvers.clone(),
        requirement.directory_version.clone(),
        requirement.timeout_seconds,
    )
    .map_err(|_| refused(ThresholdApprovalRefusal::RequirementInvalid))?;
    if computed.eligible_set_digest() != body.eligible_set_digest
        || computed.required() != body.threshold
        || computed.policy_hash() != body.policy_hash
    {
        return Err(refused(ThresholdApprovalRefusal::RequirementMismatch));
    }
    let proposal_hash = proposal.proposal_hash()?;
    let mut approvers = BTreeSet::new();
    let mut token_ids = BTreeSet::new();
    let mut approvals = Vec::with_capacity(tokens.len());
    for token in tokens {
        if token.threshold_proposal_hash.as_deref() != Some(proposal_hash.as_str())
            || token.request_id != body.request_id
            || token.governed_intent_hash != body.governed_intent_hash
            || token.subject != body.subject
        {
            return Err(refused(ThresholdApprovalRefusal::ProposalMismatch));
        }
        if token.decision != GovernedApprovalDecision::Approved {
            return Err(refused(ThresholdApprovalRefusal::NotApproved));
        }
        if token.id.is_empty()
            || token.id.trim() != token.id
            || token.id.chars().any(char::is_control)
        {
            return Err(refused(ThresholdApprovalRefusal::InvalidTokenId));
        }
        if token.issued_at < body.proposal_created_at
            || token.issued_at >= body.proposal_deadline
            || token.expires_at <= token.issued_at
            || token.expires_at > body.proposal_deadline
        {
            return Err(refused(ThresholdApprovalRefusal::OutsideProposalWindow));
        }
        let approver = token.approver;
        let key = computed
            .eligible_approvers
            .iter()
            .map(|eligible| &eligible.public_key)
            .find(|key| key.id() == approver)
            .ok_or_else(|| refused(ThresholdApprovalRefusal::IneligibleApprover))?;
        if !token.verify_under(key)? {
            return Err(refused(ThresholdApprovalRefusal::SignatureInvalid));
        }
        if !approvers.insert(approver) {
            return Err(refused(ThresholdApprovalRefusal::DuplicateApprover));
        }
        if !token_ids.insert(token.id.as_str()) {
            return Err(refused(ThresholdApprovalRefusal::DuplicateTokenId));
        }
        approvals.push(VerifiedApproval {
            token: token.clone(),
            approver,
            token_digest: token.artifact_digest()?,
        });
    }
    if u32::try_from(approvers.len()).map_or(true, |count| count < body.threshold) {
        return Err(refused(ThresholdApprovalRefusal::BelowThreshold));
    }
    approvals.sort_unstable_by(|left, right| left.token_digest.cmp(&right.token_digest));
    Ok(VerifiedApprovals {
        approvals,
        proposal_hash,
        policy_authority,
    })
}

fn refused(refusal: ThresholdApprovalRefusal) -> Error {
    Error::ThresholdApprovalRefused(refusal)
}

/// A verified approval set. [`ApprovalSetBody::new`] over
/// [`VerifiedApprovals`] is its only constructor, so the fields are private
/// and the type does not deserialize. Stored or received set data decodes
/// as [`ApprovalSetBodyWire`], which has no path back here except through
/// [`verify_approvals`].
///
/// A struct literal from another crate does not build:
///
/// ```compile_fail
/// use chio_core_types::capability::governance::ApprovalSetBody;
/// let _forged = ApprovalSetBody {
///     token_digests: Vec::new(),
///     policy_hash: String::new(),
///     threshold: 1,
///     eligible_set_digest: String::new(),
///     request_id: String::new(),
///     governed_intent_hash: String::new(),
///     subject: unreachable!(),
///     authorizing_capability_digest: String::new(),
///     threshold_proposal_hash: String::new(),
///     proposal_id: String::new(),
///     proposal_created_at: 0,
///     proposal_deadline: 1,
/// };
/// ```
///
/// Neither does decoding one:
///
/// ```compile_fail
/// use chio_core_types::capability::governance::ApprovalSetBody;
/// let _forged: ApprovalSetBody = serde_json::from_str("{}").unwrap();
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApprovalSetBody {
    token_digests: Vec<String>,
    policy_hash: String,
    threshold: u32,
    eligible_set_digest: String,
    request_id: String,
    governed_intent_hash: String,
    subject: KeyId,
    authorizing_capability_digest: String,
    threshold_proposal_hash: String,
    proposal_id: String,
    proposal_created_at: u64,
    proposal_deadline: u64,
}

/// Approval-set data as stored or received. It is not verification
/// evidence and cannot become an [`ApprovalSetBody`]: re-verify the tokens
/// with [`verify_approvals`], build the set with [`ApprovalSetBody::new`],
/// and compare that set's [`ApprovalSetBody::to_wire`] with this value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "JsonObject<ApprovalSetFields>")]
pub struct ApprovalSetBodyWire {
    pub token_digests: Vec<String>,
    pub policy_hash: String,
    pub threshold: u32,
    pub eligible_set_digest: String,
    pub request_id: String,
    pub governed_intent_hash: String,
    pub subject: KeyId,
    pub authorizing_capability_digest: String,
    pub threshold_proposal_hash: String,
    pub proposal_id: String,
    pub proposal_created_at: u64,
    pub proposal_deadline: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalSetFields {
    #[serde(deserialize_with = "read_token_digests")]
    token_digests: Vec<String>,
    policy_hash: String,
    threshold: u32,
    eligible_set_digest: String,
    request_id: String,
    governed_intent_hash: String,
    subject: KeyId,
    authorizing_capability_digest: String,
    threshold_proposal_hash: String,
    proposal_id: String,
    proposal_created_at: u64,
    proposal_deadline: u64,
}

// Bound allocation during decoding. Preserve the received order for exact
// comparison with the digest-sorted verified set.
fn read_token_digests<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> core::result::Result<Vec<String>, D::Error> {
    struct Digests;
    impl<'de> serde::de::Visitor<'de> for Digests {
        type Value = Vec<String>;

        fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("1 to 32 distinct approval token digests")
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> core::result::Result<Self::Value, A::Error> {
            let mut values = Vec::new();
            while let Some(value) = seq.next_element::<String>()? {
                if values.len() == MAX_THRESHOLD_APPROVAL_TOKENS
                    || !is_sha256_hex(&value)
                    || values.contains(&value)
                {
                    return Err(serde::de::Error::custom("invalid approval token digests"));
                }
                values.push(value);
            }
            if values.is_empty() {
                return Err(serde::de::Error::custom(
                    "approval set has no token digests",
                ));
            }
            Ok(values)
        }
    }
    deserializer.deserialize_seq(Digests)
}

impl TryFrom<JsonObject<ApprovalSetFields>> for ApprovalSetBodyWire {
    type Error = Error;

    fn try_from(JsonObject(fields): JsonObject<ApprovalSetFields>) -> Result<Self> {
        if !valid_approval_threshold(fields.threshold) {
            return Err(Error::CanonicalJson(
                "approval set threshold must be between 1 and 32".into(),
            ));
        }
        for digest in [
            &fields.policy_hash,
            &fields.eligible_set_digest,
            &fields.authorizing_capability_digest,
            &fields.threshold_proposal_hash,
        ] {
            if !is_sha256_hex(digest) {
                return Err(Error::CanonicalJson(
                    "approval set digest must be lowercase SHA-256 hex".into(),
                ));
            }
        }
        Ok(Self {
            token_digests: fields.token_digests,
            policy_hash: fields.policy_hash,
            threshold: fields.threshold,
            eligible_set_digest: fields.eligible_set_digest,
            request_id: fields.request_id,
            governed_intent_hash: fields.governed_intent_hash,
            subject: fields.subject,
            authorizing_capability_digest: fields.authorizing_capability_digest,
            threshold_proposal_hash: fields.threshold_proposal_hash,
            proposal_id: fields.proposal_id,
            proposal_created_at: fields.proposal_created_at,
            proposal_deadline: fields.proposal_deadline,
        })
    }
}

impl ApprovalSetBody {
    /// Builds the set from approvals [`verify_approvals`] accepted for this
    /// proposal. There is no constructor from raw digests.
    pub fn new(verified: &VerifiedApprovals, proposal: &ThresholdApprovalProposal) -> Result<Self> {
        let proposal_hash = proposal.proposal_hash()?;
        if verified.proposal_hash != proposal_hash {
            return Err(refused(ThresholdApprovalRefusal::ProposalMismatch));
        }
        if !proposal.verify_under(&verified.policy_authority)? {
            return Err(refused(ThresholdApprovalRefusal::SignatureInvalid));
        }
        let body = proposal.body();
        Ok(Self {
            token_digests: verified
                .approvals
                .iter()
                .map(|approval| approval.token_digest.clone())
                .collect(),
            policy_hash: body.policy_hash.clone(),
            threshold: body.threshold,
            eligible_set_digest: body.eligible_set_digest.clone(),
            request_id: body.request_id.clone(),
            governed_intent_hash: body.governed_intent_hash.clone(),
            subject: body.subject,
            authorizing_capability_digest: body.authorizing_capability_digest.clone(),
            threshold_proposal_hash: proposal_hash,
            proposal_id: body.proposal_id.clone(),
            proposal_created_at: body.proposal_created_at,
            proposal_deadline: body.proposal_deadline,
        })
    }

    pub fn approval_set_hash(&self) -> Result<String> {
        domain_separated_digest(VERIFIED_APPROVAL_SET_DIGEST_DOMAIN, self)
    }

    #[must_use]
    pub fn token_digests(&self) -> &[String] {
        &self.token_digests
    }

    #[must_use]
    pub fn policy_hash(&self) -> &str {
        &self.policy_hash
    }

    #[must_use]
    pub fn threshold(&self) -> u32 {
        self.threshold
    }

    #[must_use]
    pub fn eligible_set_digest(&self) -> &str {
        &self.eligible_set_digest
    }

    #[must_use]
    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    #[must_use]
    pub fn governed_intent_hash(&self) -> &str {
        &self.governed_intent_hash
    }

    #[must_use]
    pub fn subject(&self) -> &KeyId {
        &self.subject
    }

    #[must_use]
    pub fn authorizing_capability_digest(&self) -> &str {
        &self.authorizing_capability_digest
    }

    #[must_use]
    pub fn threshold_proposal_hash(&self) -> &str {
        &self.threshold_proposal_hash
    }

    #[must_use]
    pub fn proposal_id(&self) -> &str {
        &self.proposal_id
    }

    #[must_use]
    pub fn proposal_created_at(&self) -> u64 {
        self.proposal_created_at
    }

    #[must_use]
    pub fn proposal_deadline(&self) -> u64 {
        self.proposal_deadline
    }

    /// The wire form of this verified set, for storage and for comparison
    /// with a decoded [`ApprovalSetBodyWire`].
    #[must_use]
    pub fn to_wire(&self) -> ApprovalSetBodyWire {
        ApprovalSetBodyWire {
            token_digests: self.token_digests.clone(),
            policy_hash: self.policy_hash.clone(),
            threshold: self.threshold,
            eligible_set_digest: self.eligible_set_digest.clone(),
            request_id: self.request_id.clone(),
            governed_intent_hash: self.governed_intent_hash.clone(),
            subject: self.subject,
            authorizing_capability_digest: self.authorizing_capability_digest.clone(),
            threshold_proposal_hash: self.threshold_proposal_hash.clone(),
            proposal_id: self.proposal_id.clone(),
            proposal_created_at: self.proposal_created_at,
            proposal_deadline: self.proposal_deadline,
        }
    }
}

fn domain_separated_digest(domain: &[u8], value: &impl Serialize) -> Result<String> {
    let canonical = canonical_json_bytes(value)?;
    let mut preimage = Vec::with_capacity(domain.len() + canonical.len());
    preimage.extend_from_slice(domain);
    preimage.extend_from_slice(&canonical);
    Ok(sha256_hex(&preimage))
}

fn valid_approval_threshold(threshold: u32) -> bool {
    usize::try_from(threshold)
        .is_ok_and(|value| (1..=MAX_THRESHOLD_APPROVAL_TOKENS).contains(&value))
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(test)]
mod approval_identity_tests {
    use super::*;
    use crate::capability::threshold_approval::ThresholdApproverIdentity;
    use crate::crypto::{DisjointRoleKeys, Keypair};
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};
    use std::sync::Arc;

    struct Fixture {
        policy: RoleSigner,
        approver: RoleSigner,
        pins: DisjointRoleKeys,
        requirement: ThresholdApprovalRequirement,
        proposal: ThresholdApprovalProposal,
        token: GovernedApprovalToken,
    }

    fn signer(role: AuthorityRole, seed: u8) -> RoleSigner {
        RoleSigner::new(role, Arc::new(Keypair::from_seed(&[seed; 32])))
    }

    impl Fixture {
        fn new() -> Result<Self> {
            let policy = signer(AuthorityRole::Capability, 81);
            let approver = signer(AuthorityRole::Subject, 82);
            let policy_key = policy.public_key()?;
            let approver_key = approver.public_key()?;
            let subject = KeyId::from_bytes([0xab; 32]);
            let pins = DisjointRoleKeys::from_pins([
                (AuthorityRole::Capability, policy_key.clone()),
                (AuthorityRole::Subject, approver_key.clone()),
            ])?;
            let requirement = ThresholdApprovalRequirement::new(
                "1".repeat(64),
                1,
                vec![ThresholdApproverIdentity {
                    identifier: "alice".into(),
                    public_key: approver_key.clone(),
                }],
                "directory".into(),
                60,
            )
            .map_err(Error::CanonicalJson)?;
            let proposal = ThresholdApprovalProposal::sign(
                ThresholdApprovalProposalBody {
                    schema: THRESHOLD_APPROVAL_PROPOSAL_SCHEMA.into(),
                    proposal_id: "p".into(),
                    request_id: "r".into(),
                    governed_intent_hash: "2".repeat(64),
                    subject,
                    authorizing_capability_digest: "3".repeat(64),
                    policy_hash: requirement.policy_hash.clone(),
                    threshold: 1,
                    eligible_set_digest: requirement.eligible_set_digest.clone(),
                    proposal_created_at: 10,
                    proposal_deadline: 70,
                    policy_authority: policy_key.id(),
                },
                &policy,
            )?;
            let token = GovernedApprovalToken::sign(
                GovernedApprovalTokenBody {
                    id: "t".into(),
                    approver: approver_key.id(),
                    subject,
                    governed_intent_hash: "2".repeat(64),
                    request_id: "r".into(),
                    threshold_proposal_hash: Some(proposal.proposal_hash()?),
                    issued_at: 12,
                    expires_at: 60,
                    decision: GovernedApprovalDecision::Approved,
                },
                &approver,
            )?;
            Ok(Self {
                policy,
                approver,
                pins,
                requirement,
                proposal,
                token,
            })
        }

        fn verify(
            &self,
            proposal: &ThresholdApprovalProposal,
            token: &GovernedApprovalToken,
        ) -> Result<VerifiedApprovals> {
            verify_approvals(
                core::slice::from_ref(token),
                proposal,
                &self.requirement,
                &self.policy.public_key()?.id(),
                &self.pins,
            )
        }
    }

    fn expected_digest(domain: &str, canonical: &[u8]) -> String {
        hex::encode(
            Sha256::new()
                .chain_update(domain.as_bytes())
                .chain_update([0])
                .chain_update(canonical)
                .finalize(),
        )
    }

    #[test]
    fn approval_preimages_match_independently_spelled_canonical_bodies() -> Result<()> {
        let f = Fixture::new()?;
        // Fixed seeds, fixed member order and literal domains, independent of
        // each production serializer and the domain-separated digest helper.
        let eligible = format!(
            r#"[{{"identifier":"alice","public_key":"{}"}}]"#,
            f.approver.public_key()?.to_text()
        );
        let eligible_hash = expected_digest("chio.approver-set.v1", eligible.as_bytes());
        assert_eq!(eligible_hash, f.requirement.eligible_set_digest);
        let common = format!(
            r#""authorizing_capability_digest":"{}","eligible_set_digest":"{}","governed_intent_hash":"{}""#,
            "3".repeat(64),
            eligible_hash,
            "2".repeat(64)
        );
        let policy_hash = "1".repeat(64);
        let times = format!(
            r#""policy_hash":"{policy_hash}","proposal_created_at":10,"proposal_deadline":70,"proposal_id":"p","request_id":"r""#,
        );
        let subject = "ab".repeat(32);
        let policy_id = f.policy.public_key()?.id();
        let proposal = format!(
            r#"{{{common},"policy_authority":"{policy_id}",{times},"schema":"chio.threshold-approval-proposal.v1","subject":"{subject}","threshold":1}}"#,
        );
        assert_eq!(
            canonical_json_bytes(f.proposal.body())?,
            proposal.as_bytes()
        );
        let proposal_hash =
            expected_digest("chio.threshold-approval-proposal.v1", proposal.as_bytes());
        assert_eq!(proposal_hash, f.proposal.proposal_hash()?);
        let approver = f.approver.public_key()?.id();
        let intent = "2".repeat(64);
        let token = format!(
            r#"{{"approver":"{approver}","decision":"approved","expires_at":60,"governed_intent_hash":"{intent}","id":"t","issued_at":12,"request_id":"r","subject":"{subject}","threshold_proposal_hash":"{proposal_hash}"}}"#,
        );
        assert_eq!(canonical_json_bytes(&f.token.body())?, token.as_bytes());
        let token_hash =
            expected_digest("chio.governed-approval-token-digest.v2", token.as_bytes());
        assert_eq!(token_hash, f.token.artifact_digest()?);
        let set = format!(
            r#"{{{common},{times},"subject":"{subject}","threshold":1,"threshold_proposal_hash":"{proposal_hash}","token_digests":["{token_hash}"]}}"#,
        );
        let body = ApprovalSetBody::new(&f.verify(&f.proposal, &f.token)?, &f.proposal)?;
        assert_eq!(canonical_json_bytes(&body)?, set.as_bytes());
        assert_eq!(
            expected_digest("chio.verified-approval-set.v1", set.as_bytes()),
            body.approval_set_hash()?
        );
        Ok(())
    }

    #[test]
    fn fresh_proposal_and_token_signatures_keep_one_approval_set_identity() -> Result<()> {
        let f = Fixture::new()?;
        let proposal = ThresholdApprovalProposal::sign(f.proposal.body.clone(), &f.policy)?;
        let token = GovernedApprovalToken::sign(f.token.body(), &f.approver)?;
        assert_ne!(proposal.signature, f.proposal.signature);
        assert_ne!(token.signature, f.token.signature);
        assert_eq!(proposal.proposal_hash()?, f.proposal.artifact_digest()?);
        assert_eq!(token.artifact_digest()?, f.token.artifact_digest()?);
        let verified = f.verify(&f.proposal, &f.token)?;
        let first = ApprovalSetBody::new(&verified, &f.proposal)?;
        let second = ApprovalSetBody::new(&f.verify(&proposal, &token)?, &proposal)?;
        assert_eq!(first, ApprovalSetBody::new(&verified, &proposal)?);
        assert_eq!(first.to_wire(), second.to_wire());
        assert_eq!(first.approval_set_hash()?, second.approval_set_hash()?);
        let mut changed = proposal.clone();
        changed.body.policy_authority = KeyId::from_bytes([1; 32]);
        assert_ne!(changed.proposal_hash()?, proposal.proposal_hash()?);
        changed = proposal.clone();
        changed.body.threshold = 2;
        assert_ne!(changed.proposal_hash()?, proposal.proposal_hash()?);
        changed = proposal.clone();
        changed.body.eligible_set_digest = "4".repeat(64);
        assert_ne!(changed.proposal_hash()?, proposal.proposal_hash()?);
        Ok(())
    }

    #[test]
    fn valid_approval_over_the_old_signed_envelope_hash_is_refused() -> Result<()> {
        let f = Fixture::new()?;
        let legacy = expected_digest(
            "chio.threshold-approval-proposal.v1",
            &canonical_json_bytes(&f.proposal)?,
        );
        assert_ne!(legacy, f.proposal.proposal_hash()?);
        let mut body = f.token.body();
        body.threshold_proposal_hash = Some(legacy);
        let token = GovernedApprovalToken::sign(body, &f.approver)?;
        assert!(token.verify_signature(&f.approver.public_key()?.id(), &f.pins)?);
        assert!(matches!(
            f.verify(&f.proposal, &token),
            Err(Error::ThresholdApprovalRefused(
                ThresholdApprovalRefusal::ProposalMismatch
            ))
        ));
        Ok(())
    }

    #[test]
    fn unchanged_proposal_identity_cannot_hide_an_invalid_signature() -> Result<()> {
        let f = Fixture::new()?;
        let verified = f.verify(&f.proposal, &f.token)?;
        let mut other = f.proposal.body.clone();
        other.proposal_id = "another".into();
        let mut forged = f.proposal.clone();
        forged.signature = ThresholdApprovalProposal::sign(other, &f.policy)?.signature;
        assert_eq!(forged.proposal_hash()?, f.proposal.proposal_hash()?);
        assert!(!forged.verify_signature(&f.policy.public_key()?.id(), &f.pins)?);
        assert!(matches!(
            f.verify(&forged, &f.token),
            Err(Error::ThresholdApprovalRefused(
                ThresholdApprovalRefusal::SignatureInvalid
            ))
        ));
        assert!(matches!(
            ApprovalSetBody::new(&verified, &forged),
            Err(Error::ThresholdApprovalRefused(
                ThresholdApprovalRefusal::SignatureInvalid
            ))
        ));
        Ok(())
    }

    #[test]
    fn an_enrolled_capability_signer_cannot_replace_the_policy_pin() -> Result<()> {
        let f = Fixture::new()?;
        let other = signer(AuthorityRole::Capability, 83);
        let expected = f.policy.public_key()?;
        let alternate = other.public_key()?;
        let pins = DisjointRoleKeys::from_pins([
            (AuthorityRole::Capability, expected.clone()),
            (AuthorityRole::Capability, alternate.clone()),
        ])?;
        let mut body = f.proposal.body.clone();
        body.policy_authority = alternate.id();
        let proposal = ThresholdApprovalProposal::sign(body, &other)?;
        let mut token_body = f.token.body();
        token_body.threshold_proposal_hash = Some(proposal.proposal_hash()?);
        let tokens = [GovernedApprovalToken::sign(token_body, &f.approver)?];
        // Exact alternate pin and stored Subject key work, even without a
        // redundant live-directory entry for the eligible approver.
        verify_approvals(&tokens, &proposal, &f.requirement, &alternate.id(), &pins)?;
        assert!(matches!(
            verify_approvals(&tokens, &proposal, &f.requirement, &expected.id(), &pins),
            Err(Error::ThresholdApprovalRefused(
                ThresholdApprovalRefusal::ProposalMismatch
            ))
        ));
        Ok(())
    }

    #[test]
    fn a_policy_authority_cannot_also_supply_its_own_subject_vote() -> Result<()> {
        let f = Fixture::new()?;
        let policy = f.policy.public_key()?;
        let requirement = ThresholdApprovalRequirement::new(
            f.requirement.policy_hash.clone(),
            1,
            vec![ThresholdApproverIdentity {
                identifier: "alice".into(),
                public_key: policy.clone(),
            }],
            f.requirement.directory_version.clone(),
            f.requirement.timeout_seconds,
        )
        .map_err(Error::CanonicalJson)?;
        let mut proposal_body = f.proposal.body.clone();
        proposal_body.eligible_set_digest = requirement.eligible_set_digest.clone();
        let proposal = ThresholdApprovalProposal::sign(proposal_body, &f.policy)?;
        let mut token_body = f.token.body();
        token_body.approver = policy.id();
        token_body.threshold_proposal_hash = Some(proposal.proposal_hash()?);
        let token = GovernedApprovalToken::sign(token_body, &signer(AuthorityRole::Subject, 81))?;
        let subject_only = DisjointRoleKeys::from_pins([(AuthorityRole::Subject, policy.clone())])?;
        assert!(token.verify_signature(&policy.id(), &subject_only)?);
        assert!(proposal.verify_signature(&policy.id(), &f.pins)?);
        assert!(matches!(
            verify_approvals(&[token], &proposal, &requirement, &policy.id(), &f.pins),
            Err(Error::ThresholdApprovalRefused(
                ThresholdApprovalRefusal::RequirementInvalid
            ))
        ));
        Ok(())
    }

    #[test]
    fn approval_resolution_checks_key_identity_role_and_time_independently() -> Result<()> {
        struct Mismatched(PublicKey);
        impl RoleKeyResolver for Mismatched {
            fn resolve(&self, _: AuthorityRole, _: &KeyId) -> Option<PublicKey> {
                Some(self.0.clone())
            }
        }
        let f = Fixture::new()?;
        let policy = f.policy.public_key()?;
        let approver = f.approver.public_key()?;
        let other = Mismatched(signer(AuthorityRole::Subject, 84).public_key()?);
        assert!(matches!(
            f.token.verify_signature(&approver.id(), &other),
            Err(Error::SignerKeyMismatch)
        ));
        assert!(matches!(
            f.proposal.verify_signature(&policy.id(), &other),
            Err(Error::SignerKeyMismatch)
        ));
        let wrong = DisjointRoleKeys::from_pins([
            (AuthorityRole::Subject, policy.clone()),
            (AuthorityRole::Capability, approver.clone()),
        ])?;
        assert!(matches!(
            f.token.verify_signature(&approver.id(), &wrong),
            Err(Error::UnresolvedSigner {
                role: AuthorityRole::Subject
            })
        ));
        assert!(matches!(
            f.proposal.verify_signature(&policy.id(), &wrong),
            Err(Error::UnresolvedSigner {
                role: AuthorityRole::Capability
            })
        ));
        assert!(matches!(
            GovernedApprovalToken::sign(f.token.body(), &signer(AuthorityRole::Capability, 82)),
            Err(Error::RoleRefusedSchema {
                role: AuthorityRole::Capability
            })
        ));
        assert!(matches!(
            ThresholdApprovalProposal::sign(
                f.proposal.body.clone(),
                &signer(AuthorityRole::Subject, 81)
            ),
            Err(Error::RoleRefusedSchema {
                role: AuthorityRole::Subject
            })
        ));

        let pin = approver.id();
        assert!(matches!(
            f.token.verify_signature_at(&pin, 11, &f.pins),
            Err(Error::CapabilityNotYetValid { not_before: 12 })
        ));
        assert!(f.token.verify_signature_at(&pin, 12, &f.pins)?);
        assert!(f.token.verify_signature_at(&pin, 59, &f.pins)?);
        assert!(matches!(
            f.token.verify_signature_at(&pin, 60, &f.pins),
            Err(Error::CapabilityExpired { expires_at: 60 })
        ));
        let mut tampered = f.token;
        tampered.id = "substituted".into();
        assert!(!tampered.verify_signature_at(&pin, 60, &f.pins)?);
        Ok(())
    }

    fn rejects_member<T: serde::de::DeserializeOwned>(original: &Value, field: &str, value: Value) {
        let mut altered = original.clone();
        altered[field] = value;
        assert!(
            serde_json::from_value::<T>(altered).is_err(),
            "accepted {field}"
        );
    }

    #[test]
    fn approval_wire_rejects_embedded_keys_extra_members_nulls_and_invalid_digests() -> Result<()> {
        let f = Fixture::new()?;
        let token = serde_json::to_value(&f.token)?;
        let proposal = serde_json::to_value(&f.proposal)?;
        let public_key = json!(f.policy.public_key()?);
        assert_eq!(
            serde_json::from_value::<GovernedApprovalToken>(token.clone())?,
            f.token
        );
        assert_eq!(
            serde_json::from_value::<ThresholdApprovalProposal>(proposal.clone())?,
            f.proposal
        );
        for field in ["approver", "subject"] {
            rejects_member::<GovernedApprovalToken>(&token, field, public_key.clone());
        }
        for field in ["policy_authority", "subject"] {
            rejects_member::<ThresholdApprovalProposal>(&proposal, field, public_key.clone());
        }
        rejects_member::<GovernedApprovalToken>(
            &token,
            "subject",
            json!(format!("0x{}", "a".repeat(64))),
        );
        rejects_member::<GovernedApprovalToken>(&token, "algorithm", json!("other"));
        rejects_member::<GovernedApprovalToken>(&token, "decision", json!({"approved": null}));
        rejects_member::<GovernedApprovalToken>(&token, "threshold_proposal_hash", Value::Null);
        rejects_member::<GovernedApprovalToken>(
            &token,
            "threshold_proposal_hash",
            json!("A".repeat(64)),
        );
        rejects_member::<GovernedApprovalToken>(&token, "signature", json!("sig1.invalid"));
        rejects_member::<ThresholdApprovalProposal>(&proposal, "eligible_approvers", json!([]));
        rejects_member::<ThresholdApprovalProposal>(&proposal, "keys", json!({}));
        for threshold in [0, 33] {
            rejects_member::<ThresholdApprovalProposal>(&proposal, "threshold", json!(threshold));
        }
        assert!(serde_json::from_value::<GovernedApprovalTokenBody>(token).is_err());
        assert!(serde_json::from_value::<ThresholdApprovalProposalBody>(proposal).is_err());
        assert!(
            serde_json::from_value::<ThresholdApprovalProposal>(serde_json::to_value(
                f.proposal.body()
            )?)
            .is_err()
        );
        let mut denied = f.token.body();
        denied.threshold_proposal_hash = None;
        denied.decision = GovernedApprovalDecision::Denied;
        let denied_json = serde_json::to_value(&denied)?;
        assert!(denied_json.get("threshold_proposal_hash").is_none());
        assert_eq!(
            serde_json::from_value::<GovernedApprovalTokenBody>(denied_json.clone())?,
            denied
        );
        assert!(serde_json::from_value::<GovernedApprovalToken>(denied_json).is_err());
        let denied = GovernedApprovalToken::sign(denied, &f.approver)?;
        assert_eq!(
            serde_json::from_value::<GovernedApprovalToken>(serde_json::to_value(&denied)?)?,
            denied
        );
        Ok(())
    }

    #[test]
    fn approval_set_wire_bounds_count_and_requires_unique_canonical_digests() -> Result<()> {
        let f = Fixture::new()?;
        let body = ApprovalSetBody::new(&f.verify(&f.proposal, &f.token)?, &f.proposal)?;
        let mut wire = serde_json::to_value(&body)?;
        let digest = f.token.artifact_digest()?;
        for invalid in [
            json!([]),
            json!([digest, digest]),
            json!(["x"]),
            json!(["A".repeat(64)]),
        ] {
            rejects_member::<ApprovalSetBodyWire>(&wire, "token_digests", invalid);
        }
        rejects_member::<ApprovalSetBodyWire>(&wire, "subject", json!(f.policy.public_key()?));
        for name in [
            "eligible_set_digest",
            "authorizing_capability_digest",
            "threshold_proposal_hash",
            "policy_hash",
        ] {
            rejects_member::<ApprovalSetBodyWire>(&wire, name, json!("A".repeat(64)));
        }
        for threshold in [0, 33] {
            rejects_member::<ApprovalSetBodyWire>(&wire, "threshold", json!(threshold));
        }
        let mut digests: Vec<_> = (0..32).map(|i| format!("{i:064x}")).collect();
        wire["threshold"] = json!(32);
        wire["token_digests"] = json!(digests);
        assert_eq!(
            serde_json::from_value::<ApprovalSetBodyWire>(wire.clone())?.token_digests,
            digests
        );
        digests.push("f".repeat(64));
        rejects_member::<ApprovalSetBodyWire>(&wire, "token_digests", json!(digests));
        Ok(())
    }

    #[test]
    fn approval_wire_requires_named_objects_for_all_five_records() -> Result<()> {
        let f = Fixture::new()?;
        let mut token = json!([
            f.token.id,
            f.token.approver,
            f.token.subject,
            f.token.governed_intent_hash,
            f.token.request_id,
            f.token.threshold_proposal_hash,
            f.token.issued_at,
            f.token.expires_at,
            f.token.decision,
            f.token.signature
        ]);
        assert!(serde_json::from_value::<GovernedApprovalToken>(token.clone()).is_err());
        token
            .as_array_mut()
            .and_then(Vec::pop)
            .ok_or_else(|| Error::CanonicalJson("missing test signature".into()))?;
        assert!(serde_json::from_value::<GovernedApprovalTokenBody>(token).is_err());

        let p = f.proposal.body();
        let mut proposal = json!([
            p.schema,
            p.proposal_id,
            p.request_id,
            p.governed_intent_hash,
            p.subject,
            p.authorizing_capability_digest,
            p.policy_hash,
            p.threshold,
            p.eligible_set_digest,
            p.proposal_created_at,
            p.proposal_deadline,
            p.policy_authority,
            f.proposal.signature
        ]);
        assert!(serde_json::from_value::<ThresholdApprovalProposal>(proposal.clone()).is_err());
        proposal
            .as_array_mut()
            .and_then(Vec::pop)
            .ok_or_else(|| Error::CanonicalJson("missing test signature".into()))?;
        assert!(serde_json::from_value::<ThresholdApprovalProposalBody>(proposal).is_err());
        let set = json!([
            [f.token.artifact_digest()?],
            p.policy_hash,
            p.threshold,
            p.eligible_set_digest,
            p.request_id,
            p.governed_intent_hash,
            p.subject,
            p.authorizing_capability_digest,
            f.proposal.proposal_hash()?,
            p.proposal_id,
            p.proposal_created_at,
            p.proposal_deadline
        ]);
        assert!(serde_json::from_value::<ApprovalSetBodyWire>(set).is_err());
        Ok(())
    }
}
