//! Liability placement, bound-coverage, and auto-bind artifacts.

use serde::{Deserialize, Serialize};

use crate::capability::scope::MonetaryAmount;
use crate::credit::CreditProviderRiskPackage;
use crate::crypto::RoleKeyResolver;
use crate::receipt::lineage::{SignedBodyRef, SignedExportEnvelope, SignedExportPayload};

use crate::error::MarketError;
use crate::quote::validate_declared_schema;
use crate::{
    validate_positive_money, verify_signed_artifact, LiabilityQuoteDisposition,
    LiabilityQuoteRequestArtifact, LiabilityQuoteResponseArtifact, SignedLiabilityPricingAuthority,
    SignedLiabilityQuoteResponse,
};

/// Buyer-signed acceptance of one quoted response: the selected
/// amounts and the coverage window being placed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct LiabilityPlacementArtifact {
    pub schema: String,
    pub placement_id: String,
    pub issued_at: u64,
    pub quote_response: SignedLiabilityQuoteResponse,
    pub selected_coverage_amount: MonetaryAmount,
    pub selected_premium_amount: MonetaryAmount,
    pub effective_from: u64,
    pub effective_until: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placement_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

impl LiabilityPlacementArtifact {
    /// Fail closed on the placement shape: the embedded quote response
    /// must verify and be quoted (not declined), the selected amounts
    /// must equal the quoted terms, and the effective window must be
    /// ordered and start before the quote expires.
    pub fn validate(&self, keys: &dyn RoleKeyResolver) -> Result<(), MarketError> {
        validate_declared_schema(&self.schema, Self::SCHEMA_ID, "liability placement")?;
        verify_signed_artifact(&self.quote_response, "placement quote_response", keys)?;
        self.quote_response.body.validate(keys)?;
        let quote_request = &self.quote_response.body.quote_request.body;
        let quoted_terms = self
            .quote_response
            .body
            .quoted_terms
            .as_ref()
            .ok_or_else(|| {
                MarketError::state_invalid("placements require a quoted quote response")
            })?;
        if self.quote_response.body.disposition != LiabilityQuoteDisposition::Quoted {
            return Err(MarketError::state_invalid(
                "placements require a quoted quote response",
            ));
        }
        validate_positive_money(
            &self.selected_coverage_amount,
            "placement selected_coverage_amount",
        )?;
        validate_positive_money(
            &self.selected_premium_amount,
            "placement selected_premium_amount",
        )?;
        if self.selected_coverage_amount != quote_request.requested_coverage_amount {
            return Err(MarketError::binding_mismatch(
"placement selected_coverage_amount must match the quote request requested_coverage_amount",
));
        }
        if self.selected_coverage_amount != quoted_terms.quoted_coverage_amount {
            return Err(MarketError::binding_mismatch(
                "placement selected_coverage_amount must match the quoted coverage amount",
            ));
        }
        if self.selected_premium_amount != quoted_terms.quoted_premium_amount {
            return Err(MarketError::binding_mismatch(
                "placement selected_premium_amount must match the quoted premium amount",
            ));
        }
        if self.effective_from != quote_request.requested_effective_from
            || self.effective_until != quote_request.requested_effective_until
        {
            return Err(MarketError::binding_mismatch(
                "placement effective window must match the quote request effective window",
            ));
        }
        if self.effective_until <= self.effective_from {
            return Err(MarketError::window_invalid(
                "placement effective window must have end after start",
            ));
        }
        if self.issued_at >= quoted_terms.expires_at {
            return Err(MarketError::window_invalid(
                "placement cannot be issued after the quote expires",
            ));
        }
        Ok(())
    }
}

/// Signed placement envelope.
pub type SignedLiabilityPlacement = SignedExportEnvelope<LiabilityPlacementArtifact>;

/// Provider-signed confirmation that a placement is bound: the policy
/// number, carrier reference, and the exact bound window and amounts.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct LiabilityBoundCoverageArtifact {
    pub schema: String,
    pub bound_coverage_id: String,
    pub issued_at: u64,
    pub placement: SignedLiabilityPlacement,
    pub policy_number: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carrier_reference: Option<String>,
    pub bound_at: u64,
    pub effective_from: u64,
    pub effective_until: u64,
    pub coverage_amount: MonetaryAmount,
    pub premium_amount: MonetaryAmount,
}

impl LiabilityBoundCoverageArtifact {
    /// Fail closed on the bound-coverage shape: the embedded placement
    /// must verify, and the bound window and amounts must equal what the
    /// placement selected.
    pub fn validate(&self, keys: &dyn RoleKeyResolver) -> Result<(), MarketError> {
        validate_declared_schema(&self.schema, Self::SCHEMA_ID, "liability bound coverage")?;
        verify_signed_artifact(&self.placement, "bound coverage placement", keys)?;
        self.placement.body.validate(keys)?;
        let quote_request = &self.placement.body.quote_response.body.quote_request.body;
        if self.policy_number.trim().is_empty() {
            return Err(MarketError::field_invalid(
                "bound coverage requires policy_number",
            ));
        }
        if self.bound_at < self.placement.body.issued_at {
            return Err(MarketError::window_invalid(
                "bound coverage bound_at cannot precede placement issuance",
            ));
        }
        if self.effective_from != self.placement.body.effective_from
            || self.effective_until != self.placement.body.effective_until
        {
            return Err(MarketError::binding_mismatch(
                "bound coverage effective window must match the placement effective window",
            ));
        }
        if self.effective_until <= self.effective_from {
            return Err(MarketError::window_invalid(
                "bound coverage effective window must have end after start",
            ));
        }
        if self.coverage_amount != self.placement.body.selected_coverage_amount {
            return Err(MarketError::binding_mismatch(
                "bound coverage coverage_amount must match the placement selected_coverage_amount",
            ));
        }
        if self.premium_amount != self.placement.body.selected_premium_amount {
            return Err(MarketError::binding_mismatch(
                "bound coverage premium_amount must match the placement selected_premium_amount",
            ));
        }
        if !quote_request.provider_policy.bound_coverage_supported {
            return Err(MarketError::state_invalid(
"bound coverage cannot be issued because the provider policy does not support bound coverage",
));
        }
        if !quote_request.provider_policy.claims_supported {
            return Err(MarketError::state_invalid(
"bound coverage cannot be issued because the provider policy does not support claims",
));
        }
        Ok(())
    }
}

/// Signed bound coverage envelope.
pub type SignedLiabilityBoundCoverage = SignedExportEnvelope<LiabilityBoundCoverageArtifact>;

/// Automated bind disposition for a quoted response under a pricing
/// authority.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LiabilityAutoBindDisposition {
    AutoBound,
    ManualReview,
    Denied,
}

/// Why an auto-bind was refused or routed to manual review.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LiabilityAutoBindReasonCode {
    AuthorityExpired,
    QuoteExpired,
    AutoBindDisabled,
    CoverageExceedsAuthority,
    PremiumExceedsAuthority,
    CapitalUnavailable,
}

/// One machine-readable refusal reason with its operator description.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LiabilityAutoBindFinding {
    pub code: LiabilityAutoBindReasonCode,
    pub description: String,
}

/// Signed record of an automated bind decision: the authority and
/// quote response consulted, the disposition, the findings behind a
/// refusal, and the placement and bound coverage minted on success.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct LiabilityAutoBindDecisionArtifact {
    pub schema: String,
    pub decision_id: String,
    pub issued_at: u64,
    pub authority: SignedLiabilityPricingAuthority,
    pub quote_response: SignedLiabilityQuoteResponse,
    pub disposition: LiabilityAutoBindDisposition,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<LiabilityAutoBindFinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placement: Option<SignedLiabilityPlacement>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_coverage: Option<SignedLiabilityBoundCoverage>,
}

// Compare only after both paths through the decision have been verified.
// A parent's canonical body includes the signatures on its children. Use
// SignedBodyRef at the leaves and compare each enclosing signer and every
// other field directly. This leaves the signed wire bodies intact.
fn same_leaf<T: SignedExportPayload + Clone>(
    left: &SignedExportEnvelope<T>,
    right: &SignedExportEnvelope<T>,
) -> Result<bool, MarketError> {
    let reference = |artifact: &SignedExportEnvelope<T>| -> Result<SignedBodyRef, MarketError> {
        artifact
            .body_ref()
            .map_err(|_| MarketError::signature_invalid("auto-bind statement reference failed"))
    };
    Ok(reference(left)? == reference(right)?)
}

// Exhaustive patterns force a choice for each new field: plain value or
// independently signed child. The envelope type fixes the signing schema.
macro_rules! compare_statement {
    ($name:ident, $body:ident { $($field:ident,)+ } signed { $($child:ident => $compare:ident,)+ }) => {
        fn $name(
            left: &SignedExportEnvelope<$body>,
            right: &SignedExportEnvelope<$body>,
        ) -> Result<bool, MarketError> {
            let $body { $($field,)+ $($child,)+ } = &left.body;
            Ok(left.signer == right.signer
                $(&& $field == &right.body.$field)+
                $(&& $compare($child, &right.body.$child)?)+)
        }
    };
}

compare_statement!(same_risk_package, CreditProviderRiskPackage {
    schema, generated_at, subject_key, filters, support_boundary, facility_report,
    compliance_score, latest_facility, runtime_assurance, certification, recent_loss_history,
    evidence_refs,
} signed {
    exposure => same_leaf,
    scorecard => same_leaf,
});

compare_statement!(same_request, LiabilityQuoteRequestArtifact {
    schema, quote_request_id, issued_at, provider_policy, requested_coverage_amount,
    requested_effective_from, requested_effective_until, notes,
} signed {
    risk_package => same_risk_package,
});

compare_statement!(same_response, LiabilityQuoteResponseArtifact {
    schema, quote_response_id, issued_at, provider_quote_ref, disposition,
    supersedes_quote_response_id, quoted_terms, decline_reason,
} signed {
    quote_request => same_request,
});

compare_statement!(same_placement, LiabilityPlacementArtifact {
    schema, placement_id, issued_at, selected_coverage_amount, selected_premium_amount,
    effective_from, effective_until, placement_ref, notes,
} signed {
    quote_response => same_response,
});

impl LiabilityAutoBindDecisionArtifact {
    /// Fail closed on the decision shape: authority and quote response
    /// must verify, and the disposition fixes which of findings,
    /// placement, and bound_coverage must be present and cross-bound.
    pub fn validate(&self, keys: &dyn RoleKeyResolver) -> Result<(), MarketError> {
        validate_declared_schema(
            &self.schema,
            Self::SCHEMA_ID,
            "liability auto-bind decision",
        )?;
        verify_signed_artifact(&self.authority, "auto-bind authority", keys)?;
        verify_signed_artifact(&self.quote_response, "auto-bind quote_response", keys)?;
        self.authority.body.validate(keys)?;
        self.quote_response.body.validate(keys)?;
        if self.authority.body.quote_request.body.quote_request_id
            != self.quote_response.body.quote_request.body.quote_request_id
        {
            return Err(MarketError::binding_mismatch(
"auto-bind authority quote_request_id must match the quote response quote_request_id",
));
        }
        if self.authority.body.provider_policy
            != self.quote_response.body.quote_request.body.provider_policy
        {
            return Err(MarketError::binding_mismatch(
                "auto-bind authority provider_policy must match the quote response provider_policy",
            ));
        }
        if !same_request(
            &self.authority.body.quote_request,
            &self.quote_response.body.quote_request,
        )? {
            return Err(MarketError::binding_mismatch(
                "auto-bind authority and quote response must reference the same signed request",
            ));
        }
        match self.disposition {
            LiabilityAutoBindDisposition::AutoBound => {
                let placement = self.placement.as_ref().ok_or_else(|| {
                    MarketError::field_invalid("auto-bound decisions require placement")
                })?;
                let bound_coverage = self.bound_coverage.as_ref().ok_or_else(|| {
                    MarketError::field_invalid("auto-bound decisions require bound_coverage")
                })?;
                verify_signed_artifact(placement, "auto-bind placement", keys)?;
                verify_signed_artifact(bound_coverage, "auto-bind bound coverage", keys)?;
                placement.body.validate(keys)?;
                bound_coverage.body.validate(keys)?;
                if !same_response(&placement.body.quote_response, &self.quote_response)? {
                    return Err(MarketError::binding_mismatch(
                        "auto-bind placement quote_response must match the decision quote_response",
                    ));
                }
                if !same_placement(&bound_coverage.body.placement, placement)? {
                    return Err(MarketError::binding_mismatch(
                        "auto-bind bound coverage placement must match the decision placement",
                    ));
                }
            }
            LiabilityAutoBindDisposition::ManualReview | LiabilityAutoBindDisposition::Denied => {
                if self.placement.is_some() || self.bound_coverage.is_some() {
                    return Err(MarketError::state_invalid(
"manual-review and denied auto-bind decisions cannot embed issued placement or bound coverage",
));
                }
            }
        }
        Ok(())
    }
}

/// Signed auto-bind decision envelope.
pub type SignedLiabilityAutoBindDecision = SignedExportEnvelope<LiabilityAutoBindDecisionArtifact>;

impl chio_core_types::receipt::lineage::SignedExportPayload for LiabilityAutoBindDecisionArtifact {
    const SCHEMA_ID: &'static str = crate::LIABILITY_AUTO_BIND_DECISION_ARTIFACT_SCHEMA;
}

impl chio_core_types::receipt::lineage::SignedExportPayload for LiabilityBoundCoverageArtifact {
    const SCHEMA_ID: &'static str = crate::LIABILITY_BOUND_COVERAGE_ARTIFACT_SCHEMA;
}

impl chio_core_types::receipt::lineage::SignedExportPayload for LiabilityPlacementArtifact {
    const SCHEMA_ID: &'static str = crate::LIABILITY_PLACEMENT_ARTIFACT_SCHEMA;
}
