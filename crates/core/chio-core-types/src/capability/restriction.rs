//! The closed set of capability restriction members.
//!
//! A restriction is any token or grant member that narrows what its issuer
//! granted beyond the plain `(server, tool, operation)` scope match. Every
//! enforcement point must either enforce each restriction it admits or refuse
//! the token. [`CapabilityRestriction::present_in_token`] destructures
//! [`CapabilityToken`], [`ChioScope`] and [`ToolGrant`] exhaustively, so adding
//! a member to any of them fails to compile until it is classified here.

use alloc::vec::Vec;

use serde::{Deserialize, Serialize};

use super::scope::{ChioScope, PromptGrant, ResourceGrant, ToolGrant};
use super::token::CapabilityToken;

/// One restriction member of a capability token or of one of its tool grants.
///
/// The wire name ([`CapabilityRestriction::as_str`]) is the member's field name,
/// and is shared by every implementation and by the cross-implementation
/// restriction vectors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityRestriction {
    /// `caveats`: typed first-party caveats.
    Caveats,
    /// `scope_attenuations`: the attenuation request of an attenuated token.
    ScopeAttenuations,
    /// `attenuation_proof`: the child-scope attenuation witness.
    AttenuationProof,
    /// `aggregate_invocation_budget`: a capability or delegation-family
    /// invocation ceiling.
    AggregateInvocationBudget,
    /// `budget_share_bps`: a sub-agent share of the parent budget.
    BudgetShareBps,
    /// `delegation_chain`: delegation links from the root authority.
    DelegationChain,
    /// Tool grant `constraints`.
    Constraints,
    /// Tool grant `dpop_required: true`.
    DpopRequired,
    /// Tool grant `max_invocations`.
    MaxInvocations,
    /// Tool grant `max_cost_per_invocation`.
    MaxCostPerInvocation,
    /// Tool grant `max_total_cost`.
    MaxTotalCost,
}

impl CapabilityRestriction {
    /// Every restriction member, in declaration order.
    pub const ALL: [Self; 11] = [
        Self::Caveats,
        Self::ScopeAttenuations,
        Self::AttenuationProof,
        Self::AggregateInvocationBudget,
        Self::BudgetShareBps,
        Self::DelegationChain,
        Self::Constraints,
        Self::DpopRequired,
        Self::MaxInvocations,
        Self::MaxCostPerInvocation,
        Self::MaxTotalCost,
    ];

    /// The member's wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Caveats => "caveats",
            Self::ScopeAttenuations => "scope_attenuations",
            Self::AttenuationProof => "attenuation_proof",
            Self::AggregateInvocationBudget => "aggregate_invocation_budget",
            Self::BudgetShareBps => "budget_share_bps",
            Self::DelegationChain => "delegation_chain",
            Self::Constraints => "constraints",
            Self::DpopRequired => "dpop_required",
            Self::MaxInvocations => "max_invocations",
            Self::MaxCostPerInvocation => "max_cost_per_invocation",
            Self::MaxTotalCost => "max_total_cost",
        }
    }

    /// Whether this member belongs to a tool grant rather than the token.
    #[must_use]
    pub const fn is_grant_member(self) -> bool {
        matches!(
            self,
            Self::Constraints
                | Self::DpopRequired
                | Self::MaxInvocations
                | Self::MaxCostPerInvocation
                | Self::MaxTotalCost
        )
    }

    /// The restriction members `grant` carries, in [`Self::ALL`] order.
    #[must_use]
    pub fn present_in_grant(grant: &ToolGrant) -> Vec<Self> {
        let ToolGrant {
            server_id: _,
            tool_name: _,
            operations: _,
            constraints,
            max_invocations,
            max_cost_per_invocation,
            max_total_cost,
            dpop_required,
        } = grant;
        let mut present = Vec::new();
        if !constraints.is_empty() {
            present.push(Self::Constraints);
        }
        if *dpop_required == Some(true) {
            present.push(Self::DpopRequired);
        }
        if max_invocations.is_some() {
            present.push(Self::MaxInvocations);
        }
        if max_cost_per_invocation.is_some() {
            present.push(Self::MaxCostPerInvocation);
        }
        if max_total_cost.is_some() {
            present.push(Self::MaxTotalCost);
        }
        present
    }

    /// The restriction members `token` carries, including those of any tool
    /// grant, deduplicated and in [`Self::ALL`] order.
    #[must_use]
    pub fn present_in_token(token: &CapabilityToken) -> Vec<Self> {
        let CapabilityToken {
            schema: _,
            id: _,
            issuer: _,
            subject: _,
            scope,
            issued_at: _,
            expires_at: _,
            delegation_chain,
            aggregate_invocation_budget,
            caveats,
            scope_attenuations,
            attenuation_proof,
            budget_share_bps,
            signature: _,
        } = token;
        let ChioScope {
            grants,
            resource_grants,
            prompt_grants,
        } = scope;
        // Resource and prompt grants carry no restriction members today. The
        // destructuring keeps that a compile-checked fact.
        for ResourceGrant {
            uri_pattern: _,
            operations: _,
        } in resource_grants
        {}
        for PromptGrant {
            prompt_name: _,
            operations: _,
        } in prompt_grants
        {}

        let mut present = Vec::new();
        if !caveats.is_empty() {
            present.push(Self::Caveats);
        }
        if scope_attenuations
            .as_ref()
            .is_some_and(|items| !items.is_empty())
        {
            present.push(Self::ScopeAttenuations);
        }
        if attenuation_proof.is_some() {
            present.push(Self::AttenuationProof);
        }
        if aggregate_invocation_budget.is_some() {
            present.push(Self::AggregateInvocationBudget);
        }
        if budget_share_bps.is_some() {
            present.push(Self::BudgetShareBps);
        }
        if !delegation_chain.is_empty() {
            present.push(Self::DelegationChain);
        }
        for grant in grants {
            for member in Self::present_in_grant(grant) {
                if !present.contains(&member) {
                    present.push(member);
                }
            }
        }
        present.sort_unstable();
        present
    }
}

impl core::fmt::Display for CapabilityRestriction {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_names_round_trip_through_serde() {
        for member in CapabilityRestriction::ALL {
            let encoded = serde_json::to_value(member).ok();
            assert_eq!(
                encoded,
                Some(serde_json::Value::String(member.as_str().into()))
            );
            let decoded: Option<CapabilityRestriction> =
                serde_json::from_value(serde_json::Value::String(member.as_str().into())).ok();
            assert_eq!(decoded, Some(member));
        }
    }

    #[test]
    fn unknown_restriction_name_is_refused() {
        let decoded: Result<CapabilityRestriction, _> =
            serde_json::from_value(serde_json::Value::String("root_anchor".into()));
        assert!(decoded.is_err());
    }

    #[test]
    fn all_is_sorted_and_unique() {
        let mut sorted = CapabilityRestriction::ALL;
        sorted.sort_unstable();
        assert_eq!(sorted, CapabilityRestriction::ALL);
        assert!(sorted.windows(2).all(|pair| pair[0] != pair[1]));
    }
}
