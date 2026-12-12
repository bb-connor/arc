//! Restriction admission for a capability presented on an HTTP authority route.
//!
//! The HTTP authority (the api-protect proxy, `/chio/evaluate` and chio-tower)
//! authorizes through a projection. Its embedded kernel evaluates a capability
//! the authority mints itself, so it never charges, counts or proves anything
//! on the presented token. The route therefore admits a restriction only when
//! the presented-token check itself enforces it, and refuses every other one.
//! An unclassified member cannot exist: [`CapabilityRestriction`] and
//! [`Constraint`] are matched exhaustively.

use chio_core_types::capability::{
    restriction::CapabilityRestriction,
    scope::{Constraint, Operation, ToolGrant},
    token::CapabilityToken,
};

/// Reason code for a restriction this route cannot enforce.
pub const RESTRICTION_NOT_ENFORCED_ON_THIS_ROUTE: &str = "restriction_not_enforced_on_this_route";

/// Reason code for a presented token that carries a delegation chain.
pub const DELEGATED_CAPABILITY_NOT_SUPPORTED_ON_THIS_ROUTE: &str =
    "delegated_capability_not_supported_on_this_route";

const MEDIATED_ROUTE_HINT: &str = "present it to the kernel-mediated /v1/evaluate route";

const DELEGATION_DETAIL: &str =
    "the projection cannot verify ancestor lineage or admit the sibling budget share";

/// A refusal of a presented token. Its display form starts with the reason
/// code, so every caller and receipt reader sees the stable code first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RouteRefusal {
    code: &'static str,
    member: CapabilityRestriction,
    detail: &'static str,
}

impl RouteRefusal {
    fn not_enforced(member: CapabilityRestriction, detail: &'static str) -> Self {
        Self {
            code: RESTRICTION_NOT_ENFORCED_ON_THIS_ROUTE,
            member,
            detail,
        }
    }
}

impl std::fmt::Display for RouteRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: {}: {}; {MEDIATED_ROUTE_HINT}",
            self.code, self.member, self.detail
        )
    }
}

/// Refuse every token-level restriction member the route cannot enforce.
///
/// Runs after signature and time verification and before any grant matching.
/// Grant members are left to [`refuse_unenforced_grant_restrictions`].
pub(crate) fn refuse_unenforced_token_restrictions(
    token: &CapabilityToken,
) -> Result<(), RouteRefusal> {
    // A delegated token needs sibling-sum budget admission and ancestor
    // lineage, which the projection cannot hold. Refuse it first so no later
    // check weighs an unverified chain.
    if !token.delegation_chain.is_empty() {
        return Err(RouteRefusal {
            code: DELEGATED_CAPABILITY_NOT_SUPPORTED_ON_THIS_ROUTE,
            member: CapabilityRestriction::DelegationChain,
            detail: DELEGATION_DETAIL,
        });
    }
    for member in CapabilityRestriction::present_in_token(token) {
        match member {
            CapabilityRestriction::Caveats => {
                return Err(RouteRefusal::not_enforced(
                    member,
                    "security-bound capabilities require authenticated context-preserving kernel dispatch",
                ));
            }
            CapabilityRestriction::ScopeAttenuations
            | CapabilityRestriction::AttenuationProof
            | CapabilityRestriction::BudgetShareBps => {
                return Err(RouteRefusal::not_enforced(
                    member,
                    "chain-binding requires a trust-root resolver on the HTTP authority path",
                ));
            }
            CapabilityRestriction::AggregateInvocationBudget => {
                return Err(RouteRefusal::not_enforced(
                    member,
                    "the projection does not count invocations against the presented capability",
                ));
            }
            // Refused above, before any other member is weighed. Grant
            // members are decided per grant.
            CapabilityRestriction::DelegationChain
            | CapabilityRestriction::Constraints
            | CapabilityRestriction::DpopRequired
            | CapabilityRestriction::MaxInvocations
            | CapabilityRestriction::MaxCostPerInvocation
            | CapabilityRestriction::MaxTotalCost => {}
        }
    }
    Ok(())
}

/// The tool a request names, when it names one.
#[derive(Clone, Copy)]
pub(crate) struct NamedTool<'a> {
    pub(crate) server_id: &'a str,
    pub(crate) tool_name: &'a str,
}

/// Refuse a grant restriction the route cannot enforce.
///
/// With a named tool, every grant that targets it (server, tool and the
/// `invoke` operation, before constraint matching) is checked. This is a
/// superset of the grants the kernel matcher can select, so no sibling grant
/// can carry an unenforced restriction into the allow. With no named tool,
/// every grant is checked.
pub(crate) fn refuse_unenforced_grant_restrictions(
    token: &CapabilityToken,
    named_tool: Option<NamedTool<'_>>,
) -> Result<(), RouteRefusal> {
    let candidates = token
        .scope
        .grants
        .iter()
        .filter(|grant| named_tool.is_none_or(|tool| grant_targets(grant, tool)));
    for grant in candidates {
        for member in CapabilityRestriction::present_in_grant(grant) {
            match member {
                CapabilityRestriction::DpopRequired => {
                    return Err(RouteRefusal::not_enforced(
                        member,
                        "proof-required capabilities require kernel-mediated dispatch",
                    ));
                }
                CapabilityRestriction::MaxInvocations
                | CapabilityRestriction::MaxCostPerInvocation
                | CapabilityRestriction::MaxTotalCost => {
                    return Err(RouteRefusal::not_enforced(
                        member,
                        "the projection does not charge the presented grant's limits",
                    ));
                }
                CapabilityRestriction::Constraints => {
                    if !grant
                        .constraints
                        .iter()
                        .all(enforced_by_presented_token_match)
                    {
                        return Err(RouteRefusal::not_enforced(
                            member,
                            "the grant carries a constraint that is enforced only by a later kernel stage",
                        ));
                    }
                }
                // `present_in_grant` never yields a token member. Treat one as
                // unenforceable rather than trusting that invariant.
                CapabilityRestriction::Caveats
                | CapabilityRestriction::ScopeAttenuations
                | CapabilityRestriction::AttenuationProof
                | CapabilityRestriction::AggregateInvocationBudget
                | CapabilityRestriction::BudgetShareBps
                | CapabilityRestriction::DelegationChain => {
                    return Err(RouteRefusal::not_enforced(
                        member,
                        "a token member was reported on a grant",
                    ));
                }
            }
        }
    }
    Ok(())
}

fn grant_targets(grant: &ToolGrant, tool: NamedTool<'_>) -> bool {
    (grant.server_id == "*" || grant.server_id == tool.server_id)
        && (grant.tool_name == "*" || grant.tool_name == tool.tool_name)
        && grant.operations.contains(&Operation::Invoke)
}

/// Whether the presented-token scope match (`capability_matches_request`)
/// fully enforces `constraint` against the request arguments and model
/// metadata. Every other kind is deferred to a kernel stage the projection
/// never reaches, or is refused by the kernel matcher only when its grant is
/// selected; both are unenforced on this route.
pub(crate) fn enforced_by_presented_token_match(constraint: &Constraint) -> bool {
    match constraint {
        Constraint::PathPrefix(_)
        | Constraint::DomainExact(_)
        | Constraint::DomainGlob(_)
        | Constraint::RegexMatch(_)
        | Constraint::MaxLength(_)
        | Constraint::MaxArgsSize(_)
        | Constraint::Custom(_, _)
        | Constraint::AudienceAllowlist(_)
        | Constraint::MemoryStoreAllowlist(_)
        | Constraint::MemoryWriteDenyPatterns(_)
        | Constraint::ModelConstraint { .. } => true,
        Constraint::GovernedIntentRequired
        | Constraint::RequireApprovalAbove { .. }
        | Constraint::RequireCumulativeApprovalAbove { .. }
        | Constraint::SellerExact(_)
        | Constraint::MinimumRuntimeAssurance(_)
        | Constraint::MinimumAutonomyTier(_)
        | Constraint::OutputDigestSha256(_)
        | Constraint::RequireFindingPurchase(_)
        | Constraint::RequireFindingRecovery(_)
        | Constraint::TableAllowlist(_)
        | Constraint::ColumnDenylist(_)
        | Constraint::MaxRowsReturned(_)
        | Constraint::OperationClass(_)
        | Constraint::ContentReviewTier(_)
        | Constraint::MaxTransactionAmountUsd(_)
        | Constraint::RequireDualApproval(_) => false,
    }
}
