use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use serde::{Deserialize, Deserializer, Serialize};

use crate::canonical::{canonical_json_bytes, JsonObject};
use crate::crypto::{
    ensure_schema_role, sha256_hex, sign_wrapped_for_identity, verify_wrapped, wrapped_verdict,
    AuthorityRole, KeyId, KeySet, PublicKey, RoleSigner, Signature, Signer,
};
use crate::error::{Error, Result};

use super::aggregate_invocation::AggregateBudgetDelegationMarker;
use super::caveat::GrantSubsetRelation;
use super::cumulative_approval::{
    cumulative_approval_delegation_marker, validate_delegable_scope,
    CumulativeApprovalDelegationMarker,
};
use super::scope::{ChioScope, Constraint, MonetaryAmount, Operation, ToolGrant};
use super::token::CapabilityToken;
use super::validation::{validate_parent_relative_budget_share_bps, MAX_BUDGET_SHARE_BPS};

/// Hash of a canonicalized scope, encoded as lowercase SHA-256 hex.
pub type ScopeHash = String;

/// On-wire attenuation witness. The normalized scope encodings are included
/// so verifiers can hash and check the already-normalized relation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AttenuationWitness {
    pub normalized_parent_scope: String,
    pub normalized_child_scope: String,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "subset_relations"
    )]
    pub subset_relations: Vec<GrantSubsetRelation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub restricted_predicates: Vec<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub aggregate_budget: Option<AggregateBudgetDelegationMarker>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub cumulative_approval: Option<CumulativeApprovalDelegationMarker>,
}

fn subset_relations<'de, D: Deserializer<'de>>(
    d: D,
) -> core::result::Result<Vec<GrantSubsetRelation>, D::Error> {
    let entries = Vec::<JsonObject<GrantSubsetRelation>>::deserialize(d)?;
    Ok(entries.into_iter().map(|entry| entry.0).collect())
}

fn witness_object<'de, D: Deserializer<'de>>(
    d: D,
) -> core::result::Result<AttenuationWitness, D::Error> {
    JsonObject::<AttenuationWitness>::deserialize(d).map(|witness| witness.0)
}

/// Wire proof carried by `CapabilityToken.attenuation_proof`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AttenuationProof {
    pub parent_scope_hash: ScopeHash,
    pub child_scope_hash: ScopeHash,
    #[serde(deserialize_with = "witness_object")]
    pub normalized_subset_proof: AttenuationWitness,
}

/// A link in the delegation chain, recording that `delegator` granted a
/// narrowed capability to `delegatee`.
///
/// Delegation chain-binding: `scope_hash` records the hash of the canonical scope
/// that the delegator authorized at this step. It ties the
/// delegation chain to the underlying capability lineage so a verifier
/// can check `proof.parent_scope_hash == chain.last().scope_hash` and
/// reject inflated parent-scope claims.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(try_from = "JsonObject<LinkWire>")]
pub struct DelegationLink {
    /// Capability ID of the ancestor token delegated at this step.
    pub capability_id: String,
    /// Key id of the agent that delegated.
    pub delegator: KeyId,
    /// Key id of the agent that received the delegation.
    pub delegatee: KeyId,
    /// How the scope was narrowed in this delegation step.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attenuations: Vec<Attenuation>,
    /// Unix timestamp of the delegation.
    pub timestamp: u64,
    /// Delegation chain-binding: SHA-256 hash of the canonical scope authorized
    /// at this hop.
    pub scope_hash: ScopeHash,
    /// Authenticated preservation marker for a delegation-family invocation budget.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aggregate_budget: Option<AggregateBudgetDelegationMarker>,
    /// Authenticated preservation marker for cumulative approval root bindings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cumulative_approval: Option<CumulativeApprovalDelegationMarker>,
    /// Signature by the delegator over the signing wrapper of the other
    /// fields in this link.
    pub signature: Signature,
}

/// The body of a delegation link, used as the signing input.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(try_from = "JsonObject<LinkWire>")]
pub struct DelegationLinkBody {
    pub capability_id: String,
    pub delegator: KeyId,
    pub delegatee: KeyId,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attenuations: Vec<Attenuation>,
    pub timestamp: u64,
    /// Delegation chain-binding: see [`DelegationLink::scope_hash`].
    pub scope_hash: ScopeHash,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aggregate_budget: Option<AggregateBudgetDelegationMarker>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cumulative_approval: Option<CumulativeApprovalDelegationMarker>,
}

/// Signing-wrapper schema id of a delegation link.
pub const CHIO_DELEGATION_LINK_SCHEMA: &str = "chio.delegation-link.v1";

// Both shapes use the same closed object. A missing signature is legal only
// for a signing body. Present members must decode as their non-null type.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkWire {
    capability_id: String,
    delegator: KeyId,
    delegatee: KeyId,
    #[serde(default)]
    attenuations: Vec<JsonObject<Attenuation>>,
    timestamp: u64,
    scope_hash: ScopeHash,
    #[serde(default, deserialize_with = "present")]
    aggregate_budget: Option<JsonObject<AggregateBudgetDelegationMarker>>,
    #[serde(default, deserialize_with = "present")]
    cumulative_approval: Option<JsonObject<CumulativeApprovalDelegationMarker>>,
    #[serde(default, deserialize_with = "present")]
    signature: Option<Signature>,
}

fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> core::result::Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

impl TryFrom<JsonObject<LinkWire>> for DelegationLinkBody {
    type Error = Error;

    fn try_from(JsonObject(wire): JsonObject<LinkWire>) -> Result<Self> {
        if wire.signature.is_some() {
            return Err(Error::InvalidSignature(
                "delegation link body contains a signature".into(),
            ));
        }
        let body = Self {
            capability_id: wire.capability_id,
            delegator: wire.delegator,
            delegatee: wire.delegatee,
            attenuations: wire.attenuations.into_iter().map(|step| step.0).collect(),
            timestamp: wire.timestamp,
            scope_hash: wire.scope_hash,
            aggregate_budget: wire.aggregate_budget.map(|marker| marker.0),
            cumulative_approval: wire.cumulative_approval.map(|marker| marker.0),
        };
        body.validate()?;
        Ok(body)
    }
}

impl TryFrom<JsonObject<LinkWire>> for DelegationLink {
    type Error = Error;

    fn try_from(JsonObject(mut wire): JsonObject<LinkWire>) -> Result<Self> {
        let signature = wire
            .signature
            .take()
            .ok_or_else(|| Error::InvalidSignature("delegation link lacks a signature".into()))?;
        Ok(Self::from_parts(
            DelegationLinkBody::try_from(JsonObject(wire))?,
            signature,
        ))
    }
}

impl DelegationLinkBody {
    fn validate(&self) -> Result<()> {
        if self.capability_id.is_empty() {
            return Err(Error::DelegationChainBroken {
                reason: "delegation link lacks a capability id".into(),
            });
        }
        if self.scope_hash.len() != 64
            || !self
                .scope_hash
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(Error::DelegationChainBroken {
                reason: "delegation scope hash must be lowercase SHA-256 hex".into(),
            });
        }
        if let Some(marker) = &self.aggregate_budget {
            marker.validate()?;
        }
        if let Some(marker) = &self.cumulative_approval {
            marker.validate()?;
        }
        Ok(())
    }
}

impl DelegationLink {
    /// Sign a delegation link with the subject that authorized this hop.
    pub fn sign(body: DelegationLinkBody, signer: &RoleSigner) -> Result<Self> {
        ensure_schema_role(CHIO_DELEGATION_LINK_SCHEMA, AuthorityRole::Subject)?;
        if signer.role() != AuthorityRole::Subject {
            return Err(Error::RoleRefusedSchema {
                role: signer.role(),
            });
        }
        let key = signer.public_key()?;
        if key.id() != body.delegator {
            return Err(Error::SignerKeyMismatch);
        }
        body.validate()?;
        let (outcome, _) =
            sign_wrapped_for_identity(signer, &key, CHIO_DELEGATION_LINK_SCHEMA, &body)?;
        Ok(Self::from_parts(body, outcome.signature))
    }

    fn from_parts(body: DelegationLinkBody, signature: Signature) -> Self {
        Self {
            capability_id: body.capability_id,
            delegator: body.delegator,
            delegatee: body.delegatee,
            attenuations: body.attenuations,
            timestamp: body.timestamp,
            scope_hash: body.scope_hash,
            aggregate_budget: body.aggregate_budget,
            cumulative_approval: body.cumulative_approval,
            signature,
        }
    }

    /// Extract the signable body.
    #[must_use]
    pub fn body(&self) -> DelegationLinkBody {
        DelegationLinkBody {
            capability_id: self.capability_id.clone(),
            delegator: self.delegator,
            delegatee: self.delegatee,
            attenuations: self.attenuations.clone(),
            timestamp: self.timestamp,
            scope_hash: self.scope_hash.clone(),
            aggregate_budget: self.aggregate_budget.clone(),
            cumulative_approval: self.cumulative_approval.clone(),
        }
    }

    /// Verify this hop under the key identified by its delegator. This does
    /// not establish the token issuer or the scope of its authority.
    pub fn verify_signature(&self, pinned: &PublicKey) -> Result<bool> {
        ensure_schema_role(CHIO_DELEGATION_LINK_SCHEMA, AuthorityRole::Subject)?;
        if self.delegator != pinned.id() {
            return Err(Error::SignerKeyMismatch);
        }
        let body = self.body();
        body.validate()?;
        wrapped_verdict(verify_wrapped(
            pinned,
            CHIO_DELEGATION_LINK_SCHEMA,
            &body,
            &self.signature,
        ))
    }
}

/// Describes how a scope was narrowed during delegation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Attenuation {
    /// A tool was removed from the scope.
    RemoveTool {
        server_id: String,
        tool_name: String,
    },
    /// An operation was removed from a tool grant.
    RemoveOperation {
        server_id: String,
        tool_name: String,
        operation: Operation,
    },
    /// A constraint was added to a tool grant.
    AddConstraint {
        server_id: String,
        tool_name: String,
        constraint: Constraint,
    },
    /// The invocation budget was reduced.
    ReduceBudget {
        server_id: String,
        tool_name: String,
        max_invocations: u32,
    },
    /// The expiration was shortened.
    ShortenExpiry { new_expires_at: u64 },
    /// The per-invocation cost cap was tightened during delegation.
    ReduceCostPerInvocation {
        server_id: String,
        tool_name: String,
        max_cost_per_invocation: MonetaryAmount,
    },
    /// The total cost budget was reduced during delegation.
    ReduceTotalCost {
        server_id: String,
        tool_name: String,
        max_total_cost: MonetaryAmount,
    },
}

/// The unsigned table supplies link keys only. The issuer is independently
/// resolved for the token and cannot appear even as a delegator.
pub(super) fn validate_delegation_keys(
    chain: &[DelegationLink],
    issuer: &KeyId,
    keys: Option<&KeySet>,
) -> Result<()> {
    let Some(keys) = keys else {
        return if chain.is_empty() {
            Ok(())
        } else {
            Err(Error::InvalidKeyId("delegation chain requires keys".into()))
        };
    };
    if chain.is_empty() {
        return Err(Error::InvalidKeyId(
            "empty delegation chain forbids keys".into(),
        ));
    }
    if keys.get(issuer).is_some() {
        return Err(Error::InvalidKeyId(
            "issuer cannot appear in delegation keys".into(),
        ));
    }
    let delegators: BTreeSet<_> = chain.iter().map(|link| link.delegator).collect();
    if keys.len() != delegators.len() || delegators.iter().any(|id| keys.get(id).is_none()) {
        return Err(Error::InvalidKeyId(
            "keys must contain exactly the distinct delegators".into(),
        ));
    }
    Ok(())
}

/// Validate an entire delegation chain.
///
/// Checks that:
/// 1. The table names exactly the delegators, excludes the issuer, and each link verifies.
/// 2. Adjacent links are connected (`link[i].delegatee == link[i+1].delegator`).
/// 3. Timestamps are non-decreasing.
/// 4. The chain length does not exceed `max_depth` (if provided).
///
/// Note: this entry point does NOT enforce chain-binding (the
/// `parent_scope_hash` invariant). Callers verifying attenuated tokens must
/// use [`validate_delegation_chain_with_trust_root`], which refuses inflated
/// parent-scope claims.
pub fn validate_delegation_chain(
    chain: &[DelegationLink],
    max_depth: Option<u32>,
    issuer: &KeyId,
    keys: Option<&KeySet>,
) -> Result<()> {
    if let Some(max) = max_depth {
        let len = u32::try_from(chain.len()).unwrap_or(u32::MAX);
        if len > max {
            return Err(Error::DelegationDepthExceeded { depth: len, max });
        }
    }

    ensure_schema_role(CHIO_DELEGATION_LINK_SCHEMA, AuthorityRole::Subject)?;
    validate_delegation_keys(chain, issuer, keys)?;
    for (i, link) in chain.iter().enumerate() {
        let pinned = keys
            .and_then(|table| table.get(&link.delegator))
            .ok_or_else(|| Error::InvalidKeyId(format!("missing delegator at link {i}")))?;
        let sig_valid = link.verify_signature(pinned)?;
        if !sig_valid {
            return Err(Error::DelegationChainBroken {
                reason: format!("signature invalid at link index {i}"),
            });
        }

        if let Some(prev) = i.checked_sub(1).and_then(|index| chain.get(index)) {
            if prev.delegatee != link.delegator {
                return Err(Error::DelegationChainBroken {
                    reason: format!("link {i} delegator does not match link {} delegatee", i - 1),
                });
            }
            if link.timestamp < prev.timestamp {
                return Err(Error::DelegationChainBroken {
                    reason: format!(
                        "link {i} timestamp ({}) precedes link {} timestamp ({})",
                        link.timestamp,
                        i - 1,
                        prev.timestamp
                    ),
                });
            }
        }
    }

    Ok(())
}

fn unsupported_multi_hop_attenuation() -> Error {
    Error::DelegationChainBroken {
        reason: "multi-hop attenuated delegation chains require per-hop child-scope witnesses"
            .into(),
    }
}

/// Validate a delegation chain under the chain-binding rule.
///
/// Defends against parent-scope inflation: an issuer with true authority
/// `scope_X` must not be able to mint an attenuated token claiming
/// `parent_scope = scope_BIGGER` with an internally-consistent
/// `attenuation_proof`, which is possible whenever nothing ties
/// `parent_scope_hash` to the issuer's actual upstream parent capability.
/// This verifier requires:
///
/// 1. Every link in the chain populates `scope_hash` (chains lacking
///    chain-binding are rejected fail-closed).
/// 2. The first hop's `scope_hash` equals `trust_root_scope_hash`.
/// 3. Multi-hop attenuated chains are rejected until delegation links carry
///    per-hop child-scope witnesses. With only one `scope_hash` per link, a
///    verifier cannot prove that link N's advertised parent scope was actually
///    received from link N-1.
/// 4. The leaf capability token's `attenuation_proof.parent_scope_hash`
///    is checked against `chain.last().scope_hash` by
///    [`CapabilityToken::validate_chain_binding`].
///
/// Scope hashes alone cannot prove per-hop subset relations because the
/// full parent and child scopes are not carried on every delegation link.
/// Callers that need per-hop semantic attenuation must carry explicit
/// witnesses for each hop.
///
/// The signature, connectivity, and timestamp checks from the v1 entry
/// point are also enforced.
pub fn validate_delegation_chain_with_trust_root(
    chain: &[DelegationLink],
    max_depth: Option<u32>,
    trust_root_scope_hash: &ScopeHash,
    issuer: &KeyId,
    keys: Option<&KeySet>,
) -> Result<()> {
    validate_delegation_chain(chain, max_depth, issuer, keys)?;

    if chain.len() > 1 {
        return Err(unsupported_multi_hop_attenuation());
    }

    if let Some(link) = chain.first() {
        if &link.scope_hash != trust_root_scope_hash {
            return Err(Error::DelegationChainBroken {
                reason: "delegation chain link 0 scope_hash does not match trust root scope hash"
                    .to_string(),
            });
        }
    }
    Ok(())
}

/// Returns whether a parent tool grant covers an attenuation step addressed by
/// `(server_id, tool_name)`.
///
/// Wildcard parent grants are honored with the same coverage semantics as
/// [`super::scope::ToolGrant::is_subset_of`]: a parent grant whose `server_id`
/// or `tool_name` is `"*"` covers a concrete child step. A concrete-child step
/// against a `*:*` parent grant is therefore a legitimate narrowing, not a
/// widening.
fn parent_grant_covers_target(
    grant: &super::scope::ToolGrant,
    server_id: &str,
    tool_name: &str,
) -> bool {
    (grant.server_id == "*" || grant.server_id == server_id)
        && (grant.tool_name == "*" || grant.tool_name == tool_name)
}

/// Returns whether an attenuation step's `(server_id, tool_name)` target and a
/// child tool grant address the same authority, honoring wildcards on EITHER
/// side.
///
/// The reflection check must catch two symmetric under-declaration shapes:
///
/// * Wildcard STEP TARGET vs concrete child grant. A `*:*` parent delegates a
///   concrete `srv-a:tool-x` child while declaring
///   `RemoveOperation { server_id: "*", tool_name: "*" }`; the concrete child
///   grant must still be inspected so an un-reflected removal is rejected.
/// * Concrete STEP TARGET vs wildcard child grant. A `*:*` parent delegates a
///   `*:*` child while declaring a concrete `srv-a:tool-x` removal; the child
///   retains that concrete authority through its wildcard grant, so the
///   wildcard child grant must still be inspected. Otherwise `delegate` signs
///   the link, yet chio-kernel's declared-attenuation check rejects the token
///   later (mint and kernel disagree).
///
/// A one-directional matcher (matching only when one specific side is wildcard)
/// misses the other shape and lets an under-declared link through. This matcher
/// is therefore bidirectional: for each field it matches when EITHER the step
/// target OR the child grant is `"*"`, or when the two concrete values are
/// equal. That mirrors the wildcard coverage semantics of
/// [`super::scope::ToolGrant::is_subset_of`] while keeping the reflection check
/// fail-closed in both directions.
fn step_target_covers_child_grant(
    grant: &super::scope::ToolGrant,
    step_server_id: &str,
    step_tool_name: &str,
) -> bool {
    (step_server_id == "*" || grant.server_id == "*" || step_server_id == grant.server_id)
        && (step_tool_name == "*" || grant.tool_name == "*" || step_tool_name == grant.tool_name)
}

/// Iterate over every parent tool grant that covers an attenuation step's
/// `(server_id, tool_name)` address.
///
/// Steps are addressed by `(server_id, tool_name)`. A step that references a
/// grant the parent never held is itself a widening (it asserts authority over
/// a tool outside the parent's scope) and must be rejected fail-closed. Several
/// parent grants can cover the same concrete target at once: a broad `*:*`
/// grant and a later concrete `srv-a:tool-x` grant both match. Step validation
/// therefore considers *all* covering grants rather than only the first, so a
/// step that narrows against any one of them is accepted (see
/// [`step_matches_any_covering_grant`]).
fn covering_parent_grants<'a>(
    parent: &'a ChioScope,
    server_id: &'a str,
    tool_name: &'a str,
) -> impl Iterator<Item = &'a super::scope::ToolGrant> {
    parent
        .grants
        .iter()
        .filter(move |grant| parent_grant_covers_target(grant, server_id, tool_name))
}

/// Accept a step when at least one covering parent grant satisfies the
/// variant-specific narrowing `predicate`, fail-closed otherwise.
///
/// Overlapping parent grants are order-independent: a broad `*:*` grant that
/// lacks the targeted operation (or cost cap) must not mask a later concrete
/// grant that holds it. Subset validation already accepts a child grant covered
/// by *any* parent grant, so step validation mirrors that by checking every
/// covering grant and accepting if any one of them makes the step a true
/// narrowing. When no covering grant exists at all, the step targets a tool the
/// parent never held: reject as a widening.
fn step_matches_any_covering_grant<F>(
    parent_scope: &ChioScope,
    server_id: &str,
    tool_name: &str,
    predicate: F,
    reason: impl FnOnce() -> String,
) -> Result<()>
where
    F: Fn(&super::scope::ToolGrant) -> bool,
{
    let mut covered = false;
    for grant in covering_parent_grants(parent_scope, server_id, tool_name) {
        covered = true;
        if predicate(grant) {
            return Ok(());
        }
    }
    if !covered {
        return Err(Error::AttenuationViolation {
            reason: format!(
                "attenuation step targets tool {server_id}:{tool_name} not present in parent scope"
            ),
        });
    }
    Err(Error::AttenuationViolation { reason: reason() })
}

/// Validate that a single attenuation step is a TRUE narrowing of the parent.
///
/// Check the parent scope and, when an authenticated parent token is
/// available, its expiry. Raising a cap, targeting a tool the parent
/// never held, or extending a known parent expiry returns
/// [`Error::AttenuationViolation`]. Removing tools, removing operations, and
/// adding constraints are narrowings by construction, but the targeted grant
/// must still exist in the parent so a step cannot smuggle in fresh authority.
///
/// Steps are validated against *every* covering parent grant rather than only
/// the first match, so an overlapping `*:*` grant cannot mask a later concrete
/// grant that legitimately holds the targeted operation or cost cap.
fn validate_attenuation_step(
    parent_scope: &ChioScope,
    parent_expires_at: Option<u64>,
    step: &Attenuation,
) -> Result<()> {
    match step {
        Attenuation::RemoveTool {
            server_id,
            tool_name,
        }
        | Attenuation::AddConstraint {
            server_id,
            tool_name,
            ..
        } => {
            // Removing a tool or adding a constraint is a narrowing; some grant
            // must cover the target in the parent so the step cannot fabricate
            // authority. Any covering grant suffices.
            step_matches_any_covering_grant(
                parent_scope,
                server_id,
                tool_name,
                |_grant| true,
                || "covering grant predicate rejected".to_string(),
            )
        }
        Attenuation::RemoveOperation {
            server_id,
            tool_name,
            operation,
        } => step_matches_any_covering_grant(
            parent_scope,
            server_id,
            tool_name,
            |grant| grant.operations.contains(operation),
            || {
                format!(
                    "attenuation step removes operation {operation:?} from {server_id}:{tool_name} but no covering parent grant holds it"
                )
            },
        ),
        Attenuation::ReduceBudget {
            server_id,
            tool_name,
            max_invocations,
        } => step_matches_any_covering_grant(
            parent_scope,
            server_id,
            tool_name,
            // Parent uncapped (None) accepts any finite child cap: that narrows.
            |grant| {
                grant
                    .max_invocations
                    .is_none_or(|cap| *max_invocations <= cap)
            },
            || {
                format!(
                    "attenuation step raises max_invocations for {server_id}:{tool_name} to {max_invocations}, above every covering parent cap"
                )
            },
        ),
        Attenuation::ReduceCostPerInvocation {
            server_id,
            tool_name,
            max_cost_per_invocation,
        } => step_matches_any_covering_grant(
            parent_scope,
            server_id,
            tool_name,
            |grant| {
                cost_narrows(
                    grant.max_cost_per_invocation.as_ref(),
                    max_cost_per_invocation,
                )
            },
            || {
                format!(
                    "attenuation step does not narrow max_cost_per_invocation for {server_id}:{tool_name} against any covering parent grant (same currency, not above parent cap required)"
                )
            },
        ),
        Attenuation::ReduceTotalCost {
            server_id,
            tool_name,
            max_total_cost,
        } => step_matches_any_covering_grant(
            parent_scope,
            server_id,
            tool_name,
            |grant| cost_narrows(grant.max_total_cost.as_ref(), max_total_cost),
            || {
                format!(
                    "attenuation step does not narrow max_total_cost for {server_id}:{tool_name} against any covering parent grant (same currency, not above parent cap required)"
                )
            },
        ),
        Attenuation::ShortenExpiry { new_expires_at } => {
            // A scope witness carries no parent lifetime. The child must
            // still honor this bound even when the parent token is absent.
            let Some(parent_expires_at) = parent_expires_at else {
                return Ok(());
            };
            if *new_expires_at > parent_expires_at {
                return Err(Error::AttenuationViolation {
                    reason: format!(
                        "attenuation step extends expiry to {new_expires_at}, beyond parent expires_at {parent_expires_at}"
                    ),
                });
            }
            Ok(())
        }
    }
}

/// Shared reduce-only predicate for the two monetary-cost attenuation steps.
///
/// A cost cap narrows only when it is denominated in the same currency as the
/// parent's cap and does not exceed it. A parent with no cap (`None`) accepts
/// any child cap as a narrowing.
fn cost_narrows(parent_cap: Option<&MonetaryAmount>, child_cap: &MonetaryAmount) -> bool {
    match parent_cap {
        // Parent uncapped: introducing any finite cap is a narrowing.
        None => true,
        Some(parent_cap) => {
            child_cap.currency == parent_cap.currency && child_cap.units <= parent_cap.units
        }
    }
}

/// Validate every attenuation step against the parent capability, fail-closed.
///
/// Returns `Ok(())` only when all steps are true narrowings. The first
/// widening step short-circuits with an [`Error::AttenuationViolation`].
fn validate_attenuation_steps(
    parent_scope: &ChioScope,
    parent_expires_at: u64,
    steps: &[Attenuation],
) -> Result<()> {
    for step in steps {
        validate_attenuation_step(parent_scope, Some(parent_expires_at), step)?;
    }
    Ok(())
}

/// Check an authenticated parent's own declarations before using its grants.
/// This is separate from verifying the issuer signature on the envelope.
pub(super) fn validate_parent_declarations(parent: &CapabilityToken) -> Result<()> {
    validate_steps_reflected_in_child(
        &parent.scope,
        parent.expires_at,
        parent.scope_attenuations.as_deref().unwrap_or_default(),
    )
}

/// Check the scope side of both declarations after binding a one-hop proof
/// to its signed predecessor. A witness is no substitute for root trust.
pub(super) fn validate_linked_scope(
    parent: &ChioScope,
    child: &ChioScope,
    link_steps: &[Attenuation],
    token_steps: &[Attenuation],
) -> Result<()> {
    validate_delegable_attenuation(parent, child)?;
    for step in link_steps.iter().chain(token_steps) {
        validate_attenuation_step(parent, None, step)?;
    }
    Ok(())
}

/// Check the signed first-hop declarations against both ends of the hop.
/// The caller separately authenticates the parent and link and checks the
/// child's scope, validity window and budget share against that parent.
pub(super) fn validate_first_hop_declarations(
    parent: &CapabilityToken,
    child_scope: &ChioScope,
    child_expires_at: u64,
    steps: &[Attenuation],
) -> Result<()> {
    validate_attenuation_steps(&parent.scope, parent.expires_at, steps)?;
    validate_steps_reflected_in_child(child_scope, child_expires_at, steps)
}

/// Validate that every declared attenuation step is actually reflected in the
/// resulting child scope and expiry, fail-closed.
///
/// `validate_attenuation_steps` proves each step is reduce-only against the
/// parent, but a step that reduces the parent is not necessarily mirrored by
/// the child the caller is minting: a receipt could declare
/// `AddConstraint(MaxLength(8))` while the child grant carries no such
/// constraint. The kernel's declared-attenuation validation
/// (`chio-kernel`'s `validate_declared_attenuations`) later rejects such a
/// child because the signed link and the child scope disagree, so this helper
/// rejects the same inconsistencies at mint time and never emits an unusable
/// receipt. The per-variant semantics intentionally mirror the kernel:
///
/// * `RemoveTool`: no child grant may still cover the removed tool.
/// * `RemoveOperation`: no covering child grant may still hold the operation.
/// * `AddConstraint`: every covering child grant must carry the constraint.
/// * `ReduceBudget`: every covering child grant must be capped at or below the
///   declared `max_invocations` (an uncapped child contradicts the step).
/// * `ReduceCostPerInvocation` / `ReduceTotalCost`: every covering child grant
///   must be capped, same-currency, and at or below the declared ceiling.
/// * `ShortenExpiry`: the child expiry must be at or before the declared bound.
///
/// Check each declaration source independently against the same child.
/// An empty slice imposes no conditions and cannot override another source.
pub(super) fn validate_steps_reflected_in_child(
    child_scope: &ChioScope,
    child_expires_at: u64,
    steps: &[Attenuation],
) -> Result<()> {
    for step in steps {
        match step {
            Attenuation::RemoveTool {
                server_id,
                tool_name,
            } => {
                if child_scope
                    .grants
                    .iter()
                    .any(|grant| step_target_covers_child_grant(grant, server_id, tool_name))
                {
                    return Err(Error::AttenuationViolation {
                        reason: format!(
                            "declared RemoveTool step for {server_id}:{tool_name} is not reflected in the child scope; the child still grants the removed tool"
                        ),
                    });
                }
            }
            Attenuation::RemoveOperation {
                server_id,
                tool_name,
                operation,
            } => {
                if child_scope.grants.iter().any(|grant| {
                    step_target_covers_child_grant(grant, server_id, tool_name)
                        && grant.operations.contains(operation)
                }) {
                    return Err(Error::AttenuationViolation {
                        reason: format!(
                            "declared RemoveOperation step ({operation:?}) for {server_id}:{tool_name} is not reflected in the child scope; the child still grants the operation"
                        ),
                    });
                }
            }
            Attenuation::AddConstraint {
                server_id,
                tool_name,
                constraint,
            } => {
                if child_scope.grants.iter().any(|grant| {
                    step_target_covers_child_grant(grant, server_id, tool_name)
                        && !grant.constraints.contains(constraint)
                }) {
                    return Err(Error::AttenuationViolation {
                        reason: format!(
                            "declared AddConstraint step for {server_id}:{tool_name} is not reflected in the child scope; a covering child grant is missing the constraint"
                        ),
                    });
                }
            }
            Attenuation::ReduceBudget {
                server_id,
                tool_name,
                max_invocations,
            } => {
                if child_scope.grants.iter().any(|grant| {
                    step_target_covers_child_grant(grant, server_id, tool_name)
                        && grant
                            .max_invocations
                            .is_none_or(|cap| cap > *max_invocations)
                }) {
                    return Err(Error::AttenuationViolation {
                        reason: format!(
                            "declared ReduceBudget step ({max_invocations}) for {server_id}:{tool_name} is not reflected in the child scope; a covering child grant exceeds the declared cap"
                        ),
                    });
                }
            }
            Attenuation::ReduceCostPerInvocation {
                server_id,
                tool_name,
                max_cost_per_invocation,
            } => {
                if child_scope.grants.iter().any(|grant| {
                    step_target_covers_child_grant(grant, server_id, tool_name)
                        && !child_cost_within(
                            grant.max_cost_per_invocation.as_ref(),
                            max_cost_per_invocation,
                        )
                }) {
                    return Err(Error::AttenuationViolation {
                        reason: format!(
                            "declared ReduceCostPerInvocation step for {server_id}:{tool_name} is not reflected in the child scope; a covering child grant exceeds the declared per-invocation ceiling"
                        ),
                    });
                }
            }
            Attenuation::ReduceTotalCost {
                server_id,
                tool_name,
                max_total_cost,
            } => {
                if child_scope.grants.iter().any(|grant| {
                    step_target_covers_child_grant(grant, server_id, tool_name)
                        && !child_cost_within(grant.max_total_cost.as_ref(), max_total_cost)
                }) {
                    return Err(Error::AttenuationViolation {
                        reason: format!(
                            "declared ReduceTotalCost step for {server_id}:{tool_name} is not reflected in the child scope; a covering child grant exceeds the declared total-cost ceiling"
                        ),
                    });
                }
            }
            Attenuation::ShortenExpiry { new_expires_at } => {
                if child_expires_at > *new_expires_at {
                    return Err(Error::AttenuationViolation {
                        reason: format!(
                            "declared ShortenExpiry step ({new_expires_at}) is not reflected in the child; child expires_at {child_expires_at} is later than the declared bound"
                        ),
                    });
                }
            }
        }
    }
    Ok(())
}

/// Returns whether a child cost cap honors a declared `Reduce*Cost` ceiling.
///
/// The child grant must be explicitly capped, denominated in the declared
/// currency, and at or below the declared units. An uncapped child grant
/// (`None`) does not honor the declared reduction.
fn child_cost_within(child_cap: Option<&MonetaryAmount>, declared: &MonetaryAmount) -> bool {
    match child_cap {
        None => false,
        Some(child_cap) => {
            child_cap.currency == declared.currency && child_cap.units <= declared.units
        }
    }
}

/// Validate that a child scope is a valid attenuation of a parent scope.
///
/// Returns Ok(()) if child is a subset of parent. Returns an error otherwise.
pub fn validate_attenuation(parent: &ChioScope, child: &ChioScope) -> Result<()> {
    if child.is_subset_of(parent) {
        Ok(())
    } else {
        Err(Error::AttenuationViolation {
            reason: "child scope is not a subset of parent scope".to_string(),
        })
    }
}

/// Compute the stable SHA-256 hash of a canonicalized scope.
pub fn scope_hash(scope: &ChioScope) -> Result<ScopeHash> {
    let canonical = canonical_json_bytes(scope)?;
    Ok(sha256_hex(&canonical))
}

pub(crate) fn canonical_scope_string(scope: &ChioScope) -> Result<String> {
    let canonical = canonical_json_bytes(scope)?;
    core::str::from_utf8(&canonical)
        .map(ToString::to_string)
        .map_err(|err| Error::CanonicalJson(format!("canonical scope utf8 error: {err}")))
}

/// Compute an on-wire witness for a parent-to-child attenuation.
pub fn compute_attenuation_witness(
    parent: &ChioScope,
    child: &ChioScope,
) -> Result<AttenuationWitness> {
    validate_attenuation(parent, child)?;

    let mut subset_relations = Vec::new();
    let mut restricted_predicates = Vec::new();

    for (child_index, child_grant) in child.grants.iter().enumerate() {
        let Some((parent_index, parent_grant)) = parent
            .grants
            .iter()
            .enumerate()
            .find(|(_, parent_grant)| child_grant.is_subset_of(parent_grant))
        else {
            return Err(Error::AttenuationViolation {
                reason: format!("tool grant {child_index} has no parent subset witness"),
            });
        };
        subset_relations.push(GrantSubsetRelation {
            grant_kind: "tool".to_string(),
            child_index: u32::try_from(child_index).unwrap_or(u32::MAX),
            parent_index: u32::try_from(parent_index).unwrap_or(u32::MAX),
            subset: true,
        });
        for constraint in &child_grant.constraints {
            if !parent_grant.constraints.contains(constraint) {
                restricted_predicates.push(format!(
                    "tool:{}:{}:constraint:{:?}",
                    child_grant.server_id, child_grant.tool_name, constraint
                ));
            }
        }
        for operation in &parent_grant.operations {
            if !child_grant.operations.contains(operation) {
                restricted_predicates.push(format!(
                    "tool:{}:{}:removed_operation:{:?}",
                    child_grant.server_id, child_grant.tool_name, operation
                ));
            }
        }
    }

    for (child_index, child_grant) in child.resource_grants.iter().enumerate() {
        let Some((parent_index, _parent_grant)) = parent
            .resource_grants
            .iter()
            .enumerate()
            .find(|(_, parent_grant)| child_grant.is_subset_of(parent_grant))
        else {
            return Err(Error::AttenuationViolation {
                reason: format!("resource grant {child_index} has no parent subset witness"),
            });
        };
        subset_relations.push(GrantSubsetRelation {
            grant_kind: "resource".to_string(),
            child_index: u32::try_from(child_index).unwrap_or(u32::MAX),
            parent_index: u32::try_from(parent_index).unwrap_or(u32::MAX),
            subset: true,
        });
    }

    for (child_index, child_grant) in child.prompt_grants.iter().enumerate() {
        let Some((parent_index, _parent_grant)) = parent
            .prompt_grants
            .iter()
            .enumerate()
            .find(|(_, parent_grant)| child_grant.is_subset_of(parent_grant))
        else {
            return Err(Error::AttenuationViolation {
                reason: format!("prompt grant {child_index} has no parent subset witness"),
            });
        };
        subset_relations.push(GrantSubsetRelation {
            grant_kind: "prompt".to_string(),
            child_index: u32::try_from(child_index).unwrap_or(u32::MAX),
            parent_index: u32::try_from(parent_index).unwrap_or(u32::MAX),
            subset: true,
        });
    }

    Ok(AttenuationWitness {
        normalized_parent_scope: canonical_scope_string(parent)?,
        normalized_child_scope: canonical_scope_string(child)?,
        subset_relations,
        restricted_predicates,
        aggregate_budget: None,
        cumulative_approval: cumulative_approval_delegation_marker(child)?,
    })
}

/// Verify a previously-computed attenuation witness against scope hashes.
pub fn verify_attenuation_witness(
    parent_hash: &ScopeHash,
    child_hash: &ScopeHash,
    witness: &AttenuationWitness,
) -> Result<()> {
    validate_attenuation_proof(parent_hash, child_hash, witness)
}

/// Verify the wire `attenuation_proof` payload.
pub fn validate_attenuation_proof(
    parent_hash: &ScopeHash,
    child_hash: &ScopeHash,
    witness: &AttenuationWitness,
) -> Result<()> {
    verified_witness_parent(parent_hash, child_hash, witness).map(|_| ())
}

/// Return the same canonical parent checked by generic witness validation
/// so linked issuance can enforce delegation without decoding it again.
pub(super) fn verified_witness_parent(
    parent_hash: &ScopeHash,
    child_hash: &ScopeHash,
    witness: &AttenuationWitness,
) -> Result<ChioScope> {
    let computed_parent_hash = sha256_hex(witness.normalized_parent_scope.as_bytes());
    if &computed_parent_hash != parent_hash {
        return Err(Error::AttenuationViolation {
            reason: "attenuation witness parent_scope_hash mismatch".to_string(),
        });
    }
    let computed_child_hash = sha256_hex(witness.normalized_child_scope.as_bytes());
    if &computed_child_hash != child_hash {
        return Err(Error::AttenuationViolation {
            reason: "attenuation witness child_scope_hash mismatch".to_string(),
        });
    }
    if witness
        .subset_relations
        .iter()
        .any(|relation| !relation.subset)
    {
        return Err(Error::AttenuationViolation {
            reason: "attenuation witness carries a non-subset relation".to_string(),
        });
    }
    if let Some(marker) = witness.cumulative_approval.as_ref() {
        marker.validate()?;
    }
    // Witness writers emit canonical scopes. Check the original bytes before
    // interpreting authority, including duplicate keys and numeric spelling.
    let decode_scope = |text: &str| {
        crate::canonical::UntrustedJsonText::from_wire(text.as_bytes(), 1024 * 1024)
            .and_then(|input| input.decode_canonical::<ChioScope>())
            .map_err(|error| Error::UntrustedInput(error.into()))
    };
    let parent_scope = decode_scope(&witness.normalized_parent_scope)?;
    let child_scope = decode_scope(&witness.normalized_child_scope)?;
    validate_attenuation(&parent_scope, &child_scope)?;
    if witness.cumulative_approval != cumulative_approval_delegation_marker(&child_scope)? {
        return Err(Error::AttenuationViolation {
            reason: "attenuation witness changed or omitted cumulative approval markers"
                .to_string(),
        });
    }
    Ok(parent_scope)
}

pub(crate) fn validate_delegable_attenuation(parent: &ChioScope, child: &ChioScope) -> Result<()> {
    validate_delegable_attenuation_with(parent, child, ToolGrant::is_subset_of)
}

/// Only the tool comparison varies. A body-based comparison requires both
/// scopes' cumulative bindings to have already verified under the same pin.
pub(super) fn validate_delegable_attenuation_with(
    parent: &ChioScope,
    child: &ChioScope,
    tool_subset: fn(&ToolGrant, &ToolGrant) -> bool,
) -> Result<()> {
    if !parent.authorizes_delegation() {
        return Err(Error::AttenuationViolation {
            reason: "parent capability scope does not authorize delegation".to_string(),
        });
    }

    if !child.is_subset_of_with(parent, tool_subset) {
        return Err(Error::AttenuationViolation {
            reason: "child scope is not a subset of parent scope".to_string(),
        });
    }

    for (index, child_grant) in child.grants.iter().enumerate() {
        let covered_by_delegable_parent = parent.grants.iter().any(|parent_grant| {
            parent_grant.operations.contains(&Operation::Delegate)
                && tool_subset(child_grant, parent_grant)
        });
        if !covered_by_delegable_parent {
            return Err(Error::AttenuationViolation {
                reason: format!(
                    "tool grant {index} is not covered by a parent grant that authorizes delegation"
                ),
            });
        }
    }

    for (index, child_grant) in child.resource_grants.iter().enumerate() {
        let covered_by_delegable_parent = parent.resource_grants.iter().any(|parent_grant| {
            parent_grant.operations.contains(&Operation::Delegate)
                && child_grant.is_subset_of(parent_grant)
        });
        if !covered_by_delegable_parent {
            return Err(Error::AttenuationViolation {
                reason: format!(
                    "resource grant {index} is not covered by a parent grant that authorizes delegation"
                ),
            });
        }
    }

    for (index, child_grant) in child.prompt_grants.iter().enumerate() {
        let covered_by_delegable_parent = parent.prompt_grants.iter().any(|parent_grant| {
            parent_grant.operations.contains(&Operation::Delegate)
                && child_grant.is_subset_of(parent_grant)
        });
        if !covered_by_delegable_parent {
            return Err(Error::AttenuationViolation {
                reason: format!(
                    "prompt grant {index} is not covered by a parent grant that authorizes delegation"
                ),
            });
        }
    }

    Ok(())
}

/// Parent input to [`delegate`]. The issuer key must come from independent
/// Capability policy. The mint helper verifies the token before using it.
#[derive(Clone, Copy)]
pub struct DelegationParent<'a> {
    pub token: &'a CapabilityToken,
    pub issuer_key: &'a PublicKey,
    /// Authorized root scope hash from independent policy for this issuer.
    /// Never derive this anchor from the submitted token, links or proof.
    pub trusted_scope_hash: &'a ScopeHash,
}

impl DelegationParent<'_> {
    /// Authenticate the parent and return the scope commitment to put on the new hop.
    pub(super) fn validated_scope_hash(self, signed_at: u64) -> Result<ScopeHash> {
        let DelegationParent {
            token: parent,
            issuer_key,
            trusted_scope_hash,
        } = self;
        if !parent.verify_signature(issuer_key)? {
            return Err(Error::SignatureVerificationFailed);
        }
        validate_parent_declarations(parent)?;
        let authorized_scope = scope_hash(&parent.scope)?;
        if parent.requires_chain_binding() {
            validate_delegation_chain_with_trust_root(
                &parent.delegation_chain,
                None,
                trusted_scope_hash,
                &parent.issuer,
                parent.keys.as_ref(),
            )?;
            parent.validate_chain_binding(trusted_scope_hash)?;
            // A second hop would need a witness for the scope received on
            // the first hop, even if the new request has no declared steps.
            if !parent.delegation_chain.is_empty() {
                return Err(unsupported_multi_hop_attenuation());
            }
        } else {
            // A plain pass-through has signed links but no attenuation proof.
            validate_delegation_chain(
                &parent.delegation_chain,
                None,
                &parent.issuer,
                parent.keys.as_ref(),
            )?;
            for (index, link) in parent.delegation_chain.iter().enumerate() {
                if &link.scope_hash != trusted_scope_hash {
                    return Err(Error::DelegationChainBroken {
                        reason: format!(
                            "plain delegation link {index} does not match trusted scope hash"
                        ),
                    });
                }
                if !link.attenuations.is_empty() {
                    return Err(unsupported_multi_hop_attenuation());
                }
            }
            if &authorized_scope != trusted_scope_hash {
                return Err(Error::AttenuationViolation {
                    reason: "plain parent scope does not match trusted scope hash".into(),
                });
            }
        }
        if parent.security_binding()?.is_some() {
            return Err(Error::AttenuationViolation {
                reason: "delegation cannot preserve the parent security binding".into(),
            });
        }
        if let Some(last) = parent.delegation_chain.last() {
            if last.delegatee != parent.subject {
                return Err(Error::DelegationChainBroken {
                    reason: "final delegatee does not match parent subject".into(),
                });
            }
            if parent.issued_at < last.timestamp {
                return Err(Error::DelegationChainBroken {
                    reason: "parent capability was issued before its final delegation link".into(),
                });
            }
            if signed_at < last.timestamp {
                return Err(Error::DelegationChainBroken {
                    reason: "delegation timestamp precedes parent link".into(),
                });
            }
        }
        if parent.subject == parent.issuer {
            return Err(Error::InvalidKeyId("issuer cannot be a delegator".into()));
        }
        if signed_at < parent.issued_at {
            return Err(Error::CapabilityNotYetValid {
                not_before: parent.issued_at,
            });
        }
        if signed_at >= parent.expires_at {
            return Err(Error::AttenuationViolation {
                reason: alloc::format!(
                    "signed_at {} is at or beyond parent expires_at {}",
                    signed_at,
                    parent.expires_at
                ),
            });
        }

        Ok(authorized_scope)
    }
}

/// Recursive-delegation mint helper.
///
/// The caller supplies the independently resolved Capability issuer key
/// and its trusted scope anchor. A proof-bearing parent must bind its
/// claimed predecessor to this authority before it can delegate further.
/// Plain parents and every pass-through link must match the trusted
/// scope. Only unchanged plain pass-through may extend a nonempty chain.
/// Security-bound parents cannot delegate until the child can preserve
/// the binding.
///
/// `delegate` wraps [`DelegationLink::sign`] with fail-closed attenuation
/// enforcement and emits a [`crate::delegation_receipt::DelegationReceipt`] alongside the signed
/// link. Returns `Err` (denying the mint) when any of:
///
/// * The parent token's scope does not explicitly authorize
///   [`Operation::Delegate`].
/// * The proposed `child_scope` is not a subset of the parent token's
///   scope (rejected by [`validate_attenuation`]).
/// * Any `attenuation.steps` entry is not a true narrowing of the parent
///   (raises a cap, targets a tool outside the parent scope, or extends
///   expiry). Steps are validated reduce-only rather than copied verbatim, and
///   each is checked against *every* covering parent grant so an overlapping
///   `*:*` grant cannot mask a concrete grant that holds the targeted
///   operation or cost cap.
/// * Any declared step is not actually reflected in `child_scope` /
///   `child_expires_at` (for example an `AddConstraint` step whose constraint
///   the child grant omits). This mirrors chio-kernel's declared-attenuation
///   validation so the helper never emits a receipt whose signed link and child
///   scope disagree.
/// * `attenuation.budget_share_bps` exceeds the parent's share. The share is
///   parent-relative: a child can never claim a larger fraction of the budget
///   than the parent holds (an absent parent share is treated as 100%). When
///   the parent holds a share strictly below the 100% ceiling, the child MUST
///   state an explicit `budget_share_bps`: omission is rejected fail-closed
///   because downstream admission treats a missing share as the full budget (a
///   widening). A parent at the full ceiling (`None` or `Some(10_000)`) accepts
///   an omitted child share as a no-op.
/// * The requested `child_expires_at` is greater than the parent's
///   `expires_at` (rejected as an [`Error::AttenuationViolation`]).
/// * `delegator.public_key()?.id() != parent.subject` (the mint helper
///   is fail-closed: only the parent capability's bound subject may
///   delegate further).
///
/// The helper is intentionally pure with respect to the local clock:
/// callers pass `signed_at` and `nonce` explicitly so unit tests, replay
/// proofs, and proptest-driven invariants stay deterministic.
///
/// The receipt carries no key table. The child token must supply the
/// distinct delegator keys for its complete chain.
pub fn delegate(
    parent: DelegationParent<'_>,
    child_scope: &ChioScope,
    delegator: &RoleSigner,
    delegatee: &PublicKey,
    attenuation: crate::delegation_receipt::ScopeAttenuation,
    signed_at: u64,
    nonce: [u8; 16],
) -> Result<crate::delegation_receipt::DelegationReceipt> {
    let parent_scope_hash = parent.validated_scope_hash(signed_at)?;
    let issuer_key = parent.issuer_key;
    let parent = parent.token;
    validate_delegable_scope(&parent.scope, child_scope, issuer_key)?;

    // Each attenuation step must be a TRUE narrowing of the parent. A widening
    // step (raise a cap, target a tool outside the parent, extend expiry) is
    // refused. Validate reduce-only, fail-closed.
    validate_attenuation_steps(&parent.scope, parent.expires_at, &attenuation.steps)?;

    // `budget_share_bps` is parent-relative: a delegated share is a fraction of
    // the parent's remaining/granted budget and can never widen it.
    //
    // Fail-closed on omission ONLY when the parent is genuinely
    // budget-attenuated (its share is below the full ceiling). Downstream
    // delegated-budget admission treats a missing child share as the full
    // ceiling (MAX_BUDGET_SHARE_BPS, 100%). A parent that itself holds the full
    // share (`None`, or an explicit `Some(10_000)`) is not narrowed by such an
    // omission: the child inherits the same 100% the parent already holds, so a
    // no-op delegation must be allowed. Require an explicit child share only
    // when the parent's effective share is strictly below the ceiling.
    match attenuation.budget_share_bps {
        Some(child_share) => {
            validate_parent_relative_budget_share_bps(parent.budget_share_bps, child_share)?;
        }
        None => {
            if let Some(parent_share) = parent.budget_share_bps {
                if parent_share < MAX_BUDGET_SHARE_BPS {
                    return Err(Error::AttenuationViolation {
                        reason: alloc::format!(
                            "parent holds a reduced budget_share_bps {parent_share}; the child must state an explicit budget_share_bps <= {parent_share} (an omitted share would widen to the full budget)"
                        ),
                    });
                }
            }
        }
    }

    let child_expires_at = attenuation.child_expires_at.unwrap_or(parent.expires_at);
    if child_expires_at <= signed_at {
        return Err(Error::AttenuationViolation {
            reason: format!(
                "child expires_at {child_expires_at} must be after signed_at {signed_at}"
            ),
        });
    }
    if child_expires_at > parent.expires_at {
        return Err(Error::AttenuationViolation {
            reason: alloc::format!(
                "child expires_at {} exceeds parent expires_at {}",
                child_expires_at,
                parent.expires_at
            ),
        });
    }

    // The declared steps must also be reflected in the child the caller is
    // minting, not merely reduce-only against the parent. Without this, the
    // mint helper could emit a receipt whose signed link declares an
    // attenuation that the child scope does not honor; chio-kernel's
    // declared-attenuation validation would later reject the resulting child
    // token. Reject the inconsistency here, fail-closed, so the helper never
    // produces an unusable receipt.
    validate_steps_reflected_in_child(child_scope, child_expires_at, &attenuation.steps)?;

    // Appending another hop is safe only for an unchanged pass-through.
    // An empty step list cannot turn a narrower child scope into one.
    if !parent.delegation_chain.is_empty()
        && (!attenuation.steps.is_empty()
            || attenuation.budget_share_bps.is_some()
            || child_expires_at != parent.expires_at
            || scope_hash(child_scope)? != parent_scope_hash)
    {
        return Err(unsupported_multi_hop_attenuation());
    }

    // Delegation chain-binding: emit the parent authorized scope_hash on the
    // delegation link. A child token proving parent -> child attenuation binds
    // attenuation_proof.parent_scope_hash to this predecessor link.
    let aggregate_budget = parent
        .aggregate_invocation_budget
        .as_ref()
        .and_then(|budget| budget.root_binding.as_ref())
        .map(|binding| binding.delegation_marker())
        .transpose()?;
    let cumulative_approval = cumulative_approval_delegation_marker(child_scope)?;
    if aggregate_budget.is_none()
        && parent
            .delegation_chain
            .iter()
            .any(|link| link.aggregate_budget.is_some())
    {
        return Err(Error::AttenuationViolation {
            reason: "parent capability omitted its aggregate family budget".to_string(),
        });
    }
    let delegator_key = delegator.public_key()?;
    if delegator_key.id() != parent.subject {
        return Err(Error::AttenuationViolation {
            reason: alloc::format!(
                "delegator key {} does not match parent capability subject {}",
                delegator_key.id().to_hex(),
                parent.subject.to_hex()
            ),
        });
    }

    let body = DelegationLinkBody {
        capability_id: parent.id.clone(),
        delegator: parent.subject,
        delegatee: delegatee.id(),
        attenuations: attenuation.steps.clone(),
        timestamp: signed_at,
        scope_hash: parent_scope_hash,
        aggregate_budget: aggregate_budget.clone(),
        cumulative_approval: cumulative_approval.clone(),
    };
    let link = DelegationLink::sign(body, delegator)?;

    Ok(crate::delegation_receipt::DelegationReceipt {
        parent_chain: parent.delegation_chain.clone(),
        attenuation,
        signed_at,
        nonce,
        link,
        parent_capability_id: parent.id.clone(),
        aggregate_budget,
        cumulative_approval,
    })
}
