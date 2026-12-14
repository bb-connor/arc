//! Pure verification of signed intermediate scopes for recursive delegation.

use super::*;
use chio_core_types::capability::attenuation::{scope_hash, validate_attenuation};
use chio_core_types::capability::scope::Operation;
use chio_core_types::crypto::canonical_json_bytes;

fn invalid(message: &str) -> CapabilityError {
    CapabilityError::AttenuationViolation(message.to_string())
}

pub(super) fn verify_signed_lineage(
    token: &CapabilityToken,
    ancestors: &[CapabilityToken],
    keys: &dyn RoleKeyResolver,
    clock: &dyn Clock,
    features: CapabilityFeatureContext<'_>,
    resolver: &dyn TrustRootResolver,
) -> Result<(), CapabilityError> {
    if ancestors.len() != token.delegation_chain.len() || ancestors.len() > 64 {
        return Err(invalid(
            "signed lineage must cover every delegation hop, at most 64",
        ));
    }
    let root = ancestors
        .first()
        .ok_or_else(|| invalid("signed lineage is empty"))?;
    let issuer_root = resolver
        .trust_root_scope_hash(&token.issuer)
        .ok_or_else(|| invalid("signed lineage has no pinned issuer scope"))?;
    // Identity is over the signing bodies, never the signatures: hedged
    // ML-DSA gives two signatures over one body, and each copy's signature
    // is verified on its own path.
    if let Some(direct_root) = features.direct_root {
        if canonical_json_bytes(&direct_root.signing_body()).map_err(map_optional_feature_error)?
            != canonical_json_bytes(&root.signing_body()).map_err(map_optional_feature_error)?
        {
            return Err(invalid(
                "signed lineage differs from the negotiated family root",
            ));
        }
    }
    let aggregate = features.peer.supports(AGGREGATE_INVOCATION_BUDGET);
    let cumulative = features.peer.supports(CUMULATIVE_APPROVAL_BUDGET);
    let binding_enabled = features
        .peer
        .features
        .get(chio_core_types::capability::features::DELEGATION_CHAIN_BINDING)
        .copied()
        .unwrap_or(true);
    let mut identifiers = alloc::collections::BTreeSet::new();
    identifiers.insert(token.id.as_str());

    for (index, parent) in ancestors.iter().enumerate() {
        if !identifiers.insert(parent.id.as_str()) {
            return Err(invalid("signed lineage repeats a capability identity"));
        }
        let BaseVerification {
            issuer_key: parent_issuer_key,
            ..
        } = verify_capability_base(parent, keys, clock, aggregate, cumulative)?;
        verify_delegation_chain_shape(parent)?;
        let child = ancestors.get(index + 1).unwrap_or(token);
        let link = token
            .delegation_chain
            .get(index)
            .ok_or_else(|| invalid("missing signed delegation link"))?;
        let token_prefix = token
            .delegation_chain
            .get(..index)
            .ok_or_else(|| invalid("invalid delegation prefix"))?;
        if parent.issuer != token.issuer
            || parent.id != link.capability_id
            || parent.subject != link.delegator
            || child.subject != link.delegatee
            || !same_link_bodies(&parent.delegation_chain, token_prefix)?
        {
            return Err(invalid(
                "signed ancestor does not match the exact delegation prefix",
            ));
        }
        let parent_scope_hash = scope_hash(&parent.scope).map_err(map_optional_feature_error)?;
        if link.scope_hash != parent_scope_hash {
            return Err(invalid(
                "delegation link scope differs from its signed ancestor scope",
            ));
        }
        if index == 0 {
            parent
                .validate_ordinary_scope(&issuer_root)
                .map_err(map_optional_feature_error)?;
        }
        if parent.requires_chain_binding() || child.requires_chain_binding() {
            if !binding_enabled {
                return Err(invalid("peer disabled delegation_chain_binding"));
            }
            child
                .validate_chain_binding(&issuer_root)
                .map_err(map_optional_feature_error)?;
        }
        if child.issued_at < parent.issued_at
            || child.expires_at > parent.expires_at
            || link.timestamp < parent.issued_at
            || link.timestamp >= parent.expires_at
            || child.issued_at < link.timestamp
            || child.budget_share_bps.unwrap_or(10_000) > parent.budget_share_bps.unwrap_or(10_000)
        {
            return Err(invalid(
                "delegated validity or budget share widens its signed parent",
            ));
        }
        // The negotiated cumulative verifier already authenticated both
        // bindings under the same issuer and checked every grant on this
        // single hop. A signed reduction here can be proofless. Still check
        // both expiry declarations against the actual child below.
        let cumulative_transition = ancestors.len() == 1
            && cumulative
            && features.direct_root.is_some()
            && parent.scope.has_cumulative_approval()
            && child.scope.has_cumulative_approval();
        if !cumulative_transition
            && !child.requires_chain_binding()
            && !link.attenuations.is_empty()
        {
            return Err(invalid("plain delegation link declares attenuation steps"));
        }
        child
            .validate_hop_declarations(parent)
            .map_err(map_optional_feature_error)?;
        if parent
            .security_binding()
            .map_err(map_optional_feature_error)?
            .is_some()
        {
            return Err(invalid("a security-bound parent cannot be delegated"));
        }
        if !cumulative_transition {
            verify_ordinary_transition(parent, child, &parent_scope_hash)?;
        }
        let family_root = (index != 0).then_some(root);
        verify_negotiated_aggregate_budget(parent, &parent_issuer_key, aggregate, family_root)?;
        verify_negotiated_cumulative_approval(parent, &parent_issuer_key, cumulative, family_root)?;
    }
    Ok(())
}

fn verify_ordinary_transition(
    parent: &CapabilityToken,
    child: &CapabilityToken,
    parent_scope_hash: &ScopeHash,
) -> Result<(), CapabilityError> {
    if !child.requires_chain_binding()
        && &scope_hash(&child.scope).map_err(map_optional_feature_error)? != parent_scope_hash
    {
        return Err(invalid(
            "a plain delegation must preserve its signed parent scope",
        ));
    }
    validate_attenuation(&parent.scope, &child.scope).map_err(map_optional_feature_error)?;
    if !parent.scope.authorizes_delegation()
        || child.scope.grants.iter().any(|grant| {
            !parent
                .scope
                .grants
                .iter()
                .any(|p| p.operations.contains(&Operation::Delegate) && grant.is_subset_of(p))
        })
        || child.scope.resource_grants.iter().any(|grant| {
            !parent
                .scope
                .resource_grants
                .iter()
                .any(|p| p.operations.contains(&Operation::Delegate) && grant.is_subset_of(p))
        })
        || child.scope.prompt_grants.iter().any(|grant| {
            !parent
                .scope
                .prompt_grants
                .iter()
                .any(|p| p.operations.contains(&Operation::Delegate) && grant.is_subset_of(p))
        })
    {
        return Err(invalid(
            "signed parent does not grant delegation for the child scope",
        ));
    }
    Ok(())
}

/// Whether two delegation prefixes have the same links, compared by the
/// canonical bytes of each link's signing body. A link re-signed over the
/// same body is the same link; any body change is a different link.
fn same_link_bodies(
    left: &[chio_core_types::capability::attenuation::DelegationLink],
    right: &[chio_core_types::capability::attenuation::DelegationLink],
) -> Result<bool, CapabilityError> {
    if left.len() != right.len() {
        return Ok(false);
    }
    for (left, right) in left.iter().zip(right) {
        if canonical_json_bytes(&left.body()).map_err(map_optional_feature_error)?
            != canonical_json_bytes(&right.body()).map_err(map_optional_feature_error)?
        {
            return Ok(false);
        }
    }
    Ok(true)
}
