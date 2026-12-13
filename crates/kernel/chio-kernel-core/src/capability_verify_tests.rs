use super::*;
use crate::test_keys::PinnedRoleKeys;
use crate::InMemoryBudgetRegistry;
#[cfg(not(target_has_atomic = "ptr"))]
use alloc::boxed::Box as Shared;
#[cfg(target_has_atomic = "ptr")]
use alloc::sync::Arc as Shared;
use alloc::vec;
use alloc::vec::Vec;
use chio_core_types::capability::{
    aggregate_invocation::{AggregateInvocationBudget, AggregateInvocationScope},
    attenuation::{
        compute_attenuation_witness, delegate, scope_hash, Attenuation, AttenuationProof,
        DelegationLink, DelegationLinkBody, DelegationParent,
    },
    features,
    scope::{ChioScope, Constraint, MonetaryAmount, Operation, ToolGrant},
    token::{CapabilityTokenAttenuationBody, CapabilityTokenBody},
};
use chio_core_types::crypto::{sign_wrapped, KeySet, Keypair, RoleSigner};
use chio_core_types::delegation_receipt::ScopeAttenuation;
use core::cell::Cell;

fn capability_signer(key: &Keypair) -> RoleSigner {
    RoleSigner::new(AuthorityRole::Capability, Shared::new(key.clone()))
}

fn subject_signer(key: &Keypair) -> RoleSigner {
    RoleSigner::new(AuthorityRole::Subject, Shared::new(key.clone()))
}

fn delegator_keys<const N: usize>(keys: [PublicKey; N]) -> KeySet {
    KeySet::from_untrusted_keys(keys).expect("distinct delegators")
}

// Bypass issuance only for deliberately invalid claims. Check the wrapper
// independently so invalid embedded signatures cannot mask a broken fixture.
fn resign_outer(token: &mut CapabilityToken, issuer: &Keypair) {
    assert_eq!(issuer.public_key().id(), token.issuer);
    token.signature = sign_wrapped(
        &capability_signer(issuer),
        CHIO_CAPABILITY_SCHEMA,
        &token.signing_body(),
    )
    .expect("sign negative fixture")
    .0
    .signature;
    chio_core_types::crypto::verify_wrapped(
        &issuer.public_key(),
        CHIO_CAPABILITY_SCHEMA,
        &token.signing_body(),
        &token.signature,
    )
    .expect("authentic outer signature");
}

fn resign_invalid_chain(token: &mut CapabilityToken, issuer: &Keypair) {
    resign_outer(token, issuer);
    assert!(token
        .verify_signature(&issuer.public_key())
        .expect("token signature"));
}

/// Pin every key in `issuers` for the `Capability` role.
fn capability_keys<I: IntoIterator<Item = PublicKey>>(issuers: I) -> PinnedRoleKeys {
    PinnedRoleKeys::pinned(AuthorityRole::Capability, issuers)
}

#[test]
fn aggregate_invocation_budget_rejects_until_negotiated() -> Result<(), CapabilityError> {
    let issuer = Keypair::generate();
    let mut body = CapabilityTokenBody {
        id: "cap-aggregate-disabled".to_string(),
        issuer: issuer.public_key().id(),
        subject: Keypair::generate().public_key().id(),
        scope: ChioScope::default(),
        issued_at: 100,
        expires_at: 200,
        delegation_chain: Vec::new(),
        aggregate_invocation_budget: None,
    };
    body.aggregate_invocation_budget = Some(AggregateInvocationBudget {
        scope: AggregateInvocationScope::Capability,
        max_invocations: 1,
        root_binding: None,
    });
    let token = CapabilityToken::sign(body, &capability_signer(&issuer))
        .map_err(|error| CapabilityError::Internal(error.to_string()))?;
    let clock = crate::FixedClock::new(150);

    let result = verify_capability(&token, &capability_keys([issuer.public_key()]), &clock);
    assert!(matches!(
        result,
        Err(CapabilityError::AttenuationViolation(_))
    ));
    Ok(())
}

fn aggregate_peer() -> CapabilityNegotiation {
    let mut peer = CapabilityNegotiation::v1_default();
    peer.features
        .insert(features::AGGREGATE_INVOCATION_BUDGET.to_string(), true);
    peer
}

fn cumulative_peer() -> CapabilityNegotiation {
    let mut peer = CapabilityNegotiation::v1_default();
    peer.features
        .insert(features::CUMULATIVE_APPROVAL_BUDGET.to_string(), true);
    peer
}

fn delegable_scope() -> ChioScope {
    ChioScope {
        grants: vec![ToolGrant {
            server_id: "server".to_string(),
            tool_name: "tool".to_string(),
            operations: vec![Operation::Invoke, Operation::Delegate],
            constraints: Vec::new(),
            max_invocations: None,
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }],
        ..ChioScope::default()
    }
}

fn cumulative_scope(delegable: bool, constraint: Constraint) -> ChioScope {
    let mut operations = vec![Operation::Invoke];
    if delegable {
        operations.push(Operation::Delegate);
    }
    ChioScope {
        grants: vec![ToolGrant {
            server_id: "server".to_string(),
            tool_name: "tool".to_string(),
            operations,
            constraints: vec![constraint],
            max_invocations: None,
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }],
        ..ChioScope::default()
    }
}

fn cumulative_constraint(
    binding: Option<
        chio_core_types::capability::cumulative_approval::CumulativeApprovalRootBinding,
    >,
) -> Constraint {
    Constraint::RequireCumulativeApprovalAbove {
        threshold: MonetaryAmount {
            units: 100,
            currency: "USD".to_string(),
        },
        approval_budget_id: "budget-1".to_string(),
        approval_budget_epoch: 7,
        cumulative_approval_root_binding: binding.map(alloc::boxed::Box::new),
    }
}

#[test]
fn aggregate_invocation_budget_accepts_only_when_negotiated() -> Result<(), CapabilityError> {
    let issuer = Keypair::generate();
    let mut body = CapabilityTokenBody {
        id: "cap-aggregate-negotiated".to_string(),
        issuer: issuer.public_key().id(),
        subject: Keypair::generate().public_key().id(),
        scope: ChioScope::default(),
        issued_at: 100,
        expires_at: 200,
        delegation_chain: Vec::new(),
        aggregate_invocation_budget: None,
    };
    body.aggregate_invocation_budget = Some(AggregateInvocationBudget {
        scope: AggregateInvocationScope::Capability,
        max_invocations: 1,
        root_binding: None,
    });
    let token = CapabilityToken::sign(body, &capability_signer(&issuer))
        .map_err(|error| CapabilityError::Internal(error.to_string()))?;
    let clock = crate::FixedClock::new(150);
    let resolver = counting_resolver_for(&issuer);
    let mut budgets = NoopBudgetRegistry;

    let verified = verify_capability_full(
        &token,
        &capability_keys([issuer.public_key()]),
        &clock,
        &aggregate_peer(),
        &resolver,
        &mut budgets,
    )?;

    assert_eq!(verified.id(), token.id);
    Ok(())
}

#[test]
fn full_verifier_rejects_malformed_peer_before_feature_use() {
    let issuer = Keypair::generate();
    let token = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "cap-malformed-peer".to_string(),
            issuer: issuer.public_key().id(),
            subject: Keypair::generate().public_key().id(),
            scope: ChioScope::default(),
            issued_at: 100,
            expires_at: 200,
            delegation_chain: Vec::new(),
            aggregate_invocation_budget: None,
        },
        &capability_signer(&issuer),
    );
    let Ok(token) = token else {
        panic!("test token must sign");
    };
    let mut peer = aggregate_peer();
    peer.schema = "chio.capabilities.invalid".to_string();
    let resolver = counting_resolver_for(&issuer);
    let mut budgets = NoopBudgetRegistry;

    let result = verify_capability_full(
        &token,
        &capability_keys([issuer.public_key()]),
        &crate::FixedClock::new(150),
        &peer,
        &resolver,
        &mut budgets,
    );

    assert!(matches!(
        result,
        Err(CapabilityError::AttenuationViolation(message))
            if message.contains("invalid capability negotiation profile")
    ));
}

fn aggregate_child(
    body: CapabilityTokenBody,
    delegator: &Keypair,
    issuer: &Keypair,
) -> Result<CapabilityToken, CapabilityError> {
    let policy = delegable_scope();
    let proof = AttenuationProof {
        parent_scope_hash: scope_hash(&policy).expect("aggregate parent scope"),
        child_scope_hash: scope_hash(&body.scope).expect("aggregate child scope"),
        normalized_subset_proof: compute_attenuation_witness(&policy, &body.scope)
            .expect("aggregate child narrowing"),
    };
    CapabilityToken::sign_attenuated_with_keys(
        CapabilityTokenAttenuationBody {
            body,
            caveats: Vec::new(),
            scope_attenuations: Vec::new(),
            attenuation_proof: proof,
            budget_share_bps: None,
        },
        delegator_keys([delegator.public_key()]),
        &capability_signer(issuer),
    )
    .map_err(|error| CapabilityError::Internal(error.to_string()))
}

fn aggregate_policy(issuer: &Keypair) -> impl TrustRootResolver {
    let id = issuer.public_key().id();
    let hash = scope_hash(&delegable_scope()).expect("aggregate root scope");
    move |candidate: &KeyId| (*candidate == id).then(|| hash.clone())
}

#[test]
fn delegated_aggregate_mode_requires_root_and_detects_omission() -> Result<(), CapabilityError> {
    let issuer = Keypair::generate();
    let root_subject = Keypair::generate();
    let delegatee = Keypair::generate();
    let root = CapabilityToken::sign_aggregate_family_root(
        CapabilityTokenBody {
            id: "cap-aggregate-root".to_string(),
            issuer: issuer.public_key().id(),
            subject: root_subject.public_key().id(),
            scope: delegable_scope(),
            issued_at: 100,
            expires_at: 200,
            delegation_chain: Vec::new(),
            aggregate_invocation_budget: None,
        },
        4,
        &capability_signer(&issuer),
    )
    .map_err(|error| CapabilityError::Internal(error.to_string()))?;
    let link = DelegationLink::sign(
        DelegationLinkBody {
            capability_id: root.id.clone(),
            delegator: root.subject,
            delegatee: delegatee.public_key().id(),
            attenuations: Vec::new(),
            timestamp: 120,
            scope_hash: scope_hash(&delegable_scope()).expect("authorized root hash"),
            aggregate_budget: None,
            cumulative_approval: None,
        },
        &subject_signer(&root_subject),
    )
    .map_err(|error| CapabilityError::Internal(error.to_string()))?;
    let child = aggregate_child(
        CapabilityTokenBody {
            id: "cap-aggregate-omission".to_string(),
            issuer: issuer.public_key().id(),
            subject: delegatee.public_key().id(),
            scope: ChioScope::default(),
            issued_at: 120,
            expires_at: 190,
            delegation_chain: vec![link],
            aggregate_invocation_budget: None,
        },
        &root_subject,
        &issuer,
    )?;
    let clock = crate::FixedClock::new(150);
    let resolver = aggregate_policy(&issuer);
    let mut budgets = NoopBudgetRegistry;

    let missing_root = verify_capability_full(
        &child,
        &capability_keys([issuer.public_key()]),
        &clock,
        &aggregate_peer(),
        &resolver,
        &mut budgets,
    );
    assert!(matches!(
        missing_root,
        Err(CapabilityError::AttenuationViolation(message))
            if message.contains("authenticated direct-root token")
    ));

    let omission = verify_capability_full_with_root(
        &child,
        &capability_keys([issuer.public_key()]),
        &clock,
        CapabilityFeatureContext {
            peer: &aggregate_peer(),
            direct_root: Some(&root),
        },
        &resolver,
        &mut budgets,
    );
    assert!(matches!(
        omission,
        Err(CapabilityError::AttenuationViolation(message))
            if message.contains("omitted its family aggregate budget")
    ));
    Ok(())
}

fn aggregate_family(
    issuer: &Keypair,
    root_subject: &Keypair,
) -> Result<(CapabilityToken, CapabilityToken), CapabilityError> {
    let delegatee = Keypair::generate();
    let root = CapabilityToken::sign_aggregate_family_root(
        CapabilityTokenBody {
            id: "cap-aggregate-family".to_string(),
            issuer: issuer.public_key().id(),
            subject: root_subject.public_key().id(),
            scope: delegable_scope(),
            issued_at: 100,
            expires_at: 200,
            delegation_chain: Vec::new(),
            aggregate_invocation_budget: None,
        },
        4,
        &capability_signer(issuer),
    )
    .map_err(|error| CapabilityError::Internal(error.to_string()))?;
    let receipt = delegate(
        DelegationParent {
            token: &root,
            issuer_key: &issuer.public_key(),
            trusted_scope_hash: &scope_hash(&delegable_scope()).expect("aggregate policy hash"),
        },
        &ChioScope::default(),
        &subject_signer(root_subject),
        &delegatee.public_key(),
        ScopeAttenuation::empty(),
        120,
        [7_u8; 16],
    )
    .map_err(|error| CapabilityError::Internal(error.to_string()))?;
    let child = aggregate_child(
        CapabilityTokenBody {
            id: "cap-aggregate-child".to_string(),
            issuer: issuer.public_key().id(),
            subject: delegatee.public_key().id(),
            scope: ChioScope::default(),
            issued_at: 120,
            expires_at: 190,
            delegation_chain: receipt.complete_chain(),
            aggregate_invocation_budget: root.aggregate_invocation_budget.clone(),
        },
        root_subject,
        issuer,
    )?;
    Ok((root, child))
}

#[test]
fn delegated_aggregate_budget_accepts_authenticated_root() -> Result<(), CapabilityError> {
    let issuer = Keypair::generate();
    let root_subject = Keypair::generate();
    let (root, child) = aggregate_family(&issuer, &root_subject)?;
    let resolver = aggregate_policy(&issuer);
    let mut budgets = InMemoryBudgetRegistry::new();
    budgets.register_parent(root.id.clone(), crate::MAX_BUDGET_SHARE_BPS)?;

    let verified = verify_capability_full_with_root(
        &child,
        &capability_keys([issuer.public_key()]),
        &crate::FixedClock::new(150),
        CapabilityFeatureContext {
            peer: &aggregate_peer(),
            direct_root: Some(&root),
        },
        &resolver,
        &mut budgets,
    )?;

    assert_eq!(verified.id(), child.id);
    Ok(())
}

#[test]
fn cumulative_approval_requires_negotiation() -> Result<(), CapabilityError> {
    let issuer = Keypair::generate();
    let token = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "cap-cumulative-direct".to_string(),
            issuer: issuer.public_key().id(),
            subject: Keypair::generate().public_key().id(),
            scope: cumulative_scope(false, cumulative_constraint(None)),
            issued_at: 100,
            expires_at: 200,
            delegation_chain: Vec::new(),
            aggregate_invocation_budget: None,
        },
        &capability_signer(&issuer),
    )
    .map_err(|error| CapabilityError::Internal(error.to_string()))?;
    let clock = crate::FixedClock::new(150);
    let resolver = CountingTrustRootResolver::new(
        issuer.public_key().id(),
        scope_hash(&cumulative_scope(false, cumulative_constraint(None)))
            .expect("authorized direct scope"),
    );
    let mut budgets = NoopBudgetRegistry;

    let disabled = verify_capability_full(
        &token,
        &capability_keys([issuer.public_key()]),
        &clock,
        &CapabilityNegotiation::v1_default(),
        &resolver,
        &mut budgets,
    );
    assert!(matches!(
        disabled,
        Err(CapabilityError::AttenuationViolation(message))
            if message.contains("cumulative_approval_budget was not negotiated")
    ));

    let verified = verify_capability_full(
        &token,
        &capability_keys([issuer.public_key()]),
        &clock,
        &cumulative_peer(),
        &resolver,
        &mut budgets,
    )?;
    assert_eq!(verified.id(), token.id);
    Ok(())
}

fn cumulative_root(
    root_issuer: &Keypair,
    root_subject: &Keypair,
) -> Result<CapabilityToken, CapabilityError> {
    CapabilityToken::sign_cumulative_approval_family_root(
        CapabilityTokenBody {
            id: "cap-cumulative-root".to_string(),
            issuer: root_issuer.public_key().id(),
            subject: root_subject.public_key().id(),
            scope: cumulative_scope(true, cumulative_constraint(None)),
            issued_at: 100,
            expires_at: 200,
            delegation_chain: Vec::new(),
            aggregate_invocation_budget: None,
        },
        &capability_signer(root_issuer),
    )
    .map_err(|error| CapabilityError::Internal(error.to_string()))
}

fn cumulative_family(
    root_issuer: &Keypair,
    root_subject: &Keypair,
) -> Result<(CapabilityToken, CapabilityToken, ScopeHash), CapabilityError> {
    cumulative_family_with_attenuation(root_issuer, root_subject, ScopeAttenuation::empty())
}

fn cumulative_family_with_attenuation(
    root_issuer: &Keypair,
    root_subject: &Keypair,
    attenuation: ScopeAttenuation,
) -> Result<(CapabilityToken, CapabilityToken, ScopeHash), CapabilityError> {
    let delegatee = Keypair::generate();
    let root = cumulative_root(root_issuer, root_subject)?;
    let binding = root
        .scope
        .grants
        .first()
        .and_then(|grant| grant.constraints.first())
        .and_then(Constraint::cumulative_approval_root_binding)
        .cloned()
        .ok_or_else(|| CapabilityError::Internal("cumulative root binding missing".to_string()))?;
    // Pin the locally issued policy, including its fresh signed binding.
    // Reconstruct its grant from fixture policy before presenting the parent.
    let authorized = cumulative_scope(true, cumulative_constraint(Some(binding.clone())));
    let trusted_scope_hash = scope_hash(&authorized).expect("bound policy hash");
    let issuer_key = root_issuer.public_key();
    let parent = DelegationParent {
        token: &root,
        issuer_key: &issuer_key,
        trusted_scope_hash: &trusted_scope_hash,
    };
    let child_scope = cumulative_scope(false, cumulative_constraint(Some(binding)));
    let receipt = delegate(
        parent,
        &child_scope,
        &subject_signer(root_subject),
        &delegatee.public_key(),
        attenuation,
        120,
        [8_u8; 16],
    )
    .map_err(|error| CapabilityError::Internal(error.to_string()))?;
    let child = CapabilityToken::sign_cumulative_descendant(
        CapabilityTokenBody {
            id: "cap-cumulative-child".to_string(),
            issuer: root_issuer.public_key().id(),
            subject: delegatee.public_key().id(),
            scope: child_scope,
            issued_at: 120,
            expires_at: 190,
            delegation_chain: receipt.complete_chain(),
            aggregate_invocation_budget: None,
        },
        delegator_keys([root_subject.public_key()]),
        parent,
        &capability_signer(root_issuer),
    )
    .map_err(|error| CapabilityError::Internal(error.to_string()))?;
    Ok((root, child, trusted_scope_hash))
}

#[test]
fn cumulative_root_requires_trust_and_the_child_issuer() -> Result<(), CapabilityError> {
    let root_issuer = Keypair::generate();
    let child_issuer = Keypair::generate();
    let root_subject = Keypair::generate();
    let root = cumulative_root(&root_issuer, &root_subject)?;
    let (_, child, authorized) = cumulative_family(&child_issuer, &root_subject)?;
    let clock = crate::FixedClock::new(150);
    let peer = cumulative_peer();
    let resolver = CountingTrustRootResolver::new(child_issuer.public_key().id(), authorized);
    let mut budgets = InMemoryBudgetRegistry::new();
    budgets.register_parent(root.id.clone(), crate::MAX_BUDGET_SHARE_BPS)?;
    let mut verify = |keys: &PinnedRoleKeys| {
        verify_capability_full_with_root(
            &child,
            keys,
            &clock,
            CapabilityFeatureContext {
                peer: &peer,
                direct_root: Some(&root),
            },
            &resolver,
            &mut budgets,
        )
    };

    // The child's trusted key cannot authenticate the supplied root.
    assert!(matches!(
        verify(&capability_keys([child_issuer.public_key()])),
        Err(CapabilityError::UntrustedIssuer)
    ));
    // Pinning both authenticates each token separately. Only the child's
    // resolved issuer is allowed to authorize this family.
    let both = capability_keys([root_issuer.public_key(), child_issuer.public_key()]);
    assert!(matches!(
        verify(&both),
        Err(CapabilityError::AttenuationViolation(reason))
            if reason == "cumulative approval root issuer is not trusted"
    ));
    Ok(())
}

#[test]
fn delegated_cumulative_approval_requires_authenticated_root() -> Result<(), CapabilityError> {
    let issuer = Keypair::generate();
    let (root, child, authorized) = cumulative_family(&issuer, &Keypair::generate())?;
    let clock = crate::FixedClock::new(150);
    let resolver = CountingTrustRootResolver::new(issuer.public_key().id(), authorized);
    let mut budgets = InMemoryBudgetRegistry::new();
    budgets.register_parent(root.id.clone(), crate::MAX_BUDGET_SHARE_BPS)?;

    let missing_root = verify_capability_full(
        &child,
        &capability_keys([issuer.public_key()]),
        &clock,
        &cumulative_peer(),
        &resolver,
        &mut budgets,
    );
    assert!(matches!(
        missing_root,
        Err(CapabilityError::AttenuationViolation(message))
            if message.contains("direct-root evidence")
    ));

    let verified = verify_capability_full_with_root(
        &child,
        &capability_keys([issuer.public_key()]),
        &clock,
        CapabilityFeatureContext {
            peer: &cumulative_peer(),
            direct_root: Some(&root),
        },
        &resolver,
        &mut budgets,
    )?;
    assert_eq!(verified.id(), child.id);
    Ok(())
}

fn cumulative_expiry_reduction() -> ScopeAttenuation {
    ScopeAttenuation {
        steps: vec![Attenuation::ShortenExpiry {
            new_expires_at: 190,
        }],
        child_expires_at: Some(190),
        budget_share_bps: None,
    }
}

#[test]
fn full_verifier_accepts_cumulative_first_hop_with_reflected_expiry() -> Result<(), CapabilityError>
{
    let issuer = Keypair::generate();
    let subject = Keypair::generate();
    let (root, child, authorized) =
        cumulative_family_with_attenuation(&issuer, &subject, cumulative_expiry_reduction())?;
    let hop = child.delegation_chain.first().expect("first hop");
    assert_eq!(root.expires_at, 200);
    assert_eq!(hop.attenuations, cumulative_expiry_reduction().steps);
    assert!(hop
        .verify_signature(&subject.public_key())
        .expect("signed reduction"));
    assert!(child.attenuation_proof.is_none());
    assert!(child.scope_attenuations.is_none());
    assert!(child.budget_share_bps.is_none());

    let resolver = CountingTrustRootResolver::new(issuer.public_key().id(), authorized);
    let mut budgets = InMemoryBudgetRegistry::new();
    budgets.register_parent(root.id.clone(), crate::MAX_BUDGET_SHARE_BPS)?;
    let verified = verify_capability_full_with_root(
        &child,
        &capability_keys([issuer.public_key()]),
        &crate::FixedClock::new(150),
        CapabilityFeatureContext {
            peer: &cumulative_peer(),
            direct_root: Some(&root),
        },
        &resolver,
        &mut budgets,
    )?;
    assert_eq!(verified.id(), child.id);
    assert_eq!(verified.expires_at(), 190);
    // Verification preserves the requirement for a runtime that enforces
    // cumulative approval. Portable evaluation separately refuses it.
    assert!(verified.uses_cumulative_approval());
    let split = budgets.split(&root.id).expect("registered root");
    assert_eq!(split.child_count(), 1);
    assert_eq!(
        split.child_share_bps(&child.id),
        Some(crate::MAX_BUDGET_SHARE_BPS)
    );
    Ok(())
}

#[test]
fn cumulative_expiry_violations_fail_before_budget_admission() -> Result<(), CapabilityError> {
    let issuer = Keypair::generate();
    let subject = Keypair::generate();
    let (root, child, authorized) =
        cumulative_family_with_attenuation(&issuer, &subject, cumulative_expiry_reduction())?;
    let resolver = CountingTrustRootResolver::new(issuer.public_key().id(), authorized);
    let keys = capability_keys([issuer.public_key()]);
    let reject = |mut candidate: CapabilityToken, reason: &str| {
        resign_invalid_chain(&mut candidate, &issuer);
        let err = verify_capability_full_with_root(
            &candidate,
            &keys,
            &crate::FixedClock::new(150),
            CapabilityFeatureContext {
                peer: &cumulative_peer(),
                direct_root: Some(&root),
            },
            &resolver,
            &mut UntouchedBudget,
        )
        .expect_err("unreflected or widening expiry declaration");
        assert_eq!(
            err,
            CapabilityError::AttenuationViolation(reason.to_string())
        );
    };

    // Still valid at 150 and inside the root's lifetime, but one second
    // beyond the signed delegation limit.
    let mut overlong = child.clone();
    overlong.expires_at = 191;
    reject(overlong, "declared ShortenExpiry step (190) is not reflected in the child; child expires_at 191 is later than the declared bound");

    // Keep the child's expiry fixed and sign inconsistent declarations
    // independently under the subject key.
    for (declared, reason) in [
        (189, "declared ShortenExpiry step (189) is not reflected in the child; child expires_at 190 is later than the declared bound"),
        (201, "attenuation step extends expiry to 201, beyond parent expires_at 200"),
    ] {
        let mut candidate = child.clone();
        let hop = candidate.delegation_chain.first_mut().expect("first hop");
        let mut body = hop.body();
        body.attenuations = vec![Attenuation::ShortenExpiry { new_expires_at: declared }];
        *hop = DelegationLink::sign(body, &subject_signer(&subject)).expect("sign declaration");
        assert!(hop.verify_signature(&subject.public_key()).expect("signed declaration"));
        reject(candidate, reason);
    }
    Ok(())
}

struct CountingTrustRootResolver {
    issuer: KeyId,
    root: ScopeHash,
    calls: Cell<u32>,
}

impl CountingTrustRootResolver {
    fn new(issuer: KeyId, root: ScopeHash) -> Self {
        Self {
            issuer,
            root,
            calls: Cell::new(0),
        }
    }

    fn calls(&self) -> u32 {
        self.calls.get()
    }
}

impl TrustRootResolver for CountingTrustRootResolver {
    fn trust_root_scope_hash(&self, issuer: &KeyId) -> Option<ScopeHash> {
        self.calls.set(self.calls.get() + 1);
        if issuer == &self.issuer {
            Some(self.root.clone())
        } else {
            None
        }
    }
}

fn make_attenuated_token(id: &str, issuer: &Keypair, subject: &Keypair) -> CapabilityToken {
    let scope = ChioScope::default();
    let proof = AttenuationProof {
        parent_scope_hash: scope_hash(&scope).expect("parent scope hash"),
        child_scope_hash: scope_hash(&scope).expect("child scope hash"),
        normalized_subset_proof: compute_attenuation_witness(&scope, &scope)
            .expect("attenuation witness"),
    };
    CapabilityToken::sign_attenuated(
        CapabilityTokenAttenuationBody {
            body: CapabilityTokenBody {
                id: id.to_string(),
                issuer: issuer.public_key().id(),
                subject: subject.public_key().id(),
                scope,
                issued_at: 100,
                expires_at: 200,
                delegation_chain: Vec::new(),
                aggregate_invocation_budget: None,
            },
            caveats: Vec::new(),
            scope_attenuations: Vec::new(),
            attenuation_proof: proof,
            budget_share_bps: None,
        },
        &capability_signer(issuer),
    )
    .expect("sign attenuated token")
}

fn counting_resolver_for(issuer: &Keypair) -> CountingTrustRootResolver {
    CountingTrustRootResolver::new(
        issuer.public_key().id(),
        scope_hash(&ChioScope::default()).expect("trust root hash"),
    )
}

#[test]
fn full_verifier_rejects_attenuated_token_when_chain_binding_feature_is_disabled() {
    let issuer = Keypair::generate();
    let subject = Keypair::generate();
    let token = make_attenuated_token("cap-attenuated-disabled-chain-binding", &issuer, &subject);
    let clock = crate::FixedClock::new(150);
    let mut peer = CapabilityNegotiation::t1_default();
    peer.features
        .insert(features::DELEGATION_CHAIN_BINDING.to_string(), false);
    let trust_root_hash = scope_hash(&ChioScope::default()).expect("trust root hash");
    let issuer_public = issuer.public_key();
    let resolver_issuer = issuer_public.clone();
    let trust_roots = move |candidate: &KeyId| {
        if *candidate == resolver_issuer.id() {
            Some(trust_root_hash.clone())
        } else {
            None
        }
    };
    let mut budgets = NoopBudgetRegistry;

    let err = verify_capability_full(
        &token,
        &capability_keys([issuer_public]),
        &clock,
        &peer,
        &trust_roots,
        &mut budgets,
    )
    .expect_err("attenuated token must fail when chain binding is disabled");

    assert!(matches!(err, CapabilityError::AttenuationViolation(_)));
}

#[test]
fn full_verifier_rejects_untrusted_attenuated_token_before_resolver_lookup() {
    let issuer = Keypair::generate();
    let subject = Keypair::generate();
    let token = make_attenuated_token("cap-untrusted-before-resolver", &issuer, &subject);
    let clock = crate::FixedClock::new(150);
    let peer = CapabilityNegotiation::t1_default();
    let resolver = counting_resolver_for(&issuer);
    let mut budgets = NoopBudgetRegistry;

    let err = verify_capability_full(
        &token,
        &PinnedRoleKeys::empty(),
        &clock,
        &peer,
        &resolver,
        &mut budgets,
    )
    .expect_err("untrusted attenuated token must fail before chain binding");

    assert_eq!(err, CapabilityError::UntrustedIssuer);
    assert_eq!(resolver.calls(), 0);
}

#[test]
fn full_verifier_rejects_tampered_attenuated_token_before_resolver_lookup() {
    let issuer = Keypair::generate();
    let subject = Keypair::generate();
    let mut token = make_attenuated_token("cap-tampered-before-resolver", &issuer, &subject);
    token.id.push_str("-tampered");
    let clock = crate::FixedClock::new(150);
    let peer = CapabilityNegotiation::t1_default();
    let resolver = counting_resolver_for(&issuer);
    let mut budgets = NoopBudgetRegistry;

    let err = verify_capability_full(
        &token,
        &capability_keys([issuer.public_key()]),
        &clock,
        &peer,
        &resolver,
        &mut budgets,
    )
    .expect_err("tampered attenuated token must fail before chain binding");

    assert_eq!(err, CapabilityError::InvalidSignature);
    assert_eq!(resolver.calls(), 0);
}

#[test]
fn full_verifier_rejects_expired_attenuated_token_before_resolver_lookup() {
    let issuer = Keypair::generate();
    let subject = Keypair::generate();
    let token = make_attenuated_token("cap-expired-before-resolver", &issuer, &subject);
    let clock = crate::FixedClock::new(201);
    let peer = CapabilityNegotiation::t1_default();
    let resolver = counting_resolver_for(&issuer);
    let mut budgets = NoopBudgetRegistry;

    let err = verify_capability_full(
        &token,
        &capability_keys([issuer.public_key()]),
        &clock,
        &peer,
        &resolver,
        &mut budgets,
    )
    .expect_err("expired attenuated token must fail before chain binding");

    assert_eq!(err, CapabilityError::Expired);
    assert_eq!(resolver.calls(), 0);
}

fn plain_child(issuer: &Keypair, delegator: &Keypair) -> CapabilityToken {
    let subject = Keypair::generate();
    let parent_link = DelegationLink::sign(
        DelegationLinkBody {
            capability_id: "parent-capability".to_string(),
            delegator: delegator.public_key().id(),
            delegatee: subject.public_key().id(),
            attenuations: Vec::new(),
            timestamp: 100,
            scope_hash: scope_hash(&delegable_scope()).expect("parent scope hash"),
            aggregate_budget: None,
            cumulative_approval: None,
        },
        &subject_signer(delegator),
    )
    .expect("sign delegation link");
    CapabilityToken::sign_with_keys(
        CapabilityTokenBody {
            id: "delegated-current-v1-token".to_string(),
            issuer: issuer.public_key().id(),
            subject: subject.public_key().id(),
            scope: delegable_scope(),
            issued_at: 100,
            expires_at: 200,
            delegation_chain: Vec::from([parent_link]),
            aggregate_invocation_budget: None,
        },
        delegator_keys([delegator.public_key()]),
        &capability_signer(issuer),
    )
    .expect("sign delegated token")
}

#[test]
fn full_verifier_accepts_plain_pass_through_delegation_when_chain_binding_feature_is_disabled() {
    // Identical scopes need no attenuation witness, but the independently
    // authorized issuer scope is still mandatory.
    let issuer = Keypair::generate();
    let token = plain_child(&issuer, &Keypair::generate());
    let clock = crate::FixedClock::new(150);
    let mut peer = CapabilityNegotiation::t1_default();
    peer.features
        .insert(features::DELEGATION_CHAIN_BINDING.to_string(), false);
    let trust_root_hash = scope_hash(&delegable_scope()).expect("trust root hash");
    let issuer_public = issuer.public_key();
    let resolver_issuer = issuer_public.clone();
    let trust_roots = move |candidate: &KeyId| {
        if *candidate == resolver_issuer.id() {
            Some(trust_root_hash.clone())
        } else {
            None
        }
    };
    // The parent must already be registered in the budget registry for
    // sibling-sum admission; pass-through delegations admit at the full
    // parent share.
    let mut budgets = InMemoryBudgetRegistry::new();
    BudgetRegistry::register_parent(
        &mut budgets,
        "parent-capability".to_string(),
        crate::budget_split::MAX_BUDGET_SHARE_BPS,
    )
    .expect("register parent");

    let verified = verify_capability_full(
        &token,
        &capability_keys([issuer_public]),
        &clock,
        &peer,
        &trust_roots,
        &mut budgets,
    )
    .expect("pass-through delegation must verify when no new attenuation is introduced");

    assert_eq!(verified.id(), "delegated-current-v1-token");
}

fn check_plain_scope_refusal(
    token: &CapabilityToken,
    keys: &PinnedRoleKeys,
    issuer: KeyId,
    pin: Option<ScopeHash>,
    reason: &str,
) {
    let clock = crate::FixedClock::new(150);
    let refused = |result: Result<VerifiedCapability, CapabilityError>| {
        let error = result.expect_err("invalid plain authority must be refused");
        assert!(
            matches!(&error, CapabilityError::AttenuationViolation(message) if message.contains(reason)),
            "expected {reason}, got {error:?}"
        );
    };
    if let Some(hash) = &pin {
        refused(verify_capability_with_trust_root(token, keys, &clock, hash));
    }
    let resolver = |candidate: &KeyId| {
        if *candidate == issuer {
            pin.clone()
        } else {
            None
        }
    };
    refused(verify_capability_with_resolver(
        token, keys, &clock, &resolver,
    ));
    for enabled in [true, false] {
        let mut peer = CapabilityNegotiation::t1_default();
        peer.features
            .insert(features::DELEGATION_CHAIN_BINDING.to_string(), enabled);
        let mut budgets = InMemoryBudgetRegistry::new();
        budgets
            .register_parent("parent-capability".to_string(), crate::MAX_BUDGET_SHARE_BPS)
            .expect("register parent");
        refused(verify_capability_full(
            token,
            keys,
            &clock,
            &peer,
            &resolver,
            &mut budgets,
        ));
        let split = budgets
            .split("parent-capability")
            .expect("registered parent");
        assert_eq!(split.child_count(), 0);
        assert_eq!(split.current_total_child_bps(), Ok(0));
    }
}

fn plain_two_hops(
    issuer: &Keypair,
    first: &Keypair,
    delegator: &Keypair,
    linked: &CapabilityToken,
) -> CapabilityToken {
    // Prepend a second authentic, unchanged grant. The same policy applies
    // to every pass-through hop even without intermediate scope witnesses.
    let mut body = linked.body();
    let first_link = DelegationLink::sign(
        DelegationLinkBody {
            capability_id: "earlier-parent".to_string(),
            delegator: first.public_key().id(),
            delegatee: delegator.public_key().id(),
            attenuations: Vec::new(),
            timestamp: 99,
            scope_hash: scope_hash(&delegable_scope()).expect("authorized scope"),
            aggregate_budget: None,
            cumulative_approval: None,
        },
        &subject_signer(first),
    )
    .expect("sign first pass-through hop");
    body.delegation_chain.insert(0, first_link);
    CapabilityToken::sign_with_keys(
        body,
        delegator_keys([first.public_key(), delegator.public_key()]),
        &capability_signer(issuer),
    )
    .expect("sign two-hop pass-through")
}

#[test]
fn direct_and_pass_through_require_independent_scope_even_without_negotiated_binding() {
    let issuer = Keypair::generate();
    let id = issuer.public_key().id();
    let keys = capability_keys([issuer.public_key()]);
    let clock = crate::FixedClock::new(150);
    let direct = direct_token("plain-direct", &issuer, &Keypair::generate());
    let delegator = Keypair::generate();
    let linked = plain_child(&issuer, &delegator);
    let direct_pin = scope_hash(&ChioScope::default()).expect("direct policy");
    let linked_pin = scope_hash(&delegable_scope()).expect("delegated policy");
    assert_ne!(direct_pin, linked_pin);
    let two_hops = plain_two_hops(&issuer, &Keypair::generate(), &delegator, &linked);
    let mut peer = CapabilityNegotiation::t1_default();
    peer.features
        .insert(features::DELEGATION_CHAIN_BINDING.to_string(), false);
    assert!(verify_capability(&direct, &keys, &clock).is_ok());
    assert!(verify_capability_with_negotiation(&direct, &keys, &clock, &peer).is_ok());
    for (token, authorized, substituted) in [
        (&direct, &direct_pin, &linked_pin),
        (&linked, &linked_pin, &direct_pin),
        (&two_hops, &linked_pin, &direct_pin),
    ] {
        check_plain_scope_refusal(
            token,
            &keys,
            id,
            None,
            "no trust-root scope hash registered for issuer",
        );
        check_plain_scope_refusal(
            token,
            &keys,
            id,
            Some(substituted.clone()),
            "pinned issuer scope",
        );
        let resolver = CountingTrustRootResolver::new(id, authorized.clone());
        let mut budgets = InMemoryBudgetRegistry::new();
        budgets
            .register_parent("parent-capability".to_string(), crate::MAX_BUDGET_SHARE_BPS)
            .expect("register parent");
        for result in [
            verify_capability_with_trust_root(token, &keys, &clock, authorized),
            verify_capability_with_resolver(token, &keys, &clock, &resolver),
            verify_capability_full(token, &keys, &clock, &peer, &resolver, &mut budgets),
        ] {
            assert_eq!(result.expect("matched scope").id(), token.id);
        }
        let split = budgets
            .split("parent-capability")
            .expect("registered parent");
        let expected = if token.delegation_chain.is_empty() {
            0
        } else {
            crate::MAX_BUDGET_SHARE_BPS
        };
        assert_eq!(split.current_total_child_bps(), Ok(u32::from(expected)));
    }
}

#[test]
fn matching_scope_pin_cannot_delegate_an_invoke_only_grant() {
    let issuer = Keypair::generate();
    let delegator = Keypair::generate();
    let mut token = plain_child(&issuer, &delegator);
    // Retain an unrelated Delegate grant so a scope-wide check is insufficient.
    let mut policy = delegable_scope();
    let mut restricted = policy.grants.first().expect("delegable grant").clone();
    restricted.operations = vec![Operation::Invoke];
    restricted.tool_name = "invoke-only".to_string();
    policy.grants.push(restricted);
    let pin = scope_hash(&policy).expect("mixed authority policy");
    token.scope = policy;
    let link = token.delegation_chain.first_mut().expect("signed hop");
    let mut body = link.body();
    body.scope_hash = pin.clone();
    *link = DelegationLink::sign(body, &subject_signer(&delegator)).expect("matching signed hop");
    assert!(link
        .verify_signature(&delegator.public_key())
        .expect("authentic hop"));
    resign_invalid_chain(&mut token, &issuer);
    check_plain_scope_refusal(
        &token,
        &capability_keys([issuer.public_key()]),
        issuer.public_key().id(),
        Some(pin),
        "authorizes delegation",
    );
}

#[test]
fn full_verifier_rejects_delegation_chain_with_wrong_final_delegatee() {
    let issuer = Keypair::generate();
    let delegator = Keypair::generate();
    let subject = Keypair::generate();
    let parent_link = DelegationLink::sign(
        DelegationLinkBody {
            capability_id: "parent-capability".to_string(),
            delegator: delegator.public_key().id(),
            delegatee: subject.public_key().id(),
            attenuations: Vec::new(),
            timestamp: 100,
            scope_hash: scope_hash(&delegable_scope()).expect("parent scope hash"),
            aggregate_budget: None,
            cumulative_approval: None,
        },
        &subject_signer(&delegator),
    )
    .expect("sign delegation link");
    let mut token = CapabilityToken::sign_with_keys(
        CapabilityTokenBody {
            id: "delegated-wrong-final-delegatee".to_string(),
            issuer: issuer.public_key().id(),
            subject: subject.public_key().id(),
            scope: delegable_scope(),
            issued_at: 100,
            expires_at: 200,
            delegation_chain: Vec::from([parent_link]),
            aggregate_invocation_budget: None,
        },
        delegator_keys([delegator.public_key()]),
        &capability_signer(&issuer),
    )
    .expect("sign delegated token");
    token.subject = Keypair::generate().public_key().id();
    resign_invalid_chain(&mut token, &issuer);
    let clock = crate::FixedClock::new(150);
    let mut peer = CapabilityNegotiation::t1_default();
    peer.features
        .insert(features::DELEGATION_CHAIN_BINDING.to_string(), false);
    let trust_root_hash = scope_hash(&delegable_scope()).expect("trust root hash");
    let issuer_public = issuer.public_key();
    let resolver_issuer = issuer_public.clone();
    let trust_roots = move |candidate: &KeyId| {
        if *candidate == resolver_issuer.id() {
            Some(trust_root_hash.clone())
        } else {
            None
        }
    };
    let mut budgets = InMemoryBudgetRegistry::new();

    let err = verify_capability_full(
        &token,
        &capability_keys([issuer_public]),
        &clock,
        &peer,
        &trust_roots,
        &mut budgets,
    )
    .expect_err("mismatched final delegatee must fail");

    match err {
        CapabilityError::AttenuationViolation(message) => {
            assert!(message.contains("final delegatee does not match capability subject"));
        }
        other => panic!("expected attenuation violation, got {other:?}"),
    }
}

#[test]
fn full_verifier_rejects_tampered_delegation_link_payload() {
    let issuer = Keypair::generate();
    let delegator = Keypair::generate();
    let subject = Keypair::generate();
    let parent_link = DelegationLink::sign(
        DelegationLinkBody {
            capability_id: "parent-capability".to_string(),
            delegator: delegator.public_key().id(),
            delegatee: subject.public_key().id(),
            attenuations: Vec::new(),
            timestamp: 100,
            scope_hash: scope_hash(&delegable_scope()).expect("parent scope hash"),
            aggregate_budget: None,
            cumulative_approval: None,
        },
        &subject_signer(&delegator),
    )
    .expect("sign delegation link");
    let mut token = CapabilityToken::sign_with_keys(
        CapabilityTokenBody {
            id: "delegated-tampered-link".to_string(),
            issuer: issuer.public_key().id(),
            subject: subject.public_key().id(),
            scope: delegable_scope(),
            issued_at: 100,
            expires_at: 200,
            delegation_chain: Vec::from([parent_link]),
            aggregate_invocation_budget: None,
        },
        delegator_keys([delegator.public_key()]),
        &capability_signer(&issuer),
    )
    .expect("sign delegated token");
    token
        .delegation_chain
        .first_mut()
        .expect("signed link")
        .capability_id = "tampered-parent".to_string();
    resign_invalid_chain(&mut token, &issuer);
    let clock = crate::FixedClock::new(150);
    let mut peer = CapabilityNegotiation::t1_default();
    peer.features
        .insert(features::DELEGATION_CHAIN_BINDING.to_string(), false);
    let trust_root_hash = scope_hash(&delegable_scope()).expect("trust root hash");
    let issuer_public = issuer.public_key();
    let resolver_issuer = issuer_public.clone();
    let trust_roots = move |candidate: &KeyId| {
        if *candidate == resolver_issuer.id() {
            Some(trust_root_hash.clone())
        } else {
            None
        }
    };
    let mut budgets = InMemoryBudgetRegistry::new();

    let err = verify_capability_full(
        &token,
        &capability_keys([issuer_public]),
        &clock,
        &peer,
        &trust_roots,
        &mut budgets,
    )
    .expect_err("tampered delegation link must fail");

    match err {
        CapabilityError::AttenuationViolation(message) => {
            assert!(message.contains("signature invalid"));
        }
        other => panic!("expected attenuation violation, got {other:?}"),
    }
}

#[test]
fn resolver_entrypoints_reject_tampered_plain_delegation_link() {
    let issuer = Keypair::generate();
    let delegator = Keypair::generate();
    let subject = Keypair::generate();
    let parent_link = DelegationLink::sign(
        DelegationLinkBody {
            capability_id: "parent-capability".to_string(),
            delegator: delegator.public_key().id(),
            delegatee: subject.public_key().id(),
            attenuations: Vec::new(),
            timestamp: 100,
            scope_hash: scope_hash(&delegable_scope()).expect("parent scope hash"),
            aggregate_budget: None,
            cumulative_approval: None,
        },
        &subject_signer(&delegator),
    )
    .expect("sign delegation link");
    let mut token = CapabilityToken::sign_with_keys(
        CapabilityTokenBody {
            id: "plain-delegated-token-with-tampered-link".to_string(),
            issuer: issuer.public_key().id(),
            subject: subject.public_key().id(),
            scope: delegable_scope(),
            issued_at: 100,
            expires_at: 200,
            delegation_chain: Vec::from([parent_link]),
            aggregate_invocation_budget: None,
        },
        delegator_keys([delegator.public_key()]),
        &capability_signer(&issuer),
    )
    .expect("sign outer token");
    token
        .delegation_chain
        .first_mut()
        .expect("signed link")
        .capability_id = "tampered-parent-capability".to_string();
    resign_invalid_chain(&mut token, &issuer);
    let clock = crate::FixedClock::new(150);
    let trust_root_hash = scope_hash(&delegable_scope()).expect("trust root hash");
    let resolver =
        CountingTrustRootResolver::new(issuer.public_key().id(), trust_root_hash.clone());

    let resolver_err = verify_capability_with_resolver(
        &token,
        &capability_keys([issuer.public_key()]),
        &clock,
        &resolver,
    )
    .expect_err("resolver verifier must validate plain delegation-chain links");
    let trust_root_err = verify_capability_with_trust_root(
        &token,
        &capability_keys([issuer.public_key()]),
        &clock,
        &trust_root_hash,
    )
    .expect_err("trust-root verifier must validate plain delegation-chain links");

    for err in [resolver_err, trust_root_err] {
        match err {
            CapabilityError::AttenuationViolation(message) => {
                assert!(message.contains("signature invalid"));
            }
            other => panic!("expected attenuation violation, got {other:?}"),
        }
    }
}

#[test]
fn full_verifier_rejects_delegated_attenuation_unbound_from_trust_root() {
    let issuer = Keypair::generate();
    let delegator = Keypair::generate();
    let subject = Keypair::generate();
    let authorized_scope = ChioScope::default();
    let inflated_scope = ChioScope {
        grants: vec![chio_core_types::capability::scope::ToolGrant {
            server_id: "*".to_string(),
            tool_name: "*".to_string(),
            operations: vec![Operation::Invoke, Operation::Delegate],
            constraints: Vec::new(),
            max_invocations: None,
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }],
        resource_grants: Vec::new(),
        prompt_grants: Vec::new(),
    };
    let inflated_hash = scope_hash(&inflated_scope).expect("inflated scope hash");
    let trust_root_hash = scope_hash(&authorized_scope).expect("trust root hash");
    assert_ne!(inflated_hash, trust_root_hash);

    let parent_link = DelegationLink::sign(
        DelegationLinkBody {
            capability_id: "parent-capability".to_string(),
            delegator: delegator.public_key().id(),
            delegatee: subject.public_key().id(),
            attenuations: Vec::new(),
            timestamp: 100,
            scope_hash: inflated_hash.clone(),
            aggregate_budget: None,
            cumulative_approval: None,
        },
        &subject_signer(&delegator),
    )
    .expect("sign delegation link");
    let proof = AttenuationProof {
        parent_scope_hash: inflated_hash,
        child_scope_hash: scope_hash(&authorized_scope).expect("child scope hash"),
        normalized_subset_proof: compute_attenuation_witness(&inflated_scope, &authorized_scope)
            .expect("attenuation witness"),
    };
    let token = CapabilityToken::sign_attenuated_with_keys(
        CapabilityTokenAttenuationBody {
            body: CapabilityTokenBody {
                id: "delegated-unbound-root".to_string(),
                issuer: issuer.public_key().id(),
                subject: subject.public_key().id(),
                scope: authorized_scope,
                issued_at: 100,
                expires_at: 200,
                delegation_chain: vec![parent_link],
                aggregate_invocation_budget: None,
            },
            caveats: Vec::new(),
            scope_attenuations: Vec::new(),
            attenuation_proof: proof,
            budget_share_bps: None,
        },
        delegator_keys([delegator.public_key()]),
        &capability_signer(&issuer),
    )
    .expect("sign attenuated token");
    let clock = crate::FixedClock::new(150);
    let peer = CapabilityNegotiation::t1_default();
    let issuer_public = issuer.public_key();
    let resolver_issuer = issuer_public.clone();
    let trust_roots = move |candidate: &KeyId| {
        if *candidate == resolver_issuer.id() {
            Some(trust_root_hash.clone())
        } else {
            None
        }
    };
    let mut budgets = NoopBudgetRegistry;

    let err = verify_capability_full(
        &token,
        &capability_keys([issuer_public]),
        &clock,
        &peer,
        &trust_roots,
        &mut budgets,
    )
    .expect_err("first delegation link must bind to issuer trust root");

    match err {
        CapabilityError::AttenuationViolation(message) => {
            assert!(message.contains("scope_hash does not match trust root"));
        }
        other => panic!("expected attenuation violation, got {other:?}"),
    }
}

#[test]
fn full_verifier_rejects_multi_hop_attenuation_without_child_scope_witnesses() {
    let issuer = Keypair::generate();
    let delegator = Keypair::generate();
    let intermediate = Keypair::generate();
    let subject = Keypair::generate();
    let authorized_scope = ChioScope::default();
    let trust_root_hash = scope_hash(&authorized_scope).expect("trust root hash");
    let intermediate_scope = ChioScope {
        grants: vec![chio_core_types::capability::scope::ToolGrant {
            server_id: "srv-a".to_string(),
            tool_name: "tool-a".to_string(),
            operations: vec![Operation::Invoke, Operation::Delegate],
            constraints: Vec::new(),
            max_invocations: None,
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }],
        resource_grants: Vec::new(),
        prompt_grants: Vec::new(),
    };
    let intermediate_hash = scope_hash(&intermediate_scope).expect("intermediate scope hash");

    let first_link = DelegationLink::sign(
        DelegationLinkBody {
            capability_id: "root-parent".to_string(),
            delegator: delegator.public_key().id(),
            delegatee: intermediate.public_key().id(),
            attenuations: Vec::new(),
            timestamp: 100,
            scope_hash: trust_root_hash.clone(),
            aggregate_budget: None,
            cumulative_approval: None,
        },
        &subject_signer(&delegator),
    )
    .expect("sign first delegation link");
    let second_link = DelegationLink::sign(
        DelegationLinkBody {
            capability_id: "intermediate-parent".to_string(),
            delegator: intermediate.public_key().id(),
            delegatee: subject.public_key().id(),
            attenuations: Vec::new(),
            timestamp: 101,
            scope_hash: intermediate_hash.clone(),
            aggregate_budget: None,
            cumulative_approval: None,
        },
        &subject_signer(&intermediate),
    )
    .expect("sign second delegation link");
    let proof = AttenuationProof {
        parent_scope_hash: intermediate_hash,
        child_scope_hash: scope_hash(&authorized_scope).expect("child scope hash"),
        normalized_subset_proof: compute_attenuation_witness(
            &intermediate_scope,
            &authorized_scope,
        )
        .expect("attenuation witness"),
    };
    let mut token = CapabilityToken::sign_attenuated_with_keys(
        CapabilityTokenAttenuationBody {
            body: CapabilityTokenBody {
                id: "delegated-multi-hop-without-witnesses".to_string(),
                issuer: issuer.public_key().id(),
                subject: subject.public_key().id(),
                scope: authorized_scope,
                issued_at: 101,
                expires_at: 200,
                delegation_chain: vec![second_link],
                aggregate_invocation_budget: None,
            },
            caveats: Vec::new(),
            scope_attenuations: Vec::new(),
            attenuation_proof: proof,
            budget_share_bps: None,
        },
        delegator_keys([intermediate.public_key()]),
        &capability_signer(&issuer),
    )
    .expect("sign attenuated token");
    token.delegation_chain.insert(0, first_link);
    token.keys = Some(delegator_keys([
        delegator.public_key(),
        intermediate.public_key(),
    ]));
    resign_invalid_chain(&mut token, &issuer);
    let clock = crate::FixedClock::new(150);
    let peer = CapabilityNegotiation::t1_default();
    let issuer_public = issuer.public_key();
    let resolver_issuer = issuer_public.clone();
    let trust_roots = move |candidate: &KeyId| {
        if *candidate == resolver_issuer.id() {
            Some(trust_root_hash.clone())
        } else {
            None
        }
    };
    let mut budgets = NoopBudgetRegistry;

    let err = verify_capability_full(
        &token,
        &capability_keys([issuer_public]),
        &clock,
        &peer,
        &trust_roots,
        &mut budgets,
    )
    .expect_err("multi-hop attenuated chains need per-hop child-scope witnesses");

    match err {
        CapabilityError::AttenuationViolation(message) => {
            assert!(message.contains("multi-hop attenuated delegation chains"));
        }
        other => panic!("expected attenuation violation, got {other:?}"),
    }
}

#[test]
fn delegated_budget_unknown_parent_fails_closed() {
    let issuer = Keypair::generate();
    let delegator = Keypair::generate();
    let subject = Keypair::generate();
    let parent_link = DelegationLink::sign(
        DelegationLinkBody {
            capability_id: "missing-parent".to_string(),
            delegator: delegator.public_key().id(),
            delegatee: subject.public_key().id(),
            attenuations: Vec::new(),
            timestamp: 100,
            scope_hash: scope_hash(&delegable_scope()).expect("parent scope hash"),
            aggregate_budget: None,
            cumulative_approval: None,
        },
        &subject_signer(&delegator),
    )
    .expect("sign delegation link");
    let scope = delegable_scope();
    let proof = AttenuationProof {
        parent_scope_hash: scope_hash(&scope).expect("parent scope hash"),
        child_scope_hash: scope_hash(&scope).expect("child scope hash"),
        normalized_subset_proof: compute_attenuation_witness(&scope, &scope)
            .expect("attenuation witness"),
    };
    let token = CapabilityToken::sign_attenuated_with_keys(
        CapabilityTokenAttenuationBody {
            body: CapabilityTokenBody {
                id: "cap-child".to_string(),
                issuer: issuer.public_key().id(),
                subject: subject.public_key().id(),
                scope,
                issued_at: 100,
                expires_at: 200,
                delegation_chain: Vec::from([parent_link]),
                aggregate_invocation_budget: None,
            },
            caveats: Vec::new(),
            scope_attenuations: Vec::new(),
            attenuation_proof: proof,
            budget_share_bps: None,
        },
        delegator_keys([delegator.public_key()]),
        &capability_signer(&issuer),
    )
    .expect("sign child token");
    let clock = crate::FixedClock::new(150);
    let mut budgets = crate::InMemoryBudgetRegistry::new();

    let err = verify_capability_with_budgets(
        &token,
        &capability_keys([issuer.public_key()]),
        &clock,
        &mut budgets,
    )
    .expect_err("unknown budget parent must fail closed");

    assert!(matches!(
        err,
        CapabilityError::BudgetSplitRejected(BudgetSplitError::UnknownParent { .. })
    ));
}

fn direct_token(id: &str, issuer: &Keypair, subject: &Keypair) -> CapabilityToken {
    CapabilityToken::sign(
        CapabilityTokenBody {
            id: id.to_string(),
            issuer: issuer.public_key().id(),
            subject: subject.public_key().id(),
            scope: ChioScope::default(),
            issued_at: 100,
            expires_at: 200,
            delegation_chain: Vec::new(),
            aggregate_invocation_budget: None,
        },
        &capability_signer(issuer),
    )
    .expect("sign direct token")
}

#[test]
fn retained_token_body_requires_original_full_verification() {
    let issuer = Keypair::generate();
    let token = direct_token("retained-proof", &issuer, &Keypair::generate());
    let keys = capability_keys([issuer.public_key()]);
    let clock = crate::FixedClock::new(token.issued_at);
    let local = verify_capability(&token, &keys, &clock).expect("local verification");
    assert!(!local.matches_verified_token_body(&token));
    let full = verify_capability_full(
        &token,
        &keys,
        &clock,
        &CapabilityNegotiation::v1_default(),
        &counting_resolver_for(&issuer),
        &mut NoopBudgetRegistry,
    )
    .expect("independently pinned scope");
    assert!(full.matches_verified_token_body(&token));
    let mut changed = token.body();
    changed.expires_at -= 1;
    let substituted = CapabilityToken::sign(changed, &capability_signer(&issuer))
        .expect("same issuer and id with a distinct signed expiry");
    verify_capability(&substituted, &keys, &clock).expect("valid substituted token");
    assert!(!full.matches_verified_token_body(&substituted));
}

#[test]
fn retained_body_equality_does_not_authenticate_the_outer_signature() {
    let issuer = Keypair::generate();
    let subject = Keypair::generate();
    let token = direct_token("original-proof", &issuer, &subject);
    let keys = capability_keys([issuer.public_key()]);
    let clock = crate::FixedClock::new(token.issued_at);
    let full = verify_capability_full(
        &token,
        &keys,
        &clock,
        &CapabilityNegotiation::v1_default(),
        &counting_resolver_for(&issuer),
        &mut NoopBudgetRegistry,
    )
    .expect("original full verification");
    let mut second = CapabilityToken::sign(token.body(), &capability_signer(&issuer))
        .expect("same body signed again");
    assert!(full.matches_verified_token_body(&second));
    second.signature = direct_token("different-proof", &issuer, &subject).signature;
    assert!(full.matches_verified_token_body(&second));
    assert!(verify_capability(&second, &keys, &clock).is_err());
}

#[test]
fn signed_capability_skew_and_expiry_match_across_public_verifiers() {
    let issuer = Keypair::generate();
    let token = direct_token("cap-time-boundaries", &issuer, &Keypair::generate());
    let keys = capability_keys([issuer.public_key()]);
    let issuer_id = issuer.public_key().id();
    let peer = CapabilityNegotiation::v1_default();
    let features = CapabilityFeatureContext {
        peer: &peer,
        direct_root: None,
    };
    let evidence = CapabilityEvidenceContext {
        features,
        ancestors: &[],
    };
    let root = scope_hash(&ChioScope::default()).expect("trust root hash");
    let resolver = counting_resolver_for(&issuer);

    // Keep these boundaries independent of the production skew constant.
    for (now, expected) in [
        (token.issued_at - 31, Err(CapabilityError::NotYetValid)),
        (token.issued_at - 30, Ok(issuer_id)),
        (token.expires_at - 1, Ok(issuer_id)),
        (token.expires_at, Err(CapabilityError::Expired)),
    ] {
        let clock = crate::FixedClock::new(now);
        let check = |path: &str, result: Result<VerifiedCapability, CapabilityError>| {
            assert_eq!(
                result.map(|verified| verified.issuer()),
                expected,
                "{path} at {now}"
            );
        };
        check("direct", crate::verify_capability(&token, &keys, &clock));
        check(
            "budgets",
            crate::verify_capability_with_budgets(&token, &keys, &clock, &mut NoopBudgetRegistry),
        );
        check(
            "negotiation",
            crate::verify_capability_with_negotiation(&token, &keys, &clock, &peer),
        );
        check(
            "trust root",
            crate::verify_capability_with_trust_root(&token, &keys, &clock, &root),
        );
        check(
            "resolver",
            crate::verify_capability_with_resolver(&token, &keys, &clock, &resolver),
        );
        check(
            "full",
            crate::verify_capability_full(
                &token,
                &keys,
                &clock,
                &peer,
                &resolver,
                &mut NoopBudgetRegistry,
            ),
        );
        check(
            "full with root",
            crate::verify_capability_full_with_root(
                &token,
                &keys,
                &clock,
                features,
                &resolver,
                &mut NoopBudgetRegistry,
            ),
        );
        check(
            "full with evidence",
            crate::verify_capability_full_with_evidence(
                &token,
                &keys,
                &clock,
                evidence,
                &resolver,
                &mut NoopBudgetRegistry,
            ),
        );
    }
}

#[test]
fn capability_issuer_resolved_under_another_role_is_untrusted() {
    let issuer = Keypair::generate();
    let token = direct_token("cap-wrong-role", &issuer, &Keypair::generate());
    let clock = crate::FixedClock::new(150);

    for role in [
        AuthorityRole::Receipt,
        AuthorityRole::Checkpoint,
        AuthorityRole::Subject,
        AuthorityRole::Dispatch,
    ] {
        let keys = PinnedRoleKeys::pinned(role, [issuer.public_key()]);
        assert_eq!(
            verify_capability(&token, &keys, &clock).map(|verified| verified.id().to_string()),
            Err(CapabilityError::UntrustedIssuer),
            "issuer pinned only as {role} was trusted for a capability"
        );
    }
    // Control: the same key pinned as Capability verifies.
    let keys = capability_keys([issuer.public_key()]);
    assert!(verify_capability(&token, &keys, &clock).is_ok());
}

#[test]
fn capability_issuer_absent_from_the_resolver_is_untrusted() {
    let issuer = Keypair::generate();
    let token = direct_token("cap-absent-issuer", &issuer, &Keypair::generate());
    let clock = crate::FixedClock::new(150);

    let empty = PinnedRoleKeys::empty();
    assert_eq!(
        verify_capability(&token, &empty, &clock).map(|verified| verified.id().to_string()),
        Err(CapabilityError::UntrustedIssuer)
    );
    let others = capability_keys([
        Keypair::generate().public_key(),
        Keypair::generate().public_key(),
    ]);
    assert_eq!(
        verify_capability(&token, &others, &clock).map(|verified| verified.id().to_string()),
        Err(CapabilityError::UntrustedIssuer)
    );
}

/// A resolver that answers every lookup with one fixed key, whatever id was
/// asked for.
struct AnswersWithKey(PublicKey);

impl RoleKeyResolver for AnswersWithKey {
    fn resolve(&self, _role: AuthorityRole, _id: &KeyId) -> Option<PublicKey> {
        Some(self.0.clone())
    }
}

#[test]
fn resolver_answer_under_another_key_id_is_untrusted() {
    let issuer = Keypair::generate();
    let token = direct_token("cap-resolver-lies", &issuer, &Keypair::generate());
    let clock = crate::FixedClock::new(150);

    let keys = AnswersWithKey(Keypair::generate().public_key());
    assert_eq!(
        verify_capability(&token, &keys, &clock).map(|verified| verified.id().to_string()),
        Err(CapabilityError::UntrustedIssuer)
    );
}

#[test]
fn capability_carrying_a_trusted_issuer_id_but_signed_by_another_key_fails_signature() {
    let trusted = Keypair::generate();
    let attacker = Keypair::generate();
    let mut token = direct_token("cap-forged-issuer", &attacker, &Keypair::generate());
    // The token names the trusted issuer, but the signature is the attacker's.
    token.issuer = trusted.public_key().id();
    let keys = capability_keys([trusted.public_key()]);
    let clock = crate::FixedClock::new(150);

    assert_eq!(
        verify_capability(&token, &keys, &clock).map(|verified| verified.id().to_string()),
        Err(CapabilityError::InvalidSignature)
    );
}

#[test]
fn capability_with_one_body_byte_changed_fails_signature() {
    let issuer = Keypair::generate();
    let token = direct_token("cap-body-byte", &issuer, &Keypair::generate());
    let keys = capability_keys([issuer.public_key()]);
    let clock = crate::FixedClock::new(150);
    assert!(verify_capability(&token, &keys, &clock).is_ok());

    let mut renamed = token.clone();
    renamed.id = "cap-body-byty".to_string();
    let mut widened = token.clone();
    widened.expires_at = 201;
    let mut other_signature = token;
    other_signature.signature =
        direct_token("cap-other-body", &issuer, &Keypair::generate()).signature;
    for tampered in [renamed, widened, other_signature] {
        assert_eq!(
            verify_capability(&tampered, &keys, &clock).map(|verified| verified.id().to_string()),
            Err(CapabilityError::InvalidSignature)
        );
    }
}

#[test]
fn issuer_key_carried_only_in_a_side_table_is_untrusted() {
    use chio_core_types::crypto::KeyResolver;

    let issuer = Keypair::generate();
    let mut token = direct_token("cap-side-table", &issuer, &Keypair::generate());
    // The envelope's side table carries the issuer key, re-hashed to its id.
    let side_table = KeySet::from_untrusted_keys([issuer.public_key()]).expect("side table");
    assert!(side_table.resolve(&issuer.public_key().id()).is_some());
    token.keys = Some(side_table);
    // The Capability role pins another key only.
    let keys = capability_keys([Keypair::generate().public_key()]);
    let clock = crate::FixedClock::new(150);

    assert_eq!(
        verify_capability(&token, &keys, &clock).map(|verified| verified.id().to_string()),
        Err(CapabilityError::UntrustedIssuer)
    );
    // Refused before signature work: a broken signature still reports the
    // trust failure, not a signature failure.
    token.signature = direct_token("cap-unrelated", &issuer, &issuer).signature;
    assert_eq!(
        verify_capability(&token, &keys, &clock).map(|verified| verified.id().to_string()),
        Err(CapabilityError::UntrustedIssuer)
    );
}

#[test]
fn aggregate_root_signed_by_a_trusted_key_other_than_the_issuer_is_refused(
) -> Result<(), CapabilityError> {
    let root_issuer = Keypair::generate();
    let child_issuer = Keypair::generate();
    let root_subject = Keypair::generate();
    let delegatee = Keypair::generate();
    let issue_root = |signer: &Keypair| {
        CapabilityToken::sign_aggregate_family_root(
            CapabilityTokenBody {
                id: "cap-aggregate-foreign-root".to_string(),
                issuer: signer.public_key().id(),
                subject: root_subject.public_key().id(),
                scope: delegable_scope(),
                issued_at: 100,
                expires_at: 200,
                delegation_chain: Vec::new(),
                aggregate_invocation_budget: None,
            },
            4,
            &capability_signer(signer),
        )
        .map_err(|error| CapabilityError::Internal(error.to_string()))
    };
    let root = issue_root(&root_issuer)?;
    let child_root = issue_root(&child_issuer)?;
    let receipt = delegate(
        DelegationParent {
            token: &child_root,
            issuer_key: &child_issuer.public_key(),
            trusted_scope_hash: &scope_hash(&delegable_scope()).expect("aggregate policy hash"),
        },
        &ChioScope::default(),
        &subject_signer(&root_subject),
        &delegatee.public_key(),
        ScopeAttenuation::empty(),
        120,
        [9_u8; 16],
    )
    .map_err(|error| CapabilityError::Internal(error.to_string()))?;
    let child = aggregate_child(
        CapabilityTokenBody {
            id: "cap-aggregate-foreign-child".to_string(),
            issuer: child_issuer.public_key().id(),
            subject: delegatee.public_key().id(),
            scope: ChioScope::default(),
            issued_at: 120,
            expires_at: 190,
            delegation_chain: receipt.complete_chain(),
            aggregate_invocation_budget: child_root.aggregate_invocation_budget.clone(),
        },
        &root_subject,
        &child_issuer,
    )?;
    let resolver = aggregate_policy(&child_issuer);
    let mut budgets = InMemoryBudgetRegistry::new();
    budgets.register_parent(root.id.clone(), crate::MAX_BUDGET_SHARE_BPS)?;
    // Both issuers are trusted Capability keys, and each token verifies on
    // its own; only the child's resolved issuer key reaches the root check.
    let keys = capability_keys([root_issuer.public_key(), child_issuer.public_key()]);
    let clock = crate::FixedClock::new(150);
    assert!(verify_capability_with_negotiation(&root, &keys, &clock, &aggregate_peer()).is_ok());

    let result = verify_capability_full_with_root(
        &child,
        &keys,
        &clock,
        CapabilityFeatureContext {
            peer: &aggregate_peer(),
            direct_root: Some(&root),
        },
        &resolver,
        &mut budgets,
    );

    assert!(
        matches!(&result, Err(CapabilityError::AttenuationViolation(reason)) if reason == "aggregate capability root issuer is not trusted"),
        "a family root signed by another trusted key was accepted: {result:?}"
    );
    Ok(())
}

#[test]
fn trust_root_resolver_is_keyed_by_issuer_key_id() {
    let issuer = Keypair::generate();
    let subject = Keypair::generate();
    let token = make_attenuated_token("cap-trust-root-key-id", &issuer, &subject);
    let keys = capability_keys([issuer.public_key()]);
    let clock = crate::FixedClock::new(150);

    let asked = core::cell::RefCell::new(Vec::new());
    let root_hash = scope_hash(&ChioScope::default()).expect("trust root hash");
    let recording = |candidate: &KeyId| {
        asked.borrow_mut().push(*candidate);
        (*candidate == issuer.public_key().id()).then(|| root_hash.clone())
    };
    let verified = verify_capability_with_resolver(&token, &keys, &clock, &recording)
        .expect("issuer id resolves its trust root");
    assert_eq!(verified.issuer(), issuer.public_key().id());
    assert_eq!(asked.borrow().as_slice(), &[issuer.public_key().id()]);

    // A trust root registered under another key id is no trust root.
    let other = Keypair::generate().public_key().id();
    let foreign = |candidate: &KeyId| (*candidate == other).then(|| root_hash.clone());
    assert!(matches!(
        verify_capability_with_resolver(&token, &keys, &clock, &foreign),
        Err(CapabilityError::AttenuationViolation(message))
            if message.contains("no trust-root scope hash registered for issuer")
    ));
}

#[test]
fn verified_capability_carries_the_budget_admission_of_the_verified_token() {
    let issuer = Keypair::generate();
    let delegator = Keypair::generate();
    let subject = Keypair::generate();
    let parent_link = DelegationLink::sign(
        DelegationLinkBody {
            capability_id: "parent-of-verified".to_string(),
            delegator: delegator.public_key().id(),
            delegatee: subject.public_key().id(),
            attenuations: Vec::new(),
            timestamp: 100,
            scope_hash: scope_hash(&delegable_scope()).expect("parent scope hash"),
            aggregate_budget: None,
            cumulative_approval: None,
        },
        &subject_signer(&delegator),
    )
    .expect("sign delegation link");
    let scope = delegable_scope();
    let proof = AttenuationProof {
        parent_scope_hash: scope_hash(&scope).expect("parent scope hash"),
        child_scope_hash: scope_hash(&scope).expect("child scope hash"),
        normalized_subset_proof: compute_attenuation_witness(&scope, &scope)
            .expect("attenuation witness"),
    };
    let token = CapabilityToken::sign_attenuated_with_keys(
        CapabilityTokenAttenuationBody {
            body: CapabilityTokenBody {
                id: "cap-verified-share".to_string(),
                issuer: issuer.public_key().id(),
                subject: subject.public_key().id(),
                scope,
                issued_at: 100,
                expires_at: 200,
                delegation_chain: Vec::from([parent_link]),
                aggregate_invocation_budget: None,
            },
            caveats: Vec::new(),
            scope_attenuations: Vec::new(),
            attenuation_proof: proof,
            budget_share_bps: Some(2_500),
        },
        delegator_keys([delegator.public_key()]),
        &capability_signer(&issuer),
    )
    .expect("sign child token");
    let keys = capability_keys([issuer.public_key()]);
    let clock = crate::FixedClock::new(150);

    let verified = verify_capability(&token, &keys, &clock).expect("verified");
    assert_eq!(
        verified.delegated_budget(),
        Some(&DelegatedBudget {
            parent_capability_id: "parent-of-verified".to_string(),
            requested_share_bps: 2_500,
        })
    );
    assert_eq!(verified.subject(), subject.public_key().id());
    assert_eq!(verified.issuer(), issuer.public_key().id());

    let mut budgets = InMemoryBudgetRegistry::new();
    budgets
        .register_parent(
            "parent-of-verified".to_string(),
            crate::MAX_BUDGET_SHARE_BPS,
        )
        .expect("register parent");
    admit_delegated_budget(&verified, &mut budgets).expect("admitted");
    let split = budgets.split("parent-of-verified").expect("parent split");
    assert_eq!(split.current_total_child_bps(), Ok(2_500));
    assert_eq!(split.child_count(), 1);

    // A direct token requests no admission.
    let direct = direct_token("cap-direct-no-share", &issuer, &subject);
    let verified_direct = verify_capability(&direct, &keys, &clock).expect("verified");
    assert_eq!(verified_direct.delegated_budget(), None);
}

#[test]
fn admit_delegated_budget_takes_the_verified_value() {
    // Compile-time pin: admission accepts a `VerifiedCapability`, never a
    // token. Changing the parameter back to `&CapabilityToken` breaks this
    // line.
    let admit: fn(&VerifiedCapability, &mut dyn BudgetRegistry) -> Result<(), CapabilityError> =
        admit_delegated_budget;
    let issuer = Keypair::generate();
    let token = direct_token("cap-admit-type", &issuer, &issuer);
    let verified = verify_capability(
        &token,
        &capability_keys([issuer.public_key()]),
        &crate::FixedClock::new(150),
    )
    .expect("verified");
    assert_eq!(admit(&verified, &mut NoopBudgetRegistry), Ok(()));
}

#[test]
fn live_capability_and_unsealed_receipt_verification_never_report_archive_verified() {
    use chio_core_types::receipt::body::ChioReceipt;

    // Compile-time pins: live capability verification returns the
    // signature-verified value and nothing else, and receipt verification
    // without a sealed inclusion returns a plain verdict. Neither signature
    // names `SealedCheckpoint`, the only archive-verified type, and that type
    // has no constructor that a `RoleKeyResolver` alone can reach (see the
    // compile-fail doctest on `SealedCheckpoint`).
    let live: fn(
        &CapabilityToken,
        &dyn RoleKeyResolver,
        &dyn Clock,
    ) -> Result<VerifiedCapability, CapabilityError> = verify_capability;
    let unsealed_receipt: fn(&ChioReceipt, &PublicKey) -> chio_core_types::Result<bool> =
        ChioReceipt::verify_signature;

    let issuer = Keypair::generate();
    let token = direct_token("cap-live-only", &issuer, &issuer);
    let verified = live(
        &token,
        &capability_keys([issuer.public_key()]),
        &crate::FixedClock::new(150),
    )
    .expect("signature verified");
    assert_eq!(verified.id(), "cap-live-only");
    let _ = unsealed_receipt;
}

// A refusal must occur before even attempting an admission or rollback.
struct UntouchedBudget;
impl BudgetRegistry for UntouchedBudget {
    fn register_parent(&mut self, _: String, _: u16) -> Result<(), BudgetSplitError> {
        panic!("unexpected parent registration")
    }
    fn try_admit_child(&mut self, _: &str, _: String, _: u16) -> Result<(), BudgetSplitError> {
        panic!("unexpected lease")
    }
    fn verify_child_admission(
        &mut self,
        _: &str,
        _: String,
        _: u16,
    ) -> Result<(), BudgetSplitError> {
        panic!("unexpected admission")
    }
    fn release_child(&mut self, _: &str, _: &str, _: u16) -> Result<(), BudgetSplitError> {
        panic!("unexpected release")
    }
    fn evict_parent(&mut self, _: &str) {
        panic!("unexpected eviction")
    }
}

#[test]
fn signed_empty_id_and_invalid_windows_fail_after_signature_before_skew_or_budget() {
    let issuer = Keypair::generate();
    let keys = capability_keys([issuer.public_key()]);
    let clock = crate::FixedClock::new(150);
    let peer = CapabilityNegotiation::v1_default();
    let features = CapabilityFeatureContext {
        peer: &peer,
        direct_root: None,
    };
    let evidence = CapabilityEvidenceContext {
        features,
        ancestors: &[],
    };
    let direct = direct_token("valid-direct", &issuer, &Keypair::generate());
    let linked = plain_child(&issuer, &Keypair::generate());
    for (base, policy) in [
        (&direct, ChioScope::default()),
        (&linked, delegable_scope()),
    ] {
        let pin = scope_hash(&policy).expect("fixture policy");
        let resolver = CountingTrustRootResolver::new(issuer.public_key().id(), pin.clone());
        // Both endpoints are still in the future. The skew allowance must
        // only be applied after rejecting these impossible windows.
        for (id, start, end, reason) in [
            ("", 100, 200, "capability id must not be empty"),
            (
                base.id.as_str(),
                160,
                160,
                "capability issuance must precede expiry",
            ),
            (
                base.id.as_str(),
                160,
                155,
                "capability issuance must precede expiry",
            ),
        ] {
            let mut token = base.clone();
            token.id = id.to_string();
            token.issued_at = start;
            token.expires_at = end;
            assert_eq!(
                verify_capability(&token, &keys, &clock).unwrap_err(),
                CapabilityError::InvalidSignature
            );
            resign_outer(&mut token, &issuer);
            for result in [
                verify_capability(&token, &keys, &clock),
                verify_capability_with_budgets(&token, &keys, &clock, &mut UntouchedBudget),
                verify_capability_with_negotiation(&token, &keys, &clock, &peer),
                verify_capability_with_trust_root(&token, &keys, &clock, &pin),
                verify_capability_with_resolver(&token, &keys, &clock, &resolver),
                verify_capability_full(
                    &token,
                    &keys,
                    &clock,
                    &peer,
                    &resolver,
                    &mut UntouchedBudget,
                ),
                verify_capability_full_with_root(
                    &token,
                    &keys,
                    &clock,
                    features,
                    &resolver,
                    &mut UntouchedBudget,
                ),
                verify_capability_full_with_evidence(
                    &token,
                    &keys,
                    &clock,
                    evidence,
                    &resolver,
                    &mut UntouchedBudget,
                ),
            ] {
                assert_eq!(
                    result.unwrap_err(),
                    CapabilityError::AttenuationViolation(reason.to_string())
                );
            }
        }
        assert_eq!(resolver.calls(), 0);
    }
}

fn plain_root(issuer: &Keypair, subject: &Keypair, id: &str) -> CapabilityToken {
    CapabilityToken::sign(
        CapabilityTokenBody {
            id: id.to_string(),
            issuer: issuer.public_key().id(),
            subject: subject.public_key().id(),
            scope: delegable_scope(),
            issued_at: 90,
            expires_at: 210,
            delegation_chain: Vec::new(),
            aggregate_invocation_budget: None,
        },
        &capability_signer(issuer),
    )
    .expect("signed plain root")
}

#[test]
fn supplied_root_requires_a_consuming_hop_before_budget_admission() {
    use chio_core_types::capability::caveat::{
        CapabilitySecurityBinding, CAPABILITY_SECURITY_BINDING_SCHEMA,
    };
    let issuer = Keypair::generate();
    let first = Keypair::generate();
    let delegator = Keypair::generate();
    let keys = capability_keys([issuer.public_key()]);
    let clock = crate::FixedClock::new(150);
    let resolver = CountingTrustRootResolver::new(
        issuer.public_key().id(),
        scope_hash(&delegable_scope()).expect("issuer policy"),
    );
    let root = plain_root(&issuer, &delegator, "parent-capability");
    let linked = plain_child(&issuer, &delegator);
    let two_hops = plain_two_hops(&issuer, &first, &delegator, &linked);
    let restricted = CapabilityToken::sign_with_security_binding(
        plain_root(&issuer, &first, "earlier-parent").body(),
        CapabilitySecurityBinding {
            schema: CAPABILITY_SECURITY_BINDING_SCHEMA.to_string(),
            tenant_id: "tenant".to_string(),
            lineage_id: "lineage".to_string(),
            session_id: "session".to_string(),
            principal_id: first.public_key().id().to_hex(),
            isolation_epoch_id: "isolation".to_string(),
            context_generation: 1,
            workload_id: "workload".to_string(),
            server_id: "server".to_string(),
            workload_signer_public_key: Keypair::generate().public_key().to_text(),
        },
        &capability_signer(&issuer),
    )
    .expect("signed security-bound first parent");
    assert!(restricted
        .verify_signature(&issuer.public_key())
        .expect("valid supplied root"));
    for peer in [
        CapabilityNegotiation::v1_default(),
        CapabilityNegotiation::t1_default(),
    ] {
        let verify = |token: &CapabilityToken,
                      direct_root: Option<&CapabilityToken>,
                      budgets: &mut dyn BudgetRegistry| {
            verify_capability_full_with_root(
                token,
                &keys,
                &clock,
                CapabilityFeatureContext {
                    peer: &peer,
                    direct_root,
                },
                &resolver,
                budgets,
            )
        };
        for leaf in [&root, &two_hops] {
            let err = verify(leaf, Some(&restricted), &mut UntouchedBudget).unwrap_err();
            assert!(
                matches!(&err, CapabilityError::AttenuationViolation(s) if s.contains("unused direct root evidence")),
                "{err:?}"
            );
            assert_eq!(
                verify(leaf, None, &mut NoopBudgetRegistry)
                    .expect("ordinary scope without extra evidence")
                    .id(),
                leaf.id
            );
        }
        // A single link consumes the supplied root even without an explicit ancestor slice.
        assert_eq!(
            verify(&linked, Some(&root), &mut NoopBudgetRegistry)
                .expect("valid fallback")
                .id(),
            linked.id
        );
        let err = verify(&linked, Some(&restricted), &mut UntouchedBudget).unwrap_err();
        assert!(
            matches!(&err, CapabilityError::AttenuationViolation(s) if s.contains("exact delegation prefix")),
            "{err:?}"
        );
    }
}

#[test]
fn earlier_cumulative_marker_requires_negotiation_even_when_the_last_hop_is_plain(
) -> Result<(), CapabilityError> {
    let issuer = Keypair::generate();
    let first = Keypair::generate();
    let delegator = Keypair::generate();
    let linked = plain_child(&issuer, &delegator);
    let mut leaf = plain_two_hops(&issuer, &first, &delegator, &linked);
    let (_, family_child, _) = cumulative_family(&issuer, &first)?;
    let marker = family_child
        .delegation_chain
        .first()
        .and_then(|link| link.cumulative_approval.clone())
        .expect("signed family marker");
    let hop = leaf.delegation_chain.first_mut().expect("first signed hop");
    let mut body = hop.body();
    body.cumulative_approval = Some(marker);
    *hop = DelegationLink::sign(body, &subject_signer(&first)).expect("signed earlier marker");
    assert!(hop
        .verify_signature(&first.public_key())
        .expect("earlier signature"));
    resign_invalid_chain(&mut leaf, &issuer);
    let keys = capability_keys([issuer.public_key()]);
    let resolver = CountingTrustRootResolver::new(
        issuer.public_key().id(),
        scope_hash(&delegable_scope()).expect("issuer policy"),
    );
    let clock = crate::FixedClock::new(150);
    for peer in [
        CapabilityNegotiation::v1_default(),
        CapabilityNegotiation::t1_default(),
    ] {
        let err =
            verify_capability_full(&leaf, &keys, &clock, &peer, &resolver, &mut UntouchedBudget)
                .unwrap_err();
        assert_eq!(
            err,
            CapabilityError::AttenuationViolation(
                "cumulative_approval_budget was not negotiated".to_string()
            )
        );
    }
    assert_eq!(
        verify_capability(&leaf, &keys, &clock).unwrap_err(),
        CapabilityError::AttenuationViolation(
            "cumulative_approval_budget was not negotiated".to_string()
        )
    );
    let root = plain_root(&issuer, &first, "earlier-parent");
    let err = verify_capability_full_with_root(
        &leaf,
        &keys,
        &clock,
        CapabilityFeatureContext {
            peer: &cumulative_peer(),
            direct_root: Some(&root),
        },
        &resolver,
        &mut UntouchedBudget,
    )
    .unwrap_err();
    assert!(
        matches!(&err, CapabilityError::AttenuationViolation(s) if s.contains("multi-hop cumulative approval family delegation")),
        "{err:?}"
    );
    Ok(())
}

fn assert_inner_signature_enforced(
    issuer: &Keypair,
    root: &CapabilityToken,
    fresh: &CapabilityToken,
    mut forged: CapabilityToken,
    pin: ScopeHash,
) {
    let keys = capability_keys([issuer.public_key()]);
    let resolver = CountingTrustRootResolver::new(issuer.public_key().id(), pin);
    let mut peer = aggregate_peer();
    peer.features
        .insert(features::CUMULATIVE_APPROVAL_BUDGET.to_string(), true);
    let verify = |child: &CapabilityToken, budgets: &mut dyn BudgetRegistry| {
        verify_capability_full_with_root(
            child,
            &keys,
            &crate::FixedClock::new(150),
            CapabilityFeatureContext {
                peer: &peer,
                direct_root: Some(root),
            },
            &resolver,
            budgets,
        )
    };
    assert_eq!(
        verify(fresh, &mut NoopBudgetRegistry)
            .expect("fresh inner signature over the same binding")
            .id(),
        fresh.id
    );
    resign_outer(&mut forged, issuer);
    assert_eq!(
        verify(&forged, &mut UntouchedBudget).unwrap_err(),
        CapabilityError::InvalidSignature
    );
}

#[test]
fn both_features_authenticate_each_aggregate_binding_under_a_valid_outer_signature(
) -> Result<(), CapabilityError> {
    use chio_core_types::capability::aggregate_invocation::AggregateBudgetRootBinding;
    let issuer = Keypair::generate();
    let subject = Keypair::generate();
    let (root, child) = aggregate_family(&issuer, &subject)?;
    let mut body = child.body();
    let binding = body
        .aggregate_invocation_budget
        .as_mut()
        .and_then(|budget| budget.root_binding.as_mut())
        .expect("aggregate binding");
    let fresh = AggregateBudgetRootBinding::sign(binding.body.clone(), &capability_signer(&issuer))
        .expect("re-sign aggregate binding");
    assert_ne!(fresh.signature, binding.signature);
    *binding = fresh;
    let child = aggregate_child(body, &subject, &issuer)?;
    let mut forged = child.clone();
    forged
        .aggregate_invocation_budget
        .as_mut()
        .and_then(|budget| budget.root_binding.as_mut())
        .expect("aggregate binding")
        .signature = root.signature.clone();
    assert_inner_signature_enforced(
        &issuer,
        &root,
        &child,
        forged,
        scope_hash(&delegable_scope()).expect("authorized scope"),
    );
    Ok(())
}

#[test]
fn both_features_authenticate_each_cumulative_binding_under_a_valid_outer_signature(
) -> Result<(), CapabilityError> {
    use chio_core_types::capability::cumulative_approval::CumulativeApprovalRootBinding;
    let issuer = Keypair::generate();
    let subject = Keypair::generate();
    let (root, child, pin) = cumulative_family(&issuer, &subject)?;
    let mut body = child.body();
    let original = body
        .scope
        .grants
        .first()
        .and_then(|grant| grant.constraints.first())
        .and_then(Constraint::cumulative_approval_root_binding)
        .expect("cumulative binding");
    let fresh =
        CumulativeApprovalRootBinding::sign(original.body.clone(), &capability_signer(&issuer))
            .expect("re-sign cumulative binding");
    assert_ne!(fresh.signature, original.signature);
    body.scope = cumulative_scope(false, cumulative_constraint(Some(fresh.clone())));
    let child = CapabilityToken::sign_cumulative_descendant(
        body,
        delegator_keys([subject.public_key()]),
        DelegationParent {
            token: &root,
            issuer_key: &issuer.public_key(),
            trusted_scope_hash: &pin,
        },
        &capability_signer(&issuer),
    )
    .expect("fresh cumulative descendant");
    let mut forged = child.clone();
    let mut invalid = fresh;
    invalid.signature = root.signature.clone();
    forged.scope = cumulative_scope(false, cumulative_constraint(Some(invalid)));
    assert_inner_signature_enforced(&issuer, &root, &child, forged, pin);
    Ok(())
}
