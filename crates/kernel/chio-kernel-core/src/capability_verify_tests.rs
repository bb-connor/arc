use super::*;
use crate::test_keys::PinnedRoleKeys;
use crate::InMemoryBudgetRegistry;
use alloc::vec;
use chio_core_types::capability::{
    aggregate_invocation::{AggregateInvocationBudget, AggregateInvocationScope},
    attenuation::{
        compute_attenuation_witness, delegate, scope_hash, AttenuationProof, DelegationLink,
        DelegationLinkBody,
    },
    features,
    scope::{ChioScope, Constraint, MonetaryAmount, Operation, ToolGrant},
    token::{CapabilityTokenAttenuationBody, CapabilityTokenBody},
};
use chio_core_types::crypto::Keypair;
use chio_core_types::delegation_receipt::ScopeAttenuation;
use core::cell::Cell;

/// Pin every key in `issuers` for the `Capability` role.
fn capability_keys<I: IntoIterator<Item = PublicKey>>(issuers: I) -> PinnedRoleKeys {
    PinnedRoleKeys::pinned(AuthorityRole::Capability, issuers)
}

#[test]
fn aggregate_invocation_budget_rejects_until_negotiated() -> Result<(), CapabilityError> {
    let issuer = Keypair::generate();
    let mut body = CapabilityTokenBody {
        id: "cap-aggregate-disabled".to_string(),
        issuer: issuer.public_key(),
        subject: Keypair::generate().public_key(),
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
    let token = CapabilityToken::sign(body, &issuer)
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
        issuer: issuer.public_key(),
        subject: Keypair::generate().public_key(),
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
    let token = CapabilityToken::sign(body, &issuer)
        .map_err(|error| CapabilityError::Internal(error.to_string()))?;
    let clock = crate::FixedClock::new(150);
    let resolver = |_issuer: &KeyId| None;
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
            issuer: issuer.public_key(),
            subject: Keypair::generate().public_key(),
            scope: ChioScope::default(),
            issued_at: 100,
            expires_at: 200,
            delegation_chain: Vec::new(),
            aggregate_invocation_budget: None,
        },
        &issuer,
    );
    let Ok(token) = token else {
        panic!("test token must sign");
    };
    let mut peer = aggregate_peer();
    peer.schema = "chio.capabilities.invalid".to_string();
    let resolver = |_issuer: &KeyId| None;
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

#[test]
fn delegated_aggregate_mode_requires_root_and_detects_omission() -> Result<(), CapabilityError> {
    let issuer = Keypair::generate();
    let root_subject = Keypair::generate();
    let delegatee = Keypair::generate();
    let root = CapabilityToken::sign_aggregate_family_root(
        CapabilityTokenBody {
            id: "cap-aggregate-root".to_string(),
            issuer: issuer.public_key(),
            subject: root_subject.public_key(),
            scope: delegable_scope(),
            issued_at: 100,
            expires_at: 200,
            delegation_chain: Vec::new(),
            aggregate_invocation_budget: None,
        },
        4,
        &issuer,
    )
    .map_err(|error| CapabilityError::Internal(error.to_string()))?;
    let link = DelegationLink::sign(
        DelegationLinkBody {
            capability_id: root.id.clone(),
            delegator: root.subject.clone(),
            delegatee: delegatee.public_key(),
            attenuations: Vec::new(),
            timestamp: 120,
            scope_hash: Some(
                scope_hash(&root.scope)
                    .map_err(|error| CapabilityError::Internal(error.to_string()))?,
            ),
            aggregate_budget: None,
            cumulative_approval: None,
        },
        &root_subject,
    )
    .map_err(|error| CapabilityError::Internal(error.to_string()))?;
    let child = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "cap-aggregate-omission".to_string(),
            issuer: issuer.public_key(),
            subject: delegatee.public_key(),
            scope: ChioScope::default(),
            issued_at: 120,
            expires_at: 190,
            delegation_chain: vec![link],
            aggregate_invocation_budget: None,
        },
        &issuer,
    )
    .map_err(|error| CapabilityError::Internal(error.to_string()))?;
    let clock = crate::FixedClock::new(150);
    let resolver = |_issuer: &KeyId| None;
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

#[test]
fn delegated_aggregate_budget_accepts_authenticated_root() -> Result<(), CapabilityError> {
    let issuer = Keypair::generate();
    let root_subject = Keypair::generate();
    let delegatee = Keypair::generate();
    let root = CapabilityToken::sign_aggregate_family_root(
        CapabilityTokenBody {
            id: "cap-aggregate-family".to_string(),
            issuer: issuer.public_key(),
            subject: root_subject.public_key(),
            scope: delegable_scope(),
            issued_at: 100,
            expires_at: 200,
            delegation_chain: Vec::new(),
            aggregate_invocation_budget: None,
        },
        4,
        &issuer,
    )
    .map_err(|error| CapabilityError::Internal(error.to_string()))?;
    let receipt = delegate(
        &root,
        &ChioScope::default(),
        &root_subject,
        &delegatee.public_key(),
        ScopeAttenuation::empty(),
        120,
        [7_u8; 16],
    )
    .map_err(|error| CapabilityError::Internal(error.to_string()))?;
    let child = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "cap-aggregate-child".to_string(),
            issuer: issuer.public_key(),
            subject: delegatee.public_key(),
            scope: ChioScope::default(),
            issued_at: 120,
            expires_at: 190,
            delegation_chain: receipt.complete_chain(),
            aggregate_invocation_budget: root.aggregate_invocation_budget.clone(),
        },
        &issuer,
    )
    .map_err(|error| CapabilityError::Internal(error.to_string()))?;
    let resolver = |_issuer: &KeyId| None;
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
            issuer: issuer.public_key(),
            subject: Keypair::generate().public_key(),
            scope: cumulative_scope(false, cumulative_constraint(None)),
            issued_at: 100,
            expires_at: 200,
            delegation_chain: Vec::new(),
            aggregate_invocation_budget: None,
        },
        &issuer,
    )
    .map_err(|error| CapabilityError::Internal(error.to_string()))?;
    let clock = crate::FixedClock::new(150);
    let resolver = |_issuer: &KeyId| None;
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

fn cumulative_family(
    root_issuer: &Keypair,
    child_issuer: &Keypair,
) -> Result<(CapabilityToken, CapabilityToken), CapabilityError> {
    let root_subject = Keypair::generate();
    let delegatee = Keypair::generate();
    let root = CapabilityToken::sign_cumulative_approval_family_root(
        CapabilityTokenBody {
            id: "cap-cumulative-root".to_string(),
            issuer: root_issuer.public_key(),
            subject: root_subject.public_key(),
            scope: cumulative_scope(true, cumulative_constraint(None)),
            issued_at: 100,
            expires_at: 200,
            delegation_chain: Vec::new(),
            aggregate_invocation_budget: None,
        },
        root_issuer,
    )
    .map_err(|error| CapabilityError::Internal(error.to_string()))?;
    let binding = root
        .scope
        .grants
        .first()
        .and_then(|grant| grant.constraints.first())
        .and_then(Constraint::cumulative_approval_root_binding)
        .cloned()
        .ok_or_else(|| CapabilityError::Internal("cumulative root binding missing".to_string()))?;
    let child_scope = cumulative_scope(false, cumulative_constraint(Some(binding)));
    let receipt = delegate(
        &root,
        &child_scope,
        &root_subject,
        &delegatee.public_key(),
        ScopeAttenuation::empty(),
        120,
        [8_u8; 16],
    )
    .map_err(|error| CapabilityError::Internal(error.to_string()))?;
    let child = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "cap-cumulative-child".to_string(),
            issuer: child_issuer.public_key(),
            subject: delegatee.public_key(),
            scope: child_scope,
            issued_at: 120,
            expires_at: 190,
            delegation_chain: receipt.complete_chain(),
            aggregate_invocation_budget: None,
        },
        child_issuer,
    )
    .map_err(|error| CapabilityError::Internal(error.to_string()))?;
    Ok((root, child))
}

#[test]
fn cumulative_root_requires_trust_and_the_child_issuer() -> Result<(), CapabilityError> {
    let root_issuer = Keypair::generate();
    let child_issuer = Keypair::generate();
    let (root, child) = cumulative_family(&root_issuer, &child_issuer)?;
    let clock = crate::FixedClock::new(150);
    let peer = cumulative_peer();
    let resolver = |_issuer: &KeyId| None;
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
    let (root, child) = cumulative_family(&issuer, &issuer)?;
    let clock = crate::FixedClock::new(150);
    let resolver = |_issuer: &KeyId| None;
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
                issuer: issuer.public_key(),
                subject: subject.public_key(),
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
        issuer,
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

#[test]
fn full_verifier_accepts_plain_pass_through_delegation_when_chain_binding_feature_is_disabled() {
    // A pass-through delegation that introduces no new attenuation does
    // not require chain binding, so the negotiated
    // `DELEGATION_CHAIN_BINDING=false` profile must NOT reject it. The
    // leaf token is signed by its issuer and each `DelegationLink`
    // carries its own signature; there is nothing about the leaf scope
    // for the chain-binding rule to bind against.
    let issuer = Keypair::generate();
    let subject = Keypair::generate();
    let parent_link = DelegationLink::sign(
        DelegationLinkBody {
            capability_id: "parent-capability".to_string(),
            delegator: issuer.public_key(),
            delegatee: subject.public_key(),
            attenuations: Vec::new(),
            timestamp: 100,
            scope_hash: None,
            aggregate_budget: None,
            cumulative_approval: None,
        },
        &issuer,
    )
    .expect("sign delegation link");
    let token = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "delegated-current-v1-token".to_string(),
            issuer: issuer.public_key(),
            subject: subject.public_key(),
            scope: ChioScope::default(),
            issued_at: 100,
            expires_at: 200,
            delegation_chain: Vec::from([parent_link]),
            aggregate_invocation_budget: None,
        },
        &issuer,
    )
    .expect("sign delegated token");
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

#[test]
fn full_verifier_rejects_delegation_chain_with_wrong_final_delegatee() {
    let issuer = Keypair::generate();
    let subject = Keypair::generate();
    let parent_link = DelegationLink::sign(
        DelegationLinkBody {
            capability_id: "parent-capability".to_string(),
            delegator: issuer.public_key(),
            delegatee: issuer.public_key(),
            attenuations: Vec::new(),
            timestamp: 100,
            scope_hash: None,
            aggregate_budget: None,
            cumulative_approval: None,
        },
        &issuer,
    )
    .expect("sign delegation link");
    let token = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "delegated-wrong-final-delegatee".to_string(),
            issuer: issuer.public_key(),
            subject: subject.public_key(),
            scope: ChioScope::default(),
            issued_at: 100,
            expires_at: 200,
            delegation_chain: Vec::from([parent_link]),
            aggregate_invocation_budget: None,
        },
        &issuer,
    )
    .expect("sign delegated token");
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
    let subject = Keypair::generate();
    let mut parent_link = DelegationLink::sign(
        DelegationLinkBody {
            capability_id: "parent-capability".to_string(),
            delegator: issuer.public_key(),
            delegatee: subject.public_key(),
            attenuations: Vec::new(),
            timestamp: 100,
            scope_hash: None,
            aggregate_budget: None,
            cumulative_approval: None,
        },
        &issuer,
    )
    .expect("sign delegation link");
    parent_link.capability_id = "tampered-parent".to_string();
    let token = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "delegated-tampered-link".to_string(),
            issuer: issuer.public_key(),
            subject: subject.public_key(),
            scope: ChioScope::default(),
            issued_at: 100,
            expires_at: 200,
            delegation_chain: Vec::from([parent_link]),
            aggregate_invocation_budget: None,
        },
        &issuer,
    )
    .expect("sign delegated token");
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
    let subject = Keypair::generate();
    let mut parent_link = DelegationLink::sign(
        DelegationLinkBody {
            capability_id: "parent-capability".to_string(),
            delegator: issuer.public_key(),
            delegatee: subject.public_key(),
            attenuations: Vec::new(),
            timestamp: 100,
            scope_hash: None,
            aggregate_budget: None,
            cumulative_approval: None,
        },
        &issuer,
    )
    .expect("sign delegation link");
    parent_link.capability_id = "tampered-parent-capability".to_string();
    let token = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "plain-delegated-token-with-tampered-link".to_string(),
            issuer: issuer.public_key(),
            subject: subject.public_key(),
            scope: ChioScope::default(),
            issued_at: 100,
            expires_at: 200,
            delegation_chain: Vec::from([parent_link]),
            aggregate_invocation_budget: None,
        },
        &issuer,
    )
    .expect("sign outer token");
    let clock = crate::FixedClock::new(150);
    let trust_root_hash = scope_hash(&ChioScope::default()).expect("trust root hash");
    let resolver = counting_resolver_for(&issuer);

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
    let subject = Keypair::generate();
    let authorized_scope = ChioScope::default();
    let inflated_scope = ChioScope {
        grants: vec![chio_core_types::capability::scope::ToolGrant {
            server_id: "*".to_string(),
            tool_name: "*".to_string(),
            operations: vec![chio_core_types::capability::scope::Operation::Invoke],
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
            delegator: issuer.public_key(),
            delegatee: subject.public_key(),
            attenuations: Vec::new(),
            timestamp: 100,
            scope_hash: Some(inflated_hash.clone()),
            aggregate_budget: None,
            cumulative_approval: None,
        },
        &issuer,
    )
    .expect("sign delegation link");
    let proof = AttenuationProof {
        parent_scope_hash: inflated_hash,
        child_scope_hash: scope_hash(&authorized_scope).expect("child scope hash"),
        normalized_subset_proof: compute_attenuation_witness(&inflated_scope, &authorized_scope)
            .expect("attenuation witness"),
    };
    let token = CapabilityToken::sign_attenuated(
        CapabilityTokenAttenuationBody {
            body: CapabilityTokenBody {
                id: "delegated-unbound-root".to_string(),
                issuer: issuer.public_key(),
                subject: subject.public_key(),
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
        &issuer,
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
    let intermediate = Keypair::generate();
    let subject = Keypair::generate();
    let authorized_scope = ChioScope::default();
    let trust_root_hash = scope_hash(&authorized_scope).expect("trust root hash");
    let intermediate_scope = ChioScope {
        grants: vec![chio_core_types::capability::scope::ToolGrant {
            server_id: "srv-a".to_string(),
            tool_name: "tool-a".to_string(),
            operations: vec![chio_core_types::capability::scope::Operation::Invoke],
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
            delegator: issuer.public_key(),
            delegatee: intermediate.public_key(),
            attenuations: Vec::new(),
            timestamp: 100,
            scope_hash: Some(trust_root_hash.clone()),
            aggregate_budget: None,
            cumulative_approval: None,
        },
        &issuer,
    )
    .expect("sign first delegation link");
    let second_link = DelegationLink::sign(
        DelegationLinkBody {
            capability_id: "intermediate-parent".to_string(),
            delegator: intermediate.public_key(),
            delegatee: subject.public_key(),
            attenuations: Vec::new(),
            timestamp: 101,
            scope_hash: Some(intermediate_hash.clone()),
            aggregate_budget: None,
            cumulative_approval: None,
        },
        &intermediate,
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
    let token = CapabilityToken::sign_attenuated(
        CapabilityTokenAttenuationBody {
            body: CapabilityTokenBody {
                id: "delegated-multi-hop-without-witnesses".to_string(),
                issuer: issuer.public_key(),
                subject: subject.public_key(),
                scope: authorized_scope,
                issued_at: 100,
                expires_at: 200,
                delegation_chain: vec![first_link, second_link],
                aggregate_invocation_budget: None,
            },
            caveats: Vec::new(),
            scope_attenuations: Vec::new(),
            attenuation_proof: proof,
            budget_share_bps: None,
        },
        &issuer,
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
    let subject = Keypair::generate();
    let parent_link = DelegationLink::sign(
        DelegationLinkBody {
            capability_id: "missing-parent".to_string(),
            delegator: issuer.public_key(),
            delegatee: issuer.public_key(),
            attenuations: Vec::new(),
            timestamp: 100,
            scope_hash: None,
            aggregate_budget: None,
            cumulative_approval: None,
        },
        &issuer,
    )
    .expect("sign delegation link");
    let scope = ChioScope::default();
    let proof = AttenuationProof {
        parent_scope_hash: scope_hash(&scope).expect("parent scope hash"),
        child_scope_hash: scope_hash(&scope).expect("child scope hash"),
        normalized_subset_proof: compute_attenuation_witness(&scope, &scope)
            .expect("attenuation witness"),
    };
    let token = CapabilityToken::sign_attenuated(
        CapabilityTokenAttenuationBody {
            body: CapabilityTokenBody {
                id: "cap-child".to_string(),
                issuer: issuer.public_key(),
                subject: subject.public_key(),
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
        &issuer,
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
            issuer: issuer.public_key(),
            subject: subject.public_key(),
            scope: ChioScope::default(),
            issued_at: 100,
            expires_at: 200,
            delegation_chain: Vec::new(),
            aggregate_invocation_budget: None,
        },
        issuer,
    )
    .expect("sign direct token")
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
    token.issuer = trusted.public_key();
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
    use chio_core_types::crypto::{KeyResolver, KeySet};

    let issuer = Keypair::generate();
    let mut token = direct_token("cap-side-table", &issuer, &Keypair::generate());
    // The envelope's side table carries the issuer key, re-hashed to its id.
    let side_table = KeySet::from_untrusted_keys([issuer.public_key()]).expect("side table");
    assert!(side_table.resolve(&issuer.public_key().id()).is_some());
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
    let root = CapabilityToken::sign_aggregate_family_root(
        CapabilityTokenBody {
            id: "cap-aggregate-foreign-root".to_string(),
            issuer: root_issuer.public_key(),
            subject: root_subject.public_key(),
            scope: delegable_scope(),
            issued_at: 100,
            expires_at: 200,
            delegation_chain: Vec::new(),
            aggregate_invocation_budget: None,
        },
        4,
        &root_issuer,
    )
    .map_err(|error| CapabilityError::Internal(error.to_string()))?;
    let receipt = delegate(
        &root,
        &ChioScope::default(),
        &root_subject,
        &delegatee.public_key(),
        ScopeAttenuation::empty(),
        120,
        [9_u8; 16],
    )
    .map_err(|error| CapabilityError::Internal(error.to_string()))?;
    let child = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "cap-aggregate-foreign-child".to_string(),
            issuer: child_issuer.public_key(),
            subject: delegatee.public_key(),
            scope: ChioScope::default(),
            issued_at: 120,
            expires_at: 190,
            delegation_chain: receipt.complete_chain(),
            aggregate_invocation_budget: root.aggregate_invocation_budget.clone(),
        },
        &child_issuer,
    )
    .map_err(|error| CapabilityError::Internal(error.to_string()))?;
    let resolver = |_issuer: &KeyId| None;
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
        matches!(result, Err(CapabilityError::AttenuationViolation(_))),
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
    let subject = Keypair::generate();
    let parent_link = DelegationLink::sign(
        DelegationLinkBody {
            capability_id: "parent-of-verified".to_string(),
            delegator: issuer.public_key(),
            delegatee: issuer.public_key(),
            attenuations: Vec::new(),
            timestamp: 100,
            scope_hash: None,
            aggregate_budget: None,
            cumulative_approval: None,
        },
        &issuer,
    )
    .expect("sign delegation link");
    let scope = ChioScope::default();
    let proof = AttenuationProof {
        parent_scope_hash: scope_hash(&scope).expect("parent scope hash"),
        child_scope_hash: scope_hash(&scope).expect("child scope hash"),
        normalized_subset_proof: compute_attenuation_witness(&scope, &scope)
            .expect("attenuation witness"),
    };
    let token = CapabilityToken::sign_attenuated(
        CapabilityTokenAttenuationBody {
            body: CapabilityTokenBody {
                id: "cap-verified-share".to_string(),
                issuer: issuer.public_key(),
                subject: subject.public_key(),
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
        &issuer,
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
